# SP1-ZS3d: SP1 on Metal, runtime adaptation of the server's tier between proofs (Wave 4)

Owner decision (tier selection, 2026-11-24): zk-miner chooses between the 2^27 settings (the 24 GB
tier's full settings) and the 2^28 settings (Z0's row) from the memory actually **available**, and
adapts while running: downshift 2^28 -> 2^27 -> pause when available memory falls, upshift when it
recovers, with hysteresis, switching only between proofs (a planned server restart), never killing a
proof in flight except through ZS2's existing self-cap. ZS3 is the start-time choice (merged,
`e38fa6d`); this item is the runtime adaptation. Inputs: ZS3's hand-offs (`SP1-ZS3.md`, "Hand-offs ->
ZS3d"), ZS9's (`retire_server` + `start_prewarm` is the planned restart), ZS2's (the group footprint),
KS1's (the pause is not the kill switch), PLAN E-W3b-4 / E-W4-2.

Branch `sp1int/ZS3d` from `sp1-metal-int` @ `e38fa6d`; worktree
`/Users/user/zkminer/zk-miner-wt-sp1-ZS3d`. Logs, tools and E2E records:
`/Users/user/zkminer/scratch/sp1/W4/ZS3d/{logs,tools,runs}`.

## The rule

Pure state machine `crates/zkminer-prover/src/sp1_metal_adapt.rs` (std, plus libc on macOS for
`writer_alive`; compiled into the worker by `#[path]`, like `sp1_metal_sizing.rs`). Inputs per sample: ZS3's `HostMemory` reading
(`metal_tier::read_host_memory`: Mach free + inactive, the worker's own server group footprint as
"freed by a restart", the RISC Zero groups, the worker, RAM, budget, ceiling) and macOS's
memory-pressure level (`kern.memorystatus_vm_pressure_level`). Level: `2^28 > 2^27 > paused`.

| Transition | Condition (defaults) |
|---|---|
| down (2^28 -> 2^27, or -> paused when 2^27 does not fit either) | the running level's `sizing::misfit(m, level, 0, 0)` on `down_samples` = **3** samples by a **leaky count** (a misfit adds one, a fitting idle sample takes one back; 15 s at the 5 s sample when consecutive), or **one idle** sample at critical pressure (then one step down even if the figures fit) |
| busy (a proof or benchmark running, `Sample::busy`) | fix round 2: a busy sample is a **miss** when it misses the line by more than `busy_allowance` = **2 GiB** (the proof's own use outside the group footprint: measured 0.4-1.5 GiB in the core phase on a warm server) or when pressure is critical; a miss **counts** (as above, towards `down_samples`) only when the busy sample before it was a miss too (the Groth16 helper's start reads up to 4.7 GiB low for one sample). A fitting busy sample neither takes a misfit back nor counts towards a rise (the helper's phase inflates "usable", review-perf-r1 p2); a sample where 2^28 + margin does not fit still breaks a rise's window |
| up (2^27 -> 2^28) | `sizing::choose(m, margin) == 2^28` with `margin` = **1 GiB** on condition 1, on **every** idle sample for `up_hold` = **300 s**, normal pressure, and >= `dwell` = **600 s** since the last change |
| resume (paused -> **2^27**, always) | 2^27 fits with the margin on every sample for `resume_hold` = **60 s**, normal pressure; 2^28 then needs the up hold and the dwell like any rise (fix round 1: before, a pause ended straight at 2^28 after 60 s) |
| anti-flap | a drop within `flap_window` = 1800 s of a rise (a resume counts) doubles both holds (up to 16x); one step decays per quiet flap window |
| RISC Zero | a rise / resume charges the RISC Zero groups at the **most they held over 1800 s** (`risc0_horizon`), a drop uses the reading as is: SP1 never grows into memory RISC Zero used recently |
| settle | samples within `settle` = **30 s** of a server start count neither towards a drop nor a rise, **except critical pressure**, which acts on its one (idle) sample; a server start also resets the misfit count |
| clock | monotonic (`Instant`, which stands still in sleep) from the Unix time at the worker's first use (`metal_tier::clock`); the state file gets Unix times by age (`Adapter::record` / `inherit`), so a wall-clock step or a sleep never satisfies a hold |
| no reading | the sample decides nothing and breaks a rise's window |

Knobs (for tests; defaults above): `ZKMINER_SP1_METAL_ADAPT=off`,
`ZKMINER_SP1_METAL_ADAPT_{SAMPLE,UP,RESUME,DWELL,SETTLE,RISC0,FLAP}_SECS`,
`ZKMINER_SP1_METAL_ADAPT_DOWN_SAMPLES`, `ZKMINER_SP1_METAL_ADAPT_MARGIN`,
`ZKMINER_SP1_METAL_ADAPT_BUSY_ALLOWANCE` (fix round 2; bytes, `2G` style). An operator's forced
`SP1_METAL_TIER_SETTINGS=2^27|2^28` turns the adaptation off (operator's choice, ZS3 contract
unchanged).

## Wiring (macOS only)

- **Cap on ZS3's choice** (`metal_tier::apply_level`, inside `choose_for_server_start` under the
  same lock): a start the rule chose is capped at the level (2^27 whenever 2^28 fits, so the cap is
  always a fitting setting), refused **transiently** while paused ("paused for memory", never
  `WORKER_DECLINED`), and recorded (`Adapter::started`: a start that found only 2^27 lowers the
  level; a transient refusal pauses). So every start, the prewarm's, a per-job one or a direct one,
  obeys the hysteresis: a per-job worker cannot flap at margin 0.
- **Sampler thread** (`metal_tier::adapt_start`, at the handshake of a proving worker, before ZS9's
  prewarm so that the prewarm's start is the adaptation's first): pressure every 1 s, a full sample
  every `sample` or at once on a pressure change.
- **Worker loop**: on macOS the IPC commands are read on their own thread (`spawn_command_reader`,
  frames read exactly as before, in order, ends at the first error); the loop waits with
  `recv_timeout(1 s)` and on each timeout calls `adapt_between_jobs(.., urgent_only=false)`. The
  Prove and Benchmark arms call it with `urgent_only=true` before `get_prover!` (a downshift or pause
  decided while idle is applied before the job; an upshift waits for an idle moment, for at most
  `UPSHIFT_MAX_DEFERRED_JOBS` = 3 jobs, then is applied before the 4th: fix round 2). Steps
  (`metal_tier::step_for`, pure): **Restart** = `prewarm.abandon` + `retire_server` (ZS9: drops the
  client, SIGKILLs and waits for server and helper) + `start_prewarm`; **Retire** (paused);
  **Prewarm** (pause ended). Nothing runs during a proof (the loop is single-threaded and only acts
  between commands); ZS2's guard / exit 137 stays the emergency path.
- **Dispatcher coordination** (`crates/zkminer-prover/src/sp1_metal_state.rs`, lib only): the
  dispatcher hands each SP1 Metal worker `ZKMINER_SP1_METAL_STATE_FILE` =
  `$TMPDIR/zkminer-sp1-metal-<dispatcher pid>-metal-<dev>.state` (`gpu_env`); the worker writes its
  level there (`Record`, one line, write + rename, at every change and every 30 s); 
  the miner claims **no SP1 job while a fresh (< 120 s) record of a live writer says paused**
  (`WorkerPool::sp1_metal_paused`, checked in `run.rs` before `backend_fits_for_claim`, which shows
  "Not claiming sp1 jobs: SP1 on Metal is paused for memory (<reason>)" on the dashboard once per
  change and "no longer paused" when it ends, instead of the generic "box cannot run" warning;
  fails open: no file, garbage, stale, or a writer pid that no longer exists -> claims as before).
  Every `sp1` claim waits, the generic / CPU SP1 entry's included: a CPU SP1 proof would need more
  memory still. A job already claimed is refused in `prove_on_slot` before dispatch with
  `HostMemoryShortage { attempted: false }` (a free wait in `run.rs`, no attempt spent). A respawned worker in the same slot inherits a
  fresh record (level, change times, backoff), so a dispatcher recycle / idle-reclaim respawn does
  not undo a recent drop; a **paused** record is taken over only while its writer is alive (fix
  round 2: from an exited writer the successor starts at 2^27 with its times and backoff, as the
  dispatcher no longer holds claims for that record). "Alive" is `sp1_metal_adapt::writer_alive`
  (macOS `proc_pidinfo`: exists, not a zombie, and the child of the same dispatcher), used by both
  the dispatcher and the worker. With the RISC Zero look-back above, the two backends' decisions do not
  fight: SP1 gives way when memory falls (down/pause frees its memory), never rises into memory
  RISC Zero used in the last 30 minutes, and the dispatcher does not hand it jobs while paused.
  The dispatcher's idle reclaim / `make_host_room` remains the only thing that ends workers for
  memory (ZS11 extends it).

## What changed

| File | Change | Linux / Windows |
|---|---|---|
| `crates/zkminer-prover/src/sp1_metal_adapt.rs` (**new**) | `Level`, `Pressure`, `Sample` (with `busy`), `Config` (+ env parsing), `Adapter` (`observe`, `started`, `start_refused`, `cap`, `record`, `inherit`), `Record` (`to_line`, `parse`, `is_fresh`), `enabled_of`. **20 tests** | pure, compiled everywhere as a pub module; only macOS code calls it |
| `crates/zkminer-prover/src/sp1_metal_state.rs` (**new**) | `state_file`, `paused` (fresh, paused, writer alive: `kill(pid, 0)` under `cfg(unix)`), `paused_now`. 1 test | pure std + libc (already a unix dependency); called only under `cfg(target_os = "macos")` |
| `crates/zkminer-prover/src/lib.rs` (**shared, additive**) | two `pub mod` lines | — |
| `crates/zkminer-prover/src/dispatcher.rs` (**shared, additive**) | `gpu_env`: the state-file env inside ZS1's existing macOS sp1/metal block; new `WorkerPool::sp1_metal_paused` (body `cfg(target_os = "macos")`, `None` elsewhere); `prove_on_slot`: a macOS-only `HostMemoryShortage` while paused, after `host_side_refusal`; one test. (Fix round 1 removed the earlier hunk in `backend_fits_for_claim`.) | macOS-only hunks; the method returns `None` off macOS |
| `crates/zkminer-cli/src/commands/run.rs` (**shared, additive**, fix round 1) | before `backend_fits_for_claim`: `pool.sp1_metal_paused(backend)` -> `sp1_metal_pause_note` (once per change, Warn / Info on the dashboard) and `continue`; `sp1_metal_pause_note` fn; 1 test | `sp1_metal_paused` is `None` off macOS, so the loop is unchanged there |
| `crates/zkminer-prove-sp1/src/metal_tier.rs` | `State` gains adapter / applied / reason / state file / write_failed / busy; `apply_level` in `choose_for_server_start`; `adapt_start` (inherits the record's reason; off -> removes the slot's record; no sampler thread -> off), `sampler`, `adapt_sample`, `pressure_now`, `clock`, `ProofRunning` / `proof_running`, `note_change`, `write_record` (warns once on failure), `Step`, `step_for`, `between_jobs`. 4 tests | macOS-only module |
| `crates/zkminer-prove-sp1/src/main.rs` (**shared, additive**) | `#[path] mod sp1_metal_adapt`; `ADAPT_TICK`, `spawn_command_reader`, `adapt_between_jobs` (pause also drops a held CPU prover); worker loop: stdin on a thread + idle tick (macOS; `cfg(not(macos))` keeps `read_message(&mut stdin)` exactly); Hello: `adapt_start` before the prewarm; Prove/Benchmark: urgent step first, then `let _proof_running = metal_tier::proof_running();` for the rest of the arm; test module `macos_zs3d_tests` (4) | every new line `cfg(target_os = "macos")`; the non-macOS loop is textually the old one |
| `docs/macos-beta.md`, `packaging/macos/README.md` (**shared, additive**) | one subsection; one bullet in the `kit:sp1` block | — |

Fix round 2 adds: `Config::busy_allowance`, the consecutive busy-miss rule and busy critical
pressure, `Adapter::inherit(.., writer_alive)`, `writer_alive` (macOS, libc `proc_pidinfo`) in
`sp1_metal_adapt.rs` (**28** tests with `sp1_metal_state` and `gpu_env`); `sp1_metal_state::alive`
on macOS via `writer_alive`; in `metal_tier.rs` `is_paused_refusal`, `inherited_applied`,
`UPSHIFT_MAX_DEFERRED_JOBS` / `step_bounded` (6 ZS3d tests); in `main.rs` `log_server_refusal` and
the prewarm's INFO line for a pause; the `run.rs` / `dispatcher.rs` placement fixes.

No `Cargo.toml` / `Cargo.lock` change, no new crate, no clippy allow, no `.github/workflows` change
(TEMPORARY CI skip lines untouched), no SP1-fork change, no kit script change.

Also in the worker (found by the E2E, see below): a switch reads Mach's available memory and the
server group's footprint before ending the server and **waits for that memory to come back**
(`metal_tier::wait_for_freed`, at most 10 s, stopping once free + inactive stops rising for 1 s)
before the new server starts; and a start refused while paused says "paused for memory".

## Fix round 1 (review of `d1d9c36`)

Merged `sp1-metal-int` @ `1c8be2b` (ZS12) first (`bd507d7`): conflicts in `main.rs` (mod lines),
`lib.rs` (mod lines) and `docs/macos-beta.md` (two subsections), all resolved by keeping both sides.
Code fixes in `3f71d6a`; every gate below re-run on the merged tree.

| Finding | Resolution |
|---|---|
| (major) a pause ended straight at 2^28 after 60 s, no up hold / dwell; docs said the opposite | a pause ends at **2^27** always; 2^28 follows through the up hold and the dwell. Tests `a_pause_ends_at_2p27_and_2p28_waits_for_the_hold_and_the_dwell` (defaults: paused t=15, 2^27 t=180, 2^28 t=780) and `a_deep_square_wave_does_not_cycle_through_the_pause` (reviewer's 3-min square wave, 2 h, defaults: 0 rises to 2^28 on either path, was 4 on the paused path; the paused path's 2^27 <-> paused cycles, which the memory does ask for, are 9 changes, bounded by the backoff). E2E `e8`: `paused -> 2^27`, then `2^27 -> 2^28` after hold + dwell. Docs corrected |
| (major) Groth16 helper phase inflates usable and reset the down count | `Sample::busy` (set by `metal_tier::proof_running()` for the Prove / Benchmark arm): busy fitting samples neither take misfits back nor count towards a rise; and the down count is leaky. Test `inflated_samples_during_a_proof_do_not_hide_a_shortage` (reviewer's pattern: 2 misfit core samples + 2 inflated helper samples per proof, back to back: drops on the 3rd misfit; the same samples unmarked never drop) |
| (major) dashboard showed "box cannot run" while paused | `WorkerPool::sp1_metal_paused` checked in `run.rs` before `backend_fits_for_claim`: "Not claiming sp1 jobs: SP1 on Metal is paused for memory (<reason>) ..." once per change (Warn), "no longer paused" (Info) once. Test `a_pause_is_reported_once_per_change` |
| (minor) the note said pressure never left normal | corrected below: warning was reached (e4, e6, e7, e8), critical never |
| (minor) state-file write failure only at debug; settle hid critical; merge conflicts | write failure is a warning, once until a write succeeds, and retried at the next sample; critical pressure acts while settling (`critical_pressure_acts_while_settling`); merged |
| (minor) ZS3 hand-off: paused worker holding its CPU prover | the pause now drops the CPU prover (`adapt_between_jobs` Retire step); malloc keeps part of it, so a respawn is still what frees all of it: handed to ZS11 below |
| (minor) wall clock | monotonic `metal_tier::clock()`; records by age (`the_record_keeps_ages_across_clocks`, `the_adaptation_runs_on_the_monotonic_clock`) |
| (minor) inherited reason lost | `adapt_start` keeps the inherited record's reason. Real release worker (`e8` binary, reviewer's `rt_drive.py inherit`): refusal "paused for memory (reviewer seeded)", state file rewritten by the new pid with the reason kept (`runs/r1-rt/inherit.json`) |
| (minor) bad count survived a start; 2-in-3 misfits never dropped | `started` resets the count (`a_start_resets_the_misfit_count`); leaky count (`mostly_short_memory_drops`) |
| (minor) DOWN_SAMPLES wrap; ADAPT=off left the record; gate blocks the generic SP1 entry | `u32::try_from` with a warning (`the_knobs`); off removes the slot's record (real worker: `runs/r1-rt/off.json`, file gone); the generic entry is held on purpose (documented above) |
| (minor) paused record outlived its worker; no sampler thread | the dispatcher ignores a record whose writer pid no longer exists (`kill(pid, 0)`; the record stays for a respawn to inherit); a failed sampler spawn turns the adaptation off and removes the record |
| (minor) a job claimed before a pause is refused with `Internal` | `prove_on_slot` returns `HostMemoryShortage { attempted: false }` while paused (a free wait); the residual (a Prove that reaches the worker in the instant before the record says paused, or whose own start is refused) and its user impact are stated in `docs/macos-beta.md` |

## Fix round 2 (review of `7c42da8`)

Merged `sp1-metal-int` @ `acffce8` (ZS4) first (`479f674`): conflicts in
`crates/zkminer-prove-sp1/src/main.rs` (Benchmark arm: ZS4's hybrid refusal and power-state log
first, then ZS3d's between-jobs step), `dispatcher.rs` (`gpu_env`: ZS3d's state file and ZS4's
private queue dir, both kept) and `docs/macos-beta.md` (two subsections, both kept). Code in
`c8963c7`, `5070a15`, `e5c9287`; every gate below re-run on the merged tree.

| Finding | Resolution |
|---|---|
| (major) the worker paused itself on its own back-to-back proofs at a tight level (core phase reads 0.4-1.4 GiB under idle; busy misses counted at margin 0 and never taken back) | busy samples are judged with `busy_allowance` (2 GiB) and a busy miss counts only after another one (`5070a15`, after `e10` measured a one-sample 4.7 GiB dip as the Groth16 helper starts). Tests: `back_to_back_proofs_on_a_warm_server_do_not_pause_it` (the reviewer's simulation: 2^27 idle 23.6-25.0 GiB, dip 1.2 GiB, gaps 0-10 s, 40 proofs: no change; 2^28 idle 25.5-25.8, dip 0.9: no change; with the helper spike too; a real fall under back-to-back proofs still pauses, an idle shortage still drops), `a_measured_proof_replayed_at_a_tight_level_does_not_drop` (`e10`'s measured proof replayed 20 times back to back at 0.65 GiB over 2^27's line: no change; with no allowance: paused), the reviewer's own `review-spec-r2/sim` re-run on the new adapter (`scratch/sp1/W4/ZS3d/r2-sim/out.txt`): **0 s paused** in every row (was 9.4-9.6 ks of ~10.7 ks). E2E `e9`, `e11`-`e13` below |
| (new, found by `e12`) critical pressure brought on by the proof's own Groth16 phase paused at once | during a proof critical pressure is a busy miss (two in a row count, three counts drop); on an idle sample it still acts at once (`e5c9287`; test `critical_pressure_during_a_proof_counts_as_a_miss`) |
| (major, x2 + minor) `sp1_metal_pause_note` between `#[allow(clippy::too_many_arguments)]` and `miner_brain` | moved above the attribute; the attribute is on `miner_brain` again. `cargo clippy -p zkminer-cli --bin zkminer --no-deps -- -D warnings`: no `miner_brain` finding (only the base's `process_job_lifecycle` 8/7 among the too-many-arguments) |
| (minor) `sp1_metal_paused` inside `backend_fits_for_claim`'s doc; stale `gpu_env` comment | the method and its doc sit above `backend_fits_for_claim`'s doc block; the comment names `WorkerPool::sp1_metal_paused` |
| (minor) upshift deferred indefinitely under back-to-back jobs | `metal_tier::between_jobs` / `step_bounded`: deferred for at most `UPSHIFT_MAX_DEFERRED_JOBS` = 3 jobs, then applied before the next one (that job waits for the restart and setup, 4.3-6.2 s measured); test `an_upshift_is_deferred_for_a_bounded_number_of_jobs` |
| (minor) an inherited pause ended without a prewarm | `adapt_start` sets the loop's applied level to `paused` for an inherited pause with no server (`inherited_applied`), so `step_for` prewarms when it ends; test `an_inherited_pause_ends_with_a_prewarm` |
| (minor) `kill(pid, 0)` counted zombies and reused pids | `sp1_metal_adapt::writer_alive`: `proc_pidinfo(PROC_PIDTBSDINFO)`, not `SZOMB`, parent = this dispatcher (the worker checks a predecessor's parent = its own parent). Tests: the state-file test with a live child, a zombie (not reaped) and launchd (alive, not our child); `the_writer_probe_sees_zombies_and_strangers`. Off macOS the dispatcher keeps the signal-0 probe (nothing writes records there) |
| (minor) a respawn inherited a dead writer's pause and refused the claimed job | `Adapter::inherit(.., writer_alive)`: from a dead writer a paused record becomes 2^27 (times and backoff kept). Test `a_pause_is_not_inherited_from_a_dead_writer`; real release worker: every fix-round-2 E2E starts from the reviewer's seeded record (`paused`, pid 4242 not running, backoff 2): "worker 4242 was paused and has exited: starting at 2^27", proof 1 verified at 2^27 (the reviewer's run refused it in 0.06 s) |
| (minor) an intended pause logged at ERROR | refusals carrying "SP1 on Metal is paused for memory" are logged at INFO (`metal_tier::is_paused_refusal`; `choose_for_server_start`, the prewarm's "no server", and the Prove / Benchmark / CPU-command refusals through `log_server_refusal`); other refusals stay ERROR. `e9`, `e11`-`e13`: 0 ERROR lines, including `e12`/`e13`'s pause and refused Prove |
| (minor) branch no longer merged cleanly | merged `acffce8` (above) |

### Fix-round-2 E2E (real release worker, real Z0 server, hog, this Mac)

Same setup as `e8` (local-mode release worker, the Z0 server clone in `scratch/sp1/W4/ZS3d/home`,
fibonacci Groth16, `GPU_RUN_SP1_CEILING=0 gpu-run --huge --no-budget`, memguard running, test knobs
sample 2 s / down 3 / up 20 s / resume 15 s / dwell 30 s / settle 10 s, margin 1 GiB and allowance
2 GiB at their defaults). Driver `tools/adapt_e2e_r2.py`: P0 seeds the reviewer's dead-writer paused
record; P1 proof 1; P2 the hog steered so the **idle** usable figure sits 0.8-0.9 GiB over 2^27's
23.45 GiB line, then three proofs on that one warm server (`E2E_RESTEER=1`: the hog is re-steered
to the target between proofs, because macOS frees other processes' memory during the first tight
proof and the idle figure rises 4-5 GiB); P3 hog released -> upshift -> proof; P4 hog grown ->
downshift -> proof. `tools/hog.py` was raised from a 16 to a 20 GiB cap for the re-steered runs.

| Run (binary) | P0/P1 | P2 tight proofs on one warm server | P3 upshift | P4 downshift | Verdict |
|---|---|---|---|---|---|
| `e9` (`c8963c7`, allowance only) | inherit -> 2^27, proof 1 ok | proof 2 at idle 24.33 GiB: 5 core samples **22.80-23.32 GiB, under the line** (the review's case; the fix-round-1 rule paused on the 3rd), no change; proofs 3-4 back to back ok, not tight (idle rose to ~28-33 GiB) | 2^27 -> 2^28 after 80 s (20 s x 4, inherited backoff 2), proof 5 ok | 2^28 -> 2^27, proof 6 ok | **ok**, 6/6 verified |
| `e10` (`c8963c7`, re-steer, 16 GiB hog cap) | ok | proof 2 at idle 24.23: no change; proof 3 (idle 26.4, the hog at its cap) **helper-start sample 4.73 GiB under idle** (-> the consecutive rule); proof 4 **failed in the server**: Metal `kIOGPUCommandBufferCallbackErrorTimeout` + `CopyError` in setup after 67 s idle with a 16 GiB incompressible hog, usable 29 GiB, pressure normal (server-side; hand-off below) | (short run) | (short run) | fail (server GPU timeout) |
| `e11` (`5070a15`) | ok | proof 2 at idle 24.32: busy min 23.83, no change; proofs 3-4 ok, not tight | 2^27 -> 2^28, proof 5 ok | 2^28 -> 2^27, proof 6 ok | **ok**, 6/6 verified |
| `e12` (`5070a15`, re-steer, 20 GiB cap) | ok | proof 2 at idle 24.30: busy samples down to **22.38 GiB (under the line)**, no change, verified; proof 3 at idle 24.36 (hog 18.75 GiB): the helper brought macOS to **critical pressure** for ~4 s; the one-sample critical rule paused SP1 (proof 3 completed and verified; Prove 4 refused as paused in 0.05 s) -> `e5c9287` | (short run) | (short run) | fail by the driver's rule (proof 4 refused) |
| `e13` (`e5c9287`, final) | inherit -> 2^27, proof 1 ok | proofs 2 and 3 at idle 24.22 / 24.33 GiB, **both verified**; in proof 3 critical pressure lasted 4 samples (8 s: 21.41 / 22.60 / 23.81 / 25.12 GiB, hog 19 GiB, available 5.4 GiB) and the busy rule counted 3 -> paused between proofs (Prove 4 refused as paused, 0.05 s, INFO) | paused -> 2^27 -> 2^28 after 161 s (backoff 4), proof 5 ok | 2^28 -> 2^27, proof 6 ok | 5/5 proofs verified; driver verdict false only because it expected proof 4 to run |

What the runs show: the review's finding is fixed (busy readings under the line on a warm server, in
`e9` and `e12`, no longer drop or pause); a pause now needs memory to stay short across two busy
samples three times, or macOS to stay at critical pressure for that long, which `e13`'s 19 GiB
incompressible hog did (the Mac had 5.4 GiB free + inactive during the helper's phase). Whether
sustained critical pressure during the worker's own helper phase should pause SP1 is an owner
question (below). Every pause, downshift and upshift happened between answers; no proof was
interrupted; no server was left (`leftover: []`).

**Switch cost (fix-round-2 binaries, warm shader cache):** upshift: end 0.01-0.03 s + memory back
1.10-2.02 s + server up 0.3 s + prover and key 3.9 s = **5.3-6.2 s**; downshift: end 0.00-0.01 s +
0.12-1.28 s + 0.3 s + 3.9 s = **4.3-5.5 s** (`e9`, `e11`, `e13`). All outside any proof.

## E2E on this Mac: memory hog, downshift, upshift, pause, resume

Real release worker (`make -f Makefile.mac mac-build-sp1-worker`, local mode, SDK `1d1baac0b`,
built from `c22539a` after its last code edit, sha256 `5a07fbd0...70d5` in `runs/e7.worker-sha256`),
the real Z0 Metal server (`commit=bf7fa259a`, `tier-settings=2^27,2^28,auto`, an APFS clone in
`scratch/sp1/W4/ZS3d/home/.sp1/bin`), the developer's `~/.sp1/circuits` symlinked (nothing
downloaded), fibonacci Groth16 proofs. Driver `tools/adapt_e2e.py` (protocol 17, worker IPC) under
`GPU_RUN_SP1_CEILING=0 gpu-run --huge --no-budget` (full 28.08 GiB budget, so 2^28 is possible),
memguard running (no action in its log during the runs). The hog (`tools/hog.py`) holds
incompressible anonymous memory in 0.25 GiB mmap chunks and touches every page twice a second (so it
stays active, not inactive); the driver sizes it from the worker's own debug sample lines. Test
timings (the defaults would take 15+ minutes per cycle): sample 2 s, down 3 samples, up hold 20 s,
resume 15 s, dwell 30 s, settle 10 s; margin 1 GiB, flap window 1800 s (defaults). Load 5-12 (other
agents' builds and runs), so not a quiet Mac.

**First record run `runs/e7`** (before fix round 1; its `paused -> 2^28` is the behaviour the
review found) (`e7.err` worker log with every sample, `e7.events`, `e7.samples` at
0.5 s, `e7.state`): **verdict ok**.

| t (s) | Event | Level | Proof (wall, answer) |
|---|---|---|---|
| 0-5 | Hello; prewarm (server up 0.3 s, prover + key 3.9 s); `none -> 2^28` (the first start) | 2^28 | |
| 5-29 | proof 1 | 2^28 (server: `"32-48 GB (first tuned tier)"`) | 23.55 s, ProofResult, 356-byte seal |
| 41-54 | hog grown to 8.25 GiB: usable 24.6 GiB < 2^28's 24.95 on 3 samples -> `2^28 -> 2^27` | 2^27 | |
| 55-59 | **downshift restart**: old server ended in 0.01 s, its memory back after 0.12 s, new server up 0.3 s + prover/key 3.9 s | 2^27 (server: `"24 GB (minimum target)"`) | |
| 59-89 | proof 2 | 2^27 | 29.30 s, ProofResult, 356 B |
| 89-101 | hog released: 2^28 fits with the 1 GiB margin for 20 s -> `2^27 -> 2^28` | 2^28 | |
| 101-108 | **upshift restart**: ended in 0.01 s, memory settled after 1.44 s (not all back: other processes), up 0.3 s + 3.9 s | 2^28 | |
| 108-133 | proof 3 | 2^28 | 25.05 s, ProofResult, 356 B |
| 140-152 | hog to 12 GiB: usable 22.2 GiB, neither fits on 3 samples -> `2^28 -> paused`; server ended between jobs | paused | |
| 152 | proof 4 sent while paused | paused | refused in 0.05 s, `Error` (variant 8, `Internal`), "... SP1 on Metal is paused for memory ...", no `WORKER_DECLINED`, no server started |
| 152-184 | hog released; resume hold **30 s** (15 s doubled: the pause came within the flap window of the upshift) -> `paused -> 2^28`; prewarm 0.3 + 3.9 s | 2^28 | |
| 188-213 | proof 5 | 2^28 | 24.32 s, ProofResult, 356 B |

Exactly four level changes, each a single transition (no flapping); every proof verified (the
worker verifies each proof before it answers, `run_proof`); no server left after the exit
(`leftover: []`). Group footprint (worker + server + helper, `proc_pid_rusage`) max 21.18 GiB at
2^28 and 19.59 GiB at 2^27, under ZS3's 22.00 / 20.50 GiB group figures. State file at the end:
`level=2^28 ... backoff=1`.

**Fix-round-1 record run `runs/e8`** (release worker built from `3f71d6a`, sha256 `0afe2b27...892f`
in `runs/e8.worker-sha256`; driver `tools/adapt_e2e_r1.py`, which also requires the resume to be to
2^27 and then an upshift; same Z0 server, knobs, hog and `gpu-run --huge --no-budget`; load about
5): **verdict ok**.

| t (s) | Event | Level | Proof (wall, answer) |
|---|---|---|---|
| 0-5 | Hello; prewarm (server up 0.3 s, prover + key 4.0 s); `none -> 2^28` | 2^28 | |
| 5-30 | proof 1 | 2^28 | 24.44 s, ProofResult, 356-byte seal |
| 42-56 | hog grown: usable 24.72 < 24.95 GiB on 3 samples -> `2^28 -> 2^27` | 2^27 | |
| 56-61 | downshift restart: ended 0.01 s, memory back, up 0.3 s + 3.9 s | 2^27 | |
| 61-90 | proof 2 (macOS memory pressure Normal -> Warning -> Normal twice, 06:02:17-06:02:23) | 2^27 | 28.49 s, ProofResult |
| 90-118 | hog released: `2^27 -> 2^28` after 20 s; restart ended 0.01 s, memory settled 1.46 s, up 0.3 + 3.9 s | 2^28 | |
| 118-142 | proof 3 | 2^28 | 23.83 s, ProofResult |
| 142-163 | hog to 12 GiB: usable 21.95 GiB -> `2^28 -> paused`; server ended | paused | |
| 163 | proof 4 while paused | paused | refused in 0.05 s, `Error` (`Internal`), "... SP1 on Metal is paused for memory (2^28 no longer fits ...)", no server |
| 163-198 | hog released: **`paused -> 2^27`** after 30 s (15 s doubled: backoff); prewarm 0.3 + 3.9 s | 2^27 | |
| 198-222 | proof 5 | 2^27 | 23.62 s, ProofResult |
| 222-268 | **`2^27 -> 2^28`** 68 s after the resume (40 s up hold = 20 s doubled, 30 s dwell); restart ended 0.01 s, memory back 0.23 s, up 0.3 + 3.9 s | 2^28 | |
| 268-293 | proof 6 | 2^28 | 24.38 s, ProofResult |

Five level changes, each single; every proof verified by the worker before it answered; exit rc 0,
no server left. Group footprint peaks (worker + server + helper): 19.82 / 20.29 / 20.19 GiB at 2^28,
19.45 / 19.48 GiB at 2^27. **Switch cost (fix-round-1 binary):** end 0.01 s + memory back
0.23-1.46 s + server up 0.3 s + prover and key 3.9 s = **4.4-5.7 s**, between proofs.

**Switch cost (measured, warm shader cache, `e4`-`e7`):** server end 0.01 s + memory back 0.12-1.44 s + new
server up 0.3 s + prover build and key setup 3.9 s = **4.3-5.7 s** per switch, outside any proof
(done while idle; the next proof found the server prewarmed). Earlier runs: 3.9-4.0 s setup
(`e4`, `e6`). A cold shader cache would add the first-start PSO cost (ZS9: about 20 s), not
re-measured here.

**Findings from the earlier runs (fixed, kept as evidence):**
- `e1`: a restart's own start transient (the new server and what macOS spends beside it) read as a
  shortage right after the downshift -> paused. Fixed by `Config::settle` (also, the driver kept
  growing the hog after the decision; fixed in the driver).
- `e5`: 54 ms after the old server exited, free + inactive was still 3 GiB short; the new start was
  refused -> paused. Fixed by `wait_for_freed` (e6/e7: back after 0.12-0.79 s).
- `e6`: the upshift's wait ran its full 10 s for memory other processes had taken; fixed by stopping
  once the figure no longer rises (e7: 1.44 s).
- `e3`/`e4`: driver problems (a sample taken during a proof sized the hog; Python's freed
  bytearrays stayed in malloc's large-block cache, so the "released" hog kept 14.6 GiB). In `e3` the
  busy Mac itself (other agents, 22.6 GiB usable with no hog) correctly kept the worker paused.

## Tests and gates (M5 Max 36 GB, macOS 27.2, memguard running)

Fix round 2, on the merged tree (`e5c9287`): logs in `/Users/user/zkminer/scratch/sp1/W4/ZS3d/logs/r2`.

| Gate | Command | Result |
|---|---|---|
| State machine, simulated + measured traces | `cargo test -p zkminer-prover --lib -- sp1_metal_adapt sp1_metal_state gpu_env_hands` (`unit-adapt.log`) | **28/28** (the round-1 set plus warm back-to-back proofs, measured `e10` replay, busy critical, dead-writer inherit, writer probe; the state-file test with zombie / stranger) |
| Reviewer's simulation | `review-spec-r2/sim` with the new adapter (`scratch/sp1/W4/ZS3d/r2-sim/out.txt`) | 0 s paused, no change, in all 12 rows |
| Host lib suite | `cargo test -p zkminer-prover --lib` (`unit-prover-lib.log`) | **371 pass**, 0 fail, 1 ignored |
| CLI pause note | `cargo test -p zkminer-cli --bin zkminer -- sp1_metal_pause_note` (`unit-cli.log`) | **1/1** |
| Worker, targeted | as below (`unit-targeted.log`) | **108 pass**, 2 ignored |
| Worker lifecycle (dispatcher) | as below (`test-lifecycle.log`) | **45 pass**, 3 ignored |
| Release worker | `make -f Makefile.mac mac-build-sp1-worker` (`build-worker.log`) | rc 0, `sp1-check-link` minos 26.0 (e13 binary sha256 `41b0108d...c641`, `runs/e13.worker-sha256`) |
| E2E | above | `e9`, `e11` ok (6/6); `e13` (final) 5/5 proofs verified, pause from sustained critical pressure as described; `e10` server GPU timeout (hand-off) |
| clippy (macOS) | `cargo clippy -p zkminer-cli --bin zkminer --no-deps -- -D warnings` (`clippy-cli-bin.log`); `-p zkminer-prove-sp1 -p zkminer-prover --all-targets --no-deps` (`clippy.log`) | no finding in this item's hunks; `miner_brain` no longer flagged; 30 errors in the prover/worker run, all the base's (same count as round 1) |
| Linux type-check | `tools/xcheck.sh x86_64-unknown-linux-gnu`: `-p zkminer-prover --lib --tests`, `-p zkminer-prove-sp1 --bins`, `-p zkminer-cli --bin zkminer` | **rc 0**, no warning in this item's files (a deliberate type error in `sp1_metal_state.rs` made it fail, so the check does compile the file). Type-check only |
| Windows type-check | `x86_64-pc-windows-msvc -p zkminer-prover --lib --tests` | **rc 0** |
| rustfmt | by hunk (`tools/fmt_hunks.py` against `sp1-metal-int`) on every touched file | clean |
| Not re-run in round 2 | worker full suite (`--test-threads=1`, 254 s), KS1 / ZS12 real-worker tests, kit README checker | the round-2 changes are in the adapter, `metal_tier` and log levels, covered by the targeted suite and the E2E |

Fix round 1 (historical):

Fix round 1, on the merged tree (`3f71d6a` + docs): logs in
`/Users/user/zkminer/scratch/sp1/W4/ZS3d/logs/r1` (the first round's in `logs/`).

| Gate | Command | Result |
|---|---|---|
| State machine, simulated traces | `cargo test -p zkminer-prover --lib -- sp1_metal_adapt sp1_metal_state gpu_env_hands` | **23/23** (20 adapter, 1 state file, 2 `gpu_env`): falling, rising, oscillating (3 patterns + across the upshift line), slow square wave (backoff), deep square wave through the pause, pause -> 2^27 -> 2^28 at the defaults, busy (Groth16-inflated) samples, leaky count, start resets the count, critical while settling, dips / missing readings, pressure, RISC Zero look-back, settle, cap, record round trip / inherit / staleness / ages across clocks, knobs (overflow), dispatcher gate incl. a dead writer |
| Host lib suite | `cargo test -p zkminer-prover --lib` (`unit-prover-lib.log`) | **361 pass**, 0 fail, 1 ignored |
| CLI pause note | `cargo test -p zkminer-cli --bin zkminer -- sp1_metal_pause_note` | **1/1** |
| Worker, targeted | `gpu-run --light cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1 -- metal_tier sp1_metal_sizing sp1_metal_adapt macos_zs3d metal_device metal_capability threshold every_guest_command server_lifecycle prewarm per_job warmup_runs macos_zs9` (`unit-targeted.log`) | **101 pass**, 2 ignored |
| Worker, full | `gpu-run cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1 -- --test-threads=1` (`unit-sp1-full.log`) | **171 pass**, 0 fail, 3 ignored (254 s) |
| Worker lifecycle (dispatcher) | `gpu-run --light --no-budget cargo test -p zkminer-prover --features testing --test worker_lifecycle` (`test-lifecycle.log`) | **45 pass**, 3 ignored |
| KS1 handshake + ZS12 small Mac, real worker | `ZKMINER_SP1_WORKER=target/sp1/release/zkminer-prove-sp1 gpu-run --light cargo test -p zkminer-prover --test sp1_metal_kill_switch --test sp1_metal_small_mac -- --include-ignored` (`ks1-small-mac.log`) | **1 + 4 pass** |
| Release worker | `make -f Makefile.mac mac-build-sp1-worker` (`build-worker.log`) | rc 0, `sp1-check-link` minos 26.0 |
| E2E | above | **pass** (`runs/e8`); real-worker inherit / off probes `runs/r1-rt` |
| clippy (macOS) | `cargo clippy -p zkminer-prove-sp1 -p zkminer-prover --all-targets --no-deps -- -D warnings` (`clippy.log`); `-p zkminer-cli` alone (`clippy-cli.log`) | **no finding in this item's files or hunks**; the 30 (prover, worker) and the CLI's errors are the base's |
| Linux type-check | `tools/xcheck.sh x86_64-unknown-linux-gnu`: `-p zkminer-prover --lib --tests`, `-p zkminer-prove-sp1 --bins --tests`, `-p zkminer-cli --bins --tests` | **rc 0** all three, no warning in this item's files. Type-check only (stub C compilers); nothing run on Linux |
| Windows type-check | `x86_64-pc-windows-msvc -p zkminer-prover -p zkminer-prove-sp1 --lib --bins` | **rc 0** |
| rustfmt | new files and `metal_tier.rs` whole; `main.rs`, `dispatcher.rs`, `run.rs` by hunk (`tools/fmt_hunks.py`) | clean; the base's pre-existing diffs left alone |
| Kit README checker | `scripts/ci/test-check-macos-kit.sh` needs a kit tarball | **not run** (text changed inside the `kit:sp1` block only) |

## Verified vs assumed

- **Verified (this Mac):** the transitions, their timing at the test knobs, the cap at server
  starts, the pause refusal, the resume prewarm, the backoff doubling, switch cost, that no proof
  was interrupted (all switches happened between answers), group peaks, the state file.
- **Not verified on hardware / assumed:**
  - the **defaults** (5 s / 3 samples / 300 s / 60 s / 600 s / 30 s / 1 GiB) were chosen, not tuned:
    no run used them end to end (a cycle takes 15+ min). Unit tests cover them.
  - **RISC Zero coexistence** is covered by unit tests only (no RISC Zero worker ran beside the
    E2E); the dispatcher-side pause gate by a unit test of the file reader and of `gpu_env` (no full
    miner run with claims). ZS11 / ZS10 should run both together.
  - The server holds about 0.4-0.9 GiB outside its `phys_footprint` (free + inactive rose by more
    than its footprint when it ended, `e1`), so `usable` is conservative while a server idles. It
    is **not** during the Groth16 helper's phase, where it rose well above its idle value
    (review-perf-r1 p2: up to 38.1 GiB against 26.4-27.4 idle; e7: 30.0 -> 35.6 GiB): hence the busy
    rule. The core phase reads 0.4-1.5 GiB **below** idle and the helper's start up to 4.7 GiB
    below for one sample (fix round 2, `e9`-`e13`): hence the 2 GiB allowance and the consecutive
    rule. The allowance is a measured bound on this Mac (M5 Max, fibonacci); other guests and
    Macs were not measured.
  - Pressure handling: `kern.memorystatus_vm_pressure_level` was read; **warning was reached** in
    the E2E runs (e4: 2, e6: 4, e7: 2, e8: 4 transition lines, during proofs at 2^27 with the hog),
    with no effect (only critical acts). **Critical was reached** in `e12` and `e13` (fix round 2),
    during the Groth16 helper's phase with an 18.75-19 GiB incompressible hog at a tight level; the
    idle one-sample drop is unit-tested only.
  - The monotonic clock's behaviour across a real sleep / wake was not exercised (no sleep was
    triggered); it rests on `Instant` being `CLOCK_UPTIME_RAW` on macOS.
  - Inheriting a predecessor's record across a dispatcher respawn: unit-tested, not exercised by a
    real dispatcher.
  - A forced `SP1_METAL_TIER_SETTINGS` turns the adaptation off (operator's choice): unit/source
    level only.

## Owner steps (owner hardware)

1. **24 GB Mac** (ZS12): with the kit installed and SP1 on, run a mining session with the default
   knobs while another app takes and frees memory; check the log for `SP1 Metal adaptation:` lines
   (2^27 -> paused -> 2^27; 2^28 is never used below a 24 GiB budget) and that no proof is ended.
2. **32 / 48 GB Macs:** the same; 2^28 / 2^27 switching with the defaults, and the switch cost on a
   16-20-core GPU (here 4.3-5.7 s on the 32-core M5 Max).
3. **Defaults:** decide whether 5 min up hold / 10 min dwell / 1 GiB margin / 2 GiB busy allowance
   are right for the beta (`docs/macos-beta.md`).
4. **Critical pressure during SP1's own proof (decision):** `e13` paused SP1 after macOS stayed at
   critical pressure for 8 s of the Groth16 helper's phase (idle 0.9 GiB over the 2^27 line, an
   incompressible 19 GiB hog). Today that counts (three busy counts drop). The alternative is to
   ignore critical pressure during a proof and act only on the first idle sample. On a 24 GB Mac,
   check with `memory_pressure` / the worker log whether proofs at 2^27 reach critical pressure on
   their own; if they do on every proof, the 24 GB tier would cycle paused <-> 2^27 (bounded by the
   backoff), and the ZS3 line for 2^27 needs more reserve.

## Hand-offs

- **ZS11 (respawn of a paused worker holding its CPU prover; ZS3 hand-off):** the pause drops the
  CPU prover, but malloc keeps part of it (ZS3: 7.11 -> 5.63 GiB after a drop), so the worker can
  stay larger than a fresh one while paused, and no Prove reaches it to change that (the claim gate
  holds). A respawn frees it all; the respawned worker inherits the paused record. ZS11 should
  consider recycling a paused SP1 worker whose footprint exceeds a fresh worker's.
- **ZS11 (coexistence):** the SP1 side now gives way (down / pause frees its memory), never rises into
  memory RISC Zero used in the last 30 min, and publishes its level (state file). ZS11 can read
  `sp1_metal_state` beside `make_host_room` (e.g. do not evict a paused SP1 worker for nothing: it
  holds no server; count a prewarming one). The dispatcher now turns a Prove for a paused slot into a
  free `HostMemoryShortage` wait before dispatch; a Prove that still reaches the worker (the instant
  before its record, or a refused own start) gets a transient `Internal` error (ZS3's mapping):
  mapping that to a retry is ZS4/ZS11's.
- **SP1 fork (V-items, server):** `e10` proof 4: the Metal server failed a proof's setup with
  `kIOGPUCommandBufferCallbackErrorTimeout` ("stream 1 command buffer 10547 ... Caused GPU Timeout
  Error") and `slop/crates/alloc/src/init.rs:43 CopyError`, after 67 s idle, with a 16 GiB
  incompressible hog touched twice a second (usable 29 GiB, pressure normal; worker log
  `scratch/sp1/W4/ZS3d/runs/e10.err`). Not reproduced in `e11`-`e13` (19 GiB hog). The worker
  answered it as a proof error; no server was left.
- **ZS3 (sizing):** the helper's phase at the 2^27 line drove macOS to critical pressure with
  ~5.4 GiB free + inactive (`e12`, `e13`); see owner step 4.
- **ZS4:** `zkminer benchmark` runs through the same loop; a benchmark started while paused is
  refused like a Prove. Benchmarks on a busy Mac may therefore see "paused for memory".
- **ZS10:** include a real miner run with a RISC Zero worker beside the SP1 worker, and the default
  knobs.
- `paused_now()` lists `$TMPDIR` per SP1 claim candidate; cheap here, could be cached if a dispatcher
  sees many candidates. State files are left in `$TMPDIR` after the dispatcher exits (one small
  file per dispatcher run; macOS cleans `$TMPDIR`).
- **Merge:** shared files touched additively: `crates/zkminer-prover/src/lib.rs` (2 lines, beside
  ZS12's `sp1_metal_macs`), `dispatcher.rs` (`gpu_env` hunk, `sp1_metal_paused` method,
  `prove_on_slot` hunk, 1 test; fix round 2 moved `sp1_metal_paused` and its doc above
  `backend_fits_for_claim`'s doc block), `crates/zkminer-cli/src/commands/run.rs` (1 hunk before
  `backend_fits_for_claim`, 1 fn **above** `miner_brain`'s `#[allow(clippy::too_many_arguments)]`,
  1 test module at the end), `crates/zkminer-prove-sp1/src/main.rs`
  (mod line beside ZS12's, 3 functions, loop read / tick, Hello / Prove / Benchmark lines, test
  module), `docs/macos-beta.md` (1 subsection, after ZS12's), `packaging/macos/README.md` (1
  bullet). No `Cargo.toml` / `Cargo.lock`, no kit script, no workflow change.
- **Disk:** this worktree's `target/` is APFS clones of `zk-miner-wt-sp1/target/{debug,sp1,x86_64-*}`
  plus this item's builds; delete at merge. `scratch/sp1/W4/ZS3d/runs/zkminer-prove-sp1.e*` are
  56 MB clones each.
