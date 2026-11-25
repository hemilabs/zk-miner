# SP1-ZS11: RISC Zero and SP1 on the one Apple GPU, the dispatcher's coexistence (Wave 4)

PLAN row (sp1-gpu `docs/metal-port/PLAN.md` §6 W4): "extend the existing Metal idle-reclaim /
`make_host_room` logic to the SP1 worker plus server group, so RISC Zero and SP1 never both hold
unified memory". Dependencies ZS2, ZS3, ZS3d: all merged on `sp1-metal-int` @ `84f285d` (with ZS4 and
ZS12). Inputs: the ZS11 hand-offs of ZS2, ZS3 (fix rounds 2-3), ZS3d, ZS4, ZS6, ZS9, ZS12 and the W4
gate (`SP1-W4-GATE.md` bullet 7), listed with what was done in "Hand-offs received".

Branch `sp1int/ZS11` from `sp1-metal-int` @ `84f285d`; worktree
`/Users/user/zkminer/zk-miner-wt-sp1-ZS11`. Logs, tools and E2E records:
`/Users/user/zkminer/scratch/sp1/W4/ZS11/{logs,tools,runs}`. macOS only; Linux and Windows behaviour
unchanged (every new path is `cfg(target_os = "macos")` or returns its input unchanged elsewhere).

## What already held, and what did not

The dispatcher already serialises the two backends on the Mac's one GPU (the per-GPU lock `metal:0`
is shared by `risc0:metal:0` and `sp1:metal:0`), and on macOS `anon_memory_of_pid` is the whole
process group's `phys_footprint` (ZS2), so an idle SP1 worker with its server and Groth16 helper was
already one recyclable holding for a RISC Zero proof's `make_host_room`, and the other way round.
What was missing, found by reading the code and by the E2E below:

1. **SP1 was charged the Linux figure.** An unmeasured SP1 proof reserved 18 GiB
   (`unmeasured_peak_for`), clamped to 15 GiB on a 24 GB Mac (`max_admissible_budget`), below ZS3's
   measured group peaks (19.25-22 GiB): an idle RISC Zero worker beside it was not recycled when the
   two did not fit. The stored benchmark peak added the CUDA-era 16 GiB helper stand-in on top of a
   group figure (ZS4's 34.64 GiB).
2. **The SP1 worker starts servers outside the GPU lock** (ZS9's prewarm after the handshake, a
   warm-up or a CPU command; ZS3d's tier switches and the end of a pause): 8-9 GiB within seconds,
   also while a RISC Zero proof admitted with that memory runs. And a start begun just before a RISC
   Zero dispatch was not yet visible in the free figure.
3. **SP1's measure workers** (2, about 7 GiB each for their life once they built their CPU prover,
   ZS3) are not in `workers`, so no proof could recycle them.
4. **A Prove refused by a paused worker** reached the job as `Internal` and cost an attempt.
5. **A pause that only an idle RISC Zero worker's memory keeps** never ended while no RISC Zero proof
   needed more (the claim gate holds SP1 jobs while paused, so no SP1 dispatch ever recycled it).
6. **(found by the E2E, worker)** A background start refused as paused stayed "pending" in
   `Prewarm`, so the end of the pause never prewarmed (`step_for` needs `!server_up`); the first job
   then paid the start.

## What changed

| File | Change | Linux / Windows |
|---|---|---|
| `crates/zkminer-prover/src/sp1_metal_coexist.rs` (new) | The two marker files, shared with the worker by `#[path]` (std only): **busy** (dispatcher: RISC Zero work holds the Apple GPU; pid = the dispatcher, bytes = its reservation, slot key) and **starting** (worker: a background server start under way; pid = the worker, bytes = what it grows to). One line, written whole (tmp + rename), read failing open (no file, other kind, stale: busy 4 h, starting 180 s; not a small regular file; symlink refused) | compiled, unused at run time |
| `crates/zkminer-prover/src/sp1_metal_state.rs` | `slot_of_key`, `busy_file` (`zkminer-metal-busy-<pid>-metal_0.marker`, never a `*.state`), `record_in` (one slot's fresh record of a live writer) | compiled, unused |
| `crates/zkminer-prover/src/dispatcher.rs` | macOS block: `sp1_metal_floor_bytes` (pure), `MetalBusy` guard, `metal_busy_marker`, `sp1_metal_growth`, `sp1_metal_host_floor`, `idle_measure_holdings`, `with_macos_idle_holdings`, `sp1_metal_refused_while_paused`, `reclaim_for_paused_sp1` + `plan_paused_sp1_reclaim` (pure), the two constants. Shared code, additive: `expected_host_peak` (Mac SP1 floor), `host_peak_for_slot` (Mac: no stand-in), `available_beside_sp1_starts` in `reserve_host_memory` / `make_host_room` / `backend_fits_for_claim`, `idle_host_holdings_except` (Mac extension), `measure_entry` in `evict_idle_siblings`, busy marker in `prove_on_slot` / `benchmark_slot` / `benchmark_slot_streaming` / `calibrate_slot_po2`, the paused mapping in `prove_on_slot`'s `Error` arm and the reclaim in its pre-dispatch pause branch, `BUSY_FILE_ENV` in `gpu_env`'s macOS SP1 block, `make_room_for_paused_sp1` (public; `None` off macOS), two test hooks, unit tests | `available_beside_sp1_starts` returns its input, `measure_entry` finds nothing (no measure key is ever planned off macOS), `make_room_for_paused_sp1` is `None`: no behaviour change (Linux/Windows type-checks below) |
| `crates/zkminer-cli/src/commands/run.rs` | one call, `pool.make_room_for_paused_sp1()`, where an SP1 claim is skipped because the worker is paused (ZS3d's gate) | a no-op |
| `crates/zkminer-prove-sp1/src/metal_coexist.rs` (new, macOS) | the worker side: `gpu_busy` (the dispatcher's busy marker, written by this worker's parent), `defer` / `take_deferred`, `Starting` (the starting marker's guard) | not compiled |
| `crates/zkminer-prove-sp1/src/main.rs` (macOS parts) | `start_prewarm`: no start while paused (`metal_tier::paused_now`, finding 6), deferred while the GPU is busy; the starting marker moves into the prewarm thread and is dropped when the start ends. `prewarm_if_deferred` in the idle tick after `adapt_between_jobs`. Two `mod` lines, source tests | unchanged (all `cfg(macos)`) |
| `crates/zkminer-prove-sp1/src/metal_tier.rs` | `paused_now()` | not compiled |
| `crates/zkminer-prover/src/bin/mock_worker.rs` | `MOCK_FAIL_ON=prove` (an `Internal` error after `MOCK_PROVE_DELAY_SECS`), `MOCK_HOLD_MIB` (memory held for life) | test binary |
| `crates/zkminer-prover/tests/sp1_metal_coexistence.rs` (new, macOS, `testing`) | mock-worker tests of the busy marker, the paused mapping, the measure-worker recycle | — |
| `crates/zkminer-prover/tests/sp1_metal_coexistence_live.rs` (new, macOS, `#[ignore]`) | the real-worker E2E below | — |
| `scripts/ci/macos-smoke.sh` | `--sp1` with a proof refuses (new **exit 10**) while a process of this user named `zkminer*` or `sp1-gpu-server*` runs, before anything is launched (ZS6 hand-off: "nothing enforces it") | macOS script |
| `scripts/ci/test-macos-kit-sp1.sh` | case **6e** (a compiled stand-in named `zkminer`: a copy of `/bin/sleep` is killed by macOS) | macOS script |
| `docs/macos-beta.md`, `packaging/macos/README.md` | "RISC Zero and SP1 on the one GPU (ZS11)"; the kit README's SP1 block: stop `zkminer run` before the smoke test, the GPU is shared | — |

No `Cargo.toml` / `Cargo.lock` change, no new crate, no clippy (or other lint) allow, no protocol
change (the paused mapping reads a marker file, not a new error kind), no `.github/workflows`
change (the temporary CI skip lines are as they were). Fix rounds 1 and 2 are listed in "Fix
round 1" and "Fix round 2" below; the rules here describe the code after fix round 1, with fix
round 2's changes in its section.

### The rules

- **SP1's charge on a Mac** (`expected_host_peak("sp1")` when the pool has an `sp1:metal:*` slot):
  at least ZS3's table figure of the whole group (server + helper + worker,
  `HostMemory::group_peak`) for the setting the worker runs (its ZS3d record), else the operator's
  forced one, else `2^27` (the budget is the server's own rule, `working_set_budget`, on the slot's
  GPU figure): 22.0 GiB (`2^28`), 20.5 GiB (`2^27`, 28 GiB budget), 19.25 GiB (`2^27`, 16 GiB). A
  paused worker is charged `2^27` (it resumes there), and so is a slot with no live record (worker
  down, recycled, or before its first server start; fix round 1: `2^28` before, which refused SP1
  claims between about 23.5 and 25 GiB available, where `2^27` fits, with no worker up to write the
  record that would lower the charge). A worker that then starts `2^28` does so by its own
  start-time reading (ZS3) and records it. Capped at RAM less the 3 GiB reserve (a forced setting on a Mac that can never fit is ZS3's
  handshake decline, not a permanent dispatcher refusal). A stored figure below what the benchmark
  path can produce (it floors at the default) is a test's pin and is kept. The stored peak on a Mac
  is `max(live group high-water mark, that figure)`, no 16 GiB stand-in.
- **Busy marker.** Written for a RISC Zero Metal slot's proof, benchmark and calibration right after
  the GPU guard (fix round 1 for the proof: it was written after the host reservation and
  `ensure_alive` before, so a background SP1 start in between, e.g. while the RISC Zero worker was
  respawned, was neither deferred nor counted), and for an early RISC Zero respawn after a proof
  (which now holds the GPU guard too, see below), in a pool that has an SP1 Metal slot; removed by
  the guard's drop on every path. The SP1 worker believes it only when its pid is the worker's parent and it is
  fresh. While it is there the worker starts no server in the background ("SP1 server prewarm (...)
  deferred: risc0:metal:0 holds the Apple GPU (6.0 GiB reserved)") and starts the deferred one from
  the idle tick (1 s) once it is gone.
- **Starting marker.** From the start of a background server start to its end the worker keeps
  `<state file>.starting` with the footprint of the largest setting the start may use
  (`metal_tier::largest_start_setting`: the forced one, else `2^27` when the level caps it there or
  the budget does not reach `2^28`, else `2^28`): 8.5 GiB for `2^27` (`PREWARM_IDLE_BYTES`, ZS9),
  9.5 GiB for `2^28` (the 9.34 GiB of this item's record runs rounded up; fix round 1: 8.5 GiB for
  both before). The worker writes it **before** it reads the busy marker and drops it when the GPU
  is busy; the dispatcher writes the busy marker before it reads the starting markers (in
  `reserve_host_memory`), so of a start and a RISC Zero dispatch at least one sees the other. For a proof of another backend the dispatcher takes what is still to come (8.5 GiB
  less the group's footprint now) off the free figure (`reserve_host_memory`, `make_host_room`, the
  claim gate) and adds it to that slot's recyclable holding (recycling the worker ends the start).
- **Measure workers.** On a Mac every idle SP1 measure worker (`sp1:measure:<i>`, its group's
  footprint) is a recyclable holding for a proof of either backend (not only of RISC Zero: a measure
  worker is never a proof's warm sibling). `make_host_room`'s plan already skips holdings under 1 GiB,
  so a measure worker without its CPU prover is never recycled. The next measurement starts it again
  (`measure_slot` revives a down entry).
- **A refusal while paused** (`prove_on_slot`, `Error` of kind `Internal` from an SP1 Metal slot)
  becomes `HostMemoryShortage { attempted: false }` (a free wait, as ZS3d's pre-dispatch check
  gives) only when the worker's **refused marker** (`<state file>.refused`, kind `refused`) names
  this request id and was written by the slot's worker (the pid the request went to); the
  dispatcher consumes it. The worker writes it just before it sends a refusal of a `Prove` whose
  server start was refused while paused or paused the adaptation (`metal_tier::refused_as_paused`;
  never a decline). Fix round 1: decided by the state file's level before, which a pause written by
  the worker's idle tick after a real failure's error was sent also matched (an attempt not spent
  for a proof that ran). Never decided from the error's text.
- **A pause kept by idle RISC Zero memory** (`make_room_for_paused_sp1`, called by the claim gate
  where it skips an SP1 job for the pause, and by a claimed SP1 job's dispatch that finds the pause):
  when the record has said paused for `SP1_PAUSED_RECLAIM_AFTER` = 60 s (the resume hold), nothing
  proves on the GPU (its lock is free, or held by this SP1 dispatch), and recycling the idle RISC
  Zero Metal workers and SP1 measure workers (each >= 1 GiB, largest first) lifts the dispatcher's
  free figure to `2^27`'s floor + 3 GiB reserve + 1 GiB margin, recycle those, at most once per
  `SP1_PAUSED_RECLAIM_EVERY` = 600 s (the dwell). Not when they would not be enough (they would go
  for nothing). RISC Zero keeps the first claim: its proofs recycle an idle SP1 group whenever they
  need the memory, and SP1's adaptation gives way (ZS3d).

## Fix round 1

Review r1's findings and what was done (all macOS-only code; Linux and Windows unchanged, checked by
the cross type-checks below):

| # | Finding (severity) | Done |
|---|---|---|
| 1 | The RISC Zero proof's busy marker was written after the host reservation and `ensure_alive` (major, two reviewers): an SP1 background start in between (deferred retry, end of a pause, tier switch, a respawned worker's handshake prewarm) was neither deferred nor counted; the worker checked busy before writing its starting marker | `prove_on_slot` writes the marker right after the GPU guard (as `benchmark_slot` / `calibrate_slot_po2`), before `host_side_refusal`, the reservation and `ensure_alive`. The worker writes its starting marker first, then reads the busy marker and drops its own and defers when busy. Each side writes before it reads the other's, so at least one sees the other. Test `the_busy_marker_is_there_while_the_admitted_risc0_worker_respawns` (review r1's race test with a 2 s slow-starting RISC Zero mock): 0.00 s reserved without a marker, marker first seen 25-28 ms after `prove()` (it was 2.02 s / 2.05 s before); source-order test in `macos_zs11_tests`. Real workers: `r1-e9` phase A, the respawned SP1 worker's handshake prewarm came while the RISC Zero worker was being respawned for its proof and was deferred |
| 2 | SP1 charged `2^28` (22 GiB) with no live record (major): claims refused between about 23.5 and 25 GiB available although `2^27` fits | no live record is charged `2^27` (`sp1_metal_floor_bytes`; unit test updated). `r1-e9` phase C: charged 20.50 GiB with the worker down (22.00 GiB in `e4`-`e8`) |
| 3 | Starting marker 8.5 GiB for `2^28` too (minor, two reviewers) | `metal_coexist::starting_bytes(metal_tier::largest_start_setting())`: 9.5 GiB when the start may take `2^28` (9.34 GiB measured), 8.5 GiB for `2^27`; unit test |
| 4 | A failed SP1 proof became a free wait whenever the record said paused when read (minor): a pause written after a real failure's error also matched | a **refused** marker (`<state>.refused`, kind `refused`, the request id), written by the worker just before it sends a refusal while paused (or a refusal that paused it; never a decline: `metal_tier::refused_as_paused`), and consumed by the dispatcher only for that request id and the worker pid the request went to. Mock tests: no marker -> error (also with a paused record written mid-proof), marker -> free wait and consumed, marker of another pid or another request -> error. Source test that the marker is written before the refusal is sent |
| 5 | Rule 6 (paused SP1 recycles idle RISC Zero / measure workers) never ran with live workers (minor, two reviewers) | mock test `a_lasting_pause_recycles_the_idle_risc0_worker_once` (review r1's): live SP1 and RISC Zero mock children, a paused record 120 s old, the RISC Zero mock holding what this Mac has free beyond the need + 3 GiB (11.1-11.2 GiB): the first call recycles it ("recycled the idle risc0:metal:0 (10.9 GiB, 20.2 GiB available, 23.2 GiB needed for 2^27 with the margin)"), the second is rate-limited. Real workers: still not exercised (`r1-e9` phase D: SP1 did not pause under the hog); owner step 1 now asks for that log line |
| 6 | `make_room_for_paused_sp1` ran inline in the async claim loop; its message was not in the TUI log (minor) | `run.rs`: run on `spawn_blocking`, one at a time (an `AtomicBool`), and its line goes to the TUI log at INFO (the pause note's neighbour). CLI tests pass; not exercised with a real claim loop |
| 7 | SP1 paused for about a minute after each large RISC Zero proof (minor) | the ZS3d sampler does not judge a sample while a fresh busy marker of its dispatcher exists, unless the pressure is critical (heartbeat kept); source test. `r1-e9` phase A: no pause during the 20.2 s RISC Zero proof, the deferred prewarm started 0.3 s after it at `2^28` and the group was 9.35 GiB 5 s after the proof (`e5`/`e8`: paused, resumed at `2^27` 56-57 s later) |
| 8 | The early RISC Zero respawn after a proof (count recycle, W7-M10 retier) brought up a worker without the GPU guard or a marker (minor, not analysed) | `respawn_early_in_background`: on a Mac with an SP1 Metal slot it takes the GPU guard (bounded `try_lock` after the slot, polled for at most 500 ms: the ended proof lets the guard go just after the slot) and the busy marker for the respawn; when another proof holds the GPU it is left to the next RISC Zero dispatch (whose `ensure_alive` respawns under the guard). Not covered: the respawned worker's M9 first-job prewarm that runs after the respawn returns (hand-off below). No test of this path (it needs `metal_respawn_early` and a pool registered as the engine's; reviewed by reading) |
| 9 | Marker files never swept (minor) | `sp1_metal_state::sweep_dead_now`, at `discover_and_spawn` on a Mac: removes busy markers, SP1 state files, starting / refused markers and their temporaries of dispatcher pids that no longer exist (`kill(pid, 0)`), small regular files only; unit test. `r1-e9`: "removed 9 SP1 Metal state or marker file(s) left by dispatchers that no longer run" |
| 10 | Marker temp file written with `fs::write` on a predictable name (minor) | `O_CREAT|O_EXCL`, mode 0600, a leftover of our own removed first (a symlink is removed, never followed); unit test with a planted symlink |
| 11 | `tests/sp1_metal_coexistence.rs` failed under the default parallel runner (minor, two reviewers) | a process-wide serial guard in each test, state files removed at start; passes twice with plain `cargo test` (5/5) |
| 12 | Record claims overstated; e4 listed as a phase-A pass; ranges differed; user docs said "never both hold" (minor) | phase table and Numbers now give the record runs' ranges only (`e4`, `e5`, `e8`), `e4`'s phase A after the proof marked as before the finding-6 fix; `e6`/`e7` separately; `docs/macos-beta.md` says what the code does: the idle one is ended when the two do not fit, both stay warm when they do |
| 13 | A refused start at the moment of pausing logs at ERROR (minor) | still handed to ZS3d (its log rule); unchanged |

## Fix round 2

Review r2's findings and what was done (macOS-only code; Linux and Windows unchanged, checked by the
cross type-checks below). The branch was up to date with `sp1-metal-int` (`84f285d`), no merge.

| # | Finding (severity) | Done |
|---|---|---|
| 1 | Fix 7 (the sampler skips samples while the busy marker is fresh) removed SP1's only reaction to memory a RISC Zero proof takes beyond its charge: charged 6.00 GiB, the RISC Zero group reached 12.14 / 12.69 GiB beside a prewarmed 9.23 GiB SP1 group, dispatcher-available fell to 3.08 GiB with a hog, nothing reacted (major) | Both of the reviewer's suggestions. **Worker:** a sample during RISC Zero work is skipped only while this user's RISC Zero worker groups (`metal_tier::risc0_held_bytes`, the reading's own figure) hold no more than the busy marker's bytes (the dispatcher's reservation, `metal_coexist::gpu_busy_reserved`); past it the sample is judged as before fix round 1, so SP1 pauses and its idle server is retired (`step_for`: Paused -> Retire). Pure rule `skip_sample_for_risc0`, unit test with the review's figures. **Dispatcher:** on a Mac with an SP1 Metal slot RISC Zero is charged at least the largest group high-water mark (`phys_footprint` lifetime peak of the worker's group) a RISC Zero Metal proof of this pool reached, kept across that worker's recycles (`risc0_metal_high_water`, folded in by a guard dropped at the end of `prove_on_slot`; capped at RAM less the reserve; a test's pinned figure below the default kept, as for SP1); unit test, and the mock test checks the proof records it. The busy marker's bytes are that charge, so from the second large RISC Zero proof on they are what it uses (finding 10). Real workers, `r2-e10` phase A (under the machine lock): charged 6.0 GiB, "SP1 Metal adaptation sample judged during RISC Zero work: its groups hold 11.5 GiB, past the 6.0 GiB the dispatcher reserved" (3 samples), then `2^28 -> paused` 10 s into the 20.2 s proof; the proof's peak 12491 MiB; `paused -> 2^27` 63 s after the proof, prewarm then (8.16 GiB). A second large RISC Zero proof charged the high-water mark was not run (unit level only) |
| 2 | Every real-worker E2E (`e1`-`e8`, `r1-e9`) took the gpu-run lock in the scratch `HOME` (`HOME` was overridden for gpu-run itself), so those heavy runs were not exclusive; another session's heavy RISC Zero benchmark started inside `r1-e9`'s window (major) | Confirmed: `scratch/sp1/W4/ZS11/home/zkminer/.gpulock/holders` holds `ZS11-e1` ... `ZS11-e8` and `r1-e9`; none is in `~/zkminer/.gpulock/holders`. **Those runs were not exclusive** and their figures may be disturbed (most of all `r1-e9`'s A2/D, beside `BASE-r4_G15` from 03:06:17); the review's rerun under the machine lock reproduced B, C and A closely. The recipe below now sets `HOME` inside the command (`gpu-run --huge ... -- env HOME=<scratch home> ...`), and `r2-e10` ran that way (its entry, tag `ZS11-r2-e10`, 03:51:27-03:55:31, is in `~/zkminer/.gpulock/holders`) |
| 3 | The growth net's respawn (`early_growth_check`) brought the new RISC Zero worker up without the GPU guard or the busy marker (minor) | `respawn_metal_beside_sp1`: the guard (bounded `try_lock` after the slot, 500 ms) and the marker, shared by the early respawn and the growth net's respawn; left to the next RISC Zero dispatch when another proof holds the GPU |
| 4 | A starting marker of an SP1 worker whose pid is not published yet (spawned outside the GPU guard, e.g. `retry_due_declines`) was ignored (minor) | `sp1_metal_growth` counts it when its writer is a live child of this dispatcher (the file is this dispatcher's and this slot's), all of its bytes still to come; a published pid must still be the writer. Unit test extended (unpublished pid counted; another published pid, or a dead writer, not) |
| 5, 6 | `refused_as_paused` also accepted `paused_now()`, so a non-memory start failure while the sampler paused became a free wait (minor, two reviewers) | decided by the message alone. `apply_level` now gives a transient refusal that pauses the adaptation the pause's words too (as one refused while already paused), so the cases fix round 1 meant are still marked; a `build_prover` failure after the choice, or a server crash at Setup, is the worker's error. Unit tests (`a_refusal_as_paused_is_never_a_decline`, `the_level_caps_and_pauses_server_starts`). Side effect: such a refusal now logs at INFO (the pause's own WARN line says it paused), which settles the ZS3d log-level hand-off |
| 7 | `sweep_dead_now`'s doc said "a dispatcher with an SP1 Metal slot"; it runs on every macOS dispatcher (minor) | doc corrected (every macOS dispatcher, SP1 on or off) |
| 8 | The early respawn path had no test (minor) | `tests/sp1_metal_coexistence.rs::the_early_risc0_respawn_holds_the_apple_gpu` (two test hooks): with the GPU's guard held elsewhere the respawn gives up after 0.5 s and the worker stays; with it free the busy marker is first seen 29-30 ms in, the guard is held throughout the 2 s respawn of a slow-starting mock, the pid changes, the marker is gone after. The growth net's branch goes through the same function; its trigger (idle footprint growth) is not reproduced by the mock |
| 9, 12 | `RECLAIMING` in `run.rs` stays set if `make_room_for_paused_sp1` panics (minor, two reviewers) | a drop guard clears it on every exit |
| 10 | The kit check, Windows cross-check, full `mac-test-sp1` and a real-worker E2E were not re-run in fix round 1 (minor) | all re-run below (`kit-sp1` 45/45 with this round's release worker, Windows rc 0, full `mac-test-sp1`, `r2-e10`); phase D (the paused-SP1 recycle with real workers) is still not exercised: SP1 did not pause under D's hog again |
| 11 | `docs/macos-beta.md` gave 35.5-36.5 s for the record runs (minor) | 35.5-36.2 s |
| 13 | The busy marker shows the charge, not what the proof uses (minor) | from the second large RISC Zero proof on the charge is the high-water mark (finding 1); the first one's is still the 6 GiB default, and the worker now compares the RISC Zero groups with it |
| 14 | Each run leaves its worker's ZS3d state file (0644) in `TMPDIR` until the next start's sweep (minor) | the miner's pool (`engine::worker_pool`, not a test's pool: tests share the pid and the names) removes its own state and marker files in `close()` after its workers ended (`sp1_metal_state::remove_own_now`); the worker writes the state file 0600 (`write_private`: exclusive create, a planted symlink removed, never followed; unit test), and the sweep also removes the worker's temporary (`<slot>.tmp-<pid>`). The removal at `close()` is reviewed by reading only (the live test's pool is not the engine's, so `r2-e10` left its 0600 state file, removed by hand) |

## Tests and gates (M5 Max 36 GB, macOS 27.2, memguard running)

Disk before the builds: 69 GiB free (`df -g /System/Volumes/Data`); 64 GiB at the last gate. Target
dir: this worktree's `target/` (APFS clones of `zk-miner-wt-sp1/target/{debug,sp1,sp1-server,
sp1-native-bins,riscv-guest,x86_64-*}`, then the item's builds).

| Gate | Command (logs in `scratch/sp1/W4/ZS11/logs`) | Result |
|---|---|---|
| prover lib, macOS | `gpu-run --light cargo test --offline --locked -p zkminer-prover --features testing --lib` (`unit-prover-lib.log`) | **381 pass**, 0 fail, 1 ignored (10 new: 6 in `dispatcher::sp1_metal_coexist_tests`, 3 in `sp1_metal_coexist`, 1 in `sp1_metal_state`; the floor test's bound was widened for `gpu-run --light`'s 2 GiB budget, which lowers the figure to 19.25 GiB) |
| prover integration tests | `... --tests --no-fail-fast -- --skip test_` (`unit-prover-all.log`) | every binary passes (`sp1_metal_coexistence` 3/3, `worker_lifecycle` 45, `orphan_reaping` 4, `benchmark_sp1_metal` 1, `sp1_metal_discovery` 3, `witness_dispatch` 3, `w12_rebase_resolutions` 6, ...); the lib's one failure in that run was the floor-test bound above, fixed |
| `comprehensive_zkvm_test` | (`unit-comprehensive.log`) | 58 fail with "ELF not found": this worktree has no built SP1/RISC Zero test guests (environment, not this item; ZS3d ran it in skip mode) |
| CLI | `cargo test -p zkminer-cli --bin zkminer` (`unit-cli-bin.log`) | **213 pass** |
| SP1 worker, full | `gpu-run make -f Makefile.mac mac-test-sp1` (local mode, `--test-threads=1`; `unit-sp1-full.log`) | **194 pass, 1 fail, 3 ignored**: the fail is `metal_tier::tests::a_risc0_worker_group_is_counted`, the known base defect in the release build (ZS4's hand-off to ZS3, "still failing after the ZS12 merge"); the 8 new tests pass (3 `metal_coexist`, 2 `macos_zs11_tests`, the 3 of `sp1_metal_coexist` compiled in) |
| SP1 worker, targeted | `mac-test-sp1 SP1_TEST_ARGS="metal_coexist macos_zs metal_tier server_lifecycle"` (`unit-sp1-targeted.log`) | pass but the same base defect |
| clippy, prover | `cargo clippy -p zkminer-prover --features testing --tests` (`clippy-prover.log`) | no finding on this item's lines (9 sites, all base lines by `git blame`) |
| clippy, worker | `RUSTC_WORKSPACE_WRAPPER=clippy-driver make -f Makefile.mac mac-check-sp1` (`clippy-sp1.log`; `mac-check-sp1`'s env, since a plain `cargo clippy` there asks for a lock update) | 4 sites, none on this item's lines |
| fmt | `rustfmt` on the four new files; changed hunks only in the shared files (`tools/fmt_hunks.py`, ZS3d's: the base files are not rustfmt-clean); checked afterwards that no base line was lost | clean |
| Linux type-check | `tools/xcheck.sh x86_64-unknown-linux-gnu -p zkminer-prover -p zkminer-prove-sp1 -p zkminer-cli --all-targets` (`xcheck-linux.log`) | rc 0, no warning from this item |
| Windows type-check | `tools/xcheck.sh x86_64-pc-windows-msvc -p zkminer-prover -p zkminer-prove-sp1 --lib --bins` (`xcheck-win.log`) | rc 0 |
| kit SP1 test | `gpu-run --light bash scripts/ci/test-macos-kit-sp1.sh <w10/rc2 kit> <bf7fa259a server> <this item's release worker>` (`kit-sp1.log`, `kit-sp1-final.log` after the README edit) | **45/45** (44 + the new 6e) |
| smoke refusal by hand | `macos-smoke.sh --sp1` beside a stand-in `zkminer` (`scratch/sp1/W4/ZS11/smoke`) | exit 10, "zkminer processes of this user are running (85289 zkminer)"; with `--no-proof` the launch checks run as before |
| real-worker E2E | below | pass (B, C, A); D not exercised |
| **fix round 1:** prover lib | `gpu-run --light cargo test --offline --locked -p zkminer-prover --features testing --lib` (`logs/r1/unit-prover-lib.log`) | **383 pass**, 0 fail, 1 ignored (+2: the planted-symlink and sweep tests) |
| fix round 1: coexistence, parallel | `gpu-run --light cargo test ... --test sp1_metal_coexistence -- --nocapture` (no `--test-threads`), twice (`logs/r1/coex-parallel-{1,2}.log`) | **5/5** both times |
| fix round 1: prover integration | `... --tests --no-fail-fast -- --skip test_` (`logs/r1/unit-prover-all.log`) | every binary passes (`worker_lifecycle` 45, `orphan_reaping` 4, `sp1_metal_discovery` 3, `w12_rebase_resolutions` 6, `witness_dispatch` 3, ...) |
| fix round 1: CLI | `cargo test -p zkminer-cli --bin zkminer` (`logs/r1/unit-cli-bin.log`) | **213 pass** |
| fix round 1: SP1 worker, targeted | `gpu-run --light make -f Makefile.mac mac-test-sp1 SP1_TEST_ARGS="metal_coexist macos_zs metal_tier server_lifecycle"` (`logs/r1/unit-sp1-targeted.log`) | 72 pass, 1 fail (the known base defect `a_risc0_worker_group_is_counted`), 1 ignored; the 6 new tests pass |
| fix round 1: clippy | prover + CLI `--tests` (`logs/r1/clippy-prover.log`): one finding on a new line (`question_mark` in `sp1_metal_state.rs`), fixed; every other site is a base line by `git blame`. Worker: `RUSTC_WORKSPACE_WRAPPER=clippy-driver make -f Makefile.mac mac-check-sp1` (`logs/r1/clippy-sp1.log`): the same 4 base sites | clean on this item's lines |
| fix round 1: fmt | `rustfmt` on the new files, `tools/fmt_hunks.py` on the shared ones | clean |
| fix round 1: Linux / Windows | `tools/xcheck.sh x86_64-unknown-linux-gnu -p zkminer-prover -p zkminer-prove-sp1 -p zkminer-cli --all-targets`, `x86_64-pc-windows-msvc -p zkminer-prover -p zkminer-prove-sp1 --lib --bins` (`logs/r1/xcheck-{linux,win}.log`) | rc 0 both; no warning on an uncommitted or ZS11 line |
| fix round 1: real-worker E2E | `runs/r1-e9` (new release SP1 worker of this tree, sha256 in `runs/r1-e9/binaries.sha256`; RISC Zero worker and server as `e8`) | pass (B, C, A); D not exercised |
| **fix round 2:** prover lib | `gpu-run --light cargo test --offline --locked -p zkminer-prover --features testing --lib` (`logs/r2/unit-prover-lib.log`) | **384 pass**, 0 fail, 1 ignored (+1: `risc0_beside_sp1_is_charged_its_high_water_mark`; the growth test extended) |
| fix round 2: coexistence, parallel | `--test sp1_metal_coexistence -- --nocapture`, twice (`logs/r2/coex-parallel-{1,2}.log`) | **6/6** both times (+1: `the_early_risc0_respawn_holds_the_apple_gpu`) |
| fix round 2: prover integration | `... --tests --no-fail-fast -- --skip test_` (`logs/r2/unit-prover-all.log`) | every binary passes (`worker_lifecycle` 45, `orphan_reaping` 4, `sp1_metal_discovery` 3, `w12_rebase_resolutions` 6, `witness_dispatch` 3, `benchmark_sp1_metal` 1, ...) |
| fix round 2: CLI | `cargo test -p zkminer-cli --bin zkminer` (`logs/r2/unit-cli-bin.log`) | **213 pass** |
| fix round 2: SP1 worker, targeted | `gpu-run --light make -f Makefile.mac mac-test-sp1 SP1_TEST_ARGS="metal_coexist macos_zs metal_tier server_lifecycle"` (`logs/r2/unit-sp1-targeted.log`) | 74 pass, 1 fail (the known base defect `a_risc0_worker_group_is_counted`), 1 ignored; the 2 new tests pass (`a_risc0_proof_past_its_reservation_is_judged`, `the_state_file_is_written_private`) |
| fix round 2: SP1 worker, full | `gpu-run make -f Makefile.mac mac-test-sp1` (`logs/r2/unit-sp1-full.log`) | **201 pass, 1 fail** (the same base defect), 3 ignored; `test-sp1-groth16` 17/17 |
| fix round 2: clippy | prover + CLI `--tests` (`logs/r2/clippy-prover.log`), worker by `RUSTC_WORKSPACE_WRAPPER=clippy-driver make -f Makefile.mac mac-check-sp1` (`logs/r2/clippy-sp1.log`) | no finding on an item line (`tools/warn_on_item.py`: every reported location checked against `git diff 84f285d`); the first worker run found a `#[cfg(test)]`-only `risc0_held_bytes` and a then-unused `gpu_busy_in`, both fixed. The worker's test targets are not clippy-checked (`zs11-clippy-sp1` with `--locked` asks for a lock update, as in fix round 1) |
| fix round 2: fmt | `rustfmt` on the item's new files, `tools/fmt_hunks.py` on the shared ones | clean |
| fix round 2: Linux / Windows | `tools/xcheck.sh x86_64-unknown-linux-gnu -p zkminer-prover -p zkminer-prove-sp1 -p zkminer-cli --all-targets`, `x86_64-pc-windows-msvc -p zkminer-prover -p zkminer-prove-sp1 --lib --bins` (`logs/r2/xcheck-{linux,win}.log`) | rc 0 both; no warning on an item line |
| fix round 2: kit SP1 test | `gpu-run --light bash scripts/ci/test-macos-kit-sp1.sh <w10/rc2 kit> <bf7fa259a server> <this round's release worker>` (`logs/r2/kit-sp1.log`) | **45/45** |
| fix round 2: real-worker E2E | `runs/r2-e10`, under the machine-wide lock (recipe below; sha256 in `runs/r2-e10/binaries.sha256`) | pass (B, C, A); D not exercised |

### The real-worker E2E (`tests/sp1_metal_coexistence_live.rs`)

Release builds from this tree: the RISC Zero Metal worker (`make -f Makefile.mac mac-build-worker`),
the SP1 worker (`mac-build-sp1-worker`, local mode, SDK from `deps/sp1-metal` @ `1d1baac0b`), the
Metal server of the W4 gate (`bf7fa259a`, Z0's merge); copies in `scratch/sp1/W4/ZS11/provers`
(sha256 in `runs/e8/binaries.sha256`). `discover_and_spawn` with that dir, `HOME` a scratch home
(`.sp1/circuits` and `.risc0` linked to the real ones, the server installed into the scratch
`.sp1/bin`), `ZKMINER_SP1_METAL=1`, fibonacci guests, the ZS12 hog (`tools/hog.py`, incompressible
memory), `GPU_RUN_SP1_CEILING=0 gpu-run --huge --no-budget`, default ZS3d knobs. Runs `e1`-`e8` in
`runs/`; `e1`-`e3` were the test's own bugs and finding 6 (below), `e4`, `e5`, `e8` are the record
(`e6`, `e7` the same plus the first tries of D; RISC Zero 3.1 s in B and SP1 32.6-36.5 s in C there). Fix round 1 adds `r1-e9`.

**How to run it (fix round 2, review r2 finding 2).** `HOME` must be set *inside* the command
gpu-run runs, never for gpu-run itself: gpu-run keeps its lock in `~/zkminer/.gpulock`, so a
scratch `HOME` gave it a private lock and the run was not exclusive. `e1`-`e8` and `r1-e9` were run
that way and **were not exclusive** (their lock entries are in `scratch/sp1/W4/ZS11/home/zkminer/
.gpulock/holders`, none in `~/zkminer/.gpulock/holders`; another session's heavy RISC Zero
benchmark started inside `r1-e9`); review r2 reproduced B, C and A under the machine lock. From
`crates/zkminer-prover`, after `cargo test --release -p zkminer-prover --test
sp1_metal_coexistence_live --no-run`:

    GPU_RUN_SP1_CEILING=0 ~/zkminer/bin/gpu-run --huge --no-budget --tag ZS11-<run> -- \
      env HOME=<scratch home> RUST_LOG=info,zkminer_prove_sp1::metal_tier=debug \
      ZKMINER_TEST_PROVERS_DIR=<provers> ZKMINER_TEST_HOG=<tools/hog.py> ZKMINER_SP1_METAL=1 \
      ZKMINER_SP1_GUESTS_DIR=~/zkminer/fixtures/sp1/elf ZKMINER_TEST_OUT=<run dir> \
      <target/release/deps/sp1_metal_coexistence_live-*> --ignored --test-threads=1 --nocapture

`r2-e10` (fix round 2, `provers-r2`: the RISC Zero worker and server of `e8`, this round's release
SP1 worker) ran so; its lock entry is in `~/zkminer/.gpulock/holders`.

| Phase | What | `e4` / `e5` / `e8` |
|---|---|---|
| start | SP1 prewarms after the handshake (at `2^28`) | group 9.34 GiB after 3.9 s |
| **B** | a hog leaves 4.8-6.2 GiB free; a RISC Zero proof (6 GiB charged, its idle worker credited) does not fit beside the prewarmed SP1 group without recycling | claim gate **admits**; `risc0:metal:0: recycling sp1:metal:0's idle worker`; RISC Zero proved in **3.3-3.7 s**; SP1 pid -> 0, group 9.34 -> 0.00 GiB (`r1-e9`: 2.5 s) |
| **C** | a hog of 5.0 GiB; an SP1 Groth16 proof, charged **22.00 GiB** (the new floor; 18 GiB before), does not fit beside the idle RISC Zero worker (2.27 GiB) | `sp1:metal:0: recycling risc0:metal:0's idle worker`; SP1 proof **proved** (356-byte seal) in **35.5-36.2 s**; RISC Zero pid -> 0 (`r1-e9`: charged **20.50 GiB**, `2^27` with the worker down, fix round 1; proved in 36.0 s) |
| **A** | a 20 s RISC Zero proof (fib 1.5M); during it the SP1 warm-up retires the server and asks for a new one at once; the respawned SP1 worker's handshake prewarm too | both starts **deferred** ("holds the Apple GPU (6.0 GiB reserved)"); SP1 group max **0.01 GiB** during the proof; no start during it; busy marker gone after it |
| A, after | `e5`, `e8`: SP1's adaptation paused during the proof (2^28 no longer fitted beside RISC Zero's 11-12 GiB); the deferred start, 0.1 s after the proof ("not started: paused for memory; it starts when the pause ends"). `e4` predates the finding-6 fix: SP1 was never prewarmed again in the 151 s after the proof (not a pass of this line) | `e5`, `e8`: pause ended (`paused -> 2^27`, 1 min hold) **56-57 s** after the proof; prewarm at 2^27 then, server up in 4.2 s. **`r1-e9`** (fix round 1, the sampler does not judge samples during RISC Zero work): no pause; the deferred prewarm started 0.3 s after the proof at `2^28`; group 9.35 GiB 5 s after it |
| **`r2-e10`** (fix round 2, exclusive) | start, B, C, A as above | start 9.34 GiB after 3.9 s; B: admitted, SP1 group 9.34 GiB recycled, RISC Zero proved in 2.6 s (peak 4993 MiB); C: charged 20.50 GiB (worker down), RISC Zero recycled, SP1 proved in 33.0 s; A: both starts deferred ("6.0 GiB reserved"), SP1 group max 0.01 GiB, no start during the 20.2 s proof; samples judged once RISC Zero passed its 6.0 GiB (11.5-12.2 GiB), `2^28 -> paused` during the proof, `paused -> 2^27` 63 s after it, prewarm (8.16 GiB) |
| **D** | a hog meant to pause SP1 while leaving it short by less than the idle RISC Zero worker holds (then `make_room_for_paused_sp1` every 5 s) | **not exercised**: at those hog sizes SP1 did not pause (`e6`-`e8`, `r1-e9`); the rule is covered by `plan_paused_sp1_reclaim`'s unit test, the no-pause test and (fix round 1) the live-mock test `a_lasting_pause_recycles_the_idle_risc0_worker_once` |

No proof failed or was interrupted, no server was left after a run (`pgrep` empty), memguard took no
action.

Finding 6 in numbers (`e1`, before `paused_now`): after the RISC Zero proof the deferred start ran
while paused, was refused, and stayed pending; SP1 was still paused with 0.03 GiB 120 s later and
`paused -> 2^27` was never followed by a prewarm. In `e2` (also before the fix) the same refused
start logged at ERROR ("SP1 Metal: not starting the server", hand-off below).

## Verified vs assumed

- **Verified (this Mac, real workers):** an idle SP1 group (worker, server; prewarmed) is recycled for
  a RISC Zero proof that needs its memory, and the claim gate admits that RISC Zero job; an idle
  RISC Zero worker is recycled for an SP1 proof charged the table figure; no SP1 server starts in the
  background during a RISC Zero proof (prewarm after a warm-up and after a handshake), the deferred
  one follows the proof (or the pause's end); the busy marker lives exactly as long as the RISC Zero
  work; the respawned SP1 worker and the dispatcher agree on the files.
- **Verified with mock workers:** the busy marker on success and on a crashed proof, none for an SP1
  proof; (before fix round 1) an `Internal` refusal after the worker's record turned paused is a
  free wait, and stays an error without a record or with a dead writer's (now: see the refused
  marker below); a measure worker holding 4 GiB is a recyclable
  holding for either backend and `make_host_room` recycles it.
- **Verified with mock workers (fix round 1):** the busy marker from the start of a RISC Zero dispatch
  whose worker respawns (2 s); the refused marker's mapping (only for its request and worker); the
  paused-SP1 recycle with live mock children, and its rate limit.
- **Verified (fix round 2):** with real workers under the machine lock (`r2-e10`), SP1 judges the
  memory once a RISC Zero proof passes its charge and pauses; with mock workers, the early respawn
  under the GPU's guard and the busy marker, and the proof recording the RISC Zero high-water mark.
  **Unit-level only:** the high-water charge itself (no second large RISC Zero proof was run), the
  unpublished-pid starting marker, the message-only paused rule, the 0600 state file. **By reading
  only:** the growth net's respawn (same function as the tested early respawn), the removal of the
  miner pool's files at `close()`, the `RECLAIMING` drop guard.
- **Unit-level only:** the starting marker's effect on admission (`a_server_start_under_way_is_counted_for_risc0_only`;
  in the E2E the starts were deferred instead, none overlapped a dispatch); the floor's setting
  rule (records, forced, budgets); the sweep; the planted-symlink refusal. The early RISC Zero
  respawn under the GPU guard and the claim loop's off-thread recycle were reviewed by reading only.
- **Assumed:** the starting marker's 9.5 GiB for a `2^28` start (9.34-9.35 GiB in the four record
  runs, one Mac) and 8.5 GiB for `2^27` (ZS9); with no live record the dispatcher charges `2^27`
  while a respawned worker may inherit its predecessor's `2^28` level and start it when its own
  reading says it fits (`r1-e9` C: charged 20.50 GiB, the server started at `2^28`): the worker's
  start-time rule is what guards that start, the charge only decides recycling and claims;
  the dispatcher's free figure (free + file-backed + purgeable) and the worker's (free + inactive)
  differ by a GiB or two in either direction, so the paused-SP1 recycle can end a pause a little
  early or late; other Macs, a 24 GB Mac with both backends, real claims.

## Numbers (measured; all on this M5 Max)

Record runs `e4`, `e5`, `e8` (before fix round 1) and `r1-e9` (after it), stated separately; all
four ran under a private gpu-run lock, so not exclusive (fix round 2, finding 2), and `r2-e10`
below is the one exclusive run:

- RISC Zero proof beside a prewarmed SP1 group it did not fit beside: 3.3-3.7 s (`e4`, `e5`, `e8`),
  2.5 s (`r1-e9`); SP1 group 9.34-9.35 GiB ended; the 1.6-5.7 s `wait_for_reclaim` after a recycle
  is inside those times. (`e6`, `e7`: 3.1 s.)
- SP1 Groth16 fibonacci beside an idle RISC Zero worker it did not fit beside: 35.5-36.2 s (`e4`,
  `e5`, `e8`), 36.0 s (`r1-e9`), including the respawn, prewarm and key setup. (`e6`, `e7`: 36.5 s,
  32.6 s.)
- SP1 group during a 20.2-20.3 s RISC Zero fib(1.5M) proof after a warm-up: max 0.01 GiB (all runs);
  RISC Zero's group 11.9 GiB during fib(3M) (`e1`, ZS3d's sample line).
- From the RISC Zero proof's end to SP1's next prewarm: 56-57 s at `2^27` after a pause (`e5`,
  `e8`); 0.3 s at `2^28`, no pause (`r1-e9`, fix round 1); then the start, about 4 s.
- Prewarm footprint at `2^28`: 9.34-9.35 GiB (`e4`, `e5`, `e8`, `r1-e9`).
- `r2-e10` (fix round 2, the only exclusive record run): RISC Zero 2.6 s beside the recycled SP1
  group (B), SP1 Groth16 33.0 s beside the recycled RISC Zero worker (C), RISC Zero fib(1.5M)
  20.2 s with a peak footprint of 12491 MiB charged 6.0 GiB (A), SP1 back at `2^27` 63 s after A.
- Early RISC Zero respawn (mock, fix round 2): busy marker first seen 29-30 ms in; 0.5 s before it
  gives up while the GPU's guard is held elsewhere.
- Busy marker on a dispatch whose RISC Zero worker respawns for 2 s (mock): first seen 25-28 ms after
  `prove()`, 0.00 s reserved without it (2.05 s and 2.02 s before the fix, review r1).

## Owner steps (owner hardware)

1. **24 GB Mac, both backends, real `zkminer run` with claims** (ZS10's RC check): watch for
   "recycling sp1:metal:0's idle worker", "recycling risc0:metal:0's idle worker", "SP1 server
   prewarm (...) deferred" in the log, and **watch explicitly for "recycled the idle ... so it can
   resume"** (the paused-SP1 recycle, rule 6, which has run with mock workers only; it also appears
   in the dashboard's log): note when it came, what it recycled, and whether SP1 resumed after it;
   no proof should fail for memory and the Mac should not swap.
2. **36 / 48 GB Macs:** the same; note whether SP1 pauses around RISC Zero proofs (after fix round
   2 it may pause once, during the first RISC Zero proof that uses more than it was charged, and
   should not around later ones, which are charged the high-water mark).
2a. **24 GB Mac (review r2's owner step):** a multi-segment RISC Zero proof (e.g. fib(1.5M), about
   12 GiB) beside a prewarmed SP1 server: run it twice; the first should pause SP1 (its idle
   server ended: "SP1 Metal adaptation sample judged during RISC Zero work", "-> paused"), the
   second should be admitted with the high-water charge (the "deferred ... (N GiB reserved)" line
   names about 12 GiB) and recycle the SP1 group if the two do not fit; no swap.
3. **Decide** whether SP1's charge on a Mac should be the table figure (this item) or the benchmark's
   doubled figure when that is larger (kept: the larger wins), and whether the 10-minute rate limit
   of the paused-SP1 recycle suits a miner that takes both kinds of jobs.

## Hand-offs received, and what was done

| From | Hand-off | Done |
|---|---|---|
| ZS2 | the idle reclaim reads the group (`anon_memory_of_pid`) | confirmed (E2E B: the 9.34 GiB group was the holding) |
| ZS3 r2 #11, ZS3 notes | measure pool (2 x 7 GiB) blocks SP1 starts; charge or recycle the measure workers | recyclable for proofs of either backend and for a paused SP1 (mock-tested) |
| ZS3, ZS3d, ZS4 | transient start refusal / refusal while paused reaches the job as `Internal` | free `HostMemoryShortage` when the worker's refused marker names the request (fix round 1; the record's level before; mock-tested) |
| ZS3, ZS4 | `Execute`'s untyped "cycle measurement failed" for a host shortage | nothing to map now: since ZS3 r2 the worker no longer refuses `Execute` for memory (it ends its server first), and on a Mac `Execute` goes to the measure workers, which do not refuse for memory. Left as is |
| ZS3, ZS4, ZS12 | the claim-time SP1 floor is Linux's 18 GiB; the stored Mac peak double-counts the helper | the Mac floor from the table; no stand-in on a Mac |
| ZS3 | the dispatcher's macOS free figure is not Mach's free + inactive | kept (the ledger's figure); documented where it matters (the paused recycle) |
| ZS3d | recycle a paused worker larger than a fresh one (malloc keeps the CPU prover) | its group is a recyclable holding like any idle one (a RISC Zero proof that needs it recycles it); no proactive recycle: the respawn would not inherit the pause from a dead writer and claims would resume before the new worker samples |
| ZS3d | read `sp1_metal_state` beside `make_host_room`: do not evict a paused worker for nothing, count a prewarming one | a paused worker with no server holds < 1 GiB and is never planned; a prewarming one is counted (starting marker) |
| ZS3d | run both together | the E2E above |
| ZS9 | count the prewarmed state; the ledger does not charge the prewarm; the early respawn prewarms too | a prewarmed server is in the group's footprint (B); a start under way is counted; no start during RISC Zero work |
| ZS6 | `macos-smoke.sh --sp1`: "stop `zkminer run` first", nothing enforces it | enforced, exit 10, kit test 6e |
| W4 gate bullet 7 | no SP1 idle-reclaim or `make_host_room` extension; the prewarm uncharged | this item |
| ZS4, ZS9 | the `sp1-server-prewarm` panic line on a path that recovers | not addressed (not seen in this item's runs) |

## Hand-offs

- **ZS10 (RC):** owner step 1; the claim loop's call (`run.rs`) is wired but only the pool side
  ran here. Run `tests/sp1_metal_coexistence_live.rs` on each test Mac (command in its header; set
  `ZKMINER_TEST_RISC0_FIB_N` for a longer phase A).
- **ZS3d (fix rounds 1 and 2 touched its sampler and `apply_level`):** fix round 2 narrows the
  skip to RISC Zero groups within the busy marker's bytes (past them the sample is judged), and a
  transient refusal that pauses now carries the pause's words (INFO). Fix round 1's text:
  `adapt_sample` skips judging a sample while the
  dispatcher's busy marker is fresh (unless the pressure is critical), so SP1 no longer pauses for a
  RISC Zero proof's transient and does not wait out the resume hold after it. ZS3d to confirm this
  suits its rules (an external hog that appears during a RISC Zero proof is now judged only after
  that proof).
- **RISC Zero respawn (M9 first-job prewarm):** the early respawn after a RISC Zero proof now holds the
  GPU guard and the busy marker while the worker is respawned, and is skipped while an SP1 proof
  holds the GPU; a first-job prewarm the respawned RISC Zero worker runs after its handshake is not
  covered by either (it outlives the respawn call). The RISC Zero side's (W7/M9) to mark or bound.
- **ZS3d (log level; settled in fix round 2: such a refusal now carries the pause's words and logs
  at INFO):** a server start refused at the moment the level drops to paused logs
  "SP1 Metal: not starting the server" at ERROR (`e2`); refusals while already paused are INFO. With
  `paused_now` a background start no longer reaches that path, but a `Prove` can.
- **RISC Zero's charge on a Mac (fix round 2: beside SP1, at least the observed group high-water
  mark; the first proof still 6 GiB, and the high-water mark is po2-blind: a smaller-po2 proof
  after a large one is charged the large one's figure):** unmeasured, a RISC Zero Metal proof is charged 6 GiB (the Linux
  figure), while its group reached 11.9 GiB in fib(3M) (`e1`); a benchmark's doubled figure corrects
  it. The analogue of this item's SP1 floor for RISC Zero would be `metal_sizing`'s.
- **ZS3 (base defect, still open):** `metal_tier::tests::a_risc0_worker_group_is_counted` fails in the
  release build `mac-test-sp1` uses (ZS4's hand-off).
- **Starting marker bytes:** done in fix round 1 (9.5 GiB for a `2^28` start); ZS9 may replace the
  figure with one measured on more Macs.

## Shared files (for the merge)

All additive:
- `crates/zkminer-prover/src/dispatcher.rs`: the macOS block before `impl WorkerPool { fn new`
  (two constants, two pure functions, `MetalBusy`, one `impl WorkerPool`); `make_room_for_paused_sp1`
  and `available_beside_sp1_starts` after `sp1_metal_paused`; `measure_entry` before
  `evict_idle_siblings` (one changed line there); `expected_host_peak` and `host_peak_for_slot`
  (Mac branches); one line each in `reserve_host_memory`, `make_host_room`,
  `backend_fits_for_claim`; `idle_host_holdings_except` (the Mac extension at its end); the busy
  marker in four functions; the paused mapping and the reclaim call in `prove_on_slot`; the
  `BUSY_FILE_ENV` insert in `gpu_env`'s macOS SP1 block; two test hooks; one test module at the end.
- Fix round 1, also additive: `dispatcher.rs` (the busy marker moved up in `prove_on_slot`, the
  `worker_pid` capture and refused-marker call in its `Error` arm, the floor's `None` arm,
  `EARLY_RESPAWN_GPU_POLL` and the guard in `respawn_early_in_background`, the sweep at the top of
  `discover_and_spawn`), `sp1_metal_state.rs` (`sweep_dead`, `sweep_dead_now`, a test),
  `sp1_metal_coexist.rs` (`Kind::Refused`, `refused_file`, the exclusive temp file), `mock_worker.rs`
  (`MOCK_REFUSED_FILE`), `run.rs` (the off-thread recycle block), the worker's `main.rs`
  (`start_prewarm` order, the refused marker), `metal_tier.rs` (`largest_start_setting`,
  `refused_as_paused`, the sampler skip), `metal_coexist.rs`, `docs/macos-beta.md`.
- Fix round 2, also additive: `dispatcher.rs` (the `risc0_metal_high_water` field and its
  initialiser, `Risc0MetalPeak`, `risc0_metal_peak_note`, `risc0_metal_observed_floor`, the RISC
  Zero branch of `expected_host_peak`, the note in `prove_on_slot` beside the busy marker,
  `respawn_metal_beside_sp1` (the guard block moved out of `respawn_early_in_background`, and the
  growth net's call), the unpublished-pid rule in `sp1_metal_growth`, the removal in `close()`,
  four test hooks, one unit test), `sp1_metal_state.rs` (`remove_own_now`, the worker-temporary
  rule, a doc), `run.rs` (the drop guard), the worker's `metal_tier.rs` (`skip_sample_for_risc0`,
  `risc0_held_bytes` no longer test-only, `refused_as_paused`, `apply_level`'s message,
  `write_private`, tests) and `metal_coexist.rs`, `tests/sp1_metal_coexistence.rs` (one test),
  `docs/macos-beta.md`. No `Cargo.toml`, `Cargo.lock`, packaging, script or workflow change.
- `crates/zkminer-prover/src/lib.rs`: one `pub mod` line.
- `crates/zkminer-prover/src/sp1_metal_state.rs`: three functions and one test.
- `crates/zkminer-prover/src/bin/mock_worker.rs`: two knobs.
- `crates/zkminer-cli/src/commands/run.rs`: one call (three lines).
- `crates/zkminer-prove-sp1/src/main.rs`: two `mod` items, `start_prewarm`, `prewarm_if_deferred`, the
  idle tick arm, one test module; `metal_tier.rs`: `paused_now`.
- `scripts/ci/macos-smoke.sh`, `scripts/ci/test-macos-kit-sp1.sh`, `docs/macos-beta.md`,
  `packaging/macos/README.md`.

No `Cargo.toml` or `Cargo.lock` change.

## Disk

This worktree's `target/` (APFS clones of `zk-miner-wt-sp1/target` plus the item's release builds of
both workers, the live test and the CLI) is deleted at merge. Scratch:
`scratch/sp1/W4/ZS11/provers` holds 330 MB of binary copies and `home/.sp1/bin` the installed server
copy; `tmp/` the kit test's temporaries (cleaned by the test).
