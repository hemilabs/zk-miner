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

Pure state machine `crates/zkminer-prover/src/sp1_metal_adapt.rs` (std only; compiled into the
worker by `#[path]`, like `sp1_metal_sizing.rs`). Inputs per sample: ZS3's `HostMemory` reading
(`metal_tier::read_host_memory`: Mach free + inactive, the worker's own server group footprint as
"freed by a restart", the RISC Zero groups, the worker, RAM, budget, ceiling) and macOS's
memory-pressure level (`kern.memorystatus_vm_pressure_level`). Level: `2^28 > 2^27 > paused`.

| Transition | Condition (defaults) |
|---|---|
| down (2^28 -> 2^27, or -> paused when 2^27 does not fit either) | the running level's `sizing::misfit(m, level, 0, 0)` on `down_samples` = **3** consecutive samples (15 s at the 5 s sample), or **one** sample at critical pressure (then one step down even if the figures fit) |
| up (2^27 -> 2^28) | `sizing::choose(m, margin) == 2^28` with `margin` = **1 GiB** on condition 1, on **every** sample for `up_hold` = **300 s**, normal pressure, and >= `dwell` = **600 s** since the last change |
| resume (paused -> the smallest setting that fitted over the window) | a setting fits with the margin on every sample for `resume_hold` = **60 s**, normal pressure |
| anti-flap | a drop within `flap_window` = 1800 s of a rise doubles both holds (up to 16x); one step decays per quiet flap window |
| RISC Zero | a rise / resume charges the RISC Zero groups at the **most they held over 1800 s** (`risc0_horizon`), a drop uses the reading as is: SP1 never grows into memory RISC Zero used recently |
| settle | samples within `settle` = **30 s** of a server start count neither towards a drop nor a rise (E2E finding below) |
| no reading | the sample decides nothing and breaks a rise's window |

Knobs (for tests; defaults above): `ZKMINER_SP1_METAL_ADAPT=off`,
`ZKMINER_SP1_METAL_ADAPT_{SAMPLE,UP,RESUME,DWELL,SETTLE,RISC0,FLAP}_SECS`,
`ZKMINER_SP1_METAL_ADAPT_DOWN_SAMPLES`, `ZKMINER_SP1_METAL_ADAPT_MARGIN`. An operator's forced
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
  decided while idle is applied before the job; an upshift waits for an idle moment). Steps
  (`metal_tier::step_for`, pure): **Restart** = `prewarm.abandon` + `retire_server` (ZS9: drops the
  client, SIGKILLs and waits for server and helper) + `start_prewarm`; **Retire** (paused);
  **Prewarm** (pause ended). Nothing runs during a proof (the loop is single-threaded and only acts
  between commands); ZS2's guard / exit 137 stays the emergency path.
- **Dispatcher coordination** (`crates/zkminer-prover/src/sp1_metal_state.rs`, lib only): the
  dispatcher hands each SP1 Metal worker `ZKMINER_SP1_METAL_STATE_FILE` =
  `$TMPDIR/zkminer-sp1-metal-<dispatcher pid>-metal-<dev>.state` (`gpu_env`); the worker writes its
  level there (`Record`, one line, write + rename, at every change and every 30 s); 
  `backend_fits_for_claim` claims **no SP1 job while a fresh (< 120 s) record says paused** (fails
  open: no file, garbage, stale -> claims as before). A respawned worker in the same slot inherits a
  fresh record (level, change times, backoff), so a dispatcher recycle / idle-reclaim respawn does
  not undo a recent drop. With the RISC Zero look-back above, the two backends' decisions do not
  fight: SP1 gives way when memory falls (down/pause frees its memory), never rises into memory
  RISC Zero used in the last 30 minutes, and the dispatcher does not hand it jobs while paused.
  The dispatcher's idle reclaim / `make_host_room` remains the only thing that ends workers for
  memory (ZS11 extends it).

## What changed

| File | Change | Linux / Windows |
|---|---|---|
| `crates/zkminer-prover/src/sp1_metal_adapt.rs` (**new**) | `Level`, `Pressure`, `Sample`, `Config` (+ env parsing), `Adapter` (`observe`, `started`, `start_refused`, `cap`, `record`, `inherit`), `Record` (`to_line`, `parse`, `is_fresh`), `enabled_of`. **14 tests** | pure, compiled everywhere as a pub module; only macOS code calls it |
| `crates/zkminer-prover/src/sp1_metal_state.rs` (**new**) | `state_file`, `paused`, `paused_now`. 1 test | pure std; called only under `cfg(target_os = "macos")` |
| `crates/zkminer-prover/src/lib.rs` (**shared, additive**) | two `pub mod` lines | — |
| `crates/zkminer-prover/src/dispatcher.rs` (**shared, additive**) | `gpu_env`: the state-file env inside ZS1's existing macOS sp1/metal block; `backend_fits_for_claim`: a macOS-only early `return false` for `sp1` while paused; one test | both hunks `#[cfg(target_os = "macos")]` |
| `crates/zkminer-prove-sp1/src/metal_tier.rs` | `State` gains adapter / applied / reason / state file; `apply_level` in `choose_for_server_start`; `adapt_start`, `sampler`, `adapt_sample`, `pressure_now`, `note_change`, `write_record`, `Step`, `step_for`, `between_jobs`. 2 tests | macOS-only module |
| `crates/zkminer-prove-sp1/src/main.rs` (**shared, additive**) | `#[path] mod sp1_metal_adapt`; `ADAPT_TICK`, `spawn_command_reader`, `adapt_between_jobs`; worker loop: stdin on a thread + idle tick (macOS; `cfg(not(macos))` keeps `read_message(&mut stdin)` exactly); Hello: `adapt_start` before the prewarm; Prove/Benchmark: urgent step first; test module `macos_zs3d_tests` (4) | every new line `cfg(target_os = "macos")`; the non-macOS loop is textually the old one |
| `docs/macos-beta.md`, `packaging/macos/README.md` (**shared, additive**) | one subsection; one bullet in the `kit:sp1` block | — |

No `Cargo.toml` / `Cargo.lock` change, no new crate, no clippy allow, no `.github/workflows` change
(TEMPORARY CI skip lines untouched), no SP1-fork change.

Also in the worker (found by the E2E, see below): a switch reads Mach's available memory and the
server group's footprint before ending the server and **waits for that memory to come back**
(`metal_tier::wait_for_freed`, at most 10 s, stopping once free + inactive stops rising for 1 s)
before the new server starts; and a start refused while paused says "paused for memory".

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

**Record run `runs/e7`** (`e7.err` worker log with every sample, `e7.events`, `e7.samples` at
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

**Switch cost (measured, warm shader cache):** server end 0.01 s + memory back 0.12-1.44 s + new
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

Logs in `/Users/user/zkminer/scratch/sp1/W4/ZS3d/logs`.

| Gate | Command | Result |
|---|---|---|
| State machine, simulated traces | `cargo test -p zkminer-prover --lib -- sp1_metal_adapt sp1_metal_state gpu_env_hands` | **16/16**: falling (2^28 -> 2^27 -> paused, 15 s each), rising (resume, then upshift after hold + dwell), oscillating (3 patterns around 2^28's line and one across the upshift line: at most one drop, never a rise), slow square wave (drops prompt; rises at 60/120/240/480 s, then none: backoff; decays with a short flap window), dips and missing readings, pressure, RISC Zero look-back, settle, cap, record round trip / inherit / staleness, knobs, dispatcher pause gate, `gpu_env` state file |
| Host lib suite | `cargo test -p zkminer-prover --lib` (`unit-prover-lib.log`) | **348 pass**, 0 fail, 1 ignored (base 333 + 15) |
| Worker, targeted | `gpu-run --light cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1 -- metal_tier sp1_metal_sizing sp1_metal_adapt macos_zs3d metal_device metal_capability threshold every_guest_command server_lifecycle prewarm per_job warmup_runs macos_zs9` (`unit-targeted.log`) | **92 pass**, 2 ignored (before the last two code rounds; the full suite below is after them) |
| Worker, full | `gpu-run cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1 -- --test-threads=1` (`unit-sp1-full.log`) | **152 pass**, 0 fail, 3 ignored (240 s), at `c22539a` + no code change since |
| Worker lifecycle (dispatcher) | `gpu-run --light --no-budget cargo test -p zkminer-prover --features testing --test worker_lifecycle` | **45 pass**, 3 ignored |
| KS1 handshake, real worker | `ZKMINER_SP1_WORKER=target/sp1/release/zkminer-prove-sp1 gpu-run --light cargo test -p zkminer-prover --test sp1_metal_kill_switch -- --ignored` | **pass** |
| Release worker | `make -f Makefile.mac mac-build-sp1-worker` (`build-worker.log`) | rc 0, `sp1-check-link` minos 26.0 |
| E2E | above | **pass** (`runs/e7`) |
| clippy (macOS) | `cargo clippy -p zkminer-prove-sp1 -p zkminer-prover --all-targets --no-deps -- -D warnings` | **no finding in this item's files or hunks**; the 30 errors are the base's (as ZS3 recorded) |
| Linux type-check | `tools/xcheck.sh x86_64-unknown-linux-gnu`: `-p zkminer-prover --lib --tests`, `-p zkminer-prove-sp1 --bins --tests` | **rc 0** both, no warning in this item's files. Type-check only (stub C compilers); nothing run on Linux |
| Windows type-check | `x86_64-pc-windows-msvc -p zkminer-prover -p zkminer-prove-sp1 --lib --bins` | **rc 0**, warnings are base ones |
| rustfmt | new files and `metal_tier.rs` whole; `main.rs`, `dispatcher.rs` by hunk (`tools/fmt_hunks.py`) | clean; the base's 16 / 16 pre-existing diffs left alone |
| Kit README checker | `scripts/ci/test-check-macos-kit.sh` needs a kit tarball | **not run** (text added inside a `kit:sp1` block only; the checker's rules are on markers, SP1 text and size) |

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
    than its footprint when it ended, `e1`), so `usable` is conservative while a server runs.
  - Pressure handling: `kern.memorystatus_vm_pressure_level` was read (normal throughout); warning /
    critical were never reached here.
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
3. **Defaults:** decide whether 5 min up hold / 10 min dwell / 1 GiB margin are right for the beta
   (`docs/macos-beta.md`).

## Hand-offs

- **ZS11 (coexistence):** the SP1 side now gives way (down / pause frees its memory), never rises into
  memory RISC Zero used in the last 30 min, and publishes its level (state file). ZS11 can read
  `sp1_metal_state` beside `make_host_room` (e.g. do not evict a paused SP1 worker for nothing: it
  holds no server; count a prewarming one). The paused worker still answers a Prove routed to it
  with a transient `Internal` error (ZS3's existing mapping): mapping it to a retry is ZS4/ZS11's.
- **ZS4:** `zkminer benchmark` runs through the same loop; a benchmark started while paused is
  refused like a Prove. Benchmarks on a busy Mac may therefore see "paused for memory".
- **ZS10:** include a real miner run with a RISC Zero worker beside the SP1 worker, and the default
  knobs.
- `paused_now()` lists `$TMPDIR` per SP1 claim candidate; cheap here, could be cached if a dispatcher
  sees many candidates. State files are left in `$TMPDIR` after the dispatcher exits (one small
  file per dispatcher run; macOS cleans `$TMPDIR`).
- **Merge:** shared files touched additively: `crates/zkminer-prover/src/lib.rs` (2 lines),
  `dispatcher.rs` (2 macOS-only hunks + 1 test), `crates/zkminer-prove-sp1/src/main.rs` (mod line,
  3 functions, loop read / tick, Hello / Prove / Benchmark lines, test module), `docs/macos-beta.md`
  (1 subsection), `packaging/macos/README.md` (1 bullet). No `Cargo.toml` / `Cargo.lock`, no kit
  script, no workflow change.
- **Disk:** this worktree's `target/` is APFS clones of `zk-miner-wt-sp1/target/{debug,sp1,x86_64-*}`
  plus this item's builds; delete at merge. `scratch/sp1/W4/ZS3d/runs/zkminer-prove-sp1.e*` are
  56 MB clones each.
