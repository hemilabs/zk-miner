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
change (the paused mapping reads the state file, not a new error kind), no `.github/workflows`
change (the temporary CI skip lines are as they were).

### The rules

- **SP1's charge on a Mac** (`expected_host_peak("sp1")` when the pool has an `sp1:metal:*` slot):
  at least ZS3's table figure of the whole group (server + helper + worker,
  `HostMemory::group_peak`) for the setting the worker runs (its ZS3d record), else the operator's
  forced one, else the larger the working-set budget allows (`2^28` from 24 GiB; the budget is the
  server's own rule, `working_set_budget`, on the slot's GPU figure): 22.0 GiB (`2^28`), 20.5 GiB
  (`2^27`, 28 GiB budget), 19.25 GiB (`2^27`, 16 GiB). A paused worker is charged `2^27` (it resumes
  there). Capped at RAM less the 3 GiB reserve (a forced setting on a Mac that can never fit is ZS3's
  handshake decline, not a permanent dispatcher refusal). A stored figure below what the benchmark
  path can produce (it floors at the default) is a test's pin and is kept. The stored peak on a Mac
  is `max(live group high-water mark, that figure)`, no 16 GiB stand-in.
- **Busy marker.** Written for a RISC Zero Metal slot's proof (after its host reservation), benchmark
  and calibration (after the GPU guard), in a pool that has an SP1 Metal slot; removed by the guard's
  drop on every path. The SP1 worker believes it only when its pid is the worker's parent and it is
  fresh. While it is there the worker starts no server in the background ("SP1 server prewarm (...)
  deferred: risc0:metal:0 holds the Apple GPU (6.0 GiB reserved)") and starts the deferred one from
  the idle tick (1 s) once it is gone.
- **Starting marker.** From the start of a background server start to its end the worker keeps
  `<state file>.starting` with `PREWARM_IDLE_BYTES` (8.5 GiB, ZS9's measured prewarm footprint
  rounded up). For a proof of another backend the dispatcher takes what is still to come (8.5 GiB
  less the group's footprint now) off the free figure (`reserve_host_memory`, `make_host_room`, the
  claim gate) and adds it to that slot's recyclable holding (recycling the worker ends the start).
- **Measure workers.** On a Mac every idle SP1 measure worker (`sp1:measure:<i>`, its group's
  footprint) is a recyclable holding for a proof of either backend (not only of RISC Zero: a measure
  worker is never a proof's warm sibling). `make_host_room`'s plan already skips holdings under 1 GiB,
  so a measure worker without its CPU prover is never recycled. The next measurement starts it again
  (`measure_slot` revives a down entry).
- **A refusal while paused** (`prove_on_slot`, `Error` of kind `Internal` from an SP1 Metal slot whose
  record now says paused, read from the state file with a live writer) becomes
  `HostMemoryShortage { attempted: false }`: a free wait, as ZS3d's pre-dispatch check gives. The
  dispatch itself checked the record first, so the pause began after it, which is what a refused
  server start does (`start_refused` pauses). Never decided from the error's text.
- **A pause kept by idle RISC Zero memory** (`make_room_for_paused_sp1`, called by the claim gate
  where it skips an SP1 job for the pause, and by a claimed SP1 job's dispatch that finds the pause):
  when the record has said paused for `SP1_PAUSED_RECLAIM_AFTER` = 60 s (the resume hold), nothing
  proves on the GPU (its lock is free, or held by this SP1 dispatch), and recycling the idle RISC
  Zero Metal workers and SP1 measure workers (each >= 1 GiB, largest first) lifts the dispatcher's
  free figure to `2^27`'s floor + 3 GiB reserve + 1 GiB margin, recycle those, at most once per
  `SP1_PAUSED_RECLAIM_EVERY` = 600 s (the dwell). Not when they would not be enough (they would go
  for nothing). RISC Zero keeps the first claim: its proofs recycle an idle SP1 group whenever they
  need the memory, and SP1's adaptation gives way (ZS3d).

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

### The real-worker E2E (`tests/sp1_metal_coexistence_live.rs`)

Release builds from this tree: the RISC Zero Metal worker (`make -f Makefile.mac mac-build-worker`),
the SP1 worker (`mac-build-sp1-worker`, local mode, SDK from `deps/sp1-metal` @ `1d1baac0b`), the
Metal server of the W4 gate (`bf7fa259a`, Z0's merge); copies in `scratch/sp1/W4/ZS11/provers`
(sha256 in `runs/e8/binaries.sha256`). `discover_and_spawn` with that dir, `HOME` a scratch home
(`.sp1/circuits` and `.risc0` linked to the real ones, the server installed into the scratch
`.sp1/bin`), `ZKMINER_SP1_METAL=1`, fibonacci guests, the ZS12 hog (`tools/hog.py`, incompressible
memory), `GPU_RUN_SP1_CEILING=0 gpu-run --huge --no-budget`, default ZS3d knobs. Runs `e1`-`e8` in
`runs/`; `e1`-`e3` were the test's own bugs and finding 6 (below), `e4`, `e5`, `e8` are the record
(`e6`, `e7` the same plus the first tries of D).

| Phase | What | `e4` / `e5` / `e8` |
|---|---|---|
| start | SP1 prewarms after the handshake | group 8.27-9.34 GiB after 3.9 s |
| **B** | a hog leaves 4.8-6.2 GiB free; a RISC Zero proof (6 GiB charged, its idle worker credited) does not fit beside the prewarmed SP1 group without recycling | claim gate **admits**; `risc0:metal:0: recycling sp1:metal:0's idle worker`; RISC Zero proved in **3.3-3.7 s**; SP1 pid -> 0, group 9.34 -> 0.00 GiB |
| **C** | a hog of 5.0 GiB; an SP1 Groth16 proof, charged **22.00 GiB** (the new floor; 18 GiB before), does not fit beside the idle RISC Zero worker (2.27 GiB) | `sp1:metal:0: recycling risc0:metal:0's idle worker`; SP1 proof **proved** (356-byte seal) in **35.5-36.5 s**; RISC Zero pid -> 0 |
| **A** | a 20 s RISC Zero proof (fib 1.5M); during it the SP1 warm-up retires the server and asks for a new one at once; the respawned SP1 worker's handshake prewarm too | both starts **deferred** ("holds the Apple GPU (6.0 GiB reserved)"); SP1 group max **0.01 GiB** during the proof; no start during it; busy marker gone after it |
| A, after | SP1's adaptation paused during the proof (2^28 no longer fitted beside RISC Zero's 11-12 GiB); the deferred start, 0.1 s after the proof (`e5`, `e8`: "not started: paused for memory; it starts when the pause ends") | pause ended (`paused -> 2^27`, 1 min hold) **56-57 s** after the proof; prewarm at 2^27 then, server up in 4.2 s |
| **D** | a hog meant to pause SP1 while leaving it short by less than the idle RISC Zero worker holds (then `make_room_for_paused_sp1` every 5 s) | **not exercised**: at those hog sizes SP1 did not pause (`e6`-`e8`); the rule is covered by `plan_paused_sp1_reclaim`'s unit test and the no-pause test |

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
  proof; an `Internal` refusal after the worker's record turned paused is a free wait, and stays an
  error without a record or with a dead writer's; a measure worker holding 4 GiB is a recyclable
  holding for either backend and `make_host_room` recycles it.
- **Unit-level only:** the starting marker's effect on admission (`a_server_start_under_way_is_counted_for_risc0_only`;
  in the E2E the starts were deferred instead, none overlapped a dispatch); the paused-SP1 recycle
  (`plan_paused_sp1_reclaim`; phase D did not pause SP1); the floor's setting rule (records,
  forced, budgets).
- **Assumed:** `PREWARM_IDLE_BYTES` (8.5 GiB) for a `2^28` prewarm (ZS9: not measured; this run's
  2^28 prewarms held 9.34 GiB, so a start under way at 2^28 is undercounted by up to 0.9 GiB);
  the dispatcher's free figure (free + file-backed + purgeable) and the worker's (free + inactive)
  differ by a GiB or two in either direction, so the paused-SP1 recycle can end a pause a little
  early or late; other Macs, a 24 GB Mac with both backends, real claims.

## Numbers (measured; all on this M5 Max)

- RISC Zero proof beside a prewarmed SP1 group it did not fit beside: 3.1-3.7 s (`e4`-`e8`), SP1
  group 8.27-9.34 GiB ended; the 1.6-5.7 s `wait_for_reclaim` after a recycle is inside those times.
- SP1 Groth16 fibonacci beside an idle RISC Zero worker it did not fit beside: 32.6-36.5 s including
  the respawn, prewarm and key setup.
- SP1 group during a 20.2 s RISC Zero fib(1.5M) proof after a warm-up: max 0.01 GiB (`e4`-`e8`);
  RISC Zero's group 11.9 GiB during fib(3M) (`e1`, ZS3d's sample line).
- From the RISC Zero proof's end to SP1's resume at 2^27: 56-57 s (the 60 s resume hold counted from
  the first fitting sample); then the prewarm, 4.2 s.

## Owner steps (owner hardware)

1. **24 GB Mac, both backends, real `zkminer run` with claims** (ZS10's RC check): watch for
   "recycling sp1:metal:0's idle worker", "recycling risc0:metal:0's idle worker", "SP1 server
   prewarm (...) deferred" and "recycled the idle ... so it can resume" in the log; no proof should
   fail for memory and the Mac should not swap.
2. **36 / 48 GB Macs:** the same; note how long SP1 stays paused after RISC Zero proofs (here about a
   minute after each one that took 11-12 GiB).
3. **Decide** whether SP1's charge on a Mac should be the table figure (this item) or the benchmark's
   doubled figure when that is larger (kept: the larger wins), and whether the 10-minute rate limit
   of the paused-SP1 recycle suits a miner that takes both kinds of jobs.

## Hand-offs received, and what was done

| From | Hand-off | Done |
|---|---|---|
| ZS2 | the idle reclaim reads the group (`anon_memory_of_pid`) | confirmed (E2E B: the 9.34 GiB group was the holding) |
| ZS3 r2 #11, ZS3 notes | measure pool (2 x 7 GiB) blocks SP1 starts; charge or recycle the measure workers | recyclable for proofs of either backend and for a paused SP1 (mock-tested) |
| ZS3, ZS3d, ZS4 | transient start refusal / refusal while paused reaches the job as `Internal` | free `HostMemoryShortage` when the record says paused (mock-tested) |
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
- **ZS3d / owner (the resume line after RISC Zero proofs):** on this Mac SP1 pauses during a RISC Zero
  proof of 11-12 GiB and resumes about a minute after it; with jobs of both kinds back to back SP1
  takes jobs only in the gaps. Whether that is the wanted share is the owner's (ZS3d's knobs, or this
  item's recycle constants).
- **ZS3d (log level):** a server start refused at the moment the level drops to paused logs
  "SP1 Metal: not starting the server" at ERROR (`e2`); refusals while already paused are INFO. With
  `paused_now` a background start no longer reaches that path, but a `Prove` can.
- **RISC Zero's charge on a Mac:** unmeasured, a RISC Zero Metal proof is charged 6 GiB (the Linux
  figure), while its group reached 11.9 GiB in fib(3M) (`e1`); a benchmark's doubled figure corrects
  it. The analogue of this item's SP1 floor for RISC Zero would be `metal_sizing`'s.
- **ZS3 (base defect, still open):** `metal_tier::tests::a_risc0_worker_group_is_counted` fails in the
  release build `mac-test-sp1` uses (ZS4's hand-off).
- **Starting marker bytes:** if ZS9 measures a 2^28 prewarm (9.34 GiB here), raise
  `PREWARM_IDLE_BYTES` or pass the setting's own figure.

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
