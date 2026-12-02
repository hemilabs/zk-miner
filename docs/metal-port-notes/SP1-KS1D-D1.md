# SP1-KS1D-D1: SP1 no longer starved beside RISC Zero (Wave 8 pre, KS1D item D1)

KS1C's soak (`SP1-KS1C-SOAK.md`, D1) found that on the 36 GB M5 Max, the only Mac where SP1 on Metal is on
by default (`SP1-KS1B.md`), SP1 was paused for up to 31 minutes and kept off `2^28` whenever RISC Zero
proved. With the adaptation off, the same hour ran every SP1 proof at `2^28` beside RISC Zero with no
overlap and no swap. The owner asked for the best recommendation. This item implements it.

**Result.**
- **30-minute quick check, the default settings, fresh install (run 2):** 14 of 14 SP1 jobs proved at
  **`2^28`** (100%), 14 of 14 RISC Zero. No job declined, no gate wait, no level change after the first
  server start. 0 overlap in 4495 one-second samples, no swap growth.
- An earlier run of the same check (run 1) with only parts (a) and (b) below did **not** meet the target:
  0 of 12 SP1 jobs at `2^28`. Its cause is part (c), the SP1 measure worker, which this item also fixes.
- The dispatcher side is unchanged and still makes room both ways (checked by reading the code and by
  the live coexistence test, below).

Branch `sp1int/KS1D-D1` from `sp1-metal-int` (`b1a5e112`). The SP1 fork was not changed. No new crate,
no `Cargo.toml` or `Cargo.lock` change, no clippy `allow`. The TEMPORARY CI skip lines are untouched.
Nothing was pushed.

## What changed

| Part | Where | What |
|---|---|---|
| (a) samples during RISC Zero work | `sp1_metal_adapt.rs` (`Sample::risc0_busy`, `Adapter::observe`); `metal_tier.rs` (`adapt_sample`) | While the dispatcher's busy marker says RISC Zero work (a proof, benchmark or calibration) holds the Apple GPU, a sample is not judged. It is neither a misfit nor a fitting sample, and it neither breaks nor confirms a rise's or a resume's window: the time still runs, as for a sample during SP1's own proof. **Critical memory pressure still acts** on that sample, as before. The worker no longer compares the RISC Zero groups with the marker's reservation (ZS11 fix round 2): judged past the reservation, the first, unmeasured, RISC Zero proof paused SP1 in KS1C run A at 04:21:59. `metal_coexist::gpu_busy_reserved` is removed and `metal_tier::risc0_held_bytes` is test-only again |
| (b) RISC Zero charged at what it holds now | `sp1_metal_adapt.rs` (`Config::DEFAULT.risc0_horizon`) | `0`, was `1800` s. A rise or a resume charges the RISC Zero workers at what they hold at the sample (idle between proofs, 2.9 GiB here). The knob is kept: `ZKMINER_SP1_METAL_ADAPT_RISC0_SECS=1800` restores the 30-minute look-back. The rise's reason now says "RISC Zero charged at X GiB, what it holds now" (or "its most in the last Ns") |
| (c) the SP1 measure worker counts as usable | `sp1_metal_sizing.rs` (`HostMemory::sp1_measure_held`, `usable()`); `metal_tier.rs` (`held_now`, `is_sp1_sibling`, `describe`) | A warm SP1 measure worker (`sp1:measure:0`, the same binary) keeps its CPU prover, about 7.1-7.5 GiB, until the dispatcher recycles it before the next SP1 proof (`make_host_room`; the soak logs show it before every SP1 proof). The worker now counts that memory as usable, as it does its own server's: the footprint of the processes with the same parent and the same executable, this user's, alive. Only a worker that the dispatcher started (it names the state file) does this. A worker started by hand counts none. It is not added to condition 2 (RAM committed). The memory log line gains "SP1 measure workers X GiB" |
| drops | unchanged | A real shortage, such as memory taken by other apps or RISC Zero workers holding memory between proofs, still downshifts or pauses SP1 from the samples taken between proofs |

Docs: the module documentation of `sp1_metal_adapt.rs` ("Beside RISC Zero"), `Config`, `Sample`, and
`docs/macos-beta.md` (the adaptation section, with the knob).

**Why (c) was needed.** Run 1 (below) had (a) and (b) only. SP1 still started at `2^28`, but:
- 41 s in, it paused. The SP1 measure worker held 7.53 GiB from the harness's start-up measurement,
  and the RISC Zero worker was building its Metal pipelines from cold. The reading was 17.58 GiB free +
  inactive plus a 4.80 GiB idle server, which is 22.38 GiB usable against 24.97 GiB needed.
- No RISC Zero proof was running, so no busy marker was there.
- It resumed at `2^27` after the dispatcher recycled that measure worker (as in KS1C).
- It then never rose back to `2^28`. Every SP1 job's measurement grows the measure worker to about
  7 GiB. That made one or two samples miss `2^28` with the margin, and so broke the 300 s up window on
  every SP1 job, about every 2.4 minutes.
- KS1C run A shows the same thing, in "the worker logged 'the rule would start 2^28, the level is 2^27'
  and never rose".

## Tests

| Test | What it shows |
|---|---|
| `a_rise_charges_risc0_at_what_it_holds_now` (replaces `a_rise_respects_risc0s_recent_peak`) | The opposite of the old test. RISC Zero holds 12 GiB for 2 minutes and then idles at 1 GiB. `2^27` now rises to `2^28` at t = 185 s, after the up hold and dwell, not after a look-back. With the knob at 600 s it waits until at least t = 780 s, and the knob is read from the environment |
| `alternating_risc0_proofs_under_the_marker_keep_sp1_at_2p28` | An hour shaped like the KS1C soak, with SP1 proof, 45 s idle, RISC Zero proof and 45 s idle in turn. The RISC Zero workers are at 13.3 GiB during their proofs, and usable is 10.4 GiB under idle. Under the busy marker SP1 stays at `2^28` for the hour, with the default horizon and with the old 1800 s. Without the marker it drops at the first RISC Zero proof |
| `a_hog_without_the_marker_still_drops_and_pauses_sp1` | In the same hour, another app takes memory. With 4 GiB taken, SP1 drops to `2^27` within 10 s. With 7 GiB taken for 15 minutes, SP1 pauses, then resumes within the resume hold of the next idle window after the app leaves, although RISC Zero samples are mixed in. It then rises to `2^28` again |
| `critical_pressure_during_risc0_work_still_drops` | Warning pressure during RISC Zero work is not judged. One critical sample then drops SP1 |
| `the_sp1_measure_workers_are_usable` (sizing) | The figures from the run 1 start: 17.1 GiB available, a 4.8 GiB server and 2.1 GiB of RISC Zero do not fit. Adding a 7.5 GiB measure worker makes `2^28` fit with the 1 GiB margin, and condition 2 is unchanged |
| `the_sp1_measure_workers_are_this_workers_siblings` (worker) | A sibling must have the same parent and the same binary, be this user's and alive, and not be the worker itself. A worker with no dispatcher has no siblings, nor does one whose parent is launchd |
| `a_sample_during_risc0_work_is_marked_for_the_adapter` (worker, replaces `a_sample_during_risc0_work_is_not_judged` and `a_risc0_proof_past_its_reservation_is_judged`) | The marker is read before the state lock is taken, and is handed to the adapter as `risc0_busy`. No sample is dropped before the adapter sees it |

Runs (all with a scratch HOME, `/Users/user/zkminer/scratch/sp1/W8pre/KS1D/D1/home` or the soak's):

| Check | Result |
|---|---|
| `cargo test -p zkminer-prover --lib` (final, under `gpu-run --light`) | 411 passed, 1 ignored (the `sp1_metal` subset, 77, also passed before the final change) |
| `cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1` (final, SDK pin mode, `ZKMINER_SP1_GUESTS_DIR` set, under `gpu-run --light`) | 211 passed, 3 ignored |
| `cargo test -p zkminer-prove-sp1` (all targets, after parts (a) and (b) only) | bin tests 209 passed, 3 ignored. `tests/server_faults` (a `harness = false` stand-in test, not part of `mac-test-sp1`) fails in this mode with "no sp1-gpu-server at …/.sp1/bin/sp1-gpu-server-metal": its stand-in server is not found under that name. This happens before any adaptation code runs, and is not related to this item |
| SP1 worker, release, `Makefile.mac mac-build-sp1-worker` (`SP1_SRC=local`, fork `78880d565`) | rc 0, link check minos 26.0, built twice (after (a)+(b), and after (c)) |
| clippy (macOS) `-p zkminer-prover -p zkminer-prove-sp1 --tests` | rc 0. No warning in or near a changed line (the remaining warnings are pre-existing, in `dispatcher.rs` far from the one added test line, and elsewhere) |
| Linux type-check (`xcheck.sh`, stub C compilers) | `zkminer-prover --lib --tests` and `zkminer-prove-sp1 --bins --tests`: rc 0, no warning in a touched file |
| Windows type-check | `zkminer-prover --lib --profile test`: rc 0, no warning in a touched file |
| fmt | the touched files are clean (`cargo fmt --check` still reports pre-existing differences in other crates, such as `zkminer-chain`) |

## The dispatcher side (checked, unchanged)

- **Before an SP1 proof**, `prove_on_slot` → `make_host_room` plans with `idle_host_holdings_except("sp1")`.
  That is every idle worker of another backend, on macOS with the idle measure workers
  (`with_macos_idle_holdings`, `idle_measure_holdings`). So an SP1 proof that does not fit recycles the
  idle RISC Zero Metal worker, and the measure workers.
- **Before a RISC Zero proof**, the same call with `"risc0"` recycles the idle SP1 worker and its server
  group if the proof does not fit. A RISC Zero Metal proof is charged at least the largest group
  high-water mark that a RISC Zero proof of this pool has reached (`risc0_metal_high_water`, ZS11 fix
  round 2). So from the second large RISC Zero proof on, its admission makes room for its real peak.
- **The busy marker** is still written around every RISC Zero Metal proof, benchmark and calibration
  (`metal_busy_marker`). SP1 still starts no server in the background while it is there.
- **Live coexistence test** (`tests/sp1_metal_coexistence_live.rs`, exclusive `gpu-run --huge`): see
  below.

**What (a) gives up.** Only the first, unmeasured, large RISC Zero proof is charged below its real peak
(6 GiB against 12.1-12.7 GiB). During that proof, the idle SP1 server (about 5.2-5.7 GiB after its trim)
is no longer retired by SP1 pausing. ZS11 fix round 2 had added that pause.
- What stays: critical pressure acts on any sample, and ZS2's footprint guard and memguard are as
  before.
- On this Mac the two together peaked at 12.7 + 5.7 GiB with no swap. The lowest free + inactive
  over run 2's jobs was 11.5 GiB (1 s samples).
- KS1C run B, the full hour with the adaptation off, showed the same: no swap and no overlap.

## The 30-minute quick check

- **Harness:** KS1C's soak harness (`ks1c_soak.rs`), copied unchanged to
  `/Users/user/zkminer/scratch/sp1/W8pre/KS1D/D1/soak/` with its paths changed. It was built from this
  branch (the source was copied into `crates/zkminer-cli/tests/` and removed after the build).
- **Install:** KIT-FINAL (`16139117…`) into a fresh scratch HOME (simulated download, `install.sh`,
  `init`, dead `rpc_url`), as KS1C did.
- **The one change to the install:** `~/.zkminer/provers/zkminer-prove-sp1` was replaced with this
  branch's release build. The RISC Zero worker and the server are the kit's: neither changed, and the
  protocol did not change.
- **Settings:** default (`ZKMINER_SP1_METAL` and every `ZKMINER_SP1_METAL_ADAPT*` unset). The switch
  line said SP1 is on by default on this M5 Max with 36 GiB.
- **Workload:** the same as KS1C. SP1 jobs were fibonacci 1000 with Groth16, RISC Zero jobs fibonacci
  1,500,000, alternating, with 45 s idle gaps, for `KS1C_SOAK_SECS=1800`.
- **Discipline:** exclusive `gpu-run --huge --no-budget` with `GPU_RUN_SP1_CEILING=0`, in the
  background, polled. memguard was running.
- **The Mac was not quiet.** Other KS1D items ran zkminer processes and builds on this Mac:
  - in run 1's window, `procs_outside` was up to 10 and wired memory reached 16.5 GiB;
  - in run 2's window, `procs_outside` was at most 1 and wired memory at most 12.0 GiB.
  - Run 2's lock was granted after 43 minutes of waiting, behind another item's exclusive run. Its
    first try had given up after 600 s.

| | Run 1: (a) + (b) only, worker `3dbdc9ba…` | **Run 2: (a) + (b) + (c), worker `c093e324…`, harness `9747b447…`** |
|---|---|---|
| UTC | 09:22-09:54 | 10:53-11:25 |
| SP1 jobs | 12 proved: **0 at `2^28`**, 12 at `2^27`. Job 0 waited 110 s at the gate (paused) | **14 proved, all at `2^28`** (one server start, `SP1_METAL_TIER_SETTINGS=2^28`; no level change all run) |
| SP1 declined | 0 | **0** |
| SP1 prove wall | median 25.96 s (24.82-28.30) | median **16.63 s** (15.63-19.24); worker 14.41-16.15 s |
| RISC Zero | 12 of 12, median 19.14 s | 14 of 14, median 19.13 s |
| Level changes | 09:22:55 `2^28 -> paused` (the measure worker and the cold RISC Zero prewarm, above); 09:25:01 `paused -> 2^27`; then none | **none** after `none -> 2^28` |
| Gate refusals | 22 (job 0) | **0** |
| Overlap: RISC Zero > 8 GiB and SP1 server > 8 GiB at once (1 s samples) | 0 of 2064 | **0 of 4495** |
| Overlapping prove windows | 0 | **0** |
| During RISC Zero proofs, the SP1 server group's highest footprint | 5.08-5.68 GiB (idle, trimmed) | 5.29-5.68 GiB (idle, trimmed) |
| Lowest free + inactive over the jobs (1 s) | 7.44 GiB | 11.51 GiB |
| Swap | 223.19 MiB used throughout, swapouts unchanged | **223.19 MiB used throughout, swapouts unchanged** |
| Thermal | none recorded | none recorded |
| Journals | every proof equals its measurement; SP1 seal 356 B, RISC Zero 256 B | the same |

Run 2 meets the target: at least 90% of SP1 jobs at `2^28` (100%), none declined, 0 overlap and no swap
growth.

## Live coexistence test

`tests/sp1_metal_coexistence_live.rs`, built from this branch (release):
- **Setup:** run with the soak's installed provers (this branch's SP1 worker, the kit's RISC Zero worker
  and server), `ZKMINER_SP1_METAL=1` and the scratch HOME.
- **Discipline:** exclusive `gpu-run --huge --no-budget`, `GPU_RUN_SP1_CEILING=0`, memguard running.
  The lock was granted after 378 s.
- **Result:** rc 0, 1 passed, 197 s (`soak/logs-coexist/`).

| Phase | Result |
|---|---|
| start | the SP1 group was prewarmed: 7.77 GiB after 14.1 s, 4.84 GiB once settled |
| **B**: a RISC Zero proof beside the idle SP1 server | hog 18.60 GiB, 4.69 GiB available, RISC Zero wants 6.00 GiB. Without recycling it would refuse; the claim gate admits it. "risc0:metal:0: recycling sp1:metal:0's idle worker"; the proof ran in 3.0 s; SP1 worker pid 29139 -> 0 |
| **C**: an SP1 proof beside the idle RISC Zero worker | charge 22.00 GiB (`2^27` fallback expected), hog 4.68 GiB, 23.70 GiB available. Without recycling it would refuse. "sp1:metal:0: recycling risc0:metal:0's idle worker"; proved, seal 356 B, in 35.0 s |
| **A**: no SP1 server start in the background during a RISC Zero proof | fib(1,500,000) proved in 19.2 s. The SP1 group stayed at 0.01 GiB at most; no server start during the proof; the deferred start came 0.3 s after |
| A2 | 5 s after the RISC Zero proof the SP1 group was prewarmed again (7.76 GiB); no recycle for a pause |
| D: a pause that only idle RISC Zero memory keeps | **not exercised**. A 4.91 GiB hog did not pause SP1. The test's own comment says this is usual on a 36 GB Mac: macOS refills free + inactive under the hog. The SP1 measure worker held 0.00 GiB in this test (no measurement), so part (c) did not affect it. `plan_paused_sp1_reclaim`'s unit test covers the rule |

## Files

Under `/Users/user/zkminer/scratch/sp1/W8pre/KS1D/D1/`:

| What | Path |
|---|---|
| Run 2 (the check): CSVs, events, logs, analysis | `soak/logs/` (`analysis.txt`, `events.jsonl`, `soak.csv`, `soak.fast.csv`, `soak.procs.jsonl`, `soak.err`) |
| Run 1 ((a) + (b) only) | `soak/logs-run1/` |
| Run 2's first try (the lock was busy for 600 s; it did not run) | `soak/logs-lockbusy/` |
| Live coexistence test | `soak/logs-coexist/` |
| Harness, worker and test binaries | `soak/bin/` (`ks1d_soak`, `zkminer-prove-sp1.D1`, their `.run1` versions, `coexistence_live`) |
| Tools | `soak/tools/` (KS1C's, with paths changed; `coexist.sh`), `tools/xcheck.sh` |
| Build, clippy and cross-check logs | `logs/` |

## Cleanup

- **Deleted:**
  - the soak's scratch HOME, after removing its two symlinks first (the real `~/.risc0/extensions` and
    `~/.sp1/circuits` are intact);
  - `home.tmp`, the unpacked download, the build and test HOMEs;
  - this worktree's whole `target/` (14 GiB, regenerable);
  - the stale `/tmp/sp1-gpu-server-metal-0.sock` the live test left (no process held it).
- **Processes:** no harness, sampler, worker, server or hog is left running.
- **Kits:** KIT-FINAL (`16139117…`) and KIT-M5MAX (`abe119f0…`) re-hashed, unchanged.
- **Disk:** 51 GiB free at the end. The lowest was 39 GiB, briefly, while other items were building.
  This item then deleted its own build output.
- **Kept:** the logs, tools and binaries under `scratch/sp1/W8pre/KS1D/D1/` (119 MiB).
