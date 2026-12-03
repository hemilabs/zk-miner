# SP1-KS1A-RUNS: SP1 on Metal on the shipped default (Wave 8 pre)

These runs check KS1A, the default that turns SP1 on for Macs with at least 36 GB, as it ships. They
used `sp1-metal-int` at `5d72ff3a` (KS1A merged). **No run set `ZKMINER_SP1_METAL`** unless the row
says so: on this 36 GB M5 Max, SP1 had to come up on its own. Every earlier re-gate forced it on.

This note is the only file this phase adds. No code, test or workflow file changed, and nothing was
pushed. Linux and Windows behaviour is unchanged. Nothing touched a chain: the claim sim uses an
unforked local anvil for `eth_call` only, and the TUI ran `zkminer run --mock` (a simulated market,
no wallet and no RPC).

Scratch, tools and logs: `/Users/user/zkminer/scratch/sp1/W8pre/RUNS/`, laid out as
`logs/<run>.{pre,out,err,plain,samples,summary,driver}`. The TUI runs add `.tuilog`, `.levels` and
`.tty`. The tools are KS1R2's, with their paths changed, plus `tui.sh`, `tui.exp` and `pre.sh`.

## What ran

| Part | Version | sha256 (`RUNS/binaries.sha256`) |
|---|---|---|
| `zkminer` | release build of `5d72ff3a`, built by the KS1A merge gate in this worktree's `target/` | `216f51c8…` |
| SP1 worker | built from `5d72ff3a` for this phase (`make -f Makefile.mac mac-build-sp1-worker`, local mode). Its SDK comes from fork `78880d565`, which is the fork's final-check commit: docs only after `a0350e139`. Minimum macOS 26.0 | `42b69c99…` |
| SP1 server | `KS1R2/bin/server-it1`, fork `a0350e139` (IT1 and O3G). `--capabilities`: `backend=metal`, `tier-settings=2^27,2^28,auto`, `commit=a0350e139e4d…`. `--version`: 6.8.1 | `381be72b…` |
| RISC Zero worker | unchanged | `0d0ee0fc…` |
| `sp1_metal_claim_sim` | **scratch build, not committed** (see below) | `8cd83a2e…` |

- **The HOME** is an APFS clone of `W7/KS1R/home`, because KS1R2's own clone had already been deleted.
  The server was replaced in `provers/` and in `~/.sp1/bin`, exactly as KS1R2 did it. The worker and
  `zkminer` were replaced with the builds above. The circuits are symlinked, so nothing was
  downloaded.
- **The tools.** `claim.sh` and `bench.sh` no longer pass `ZKMINER_SP1_METAL=1`. `clean.sh` (`env -i`)
  passes only what a row names.
- **The claim sim had to be patched for this phase.** The committed test asserts
  `ZKMINER_SP1_METAL == "1"` at its start (`sp1_metal_claim_sim.rs:227-231`), so it cannot run on the
  shipped default. For these runs only, it was built with that one assertion relaxed to "unset or 1"
  (`RUNS/tools/claim-sim-default.patch`). The source was restored straight after the build, and the
  committed tree is unchanged. **Follow-up (small):** make the committed assertion accept the unset
  case, now that unset means on for 36 GB+.

**Conditions.**
- Every GPU run used exclusive `gpu-run --huge --no-budget` (`GPU_RUN_SP1_CEILING=0`), with memguard
  running and one heavy SP1 process at a time.
- No other agent's `rustc`, `cargo` or `sp1-gpu-server` was running at the start of any run. Each run
  took the lock at once.
- The 1-minute load at each start was 1.3-6.1, and available memory (free + inactive + speculative)
  was 28.0-30.8 GiB. The loads of 5-6, for a, b and f1, came from my own worker build finishing and
  from `audiomxd` and `configd` (70 % and 40 % of a core at idle). There was no other job.
- **memguard took no action** during any of these runs (`memguard.log`: its last entry is
  08:35 local, before this phase).
- **One incident.** At 19:15:59-~19:18 UTC I checked `tui.exp` with `expect -f`, which ran it. It
  started the real `~/.zkminer/zkminer run --mock`: the user's HOME, outside `gpu-run`, with
  RISC Zero workers only. That session did its RISC Zero prewarm, including a Groth16 verify at
  po2 20, during `e-bench-off`'s RISC Zero benchmark. I killed it within about 2 minutes. I removed
  the log directory and the three empty segment directories it had created under `~/.zkminer`, and
  nothing else there was touched (`logs/INCIDENT-stray-mock.txt`). `e-bench-off` is marked below. Its
  only check (SP1 off) is unaffected, and its RISC Zero zkop-mix time (68.01 s) is the same as the
  other runs'.

## Results

| # | Check | Run(s) | Result |
|---|---|---|---|
| a | Claim sim UNCLAIMED=2 JOBS=3; SP1 comes up on its own and proves at 2^28 | `a-claim-u2j3` (and `-try1`) | **PASS** on the quiet run. The first try, right after my builds, started at **2^27**, by design (below) |
| b | `zkminer benchmark` once, both backends: both rows, SP1 within ±5 % of 11.3 s, no overlap | `b-bench-1` | **PASS.** SP1 median **11.34 s** (+0.4 %); 0 of 769 samples with both groups over 1 GiB |
| c | 10-minute soak: no refusal, no starvation WARN, idle server trimmed | `c-soak` | **PASS** (claim-sim proxy). 2 + 24 jobs in 9 min 38 s, 24/24 accepted, 0 refusals. The idle server trimmed at 30.2 s and held 5.32 GiB |
| d | Simulated 32 GB and 24 GB: SP1 stays off by default, the reason is reported, RISC Zero runs normally | `d-bench-32g`, `d-bench-24g`, `reason-*` | **PASS.** SP1 is declined with the RAM reason, and the RISC Zero row is normal (zkop-mix 68.02 / 67.95 s) |
| e | `ZKMINER_SP1_METAL=0` on 36 GB is off; `=1` with the 24 GB simulation is on, and the worker's 24 GB rules act as check 9 describes | `e-bench-off`*, `e-24g-on-auto`, `e-24g-on-f27`, `reason-*` | **PASS.** `0` is off. `1` at 24 GB: on `auto` the worker declines ("can never have the 22.25 GiB free"); forced 2^27 proves 2/2 |
| f | Check 5, TUI `[b]` | `f1-tui`, `f2-tui-degraded`, `f3-tui-sp1only-degraded` | **PASS for what a mock session can reach**, details below. The SP1 row lands at 2^28 every time, "recycling … for this benchmark" is logged, and the clean-level kill of a live degraded worker is followed by "waited … to come back" (f3). There was no overlap during any benchmark. **Not reachable here:** `[b]` "right after a RISC Zero proof", because the mock market proves nothing; that stays an owner step |

\* `e-bench-off` overlapped the stray session (see Incident).

### a. Claim sim on the default: PASS (2^28 on a quiet Mac)

`a-claim-u2j3`: rc 0, 79.4 s. Load 6.1 and 30.84 GiB available at the start.
- **SP1 came up on its own.** `RESULT workers ["risc0:metal:0", "sp1:metal:0"]` was reported with
  nothing set, and the worker's level line was "SP1 Metal adaptation: none -> 2^28: the first server
  start chose it".
- **Measurement:** the programId was derived in 7.0 s. 5 jobs were measured: 1.0 s warm, and 6.2-7.2 s
  cold after a proof.
- **Charges:** every charge was 22.00 GiB (guests 32 KiB-3.2 MiB), with a 2^27 fallback of 20.50 GiB,
  and each was admitted at the level.
- **No refusal.** The only recycles were the proof recycling the idle measure worker.
- **Proofs:** 3 proofs in 17.3 / 15.6 / 17.9 s wall (15.2 / 14.5 / 16.3 s in the worker). The pinned
  v6.1.0 verifier accepted all 3, and all 9 negative controls reverted.
- **Peaks:** SP1 group 19.20 GiB; SP1 worker group 7.50 GiB; free + inactive low 12.56 GiB.
- **Prewarm trim:** 8.69 -> 4.81 GiB, 1.2 s after the probe key went.

**`a-claim-u2j3-try1`** ran two minutes after my worker and claim-sim builds. It is kept as a measured
result, not discarded:
- 25.92 GiB was available at the start, with 6.6 GiB in the compressor.
- The worker read **24.49 GiB usable against the 24.99 GiB that 2^28 needs**, and logged "none -> 2^27:
  the first server start chose it".
- Every charge was 20.50 GiB, admitted at the level. All 3 proofs were accepted, rc 0, with no refusal.

This is the ZS3 start rule working as designed. It does mean that **on a 36 GB Mac with about 5-6 GiB
already in use, the default starts SP1 at 2^27**, and it rises only through the adaptation's up rule.

### b. `zkminer benchmark`, both backends: PASS

`b-bench-1`: rc 0, 400.2 s.
- **Header:** `Workers: risc0:metal:0, sp1:metal:0` and `SP1: SP1 on Metal is on by default: … this
  Mac has 36 GiB (at least 36 GiB); set ZKMINER_SP1_METAL=0 …`.
- **Level:** SP1 started "none -> 2^28" at the handshake. After the RISC Zero part it respawned with
  no inherited level and chose 2^28 again.
- **SP1 zkop-mix STARK**, the 3 scored runs: 11.43 / 11.34 / 11.31 s. The **median is 11.34 s**
  (4.41 M c/s), +0.4 % against 11.3 s; the band is 10.74-11.87 s.
- **Other timings:** Groth16 wrap 14.21 s (chacha-mix, by difference). RISC Zero zkop-mix 68.01 s.
  Score 3.47 MzkOP/s.
- **Overlap: 0 of 769 samples.** RISC Zero was over 1 GiB from t 1.1 to 257.8 s, and SP1 from t 263.1
  to 396.7 s. `outside_sp1` was 0 throughout.
- **Memory:** SP1 group peak 21.20 GiB; server `metal-mem` lifetime max 21.22 GiB.
- **The order of events:** `risc0:metal:0: recycling sp1:metal:0's idle worker … for this benchmark`,
  then "waited 1.5s for 1.3 GiB to come back".
- **Pre-existing:** the `sp1-server-prewarm` panic after the respawn (`builder.rs:117`). The rows are
  unaffected.

### c. 10-minute soak: PASS (proxy)

`c-soak` ran the claim sim with UNCLAIMED=2 and JOBS=24. It took 9 min 38 s from the first log line to
the last proof, and 633 s in all with the idle hold.
- **Jobs:** 2 measured and not claimed, plus 24 claimed (simulated) and proved.
- **Verifier:** 24/24 proofs accepted, and all 72 negative controls reverted.
- **No refusal:** 26 of 26 charges were admitted at the level.
- **Level:** "none -> 2^28" at the start, and it stayed there.
- **Proof wall times:** 15.6-19.7 s, plus one 25.2 s. In the worker: 14.5-15.3 s. The last proof's
  66.6 s includes the idle probe's hold.
- **Peaks:** SP1 group 18.88 GiB; SP1 worker group 7.54 GiB; free + inactive low 12.96 GiB.
- **No WARN or ERROR** from the dispatcher, apart from the usual `nvidia-smi` line. No panic.
- **Idle trim** (`tools/idle-probe.py` stop B, a 50 s hold after the last proof):
  - The server's log: "metal-idle-trim: after 30.2 s idle, 1 key(s) held; released 0.00 GiB; …
    phys_footprint 5.32 -> 5.32 GiB".
  - The probe read the server at 5.32 GiB throughout. Free + inactive was 24.89-24.91 GiB, with the
    measure worker cold and the RISC Zero worker idle at 2.22 GiB.
  - As in round 2, a claim-path server is already at about 5.3 GiB when its Groth16 wrap ends.
- **The starvation WARN** lives in `zkminer run`'s loop, which the claim sim does not run. There were
  no refusals, so it could not have fired. This is the same limit as round 2's soak.

### d. Simulated 32 GB and 24 GB: off by default, RISC Zero normal: PASS

The simulation is `ZKMINER_SP1_METAL_HOST_RAM_BYTES`. KS1A reads it in the miner and in the worker
alike, and names no other variable for it.

| | `d-bench-32g` (32G) | `d-bench-24g` (24G) |
|---|---|---|
| Header `Workers:` | `risc0:metal:0, sp1:generic (declined; see below)` | same |
| Header `SP1:` | "SP1 on Metal is off by default: … this Mac has 32 GiB (below 36 GiB); set ZKMINER_SP1_METAL=1 or prover.sp1_metal = true to turn it on" | the same with "24 GiB" |
| Discovery log | "… SP1 gets no slot on the Apple GPU" | same |
| rc, wall | 0, 259.5 s | 0, 260.3 s |
| RISC Zero zkop-mix; score | 68.02 s; 2.73 MzkOP/s | 67.95 s; 2.73 MzkOP/s |
| SP1 group peak | 0.00 GiB (no server) | 0.00 GiB |

`zkminer run`'s start-up line (`logs/reason-*.log`) was checked with a config that has a dead local
RPC (`127.0.0.1:9`) and no key. It exits at the config check right after that line, before any
request.
- 36G unset: "on by default … 36 GiB (at least 36 GiB)".
- 32G unset and 24G unset: "off by default … 32 GiB / 24 GiB (below 36 GiB) …".

**"RISC Zero mines normally"** is shown here by RISC Zero proving the whole benchmark suite with SP1
off. A claim loop with RISC Zero jobs needs a chain, so it was not run.

### e. The overrides: PASS

| Run | Setting | Result |
|---|---|---|
| `reason-36g-0` | `ZKMINER_SP1_METAL=0`, 36 GB | "SP1 on Metal is off (ZKMINER_SP1_METAL)" |
| `e-bench-off`* | `ZKMINER_SP1_METAL=0`, 36 GB | rc 0, 261.2 s. `sp1:generic (declined)`, `SP1: SP1 on Metal is off (ZKMINER_SP1_METAL)`. RISC Zero row only (zkop-mix 68.01 s). SP1 group 0.00 GiB |
| `reason-24g-1` | `=1`, 24G | "SP1 on Metal is on (ZKMINER_SP1_METAL)" |
| `e-24g-on-auto` | `=1`, 24G, `SP1_METAL_MAX_WORKING_SET_BYTES=16G`, `SP1_METAL_POOL_ARENA=0` (check 9's simulation) | **The worker declines at the handshake**, as in check 9: "this Mac can never have the 22.25 GiB free that the SP1 Metal server's smallest settings need … at most 22.10 GiB can be free … (RAM 24.00 GiB, wired by macOS 1.90 GiB, working set 16.00 GiB)". The dispatcher logs `DECLINED` and retries a fresh worker in 10 min. The claim sim then has only `risc0:metal:0` and stops at its SP1-slot assertion (rc 101, as in check 9) |
| `e-24g-on-f27` | as above, plus the operator's `SP1_METAL_TIER_SETTINGS=2^27` | **PASS**, rc 0, 75.2 s. Server "24 GB (minimum target)", budget 16.00 GiB. Charges 19.25 GiB, admitted at the level. Proofs 26.7 and 27.0 s wall, both accepted, and all 6 negative controls reverted. SP1 group peak 18.47 GiB; `metal-mem` lifetime max 11.94 GiB. The SDK logged its "only 4 GiB … Groth16 CPU helper … will likely be OOM-killed" line twice, as in check 9. The helper was not killed here, because this Mac has 36 GB behind it |

Check 9's numbers moved a little: "at most 22.10 GiB can be free" here, against 22.21 GiB in round 1.
The wired figure read now is 1.90 GiB.

### f. Check 5, the TUI `[b]`

**How it was driven.** `tools/tui.sh` runs `zkminer run --mock` under exclusive `gpu-run --huge`,
sampled by `run-sampled.py`, with a 160×50 pty from `/usr/bin/expect` (`tools/tui.exp`).
- `--mock` is `zkminer run`'s simulated marketplace: no chain and no wallet. Its worker pool is the
  real one (`discover_and_spawn`).
- Its `[b]` is the TUI's own `PostKeyAction::RebenchmarkAll`, which reaches the dispatcher's real
  benchmark paths (`metal_benchmark_alone`, `sp1_benchmark_clean_level`).
- The driver:
  1. waits;
  2. presses `5` (the Benchmark screen) and then `b`;
  3. waits for `~/.zkminer/benchmarks.json` to be rewritten;
  4. quits with `q`.
- The TUI's file log is copied to `<run>.tuilog`. It runs at the default filter, and the TUI drops
  worker stderr by design.
- So in f2 and f3 the SP1 level was read from the worker's own state record: a 0.5 s poll of `TMPDIR`
  into `<run>.levels`.
- **The degraded level** (f2, f3) was made with the ZS11/ZS12 hog: 5.66 GiB of incompressible memory
  held while the session started, which left about 24.2 GiB. It was ended 25 s later.

**Finding: one `[b]` runs the whole GPU suite twice.** `run_full_benchmark` first calls
`benchmark::run_benchmark`, which proves every program on both backends ("Got 12 benchmark results",
saved). It then calls `run_streaming_gpu_benchmark`, which proves them all again and saves again.
- With both backends, one `[b]` therefore takes 395 + 400-410 s (f1, f2); SP1 alone takes 140 + 140 s
  (f3).
- A second `[b]` pressed during the second pass is ignored (`benchmark_running`); f1's second press
  was.
- This is pre-existing TUI code, not KS1A's, and the results are right. It is reported for the owner.

| Session | Setup | What `[b]` did (TUI log, level records, samples) | Result |
|---|---|---|---|
| **f1** `f1-tui` | both backends, no hog. SP1 prewarmed and trimmed (SP1 group 4.85 GiB, RISC Zero idle 2.3 GiB) when `b` was pressed at t 78 s | Pass 1 at 19:23:03 UTC: `risc0:metal:0: recycling sp1:metal:0's idle worker to give this proof the unified memory for this benchmark it is holding`, then `waited 1.0s for 0.0 GiB to come back`. RISC Zero ran alone, then SP1. Saved after 395 s. Pass 2 the same, saved after 410 s. Both passes: "GPU0 Apple M5 Max / sp1 → 3.8M cycles/sec" | **SP1 row at 2^28.** The saved SP1 row's `host_peak_bytes` is 23622320128, which is 2^28's 22.0 GiB charge (2^27's would be 22011772928). The SP1 group peaked at 21.12 / 21.20 GiB per pass, 2^28's figure in `b-bench-1`. The last state record says `level=2^28 … reason=the first server start chose it`. **Overlap during the benchmark: 0 of 1551 samples** (t 78-887 s). RISC Zero over 1 GiB at 78-332 s and 474-747 s; SP1 at 338-472 s and 752-886 s. The only "both over 1 GiB" samples are before the `[b]` (t 4.7-77.9 s) and after it (t 890-894 s): the prewarmed idle SP1 server beside the idle RISC Zero worker, which is the design (as in the coexistence test) |
| **f2** `f2-tui-degraded` | both backends. Under the hog the first start chose 2^27, and the server start was then refused: `level=paused … 23.28 GiB usable (free + inactive), 23.47 GiB needed for the 2^27 settings`. The hog ended at t 25 s. SP1 was still paused (worker 0.03 GiB, no server) when `b` was pressed at t 58 s | `risc0:metal:0: recycling sp1:metal:0's idle worker … for this benchmark` killed the **paused** worker before RISC Zero ran. By SP1's turn, 4 min 15 s later, its record was older than `STALE_AFTER` (120 s, no live writer), so `sp1_benchmark_clean_level` found no fresh record and logged nothing. The respawn inherited nothing and sized itself from the memory free | **SP1 row at 2^28** (`host_peak_bytes` 23622320128; SP1 group 21.11 / 21.11 GiB per pass). **Overlap during the benchmark: 0** (t 58-850 s). See the finding below |
| **f3** `f3-tui-sp1only-degraded` | SP1 only (the RISC Zero worker was moved out of `provers/` for this session and put back after). Under the hog the first start chose 2^27, and the server ran at 2^27 (`level=2^27 … the first server start chose it`, heartbeats until 19:53:12). `b` pressed at t 48 s | `sp1:metal:0: the SP1 worker's level is 2^27 (the first server start chose it); restarting it clean for this benchmark, so it sizes itself from the memory free now`, then `Killing worker sp1 (PID 75873)` (and its `sp1-gpu-server`), then **`sp1:metal:0: waited 0.4s for 0.0 GiB to come back (30.4 -> 30.4 GiB available)`**. The new worker (pid 77459) recorded `level=2^28 … the first server start chose it` 1.4 s later. Saved after 140 s, and again after 140 s | **The clean-level kill of a live degraded worker, then the reclaim wait, ran live for the first time.** SP1 row at 2^28 in both passes. No RISC Zero group, so there was nothing to overlap. SP1 group peak 21.19 GiB |

**Finding: with both backends, a `[b]` never reaches the clean-level kill.**
- `metal_benchmark_alone` for RISC Zero, which always runs first, recycles the idle or paused SP1
  worker.
- The RISC Zero part then takes about 250 s, more than `STALE_AFTER`.
- So when SP1's turn comes, the degraded record is neither live nor fresh, and
  `sp1_benchmark_clean_level` does nothing (f2).
- The outcome is still right: the respawn has no level to inherit and sizes itself from the memory
  free now.
- But owner step 3's "if SP1 was degraded, the clean-level kill is followed by 'waited …'" can only
  appear when SP1 is benchmarked without RISC Zero before it: a Mac with SP1 only, as in f3.

**Not reached: `[b]` "right after a RISC Zero proof".** The mock market's proofs are simulated, so a
`zkminer run --mock` session never makes a RISC Zero proof outside the benchmark. A real `zkminer run`
needs the chain, which these runs do not touch. f2 covers the state a RISC Zero proof can leave behind
(SP1 paused for memory), made with a hog instead.

## Open issues

- **The claim sim's switch assertion** (`sp1_metal_claim_sim.rs:227`) requires `ZKMINER_SP1_METAL=1`,
  so it fails on the shipped default. It needs to accept "unset", for example when the RAM default is
  on. This phase used a scratch build (`claim-sim-default.patch`). The coexistence test's docs say the
  same ("SP1 on (`ZKMINER_SP1_METAL=1`)"), but that test has no such assertion.
- **The default starts 2^27 on a 36 GB Mac that has about 5-6 GiB in use** (`a-claim-u2j3-try1`: 24.49
  against 24.99 GiB usable). This is by design (ZS3), and those charges, proofs and verifies all passed.
  It means the 11.3 s figure assumes a quiet Mac.
- **`[b]` proves the suite twice** (`run_full_benchmark`), so one press takes about 13-14 minutes with
  both backends. This is pre-existing.
- **With both backends, `[b]` cannot reach `sp1_benchmark_clean_level`'s kill** (f2, above). It was
  exercised live only with SP1 alone (f3). The "waited" line there reported 0.0 GiB returned: the
  2^27 server had been trimmed and its pages were already counted as available.
- **The starvation WARN** is still unexercised live. It lives in `zkminer run`'s loop, which needs a
  chain, and the claim-sim soak had no refusals.
- **An unparsable `ZKMINER_SP1_METAL_HOST_RAM_BYTES` is ignored silently** (minor). A value such as
  `"24G ZKMINER_SP1_METAL=1"`, which a shell quoting slip produced here, left the real 36 GiB in
  force with no warning. It can only lower the figure, so this errs toward the real RAM.
- **Carried from KS1A and round 2, unchanged:**
  - the kit text and its checks still say "off by default";
  - the default checks RAM, not the chip;
  - 32 GB and 24 GB stay off until real Macs pass;
  - the `sp1-server-prewarm` panic after a respawn;
  - `CPU_PROVER_BYTES` (7.25 GiB) is below the measured SP1 worker-group peak (7.50-7.54 GiB here).

## Owner steps

1. **Check 5, the case left over:** in a real `zkminer run` TUI on a 36 GB+ Mac with both backends,
   press `[b]` within a minute of a RISC Zero proof ending. Expect:
   - `risc0:metal:0: recycling sp1:metal:0's idle worker … for this benchmark` and its "waited" line;
   - the SP1 row at 2^28;
   - no "restarting it clean" line (f2 explains why).

   To see the clean-level kill itself, do the same on a Mac where SP1 is the only installed backend.
2. **Decide whether `[b]` should prove the suite once** (`run_full_benchmark`).
3. **Fix the claim sim's assertion** for the default (above).
4. The earlier owner steps (a real 24 GB Mac, a 32 GB Mac, other chips) are unchanged.

## How to rerun

```bash
R=/Users/user/zkminer/scratch/sp1/W8pre/RUNS; W=/Users/user/zkminer/zk-miner-wt-sp1
source /Users/user/zkminer/env.sh; cd $W            # at 5d72ff3a
make -f Makefile.mac mac-build-sp1-worker           # SP1 worker (local fork at deps/sp1-metal)
git apply $R/tools/claim-sim-default.patch && CARGO_TARGET_DIR=$W/target cargo test --offline --locked \
  --release -p zkminer-cli --test sp1_metal_claim_sim --no-run; git checkout crates/zkminer-cli/tests/sp1_metal_claim_sim.rs
# HOME: cp -c -R ../../W7/KS1R/home $R/home; server-it1 over home/.zkminer/provers and home/.sp1/bin;
#       target/release/zkminer and target/sp1/release/zkminer-prove-sp1 into home/.zkminer
$R/tools/claim.sh a-claim-u2j3 ZKMINER_TEST_SP1_UNCLAIMED=2 ZKMINER_TEST_SP1_JOBS=3
$R/tools/bench.sh b-bench-1;  python3 -I $R/tools/overlap.py $R/logs/b-bench-1.samples
python3 -I $R/tools/idle-probe.py $R/logs/c-soak 23 50 0 > $R/logs/c-soak.idleprobe &
$R/tools/claim.sh c-soak ZKMINER_TEST_SP1_UNCLAIMED=2 ZKMINER_TEST_SP1_JOBS=24
$R/tools/bench.sh d-bench-32g ZKMINER_SP1_METAL_HOST_RAM_BYTES=32G    # and 24G
$R/tools/bench.sh e-bench-off ZKMINER_SP1_METAL=0
$R/tools/claim.sh e-24g-on-auto ZKMINER_SP1_METAL=1 ZKMINER_SP1_METAL_HOST_RAM_BYTES=24G \
  SP1_METAL_MAX_WORKING_SET_BYTES=16G SP1_METAL_POOL_ARENA=0 ZKMINER_TEST_SP1_UNCLAIMED=1 ZKMINER_TEST_SP1_JOBS=2
#   ... and e-24g-on-f27 with SP1_METAL_TIER_SETTINGS=2^27 added
$R/tools/tui.sh f1-tui -- sleep:15 startup:900 sleep:60 key:5 sleep:3 key:b bench:900 sleep:5 key:b bench:900 sleep:5 quit
HOG_GIB=5.66 $R/tools/tui.sh f2-tui-degraded -- sleep:25 killhog sleep:30 key:5 sleep:3 key:b bench:900 bench:900 sleep:5 quit
# f3: move home/.zkminer/provers/zkminer-prove-risc0-metal aside first, put it back after
HOG_GIB=5.66 $R/tools/tui.sh f3-tui-sp1only-degraded -- sleep:25 killhog sleep:20 key:5 sleep:3 key:b bench:600 bench:600 sleep:5 quit
$R/tools/scan.sh <run>
```

Size `HOG_GIB` as the available memory less about 24.2 GiB (`logs/f*.pre`).

## Linux, Windows, CI, disk

- **Code:** none changed, and this note is the only file added. Linux and Windows are untouched. The
  SP1 fork was not edited. The claim-sim patch was applied only for a scratch build and then reverted;
  the worktree is clean. The extra test binary that build left in `target/release/deps` was deleted.
- **CI:** `.github/workflows` is untouched, so the TEMPORARY CI skip lines are as they were.
- **Disk:** 53 GiB free before the runs and after. The worker build reused `target/sp1`.
- **Cleanup:** the HOME clone (`RUNS/home`, 0.9 GB) was deleted after this note. `logs/`, `tools/`,
  `bin/` and `binaries.sha256` are kept.
