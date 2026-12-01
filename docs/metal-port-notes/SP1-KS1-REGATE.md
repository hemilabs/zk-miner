# SP1-KS1-REGATE: the KS1 re-gate after F1/G1 (ZS13, ZS13b), Wave 7

This note records the nine re-gate checks from `scratch/sp1/F1G1-review/REPORT.md` ("Re-gate checks"),
run on the 36 GB M5 Max with KS1 forced on for each run only (`ZKMINER_SP1_METAL=1`). The owner's
decisions are in `DECISIONS.md`, with amendment 1b. Check 4's SP1 figure is 12.0 s at 2^28, not
18.52 s (decision of 2026-11-30).

**KS1 stays OFF in code.** `SP1_METAL_DEFAULT_ENABLED = false`
(`crates/zkminer-prover-protocol/src/types.rs:952`) is unchanged. This note is the only file this
re-gate adds. No code, test or workflow file was changed, and nothing was pushed.

Scratch, tools and logs: `/Users/user/zkminer/scratch/sp1/W7/KS1R/` (`logs/<run>.{out,err,plain,samples,summary}`).

**Round 2 (after IT1)**, at the end of this note, re-ran checks 2, 3, 4, 7a and 8. It used the server
with IT1 (fork `a0350e139`) and zk-miner `ea6317cd` (ZS14), and added the idle check and a measured
F1 margin. The sections from "What was gated" to "9. 24 GB tier" are round 1. The recommendation
section ("Can KS1 turn on?") is updated for round 2.

## What was gated

| Part | Version | Notes |
|---|---|---|
| zk-miner | `sp1-metal-int` at `f5258d1b` (ZS13 and ZS13b merged). The branch is now at `884ff5f8`, which adds only a docs paragraph to `SP1-ZS13b.md` | `zkminer` and the release test binaries were built by the ZS13b merge gate from `f5258d1b`, in this worktree's `target/` |
| SP1 server | fork `zkminer/metal` at `f76993bf8` (W7 merge of LH1, O5, WH1 and O3). The fork tip `85e6316e9` is the same code plus docs | `scratch/sp1/W7/GATE/bin/server-new`, the W7 gate's binary (sha1 `5d33ca20…`). `--capabilities`: `backend=metal`, `tier-settings=2^27,2^28,auto`, `commit=f76993bf8…`, minos 26.0 |
| **IT1 (idle trim)** | **not merged** | Its strict `metal_policy_arms` test failed on one comment (`merge-IT1.log`). **Owner decision 8 ("land idle-trim before the KS1 re-gate") is therefore not met.** These checks ran without the trim |
| SP1 worker | ZS13b fix round 1's `zkminer-prove-sp1` (SDK at fork `96d2f582a`) | Its source is unchanged in fix round 2 and in the merge. Every fork change from `acde45312` to `85e6316e9` is under `sp1-gpu/`, which is the server side, so the worker's SDK is unaffected |
| RISC Zero worker | `0d0ee0fc…` (unchanged since W4b) | |

sha256 hashes are in `KS1R/binaries.sha256`:
- server `fc58daa9…`;
- `zkminer` `33bfcbda…`;
- `sp1_metal_claim_sim` `f552f7c4…`;
- `sp1_metal_coexistence_live` `f8e25db0…`;
- SP1 worker `25283b51…`.

The HOME is an APFS clone of ZS13b's. The circuits and extensions are symlinked, so nothing was
downloaded. Each run used a clean environment (`tools/clean.sh`).

Every GPU run used exclusive `gpu-run --huge --no-budget`, with memguard running and one heavy SP1
process at a time. The unit tests and the small-Mac tests ran under `gpu-run --light`. The Mac was
quiet: no other agent's GPU job and no `rustc` were running. The 1-minute load was 1.4-3.3 at the
start of each run, and every run took the lock at once with 29.4-31.7 GiB available.

## Results

| # | Check | Result |
|---|---|---|
| 1 | Unit tests | **PASS** |
| 2 | Claim sim UNCLAIMED=2 JOBS=3, default cap | **PASS** |
| 3 | Claim with both backends (3 SP1 + 1 RISC Zero job): no SP1 measurement evicts the SP1 server | **PARTIAL.** No tool runs this exact mix. The live coexistence test **fails at a stale assertion**, a test defect described below |
| 4 | `zkminer benchmark` 3×: rc 0, both rows, SP1 within ±5 % of 12.0 s, no pause or memguard action, no overlap | **PASS**, with a footnote: SP1 ran 11.31-11.33 s, which is −5.6 % against 12.0 s. That is faster than the band, and matches the W7 gate's 11.30 s for this server |
| 5 | TUI `[b]` with SP1 warm, and right after RISC Zero proving | **NOT RUN**: it needs an interactive TUI on a live `zkminer run` session |
| 6 | A benchmark followed by a claim | **PASS** (two processes, 5 s apart) |
| 7 | A 4 GiB heavy-trace guest at 2^28 within its charge; a ~5 GiB guest refused, then skipped | **PARTIAL.** The heavy trace (ecdsa-verify) is within its charge. No 4-5 GiB guest exists, and the refusal path could not be produced with the guests there are |
| 8 | 30-minute SP1-only soak, no starvation WARN | **PASS** as a proxy: 5 back-to-back claim-sim processes, 30.5 min, 77 proofs, 0 refusals |
| 9 | 24 GB Mac | **REQUIRED, not done.** The simulated 16 GiB-budget path runs as far as it can (below). **A real 24 GB Mac must pass before KS1 can turn on for 24 GB Macs** (decision 9) |

### 1. Unit tests: PASS

Logs: `logs/c1-unit-prover.log` and `logs/c1-unit-cli.log`, at `f5258d1b`.
- `zkminer-prover --features testing --lib` (`gpu-run --light`): **406 passed**, 0 failed, 1 ignored.
- `zkminer-cli --bin zkminer`: **216 passed**.

Each item check 1 asks for passes by name:

| Asked for | Test |
|---|---|
| Cap values per platform | `sp1_measure_cap_is_4_gib_on_every_mac`, `the_platform_cap_follows_its_own_rule`, `the_operator_can_only_lower_the_sp1_measure_cap` |
| The charge function | `the_sp1_measure_charge_adds_the_cpu_prover_only_on_a_cold_mac_worker`, `every_sp1_measure_charge_uses_the_charge_function` |
| The planner | `the_mac_sp1_measure_plan_takes_the_smallest_set_and_the_sp1_server_last` |
| A busy measure worker does not block, and nothing evicted means no wait | `a_busy_measure_worker_does_not_block_the_benchmark_eviction`, `a_busy_other_backend_worker_fails_the_benchmark`, `metal_benchmark_alone_on_a_stub_pool` |
| The state-file reset rules | `the_sp1_benchmark_level_reset_rules`, `a_stale_sp1_level_is_cleared_before_a_benchmark`, `the_2p28_table_fit` |
| Both benchmark paths | `both_benchmark_paths_run_alone_on_a_mac` |
| The cap room under the charge (ZS13b form) | `the_mac_measure_cap_room_under_the_proof_charge` |
| ZS13b | `the_dispatcher_admits_only_what_the_worker_starts`, `the_guest_inclusive_charge_is_the_figure_plus_the_whole_guest` |
| One measure worker | `the_sp1_measure_pool_is_one_worker_on_a_mac` |
| Starvation | `measure_starvation_warns_after_five_minutes_then_every_ten`, `…_is_reset_by_a_quiet_spell`, `…_is_tracked_per_backend` |

### 2. Claim sim, UNCLAIMED=2 JOBS=3: PASS

Logs: `logs/c2-claim-u2j3.*`.
- **Result:** rc 0, 79.2 s.
- **Workers:** both backends connected. SP1 started "none -> 2^28" and stayed there.
- **Measurement:** the programId was derived on the measure worker in 7.1 s. 5 jobs were measured:
  1.0 s warm, and 6.1-6.2 s cold after a proof.
- **Charges:** every job's proof charge was 22.00-22.01 GiB (guests 32 KiB-8.4 MiB) and was admitted
  at the level.
- **Proofs:** 3 claimed (simulated) and proved in 16.7 / 16.2 / 16.5 s wall. The pinned v6.1.0
  verifier accepted each proof, and all 3 negative controls reverted.
- **No measurement refusal at all.** Nothing evicted the SP1 server for a measurement. The only
  recycles were the proof recycling the idle measure worker (ZS11, by design).
- **Peaks:**
  - SP1 group 18.72 GiB;
  - SP1 worker group 7.50 GiB;
  - free + inactive low 13.99 GiB.
- **memguard:** no action.

### 3. Both backends: PARTIAL, and the live test fails at a stale assertion

Two pieces of evidence:
- **The claim sim with both backends installed**, from checks 2, 6, 7 and 8 together:
  - 98 SP1 jobs measured with the RISC Zero worker up (2.2 GiB idle) and the SP1 server warm or
    prewarmed;
  - no SP1 measurement was refused;
  - no SP1 measurement evicted the SP1 server.

  The claim sim has no RISC Zero job, so the "1 RISC Zero job" part of the check is not covered.
- **`sp1_metal_coexistence_live`** (ZS11, `tools/coexist.sh`, `logs/c3-coexist.*`), rc 101 after
  16.8 s:
  - **Phase B passed.** A 14.84 GiB hog left 4.83 GiB available. The claim gate admitted RISC Zero
    beside the idle prewarmed SP1 group (8.82 GiB). The dispatcher recycled the SP1 worker and its
    server, and RISC Zero then proved in 2.6 s. The SP1 group went to 0.00 GiB, and the two groups
    never held their memory together.
  - **Phase C did not start.** The test asserts `charge.at_2p27 == None` once the SP1 worker is
    down (`sp1_metal_coexistence_live.rs:218`), and that is false on the merged code:
    `Sp1ProofCharge { want: 23622385664, at_2p27: Some(22011772928), guest: 65536 }`.
  - **Why this is a test defect, not a product fault.** ZS13b fix round 2 made "no live record on a
    working set of at least 24 GiB" a level that may fall back
    (`sp1_metal_may_fall_back`). So 2^28's charge (22.0 GiB) comes with a 2^27 fallback (20.5 GiB),
    which is the intended behaviour. The test's assertion and its comment ("there is no 2^27
    fallback") predate that change. ZS13b's note says the test was not re-run after fix round 2, and
    the merge gate only built it (`--no-run`).
  - Phases C, A and D (the SP1 proof recycling the idle RISC Zero worker, the deferred server start
    during a RISC Zero proof, and the pause and resume) were therefore **not exercised on the merged
    tip**. Their last live pass is ZS13b fix round 1, `f1-coexist-3`.
  - **Follow-up (open, small):** update the assertion to expect `at_2p27 == Some(..)` when the
    working set allows 2^28, then re-run the test. This re-gate changes no code.

### 4. `ZKMINER_SP1_METAL=1 zkminer benchmark` 3×: PASS, with a footnote on the band

| | run 1 | run 2 | run 3 |
|---|---|---|---|
| Logs | `logs/c4-bench-1.*` | `logs/c4-bench-2.*` | `logs/c4-bench-3.*` |
| rc, wall | 0, 398.8 s | 0, 418.7 s | 0, 411.8 s |
| Rows | RISC Zero and SP1 | RISC Zero and SP1 | RISC Zero and SP1 |
| SP1 level | 2^28 ("none -> 2^28") | 2^28 | 2^28 |
| SP1 zkop-mix STARK, 3 scored | 11.40 / 11.33 / 11.31 s | 11.39 / 11.31 / 11.29 s | 11.44 / 11.32 / 11.33 s |
| SP1 median | **11.33 s** (4.42 M c/s) | **11.31 s** (4.42 M c/s) | **11.33 s** (4.41 M c/s) |
| SP1 Groth16 wrap (chacha-mix, by difference) | 13.06 s | 13.92 s | 12.98 s |
| RISC Zero zkop-mix | 67.99 s | 67.88 s | 68.03 s |
| Score | 3.47 MzkOP/s | 3.48 MzkOP/s | 3.47 MzkOP/s |
| Samples with both groups over 1 GiB | **0** of 765 | **0** of 802 | **0** of 790 |
| RISC Zero over 1 GiB / SP1 over 1 GiB | t 1.1-257.2 / 262.4-395.3 s | 0.5-257.7 / 262.9-395.9 s | 0.5-257.5 / 275.5-408.3 s |
| SP1 group peak; server `metal-mem` lifetime max | 21.11; 21.22 GiB | 21.10; 21.21 GiB | 21.20; 21.23 GiB |
| Pause, memguard | none, none | none, none | none, none |

- **Order of events, every run:**
  1. The SP1 server is prewarmed at the handshake.
  2. `metal_benchmark_alone` recycles it about 2 s later, before the RISC Zero benchmark.
  3. RISC Zero runs alone.
  4. SP1 respawns with no inherited level and starts 2^28.
- `outside_sp1` was 0 in every sample.
- The startup overlap the ZS13 review saw did not occur here: the prewarmed server was recycled
  before it passed 1 GiB.
- **The band.** All 3 medians (11.31-11.33 s) are about 5.6 % faster than 12.0 s, so they sit just
  outside the ±5 % band, on the fast side. 12.0 s is the pre-W7 figure. The W7 merges (LH1, O5, WH1,
  O3) made the server 5.8 % faster: the W7 gate measured 11.300 s for this binary (fork PLAN E-W7-3).
  Against that figure the runs are +0.1 to +0.3 %. The check exists to catch a regression or a wrong
  tier, and neither happened, so it counts as a pass. **The expectation should move to 11.3 s**
  (owner item).
- **Pre-existing:** the `sp1-server-prewarm` thread panicked once after the SP1 respawn in runs 1 and
  3 (`builder.rs:117`, connection refused). The rows are unaffected, as in ZS13.

### 5. TUI `[b]`: NOT RUN

The TUI's `[b]` lives in a running `zkminer run` session, which needs a chain connection and a
prover configuration. This re-gate makes no chain requests and runs no claims, so the TUI could not
be driven here.

What exists instead:
- The unit tests cover both benchmark paths (`both_benchmark_paths_run_alone_on_a_mac`).
- They also cover the clean-level rules (`the_sp1_benchmark_level_reset_rules`).
- The CLI benchmark (check 4) runs the same `metal_benchmark_alone` helper.

`sp1_benchmark_clean_level`'s kill of a **live** degraded worker, and the reclaim wait added after
it, are still **never exercised live**. Only the TUI reaches them. Owner steps below.

### 6. A benchmark followed by a claim: PASS

`logs/c6-claim-after-bench.*`. The claim sim (UNCLAIMED=1, JOBS=2) started 5 s after benchmark run 3
ended, in the same HOME.
- **Result:** rc 0, 57.4 s.
- **Level:** SP1 started "none -> 2^28".
- **Measurement:** derivation 7.0 s; measurements 1.0 s and 6.2 s (cold); no refusal.
- **Proofs:** 19.6 s and 17.3 s wall, each accepted by the verifier, with the negative controls
  reverting. The charges were 22.00 GiB, admitted at the level.
- **Memory:** SP1 group peak 18.00 GiB. memguard took no action.
- **Limit:** this is two processes. One `zkminer run` process that benchmarks and then claims was
  not available without a chain.

### 7. Heavy trace within its charge: PARTIAL

**7a. ecdsa-verify at 2^28** (`logs/c7-ecdsa-j1.*`): **PASS**.
- **Measurement:** 15,266,346 cycles, guest peak 51,052,592 bytes.
- **Charge:** **22.05 GiB**, admitted at the level (2^27's would have been 20.55 GiB).
- **Proof:** proved at 2^28 in 25.7 s wall (24.6 s in the worker). The verifier accepted it, and the
  negative controls reverted.
- **Memory:** server `metal-mem` lifetime max **19.62 GiB**; sampled SP1 group peak 19.47 GiB. Both
  are within the charge, with 2.43 GiB to spare.
- **memguard paused the server for 5 s** ("fast wired growth", 05:56:54-05:56:59 local), as in
  ZS13b's ecdsa runs. The wall time includes that pause.

**7b. The 4 GiB guest and the over-cap refusal: NOT DEMONSTRATED.**
- No guest in `fixtures/sp1/elf` allocates GiBs, and guests cannot be built on this Mac (D4).
- I tried to produce a job-level refusal by lowering the cap with `ZKMINER_SP1_MEASURE_PEAK_BYTES`
  (it can only lower the cap) and measuring ecdsa-verify:
  - **16 MiB** (`logs/c7b-ecdsa-over-cap.*`): the measure worker's own executor canary,
    fibonacci(300), failed with "SP1 program consumes too much memory". The worker then **declined
    SP1 for the slot** (exit 78), and the derivation failed. This is a worker decline, not a job
    refusal.
  - **24 MiB and 40 MiB** (`…-24m`, `…-40m`): ecdsa-verify was measured and proved. Its executor
    count is under 24 MiB, although its reported `peak_host_bytes` is 48.7 MiB.
- So the in-band `TooMuchMemory` limit (the portable executor counts touched 8-byte words) and the
  guest figure ZS13b charges (`peak_host_bytes`, the worker's footprint growth) are **different
  quantities**. On these guests the charged figure is about 2× the counted one, which errs on the
  safe side.
- No unit test covers "an SP1 guest over the Mac cap fails its measurement, is struck, and after
  three strikes is not claimed". The general strike tests cover the run.rs rule
  (`wall_clock_timeout_strikes_bound_before_permanent_blacklist` and others).
- **Owner/CI item:** a large-memory SP1 guest fixture, about 3.9 GiB and about 4.5 GiB of touched
  memory, built in CI. Then 7 can run as written: the ~3.9 GiB guest at 2^28 within
  `22.0 + guest` GiB, and the ~4.5 GiB guest refused and skipped.

### 8. 30-minute SP1-only soak: PASS (proxy)

The rules cap each foreground run at 10 minutes, so the soak ran as 5 consecutive claim-sim
processes, with SP1 measurement and proving only (the RISC Zero worker idle):

| Run | Jobs (unclaimed + proved) | Wall | Proof wall times | Refusals | SP1 group peak | SP1 worker group peak |
|---|---|---|---|---|---|---|
| `c8-soak-1` | 2 + 16 | 370.0 s | 15.6-17.0 s | 0 | 19.55 GiB | 7.50 GiB |
| `c8-soak-2` | 2 + 17 | 400.3 s | 15.6-17.9 s | 0 | 18.95 GiB | 7.52 GiB |
| `c8-soak-3` | 2 + 17 | 402.7 s | 15.6-17.6 s | 0 | 19.40 GiB | 7.51 GiB |
| `c8-soak-4` | 2 + 17 | 417.6 s | 15.6-25.2 s | 0 | 19.04 GiB | 7.51 GiB |
| `c8-soak-5` | 2 + 10 | 238.3 s | 15.6-17.4 s | 0 | 19.31 GiB | 7.48 GiB |
| **Total** | **10 + 77** | **1828.9 s (30.5 min)** | | **0** | | |

- Every proof was accepted by the pinned verifier (77/77), and every negative control reverted.
- SP1 stayed at 2^28, with no pause and no panic. memguard took no action.
- The Mac never got low: free + inactive stayed at 11.67 GiB or more.
- **What the proxy does not cover:** the starvation WARN (`MeasureStarvation`) lives in `zkminer
  run`'s loop, which the claim sim does not run. A WARN needs 5 minutes of refusals, and there were
  none, so it could not have fired. The soak is also 5 dispatchers, not one held for 30 minutes.

### 9. 24 GB tier: a real 24 GB Mac is REQUIRED

Owner decision 9 holds: **KS1 stays off on 24 GB Macs until a real 24 GB Mac passes the re-gate.**
This is not a known gap. The simulated path below shows how far this Mac gets. The simulation used:
- `ZKMINER_SP1_METAL_HOST_RAM_BYTES=24G`;
- `SP1_METAL_MAX_WORKING_SET_BYTES=16G`;
- `SP1_METAL_POOL_ARENA=0`.

| Run | Result |
|---|---|
| `sp1_metal_small_mac` (`--ignored`, real worker, stand-in server, `logs/c9-small-mac.log`) | 4/4 pass. 16 and 18 GB are declined with D2's message. The 24 GB rule, the benchmark refusal and the memory report behave as specified |
| Claim sim, `auto` (`logs/c9-24gb-claim.*`) | **The SP1 worker declined at the handshake:** "this Mac can never have the 22.25 GiB free that the SP1 Metal server's smallest settings need … at most 22.21 GiB can be free". The claim sim then had no SP1 slot (rc 101, as expected) |
| Claim sim, operator-forced `SP1_METAL_TIER_SETTINGS=2^27` (`logs/c9-24gb-claim-f27.*`) | **PASS**, rc 0, 74.7 s. Server "24 GB (minimum target)", budget 16.00 GiB, arena off. Charges 19.25 GiB, admitted at the level. Proofs 27.0 s and 26.2 s wall, each accepted by the verifier. SP1 group peak 18.10 GiB |
| ecdsa-verify, forced 2^27 (`logs/c9-24gb-ecdsa-f27.*`) | **PASS**, rc 0. Charge **19.30 GiB** (19.25 GiB plus the 48.8 MiB guest). Server `metal-mem` lifetime max 15.39 GiB; sampled SP1 group peak (server and helper) 18.09 GiB, which is 1.21 GiB under the charge |

In the forced runs, the SDK logged twice: "only 4 GiB of memory is available, and the Groth16 CPU
helper needs ~13 GiB however its heap is limited; it will likely be OOM-killed". On this 36 GB Mac
the helper had real memory behind it. On a real 24 GB Mac it may not, which is exactly why the real
run is required.

The simulation cannot reproduce three things a 24 GB Mac has:
- its wired memory;
- its compressor behaviour;
- its free + inactive under a desktop load.

## Can KS1 turn on? (owner decision; recommendation only, updated after round 2)

**KS1 stays OFF in code either way.** `SP1_METAL_DEFAULT_ENABLED = false` is unchanged, and nothing
below changes it. This is a recommendation for the owner.

**Recommendation after round 2: yes for 36 GB and larger Macs, once the owner's check 5 (TUI `[b]`)
passes. No for 32 GB and 24 GB Macs until a real Mac of that size passes.**

Why 36 GB+ is ready on everything this Mac can run (details in "Round 2 (after IT1)" below):
1. **Decision 8 is met.** IT1 is merged in the fork (`235303d6f`; fork tip `a0350e139` with O3G),
   and round 2 ran on that server.
2. **Check 3 now passes.** ZS14 fixed the stale assertion. Phases B, C and A pass on the merged tip.
   Phase D (the pause and resume) has never run live on any round; a hog cannot set it up on a 36 GB
   Mac (SP1-ZS14.md). Its rule is unit-tested.
3. **Checks 2, 4, 7a and 8 pass again**, with the IT1 server and the zk-miner tip `ea6317cd`. Check 4
   is inside ±5 % of 11.3 s (medians 11.31-11.34 s).
4. **The F1 margin is large.** It was measured in round 2, not estimated: 13.9-14.1 GiB for a
   measurement on a warm measure worker, and 10.4-10.6 GiB for the cold one that follows each proof.
   REPORT.md estimated 0.2 GiB (3.7 GiB with the trim).
5. **The idle server holds 5.27-5.28 GiB** once idle past `SP1_METAL_IDLE_TRIM_SECS`. That is below
   the expected ~6.6 GiB.

What still has to happen before the constant changes, and who does it:
- **Owner: check 5** on a real `zkminer run` TUI session. It is the only path that reaches
  `sp1_benchmark_clean_level`'s kill of a live worker and the reclaim wait after it. Round 2 could not
  drive it (no chain). This is the one step left for 36 GB+.
- **Code: an "on for 36 GB+ only" default needs a small item.** KS1 is one boolean today. Turning it on
  for some Macs only needs a RAM-based default, for example "on when host RAM is at least 36 GB, unless
  the env or config says otherwise". The 24 GB and 32 GB rule then stays off without any change on
  those Macs. Linux and Windows do not read KS1.
- **Check 7b (a GiB-sized guest) does not block 36 GB+.** The ZS13b charge adds the guest's own
  measured memory, or 4 GiB when there is no measurement. A large guest is therefore charged more and
  is proved at 2^27, or waits. It never runs at a charge that leaves out the guest. The live evidence
  is still only for guests of about 50 MiB (ecdsa-verify: 19.49 GiB peak against a 22.05 GiB charge).
  The CI guest stays an owner/CI item.
- **32 GB: not yet.** No 32 GB Mac has run anything. A 32 GB Mac's 2^28 start needs 24.99 GiB, and its
  claim margins are unmeasured. Owner step 2.
- **24 GB: no** (decision 9). KS1 stays off on 24 GB Macs until a real 24 GB Mac passes the re-gate.
  Round 1's simulation (check 9) is not a substitute. Owner step 1.
- **Other Apple chips** (M1-M4, a plain M5, an M5 Pro): only an M5 Max has run. See SP1-ZS13.md's owner
  steps.

Round 1's recommendation was "not yet", for five reasons. Reasons 1 (IT1) and 2 (check 3) are now
closed. Reason 3 (check 5) is open as an owner step. Reason 4 (check 7b) is open but does not block
36 GB+, as explained above. Reason 5 (32 GB) is open as an owner step.

## Open issues

- **Closed in round 2:** IT1 not merged (decision 8; merged at fork `235303d6f`). Still open from IT1:
  the 16 GiB-tier first-proof-after-trim cost (+0.158 s against 0.1 s) and the
  `SP1_METAL_IDLE_TRIM_SECS=30` default. Both are owner decisions (fork E-W7-6 (a)).
- **Closed by ZS14:** the stale assertion at `sp1_metal_coexistence_live.rs:218` (check 3), and
  check 4's expectation, which moved from 12.0 s to 11.3 s.
- **`CPU_PROVER_BYTES`** (7.25 GiB) is still below the measured SP1 worker-group peak: 7.48-7.56 GiB
  in every run here (7.57 GiB in `c9-24gb-ecdsa-f27`). The group includes the prove worker's client,
  so the measure worker alone is not isolated. Still open from ZS13.
- **Two memory figures.** The Mac cap counts executor-touched words, while the ZS13b charge uses
  `peak_host_bytes` (footprint growth). For ecdsa-verify the counted figure is under 24 MiB and the
  charged figure is 48.7 MiB. Safe, but the docs call both "guest memory". Also, a cap set below
  about 16 MiB makes the canary fail and the worker decline SP1 entirely (exit 78), not refuse a job.
  That is reachable only through an operator's `ZKMINER_SP1_MEASURE_PEAK_BYTES`.
- **memguard "fast wired growth" pauses** (5 s) on every ecdsa-verify proof at 2^28: 3 here
  (`c7-ecdsa-j1`, `c7b-…-40m`, `c7b-…-24m`), and in ZS13b. They are harmless to the result. They do
  mean a heavy-trace SP1 proof briefly reaches about 19.3 GiB wired on this Mac, and the owner should
  know.
- **The pre-existing `sp1-server-prewarm` panic** after a respawn (benchmark runs 1 and 3). The rows
  are unaffected.
- **`metal_benchmark_alone` does nothing unless both Metal backends are present.** Decision 5's
  wording is broader. Still to be confirmed by the owner.

## Owner steps (owner hardware)

1. **A real 24 GB Mac (decision 9).** The same tools work with `S` pointing at a copy of this
   scratch:
   - `ZKMINER_SP1_METAL=1 zkminer benchmark` with both backends;
   - the claim sim with `ZKMINER_TEST_SP1_UNCLAIMED=2 ZKMINER_TEST_SP1_JOBS=3`;
   - the ecdsa-verify claim sim (`ZKMINER_TEST_SP1_GUEST=ecdsa-verify ZKMINER_TEST_SP1_FIB_N=10
     ZKMINER_TEST_SP1_JOBS=1`).

   Record for each:
   - the handshake verdict with `auto`;
   - the level;
   - the RESULT charge line;
   - the server's `metal-mem` lifetime max against the charge;
   - whether the Groth16 helper is OOM-killed;
   - free + inactive and swap during the Groth16 phase;
   - any measurement refusal longer than 60 s outside a proof.
2. **A 32 GB Mac:** the same runs, plus the 5-part soak (`claim.sh c8-soak-N
   ZKMINER_TEST_SP1_UNCLAIMED=2 ZKMINER_TEST_SP1_JOBS=17`).
3. **Check 5:** in a `zkminer run` TUI session with `ZKMINER_SP1_METAL=1`, press `[b]` once with SP1
   warm and once right after a RISC Zero proof. Confirm three things:
   - the SP1 row lands at 2^28;
   - the log shows "recycling … for this benchmark";
   - if SP1 was degraded, the clean-level kill is followed by "waited … for … to come back".
4. **M1-M4, a plain M5 or M5 Pro:** as in SP1-ZS13.md's owner steps.

## How to rerun

```bash
S=/Users/user/zkminer/scratch/sp1/W7/KS1R; W=/Users/user/zkminer/zk-miner-wt-sp1
source /Users/user/zkminer/env.sh; cd $W
~/zkminer/bin/gpu-run --light -- cargo test --offline --locked -p zkminer-prover --features testing --lib
cargo test --offline --locked -p zkminer-cli --bin zkminer
$S/tools/claim.sh c2-claim-u2j3 ZKMINER_TEST_SP1_UNCLAIMED=2 ZKMINER_TEST_SP1_JOBS=3
$S/tools/coexist.sh c3-coexist
$S/tools/bench.sh c4-bench-1          # x3; python3 -I $S/tools/overlap.py $S/logs/c4-bench-1.samples
$S/tools/claim.sh c6-claim-after-bench ZKMINER_TEST_SP1_UNCLAIMED=1 ZKMINER_TEST_SP1_JOBS=2
$S/tools/claim.sh c7-ecdsa-j1 ZKMINER_TEST_SP1_GUEST=ecdsa-verify ZKMINER_TEST_SP1_FIB_N=10 ZKMINER_TEST_SP1_JOBS=1
$S/tools/claim.sh c8-soak-1 ZKMINER_TEST_SP1_UNCLAIMED=2 ZKMINER_TEST_SP1_JOBS=16   # then -2..-5
ZKMINER_SP1_WORKER=$S/home/.zkminer/provers/zkminer-prove-sp1 ~/zkminer/bin/gpu-run --light -- \
  cargo test --offline --locked -p zkminer-prover --test sp1_metal_small_mac -- --ignored --test-threads=1
$S/tools/claim.sh c9-24gb-claim-f27 SP1_METAL_TIER_SETTINGS=2^27 ZKMINER_SP1_METAL_HOST_RAM_BYTES=24G \
  SP1_METAL_MAX_WORKING_SET_BYTES=16G SP1_METAL_POOL_ARENA=0 ZKMINER_TEST_SP1_UNCLAIMED=1 ZKMINER_TEST_SP1_JOBS=2
$S/tools/scan.sh <run>   # refusals, recycles, level, WARN/ERROR, panics, starvation, metal-mem max
```

## Linux, Windows, CI, disk

- **Code:** none changed. This note is the only file added. Linux and Windows behaviour is untouched.
  The cross-checks of `f5258d1b` are the ZS13b merge gate's (Linux x86_64 rc 0, Windows msvc rc 0;
  `merge-ZS13b.log`), and this docs-only commit does not change them.
- **CI:** `.github/workflows` is untouched, so the TEMPORARY CI skip lines are as they were.
- **Disk:** 64 GiB free before and after. No build ran, so no target directory was created.
  `scratch/sp1/W7/KS1R` is 0.9 GB (the HOME clone and the logs). The HOME can be deleted after the
  owner's review; keep `logs/` and `tools/`.

## Round 2 (after IT1)

Round 2 re-ran checks 2, 3, 4, 7a and 8 on the server with IT1 (decision 8). It also ran the idle check
and measured the F1 margin with KS1 on. The Mac was the same 36 GB M5 Max, and KS1 was forced on for
each run only (`ZKMINER_SP1_METAL=1`). **KS1 stays OFF in code.** This section and the recommendation
above are the only changes. No code, test or workflow file changed, and nothing was pushed.

Scratch, tools and logs: `/Users/user/zkminer/scratch/sp1/W7/KS1R2/` (`logs/<run>.{out,err,samples,summary}`,
`logs/<run>.idle{A,B}`, `logs/<run>.idleprobe`).

### What was gated (round 2)

| Part | Version | sha256 (`KS1R2/binaries.sha256`) |
|---|---|---|
| SP1 server | fork `zkminer/metal` at `a0350e139` (IT1 merged at `235303d6f`, O3G at `a0350e139`). `KS1R2/bin/server-it1`; `--capabilities`: `backend=metal`, `tier-settings=2^27,2^28,auto`, `commit=a0350e139e4d…` | `381be72b…` |
| zk-miner | `sp1-metal-int` at `ea6317cd` (ZS14 merged). `zkminer`, `sp1_metal_claim_sim` and `sp1_metal_coexistence_live` were built in release from this tip (`CARGO_TARGET_DIR=<worktree>/target`) | `zkminer` `33bfcbda…`, claim sim `f552f7c4…`: both byte-identical to round 1, because ZS14 changed only a test and docs. Coexistence test `11437901…` (ZS14's fixed test) |
| SP1 worker | unchanged from round 1. Every fork change from `85e6316e9` to `a0350e139` is under `sp1-gpu/` (the server), except one SDK test file | `25283b51…` |
| RISC Zero worker | unchanged | `0d0ee0fc…` |

- **The HOME** is an APFS clone of KS1R's, with the server replaced by `server-it1` in both
  `provers/` and `~/.sp1/bin`.
- **The tools** are KS1R's with their paths changed. `claim.sh` and `bench.sh` now also set
  `GPU_RUN_SP1_CEILING=0`. This has no effect on the run, because `clean.sh` clears the environment.
- **One new tool**, `tools/idle-probe.py`, for the idle check and the margin (below).

**Conditions.**
- Every GPU run used exclusive `gpu-run --huge --no-budget`, with memguard running and one heavy SP1
  process at a time.
- No other agent's GPU job, `rustc` or `sp1-gpu-server` ran during the runs.
- Every run took the lock at once, with 27.6-31.4 GiB available.
- The 1-minute load at the start of each run was 1.4-4.0. The exception was `c4-bench-3`, at 6.6: it
  started right after `c4-bench-2` ended, and its figures match runs 1 and 2.

### Results (round 2)

| # | Check | Result |
|---|---|---|
| 2 | Claim sim UNCLAIMED=2 JOBS=3, default cap | **PASS** |
| 3 | `sp1_metal_coexistence_live` (ZS14's fixed test), all phases | **PASS** for start, B, C, A and A2. D is **NOT EXERCISED**, as in every earlier run (SP1 did not pause under the hog). The test reports this and passes by design |
| 4 | `zkminer benchmark` 3×: SP1 within ±5 % of 11.3 s, no overlap | **PASS.** SP1 medians 11.34 / 11.31 / 11.33 s (+0.1 to +0.4 %); 0 samples with both groups over 1 GiB |
| 7a | ecdsa-verify at 2^28 within its charge | **PASS.** Server `metal-mem` lifetime max 19.49 GiB against the 22.05 GiB charge |
| 8 | 30-minute soak proxy, 5 processes | **PASS.** 10 + 77 jobs, 77/77 proofs accepted, 0 refusals |
| idle | SP1 server `phys_footprint` once idle past `SP1_METAL_IDLE_TRIM_SECS` (30 s), after each soak process | **5.27-5.28 GiB**, measured in 4 of the 5 processes. This is below the ~6.6 GiB expected; why is explained below |
| F1 | F1 margin with KS1 on (REPORT.md) | **13.88 / 14.12 GiB** (warm measure worker). **10.43-10.63 GiB** (cold measure worker after a proof) |

Checks 1, 5, 6, 7b and 9 were not re-run. Check 1 was round 1's, and only a test file changed since
(ZS14 ran that test). Check 5 and check 9 need owner hardware or a live session. 7b has no guest.
Check 6 was not asked for.

#### Check 2: PASS (`logs/c2-claim-u2j3.*`)

- **Result:** rc 0.
- **Wall:** 126.3 s, of which about 50 s was the first version of the idle probe holding the test
  process after its shutdown had started. That probe version was replaced (see the idle check). From
  the first log line to the shutdown took 72.8 s.
- **Level:** SP1 started "none -> 2^28" and stayed there.
- **Measurement:** the programId was derived in 7.1 s. 5 jobs were measured: 1.0 s warm, and 6.2 s
  cold after a proof.
- **Charges:** every job's proof charge was 22.00-22.01 GiB (guests 32 KiB-7.5 MiB), admitted at the
  level.
- **Proofs:** 3 claimed (simulated) and proved in 15.8 / 15.9 / 16.1 s wall. The pinned v6.1.0
  verifier accepted all 3, and all 9 negative controls reverted.
- **No measurement refusal.** The only recycles were the proof recycling the idle measure worker
  (ZS11, by design).
- **The prewarm trim:** the prewarmed server trimmed itself 1.2 s after its probe key went
  ("phys_footprint 8.70 -> 4.82 GiB"). The first proof's refill created 10 buffers (0.15 GiB).
- **Peaks:**
  - SP1 group 18.08 GiB;
  - SP1 worker group 7.50 GiB;
  - free + inactive low 12.67 GiB.
- **memguard:** no action.

#### Check 3: PASS for B, C and A; D not exercised (`logs/c3-coexist.*`)

rc 0, 244.7 s.

| Phase | What happened |
|---|---|
| Start | The SP1 group was prewarmed at 8.84 GiB after 13.9 s and held 4.84 GiB once settled (the IT1 trim) |
| **B: PASS** | A hog of 18.92 GiB left 4.67 GiB available, and RISC Zero wanted 6.00 GiB. Without recycling the proof would be refused, and the claim gate admitted it. The idle SP1 worker was recycled (pid 84850 -> 0, group 0.00 GiB), and RISC Zero proved in 2.9 s |
| **C: PASS** | The charge was `Sp1ProofCharge { want: 23622385664, at_2p27: Some(22011772928), guest: 65536 }`, and a fallback was expected. A 5.00 GiB hog left 23.96 GiB available. Without recycling the proof would be refused. The idle RISC Zero worker (2.28 GiB) was recycled (pid 84849 -> 0). SP1 proved in 22.1 s, with a 356-byte seal |
| **A: PASS** | The SP1 warm-up during the RISC Zero proof (fib 1,500,000, 20.3 s) started no server. The SP1 group's maximum during the proof was 0.01 GiB. The worker logged "2^28 -> paused: 2^28 no longer fits" while RISC Zero held 12.20 GiB, then "SP1 server prewarm (after the RISC Zero work ended) not started: paused for memory" |
| **A2: PASS** | 70 s after the RISC Zero proof, the SP1 group was prewarmed again at 4.84 GiB. Nothing was recycled |
| **D: NOT EXERCISED** | With a 5.31 GiB hog, SP1 did not pause, so nothing was recycled. Same as ZS11, ZS13b and ZS14 (SP1-ZS14.md explains why a hog cannot set D up on 36 GB) |

- **Peaks:**
  - SP1 group 17.74 GiB;
  - RISC Zero worker 12.21 GiB;
  - `outside_sp1` 0.00 GiB.
- **No panic.**
- **The sampler's "both groups over 1 GiB" count does not apply here.** The test keeps an idle RISC
  Zero worker (2.2 GiB) beside the SP1 group by design. The test's own phase assertions are the
  check.

#### Check 4: PASS

| | run 1 | run 2 | run 3 |
|---|---|---|---|
| Logs | `logs/c4-bench-1.*` | `logs/c4-bench-2.*` | `logs/c4-bench-3.*` |
| rc, wall | 0, 399.6 s | 0, 405.8 s | 0, 398.8 s |
| Rows | RISC Zero and SP1 | RISC Zero and SP1 | RISC Zero and SP1 |
| SP1 level | 2^28 ("none -> 2^28") | 2^28 | 2^28 |
| SP1 zkop-mix STARK, 3 scored | 11.44 / 11.34 / 11.32 s | 11.41 / 11.31 / 11.31 s | 11.40 / 11.33 / 11.32 s |
| SP1 median (against 11.3 s) | **11.34 s** (+0.4 %; 4.41 M c/s) | **11.31 s** (+0.1 %; 4.42 M c/s) | **11.33 s** (+0.3 %; 4.41 M c/s) |
| SP1 Groth16 wrap (chacha-mix, by difference) | 12.97 s | 13.21 s | 12.46 s |
| RISC Zero zkop-mix | 67.88 s | 67.93 s | 68.11 s |
| Score | 3.47 MzkOP/s | 3.48 MzkOP/s | 3.47 MzkOP/s |
| Samples with both groups over 1 GiB | **0** of 767 | **0** of 779 | **0** of 765 |
| RISC Zero over 1 GiB / SP1 over 1 GiB | t 1.1-258.1 / 262.9-396.2 s | 0.5-256.9 / 262.1-394.9 s | 0.5-257.3 / 262.6-395.1 s |
| SP1 group peak; server `metal-mem` lifetime max | 21.17; 21.22 GiB | 21.21; 21.22 GiB | 21.21; 21.23 GiB |
| Pause, memguard | none, none | none, none | none, none |

- The band is 10.74-11.87 s, and every median is inside it.
- The order of events is the same as in round 1. The prewarmed server is recycled by
  `metal_benchmark_alone` before the RISC Zero benchmark. RISC Zero then runs alone, and SP1 respawns
  with no inherited level and starts 2^28.
- **Pre-existing:** the `sp1-server-prewarm` panic after the respawn (`builder.rs:117`) happened in
  runs 1 and 2. The rows are unaffected, as in round 1.

#### Check 7a: PASS (`logs/c7-ecdsa-j1.*`)

- **Result:** rc 0, 38.1 s.
- **Measurement:** 15,266,346 cycles, guest peak 51,150,896 bytes.
- **Charge:** **22.05 GiB**, admitted at the level (2^27's would have been 20.55 GiB).
- **Proof:** proved at 2^28 in 24.7 s wall (22.9 s in the worker). The verifier accepted it, and the
  3 negative controls reverted.
- **Memory:** server `metal-mem` lifetime max **19.49 GiB**; sampled SP1 group peak 19.35 GiB. Both
  are within the charge, with 2.56 GiB to spare (round 1: 19.62 GiB).
- **memguard paused the server for 5 s** ("fast wired growth", 08:35:39-08:35:44 local), as in every
  ecdsa-verify run at 2^28. This was memguard's only action in round 2.

#### Check 8: PASS (proxy; `logs/c8-soak-{1..5}.*`)

| Run | Jobs (unclaimed + proved) | Wall (with probe holds) | Proof wall, other jobs | Worker proof time | Refusals | SP1 group peak | SP1 worker group peak | free + inactive low |
|---|---|---|---|---|---|---|---|---|
| `c8-soak-1` | 2 + 16 | 426.1 s | 15.6-16.8 s | 14.1-15.7 s | 0 | 19.68 GiB | 7.50 GiB | 12.90 GiB |
| `c8-soak-2` | 2 + 17 | 452.5 s | 15.6-17.4 s | 14.2-15.5 s | 0 | 19.22 GiB | 7.50 GiB | 12.91 GiB |
| `c8-soak-3` | 2 + 17 | 451.7 s | 15.6-25.2 s | 14.2-15.3 s | 0 | 19.12 GiB | 7.53 GiB | 12.99 GiB |
| `c8-soak-4` | 2 + 17 | 492.6 s | 15.6-19.5 s | 14.3-15.2 s | 0 | 19.30 GiB | 7.50 GiB | 12.89 GiB |
| `c8-soak-5` | 2 + 10 | 325.8 s | 15.6-17.4 s | 14.3-15.2 s | 0 | 18.49 GiB | 7.52 GiB | 12.97 GiB |
| **Total** | **10 + 77** | **2148.7 s** | | **sum 1124 s** | **0** | | | |

- **Accepted:** 77/77 proofs by the pinned verifier, and all 231 negative controls reverted.
- **Level:** every process started "none -> 2^28" and stayed there, with no pause and no panic.
- **memguard:** no action.
- **The probe holds.** The idle probe held the test process for 40-90 s in each process (below), so
  the wall column includes about 320 s of holds. Without them the five processes took about 30.5
  minutes, the same as round 1.
- **The last proof's wall time** in runs 2-5 includes a probe hold (57.1-67.0 s), so the "other jobs"
  column leaves it out. The worker's own time for that proof is within the range shown.
- **Limits, as in round 1:** the starvation WARN lives in `zkminer run`'s loop, which the claim sim
  does not run. There were no refusals, so it could not have fired.

#### The idle check and the F1 margin

**How they were measured (`tools/idle-probe.py`).** The claim sim ends with `shutdown_all` right after
its last proof, so the server is never idle for 30 s on its own. The probe therefore pauses the test
process (the dispatcher) with SIGSTOP while its workers and the SP1 server keep running. Nothing is
sent to them while it is paused, and a SIGCONT lets the run finish normally. During each hold the
probe samples, every 1 s:
- `phys_footprint` of every process in the test's process tree;
- free + inactive + speculative from `vm_stat`.

There are two holds:
- **Stop A**, 40 s. It starts at the last job's measurement: the measure worker's "Execute … cycles
  in" line, about 0.9 s before the proof recycles that worker. At that point the measure worker is
  warm (its CPU prover is loaded), the SP1 server has been idle since the previous proof, and the RISC
  Zero worker is idle. This is the state REPORT.md's F1 margin describes.
- **Stop B**, 50 s. It starts at the last "Proof complete on sp1:metal:0". At that point the SP1
  server is idle with its key held, the measure worker is cold (the proof recycled it), and the RISC
  Zero worker is idle.

The server's own log confirms each trim:
"metal-idle-trim: after 30.1-30.2 s idle, 1 key(s) held; … phys_footprint 5.27 -> 5.27 GiB" (or
5.28 -> 5.28).

| Process | Stop | SP1 server `phys_footprint` (last 5 s) | SP1 workers | RISC Zero workers | free + inactive (last 5 s) |
|---|---|---|---|---|---|
| `c8-soak-1` | none | **not measured**: the first probe version missed the 0.44 s window between the last proof and the shutdown | | | |
| `c8-soak-2` | B | **5.27 GiB** | 0.04 GiB | 2.21 GiB | 24.73 GiB |
| `c8-soak-3` | A* | **5.27 GiB** | 0.05 GiB | 2.22 GiB | 24.66 GiB |
| `c8-soak-4` | A | **5.28 GiB** | 7.16 GiB (measure worker warm) | 2.22 GiB | **20.88 GiB** |
| `c8-soak-4` | B | **5.28 GiB** | 0.04 GiB | 2.22 GiB | 24.68 GiB |
| `c8-soak-5` | A | **5.28 GiB** | 7.17 GiB (measure worker warm) | 2.24 GiB | **21.12 GiB** |
| `c8-soak-5` | B | **5.28 GiB** | 0.04 GiB | 2.24 GiB | 24.88 GiB |

\* In `c8-soak-3` the probe's stop A still fired on the claim-gate line, which turned out to be after
the recycle had begun. The measure worker was already gone, so that row is an idle reading, not a
margin reading. Stop B did not fire because of a counting bug. Both were fixed before `c8-soak-4`.

**Why 5.27 GiB and not ~6.6 GiB.**
- IT1's ~6.6 GiB at 2^28 (fork IT1.md §3) is an idle server after **compressed** proofs (the V8
  bench).
- On the claim path every proof ends with the Groth16 wrap. After the wrap the server already
  releases its device caches, so it holds about 5.3 GiB the moment the proof ends: "metal-mem: proof
  Groth16 …; phys_footprint 5.26-5.29 GiB".
- The 30 s trim then releases 0.00 GiB. The round 1 soak logs (no IT1) show the same post-wrap figure,
  5.23-5.55 GiB.
- So on the claim path IT1's effect is the **prewarm** trim. The prewarmed server, which holds no
  key, goes from 8.70-8.81 GiB to 4.81-4.82 GiB 1.1-1.2 s after its probe key is destroyed (every
  run). Before IT1 it held about 8.8 GiB until the first proof.
- The 10.35 GiB idle figure that REPORT.md's 0.2 GiB margin estimate started from was never the claim
  path's idle state.

**The F1 margin with KS1 on.**
- **REPORT.md's definition:** free + inactive in the state above, less what a measurement with the
  CPU prover already loaded needs. That need is 7 GiB: the 4 GiB Mac measurement cap plus the 3 GiB
  host reserve (`DEFAULT_HOST_RESERVE_BYTES`).
- **Warm measure worker (stop A):** 20.88 − 7.00 = **13.88 GiB** (`c8-soak-4`) and 21.12 − 7.00 =
  **14.12 GiB** (`c8-soak-5`). REPORT.md had estimated about 0.2 GiB without the trim and about
  3.7 GiB with it.
- **Cold measure worker (stop B), the state every proof leaves:** the next measurement's charge is
  14.25 GiB (4 GiB cap + 7.25 GiB CPU prover + 3 GiB reserve). Against it, 24.68 − 14.25 =
  **10.43 GiB**, 24.73 − 14.25 = **10.48 GiB**, and 24.88 − 14.25 = **10.63 GiB**.
- **Limits.** This is a quiet 36 GB Mac with no desktop load: free + inactive is 31.4 GiB with
  nothing running. A user's apps come off these margins one for one. The margins are not measured on
  32 GB or 24 GB.

### Linux, Windows, CI, disk (round 2)

- **Code:** none changed. This section and the recommendation update are the only edits, so Linux and
  Windows behaviour is untouched. The SP1 fork was not edited.
- **CI:** `.github/workflows` is untouched, so the TEMPORARY CI skip lines are as they were.
- **Disk:** 63 GiB free before the build and after the runs. The build reused the worktree's
  `target/`, and no new target directory was created.
- **Cleanup:** the round 2 HOME clone (`KS1R2/home`, 0.9 GB) is deleted after this note. `logs/`,
  `tools/`, `bin/` and `binaries.sha256` are kept.

### How to rerun (round 2)

```bash
S=/Users/user/zkminer/scratch/sp1/W7/KS1R2; W=/Users/user/zkminer/zk-miner-wt-sp1
source /Users/user/zkminer/env.sh; cd $W; export CARGO_TARGET_DIR=$W/target
cargo build --offline --locked --release -p zkminer-cli --bin zkminer
cargo test --offline --locked --release -p zkminer-cli --test sp1_metal_claim_sim --no-run
cargo test --offline --locked --release -p zkminer-prover --test sp1_metal_coexistence_live --no-run
# HOME: cp -c -R ../KS1R/home $S/home; server-it1 over home/.zkminer/provers and home/.sp1/bin
$S/tools/claim.sh c2-claim-u2j3 ZKMINER_TEST_SP1_UNCLAIMED=2 ZKMINER_TEST_SP1_JOBS=3
$S/tools/coexist.sh c3-coexist
$S/tools/bench.sh c4-bench-1      # x3; python3 -I $S/tools/overlap.py $S/logs/c4-bench-1.samples
$S/tools/claim.sh c7-ecdsa-j1 ZKMINER_TEST_SP1_GUEST=ecdsa-verify ZKMINER_TEST_SP1_FIB_N=10 ZKMINER_TEST_SP1_JOBS=1
# soak with the idle probe: args = prefix, last job index, hold B, hold A, measurements (UNCLAIMED + JOBS)
python3 -I $S/tools/idle-probe.py $S/logs/c8-soak-4 16 50 40 19 > $S/logs/c8-soak-4.idleprobe &
$S/tools/claim.sh c8-soak-4 ZKMINER_TEST_SP1_UNCLAIMED=2 ZKMINER_TEST_SP1_JOBS=17
$S/tools/scan.sh <run>
```
