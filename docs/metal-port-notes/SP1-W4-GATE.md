# SP1-W4-GATE: the Wave 4 → Wave 5 gate (SP1 on Metal in zk-miner)

Date: 2026-11-24 (20:00–20:20 local, 03:00–03:20 UTC on 2026-11-25). Gate agent run, no push.

Trees checked:
- zk-miner `sp1-metal-int` at `70e25b4` (the ZS7 merge), worktree `/Users/user/zkminer/zk-miner-wt-sp1`.
- SP1 fork `zkminer/metal` at `bf7fa259a` (the Z0 merge), `/Users/user/zkminer/deps/sp1-metal`.

Logs: `/Users/user/zkminer/scratch/sp1/W4/GATE/`. Per-item merge logs: `scratch/sp1/W4/merge-<ID>.log`.

## Verdict: NOT PASSED

PLAN §6 states no W4→W5 gate, so this gate used the bullets the workflow gave. Six of the eleven bullets
pass. Three fail because ZS3 failed review and the items that depend on it were never run:

| Bullet | Why it fails |
|---|---|
| tier choice from available memory | ZS3 not merged |
| runtime adaptation | ZS3d not merged |
| coexistence with the RISC Zero Metal worker | ZS11 not merged |

One bullet passes only partly: the clean refusal below 24 GB. ZS3 and ZS12 are not merged, so zk-miner
itself does not refuse at the handshake; only the server refuses, at Setup.

The owner's tier-selection decision (2026-11-24) is therefore **not implemented** on the integration
branch.

## Merged and unmerged items

**Merged (9 of 14).** Each item passed its own merge gates (see the merge logs).

| Item | Repo | Merge commit |
|---|---|---|
| ZS1 | zk-miner | `5b399a1` |
| ZS8 | zk-miner | `c4443ad` |
| ZS5 | zk-miner | `94303d6` |
| KS1 | zk-miner | `18f90eb` |
| ZS2 | zk-miner | `b9f6276` |
| ZS6 | zk-miner | `a1684a1` |
| ZS9 | zk-miner | `a6c34aa` |
| ZS7 | zk-miner | `70e25b4` |
| Z0 | SP1 fork | `bf7fa259a` |

**Unmerged (5 of 14).**

**ZS3 (`sp1int/ZS3` @ `edd155a`) failed review after 3 rounds.** One major finding is open:
- The 2^27 server+helper admission figure is 19.50 GiB. That is below what the reviewer measured in
  three 2^27 runs at the 28.08 GiB budget: 19.65, 19.84 and 20.01 GiB server+helper. The x-exec run's
  group peak was 27.19 GiB, against 27.00 GiB counted.
- So at the boundary the 3 GiB reserve shrinks to about 2.5 GiB.
- The note calls every figure "the largest measurement", and that is now false.
- The fix the reviewer names: raise the 2^27 figure to at least 20.25 GiB, sized from the Groth16 phase
  (server about 5.8 GiB plus helper 14.2–14.7 GiB). Then update the lines, the tests and the note.
- Evidence: `scratch/sp1/W4/ZS3/review-perf-r3/runs/`.

**Skipped because ZS3 is not merged:**

| Item | Waits on |
|---|---|
| ZS3d (runtime adaptation) | ZS3 |
| ZS4 (dispatcher and benchmark Metal paths) | ZS3 |
| ZS12 (small-Mac path) | ZS3 |
| ZS11 (coexistence) | ZS3, ZS3d |
| ZS10 (RC check) | all of the above |

## Gate bullets

All runs used `gpu-run` with memguard running, and never two heavy SP1 processes at once.

**Binaries.** A release worker and server were built from the merged trees with
`make -f Makefile.mac mac-build-sp1` (4 min 57 s, `logs: build-sp1.log`):
- worker sha256 `9ce38df0…a848`, SDK `bf7fa259a`;
- server `c33dcc0b…67ce`, `--capabilities` `backend=metal`, `commit=bf7fa259a`, Rust 1.97.1 (ZS7's pin);
- both pass the link gate (minos 26.0).

They were installed into a scratch HOME (`GATE/home`) holding only the SP1 worker and the server. The
scratch HOME's `~/.sp1/circuits` is a symlink to the real one.

| # | Bullet | Verdict | Evidence |
|---|---|---|---|
| 1 | discovers and starts `sp1-gpu-server-metal` | **PASS** | See [Bullet 1](#bullet-1-discovers-and-starts-the-server) |
| 2 | chooses 2^27 or 2^28 from **available** memory at start | **FAIL** (ZS3 unmerged) | See [Bullet 2](#bullet-2-tier-choice-from-available-memory) |
| 3 | adapts between proofs as host memory changes (memory-hog test, downshift and upshift, no flapping) | **FAIL** (ZS3d unmerged) | No code exists. Nothing reacts to memory falling after start. ZS9's prewarm gate reads memory only once, when the prewarm starts |
| 4 | refuses cleanly below 24 GB | **PARTIAL** | See [Bullet 4](#bullet-4-refusal-below-24-gb) |
| 5 | real `zkminer benchmark` with SP1 on Metal, result matches V8 | **PASS** | See [Bullet 5](#bullet-5-real-zkminer-benchmark) |
| 6 | reaps orphans | **PASS** (unit test plus item evidence) | See [Bullet 6](#bullet-6-reaps-orphans) |
| 7 | coexists with the RISC Zero Metal worker without both holding unified memory | **FAIL** (ZS11 unmerged) | No SP1 idle-reclaim or `make_host_room` extension exists. ZS9 adds an 8.1 GiB idle prewarmed server, and the host-RAM ledger does not charge it (ZS9 hand-off). Not run |
| 8 | macOS kit builds with SP1 included and its checks pass | **PASS** (kit test level) | See [Bullet 8](#bullet-8-macos-kit) |
| 9 | Linux/Windows behaviour unchanged as far as the Mac can check | **PASS** (type-check only) | See [Bullet 9](#bullet-9-linux-and-windows) |
| 10 | kill switch defaults OFF | **PASS** | See [Bullet 10](#bullet-10-kill-switch-default) |
| 11 | no open P0 | **PASS** | See [Bullet 11](#bullet-11-no-open-p0) |

### Bullet 1: discovers and starts the server

Discovery found the worker as `Workers: sp1:metal:0`. The worker installed the server into
`~/.sp1/bin/sp1-gpu-server-metal` and started it. Every proof verified. After the run, no SP1 process was
left. Logs: `bench-on.{out,err}`.

### Bullet 2: tier choice from available memory

The server picked its own tier from its working-set budget. The log line was
`SP1_METAL_TIER_SETTINGS=auto -> "24 GB (minimum target)", budget 22.00 GiB`.

That 22 GiB is the `gpu-run --no-budget` "SP1 ceiling" on this machine. It is not a value zk-miner chose.
On a plain host the budget is `recommendedMaxWorkingSetSize`: 28.08 GiB here, where Z0's `auto` picks
2^28.

Z0's override (`SP1_METAL_TIER_SETTINGS=2^27|2^28`) is merged in the fork. Nothing in zk-miner sets it.

### Bullet 4: refusal below 24 GB

What works:
- The worker run by hand at `--budget 10G` (a 16 GB-class budget) got a clean server refusal on every
  program: "below the SP1 Metal prover's minimum of 14.00 GiB: Macs with 16 GB of memory are not
  supported (24 GB or more is required)".
- There was no panic, the worker exited with rc 1, and no process was left (`small-budget.err`).

What is missing:
- zk-miner does not decline SP1 at the handshake on a 16 GB Mac. The worker advertises SP1, and each job
  fails at server Setup.
- The handshake refusal (D2) is in ZS3/ZS12, which are not merged.

### Bullet 5: real zkminer benchmark

Command: `ZKMINER_SP1_METAL=1 HOME=GATE/home gpu-run --huge --no-budget -- zkminer benchmark`. The kill
switch was enabled for this run only. Run conditions:
- rc 0;
- load average 3.91 at the start;
- 30.6 GiB available at admission;
- memguard took no action (its last action was at 16:10).

Results: [Headline numbers](#headline-numbers).

### Bullet 6: reaps orphans

What ran at this gate (`unit-sp1.log`):
- `macos_procs::tests::an_orphaned_server_is_reaped_and_a_live_ones_is_spared` passes.
- So do the rest of `macos_procs`, `metal_capability_tests`, `metal_device`, `server_lifecycle` and
  `macos_zs9`: 55 passed, 1 ignored, 0 failed, under exclusive gpu-run.

From earlier runs, not repeated here:
- The real-binary kill -9 case (orphan reaped by the next worker) was measured in ZS9's review
  (`ZS9/review-*`: kill9-a/b).
- The ZS2 merge gate ran the full worker suite (72/2/0).

### Bullet 8: macOS kit

Command: `scripts/ci/test-macos-kit-sp1.sh <rc2 RISC Zero kit> <server built here> <real worker built
here>` under `gpu-run --light`. It ran 44 tests: **44 passed, 0 failed**. This assembles the kit with
`KIT_SP1=1` and runs `check-macos-release.sh`, `check-macos-kit.py`, install and uninstall in a scratch
HOME, and the smoke launch checks (`kit-test.log`).

What was not done:
- a full kit rebuild of the RISC Zero half (the rc2 binaries were reused);
- `macos-smoke.sh --sp1` with a real proof;
- the clean-second-user install. That is owner and ZS10 work.

### Bullet 9: Linux and Windows

Cross type-checks with stub C compilers and fake OpenSSL, `--offline --locked`, at `70e25b4`
(`xcheck-*.log`):

| Target | Crates | rc |
|---|---|---|
| `x86_64-unknown-linux-gnu` | `zkminer-prover --features testing --lib --tests` | 0 |
| `x86_64-unknown-linux-gnu` | `zkminer-prove-sp1 --bins --tests` | 0 |
| `x86_64-pc-windows-msvc` | `zkminer-prover --lib` | 0 |

Nothing was linked or run on Linux or Windows.

The TEMPORARY CI skip lines are all still present: `metal-3.1` references per workflow are unchanged
against `2e24904`, plus ZS7's new job, which carries the same skip. `Cargo.lock` and every crate
manifest's dependencies are unchanged, apart from ZS5's `sp1-sdk` `version = "6.0"` (same lock).

### Bullet 10: kill switch default

`zkminer benchmark` in the scratch HOME with `ZKMINER_SP1_METAL` unset and no config:
- The miner logged "SP1 on Metal is off by default on this release". The worker declined.
- No server was started, and the run ended with rc 1 because nothing else was proving
  (`bench-ks-off.*`).
- `tests/sp1_metal_discovery.rs` (3/3, including the ignored real-worker `sp1_metal_kill_switch`) passes
  (`unit-disc.log`).

### Bullet 11: no open P0

No proof failed or mis-verified. The one open major (ZS3's admission figure) belongs to an unmerged item,
so it is not on the branch.

## Headline numbers

Measured at this gate on the merged trees, one process, through the real `zkminer benchmark` (dispatcher
→ worker → server):

**zkop-mix(3202), 50,007,139 cycles:**

| Metric | Value |
|---|---|
| `stark_secs`, 3 scored runs | 23.65, 23.67, 23.68 s |
| median | **23.67 s** |
| rate | **2.113 M c/s** |
| score | **2.11 MzkOP/s**, SP1 alone |
| warm-up zkop-mix(200), 3,289,451 cycles | 2.97 s |

**Suite (STARK):**

| Program | Time | Rate |
|---|---|---|
| sha256-chain | 91.70 s | 2.32 M c/s |
| ecdsa-verify | 8.68 s | 1.76 M c/s |
| bigint-mul | 8.15 s | 1.82 M c/s |
| memory-merkle | 7.26 s | 1.88 M c/s |
| chacha-mix | 16.08 s | 2.13 M c/s |

**Groth16:** the wrap is 24.76 s, measured on chacha-mix by difference.

**Memory:** the device table shows 17.6 GB. The peak summed `ps` RSS of the worker group was 18.18 GiB.
RSS is not `phys_footprint`, and it misses GPU-private memory.

**Setting:** 2^27 (the 24 GB tier's full settings) at a 22.00 GiB working-set budget.

**Against V8.** V8's headline at the 24 GB tier (16 GiB budget) is 23.62 s. The W3b gate measured
23.547 s at 16 GiB and 22.425 s at 28.08 GiB with 2^27. This gate's 23.67 s is within 0.5 % of V8's
headline and inside V8's run-to-run spread, so it **matches V8**. It is a single process on a lightly
loaded machine, not an A/B.

## Owner steps outstanding

1. ZS3 fix round 4: raise the 2^27 admission figure (see above), then re-review and merge. After that:
   - ZS3d (memory-hog test: downshift, upshift, hysteresis, no flapping, every proof verifies);
   - ZS4;
   - ZS11 (coexistence with the RISC Zero Metal worker);
   - ZS12;
   - ZS10.

   Then re-run this gate.
2. Owner hardware (ZS12 and ZS10 rows, not started):
   - 16 GB Macs, for the clean refusal at the handshake;
   - M1–M4 at 24 GB and an M4 Pro, for the measured `recommendedMaxWorkingSetSize` per machine;
   - a 32 GB Mac (Z0's owner steps in the fork note `notes/Z0.md`);
   - macOS 26;
   - a clean second user account for the kit install;
   - Linux and Windows boxes for real builds and runs (C1 is still OWNER-BLOCKED).
3. Kit: `install.sh --with-sp1-groth16` against the real 6.2 GB download, and `macos-smoke.sh --sp1`
   with a real proof (ZS6 owner steps).
4. The manual platform testing of `metal-3.1-v2` that the temporary CI skip waits for.

## Owner decisions needed

- **Ship decision for KS1** (D5): the default stays OFF. Nothing here argues for turning it on before
  ZS3, ZS3d and ZS11 land.
- **ZS3's reserve.** Accept the reviewer's 20.25 GiB 2^27 figure, which sizes it from the Groth16 phase.
  The other option is to decide the 3 GiB reserve may shrink at the boundary.
- **Z0's wording deviation.** The 2^28 row keeps 2 recursion workers and caps the allocator cache at
  4 GiB instead of shrinking the recursion pool. Z0 measured the same memory with 1 worker. This needs
  the owner's acceptance.
- **Forced 2^28 below a 24 GiB budget.** The server accepts it (Z0 minor). Decide whether the server
  should refuse it, or whether zk-miner's admission alone is the guard.

## Disk and cleanup

- `/System/Volumes/Data`: **36 GiB free** after the gate, under the 40 GiB rule.
- The gate added `target/sp1` (5.7 GB) and `target/sp1-server` (3.0 GB) inside the shared merge target
  (36 GB in total, kept as instructed) and `scratch/sp1/W4/GATE` (310 MB, including the scratch HOME).

Deletable:
- **Worktrees** of merged items: `/Users/user/zkminer/zk-miner-wt-sp1-{ZS1,ZS2,ZS5,ZS6,ZS7,ZS8,ZS9,KS1}`
  (none has a `target/`). Remove them with `git worktree remove`; the branches are kept.
- **Keep** `/Users/user/zkminer/zk-miner-wt-sp1-ZS3` (13 GB `target/`) for the fix round.
- `scratch/sp1/W4/ZS9/r1` (9.4 GB of E2E scratch HOMEs).
- The fork's `target-merge/debug` (25 GB).
- The 49 `deps/sp1-wt-*` worktrees: all are merged, including Z0, whose `target/` is already gone.

---

## W4b: gate re-run after the W4b continuation (2026-11-25)

Date: 2026-11-25, 06:29–07:15 local (13:29–14:15 UTC). Gate agent run, no push. The section above
(2026-11-24) is the first run and is left as it was.

Trees checked:
- zk-miner `sp1-metal-int` at `225f46a` (the ZS10 merge), worktree `/Users/user/zkminer/zk-miner-wt-sp1`.
- SP1 fork `zkminer/metal` at `1d1baac0b` (the first gate's errata commit; code as of the Z0 merge
  `bf7fa259a`), `/Users/user/zkminer/deps/sp1-metal`.

Logs and scripts: `/Users/user/zkminer/scratch/sp1/W4/GATE/W4b/`. All GPU runs went through
`~/zkminer/bin/gpu-run` (machine-wide lock; `HOME` was set inside the command, never for gpu-run
itself) with memguard running, one heavy SP1 process at a time.

### Verdict: PASSED, with two open majors that keep KS1 OFF

All 14 W4 items are merged. Every gate bullet has been checked on the merged trees. Nine bullets pass
outright. Two pass only partly:
- the real `zkminer benchmark` (bullet 5);
- coexistence with the RISC Zero Metal worker (bullet 7).

Both partial passes have the same cause, **G1**, which is new and found at this gate.
- G1: on the full kit with both backends, `zkminer benchmark` with SP1 on fails reproducibly (2 runs
  out of 2).
- An SP1-only benchmark passes and matches V8.

There is no open P0. Two majors are open, and both block only the KS1 ship decision (D5), not Wave 5:
- **F1** (ZS10): the SP1 measurement charge starves SP1 claims on a 36 GB Mac.
- **G1** (this gate): the two-backend benchmark fails.

**The kill switch must stay OFF.** It is OFF by default, and the gate confirmed that again.

| # | Bullet | Verdict | Evidence |
|---|---|---|---|
| 1 | discovers and starts `sp1-gpu-server-metal` | **PASS** | kit install → `Workers: sp1:metal:0`; worker installs and starts the server; every proof verified; nothing left after exit |
| 2 | chooses 2^27 or 2^28 from **available** memory at start | **PASS** | real run: "available 31.59 GiB … none -> 2^28: the first server start chose it"; `--sp1-metal-memory` on real and simulated figures (below); forced `2^27` honoured |
| 3 | adapts between proofs (memory hog: downshift, upshift, no flapping, every proof verifies) | **PASS** | `e2e/a1`: `2^28 -> 2^27 -> 2^28 -> paused -> 2^27`, one transition per change, 4/4 proofs verified, the paused Prove refused in 0.06 s, no leftover |
| 4 | refuses cleanly below 24 GB | **PASS** (simulated) | simulated 16 and 18 GB Macs declined at the handshake with the D2 text, exit 3, no server, no panic; `sp1_metal_small_mac` 4/4 (real worker) |
| 5 | real `zkminer benchmark` with SP1 on Metal, result matches V8 | **PASS** for an SP1-only install; **FAIL** for the full kit (G1) | 2^28 zkop-mix median 18.52 s (2.70 MzkOP/s); forced 2^27 median 22.57 s against W3b's 22.425 s for 2^27 at 28.08 GiB (+0.6 %) |
| 6 | reaps orphans | **PASS** | real binaries: worker A SIGKILLed, its server reparented to launchd (ppid 1), worker B: "reaped 1 process(es) of orphaned sp1-gpu-server builds", old pid gone, no leftover |
| 7 | coexists with the RISC Zero Metal worker without both holding unified memory | **PASS** on the claim/prove path; **FAIL** on the benchmark path (G1) | `sp1_metal_coexistence_live` 1/1 (phases B, C, A; D not exercised, as in ZS11); in the two-backend benchmark the prewarmed SP1 server (9.2 GiB) sat beside the RISC Zero benchmark (12.6–12.9 GiB) for 28–38 s |
| 8 | macOS kit builds with SP1 and its checks pass | **PASS** | full rebuild; `check-macos-kit.py` ok; `test-macos-kit-sp1.sh` **45/45**; install from a quarantined copy rc 0 |
| 9 | Linux/Windows behaviour unchanged as far as the Mac can check | **PASS** (type-check only) | Linux `-p zkminer-prover -p zkminer-prove-sp1 -p zkminer-cli --all-targets` rc 0, warning set identical to the ZS11 merge's; Windows msvc rc 0; CI skip lines kept |
| 10 | kill switch defaults OFF | **PASS** | `zkminer benchmark` with no switch: "SP1 on Metal is off by default", worker declined, 0 server starts; `sp1_metal_kill_switch` 1/1 (real worker); `SP1_METAL_DEFAULT_ENABLED = false`; kit BUILDINFO `sp1_metal_default=off` |
| 11 | no open P0 | **PASS** | no wrong or unverified proof; G1 and F1 are majors, with SP1 off by default |

### Binaries (built at this gate)

Built with `make -f Makefile.mac mac-build-sp1` (2 min 15 s, `build-sp1.log`). The kit was built with
`KIT_SP1=1 AOT_ARCHES=none scripts/ci/assemble-macos.sh`: a full RISC Zero worker and CLI release
build (4 min 36 s), then packaging.

| Binary | sha256 | Notes |
|---|---|---|
| SP1 worker | `eb3a0e7e…22db` | SDK `1d1baac0b` |
| server | `1b994e8e…0d837` | `--capabilities`: `backend=metal`, `tier-settings=2^27,2^28,auto`, `commit=1d1baac0b`; link check minos 26.0 (705 crate and 6 native archives) |
| RISC Zero worker | `0d0ee0fc…fc4b` | |
| kit | `7af9df6d…c252` | `zkminer-0.1.0-macos-arm64.tar.gz`, 170,887,253 B |

### Bullet 2 and 4: tier choice and refusal (`report/`)

`zkminer-prove-sp1 --sp1-metal-memory` was run under `gpu-run --light --no-budget` with simulated
figures (`report.sh`).

| Figures | Handshake | Server start now | rc |
|---|---|---|---|
| this Mac, full working set (28.08 GiB), switch on | advertised | **2^28** (2^28 needs 25.00, 2^27 23.50 GiB available; 29.91 available) | 0 |
| this Mac under gpu-run's 22 GiB SP1 ceiling | advertised | 2^27 (2^28 "budget too small") | 0 |
| 32 GB, 21.33 GiB budget | advertised | 2^27 | 0 |
| 24 GB, 16 GiB budget, auto | **declined**: "can never have the 22.25 GiB free … at most 21.89 GiB" | (2^27) | 3 |
| 24 GB, 16 GiB budget, `SP1_METAL_TIER_SETTINGS=2^27` | advertised | 2^27 (forced by the operator) | 0 |
| 18 GB | **declined**: "SP1 on Metal needs a Mac with at least 24 GB … (owner decision D2)" | refused (permanent) | 3 |
| 16 GB, 10.67 GiB budget | **declined**: the same D2 text | refused (permanent) | 3 |

The real-worker tests also passed:
- `sp1_metal_small_mac`: 4/4 (16/18 GB declined cleanly; the 24 GB rule; `--benchmark` refuses without
  starting a server; report verdicts);
- `sp1_metal_kill_switch`: 1/1.

Confirmed again: with the switch off, the report still prints "handshake: SP1 advertised", exit 0
(ZS12 minor, still open).

Also confirmed: a simulated 24 GB Mac in auto mode is declined because this Mac's macOS wires 2.1 GiB.
That is the open D2 owner decision (ZS3 "PENDING OWNER").

### Bullet 3: runtime adaptation (`e2e/a1.*`)

Setup:
- ZS3d's driver `tools/adapt_e2e.py` (copied), with the release worker built here and the Z0 server.
- Test knobs: sample 2 s, down 3 samples, up hold 20 s, resume 15 s, dwell 30 s, settle 10 s, margin
  1 GiB (default).
- The incompressible hog `tools/hog.py`, run under `GPU_RUN_SP1_CEILING=0 gpu-run --huge --no-budget`.

| t (s) | Event | Proof |
|---|---|---|
| 5.7 | `none -> 2^28` (prewarm 0.3 + 3.9 s) | 1: 23.77 s, verified, 356-byte seal |
| 55 | hog grown: usable 24.65 < 24.95 GiB → **`2^28 -> 2^27`**; restart: ended 0.01 s, memory back 0.11 s, up 0.3 + 3.9 s | 2: 28.35 s at 2^27, verified |
| 110 | hog released → **`2^27 -> 2^28`** after the 20 s hold; restart 0.01 s + 1.29 s + 0.3 + 3.9 s | 3: 23.74 s at 2^28, verified |
| 160 | hog grown: usable 21.99 GiB → **`2^28 -> paused`**, server ended | 4: refused in 0.06 s (variant 8, "paused for memory", no `WORKER_DECLINED`) |
| 192 | hog released → **`paused -> 2^27`** after 30 s (resume 15 s doubled by the flap window), prewarm 0.3 + 3.9 s | 5: 23.40 s at 2^27, verified |

Results:
- Four level changes after the start, each one a single transition. No flapping.
- 0 ERROR lines.
- Driver verdict ok. Worker exit rc 0, no leftover server.
- Group footprint (worker + server + helper) peaked at 20.32 GiB, under the 22.00 GiB 2^28 group figure.

### Bullet 5: real `zkminer benchmark` (`bench/`)

The kit was installed from a quarantined copy into the scratch HOME `home-kit` (`.sp1/circuits` and
`.risc0/extensions` linked). Each run used `tools/clean.sh` (`env -i`, system PATH plus the kit) under
`gpu-run --huge --no-budget`, with memory sampled every 0.5 s (`tools/run-sampled.py`, ZS10's). The kill
switch was on for each run only (`ZKMINER_SP1_METAL=1`).

**SP1 only (RISC Zero worker moved aside), the worker's own choice.** rc 0, 217 s.
- Chose **2^28** from 31.59 GiB available.
- Every proof verified.
- See [Headline numbers (W4b)](#headline-numbers-w4b).

**SP1 only, forced 2^27** (`SP1_METAL_TIER_SETTINGS=2^27`, for the V8 comparison). rc 0, 253 s.

**Full kit (RISC Zero and SP1), SP1 on: rc 1, twice (`bench-both`, `bench-both2`). This is G1.** The
RISC Zero half is fine: 2.72 / 2.73 MzkOP/s, zkop-mix 68.21 / 67.99 s, Groth16 1.58 s. These match
RC2 and ZS10. What happens with SP1:
1. The SP1 worker prewarms a 2^28 server (9.2 GiB) at the handshake.
2. The RISC Zero benchmark runs first, beside it. The two groups hold up to 21.8 / 22.1 GiB together for
   28 / 38 s. In `bench-both2`, memguard SIGSTOPped the SP1 server for 5 s ("fast wired growth",
   wired 20.89 GiB, avail 8.78 GiB).
3. Then ZS3d's adaptation pauses SP1: "the SP1 Metal server's 2^28 settings, what the RISC Zero workers
   hold and the 3 GiB reserve come to 37.57 GiB, more than this Mac's 36.00 GiB".
4. When the RISC Zero benchmark ends, the dispatcher recycles the RISC Zero worker. 30.45 GiB is then
   available.
5. The SP1 benchmark starts within 2 s, while SP1 is still paused. The pause needs its resume hold
   (60 s at the defaults) to end.
6. The worker refuses: "the warm-up proof failed: SP1 on Metal is paused for memory". The dispatcher
   logs "Benchmark failed for sp1:metal:0", and `zkminer benchmark` exits 1 with no SP1 row.

Neither the benchmark path (`benchmark.rs`) nor the CLI knows about the pause:
- `grep paused` finds nothing in either file.
- ZS11's busy marker and recycling cover the claim/prove path (`prove_on_slot`), not the benchmark.

This configuration (full kit, SP1 switched on) is what an owner gets after turning KS1 on, and it is
ZS10's owner step 4. Logs: `bench/bench-both*.{out,err,err.txt,samples,summary}`.

**Switch off (default)** (`bench-ks-off`), SP1-only HOME:
- "SP1 on Metal is off by default on this release … SP1 gets no slot on the Apple GPU";
- `sp1:generic` declined with the switch's reason;
- 0 server starts;
- rc 1 because nothing else was proving.

### Bullet 6: orphans (`orphan/o1.*`, `tools/orphan.py`)

1. Worker A said Hello and prewarmed its server (pid 62569, ppid = A).
2. A alone was SIGKILLed. Its server survived with ppid 1, as an orphan.
3. Worker B started and logged "reaped 1 process(es) of orphaned sp1-gpu-server builds" 0.5 s later,
   then prewarmed its own server.
4. The old pid was gone. B shut down with rc 0 and left no server.

### Bullet 7: coexistence (`coex/run.clean.log`)

`sp1_metal_coexistence_live` (release, real RISC Zero worker, SP1 worker and server from this gate,
ZS11's recipe): **1 passed** (282 s).

| Phase | Result |
|---|---|
| start | SP1 prewarmed at 2^28, 9.34 GiB |
| B | hog 11.83 GiB, 5.20 GiB available. The claim gate admits the RISC Zero proof and recycles the idle SP1 group (9.34 → 0 GiB). RISC Zero proved in 43.4 s. That is slower than ZS11's 2.6–3.7 s because of a cold Metal pipeline cache in the new HOME: "built the Metal pipelines in 51.8 s (cold)" |
| C | SP1 charged 20.50 GiB. It recycles the idle RISC Zero worker (2.65 GiB) and proves in 30.3 s (356-byte seal) |
| A | Both SP1 starts deferred ("risc0:metal:0 holds the Apple GPU (6.0 GiB reserved)"). SP1 group max 0.01 GiB during the 20.3 s RISC Zero proof. `2^28 -> paused` during it, `paused -> 2^27` after, prewarm 8.17 GiB |
| D | Not exercised: SP1 did not pause under the hog, as in ZS11 |

The benchmark path is not covered (G1).

### Bullet 8: kit (`kit-*.log`, `install.log`)

- **Kit build:** a full build from the merged tree (RISC Zero worker and CLI rebuilt, the SP1 binaries
  from above). `BUILDINFO` names SP1 `1d1baac0b…` (local), sp1-gpu-server 6.8.1 (Metal) and circuit
  v6.1.0.
- **`check-macos-kit.py`:** ok (4 programs, system libraries only, arm64, signed, minos 26.0).
- **`test-macos-kit-sp1.sh <kit> <server> <real worker>`** (gpu-run --light): **45 passed, 0 failed**.
- **Install from a tarball marked `com.apple.quarantine`:** rc 0. No quarantine attribute on the
  installed files. The message names the off switch.

### Bullet 9: Linux and Windows (`xcheck-*.log`)

ZS3d's cross-check script (stub C compilers, fake OpenSSL, `--offline --locked`):

| Target | Crates | rc | Notes |
|---|---|---|---|
| `x86_64-unknown-linux-gnu` | `-p zkminer-prover -p zkminer-prove-sp1 -p zkminer-cli --all-targets` | 0 | 0 errors, 29 warnings, the same file/count set as the ZS11 merge gate |
| `x86_64-pc-windows-msvc` | `-p zkminer-prover -p zkminer-prove-sp1 --lib --bins` | 0 | |

- The new `sp1_metal_*` modules in `zkminer-prover` compile on every platform as pure logic.
- Their dispatcher call sites are gated (42 `cfg(target_os = "macos")` lines among the 1631 added
  dispatcher lines since `2e24904`).
- Nothing was linked or run on Linux or Windows.
- `.github`: every `metal-3.1` TEMPORARY skip line of `2e24904` is still present. ZS7's new job carries
  the same skip.
- The only manifest change is ZS5's `sp1-sdk` by version (same lock).

### Unit suites at `225f46a`

| Suite | Run as | Result |
|---|---|---|
| `zkminer-prover --features testing --lib` | gpu-run --light | **384 passed**, 0 failed, 1 ignored |
| `zkminer-prove-sp1 --bin zkminer-prove-sp1 -- --test-threads=1` | exclusive gpu-run | **203 passed**, 0 failed, 3 ignored (242 s) |

### Headline numbers (W4b)

All measured at this gate, through the real `zkminer benchmark` (dispatcher → worker → server), one
process, on a lightly loaded Mac (load 2.4–4).

| | 2^28 (the worker's own choice) | forced 2^27 |
|---|---|---|
| zkop-mix `stark_secs` (3 scored) | 18.52 / 18.46 / 18.53 s | 22.57 / 22.76 / 22.54 s |
| median | **18.52 s** | **22.57 s** |
| score | **2.70 MzkOP/s** (2.700 M c/s) | **2.22 MzkOP/s** |
| sha256-chain | 72.81 s (2.92 M c/s) | 89.10 s (2.39 M c/s) |
| ecdsa-verify | 6.49 s | 8.92 s |
| bigint-mul | 6.41 s | 7.18 s |
| memory-merkle | 5.95 s | 6.96 s |
| chacha-mix | 12.94 s | 15.23 s |
| Groth16 wrap (chacha-mix, by difference) | 22.15 s | 21.44 s |
| server + helper `phys_footprint` peak (sampled) | 19.77 GiB (table figure 21.75) | 19.15 GiB (table figure 20.25) |
| group peak (with the worker) | 19.84 GiB (figure 22.00) | 19.22 GiB (figure 20.50) |
| wired peak | 19.45 GiB | 19.74 GiB |
| free + inactive low | 10.78 GiB | 12.30 GiB |
| swap | unchanged | unchanged |
| device table "Memory" | 21.8 GB | 21.8 GB (the largest admitted setting's figure, ZS4 minor) |

**Against V8 and earlier gates:**
- The forced 2^27 median of 22.57 s is +0.6 % against the W3b gate's 22.425 s for 2^27 at 28.08 GiB,
  and 4.4 % faster than V8's 23.62 s headline (2^27 at a 16 GiB budget). So it **matches V8** and the
  W3b baseline.
- The 2^28 median of 18.52 s equals ZS10's 18.46–18.53 s.
- 2^28 is 21.7 % faster than 2^27 on this Mac.
- The first gate's 23.67 s was 2^27 at gpu-run's 22 GiB ceiling.

**RISC Zero in the full kit:** 2.72 / 2.73 MzkOP/s, zkop-mix 68.21 / 67.99 s, Groth16 1.58 s.

**Adaptation switch cost** (`a1`): downshift 0.01 + 0.11 + 0.3 + 3.9 s; upshift 0.01 + 1.29 + 0.3 +
3.9 s. Proofs 23.4–28.4 s wall (fibonacci, Groth16).

### New finding at this gate

**G1 (major; blocks KS1 like F1; not a W5 blocker): the full kit's `zkminer benchmark` fails with SP1
on.**
- **Measured:** 2 out of 2 runs, described under Bullet 5.
- **Cause:** the benchmark path ignores ZS3d's pause and ZS11's coexistence:
  - the prewarmed SP1 server stays up beside the RISC Zero benchmark (both groups hold up to 22 GiB
    for about 30 s, and memguard stepped in once);
  - SP1 pauses;
  - the SP1 benchmark is started into the pause and fails hard, rc 1.
- **Possible fixes** (the owner or the item chooses):
  - Before a backend's benchmark, recycle or retire the other backend's GPU worker group, the
    prewarmed SP1 server included (the benchmark already recycles RISC Zero after its run).
  - Have the SP1 benchmark wait out a pause, bounded, or treat "paused for memory" as transient:
    retry after recycling, or respawn the SP1 worker, which starts at 2^27 when the writer is dead.
  - Defer the SP1 prewarm while another backend benchmarks.
- **Acceptance:** `ZKMINER_SP1_METAL=1 zkminer benchmark` on the full kit, rc 0, both rows, with no
  overlap of the two groups in the samples (`tools/run-sampled.py`).
- **Suggested owner:** a ZS4/ZS11 follow-up (ZS13 with F1, or its own item).

### Still open from the items (not re-fixed here)

- **F1 (ZS10, major):** the SP1 measurement charge (24 GiB plus the 3 GiB reserve) starves SP1 claims
  on a 36 GB Mac. Not re-run here; ZS10's measured runs stand. KS1 stays OFF.
- **D2's 24 GB tier:** in auto mode a 24 GB Mac is declined at the handshake when macOS wires more than
  1.75 GiB (the simulation here: at most 21.89 GiB free, against 22.25 needed). Only a forced 2^27
  starts. This is PENDING OWNER (ZS3) and was not in the first gate's decision list.
- **The minors** listed in the per-item merge results. The most visible ones:
  - the `--sp1-metal-memory` exit code ignores the switch (ZS12);
  - `build_prover` lost its rustdoc (ZS10);
  - `NO_READING_2P28` advice (ZS3);
  - the forced 2^27 restart in `cpu_prover_coming` (ZS3);
  - the high-water charge that trails RISC Zero's growth (ZS11);
  - the downshift prewarm adding memory (ZS3d).

### Owner steps outstanding (owner hardware)

1. **16 and 18 GB Macs:**
   - `--sp1-metal-memory` (expect "declined … at least 24 GB", exit 3);
   - `install.sh` skips SP1;
   - RISC Zero works.
2. **24 GB Macs (M1–M4) and an M4 Pro:**
   - `--sp1-metal-memory`, to record `recommendedMaxWorkingSetSize`, macOS-wired memory and the verdict;
   - with `SP1_METAL_TIER_SETTINGS=2^27`, `zkminer benchmark` (SP1 only) and `macos-smoke.sh --sp1`;
   - feed the figures back into `sp1_metal_macs.rs` (ZS12).
3. **A 32 GB Mac** (Z0's steps in the fork's `notes/Z0.md`).
4. **macOS 26 (Tahoe):** ZS10 owner step 2.
5. **A clean second user account:**
   - the quarantined download;
   - `install.sh --with-sp1-groth16` (the real 6.2 GB download);
   - `macos-smoke.sh --sp1`;
   - the fresh-quarantined-server refusal;
   - uninstall (ZS10 owner step 1).
6. **ZS3d owner step 4:** sustained critical pressure during SP1's own Groth16 phase, on a 24 GB Mac.
7. **A real testnet miner with claims:** ZS10 owner step 5, only after F1 and G1 are fixed.
8. **Linux and Windows builds and runs.** C1 is OWNER-BLOCKED; this gate type-checked only.
9. **Manual platform testing of `metal-3.1-v2`,** which the TEMPORARY CI skip waits for.

ZS10's owner step 4 (the two-backend benchmark) **was run here**. It fails (G1), so it is now a fix,
not an owner step.

### Owner decisions needed

- **(a) KS1 (D5): keep OFF** until F1 and G1 are fixed and re-gated. SP1 on Metal proves, verifies and
  benchmarks correctly on its own, but a real miner cannot claim SP1 jobs (F1), and the full-kit
  benchmark fails (G1).
- **(b) D2's 24 GB tier.** Accept that auto declines a 24 GB Mac whose macOS wires more than 1.75 GiB,
  so an operator must force 2^27. The alternative is a smaller 24 GB figure measured on real 24 GB
  hardware.
- **(c) F1's fix:**
  - a Mac SP1 measurement cap;
  - crediting the measuring slot;
  - letting measurements recycle idle measure workers.
- **(d) G1's fix direction** (see above).
- **(e) Carried from the first gate:** Z0's "smaller recursion pool" deviation (allocator cache cap
  instead), and whether the server should refuse a forced 2^28 below a 24 GiB budget. zk-miner's
  handshake now refuses it: measured here, `SP1_METAL_TIER_SETTINGS=2^28` at a 20.49 GiB budget was
  declined ("below the 24 GiB the 2^28 settings are measured from", exit 3,
  `report/forced28-22g-on.out`). So zk-miner's admission does guard it.
- **(f) Wave 5** (Metal Groth16) does not depend on F1 or G1 and can start.

### Disk and cleanup (W4b)

- `/System/Volumes/Data`: **56 GiB free** after the gate. It was 62 GiB before; the gate added the
  kit build's `target/release` and `target/macos-kit` and `scratch/sp1/W4/GATE/W4b`.
- **Deletable now:**
  - all 14 item worktrees `/Users/user/zkminer/zk-miner-wt-sp1-{KS1,ZS1,ZS2,ZS3,ZS3d,ZS4,ZS5,ZS6,ZS7,ZS8,ZS9,ZS10,ZS11,ZS12}`
    (every item is merged; none has a `target/`; 17–18 MB each). Use `git worktree remove`; keep the
    branches;
  - the fork's untracked `deps/sp1-metal/target-merge` (37 GB);
  - the 49 merged fork worktrees `deps/sp1-wt-*` (about 105 MB each, no targets);
  - item scratch: `scratch/sp1/W4/ZS10` (4.4 GB: two kits and scratch HOMEs) and
    `scratch/sp1/W4/ZS11` (2.0 GB);
  - `scratch/sp1/W4/GATE/W4b/dl` and `kit` (about 0.5 GB).
- **Keep:**
  - the shared merge target `/Users/user/zkminer/zk-miner-wt-sp1/target` (now including
    `target/release`), for the G1/F1 fix rounds;
  - this gate's logs.
