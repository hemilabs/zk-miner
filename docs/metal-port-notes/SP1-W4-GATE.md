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
