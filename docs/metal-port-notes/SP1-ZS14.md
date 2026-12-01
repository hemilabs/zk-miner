# SP1-ZS14: test and expectation fixes from the KS1 re-gate (Wave 7)

Branch `sp1int/ZS14`, from `sp1-metal-int` at `e4196967` (the KS1 re-gate note). Worktree
`/Users/user/zkminer/zk-miner-wt-sp1-ZS14`. Scratch, tools and logs:
`/Users/user/zkminer/scratch/sp1/W7/ZS14/` (`logs/<run>.{out,err,samples,summary,driver}`).

**No product code changed.** One test file and three docs files change. **KS1 stays OFF in code**:
`SP1_METAL_DEFAULT_ENABLED = false` is unchanged. The live runs turned SP1 on for each run only
(`ZKMINER_SP1_METAL=1`). Linux and Windows behaviour is unchanged.

## 1. `sp1_metal_coexistence_live` follows the ZS13b fallback and the idle trim

### The stale assertion (SP1-KS1-REGATE.md, check 3)

Before phase C, the test asserted `charge.at_2p27 == None` and gave the reason "the SP1 worker is down
after B, so there is no 2^27 fallback". ZS13b fix round 2 changed that rule. A worker with no live
level record, on a working set of at least 24 GiB, may start 2^28 (`sp1_metal_may_fall_back`). Its
proof is therefore charged 2^28's figure first, with 2^27's figure as the fallback. The re-gate saw
`Sp1ProofCharge { want: 23622385664, at_2p27: Some(22011772928), guest: 65536 }`, which is the
intended result.

The test now checks the invariant itself:
- **The fallback.** It works out whether a 2^27 fallback is due, using `sp1_metal_may_fall_back`'s
  rule on public inputs:
  - the operator's `SP1_METAL_TIER_SETTINGS`;
  - the slot's live level record (`sp1_metal_state::record_in` on the test's state file);
  - the working-set budget (`vram_bytes_for_slot` and the `SP1_METAL_MAX_WORKING_SET_BYTES` rule).

  It then asserts that `at_2p27.is_some()` matches that answer. When the slot's working set is not
  known, this check is skipped.
- **The guest.** `charge.guest` is the measurement the proof is sent with.
- **The order.** A fallback, when there is one, is below `want`.

The comment says the same.

### Two more test defects that the IT1 server exposed

The task says to run the test with `scratch/sp1/W7/KS1R2/bin/server-it1` (fork `a0350e139`, sha256
`381be72b…`). That server includes IT1, the idle trim.

- **Phase B failed with the IT1 server, in 2 of 2 runs** (`zs14-coexist-1` and `-2`):
  - The prewarmed server, which holds no proving key, trims itself about 1 s after it goes idle. In
    the logs: "released 3.88 GiB … phys_footprint 8.69 -> 4.81 GiB".
  - The hog is sized from the 8.83 GiB the test read before the trim. After the trim, 8.7 GiB was
    available instead of the planned shortfall, so the test reported "without recycling: admits".
  - **Fix.** A `settle_sp1` step waits until the SP1 group stops shrinking: two reads 5 s apart
    differ by less than 256 MiB, or 60 s pass. It runs after the start prewarm and again before
    phase D.
  - **Fix.** The "prewarmed" threshold changes from 6 GiB to `PREWARMED_BYTES` = 4 GiB. A trimmed
    idle server holds about 4.8 GiB. A server that is still starting holds well under 2 GiB, which
    is what phase A asserts. The threshold is used in the prewarm wait, A's deferred start, A2 and
    D.
- **Phase D read the wrong "worker figure".** It read `sysctl vm.page_inactive_count`, which does
  not exist on macOS (`unknown oid`). The value fell back to 0, so the figure was free memory only:
  12.5-12.8 GiB, against the worker's own 21.4 GiB. D now reads free and inactive pages from
  `vm_stat`. The figure in `zs14-coexist-7` is 21.91 GiB, and the worker logged 21.4-21.7 GiB around
  the same time.

### Live runs

All runs used `tools/coexist.sh`, which is KS1R's tool with its paths changed. Each run had:
- KS1 forced on for the run (`ZKMINER_SP1_METAL=1`);
- exclusive `gpu-run --huge --no-budget` with `GPU_RUN_SP1_CEILING=0`, and memguard running;
- one heavy SP1 process at a time;
- a clean environment and a HOME that is an APFS clone of KS1R's, with its server replaced by
  `server-it1`.

The other binaries are KS1R's. Their sha256 hashes are in `binaries.sha256`:
- SP1 worker `25283b51…`;
- RISC Zero worker `0d0ee0fc…`;
- final test binary `dd5b9196…`.

| Run | Test version | Result |
|---|---|---|
| `zs14-coexist-1`, `-2` | assertion fix only | rc 101 in phase B (the idle trim, above) |
| `zs14-coexist-3` | + settle and 4 GiB threshold | rc 0. B, C and A pass. D not exercised; its worker figure was the free-only figure |
| `zs14-coexist-4` | + settle before D | rc 0. Same results. Worker figure still 12.83 GiB (the `sysctl` defect) |
| `zs14-coexist-5` | + `vm_stat` figure | rc 0. Same results. Worker figure now 21.69 GiB |
| `zs14-coexist-6` | + a hog top-up in D (an experiment, not kept) | rc 0. D not exercised (below) |
| **`zs14-coexist-7`** | **as committed** | **rc 0, 247.6 s. B, C and A PASS. D is NOT EXERCISED** |

`zs14-coexist-7` in detail:
- **Start.** The SP1 group was prewarmed at 8.83 GiB after 13.9 s and held 4.83 GiB once settled.
- **B: PASS.**
  - A hog of 18.91 GiB left 4.68 GiB available. RISC Zero wanted 6.00 GiB.
  - Without recycling the proof would be refused. The claim gate admitted it.
  - The dispatcher recycled the idle SP1 worker (pid 69135 -> 0, group 0.00 GiB). RISC Zero proved
    in 2.7 s.
- **C: PASS.**
  - The charge was `Sp1ProofCharge { want: 23622385664, at_2p27: Some(22011772928), guest: 65536 }`
    (22.00 GiB, with a fallback of 20.50 GiB), and the test expected a fallback.
  - A 5.22 GiB hog left 23.75 GiB available. Without recycling the proof would be refused.
  - The idle RISC Zero worker was recycled (pid 69132 -> 0). SP1 proved in 25.2 s, with a 356-byte
    seal.
- **A: PASS.**
  - The SP1 warm-up during the RISC Zero proof (fib 1,500,000, 20.3 s) started no server.
  - The SP1 group's maximum during the proof was 0.01 GiB, and the busy marker was removed with the
    proof.
  - **A2.** 70 s later the SP1 group was prewarmed again at 4.84 GiB.
- **D: NOT EXERCISED, as in every earlier run** (ZS11 `r2-e10`, ZS13b `f1-coexist-3`). With a
  5.13 GiB hog, SP1 did not pause, so nothing was recycled. The test reports this and does not fail,
  by design.
- **Peaks.** SP1 group 17.83 GiB, RISC Zero worker 12.21 GiB. Two groups over 1 GiB at once
  (`outside_sp1`): 0. No panic.

**Why D cannot be set up on this Mac (measured in `zs14-coexist-5` and `-6`).** D needs a hog that
does two things:
1. pushes the worker's usable figure (free + inactive + its own server) under 2^27's 23.47 GiB;
2. leaves the dispatcher's figure, plus the idle RISC Zero worker, at or above
   `make_room_for_paused_sp1`'s 24.5 GiB.

Under an incompressible hog, macOS compresses other pages. The worker's free + inactive figure comes
back by about 2.6-4.0 GiB within 20 s: 18.04 -> 20.69 GiB in `-5`, and 25.46 GiB usable in `-6`. The
dispatcher's figure stays down (18.13 GiB in `-6`). In `-6`, keeping the worker under 23.47 GiB
needed 3.21 GiB more hog, and only 0.87 GiB of room was left. So on a 36 GB Mac, a hog that pauses SP1
leaves too little for the recycle to end the pause. The top-up was removed again. The rule is covered
by `plan_paused_sp1_reclaim`'s unit test. **Open:** D needs a different trigger than a hog, for
example an operator-forced pause, to run live.

## 2. SP1's 2^28 expectation: 12.0 s -> 11.3 s

The W7 gate measured 11.300 s for the W7 server (fork PLAN E-W7-3). The KS1 re-gate's three
benchmark medians were 11.33, 11.31 and 11.33 s.

No code or test holds the figure: no constant, assertion or script in zk-miner or in the re-gate tools
uses 12.0 s. The figure appears only in docs:
- **`packaging/macos/README.md`, the SP1 speed bullet.** It now gives the server `f76993bf8`, 11.3 s
  (11.33, 11.31 and 11.33 s; 4.41-4.42 M cycles/s), a Groth16 wrap of 13.0-13.9 s, and 21.1-21.2 GiB
  for the server and helper. All of these are the KS1 re-gate's check-4 measurements. The 18.7 s
  busy-Mac figure is kept and marked as an earlier run.
- **`docs/metal-port-notes/SP1-ZS13.md`, "Re-gate checks".** A "Superseded (ZS14)" paragraph sets
  check 4's expectation to 11.3 s ±5 %. The 12.0 s figures stay as the record of what ZS13 measured.

The KS1 re-gate note, the W4 gate note and other historical measurements are not rewritten.

## 3. Checks

- **fmt.** `rustfmt --edition 2021 --check` passes on the changed file. The workspace's
  `cargo fmt -p zkminer-prover` also rewrites 13 files this item does not touch. That drift was
  already in `sp1-metal-int` and is left alone.
- **clippy.** `cargo clippy --release -p zkminer-prover --test sp1_metal_coexistence_live` reports
  nothing for this file. No allow attributes were added.
- **Tests.** `gpu-run --light cargo test -p zkminer-prover --features testing --lib --test
  sp1_metal_coexistence_live`: **406 passed**, 0 failed, 1 ignored. The live test is `#[ignore]`d;
  it ran live as above (`logs/unit-prover.log`).
- **Linux cross-check.** `cargo check --target x86_64-unknown-linux-gnu -p zkminer-prover --tests`
  returns rc 0 (`logs/xcheck-linux.log`). The test file is `cfg(target_os = "macos")`.
- **CI.** `.github/workflows` is untouched, so the TEMPORARY CI skip lines are as they were.

## Open issues

- **Phase D has never run live** (above). This is not new.
- **KS1 re-gate check 3**, the claim mix with 3 SP1 jobs and 1 RISC Zero job, still has no tool. This
  item covers check 3 through the live coexistence test only.
- **Pre-existing fmt drift** in `zkminer-prover`: 13 files outside this item.

## How to rerun

```bash
S=/Users/user/zkminer/scratch/sp1/W7/ZS14; source /Users/user/zkminer/env.sh
cd /Users/user/zkminer/zk-miner-wt-sp1
cargo test --offline --locked --release -p zkminer-prover --test sp1_metal_coexistence_live --no-run
cp target/release/deps/sp1_metal_coexistence_live-<hash> $S/tools/sp1_metal_coexistence_live
$S/tools/coexist.sh <run>     # exclusive gpu-run --huge; RESULT lines in $S/logs/<run>.err
```
