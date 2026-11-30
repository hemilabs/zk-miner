# SP1-ZS13b: an SP1 proof on a Mac is charged its guest's memory (Wave 7)

Branch `sp1int/ZS13b`, from `sp1-metal-int` at `5f5c19d0` (the ZS13 merge). Worktree
`/Users/user/zkminer/zk-miner-wt-sp1-ZS13b`. Scratch and logs: `/Users/user/zkminer/scratch/sp1/W7/ZS13b/`.

**Why.** The ZS13 review measured 2^28 SP1 server-group peaks of 21.21 GiB (ecdsa-verify) and
20.40 GiB (bigint-mul) against the 22.0 GiB proof charge. So a guest that uses the whole 4 GiB Mac
measurement cap and has a heavy trace could take the server about 3.2 GiB past its charge
(`scratch/sp1/W7/ZS13/review-behaviour-r1/`, SP1-ZS13.md "Fix round 1").

**Owner decision (DECISIONS.md amendment 1b, option (c)).** On macOS only, an SP1 proof's memory
charge adds the guest's measured memory from the claim-time measurement. When there is no
measurement, it adds the 4 GiB Mac measurement cap. The cap itself stays 4 GiB, and Linux and Windows
are unchanged.

**KS1 stays OFF in code** (`SP1_METAL_DEFAULT_ENABLED = false`). The live runs below turned SP1 on for
each run only (`ZKMINER_SP1_METAL=1`).

## Where the SP1 proof charge is computed and consumed

| Site | Before | Now (macOS, SP1 slot on the Apple GPU) |
|---|---|---|
| `memory::sp1_proof_guest_bytes(measured)` | (new) | The guest part: the measurement (`ExecuteMeasurement::peak_host_bytes`), or the 4 GiB cap when it is 0 (unknown). Off macOS it is 0. The pure rule is `sp1_proof_guest_for(measured, mac)`. |
| `dispatcher::WorkerPool::sp1_proof_charge(measured)` → `Sp1ProofCharge { want, at_2p27, guest }` | (new) | `want` = `expected_host_peak("sp1")` (ZS3's table figure for the worker's level, at least the stored figure) **+ guest**. `at_2p27` = the same at 2^27, present only when the worker runs a 2^28 it chose itself (`sp1_metal_may_fall_back`: not a forced setting, not already 2^27 or paused). `pick(fits)` returns `want` if it fits, else `at_2p27` if that fits, else `None`. Off macOS, or for a figure a test pinned, the charge is `expected_host_peak("sp1")` alone, with no guest and no fallback. |
| `expected_host_peak("sp1")` | table figure for the level, at least the stored figure | Unchanged in value. The rule moved into `sp1_metal_figure_at` / `sp1_metal_floor_inputs` / `within_ram` so the charge can use it at 2^27 too. |
| `host_want` (prove path: the reservation, `host_side_refusal`, the ZS11 RISC Zero busy marker and the memory wait's `needed`) | expected peak, at least the execute spike over the warm server | + guest (macOS, SP1). The execute-spike rule is unchanged (`with_execute_spike`). |
| `prove_on_slot`: `host_side_refusal` | refused when `host_want` cannot be admitted | Refused only when the 2^27 charge cannot be admitted either (`host_want_2p27`), when the worker may fall back. |
| `prove_on_slot`: reservation | `reserve_host_memory(want)`, then `make_host_room` | `reserve(want)`, then **`reserve(want at 2^27)`** (logged), then `make_host_room(want)` as before. |
| `prove_on_slot`: before the `Prove` is sent | — | **Guest marker** `<state file>.guest` (`sp1_metal_coexist::Kind::Guest`: dispatcher pid, guest bytes, slot key). It is removed when the proof ends; a stale marker from an earlier proof is removed. |
| Worker `make_room_for_guest` → `metal_tier::guest_coming` | — | Reads the marker (only the parent's, only when fresh). The guest counts as **growth** in `choose_for_server_start`, so ZS3's existing rule starts 2^27, or refuses and pauses, when the guest keeps 2^28 out. A warm or starting server whose setting does not fit beside the guest (`guest_misfit` = `sizing::misfit`) is ended first, and the proof's own start then chooses again. The tier table is not changed. |
| CLI claim gate (`run.rs`, after the job's measurement) | the backend-wide gate at the table figure | Also this job's `sp1_proof_charge(measured peak).pick(backend_fits_for_claim)`. When that is `None`, the job is not claimed this tick (logged once a tick). |
| Charges that derive from the proof charge (ZS11) | — | The ledger holds the reservation (now with the guest), so the RISC Zero admission beside SP1, the RISC Zero busy marker (`host_want`) and the memory wait's `needed` all follow it. `make_room_for_paused_sp1` (resume at 2^27) and `sp1_concurrent_capacity` keep the table figure: neither is a proof's charge. |

**Selection.** When the larger charge no longer fits 2^28, the dispatcher admits the proof at 2^27's
charge. The worker, which has been told the guest, then starts 2^27 by its own rule. When neither
fits, the proof waits, or the worker pauses, as it does for any shortage. The dispatcher and the
worker each judge with live memory. If the worker sees more free memory than the dispatcher did, it
may still start 2^28 for a proof admitted at 2^27's charge (the residual risk below).

## The invariant, by construction

`memory.rs` (the cap's doc comment) and `the_mac_measure_cap_room_under_the_proof_charge` were
rewritten. The charge is the table figure plus the guest, so "server group peak with the guest ≤
charge" holds for any guest up to the cap, measured or not, whenever the guest-free peak is under
the table figure. The test checks that for ecdsa-verify at 2^28 (21.21 ≤ 22.0; 0.79 GiB left with a
4 GiB guest), zkop-mix at 2^28 (5.95 GiB) and zkop-mix on the 24 GB tier (19.25 − 15.12 = 4.13 GiB).
It covers guests of 32 KiB, 42 MiB, 1 GiB, 3 GiB and 4 GiB, each both measured and unmeasured.

## Tests (unit), on this Mac

| Asked for | Test |
|---|---|
| charge with and without a measurement, per platform | `memory::the_sp1_proof_guest_charge_per_platform`; `dispatcher::sp1_metal_coexist_tests::an_sp1_proof_on_a_mac_is_charged_its_guest` (on a pool with a real ZS3d record: unmeasured = table + 4 GiB, measured = table + measurement, `host_want` / `host_want_2p27` follow it, 2^27 and paused levels have no fallback, a pinned figure is unchanged, the guest marker is written and removed); `dispatcher::sp1_proof_charge_tests::without_an_sp1_metal_slot_the_charge_is_unchanged` (the Linux/Windows shape: no Metal slot, no guest) |
| selection falls back to 2^27 when the guest pushes 2^28 over | `dispatcher::sp1_proof_charge_tests::the_charge_falls_back_to_2p27_when_the_guest_keeps_2p28_out` (26 GiB available: 32 KiB → 2^28, 2 GiB → 2^27, 4 GiB → none; 30 GiB → 2^28); `only_a_chosen_2p28_falls_back`; worker `metal_tier::tests::a_proofs_guest_counts_in_its_servers_setting` (ZS3's `decide` with the guest as growth: 2^28 / 2^27 / a transient refusal, never permanent; `guest_misfit` on a warm 2^28 server) |
| the invariant | `memory::the_mac_measure_cap_room_under_the_proof_charge` (rewritten) |
| the marker | `sp1_metal_coexist::tests` (the guest kind parses and goes stale like a busy marker; the file name); worker `metal_coexist::tests::only_the_parents_fresh_guest_marker_counts` |

Results:
- `zkminer-prover --features testing --lib` (`gpu-run --light`): **404 passed**, 0 failed, 1 ignored
  (ZS13: 399). Logs: `logs/r0-unit-prover.log`, and after the last edits `logs/r1-unit-prover.log`.
- `zkminer-cli --bin zkminer`: **216 passed** (`logs/r0-unit-cli.log`).
- SP1 worker, targeted (`gpu-run --light make -f Makefile.mac mac-test-sp1 SP1_TEST_ARGS="metal_tier
  metal_coexist sp1_metal macos_zs"`, release): **104 passed**, 1 failed, 1 ignored
  (`logs/unit-sp1-targeted.log`).
  - The failure is the known base defect `metal_tier::tests::a_risc0_worker_group_is_counted`. It is
    release-only (SP1-ZS4.md, SP1-ZS11.md) and fails alone too (`logs/unit-sp1-risc0group-rerun.log`).
  - The SP1 build-script tests pass.

## Live runs on this Mac (36 GB M5 Max), KS1 forced on for the run only

All runs used exclusive `gpu-run --huge --no-budget` with memguard running. memguard took no action,
and one heavy SP1 process ran at a time. The tools are copies of ZS13's (`tools/claim.sh`,
`clean.sh`, `run-sampled.py`, with the own-process-tree sampler). The HOME is an APFS clone of ZS13's
(circuits symlinked, nothing downloaded).

| Binary | sha256 |
|---|---|
| `sp1-gpu-server-metal` (ZS13's build of fork `acde45312`; the fork has not moved) | `50169e9d…524b94c8` |
| `zkminer-prove-sp1`, this branch (`make -f Makefile.mac mac-build-sp1-worker`, SDK `acde45312`) | `591807c7…9c771efa` |
| `zkminer-prove-risc0-metal` (unchanged) | `0d0ee0fc…9b9ffc4b` |
| `sp1_metal_claim_sim`, this branch, release | `e444e7ad…7b30a6e1` |

**Claim sim UNCLAIMED=2 JOBS=3** (`logs/claim-u2j3.*`): **PASS**, rc 0, 87.2 s.
- programId derived in 11.1 s. 2 jobs were measured and not claimed. Then 3 were measured, claimed
  (simulated), proved in 19.3, 17.0 and 17.3 s wall, and each was accepted by the pinned v6.1.0
  verifier, with the 3 negative controls reverting.
- Every job's proof charge was 22.00 GiB (guests 32-80 KiB) and was **admitted at the level**. SP1
  started "none -> 2^28" and stayed at 2^28. There was **no measurement refusal**.
- Peaks: SP1 group 18.06 GiB; free + inactive low 12.31 GiB.

Two earlier attempts (`logs/claim-u2j3-try{1,2}-env.*`) failed the test's existing idle-Mac assertion
on the **table figure** (`fits`), which this item does not change.
- Other agents' builds were running (several `rustc` at 0.5-1.7 GiB each).
- In try 2, another agent's `sp1-gpu-server` was also up (`outside_sp1` 4.3 GiB).
- The third run waited until the Mac was quiet (no outside server, no `rustc`, ≥ 26 GiB free + inactive).
- In try 1 the table figure was refused, and the new charge picked 2^27 (20.51 GiB), which is the
  fallback working on a busy Mac.

**One heavy-trace guest: ecdsa-verify at 2^28** (`logs/ecdsa-j1.*`, `ZKMINER_TEST_SP1_GUEST=ecdsa-verify
ZKMINER_TEST_SP1_FIB_N=10 ZKMINER_TEST_SP1_JOBS=1`; a new knob in `sp1_metal_claim_sim`): **PASS**, rc 0.
- Measured 15,266,346 cycles, with a guest peak of 51,167,280 bytes (48.8 MiB).
- Proof charge **22.05 GiB** (22.00 + the guest), admitted at the level (2^27 would have been 20.55 GiB).
- Proved at **2^28** in 29.2 s wall (24.6 s in the worker). The pinned verifier accepted the proof,
  and the 3 negative controls reverted.
- Server `phys_footprint` lifetime max **19.96 GiB** (worker `metal-mem`). The sampled SP1 group
  peaked at 19.92 GiB. Both are **within the 22.05 GiB charge**, with 2.09 GiB to spare.
- Not the review's 21.21 GiB figure: that was the benchmark suite's lifetime max (a larger ecdsa
  window that also covers the suite's other guests and their keys, not one ecdsa proof alone). The
  claim path proves the job's own input, here the benchmark's input 10.

## Linux, Windows, shared files, gates

- **Linux** (`tools/xcheck.sh x86_64-unknown-linux-gnu`, `-p zkminer-prover -p zkminer-prove-sp1 -p
  zkminer-cli --all-targets`): rc 0. It gives 29 warnings, the W4b/ZS13 count, and none is in this
  item's lines.
  - The first run found that a new all-platform test used the macOS-only `sp1_metal_floor_bytes`. Its
    cfg is now `any(target_os = "macos", test)` (`logs/xcheck-linux.log`).
- **Windows** (`x86_64-pc-windows-msvc`, `--lib --bins`): rc 0 (`logs/xcheck-win.log`).
- Type-check only: nothing was run on Linux or Windows.
- **Behaviour off macOS is unchanged.**
  - `sp1_proof_guest_bytes` is 0 there, and `sp1_proof_charge` returns `expected_host_peak("sp1")`
    with no fallback.
  - Every other call site is `cfg(target_os = "macos")`: `host_want`'s guest, `host_want_2p27`, the
    reservation fallback, the guest marker, the CLI's per-job gate and the worker's guest handling.
  - The `expected_host_peak` refactor keeps its value.
- **clippy** (`-p zkminer-prover --features testing --lib --tests`, `-p zkminer-cli --bin zkminer
  --tests`): rc 0. No warning is on an added line, and no allow attribute was added.
- **rustfmt:** no diff in this item's lines.
  - The pre-existing diffs elsewhere are untouched: `run.rs` 114, `main.rs` 16 and `memory.rs` 1, the
    same as at the base.
  - `dispatcher.rs` went from 16 to 15: a pre-existing hunk was in the replaced `expected_host_peak`
    block.
  - `cargo fmt -p` would reformat unrelated files, so it was not run.
- **Kit README** (`packaging/macos/README.md`): one sentence saying an SP1 proof is counted with its
  guest's memory, so a large guest may be proved at 2^27, or wait.
- **No new crate.** `Cargo.toml` and `Cargo.lock` are unchanged. `.github/workflows` is untouched, so
  the TEMPORARY CI skip lines are as they were.
- **The SP1 fork was not edited.**

## Remaining risks

- **The dispatcher and the worker judge separately.** The dispatcher admits at 2^27's charge when the
  2^28 one does not fit. The worker reads live memory again at its start, and could pick 2^28 if
  memory came back between the two reads. It then runs past the 2^27 reservation until the next
  proof, as any ZS3 start could before this item. Its own rule still counts the guest, so it starts
  2^28 only with that room really free.
- **A warm server that does not fit beside a large guest is restarted for that proof** (about 4-5 s,
  ZS3d's switch). Small guests (the claim sim's 32-80 KiB, ecdsa's 49 MiB) never trigger it.
- **A learned SP1 peak (`host_peak_for_slot`, at least the table figure) may already contain a large
  guest.** The guest is then charged twice, which errs on the safe side. Nothing stores such a figure
  today without a guest that large.
- **An unmeasured proof is charged the full 4 GiB on top.** This needs 2^27 or a pause on a Mac with
  less than 29 GiB free (26 GiB usable: 2^27 + 4 GiB + 3 GiB reserve does not fit). Every claim is
  measured first (H1), so only the convenience path (`prove`, `execute_peak_bytes` 0) meets it.
- The base defect `a_risc0_worker_group_is_counted` (release only) is still open.

## Owner steps (owner hardware)

On a real 24 GB Mac, and on M1-M4 / plain M5 / M5 Pro, run the same two runs as ZS13's owner steps.
Also run the ecdsa-verify claim sim (`ZKMINER_TEST_SP1_GUEST=ecdsa-verify ZKMINER_TEST_SP1_FIB_N=10
ZKMINER_TEST_SP1_JOBS=1`), and record the level, the RESULT charge line and the server's
`metal-mem` lifetime max. That max must be ≤ the charge. On a 24 GB Mac the run is expected at 2^27.

## How to rerun

```bash
S=/Users/user/zkminer/scratch/sp1/W7/ZS13b; W=/Users/user/zkminer/zk-miner-wt-sp1-ZS13b
source /Users/user/zkminer/env.sh; cd $W
make -f Makefile.mac mac-build-sp1-worker
CARGO_TARGET_DIR=$W/target cargo test --offline --locked --release -p zkminer-cli --test sp1_metal_claim_sim --no-run
# copy target/sp1/release/zkminer-prove-sp1 to $S/home/.zkminer/provers/ and the test binary to $S/tools/sp1_metal_claim_sim
$S/tools/claim.sh claim-u2j3 ZKMINER_TEST_SP1_UNCLAIMED=2 ZKMINER_TEST_SP1_JOBS=3
$S/tools/claim.sh ecdsa-j1 ZKMINER_TEST_SP1_GUEST=ecdsa-verify ZKMINER_TEST_SP1_FIB_N=10 ZKMINER_TEST_SP1_JOBS=1
~/zkminer/bin/gpu-run --light -- cargo test --offline --locked -p zkminer-prover --features testing --lib
cargo test --offline --locked -p zkminer-cli --bin zkminer
~/zkminer/bin/gpu-run --light -- make -f Makefile.mac mac-test-sp1 SP1_TEST_ARGS="metal_tier metal_coexist sp1_metal macos_zs"
$S/tools/xcheck.sh x86_64-unknown-linux-gnu $S/logs/xcheck-linux.log -p zkminer-prover -p zkminer-prove-sp1 -p zkminer-cli --all-targets
$S/tools/xcheck.sh x86_64-pc-windows-msvc $S/logs/xcheck-win.log -p zkminer-prover -p zkminer-prove-sp1 --lib --bins
```

## Disk

- 42 GiB free after the runs (47-58 GiB during the item, with other agents building).
- **This worktree's `target/` (13 GB) is deleted at merge.**
- `scratch/sp1/W7/ZS13b` holds 0.9 GB (the HOME clone and the logs). The HOME can be deleted after
  the gate; keep `logs/` and `tools/`.
