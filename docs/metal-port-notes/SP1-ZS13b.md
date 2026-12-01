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
| `dispatcher::WorkerPool::sp1_proof_charge(measured)` → `Sp1ProofCharge { want, at_2p27, guest }` | (new) | `want` = `expected_host_peak("sp1")` (ZS3's table figure for the worker's level, at least the stored figure) **+ guest**, never clamped (`sp1_charge_with_guest`; fix round 1's clamp to RAM less the reserve was removed in fix round 2). With no live ZS3d record and a working set that allows 2^28, the level charged is 2^28 (fix round 2). `at_2p27` = the same at 2^27, present only when the worker may run a 2^28 it chose itself (`sp1_metal_may_fall_back`: a 2^28 level, or no live record on a working set ≥ 24 GiB; not a forced setting, not 2^27 or paused). `pick(fits)` returns `want` if it fits, else `at_2p27` if that fits, else `None`. Off macOS, or for a figure a test pinned, the charge is `expected_host_peak("sp1")` alone, with no guest and no fallback. |
| `expected_host_peak("sp1")` | table figure for the level, at least the stored figure | Unchanged in value. The rule moved into `sp1_metal_figure_at` / `sp1_metal_floor_inputs` / `within_ram` so the charge can use it at 2^27 too. |
| `host_want` (prove path: the reservation, `host_side_refusal`, the ZS11 RISC Zero busy marker and the memory wait's `needed`) | expected peak, at least the execute spike over the warm server | + guest, and at least `sp1_proof_charge(..).want` (macOS, SP1; fix round 2: so a no-record proof is reserved at 2^28's charge first). The execute-spike rule is unchanged (`with_execute_spike`). |
| `prove_on_slot`: `host_side_refusal` | refused when `host_want` cannot be admitted | Refused only when the 2^27 charge cannot be admitted either (`host_want_2p27`), when the worker may fall back. |
| `prove_on_slot`: reservation | `reserve_host_memory(want)`, then `make_host_room` | Fix round 1: `reserve(want)`, `make_host_room(want)` (idle workers are recycled for 2^28 first, as before ZS13b), then `reserve` / `make_host_room` at 2^27's charge (logged), then the measurement preemption at `want`, then at 2^27's. The typed shortage reports the smallest charge (`needed` = 2^27's when there is a fallback). |
| `prove_on_slot`: before the `Prove` is sent | — | **Guest marker** `<state file>.guest` (`sp1_metal_coexist::Kind::Guest`: dispatcher pid, the whole guest, the slot key, and, fix round 1, ` admitted=2^27` after the key when the proof was admitted at 2^27's charge: `GUEST_AT_2P27`). It is removed when the proof ends; a stale marker from an earlier proof is removed. |
| Worker `make_room_for_guest` → `metal_tier::guest_coming` | — | Reads the marker (only the parent's, only when fresh). The guest counts as **growth** in `choose_for_server_start`, so ZS3's existing rule starts 2^27, or refuses and pauses, when the guest keeps 2^28 out. Fix round 1: a proof admitted at 2^27 gets a 2^27 server (`cap_to_admitted`), and a warm 2^28 server is ended for it. A warm or starting server whose setting does not fit beside the guest (`guest_misfit` = `sizing::misfit`) is ended first, and the proof's own start then chooses again. The tier table is not changed. |
| CLI claim gate (`run.rs`, after the job's measurement) | the backend-wide gate at the table figure | Also this job's `sp1_proof_charge(measured peak).pick(backend_fits_for_claim)`. When that is `None`, the job is not claimed this tick (logged once a tick). |
| Charges that derive from the proof charge (ZS11) | — | The ledger holds the reservation (now with the guest), so the RISC Zero admission beside SP1, the RISC Zero busy marker (`host_want`) and the memory wait's `needed` all follow it. `make_room_for_paused_sp1` (resume at 2^27) and `sp1_concurrent_capacity` keep the table figure: neither is a proof's charge. |

**Selection.** When the larger charge no longer fits 2^28, even after recycling idle workers, the
dispatcher admits the proof at 2^27's charge and tells the worker so. The worker then caps that
proof's server to 2^27 (fix round 1). Without that, a worker reading more free memory than the
dispatcher could have started 2^28 beside a 2^27 reservation. When neither charge fits, the proof
waits, or the worker pauses, as it does for any shortage. A worker that starts 2^27 or pauses
because of a guest records that as its level (ZS3d `started` / `start_refused`). Later proofs, small
guests too, are then charged and run at that level until the adaptation raises it again (after 300 s
with a margin, 600 s after any change). This is the same as for any other shortage.

## The invariant, by construction

`memory.rs` (the cap's doc comment) and `the_mac_measure_cap_room_under_the_proof_charge` were
rewritten. The charge is the table figure plus the guest, so "server group peak with the guest ≤
charge" holds for any guest up to the cap, measured or not, whenever the guest-free peak is under
the table figure. The test checks that for ecdsa-verify at 2^28 (21.21 ≤ 22.0; 0.79 GiB left with a
4 GiB guest), zkop-mix at 2^28 (5.95 GiB) and zkop-mix on the 24 GB tier (19.25 − 15.12 = 4.13 GiB).
It covers guests of 32 KiB, 42 MiB, 1 GiB, 3 GiB and 4 GiB, each both measured and unmeasured.
Fix round 1: the test computes the charge with the dispatcher's own rule (`sp1_charge_with_guest`).
Fix round 2 removed that clamp: a 24 GB Mac admits a guest of up to 1.75 GiB (charge 21 GiB,
4.13 GiB above zkop-mix's peak with it) and never an unmeasured proof, which is exactly what the
worker's own rule starts its server beside. The doc says the condition is a measured one, and that
it does not cover the 2^27 fallback on a 36 GB Mac (see Remaining risks).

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

All runs used exclusive `gpu-run --huge --no-budget` with memguard running, and one heavy SP1 process
ran at a time. Correction (fix round 2, review r2): memguard did act. It paused (SIGSTOP) the SP1
server for about 5 s for "fast wired growth" during the round-0 ecdsa-verify run (12:55:53-12:55:58
local, inside `logs/ecdsa-j1`) and during fix round 1's (14:33:37-14:33:42, inside
`logs/f1-ecdsa-j1`), and in the reviewers' runs (`~/zkminer/.gpulock/memguard.log`). Those wall
times include that stop. Every proof still passed. The tools are copies of ZS13's (`tools/claim.sh`,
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

- **The invariant rests on measured peaks.** "Server peak with the guest ≤ charge" holds whenever
  the guest-free peak is under the table figure. That was measured only with guests of at most
  about 50 MiB (ecdsa-verify 21.21 GiB with its 49 MiB guest). A guest that really uses close to
  4 GiB also writes a larger memory trace, and no run has measured that. The owner step below
  covers it.
- **The dispatcher and the worker read memory differently.** The dispatcher reads free + external
  + purgeable; the worker reads free + inactive. The worker can refuse a start the dispatcher
  admitted. It then pauses, and the dispatcher waits for memory with no attempt spent (ZS3d/ZS11).
  `f1-coexist-2` hit this: the dispatcher saw 28.5 GiB, the worker 26.78 GiB, for an unmeasured
  proof (27.47 GiB needed at 2^27). The opposite case, a worker starting 2^28 beside a 2^27
  reservation, is closed by the cap (fix round 1).
- **The worker's 2^27 cap was not exercised live.** It needs a warm 2^28 level and memory in the
  1.5 GiB band between the two charges after recycling. `cap_to_admitted`, `guest_coming` and the
  marker round trip are unit-tested.
- **A level with no live record** (fixed in fix round 2). It was charged 2^27 (ZS11 fix round 1) and
  the worker could inherit 2^28 and start it (`f1-coexist-3` phase C: charged 20.50 GiB, server
  `phys_footprint` lifetime max 10.73 GiB for fibonacci). Now the proof charge is 2^28's first, with
  the 2^27 fallback and its cap. The backend-wide claim gate before the measurement still charges
  2^27 there, so it does not refuse a claim the per-job gate's fallback would admit.
- **The 2^27 fallback can pass its charge whatever the guest** (review r2). 2^27's 28 GiB-budget
  figure (20.5 GiB with the worker) is not an upper bound: the Groth16 helper sizes its heap from
  the memory then free. The review's busy-Mac claim sim ran at 2^27 with 80-180 KiB guests and
  peaked at 20.89 GiB (SP1 group), 0.39 GiB over, inside the 3 GiB reserve. The "by construction"
  statement covers 2^28 and the 24 GB tier only; `memory.rs` now says so. The tier table is not
  changed (item rule).
- **A warm server that does not fit beside a large guest is restarted for that proof** (about 4-5 s,
  ZS3d's switch). `f1-coexist` did this live for the unmeasured 4 GiB guest. The SDK printed its
  known prewarm panic (SP1-ZS10.md U2) and recovered. Small guests (the claim sim's 32-64 KiB,
  ecdsa's 49 MiB) never trigger it.
- **A learned SP1 peak (`host_peak_for_slot`, at least the table figure) may already contain a large
  guest.** The guest is then charged twice, which errs on the safe side. Today nothing stores such a
  figure with a guest that large.
- **An unmeasured proof is charged the whole 4 GiB on top.** Every claim is measured first (H1), so
  only the convenience path (`prove`, `execute_peak_bytes` 0) meets it.
  - On a 36 GiB Mac it needs about 27.5 GiB available for 2^27 (`f1-coexist`: proved at 2^27, after
    the worker ended its 2^28 prewarm).
  - On a 24 GB Mac it is never admitted (19.25 + 4 + 3 > 24 GiB), and neither is a measured guest
    over 1.75 GiB. The worker would refuse both (fix round 2: fix round 1's clamp admitted them and
    the worker then paused the proof).
- **The claim sim's assertion "admitted at the level" assumes an idle Mac.** It predates ZS13b. Tries
  1 and 2 of round 0 failed on it while other agents were building; this round's runs passed.
- **A claim can still be refused at dispatch after the claim gate admitted it** (review r1, ecdsa
  first try). Recycling the measure worker did not give back enough. This predates ZS13b; the old
  charge would have been refused too.
- The base defect `a_risc0_worker_group_is_counted` (release only) is still open.

## Fix round 1

`sp1-metal-int` had moved to `28f6db55` (the ZS13 note only). It was merged first (`cecc3d9e`), and
everything below was re-run on that tip. The SP1 fork had also moved, from `acde45312` to
`96d2f582a` (LH1: one Metal kernel and its note, no SDK change). The worker was rebuilt against it
(its SDK code is the same), and ZS13's `acde45312` server was kept. The fork itself was not edited.

| Review finding | Severity | Resolution |
|---|---|---|
| Phase C of `sp1_metal_coexistence_live` (W4 gate check 7, KS1 re-gate) breaks: `prove` has no measurement, so it is charged +4 GiB | major | Phase C now sends its proof as a claim does: `prove_min_vram` with the guest's measurement (`SP1_FIB_GUEST_PEAK`, 64 KiB, the claim sim's figure rounded up). Its hog is sized from `sp1_proof_charge` and topped up when memory comes back after B. **Run live** (`f1-coexist-3`): B, C and A pass. D is "not exercised", as in ZS11's `r2-e10` |
| Admitted at 2^27's charge while the worker runs 2^28 | minor (x2) | The guest marker says ` admitted=2^27`, and the worker caps that proof's server to 2^27 (`cap_to_admitted`). A warm 2^28 server is ended first (`guest_coming`) |
| The 2^27 fallback skips recycling idle workers | minor | New order: 2^28 (reserve, then recycle), then 2^27 (reserve, then recycle), then the measurement preemption |
| The shortage reports the 2^28 charge | minor | `needed` is the smallest charge the proof could run at |
| The guest-inclusive charge is never admitted on a 24 GB Mac | minor | Clamped within RAM less the reserve (`sp1_charge_with_guest`). The invariant test computes through it. **Reverted in fix round 2**: the worker refused what the clamp admitted |
| The level persists after a large guest | minor | Documented (Selection) |
| The invariant is conditional on measured peaks | minor | Documented in `memory.rs` and Remaining risks; owner step |
| The claim sim assumes an idle Mac | minor | Documented (predates ZS13b) |
| The worker side was never exercised live | minor | `f1-coexist` (below) ran it: guest marker read, warm 2^28 ended, guest counted, 2^27 started, proved |
| Claim then refusal (review ecdsa try 1) | minor, pre-existing | Documented |
| The reviewer's ledger-only eviction test | minor | Nothing to change (a note on the review's own test) |

**Unit tests (new or changed).**

- `dispatcher::sp1_proof_charge_tests::the_guest_inclusive_charge_stays_within_ram`: 24 GB clamp,
  the committed term, fallback kept or dropped (replaced in fix round 2).
- `an_sp1_proof_on_a_mac_is_charged_its_guest`: the marker with ` admitted=2^27` carries the whole
  4 GiB unmeasured guest.
- `sp1_metal_coexist` tests: the suffix round trip.
- Worker `metal_tier::tests::a_proof_admitted_at_2p27_gets_a_2p27_server`.
- Worker `metal_coexist::tests::only_the_parents_fresh_guest_marker_counts`: reads the admitted
  setting.
- `memory::the_mac_measure_cap_room_under_the_proof_charge`: computed through the dispatcher's rule,
  with the 24 GB clamp.

**Results.**

| Gate | Result |
|---|---|
| `zkminer-prover --features testing --lib` (`gpu-run --light`, `logs/f1-unit-prover.log`) | **405 passed**, 0 failed, 1 ignored |
| `zkminer-cli --bin zkminer` (`logs/f1-unit-cli.log`) | **216 passed** |
| SP1 worker targeted (`logs/f1-unit-sp1-targeted.log`) | **105 passed**, 1 failed (the known release-only base defect `a_risc0_worker_group_is_counted`), 1 ignored. Build-script tests pass; groth16 17/17 |
| clippy, prover + CLI `--tests` (`logs/f1-clippy-{prover,cli}.log`) | rc 0; the same warnings and sites as at round 0 (line shifts only). No allow attribute |
| clippy, worker (`RUSTC_WORKSPACE_WRAPPER=clippy-driver make -f Makefile.mac mac-check-sp1`, `logs/f1-clippy-sp1.log`) | the same 4 base sites as ZS11 |
| Linux xcheck (`logs/f1-xcheck-linux.log`) | rc 0, 29 warnings, the same set as round 0 |
| Windows xcheck (`logs/f1-xcheck-win.log`) | rc 0, 35 warnings, the same count as round 0 |
| rustfmt | no hunk on this round's lines; `dispatcher.rs` 15 and worker `main.rs` 16, as at the round's base |

**Live runs** (exclusive `gpu-run --huge`, memguard running, one heavy SP1 process at a time, KS1 forced on for each run only):

| Binary | sha256 |
|---|---|
| `zkminer-prove-sp1`, this round (SDK `96d2f582a`) | `25283b51…2be25697` |
| `sp1-gpu-server-metal` (`acde45312`, unchanged) | `50169e9d…524b94c8` |
| `zkminer-prove-risc0-metal` (unchanged) | `0d0ee0fc…9b9ffc4b` |
| `sp1_metal_claim_sim` / `sp1_metal_coexistence_live` (`f1-coexist-3`) | `1c5bccaa…175df6f9a` / `bd1fe657…c9ad11ad` |

Full hashes: `scratch/sp1/W7/ZS13b/fix1/binaries.sha256`.

- **Claim sim UNCLAIMED=2 JOBS=3** (`logs/f1-claim-u2j3.*`): **PASS**, 78.7 s.
  - 2 jobs were measured and not claimed. 3 were claimed (simulated), proved in 16.8, 15.9 and
    16.0 s wall, and accepted by the pinned v6.1.0 verifier; the negative controls reverted.
  - Every charge was 22.00 GiB (guests 32-64 KiB), admitted **at the level**. The server started
    2^28 and stayed there.
  - No measurement refusal, no 2^27 admission, no shortage.
  - SP1 group peak 17.92 GiB.
- **ecdsa-verify at 2^28** (`logs/f1-ecdsa-j1.*`): **PASS**, 38.0 s.
  - Measured 15,266,346 cycles, guest peak 51,036,208 bytes.
  - Charge **22.05 GiB**, admitted at the level (2^27's would have been 20.55 GiB).
  - Proved at 2^28 in 24.8 s wall (23.6 s in the worker); the verifier accepted it.
  - Server `phys_footprint` lifetime max **19.55 GiB** (`metal-mem`), sampled SP1 group peak
    19.43 GiB: **within the charge**, 2.50 GiB to spare.
- **`sp1_metal_coexistence_live`.**
  - `f1-coexist` (the round's first test build): phase C was still `prove`, unmeasured, charged
    24.50 GiB. The worker read the guest marker and ended its prewarmed 2^28 server: "this proof's
    guest (4.000 GiB) does not fit beside this worker's running 2^28 server". It then counted the
    guest, started **2^27** (27.47 needed of 28.03 GiB) and proved in 40.6 s. This is the worker side
    running live. The run failed only because memory came back after B (26.99 → 28.01 GiB), so the
    hog left the proof fitting without recycling ("not exercised"). That led to the top-up.
  - `f1-coexist-2` (with the top-up): RISC Zero was recycled, but the worker refused 2^27 with the
    4 GiB guest at its own figure (26.78 GiB, 27.47 needed) while the dispatcher saw 28.5 GiB. It
    paused, and the dispatcher waited for memory with no attempt spent. `prove` returned the
    shortage, so phase C failed. That led to the measured send.
  - `f1-coexist-3` (the record): **PASS**, 230 s.
    - B: RISC Zero proved in 2.5 s after the SP1 group was recycled.
    - C: charge 20.50 GiB plus 64 KiB of guest; the hog left 22.23 GiB; RISC Zero was recycled; SP1
      proved in 22.9 s.
    - A: no SP1 server start during the RISC Zero proof; the group max was 0.01 GiB.
    - A2: prewarmed again.
    - D: not exercised, as in ZS11's `r2-e10`.

## Fix round 2

`sp1-metal-int` had not moved (still `28f6db55`, already merged at `cecc3d9e`), so there was nothing
to merge. The SP1 fork is still at `96d2f582a`. Everything below was re-run on this round's tip.

| Review finding | Severity | Resolution |
|---|---|---|
| The 24 GB clamp lets the dispatcher and the claim gate admit SP1 proofs that the worker's tier rule always refuses on a 24 GB Mac. The worker then pauses, and a claimed proof waits out its window | major | **Clamp removed.** `sp1_charge_with_guest` is now the figure plus the whole guest. The dispatcher's committed term (`charge + 3 GiB ≤ RAM`: the claim gate's `backend_fits_for_claim` and `host_side_refusal`) is then the same inequality as the worker's ceiling check (`group + guest ≤ RAM − 3 GiB`, the ceiling the dispatcher spawns it with) and committed check (`misfit`). On a 24 GB Mac both admit a guest up to 1.75 GiB and never an unmeasured proof. New test `the_dispatcher_admits_only_what_the_worker_starts` runs both rules for 24, 32 and 36 GiB Macs and 8 guests, measured and unmeasured. It calls the worker's own `sp1_metal_sizing::misfit`; the file is shared by `#[path]`, so this is the same code. The CLI's per-job decline now says when the charge can never fit this Mac. Such a job is not claimed. The H1 gate still measures it (up to about 3 GiB on 24 GB), which costs a measurement and no penalty |
| No live record: charged 2^27's figure without the 2^27 cap | minor | `sp1_metal_may_fall_back` now also covers "no live record" when the working set allows 2^28 (≥ 24 GiB). The proof is charged 2^28 first, and `host_want` takes at least that charge. When only 2^27's fits, the proof is admitted at it and the marker says ` admitted=2^27`. A paused level is still charged 2^27 only, because a pause resumes at 2^27 at most (`Adapter::cap`) |
| The dispatcher (free + external + purgeable) and the worker (free + inactive) read memory differently | minor | Not changed; documented (Remaining risks). It is safe for the machine: the worker refuses, and the proof waits with no attempt spent. Making the dispatcher read the worker's figure would change every macOS admission, which is outside this item |
| `make_room_for_paused_sp1` and `sp1_concurrent_capacity` keep the table figure without the guest | minor | Kept. **To accept explicitly at merge:** neither is a proof's charge. The proof's own reservation carries the guest, so the "peak ≤ charge" invariant does not depend on them |
| The guest marker cannot be written: the proof goes on, and the worker may run 2^28 beside a 2^27 reservation | minor | Fixed. A proof admitted at 2^27's charge whose marker cannot be written is not sent. `prove_on_slot` returns a not-attempted `HostMemoryShortage` (`needed` = the 2^28 charge), and the caller waits for memory as for any shortage. A proof admitted at its full charge still goes on with a warning, because its reservation covers either setting. This is a rare file-system error path; it is not unit-tested |
| `reclaim_for_paused_sp1` sizes its need without the guest | minor | Kept (same acceptance as the row above). It is a wait, not an overshoot: the proof's own charge recycles idle workers through `make_host_room` |
| The 24 GB invariant rests on zkop-mix's peak only | minor | It is still an owner step. With the clamp gone, the largest admitted guest on a 24 GB Mac is 1.75 GiB and the charge leaves 4.13 GiB above zkop-mix's peak with it (it was 1.88 GiB) |
| memguard did act during the ecdsa runs | minor | Note corrected (Live runs). This round's ecdsa run was paused for about 6 s as well (below) |
| The 2^27 fallback can pass its charge (20.89 vs 20.50 GiB) | minor | Documented in `memory.rs` (the cap's doc and the invariant test's doc) and in Remaining risks. The tier table is not changed |
| The worker-side 2^27 cap was never exercised live | minor | Still not exercised. Reaching it needs the dispatcher's own reading (free + external + purgeable, after `make_host_room` has recycled the measure worker's 7.25 GiB CPU prover) inside the 1.5 GiB band between the two charges, with a warm 2^28 server. The dispatcher has no override for its reading, and the claim sim asserts an idle Mac before the proof is sent. A balloon sized for that band on a Mac where other agents build was not attempted. Owner step below. `cap_to_admitted`, `guest_coming` and the marker round trip are unit-tested |
| `SP1_FIB_GUEST_PEAK` doc (32-64 KiB) | nit | Doc corrected: 32 KiB to about 9 MiB measured. 64 KiB is kept; the charge difference is under 0.01 GiB |

**Results.**

| Gate | Result |
|---|---|
| `zkminer-prover --features testing --lib` (`gpu-run --light`, `logs/f2-unit-prover.log`) | **406 passed**, 0 failed, 1 ignored (`the_guest_inclusive_charge_stays_within_ram` was replaced by `the_guest_inclusive_charge_is_the_figure_plus_the_whole_guest` and `the_dispatcher_admits_only_what_the_worker_starts`) |
| `zkminer-cli --bin zkminer` (`logs/f2-unit-cli.log`) | **216 passed** |
| SP1 worker targeted | not re-run: no worker source and no file it includes by `#[path]` changed this round (`git diff 6ebd087a -- crates/zkminer-prove-sp1` is empty; the shared files are unchanged). The worker binary is fix round 1's |
| clippy, prover + CLI `--tests` (`logs/f2-clippy-{prover,cli}.log`) | rc 0; 72 and 157 warnings, the same counts as fix round 1, none on this round's lines. No allow attribute |
| Linux xcheck (`logs/f2-xcheck-linux.log`, `--all-targets`, which builds the new all-platform test) | rc 0, 29 warnings (same) |
| Windows xcheck (`logs/f2-xcheck-win.log`) | rc 0, 35 warnings (same) |
| rustfmt | no hunk on this round's lines: `dispatcher.rs` 15 and `memory.rs` 1, as at the base |

**Live runs** (exclusive `gpu-run --huge`, memguard running, one heavy SP1 process at a time, KS1
forced on for each run only). The binaries are fix round 1's worker, server and RISC Zero worker,
plus this round's claim sim (`sp1_metal_claim_sim` `9c25222e…62fa67e1e`). Full hashes are in
`scratch/sp1/W7/ZS13b/fix2/binaries.sha256`.

- **Claim sim UNCLAIMED=2 JOBS=3** (`logs/f2-claim-u2j3.*`): **PASS**, rc 0, 78.4 s.
  - 2 jobs were measured and not claimed, with guests of 64 KiB and 1.45 MiB.
  - 3 were claimed (simulated), with guests of 32, 176 and 160 KiB, and proved in 16.0, 16.8 and
    15.9 s wall. The pinned v6.1.0 verifier accepted each, and the negative controls reverted.
  - Every charge was 22.00 GiB and was admitted **at the level**. The server started "none -> 2^28"
    and stayed at 2^28.
  - No measurement refusal, no 2^27 admission, no shortage.
  - SP1 group peak 17.77 GiB.
  - memguard took no action during this run (its log has no entry between 15:39 and 15:56 local).
- **ecdsa-verify at 2^28** (`logs/f2-ecdsa-j1.*`): **PASS**, rc 0, 38.4 s.
  - 15,266,346 cycles, with a guest peak of 51,118,128 bytes.
  - Charge **22.05 GiB**, admitted at the level (2^27's would have been 20.55 GiB).
  - Proved at 2^28 (`TIER_SETTINGS=2^28`) in 25.1 s wall (23.5 s in the worker). The verifier
    accepted it.
  - Server `phys_footprint` lifetime max **20.07 GiB** (`metal-mem`), sampled SP1 group peak
    19.95 GiB: **within the 22.05 GiB charge**, 1.98 GiB to spare.
  - memguard paused the server from 15:56:01 to 15:56:07 local ("fast wired growth", wired
    20.28 GiB), inside this run, so the wall time includes about 6 s stopped.
- `sp1_metal_coexistence_live` was not re-run. Its only change this round is a doc comment. The
  dispatcher's charge for its phase C (2^28 level, 64 KiB guest) is the same as in fix round 1:
  that path was not clamped and has a live record.

## Owner steps (owner hardware)

On a real 24 GB Mac, and on M1-M4 / plain M5 / M5 Pro, run the same two runs as ZS13's owner steps.
Also run the ecdsa-verify claim sim (`ZKMINER_TEST_SP1_GUEST=ecdsa-verify ZKMINER_TEST_SP1_FIB_N=10
ZKMINER_TEST_SP1_JOBS=1`), and record the level, the RESULT charge line and the server's
`metal-mem` lifetime max. That max must be ≤ the charge. On a 24 GB Mac the run is expected at 2^27.

Fix round 2 adds three steps:
- On a real 24 GB Mac, check that a job with a measured guest over 1.75 GiB is **not claimed**: the
  log line "Not claiming SP1 job … this Mac's memory cannot hold beside its 3 GiB reserve". Use
  `ZKMINER_TEST_SP1_GUEST` with a guest that allocates about 2 GiB (none is in the fixtures today),
  or `zkminer run` against a simulated feed.
- On a 24 GB Mac, run a heavy trace (ecdsa-verify) at 2^27 with a 16 GiB working set. Record the
  server's `metal-mem` lifetime max against the charge (19.25 GiB + guest).
- On a 36 GB Mac, exercise the worker's 2^27 cap. Hold memory so that, after the measure worker is
  recycled, the dispatcher's free + external + purgeable is between 2^27's charge + 3 GiB and
  2^28's charge + 3 GiB, with a warm 2^28 server. Expect "admitted at 2^27's" in the dispatcher's
  log, and the worker's "the dispatcher admitted this proof at 2^27's charge" followed by a 2^27
  start. The claim sim's idle-Mac assertion has to be relaxed for that run.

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
# fix round 1: ZS11's live coexistence test (W4 gate check 7), after
# cargo test --release -p zkminer-prover --test sp1_metal_coexistence_live --no-run (copied to $S/tools/)
# and the RISC Zero fibonacci guest in target/riscv-guest (copied from the main worktree)
$S/tools/coexist.sh f1-coexist-3
```

## Disk

- Fix round 2: 44 GiB free at the start, above the 40 GiB rule, so nothing was deleted. This
  worktree's `target/` is 16 GB.

- Fix round 1: 35 GiB free at the start of the round, under the 40 GiB rule. This worktree's
  `target/debug/incremental` (1.6 GiB, the only stale target of this item) was deleted first. Other
  agents' builds then moved the figure to 50-55 GiB. The round added the release test binaries of
  `sp1_metal_coexistence_live` and the claim sim, and `target/riscv-guest` (one 0.13 MB guest copied).

- 42 GiB free after the runs (47-58 GiB during the item, with other agents building).
- **This worktree's `target/` (13 GB) is deleted at merge.**
- `scratch/sp1/W7/ZS13b` holds 0.9 GB (the HOME clone and the logs). The HOME can be deleted after
  the gate; keep `logs/` and `tools/`.

## Owner acceptance (2026-12-01)

The owner accepted both items flagged "to accept explicitly at merge":
- `sp1_concurrent_capacity`, `make_room_for_paused_sp1` and `reclaim_for_paused_sp1` keep the
  table figure without the guest. Each proof's own charge includes the guest, so the worst case is
  an extra wait, not an overshoot.
- The 2^27 fallback on a 36 GB Mac can pass its 20.50 GiB charge by about 0.4 GiB (20.89 GiB
  measured, the Groth16 helper's heap), inside the 3 GiB reserve. The tier table is not changed.
