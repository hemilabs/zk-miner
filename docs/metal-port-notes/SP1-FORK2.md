# SP1-FORK2: the Mac kit on the SP1 Metal fork rebased onto hemilabs/sp1 `02d758e20` (Wave 8 pre)

SP1-MAIN1 left one open question: the Mac kit's SP1 server and worker came from the Metal fork on
`d20bbb645`, while main pins hemilabs/sp1 `02d758e20`. The fork is now rebased onto `02d758e20`
(hemilabs/sp1 branch **`zkminer/metal-rebase`** @ `bfbd9b5c3`, local only; the fork's
`sp1-gpu/docs/metal-port/notes/REBASE-02d758e20.md` and PLAN E-W8-1), and this item builds the kit from it.

**Where.** Branch `sp1int/FORK2` from `sp1int/MAIN1` (`9d2b32a7`), worktree
`/Users/user/zkminer/zk-miner-wt-sp1-FORK2`, `target` a symlink to the integration worktree's target as
in MAIN1. The fork's rebased branch is checked out in its own worktree, `deps/sp1-metal-rebase`;
`deps/sp1-metal` stays on `zkminer/metal` (`a9564320b`), whose shas the earlier notes cite. Scratch, tools
and logs: `/Users/user/zkminer/scratch/sp1/W8pre/FORK2/`, `KIT-FORK2/` (and the fork's gate,
`FORK-REBASE/`).

## What the integration needed

**No code change.** `SP1_SRC=local` with `SP1_DIR=<repo>/../deps/sp1-metal-rebase` builds the worker
`--locked` against the fork's path crates with main's lock (Makefile.mac's swap: the graphs still
agree) and the server from the same checkout. This commit adds this note only. `SP1_DIR`'s default
(`../deps/sp1-metal`) is unchanged: it still names the old branch's worktree (open question 1).

## What the rebase brings to the Mac

- **The progress file (hemilabs/sp1 #25).** The worker sets `SP1_PROGRESS_FILE` and polls it
  (`ProgressPoller`); the d20bbb645 server never wrote it, so the TUI showed an SP1 proof as
  "setting up" until it ended. The Metal server writes it now (sp1-prover's local worker client; the
  Metal server builds the same `SP1LocalNode`, nothing Metal-specific).
- #24's "out of GPU memory" proof failure (applies to Metal's budget refusals unchanged), and the
  factored jagged sumcheck of #22, ported to Metal (the fork's gate: zkop-mix 1.6 % faster).
- Everything else of the 35 commits is Windows, HIP, SYCL or CUDA code with no macOS path.

## The fork's gate (PLAN E-W7-11's, on `eca4c4b86`; details in the fork's note)

T3 sp1-gpu-sys 413 pass / 0 fail / 73 ignored (E-W7-11: 411, +2 new tests); make metal-gates PASS,
272 kernels, sbar=0; det-mode compressed and core zkop proofs accepted with the CPU goldens'
transcripts (none regenerated); Groth16 fixed randomness 8/8 byte-equal; zerocheck 28/28, logup-gkr 6/6,
IT1 5/5 + 1/1; none-backend and Linux checks as E-W7-11. zkop-mix `stark_secs` 11.124 s at 2^28 and
18.291 s at 16 GiB arena off (n=9 each; E-W7-11 11.304 and 18.577, -1.6 % both).

## The kit (KIT-FORK2)

`KIT-FORK2/dist/zkminer-0.1.0-macos-arm64.tar.gz`, 173,078,284 B, sha256
**`a6923b59279d2b9820abab5db58a7eec7aecdf186563b43c448fb28d083014d9`**. BUILDINFO: `commit=9d2b32a7…`
(`sp1int/MAIN1`'s, which this branch's code is), `commit_dirty=no`, `risc0_rev=5ac79f1c9…`, `risc0_src=git`,
`risc0_m2_ntt_fix=f402661b0… ok`, **`sp1_rev=bfbd9b5c3d2b5c6ab459e6c2f6ff8a55c0b3cd0b`**, `sp1_rev_dirty=no`,
`sp1_src=local`, `sp1_sdk_version=6.8.1`, `sp1_server=sp1-gpu-server 6.8.1, backend=metal`.

**How it was built** (`KIT-FORK2/tools/`, MAIN1's recipe; scratch build HOME, offline): `build.sh env`,
`cli`, `risc0worker` (Makefile.mac `mac-build-worker`), `sp1worker` and **`sp1server`**
(`mac-build-sp1-worker`, `mac-build-sp1-server`, both with `SP1_DIR=deps/sp1-metal-rebase`); nothing reused.
Packaged with `ASSEMBLE_SKIP_BUILD=1 KIT_SP1=1 AOT_ARCHES=none`.

| Binary | sha256 (KIT-FORK2) | KIT-MAIN1 |
|---|---|---|
| `zkminer` | `8882e719…` | `8882e719…` (same) |
| `provers/zkminer-prove-risc0-metal` | `5f434925…` | `ab8907bf…` (same code; rebuilt from this worktree) |
| `provers/zkminer-prove-sp1` | `221cfe52…` | `2661ef99…` (fork crates at `bfbd9b5c3`) |
| `provers/sp1-gpu-server-metal` | `ae70d457…` | `8da07cc4…` (reused from KS1F, `d20bbb645` line) |

| Kit check | Result |
|---|---|
| `check-macos-kit.py --version 0.1.0 --commit 9d2b32a7…` | ok |
| `check-macos-release.sh <kit>` | ok |
| `test-check-macos-kit.sh <kit> 9d2b32a7…` | **25 passed, 0 failed** |
| `test-macos-kit-sp1.sh <kit> <server> <worker>` (`gpu-run --light`, `SP1_TEST_TREE=deps/sp1-metal-rebase`) | **95 passed, 0 failed** (MAIN1: 95) |

## Install, smoke, benchmark in a fresh HOME (`FORK2/verify/`)

Every run under `env -i` with HOME `FORK2/verify/homes/fresh` (checked by each tool), config
`rpc_url = "http://127.0.0.1:9"`, the real `~/.sp1/circuits` and `~/.risc0/extensions` symlinked
read-only and removed afterwards.

- Downloaded as a browser leaves it (quarantined), `shasum -c` OK; `./install.sh` rc 0; `zkminer init`
  rc 0; `zkminer --version`: `zkminer 0.1.0`.
- `tools/macos-smoke.sh --sp1` (`gpu-run --huge`): **RESULT: ok, RISC Zero and SP1 (exit 0)**; "SP1
  setting: 2^28 for all 10 proofs", SP1 wall 146 s (MAIN1 148 s; after a refused first try and a 5 s
  memory wait, as in MAIN1). No process of the HOME left. Its server left
  `zkminer-sp1-progress-<pid>.txt` in the HOME's `TMPDIR` (`proof=… PROVE_SHARD=11/11 RECURSION_REDUCE=4/4 …`).
- `zkminer benchmark` once (`gpu-run --huge`):

| | KIT-MAIN1 | KIT-FORK2 | Change |
|---|---|---|---|
| RISC Zero zkop-mix | 68.15 s | 68.55 s | +0.6 % |
| RISC Zero weighted STARK rate | 902.6K c/s | 901.5K c/s | -0.1 % |
| SP1 zkop-mix | 11.32 s (4.42M c/s) | 11.16 s (4.48M c/s) | -1.4 % (faster) |
| SP1 Groth16 wrap (chacha-mix, by difference) | 12.80 s | 12.81 s | +0.1 % |
| Score | 3.47 MzkOP/s | 3.48 MzkOP/s | |

No change over 3 %. The SP1 gain matches the fork gate's -1.6 %.

## The TUI's SP1 progress on a Mac

`FORK2/verify/tools/progress_probe.py` speaks the worker protocol (length-prefixed bincode, as
`zkminer-prover-protocol`'s codec) to the **installed** `zkminer-prove-sp1` in the fresh HOME: `Hello`,
`Warmup`, one `Prove` (fibonacci, n = 5,000,000, Groth16), and records every `ProveStage` the worker
sends the host, which `run`'s TUI turns into the proof's stage line. **PASS:** 10 reports, `Setup` at
4.6 s, then `Prove` 0/0 → 0/3 → 1/5 → 3/5 (total final) → 4/5 → 5/5, then `Finish` at 15.8 s; the
proof (16.7M cycles, 356-byte Groth16 seal) returned at 28.5 s (`FORK2/verify/logs/20-probe.out`,
`logs/probe/events.json`). With the d20bbb645 server the same exchange can only show `Setup` until the
proof returns (no file is written; SP1-MAIN1). memguard paused the probe's process once for 5.1 s
(SIGSTOP/SIGCONT, gpu-run's warning); the reports are in order around it.

## Open questions

1. **`SP1_DIR`'s default** is `../deps/sp1-metal`, the `zkminer/metal` worktree. Builds that rely on the
   default still get the `d20bbb645` fork. Either check out `zkminer/metal-rebase` there once its shas are
   no longer needed for review, or point the default (Makefile.mac, assemble-macos.sh, RELEASE-DEPS.md) at
   `../deps/sp1-metal-rebase`. Left as is here: the kit passes `SP1_DIR` explicitly.
2. The fork's `zkminer/metal-rebase` is local only (the fork's push URL is disabled). Publishing it, and
   whether to replace `zkminer/metal` with it, is the owner's call.
3. Ports left open on the fork (PARITY): the zerocheck point-at-infinity mode (`SP1_GPU_ZC_INF`, off on
   Metal) and the wave-uniform `v8` kernels; #24's out-of-memory reporting is not yet exercised on a Mac.
4. Main's own test failures named in SP1-MAIN1 (card-cap threshold, RSS self-guard) are untouched here.
