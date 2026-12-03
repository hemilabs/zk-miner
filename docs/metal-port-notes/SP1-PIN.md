# SP1-PIN: the hemilabs/sp1 pin moves to the Metal port (`9c3feb5e3`) (Wave 8 pre)

hemilabs/sp1 PR #30 (`zkminer/metal`) is merged: `main` = **`9c3feb5e36323024839cd0acdf142cdf123ffe69`**,
a merge of `02d758e20` (the old pin) and `bfbd9b5c3` (the fork's `zkminer/metal-rebase`, which passed
the fork gate in SP1-FORK2). Its tree is `bfbd9b5c3`'s (`48e75a14e`). This item pins it. The Mac kit
now builds the SP1 worker and the Metal server from the commit `Cargo.toml` pins (`SP1_SRC=git`), as
CI does. A local fork checkout is no longer needed.

**Where.** Branch `sp1int/PIN` from `sp1int/FORK2` (`7b9f2dbb`), worktree
`/Users/user/zkminer/zk-miner-wt-sp1-PIN`. Its `target` is a symlink to the integration worktree's
target, as in MAIN1 and FORK2. Scratch, tools and logs are in `/Users/user/zkminer/scratch/sp1/W8pre/PIN/`
and `KIT-PIN/`. `deps/sp1-metal` and `deps/sp1-metal-rebase` were only read. Nothing was pushed and
no workflow was triggered.

## What changed

| File | Change |
|---|---|
| `Cargo.toml` | all 18 hemilabs/sp1 `rev`s `02d758e20…` -> `9c3feb5e3…`; the pin comment names #30 and keeps the earlier history |
| `Cargo.lock` | the 50 `source = "git+https://github.com/hemilabs/sp1?rev=…"` lines, and nothing else (below) |
| `Makefile.mac` | the SP1_SRC text (git mode now builds a worker that proves); the new local-mode pin guard and `SP1_ALLOW_UNPINNED` (below); `mac-prereqs-sp1` reports the pin, the guard and whether the server's checkout is at the pin |
| `scripts/ci/macos-sp1.sh` | the "pin has no Metal backend" message no longer says the pin predates the port (owner step). `source` also writes `SP1_ALLOW_UNPINNED` (1 for a manual `sp1_ref`, 0 for the pin) |
| `scripts/ci/test-macos-sp1.sh` | the new message, and the two `SP1_ALLOW_UNPINNED` lines checked: 37 -> **39 passed, 0 failed** |
| `.github/workflows/build-macos.yml` | the "hemilabs/sp1" step comment (no longer "the pin until it moves to the Metal port"). No job, input or skip changed; the 7 TEMPORARY skip lines are unchanged |
| `RELEASE-DEPS.md` | the SP1 row (`9c3feb5e3`, before it `02d758e20`); "The SP1 source" (git mode is how CI builds and the only build a release takes; the local guard) |
| `docs/ci-macos.md` | "Which SP1": the pin has the port; `sp1_ref` runs with `SP1_ALLOW_UNPINNED=1` |
| `docs/macos-beta.md`, `scripts/ci/assemble-macos.sh` | `SP1_ALLOW_UNPINNED`; the default `SP1_DIR` is refused; how to build the pin as CI does |

The kit checker needed no change: `check-macos-kit.py --require-sp1-pin` takes the commit from its
caller (`assemble-release.sh` reads it from `Cargo.toml`), and no script hard-codes an SP1 commit.
What remains of `d20bbb645`/`02d758e20` outside the notes is history (measurements in code comments)
and an arbitrary short-ref usage test (`test-check-macos-kit.sh` 3e).

## Cargo.lock

`cargo metadata` (online once; cargo fetched hemilabs/sp1 `9c3feb5e3` into `~/.cargo/git`) re-locked
the 50 hemilabs/sp1 packages ("Locking 50 packages"). The new lock is byte for byte the old one with
`02d758e20…` replaced by `9c3feb5e3…` (`sed` + `cmp`). No crate was added or removed, no version
changed and no registry entry moved. The fork's changes to the crates this workspace builds add no
dependency here. They are behind `cfg(target_os = "macos")`, Metal-only switches, or `grind_pow`,
which is `grind` without its macOS test feature. `zkminer-cli` keeps `sp1-sdk` by version (through the
patch).

## The local default: refuse an SP1 checkout that does not contain the pin

`SP1_DIR` defaults to `../deps/sp1-metal`, which is on the old pre-rebase branch `zkminer/metal`
(`a9564320b`). `SP1_SRC=auto` picks local mode whenever that checkout exists, so a plain
`make -f Makefile.mac mac-build-sp1`, or `KIT_SP1=1 assemble-macos.sh` without `SP1_DIR`, would have
built an SP1 that is not the pin.

**Choice:** local mode now requires the checkout's HEAD to **contain** the pinned commit (`git
merge-base --is-ancestor <pin> HEAD`: the pin or a descendant). Otherwise every local SP1 recipe
refuses to start and names its options: check out the pin or a descendant, pass another `SP1_DIR`, or
build the pin itself (`SP1_SRC=git SP1_DIR=<checkout at the pin>`, from `scripts/ci/macos-sp1.sh source
<dir>`). The worker recipes (check, test, build) refuse through `SP1_SRC_CHECK`, the server through
`mac-build-sp1-server`. A checkout that lacks the pin's object is refused too. `SP1_ALLOW_UNPINNED=1`
builds such a checkout anyway, with a warning, and the kit then records `sp1_src=local` and that
`sp1_rev` (a release refuses it, as before).

Why this and not "git by default": git mode still needs a checkout at the pin for the server (it is
built in its own workspace), so it cannot work with no setup either. A refusal with the options is
less surprising than silently building a different source than the one asked for. The defaults
(`SP1_DIR`, `SP1_SRC=auto`) are unchanged, and nothing in `deps/` was touched. CI is unaffected: for
the pin it is git mode, and for a manual `sp1_ref` (a one-commit-deep checkout, which cannot show
ancestry) `macos-sp1.sh source` sets `SP1_ALLOW_UNPINNED=1`.

These cases were checked: default `deps/sp1-metal` worker and server refused before any build;
`deps/sp1-metal-rebase` (`bfbd9b5c3`, the pin's parent) refused, and passed with `SP1_ALLOW_UNPINNED=1`
(warning); a one-commit-deep checkout of the pin passes in local mode; `mac-prereqs-sp1` in local and
git modes.

## Verification

All on the M5 Max (36 GiB), 2026-12-02/03. Every cargo, test, kit-test, install, smoke and benchmark run
used a scratch HOME under `scratch/sp1/W8pre/PIN/` (checked by each tool). Configs had
`rpc_url = "http://127.0.0.1:9"`. The real `~/.sp1/circuits` and `~/.risc0/extensions` were symlinked
read-only into the verify HOME for the smoke and benchmark, then removed. Builds reused
`CARGO_TARGET_DIR=/Users/user/zkminer/zk-miner-wt-sp1/target`.

| Check | Result |
|---|---|
| clippy, as MAIN1 (`-p zkminer-prover-protocol -p zkminer-config --all-targets`; `-p zkminer-prover --features testing --lib --bins --tests`; `-p zkminer-cli --bins --tests`; `-p zkminer-prove-sp1 --bin zkminer-prove-sp1 --tests`, SP1 from the new git rev) | rc 0 each; 168 + 10 warning lines, the same per-crate counts as MAIN1's (`logs/clippy-*.log`) |
| `cargo test -p zkminer-prover-protocol -p zkminer-config` | **112 passed** (MAIN1 112) |
| `cargo test -p zkminer-prover --features testing` (MAIN1's set) | **625 passed, 1 failed, 21 ignored** (MAIN1 the same; the failure is main's `worker_lifecycle::a_worker_that_lost_its_server_…`) |
| `cargo test -p zkminer-cli` (mock worker rebuilt) | **371 passed, 0 failed** (MAIN1 371) |
| `cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1 -- --test-threads=1` (git pin `9c3feb5e3`) | **235 passed, 1 failed, 3 ignored** (MAIN1 the same; the failure is main's card-cap threshold test) |
| RISC Zero Metal worker tests | not rerun: the crate and its graph are unchanged by this item (risc0 does not depend on SP1); MAIN1's known RSS self-guard failure stands |
| `scripts/ci/test-macos-sp1.sh` | 39 passed, 0 failed (37 before, + 2 new) |
| `scripts/ci/test-workflow-expressions.py` | 1865 passed, 0 failed |
| Linux type-check: `cargo check --target x86_64-unknown-linux-gnu --workspace --all-targets --offline --locked` (stub C compilers and fake OpenSSL as KS1, `NVCC=off HIPCC=off`, `RISC0_SKIP_BUILD=1`) | **rc 0**: sp1-sdk, sp1-cuda (the client) and zkminer-prove-sp1 from `9c3feb5e3` type-check for Linux. Not checked here: nothing linked or run; the risc0 guest builds (`RISC0_SKIP_BUILD`); the `cuda`/`rocm`/`intel` feature builds (nvcc, hipcc, icpx); the Linux/Windows `sp1-gpu-server` builds of the new commit (CUDA, HIP, SYCL: `scripts/ci/sp1-fork-check.sh`, Docker on x86_64 or the workflows, neither run here) |

### The kit (KIT-PIN), built as CI builds it

`KIT-PIN/tools/build.sh`, steps in a scratch build HOME, offline after the fetch:
- `src`: `macos-sp1.sh source KIT-PIN/sp1-src` fetches hemilabs/sp1 at the pin one commit deep from
  GitHub, giving `SP1_SRC=git`.
- `env`, `cli`, `risc0worker` (Makefile.mac `mac-build-worker`), all rebuilt.
- `sp1worker` and `sp1server`: CI's `macos-sp1.sh build-worker` / `build-server`, with
  `RUSTUP_TOOLCHAIN` pinned and `SP1_METAL_CACHE_DIR=off`. Both go into **fresh** target dirs
  (`KIT-PIN/target/sp1`, `target/sp1-server`). The worker's SDK comes through cargo's git source of
  `9c3feb5e3`; the server is built in the pinned checkout.
- Nothing was reused from an earlier kit.
- Packaged with `ASSEMBLE_SKIP_BUILD=1 KIT_SP1=1 AOT_ARCHES=none SP1_SRC=git SP1_DIR=KIT-PIN/sp1-src`.

`KIT-PIN/dist/zkminer-0.1.0-macos-arm64.tar.gz`, 173,056,241 B, sha256
**`958f00e2b3681d2a14bdbab5062c3c2955488634356a148ce1a2c0260a5834fb`**. BUILDINFO: `commit=0e27bbb9…`
(this branch's code commit), `commit_dirty=no`, `risc0_m2_ntt_fix=f402661b0… ok`,
**`sp1_rev=9c3feb5e36323024839cd0acdf142cdf123ffe69`**, `sp1_rev_dirty=no`, **`sp1_src=git`**,
`sp1_sdk_version=6.8.1`, `sp1_server=sp1-gpu-server 6.8.1, backend=metal`, circuit v6.1.0.

| Binary | sha256 (KIT-PIN) | KIT-FORK2 |
|---|---|---|
| `zkminer` | `8882e719…` | `8882e719…` (same) |
| `provers/zkminer-prove-risc0-metal` | `72803946…` | `5f434925…` (same code, rebuilt; risc0 binaries have differed between rebuilds since MAIN1) |
| `provers/zkminer-prove-sp1` | `834a96a3…` | `221cfe52…` (SDK from cargo's git source of `9c3feb5e3`, not the fork's path crates) |
| `provers/sp1-gpu-server-metal` | `5cc14e2c…` | `ae70d457…` (not byte-identical; see below) |

**The server is not byte-identical to KIT-FORK2's,** and cannot be. Both are 88,822,624 B, built from
the same tree. Every difference in `strings` is one of these:
1. The server embeds the commit it was built at (`--capabilities` `commit=`): `bfbd9b5c3…` there,
   `9c3feb5e3…` here.
2. Go's VCS stamp in gnark-ffi's cgo library: `vcs.revision=9c3feb5e3…`, `vcs.time`, `vcs.modified=false`
   from the plain clone (absent in FORK2's worktree build), and so a different Go build ID.
3. As a result, `__rodata` and `__go_buildinfo` grow by 128 B each and the following layout shifts.

Section sizes are otherwise equal. So the benchmark was run (below).

| Kit check | Result |
|---|---|
| `check-macos-kit.py --version 0.1.0 --commit 0e27bbb9…` | ok |
| `check-macos-kit.py --require-sp1-pin 9c3feb5e3… …` (the release's SP1 rule) | **ok**: the first Mac kit with SP1 that a release would take (`sp1_src=git` of the pin) |
| `check-macos-release.sh <kit>` | ok |
| `test-check-macos-kit.sh <kit> 0e27bbb9…` | **25 passed, 0 failed** |
| `test-macos-kit-sp1.sh <kit> <server> <worker>` (`gpu-run --light`, `SP1_TEST_TREE=KIT-PIN/sp1-src`) | **95 passed, 0 failed** (FORK2 95) |

### Install, smoke, benchmark in a fresh HOME (`PIN/verify/`)

- The download was quarantined, as a browser leaves it, and `shasum -c` was OK.
- `./install.sh` (under `env -i`) rc 0. `zkminer init` rc 0. `zkminer --version`: `zkminer 0.1.0`.
- `tools/macos-smoke.sh --sp1` (`gpu-run --huge`): **RESULT: ok, RISC Zero and SP1 (exit 0)**.
  - "SP1 setting: 2^28 for all 10 proofs". SP1 wall 147 s (FORK2 146 s), after one refused first try
    and a 5 s memory wait, as in MAIN1 and FORK2.
  - No process of the HOME was left.
- `zkminer benchmark` once (`gpu-run --huge`):

| | KIT-FORK2 | KIT-PIN | Change |
|---|---|---|---|
| RISC Zero zkop-mix | 68.55 s | 68.65 s | +0.1 % |
| RISC Zero weighted STARK rate | 901.5K c/s | 900.3K c/s | -0.1 % |
| SP1 zkop-mix | 11.16 s (4.48M c/s) | 11.13 s (4.49M c/s) | -0.3 % |
| SP1 Groth16 wrap (chacha-mix, by difference) | 12.81 s | 13.18 s | +2.9 % |
| Score | 3.48 MzkOP/s | 3.49 MzkOP/s | |

No change over 3 %. The wrap is a difference of two single timings (MAIN1 saw 13.34 vs 12.80 s
between two kits of the same server code), and the SP1 STARK numbers are unchanged.

## Commits

| Commit | What |
|---|---|
| `0e27bbb9` | the pin, Cargo.lock, the stale-pin texts, the local pin guard |
| this note | SP1-PIN.md |

## Open questions

1. **C1 for the new commit.** `sp1-fork-check.sh` (the Linux Docker CUDA/HIP/SYCL server builds and
   the Windows ones) was not run here: there is no x86_64/Docker host and no workflow was triggered. PR #30's
   own CI on hemilabs/sp1 is the owner's evidence. Linux and Windows releases now ship
   `sp1-gpu-server` built from `9c3feb5e3`.
2. **`deps/sp1-metal`** is still on `zkminer/metal` (`a9564320b`). Local builds that rely on the default now
   stop with the options instead of building it. Checking out `main` (`9c3feb5e3`) there would make
   the default work again.
3. MAIN1's main-side failures (worker_lifecycle server-lost, SP1 card-cap threshold, risc0 RSS
   self-guard in release) are untouched.
4. The 7 TEMPORARY CI skip lines stay. The macOS SP1 job (`ZKMINER_MACOS_SP1=on`) should now pass its
   "hemilabs/sp1" step on the pin. That is untested on the runner.
