# Release dependencies (macOS / Metal, risc0 3.1)

What a zk-miner build on this branch takes from outside the repository, how it is pinned, and how
to build it on a clean macOS machine (a CI runner) or against a local risc0 checkout. Item B9-DEP;
evidence in `docs/metal-port-notes/B9-DEP.md`. The pin moved to `28b4bef33` when GitHub main was merged
into the macOS beta (W10-INT, `docs/metal-port-notes/W10-INT.md`), then to `37b434755`, which gates the
fork's non-Metal changes to Metal builds (W10-GATE; W10-PIN, `docs/metal-port-notes/W10-PIN.md`), then
to `81ee699e3`, the same branch rebased onto hemilabs/risc0 `release-3.1` @ `eb847a1af` (W12-REBASE,
`docs/metal-port-notes/W12-REBASE.md`), then to `a424eda4b` (hemilabs/risc0 branch
`zkminer/metal-3.1-v2-titanv`): `81ee699e3` plus three CUDA-only commits, which change nothing a
Metal build runs (the rv32im `eval_check_ef` compare-and-subtract on sm_70, the CUDA wrap releasing its stack
reservation and preloading the SRS after the pool, and an opt-in pinned copy of the Groth16 key,
`RISC0_GROTH16_PINNED_KEY`). For a Mac, `a424eda4b` builds what `81ee699e3` built. Then to `bffe8d996`,
`a424eda4b` plus rzup's download host moved to `artifacts.risczero.net`, as upstream risc0 did: the old
S3 bucket now answers 403, and the new host serves the same blobs. Then to `531017d2f` (hemilabs/risc0
branch `zkminer/sycl-exception-safety`): `bffe8d996` plus the Intel SYCL layer's entry points no longer
letting a C++ exception into Rust (a segment size too large for an Intel card aborted the worker; it is
now a typed out-of-memory answer). Intel only: a Mac or CUDA/HIP build compiles none of it. Then to
`7c4909e9c` (hemilabs/risc0 #45, the merge of #44 into `zkminer/sycl-exception-safety`): `531017d2f`
plus the CUDA four-step NTT running on Turing (RTX 20, T4), where an instance needing more than the
card's 64 KB of shared memory a block failed every proof; it now runs with fewer columns a block. CUDA
only: a Metal build is unchanged. Then to `59f957601` (hemilabs/risc0 #46, `zkminer/turing-perf`): the
rv32im eval_check kernel at 2 blocks per SM on Turing, where 3 held it to 128 registers and it spilled
(RTX 2080 Ti 3.7% faster). Compiled for sm_75 only: other GPUs and a Metal build are unchanged. Then to
`8e5ba7c97` (hemilabs/risc0 branch `zkminer/intel-groth16-unroll`, `59f957601` merged into it): `59f957601`
plus Arc Pro B70 speed-ups, the Intel Groth16 prover's limb loops unrolled (its G2 MSM had kept its field
arithmetic in private memory) and the seven commits of `zkminer/b70-perf`, which had not reached this line:
eval_check without the XMX chains (on the 3.1 circuit they spill), split by constraint degree; the HAL
pooling half of a 24 GiB+ card; segment receipts lifted and joined as a tree; the witgen sort windowed.
Intel only in effect; the shared files they touch (rv32im witgen's per-cycle columns, a HAL test, the
recursion fold) keep every other backend's behaviour. Then to `5ac79f1c9` (hemilabs/risc0 branch
`zkminer/metal-m2-fix`): `8e5ba7c97` plus three Metal-only commits, first tested on `bffe8d996` as
branch `zkminer/metal-3.1-v2-racefix` @ `210f2cf29` (the same three; their Metal sources are identical
here). `4d64956f9` fixes the two races the synchronization review confirmed: rv32im GPU witness
generation reads a snapshot of the rows taken before it starts, not rows neighbouring threads are
still writing (`RISC0_METAL_WITGEN_SINGLE_BUFFER=1` restores the old mode), and a failed Metal command
buffer the runtime retired outside a sync fails the next host read instead of returning incomplete
data; M5 Max at po2 20: `--benchmark` 253.3 s -> 254.6 s (+0.5%), peak GPU memory 9612 -> 9823 MiB.
`f402661b0` makes every barrier around the NTT's 8-lane transposes a threadgroup barrier: with the
`simdgroup_barrier` CUDA's `__syncwarp` was ported to, every multi-pass NTT came out wrong on an M2
(`applegpu_g14`) at random elements, so every proof failed the NTT self-check; with barriers on both
sides 20568 of 20568 runs were exact there, and an M5 Max measured no cost (254.78 s -> 254.88 s).
`5ac79f1c9` makes rv32im `eval_check` skip the opt-in kernel forms an M2 cannot build (baseline, R12,
R15e: "Compute function exceeds available stack space"; a selected one falls back to the default
evalfast, which builds and is CPU-exact there). A 16 GB M2 then proved and verified the whole worker
benchmark at po2 19 (~91K cycles/s) and po2 20 (~108K c/s). Other backends build what `8e5ba7c97` built.
Then to `c4523d5fc` (hemilabs/risc0 branch `zkminer/keccak-identity`): `5ac79f1c9` plus the Keccak
identity stage of the two Keccak STARK proof systems (`identity_keccak`, the "keccak-256" hash suite,
`VerifierContext::keccak_identity()`; CPU only, every GPU build refuses that suite) and the
`risc0-evm-model` crate (the Facts registry's seal codec and a Rust model of its verifier), which
`crates/zkminer-cli` pins at the same rev. No HAL or kernel change: golden seals bit-identical on
CUDA, HIP and Intel.
Then to `1cc9771a8` (hemilabs/risc0 `release-3.1`, #48): the merge of `zkminer/metal-m2-fix` @
`78ffcbe8a`, which is `5ac79f1c9` with #47 (`zkminer/keccak-identity` @ `3ee0983e2`) merged in. Its
tree is `3ee0983e2`'s, and `release-3.1` now holds every commit above. It is the Keccak stage
after three soundness review rounds:
- malformed seals and inclusion proofs are errors, not panics;
- `identity_keccak` refuses an inner receipt identity.zkr cannot use (`UnusableInnerReceipt`), which
  the CPU unit answers as bad input, not as its own fault;
- STARK parameters are bound to their info string and hash suite;
- `verify_keccak_identity_seal` checks a seal's program and returns the claim it proves;
- the codec refuses a repeated withheld query position itself, and the miner re-grinds on that as on
  its own check;
- each crate with test hooks exports `TEST_HOOKS`, which the worker and the CLI assert false at
  compile time.

Seals, receipts, control roots and the GPU paths are unchanged. The fork's `zkminer gates` workflow
runs the seal tests zk-miner keeps `#[ignore]`d.

Then to `d0afbd836` (hemilabs/risc0 `release-3.2`, merged as PR #49): `release-3.1` @ `1cc9771a8` with
upstream v3.2.0 merged in, the fix of GHSA-2hwm-f3w3-mqh4. risc0-zkvm 3.2.0, the circuit crates 4.2.0,
risc0-groth16 3.0.7 (rzup component 0.3.0, the 2026-12-01.1 setup; prover image `v2026-12-01.1`). It
changed the recursion control root (`361e9e5b…`), the Groth16 verifier parameters (selector
`0x2f34b762`) and the Keccak identity stage's control ID (`493156dd…`) and root (`62aaba10…`): no
risc0 3.1 receipt verifies under 3.2, and the reverse. On top of the merge: the rv32im and recursion
kernels regenerated for the 3.2 circuits (GPU golden seals equal to the CPU's on CUDA, HIP and Intel),
the Keccak identity constants and `risc0-evm-model` for 3.2, the rv32im CPU witness filled as on
the GPU in GPU builds, the Intel multipass split re-derived and the Keccak identity stage's test
fixtures re-recorded (hemilabs/risc0 PR #49). zk-miner's protocol moved to 21 (a 3.1 worker is refused at the handshake),
and its risc0 3.2 verifier pins name the 743111 deployments of 2026-12-16
(`crates/zkminer-chain/src/deployment.rs`: the v3.2 Groth16 verifier and the risc0 3.2 Keccak STARK
Facts registry and adapters). The Registry owner switched `risczero.groth16.v1` and the `.r2` Keccak
STARK ids to them on 2026-12-17 (blocks 7,448,727 to 7,448,733); before that, the routed risc0 3.1
adapters failed the pins and those ids were refused.

Then to `72292ef6e` (hemilabs/risc0 `zkminer/release-3.2-metal-check`, `d0afbd836` + 2 commits): the
Metal re-check of the 3.2 rv32im evalfast tables that `d0afbd836` left pending (the tripwire in
`rv32im/src/prove/hal/metal/eval_check.rs` held 3.1's 642/484, so no macOS Metal build compiled; now
646/488, bit-exact with the CPU at po2 20 on an M5 Max) and risc0-zkp's `TAG_POW` import gated to
x86_64 (unused on aarch64, which broke the fork's own `-Dwarnings` builds on a Mac). Seals, receipts,
control roots and the other GPU paths are unchanged.

Then to `0db1f5727` (hemilabs/risc0 `release-3.2`, the merge of PR #52; `release-3.2` had taken
`72292ef6e` as #50 and the Metal Groth16 test-tier change as #51): the Windows CUDA fix for a worker
that died now and then with `0xC0000006` (STATUS_IN_PAGE_ERROR) at the start of proving, more often
under load. Under WDDM a GPU has no concurrent managed access: while a kernel runs anywhere on the
device the host must not touch globally attached managed memory, and the host filled the recursion
witgen and accum contexts and the Keccak witgen context (`cudaMallocManaged` structs) while another
thread's kernels could be running. The contexts are now attached to their own stream
(`cudaMemAttachSingle`) before the host writes them; a no-op on devices with concurrent managed
access and on HIP. On an RTX 5090: 0 crashes in 216 proofs under load (3 in 108 before); the attach
costs ~10-20 µs per call, ~0.01% of a run. #51 moves the Metal Groth16 minimum-tier tests to
4.5 GiB, the floor zk-miner set in #89. Seals, receipts and control roots are unchanged.

Then to `0f1e11264` (`release-3.2`, the merge of PR #53): the async recursion witgen
(`RISC0_CUDA_REC_WITGEN`) is now on by default on Windows CUDA, as on the other platforms. It was
off there because the host touched the managed contexts while kernels could be in flight; since #52
the contexts are attached to their stream and the async path reads their fields from host copies.
Windows HIP stays off (untested); `RISC0_CUDA_REC_WITGEN=0` turns it off. On an RTX 5090: 270
proofs with it on, 0 faults; per call the recursion witgen 5.91 -> 4.50 ms and the accum
2.48 -> 1.46 ms (medians), a whole round ~0.7% faster. Seals, receipts and control roots are
unchanged.

**Rule (item KS1F): every macOS kit's risc0 contains `f402661b0`.** A kit was built from a branch
whose pin was still `81ee699e3` and failed every proof on an M2. So `scripts/ci/assemble-macos.sh`
refuses a build unless the risc0 commit it builds from has the fix in its history
(`git merge-base --is-ancestor f402661b0 <rev>`), asked of the source cargo actually uses: in git mode
the commit `Cargo.lock` resolves hemilabs/risc0 to, in cargo's own git database
(`$CARGO_HOME/git/db/risc0-*`); with `RISC0_SRC=local` the `RISC0_DIR` checkout's `HEAD`. It fails
closed: a commit whose history it cannot read there (not fetched, a shallow clone, no checkout) is
refused too, with the reason. The kit's `BUILDINFO` then says `risc0_m2_ntt_fix=<full sha> ok`, and
`scripts/ci/check-macos-kit.py` rejects a kit without that line or whose `risc0_rev` is a known
pre-fix pin (`81ee699e3`). The required commit and the known-bad list are written once, in
`scripts/ci/macos-validated.sh` (`RISC0_M2_NTT_FIX`, `RISC0_KNOWN_BAD_REVS`). A later pin needs no
change there as long as it descends from `f402661b0`; one that does not (a rebase that rewrote it)
must carry an equivalent fix, and then the variable names its sha.

## The pins

| what | source | pin |
|---|---|---|
| 17 risc0 crates (`risc0-zkvm`, `-zkp`, `-sys`, `-build`, `-build-kernel`, `-groth16`, `-groth16-sys`, `-circuit-{rv32im,recursion,keccak}` and their `-sys`, `-core`, `-binfmt`, `-zkos-v1compat`, `-zkvm-platform`) | `https://github.com/hemilabs/risc0`, branch **`release-3.2`** @ `0f1e11264` (the merge of PR #53, async recursion witgen on Windows CUDA, on #52 = `0db1f5727`, the Windows CUDA managed-memory fix, on #51 and on #50 = `zkminer/release-3.2-metal-check` @ `72292ef6e`: `release-3.2` @ `d0afbd836` = PR #49, merged as `4f77a8fba`, the same tree, plus the Metal re-check; `release-3.1` @ `1cc9771a8` with upstream v3.2.0 merged in; `1cc9771a8` is #48, the merge of `zkminer/metal-m2-fix` @ `78ffcbe8a`: #47, `zkminer/keccak-identity` @ `3ee0983e2`, merged into `5ac79f1c9`; `5ac79f1c9` is on `zkminer/intel-groth16-unroll` @ `8e5ba7c97`, with `zkminer/sycl-exception-safety` @ `59f957601` merged in; that with #44 merged in, then #46; on `zkminer/metal-3.1-v2-titanv` @ `bffe8d996`, on `zkminer/metal-3.1-v2` @ `81ee699e3`) | `rev = "0f1e112641…"` (`Cargo.toml` `[patch.crates-io]`; `risc0-evm-model` at the same rev in `crates/zkminer-cli/Cargo.toml`) |
| `rzup` (risc0-build's toolchain lookup) | same rev, through risc0-build | (follows the rev) |
| `risc0-circuit-recursion-zkrs`, `risc0-circuit-recursion-control-zkrs` | crates.io | `=4.2.0` (`Cargo.toml` `[patch."https://github.com/hemilabs/risc0"]`); `Cargo.lock` checksums `25e6efbd…8795a` and `87c9d69a…157bf`; tarballs `5c3763e1…` and `a92366bb…`, the fork's LFS oids |
| sppark | `hemilabs/risc0-sppark` | rev `5f68eb3e…` (unchanged) |
| SP1 crates | `hemilabs/sp1` | rev `70867c364…` (hemilabs/sp1 `main`, the merge of #31, the cbindgen fix on top of #30, the Metal port; before it `9c3feb5e3…`, and before that `02d758e20…`, the merge of #29; see `Cargo.toml`) |
| guest crates (`crates/zkminer-prover/guests/risc0/*`) | crates.io (`risc0-zkvm` 3.0.5) and the RustCrypto risc0 forks on GitHub | each guest's own `Cargo.lock` (unchanged) |

**W12-REBASE:** `81ee699e3` is branch `rebase/metal-3.1` of the risc0 repository
(`/Users/user/zkminer/deps/risc0-3.1-rebased`): `37b434755` rebased onto `release-3.1` @ `eb847a1af`,
which is `5beab26b5` plus #42 (`7ae63a70d`, recursion-sys `build.rs`: the ROCm fast asserts on
Windows, ROCm only). Only the five commits that descend from `5beab26b5` were rewritten (W10-R0's merge
of release-3.1 now merges `eb847a1af`); every other fork commit keeps its sha. Its tree is exactly
`git merge-tree eb847a1af 37b434755` (`66f7770fa`): `37b434755`'s tree plus #42's 7-line `build.rs`
change. `81ee699e3` is on hemilabs/risc0 as branch `zkminer/metal-3.1-v2`; the
paragraphs below describe `37b434755`, which is unchanged in `81ee699e3` apart from #42.

`37b434755` is `/Users/user/zkminer/deps/risc0-3.1` after the Wave 10 phase-2 merge
(`Merge metal/W10-GATE`). Its first parent `28b4bef33` (the phase-1 merge, `Merge metal/W10-R0`) is the
Wave 9 beta pin `d94ef6501` (the release-3.1 port of Wave 8, the 3.1 security fixes of B9-SEC, merge
`abea7c97c`, and the 4 GiB Groth16 wrap, B9-G1 `afb524d8e` and B9-4G `d94ef6501`) merged with upstream
hemilabs `release-3.1` @ `5beab26b5`, which GitHub main pinned until W10-INT
(`git merge-base --is-ancestor 5beab26b5 37b434755` holds). The two commits that release-3.1 had and the
beta pin lacked are the ROCm evalfast `eval_check` regeneration for the 3.1 circuit (4 files, ROCm only).
W10-GATE (`404ae8dcf`, merged as `37b434755`) adds no Metal behaviour change: the five metallibs are
byte-identical and its interleaved worker A/B is inside A-vs-A at the default and 4 GiB budgets.
That branch is on hemilabs/risc0 as `zkminer/metal-3.1` (it holds `37b434755`). A pin always names a
pushed commit: if a pinned branch is rebased or amended, the rev in `Cargo.toml` and the 18
`source = "git+…"` lines in `Cargo.lock` must be updated to the pushed sha.

**What the Metal fork changes on the other platforms: nothing by default.** W10-R0's audit (the fork
note `docs/metal-port/notes/W10-R0.md` in the risc0 repository) found six fork changes active off Metal.
W10-GATE (`docs/metal-port/notes/W10-GATE.md`, table "The changes") gates each of them to Metal builds,
`cfg!(all(feature = "metal", any(target_os = "macos", target_os = "ios")))`, so a CUDA, ROCm, Intel or
CPU build behaves like upstream release-3.1 unless a knob opts in. Each knob keeps its "off" spelling,
and any other value turns the change on, on every build:

| change | default on Metal | default elsewhere (= release-3.1) | knob |
|---|---|---|---|
| keccak requests right-sized to the smallest po2 that holds their inputs (control ids stay under `KECCAK_CONTROL_ROOT`) | on | off: the session's keccak max po2 | `RISC0_KECCAK_RIGHTSIZE_PO2` (`0` = off) |
| per-process zkr program cache | on | off: a program is built per call | `RISC0_METAL_REC_ZKR_CACHE` (`0`/`off`/`false` = off) |
| recursion ZK noise drawn on a helper thread (same RNG and draws) | on | off: drawn on the proving thread | `RISC0_RECURSION_NOISE_OVERLAP` (`0` = off) |
| rv32im data witness dropped after `step_accum` at every po2 | on | off: po2 >= 22 only | `RISC0_METAL_DROP_DATA_EARLY` (`0` = off) |
| Groth16 graph build memoized, digest overlapped (`fast.rs`, also compiled for Intel) | on | off | `RISC0_G16_GRAPH_MEMO` (`0` = off) |
| `RISC0_REC_HOST_CHAIN_MIN_LEN` read | yes (default 16) | not read: CUDA/ROCm use 16 | Metal only |

`risc0_circuit_recursion::prove::zkr::get_zkr` has upstream's signature again on every platform,
`fn(&str, usize) -> Result<Program>` (the Metal path calls the new `get_zkr_shared`); zk-miner calls
neither. The CPU recursion witgen runs on the caller's trace off Metal, as upstream. The remaining
differences off Metal are additive public items (`verify_seal`, `prewarm_p254_ctrl`, `get_zkr_shared`,
`Hal` methods whose defaults keep the old sequence), test-only helpers and log/error wording; on macOS
without `metal`, `risc0_zkp::hal::metal` is no longer compiled and zkvm's `metal` feature refuses
non-macOS targets (zk-miner enables `metal` only for the macOS worker).

Evidence: the CPU-only suites on this Mac assert the upstream defaults, and `cargo check --target
x86_64-unknown-linux-gnu --tests` with `prove`, `cuda`, `rocm` and `intel` type-checks the gated code
(W10-GATE's stand-in compilers; nothing is compiled for a GPU or linked). No CUDA/HIP/SYCL compile and no
non-Metal GPU run was possible here: a Linux/Windows CI run of the fork is still needed before GitHub main
relies on this pin for those platforms.

Do not `cargo update` the risc0 crates: a rev is used, not a branch, so that a moved branch head can
never change the build without a review (the same rule as for sppark and SP1).

### Why the zkrs crates come from crates.io

In git, `risc0/circuit/recursion-zkrs/src/zkrs.tar.xz` and `recursion-control-zkrs/src/zkrs.tar.xz`
are Git LFS objects. Cargo's git checkout never runs LFS (also not with
`CARGO_NET_GIT_FETCH_WITH_CLI`), so it leaves the 132-byte pointer files, and the crates' build
scripts refuse them (`src/zkrs.tar.xz is a git-lfs pointer, not the tarball … depend on this crate
from crates.io`). The crates.io 4.1.0 packages are byte-identical to the fork's: the same `build.rs`
and `src/`, and the tarballs' sha256 (`53388c58…26c2` lift, `202fd7e7…187f` control) equal the
fork's LFS oids. Nothing else that a zk-miner build reads is stored in LFS. (The other LFS file,
`groth16_proof/groth16/stark_verify.circom`, is only read by risc0's `xtask setup_groth16`.)

### Build inputs outside the crate directories

A git dependency is a checkout of the whole repository at the rev, so the risc0 build scripts find
everything they read outside their own crate (the Metal kernels and shared headers under
`risc0/build_kernel/kernels/metal`, `risc0/sys/kernels`, …), exactly as in a local checkout. Every such
file is tracked in git (`git status --ignored` of the fork shows nothing untracked but an unrelated
lockfile). The cuda2metal headers are compiled into `risc0-build-kernel` (`include_str!`). The offline
(AOT) archive tooling, `tools/metal_aot`, is not a build input: `make -f Makefile.mac mac-build-aot`
uses it from cargo's checkout (see below).

## Building on a clean macOS machine (CI)

CI does this with the repository's scripts, each pinned and checked (`docs/ci-macos.md` has the jobs,
the runner and every pin; `.github/workflows/build-macos.yml` runs them). On a clean Apple Silicon Mac
(Command Line Tools or Xcode, python3; no sudo and no Homebrew needed), from a checkout:

```sh
# 1. The validated Metal compiler: Metal Toolchain 27B47 (`Apple metal version 32023.922`), downloaded
#    from Apple's CDN, SHA-256 checked twice, mounted read-only (no Xcode, Apple ID or sudo). Never the
#    runner's own Xcode compiler for a release: another compiler build is unvalidated GPU code
#    (docs/macos-beta.md, "Metal compiler"). In a workflow it writes METAL_TC to $GITHUB_ENV;
#    elsewhere it prints the export line: run that line before step 3.
scripts/ci/macos-metal-toolchain.sh "$TMPDIR/metal-tc" pinned

# 2. rustup 1.29.3 (rustup-init, SHA-256 pinned) and the toolchain rust-toolchain.toml names (1.97.1);
#    rzup built --locked from the hemilabs/risc0 rev Cargo.toml pins, then the RISC Zero Rust guest
#    toolchain 1.97.0 through it (risc0-build compiles the 13 benchmark guests; 1.97.0 is what they were
#    built and measured with); protoc 36.2 (the official zip, SHA-256 pinned) for risc0-groth16's
#    circom-witnesscalc build script. No C++ guest toolchain and no Docker. Prints the PATH and
#    PROTOC lines to export outside a workflow.
scripts/ci/macos-toolchains.sh "$TMPDIR/tools"

# 3. The kit (RISC0_SRC=git, the rev Cargo.toml pins): Makefile.mac mac-build-worker with the kit's
#    settings (minimum macOS 26.0, the compiler wrapper), its checks, the package and
#    check-macos-release.sh. AOT_ARCHES=none: the release kit has no offline archives.
AOT_ARCHES=none scripts/ci/assemble-macos.sh dist/macos
#    mac-build-worker = cargo build --locked --release -p zkminer-prove-risc0 --features metal --bin zkminer-prove-risc0-metal
#                       cargo build --locked --release -p zkminer-cli
```

The workflow splits step 3 (`ASSEMBLE_BUILD_ONLY=1`, prune, then `ASSEMBLE_SKIP_BUILD=1 AOT_ARCHES=none`)
to fit the runner's 14 GB disk, and runs `scripts/ci/macos-cpu-tests.sh` in a second job.

Notes:

- `NVCC=off HIPCC=off` and `-j >= 4` are set by Makefile.mac. When cargo is called directly, set them
  yourself (`-j 1..3` can deadlock the -sys build scripts on cargo's jobserver).
- Never set `RISC0_SKIP_BUILD`: it embeds empty guest ELFs.
- risc0-build strips every `CARGO*` variable from the guest builds, so the guests' crates go to
  `$HOME/.cargo`, not `$CARGO_HOME`. Cache both on CI.
- The guest image ids depend on the build host's `$HOME`, because cargo registry paths end up in
  the guests' panic messages. A build under a different `HOME` gives different benchmark-guest
  image ids, for example `05bd9ebe…5169` for memory-merkle here and `49b4b5a1…a331` with the fresh
  `HOME`. Nothing compares these ids to a fixed value (they are benchmark and test programs; mining
  jobs bring their own ELFs), and receipts from either build verify.
- The Metal compiler version is part of the kernel cache key and of what the GPU runs. The validated
  binaries were built with Metal toolchain 27B47 (`Apple metal version 32023.922`), which step 1
  fetches; `assemble-macos.sh` refuses metallibs from any other compiler unless
  `METAL_COMPILER_UNVALIDATED=1` (then `BUILDINFO` says `metal_compiler_validated=no`, which
  `release.yml` refuses).
- The runner most likely has no usable Metal GPU, so it can build but not run the worker's GPU tests,
  the benchmark, or the AOT archive build (whose dump tests load the kernels on the device).

## Local development against a risc0 checkout

Cargo.toml is never edited for this. Two ways:

```sh
# Recommended: Makefile.mac. RISC0_SRC=auto (the default) picks `local` when $(RISC0_DIR) holds a risc0
# checkout (default ../deps/risc0-3.2), else `git`.
make -f Makefile.mac RISC0_SRC=local RISC0_DIR=/path/to/risc0 mac-build-worker

# Plain cargo (paths relative to this repository: ../deps/risc0-3.2):
cargo --config .cargo/risc0-local.toml build --release -p zkminer-prove-risc0 --features metal --bin zkminer-prove-risc0-metal
```

The committed `Cargo.lock` always records the git rev. A path patch changes 20 entries of it: the
risc0 crates lose their `source` line, and the zkrs crates become the checkout's path crates. In
local mode, Makefile.mac derives that local form from the committed lock (an awk filter; the
B9-DEP note shows it is byte for byte what cargo writes). It swaps the local form in for the recipe,
runs cargo `--locked`, and moves the committed lock back on exit, so the working tree stays clean. A
checkout whose dependency graph differs from the pinned rev fails `--locked`: use
`RISC0_LOCAL_LOCKED=0` for that, and expect cargo to re-resolve those entries. Plain
`cargo --config .cargo/risc0-local.toml` rewrites `Cargo.lock` in place. Run `git checkout Cargo.lock`
before committing. In local mode cargo warns that the two zkrs patches are unused. That is expected,
because the checkout's own zkrs crates are used (with their LFS content, so the checkout needs
`git lfs pull`).

`mac-test-risc0-*` run the fork's suites inside `$(RISC0_DIR)`, so they need a checkout in both
modes. `mac-build-aot` / `mac-install-worker` build the dump tests in the risc0 tree the worker came
from. In local mode that is the checkout. In git mode it is a copy of cargo's checkout in
`target/aot-risc0-<rev>`, with the two LFS pointers replaced by the crates.io tarballs, each checked
against its pointer's sha256. Cargo's own checkout is never modified.

## SP1 on Metal (development build; SP1 Metal port item ZS5)

The SP1 worker (`zkminer-prove-sp1`) and its Metal server (`sp1-gpu-server-metal`) build with
Makefile.mac's SP1 targets (`make -f Makefile.mac help`; `docs/metal-port-notes/SP1-ZS5.md`). The kit
includes them when it is built with `KIT_SP1=1` (item ZS6, `docs/macos-beta.md` "The kit with SP1");
CI builds that kit when its SP1 setting is on (item ZS7: `build-macos.yml`'s sp1 job, `docs/ci-macos.md`
"SP1 on Metal"; that CI setting is off by default, and it needs a pinned hemilabs/sp1 commit with the
Metal port). Once installed, SP1 on Metal is **on by default only on an Apple M5 Max (not an Ultra)
with at least 36 GiB of memory**, and off by default on every other Mac (items KS1A, KS1B; the chip is
`sysctl machdep.cpu.brand_string`). `ZKMINER_SP1_METAL=1` / `=0`, or `[prover] sp1_metal = true` /
`false` in `~/.zkminer/config.toml`, overrides the default (the environment wins); forcing it on keeps
the SP1 worker's memory rules (`docs/macos-beta.md`, "The SP1-on-Metal kill switch"). What they need
beyond the risc0 build:

- **Go 1.24 or newer** on `PATH`, for the server only: gnark-ffi's build script runs `go build`
  (cgo) for the native Groth16 prover, a static library the server links with the CoreFoundation and
  Security frameworks. The worker needs no Go. `mac-prereqs-sp1` checks it.
- **The guest ELFs, prebuilt** (no Succinct toolchain on the Mac): `ZKMINER_SP1_GUESTS_DIR` (default
  `../fixtures/sp1/elf`) must hold the 7 guests `build.rs` embeds, matching the committed
  `scripts/mac/sp1-guests.sha256`. Those are the bytes CI's `sp1-guests` job built (the Windows worker
  embeds the same artifact). `scripts/mac/sp1-guests.sh fetch <run-id> <dir>` downloads a run's
  artifact with `gh` and installs it only if it matches. CI keeps that artifact for 7 days. The macOS
  CI does not need it: its `sp1-guests` job rebuilds the guests the same way in every run with SP1
  on, and the sp1 job takes them only when they match the pins (ZS7). For local builds the fixtures
  stay the copy of record.
- **The SP1 source.** The pinned hemilabs/sp1 rev (`70867c364`, the merge of #31, on top of #30, the Metal port) has
  the Metal backend and `sp1-cuda`'s macOS server path. `SP1_SRC=git` builds the worker's SDK from it
  through cargo's git source and the server in `SP1_DIR`, which must then be a checkout at that rev
  (`scripts/ci/macos-sp1.sh source <dir>` fetches one, one commit deep, and prints the `SP1_DIR` and
  `SP1_SRC` to export): this is how CI builds the kit, and the only build a release takes
  (`sp1_src=git`). `SP1_SRC=local` (the default when `SP1_DIR`, `../deps/sp1-metal`, holds a checkout)
  patches a checkout's crates in with `cargo --config`, as `RISC0_SRC=local` does; its HEAD must
  contain the pinned rev (be it or a descendant), so the default `deps/sp1-metal`, on the pre-pin
  branch `zkminer/metal`, is refused, not built (`SP1_ALLOW_UNPINNED=1` builds such a checkout anyway,
  with a warning; the kit then says `sp1_src=local` and its `sp1_rev`). It swaps in a Cargo.lock without the 50 `hemilabs/sp1` source lines (what cargo writes for
  the path crates: the fork's graph equals the pin's for every crate this workspace builds), runs
  `--locked`, and moves the committed lock back. `SP1_LOCAL_LOCKED=0` is for a checkout whose graph
  differs. The server is built in `SP1_DIR` (its own workspace and lock) from the same checkout, so
  the worker's SDK and the server always come from one commit. The build recipes refuse a checkout
  with uncommitted changes to tracked files, or untracked files under `crates/`, `sp1-gpu/` or
  `slop/` (`SP1_ALLOW_DIRTY=1` builds it, tagged `<HEAD>+dirty.<hash of the changes>`), and
  `mac-install-sp1` refuses to install a pair from two trees. A recipe that swaps Cargo.lock refuses
  to start on a lock left in its swapped form (a killed recipe leaves it so; the message names the
  saved copy in `target/.Cargo.lock.saved.*` to move back); other lock edits are kept.
- **jq** (`/usr/bin/jq` on macOS 15 and later), for the link check below.
- **Disk.** The worker's target dir (`target/sp1`) took 6.5 GB here. The server's (`target/sp1-server`)
  needs tens of GB more; the only size measured is 26 GB apparent for a target copied from the fork's
  (20 GB of it in `release/build`), not a fresh build. Fresh builds with CI's settings
  (`CARGO_INCREMENTAL=0`, `CARGO_PROFILE_RELEASE_DEBUG=0`; ZS7, 2026-11-24): worker 2.7 GB, server
  2.9 GB plus 0.27 GB of Go build cache. `mac-prereqs-sp1` warns below 40 GiB free.
  An install that runs out of disk fails and installs nothing.
- **The minimum macOS** (`ZKMINER_MACOS_MIN`, default 26.0) for the Rust link, the `cc` objects and
  the cgo objects alike (`scripts/mac/sp1-build-env.sh`; the server build also sources the fork's
  `sp1-gpu/scripts/metal-env.sh`). After each build `scripts/mac/sp1-check-link.sh` reads the
  binary, every crate archive (`.rlib`, with the native objects rustc bundles) and every native
  archive a build script links (`otool -l`, from cargo's JSON messages, which are replayed for fresh
  crates; an object passed by `cargo:rustc-link-arg` is not seen) and fails the build, removing the binary, when the binary's
  minos is not the minimum or any object is newer. A grep for ld's "built for newer 'macOS'
  version" warning cannot work: rustc hides linker output on a successful link (the
  allow-by-default `linker-info` lint). Because of these flags the worker has its own target dir,
  `target/sp1`, so the risc0 recipes' builds are not invalidated.

## Testing the git build before the branch is pushed

Point the git URL at a local mirror. The second rule matters: `https://github.com/hemilabs/risc0` is
a prefix of `https://github.com/hemilabs/risc0-sppark`, and git's `insteadOf` matches prefixes, so
without that rule sppark would be fetched from the mirror and fail.

```sh
git clone --mirror /Users/user/zkminer/deps/risc0-3.1 /Users/user/zkminer/scratch/w9/mirror/risc0.git
CARGO_NET_GIT_FETCH_WITH_CLI=true GIT_CONFIG_COUNT=2 \
  GIT_CONFIG_KEY_0=url.file:///Users/user/zkminer/scratch/w9/mirror/risc0.git.insteadOf \
  GIT_CONFIG_VALUE_0=https://github.com/hemilabs/risc0 \
  GIT_CONFIG_KEY_1=url.https://github.com/hemilabs/risc0-sppark.insteadOf \
  GIT_CONFIG_VALUE_1=https://github.com/hemilabs/risc0-sppark \
  make -f Makefile.mac RISC0_SRC=git mac-build-worker
```
