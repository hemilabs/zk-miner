# SP1-KIT-36GB: the macOS kit with SP1, rebuilt and installed fresh on the 36 GB Mac (Wave 8 pre)

The macOS kit was rebuilt from `sp1-metal-int` at `2d14cea5` (KS1A merged, SP1 on Metal on by default
from 36 GB) and the SP1 fork's tip `78880d565`. It was then installed the way a user installs it: from
a quarantined copy of the tarball, with `install.sh`, into a brand-new empty HOME with no `ZKMINER_*`
or `SP1_*` variable set. Every run below used the defaults.

**Result: the kit builds, passes its checks, installs, and runs both backends on the default.**
- `zkminer benchmark`: rc 0, both rows. RISC Zero zkop-mix **68.29 s**, SP1 zkop-mix median **11.31 s**
  at 2^28, score **3.47 MzkOP/s**. No overlap between the two backends.
- The claim sim against the installed provers passes: 3/3 proofs accepted by the pinned verifier,
  9/9 negative controls revert, no refusal.
- An install over an existing install, an uninstall and a reinstall all work. The reinstalled kit
  passes `tools/macos-smoke.sh --sp1`.
- **Two findings for the owner**, both in the kit's own text and scripts, and neither changed here
  (see Findings):
  - **K1:** the installer, README and BUILDINFO still say SP1 is off by default.
  - **K2:** the first `macos-smoke.sh --sp1` on the fresh install failed. The SP1 benchmark started
    while only 23.19 GiB was free, against the 23.49 GiB that 2^27 needs. Both reruns passed.

This note is the only file this item adds. No code, test, script or workflow file changed. No kit
script was fixed, so there is no `sp1int/KIT` branch. Nothing was pushed, and Linux and Windows
behaviour is unchanged. No chain was touched:
- the config's RPC was set to a dead local address right after `zkminer init`;
- the claim sim uses a local, unforked anvil for `eth_call` only;
- no wallet or key was set.

Scratch, tools and logs: `/Users/user/zkminer/scratch/sp1/W8pre/KIT/`, laid out as `dist/` (the kit
and its `SHA256SUMS`), `logs/`, `tools/` and `binaries.sha256`.

## What was built

| Part | Source | Result |
|---|---|---|
| Kit | `KIT_SP1=1 AOT_ARCHES=none scripts/ci/assemble-macos.sh`, in a clean detached worktree of `2d14cea5`, with `RISC0_SRC=git` (pinned `81ee699e3`), SP1 local mode from `deps/sp1-metal` at `78880d565`, and `CARGO_NET_OFFLINE=true` | `zkminer-0.1.0-macos-arm64.tar.gz`: 172,138,906 B, sha256 **`edc61194…6d18`**. 333 MB unpacked, 14 files. Unsigned (no Developer ID, not notarized), as before |
| BUILDINFO | `logs/BUILDINFO` | `commit=2d14cea5…`, `commit_dirty=no`, `risc0_rev=81ee699e3…`, `min_macos=26.0`, Metal compiler 32023.922 (`metal_compiler_validated=yes`), `sp1=yes`, `sp1_rev=78880d565…`, `sp1_rev_dirty=no`, `sp1_src=local`, SDK 6.8.1, `sp1_circuit_version=v6.1.0`, **`sp1_metal_default=off`** (K1) |
| `zkminer` | release, kit flags (minos 26.0) | `bea19637…d817` |
| RISC Zero worker `zkminer-prove-risc0-metal` | release, kit flags | `b070288e…bc1f`. **The build says it changed.** It differs from the ZS10 kit's worker (`83eff981…`) and from the gates' worker (`0d0ee0fc…`, not a kit build). The worker's own crate, `Cargo.lock` and the risc0 pin are unchanged since ZS10 (`b2a8316`). It links `zkminer-prover-protocol`, whose `types.rs` changed since then (ZS13b's charge, KS1A's switch). Its RISC Zero figures below match the earlier ones |
| SP1 worker `zkminer-prove-sp1` | `Makefile.mac mac-build-sp1-worker`, SDK from fork `78880d565` | `42b69c99…` (the full sha256 is in `binaries.sha256`), **byte-identical** to the worker of SP1-KS1A-RUNS |
| SP1 server `sp1-gpu-server-metal` | `Makefile.mac mac-build-sp1-server` from fork `78880d565`, with the kit's Rust 1.97.1 (`SP1_SERVER_RUST`, ZS7) | `fbcdcc0c…3e81`. `--version` 6.8.1. `--capabilities`: `backend=metal`, `executor=portable`, `tier-settings=2^27,2^28,auto`, **`commit=78880d56519550014a894637dbcda5febaa46c93`** (the fork tip). Link check: 705 crate archives and 6 native archives, nothing newer than 26.0 |
| SP1 guests | `/Users/user/zkminer/fixtures/sp1/elf`, embedded in the SP1 worker | All 7 match `scripts/mac/sp1-guests.sha256`. Not built here (D4) |
| Groth16 artifacts | not in the kit, by design | Reused locally and never downloaded (below) |

- **The SP1 server differs from the re-gates' server** (`server-it1`, fork `a0350e139`, sha256
  `381be72b…`). That one was a Rust 1.100.0 build, while the kit builds with 1.97.1. Code from
  `a0350e139` to `78880d565` is unchanged (docs only). The kit's server ran at the same speed (zkop-mix
  11.31 s against 11.31-11.34 s).
- **Build cost.** The worker's target was an APFS clone of `zk-miner-wt-sp1/target/sp1`, which
  KS1A-RUNS had built from `78880d565` with the same flags. The guest builds were also reused. The
  RISC Zero release build took 2 m 04 s. The fresh 1.97.1 server build took 2 m 18 s (`logs/build-1.log`).
  Packaging is `logs/package-1.log`.
- **Checks:**
  - `assemble-macos.sh` ran its own checks, and then `check-macos-release.sh` on the tarball. Result:
    "ok: … self-contained arm64 kit for macOS 26.0 and later".
  - `check-macos-kit.py --version 0.1.0 --commit 2d14cea5…`: **rc 0**. 4 Mach-O programs, system
    libraries only, arm64, signed (ad hoc), minos 26.0 (`logs/check-macos-kit.log`).
  - `scripts/ci/test-macos-kit-sp1.sh <kit> <server> <worker>` (`gpu-run --light`): **45 passed,
    0 failed**. It covers the assemble refusals, checker rejections, install, uninstall, the 16 GiB
    skip, `--with-sp1-groth16` with a stand-in circuit, and the smoke launch and quarantine cases
    (`logs/test-macos-kit-sp1.log`).

## Install into a brand-new HOME (`logs/install-1.log`, `install-2-init.log`)

`tools/clean.sh` is `env -i` with `HOME=<scratch>/home-fresh` (created empty), the system PATH plus
`~/.zkminer`, and a private TMPDIR. The run's own environment was printed first: "(no ZKMINER_* or
SP1_* vars)".
1. **Download.** The tarball and `SHA256SUMS` were copied, and each was marked
   `com.apple.quarantine` (`0083;…;Safari;`).
2. **Unpack.** `shasum -a 256 -c --ignore-missing SHA256SUMS` printed OK. `tar -xzf` unpacked the
   kit, and the unpacked files carry the quarantine mark.
3. **`./install.sh`.** rc 0. It installed `zkminer`, both workers and the server, in `provers/` and in
   `~/.sp1/bin`. None of the 5 installed files has a quarantine mark, and each equals the kit's
   `SHA256SUMS`.
4. **The Groth16 artifacts, reused.** `~/.sp1/circuits` and `~/.risc0/extensions` in the new HOME
   are symlinks to this user's copies. Nothing was downloaded. `tools/sp1-groth16.sh status v6.1.0
   tools/sp1-groth16.sha256` said "installed … (checked)": every file matched the kit's pins.
5. **`zkminer init`.** rc 0. It wrote `~/.zkminer/config.toml` for testnet (0600) and printed its
   steps. `init` makes no request. **Before any other command, `rpc_url` was changed to
   `http://127.0.0.1:9`**, a dead local address, so that no run could reach a chain. No key and no
   wallet were set. The config has no `sp1_metal` key, so the RAM default decides.
6. **The private directories.** `~/.zkminer` and `locks/` are 0700 and `miner.lock` is 0600 (checked
   after the runs).

The worker's report, `zkminer-prove-sp1 --sp1-metal-memory` (`logs/versions.log`):
- **RAM:** 36.00 GiB (`hw.memsize` 38654705664), with 28.41 GiB available.
- **Switch:** "SP1 on Metal is on by default: … this Mac has 36 GiB (at least 36 GiB); set
  ZKMINER_SP1_METAL=0 …".
- **Verdicts:** handshake "SP1 advertised", server start now "2^28", and the table row "Apple M5
  Max, 36 GB" still holds.

`otool` shows minos 26.0 on all four installed programs.

## Runs

**Conditions.**
- Every GPU run used exclusive `gpu-run --huge --no-budget` with `GPU_RUN_SP1_CEILING=0`, and memguard
  was running. The memory report and `--metal-arch` ran under `gpu-run --light`.
- One heavy process ran at a time. No other `rustc`, `cargo` or `sp1-gpu-server` was running.
- Each run took the lock at once, with 26.9-30.95 GiB available. The 1-minute load at the starts was
  2.3-3.8.
- `clean.sh`'s `env -i` drops gpu-run's variables, so the children read this Mac's real working set
  (28.08 GiB).
- **memguard took no action** during this item. Its last entry is 08:35 local, before this item,
  which ran 13:03-13:31 local.
- **Pre-existing:** an `expect -f …/W8pre/RUNS/tools/tui.exp` process from SP1-KS1A-RUNS was still
  alive, with no children. It is not this item's, and it was left alone.

| # | Run | Result |
|---|---|---|
| 1 | `tools/macos-smoke.sh --sp1` from the kit folder, first run on the fresh install (`logs/smoke.*`) | **rc 1.** All launch checks passed, and so did the device probe. RISC Zero fibonacci: STARK 0.29 s, Groth16 2.39 s, verified, wall 30 s (6.1 s compiling the pipelines, the first start). **The SP1 benchmark then failed at its start:** "not starting the server: … 23.19 GiB usable (free + inactive), 23.49 GiB needed for the 2^27 settings" (K2) |
| 1b | the same, run again 40 s later (`logs/smoke-2.*`) | **rc 0**, "RESULT: ok, RISC Zero and SP1". SP1 wall 137 s. zkop-mix 11.31 s (4.42 M c/s), sha256-chain 46.73 s, chacha-mix 8.35 s. Server peak 21.13 GiB |
| 2 | `zkminer benchmark`, defaults (`logs/bench-1.*`) | **PASS**, below |
| 3 | Claim sim, `ZKMINER_TEST_PROVERS_DIR` = the installed `~/.zkminer/provers`, `UNCLAIMED=2 JOBS=3`, no `ZKMINER_SP1_METAL` (`logs/claim-u2j3.*`) | **PASS**, below |
| 4 | Install over the existing install; `--uninstall`; install again; `zkminer init`; smoke (`logs/reinstall*.log`, `logs/smoke-reinstall.*`) | **PASS**, below |

### 2. `zkminer benchmark` on the defaults: PASS

rc 0, 407.7 s.
- **Header:** `Workers: risc0:metal:0, sp1:metal:0` and `SP1: SP1 on Metal is on by default: … this
  Mac has 36 GiB (at least 36 GiB); set ZKMINER_SP1_METAL=0 …`.
- **Level:** SP1 started "none -> 2^28: the first server start chose it" at the handshake.
  `metal_benchmark_alone` recycled it before RISC Zero ("recycling sp1:metal:0's idle worker … for
  this benchmark", then "waited 0.4s"). It respawned for its own part with no inherited level and
  chose 2^28 again.

| | RISC Zero | SP1 |
|---|---|---|
| zkop-mix STARK | **68.29 s** (905.9 K c/s) | 11.41 / 11.31 / 11.29 s, **median 11.31 s** (4.42 M c/s) |
| Against the last figures | last kit and re-gates: 67.88-68.11 s, so +0.3 % against 68.11 s | KS1 band 10.74-11.87 s around 11.3 s; KS1A-RUNS 11.34 s |
| Suite rate; Groth16 wrap | 895.5 K c/s; 1.58 s | 3.8 M c/s; 13.37 s (chacha-mix, by difference) |
| Score | **3.47 MzkOP/s** (GPU0: risc0 0.91 M c/s, sp1 4.42 M c/s), the same as KS1A-RUNS and the re-gates | |

- **Overlap: 0 of 783 samples** with both groups over 1 GiB. RISC Zero was over 1 GiB from t 0.5 to
  266.7 s, and SP1 from t 271.5 to 404.2 s. `outside_sp1` was 0.
- **Memory:** RISC Zero worker peak 13.41 GiB. SP1 group peak 21.13 GiB, and the server's `metal-mem`
  lifetime max 21.22 GiB. Lowest free + inactive was 7.27 GiB.
- **Logs:** no refusal, no pause and no panic. The `sp1-server-prewarm` panic of earlier runs did not
  occur here. The only own WARN lines are the usual `nvidia-smi` and GPU-power-query lines.
- **Nothing saved.** `~/.zkminer/benchmarks.json` was not written. That is by design: a plain
  `zkminer benchmark` writes no state, and only `--calibrate` saves (`benchmark.rs`).

### 3. The claim sim against the kit's installed provers: PASS

rc 0, 80.7 s.
- **The test binary** is SP1-KS1A-RUNS's scratch build (`8cd83a2e…`, `claim-sim-default.patch`). Its
  switch assertion accepts an unset `ZKMINER_SP1_METAL`. The committed test still asserts `== "1"` (see
  Open issues). It was built from `5d72ff3a`, and `5d72ff3a..2d14cea5` changes only one docs file.
- **The binaries were the kit's.** Every worker and server path in the log is under the fresh HOME:
  `~/.zkminer/provers/zkminer-prove-{risc0-metal,sp1}` and `~/.sp1/bin/sp1-gpu-server-metal`.
- **Workers:** `["risc0:metal:0", "sp1:metal:0"]` with nothing set. SP1 started "none -> 2^28".
- **Measurement:** the programId (`0x0099cdfa…8271`) was derived in 7.1 s. 5 jobs were measured: 1.0 s
  warm, and 6.1-7.2 s cold after a proof.
- **Charges:** 22.00-22.01 GiB (guests 32 KiB-6.6 MiB), each with a 2^27 fallback of 20.50-20.51 GiB,
  all admitted at the level.
- **No refusal.** The only recycles were the proof recycling the idle measure worker (ZS11).
- **Proofs:** 3 claimed (simulated) and proved in 17.5 / 16.6 / 17.6 s wall (15.2 / 15.1 / 14.8 s in
  the worker). Seal 356 B, `fulfillJobHashed` calldata 964 B, built and not sent. The pinned v6.1.0
  verifier accepted all 3 (`eth_call`, local EVM), and all 9 negative controls reverted.
- **Peaks:** SP1 group 19.13 GiB; SP1 worker group 7.51 GiB; free + inactive low 12.16 GiB.
- **Prewarm trim:** 8.70 -> 4.82 GiB, 1.2 s idle with no key.

### 4. Reinstall, uninstall, reinstall: PASS

All rc 0 (`logs/reinstall.log`, `reinstall-2.log`).
- **`./install.sh` over the existing install:** the 5 files were replaced by rename, with the same
  hashes. `config.toml` was unchanged (same sha256).
- **`./install.sh --uninstall`:** it removed `zkminer`, both workers and both server copies. It kept
  `config.toml`, the locks and `risc0-segments`, and the circuit symlink, and it said what it left.
- **`./install.sh` again:** the 5 files are back, with the kit's hashes and no quarantine mark.
- **`zkminer init`:** "Config file already exists … Use --force", so the config (with the local RPC)
  was kept.
- **The installed server's `--capabilities`:** `commit=78880d565…`.
- **`tools/macos-smoke.sh --sp1` on the reinstalled kit: rc 0, "RESULT: ok, RISC Zero and SP1".**
  RISC Zero wall 2 s (pipelines cached). SP1 wall 137 s, zkop-mix 11.36 s. Server peak 21.06 GiB.

My first attempt piped `install.sh` into `head`. That cut its output ("Broken pipe") and lost its exit
status. The installed files were complete, but the full, unpiped install was repeated
(`reinstall-2.log`, rc 0).

## Findings (not fixed here)

**K1 (user-facing, the kit's text): the kit still says SP1 on Metal is off by default.** On this
36 GB Mac the code turns it on (KS1A), and every run above shows it on. Where the kit says otherwise:
- **`install.sh`'s last lines**, printed on this Mac: "SP1 on Metal is installed and OFF (the release
  default): RISC Zero jobs only. To try SP1 jobs … set ZKMINER_SP1_METAL=1". The header comment
  says the same.
- **`README.md`** (from `packaging/macos/README.md`):
  - the intro: "**SP1 on Metal is off by default**";
  - the section "SP1 on Metal (off by default)": "3. Otherwise it is off";
  - the install section: "SP1 stays off until you turn it on";
  - the layout table.
- **`BUILDINFO`:** `sp1_metal_default=off`.

SP1-KS1A.md already names this as an owner or follow-up item. The kit's checks enforce the old text:
- `check-macos-kit.py` and `test-macos-kit-sp1.sh` reject `sp1_metal_default=on`;
- `test-workflow-expressions.py` expects the release notes' "off until it is turned on".

A fix therefore touches `install.sh`, the README, `assemble-macos.sh`, the two kit checks and the
release-notes test, and it decides the new BUILDINFO value. That is more than a small kit-script fix,
so it is left to that item. **Until it lands, a 36 GB+ user is told SP1 is off while it runs.**

**K2 (minor, first run of the smoke test): `macos-smoke.sh --sp1` can fail its SP1 step right after
the first RISC Zero proof on a fresh install.**
- **What happened.** The smoke runs the SP1 worker's `--benchmark` right after the RISC Zero proof.
  The worker's server-start rule refuses, and does not wait, when free + inactive is below what 2^27
  needs.
- **The measurement.** In the first run, free + inactive fell from 28.40 GiB to about 23.1 GiB within
  9 s of the RISC Zero proof's start. The RISC Zero worker held only 2.1 GiB then. Wired (2.18 GiB)
  and the compressor (0.07 GiB) did not move.
- **The cause is not measured.** The 5 GiB is in no process's footprint. The timing fits the first
  read of RISC Zero's 5.8 GB Groth16 component into the page cache, but that was not checked.
- **The result.** The SP1 step read 23.19 GiB and stopped ("RESULT: RISC Zero ok; the SP1 benchmark
  FAILED", exit 1).
- **The reruns.** Both later smokes (1b, and after the reinstall) passed at 2^28 with the same binaries.
- **What it means for a user.** It is a smoke-test false failure on the first run, not a miner
  failure. In `zkminer benchmark` and the miner, the dispatcher waits for memory before SP1 (the
  "waited … to come back" lines).
- **Why it was not fixed.** It happened once in three runs, and I could not reproduce the cold state
  here without root (no `purge`). A fix could not have been shown to work.
- **Owner/follow-up:** the smoke's SP1 step could wait a bounded time for the server's settings to
  fit, or retry once, before it reports a failure.

## Open issues

- **K1 and K2** above.
- **The committed claim sim** (`sp1_metal_claim_sim.rs:227`) still requires `ZKMINER_SP1_METAL=1`.
  This item used KS1A-RUNS's scratch build, which accepts unset. This is unchanged from SP1-KS1A-RUNS
  (open issue and owner step 3).
- **The RISC Zero worker's bytes changed** since the last kit (`83eff981…` to `b070288e…`) through
  `zkminer-prover-protocol`. Its benchmark figures did not.
- **The kit's SP1 server is a 1.97.1 build**, while the KS1 re-gates measured a 1.100.0 build. The
  benchmark figures match (zkop-mix 11.31 s against 11.31-11.34 s). Only the benchmark, the smokes
  and the 3-proof claim sim ran on the kit's build. The soak, the coexistence test and ecdsa-verify
  ran only on the 1.100.0 build, in the re-gates.
- **Not covered by this item:** the TUI, `zkminer run` (it needs a chain), a real quarantined fresh
  user account, a real 6.2 GB circuit download, macOS 26, and 24 GB and 32 GB Macs. Those owner steps
  are unchanged (SP1-ZS10.md and SP1-KS1A-RUNS.md).
- **Leftovers a user would see** after these runs: three empty `~/.zkminer/risc0-segments/<pid>`
  directories, `~/.cache/risc0-groth16` (343 MB) and `~/Library/Caches` (117 MB of pipelines).
  `--uninstall` lists the segments and the caches as left in place.

## Linux, Windows, CI, disk

- **Code:** none changed. This note is the only file added, so Linux and Windows behaviour is
  untouched.
- **CI:** `.github/workflows` is untouched, so the TEMPORARY CI skip lines are as they were.
- **Disk:** 53 GiB free before the build, and 46 GiB at the lowest (the watchdog in `tools/build.sh`
  would have stopped the build below 41 GiB). After the cleanup it is 53 GiB again.
- **Cleanup.** These were deleted:
  - the build worktree `zk-miner-wt-sp1-KIT` and its `target/` (16 GB apparent, mostly APFS clones);
  - `home-fresh`;
  - the unpacked download copy;
  - the scratch TMPDIR.

  `dist/`, `logs/`, `tools/` and `binaries.sha256` are kept (185 MB).

## How to rerun

```bash
K=/Users/user/zkminer/scratch/sp1/W8pre/KIT
git -C /Users/user/zkminer/zk-miner-wt-sp1 worktree add --detach /Users/user/zkminer/zk-miner-wt-sp1-KIT 2d14cea5
mkdir -p /Users/user/zkminer/zk-miner-wt-sp1-KIT/target && cp -c -R /Users/user/zkminer/zk-miner-wt-sp1/target/{sp1,riscv-guest,sp1-native-bins} /Users/user/zkminer/zk-miner-wt-sp1-KIT/target/
$K/tools/build.sh build-1 ASSEMBLE_BUILD_ONLY=1          # KIT_SP1=1 AOT_ARCHES=none, disk watchdog
$K/tools/build.sh package-1 ASSEMBLE_SKIP_BUILD=1        # -> $K/dist
# install: copy dist/* to $K/dl, xattr -w com.apple.quarantine, shasum -c, tar -xzf, then from the kit dir:
$K/tools/clean.sh /bin/bash ./install.sh                 # HOME=$K/home-fresh (empty), no ZKMINER_*/SP1_*
ln -s ~/.sp1/circuits $K/home-fresh/.sp1/circuits; ln -s ~/.risc0/extensions $K/home-fresh/.risc0/extensions
$K/tools/clean.sh zkminer init                           # then rpc_url = "http://127.0.0.1:9"
GPU_RUN_SP1_CEILING=0 ~/zkminer/bin/gpu-run --huge --no-budget -- python3 -I $K/tools/run-sampled.py $K/logs/smoke $K/home-fresh -- \
  $K/tools/clean.sh /bin/bash tools/macos-smoke.sh --sp1
$K/tools/bench.sh bench-1; python3 -I $K/tools/overlap.py $K/logs/bench-1.samples
$K/tools/claim.sh claim-u2j3 ZKMINER_TEST_SP1_UNCLAIMED=2 ZKMINER_TEST_SP1_JOBS=3
$K/tools/scan.sh <run>
```
