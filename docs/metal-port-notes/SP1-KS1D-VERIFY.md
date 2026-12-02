# SP1-KS1D-VERIFY: checks of the merged KS1D items (Wave 8 pre)

`sp1-metal-int` at `8d689c96` ("Merge KS1D-WRK"), which holds the merges of KS1D-KIT (`269faf46`), KS1D-D1
(`1c8a1252`) and KS1D-WRK (`8d689c96`). Every run was on the M5 Max (36 GiB, macOS 27.2.1) on 2026-12-02,
05:20-05:55 MST (log stamps 12:20-12:55Z). Every zkminer, install.sh, worker, smoke and kit test ran with a
scratch `HOME`, and each script checked that before it started. No chain was touched: every config had
`rpc_url = "http://127.0.0.1:9"` before its first command. Nothing was downloaded: the Groth16
artifacts were symlinked, as in KS1C. The SP1 fork (`78880d565`) and `.github/workflows` were not changed,
so the TEMPORARY CI skip lines are still there. This note is the only file this verify adds. Nothing was
pushed.

## Kit and installer

**Result: every check passed.**
- The new kit builds from `8d689c96` and passes every kit check.
- **The SP1 server is now byte-for-byte reproducible on this Mac.** A second build with a different
  worktree, target directory, build `HOME` (and so a different GOROOT path) and `METAL_TC` directory
  gave the same sha256 as the kit's server.
- install.sh's last lines say what the installed miner will do: ON by default on a fresh install;
  off from the config; off from the environment.
- install.sh refuses to install while the miner it would replace is running, and `--force` goes on.
- `--uninstall` after an upgrade from KIT-M5MAX leaves only the config and the key.
- The smoke and `zkminer benchmark` give the KS1C numbers: SP1 zkop-mix 11.32 s and 11.34 s, RISC Zero
  zkop-mix 68.05 s.
- A hand-run `zkminer-prove-sp1 --benchmark` follows the switch: it runs here by default, declines on a
  simulated M5 Pro, and runs there with `ZKMINER_SP1_METAL=1`.

Scratch, tools and logs:
- `scratch/sp1/W8pre/KIT-KS1D/`: `tools/`, `logs/`, `build-record/`, `binaries.sha256`, `dist/`;
- `scratch/sp1/W8pre/KS1D/verify/repro/`: `tools/`, `logs/`, `record/`, `bins.sha256`;
- `scratch/sp1/W8pre/KS1D/verify/inst/`: `tools/`, `logs/<case>/`.

### 1. The kit

| Item | Value |
|---|---|
| Kit | `KIT-KS1D/dist/zkminer-0.1.0-macos-arm64.tar.gz`, 172,155,054 B, sha256 **`180b993fe69117df7eed82f144b46fcac9646e8be696a3b16de39188fa888caf`** (`dist/SHA256SUMS`) |
| zk-miner | `sp1-metal-int` `8d689c968d78e872dd2ab83d813137b6665f57ac`, clean detached worktree `zk-miner-wt-sp1-KS1DV` (BUILDINFO `commit_dirty=no`) |
| SP1 | local `deps/sp1-metal` `78880d56519550014a894637dbcda5febaa46c93` (`sp1_rev_dirty=no`, `sp1_src=local`) |
| RISC Zero | `RISC0_SRC=git`, hemilabs/risc0 `81ee699e…` |
| Rust, Metal | 1.97.1; Apple metal 32023.922, validated; minimum macOS 26.0; `sp1_metal_default=m5max-36gb` |

| Binary | sha256 (this kit) | KIT-FINAL |
|---|---|---|
| `zkminer` | `91c82338e8ac2681f6df23f99893ab3dad67df256f563b64d70a1228a33ed744` | `787d576d…` |
| `zkminer-prove-risc0-metal` | `0a064fe192befc2c6853640f2c137050eaacd3a824a2883974234f922bca0210` | `e5ab094d…` |
| `zkminer-prove-sp1` | `b5d5c7742667114db9d47aa7f4d7716bfa99cf4f424d7b36068a8eaa7d055c86` | `c47db7ed…` |
| `sp1-gpu-server` (`sp1-gpu-server-metal`) | `8da07cc4b7e8fe985c3c3b5baf7f6a810330a62f1050b249b128994eece2c315`, 88,660,288 B | `9ad962d3…`, 88,775,920 B |

**How it was built.** Exactly as KIT-FINAL (its `BUILD-NOTES.md`), with KIT-FINAL's tools copied to
`KIT-KS1D/tools/`. Only three paths changed:
- the kit dir;
- the build worktree;
- the build `HOME`, now `KS1D/verify/kit/buildhome`, with its `zkminer` symlink.

The steps:
1. `git worktree add --detach … 8d689c96`.
2. `cp -c -R` of the shared target's `sp1`, `riscv-guest` and `sp1-native-bins`. **No `sp1-server`**:
   the server target was fresh, so the new Go settings took effect.
3. `tools/run-build.sh tools/build.sh build-1 ASSEMBLE_BUILD_ONLY=1 ASSEMBLE_ENV_OUT=…`, with
   `MIN_FREE_GIB=40` and `tools/drop-guests.sh` (as KIT-FINAL's build-3).
4. The server's `deps/`, `build/` and `.fingerprint/` were deleted.
5. `tools/run-build.sh tools/build.sh package-1 ASSEMBLE_SKIP_BUILD=1`.

The build used one cargo run, with no watchdog stop. It took 12:20-12:28Z, and the lowest free disk
was 43 GiB.

The server build was a full one:
- `sp1-server-build.json`: 807 units compiled, 0 fresh.
- The server rustc's environment (`build-record/proc-rustc-sp1-gpu-server-bin.env`) has
  `GOFLAGS=-trimpath` and `ZERO_AR_DATE=1`. These come from `sp1-build-env.sh --go`, KS1D-KIT's REPRO fix.
- The server binary holds no GOROOT (`go-toolchain/go/`), `buildhome` or worktree path.
- It is 115,632 B smaller than KIT-FINAL's, because the Go file table no longer holds the long GOROOT
  paths.

**Kit checks** (`KIT-KS1D/logs/`):

| Check | Result |
|---|---|
| `shasum -a 256 -c SHA256SUMS` | OK |
| `check-macos-release.sh <tarball>` | rc 0: "a self-contained arm64 kit for macOS 26.0 and later (minos 26.0, Metal libraries for 26.0)" |
| `check-macos-kit.py --version 0.1.0 --commit 8d689c96…` | rc 0: 14 files, 4 programs, all arm64, minos 26.0, signed. KIT-FINAL failed it after KS1D-KIT, because it has no `zkminer-sp1-metal-status-v1` zkminer and no `sp1-metal status` call in install.sh. This kit passes |
| the same with `--require-sp1-pin 78880d565…` | rc 1, as designed (`sp1_src=local`: a release ships SP1 only from git) |
| `test-macos-kit-sp1.sh <kit> target/sp1-server/…/sp1-gpu-server target/sp1/…/zkminer-prove-sp1` (`gpu-run --light`, scratch HOME) | **75 passed, 0 failed, none skipped**. That includes KS1D-KIT's 5a, 5i, 5j and 5k cases and all of 6a-6h. 6e-6h were not run on the KS1D-KIT branch because other sessions held the GPU then. KIT-FINAL had 57 |

### 2. Reproducibility of the SP1 server

The SP1 server was built a second time (`KS1D/verify/repro/tools/build2.sh`). The second build differed
from the kit's build in four places:
- **Worktree:** `zk-miner-wt-sp1-KS1DV-repro-second`, a second detached worktree at `8d689c96`, instead
  of `zk-miner-wt-sp1-KS1DV`.
- **Server target:** that worktree's `target/sp1-server`, also fresh.
- **Build `HOME`:** `KS1D/verify/repro/buildhome-second-longer-path`, instead of `KS1D/verify/kit/buildhome`.
  So `go env GOROOT` was `…/repro/buildhome-second-longer-path/zkminer/deps/go-toolchain/go`, longer
  than the kit's `…/kit/buildhome/zkminer/deps/go-toolchain/go`. A differing GOROOT is cause 1 of
  SP1-KS1C-REPRO.md.
- **`METAL_TC` directory:** the new worktree's `target/macos-kit/…`.

It ran **minutes later**. Build time is cause 2 of SP1-KS1C-REPRO.md.

What the second build did:
1. `assemble-macos.sh` with `ASSEMBLE_ENV_ONLY=1` set its RUSTFLAGS and `METAL_TC`.
2. The same environment as `tools/build.sh`. `GOFLAGS` and `ZERO_AR_DATE` were unset first.
3. The make line that `assemble-macos.sh` runs for SP1, with `mac-build-sp1-server` as its goal.

Results:
- **The server binaries are byte-identical**, by `cmp` and sha256:

  | Build | sha256 |
  |---|---|
  | kit | `8da07cc4b7e8fe985c3c3b5baf7f6a810330a62f1050b249b128994eece2c315` |
  | second | `8da07cc4b7e8fe985c3c3b5baf7f6a810330a62f1050b249b128994eece2c315` |

- Both were full compiles (807 units each). The server-binary rustc command lines are equal once the
  target dir is replaced by one placeholder (`repro/record/rustc{1,2}.args`).
- **No differences remain.** This is the end-to-end measurement that SP1-KS1C-REPRO.md had only inferred.
- **Scope:** the same Mac and user, with the same CLT, Go, Rust and Metal compiler. A rebuild on another
  Mac would still need what SP1-KS1C-REPRO.md lists (`--remap-path-prefix` for `CARGO_HOME`,
  `RUSTUP_HOME` and `SP1_DIR`, and the same tool versions).
- The other three binaries were not rebuilt a second time.
- **First attempt:** the first try of this build was stopped by its own 40 GiB watchdog at 39 GiB free.
  The kit test's temporary kits (4.5 GB) were on disk at the same time. That partial target was deleted
  and the build rerun from scratch (`logs/build2-try1-watchdog.log`).

### 3. install.sh

The harness is `KS1D/verify/inst/tools/`, KS1C-UPGRADE's harness with its paths changed:
- `clean.sh` (`env -i`, refuses any HOME outside `inst/homes/`, a `launchctl` shim that was never
  called);
- `snap.sh`, `verify-installed.sh`, `procs.sh`, `run-sampled.py`;
- the case scripts.

Each case started with a brand-new HOME (0 entries). Each kit was "downloaded" with a quarantine mark,
then `shasum -c` and unpacked. Every installed file matched the new kit's `SHA256SUMS` and had no
quarantine mark.

| Case | Set up | install.sh's last lines | `zkminer sp1-metal status` / the miner's start line |
|---|---|---|---|
| **fresh** | nothing installed before | "SP1 on Metal is installed and **ON by default on this Mac**: RISC Zero and SP1 jobs." then "zkminer sp1-metal status: SP1 on Metal is on by default: … this Mac's chip is Apple M5 Max, and this Mac has 36 GiB (at least 36 GiB); set ZKMINER_SP1_METAL=0 or prover.sp1_metal = false to turn it off" and how to turn it off | `state=on source=default default=on`; `zkminer run`: "SP1 on Metal is on by default: …" |
| **c**: beta (RISC Zero only) → new | `[prover] sp1_metal = false`, the user's edits (key file, comments, changed values) | "SP1 on Metal is installed and **OFF on this Mac**: RISC Zero jobs only. Your setting decides: [prover] sp1_metal = false in ~/.zkminer/config.toml (without it, it would be on by default on this Mac)." | `state=off source=config default=on`; "SP1 on Metal is off (prover.sp1_metal in the config)" |
| **d**: beta → new | `ZKMINER_SP1_METAL=0` in the environment of every command, and `sp1_metal = true` in the config | "SP1 on Metal is installed and **OFF for a zkminer started from this shell** … ZKMINER_SP1_METAL=0 in this shell's environment decides … Without it: ON, by [prover] sp1_metal in ~/.zkminer/config.toml." and "To change it, set ZKMINER_SP1_METAL=1 (on) or 0 (off) where zkminer starts, or unset it." | `state=off source=env default=on`; "SP1 on Metal is off (ZKMINER_SP1_METAL)" |

**Beta upgrades (c, d).**
- The old beta zkminer ran against the dead RPC first.
- The upgrade replaced `zkminer` and the RISC Zero worker. It added the SP1 worker, both server copies
  and **`~/.zkminer/install-manifest`**. Nothing else changed.
- `config.toml` is byte-identical (`cmp`), and so is the key file (sha256).
- The worker's own `--sp1-metal-memory` report (`gpu-run --light`): on by default in c (the worker does
  not read the config, by design), and off from `ZKMINER_SP1_METAL=0` in d.

**Upgrade from KIT-FINAL while its miner runs** (`case-run.sh`, inside one exclusive `gpu-run --huge`).
1. KIT-FINAL was installed in a fresh HOME, with init, the dead RPC and the user's edits. Its `zkminer
   benchmark` was started.
2. 3 s later this HOME's processes were up, from the KIT-FINAL files: `zkminer`, three
   `zkminer-prove-risc0-metal`, two `zkminer-prove-sp1`, and the SP1 server (`~/.sp1/bin/sp1-gpu-server-metal`,
   pid 12050).
3. **New `./install.sh`: refused, rc 1.** "install.sh: zkminer is running from this install:" lists all
   7 as "<pid> <path>", then "stop zkminer run (and any zkminer benchmark or tools/macos-smoke.sh) first,
   then run ./install.sh again (--force: install anyway)". **Nothing was replaced**: the 5 installed
   paths kept their inodes and still matched KIT-FINAL.
4. **`./install.sh --force`: rc 0.** "warning: zkminer is running from this install (--force: going on;
   its workers may now be restarted from the new files)" with the same 7. The 5 files were replaced by
   rename (new inodes), matched the new kit, and the last lines said ON by default.
5. The old benchmark was then stopped with SIGINT. All of its processes were gone 3 s later.

**`--uninstall` after an upgrade from KIT-M5MAX** (`case-uninst.sh`).
1. KIT-M5MAX was installed, then init and the user's edits.
2. The new kit was installed over it. Its manifest lists the 5 kit files.
3. The new kit's `./install.sh --uninstall`: rc 0. It removed `zkminer`, `provers/zkminer-prove-risc0-metal`,
   `provers/zkminer-prove-sp1`, `provers/sp1-gpu-server-metal`, `~/.sp1/bin/sp1-gpu-server-metal` and
   `install-manifest`, plus the then-empty `provers/` and `~/.sp1/bin`. It printed the "Left in place"
   text.
4. **Every file left in the HOME:** `.zkminer/config.toml` and `.zkminer/key`, both byte-identical to
   before.

**`tools/macos-smoke.sh --sp1` after the fresh install** (exclusive `gpu-run --huge --no-budget`,
`GPU_RUN_SP1_CEILING=0`, sampled every 0.5 s), **rc 0** both times:

| Run | RISC Zero fibonacci | SP1 zkop-mix | SP1 sha256-chain | SP1 wall | Memory wait | SP1 server peak | Available at start |
|---|---|---|---|---|---|---|---|
| 1, started 1 s after the KIT-FINAL run above was stopped | STARK 0.27 s, Groth16 1.62 s | 17.52 s | 67.87 s | 198 s | 5 s, after a refused first try of 1 s | 20.68 GiB | 23.6 GiB |
| 2, on the idle Mac 12 min later | STARK 0.26 s, Groth16 1.58 s | **11.32 s** | **46.03 s** | 137 s | none | 21.05 GiB | 31.0 GiB |

Run 1 started with less memory free than the idle Mac has. Its server held about 12.5 GiB while proving,
against about 21 GiB in run 2. The smoke does not log which setting the server chose, so that run 1 ran
at `2^27` is a guess, not a measurement. Run 2 matches KIT-FINAL's smoke (11.31 s) and KS1C's (11.32-11.35 s).

**`zkminer benchmark` once** (fresh HOME, exclusive `gpu-run --huge`, sampled):
- rc 0, 409.0 s.
- **RISC Zero zkop-mix 68.05 s** (909.2 K c/s), Groth16 1.58 s.
- **SP1 zkop-mix 11.34 s** (4.41 M c/s), sha256-chain 46.52 s, Groth16 13.61 s.
- **3.47 MzkOP/s.**
- **Overlap:** 0 of 784 samples. RISC Zero was over 1 GiB from t 1.0 to 266.3 s, SP1 from 271.5 to
  405.5 s.
- **Peaks:** RISC Zero worker 13.42 GiB, SP1 group 21.12 GiB, free + inactive low 7.39 GiB, no swap
  growth (0.21 GiB throughout).
- No panic and no refusal. The KS1C numbers were 68.21 s, 11.34 s and 3.46-3.47 MzkOP/s.

### 4. A hand-run `zkminer-prove-sp1 --benchmark` from the installed kit

All three runs used `~/.zkminer/provers/zkminer-prove-sp1` in the fresh HOME, through `clean.sh`, with no
`ZKMINER_*` variable unless stated:

| Run | gpu-run | Result |
|---|---|---|
| this Mac's default | `--huge` | **runs**, rc 0, 136.2 s. First line: "SP1 on Metal is on by default: … this Mac's chip is Apple M5 Max, and this Mac has 36 GiB (at least 36 GiB); set ZKMINER_SP1_METAL=0 in this worker's environment to turn it off …". It started the server at `2^28` (30.24 GiB usable). sha256-chain 46.01 s, chacha-mix 8.39 s + Groth16 13.04 s, all verified. SP1 group peak 21.20 GiB |
| `ZKMINER_SP1_METAL_CHIP_NAME='Apple M5 Pro'` | `--light` | **declines**, rc 1, at once, with the rule text: "BENCHMARK DECLINED: SP1 on Metal is off by default: it is on by default only on an Apple M5 Max (not an Ultra) with at least 36 GiB of memory; this Mac's chip is Apple M5 Pro (not an Apple M5 Max), and this Mac has 36 GiB (at least 36 GiB); set ZKMINER_SP1_METAL=1 … This benchmark follows the same switch; ZKMINER_SP1_METAL=1 zkminer-prove-sp1 --benchmark runs it on this Mac anyway (the worker's memory rules still apply …)" |
| the same plus `ZKMINER_SP1_METAL=1` | `--huge` | **runs**, rc 0, 137.2 s. "SP1 on Metal is on: ZKMINER_SP1_METAL=1 … without it, it would be off by default here: … Apple M5 Pro …" and "Benchmarking on this Mac anyway; the worker's memory rules still apply when it is forced on …". `2^28`, sha256-chain 46.86 s, chacha-mix 8.31 s + Groth16 13.51 s, all verified |

### Cleanup and disk

Deleted:
- the scratch HOMEs, with their `.tmp` dirs;
- the unpacked kits;
- both build `HOME`s, which held only a `zkminer` symlink;
- the kit test's temporary kits;
- the copies of the server binaries;
- both build worktrees (`git worktree remove`), with their targets.

Kept: the logs, the build records and the tools. **KIT-FINAL and KIT-M5MAX were not changed.**

Checked:
- No process of this verify is left: no zkminer, SP1 or helper process, and no capture or watchdog
  script.
- The real `~/.zkminer` was not touched (mtime 2026-12-01).
- Nothing in `~/.sp1/circuits` is newer than the build.

Disk:
- 50 GiB free at the end.
- Free disk dropped to **38 GiB for a short time**. That was while the kit test's 4.5 GB of temporary
  kits and the first reproducibility build's partial target were on disk together, and other sessions
  were also writing. That build's watchdog stopped it at 39 GiB, and its target was deleted at once
  (back to 41 GiB).

## Soak and kill test

**Result.**
- **The KS1C soak passes under the default settings.** 28 of 28 SP1 jobs in the hour proved at
  **`2^28`**, against 1 of 13 in KS1C run A. No job was declined, no job waited at the gate, SP1 was
  never paused, and its level never changed.
- **No overlap, no swap, no leak.** No RISC Zero proof and SP1 proof held memory at the same time.
  Swap and swapouts did not change all run. FDs, threads and process counts stayed flat. The idle
  server footprint after trims stayed at 5.68 GiB. Proof times did not drift.
- **A real shortage still acts.** A 9.2 GiB hog with no busy marker downshifted SP1 to `2^27` 15 s
  after it started. It also held the next SP1 claim at the dispatcher's gate for 491 s. That job was
  admitted about 5 s after the hog ended and proved at `2^27`, and the worker was back at `2^28` 34 s
  later. One nuance is below.
- **U4 is fixed in the kit.** SIGKILLing `zkminer` during SP1 work 5 times left no worker or server:
  everything was gone at the first poll, 0.1 s after the kill, every time. `macos-smoke.sh --sp1`
  started 5 s later passed every time. No socket of ours was left in `/tmp` at the end of any try or
  after the soak's clean shutdown.

Everything ran on 2026-12-02 from `sp1-metal-int` `628bf681`, whose code is `8d689c96`. The kit was
KIT-KS1D (`180b993f…`), installed into brand-new scratch HOMEs as a user would install it: simulated
download, `install.sh`, `init`, `rpc_url = "http://127.0.0.1:9"`, and the Groth16 artifacts symlinked.
No chain was touched and nothing was downloaded. `ZKMINER_SP1_METAL` and every
`ZKMINER_SP1_METAL_ADAPT*` variable were unset; every command ran under `env -i` with the scratch HOME.
memguard was running and took no action (its last entry is from 2026-12-01).

Scratch:
- `scratch/sp1/W8pre/KS1D/soak/`: `logs/` (CSVs, events, server log, `analysis.txt`, `phases.txt`,
  `jobs.csv`, `hog*.jsonl`), `tools/`, `src/ks1d_soak.rs`, `bin/ks1d_soak` (`003c9da2…`);
- `scratch/sp1/W8pre/KS1D/kill/`: `logs/K1` … `logs/K5`, `logs/series.out`, `logs/kill9-results.txt`,
  `tools/`.

### 1. The soak (13:10-14:37 UTC, rc 0)

**How it ran.** KS1C's harness (`ks1c_soak.rs`, unchanged, saved as `src/ks1d_soak.rs`) was built as a
release `zkminer-cli` test from the `sp1-metal-int` head. The source was copied in, built in 1 min, and
then removed; the test binary was deleted from the shared target afterwards.
- **The pool:** the harness builds the dispatcher's `WorkerPool` from the installed
  `~/.zkminer/provers`, as `zkminer run` does.
- **Each job:** measurement with the job's programId, the claim gate (with `make_room_for_paused_sp1`
  while SP1 is paused), then `prove_min_vram`.
- **The workload, as in KS1C:** SP1 fibonacci 1000 with Groth16, alternating with RISC Zero fibonacci
  1,500,000, with a 45 s idle gap after every job and one before the first.
- **The run:** 5100 s of jobs: the hour, then the hog phase, then a recovery tail. All of it ran in one
  exclusive `gpu-run --huge --no-budget` (`GPU_RUN_SP1_CEILING=0`), in the background, polled. The
  sampler (KS1C's, 12 s full and 1 s light) ran outside the lock.
- **The Mac was quiet:** free + inactive was 30.07 GiB before the run, and no other zkminer process was
  running (`procs_outside` at most 2 during the run).
- **The switch line:** "SP1 on Metal is on by default … this Mac's chip is Apple M5 Max, and this Mac
  has 36 GiB".

#### The hour, against KS1C run A

| | KS1C run A (KIT-FINAL) | **KS1D (KIT-KS1D)** |
|---|---|---|
| SP1 jobs proved | 13: 1 at `2^28`, 12 at `2^27` | **28: all at `2^28`** (one server start, `SP1_METAL_TIER_SETTINGS=2^28`) |
| SP1 declined | 2 (700 s each at the gate) | **0** |
| SP1 gate waits | 70.2 s and 175.3 s, plus the two declined jobs | **none** (0 gate refusals) |
| Pauses | 2: 2 min, and **31 min 3 s** | **none** |
| Level changes after the first start | 4 | **none** |
| SP1 prove wall (`prove_min_vram`) | `2^27` 24.21-28.20 s, median 24.9 s | **15.63-25.30 s, median 16.07 s**; worker 14.20-15.83 s |
| RISC Zero | 14 of 14, prove 19.10-20.18 s | 27 of 27, prove 19.10-20.25 s, median 19.13 s; worker 18.81-19.62 s |
| Journals | every proof equals its measurement | the same; SP1 equals fib(1000), seal 356 B; RISC Zero seal 256 B |
| Overlap, 1 s samples (RISC Zero > 8 GiB and SP1 server > 8 GiB) | 0 of 3697 | **0 of 3575** (0 of 5197 over the whole run) |
| Overlapping prove windows | 0 | 0 |
| Peaks | SP1 server + helper 20.60 GiB; RISC Zero 13.27 GiB | SP1 server + helper 19.62 GiB; RISC Zero 13.26 GiB |
| Lowest free + inactive (1 s) | 12.08 GiB | 12.64 GiB |
| Swap | one event: +0.96 GiB of swapouts, peak 992 MiB | **none**: 215.19 MiB used and swapouts unchanged from start to end |
| Thermal (`pmset -g therm`) | no warning | no warning |

- **Make-room delays.** The SP1 prove wall above the worker's time is the dispatcher recycling the
  warm SP1 measure worker before each proof, as in KS1C run B. The three slowest walls were jobs 48,
  2 and 34, at 25.30, 21.49 and 20.35 s. In job 48, "Proving with mode" came 10.2 s after the
  recycle; the worker itself took 14.28 s.
- **Drift, first 5 against last 5 in the hour:**

  | | Prove wall | Worker time |
  |---|---|---|
  | SP1 | 17.28 to 17.70 s (+2.4%: the last 5 include job 48's make-room wait) | 14.78 to 14.37 s (−2.8%) |
  | RISC Zero | 19.37 to 19.14 s (−1.2%) | 19.04 to 18.90 s (−0.7%) |

  There was no slowdown from heat.

#### Trims, idle footprints, FDs, threads, processes

- **Trims.** One server (pid 44178) ran the whole hour.
  - The prewarm trim released 3.88 GiB (8.68 to 4.80 GiB).
  - The 30 s trim then fired after every SP1 job, 27 times in the hour, after 30.0-30.2 s idle. It
    released 0.00 GiB each time, as in KS1C.
  - The server's `phys_footprint` after the trim rose from 5.09 GiB (13:11) to 5.68 GiB (13:29). It
    then stayed at **5.68 GiB on all 19 trims from 13:29 to 14:09**: no creep.
  - The recovery server (pid 12978) held 5.07-5.08 GiB on all 6 of its trims.
- **Idle footprints of the other processes:**
  - the RISC Zero prove worker after each proof: 2.89-2.91 GiB (pid 46091 for the hour, pid 13618
    after it);
  - the SP1 prove worker (pid 44152): 0.03-0.05 GiB for the whole run;
  - the RISC Zero measure workers: 0.00-0.04 GiB.
  - free + inactive at the end of each idle window was 18.9-25.8 GiB.

| Process (whole life, 12 s samples) | FDs | Threads |
|---|---|---|
| SP1 prove worker, pid 44152, 13:10-14:36 | 19-27 (first 19, last 23) | 23-42 (first 23, last 41) |
| SP1 server, pid 44178, 13:10-14:11 | 23-36 (first 23, last 25) | 49-63 (first 53, last 55) |
| RISC Zero prove worker, pid 46091, 13:12-14:12 | 26-30 (first 26, last 26) | 41-61 (first 41, last 59) |
| RISC Zero measure workers, pids 44173 and 44174, whole run | 12 | 21 |

- **Process counts:** our processes were 0-6 (the Groth16 helper and the SP1 measure worker come and
  go); none were left after the shutdown.
- **Harness gap:** the sampler recognises the harness ("miner") by an executable named `ks1c_soak`,
  and this build is named `ks1d_soak`, so the harness's own FDs and threads were not sampled. KS1C run
  A had it at 10-23 FDs and 4-9 threads.

#### The hog phase (14:11:21-14:21:22) and the recovery (14:21-14:36)

- **The hog.** `tools/hogphase.sh` waited for 3600 s of jobs and the next idle gap, after SP1 job 54.
  Free + inactive was then 24.23 GiB. It then ran `tools/hog.py` with 9.2 GiB of incompressible
  anonymous memory for 600 s, sized as free + inactive minus 15 GiB.
  - No busy marker was written.
  - Free + inactive under the hog was 11.81-23.71 GiB (1 s samples; hog log 17.3-23.7 GiB).
  - Swap did not grow, and memguard took no action.

| UTC | Event |
|---|---|
| 14:11:21 | hog holds 9.2 GiB (free + inactive 17.26 GiB) |
| **14:11:36** | "SP1 Metal adaptation: **2^28 -> 2^27**: 2^28 no longer fits (3 misfit sample(s) …): 24.27 GiB usable …, 24.96 GiB needed". The `2^28` server ended and a `2^27` server started (23.46 GiB needed of 23.83 usable) |
| 14:12:04 | RISC Zero job 55 admitted at once and proved in 19.15 s |
| 14:13:09-14:21:22 | SP1 job 56: the measurement recycled the idle RISC Zero worker. The claim gate then refused 98 times, every 5 s, with `fits: false` (not paused): its 22.0 GiB `2^27` charge did not fit beside the hog |
| 14:21:22 | hog ends (free + inactive 22.71 GiB) |
| 14:21:27 | SP1 job 56 admitted after **490.7 s**. It proved at `2^27` in 26.28 s (worker 25.45 s); the journal is correct |
| **14:21:55** | "**2^27 -> 2^28**: 2^28 has fitted with a 1.00 GiB margin for 523s (RISC Zero charged at 0.03 GiB, what it holds now)". A new `2^28` server started 2 s later |
| 14:22-14:36 | recovery: 6 of 6 SP1 jobs at `2^28` (prove 15.66-17.37 s), 7 of 7 RISC Zero, no gate wait |

- **Throughout the hog and recovery:**
  - no pause (the hog took SP1 below the `2^28` line, not below `2^27`'s);
  - no declined job and no failed proof;
  - 0 overlap in 598 (hog) and 950 (recovery) 1 s samples;
  - swap unchanged;
  - the SP1 server group at most 7.73 GiB during the hog.
- **The nuance.** The worker's view and the gate's view differed during the hog.
  - **The worker.** The rise's "fitted … for 523s" means that from about 14:13:12 the worker judged
    `2^28` to fit with the margin. It had 22.21 GiB free + inactive, its own 5.58 GiB server and the
    SP1 measure worker's 7.20 GiB, so 34.99 GiB usable. The measure worker, warm from job 56's
    measurement, counts as usable since D1 part (c). The rise came when the 600 s dwell after the
    14:11:36 change ended, 33 s after the hog ended. **It does not show that the worker saw the hog
    leave.**
  - **The gate.** What kept the SP1 proof out of the hog's memory was the dispatcher's claim gate.
  - **The effect.** Had the dwell ended during the hog, the worker would have restarted at `2^28`
    with the hog still holding 9.2 GiB. The gate charges each proof, so this would have changed
    which server was idle, not what was admitted.
  - This matches the open D1 review note ("the measure worker's memory is recycled before every SP1
    proof … only true when the worker is idle"). It was not changed here.

### 2. U4 kill test (14:38-15:14 UTC, rc 0)

**How it ran.**
- **Harness:** KS1D-WRK's `kill9.sh`, with its paths changed to this kit. The kit was installed into a
  fresh scratch HOME (`homes/k1`), as above.
- **Discipline:** one exclusive `gpu-run --huge --no-budget` (`GPU_RUN_SP1_CEILING=0`) for all 5
  tries, run in the background.
- **Each try:**
  1. start the installed `zkminer benchmark`, so the workers are started by the dispatcher;
  2. wait until its SP1 part is proving: this HOME's server over 4 GiB, t > 120 s, and no RISC Zero
     worker over 1 GiB;
  3. wait the extra delay;
  4. SIGKILL `zkminer`;
  5. poll every 0.2 s for any process of this HOME;
  6. run the kit's `tools/macos-smoke.sh --sp1` at +5 s.

| Try | Extra delay | Where the kill landed (server log) | Server footprint at the kill | Worker and server gone after the kill | Smoke `--sp1` at +5.1 s |
|---|---|---|---|---|---|
| K1 | 8 s | 4.5 s into the timed SP1 proof | 16.48 GiB | **0.1 s** (first poll) | rc 0, first try; zkop-mix 11.33 s, sha256-chain 46.75 s |
| K2 | 15 s | 11.3 s into the timed proof | 16.53 GiB | **0.1 s** | rc 0; 11.30 s, 46.58 s |
| K3 | 0 s | 0.08 s after the timed proof started | 8.84 GiB | **0.1 s** | rc 0; 11.32 s, 46.37 s |
| K4 | 25 s | 21.8 s into the timed proof | 16.47 GiB | **0.1 s** | rc 0; 11.33 s, 46.32 s |
| K5 | 4 s | 2.5 s after "Running benchmarks", before the timed proof's start line | 9.60 GiB | **0.1 s** | rc 0; 11.31 s, 46.46 s |

- **5 of 5 within the 5 s target**, at the harness's first 0.2 s poll. This covers kills inside the
  proof (K1, K2, K4: the KS1C U4 case, which used to take 25-45 s), at its start (K3) and just before it
  (K5).
- No smoke was refused (exit 10), so nothing of a killed run was in its way.
- Free + inactive at the smoke start was 27.3-31.7 GiB.

**Sockets.**
- **Before the series:** only `/tmp/sp1-gpu-server-metal-2.sock` from Nov 24 was in `/tmp`. It is not
  from this work and was left as it was.
- **After each try** (the SIGKILL, then the smoke, which ends with a clean shutdown): no
  `/tmp/sp1-gpu-server-metal-0.sock` was left. `series.out` lists `/tmp` at the end of every try; it
  was not listed between the kill and the smoke.
- **The soak's clean `shutdown_all`** logged "removed the server's socket
  /tmp/sp1-gpu-server-metal-0.sock" (14:36:55). KS1C run B had left that socket behind.

### Cleanup

- **Deleted:**
  - both scratch HOMEs, after removing their `~/.risc0/extensions` and `~/.sp1/circuits` symlinks
    first (the real ones are intact), with their `.tmp` dirs;
  - the unpacked kits;
  - the build HOME;
  - the harness test binary and its fingerprint in the shared `target/release`.
- **Processes:** no harness, sampler, hog, worker, server or gpu-run is left running.
- **Real HOME:** the real `~/.zkminer` was only `stat`ed. The directory's mtime is 2026-12-01 13:32,
  and `config.toml`, `zkminer`, `provers`, the key and the lock files all have mtimes from Nov 10-25.
  None changed.
- **Kits:** KIT-KS1D (`180b993f…`), KIT-FINAL (`16139117…`) and KIT-M5MAX (`abe119f0…`) were
  re-hashed and are unchanged.
- **Disk:** 48-50 GiB free throughout; 50 GiB at the end.
