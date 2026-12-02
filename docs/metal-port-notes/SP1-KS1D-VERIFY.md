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
