# SP1-KS1E: the KS1D leftovers (Wave 8 pre)

The owner asked to "address the small leftover items" of KS1D. The items are:
- `install.sh`'s running-miner check when lsof cannot name a process;
- what `install.sh` says when the config does not parse;
- a start-up reaper for orphaned SP1 processes in `zkminer` itself (the deviation KS1D-WRK kept);
- a stale dispatcher comment and a misplaced docs paragraph;
- which SP1 setting each smoke proof used.

**Where.** Branch `sp1int/KS1E` from `sp1-metal-int` at `0a084fd3`, worktree
`/Users/user/zkminer/zk-miner-wt-sp1-KS1E`. Its own `CARGO_TARGET_DIR` (`target/`) started as APFS
clones of the integration worktree's `debug` and cross-target dirs. Scratch, tools and logs:
`/Users/user/zkminer/scratch/sp1/W8pre/KS1E/`.

**What did not change.**
- The SP1 fork (`78880d565`).
- `crates/zkminer-prove-sp1` (the worker): no change.
- `.github/workflows`: not touched, so the TEMPORARY CI skip lines are as they were.
- No new crate, no `Cargo.toml` or `Cargo.lock` change, no clippy `allow`. Nothing was pushed.

## 1. install.sh: a process whose path cannot be read

**Before.** `running_here()` asked `lsof` (found on `PATH`) for each candidate's executable. A
candidate is a process of this user named `zkminer*` or `sp1-gpu-server*`. When lsof failed or
printed nothing, the empty path matched no install directory. The process was then silently treated
as "elsewhere", and the install went ahead.

**Now** (`packaging/macos/install.sh`):
- **lsof by absolute path.** It is `/usr/sbin/lsof`. `ZKMINER_INSTALL_LSOF` names another one, for
  the kit test only (it simulates lsof failing).
- **Name kept.** Candidates come from `pgrep -l`, so each keeps its name.
- **Path unknown.** When lsof fails, is missing or names no executable, the pid is looked at again
  (`/bin/ps -o stat=`):
  - Still running (not a zombie): listed as `<pid> path unknown (<name>)` and refused like a match:
    "install.sh: zkminer is running from this install, or may be (lsof could not read the path of a
    process marked "path unknown"):", the list, then the usual "stop zkminer run … first", exit 1.
  - Gone, or a zombie: ignored.
- **`--force`** goes on, with "warning: zkminer is running from this install, or may be …" and the
  list.
- `--uninstall` uses the same check.

The name `pgrep -l` gives is the kernel's short name, at most 15 characters (`zkminer-prove-s`).

## 2. install.sh: a config that does not parse

**Before.** `zkminer sp1-metal status` failed with the parse error. install.sh named the error line
("the installed zkminer could not say: Error: Failed to parse config from …"), read the rule in
shell, and printed an ON/OFF headline. But `zkminer run` does not start at all with such a config.

**Now.** When zkminer's error output starts with `Error: Failed to parse config from `, there is no
ON/OFF headline. Instead:

```
SP1 on Metal is installed, but zkminer will not start until ~/.zkminer/config.toml is fixed: it does
  not parse (zkminer run, benchmark and every other command stop with this error):
  TOML parse error at line 1, column 13: invalid array; expected `]`
  Once it is fixed, SP1 on Metal will be ON by default on this Mac, unless the fixed config
  sets [prover] sp1_metal (true or false).
  Check it then with: <prefix>/zkminer sp1-metal status
```

- **The error.** The "TOML parse error at line L, column C" line, then the message lines after the
  source excerpt, joined with "; ".
- **The default once fixed.** Asked of the installed zkminer with no config:
  `zkminer -c <a file that does not exist> sp1-metal status` loads the defaults and reads nothing
  else. If that fails, the rule is read in shell.
- **The environment.** When `ZKMINER_SP1_METAL` is set in the install shell, one more line: "… in
  this shell's environment decides over both for a zkminer started from it."
- **Other failures** (an old CLI without the subcommand, any other error) still take the earlier
  path: the error line, the rule read in shell, and the headline.

## 3. zkminer's start-up orphan reaper

New module `crates/zkminer-prover/src/sp1_orphans.rs` (macOS only, `std` and `libc` only).

**Where it runs.** `Dispatcher::discover_and_spawn` calls `sp1_orphans::reap(install_dirs(…))` on
macOS before discovery and before any worker starts. That function is the one place where workers
start: for `zkminer run` and the TUI (`run.rs`), `zkminer benchmark`, `run --mock` and the
simulations. When something was ended, it also reports "Ended N orphaned SP1 process(es) an earlier
zkminer left" to the start-up display.

**What it selects** (`is_orphan_of_install`). All of these must hold:
- The executable's file name is `zkminer-prove-sp1` or `sp1-gpu-server-metal`. The server's Groth16
  helper is the same binary.
- The process is this user's (`geteuid`) and not a zombie.
- Its parent is launchd, pid 1. A Mac has no subreaper, so this is what "orphaned" means. A process
  with a live parent is never selected.
- Its executable, resolved, is directly in one of this install's directories (`install_dirs`):
  - the configured worker search dirs;
  - `~/.zkminer/provers`;
  - this zkminer's directory and its `provers/` (install.sh's layout puts `zkminer` in the prefix and
    the workers in `<prefix>/provers`);
  - the directory of a configured SP1 binary;
  - `~/.sp1/bin`, where the worker installs and runs the server.

  These are where this miner looks for its workers, plus the server's home; only the ones that exist
  count, resolved, with duplicates removed.

  **KS1F:** narrowed by one. "This zkminer's `provers/`" was more than the rule stated here:
  discovery (`discover_workers`) never starts a worker from there, so no earlier miner can have left
  one. The set is now discovery's directories exactly, plus `~/.sp1/bin` (`SP1-KS1F.md`, item 4).
- For a worker, two more conditions, the worker's own reaper criteria (`is_orphaned_worker`,
  KS1D-WRK). It leads its own process group (the dispatcher spawns every worker with
  `process_group(0)`). It was started with no argument, its name alone, as the dispatcher starts
  it (`sysctl(KERN_PROCARGS2)`). So a `--benchmark` or `--sp1-metal-memory` run by hand is left
  alone.

**What it ends** (`victims`). The selected process, its descendants and, when it leads its group,
the group's other members. A group member counts only when its parent is launchd or already a
victim. All must be this user's and not zombies. So for an orphaned worker that is the worker, its
server and the helper. An orphaned server whose worker is gone does not lead its group (the group is
the dead worker's), so only the server and its helper are ended, not other members of that group.

**How.**
1. SIGTERM to each process. A dispatcher-started worker of a KS1D build then ends its own server
   group and removes the server's socket.
2. Up to `TERM_WAIT` (2 s) for them to exit: gone, a zombie, or the pid reused.
3. SIGKILL for what is left, and for anything the survivors started in the meantime (the victims are
   read again).
4. Up to `KILL_WAIT` (3 s) for them to exit. A process still exiting after that is logged as
   "still exiting".

Every signal is sent only after the pid's start time is read again and matches, so a pid the kernel
has handed to another process is never signalled. When nothing is selected, the cost is one pass
over the process table and no wait.

**Logs.** For each process: "ending orphaned <name> pid <pid> (parent pid …, process group …,
<path>): left by an earlier zkminer of this install, it would hold memory the new SP1 server
needs". Then "ended orphaned <name> pid <pid> with SIGTERM", or "… with SIGKILL (it had not exited
2s after SIGTERM)", or the still-exiting line.

**Not shared with the worker.**
- The worker (`zkminer-prove-sp1`) is a binary crate that depends on `zkminer-prover-protocol`
  only. Its process code (`macos_procs.rs`) is `libc` FFI.
- Sharing it would mean moving FFI into the protocol crate, which has no `libc`.
- So the rule is the worker's, narrowed to this install's directories, and the readers (about 100
  lines: `proc_listallpids`, `proc_pidinfo`, `proc_pidpath`, `KERN_PROCARGS2`) are a second copy.
- `zkminer-prover` already reads processes with libproc on its own (`memory::proc_identity`,
  `worker::macos_live_group_members`).
- The worker's own start-up reapers are unchanged and still run.

**Linux and Windows.** The module is `#[cfg(target_os = "macos")]`, and so is the call. Nothing
changes there.

## 4. Stale comment and docs

- **`dispatcher.rs`** (`shutdown_all`, phase 2). The comment "The SP1 worker has no SIGTERM handler"
  now says that holds on Linux, where the `/dev/shm` unlink is why the call is there. On macOS the
  unlink does nothing. There, a worker started under a dispatcher handles SIGTERM (KS1D-WRK,
  `macos_procs::start_guard`): it SIGKILLs its server and the server's Groth16 helper, removes the
  server's socket when it is its own, and exits by SIGTERM.
- **`docs/macos-beta.md`, "SP1 on small Macs".** The two sentences that had slid under the
  `--benchmark` bullet are back at the end of the 16/18 GB bullet: "`install.sh` does not install
  the SP1 prover there" and "A working-set budget below the server's 14 GiB floor … naming the
  variable it was read from".
- **New docs text.**
  - `docs/macos-beta.md`: install.sh's path-unknown refusal, the config-parse text, the smoke's
    setting line, and the start-up reaper (under the SP1 coexistence section, after the smoke's
    exit 10).
  - The kit README's Updating section: a "path unknown" process counts too.

## 5. macos-smoke.sh: which SP1 setting each proof used

`sp1_settings` reads the worker's log of the run that went to the end (`sp1.log`), after the
benchmark rows, and prints its result whether the run passed or failed.

**How it works.**
- A proof ran on the server of the last "SP1 Metal: starting the server with
  SP1_METAL_TIER_SETTINGS=<setting> (<why>…" line before its result line ("<program>: <n> cycles
  — STARK …"). The worker restarts the server only between proofs.
- Colour codes are removed first, both the worker's own and the miner's relayed form, which has no
  ESC.

**What it prints.**
- One setting for every proof:
  `SP1 setting: 2^28 for all 10 proofs (1 server start(s): chosen from the memory available now)`.
  The parenthesis says "forced by the operator" when `SP1_METAL_TIER_SETTINGS` was set.
- A change during the run: `SP1 settings per proof (2 server starts; 2^27 is the smaller, slower
  setting): fibonacci 2^28, sha256-chain 2^27, …`.
- No server-start line: "SP1 setting: unknown for all N proofs …".
- No proof in the log: nothing.

**Checked on earlier real logs** (the function alone):

| Log | Output |
|---|---|
| KS1D verify, the hand-run worker benchmark, default (`verify/inst/logs/fresh/g-wdef.err`) | "2^28 for all 10 proofs (1 server start(s): chosen from the memory available now)" |
| ZS12, a 24 GB simulation with the operator's `2^27` (`W4/ZS12/runs/r0-24gb-forced27.err`) | "2^27 for all 10 proofs (1 server start(s): forced by the operator)". The operator's warning line, which also names the variable, is not counted as a start |
| KIT-M5MAX, `zkminer benchmark` relayed by the miner (`logs/sim-m5pro-on.err`, `bench-1.err`) | "2^28 for all 10 proofs (3 server start(s): …)" |

No new proof was run for this item. The smoke's line comes from the worker's existing log lines.

## Tests

All runs used scratch HOMEs, checked before each command (`tools/env.sh`; the live check's own
HOME). gpu-run's lock dir was named explicitly (`GPU_RUN_DIR`, `GPU_RUN_MEMGUARD_DIR`), so the
scratch HOME did not move it. memguard was running. Logs are in `logs/`.

| Check | Result |
|---|---|
| `cargo test -p zkminer-prover --lib` (`gpu-run --light`) | **416 passed**, 0 failed, 1 ignored (411 before, plus 5 new). `test-prover-lib.log` |
| new `sp1_orphans` tests, 3 more times | 5 of 5 each time, about 2.6 s |
| `cargo test -p zkminer-prover --features testing` (`gpu-run --light`): `worker_lifecycle`, `benchmark_declined_sibling`, `benchmark_failure`, `benchmark_partial`, `benchmark_sp1_metal`, `orphan_reaping`, `sp1_metal_coexistence`, `sp1_metal_discovery`, `witness_dispatch`, `measure_only`, `worker_containment` | rc 0. 45 + 1 + 1 + 1 + 1 + 4 + 6 + 4 + 3 passed, 3 ignored. `measure_only` and `worker_containment` ran 0 tests on macOS. These are the stand-in suites that go through `discover_and_spawn`, so the reaper ran in each. `test-prover-int.log` |
| `cargo clippy -p zkminer-prover --lib --tests` (macOS) | rc 0. No warning in `sp1_orphans.rs`, `lib.rs` or a changed line of `dispatcher.rs`; the log's 72 warning lines are all in other places. `clippy-prover.log` |
| Linux type-check (`tools/xcheck.sh`, stub C compilers) `-p zkminer-prover --lib --tests` | rc 0, no warning in a touched line. `xcheck-linux.log` |
| Windows type-check `-p zkminer-prover --lib --profile test` | rc 0, no warning in a touched line. `xcheck-win.log` |
| `cargo build -p zkminer-cli --bin zkminer` (debug) | rc 0 |
| rustfmt | `sp1_orphans.rs` clean. `dispatcher.rs` and `lib.rs`: rustfmt's remaining differences there were all there before, none in a changed line |
| `scripts/ci/test-macos-kit-sp1.sh` with KIT-KS1D (`180b993f…`), its own server and worker (`gpu-run --light`, scratch HOME, TMPDIR in scratch) | first run **82 passed, 1 failed** (`kittest-1.log`). The failure was in the new test itself: it expected the name as 16 characters (`zkminer-prove-sl`), and pgrep gives 15. After that fix: **83 passed, 0 failed, none skipped** (`kittest-2.log`). KS1D-VERIFY had 75; the 8 new are below |

The new and changed kit cases:

| Case | What |
|---|---|
| 5i, config does not parse | `garbage = [`: no ON/OFF line ("installed and ON/OFF", "could not say" and "by default on this Mac:" are all absent). It says "zkminer will not start until ~/.zkminer/config.toml is fixed", gives "TOML parse error at line 1, column 13: invalid array; expected `]`", "Once it is fixed, SP1 on Metal will be ON by default on this Mac" (this Mac's default, from zkminer) and the status command |
| 5i, wrong type | `sp1_metal = "yes"` with a simulated M5 Pro and `ZKMINER_SP1_METAL=1`: "TOML parse error at line 2, column 13: invalid type: string "yes", expected a boolean", "OFF by default" once fixed (zkminer's own answer, so the simulated chip counts), and the environment line. No headline |
| 5k, lsof fails | for a running `zkminer-prove-*` started from another directory, so with a readable path it would not count: refused, exit 1, "`<pid> path unknown (zkminer-prove-s`" listed with the "or may be" text, nothing changed (same inode) |
| 5k, lsof names nothing | refused as path unknown |
| 5k, no lsof at all (`ZKMINER_INSTALL_LSOF` names a missing file) | `--uninstall` refused, path unknown listed, nothing removed |
| 5k, `--force` | installs, with the "or may be" warning naming the pid |
| 5k, process exits during the check | the stand-in, orphaned so launchd reaps it, is SIGKILLed by the lsof stub before the re-check: install goes ahead, no refusal |
| 6i, one setting | the smoke's stand-in SP1 worker writes the real worker's server-start and result lines (with colour codes). Every proof at `2^28`: "SP1 setting: 2^28 for all 3 proofs (1 server start(s): chosen from the memory available now)" |
| 6i, a change | `2^28` then `2^27`: "SP1 settings per proof (2 server starts; …): fibonacci 2^28, sha256-chain 2^27, zkop-mix 2^27" |

### The reaper in the real CLI (`tools/live-reap.sh`, `logs/live-reap.log`)

**Setup.**
- This branch's `zkminer` (debug) was put in a scratch HOME's `~/.zkminer/zkminer`, the installed
  layout.
- Stand-ins: a `cc`-built program at `~/.zkminer/provers/zkminer-prove-sp1`,
  `~/.sp1/bin/sp1-gpu-server-metal` and `~/other/zkminer-prove-sp1`. It forks a child (as a server or
  helper) and sleeps. It exits at once when the miner itself starts it.
- Each orphan was started by a shell that exits at once, so launchd adopted it.
- Then `ZKMINER_SP1_METAL=0 zkminer run --mock --headless` ran (no chain), under `gpu-run --light`.

| Stand-in | Expected | Result |
|---|---|---|
| A: `provers/zkminer-prove-sp1`, leads its group, no argument | ended with its child | both gone. A and its child by SIGTERM |
| B: `~/.sp1/bin/sp1-gpu-server-metal`, not a group leader, ignores SIGTERM | ended with its child | its child by SIGTERM; B by SIGKILL after 2 s |
| C: `~/other/zkminer-prove-sp1` (another path) | spared | running |
| D: `provers/zkminer-prove-sp1 --benchmark` (by hand) | spared | running |
| E: `provers/zkminer-prove-sp1` with a live parent | spared | running |

zkminer logged the four "ending orphaned …" lines and the four "ended …" lines quoted in section 3.
B's process group was the shell job's (`91143`), and nothing else in it was signalled. All stand-ins
were then killed by the script, and no process of that HOME was left.

## Cleanup

- **Deleted:** the worktree's `target/` (APFS clones plus this item's builds), the unpacked kit,
  the scratch HOMEs (`home`, `live/home`), the stand-ins and `tmp/`.
- **Processes:** no stand-in, zkminer, test or gpu-run process of this item is left. The live
  check's script killed its stand-ins and checked that no process of its HOME was left.
- **Kits:** only read: KIT-KS1D (`180b993f…`), and earlier logs of KIT-M5MAX, KS1D and ZS12.
- **Kept:** `tools/` and `logs/` under the scratch root.

## Not done, and open

- **No full-proof run** of the smoke or of `zkminer benchmark` with this branch. Item 5 only reads
  existing log lines. It was checked on earlier real logs and with stand-ins, not on a new proof.
- **Not run with an actually orphaned KIT-FINAL worker.** The reaper was not run against an old
  KIT-FINAL worker orphaned by a real SIGKILL mid-proof. The stand-ins are selected by the same
  facts, but the real end-to-end case was not reproduced.
- **A worker reparented while its file was replaced** (an upgrade under a running orphan). Its path
  as `proc_pidpath` reads it was not measured. If the path cannot be read, the reaper skips the
  process (it never ends a process with an unknown path). The worker's own start-up reaper is
  unchanged.
- **`scripts/ci/test-assemble-macos.sh`** (its install.sh cases 8-10) was not run: it needs an SDK
  build of the worker and CLI. The SP1 kit test runs install.sh in each of its cases 5a-5k and 6.
- **One check ran without the scratch HOME first.** It was `bash -n packaging/macos/install.sh`, a
  syntax check that executes nothing. Every later command checked the scratch HOME first.

## Verify

`sp1-metal-int` at `5e57bdef` (the KS1E merge `bc25f45e` plus the review-note comment fix). Every
run was on the M5 Max (36 GiB) on 2026-12-02, 11:08-11:55 MST (log stamps 18:08-18:55Z).
- **Scratch HOMEs only.** Every zkminer, install.sh, worker, smoke and kit test ran with a scratch
  `HOME`, under `env -i` (`verify/tools/clean.sh`, which refuses any HOME outside `verify/homes/`).
- **No chain, no download.** Every config had `rpc_url = "http://127.0.0.1:9"` before its first
  command. The Groth16 artifacts were symlinked from the real `~/.sp1/circuits` and
  `~/.risc0/extensions`.
- **Not changed:** the SP1 fork (`78880d565`) and `.github/workflows` (the TEMPORARY CI skip lines are
  as they were). This section is the only change. Nothing was pushed.

Scratch: `scratch/sp1/W8pre/KIT-KS1E/` (`tools/`, `logs/`, `build-record/`, `binaries.sha256`,
`dist/`) and `scratch/sp1/W8pre/KS1E/verify/` (`tools/`, `src/sleeper.c`, `logs/<case>/`).

**Result: every check passed.**
- The kit builds and passes every kit check, the kit test included (83 of 83).
- The SP1 server is byte-identical to KIT-KS1D's.
- install.sh's three new behaviours act as written.
- **The orphan reaper works on a real orphan.** An old KIT-FINAL worker and its 16.45 GiB server,
  orphaned by a SIGKILL mid-proof, were ended 0.1 s after the new zkminer started and before any
  worker started. Decoys from another path were spared by zkminer. RISC Zero never ran beside the
  orphan's memory.
- The smoke names the SP1 setting: `2^28` for all 10 proofs in all three runs.
- The numbers are KS1D's: SP1 zkop-mix 11.31-11.34 s, RISC Zero zkop-mix 68.00 s, 3.47 MzkOP/s.

### 1. The kit

| Item | Value |
|---|---|
| Kit | `KIT-KS1E/dist/zkminer-0.1.0-macos-arm64.tar.gz`, 172,166,862 B, sha256 **`3c24f92ed59d5cd069d1e21b9d020a902969d5f6dd34b011f68c41a019bd1023`** (`dist/SHA256SUMS`) |
| zk-miner | `sp1-metal-int` `5e57bdefe9491d3182e057a3bab31b300a2f37fd`, clean detached worktree `zk-miner-wt-sp1-KS1EV` (BUILDINFO `commit_dirty=no`) |
| SP1 | local `deps/sp1-metal` `78880d56519550014a894637dbcda5febaa46c93` (`sp1_rev_dirty=no`, `sp1_src=local`) |
| BUILDINFO | `KIT-KS1E/logs/BUILDINFO`, `sp1_metal_default=m5max-36gb` |

| Binary | sha256 (this kit) | KIT-KS1D |
|---|---|---|
| `zkminer` | `7194cf1992ae218ff5d6bd713679fd269ff745c93b6bdca407d7a2be7d2f0768` | `91c82338…` (the reaper and install-time code changed) |
| `zkminer-prove-risc0-metal` | `b6ae6e68bee7373a5031e64ab4431977cf3e54c7ad59ba41eecff4ed2da4ee2b` | `0a064fe1…` (see below) |
| `zkminer-prove-sp1` | `b5d5c7742667114db9d47aa7f4d7716bfa99cf4f424d7b36068a8eaa7d055c86` | **identical** |
| `sp1-gpu-server` (`sp1-gpu-server-metal`) | `8da07cc4b7e8fe985c3c3b5baf7f6a810330a62f1050b249b128994eece2c315`, 88,660,288 B | **identical** |

- **The server is byte-identical to KIT-KS1D's,** as expected: its source did not change, and the
  target was fresh (`sp1-server-build.json`: 807 units compiled, 0 fresh). The rustc environment
  again had `GOFLAGS=-trimpath` and `ZERO_AR_DATE=1`.
- **The SP1 worker is also identical.** Its crate did not change.
- **The RISC Zero worker differs.** Its source did not change between `8d689c96` and `5e57bdef` (the
  diff touches only `zkminer-prover`, install.sh, the smoke, the kit test and docs). It embeds paths
  of its build directory (for example `…/zk-miner-wt-sp1-KS1EV/target/release/build/risc0-circuit-rv32im-sys-…`),
  and KS1D built it in `…-KS1DV`. That this is the only cause was not checked.

**How it was built.** Exactly as KIT-KS1D was built. KIT-KS1D's tools were copied to
`KIT-KS1E/tools/`, and only the paths were changed: the kit dir, the build worktree and the build
`HOME` (`KS1E/verify/kit/buildhome`, with its `zkminer` symlink).
1. `git worktree add --detach … 5e57bdef`.
2. `cp -c -R` of the integration worktree's `target/{sp1,riscv-guest,sp1-native-bins}`, with no
   `sp1-server`.
3. `tools/run-build.sh tools/build.sh build-1 ASSEMBLE_BUILD_ONLY=1 ASSEMBLE_ENV_OUT=…`, with
   `MIN_FREE_GIB=40` and `tools/drop-guests.sh`. It was one cargo run, 18:08-18:16Z, and the
   lowest free disk was 41 GiB.
4. The server's `deps/`, `build/`, `.fingerprint/`, `incremental/` and `examples/` were deleted.
5. `tools/run-build.sh tools/build.sh package-1 ASSEMBLE_SKIP_BUILD=1`.

**Kit checks** (`KIT-KS1E/logs/`):

| Check | Result |
|---|---|
| `shasum -a 256 -c SHA256SUMS` | OK |
| `check-macos-release.sh <tarball>` | rc 0: "a self-contained arm64 kit for macOS 26.0 and later (minos 26.0, Metal libraries for 26.0)" |
| `check-macos-kit.py --version 0.1.0 --commit 5e57bdef…` | rc 0: 14 files, 4 programs, all arm64, minos 26.0, signed |
| the same with `--require-sp1-pin 78880d565…` | rc 1, as designed (`sp1_src=local`) |
| `test-macos-kit-sp1.sh <kit> <its server> <its worker>` (`gpu-run --light`, scratch HOME, TMPDIR in scratch) | **83 passed, 0 failed, none skipped** (`test-macos-kit-sp1.log`). The same count as KS1E's own run with KIT-KS1D |

### 2. install.sh (`verify/tools/case-inst.sh`, `logs/{fresh,lsof,badcfg}/`)

Each case started from a brand-new, empty HOME. The kit was "downloaded" with a quarantine mark,
then checked with `shasum -c` and unpacked. Every installed file matched the kit's `SHA256SUMS` and
had no quarantine mark.

| Case | Set up | Result |
|---|---|---|
| **fresh** | nothing installed before | rc 0. "SP1 on Metal is installed and **ON by default on this Mac**: RISC Zero and SP1 jobs." then "zkminer sp1-metal status: SP1 on Metal is on by default: … this Mac's chip is Apple M5 Max, and this Mac has 36 GiB (at least 36 GiB) …". `sp1-metal status`: `state=on source=default default=on` |
| **lsof fails, no `--force`** | install, then a running stand-in `zkminer-prove-sp1` from another directory (`verify/standin/`, a `cc`-built sleeper: a copy of `/bin/sleep` run from another path is SIGKILLed by macOS). `ZKMINER_INSTALL_LSOF` names a stub that exits 1 | **refused, rc 1**: "install.sh: zkminer is running from this install, or may be (lsof could not read the path of a process marked "path unknown"):", "`65186 path unknown (zkminer-prove-s)`", then "stop zkminer run … (--force: install anyway)". The 5 installed files kept their inodes and mtimes |
| **lsof fails, `--force`** | the same | **rc 0**: "warning: zkminer is running from this install, or may be (…"path unknown") (--force: going on; …)" naming `65186`; the 5 files replaced (new inodes) and matching the kit; "installed and ON by default" |
| control: the real lsof | the same stand-in still running | rc 0, no refusal and no warning: lsof reads its path, which is not this install's |
| **config does not parse** (a) | `garbage = [` appended (line 60) | `zkminer sp1-metal status` and `zkminer run --headless` both exit 1 with the parse error. install.sh: rc 0, "SP1 on Metal is installed, but zkminer will not start until ~/.zkminer/config.toml is fixed: it does not parse (…)", "TOML parse error at line 60, column 13: invalid array; expected `]`", "Once it is fixed, SP1 on Metal will be ON by default on this Mac, unless the fixed config sets [prover] sp1_metal (true or false).", and the status command. **No ON/OFF headline**: none of "installed and ON/OFF", "could not say" or "by default on this Mac:" is in the output |
| (b) wrong type | `sp1_metal = "yes"` under `[prover]` (line 31) | the same text with "TOML parse error at line 31, column 13: invalid type: string "yes", expected a boolean". With `ZKMINER_SP1_METAL=0` in the install's environment, one more line: "ZKMINER_SP1_METAL=0 in this shell's environment decides over both for a zkminer started from it." |
| fixed again | the good config back | "installed and ON by default on this Mac" |

The output also has the general line "SP1 on Metal is on by default on M5 Max Macs with 36 GB or
more, and off on every other Mac." from before the install. That is the kit's rule, not a headline
for this Mac. No `launchctl` call was made (the shim's log does not exist).

### 3. The orphan reaper, live (`verify/tools/orphan-setup.sh`, `orphan-run.sh`, `logs/orphan/`)

**How it ran.**
- **Install.** KIT-FINAL (`16139117…`, whose worker does not end itself when zkminer dies) went into
  a brand-new HOME, then `init`, the dead RPC and the Groth16 symlinks.
- **One gpu-run.** All of the steps below ran in one exclusive `gpu-run --huge --no-budget`
  (`GPU_RUN_SP1_CEILING=0`). `poll.py` recorded every process of this HOME and of the decoys every
  0.25 s: pid, ppid, pgid, state and `phys_footprint`.
- **Decoys.** A and B are copies of KIT-FINAL's `zkminer-prove-sp1` in `verify/decoy/a` and
  `verify/decoy/b` (same sha256 as the installed worker). They were started with no argument,
  leading their own process group, with a stdin that never reaches EOF (`decoy.py`). So they match
  every rule of the reaper except the path.
  - A ran under a live parent.
  - B was orphaned at once (ppid 1).
- **Kill.**
  1. KIT-FINAL's `zkminer benchmark` started.
  2. At t 304.3 s, its SP1 timed proof was under way: server 12.19 GiB and rising, no RISC Zero
     worker over 1 GiB.
  3. Decoy C was started: the sleeper named `sp1-gpu-server-metal`, in `verify/decoy/c`, orphaned.
  4. `zkminer` was SIGKILLed (18:28:05.317Z).
- **Install and restart.** At once, the new kit's `./install.sh --force`, then the new kit's
  `zkminer benchmark` (sampled).

**Timeline (UTC):**

| Time | Event |
|---|---|
| 18:28:05.317 | SIGKILL of the old zkminer. Its SP1 worker 76582 now has ppid 1. Its server 76614 (ppid 76582, group 76582) holds 16.15 GiB and keeps proving (state R), up to **16.48 GiB**. Free + inactive is 11.4 GiB |
| 18:28:06.1-09.0 | `./install.sh --force`, rc 0: "warning: zkminer is running from this install (--force: going on; …)" naming `76582 …/provers/zkminer-prove-sp1` and `76614 …/.sp1/bin/sp1-gpu-server-metal`. All 5 files replaced and matching the new kit |
| 18:28:10.145 | the new `zkminer benchmark` starts, 4.87 s after the kill. The orphans are still there, still with the old files' inodes (lsof) |
| 18:28:10.268 | zkminer: "ending orphaned zkminer-prove-sp1 pid 76582 (parent pid 1, process group 76582, …/.zkminer/provers/zkminer-prove-sp1): left by an earlier zkminer of this install, it would hold memory the new SP1 server needs", and the same for "sp1-gpu-server-metal pid 76614 (parent pid 76582, process group 76582, …/.sp1/bin/sp1-gpu-server-metal)" |
| 18:28:10.298 | "ended orphaned zkminer-prove-sp1 pid 76582 with SIGTERM" and "ended orphaned sp1-gpu-server-metal pid 76614 with SIGTERM": **30 ms**, with no SIGKILL needed |
| 18:28:10.413 | the first worker spawn ("Spawning worker risc0"), 115 ms after the orphans had ended |
| 18:28:10.453 | the first poll without the orphans: free + inactive **27.0 GiB** (11.4 GiB before) |
| 18:28:10.645 | the first sample with the new RISC Zero worker over 1 GiB (1.16 GiB, free + inactive 26.1 GiB) |
| 18:28:10.908 | the new SP1 worker's own start-up reaper: "reaping orphaned sp1-gpu-server-metal pid 76926 (ppid 1) left by a worker that is gone" (decoy C; see below) |
| 18:34:52 | the new benchmark ends, rc 0 |

**The new benchmark** (rc 0, 402.5 s):
- RISC Zero zkop-mix 68.15 s.
- SP1 zkop-mix 11.32 s, sha256-chain 46.51 s, Groth16 14.16 s.
- 3.47 MzkOP/s.
- No overlap in 0 of 772 samples: RISC Zero was over 1 GiB from t 0.5 to 260.1 s, SP1 from 265.4 to
  399.3 s.
- Peaks: RISC Zero worker 13.45 GiB, SP1 group 21.12 GiB. Swap stayed at 0.21 GiB.

**RISC Zero never ran beside the orphan's memory.** The orphaned server was last seen at 10.180 (the
poll before the reaper), and the reaper ended it at 10.298. The new RISC Zero worker first passed
1 GiB at 10.645.

**Decoys.**
- **A** (live parent) and **B** (orphaned, its own group leader, no argument) were alive at the end
  of the benchmark. Neither zkminer nor the new SP1 worker logged anything about them. So zkminer's
  rule spares a worker of the same name, same binary and same form when it runs from another path.
- **C** (`sp1-gpu-server-metal` from another path, orphaned) was not touched by zkminer: no line of
  its reaper names it. **It was ended 0.6 s later by the new SP1 worker's own start-up reaper**
  (`macos_procs::reap_orphaned_servers`). That reaper predates KS1E and selects an orphaned server by
  its name prefix (`sp1-gpu-server`) and user only, not by path. This is a finding about existing
  code, not about KS1E. Any orphaned `sp1-gpu-server*` of this user is ended when an SP1 worker
  starts, whatever its path: another install's, or another session's on a shared dev Mac. It was not
  changed here.

**Two more observations.**
- **The path of a replaced binary.** For the orphaned worker and server, whose files `install.sh
  --force` had replaced by rename about 1 s earlier, the reaper read the install path (the log names
  `…/.zkminer/provers/zkminer-prove-sp1` and `…/.sp1/bin/sp1-gpu-server-metal`) and selected them.
  This answers, for this case, the open question below ("a worker reparented while its file was
  replaced").
- **No progress line in the benchmark.** The progress line "Ended 2 orphaned SP1 process(es) an
  earlier zkminer left" (`report_progress`) did not appear in `zkminer benchmark`'s output. Only the
  WARN log lines did. The TUI's start-up display was not checked.

### 4. `tools/macos-smoke.sh --sp1`: the setting per proof (`verify/tools/case-gpu.sh`, `logs/fresh/`)

In the fresh HOME of item 2. Each run used an exclusive `gpu-run --huge --no-budget`
(`GPU_RUN_SP1_CEILING=0`) and was sampled.

| Run | Free + inactive at the smoke start | RISC Zero fibonacci | SP1 zkop-mix | SP1 sha256-chain | SP1 wall | The smoke's setting line | Server peak |
|---|---|---|---|---|---|---|---|
| idle | 32.4 GiB | STARK 0.27 s, Groth16 2.06 s | **11.33 s** | 46.73 s | 137 s | "SP1 setting: 2^28 for all 10 proofs (1 server start(s): chosen from the memory available now)" | 21.06 GiB |
| right after stopping a benchmark early: SIGINT at t 11 s, during its RISC Zero part (worker 12.9 GiB) | 31.7 GiB | STARK 0.27 s, Groth16 1.58 s | **11.31 s** | 46.58 s | 137 s | the same | 21.14 GiB |
| right after stopping a benchmark during its SP1 timed proof: SIGINT at t 267 s (server 16.18 GiB, free + inactive 13.95 GiB) | 31.8 GiB | STARK 0.26 s, Groth16 1.58 s | **11.34 s** | 46.05 s | 137 s | the same | 21.13 GiB |

- **Each stopped benchmark was fully gone 2.3 s after the SIGINT** (11 polls of 0.2 s), and the
  smoke started at once. rc 0 every time, with no memory wait and no refusal.
- **The KS1D slow case did not come back.** In KS1D, run 1 (17.52 s zkop-mix, 23.6 GiB free + inactive
  at its start) came after stopping a **KIT-FINAL** benchmark. Here the stopped benchmark was this
  kit's. Its workers and server end within the SIGINT shutdown, so memory was back above 31 GiB
  before the smoke started, and the server chose `2^28` both times.
- So the smoke's setting line was seen only as `2^28` on this Mac. The per-proof form ("SP1 settings
  per proof …") was checked by the kit test's 6i case only.

### 5. `zkminer benchmark` once, idle (`logs/fresh/g-bench.*`)

- rc 0, 409.6 s, free + inactive 32.1 GiB at the start.
- **RISC Zero zkop-mix 68.00 s** (909.7 K c/s), Groth16 1.58 s.
- **SP1 zkop-mix 11.32 s** (4.42 M c/s), sha256-chain 45.94 s, Groth16 13.65 s.
- **3.47 MzkOP/s.**
- No overlap in 0 of 785 samples: RISC Zero was over 1 GiB from t 0.5 to 266.6 s, SP1 from 272.9 to
  406.0 s.
- Peaks: RISC Zero worker 13.43 GiB, SP1 group 21.12 GiB, free + inactive low 10.05 GiB. Swap stayed
  at 0.21 GiB.

KS1D-VERIFY had 68.05 s, 11.34 s and 3.47 MzkOP/s.

### Cleanup and disk

- **Deleted:**
  - the scratch HOMEs, after removing their Groth16 symlinks first (the real directories are intact,
    and nothing in them is newer than the kit);
  - the unpacked kits and the decoys;
  - the build worktree `zk-miner-wt-sp1-KS1EV` (`git worktree remove`) with its target;
  - the build and test HOMEs and their TMPDIRs;
  - the sleeper binary.
- **Kept:** `KIT-KS1E/` (tools, logs, build record, dist) and `KS1E/verify/` (tools, sleeper
  source, logs). KIT-KS1D (`180b993f…`), KIT-FINAL (`16139117…`) and KIT-M5MAX (`abe119f0…`) were
  re-hashed and are unchanged.
- **Processes:** no zkminer, worker, server, decoy, poller, sampler, gpu-run or build helper of this
  verify is left. Each script killed its own helpers, and a `pgrep` at the end found none.
- **Sockets:** no `/tmp/sp1-gpu-server-metal-0.sock` is left. Only the Nov 24
  `sp1-gpu-server-metal-2.sock` is there, which is not from this work.
- **Real HOME:** the real `~/.zkminer` was only `stat`ed. The directory's mtime is 2026-12-01 13:32,
  and its files have mtimes from Nov 10-25.
- **memguard** was running and took no action (its last entry is from 2026-12-01).
- **Disk:** 49 GiB free at the start and at the end. It dipped to **38 GiB for a short time** during
  the kit test, whose temporary kits (about 4.5 GB) were on disk while the build worktree's targets
  still were. That is below the 40 GiB rule. The build's `target/release` (3.6 GB) had been deleted
  just before. The dip was not watched live: a 10 s poll found it. It was back to 47 GiB when the
  test ended. KS1D-VERIFY had the same dip (38 GiB) for the same reason.
- **One syntax check without the scratch HOME.** The first `bash -n` of this verify's own harness
  (`case-inst.sh`, not a kit script) ran before the scratch HOME was exported. It executes nothing.
  Every later command, syntax checks included, ran with the scratch HOME checked first.
