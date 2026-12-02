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
