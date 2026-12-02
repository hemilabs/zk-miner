# SP1-KS1C-UPGRADE: installing the final kit over an existing install (Wave 8 pre, check 1)

The final kit (`KIT-FINAL`, built from `sp1-metal-int` at `c68d1d48`) was installed over two kinds of
existing install:
- the RISC-Zero-only beta kit that current beta testers have;
- the previous SP1 kit (`KIT-M5MAX`), while its SP1 server was proving.

The upgrade followed the kit README: download, `shasum -c`, unpack, then `./install.sh` from the new
kit, with no `zkminer init`.

**Result: the upgrade works in every case. The files are replaced, the user's config and key file are
kept byte for byte, and the smoke test and `zkminer benchmark` pass afterwards. The switch resolves as
the README says.**

**Four findings for the owner** (details under Findings). No code was changed in this item.
- **U1 (user-facing):** `install.sh`'s last lines say "installed and ON by default on this Mac" even
  when the user's config or environment turns SP1 off (cases c and d).
- **U2 (minor):** if the user runs the old beta kit's `--uninstall` after the upgrade, it leaves the
  SP1 worker and both server copies behind, and does not say so.
- **U3 (upgrade while running):** after the install, the old SP1 server that was still running started
  its Groth16 helper from the new binary. This was harmless here because both builds come from the
  same fork commit.
- **U4 (pre-existing, crash path):** after `zkminer` is SIGKILLed during an SP1 proof, the SP1 worker
  and its server can outlive it by about 45 s, with 16.5 GiB in use. A `macos-smoke.sh --sp1` started
  in that window refuses with exit 10. Seen in 2 of 3 kills, with both the old kit and the final kit.

This note is the only file this item adds. No code, script, test or workflow file changed, so the
TEMPORARY CI skip lines are as they were. Nothing was pushed.

## Kits

| Kit | Path | sha256 | Content |
|---|---|---|---|
| beta (RISC Zero only, what beta testers have) | `scratch/w12/RETEST/kit/dist` | `2e2cf16d…a0a5` | commit `2b91da5e`, no `sp1=` in BUILDINFO, `zkminer` `b47b3508…`, worker `c551e5ba…` |
| previous SP1 kit | `scratch/sp1/W8pre/KIT-M5MAX/dist` | `abe119f0…f0f9` | commit `bd6e139e`, `zkminer` `592193c9…`, SP1 worker `1e623c0e…`, server `b026fd9c…` |
| **final (under test)** | `scratch/sp1/W8pre/KIT-FINAL/dist` | **`16139117…1a62`** | commit `c68d1d48`, `zkminer` `787d576d…`, risc0 worker `e5ab094d…`, SP1 worker `c47db7ed…`, server `9ad962d3…` |

All three tarballs passed `shasum -a 256 -c` before use. `KIT-M5MAX` and `KIT-FINAL` were re-hashed at
the end, and both are unchanged.

## How each case ran

Everything ran on this M5 Max (36 GiB, macOS 27.2.1) on 2026-12-01, 19:46-21:04 local. The scratch
tools and logs are under `/Users/user/zkminer/scratch/sp1/W8pre/KS1C/upgrade/` (`tools/`, `logs/<case>/`).

**Isolation.**
- Each case had its own brand-new HOME (`homes/<case>`, 0 entries at the start).
- Every `install.sh`, `zkminer`, worker and smoke command ran through `tools/clean.sh`, which:
  - refuses any HOME outside `upgrade/homes/`;
  - runs `env -i`, so no `ZKMINER_*` or `SP1_*` variable is set unless a case sets one;
  - puts a `launchctl` shim first on PATH that would log any call. The shim was never called: no kit
    script mentions `launchctl`, LaunchAgents or a plist, and no `~/Library/LaunchAgents` was created.

**The chain was never touched.**
- `rpc_url` was set to `http://127.0.0.1:9`, a dead local address, right after `zkminer init` and
  before any other command. `init` writes no other endpoint (there is no `ws_url`).
- `zkminer run --headless` was used only to read the miner's switch line. It stops at "Failed to query
  RPC chain_id at startup". Before that, it logs the network guard's existing public-address lookup.

**The user's state.** After `init`, a script made the edits a user might make:
- a key file `~/.zkminer/key` (0600): a random key that was never funded and never used;
- `key_source = "file"` and `key_file_path`, under a `# my key file` comment;
- `min_profit_threshold = 7.25`;
- `system_power_watts = 92.5   # measured at the wall` (with an inline comment);
- in cases b to d, `[prover] sp1_metal`.

The config and key hashes were taken at that point (`config.before.toml`, `keys.before.sha`).

**The old kit was used before the upgrade.**
- Beta cases: the old kit's `tools/macos-smoke.sh` (one RISC Zero proof), and `zkminer run --headless`
  against the dead RPC.
- Case e: the old kit's `zkminer benchmark`.

These runs created the beta's normal state: `miner.lock`, `risc0-segments/<pid>`, `~/.risc0/.rzup`,
`~/Library/Caches` (pipelines) and `~/.cache` (343 MB).

**Groth16 artifacts.** `~/.risc0/extensions` and `~/.sp1/circuits` were symlinked to this user's
copies, as in KIT-36GB and KS1B. Nothing was downloaded. The real directories were checked after each
HOME was deleted.

**Snapshots.** `tools/snap.sh` recorded the type, mode, size and sha256 of every file in the HOME. The
caches were recorded by size only. Snapshots were taken before the upgrade, after `install.sh` and at
the end, and then diffed.

**GPU discipline.**
- Smokes and benchmarks ran under exclusive `gpu-run --huge --no-budget` with
  `GPU_RUN_SP1_CEILING=0`.
- The worker report ran under `gpu-run --light`.
- Every heavy run was memory-sampled every 0.5 s (`run-sampled.py`).
- memguard was running and took no action. Its last entry is 08:35 local, before this item.

## Results

### What `install.sh` did to the HOME (every case)

The diff between the snapshots before and after `./install.sh` (beta to final) is the same in cases
a to d:
- **Replaced:** `~/.zkminer/zkminer` (`b47b3508…` to `787d576d…`) and
  `provers/zkminer-prove-risc0-metal` (`c551e5ba…` to `e5ab094d…`).
- **Added:** `provers/zkminer-prove-sp1` (`c47db7ed…`), `provers/sp1-gpu-server-metal` (`9ad962d3…`),
  and `~/.sp1/bin/sp1-gpu-server-metal` (`9ad962d3…`).
- **Nothing else changed:**
  - `config.toml` is byte-identical (`cmp`), and so is the key file (sha256);
  - `miner.lock`, `risc0-segments/`, `~/.risc0`, the caches and the modes (`~/.zkminer` 0700) are as
    they were.
- **The installed files are clean.** All 5 match the kit's `SHA256SUMS` and carry no quarantine mark.
  The downloaded kit was quarantined with `0083;…;Safari;`.
- **No `init`.** The kit's next-step text says `zkminer init` "keeps an existing one", and it was not
  run.

The config stayed byte-identical through every later run as well: the dead-RPC run, the smoke,
`zkminer benchmark` and the uninstall. The new `zkminer` reads the beta's config without complaint,
including its `skip_benchmark_gate = true` and the witness sections.

### Cases a-d: from the beta kit

| Case | Set by the user | install.sh's last lines | Miner (`zkminer run` start line) | Worker `--sp1-metal-memory` `switch:` | Smoke `--sp1` after upgrade |
|---|---|---|---|---|---|
| **a** | nothing | "SP1 on Metal is installed and ON by default on this Mac (Apple M5 Max, 36 GiB): RISC Zero and SP1 jobs. To turn SP1 off, set ZKMINER_SP1_METAL=0 … or [prover] sp1_metal = false" | "SP1 on Metal is **on by default**: … this Mac's chip is Apple M5 Max, and this Mac has 36 GiB (at least 36 GiB) …" | on by default (same rule, chip and RAM) | **rc 0**: SP1 zkop-mix 11.34 s, sha256-chain 46.20 s, SP1 wall 138 s, no memory wait; RISC Zero fibonacci STARK 0.27 s, Groth16 1.61 s |
| **b** | `[prover] sp1_metal = true` | the same as a ("ON **by default**") | "SP1 on Metal is **on (prover.sp1_metal in the config)**" | on by default (the worker does not read the config, by design) | **rc 0**: 11.35 s, 46.86 s, wall 138 s |
| **c** | `[prover] sp1_metal = false` | **the same as a: "installed and ON by default … RISC Zero and SP1 jobs" (U1)** | "SP1 on Metal is **off (prover.sp1_metal in the config)**" | on by default (the worker's own view; the miner passes `0` to the workers it starts) | **rc 0**: 11.34 s, 46.20 s, wall 137 s (the smoke turns SP1 on for its own run, by design) |
| **d** | `ZKMINER_SP1_METAL=0` in the environment of every command, and `sp1_metal = true` in the config | **the same as a, including "To turn SP1 off, set ZKMINER_SP1_METAL=0", which is already set (U1)** | "SP1 on Metal is **off (ZKMINER_SP1_METAL)**": the environment wins over the config | "SP1 on Metal is off: ZKMINER_SP1_METAL=0 in this worker's environment turns it off …; without it, it would be on by default here: …" (the KS1C text) | **rc 0**: 11.32 s, 46.54 s, wall 138 s |

- **The old beta ignores the new key.** In cases b to d, the old beta `zkminer` read a config with
  `sp1_metal` in it: `ProverConfig` does not deny unknown fields. It ran to the RPC error, and the old
  smoke passed.
- **Case a: `zkminer benchmark` after the upgrade** (`logs/a/10-bench.*`). rc 0, 409.1 s.
  - **Header:** `Workers: risc0:metal:0, sp1:metal:0` and "SP1: SP1 on Metal is on by default: …".
  - **RISC Zero zkop-mix 68.21 s** (907.0 K c/s). Groth16 1.58 s.
  - **SP1 zkop-mix 11.34 s** (4.41 M c/s) at 2^28 ("none -> 2^28: the first server start chose it").
    Groth16 13.08 s.
  - **Score 3.46 MzkOP/s.**
  - **Overlap:** 0 of 785 samples. RISC Zero was over 1 GiB from t 1.1 to 267.2 s, and SP1 from t 271.9
    to 405.2 s.
  - **Peaks:** RISC Zero worker 13.42 GiB, SP1 group 21.11 GiB, free + inactive low 7.38 GiB. No
    refusal and no panic.
- **Case c: `zkminer benchmark`**, to see that SP1 stays off in practice (`logs/c/11-bench.*`). rc 0,
  269.9 s.
  - **Header:** `Workers: risc0:metal:0, sp1:generic (declined; see below)` and "SP1: SP1 on Metal is
    off (prover.sp1_metal in the config)". The log says "SP1 gets no slot on the Apple GPU".
  - **RISC Zero only:** zkop-mix 67.84 s, 2.73 MzkOP/s. The SP1 group peak was 0.004 GiB.
- **After the runs:**
  - no zkminer or SP1 process was left in any case;
  - `zkminer-prove-risc0-metal` removed the beta's stale `risc0-segments/<pid>` and left its own empty
    ones;
  - `~/.zkminer/locks/.sp1_groth16_slot0.lock` (0666, inside the 0700 `~/.zkminer`) is new.

### Case e: from KIT-M5MAX while its SP1 server is proving

`tools/case-e.sh` ran inside one exclusive `gpu-run --huge`, in the order below. A watcher recorded
every zkminer and SP1 process every 2 s: pid, ppid, pgid, the executable's inode (`lsof` txt) and HOME.
1. The old kit's `zkminer benchmark` started in a fresh HOME (KIT-M5MAX installed, init, dead RPC, the
   user's edits).
2. When the sampler showed the SP1 part proving (this run's server over its footprint threshold, no
   RISC Zero worker, t > 120 s), the final kit's `./install.sh` ran.
3. Then, in turn:
   - the old run was left to finish (`finish`), or the old `zkminer` was SIGKILLed (`kill9`);
   - the process checks;
   - the new `macos-smoke.sh --sp1`;
   - in `finish` mode, the new `zkminer benchmark`.

My first attempt (`logs/e-try1-mistimed`) used `ps` RSS to spot the SP1 part. On unified memory that
figure stays small, so the install ran only after the old benchmark had ended. That run is not counted,
and its HOME was deleted.

**e1 (`finish`): PASS** (`logs/e1/`).
- **The install was in the middle of the proof.** It ran at 20:26:27, 302 s into the old benchmark,
  while the old server (pid 17855, inode `99396032`, server footprint 9.9 GiB) was proving SP1's
  benchmark. `install.sh` rc 0, 2 s.
- **The files were replaced by rename.** All 5 installed paths have new inodes, for example
  `~/.sp1/bin/sp1-gpu-server-metal` `99396032` to `99397424`. The running processes kept their old,
  unlinked files.
- **The old benchmark was not disturbed.** It finished on its own with rc 0 in 439.7 s:
  - RISC Zero zkop-mix 67.91 s, SP1 zkop-mix 11.35 s, 3.47 MzkOP/s;
  - SP1 group peak 21.18 GiB, no refusal and no panic.
- **Nothing of the old install was left.** 5 s after the old run ended there was no zkminer or SP1
  process of any HOME. Memory was back to idle: free + inactive 30.96-30.97 GiB over the next 30 s,
  against 31.1 GiB before the run.
- **One mixed-version moment (U3).** At 20:27:55, after the install, the old server (inode `99396032`)
  started its Groth16 CPU helper (pid 23136, `ppid=17855`) from **inode `99397424`, the new build**.
  The wrap completed: Groth16 14.38 s on chacha-mix by difference.
- **The new smoke used only the new binaries:** rc 0. RISC Zero fibonacci STARK 0.27 s, Groth16 1.58 s.
  SP1 zkop-mix 11.33 s, SP1 wall 136 s, no memory wait.
- **The new `zkminer benchmark` passed:** rc 0, 398.1 s.
  - The watcher saw only the new inodes (`zkminer` `99397420`, workers `99397421` and `99397422`,
    server `99397424`), with one server at a time.
  - **RISC Zero zkop-mix 68.12 s, SP1 zkop-mix 11.32 s, 3.47 MzkOP/s.**
  - Overlap 0 of 763 samples. SP1 group peak 21.11 GiB, free + inactive low 7.40 GiB.
  - One `sp1-server-prewarm` panic after the respawn (`builder.rs:117`). This is the known one
    (SP1-KS1A-RUNS, the KS1B verify), and the rows were not affected.
- **At the end:** no process left, and free + inactive 30.16 GiB. The config and key file are
  byte-identical, and the installed files match the final kit.

**e2 (`kill9`, KIT-M5MAX to final): PASS after a 45 s orphan window (U4)** (`logs/e2/`).
- **The kill.** The install ran at t 304 s (rc 0). The old `zkminer` was SIGKILLed 2 s later.
- **The orphans.** The old SP1 worker (pid 68259, now `ppid=1`) and its server (68355, old inode
  `99398137`) kept running.
  - Free + inactive was 10.7 GiB.
  - The last time they were seen was 20:45:08. They were gone at 20:45:10, 45-47 s after the kill.
    Free + inactive then returned to 28.35 GiB.
- **Afterwards:** the new smoke started at 20:45:32 and passed (rc 0). No process was left at the end.
  The config and key file are unchanged.

**e3 and e4 (`kill9`, final over final): the same check with the final kit's own worker** (`logs/e3/`,
`logs/e4/`). These show whether U4 is in the release. `install.sh` reinstalled the same kit over
itself while the miner ran.
- **e3:** killed with the server footprint at 6.5 GiB. **Everything was gone within 2 s.** The smoke
  passed (rc 0).
- **e4:** killed at the e2 moment, with the server footprint at 9.9 GiB.
  - **The worker (15926, `ppid=1`) and the server (15946) were still there** 5 s and 9 s later, with
    16.5 GiB outside any live run.
  - **The new smoke refused:** "zkminer processes of this user are running (15926 zkminer-prove-s
    15946 sp1-gpu-server-): stop zkminer run (or the benchmark) first … (exit 10)".
  - The two were last seen at 21:03:19, at least 44 s after the kill.
  - **A stack sample** (`sample`, 5 s after the kill, `logs/e4/e-sample-15926.txt`):
    - the main thread waits in `run_worker_loop` → `run_benchmarks` → `benchmark_program` →
      `CudaProver::prove_with_mode`;
    - **no `footprint-guard` thread exists**, although its start line "worker group footprint ceiling
      33.0 GiB" is in the log for this pid;
    - the guard is the thread meant to end the server and the worker within 50 ms of the dispatcher
      vanishing (`macos_procs::start_guard`).

### Uninstall

- **The final kit's `./install.sh --uninstall`** (case a, after the runs) worked.
  - rc 0. It removed the 5 files.
  - It kept `config.toml` (byte-identical), the key file, `miner.lock`, `locks/`, `risc0-segments/`,
    `~/.risc0`, the `~/.sp1/circuits` link and the caches, and it said so.
  - Its text does not mention `~/.cache/risc0-groth16` (343 MB) or the empty `~/.sp1/bin` it leaves.
    That is the same as KIT-36GB.
- **The old beta kit's `./install.sh --uninstall` after the upgrade** (case b) does not remove the SP1
  files (U2).
  - rc 0. It removed only `zkminer` and the RISC Zero worker, and printed the beta's "Left in place"
    text, which does not mention SP1.
  - It left `provers/zkminer-prove-sp1`, `provers/sp1-gpu-server-metal` and
    `~/.sp1/bin/sp1-gpu-server-metal` (3 files, 234 MB).
  - The final kit's `--uninstall` then removed those three.

### Fresh-HOME observation (not an upgrade defect)

When `zkminer benchmark` is the first GPU command in a fresh HOME, the SP1 server's prewarm overlapped
RISC Zero's first, cold pipeline build. The RISC Zero proofs did not overlap it.
- **Where it was seen:** e1 to e4, with both KIT-M5MAX and the final kit. The SP1 group was over 1 GiB
  from t ≈ 6 s, and both groups were over 1 GiB for 47-52 samples, up to t ≈ 32 s. The SP1 group
  reached at most 8.8 GiB and free + inactive at least 14.1 GiB.
- **The "recycling sp1:metal:0's idle worker" line did not appear** until later.
- **The RISC Zero zkop-mix was not affected:** 67.90-68.16 s.
- **Where it was not seen:** when the pipelines were already cached (case a after the smoke, e1's new
  benchmark), the recycle came at t ≈ 3 s and the overlap was 0. The KS1B verify ran its smoke first,
  so it did not see this either.

## Findings (not fixed here)

**U1 (user-facing): `install.sh`'s SP1 line ignores the user's setting.**
- **What happens.** The last lines are computed from the chip and RAM only (`install.sh`, the
  `sp1_default` block at the end). So on this M5 Max:
  - in case c (`sp1_metal = false`), it says "installed and ON by default on this Mac … RISC Zero and
    SP1 jobs", while the miner says "off (prover.sp1_metal in the config)" and declines SP1;
  - in case d (`ZKMINER_SP1_METAL=0`), it says the same and tells the user to set the variable they
    already set;
  - in case b, the state is right but the reason ("by default") is not.
- **The same gap on other Macs.** On a Mac where the default is off, a user with `sp1_metal = true` or
  `=1` would be told "OFF by default … RISC Zero jobs only". That was not run here (simulation only).
- **Proposed fix**, in `packaging/macos/install.sh`: resolve in the README's order before printing.
  1. `ZKMINER_SP1_METAL` in the install shell's environment: `1/true/on/yes` on, `0/false/off/no` off,
     any other value off.
  2. Then `sp1_metal` inside the `[prover]` table of `~/.zkminer/config.toml`, read with a small
     `awk` that tracks the current `[table]`.
  3. Then the chip and RAM rule.

  Print which of the three decided, for example:
  - "SP1 on Metal is installed and OFF on this Mac: [prover] sp1_metal = false in ~/.zkminer/config.toml
    (your setting; without it, it would be on by default here)";
  - "… OFF: ZKMINER_SP1_METAL=0 in this shell's environment (it only applies where zkminer is started
    with it) …".

  A sturdier alternative: print what the installed `zkminer` itself resolves. That needs a small
  read-only subcommand or flag that prints `sp1_metal_status()`, so the rule is not copied into shell.
  Either way, add cases to `test-macos-kit-sp1.sh` (5a): config true/false, environment 0/1/typo, and
  each combined with an on and an off default.

**U2 (minor): uninstalling with the old beta kit after the upgrade leaves the SP1 prover.**
- **What happens.** The beta's `install.sh --uninstall` knows only `zkminer`, the RISC Zero worker and
  `metal-aot`. Run from the old kit's folder after the upgrade, it leaves 3 SP1 files (234 MB) and does
  not mention them.
- **Proposed fix:**
  - in the README's Uninstall section, say "use `./install.sh --uninstall` from the kit you installed
    last";
  - better, make the uninstall not depend on which kit folder is used: `install.sh` writes the list of
    what it installed (for example `~/.zkminer/.installed-files`, or a copy of itself as
    `~/.zkminer/uninstall.sh`), and `--uninstall` from any later kit removes that list's files as well.
  - The old beta itself cannot be fixed.

**U3 (upgrade while the miner runs): an old server can start a new-build helper.**
- **What happens.** `install.sh` replaces binaries by rename, so a running process keeps its own file.
  The server, however, starts its Groth16 CPU helper by path:
  - the helper is `std::env::current_exe()` (`crates/recursion/gnark-ffi/src/cpu_helper.rs:407` in the
    fork);
  - after the install, that path is the new build;
  - e1 measured it: old server inode `99396032`, its helper inode `99397424`.
- **Why it mattered nothing here.** Both servers come from fork commit `78880d565`.
- **The risk.** After a fork change, an old server would drive a helper of another version for the
  rest of that proof. No version check between them was found. The same holds for workers that an old,
  still-running `zkminer` respawns from `provers/` after an install. That case was not seen here,
  because no respawn fell after the install.
- **Proposed fix (kit, cheap).** Make the README's update path stop the miner first.
  - `install.sh` checks for zkminer and SP1 processes of this user (`pgrep -u "$(id -u)"
    '^(zkminer|sp1-gpu-server)'`, as `macos-smoke.sh` does).
  - If any run, it stops with "stop zkminer run first", or installs only with `--force`.
  - README "Install": "To update, stop `zkminer run`, then run the new kit's `./install.sh`".
- **Optional, in the fork** (not touched here): the server passes its own build id to the helper
  (`--sp1-groth16-cpu-helper --expect-build <commit+hash>`), and a helper of another build refuses with
  a clear error.

**U4 (pre-existing; the crash or force-quit path, seen during an upgrade test): the SP1 worker and its
server can outlive a SIGKILLed miner by about 45 s.**
- **What was measured.**
  - **e2** (KIT-M5MAX's worker): gone 45-47 s after the kill.
  - **e4** (the final kit's worker): still there at least 44 s after the kill, with 16.5 GiB in use.
  - **e3** (killed at an earlier point): everything ended within 2 s.
  - While the orphans run, free + inactive is about 10 GiB, and `macos-smoke.sh --sp1` refuses with
    exit 10 (e4).
  - A new miner's SP1 start would wait for memory meanwhile. That was not run.
  - The orphans end by themselves, apparently when the in-flight benchmark program finishes.
- **Why it matters.** The worker's footprint guard should end the server and exit within 50 ms
  (`POLL`) once `getppid()` changes (`guard_verdict` → `Orphaned` → `kill_worker_children`). The e4
  stack sample shows no `footprint-guard` thread 5 s after the kill. That thread loops for ever unless
  it exits the process, so it either died or never ran.
- **The cause is not established.**
  - The worker's stderr went to the killed miner, so any message it wrote is lost.
  - The worker had logged "worker group footprint ceiling 33.0 GiB", so the guard did start.
  - A panic in the guard thread (for example in `worker_footprint` / `worker_members` once the
    process group has changed) would fit what was seen, but it was not shown.
- **Next steps proposed:**
  1. Reproduce with the worker's stderr written to a file (for example a `ZKMINER_WORKER_LOG` tee in
     the dispatcher, or a debug run where the worker is started by hand under a parent that is
     SIGKILLed) to see what the guard thread did.
  2. Make the dispatcher-gone exit independent of the guard's other work:
     - check `getppid()` first;
     - SIGKILL the server group before logging;
     - wrap the loop body in `catch_unwind`, and on a panic still kill the children and exit.
  3. Also treat EOF on the worker's stdin (the IPC pipe from the dispatcher) as "dispatcher gone" in
     the worker loop.
  4. Extend the reaper that runs when a worker starts (`reap_orphaned_servers`) to orphaned *worker
     groups*. A `zkminer-prove-sp1` of this user with `ppid 1` has its process group SIGKILLed, so a
     new start never waits on one.

## Not covered, and open

- **Only this M5 Max** (36 GiB). Cases a to d used the real chip. The off-by-default Macs were not
  upgraded, so the U1 text on them was not seen.
- **Not run:** `zkminer run` against a chain, the TUI and a real Groth16 download. The upgrade of a
  running `zkminer run` (as opposed to `zkminer benchmark`) was not run either: it needs a chain, and
  `--mock` was not used.
- **No respawn after an install.** A worker respawned by an old miner from the new files was not
  observed (U3), because no respawn happened after the install in e1.
- **The cause of U4 is not established.** Two of the three kills left orphans.

## Cleanup and disk

- **Deleted:**
  - every scratch HOME (`homes/a`, `b`, `c`, `d`, `e`, `e1` to `e4`, `probe`) and its TMPDIR;
  - the simulated downloads (`dl/`) and the unpacked kits.

  The symlinked real `~/.risc0/extensions` and `~/.sp1/circuits` were checked intact after each
  deletion.
- **Kept:** `upgrade/tools/` and `upgrade/logs/` (3 MB), including the snapshots, diffs, samples,
  timelines and stack samples.
- **No helper process is left:** no zkminer, SP1, sampler or watcher process. No `gpu-run` of this
  item is running.
- **Disk.** It was 49 GiB free at the start. Another session's concurrent `KS1C/repro` work took it to
  40 GiB at the lowest, while this item's own use was at most about 1.5 GB. It was 49 GiB free at the
  end.
- **Unchanged:** `KIT-M5MAX` (`abe119f0…`), `KIT-FINAL` (`16139117…`) and the SP1 fork (not touched).
