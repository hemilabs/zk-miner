# SP1-KS1D-WRK: SP1 worker fixes (Wave 8 pre)

**Owner approval (2026-12-02):** "Fix all of them" (the KS1C findings for the worker), and for the
hand-run benchmark: "It should follow the default for the machine it's running on but have an override
option to run it on smaller systems."

Branch `sp1int/KS1D-WRK`, from `sp1-metal-int` at `b1a5e112`. Worktree
`/Users/user/zkminer/zk-miner-wt-sp1-KS1D-WRK`, with its own `CARGO_TARGET_DIR` (`target/`, APFS clones
of the integration worktree's `debug`, `sp1` and cross-target dirs). Scratch, tools and logs:
`/Users/user/zkminer/scratch/sp1/W8pre/KS1D/WRK/`. The SP1 fork was not changed. The prewarm panic
(`builder.rs:117`) was not touched: it is not the U4 cause.

Only `crates/zkminer-prove-sp1` changed (`macos_procs.rs`, `main.rs`, `metal_device.rs`), plus the kit
README and `docs/macos-beta.md`. No new crate, no `Cargo.toml`/`Cargo.lock` change, no `allow`, and
`.github/` was not touched (the TEMPORARY CI skip lines are as they were).

## 1. U4: the worker outlived a SIGKILLed miner

### Reproduced first, with the worker's stderr captured

The final kit (`KIT-FINAL`, `16139117…`) was installed into a scratch HOME (`homes/r1`, dead
`rpc_url`), as a user would. Its `zkminer benchmark` ran inside one exclusive `gpu-run --huge
--no-budget` (`GPU_RUN_SP1_CEILING=0`, memguard running). `tools/kill9.sh` waited until the SP1 part was
proving (this HOME's server over 4 GiB, t > 120 s, no RISC Zero worker over 1 GiB), waited
`EXTRA_DELAY` more seconds, SIGKILLed `zkminer`, then polled every 0.2 s for any process of this HOME,
took a `sample` of the proving worker at +5 s, and ran the kit's `tools/macos-smoke.sh --sp1`.

To capture the worker's stderr without changing what happens to it, the installed
`provers/zkminer-prove-sp1` was replaced by a wrapper (`tools/worker-wrapper.sh`) that execs the kit's
worker (renamed `.real`) with stderr into a FIFO read by `tools/tap.py`. The tap runs in its own
session, writes each line with a timestamp to `logs/taps/w-<pid>.log`, forwards it to the miner, and
("faithful" mode) closes the FIFO within 10 ms of the miner's death, so the worker's stderr breaks at
the same moment as without the tap.

| Run | Worker | Kill point | All processes of this HOME gone | Smoke after |
|---|---|---|---|---|
| P1 | kit, no tap | proof start | 0.7 s | refused (exit 10): another session's `zkminer-prove-sp1 --export-guest`, not this HOME's |
| C1 | kit, tapped | proof start | 0.7 s | rc 0 |
| **C2** | kit, tapped | +8 s | **43.9 s** | rc 0 (at +44 s) |
| **C3** | kit, tapped | +15 s | **34.8 s** | rc 0 (at +35 s) |
| **C4** | kit, tapped | +25 s | **25.4 s** | rc 0 (at +25 s) |

So U4 reproduces whenever the kill lands inside a proof (3 of 3), and not at the very start of one
(2 of 2): the orphans end when the proof in flight ends.

- **C2's tapped log** (`taps/w-53270.log`): the warm-up proof, "Running benchmarks...", "starting proof
  generation mode=Compressed" at 02:58:21.66, the kill at 02:58:25.26; then nothing reaches the pipe.
  The worker (ppid 1) and its server lived on 43.9 s.
- **C4's stack sample** at +5 s (`logs/C4/sample-worker-5s.txt`), as in KS1C's e4: the main thread in
  `run_worker_loop` → `run_benchmarks` → `benchmark_program` → `CudaProver::prove_with_mode`;
  **no `footprint-guard` thread**, and no `ipc-commands` thread (it ends at EOF by design).

### Root cause

The worker's stderr is a pipe the miner reads (`worker.rs`, `stderr(Stdio::piped())`). Once the
miner is SIGKILLed nobody reads it, and every write fails with EPIPE (Rust ignores SIGPIPE).
`tracing_subscriber::fmt()` turns on `log_internal_errors` by default (`SubscriberBuilder::default`,
0.3.22), so a failed write is reported with `eprintln!` to the same stderr, and `eprintln!` **panics**
when it cannot write. The guard noticed the new parent and logged "the dispatcher (PID …) is gone"
**before** `kill_worker_children()`: that log line panicked the guard thread, which died without ending
anything. The main thread, inside the proof, did not log or touch the IPC pipe until the proof ended;
then it failed the same way and the process exited, taking the server with it (25-45 s). A kill at the
start of a proof was followed at once by the main thread's own logging, which is why P1 and C1 ended in
0.7 s.

The mechanism is reproduced in a unit test (`the_workers_log_survives_a_dead_stderr`): a child with a
stderr pipe nobody reads logs one line from a thread; with the default `fmt()` the thread panics, with
the worker's `init_logging()` it does not.

### The fix

- **`init_logging()`** (`main.rs`): the worker's subscriber with `log_internal_errors(false)`. A line
  that cannot be written is lost; nothing panics. This applies on every platform, not only macOS: on
  Linux and Windows a failed stderr write was a panic in the thread that logged it and is now dropped
  silently. The worker's stderr is always the dispatcher's pipe, so a failed write there means the
  dispatcher is gone on any OS; dropping the line is the intended behaviour everywhere.
- **The guard checks the parent first, ends the group before it logs, and cannot die silently**
  (`macos_procs::start_guard`, `guard_pass`, `end_worker`):
  - each poll first checks the SIGTERM flag and `getppid()`, reading and logging nothing; only then
    the group footprint, under `catch_unwind` (a panic there is reported once and the guard goes on);
  - `end_worker` SIGKILLs the server group first (`kill_worker_children` under `catch_unwind`; if that
    panics, `killpg` of the worker's own group, the worker included), then removes the server socket
    when it is ours, then logs one line under `catch_unwind`, then exits. It runs once: the second
    caller (the reader and the guard both see a killed miner) parks;
  - `guard_verdict` now gives the dispatcher's death precedence over the ceiling (nobody reads the
    status then).
- **EOF on stdin ends the worker at once** (`spawn_command_reader`, macOS): EOF or a read error on the
  command pipe → `end_worker(StdinClosed)`, exit 1, even mid-proof. After forwarding a `Shutdown` it
  stops reading, so the EOF that follows a normal stop cannot cut the clean exit short.
- **The start-up reaper kills orphaned workers of this install** (`reap_orphaned_workers`, called by
  `reap_orphaned_gpu_servers` before the server reaper, at every worker start and before a server
  starts): a `zkminer-prove-sp1` of this user with ppid 1, not a zombie, leading its own process group,
  started with no argument (as the dispatcher starts it; never `--benchmark` or `--sp1-metal-memory`)
  and from the same executable as this worker (resolved paths, so the same install) has its process
  group SIGKILLed (worker, server, helper), and any descendant outside it. The argument count comes
  from `sysctl(KERN_PROCARGS2)`. This is in the worker's start-up reaper, which runs before any new
  worker builds its server; `zkminer` itself has no process reaper and was not given one.

### After the fix: 5 of 5

The fixed worker (release, built as the kit builds it: `make -f Makefile.mac mac-build-sp1-worker`
with the kit's RUSTFLAGS and `ZKMINER_MACOS_MIN=26.0`, sha256 `3e026817…46a5`) was copied over the
kit's in a second scratch HOME (`homes/r2`, no wrapper). Same harness, same gpu-run, smoke at +5 s:

| Run | Kill point | Server footprint at the kill point | All processes of this HOME gone | Smoke at +5 s |
|---|---|---|---|---|
| F1 | +8 s | 5.46 GiB | **0.1 s** (first poll) | rc 0 |
| F2 | +15 s | 8.81 GiB | **0.1 s** | rc 0 |
| F3 | proof start | 9.32 GiB | **0.1 s** | rc 0 |
| F4 | +25 s | 8.82 GiB | **0.1 s** | rc 0 |
| F5 | +4 s | 5.46 GiB | **0.1 s** | rc 0 |

**5 of 5: the worker and its server were gone at the harness's first poll after the SIGKILL (0.2 s
polls), and the smoke started 5 s after the kill passed every time** (first try; no other session's
process was in the way). The footprint column is the sampler's last row before the extra delay. The
smoke runs the kit's own copy of the SP1 worker from the kit folder, so it also shows that nothing of
the killed run was left in its way. Logs: `logs/F1` … `logs/F5`, `logs/kill9-results.txt`.

## 2. The server socket left after a normal stop

**Why it is left.** `sp1-gpu-server` unlinks `/tmp/sp1-gpu-server-metal-0.sock` only on SIGINT
(`server.rs`, `ctrl_c`; the fork was not changed). The worker ends it with SIGKILL (`kill_on_drop`, or
`kill_worker_children`), and the miner's `shutdown_all` sends `Shutdown` and then, at once, SIGTERM to
every worker's process group, the server included. None of these lets the server clean up. Seen here
too: a `zkminer benchmark` stopped early by its own shutdown (02:03, run P0) left the socket. The next
server replaces it (`Listener::bind` removes a stale file), so it is litter, not a fault.

**The fix: the worker removes it when it is ours** (`macos_procs::remove_own_socket_if_ours`). The
path is the one the SDK names from the worker's `SP1_GPU_SERVER_NAME` and card, recorded at start-up.
It is removed only when it is a socket of this user, no server of this user other than this worker's
own (its group and descendants) is running (the reaper's rule: nothing tells whose server listens
there), and the file is still the same inode just before the unlink. This runs:
- after the worker loop returns (a `Shutdown`, or the server lost), once the server is dropped;
- in `end_worker` (dispatcher gone, stdin EOF, footprint ceiling, SIGTERM);
- after a hand-run `--benchmark` drops its server.

Under the dispatcher a SIGTERM now goes through the guard: a handler sets a flag, the guard (within one
50 ms poll) kills the server group, removes the socket and re-raises SIGTERM with the default action,
so the exit status is still "killed by signal 15".

**Checked** (`tools/sockcheck.sh`, one exclusive gpu-run, no other server running, socket absent at the
start): `zkminer benchmark` was started, and 3 s after this HOME's server was listening `zkminer` got
SIGINT (its normal stop).
- kit worker (`homes/r1`): the socket was **left** (`logs/sock-r1/log`).
- fixed worker (`homes/r2`): the socket was **gone** (`logs/sock-r2/log`). In this run the SP1 worker
  had just been recycled with a `Shutdown` (RISC Zero took the memory), and its clean exit logged
  "removed the server's socket /tmp/sp1-gpu-server-metal-0.sock". The SIGTERM path was not the one
  taken here; it is covered by the unit test `sigterm_ends_the_worker_by_sigterm_and_removes_the_socket`.

## 3. A hand-run `--benchmark` follows the switch

`zkminer-prove-sp1 --benchmark` built the prover whatever the switch said (KS1C, Open). Now, on a Mac,
`main()` resolves the switch for the Mac it runs on (`metal_device::benchmark_switch_here`: the same
`switch()` as the handshake, from `ZKMINER_SP1_METAL`, this Mac's RAM and chip; the config is not
read) before the guard, the reapers and the server install, so a declined run starts and touches
nothing:

- **On by default** (an M5 Max, not an Ultra, with at least 36 GiB, and no variable): it proves, and
  prints first "SP1 on Metal is on by default: <rule>; this Mac's chip is …; set ZKMINER_SP1_METAL=0 …
  to turn it off …".
- **Off by default** (any other Mac): `BENCHMARK DECLINED: SP1 on Metal is off by default: it is on by
  default only on an Apple M5 Max (not an Ultra) with at least 36 GiB of memory; this Mac's chip is
  Apple M5 Pro (not an Apple M5 Max), and this Mac has 36 GiB (at least 36 GiB); set
  ZKMINER_SP1_METAL=1 … . This benchmark follows the same switch; ZKMINER_SP1_METAL=1 zkminer-prove-sp1
  --benchmark runs it on this Mac anyway (the worker's memory rules still apply when it is forced on: it
  may still choose the smaller 2^27 setting, or refuse to start the server, for this Mac's memory)`,
  exit 1.
- **`ZKMINER_SP1_METAL=1`**: runs on any Mac; where the default would be off it adds "Benchmarking on
  this Mac anyway; the worker's memory rules still apply …". The 16/18 GB refusal (D2) and the memory
  start rule still decide after that (`sp1_metal_small_mac` sets `=1` and still sees them).
- **`ZKMINER_SP1_METAL=0`** (or a typo): declined, with what the default here would be.

Measured with the release worker and a scratch HOME (`logs/bench-switch-declines.log`): a simulated
M5 Pro and a simulated 32 GiB M5 Max (unset), `=0` on this M5 Max, and a typo each print their
`BENCHMARK DECLINED` line and exit 1, and the HOME stays empty (no `~/.sp1` created). The on-by-default
path ran in the smoke checks above only through the kit's own worker (the smoke runs the kit's copy,
with `=1`).

Unit test `metal_device::tests::a_benchmark_by_hand_follows_the_switch_for_this_mac` checks the full
text for each case. The kit README ("SP1 on Metal") and `docs/macos-beta.md` (ZS12 section) say so.
`macos-smoke.sh --sp1` and `scripts/mac/sp1-metal-sample.py` already set `=1`; the stand-in kit tests do
not run the real worker.

## Tests and checks

All on this M5 Max (36 GiB, macOS 27.2.1), 2026-12-02, with a scratch `HOME` for every cargo, worker,
`zkminer`, install and smoke run (`tools/env.sh`, `tools/clean.sh`; each checks it). Logs in
`scratch/sp1/W8pre/KS1D/WRK/logs/`.

| Gate | Command (log) | Result |
|---|---|---|
| worker unit | `gpu-run --light cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1` (`test-sp1-bin.log`) | **221 pass**, 0 fail, 3 ignored (KS1C: 207; 14 new) |
| new tests | in that run: `a_killed_dispatchers_worker_ends_its_server_at_once`, `eof_on_stdin_ends_the_worker_and_its_server_at_once`, `sigterm_ends_the_worker_by_sigterm_and_removes_the_socket`, `the_workers_log_survives_a_dead_stderr`, `an_orphaned_worker_of_this_install_is_reaped_with_its_group`, `a_real_childs_argument_count_is_read`, the pure tests of the socket rule, other servers and the orphaned-worker rule, the reordered guard verdict, and `a_benchmark_by_hand_follows_the_switch_for_this_mac` | pass. The dispatcher tests use a stand-in dispatcher and worker (this test binary) with the worker's own logging, guard and command reader, a `sleep` as the server, and a stderr pipe nobody reads |
| small Macs | `cargo test -p zkminer-prover --test sp1_metal_small_mac -- --ignored`, debug worker (`test-small-mac.log`) | **4 pass** (its `--benchmark` case sets `ZKMINER_SP1_METAL=1` and still gets the D2 and memory refusals) |
| real worker handshake | `cargo test -p zkminer-prover --test sp1_metal_kill_switch -- --ignored` (`test-kill-switch.log`) | **pass** |
| U4 on the real kit | `tools/kill9.sh` in exclusive `gpu-run --huge --no-budget` (section 1) | kit worker: 25-44 s (3 of 3 mid-proof); fixed: **0.1 s, 5 of 5**, smoke at +5 s rc 0, 5 of 5 |
| socket after a normal stop | `tools/sockcheck.sh` (section 2) | kit: left; fixed: removed |
| hand-run benchmark | release worker, simulated chips/RAM (`bench-switch-declines.log`) | declines as in section 3, exit 1 |
| clippy (macOS) | `cargo clippy -p zkminer-prove-sp1 --tests` (`clippy-mac.log`) | rc 0; no warning in a changed region (one in a new test was fixed); the rest are earlier (`types.rs` doc list, `confinement.rs:523`, `warmup.rs`). No `allow` |
| fmt | rustfmt, edition 2021 | `macos_procs.rs`, `metal_device.rs` clean; `main.rs`'s remaining diffs are all earlier code |
| Linux type-check | `xcheck.sh x86_64-unknown-linux-gnu -p zkminer-prove-sp1 --bins --tests` (`xcheck-linux.log`) | **rc 0** |
| Windows type-check | `x86_64-pc-windows-msvc -p zkminer-prove-sp1 --bins` (`xcheck-win.log`) | **rc 0**. `--tests` fails in untouched code (`tests/server_faults.rs` and `bundled_server.rs:239` use `std::os::unix`), as before |
| release worker | `make -f Makefile.mac mac-build-sp1-worker` with the kit's flags (`build-release-worker2.log`) | rc 0, link check passed, `Cargo.lock` restored |

### Review round 2

- **Flaky test fixed:** `sigterm_ends_the_worker_by_sigterm_and_removes_the_socket` raced its own
  stand-in: in `term` mode the dispatcher stand-in signalled the worker's group as soon as it had
  printed the pids, and the stand-in server (`/bin/sleep`) could be gone before the test read its start
  time (`proc_info(server).unwrap()` panicked; 3 failures in 6 runs at `d0e5083f`). The stand-in now
  waits, in `eof` and `term` modes, for a go line on its stdin, which `dispatcher_case` sends only
  after it has read both start times. The behaviour under test is unchanged.
- After the fix (`logs/r2/`): the three dispatcher tests together, 10 runs under `gpu-run --light`,
  10 of 10 pass (`term-x10.log`); the full worker suite 3 runs, each **221 pass, 0 fail, 3 ignored**
  (`test-sp1-bin.log`); `cargo clippy -p zkminer-prove-sp1 --tests` rc 0, nothing in
  `macos_procs.rs` (`clippy-mac.log`); rustfmt clean on `macos_procs.rs`.
- `init_logging()` on every platform and the reaper's place are now spelled out in sections 1 and
  "Not covered, and open".

## Not covered, and open

- The fixed worker was checked under `zkminer benchmark`, not under `zkminer run` (it needs a chain).
  The paths are the same (dispatcher-started worker, same guard and reader).
- **Deviation from the spec, kept:** the spec asks for "the miner's start-up reaper" to kill orphaned
  workers. `zkminer` itself still has no reaper of its own; the orphaned-worker reaper
  (`macos_procs::reap_orphaned_workers`) runs in the next SP1 worker's own start-up reaper
  (`reap_orphaned_gpu_servers`, `main.rs`). This was judged enough because an orphaned worker now ends
  itself and its server within about 0.1 s of its dispatcher's death, and the waited reap
  (`ORPHAN_EXIT_WAIT`) runs before `metal_tier::choose_for_server_start` in `build_prover`, so a
  leftover cannot overlap the next server's memory choice. Moving it into `zkminer` would need the
  macOS process code in the miner crate.
- The server still unlinks its socket only on SIGINT (fork unchanged); the worker now removes it.

## Cleanup

- **Deleted:** the scratch HOMEs `homes/r1`, `homes/r2`, `home` and their TMPDIRs (the
  `~/.risc0/extensions` and `~/.sp1/circuits` symlinks were removed first; the real ones are intact),
  the unpacked kit (`dl/`), and this worktree's `target/` (APFS clones plus the rebuilt worker; rebuilt
  for review round 2 and deleted again, with the scratch HOME `home`).
- **Kept:** `tools/` and `logs/` (taps, stack samples, timelines, smoke and benchmark logs).
- **Processes:** no zkminer, worker, server, tap or watcher process of this item is left.
- **Kits:** KIT-FINAL (`16139117…`), KIT-M5MAX and the beta kit were only read.
