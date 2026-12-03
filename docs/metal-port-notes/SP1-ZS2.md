# SP1-ZS2: macOS orphan-server reaper, server-group footprint, self-cap (SP1 Metal port, Wave 4)

Item ZS2 of the SP1 Metal-port plan (`deps/sp1-metal/sp1-gpu/docs/metal-port/PLAN.md` §6 Wave 4;
integration findings Z5 and Z8 in `p0/integration.md`; errata E-W3-9 (a) and E-W3b-5, SEC1's S6
hand-off). Branch `sp1int/ZS2` of zk-miner (worktree `/Users/user/zkminer/zk-miner-wt-sp1-ZS2`), from
`sp1-metal-int` at `2e24904` (item/C1, which contains the macOS beta `metal-3.1-v2` 4d61d56).
Scratch and logs: `/Users/user/zkminer/scratch/sp1/W4/ZS2/`.

## Summary

The SP1 worker (`zkminer-prove-sp1`) did three things on Linux only, by reading `/proc`, and nothing on
a Mac. It now does all three on macOS, with libproc (`proc_listallpids`, `proc_pidinfo`,
`proc_pidpath`, `proc_listpids(PROC_PGRP_ONLY)`, `proc_pid_rusage`), in a new module
`crates/zkminer-prove-sp1/src/macos_procs.rs` (macOS only, `std` and `libc` only):

1. **Z5, orphan-server reaper.** Before a server starts (at worker start without waiting, and in
   `build_prover` with the existing 10 s wait), every `sp1-gpu-server*` process of this user whose
   parent is launchd (pid 1; a Mac has no subreapers) is SIGKILLed together with its descendants (the
   Groth16 CPU helper is the same binary started by the server), and the worker waits until each is
   gone, a zombie, or its pid reused (start time). A server with a live parent is never touched.
2. **Z8, footprint of the whole server group.** `worker_footprint()` sums `phys_footprint` (which on
   unified memory includes the GPU allocations) over the worker's process group when it leads one
   (always under the dispatcher, which spawns workers with `process_group(0)`), else over the
   worker and its descendants (`--benchmark` from a shell). That is the worker, `sp1-gpu-server-metal`
   and its helper: the figure the dispatcher already reads (`memory::anon_memory_of_pid`). The
   Execute path's `peak_host_bytes` on macOS is now how far the worker grew during the execute,
   sampled every 50 ms (was 0, "unknown"): the larger of the group footprint's growth and the malloc
   zones' in-use growth over their values when the execute started (fix round 1, below).
3. **Self-cap and exit 137 like risc0.** A guard thread (as the risc0 Metal worker's M6 guard) reads
   `ZKMINER_WORKER_MAX_FOOTPRINT_BYTES` (the dispatcher already hands it to every macOS worker:
   RAM less the 3 GiB reserve, 33 GiB on this 36 GB Mac), polls the group's footprint every 50 ms,
   and on passing it SIGKILLs the server and helper and exits **137**. It also exits 1 when the
   dispatcher is gone (reparented), unless `--benchmark`. Unlike risc0 it must end the server itself:
   `std::process::exit` runs no destructor, so the SDK's `kill_on_drop` would never fire and the
   server would be left under launchd.

Plus **SEC1 S6** (a Metal device failure is sticky for the server process, which then answers every
request with an error and never exits): on macOS a request error that names the Metal runtime
(`"sp1-gpu (Metal)"`) makes the worker ask the server once more with a guest-free request (setup and
destroy of the embedded Fibonacci guest's key). Only if that answer is again a Metal error or a lost
connection is the error turned into `ServerLost`: the worker answers nothing, exits
`WORKER_EXIT_SERVER_LOST` (75), its server dies with it, and the host retries on a fresh worker and
server (the path `a_worker_that_lost_its_server_is_replaced_and_the_next_proof_succeeds` covers).
The probe exists because a guest's text can reach the server's errors: forging the words costs one
key setup per failed proof, never a restart.

## Decisions and deviations

- **No socket from the orphan's environment on macOS.** Linux removes the orphan's own socket, named
  from `/proc/<pid>/environ`. macOS 27.2 shows no process another's environment, not even of the same
  user: measured, `sysctl(KERN_PROCARGS2)` on our own child returns its arguments and an empty
  environment, and `ps -E` shows none. So the macOS reaper removes this worker's own card's socket
  (`/tmp/<SP1_GPU_SERVER_NAME or sp1-cuda>-<device>.sock`, the SDK's `socket_path`, device 0 on a
  Mac), right after the SIGKILLs and before the wait for them to finish exiting, as Linux does: a
  killed server that is still exiting may accept a connect, and with the path gone no new client
  reaches it. At worker start the wait is zero, and no new server exists yet.
- **Not while a live worker's server runs.** Found during this item's end-to-end check: another
  agent's live benchmark server (parent alive, not an orphan) was listening on `/tmp/sp1-cuda-0.sock`,
  the same path this worker's own socket rule names. Removing it would have cut that server off. The
  reaper now leaves the socket in place (and says so) when any non-orphan server process of this user
  is running. On a product Mac there is one SP1 worker, so this changes nothing there.
- **Execute peak is growth over the execute's start (changed in fix round 1).** The first version
  reported the worker's absolute footprint. Reviewers measured that on the real worker (measure-only,
  debug build): about 7 GiB for every guest, almost all of it the `CpuProver` that `cpu_prover`
  builds before the execute, which the host's H1 claim gate (`sp1_execute_provable_beside_server`:
  peak + max(server, 18 GiB floor) + 3 GiB <= RAM) would have turned into a refusal of every SP1 job
  on a 24 GB Mac, and which `host_want` adds on top of the warm server (counting a warm server twice
  when Execute falls back to a prove worker). Now the sampler takes the group footprint and the
  malloc zones' in-use bytes (`malloc_zone_statistics`, all zones) when the execute starts, and
  reports the larger growth of the two. The heap term is there for the case the first version was
  worried about: a previous execute's large blocks freed into libmalloc's large cache stay in the
  footprint and are reused without growing it, but they leave and re-enter the in-use count
  (measured with a C probe, `r1fix/st.c`: 4 x 1 GiB touched, freed, re-allocated: footprint
  4099 MiB throughout, in-use 4096 -> 0 -> 4096 MiB; `malloc_zone_pressure_relief` released 0 bytes,
  so the cache cannot simply be flushed first, `r1fix/pr.c`). The worker's `MallocLargeCache` stays
  as the dispatcher spawns it; no dispatcher change. Memory the executor maps without malloc is in
  the footprint term. Now the figure stands where Linux has the executor child's RSS.
- **Constants not shared by `#[path]`.** The risc0 worker compiles `metal_sizing.rs` in; this worker
  would get dead-code warnings for all of it. It defines `WORKER_MAX_FOOTPRINT_ENV` and
  `FOOTPRINT_EXIT_CODE` itself, and `the_footprint_contract_is_the_hosts` holds them to
  `metal_sizing.rs` and to the spawn line in `worker.rs`.
- **The self-cap stays a fixed ceiling.** The owner's tier decision (2^27 vs 2^28 chosen from
  available memory at start, ZS3; downshift/upshift between proofs, ZS3d) switches only between
  proofs. This guard is the one place a proof in flight is ever ended for memory, as the decision
  says. The 2^28 group peak (25.5-26.2 GiB, V8 / E-W3b-7 a) is under the 33 GiB ceiling of a 36 GB
  Mac (`the_2_28_peak_is_under_a_36_gb_macs_ceiling`), which E-W3-9 (a) requires (>= 25.2 GiB).

## Files (all edits additive; Linux/Windows behaviour unchanged)

- `crates/zkminer-prove-sp1/src/macos_procs.rs` (new, `#[cfg(target_os = "macos")] mod`).
- `crates/zkminer-prove-sp1/src/main.rs` (shared with ZS1/ZS5/ZS9; resolve additively):
  - `mod macos_procs` declaration; `main()` starts the guard right after tracing init (macOS);
  - `reap_orphaned_gpu_servers`: a macOS arm; the non-Linux no-op became non-Linux-non-macOS;
  - `server_socket_path`: cfg widened from Linux to Linux+macOS (code unchanged);
  - `with_peak_rss_sampling`: a macOS arm; the 0-returning fallback is now non-Linux-non-macOS;
  - `server_error` (new, wraps `sdk_error`; identical to it off macOS) at the 5 request sites in
    `run_proof` (setup, Groth16 prove) and `benchmark_program` (setup, compressed prove, wrap),
    plus `METAL_ERROR_MARKER`, `ServerProbe`, `device_failure_confirmed`, `probe_server`,
    `classify_probe_error` (macOS only);
  - new test module `macos_zs2_tests` (macOS only).
- `crates/zkminer-prover/tests/worker_lifecycle.rs` (shared): one macOS-only test appended after the
  lost-server test.
- No `Cargo.toml`/`Cargo.lock` change, no new crate (`malloc_zone_statistics` is in `libc` 0.2.191,
  already a dependency). No change to the dispatcher, kit scripts or CI (the TEMPORARY CI skip lines
  are untouched).
- The repo is not rustfmt-clean at base, and `cargo fmt -p` reformats ~15 unrelated files; those
  hunks were reverted so the merge sees only this item's lines. In round 1 the three that had stayed
  in `main.rs` (the `PATH` `split_paths` call, the `anyhow::bail!` in `run_proof`, and the
  `// Not the runner:` comment in `shm_reaper_tests`) were reverted too: `git diff sp1-metal-int --
  main.rs` now holds no line this item does not need. `cargo fmt --check` still lists those three
  among the base's pre-existing ones; checked that none of its diffs touches a line this item adds
  (`r1fix/fmt-minus.txt` vs `r1fix/mine-plus.txt`). The new module is rustfmt-clean.

## Tests and gates (all run on this Mac, M5 Max 36 GB, macOS 27.2)

Fix round 1, after merging `sp1-metal-int` (ZS1 and ZS8) into this branch; logs in
`scratch/sp1/W4/ZS2/r1fix/`:

| Gate | Result | Log (`r1fix/`) |
|---|---|---|
| `cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1` (all, macOS, with ZS1's tests) | 70 passed, 2 ignored, 0 failed | `test-bin-all-r1.log` |
| the macOS tests (`-- macos`), 3 repeats | 24/24 each | `test-macos-r1-{1,2,3}.log` |
| `worker_lifecycle` (zkminer-prover, `--features testing`) | 45 passed, 3 ignored, 0 failed | `test-lifecycle-r1.log` |
| Real worker binary (debug, measure-only, `HOME` in scratch), driven over the bincode protocol by the reviewers' `review-perf-r1/drv/drive.py`: Execute `peak_host_bytes` | fibonacci n=10: **5 MiB**, n=1000: **3 MiB** (was 7023 / 7076 MiB); memory-merkle n=1000 (13,503,358 cycles), twice in one worker: **42 MiB**, then **37 MiB** after the first execute's memory was freed (was 7198 MiB). Idle footprint after: 7155 / 7066 MB | `drv-fib.{out,err}`, `drv-merkle.{out,err}` |
| `cargo check --target x86_64-unknown-linux-gnu -p zkminer-prove-sp1` bin and `--tests` | pass | `xcheck-linux-r1.log`, `xcheck-linux-tests-r1.log` |
| `cargo check --target x86_64-pc-windows-msvc -p zkminer-prove-sp1` (bin) | pass; 2 dead-code warnings, both in untouched code | `xcheck-win-r1.log` |
| clippy (macOS, `--all-targets`) | no finding in `macos_procs.rs` or changed lines; pre-existing warnings as before | `clippy-mac-r1.log` |

Round 0:

| Gate | Result | Log (`scratch/sp1/W4/ZS2/`) |
|---|---|---|
| `cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1` (all, macOS) | 60 passed, 1 ignored, 0 failed | `test-bin-all-final.log` |
| the 22 new macOS tests (`-- macos`), 3 repeats after the last change | 22/22 each, no leftover processes | `test-macos-2.log` |
| `worker_lifecycle` (zkminer-prover, `--features testing`), whole suite | 45 passed, 3 ignored, 0 failed (incl. the new test) | `test-lifecycle-all.log` |
| End-to-end with the real worker binary's `main()`: a stand-in orphan named `sp1-gpu-server-metal` (copy of the test binary) with a stand-in helper, `HOME` pointed at scratch | orphan and helper killed, ceiling logged (33.0 GiB), a live foreign server (pid 75255) and its socket spared | `e2e-reap-worker.log` |
| `cargo check --target x86_64-unknown-linux-gnu -p zkminer-prove-sp1` bin and `--tests` (stub C compilers, as ZS1's `xcheck.sh`) | pass, no warnings in the crate | `xcheck-linux-final*.log` |
| `cargo check --target x86_64-pc-windows-msvc -p zkminer-prove-sp1` (bin) | pass; the 5 dead-code warnings are in untouched code | `xcheck-win-bin-final.log` |
| Windows `--tests` | fails at base too: `tests/server_faults.rs` is Unix-only, and `bundled_server.rs:239` (untouched) | `xcheck-win.log` |
| clippy (macOS, `--all-targets`) | no finding in new or changed code; the crate's pre-existing dead-code and `type_complexity` warnings remain, so `-D warnings` fails as at base | `clippy-mac.log` |

What the new tests prove (macOS):
- real processes: an orphan reparented to launchd is found by name and parent, killed with its
  helper, waited for; a server with a live parent and its helper are untouched; the socket stays
  while that live server runs and goes with a second orphan once it is gone; a second pass is a
  no-op (`an_orphaned_server_is_reaped_and_a_live_ones_is_spared`, unique name per run so no real
  server is touched);
- the guard, end to end in a child process, both as a group leader and not: over a 1 MiB ceiling it
  exits 137 and its stand-in server does not outlive it;
- the sampled figure sees a 512 MiB allocation touched inside the window but not a 2 GiB buffer
  resident before it (`the_sampled_figure_sees_an_allocation_but_not_the_baseline`), and still sees
  it when the window reuses memory a previous one freed into the large cache
  (`memory_reused_from_the_large_cache_is_still_counted`); the `growth` rule itself
  (`the_execute_figure_is_growth_over_the_start`);
- decision tables: ceiling parsing, verdicts (137 / 1 / quiet), orphan rule (launchd, uid, zombie,
  name), finished-exiting rule (gone, zombie, pid reuse), descendants through generations and a
  cyclic snapshot, group-vs-tree choice;
- S6: a Metal error restarts only when the probe agrees; non-Metal errors never probe; every request
  on the proving paths goes through `server_error`;
- the lifecycle test: a Mac worker exiting 137 mid-proof is a bounded slot failure (never sent
  another request, not read as a host OOM, not retired by repeats) and the replacement proves.

GPU: none of the above used the GPU. memguard was running throughout.

## Verified vs assumed

- Verified: everything in the table; the macOS environment restriction (measured with `ps -E` and
  `KERN_PROCARGS2` on a child); that a copied platform binary (`/bin/sleep`) is killed at exec (exit
  137), which is why the stand-ins are clones of the test binary.
- Assumed, not yet run against the real Metal server through this worker: the zk-miner pin
  (`d20bbb645`) has no V0, so the SDK's `start_server` panics on arm64 and this worker cannot start
  `sp1-gpu-server-metal` until the pin moves to the Metal fork (S1). The reaper and guard act on
  processes by name, parent and group, which the stand-ins share with the real server (same
  `exec`-in-place restart, `restart_without_malloc_large_cache`, so the pid does not change; the helper
  is a child of the server).
- Assumed: the Metal runtime's sticky-error texts keep the `sp1-gpu (Metal)` prefix
  (`sys/src/metal/{stream,launch}.rs` today), and a server with a sticky error answers `Setup` with
  it (SEC1 S6: "answers every later request with an error").

## Numbers

No performance figure is claimed. Measured in round 1 (debug build, this Mac): Execute
`peak_host_bytes` 3-5 MiB for fibonacci and 37-42 MiB for memory-merkle n=1000 (table above); the
measure worker's idle footprint after the `CpuProver` is built is 7.05-7.16 GB (debug build). Measured here: the ceiling the real worker logged under the
dispatcher's figure for this Mac, 33.0 GiB (35,433,480,192 bytes); the guard and sampler poll at 50 ms;
the reaper's end-to-end pass (scan, two kills, socket decision) logged its last line 1 ms after the guard's start line (stand-ins, no wait, as at worker start).

## Owner steps (need the Metal pin or owner hardware)

1. After the pin bump to the Metal fork (ZS5/ZS9): on a Mac, start a worker benchmark
   (`zkminer-prove-sp1 --benchmark`), `kill -9` the worker while its server proves, start another
   worker, and check the log for `reaping orphaned sp1-gpu-server-metal` and that the old server's
   footprint is gone (Activity Monitor or `footprint`).
2. Same, with `ZKMINER_WORKER_MAX_FOOTPRINT_BYTES=8589934592` (8 GiB) on a zkop-mix proof: the worker
   exits 137, `pgrep sp1-gpu-server-metal` is empty afterwards.
3. S6 with a real sticky error: needs a way to fail one command buffer in a release server (the fork's
   `fail_next_command_buffer` is a test hook). Until then only the stand-in logic is tested.
4. On a 24 GB Mac (ZS12): the ceiling is 21 GiB; the 24 GB tier's Groth16 group peak is 18.2 GiB
   (E-W3b-4), so it fits; confirm no 137 on the full suite.

## Hand-offs

Added in fix round 1 (from the reviews):

- **ZS3 / ZS12 (H1 claim gate on a 24 GB Mac).** With the growth figure a real guest now reports a
  small known peak instead of 0, so `sp1_execute_provable_beside_server` gates it: peak +
  max(Σ SP1 server resident, `unmeasured_peak_for(sp1)` = the Linux 18 GiB floor) + 3 GiB <= RAM. On a
  24 GB Mac that leaves about 3 GiB of execute growth before every SP1 job is skipped at claim, with a
  floor taken from the Linux CUDA server (17.6 GiB anon); the Metal server's group resident is 12.9
  GiB at 2^27 (V6/E-W3b-4). The Mac floor should be the tier's measured server figure, not the Linux
  one. Not changed here (dispatcher, ZS3's sizing).
- **ZS3 / ZS3d (measure workers in the tier budget).** The dispatcher keeps a pool of SP1 measure
  workers (`ZKMINER_SP1_MEASURE_WORKERS`, default 2), each holding its `CpuProver` for its life: 7.05-
  7.16 GB idle each in this item's debug runs (release not measured: no release binary here, and 10-15
  GiB of disk free). On a 24 GB Mac two of them plus the 18.2 GiB Groth16 group peak exceed the RAM,
  so the available-memory tier choice and its reserve must count them (or the Mac pool must be 1, or
  the measure workers recycled before a prove). Existing dispatcher behaviour, not ZS2's.
- **ZS3 / ZS4 (release figures).** Measure on a release build and on a heavy real guest: the
  `CpuProver` baseline, and the Execute growth figure, with the dispatcher's own spawn (where
  `MallocLargeCache` is on unless the opt-in R2 table is used). This item measured debug only.
- **ZS3 (start-time tier choice after the reap).** When an orphan is still exiting after
  `ORPHAN_EXIT_WAIT` (10 s, stuck in the driver), `build_prover` goes ahead, as on Linux, while the
  orphan may still hold its 12.9-20.5 GiB of unified memory. ZS3's choice of 2^27 / 2^28 from
  available memory must read that memory after `reap_orphaned_gpu_servers` returns, not before, so a
  dying orphan's memory is not counted as free.

Round 0:

- **ZS3 / ZS3d:** `macos_procs::worker_footprint()` is the group figure to adapt on (it already counts
  the helper). The guard's ceiling is fixed; planned restarts between proofs are ZS3d's, and nothing
  here restarts a server for a tier change.
- **ZS9:** S6 is handled by ending the worker (exit 75) on a confirmed device failure. If ZS9 makes the
  server persistent or per job, keep `server_error` at every request site, or restart the server
  in place on the same condition. The SP1-side alternative (the server exits with a distinct code on
  a sticky error) is not done and would be an SP1-fork item.
- **ZS11:** the dispatcher's Metal idle-reclaim already reads the group (`anon_memory_of_pid`), the
  same figure the guard caps.
- **ZS1:** the own-socket rule follows `SP1_GPU_SERVER_NAME`; if ZS1 sets it to
  `sp1-gpu-server-metal` for Mac workers the reaper follows without change.
- **ZS8 / dev docs:** the reaper kills any orphaned `sp1-gpu-server*` of the user on the Mac, as on
  Linux. On a dev Mac, a server started detached (`nohup`, a shell that exited) counts as orphaned:
  do not start an SP1 worker while such a server is wanted.
- **Disk:** 17 GiB free on `/System/Volumes/Data` at the end of this item (other chains are
  building). This worktree's `target/` holds about 8 GB and is deleted at merge.

## Open items

- The real-server checks above (owner steps 1-3).
- The Execute `peak_host_bytes` on macOS is measured on real guests in a debug build only (round 1);
  release and heavy guests are ZS3/ZS4's (hand-off above). (Round 0 said this needed the Metal pin; it
  does not: the measure-only worker executes on the current pin.)
- `tests/server_faults.rs` (the stand-in-server harness) cannot run on macOS at the current pin (the
  SDK panics on arm64 before reaching the stand-in).

## Fix round 1

What the reviews raised and what changed:

- **major, Execute figure counted the `CpuProver` (about 7 GiB) for every guest**: now growth over
  the execute's start, footprint and heap (see Decisions). Measured 3-42 MiB on real guests, against
  7023-7198 MiB before. This also ends the double count of a warm server when Execute falls back to a
  prove worker (the server's resident is in the baseline). Hand-offs for the 18 GiB floor and the
  measure-worker pool are above.
- **minor, socket order in the text**: the code removes this card's socket right after the SIGKILLs,
  before the wait (as Linux); the `main.rs` comment, the `reap_orphaned_servers` doc and this note now
  say so.
- **minor, misleading "still exiting" warning**: when the live-server rule left the socket in place,
  the warning now says so, and that a client may still reach the dying server until it exits; it says
  "removed" only when it was.
- **minor, guard read the footprint with no ceiling**: `limit.and_then(|_| worker_footprint())`, so
  no process-table walk per poll without a ceiling.
- **minor, rustfmt churn**: the three remaining hunks in `main.rs` reverted (see Files).
- **minor hand-offs** (measure-worker pool, reap-then-measure ordering, release measurement):
  recorded under Hand-offs.

