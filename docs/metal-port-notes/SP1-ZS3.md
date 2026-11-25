# SP1-ZS3: SP1 on Metal, start-time choice of 2^27 / 2^28 from available memory (Wave 4)

PLAN row (`deps/sp1-metal/sp1-gpu/docs/metal-port/PLAN.md` §6 W4): "Z10 unified-memory single budget;
Z15 Metal-measured SP1 tiers; a SP1 sizing table like `metal_sizing.rs` keyed by GPU working set (from
V3); admission footprint plus 3 GiB reserve; minimum 24 GB tier, **clean refusal on 16 GB** (D2)."
With the owner's tier-selection decision of 2026-11-24: zk-miner itself chooses between the 2^27
settings (the 24 GB tier's full settings) and the 2^28 settings (item Z0's row) from the memory
**available** on the host, and adapts while running (ZS3d). This item is the start-time choice.

Inputs: E-W3b-4 (sizing figures), Z0's note (`notes/Z0.md`, result **FIT**, merged in the fork at
`bf7fa259a`), ZS2's hand-offs (read available memory after the reaper; the guard ceiling; the
measure-worker pool), V2's Mach reading (`gnark-ffi` `macos_host::available`), D2.

Branch `sp1int/ZS3` from `sp1-metal-int` @ `b9f6276` (ZS2 merged). Worktree
`/Users/user/zkminer/zk-miner-wt-sp1-ZS3`. Logs, scripts and E2E runs:
`/Users/user/zkminer/scratch/sp1/W4/ZS3/` (`logs/`, `tools/`, `runs/`). `sp1-metal-int` has since
gained ZS6 (`a1684a1`); `git merge-tree` reports a clean merge.

## What it does

When the SP1 worker is about to start `sp1-gpu-server-metal` (`build_prover`, **after**
`reap_orphaned_gpu_servers` has returned, ZS2's hand-off), it reads the Mac, applies one pure rule and
passes the result to the server through Z0's selector `SP1_METAL_TIER_SETTINGS`, which the SDK's
server child inherits (V0's `start_binary` sets `CUDA_VISIBLE_DEVICES` and clears nothing) and the
server reads once at Setup:

```
usable = available (Mach free + inactive) + own server's footprint (0 at a start) - RISC Zero groups' footprint
RAM < 23 GiB                                  -> refuse, permanent (D2: 24 GB minimum)
working set < 14 GiB                          -> refuse, permanent (the server's floor)
2^28 if working set >= 24 GiB, peak <= ceiling, usable >= 20.75 + 3 GiB (+ margin)
2^27 if                        peak <= ceiling, usable >= 19.25 + 3 GiB (18.25 + 3 at a <= 16 GiB budget) (+ margin)
else                                          -> refuse, transient ("retry when memory is free")
```

`margin` is 0 at a start. It is the hook for ZS3d's hysteresis (`choose(memory, margin)`).

The figures are from the shared table (`Setting::peak_bytes`), the server group's measured peak
`phys_footprint` over compressed proofs and a Groth16, rounded up to a quarter GiB:

| Setting | Budget | Measured (source) | Figure | Needs usable |
|---|---|---|---|---|
| `2^28` | 28.08 GiB | server lifetime max 20.55, sampled group 20.60 GiB (Z0, 6 processes, 0 kills) | 20.75 GiB | 23.75 GiB |
| `2^27` | 28.08 GiB | server max 16.10, sampled group 19.04 GiB (Z0) | 19.25 GiB | 22.25 GiB |
| `2^27` | 16 GiB | server max 15.23, Groth16 group 18.2 GiB (V8, W3b gate) | 18.25 GiB | 21.25 GiB |

Z0 reported **FIT** for 2^28, so both rows are live. Nothing is PENDING OWNER in the table itself.
The 64 GB+ Macs' budget (about 48 GiB) also gets `2^28`: the owner's two settings, not the fork's
unmeasured high-end row (see Hand-offs).

## What changed

| File | Change | Linux / Windows |
|---|---|---|
| `crates/zkminer-prover/src/sp1_metal_sizing.rs` (**new**, std only) | The table (`Setting::{Pow27, Pow28}`, `peak_bytes`, `min_working_set`, `selector`), `HostMemory`, `Refusal` (`permanent()`, `message()`), the pure `choose(&HostMemory, margin)`, `need_bytes`, `Setting::from_operator`, `working_set_budget` (the fork's `budget.rs` rule), `parse_bytes`, `server_takes_tier_settings`, constants (`RESERVE_BYTES` 3 GiB, `MIN_HOST_RAM_BYTES` 23 GiB, `MIN_WORKING_SET_BYTES` 14 GiB, `WORKING_SET_2P28_MIN_BYTES` 24 GiB, simulation variables). 14 unit tests. Like `metal_sizing.rs`, shared with the worker by `#[path]`, so every item is used by the worker (no dead-code allowance) | a pure module, compiled everywhere as `metal_sizing.rs` is; nothing outside macOS calls it |
| `crates/zkminer-prover/src/lib.rs` (**shared, additive**) | `pub mod sp1_metal_sizing;` after `metal_sizing` | — |
| `crates/zkminer-prove-sp1/src/metal_tier.rs` (**new**, `cfg(target_os = "macos")` via its `mod`) | The readers: `mach_available_bytes` (`host_statistics64(HOST_VM_INFO64)` free + inactive × `hw.pagesize`, the send right released each call, V2's formula); `recommended_working_set` (`MTLCreateSystemDefaultDevice` + `objc_msgSend` of `recommendedMaxWorkingSetSize`, then `objc_release`; no crate, cached per process); `risc0_held_bytes` (the `phys_footprint` of every process group a `zkminer-prove-risc0` of this user leads, via ZS2's libproc helpers); `read_host_memory`. The pure `decide(operator, memory)`; `choose_for_server_start()` (log, `set_var`, refusal text with `WORKER_DECLINED` when permanent); `host_ram_refusal()` for the handshake. 7 tests (one the ignored stand-in of another) | not compiled |
| `crates/zkminer-prove-sp1/src/main.rs` | `mod metal_tier` and `#[path] mod sp1_metal_sizing` (both macOS). `build_prover`: `metal_tier::choose_for_server_start()?` after the reaper, before the SDK builds the client (macOS). `sp1_usability`: D2 by installed RAM after the device check (macOS block). `apply_sp1_worker_tuning`: on macOS returns at once, logged (see Z10 below). Test listing of the Metal server updated to Z0's, and V0's pre-Z0 listing added to the refused set | the two `#[cfg(target_os = "macos")]` statements are compiled out; `cfg!(target_os = "macos")` is `false` there, so the tuning runs exactly as before |
| `crates/zkminer-prove-sp1/src/metal_device.rs` | `missing_capabilities` also wants a `tier-settings=` line naming both `2^27` and `2^28` (`TIER_SETTINGS_WANTED`): a server older than Z0 would ignore the choice and take its own tier, so it is declined like a non-Metal build. Test extended | not compiled |
| `crates/zkminer-prover/tests/sp1_metal_kill_switch.rs` (**shared, one line**) | The stand-in server's `--capabilities` gains `tier-settings=2^27,2^28,auto` so the switch-on case still passes the handshake | test is macOS-only and ignored by default |
| `Makefile.mac` (**kit script, additive, 2 lines**) | `mac-build-sp1-server` refuses a server whose `--capabilities` lacks `tier-settings` with `2^27` and `2^28` | macOS kit only |

No `Cargo.toml` / `Cargo.lock` change, no new crate (`libc` 0.2.191 already has `host_statistics64`
and `vm_statistics64`; `mach_host_self`, `mach_port_deallocate`, `mach_task_self_` and the objc
runtime are declared by hand, as V2 does, because libc marks its Mach ones deprecated). Metal,
CoreGraphics and libobjc are system frameworks linked by the worker on macOS only. No dispatcher change.
`.github/workflows` untouched (TEMPORARY CI skip lines kept). No clippy allow attribute.

**Z10 (single budget):** on macOS the worker no longer applies its CUDA tuning
(`apply_sp1_worker_tuning`). With the dispatcher's budget variables it would set
`SP1_GPU_ELEMENT_THRESHOLD` from the CUDA VRAM tiers and scale `SP1_WORKER_*` counts from an 8-
recursion-worker default. The Metal builder treats those variables as overrides of its tier, so a
scaled count above the tier's 2 recursion workers would run the server outside the configuration whose
footprint the choice uses. Measured with dispatcher-like values (`ZKMINER_HOST_MEM_BUDGET_BYTES` 12 GiB,
`ZKMINER_CUDA_VRAM_*` 12/10 GiB): scale 0.38, and the worker logs "the CUDA host and VRAM tuning is not
applied" and sets nothing (`runs/loop-tuning-skip.log`). An operator's own `SP1_WORKER_*` /
`SP1_GPU_ELEMENT_THRESHOLD` still reach the server.

**Operator override:** `SP1_METAL_TIER_SETTINGS=2^27|2^28` in the worker's environment (read once,
before the worker first sets it) forces that setting, with a warning when the memory reading would
choose otherwise or none. D2 and the working-set floor still refuse. `auto`, empty or unset lets the
worker choose. Any other value is a permanent refusal naming the variable (the server would refuse it
at Setup).

**No reading:** if Mach's statistics or the Metal device cannot be read, the worker starts the
smaller setting (`2^27`), logged. The server's own floor still applies.

## Verified vs assumed

- **Verified (this Mac, real worker + real Z0 server):** the reading, the choice, the log line and the
  value arriving in the server's environment and its own `Metal tier settings:` line, for 2^28 (real
  memory), 2^27 (simulated 23 GiB available; operator-forced; 16 GiB budget), and both refusals (E2E
  table below). The worker's working-set figure equals the server's `budget` (28.08 and 16.00 GiB).
  Mach's figure matches `vm_stat`'s free + speculative + inactive (test). The RISC Zero group is found by
  executable name and its footprint counted (test with a stand-in that holds 768 MiB).
- **Verified by reading:** V0's `start_binary` inherits the worker's environment (no `env_clear`); the
  server reads `SP1_METAL_TIER_SETTINGS` once at Setup (Z0).
- **Assumed / not measured:**
  - The figures above 28.08 GiB budgets (32 GB+ Macs other than this one; 48 GB+ budgets) and between 16
    and 28.08 GiB are not measured: the 28.08 GiB figures are used. ZS12 on owner hardware.
  - A 24 GB Mac needs 21.25 GiB usable at a 16 GiB budget (22.25 above it). Whether a 24 GB Mac ever has
    that much free + inactive with macOS and a desktop running is not known here. If it does not, the
    rule refuses SP1 there (cleanly) until memory is free. Owner hardware (ZS12).
  - Subtracting the RISC Zero groups' full `phys_footprint` from free + inactive double-counts what of
    it is active or wired (not in free + inactive). That is the owner's stated rule, and it errs on the
    safe side: an idle RISC Zero worker's anonymous pages can sit in the inactive queue, and it takes
    them back at its next proof.
  - No proof was completed through this worker in this item (the E2E stops at the server's Setup).
    Proof-time memory against the figures is Z0's measurement (same server, same settings). A full
    claim simulation is ZS10's.
  - The 1 s sampling under Z0's group figures can hide a short spike. The quarter-GiB rounding and the
    3 GiB reserve are the only margin.

## Tests and gates (M5 Max 36 GB, macOS 27.2; memguard running)

| Gate | Command (log under `scratch/sp1/W4/ZS3/logs/` unless stated) | Result |
|---|---|---|
| Shared table, unit | `cargo test -p zkminer-prover --lib sp1_metal_sizing` | **14/14 pass**: the figures; this Mac over 0-36 GiB available in 1/8 GiB steps (2^28 from 23.75, 2^27 from 22.25, exact at the line); D2 for 8/16/18/22.99 GiB RAM at every available and budget value; a 24 GB Mac at 14-18 GiB budgets; the 14 GiB floor; 2^28 only from 24 GiB; RISC Zero and own-server terms incl. saturation; the footprint ceiling; the margin; a sweep of 9 RAM sizes × 2 working-set ratios × 10 available fractions × 3 RISC Zero holdings × 2 ceilings (chosen = largest that fits; refusal = none fits; all three outcomes seen); operator parsing; budget rule; capability line; messages |
| Worker, targeted | `gpu-run --light cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1 -- metal_tier sp1_metal_sizing metal_device metal_capability threshold` (`unit-targeted.log`) | **32 pass**, 2 ignored (the real-server test; the stand-in holder) |
| Worker, full unit suite | `gpu-run cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1 -- --test-threads=1` (`unit-sp1-full.log`) | **92 pass**, 0 fail, 3 ignored (229 s) |
| Host lib suite | `cargo test -p zkminer-prover --lib` (`unit-prover-lib.log`) | **330 pass**, 0 fail, 1 ignored |
| KS1 handshake with the real worker | `ZKMINER_SP1_WORKER=target/sp1/release/zkminer-prove-sp1 gpu-run --light cargo test -p zkminer-prover --test sp1_metal_kill_switch -- --ignored` (`ks1-real-worker.log`) | **pass**: off (unset, `0`, typo) declines with the switch's reason; on accepts the handshake with the Z0-style stand-in |
| Worker integration tests | `cargo test -p zkminer-prove-sp1 --test executor_canary --test gpu_confined --test server_faults` (`integration-sp1.log`, `server-faults-switch-on.log`) | executor_canary 0 tests and gpu_confined 1 ignored on macOS. `server_faults` fails at its first handshake with KS1's "SP1 on Metal is off" (its harness does not pass `ZKMINER_SP1_METAL`; its stand-in prints the CUDA list). Not this item: ZS2's note says this harness cannot run on macOS at the current pin |
| Kit build of worker and server | `make -f Makefile.mac mac-build-sp1-worker` (2 min 16 s, minos 26.0, `build-sp1-worker.log`); `gpu-run --light make -f Makefile.mac mac-build-sp1-server` from an APFS clone of the fork's `target-merge/release` (1 min 03 s, `build-sp1-server.log`) | **pass**, both from `deps/sp1-metal` at `bf7fa259a` (clean). The server passes the new tier-settings check |
| Makefile check, control | the recipe's shell lines on both real servers' `--capabilities` (`makefile-caps-control.log`) | W3b-gate server (`c268e0b45`, no tier-settings): **refused**; Z0 server: accepted |
| E2E (real worker `--benchmark`, real server, scratch HOME; stopped at Setup) | `tools/e2e-one.sh <label> [VAR=v]` under `gpu-run --huge --no-budget` with `GPU_RUN_SP1_CEILING=0` (refusals under `--light`), logs `runs/<label>.log` | see the next table |
| clippy (macOS) | `cargo clippy -p zkminer-prove-sp1 -p zkminer-prover --all-targets --no-deps -- -D warnings` (`clippy-macos.log`, `clippy-macos-sp1.log`) | **no finding in any file or line of this item.** Both crates fail at the base (15 lib findings in `zkminer-prover`, 4 in `zkminer-prove-sp1`, e.g. `dispatcher.rs` type complexity, `is_sp1_executor_runner_comm` unused). One finding of this item (`filter().last()`) fixed with `rfind` |
| rustfmt | `rustfmt --check` on the two new files and `metal_device.rs`; `main.rs` hunks checked by hand | clean. `cargo fmt -p` reformats about 15 unrelated base files (as ZS2 found): those hunks were reverted, so the diff holds only this item's lines |
| Linux type-check | `tools/xcheck.sh` (ZS2's stub C compilers): `x86_64-unknown-linux-gnu -p zkminer-prover --lib --tests` and `-p zkminer-prove-sp1 --bins --tests` (`xcheck-linux-*.log`) | **rc 0** both. Type-check only: nothing linked or run on Linux (no Linux box) |
| Windows type-check | `x86_64-pc-windows-msvc -p zkminer-prover -p zkminer-prove-sp1 --lib --bins` (`xcheck-win-bins.log`) | **rc 0** |
| Standalone cross-compile of the shared file | `rustc --target {x86_64-unknown-linux-gnu, x86_64-pc-windows-msvc} -D warnings` lib and `--test` (`standalone-cross.log`) | clean |

E2E runs (each one worker process and, where started, one server; `runs/`):

| Run | Overrides | Worker's reading (GiB): available / RISC Zero / usable / working set | Worker chose | Server's own line | In the server's env |
|---|---|---|---|---|---|
| `auto-real` | none | 29.72 / 0 / 29.72 / 28.08 | `2^28` | `2^28 -> "32-48 GB (first tuned tier)" (element threshold 268435456), budget 28.08 GiB, pool cache cap 4.00 GiB` | `SP1_METAL_TIER_SETTINGS=2^28` |
| `avail-23G` | `ZKMINER_SP1_METAL_AVAILABLE_BYTES=23G` | 23.00 / 0 / 23.00 / 28.08 | `2^27` | `2^27 -> "24 GB (minimum target)" (element threshold 134217728), budget 28.08 GiB, pool cache cap 14.04 GiB` | `=2^27` |
| `forced-2p27` | `SP1_METAL_TIER_SETTINGS=2^27` | 30.15 / 0 / 30.15 / 28.08 | `2^27`, forced, with the warning "the memory now would choose 2^28" | `2^27 -> "24 GB (minimum target)"`, budget 28.08 | `=2^27` |
| `budget-16G` | gpu-run's default 16 GiB budget (`RISC0_METAL_MAX_WORKING_SET_BYTES`) | 30.16 / 0 / 30.16 / 16.00 | `2^27` (2^28 needs 24 GiB) | `2^27 -> "24 GB (minimum target)"`, budget 16.00 GiB, cap 8.00 GiB | `=2^27` |
| `refuse-avail-12G` | `ZKMINER_SP1_METAL_AVAILABLE_BYTES=12G` (budget 22 GiB, gpu-run's SP1 ceiling) | 12.00 / 0 / 12.00 / 22.00 | refused, transient: "12.00 GiB usable …, 22.25 GiB needed for the 2^27 settings …; retry when memory is free" (no `WORKER_DECLINED`) | no server started | — |
| `refuse-ram-16G` | `ZKMINER_SP1_METAL_HOST_RAM_BYTES=16G` | RAM 16.00 | refused, permanent: "worker declined: cannot prove on this host: this Mac has 16.0 GiB … at least 24 GB … D2" | no server started | — |

(A first `refuse-avail-12G` under `gpu-run --light` refused earlier, permanently, on gpu-run's 2 GiB
light budget, below the 14 GiB floor. That is the right answer for that budget; the run above is
without it.) The footprint ceiling reads "none" in these runs because `--benchmark` is not started by
the dispatcher. The unit tests cover the ceiling.

## Numbers

- Admission figures: 2^28 20.75 GiB, 2^27 19.25 GiB (18.25 GiB at a ≤16 GiB budget), reserve 3 GiB.
  These are rounded copies of Z0's and V8's measurements, not new measurements.
- This Mac's readings during the E2E (17:24 local, load 4-6, other agents' work running): free +
  inactive 29.72-30.16 GiB; `recommendedMaxWorkingSetSize` 28.08 GiB (30,150,672,384 B). With that,
  the worker chose 2^28 with 6.0-6.4 GiB above its line.
- No timing or proof figure was measured in this item.

## Owner steps (owner hardware)

1. **24 GB Mac (ZS12):** with the kit installed and `ZKMINER_SP1_METAL=1`, run
   `RUST_LOG=info zkminer-prove-sp1 --benchmark 2>&1 | grep -E "SP1 Metal|Metal tier settings"` (or
   `tools/e2e-one.sh` with its paths changed). Record the "SP1 Metal memory:" line: RAM, available,
   working set. Expected: `2^27`, or the transient refusal if less than 21.25 GiB (16 GiB budget) /
   22.25 GiB is free + inactive. Then let one benchmark finish and record the server group's peak
   footprint, so the 18.25 GiB figure can be checked.
2. **16 GB Mac:** the handshake and `--benchmark` must refuse with the D2 message (RAM 16 GiB), and no
   server process may start.
3. **32 GB and 48 GB+ Macs:** the same line. Then a run each with `SP1_METAL_TIER_SETTINGS=2^28` and
   `2^27`, recording the group peak (Z0's owner step for ZS12), to replace the assumed figures above
   28.08 GiB.

## Hand-offs

- **ZS3d (runtime adaptation).** Reuse `sp1_metal_sizing::choose(&HostMemory, margin)`:
  - fill `HostMemory` with `metal_tier::read_host_memory()`, then set `own_server_held` to the running
    server group's footprint (`macos_procs::worker_footprint()` less the worker's own), which a restart
    frees;
  - use `margin` for the upshift hysteresis, and compare with the running setting for a downshift;
  - restart the server between proofs (drop the prover, then `build_prover`, which calls
    `choose_for_server_start` again). The operator's value is cached at the first call, so the worker's
    own `set_var` is not mistaken for it.

  `Refusal::NotEnoughAvailable` is the "pause" case. `permanent()` tells it from a decline.
- **ZS4 / ZS11 (dispatcher).**
  - The transient refusal reaches the job as `ErrorKind::Internal` from the existing `get_prover!`
    sites. The dispatcher should not claim SP1 work it cannot start: it can read the same table
    (`zkminer_prover::sp1_metal_sizing`) before claiming, or map this message to
    `ResourceExhausted`.
  - The dispatcher's own macOS available figure (`memory::macos_mem_available_bytes`: free + external
    pageable + purgeable) is not Mach's free + inactive. The worker uses V2's figure, as the owner
    asked. They differ by the inactive anonymous pages.
  - ZS2's floor for SP1 at claim (`unmeasured_peak_for(sp1)`, the Linux 18 GiB) can become
    `Setting::peak_bytes` of the setting the worker would choose.
- **ZS2's measure-worker pool.** Each measure worker holds about 7 GiB (debug) for its life. Their
  pages count as "used" only while active. When inactive they are in free + inactive and so count as
  available here. The rule subtracts only RISC Zero groups (the owner's wording). On a 24 GB Mac that
  can over-admit. Recycle the measure workers before an SP1 prove, or count them too (ZS11).
- **ZS6 / ZS10 (kit).** `mac-build-sp1-server` now refuses a server without `tier-settings` (2^27,
  2^28). ZS6's `check-macos-release.sh` and `macos-smoke.sh` check only `backend=metal`. Adding the same
  check there is additive. User docs (`docs/macos-beta.md`) could say that the worker picks 2^27 /
  2^28 at start and that `SP1_METAL_TIER_SETTINGS` forces one.
- **High-end Macs (PAR8 / owner).** A ≥ 40 GiB budget gets `2^28`, not the fork's unmeasured "64 GB+"
  row. If the owner wants that row, it needs a measured figure and a third `Setting`.
- **Merge.** Shared files touched additively: `crates/zkminer-prover/src/lib.rs` (one `pub mod` line),
  `crates/zkminer-prover/tests/sp1_metal_kill_switch.rs` (one stand-in line), `Makefile.mac` (two lines
  in `mac-build-sp1-server`). `crates/zkminer-prove-sp1/src/main.rs` and `metal_device.rs` are
  ZS1/ZS2/KS1's files; the hunks are small and listed above. No dispatcher change.
- **Disk.** 36-38 GiB free on `/System/Volumes/Data` at the end (other agents' targets). This
  worktree's `target/` is about 14 GB (`debug` 7.5, `sp1` 2.7, `sp1-native-bins` 1.4, the Linux and Windows type-check dirs); the cloned
  `target/sp1-server` was deleted after the E2E. The E2E server copy is in
  `scratch/sp1/W4/ZS3/e2e-home/.sp1/bin` (86 MB).
