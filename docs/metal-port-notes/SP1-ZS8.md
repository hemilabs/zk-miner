# SP1-ZS8: SP1 on Metal, confinement and quarantine documentation (Wave 4)

PLAN row (`deps/sp1-metal/sp1-gpu/docs/metal-port/PLAN.md` §6 W4): "Z4/Z11 documentation: no confinement or
sandbox on Mac (parity with risc0); unsigned-beta quarantine notes for the new binary." No dependency. Extra
input: SEC1's hand-off to ZS8 (`notes/SEC1.md` "Hand-offs" and "Informational"; errata E-W3b-5: "One planted
slot file disables the whole final-wrap queue (ZS8)"). PLAN §2 lists macOS sandbox/cgroup confinement as out
of scope ("Confinement is documented parity with risc0 (Z4/Z11)").

Branch `sp1int/ZS8` from `sp1-metal-int` @ `5b399a1` (ZS1 merged). Worktree
`/Users/user/zkminer/zk-miner-wt-sp1-ZS8`. Scratch, logs and the measurement script:
`/Users/user/zkminer/scratch/sp1/W4/ZS8/` (`measurements.txt`, `quarantine-run.log`, `os-facts.log`,
`src/copyq.rs`).

## What changed

| File | Change |
|---|---|
| `docs/macos-beta.md` | New section "SP1 on Metal: confinement, quarantine, shared Macs" after "Unsigned beta: quarantine", with three subsections: no confinement on a Mac (what Linux does, what macOS does not, what still applies, what is weaker, what an operator can do); the server binary (signature, quarantine kill, the flag carried by `bundled_server`'s copy, the misleading handshake text); shared Macs (the final-wrap queue in `/private/tmp`, SEC1's hand-off, the socket DoS that SEC1 S2 leaves) |
| `docs/metal-port-notes/SP1-ZS8.md` | this note |

Docs only. No code, `Cargo.toml`, `Cargo.lock`, `dispatcher.rs`, kit script or workflow change, so the
temporary CI skip lines stay as they are. Linux and Windows behaviour is unchanged by construction.
`packaging/macos/README.md` is **not** edited: line 5 still says SP1 is not proven on a Mac, which is true
until ZS6 ships the server, and `check-macos-kit.py` checks that README. The user-facing text is a
hand-off to ZS6 (below). **SEC1's hand-off goes here, not in the SP1 fork.** The fork does what its
module docs say: an unusable queue proves unqueued (`groth16_queue.rs`, "When the queue cannot be used
… proceeds without it"), and that design is upstream's. The fix is the queue directory zk-miner gives
the server, so no fork note or fork change was made.

## Findings (what the docs say, and how each claim was established)

| # | Finding | How established |
|---|---|---|
| F1 | On macOS the SP1 worker and its server run unconfined: `confinement::{confine, is_confined, prepare}` are no-ops off Linux, the shim and its routing are `cfg(target_os = "linux")`, `containment` is Linux-only, and `zkminer-witness-sandbox` is a Linux-only dependency. This is the same as the RISC Zero Metal worker (W11-ON37) and Windows | reading `zkminer-prove-sp1/src/{confinement,main}.rs`, `zkminer-prover/src/{lib,worker}.rs`, `zkminer-prover/Cargo.toml` |
| F2 | What still applies on a Mac: `worker_env` strips `ZKMINER_PRIVATE_KEY`, the remote-prover and dev-mode variables and `DUMP_ELF_OUTPUT`; `process_group(0)` for group kills; verification before submit; SEC1 S2's same-user socket | reading `worker.rs`; SEC1 note |
| F3 | The server binary is `adhoc,linker-signed`, and `spctl` rejects it | **measured** (`codesign -dv`, `spctl -a -t exec -vv`) |
| F4 | A freshly copied server with `com.apple.quarantine` set is SIGKILLed at exec: `--version` exits with 137 after 0.02 s and prints nothing. After `xattr -d` it prints `6.8.1`. Over SSH this is a kill, not the hang the RISC Zero section describes for `zkminer help` | **measured**, macOS 27.2.1 (26B131), SSH session (`quarantine-run.log`); SEC1 measured 137 too |
| F5 | Measurement caveat: a copy that had already run once **without** the flag, and was flagged afterwards, still ran (rc 0). Test quarantine on a fresh copy | **measured** (first attempt, `measurements.txt` item 4) |
| F6 | `std::fs::copy` carries `com.apple.quarantine` to the copy (so does `cp`). `bundled_server::install` uses it and reinstalls only when the bytes differ, so a quarantined shipped server gives a quarantined `~/.sp1/bin/sp1-gpu-server-metal`, and an identical one already installed keeps its flag | **measured** with rustc 1.97.1 (`src/copyq.rs`); `install`/`same_contents` by reading |
| F7 | zk-miner's handshake probe (`metal_capability_of`) reads the SIGKILLed `--capabilities` as `Outcome::Ran { success: false, stderr: "" }` and declines SP1 with "… is not the Metal build of sp1-gpu-server …: it is older than --capabilities ()". So nothing gets claimed, but the text is misleading | by reading `proc.rs` (`try_wait` → `Ran { success: status.success() }`) and `main.rs:1755-1786`; not run, because the worker was not built (disk, below) |
| F8 | SEC1's ZS8 hand-off, precisely: `acquire_in` opens **every** slot path before locking, and any open error (a hard link refused by SEC1 S1, or a file another user made that this user cannot open, such as mode 0000) is returned. `acquire_with` then proves unqueued and warns once. One planted file therefore turns off the whole queue | by reading `groth16_queue.rs` / `host_lock.rs`; the OS facts are **measured** (`os-facts.log`): a mode-000 file cannot be opened by a non-root user, RDWR or RDONLY. The hard-link case is SEC1's test `a_hard_link_in_place_of_a_lock_file_is_refused` |
| F9 | The worse case of the same exposure: slot files are 0666 (`fchmod`), and `flock(LOCK_EX)` succeeds on a read-only descriptor, so another user can **hold** slot 0. `acquire_in` then polls without a time limit (`Ok(false)` resets the error clock), and the wrap waits until a proving deadline, if one is set, makes the dispatcher's watchdog kill the worker. That loses the claim | lock behaviour **measured** (`os-facts.log`: LOCK_EX through a read-only fd of a 0444 file, a second open's LOCK_EX\|LOCK_NB gets EWOULDBLOCK); the loop and the watchdog by reading (`groth16_queue.rs`, `dispatcher.rs` around `ProvingWatchdog::new` in the prove path) |
| F10 | zk-miner sets `SP1_GROTH16_QUEUE_DIR=~/.zkminer/locks` only in the CUDA arm of `gpu_env` (where `drives_cuda_without_visibility_pin`). The Metal arm sets only `SP1_GPU_SERVER_NAME` (ZS1), so a Metal server uses `/private/tmp` today | reading `dispatcher.rs` `gpu_env` |
| F11 | `~/.zkminer/locks` alone is not private: `install.sh` makes `~/.zkminer` with `mkdir -p` (0755 under umask 022), the SP1 queue's `create_dir_all` makes `locks` 0755, and home directories are `drwxr-x---` group `staff`. A `staff` user can therefore reach a 0666 slot file there. (`zkminer run`'s `hold_instance_lock` creates `~/.zkminer` 0700 only when it does not exist yet, and its own `miner.lock` is 0600, so the risc0 beta's lock is not exposed) | **measured**: `mkdir -p` mode, this Mac's home directory mode; reading `install.sh:114`, `run.rs` `hold_instance_lock` |
| F12 | Socket DoS left by SEC1 S2: another user who binds `/tmp/sp1-gpu-server-metal-<id>.sock` first stops this user's server from starting. The peer check stops forgery and input leaks, not this | reading SEC1 S2 and the fork's `transport.rs` |

## Tests and gates

| Gate | Result |
|---|---|
| Measurements F3-F6, F8, F9, F11 | done, logs above. GPU not touched (`--version` only), so no `gpu-run` lock was needed |
| `git diff --check` | clean |
| Build, clippy, fmt, unit tests | **not applicable**: no Rust, script or workflow change. No `cargo` build ran (see disk) |
| Linux / Windows type-check | not applicable (no code); behaviour unchanged by construction |
| Doc consistency | the new section cites only files and functions that exist at `5b399a1` (checked by `grep` while writing): `confinement.rs`, `containment.rs`, `worker_env`, `bundled_server::install`, `metal_capability_of`, `gpu_env`, `install.sh` `place`, the fork's `groth16_queue.rs`/`host_lock.rs`/`transport.rs` |

Disk: `df -g /System/Volumes/Data` showed 15 GiB free at the start (below the 40 GiB rule). This item has no
build, so nothing ran under that rule, and I had no stale target directories of my own. The scratch copies
of the server (3 × 86 MB) and the tiny test binary were deleted after the measurements.

## Verified vs assumed

- **Verified (measured):** F3, F4, F5, F6 (copy semantics), the OS facts under F8, F9 and F11.
- **Verified by reading:** F1, F2, F7, F8's open-all-then-fail path, F9's unbounded poll, F10, F12.
- **Assumed / not run:**
  - The cross-user cases (F8, F9, F12) with a real second account. None exists on this Mac, and creating
    one needs admin (owner step).
  - F7's exact text from a running worker. The worker was not built here.
  - That an unqueued wrap on a one-server Mac causes no out-of-memory in practice. Not measured, and
    the docs say only that it removes a guard.

## Numbers

Measured (all on this M5 Max):

- quarantined server `--version`: exit 137 after 0.02 s, no output
- the same file without the flag: `6.8.1`, rc 0, 0.79 s on first exec

No performance or memory numbers: this item has no performance or memory path.

## Hand-offs

- **ZS4 / ZS3 (whichever adds the SP1 Metal environment to `gpu_env`), for SEC1's ZS8 hand-off:**
  1. In the Metal arm, set `SP1_GROTH16_QUEUE_DIR` to `zkminer_prover_protocol::types::sp1_groth16_queue_dir(home)`,
     unless the operator set it. That is the CUDA arm's rule.
  2. On macOS, create that directory with mode 0700 before the worker starts, and refuse it, or fall back
     to a fresh private directory, if it exists with group or other access. Without step 2, F11 leaves
     F9 open.
  3. Add a test that the Metal SP1 env carries the variable and that the directory is created 0700.

  Optional, owner's call, in the fork: make `acquire_in` skip a slot it cannot open instead of giving up
  the whole queue, and bound the wait. Both are upstream behaviour and not Metal-specific, so they
  are not proposed as fork-gated changes.
- **ZS6 (kit), for the new binary:**
  1. Ship the server as `provers/sp1-gpu-server-metal`.
  2. In `install.sh`, pass it through `place` (which clears the flag) and add it to the post-install
     quarantine check loop.
  3. In the README's manual step, add it to the `xattr -d com.apple.quarantine …` line (the `-dr` form
     already covers it).
  4. `macos-smoke.sh`'s exit 8 must check it too.
  5. Re-sign it ad hoc after any post-link step (SEC1).
  6. Replace README line 5 (Z17), keeping `check-macos-kit.py` in step.
  7. Text the README could take, once SP1 ships: "SP1 jobs run on the GPU too. As with RISC Zero jobs on a
     Mac, the provers are not sandboxed: run zk-miner under its own macOS user account, and do not
     mine on a Mac shared with people you do not trust."
- **ZS6 or ZS1 follow-up (worker message), for F7:** in `metal_capability_of` (and the `--version` check),
  report a quarantined server by name before the generic "not the Metal build" text, as the fork's
  `check_installed_server` does since SEC1 S4 (`getxattr`; no new crate). Add a test with a quarantined
  stand-in script.
- **ZS2:** unchanged by this item: the macOS orphan-server reaper and the server-group footprint cap are
  the remaining Mac-specific parts of "nothing a worker starts outlives it", which Linux gets from
  `containment`.
- **KS1:** the docs name the kill switch as the operator's way to turn SP1 on Metal off where isolation
  matters. The kill switch's name and default (off, D5) are KS1's.

## Shared files (for the merge)

- `docs/macos-beta.md`: one new section inserted after "Unsigned beta: quarantine" (the "Who made the kit"
  bullet) and before "Debug-only environment variables". Additive. ZS6 may also edit this file (kit
  layout and the README's SP1 line). Keep both.
- No `Cargo.toml`, `Cargo.lock`, `dispatcher.rs` or kit script change.

## Owner steps

1. **Second user account (cross-user cases).** On a Mac with a second standard account `other`, with the
   SP1 Metal worker of the merged branch:
   1. As `other`: `touch /private/tmp/.sp1_groth16_slot0.lock; chmod 000 /private/tmp/.sp1_groth16_slot0.lock`
      (if the miner's user has not created it yet). Then run one SP1 Groth16 job as the miner's user. Expect
      the server log line "proving without the host-wide final-wrap queue in /private/tmp" and a proof
      that verifies.
   2. As `other`, hold the lock: `perl -e 'use Fcntl ":flock"; open F, "<", "/private/tmp/.sp1_groth16_slot0.lock"; flock F, LOCK_EX; sleep 3600'`.
      Then run a job. Expect "waiting for one of 1 host-wide final-wrap slot(s)" every 60 s until the
      deadline.
   3. Repeat both after ZS4's 0700 queue directory. Expect no effect from `other`.
2. **Socket.** As `other`: `python3 -c 'import socket; s=socket.socket(socket.AF_UNIX); s.bind("/tmp/sp1-gpu-server-metal-0.sock"); input()'`,
   then start the miner. Expect the server's refusal naming the file, and no claim.
3. **Kit.** After ZS6, on a browser-downloaded kit: `./install.sh`, then
   `xattr -l ~/.sp1/bin/sp1-gpu-server-metal` must list no quarantine line.

## Cleanup at merge

No `target/` was created in this worktree. `/Users/user/zkminer/scratch/sp1/W4/ZS8/` holds only logs and
`src/copyq.rs`.
