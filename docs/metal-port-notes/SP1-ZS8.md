# SP1-ZS8: SP1 on Metal, confinement and quarantine documentation (Wave 4)

PLAN row (`deps/sp1-metal/sp1-gpu/docs/metal-port/PLAN.md` §6 W4): "Z4/Z11 documentation: no confinement or
sandbox on Mac (parity with risc0); unsigned-beta quarantine notes for the new binary." No dependency. Extra
input: SEC1's hand-off to ZS8 (`notes/SEC1.md` "Hand-offs" and "Informational"; errata E-W3b-5: "One planted
slot file disables the whole final-wrap queue (ZS8)"). PLAN §2 lists macOS sandbox/cgroup confinement as out
of scope ("Confinement is documented parity with risc0 (Z4/Z11)").

Branch `sp1int/ZS8` from `sp1-metal-int` @ `5b399a1` (ZS1 merged). Worktree
`/Users/user/zkminer/zk-miner-wt-sp1-ZS8`. Scratch, logs and the measurement script:
`/Users/user/zkminer/scratch/sp1/W4/ZS8/` (`measurements.txt`, `quarantine-run.log`, `os-facts.log`,
`src/copyq.rs`; fix round 1: `r1-quarantine/quarantine-r1.log`, `r1-procargs/`).

## What changed

| File | Change |
|---|---|
| `docs/macos-beta.md` | New section "SP1 on Metal: confinement, quarantine, shared Macs" after "Unsigned beta: quarantine", with three subsections: no confinement on a Mac (what Linux does, what macOS does not, what still applies, what is weaker, what an operator can do); the server binary (signature, quarantine kill, the flag carried by `bundled_server`'s copy, what the worker does with a quarantined server); shared Macs (the final-wrap queue in `/private/tmp`, SEC1's hand-off, the socket DoS that SEC1 S2 leaves) |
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
| F2 | What still applies on a Mac: `worker_env` strips `ZKMINER_PRIVATE_KEY`, the remote-prover and dev-mode variables and `DUMP_ELF_OUTPUT`; `process_group(0)` for group kills; verification before submit; SEC1 S2's same-user socket. The `worker_env` strip keeps the key out of a guest's and the server's own environment only; it does **not** protect the key from an escaped guest (F13) | reading `worker.rs`; SEC1 note |
| F3 | The server binary is `adhoc,linker-signed`, and `spctl` rejects it | **measured** (`codesign -dv`, `spctl -a -t exec -vv`) |
| F4 | A freshly copied server with `com.apple.quarantine` set is SIGKILLed at exec: `--version` dies of signal 9 (shell exit 137) and prints nothing on stdout or stderr. The time to the kill varies (0.02 s in the first run, 1.07 s in fix round 1, 1.05 s in a reviewer's run), so the docs give no fixed time. After `xattr -d` it prints `6.8.1`. Over SSH this is a kill, not the hang the RISC Zero section describes for `zkminer help` | **measured**, macOS 27.2.1 (26B131), SSH session. The log that shows the exit status is `r1-quarantine/quarantine-r1.log` (Python `subprocess`: `returncode=-9`, `stdout=b''`, `stderr=b''`). The first run's `quarantine-run.log` shows only `/usr/bin/time`'s own rc=1 and "command terminated abnormally", not 137. SEC1 and two reviewers measured 137 too |
| F5 | Measurement caveat: a copy that had already run once **without** the flag, and was flagged afterwards, still ran (rc 0). Test quarantine on a fresh copy | **measured** (first attempt, `measurements.txt` item 4) |
| F6 | `std::fs::copy` carries `com.apple.quarantine` to the copy (so does `cp`). `bundled_server::install` uses it and reinstalls only when the bytes differ, so a quarantined shipped server gives a quarantined `~/.sp1/bin/sp1-gpu-server-metal`, and an identical one already installed keeps its flag | **measured** with rustc 1.97.1 (`src/copyq.rs`); `install`/`same_contents` by reading |
| F7 | **Corrected in fix round 1.** A quarantined server never reaches `--capabilities` (`metal_capability_of`). `sp1_usability` runs `probe_server_version` first, and `--capabilities` only in the `Outcome::Ran { success: true }` arm. The SIGKILLed `--version` is `Ran { success: false, stderr: "" }`, which is not a loader error, so that arm warns ("… --version exited non-zero without a loader error; leaving the verdict to the SDK's own version check and re-download: ") and returns `Ok(())`: **SP1 stays advertised**. The failure comes at `build_prover` (via `get_prover!` on Benchmark or Prove), where `server_needs_no_download` runs before the SDK and returns "… reports version "", not "6.8.1"; the SDK would download another, and this worker has no network to: install the one this release ships". The fork's `check_installed_server`, which names the quarantine, is therefore not reached. If no benchmark built the prover first, this happens on the first Prove after a claim, and the claim is lost. The first version of this note said the worker declines at the handshake; that was wrong | by reading `main.rs` `sp1_usability` (the `--version` match), `server_needs_no_download`, `build_prover`; `proc.rs` (a signal-killed child is `Ran { success: status.success() }`). The input (signal 9, empty stdout and stderr) is measured (F4). Not run end to end, because the worker was not built (disk, below) |
| F8 | SEC1's ZS8 hand-off, precisely: `acquire_in` opens **every** slot path before locking, and any open error (a hard link refused by SEC1 S1, or a file another user made that this user cannot open, such as mode 0000) is returned. `acquire_with` then proves unqueued and warns once. One planted file therefore turns off the whole queue | by reading `groth16_queue.rs` / `host_lock.rs`; the OS facts are **measured** (`os-facts.log`): a mode-000 file cannot be opened by a non-root user, RDWR or RDONLY. The hard-link case is SEC1's test `a_hard_link_in_place_of_a_lock_file_is_refused` |
| F9 | The worse case of the same exposure: slot files are 0666 (`fchmod`), and `flock(LOCK_EX)` succeeds on a read-only descriptor, so another user can **hold** slot 0. `acquire_in` then polls without a time limit (`Ok(false)` resets the error clock), and the wrap waits until a proving deadline, if one is set, makes the dispatcher's watchdog kill the worker. That loses the claim | lock behaviour **measured** (`os-facts.log`: LOCK_EX through a read-only fd of a 0444 file, a second open's LOCK_EX\|LOCK_NB gets EWOULDBLOCK); the loop and the watchdog by reading (`groth16_queue.rs`, `dispatcher.rs` around `ProvingWatchdog::new` in the prove path) |
| F10 | zk-miner sets `SP1_GROTH16_QUEUE_DIR=~/.zkminer/locks` in the CUDA arm of `gpu_env` and in the ROCm/Intel SP1 arm (`matches!(gpu_tag, "rocm" \| "intel")`), unless the operator set it. Only the Metal arm lacks it: it sets only `SP1_GPU_SERVER_NAME` (ZS1), so a Metal server uses `/private/tmp` today. (The first version said "only the CUDA arm"; corrected in fix round 1) | reading `dispatcher.rs` `gpu_env` (the two `SP1_QUEUE_DIR_ENV` inserts) |
| F11 | `~/.zkminer/locks` alone is not private: `install.sh` makes `~/.zkminer` with `mkdir -p` (0755 under umask 022), the SP1 queue's `create_dir_all` makes `locks` 0755, and home directories are `drwxr-x---` group `staff`. A `staff` user can therefore reach a 0666 slot file there. (`zkminer run`'s `hold_instance_lock` creates `~/.zkminer` 0700 only when it does not exist yet, and its own `miner.lock` is 0600, so the risc0 beta's lock is not exposed) | **measured**: `mkdir -p` mode, this Mac's home directory mode; reading `install.sh:114`, `run.rs` `hold_instance_lock` |
| F13 | On macOS any process of the miner's user can read the miner's (and the worker's) **starting** environment through `sysctl` `KERN_PROCARGS2` / `ps -E`, without root, for a non-platform binary such as zkminer. `unsetenv`/`remove_var` does not erase it. So `ZKMINER_PRIVATE_KEY` is as reachable by an escaped guest as a key file in the user's home. The only real isolations are a dedicated account (holding only this miner and a key with mining funds) and the kill switch. The first version of the docs advised the env variable as a protection; removed in fix round 1. There is no `remove_var` of the key in `crates/`, and adding one would not help | **measured** (fix round 1, `r1-procargs/`): a `cc`-built, ad hoc linker-signed test binary started with `ZS8_PROBE_SECRET=s3cr3t-probe` called `unsetenv` on it and slept; `ps -E -ww -p <pid>` from another process of the same user still showed `ZS8_PROBE_SECRET=s3cr3t-probe`. A reviewer measured the same through `sysctl {CTL_KERN, KERN_PROCARGS2, pid}` from Python, and found Apple platform binaries (`/bin/cat`) do not expose it |
| F14 | The final-wrap queue has `max(1, hw.memsize / 48 GiB)` slots, so to block the wrap an attacker must hold **every** slot: one on a Mac below 96 GB, two or more above | reading the fork's `groth16_queue.rs` `default_slots` (`BYTES_PER_DEFAULT_SLOT = 48 << 30`) |
| F15 | The manual workaround needs `chmod 700`: `mkdir -m 700 -p` leaves an existing 0755 `locks` directory at 0755 (the queue's `create_dir_all` makes it 0755 when an earlier run set `SP1_GROTH16_QUEUE_DIR`) | measured by a reviewer (`review-tests-r1/h`); the docs now give `mkdir -p`, `chmod 700`, `ls -ld` |
| F12 | Socket DoS left by SEC1 S2: another user who binds `/tmp/sp1-gpu-server-metal-<id>.sock` first stops this user's server from starting. The peer check stops forgery and input leaks, not this | reading SEC1 S2 and the fork's `transport.rs` |

## Tests and gates

| Gate | Result |
|---|---|
| Measurements F3-F6, F8, F9, F11 | done, logs above. GPU not touched (`--version` only), so no `gpu-run` lock was needed |
| Fix round 1 measurements (F4 rerun, F13) | done, `r1-quarantine/quarantine-r1.log`, `r1-procargs/procargs.log`; `--version` only, GPU not touched |
| `git diff --check` | clean |
| Build, clippy, fmt, unit tests | **not applicable**: no Rust, script or workflow change. No `cargo` build ran (see disk) |
| Linux / Windows type-check | not applicable (no code); behaviour unchanged by construction |
| Doc consistency | the new section cites only files and functions that exist at `5b399a1` (checked by `grep` while writing): `confinement.rs`, `containment.rs`, `worker_env`, `bundled_server::install`, `metal_capability_of`, `gpu_env`, `install.sh` `place`, the fork's `groth16_queue.rs`/`host_lock.rs`/`transport.rs` |

Disk: `df -g /System/Volumes/Data` showed 15 GiB free at the start (below the 40 GiB rule). This item has no
build, so nothing ran under that rule, and I had no stale target directories of my own. The scratch copies
of the server (3 × 86 MB) and the tiny test binary were deleted after the measurements.

## Verified vs assumed

- **Verified (measured):** F3, F4, F5, F6 (copy semantics), the OS facts under F8, F9 and F11, F13; F15 by a reviewer.
- **Verified by reading:** F1, F2, F7, F8's open-all-then-fail path, F9's unbounded poll, F10, F12, F14.
- **Taken from another item's measurement:** the Groth16 helper's `--prepare` peak in the docs, 11.8 GiB
  `phys_footprint` (W3 V6: 11.84 / 11.85 GiB, 9.6 s cold). The first version gave the plan's Linux
  figure (about 14 GB); corrected in fix round 1.
- **Assumed / not run:**
  - The cross-user cases (F8, F9, F12) with a real second account. None exists on this Mac, and creating
    one needs admin (owner step).
  - F7's exact warning and error text from a running worker, and that the first failure is on a Prove
    rather than a Benchmark in practice. The worker was not built here.
  - That an unqueued wrap on a one-server Mac causes no out-of-memory in practice. Not measured, and
    the docs say only that it removes a guard.

## Numbers

Measured (all on this M5 Max):

- quarantined server `--version`: signal 9 (exit 137), no output; 0.02 s in the first run, 1.07 s in
  fix round 1 (the time varies, so the docs name none)
- the same file without the flag: `6.8.1`, rc 0, 0.79 s on first exec (first run), 0.03 s (fix round 1)

No performance or memory numbers: this item has no performance or memory path.

## Hand-offs

- **ZS4 / ZS3 (whichever adds the SP1 Metal environment to `gpu_env`), for SEC1's ZS8 hand-off:**
  1. In the Metal arm, set `SP1_GROTH16_QUEUE_DIR` to `zkminer_prover_protocol::types::sp1_groth16_queue_dir(home)`,
     unless the operator set it. That is the rule of the CUDA and ROCm/Intel arms.
  2. On macOS, create that directory with mode 0700 before the worker starts. A directory that already
     exists keeps its mode under `create_dir_all` or `mkdir -p`, so check it: refuse it, or fall back to
     a fresh private directory, if it has group or other access (an earlier run with the variable set
     leaves it 0755). Without step 2, F11 leaves F9 open.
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
- **ZS6 or ZS1 follow-up (worker), for F7 (retargeted in fix round 1):**
  1. In `sp1_usability`'s `Outcome::Ran { success: false, .. }` arm for `--version`, on macOS, check the
     server for `com.apple.quarantine` (`getxattr`, as the fork's `check_installed_server` does since
     SEC1 S4; no new crate) and **decline** SP1 at the handshake with a message that names the
     quarantine and the `xattr -d com.apple.quarantine <path>` fix. Today that arm warns and keeps SP1
     advertised. `metal_capability_of` is never reached for a quarantined server and needs no change.
  2. In `server_needs_no_download`, name the quarantine the same way instead of `reports version ""`.
  3. Test: a quarantined stand-in (a script or tiny binary carrying the attribute, so exec is killed
     with no output) must make `sp1_usability` decline; the existing non-loader `Ran { success: false }`
     case without the attribute must still stay advertised.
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
      deadline. (One slot below 96 GB of RAM; on a larger Mac, hold every slot, F14.)
   3. Repeat both after ZS4's 0700 queue directory. Expect no effect from `other`.
2. **Socket.** As `other`: `python3 -c 'import socket; s=socket.socket(socket.AF_UNIX); s.bind("/tmp/sp1-gpu-server-metal-0.sock"); input()'`,
   then start the miner. Expect the server's refusal naming the file, and no claim.
3. **Key exposure (optional, any Mac).** Start the miner with `ZKMINER_PRIVATE_KEY` set to a throwaway
   test key, then as the same user run `ps -E -ww -p $(pgrep -x zkminer)`: expect the variable to be
   listed (F13). As `other`, expect the same command not to show it (not measured: no second account here).
4. **Kit.** After ZS6, on a browser-downloaded kit: `./install.sh`, then
   `xattr -l ~/.sp1/bin/sp1-gpu-server-metal` must list no quarantine line.

## Fix round 1

Reviewer findings and what was done (all in `docs/macos-beta.md` and this note; still docs only):

- **Major, key protection:** the docs no longer present `ZKMINER_PRIVATE_KEY` as protection from an
  escaped guest. "What is weaker than Linux" now covers the miner's own environment (F13, measured),
  "What still applies" says what the `worker_env` strip does and does not do, and "What an operator can
  do" names the two real isolations: a dedicated account, or the kill switch.
- **Major (two reviewers), quarantined-server path:** "What the user sees" and F7 rewritten: SP1 stays
  advertised, the failure is at prover build with the "reports version" text, possibly after a claim.
  The false "claims nothing it cannot prove" line is gone. Hand-off retargeted to `sp1_usability`'s
  `--version` arm and `server_needs_no_download`.
- **Minor:** queue env set by the ROCm/Intel arm too (doc, F10, hand-off step 1); manual workaround
  with `chmod 700` and `ls -ld` (doc, F15, hand-off step 2); "hold every slot" (doc, F14, owner step);
  exit status cited from a log that contains it, and no fixed time to the kill (F4,
  `r1-quarantine/quarantine-r1.log`); `--prepare` peak is the Mac measurement (11.8 GiB, W3 V6).
- Merge: `sp1-metal-int` had not moved (still `5b399a1`), so no merge was needed.

## Cleanup at merge

No `target/` was created in this worktree. `/Users/user/zkminer/scratch/sp1/W4/ZS8/` holds only logs,
`src/copyq.rs`, `r1-procargs/src/sleeper.c` and the reviewers' folders; the server copies and test
binaries were deleted.
