# SP1-KS1F: a guard against a stale risc0 pin, and the KS1E leftovers (Wave 8 pre)

The macOS kit KIT-KS1E was built from a branch whose risc0 pin (`81ee699e3`) lacked the M2 NTT fix,
and it failed on an M2. The owner asked for:
- **Task A:** a guard so that a kit with such a pin cannot be built or pass the kit check again;
- **Task B:** six small leftovers: the SP1 worker's server reaper by path, `install.sh`'s `lsof |
  head` under pipefail, the `ZKMINER_INSTALL_LSOF` hook, zkminer's reaper directories, the smoke's
  "for all 1 proofs", and the `sp1-server-prewarm` panic lines.

**Where.** Branch `sp1int/KS1F` from `sp1int/M2FIX` at `10ace4fb` (`sp1-metal-int` `7a9ba86c` plus the
risc0 pin bump `81ee699e3` -> `5ac79f1c9`), worktree `/Users/user/zkminer/zk-miner-wt-sp1-KS1F`.
Its `target/` started as APFS clones of the integration worktree's `debug`, `release` and `sp1`.
Scratch, tools and logs: `/Users/user/zkminer/scratch/sp1/W8pre/KS1F/` and `KIT-KS1F/`.

**What did not change.**
- The SP1 fork (`deps/sp1-metal`, not touched; see "The kit" for the commit the kit's SP1 is from).
- `.github/workflows`: not touched, so the TEMPORARY CI skip lines are as they were.
- No new crate, no `Cargo.toml` or `Cargo.lock` change, no clippy `allow`. Nothing was pushed.

## Commits

| Commit | What |
|---|---|
| `6e8e688f` | macOS kit: refuse a risc0 without the M2 NTT fix (f402661b0) |
| `45f1dcc8` | SP1 worker: reap an orphaned server only from this worker's server path |
| `d765cb2a` | install.sh: no pipe for lsof's path, and no environment hook for lsof |
| `4e2dff64` | zkminer: the orphan reaper's directories are discovery's, not its provers/ |
| `70a4ac11` | macos-smoke.sh: "for the 1 proof", "1 server start" |
| `91bdb20a` | SP1 worker: no default panic output for the SDK build panic it catches |
| this note | SP1-KS1F.md |

## A. The risc0 M2 NTT fix guard

**The rule, in one place.** `scripts/ci/macos-validated.sh` now has:
- `RISC0_M2_NTT_FIX='f402661b09f8abf73ab146da5733f2e5be320fcb'`, hemilabs/risc0's "Metal NTT:
  threadgroup barriers around the 8-lane transposes (M2 fix)". The comment says why: without it
  every multi-pass NTT on an M2 (`applegpu_g14`) is wrong at random elements, so every proof fails
  the NTT self-check.
- `RISC0_KNOWN_BAD_REVS='81ee699e3df4a08e9950f3374571ddeb250e6009'`, the pin before M2FIX.

`assemble-macos.sh` sources that file already; `check-macos-kit.py` reads the two lines from it
(beside itself). There is no opt-in: a later fix that supersedes this one still has it as an
ancestor. A pin that does not (a rebase that rewrote it) must carry an equivalent fix, and then the
variable names that sha (`RELEASE-DEPS.md`).

**assemble-macos.sh** (`risc0_fix_check`). It asks the source cargo really builds from, not a branch
name:
- **git mode** (the default, CI's): the commit `Cargo.lock` resolves `hemilabs/risc0?rev=<the
  Cargo.toml pin>` to (exactly one; the build is `--locked`), looked up in cargo's own git database,
  `$CARGO_HOME/git/db/risc0-*` (a non-shallow one that holds the commit);
- **local mode** (`RISC0_SRC=local`, or `auto` resolved as Makefile.mac does): `HEAD` of the
  `RISC0_DIR` checkout.

Then `git merge-base --is-ancestor <fix> <commit>`. Any other answer fails the build with the
commit, the source, the fix's sha and why ("every proof of such a kit fails on an Apple M2").

- **Fail closed.** No commit, no such commit in the database, a shallow clone, no checkout: "cannot
  read the history of risc0 … so cannot tell whether it has the M2 NTT fix …: refusing".
- **When.** Before the build, so a stale pin fails at once rather than after the build. In git mode
  a commit cargo has not fetched yet (a fresh CI runner) is left to the second check. Again after
  the build, mandatory (also with `ASSEMBLE_SKIP_BUILD=1` and before `ASSEMBLE_BUILD_ONLY=1` stops).
- **Recorded.** BUILDINFO gets `risc0_m2_ntt_fix=<full sha> ok`. The script also refuses to write a
  `risc0_rev` other than the commit the check passed for.
- Small fix on the way: the BUILDINFO local-mode block now follows the resolved mode (`auto` that
  resolved to local was recorded as git before).

**check-macos-kit.py** rejects a kit when:
- BUILDINFO has no `risc0_m2_ntt_fix=<RISC0_M2_NTT_FIX> ok` (a kit from before this check, or a
  hand-made one), or the line names another commit;
- `risc0_rev` is in `RISC0_KNOWN_BAD_REVS`, even if the line is there (a forged one).

KIT-M2FIX (good pin, built before this check) and KIT-KS1E (`81ee699e3`) are both rejected now, the
first for the missing line, the second for both reasons.

**Docs.** `RELEASE-DEPS.md` has the rule; `docs/macos-beta.md` (build step 1) and `docs/ci-macos.md`
(the kit check) say so. `test-assemble-macos.sh`'s fake repo now carries `Cargo.lock` (its cases
need `CARGO_HOME` to be the build's; that test was not run, see below).

## B1. The SP1 worker's server reaper: by path

`macos_procs::is_orphaned_server` matched a leftover `sp1-gpu-server*` by name and user only. KS1E's
live run saw it end decoy C, a same-named orphan from another directory.

**Now** (`reap_orphaned_servers(name_prefix, server, …)`, called from `main.rs` with
`warmup::server_path()`, i.e. `~/.sp1/bin/sp1-gpu-server-metal`, where the SDK starts it):
- **Path.** The executable (`proc_pidpath`, links resolved) must be that server (also resolved;
  kept as it is when it cannot be). A process whose path cannot be read is never ended.
- Still this user's, a child of launchd (ppid 1), not a zombie; its helper goes with it, as before.
- A same-named orphan elsewhere is left alone, with an info line naming both paths. It also counts
  as a server that may hold the socket, so the socket stays: it may be listening on the same
  `/tmp` path. zkminer's own reaper or the user ends such a process; this worker does not.
- Without `$HOME` (no server path) nothing is reaped, with a warning.

## B2. install.sh: `lsof | sed | head -1` under pipefail

`exe=$(lsof … | sed -n 's/^n//p' | head -1) || exe=`. When head exits after its line, sed's next
write gets SIGPIPE, pipefail fails the pipeline, and `|| exe=` threw away the path that had been
read. The process was then listed as "path unknown" and refused. Shown with lsof-like output
of 20,000 lines: the old line gave `[]` three times out of three, the new one `[/real/path]`.

**Now:** lsof's output is captured first (`|| out=` on failure), and its first `n<path>` line is
read in a `while read` loop from a here-string, with no pipe. Two more pipelines of the same kind
became here-strings: `sp1_status` (`sed -n "/^key=/{s///p;q;}" <<<"$2"`; a failure there would have
ended the script under `set -e`) and the "path unknown" test (`grep -q … <<<"$busy"`).

## B3. ZKMINER_INSTALL_LSOF: gone from the shipped installer

`lsof_bin=/usr/sbin/lsof`, with no variable. The kit test now makes its own copy of the kit, edits
that one line to `lsof_bin=$KIT_TEST_LSOF`, redoes `SHA256SUMS` (install.sh checks it first), and runs
the lsof cases through the copy. This is the simplest design that keeps every case. A user's
environment cannot redirect lsof: the kit test runs the shipped install.sh with
`ZKMINER_INSTALL_LSOF` set to the failing stub, and it still reads the stand-in's path with the real
lsof and installs.

## B4. zkminer's reaper directories: narrowed

KS1E's `install_dirs` took the configured search dirs, `~/.zkminer/provers`, this executable's
directory **and its `provers/`**, a configured SP1 binary's directory, and `~/.sp1/bin`. The stated
rule (module docs, KS1E section 3) is "where this miner looks for its workers, plus the server's
home". Discovery (`discover_workers`) looks in the configured dirs, `~/.zkminer/provers`, the
executable's directory and `$PATH`, never in `<exe dir>/provers`. A worker this miner started can
therefore not run from there.

**Decision: narrow.** `<exe dir>/provers` is dropped, so the set is discovery's directories exactly
plus `~/.sp1/bin`. `$PATH` stays out: it is discovery's last resort and far too broad a place to end
processes in. KS1E's note says so in section 3. New test:
`the_install_dirs_are_where_discovery_looks_and_no_more`.

## B5. "for all 1 proofs"

The text is produced by `scripts/ci/macos-smoke.sh` (`sp1_settings`), not by the worker. Now:
- "for the 1 proof" after one proof, "for all N proofs" otherwise (also in the "unknown" line);
- "1 server start" / "N server starts" instead of "server start(s)".

`docs/macos-beta.md` and the kit test's 6i (a new one-proof case) match.

The smoke's own SP1 step runs the worker's `--benchmark`, which proves the ten benchmark programs.
So the real smoke prints "for all 10 proofs (1 server start: …)". The one-proof line is covered by
the kit test's stand-in.

## B6. The `sp1-server-prewarm` panic lines

**Where it comes from.** `sp1-sdk`'s `blocking/cuda/builder.rs:117`,
`cuda_prover.expect("Failed to create the CUDA prover impl")`, in the fork. It panics when the
server it just started is gone before the client connects: the prewarm given up for a warm-up or a
respawn ends it (`Prewarm::abandon` -> `end_server_processes`), or it died at start. In KS1R's
`c4-bench-1.plain` (`W7/KS1R/logs`):
- the three lines "thread 'sp1-server-prewarm' panicked at …/builder.rs:117:48: Failed to create the
  CUDA prover impl: …" and "note: run with `RUST_BACKTRACE=1` …";
- then the worker's own INFO line "SP1 server prewarm given up on while its server started (…)",
  which has the same text.

`build_prover` already caught the panic (`catch_unwind`), and the prewarm thread has a second
catch. Nothing crashed. The three lines were the default panic hook's, printed before the unwind,
and the miner relays them as WARN.

**Fixed on our side, the fork unchanged.** `build_prover` installs, once, a panic hook that:
- prints nothing for a panic on a thread that is inside the SDK's `build()` call (a thread-local
  flag set around it) and records the panic's place instead. The error then carries it: "…: Failed
  to create the CUDA prover impl: … (panicked at …/builder.rs:117:48). …". Nothing is lost.
- hands every other panic, on any thread or outside that call, to the hook that was there before
  (the default one), unchanged.

This is all `std`. Test: a child process panics once inside the window (quiet; text and place in
the detail) and once outside it (still printed).

## Verification

All on the M5 Max (36 GiB), 2026-12-02. Every zkminer, install.sh, worker, smoke and kit-test run used
a scratch HOME under `scratch/sp1/W8pre/KS1F/` (checked by each tool before it runs). Every config
had `rpc_url = "http://127.0.0.1:9"`. The real `~/.sp1/circuits` and `~/.risc0/extensions` were
symlinked read-only into the verify HOME. The real `~/.cargo` was only read: cargo's git database,
by the guard; builds used it as `CARGO_HOME`, offline.

| Check | Result |
|---|---|
| `cargo test -p zkminer-prover --lib sp1_orphans` | **6 passed** (5 before, plus 1 new). `KS1F/logs/test-prover-orphans.log` |
| `cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1 -- --test-threads=1` (all, `gpu-run --light`) | **229 passed, 0 failed, 3 ignored** of 232 (KS1E's 228 plus 4 new: `a_path_is_resolved_or_kept_as_it_is`, 3 in `ks1f_build_panic_tests`; the orphan-server tests changed). `test-sp1-worker-all.log` |
| `cargo clippy -p zkminer-prover --lib --tests`; `-p zkminer-prove-sp1 --bin zkminer-prove-sp1 --tests` | rc 0 both. No warning in a changed line: the prover's 72 warning lines are elsewhere, and so are the worker's 41 (one in `main.rs`, `is_sp1_executor_runner_comm` never used, from 2026-11-01). `clippy-prover.log`, `clippy-sp1.log` |
| rustfmt | `sp1_orphans.rs`, `macos_procs.rs` clean. `main.rs`: the same 16 differences as at `10ace4fb`, none in a changed line (the crate has older formatting debt in `main.rs`, `warmup.rs` and `windows_tuning.rs`, left alone) |
| `bash -n` on every changed script, `python3 -m py_compile` on the checker | ok |
| The guard on a throw-away copy pinned at `81ee699e3`, without `ASSEMBLE_SKIP_BUILD` | refused before any build, rc 1: "risc0 81ee699e3… (RISC0_SRC=git, ~/.cargo/git/db/risc0-2889eb738d2534f6) does not contain hemilabs/risc0 f402661b0…, the Metal NTT barrier fix …". `KS1F/logs/guard-prefix-pin.log` |
| The deps/risc0 checkout (`0b5f8f0b5`, another branch) as `RISC0_SRC=local` | refused the same way (by hand) |

### The kit (KIT-KS1F)

`KIT-KS1F/dist/zkminer-0.1.0-macos-arm64.tar.gz`, 172,267,327 B, sha256
**`416d6b68338122ccf6afb1b74142b9da67551c8485f4f3640dda9c525638a38a`**. BUILDINFO:
`commit=91bdb20a…`, `commit_dirty=no`, `risc0_rev=5ac79f1c9…`, `risc0_src=git`,
`risc0_m2_ntt_fix=f402661b09f8abf73ab146da5733f2e5be320fcb ok`, `sp1_rev=78880d565…`, `sp1_src=local`
(`KIT-KS1F/logs/BUILDINFO`). Assemble's log shows the check passing twice, before and after the
build step (`logs/package-1.log`).

**How it was built.** A full kit build was not possible within the 40 GiB floor (49 GiB free at the
start). KIT-M2FIX's build tree is gone, and a fresh server build needs tens of GB. So:
- Built here with the kit's settings (`ASSEMBLE_ENV_ONLY=1` for the rustflags and Metal wrapper, then
  `tools/build.sh cli|sp1worker`, scratch HOME): the two binaries KS1F changes, `zkminer` and
  `zkminer-prove-sp1` (Makefile.mac `mac-build-sp1-worker`: link check, stamp).
- Taken from KIT-M2FIX's kit (`tools/place-reused.sh`, its SHA256SUMS checked):
  - `zkminer-prove-risc0-metal`: built at `10ace4fb`, and nothing it is built from changed since
    (`git diff 10ace4fb..HEAD -- crates/zkminer-prove-risc0 crates/zkminer-prover-protocol
    Cargo.toml Cargo.lock` is empty);
  - `sp1-gpu-server-metal`: the fork is unchanged.
  - Then `assemble-macos.sh` with `ASSEMBLE_SKIP_BUILD=1 KIT_SP1=1 AOT_ARCHES=none`, which ran every
    check on them.
- **The SP1 tree.** `deps/sp1-metal` has moved to `a9564320b` since KIT-M2FIX. That is one commit
  after `78880d565`, and it changes only `sp1-gpu/docs/metal-port/PLAN.md`. The reused server names
  `78880d565`, and assemble requires one tree for the worker and the server. So the worker was built
  from `KIT-KS1F/sp1-78880`, a `git clone --shared` of the fork checked out at `78880d565`. The fork
  itself was only read.

| Binary | sha256 (KIT-KS1F) | KIT-M2FIX |
|---|---|---|
| `zkminer` | `b1f96897…` | `c88ec392…` (changed: zkminer's reaper) |
| `provers/zkminer-prove-sp1` | `8219a18e…` | `b5d5c774…` (changed: B1, B6) |
| `provers/zkminer-prove-risc0-metal` | `2550fff0…` | identical (reused) |
| `provers/sp1-gpu-server-metal` | `8da07cc4…` | identical (reused) |

| Kit check | Result |
|---|---|
| `check-macos-kit.py --version 0.1.0 --commit 91bdb20a…` | ok (`logs/check-macos-kit.log`) |
| `check-macos-kit.py --require-validated --require-sp1-pin 78880d565…` | 1 failure, `sp1_src=local` (a release builds SP1 from git). The same as KIT-M2FIX's log; nothing else (`logs/check-macos-kit-pin.log`) |
| `check-macos-release.sh` | ok (`logs/check-macos-release.log`) |
| `test-check-macos-kit.sh <kit> 91bdb20a…` | **25 passed, 0 failed** (4a-4d new: the line present; rejected for `risc0_rev=81ee699e3` with the line kept, for the line naming another commit, and without the line). `logs/test-check-macos-kit.log` |
| `test-macos-kit-sp1.sh <kit> <server> <worker>` (`gpu-run --light`, scratch HOME, TMPDIR in scratch, `SP1_TEST_TREE=sp1-78880`) | **95 passed, 0 failed, none skipped** (KS1E: 83). `logs/test-macos-kit-sp1.log` |

The 12 new kit-test cases:

| Case | What |
|---|---|
| 1 | BUILDINFO `risc0_rev` = the pin and `risc0_m2_ntt_fix=<fix> ok` |
| 3i | the pin moved to the fix's parent (`4d64956f9`): refused, "does not contain hemilabs/risc0 f402661b0…" |
| 3j | the pin moved to `81ee699e3` (KIT_SP1=1): refused the same way |
| 3k | a commit cargo's database does not have: refused, "cannot read the history of risc0 0123456789abcdef…" |
| 3l | `RISC0_SRC=local`, `RISC0_DIR` a bare clone at the fix's parent: refused |
| 3m | `RISC0_SRC=local` at the pin: packaged, `risc0_rev` = the pin, line ok |
| 3n | `RISC0_SRC=local` without a checkout: refused, "cannot read the history of risc0 (no commit)" |
| 4j, 4k | check-macos-kit.py: `risc0_rev=81ee699e3`; no line |
| 5k | the shipped install.sh ignores `ZKMINER_INSTALL_LSOF` (installs, no "path unknown") and has `lsof_bin=/usr/sbin/lsof` |
| 5k | lsof output past a pipe's buffer (the real answer, then 20,000 lines): first path used, installed |
| 6i | one SP1 proof: "SP1 setting: 2^28 for the 1 proof (1 server start: …)"; the 3-proof case now "(1 server start: …)" |

### Install and smoke in a fresh HOME (`KS1F/verify/`)

`tools/install-smoke.sh`, `reap-live.sh`, `smoke.sh`; logs in `verify/logs/`.
- **Download and install.** The kit was copied with its `SHA256SUMS` and marked quarantined, as a
  browser leaves it. `shasum -c` OK, unpacked. `./install.sh` under `env -i` (no `ZKMINER_*`/`SP1_*`
  variable): rc 0, "SP1 on Metal is on by default". `zkminer init`, then `rpc_url` set to
  `http://127.0.0.1:9`.
- **First smoke attempt: refused, as designed.** A decoy `sp1-gpu-server-metal` (cc-built sleeper)
  was left running in another directory for B1. The smoke refused with exit 10 ("zkminer processes
  of this user are running (2681 sp1-gpu-server-)": ZS11's rule). The decoy was untouched. So B1 was
  checked on its own instead, and the smoke re-run without decoys.
- **B1 live** (`reap-live.sh`, `logs/10-reap-live.log`). Two orphans (ppid 1) named
  `sp1-gpu-server-metal`:
  - D, from `verify/decoy/`;
  - O, from this install's `~/.sp1/bin/sp1-gpu-server-metal`: the real server was moved aside for
    O's start and put back by rename, as an upgrade does.

  The installed `zkminer-prove-sp1` was started as the dispatcher starts it (no argument, stdin at
  EOF). Its reaper:
  - "reaping orphaned sp1-gpu-server-metal pid 3143 (ppid 1) …": O, which was gone afterwards;
  - "leaving orphaned sp1-gpu-server-metal pid 3139 alone: it runs from …/verify/decoy/…, not from
    this worker's server …/homes/fresh/.sp1/bin/sp1-gpu-server-metal": D, still running afterwards.

  O's path was read as the install path even though its file had been replaced by rename. The
  worker then ended at the EOF. No process of the HOME was left.
- **Smoke** (`tools/macos-smoke.sh --sp1`, `gpu-run --huge --no-budget`, `logs/20-smoke.log`):
  - launches ok: the server reports `commit=78880d565…`, `backend=metal`;
  - RISC Zero fibonacci: STARK 0.28 s, Groth16 wrap 2.36 s, verified;
  - SP1: the first try was refused for memory (21.73 GiB free, 23.49 needed, just after the RISC
    Zero proof); after a 5 s wait it ran. zkop-mix 17.49 s, sha256-chain 67.85 s;
  - **"SP1 setting: 2^27 for all 10 proofs (1 server start: chosen from the memory available now)"**:
    the new singular "1 server start". The worker benchmark always runs ten proofs, so "for the 1
    proof" cannot appear here (B5);
  - SP1 wall 197 s, **"RESULT: ok, RISC Zero and SP1 (exit 0)"**. No process of the HOME left.

## Not done, and open

- **No full kit build from source.** The risc0 worker and the SP1 server are KIT-M2FIX's binaries
  (unchanged sources; see "How it was built"). The guard's post-build check ran on the packaging
  step. Its pre-build refusal was shown on a throw-away copy and in the kit test, not inside a full
  build.
- **B6 not seen live.** No run here took the path that prints the prewarm panic (a respawn or a
  warm-up during a prewarm). It is covered by the hook's unit test, with a real panic in a child
  process.
- **Not run:** `scripts/ci/test-assemble-macos.sh`, which needs an SDK build of the worker and CLI.
  Its only change is `Cargo.lock` in its fake repo. Also not run: Linux and Windows type-checks of
  the worker. The panic hook is plain `std` on every platform; `sp1_orphans` and `macos_procs` are
  macOS-only.
- **Same-named orphans of another install** are now left by the SP1 worker. While one runs, the
  worker keeps the `/tmp` socket in place, so it costs at most one refused connect once that
  orphan exits. zkminer's reaper also leaves them, being another install's. The user ends them;
  `install.sh` names them when they run from its own install.
- **A CI runner's cargo cache.** In git mode the guard needs the commit's full history in
  `$CARGO_HOME/git/db`. Cargo fetches it full by default; a shallow fetch (an unstable cargo
  option) would make the guard refuse the build, which is the intended fail-closed outcome, not a
  pass.

## Cleanup and disk

- **Deleted:** the worktree's `target/` (APFS clones plus this item's builds), the verify HOME
  `verify/homes/fresh` (its `.risc0/extensions` and `.sp1/circuits` symlinks removed first; the real
  ones intact) and its TMPDIR, the kit-test HOME and TMPDIRs, the unpacked download, and the guard's
  throw-away copy.
- **Kept:** `KIT-KS1F/` (`tools/`, `logs/`, `build-record/`, `dist/`, `binaries.sha256`, `reuse/`,
  `sp1-78880/`) and `KS1F/` (`logs/`, `buildhome/zkminer/env.sh`, `verify/tools`, `verify/logs`,
  `verify/src`, `verify/decoy`).
- No process of this item is left.
- Free on `/`: 49 GiB at the start; lowest 43 GiB (while the debug test and clippy builds were in
  `target/`, before it was deleted for the kit builds, whose lowest was 46 GiB); 48 GiB at the end.
