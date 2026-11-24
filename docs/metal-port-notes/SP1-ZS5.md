# SP1-ZS5: SP1 guests, Makefile.mac SP1 targets and Go, one SP1 pin

SP1 Metal port, Wave 4, item ZS5 (hemilabs/sp1 `sp1-gpu/docs/metal-port/PLAN.md` §6 W4):

> Z16 guests from prebuilt files or CI artifacts (D4, P1-ELF) via `ZKMINER_SP1_GUESTS_DIR`, Z18
> `Makefile.mac` SP1 targets plus Go (native gnark cgo static lib, CoreFoundation and Security), Z22
> second SP1 pin in `zkminer-cli/Cargo.toml:41`.

Errata applied: E-W0-5 (Go is required to build the server), E-W0-9 (26.0 minimum for the `cc` and
cgo objects and the Rust link, from `ZKMINER_MACOS_MIN`, never `MACOSX_DEPLOYMENT_TARGET`; the gate,
"zero deployment-target warnings in the server link", is implemented since fix round 1 as "no object
newer than the minimum in the binary or in any native archive it links", read with `otool`, because
rustc never shows ld's warning on a successful link), E-W0-16 and P1-ELF's "Proposed CI change" (the
Mac takes the CI artifact through `ZKMINER_SP1_GUESTS_DIR`; the durable source is handed to ZS7).

Branch `sp1int/ZS5`, from `sp1-metal-int` at `2e24904`. Worktree `/Users/user/zkminer/zk-miner-wt-sp1-ZS5`.
Logs: `/Users/user/zkminer/scratch/sp1/W4/ZS5/`. Measured on the M5 Max (36 GB, macOS 27.2.1) on
2026-11-24, with other agents loading the machine.

## What changed

| Finding | File | Change |
|---|---|---|
| Z22 | `crates/zkminer-cli/Cargo.toml` | The optional `sp1-sdk` (for `sp1-demo`) is now `version = "6.0"`, like every other SP1 dependency in the workspace. The workspace `[patch.crates-io]` gives it the pinned commit. Before, the CLI named `git = …, rev = d20bbb645…` itself: a second pin to keep in step, and one a `cargo --config patch.crates-io` (Makefile.mac's local mode) does not reach. |
| Z22 | `Cargo.toml` (**shared**, comment only) | The pin comment now says this is the only place the commit is named, instead of "keep `crates/zkminer-cli/Cargo.toml` … in step". No pin, no dependency, no lock change. |
| Z16 | `scripts/mac/sp1-guests.sha256` (new) | The SHA-256 of the 7 guests `build.rs` embeds (`EMBEDDED_GUESTS`): the CI artifact `sp1-guests` of run 45012929735, the fixtures of record (`~/zkminer/fixtures/sp1/elf/SHA256SUMS`, PROVENANCE.md). It pins the bytes the Mac embeds to the ones every other platform scores with. |
| Z16 | `scripts/mac/sp1-guests.sh` (new) | `verify <dir>`: the dir holds every embedded guest and each matches the sums (other files in the dir are ignored, and say so: `build.rs` embeds only the named ELFs). It also checks that the sums file names exactly `build.rs`'s `EMBEDDED_GUESTS`, so a guest added to `build.rs` without a sum fails. `fetch <run-id> <dir>`: `gh run download <run> -R hemilabs/zk-miner -n sp1-guests` into a temporary dir inside `<dir>`, verify, then install (0644). A mismatching artifact leaves `<dir>` as it was. `names`. No Succinct toolchain. |
| Z18, E-W0-9 | `scripts/mac/sp1-build-env.sh` (new) | Sourced by the SP1 recipes. From `ZKMINER_MACOS_MIN` (default 26.0; `sdk` sets nothing) it sets `CFLAGS/CXXFLAGS_aarch64_apple_darwin`, `CGO_CFLAGS/CGO_LDFLAGS` (keeping Go's `-g -O2`) and the Rust link flags. These are the same strings as the fork's `metal-env.sh` and the kit's `assemble-macos.sh`, and each is added only once. It refuses `MACOSX_DEPLOYMENT_TARGET` and a set `RUSTFLAGS`. `--go` also requires Go ≥ 1.24. |
| Z18 | `Makefile.mac` (**shared**, additive) | New SP1 section (variables after `FORK`, recipes at the end, help and header lines). The risc0 recipes are unchanged: `make -n` of `mac-check`, `mac-prereqs`, `mac-test-miner`, `mac-test-risc0`, `mac-build-worker`, `mac-install-worker` and `mac-bench` expands byte for byte as before. Targets and source modes are below. |
| docs | `RELEASE-DEPS.md` (**shared**, additive) | New section "SP1 on Metal (development build)": Go, the guests, the SP1 source and lock swap, the minimum macOS. |
| E-W0-9 | `scripts/mac/sp1-check-link.sh` (new, fix round 1) | The minimum-macOS gate of both SP1 builds. It reads cargo's `--message-format=json-render-diagnostics` stdout. It requires a `compiler-artifact` message naming the binary (an empty or foreign file fails). It checks that the binary's `LC_BUILD_VERSION` minos equals the minimum. Every static library a build script links (`build-script-executed`: `linked_libs` `static=`/plain names resolved to `lib<name>.a` in `linked_paths`) is read with `otool -l`, and the gate fails if any member's minos/`LC_VERSION_MIN_MACOSX` is newer. Cargo replays these messages for fresh crates, so a rerun checks the same archives. It notes archives outside the target dir. Needs `jq` (`/usr/bin/jq`). |
| tests | `scripts/mac/test-sp1-build.sh` (new) | 65 checks, run by `mac-test-sp1` (below). |

### Makefile.mac SP1 targets

- `mac-prereqs-sp1`: checks Apple Silicon, no Rosetta, RAM (a warning under 24 GB, owner decision D2),
  the Metal compiler, cargo and Go ≥ 1.24. It shows the SP1 mode and checks the checkout: present, with
  `sp1-gpu/scripts/metal-env.sh` (the Metal backend), and clean or not. It checks that Cargo.lock's
  sp1-sdk version is there and runs `sp1-guests.sh verify`. It needs no RISC Zero toolchain.
- `mac-check-sp1`: `cargo check -p zkminer-prove-sp1 --bin zkminer-prove-sp1`. Its prereqs only warn
  when Go is missing (`SP1_NEED_GO=0`, a target-specific variable): the worker needs no Go.
- `mac-test-sp1`: `test-sp1-build.sh`, then the worker's unit tests (`--release`,
  `--test-threads=1`, see the tests table).
- `mac-build-sp1-worker`: a release build into `target/sp1/release/zkminer-prove-sp1`, then
  `sp1-check-link.sh` (the binary is removed when it fails). Only then does it record the SP1 tree
  of the worker's SDK in `zkminer-prove-sp1.sp1-commit` beside it (removed at the start).
- `mac-build-sp1-server`: builds `sp1-gpu-server` in `SP1_DIR` (the fork's own workspace and lock,
  `--locked`) into `target/sp1-server`, with the fork's `metal-env.sh` and then
  `sp1-build-env.sh --go`. It fails when:
  - the SP1 checkout has uncommitted changes to tracked files (unless `SP1_ALLOW_DIRTY=1`);
  - `sp1-check-link.sh` fails (unless the minimum is `sdk`); the binary is then removed;
  - `--version` is not Cargo.lock's sp1-sdk version (sp1-cuda would refuse the server);
  - `--capabilities` has no `backend=metal`;
  - `commit=` is not the checkout's HEAD.
  In git mode it also fails unless `SP1_DIR` is at the pinned rev. Last it writes the tree's tag to
  `sp1-gpu-server.sp1-commit` (removed at the start).
- `mac-build-sp1`: both builds.
- `mac-install-sp1`: first `mac-install-sp1-gate` refuses the miner's default dirs
  (`~/.zkminer/provers`, `~/.sp1/bin`) unless `SP1_INSTALL_UNGATED=1`. There, with ZS1 merged, the
  miner would find the server and prove SP1 on the Mac's GPU, and the KS1 kill switch (D5, off by
  default) has not landed. It refuses a worker and a server from two SP1 trees: the worker's stamp
  must equal the server's, and the server stamp's commit must equal `--capabilities` `commit=`. It
  refuses a `+dirty` pair unless `SP1_ALLOW_DIRTY=1`. Otherwise it copies all three files beside
  their destinations, renames them only when every copy succeeded (a full disk or an unwritable dir
  installs nothing), and then compares each installed file with its build output and asks both
  installed servers for their `commit=`. It installs:
  - `zkminer-prove-sp1` and `sp1-gpu-server-metal` into `PROVERS_DIR` (the release layout:
    `bundled_server.rs` installs a server shipped beside the worker under its own name);
  - the server also into `SP1_BIN_DIR` (`~/.sp1/bin`), where the fork's sp1-cuda looks on a Mac (V0
    S1). It never downloads one.
- Source modes, `SP1_SRC=git|local|auto` (default auto: local when `SP1_DIR`, default
  `<root>/deps/sp1-metal`, holds a checkout):
  - **local** patches the 18 `[patch.crates-io]` SP1 crates to the checkout with `cargo --config`,
    like `RISC0_SRC=local`.
  - It swaps in a Cargo.lock without the 50 `hemilabs/sp1` source lines. When `RISC0_MODE` is local,
    that lock is first put in risc0's local form, as the other recipes do.
  - It runs `--locked`, and an EXIT trap restores the committed lock, also on INT, TERM and HUP
    (traps that exit through it). It refuses to start when Cargo.lock differs from HEAD, because a
    SIGKILLed recipe leaves it swapped (`git checkout Cargo.lock`). The saved copy is kept in
    `target/.Cargo.lock.saved.*`, not `$TMPDIR`. `SP1_LOCAL_LOCKED=0` is for a checkout whose graph
    differs.
  - **Dirty trees.** The worker's stamp and the server's `commit=` name the checkout's HEAD, but
    both are built from the working tree. The worker (local mode) and server recipes therefore
    refuse uncommitted changes to tracked files. With `SP1_ALLOW_DIRTY=1` they tag the build
    `<HEAD>+dirty.<12 hex of sha256(git diff HEAD)>`, so the pairing check matches only builds of
    the same diff. Untracked files are not seen.
  - **git** builds and checks against the pin. The pin's sp1-cuda has no macOS server path, so that
    worker cannot prove, and the recipes say so.
- The worker builds into its own `SP1_TARGET_DIR` (`target/sp1`), because the minimum-macOS flags
  differ from the risc0 dev recipes' (no flags). Sharing `target/` would invalidate the risc0 builds
  on every switch.

## Tests and gates

| Gate | Command | Result |
|---|---|---|
| Script tests | `scripts/mac/test-sp1-build.sh` (`test-sp1-build*.log` via `mac-test-sp1`) | **49/49 ok** (round 0; 65/65 after fix round 1, below). The embedded list equals `build.rs`; the sums file is well formed. `verify` fails on a missing or changed guest, a malformed line, a short sums file and a missing dir. `fetch` (stand-in `gh`) installs a matching artifact with mode 0644 and removes its temp dir; it refuses a changed artifact and leaves the installed set intact, and it refuses a non-numeric run id. The fixtures of record verify. The env script: default 26.0 flags, idempotent, no double Rust flags after the kit's, 27.0, `sdk` sets nothing, six bad minimums refused, `MACOSX_DEPLOYMENT_TARGET` and `RUSTFLAGS` refused, Go 1.23 refused, 1.24/1.26.11/2.0 accepted, missing Go refused only with `--go`. |
| Positive control | the test run against a mutated copy (sha compare disabled; Go floor lowered to 1.23) | **5 FAILs**, as wanted: changed guest ×2, changed artifact ×2, Go 1.23. |
| shellcheck | `shellcheck` on the three scripts | no warning or error. SC2016 infos remain: single quotes on purpose in `bash -c`. |
| Prereqs | `make -f Makefile.mac mac-prereqs-sp1` (`prereqs-sp1.log`) | all ok: Go 1.26.11 from `deps/go-toolchain`, local checkout `zkminer/metal` `6da29d44a`, 7 pinned guests. Negative runs: a guest dir with one missing and one changed ELF fails, naming both (exit 2); `SP1_SRC=git` warns; a missing `SP1_DIR` in local mode fails; `SP1_SRC=bogus` stops make. |
| `mac-check-sp1`, local | `check-sp1.log` | pass (1 min 07 s, fresh `target/sp1`). Cargo.lock unchanged afterwards. |
| `mac-check-sp1`, git | `SP1_SRC=git` (`check-sp1-git.log`) | pass (24 s). |
| `mac-build-sp1-worker` | `build-sp1-worker.log` | pass, 3 min 27 s, 55.8 MB. (The "**0** 'built for newer macOS' lines" stated here in round 0 is **no evidence**: rustc does not show linker output on a successful link, and the grep string also lacked ld's quotes around 'macOS'. See fix round 1.) `LC_BUILD_VERSION` minos **26.0** (sdk 27.2). Every `cc` archive in the build (ring ×2, blake3 ×2) is minos 26.0 (26 objects). The worker links no Go and no Security framework (gnark-ffi without `native`). **All 7 fixture ELFs are byte-for-byte inside the binary.** |
| Worker unit tests (macOS) | `mac-test-sp1` under `gpu-run` (exclusive; `test-sp1-r2.log`) | **38 passed, 0 failed, 1 ignored** (the test that asks SP1's download server). The first run (`test-sp1.log`) ran the 4 `pk_cache_tests` in parallel. Each builds SP1's CPU executor client (8.4 GB max RSS measured below), and memguard SIGKILLed the test binary after two SIGSTOPs (7.35 GiB footprint, wired 17-19 GiB, the machine shared). So the recipe now runs `--test-threads=1`. |
| `mac-build-sp1-server` | `build-sp1-server.log`; `target/sp1-server` started as an APFS clone of the fork's `target-merge/release` | pass, 1 min 30 s. 20 crates recompiled (`sp1-gpu-sys`, gnark-ffi, the server and the `sp1-gpu-*` crates, from the changed env and HEAD) and the server relinked. (Round 0 reported 0 "built for newer macOS" / `ld: warning` lines; that is no evidence, see fix round 1.) minos **26.0**. Links CoreFoundation, **Security**, IOKit, Metal, Foundation, CoreGraphics and libobjc. The `libsp1gnark.a` the link used has 18 objects at minos 26.0 (the clone also holds an older build's 27.2 copy, which the link did not use. The round-0 claim that it "would have warned" was wrong: the warning would have been hidden. Fix round 1's gate does fail on it, as the control below shows). `--version` `6.8.1` = Cargo.lock's sp1-sdk; `--capabilities` `backend=metal`, `executor=portable`, `commit=6da29d44a…` = HEAD. |
| Server refusals | `SP1_SRC=git`; a missing `SP1_DIR` | refused: "the server must be built from the commit the worker's SDK pins (d20bbb645…), and … is at 6da29d44a…"; "no SP1 checkout at …". |
| `mac-install-sp1` | `PROVERS_DIR` and `SP1_BIN_DIR` in scratch (`install.log`) | installs the worker and the server into `provers/`, and the server into `sp1bin/` (identical files). A stamp edited to another commit is refused ("… SDK is from hemilabs/sp1 '0000…', the server from '6da29d44a…': not installed") and nothing is created. |
| Installed worker's guest | `gpu-run -- zkminer-prove-sp1 --export-guest zkop-mix <path>` (`export-guest.log`) | exit 0, 14.07 s, 8.38 GB max RSS (CPU setup). The exported ELF's sha256 is `6d9fda28…bf91` = `sp1-guests.sha256`. vkey `0x008506c4…0b37`, the same as in the W3 V6 Groth16 logs. |
| Z22, graph unchanged | `cargo tree --locked --offline --target T -p zkminer-cli --features sp1-demo -e normal`, before vs after (`tree-cli-*`) | **identical** for `x86_64-unknown-linux-gnu` (884 lines), `x86_64-pc-windows-msvc` (870) and `aarch64-apple-darwin` (866). `cargo metadata --locked --offline` passes, and Cargo.lock is unchanged (`git diff` empty). |
| Linux compile | `cargo check --target x86_64-unknown-linux-gnu -p zkminer-cli --features sp1-demo` (`check-linux-cli.log`) | **cannot run on this Mac**: `ring`'s build script needs a Linux C cross compiler, as I1/V0 recorded. The only change outside macOS-only files is the CLI's dependency spec, whose resolved graph is identical on all three targets (above). |
| Risc0 recipes unchanged | `make -n` of the old vs new Makefile.mac for 7 targets | identical expansions. |
| fmt / clippy | — | no Rust source changed. |
| CI skip lines | `.github/workflows` | untouched. |

## Verified vs assumed

- **Verified:**
  - the Mac worker embeds exactly the pinned CI ELFs;
  - the build needs no Succinct toolchain;
  - the worker and server binaries are minos 26.0, and every native archive they link is minos
    26.0 (otool, fix round 1: worker 4 archives/26 objects, server 6 archives/45 objects);
  - the server links gnark's cgo archive with CoreFoundation and Security, and reports the SDK's
    version and the checkout's commit;
  - the local lock swap gives `--locked` builds and restores the committed lock;
  - the CLI's resolved graph is unchanged on Linux, Windows and macOS;
  - the worker's macOS unit tests pass.
- **Assumed:**
  - **Server cache.** The server build that started from a clone of the gate's target is equivalent
    to a clean build. Cargo rebuilt the crates whose inputs changed. A clean server build was not
    run, to save disk: 22-25 GiB free in round 0, 14-16 GiB in round 1, while other agents ran. In
    particular, gnark-ffi's `go build` with the new `CGO_*` flags **never ran inside this target
    dir**: the `libsp1gnark.a` it links (dated 2026-11-23, minos 26.0) came with the clone. The link
    gate now reads that archive whatever its origin, so a 27.x archive would fail the build. The
    reviewer checked separately that `sp1-build-env.sh --go` makes `go build -buildmode=c-archive`
    emit minos 26.0 cgo objects (13/13). A fresh server build is an owner step (below).
  - **`fetch`.** It was tested with a stand-in `gh` only. No artifact was downloaded in this item.
    The fixtures came from P1-ELF.
  - **Linux and Windows.** Their builds are unchanged by the identical dependency graph. No full
    cross compile was possible on this Mac.
- **Not done here (other items):**
  - the worker proving on the Mac: ZS1's server name and Metal device check, ZS2/ZS3 and later;
  - the kit: ZS6;
  - CI: ZS7.

## Numbers (measured; machine shared with other agents)

| What | Value |
|---|---|
| `mac-check-sp1`, fresh target (local / git) | 1 min 07 s / 24 s |
| `mac-build-sp1-worker` release, fresh `target/sp1` | 3 min 27 s; binary 55.8 MB; `target/sp1` 6.5 GB after check + build + tests |
| `mac-build-sp1-server` from the cloned target | 1 min 30 s; binary 86.2 MB |
| Worker unit tests, `--test-threads=1` | 6.76 s for 39 tests (after the build) |
| `--export-guest zkop-mix` (CPU setup) | 14.07 s, 8.38 GB max RSS |

## Shared files (for the merge)

- `Cargo.toml`: two comment lines in the SP1 patch block, nothing else.
- `crates/zkminer-cli/Cargo.toml`: the `sp1-sdk` line and its comment.
- `Makefile.mac`: additive, except fix round 1's change to the existing `RISC0_LOCAL_BEGIN` macro
  (the lock swap of the risc0 local recipes, before this item). It now refuses a Cargo.lock that
  differs from HEAD, traps INT/TERM/HUP, and saves the copy in `target/`. A new `LOCK_CLEAN_CHECK`
  macro sits just before `ifeq ($(RISC0_MODE),local)`. So `make -n` of the risc0 recipes now differs
  from the base in that prefix only. Also:
  - header lines;
  - one block after `FORK = …` (all new `SP1_*` variables);
  - `.PHONY` continuation lines;
  - 7 help lines;
  - the recipes appended at the end.
  The existing recipes and variables are untouched. If another item adds SP1 targets (ZS6
  `assemble-macos.sh`, ZS7), it should reuse `SP1_MINER`, `SP1_MCARGO`, `SP1_LOCKED`,
  `SP1_WORKER_BIN` and `SP1_SERVER_BIN`.
- `RELEASE-DEPS.md`: one new section before "Testing the git build before the branch is pushed".
- New scripts: `scripts/mac/sp1-check-link.sh` (fix round 1).
- No `Cargo.lock`, dispatcher or kit-script change. No new crate.

## Fix round 1 (2026-11-24)

Merged `sp1-metal-int` at `5b399a1` (ZS1: discovery serves the Apple GPU when `sp1-gpu-server-metal` is beside the worker or in `~/.sp1/bin`; the worker's default server name on macOS is now `-metal`). No conflict. Logs and scripts: `/Users/user/zkminer/scratch/sp1/W4/ZS5/fix-r1/`.

| Review finding | Fix | Test (log) |
|---|---|---|
| **major ×2**: the E-W0-9 grep gate can never fire. rustc hides ld output on a successful link (the allow-by-default `linker-info` lint), and the grep string lacked ld's quotes (`'macOS'`). So the round-0 "0 warnings" evidence is invalid. | The grep is gone. `scripts/mac/sp1-check-link.sh` reads the binary's minos and every linked native archive with `otool` (see "What changed"). Both SP1 builds run it, and it removes the binary on failure. Not `-W linker-info` or `-Wl,-fatal_warnings`: changing the target rustflags would rebuild both targets (the server's is about 26 GB apparent), and there were 14-16 GiB free. The note's round-0 claims are corrected above. | 16 script checks with real cc/ar objects at 26.0/27.0/15.0 (`test-sp1-build.log`, 65/65). **Positive control, real archive:** the server's messages pointed at the 27.2 `libsp1gnark.a` in the clone: rc 1, 18 members named (`control-server-27.log`). **Recipe control:** a 27.0 member was added to the worker's linked `libblake3_neon.a`. `mac-build-sp1-worker` failed twice in a row (the rerun too) and removed the binary and the stamp. After restoring the archive it passed (`control/run{1,2,3}.log`). The real builds pass: worker minos 26.0, 4 archives/26 objects; server minos 26.0, 6 archives/45 objects (`build-worker2.log`, `build-server.log`). |
| minor: a rerun passes the gate after a failed link | The gate reads archives, not the log, and cargo replays `build-script-executed` for fresh crates. On failure the binary is removed, and so is the stamp (removed at the start, written last). | the recipe control above (run 2 fails too) |
| **major**: `mac-install-sp1` reports success after a failed `cp` | Staged copies of all three files, then the renames. Any failed mkdir/cp/chmod removes the staged files and exits 1 with "nothing installed". Afterwards each installed file is `cmp`'d with its source, and both installed servers' `commit=` must match. | `install-fail-tests.log`: dest under a regular file (mkdir fails) → rc 2, the earlier files' inodes unchanged, no `.tmp` left; read-only `SP1_BIN_DIR` (cp fails) → rc 2, nothing installed (`h-readonly.log`); clean install → rc 0 "installed and checked" |
| minor: default `PROVERS_DIR` before ZS1/KS1 | Since ZS1 merged, a default install would really turn SP1 on for the GPU. `mac-install-sp1-gate` refuses `~/.zkminer/provers` and `~/.sp1/bin` (either one) unless `SP1_INSTALL_UNGATED=1`. It runs before the builds. | `inst/a.log`, `inst/a2.log`: both default, and only the default `SP1_BIN_DIR`, refused, nothing created |
| minor ×2: a dirty fork tree gives matching commits with different sources | `SP1_TREE`: the worker (local mode) and server recipes refuse uncommitted tracked changes. `SP1_ALLOW_DIRTY=1` tags `<HEAD>+dirty.<hash of diff>`. The server now writes a stamp too. Install requires worker stamp = server stamp, the stamp's commit = `commit=`, and `SP1_ALLOW_DIRTY=1` for a dirty pair. The success line prints the full tag. | `tree-tests.log` (scratch repo): clean → HEAD; dirty → refused; allowed → `+dirty.791e57e9acc7`, the same diff gives the same tag, another diff a different one; untracked only → clean; not a repo → refused. `install-fail-tests.log`: worker stamp ≠ server → refused; `+dirty` pair → refused, installed with `SP1_ALLOW_DIRTY=1`; dirty pair with different hashes → refused; no server stamp → refused |
| minor ×2: lock swap not restored on group Ctrl-C/TERM; not after SIGKILL | `trap 'exit 130' INT`, `143` TERM, `129` HUP beside the EXIT trap; `LOCK_CLEAN_CHECK` refuses to start on a Cargo.lock that differs from HEAD; the saved copy is in `target/`. Applied to the SP1 swap **and** risc0's `RISC0_LOCAL_BEGIN` (pre-existing). | `lock-signal-tests.log`: cargo held at its build lock with the lock swapped (` M Cargo.lock`, 1 saved copy); `kill -INT/-TERM/-HUP -- -pgid` → make rc 2/143/129, Cargo.lock clean, 0 saved copies; `-KILL` → stays swapped, and the next recipe refuses with the `git checkout Cargo.lock` hint. The risc0 variant: expanded-recipe syntax check only (`bash -n`), as a risc0 dev build does not fit on the disk now |
| minor: the cgo build never ran in its own target dir | Not runnable here (14-16 GiB free; a fresh server target is tens of GB). The gate now reads whichever `libsp1gnark.a` is linked, and notes archives outside the target dir. Owner step 0. | — |
| minor: `verify` wording; `mac-check-sp1` needs Go | Wording now says other files are ignored, and `verify` prints so. `mac-check-sp1: SP1_NEED_GO = 0` (inherited by its prereqs) makes missing Go a warning. Also fixed: missing Go made `mac-prereqs-sp1` die with 127 under `pipefail`, not FAIL. | 2 new script checks (extra file passes, says so); `prereqs-nogo*.log`: no Go → FAIL rc 2; `SP1_NEED_GO=0` → warn rc 0; with Go → ok |
| minor: no disk guidance | `mac-prereqs-sp1` warns below 40 GiB free where the targets go. RELEASE-DEPS.md has a Disk line (the measured 6.5 GB worker target; the server size so far only as a copied target, 26 GB apparent). | `prereqs.log`: "warn 14 GiB free …" |

Gates in this round: `test-sp1-build.sh` 65/65; shellcheck `-S warning` on the three scripts plus `sp1-check-link.sh`: clean; `mac-prereqs-sp1`; `mac-build-sp1-worker` and `mac-build-sp1-server` (no-op cargo, gate run); `mac-install-sp1` into scratch dirs; `bash -n` of the `make -n` expansion of 8 recipes; `make help`. No Rust source changed in this round (fmt, clippy and the Linux check not affected). The worker unit tests were not rerun: other agents' heavy SP1 processes were running (a Z0 server proof and a ZS2 test run), and no Rust or test recipe changed except the shared lock-swap prefix, which the signal tests exercised. `.github/workflows` untouched.

## Hand-offs

- **KS1 (kill switch):** when the switch lands (default off, D5), drop or relax `mac-install-sp1-gate`
  (`SP1_DEFAULT_DIRS`/`SP1_INSTALL_UNGATED` in Makefile.mac): until then the default dirs are refused.
- **ZS6 (kit):** call `scripts/mac/sp1-check-link.sh` on the kit's SP1 binaries too (with the messages
  of the cargo run that built them), since a grep of ld warnings cannot see them; the recipes'
  dirty-tree refusal and the `.sp1-commit` stamps of both binaries are the BUILDINFO source.
- **ZS1:**
  - **Server name.** `mac-install-sp1` puts the server in `~/.sp1/bin/sp1-gpu-server-metal` and beside
    the worker. `bundled_server.rs` only reinstalls it from beside the worker once
    `warmup::server_name()` says `sp1-gpu-server-metal` (`SP1_GPU_SERVER_NAME` from discovery, Z9).
  - **Dead code.** The macOS check has 5 dead-code warnings in `zkminer-prove-sp1`, all from before
    this item: `SERVER_CAPABILITY`, `Capability`, `capability_of`, `is_sp1_executor_runner_comm` and
    `confinement::prepare`. They are Linux-only paths that ZS1 (capability probe on macOS,
    `backend=metal`) and ZS2 (reaper) take over.
- **ZS6 (kit):**
  - **Build.** `assemble-macos.sh` should build with `make … mac-build-sp1` under the kit's
    `ZKMINER_MACOS_MIN`. The make env inherits the variable when it is exported. The env script
    accepts the kit's Rust flags without adding them twice.
  - **Ship.** Ship `target/sp1/release/zkminer-prove-sp1` and
    `target/sp1-server/release/sp1-gpu-server` as `provers/sp1-gpu-server-metal`.
  - **BUILDINFO.** Record the SP1 commit from `zkminer-prove-sp1.sp1-commit` or the server's `commit=`
    (Z19).
  - **Source.** Decide git vs local for the kit, and record that the pinned rev cannot prove on Mac
    until Cargo.toml's pin moves to a hemilabs/sp1 commit that contains `zkminer/metal`. Moving the
    pin is an owner step: push, then bump; C1 must be green first.
- **ZS7 (CI):**
  - **Durable ELF source** (E-W0-16, P1-ELF): `build-windows.yml` `sp1-guests` keeps
    `retention-days: 7`, and the artifact of record expires **2026-11-29**. Use
    `inputs.retention_days` or attach `sp1-guests` plus `scripts/mac/sp1-guests.sha256` to releases.
    The Mac job then runs `scripts/mac/sp1-guests.sh fetch <run-id> <dir>` and passes the dir as
    `ZKMINER_SP1_GUESTS_DIR`.
  - **Go.** The runner needs Go ≥ 1.24 for the server.
  - **Disk.** Mind the 14 GB disk: the server build is large.
- **ZS2/ZS9:** no change. Note that the unit test suite's `pk_cache_tests` each take about 8 GB (the
  CPU executor client), so on a 24 GB Mac any parallel run of them is unsafe. `mac-test-sp1` runs
  them serially.

## Owner steps

0. **A fresh server build** (not done here: 14-16 GiB free). On a Mac with enough disk, run
   `make -f Makefile.mac mac-build-sp1-server SP1_SERVER_TARGET_DIR=<empty dir>`, so that gnark-ffi's
   `go build` runs with the kit's `CGO_*` flags in that dir. The recipe's link check must pass. Record
   the size of the target dir; RELEASE-DEPS.md has no measured fresh figure yet.

1. Before 2026-11-29: decide the durable guest source (ZS7), or keep `~/zkminer/fixtures/sp1/elf` as
   the copy of record. `scripts/mac/sp1-guests.sh fetch <new-run-id> <dir>` accepts a new run only if
   its bytes equal `sp1-guests.sha256`.
2. On a Linux or Windows box, or in CI: build `zkminer-cli --features sp1-demo` once. Z22 changes only
   its dependency spec, and the graph is identical on these targets, but this Mac cannot compile it
   for them.

## How to rerun

```bash
cd /Users/user/zkminer/zk-miner-wt-sp1-ZS5
make -f Makefile.mac mac-prereqs-sp1
make -f Makefile.mac mac-check-sp1                       # SP1_SRC=git for the pinned rev
~/zkminer/bin/gpu-run -- make -f Makefile.mac mac-test-sp1
make -f Makefile.mac mac-build-sp1                       # worker into target/sp1, server into target/sp1-server
make -f Makefile.mac mac-install-sp1 PROVERS_DIR=<dir> SP1_BIN_DIR=<dir>   # default dirs need SP1_INSTALL_UNGATED=1 until KS1
bash /Users/user/zkminer/scratch/sp1/W4/ZS5/fix-r1/install-fail-tests.sh   # install failure paths
bash /Users/user/zkminer/scratch/sp1/W4/ZS5/fix-r1/lock-signal-tests.sh    # lock swap under signals (leaves Cargo.lock swapped after its KILL case: git checkout Cargo.lock)
```
Target dirs to delete at merge: `target/sp1` and `target/sp1-server` (the latter started as an
APFS clone of `deps/sp1-metal/target-merge/release`).
