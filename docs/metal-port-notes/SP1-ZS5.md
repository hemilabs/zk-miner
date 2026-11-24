# SP1-ZS5: SP1 guests, Makefile.mac SP1 targets and Go, one SP1 pin

SP1 Metal port, Wave 4, item ZS5 (hemilabs/sp1 `sp1-gpu/docs/metal-port/PLAN.md` §6 W4):

> Z16 guests from prebuilt files or CI artifacts (D4, P1-ELF) via `ZKMINER_SP1_GUESTS_DIR`, Z18
> `Makefile.mac` SP1 targets plus Go (native gnark cgo static lib, CoreFoundation and Security), Z22
> second SP1 pin in `zkminer-cli/Cargo.toml:41`.

Errata applied: E-W0-5 (Go is required to build the server), E-W0-9 (26.0 minimum for the `cc` and
cgo objects and the Rust link, from `ZKMINER_MACOS_MIN`, never `MACOSX_DEPLOYMENT_TARGET`; the gate is
zero deployment-target warnings in the server link), E-W0-16 and P1-ELF's "Proposed CI change" (the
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
| Z16 | `scripts/mac/sp1-guests.sh` (new) | `verify <dir>`: the dir holds exactly the embedded guests and each matches the sums. It also checks that the sums file names exactly `build.rs`'s `EMBEDDED_GUESTS`, so a guest added to `build.rs` without a sum fails. `fetch <run-id> <dir>`: `gh run download <run> -R hemilabs/zk-miner -n sp1-guests` into a temporary dir inside `<dir>`, verify, then install (0644). A mismatching artifact leaves `<dir>` as it was. `names`. No Succinct toolchain. |
| Z18, E-W0-9 | `scripts/mac/sp1-build-env.sh` (new) | Sourced by the SP1 recipes. From `ZKMINER_MACOS_MIN` (default 26.0; `sdk` sets nothing) it sets `CFLAGS/CXXFLAGS_aarch64_apple_darwin`, `CGO_CFLAGS/CGO_LDFLAGS` (keeping Go's `-g -O2`) and the Rust link flags. These are the same strings as the fork's `metal-env.sh` and the kit's `assemble-macos.sh`, and each is added only once. It refuses `MACOSX_DEPLOYMENT_TARGET` and a set `RUSTFLAGS`. `--go` also requires Go ≥ 1.24. |
| Z18 | `Makefile.mac` (**shared**, additive) | New SP1 section (variables after `FORK`, recipes at the end, help and header lines). The risc0 recipes are unchanged: `make -n` of `mac-check`, `mac-prereqs`, `mac-test-miner`, `mac-test-risc0`, `mac-build-worker`, `mac-install-worker` and `mac-bench` expands byte for byte as before. Targets and source modes are below. |
| docs | `RELEASE-DEPS.md` (**shared**, additive) | New section "SP1 on Metal (development build)": Go, the guests, the SP1 source and lock swap, the minimum macOS. |
| tests | `scripts/mac/test-sp1-build.sh` (new) | 49 checks, run by `mac-test-sp1` (below). |

### Makefile.mac SP1 targets

- `mac-prereqs-sp1`: checks Apple Silicon, no Rosetta, RAM (a warning under 24 GB, owner decision D2),
  the Metal compiler, cargo and Go ≥ 1.24. It shows the SP1 mode and checks the checkout: present, with
  `sp1-gpu/scripts/metal-env.sh` (the Metal backend), and clean or not. It checks that Cargo.lock's
  sp1-sdk version is there and runs `sp1-guests.sh verify`. It needs no RISC Zero toolchain.
- `mac-check-sp1`: `cargo check -p zkminer-prove-sp1 --bin zkminer-prove-sp1`.
- `mac-test-sp1`: `test-sp1-build.sh`, then the worker's unit tests (`--release`,
  `--test-threads=1`, see the tests table).
- `mac-build-sp1-worker`: a release build into `target/sp1/release/zkminer-prove-sp1`. It records the
  SP1 commit of the worker's SDK in `zkminer-prove-sp1.sp1-commit` beside it.
- `mac-build-sp1-server`: builds `sp1-gpu-server` in `SP1_DIR` (the fork's own workspace and lock,
  `--locked`) into `target/sp1-server`, with the fork's `metal-env.sh` and then
  `sp1-build-env.sh --go`. It fails when:
  - the link has a "built for newer macOS version" warning (unless the minimum is `sdk`);
  - `--version` is not Cargo.lock's sp1-sdk version (sp1-cuda would refuse the server);
  - `--capabilities` has no `backend=metal`;
  - `commit=` is not the checkout's HEAD.
  In git mode it also fails unless `SP1_DIR` is at the pinned rev.
- `mac-build-sp1`: both builds.
- `mac-install-sp1`: refuses a worker and a server from two SP1 commits (the stamp against the
  server's `commit=`). Otherwise it installs, by copy and rename:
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
  - It runs `--locked`, and an EXIT trap restores the committed lock. `SP1_LOCAL_LOCKED=0` is for a
    checkout whose graph differs.
  - **git** builds and checks against the pin. The pin's sp1-cuda has no macOS server path, so that
    worker cannot prove, and the recipes say so.
- The worker builds into its own `SP1_TARGET_DIR` (`target/sp1`), because the minimum-macOS flags
  differ from the risc0 dev recipes' (no flags). Sharing `target/` would invalidate the risc0 builds
  on every switch.

## Tests and gates

| Gate | Command | Result |
|---|---|---|
| Script tests | `scripts/mac/test-sp1-build.sh` (`test-sp1-build*.log` via `mac-test-sp1`) | **49/49 ok.** The embedded list equals `build.rs`; the sums file is well formed. `verify` fails on a missing, changed or extra guest, a malformed line, a short sums file and a missing dir. `fetch` (stand-in `gh`) installs a matching artifact with mode 0644 and removes its temp dir; it refuses a changed artifact and leaves the installed set intact, and it refuses a non-numeric run id. The fixtures of record verify. The env script: default 26.0 flags, idempotent, no double Rust flags after the kit's, 27.0, `sdk` sets nothing, six bad minimums refused, `MACOSX_DEPLOYMENT_TARGET` and `RUSTFLAGS` refused, Go 1.23 refused, 1.24/1.26.11/2.0 accepted, missing Go refused only with `--go`. |
| Positive control | the test run against a mutated copy (sha compare disabled; Go floor lowered to 1.23) | **5 FAILs**, as wanted: changed guest ×2, changed artifact ×2, Go 1.23. |
| shellcheck | `shellcheck` on the three scripts | no warning or error. SC2016 infos remain: single quotes on purpose in `bash -c`. |
| Prereqs | `make -f Makefile.mac mac-prereqs-sp1` (`prereqs-sp1.log`) | all ok: Go 1.26.11 from `deps/go-toolchain`, local checkout `zkminer/metal` `6da29d44a`, 7 pinned guests. Negative runs: a guest dir with one missing and one changed ELF fails, naming both (exit 2); `SP1_SRC=git` warns; a missing `SP1_DIR` in local mode fails; `SP1_SRC=bogus` stops make. |
| `mac-check-sp1`, local | `check-sp1.log` | pass (1 min 07 s, fresh `target/sp1`). Cargo.lock unchanged afterwards. |
| `mac-check-sp1`, git | `SP1_SRC=git` (`check-sp1-git.log`) | pass (24 s). |
| `mac-build-sp1-worker` | `build-sp1-worker.log` | pass, 3 min 27 s, 55.8 MB. **0** "built for newer macOS" lines. `LC_BUILD_VERSION` minos **26.0** (sdk 27.2). Every `cc` archive in the build (ring ×2, blake3 ×2) is minos 26.0 (26 objects). The worker links no Go and no Security framework (gnark-ffi without `native`). **All 7 fixture ELFs are byte-for-byte inside the binary.** |
| Worker unit tests (macOS) | `mac-test-sp1` under `gpu-run` (exclusive; `test-sp1-r2.log`) | **38 passed, 0 failed, 1 ignored** (the test that asks SP1's download server). The first run (`test-sp1.log`) ran the 4 `pk_cache_tests` in parallel. Each builds SP1's CPU executor client (8.4 GB max RSS measured below), and memguard SIGKILLed the test binary after two SIGSTOPs (7.35 GiB footprint, wired 17-19 GiB, the machine shared). So the recipe now runs `--test-threads=1`. |
| `mac-build-sp1-server` | `build-sp1-server.log`; `target/sp1-server` started as an APFS clone of the fork's `target-merge/release` | pass, 1 min 30 s. 20 crates recompiled (`sp1-gpu-sys`, gnark-ffi, the server and the `sp1-gpu-*` crates, from the changed env and HEAD) and the server relinked. **0** "built for newer macOS" / `ld: warning` lines. minos **26.0**. Links CoreFoundation, **Security**, IOKit, Metal, Foundation, CoreGraphics and libobjc. The `libsp1gnark.a` the link used has 18 objects at minos 26.0 (the clone also holds an older build's 27.2 copy, which the link did not use: it would have warned). `--version` `6.8.1` = Cargo.lock's sp1-sdk; `--capabilities` `backend=metal`, `executor=portable`, `commit=6da29d44a…` = HEAD. |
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
  - the worker and server binaries are minos 26.0, with no deployment-target warning;
  - the server links gnark's cgo archive with CoreFoundation and Security, and reports the SDK's
    version and the checkout's commit;
  - the local lock swap gives `--locked` builds and restores the committed lock;
  - the CLI's resolved graph is unchanged on Linux, Windows and macOS;
  - the worker's macOS unit tests pass.
- **Assumed:**
  - **Server cache.** The server build that started from a clone of the gate's target is equivalent
    to a clean build. Cargo rebuilt the crates whose inputs changed, and the link checks passed. A
    clean server build was not run, to save disk: 22-25 GiB free while other agents ran.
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
- `Makefile.mac`: additive only:
  - header lines;
  - one block after `FORK = …` (all new `SP1_*` variables);
  - `.PHONY` continuation lines;
  - 7 help lines;
  - the recipes appended at the end.
  The existing recipes and variables are untouched. If another item adds SP1 targets (ZS6
  `assemble-macos.sh`, ZS7), it should reuse `SP1_MINER`, `SP1_MCARGO`, `SP1_LOCKED`,
  `SP1_WORKER_BIN` and `SP1_SERVER_BIN`.
- `RELEASE-DEPS.md`: one new section before "Testing the git build before the branch is pushed".
- No `Cargo.lock`, dispatcher or kit-script change. No new crate.

## Hand-offs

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
make -f Makefile.mac mac-install-sp1 PROVERS_DIR=<dir> SP1_BIN_DIR=<dir>
```
Target dirs to delete at merge: `target/sp1` and `target/sp1-server` (the latter started as an
APFS clone of `deps/sp1-metal/target-merge/release`).
