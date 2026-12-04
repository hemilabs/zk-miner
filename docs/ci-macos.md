# macOS CI (Apple Silicon, Metal)

How GitHub Actions builds, tests and releases the macOS beta kit `zkminer-<version>-macos-arm64.tar.gz`
(item B9-CI; the kit itself: `docs/macos-beta.md`; evidence: `docs/metal-port-notes/B9-CI.md`).

## Workflows

| file | what |
|---|---|
| `.github/workflows/build-macos.yml` | the macOS build. Runs on push and pull request to `main` when a path the kit is built from changes, by hand (`workflow_dispatch`), and from `release.yml` (`workflow_call`) |
| `.github/workflows/release.yml` | calls `build-macos.yml` as job `macos` (`metal_probe: false`) beside `build-docker.yml`. The `assemble` job waits for both and puts the kit into the release |

`build-macos.yml` has three jobs, all on the runner `${{ vars.ZKMINER_MACOS_RUNNER || 'zk-runner-mac-new' }}`:

| job | required | what |
|---|---|---|
| `build` | yes | builds the worker and the CLI, packages the kit, checks it, uploads the artifact `dist-macos` (the tarball and its `SHA256SUMS`) |
| `cpu-tests` | yes | the tests that need no GPU, built with the kit's settings |
| `metal-probe` | no (`continue-on-error`) | what the runner's GPU can do: device facts and one tiny proof. Never a gate |
| `sp1-guests` | only with SP1 on | (ubuntu-latest) the SP1 guest ELFs, built as `build-windows.yml` builds them; artifact `macos-sp1-guests` |
| `sp1` | only with SP1 on | the SP1 worker and its Metal server, the worker's unit tests, the kit with SP1 (from the build job's RISC Zero kit) and its checks; uploads it as `dist-macos` |

With SP1 on, the build job's RISC Zero kit is uploaded as `dist-macos-risc0`, and `dist-macos` (what
`metal-probe` tests and `release.yml` ships) is the sp1 job's kit with SP1. See "SP1 on Metal" below.

A pull request from a fork never runs on the self-hosted runner: both required jobs carry an `if:` that
skips them. `metal-probe` runs on push, same-repository pull request, a manual run and a call that does
not pass `metal_probe: false`. Its `if:` and `PROBE_PROOF` compare the inputs as text
(`format('{0}', inputs.metal_probe) != 'false'`). On push and pull_request the `inputs` context is empty,
and GitHub's `==` coerces null and false both to 0, so `inputs.metal_probe != false` would skip the
probe there (B9-CI round 1). `scripts/ci/test-workflow-expressions.py` evaluates every expression of
the workflow per event.

Every job starts, right after the checkout, and ends (`always()`) with `scripts/ci/macos-clean-home.sh`.
It deletes what a job leaves in the runner user's `HOME` that no later job reads back as a cache:
`~/.cargo/registry/src`, `~/.cargo/git/checkouts`, the Groth16 coefficient cache and risc0-build-kernel's
kernel cache. It keeps the cached downloads (`registry/{index,cache}`, `git/db`) and the toolchains.
One runner per user account: two runners sharing a `HOME` would delete each other's sources.

Each job's concurrency group names the workflow (`github.workflow`; a called workflow sees its caller's
name), the event and the ref. A release's `macos` job and a manual `build-macos` run on the same ref
therefore never cancel each other's pending runs. Git gives up on a fetch slower than 1 KB/s for 2
minutes (`GIT_HTTP_LOW_SPEED_LIMIT`/`_TIME`), so a stalled cargo git fetch fails the step instead of
hanging until the job's timeout.

### `build`

1. **Runner and Metal toolchain** (`scripts/ci/macos-metal-toolchain.sh`):
   - prints macOS, CPUs, RAM, the developer directory, `xcodebuild -version`, the SDK, the Command Line
     Tools, and the runner's own Metal compiler, if there is one;
   - then mounts the pinned Metal Toolchain **27B47** (`fetch-metal-toolchain.sh`), which is SHA-256
     checked twice, and checks its version line against `macos-validated.sh`;
   - exports `METAL_TC`.

   Input `metal_toolchain: xcode` (manual runs only; a tag refuses it) uses the runner's Xcode compiler
   instead. It runs `xcodebuild -downloadComponent MetalToolchain` when Xcode 26+ does not have it, and
   sets `METAL_COMPILER_UNVALIDATED=1`, so `BUILDINFO` says `metal_compiler_validated=no`. That mode is
   for trying a new Xcode, never for a release.
2. **Cache**: `~/.cargo/registry/{index,cache}` and `~/.cargo/git/db` only (`actions/cache`). Never
   `target/`.
3. **Toolchains** (`scripts/ci/macos-toolchains.sh`). Each is pinned and skipped when already
   present:
   - rustup-init 1.29.3 (SHA-256) when the runner has no rustup, then the toolchain `rust-toolchain.toml`
     names, by channel and components (profile minimal), which a runner's older rustup also accepts;
   - `rzup`, built with `cargo install --locked` from the hemilabs/risc0 rev that `Cargo.toml` pins,
     then the RISC Zero Rust guest toolchain 1.97.0 through it;
   - protoc 36.2 (the official zip, SHA-256).
4. **Build**: `ASSEMBLE_BUILD_ONLY=1 scripts/ci/assemble-macos.sh`. This is `Makefile.mac
   mac-build-worker` with the kit's settings (minimum macOS 26.0, the compiler wrapper), followed by the
   minimum-macOS and compiler checks.
5. **Delete the intermediates** (`macos-prune-target.sh`): only the two binaries and
   `target/macos-kit` stay.
6. **Package and check**:
   - `ASSEMBLE_SKIP_BUILD=1 AOT_ARCHES=none scripts/ci/assemble-macos.sh dist/macos`, which runs
     `check-macos-release.sh`;
   - `check-macos-kit.py` with the version and commit;
   - `test-check-macos-kit.sh`, which builds broken copies of the fresh kit (seventeen for a kit
     without archives) and checks that every one is rejected. `check-macos-kit.py` also checks that
     the kit's README.md says whether the kit has offline archives and gives its size (BETA-FIX),
     and that BUILDINFO records the risc0 M2 NTT fix check (`risc0_m2_ntt_fix=<sha> ok`) with no
     known pre-fix `risc0_rev` (KS1F: the three newest broken copies).
7. **Upload** `dist-macos`, then unmount the toolchain (`always()`).

### `cpu-tests`

`scripts/ci/macos-cpu-tests.sh` runs, with the kit's build settings (`ASSEMBLE_ENV_ONLY=1`):

- the Metal worker's unit tests (release), except the four that read the Mac's Metal device or power
  state, or need a 16 GB Mac (`MACOS_GPU_TESTS` in the script);
- zkminer-prover's discovery and dispatcher tests, except the three that assert this Mac's GPU, input
  devices and power source (`MACOS_HOST_TESTS`). A headless or VM runner may have none of them. Every
  skipped test still runs in `Makefile.mac mac-test-miner` on a Mac;
- `test-metal-tc.sh`, which pushes the compiler wrapper through risc0-build-kernel and cargo. It
  compiles kernels and runs none.

The step deletes the guests' build intermediates after the worker's tests, and the job deletes
`target/` before the cache is saved.

Why a second job: the tests' dev-dependencies (zkminer-prover's `testing` feature, `tempfile`) change
the features of most dependencies, `libc` included. Their build therefore recompiles about 270 crates,
the Metal kernels and the guests. Run after the release build in one job, it filled the 14 GB disk
(measured: 13.76 GB used, `No space left on device`).

### `metal-probe`

`scripts/ci/macos-probe.sh` installs the kit with `install.sh --prefix <temp>`, so the runner user's
`~/.zkminer` is not touched. Then:

1. `tools/macos-smoke.sh --no-proof` reports the launch, `MTLCreateSystemDefaultDevice`'s name,
   architecture (family), unified memory and `recommendedMaxWorkingSetSize`.
2. The risc0-groth16 component comes from the runner's own `~/.risc0` when it is complete there.
   Otherwise it is streamed into the job's temp directory (`curl | SHA-256 | tar`, checked against the
   kit's pin, deleted at the end) and never into `~/.risc0`: 5.8 GB (5.4 GiB) left there would take
   the build job's room on a persistent runner.
3. One fibonacci proof with its Groth16 wrap (`--try-paravirtual`). The worker's Groth16 coefficient
   cache (343 MB) goes to the work directory (`RISC0_G16_CACHE_DIR`), deleted at the end, not to
   `~/.cache/risc0-groth16`.

The job summary gets the facts and the exit code's meaning. The job fails only on a code that points at
the kit: 1 (proof failed), 6 (did not launch), 7, 8 or 2. Codes 3 (no device), 4 (paravirtual) and 5
(worker refuses) pass.

### SP1 on Metal: `sp1-guests` and `sp1` (SP1 Metal port ZS7)

**The setting.** `MACOS_SP1` = input `sp1` (manual run: `on` by default; a call: `release.yml`
passes it), else the repository variable `ZKMINER_MACOS_SP1`, else `on`: every macOS build has SP1,
as every Docker and Windows build does, and `off` in the input or the variable builds the RISC Zero
kit only (for example while a Mac runner is short). Only `on` turns the two jobs
on; the build job's first step fails a run whose setting is neither `on` nor `off`
(`macos-sp1.sh check`), and `sp1-guests` runs the same check as its first step, so a run the check
rejects stops there within seconds instead of after the guest builds (GitHub's `==` ignores case,
so a variable `ON` starts `sp1-guests`, whose check then fails). Push and pull request therefore build
SP1 unless the variable says `off`. A pull request from a fork never runs either job, and
`sp1-guests`, which needs no other job, carries the build job's TEMPORARY skip of the beta branches
too (`sp1` needs `build`, so it is skipped with it).

**Which SP1.** By default the hemilabs/sp1 commit `Cargo.toml` pins (`SP1_SRC=git`: the worker's SDK
from cargo's git source, the server from a one-commit-deep checkout of the same commit). Since SP1-PIN
that is `70867c364`, the merge of hemilabs/sp1 #31 (on top of #30, the Metal port); a pin without
`sp1-gpu/scripts/metal-env.sh` fails the sp1 job at "hemilabs/sp1". A manual run can build another
pushed commit with `sp1_ref` (40 hex digits; `SP1_SRC=local`: both binaries from that checkout
through Makefile.mac's `--config` patches, with `SP1_ALLOW_UNPINNED=1`, since a one-commit-deep
checkout cannot show that it contains the pin). Such a kit says `sp1_src=local`, and a release
refuses it. A tag refuses `sp1_ref`.

**`sp1-guests`** (ubuntu-latest) builds the seven guest ELFs with Succinct's `sp1up` 6.0.1, the same
steps as `build-windows.yml`'s `sp1-guests` job (`test-workflow-expressions.py` compares the two jobs'
steps and checks the guest list against `build.rs`'s `EMBEDDED_GUESTS`). The sp1 job takes them only
when they are the pinned bytes, `scripts/mac/sp1-guests.sh verify` against `scripts/mac/sp1-guests.sha256`.
So CI does not depend on the 7-day `sp1-guests` artifact of record (PLAN E-W0-16). If a rebuild ever
gives other bytes, the job fails there and names the guest (the pinned bytes, the cycle constant and
every platform's worker change together, never one of them alone).

**`sp1`** (needs `build` and `sp1-guests`), on the macOS runner:

1. the Metal toolchain (the same pinned compiler as the build job: the kit's RISC Zero and SP1
   kernels must come from one compiler, `assemble-macos.sh` checks it);
2. `test-macos-sp1.sh`, then `macos-sp1.sh check` and `macos-sp1.sh source` (the checkout, 150 MB;
   `SP1_CARGO_LOCK`, the SHA-256 of its `Cargo.lock`); then the cargo cache under its own key,
   `macos-cargo-sp1-<the build job's hash>-<SP1_CARGO_LOCK>`, restored from the newest
   `macos-cargo-sp1-` cache, else the build job's `macos-cargo-` one. (With the build job's key the
   restore was always an exact hit, and an exact hit saves nothing, so the crates only SP1 needs were
   never cached.) The cost: whenever either lock changes, this job saves a second registry/git-db
   archive (about 1 GB: the build job's roughly 0.8 GB plus the server's crates, about 0.2 GB
   compressed) beside the build job's `macos-cargo-<hash>`, in the repository's 10 GB Actions cache,
   so least-recently-used eviction can push out the build job's entry sooner. With SP1 off the job
   does not run and saves nothing. Then the toolchains and Go (`scripts/ci/macos-go.sh`: go1.26.11 darwin-arm64,
   SHA-256 pinned, with `GOPATH`, `GOCACHE` under `RUNNER_TEMP`, `GOTOOLCHAIN=local`);
3. the guests from `sp1-guests`, verified;
4. `macos-sp1.sh build-worker` (`Makefile.mac mac-build-sp1-worker`: the kit's minimum macOS, the
   link check);
5. `macos-sp1.sh unit-tests`: `Makefile.mac mac-test-sp1` (the SP1 build-script tests, the circuit
   installer's tests, the worker's unit tests one at a time, without the host test
   `metal_device::tests::this_mac_is_supported`), then the worker's target down to the binary;
6. `macos-sp1.sh build-server` (`mac-build-sp1-server`: the Metal kernels compiled by this build,
   `SP1_METAL_CACHE_DIR=off`; the link check, `--version`, `backend=metal`, `commit=`), then its target
   down to the binary. **The server is built with `rust-toolchain.toml`'s Rust** (`RUSTUP_TOOLCHAIN`,
   which `macos-sp1.sh` sets for every `make` it runs), the one `macos-toolchains.sh` installs: the
   hemilabs/sp1 tree's own `rust-toolchain.toml` says `channel = "stable"` (with `llvm-tools`,
   `rustc-dev`, `clippy`), and rustup installs a toolchain file's channel by itself. Without the
   override every run would build the kit's server with whatever stable was current when the runner
   first installed it, and leave that toolchain (1.1 GB with those components, measured) in the
   runner user's `~/.rustup`, which `macos-clean-home.sh` keeps. A `rust-toolchain.toml` without a
   channel fails the step before any `rustc` runs. Local builds pin the same Rust:
   `Makefile.mac`'s `SP1_SERVER_RUST` (default: that channel; `SP1_SERVER_RUST=stable` gives the
   tree's own choice back), so a local kit's server and the CI kit's are built with one Rust.
   Every step from 4 to 8 fails, and uninstalls it again, if rustup's toolchain list grew during it;
7. `macos-sp1.sh kit`: the RISC Zero kit's two programs and the SP1 binaries through
   `assemble-macos.sh` (`KIT_SP1=1`, `ASSEMBLE_SKIP_BUILD=1`). Then every file of the RISC Zero kit but
   `README.md`, `BUILDINFO` and `SHA256SUMS` must be in the new kit unchanged, the new files must be
   exactly the four SP1 ones, and `BUILDINFO` must be the RISC Zero kit's plus the SP1 lines;
8. `macos-sp1.sh kit-tests`: `check-macos-kit.py` with the version and commit,
   `test-check-macos-kit.sh` on the kit with SP1, and `test-macos-kit-sp1.sh` with the real worker
   and server (`KIT_SP1_TEST_SKIP_GPU=1` leaves out its one device case, 6a);
9. upload `dist-macos`, delete the builds, unmount the toolchain, clean HOME.

Never SP1's Groth16 circuit (6.2 GB download, 8.4 GB on disk) and never an SP1 proof: SP1 needs a
24 GB Mac (owner decision D2), and the runner has 14 GB. With a kit with SP1, `metal-probe` installs
it with `--no-sp1` (nothing in the runner user's `~/.sp1`) and adds the SP1 launch checks
(`macos-smoke.sh --sp1 --no-proof`: the server's `--version` and `--capabilities`, the worker's start)
to its device probe; informational, like the rest of the probe.

**Disk.** Measured on the dev Mac (M5 Max, 2026-11-24) with the job's settings
(`CARGO_INCREMENTAL=0`, `CARGO_PROFILE_RELEASE_DEBUG=0`, a fresh target dir each), not on the runner:

| item | size | time on the M5 Max (18 cores) |
|---|---|---|
| SP1 worker target (`target/sp1`) | 2.7 GB; with the unit-test build 2.8 GB; pruned to 53 MB | 2 min 57 s build, about 1 min 10 s test build, the tests 7.4 s |
| SP1 server target (`target/sp1-server`, with `sp1-native-bins` 0.86 GB) | 2.9-3.0 GB; pruned to 82 MB | 2 min 31 s - 3 min 08 s (2 min 31 s with Rust 1.97.1, fix round 1) |
| the server's crates in an empty `CARGO_HOME` | `registry/src` 1.1 GB unpacked, `registry/cache` 124 MB, `registry/index` 49 MB, `git/db` 23 MB, `git/checkouts` 65 MB | |
| Go build cache, module cache | 0.27 GB, 0.09 GB | |
| Go 1.26.11 | 0.26 GB unpacked (65 MB download) | |
| hemilabs/sp1 checkout, one commit | 0.15 GB | about 1.5 s from a local mirror |
| kit with SP1 | 177 MB unpacked (RISC Zero kit 128 MB) | |

Each target is cut down to its binary before the next build. The job's peak is during the server
build: its 3.0 GB target, the server's crate sources unpacked in `~/.cargo/registry/src` and
`git/checkouts` (1.2 GB; on top, the worker-only crates the worker build unpacked earlier in the
job, not measured separately), Go (0.26 GB unpacked, 0.09 GB module cache, 0.27 GB build cache), the
SP1 checkout (0.15 GB) and the pruned worker (53 MB): about 5 GB, derived from these figures, not
measured as one peak. The build job's own peak is 11.76 GB of 13.79 GB with its 7.1 GB `target/`,
and checkout clears the build job's `target/` before this job starts. Besides that, the job has what
every job here has (the toolchains in HOME, the toolchain disk image) and nothing more: the server
is built with the same Rust (above), so no second toolchain lands in `~/.rustup`. On the runner's
5 cores the builds take longer; the runner's own figures are printed by `macos-disk.sh` after every
heavy step (owner step: the first run with SP1 on).

## The runner

`zk-runner-mac-new`: macOS 26, 5 cores, 14 GB of RAM, 14 GB of disk, most likely a VM.

- **GPU.** A Virtualization.framework guest has Apple's paravirtual GPU, not an `applegpu_*` family. So
  nothing required needs a GPU, and a proof in `metal-probe` there is not a GPU validation (B9-M26).
  The kit's GPU validation is the user checklist on real Macs (`docs/macos-beta.md`, B9-M26 note).
- **No offline (AOT) archives** in a CI-built kit (`AOT_ARCHES=none`). The reasons:
  - building them runs risc0's dump tests on a real Apple GPU;
  - it needs about 5 GB more disk;
  - the archives must match the build's own metallibs. The runner's SDK (Xcode 26) changes the metallib
    digests (B9-M26: the AIR `SDK Version`), so a set built on another Mac does not fit.

  A Mac with a CI kit therefore compiles its GPU pipelines once at the first start: about a minute on an
  M5 Max, longer on smaller Macs, then about 2.3 s per start (B9-M26). A kit with archives is built on a
  Mac with `scripts/ci/assemble-macos.sh`, and its README needs the archive text back first, or
  `check-macos-kit.py` fails it (docs/macos-beta.md, "Build the kit").
- **Never register a developer's Mac as a runner** (organisation rule). The runner is the repository's
  own.

### Disk budget

Measured by running every `run:` step of the jobs locally from a fresh clone, as a persistent runner
runs them. The setup:

- a fresh `HOME`/`CARGO_HOME`, `CARGO_BUILD_JOBS=5`;
- a 14.0 GB APFS disk image (13.79 GB usable) as workspace, `HOME` and `RUNNER_TEMP`;
- `HOME` and the workspace kept between the jobs, run in the order build, cpu-tests, metal-probe,
  build, cpu-tests. The second build and test runs are the steady state of a persistent runner, and
  the worst case;
- the expressions (env, `if:`) evaluated for a push event by `test-workflow-expressions.py`'s
  evaluator, so the probe ran because its `if:` said so.

Full numbers are in the B9-CI note.

| job | peak used | least free (first / steady state) | biggest single item |
|---|---|---|---|
| build | 11.74-11.76 GB (end of the build) | 2.05 / 2.03 GB | `target/` 7.1 GB, of it 3.5 GB the 13 guests' builds |
| cpu-tests | 10.90-10.97 GB | 2.89 / 2.82 GB | the test build, 6.2 GB before the guests are pruned |
| metal-probe | 10.60 GB | 3.19 GB | the risc0-groth16 component, 5.8 GB = 5.4 GiB (temporary, in `RUNNER_TEMP`) |

Without `macos-clean-home.sh`, the second build had 0.90 GB left and the second test run 1.69 GB (B9-CI
round-1 review). The test job's extra crate sources (0.7 GB) and the probe's coefficient cache (0.34
GB) stayed in `HOME`.

Peak memory: about 6.5 GB summed over the build's process tree with 5 jobs, and 6.8-7.5 GB for the
worker's fibonacci proof with its Groth16 wrap. Both are well under the runner's 14 GB.

Between jobs, `HOME` holds:

- rustup with the 1.97.1 toolchain: 0.57 GB;
- the RISC Zero guest toolchain: 1.3 GB;
- the cargo registry index and archives, and the git databases: about 0.8 GB.

The toolchain disk image takes 0.9 GB in `RUNNER_TEMP`, and its download peaks at about 1.8 GB.

If the disk gets tighter (a bigger dependency tree, more guests), the next lever is to prune the guests'
builds as soon as the build has embedded them (`macos-prune-target.sh --guests`; the build job does not
need to, today).

## Release wiring

- `release.yml` job `macos` calls `build-macos.yml` with `retention_days: 30`, `metal_probe: false` and
  `sp1`: the manual input `macos_sp1` (`on` by default), on a tag the variable `ZKMINER_MACOS_SP1`,
  else `on`.
- The job `assemble` needs `[check-version, linux, macos]`.
- `scripts/ci/assemble-release.sh` copies `dist-macos/zkminer-<version>-macos-arm64.tar.gz` into the
  release:
  - `<version>` is `ZKMINER_VERSION`, which `release.yml` sets from `check-version`, the job that
    compared the tag with `Cargo.toml`;
  - it first checks the build job's `SHA256SUMS` line;
  - then it runs `check-macos-kit.py --require-validated --version <version> --commit <github.sha>`.
    `--require-validated` fails a kit whose `BUILDINFO` does not say `metal_compiler_validated=yes`, so
    a kit built with the `xcode` compiler cannot be released even without a tag;
  - and `--require-sp1-pin <the hemilabs/sp1 commit Cargo.toml pins>`: a kit with SP1 must say
    `sp1_rev=<that commit>`, `sp1_rev_dirty=no` and `sp1_src=git` (ZS7), so a manual `sp1_ref` build
    never reaches a release. A kit without SP1 passes it;
  - a kit of another version in the artifact fails it.
- `scripts/ci/check-release-libs.sh` now also checks the macOS kit with `check-macos-kit.py` on the
  Linux host, since `ldd` cannot read Mach-O:
  - every file is in the kit's `SHA256SUMS`;
  - thin arm64 programs only;
  - only `/usr/lib` and `/System/Library` libraries;
  - `LC_BUILD_VERSION` minos = `BUILDINFO` `binaries_minos`;
  - a code signature;
  - no links or unsafe paths;
  - under 1 GiB.

  It fails a release with no kit, or two, and any Mach-O file elsewhere in the release.
- The release notes have a macOS section (unsigned beta, `./install.sh --with-groth16`), and their
  checksum line uses `--ignore-missing` (`shasum -a 256 -c --ignore-missing SHA256SUMS` on a Mac):
  a Mac user downloads only the kit, and a plain `-c` fails on the Linux and Windows lines (BETA_RC
  RC2, W10-DOC).

## Pins

| what | pin |
|---|---|
| actions | the same commit SHAs as the other workflows: `actions/checkout@3d3c42e5…`, `actions/cache@0057852b…`, `actions/upload-artifact@ea165f8d…`, `actions/download-artifact@d3f86a10…`. Nothing outside the repository's allowed-actions list |
| Metal toolchain | 27B47, `Apple metal version 32023.922 (metalfe-32023.922.4)`. The `.aar` and the dmg are SHA-256 pinned (`fetch-metal-toolchain.sh`) |
| rustup | 1.29.3, `rustup-init` SHA-256 `63752a19…de20f9f` |
| Rust | `rust-toolchain.toml` (1.97.1) |
| rzup | built from the pinned hemilabs/risc0 rev (`Cargo.toml`), `--locked` |
| RISC Zero guest toolchain | 1.97.0 (rzup checks it against RISC Zero's manifest) |
| protoc | 36.2, `protoc-36.2-osx-aarch_64.zip` SHA-256 `9cd98a53…e23466` |
| Go (sp1 job) | 1.26.11, `go1.26.11.darwin-arm64.tar.gz` SHA-256 `e3a42e67…cdff57` (`macos-go.sh`; the Go every Metal server of the port was built with) |
| SP1 | the `Cargo.toml` rev of hemilabs/sp1 (or a manual run's `sp1_ref`); `sp1up` 6.0.1 for the guests, its script pinned as in `build-windows.yml` |
| risc0 | the `Cargo.toml` rev of hemilabs/risc0, which must be pushed before CI can build (RELEASE-DEPS.md) |

## Local checks

- `scripts/ci/lint-workflows.sh [actionlint]` lints every workflow. It uses actionlint 1.7.12 (the
  official release binary, checked against the release's checksums file), with shellcheck on PATH for
  the `run:` scripts, and `scripts/ci/actionlint.yaml` for the self-hosted labels.
- `scripts/ci/test-check-macos-kit.sh <kit tarball> [<commit>]` tests the Linux-side kit check (about
  a minute, no GPU).
- `scripts/ci/test-workflow-expressions.py` evaluates `build-macos.yml`'s expressions per event (push,
  pull request from the repository and from a fork, manual run with each input, call with nothing
  and with `release.yml`'s `with:`). It covers which jobs run, `METAL_TOOLCHAIN`, `PROBE_PROOF` and the
  concurrency groups. `lint-workflows.sh` runs it.
- The B9-CI note has the harness that runs the jobs' steps locally in a 14 GB disk image.
- `test-workflow-expressions.py` also schedules the jobs as GitHub does (`needs` and their results)
  for the SP1 setting per event, variable and input, with failing jobs; checks the TEMPORARY skip
  `if:` lines, the sp1-guests job against `build-windows.yml`'s, and runs `release.yml`'s publish
  script with a stand-in `gh` for a kit with and without SP1 (ZS7).
- `scripts/ci/test-macos-sp1.sh` tests `macos-sp1.sh check` and `source` against a scratch git
  repository (no network, seconds), and the Rust pin and toolchain guard of `build-server` and
  `build-worker` with stand-ins for `rustup`, `rustc` and `make`; it then runs itself once more
  with a `TMPDIR` ending in `/` (macOS's default). `lint-workflows.sh` and the sp1 job run it.
- The sp1 job's steps run on a Mac as they run there: `docs/metal-port-notes/SP1-ZS7.md`, "How to
  rerun".

## Knobs

| knob | where | effect |
|---|---|---|
| `vars.ZKMINER_MACOS_RUNNER` | repository variable | another runner label |
| `metal_toolchain` | `workflow_dispatch` input | `pinned` (default) or `xcode` (unvalidated, not on a tag) |
| `metal_probe`, `probe_proof` | inputs | skip the probe job, or its proof |
| `sp1` | `workflow_dispatch` / `workflow_call` input | `on` (default): the kit with SP1 (the sp1-guests and sp1 jobs); `off`: the RISC Zero kit only |
| `vars.ZKMINER_MACOS_SP1` | repository variable | optional: `off` turns SP1 off for push, pull request, a call without `sp1`, and `release.yml` on a tag (unset: `on`) |
| `sp1_ref` | `workflow_dispatch` input | with `sp1: on`, build this pushed hemilabs/sp1 commit instead of the pinned one (never a release) |
| `macos_sp1` | `release.yml` `workflow_dispatch` input | the release's SP1 setting (default `on`) |
| `PROBE_MIN_FREE_GIB` | `macos-probe.sh` env | the proof needs this much free disk for the Groth16 download (default 7) |
| `ASSEMBLE_BUILD_ONLY`, `ASSEMBLE_ENV_OUT`, `ASSEMBLE_ENV_ONLY` | `assemble-macos.sh` env | build without packaging; write the build environment (and stop) |
| `ZKMINER_VERSION`, `EXPECT_COMMIT` | `assemble-release.sh` env | what the macOS kit must say |
