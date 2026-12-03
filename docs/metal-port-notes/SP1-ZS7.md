# SP1-ZS7: SP1 on Metal in the macOS CI and the release

SP1 Metal port, Wave 4, item ZS7 (hemilabs/sp1 `sp1-gpu/docs/metal-port/PLAN.md` §6 W4):

> Z20 `build-macos.yml`, Z21 `release.yml` (runner `vars.ZKMINER_MACOS_RUNNER || 'zk-runner-mac-new'`,
> 14 GB disk: never download circuits in CI; GPU only as a non-blocking probe).

Inputs: the ZS5 hand-offs (durable guest source, PLAN E-W0-16; Go for the server; the disk), the ZS6
hand-offs (`KIT_SP1=1` once the job has the SP1 tree, Go and the disk; run `test-macos-kit-sp1.sh`
and `test-sp1-groth16.sh`; never the circuit; `check-macos-kit.py` already takes both kinds), owner
decisions D2 (24 GB minimum), D4 (guests prebuilt or from CI), D5 (SP1 on Metal off by default), the
no-cloud rule, and the rule to keep the TEMPORARY CI skip lines as they are.

Branch `sp1int/ZS7`, from `sp1-metal-int` at `a1684a1` (the ZS6 merge). Worktree
`/Users/user/zkminer/zk-miner-wt-sp1-ZS7`. Logs: `/Users/user/zkminer/scratch/sp1/W4/ZS7/`. Measured
on the M5 Max (36 GB, macOS 27.2.1) on 2026-11-24, with other agents loading the machine (load 3-11).
No workflow was run on GitHub (nothing is pushed), so everything about the runner is assumed or
derived, and marked so.

## What changed

| Finding | File | Change |
|---|---|---|
| Z20 | `.github/workflows/build-macos.yml` | **An SP1 setting**, `MACOS_SP1` = input `sp1` (manual: choice, default `off`; call: string), else the repository variable `ZKMINER_MACOS_SP1`, else `off`. The build job's new first step "SP1 setting" (`macos-sp1.sh check`) fails a run whose setting is neither `on` nor `off`, an `sp1_ref` without SP1 and an `sp1_ref` on a tag. With SP1 on, the build job uploads its RISC Zero kit as `dist-macos-risc0` (else `dist-macos`, as before). **New job `sp1-guests`** (ubuntu-latest): the guest ELFs, the same steps as `build-windows.yml`'s `sp1-guests` (pinned `sp1up` script, 6.0.1, the 7 guests), artifact `macos-sp1-guests`. **New job `sp1`** (needs `build`, `sp1-guests`; the macOS runner): the pinned Metal toolchain, the cargo cache, `macos-toolchains.sh` and `macos-go.sh`, `test-macos-sp1.sh`, the hemilabs/sp1 checkout, the guests verified against the pins, the SP1 worker, its unit tests, the Metal server, the kit with SP1 from the RISC Zero kit, its checks, upload as `dist-macos`, cleanup. **metal-probe** needs `build` and `sp1`, and runs after the build when SP1 is off, and only after a successful sp1 job when it is on. New manual input `sp1_ref`. Header comment. The **TEMPORARY skip `if:` lines of `build` and `cpu-tests` are unchanged** (byte for byte; a test checks them). `sp1` needs `build`, so it is skipped whenever `build` is; `sp1-guests` needs no job, so (fix round 1) it carries the same skip condition and comment itself. |
| Z21 | `.github/workflows/release.yml` | New manual input `macos_sp1` (choice, default `off`). The `macos` job passes `sp1: ${{ inputs.macos_sp1 \|\| vars.ZKMINER_MACOS_SP1 \|\| 'off' }}` (a tag reads the variable). The publish script reads the kit's `BUILDINFO` (python, from the tarball) and, for a kit with SP1, replaces the macOS row's RISC Zero sentence with one naming the SP1 prover (24 GB, off until `ZKMINER_SP1_METAL=1`, `--with-sp1-groth16`, 6.2 GB); it fails when that sentence is not there exactly once. A RISC Zero kit's notes are unchanged. |
| Z21 | `scripts/ci/assemble-release.sh` | Reads the hemilabs/sp1 pin from `Cargo.toml` and passes `--require-sp1-pin <it>` to `check-macos-kit.py`. |
| Z21 | `scripts/ci/check-macos-kit.py` | `--require-sp1-pin REV`: a kit with SP1 must say `sp1_rev=REV`, `sp1_rev_dirty=no`, `sp1_src=git`; a kit without SP1 passes; a REV that is not 40 hex digits is a usage error (2). So a manual `sp1_ref` build (local) never reaches a release. |
| ZS5/ZS6 hand-offs | `scripts/ci/macos-sp1.sh` (new) | `check`, `source <dir> [<rev>]` (one-commit-deep fetch, the Metal backend must be there: the current pin `d20bbb645` has no `sp1-gpu/scripts/metal-env.sh` and is refused with the owner-step message; `SP1_SRC=git` for the pin, `local` for another commit, which also warns that a release refuses it), `build-worker`, `unit-tests` (`Makefile.mac mac-test-sp1` with `--skip metal_device::tests::this_mac_is_supported`, then the target cut to the binary and stamp), `build-server` (then cut), `kit` (the RISC Zero kit's two programs into `target/release`, `assemble-macos.sh KIT_SP1=1 ASSEMBLE_SKIP_BUILD=1`; then the RISC Zero kit's files must be unchanged in it, the added files exactly the 4 SP1 ones, and `BUILDINFO` the RISC Zero kit's plus the SP1 lines), `kit-tests`. Builds set `SP1_METAL_CACHE_DIR=off`. |
| ZS5 hand-off (Go) | `scripts/ci/macos-go.sh` (new) | Go 1.26.11 darwin-arm64, SHA-256 pinned (`e3a42e67…cdff57`, go.dev/dl's value; it matches the prefix and suffix P1-BUILD recorded), unpacked into the tools dir; `GOPATH`, `GOCACHE` there, `GOFLAGS=-modcacherw`, `GOTOOLCHAIN=local`; GITHUB_PATH/GITHUB_ENV. 1.26.11 because every Metal server build of the port used it (`~/zkminer/env.sh`); Linux and Windows CI use 1.24.13 (`install-sp1-server-tools.sh`), and `go.mod` asks for 1.24. |
| — | `scripts/ci/test-macos-sp1.sh` (new) | 21 checks of `check` and `source` against a scratch git repo served by `file://` (no network). `lint-workflows.sh` and the sp1 job run it. |
| ZS6 hand-off | `scripts/ci/test-macos-kit-sp1.sh` (**ZS6's**, additive) | `KIT_SP1_TEST_SKIP_GPU=1` leaves out case 6a, the one case that probes the Metal device (6b-6d need none: the quarantine exit 8 comes before any launch). `SP1_TEST_TREE` names the SP1 tree for `groth16_vk.bin` (default `<repo>/../deps/sp1-metal`, which a runner does not have). |
| — | `scripts/ci/test-check-macos-kit.sh` | Section 3, `--require-sp1-pin`: a kit without SP1 passes; for a kit with SP1, a clean git build of its commit passes, another commit, `sp1_src=local` and a dirty build fail; a short REV is a usage error. |
| Z20 (GPU only as a probe) | `scripts/ci/macos-probe.sh` | For a kit with SP1: `install.sh --no-sp1` (nothing in the runner user's `~/.sp1`), and the launch/probe smoke gets `--sp1-worker <kit>/provers/zkminer-prove-sp1` (server `--version`, `--capabilities` with `backend=metal`, the worker's start). The proof smoke is unchanged: never an SP1 proof, never SP1's circuit. The summary names the SP1 revision. |
| — | `scripts/ci/macos-clean-home.sh` | Also removes `~/Library/Caches/sp1-gpu` (sp1-gpu's Metal library cache), should a manual build leave one. |
| — | `scripts/ci/test-workflow-expressions.py` | `simulate()`: jobs scheduled as GitHub does (`needs` order, the `needs` context, success() only when every needed job succeeded, failing jobs). The existing metal-probe check uses it. New: 15 SP1 cases (push with and without the variable, PR same-repo and fork, dispatch defaults/on/probe off, a failing sp1 or sp1-guests job, a failing build, calls with nothing/off/on/`yes`), the release's `sp1` per release event, input defaults and choices, the TEMPORARY skip lines, the sp1-guests job against build-windows.yml's (env and script of both steps, Rust version, guest list = `sp1-guests.sh names`), and release.yml's publish script run with a stand-in `gh` for a kit with SP1, without, and with no kit. |
| — | `scripts/ci/lint-workflows.sh` | Runs `test-macos-sp1.sh`. |
| — | `Makefile.mac` (**shared**, additive) | `SP1_TEST_ARGS ?=` and `$(SP1_TEST_ARGS)` after `--test-threads=1` in `mac-test-sp1` (2 lines + 1 comment). Empty by default, so the recipe is unchanged for everyone else. |
| — | `docs/ci-macos.md` | Jobs table, a section "SP1 on Metal" (setting, which SP1, both jobs, the disk figures), release wiring, pins (Go, SP1), local checks, knobs. |
| — | `RELEASE-DEPS.md` (**shared**) | The SP1 section: CI builds the kit with SP1 when the setting is on; the guest artifact's expiry does not affect the macOS CI; the fresh target sizes. |
| — | `docs/macos-beta.md` (**shared**) | Two sentences that said "until ZS7". |

No Rust source, no `Cargo.toml`/`Cargo.lock`, no `dispatcher.rs` change. No new crate. Nothing in
`build-windows.yml`, `build-docker.yml`, `e2e.yml` or `netguard-linux.yml`.

**Decisions taken here (open to the owner):**
- **Off by default everywhere** (manual input, variable unset, release input). SP1 on Metal is behind
  D5's ship decision, and the pinned commit cannot build it yet; with the variable unset the CI runs
  exactly the jobs of before.
- **A separate `sp1` job**, not `KIT_SP1=1` in the build job. The build job peaks at 11.76 GB of the
  runner's 13.79 GB (B9-CI); the SP1 builds would not fit beside its `target/`. The kit is assembled
  from the RISC Zero kit's programs instead, and the `kit` step proves that its RISC Zero half is that
  kit byte for byte.
- **Guests rebuilt in CI**, not fetched from the 7-day artifact: the macOS CI then has no expiring
  input, and D4 holds (CI artifact, Succinct's toolchain only on Linux).
- **The release ships SP1 only from the pinned commit, from git, clean** (`--require-sp1-pin`).

## Verified vs assumed

Verified on this Mac (logs in `scratch/sp1/W4/ZS7/`):
- Fresh builds with CI's settings in this worktree: server 3 min 08 s, 2.9 GB target + 274 MB Go cache
  (`server-size/`); worker 3 min 02 s, 2.7 GB (`worker-size/`); both pass the minimum-macOS link check
  (705+6 and 656+4 archives, all objects at 26.0). The 26 GB "tens of GB" figure in RELEASE-DEPS.md was
  an accumulated target, not a fresh build. My builds left `~/.sp1/circuits` untouched (no circuit
  download in a build).
- **The sp1 job's steps run end to end on this Mac** (`local-run/`), in its order, with its
  environment (`ci-env.sh`: the job's cargo env, Go from `macos-go.sh`, the guests from the fixtures,
  `SP1_DIR` from `macos-sp1.sh source` of a local mirror at `bf7fa259a`, local mode):
  `macos-go.sh` (real download, SHA-256 matched; second run skips; a bad URL and a bad archive fail) →
  `source` (150 MB checkout, 1.4 s; the pin is refused) → `build-worker` (2 min 57 s, rc 0) →
  `unit-tests` (76 build-script checks, 17 circuit-installer checks, **71 worker unit tests passed, 2
  ignored, 1 filtered**, 7.4 s; target 2.8 GB → 53 MB) → `build-server` (2 min 35 s; 2.9 GB → 82 MB)
  → `kit` (the RISC Zero half unchanged, BUILDINFO = RISC Zero's + SP1 lines, 177 MB unpacked) →
  `kit-tests` (check-macos-kit.py ok; test-check-macos-kit.sh 21/21; test-macos-kit-sp1.sh 43/43 with
  6a skipped). The `kit` step's BUILDINFO comparison caught a real case on the first try: a dirty
  worktree (commit_dirty=yes against the RISC Zero kit's no).
- The RISC Zero kit there was not a fresh RISC Zero build (disk and time): it was assembled from the
  rc2 kit's two programs at this commit with `ASSEMBLE_SKIP_BUILD=1 KIT_SP1=0`, the same packaging the
  build job does after its build.
- `test-macos-kit-sp1.sh` without the skip (the real worker and server, case 6a on the GPU): **44/44**.
- `macos-probe.sh` on the kit with SP1, `PROBE_PROOF=0`, scratch HOME: exit 0, both SP1 launch
  checks ok (`backend=metal executor=portable tier-settings=2^27,2^28,auto commit=bf7fa259a…`), nothing
  written to that HOME's `.sp1`.
- `test-check-macos-kit.sh` on the RISC Zero kit: 18/18 (3a and 3e for a kit without SP1).
- `lint-workflows.sh`: actionlint 1.7.12 with shellcheck 0.11.0 over every workflow (the `run:`
  scripts included) clean; test-workflow-expressions **1558/1558**; test-sp1-fork-check 172/172;
  test-macos-sp1 21/21. `shellcheck -S warning` clean on every script touched.
- Mutants of the workflow files, each caught by test-workflow-expressions (`mutants`, run inline):
  the build job always uploading `dist-macos` (9 failures); the probe's earlier `if:` that let it run
  after a failed sp1-guests job (1; this was my own first version, found by the simulation); the
  release notes never naming SP1 (2); one guest dropped from the sp1-guests job (2); the cpu-tests
  TEMPORARY skip line changed (1).

Assumed (not run, nothing pushed):
- **Anything on GitHub**: the jobs' scheduling and expressions are verified by the evaluator only;
  `vars` in a workflow-level `env:` and in a called workflow (they are the caller repository's
  variables), and fetching a commit by SHA from github.com (`git fetch --depth 1 origin <sha>`, which
  GitHub serves for reachable commits) are documented behaviour, not observed here.
- **The runner's disk and memory for the sp1 job.** Derived, not measured; corrected in fix round 1
  (below): the original "about 3 GB at a time, the HOME toolchains the same as the build job's" was
  wrong on both counts. The worker's unit tests' RSS on a 14 GB runner is not measured (their
  CPU-prover tests took about 8 GB in ZS5's run).
- **Bit-identical guest rebuilds.** `sp1-guests.sh` records that two CI runs built the same bytes; a
  third (this job) is expected to, and the job fails with the guest's name if not.
- `assemble-release.sh` was not run (it needs every Linux artifact); its new lines are the sed that
  `Makefile.mac` uses for the same pin (output checked here) and the checker option tested above.
- The release notes script ran on this Mac with python3 3.9 and bash; ubuntu-latest has newer ones.

## Tests and gates

| Gate | Command | Result |
|---|---|---|
| Workflow lint | `PATH=~/zkminer/bin:$PATH scripts/ci/lint-workflows.sh` (`lint-workflows.log`) | ok: actionlint clean, 1558/1558, 172/172, 21/21 |
| sp1 job steps | `local-run/*.log` (above) | all rc 0 |
| Kit checks | `test-check-macos-kit.sh` (SP1 kit / RISC Zero kit); `test-macos-kit-sp1.sh` (skip / full) | 21/21, 18/18; 43/43, 44/44 |
| Probe | `gpu-run --light -- env HOME=<scratch> PROBE_PROOF=0 macos-probe.sh <SP1 kit>` (`probe2.log`) | exit 0 |
| shellcheck | `-S warning` on the 9 scripts touched | clean |
| Linux/Windows | no Rust or Linux/Windows workflow change; `Makefile.mac` is macOS-only. `cargo check --target x86_64-unknown-linux-gnu` not needed (nothing it compiles changed) | — |
| cargo fmt / clippy | no Rust changed | — |
| CI skip lines | test-workflow-expressions §5 checks both `if:` lines byte for byte | unchanged |

GPU use: builds and tests under `gpu-run --light`, the worker's unit tests under `gpu-run --huge`
(they run SP1's CPU prover; the lock waited 163 s for another agent's run), memguard running.
**One process slip:** the first probe run set `HOME` to a scratch dir *around* `gpu-run`, so gpu-run
took its lock in that HOME's `zkminer/.gpulock`, not the machine-wide one (a light run of about a
minute, launch checks only). It was rerun with `gpu-run --light -- env HOME=…` under the real lock
(`probe2.log`); the result is that run's.

Disk: 45 GiB free at the start, 26-43 GiB during the runs (other agents); below 40 GiB I first
deleted my own targets (`target/sp1`, `target/sp1-server`, `target/go-cache`).

## Numbers

| What | Figure | Source |
|---|---|---|
| SP1 server, fresh release build, CI settings | 3 min 08 s; target 2.9 GB (of it `sp1-native-bins` 0.86 GB) + Go cache 0.27 GB; binary 86 MB | `server-size/chunk1.log` |
| SP1 worker, fresh | 3 min 02 s (2 min 57 s in the local run); 2.7 GB; binary 56 MB | `worker-size/`, `local-run/build-worker.log` |
| Worker unit-test build on top | +0.1 GB, about 1 min 10 s; tests 7.4 s | `local-run/unit-list.log`, `unit-tests.log` |
| Pruned targets | worker 53 MB, server 82 MB | `local-run/*.log` |
| SP1 checkout, depth 1 | 150 MB | `local-run` source |
| Go 1.26.11 | 65 MB download, 259 MB unpacked; module cache 89 MB | `go.log` |
| Kit with SP1 | 177 MB unpacked (RISC Zero kit 128 MB) | `kit.log` |

## Owner steps

1. **Move the SP1 pin** to a pushed hemilabs/sp1 commit with the Metal port (push `zkminer/metal`
   after review, C1 green, bump `Cargo.toml`'s `[patch.crates-io]` rev and `Cargo.lock`). Until then
   an SP1 run fails at "hemilabs/sp1" by design.
2. **First run with SP1 on**: `workflow_dispatch` of build-macos.yml with `sp1: on` (before step 1,
   with `sp1_ref: <the pushed zkminer/metal commit>`). Check in the log: the guests verify (bit-identical
   rebuild), each `macos-disk.sh` line (the runner's real peak; the derived figure is about 5 GB at
   the server build, fix round 1), that `~/.rustup/toolchains` holds no `stable-*` afterwards, the unit tests' memory on 14 GB, the job's time on 5 cores, and that the server step passes with the
   runner's minimal 1.97.1 (no rust-src; fix round 2). Then one proof with that kit's 1.97.1 server
   on a 24 GB+ Mac (`stark_secs`, against the W3b gate's 1.100.0 server). Record them
   in this note.
3. Then decide `ZKMINER_MACOS_SP1` (`on` makes push, PR and tag releases build the kit with SP1). D5
   still governs the kit's default.
4. A release with SP1: `release.yml` dispatch `macos_sp1: on` (dry run first), then the notes' macOS row.
5. Optional, durable guest copy for local builds: attach `macos-sp1-guests` to releases, or keep
   `~/zkminer/fixtures/sp1/elf` as the copy of record (the CI no longer depends on the expiring artifact).

## Hand-offs

- **ZS3 / ZS3d (tier choice and runtime adaptation, the owner's 2026-11-24 decision):** the sp1 job
  runs every unit test of the worker binary, so their worker-side tests (ZS3's `metal_tier.rs`) run in
  CI on merge. Tests that read this host's memory or GPU must be added to `MACOS_SP1_HOST_TESTS` in
  `scripts/ci/macos-sp1.sh`, or they run on a 14 GB VM. Their zkminer-prover tests (ZS3's
  `sp1_metal_sizing`) are not in `macos-cpu-tests.sh`'s filter (`discovery:: dispatcher::`): add the
  module there (host-reading tests into `MACOS_HOST_TESTS`). CI never proves, so the 2^27/2^28 choice
  and the down/upshift are covered only by those unit tests; the end-to-end check stays on owner
  hardware (ZS10/ZS12).
- **ZS5 (Makefile.mac text):** `mac-prereqs-sp1` and the header still say "6.5 GB … tens of GB more";
  the fresh figures are 2.7 and 2.9 GB (+0.27 GB Go cache).
- **ZS10:** the RC check can take the kit from a `sp1: on` run.
- **ZS6:** `test-macos-kit-sp1.sh` gained `KIT_SP1_TEST_SKIP_GPU` and `SP1_TEST_TREE` (additive).
- **Merge:** shared files `Makefile.mac` (2 lines in `mac-test-sp1`), `RELEASE-DEPS.md`,
  `docs/macos-beta.md` (2 sentences); the rest are CI files only this item edits in W4.

## Fix round 1

Reviewer findings (1 major, 10 minor; several were the same finding from two reviewers) and what
was done. `sp1-metal-int` had not moved (still `a1684a1`), so nothing was merged.

| Finding | Fix |
|---|---|
| **major**: the server was built with the hemilabs/sp1 tree's unpinned `stable` (its `rust-toolchain.toml`), which rustup installs by itself into the runner's persistent `~/.rustup` (1.1 GB; it would halve the build job's ~2 GB of free disk) and which made release kits depend on whatever stable was current | `macos-sp1.sh` runs every `make` with `RUSTUP_TOOLCHAIN=<rust-toolchain.toml's channel>` (1.97.1, what `macos-toolchains.sh` installs; the fork's `rust-version` is 1.88). `build-server` prints the rustc it uses, compares `rustup toolchain list` before and after, and on a new toolchain uninstalls it and fails. Verified: a fresh server build with CI's settings through `macos-sp1.sh build-server` used 1.97.1 (the binary carries `/rustc/8bab26f4f…` 84 times, 1.97.1's commit; none of stable 1.100.0's `0ef1bc386…`), toolchain list unchanged, link check, `--version` 6.8.1, `backend=metal`, 167 s, target 3.0 GB → 82 MB (`r1-server/build.log`). Not verified: the CI toolchain has only `--profile minimal` + rustfmt + clippy, this Mac's 1.97.1 also has rust-src and four more std targets; nothing in the server's crates uses `build-std` or `rustc_private` (grep), so those are not expected to matter. |
| sp1-guests had no TEMPORARY skip (two reviewers) | Same condition and comment as `build`/`cpu-tests` appended to its `if:`; the existing lines are unchanged. Test cases: same-repo PRs from each of the three branches with the variable on run no job; from another branch, all five. |
| sp1-guests ran even when the setting check would reject the run (bad `sp1_ref`, `ref` on a tag, `ON`, which `==` matches ignoring case) | sp1-guests' first step after checkout is the build job's "SP1 setting" step (same env and script; a test compares them), so such a run stops within seconds. `needs: build` was not used: it would serialize up to 60 min of Linux build behind the macOS build. |
| the sp1 job's cache used the build job's key: always an exact hit, never saved, so the SP1-only crates were never cached (two reviewers) | `macos-sp1.sh source` also writes `SP1_CARGO_LOCK` (SHA-256 of the SP1 tree's `Cargo.lock`; a tree without one is refused). The cache step moved after the "hemilabs/sp1" step and before the toolchains (so `cargo install rzup` on an empty runner also gets it), key `macos-cargo-sp1-<build job's hash>-${{ env.SP1_CARGO_LOCK }}`, restore-keys `macos-cargo-sp1-` then `macos-cargo-`. The build job's `macos-cargo-` restore prefix can now also restore an SP1 cache (a superset: more to download, nothing missing). |
| three wiring mutants survived | New checks in test-workflow-expressions §6b: the build job's check step (and its position), sp1-guests' copy of it, the sp1 job's check, the guest `verify` line and its order before the worker build, the sp1 cache key/restore-keys/position, and `assemble-release.sh`'s every `check-macos-kit.py` call carrying `--require-sp1-pin "$sp1_pin"` with `sp1_pin` evaluating to the Cargo.toml pin. Mutants (`r1-mutants/run.sh`, `mutants.log`): the reviewers' three (no-check-step, no-guest-verify, assemble-no-pin) and five more (sp1-guests without the skip, without its check step, sp1 back on the shared key, the key without the lock hash, sp1 without its check) are all caught; the unmutated copy passes. |
| `macos-go.sh` left `go.tar.gz` after a SHA-256 mismatch | Removed on a mismatch and on a failed download (checked with a junk `file://` URL and a missing one: the tools dir is empty afterwards). |
| the disk figures left out the crate sources, Go, the checkout and the toolchain | Measured the server's crates with an empty `CARGO_HOME`: `registry/src` 1.1 GB, `git/checkouts` 65 MB, `registry/cache` 124 MB, `registry/index` 49 MB, `git/db` 23 MB. `docs/ci-macos.md` now gives the peak at the server build as about 5 GB (derived from those figures, not measured as one peak; the worker-only sources are not separated out), and no second Rust toolchain. |

Tests and gates of this round: `lint-workflows.sh` (actionlint + shellcheck over every workflow
clean; test-workflow-expressions **1865/1865**; test-sp1-fork-check 172/172; test-macos-sp1
**29/29**, with 8 new: `SP1_CARGO_LOCK`, the no-lock refusal, build-server's Rust pin, the target
pruning, the toolchain guard with uninstall, a failing build's exit code; `r1-lint-workflows.log`);
`shellcheck -S warning` on the three scripts touched, clean; the server build above under
`gpu-run --light` with memguard running. The worker, unit tests and kit steps were not rerun: this
round does not change them (`mk` now sets `RUSTUP_TOOLCHAIN` for them too, to the channel the
zk-miner tree's own `rust-toolchain.toml` already selects).

Hand-offs of this round:
- **ZS5/ZS6 (local builds):** `Makefile.mac mac-build-sp1-server` itself still takes the fork's
  `stable` (1.100.0 on the dev Mac), so a local kit's server and the CI kit's server are built with
  different Rust (1.100.0 and 1.97.1). The W3 gate figures were measured with the former; nothing
  here measures a proof with a 1.97.1 server (CI never proves). Pinning `Makefile.mac` too
  (`RUSTUP_TOOLCHAIN` in the recipe) is a one-line change, left to the owner of that recipe.
- **Merge:** this round touches CI files and docs only (`build-macos.yml`, `macos-sp1.sh`,
  `test-macos-sp1.sh`, `macos-go.sh`, `test-workflow-expressions.py`, `docs/ci-macos.md`, this
  note). No shared file.

## Fix round 2

**Merge first:** `sp1-metal-int` had moved to `a6c34aa` (Merge ZS9: the SP1 worker's server
lifecycle, `main.rs`, `server_lifecycle.rs`, `docs/macos-beta.md`, `SP1-ZS9.md`). It was merged
into `sp1int/ZS7` (`git merge --no-ff`, no conflict; ZS9 touches no CI file) before the fixes.

Reviewer findings: 2 major (the same one from two reviewers), 7 minor.

| Finding | Fix |
|---|---|
| **major** (two reviewers): `test-macos-sp1.sh` failed whenever `TMPDIR` ends in `/`, macOS's default (`/var/folders/.../T/`), so the sp1 job's "hemilabs/sp1" step and the `lint-workflows.sh` gate failed in a default shell. `mktemp -d "$TMPDIR/..."` kept the `//`, and `macos-sp1.sh source` writes `SP1_DIR` canonical (`cd && pwd`). There since round 0; round 1's runs passed only because `ci-env.sh` set a TMPDIR without the slash | The test's dir is canonical: `T=$(cd "$(mktemp -d ...)" && pwd)`. The test then runs itself once more with `TMPDIR=$T/slash/` and counts that as one case (it must pass in full). Checked: under this session's default `TMPDIR=/var/folders/rf/.../T/` the test gives **37/37** (the nested run 36/36); the old `T=` line in a copy of the new test fails 2 cases under that TMPDIR (the reviewers' `GITHUB_ENV: SP1_DIR=...//co` case, and the nested run). `lint-workflows.sh` under the default TMPDIR: rc 0. The other scripts the sp1 job runs that put dirs under TMPDIR were run once under the default TMPDIR too (`r2/`): `assemble-macos.sh` (the RISC Zero kit of this commit, rc 0), `macos-sp1.sh kit` (rc 0), `macos-sp1.sh kit-tests` (rc 0: 21/21, 43/43). |
| The toolchain guard was only in `build-server` | `guarded()` in `macos-sp1.sh`: `build-worker`, `unit-tests`, `build-server`, `kit` (its `assemble-macos.sh` call) and `kit-tests` (its `test-macos-kit-sp1.sh` call) all fail, and uninstall it again, when rustup's toolchain list grew during the step. New tests: `build-worker` with a stand-in make that installs `stable` fails and uninstalls it; `build-worker` runs make with the pinned Rust. |
| `build-server` probed `RUSTUP_TOOLCHAIN=$ch rustc -V` before checking that the channel is non-empty | `need_channel` (sets `ch` or dies: "no channel in .../rust-toolchain.toml") runs before the probe, in `mk` and in `guarded`. `MACOS_SP1_TOOLCHAIN_TOML` stands in for the file in the test. New test: a `rust-toolchain.toml` with no channel fails `build-server` before rustc or make runs. |
| Local and CI kits built the server with different Rust (1.100.0 local, 1.97.1 CI) | **`Makefile.mac` (shared, additive):** `SP1_SERVER_RUST ?=` this repository's `rust-toolchain.toml` channel; `mac-build-sp1-server` fails if it is empty, exports it as `RUSTUP_TOOLCHAIN` after the env scripts, prints its `rustc -V` in the build line, and `SP1_SERVER_RUST=stable` gives the old behaviour back. `macos-sp1.sh`'s `mk` passes `SP1_SERVER_RUST=$ch` as well. Checked with the real recipe and a stand-in `cargo` first on PATH (`ENV_SH=/nonexistent`, the local-run SP1 tree, `r2-make/make.log`): cargo ran with `RUSTUP_TOOLCHAIN=1.97.1` and `rustc 1.97.1 (8bab26f4f 2026-07-14)`; with `SP1_SERVER_RUST=` the recipe stops with "no channel". A real build through this recipe with 1.97.1 was round 1's (`r1-server/build.log`, the same `RUSTUP_TOOLCHAIN`, then exported by `macos-sp1.sh`). **Still not done: no proof has run with a 1.97.1 server** (CI never proves; every W3 gate figure is a 1.100.0 server's). From this commit on, a local kit's server is a 1.97.1 build, so the next owner or ZS10 RC proof measures it; that is the owner step below. |
| The runner's unit-test memory (about 8 GB RSS in ZS5) on 14 GB/5 cores, the bit-identical guest rebuild, the real disk peak (about 5 GB, derived) | Unchanged: assumed, and Owner step 2 (the first `sp1: on` run) records them. Not measured here either: the data volume had 32-37 GiB free this round, under the 40 GiB build rule, and I have no stale target of my own big enough to free it. |
| The rust-src component: this Mac's 1.97.1 has it, the runner's (`--profile minimal` + rustfmt + clippy) does not | Not tested by a build without it (I cannot remove a component of the shared toolchain here). Searched again: no `build.rs` in the SP1 tree or in this repository mentions `rust-src`, `build-std`, `llvm-tools` or `rustc-dev`. Assumed, and part of Owner step 2 (the server step passing on the runner shows it). |
| The sp1 job's own cache key saves a second ~1 GB archive in the 10 GB Actions cache | Documented in `docs/ci-macos.md` (step 2 of the sp1 job): the cost, when it happens (either lock changes, SP1 on), and that LRU eviction can push out the build job's entry sooner. No change to the keys. |
| The note said `sp1-metal-int` had not moved | Merged (above). |

**Process slip this round:** my first check of the `Makefile.mac` recipe with a stand-in `cargo` ran
with the default `ENV_SH`. `env.sh` put the real cargo back first on PATH, and a real server build ran
for about 2 minutes outside `gpu-run`, with memguard running, until the command's timeout stopped it.
I deleted its partial target (2.8 GB in `scratch/sp1/W4/ZS7/r2-make/target`) at once and reran the
check with `ENV_SH=/nonexistent`. No other heavy SP1 process was running at the time (checked with
`pgrep`).

Tests and gates of this round (logs in `scratch/sp1/W4/ZS7/r2/`, under the default
`TMPDIR=/var/folders/rf/.../T/`): `lint-workflows.sh` rc 0 (actionlint 1.7.12 with shellcheck 0.11.0 clean,
test-workflow-expressions 1865/1865, test-sp1-fork-check 172/172, test-macos-sp1 **37/37**);
`shellcheck -S warning` on `macos-sp1.sh` and `test-macos-sp1.sh` clean; `assemble-macos.sh` (the RISC
Zero kit of `05677c5`, `ASSEMBLE_SKIP_BUILD=1`), `macos-sp1.sh kit` and `kit-tests` rc 0 (`check-macos-kit.py` ok, `test-check-macos-kit.sh` 21/21, `test-macos-kit-sp1.sh` 43/43 with 6a skipped), the 1.97.1 server and worker of round 1.
The worker, unit-test and server builds were not rerun (disk; their commands are unchanged apart
from the guard, which the stand-in tests cover). Linux/Windows: no Rust, workflow or Linux/Windows
script changed; `Makefile.mac` is macOS-only.

Hand-offs of this round:
- **ZS10 / owner:** the first proof with a 1.97.1 server (any local kit from this commit on, or a CI
  kit from an `sp1: on` run): `stark_secs` of zkop-mix(3202) at the 24 GB tier, to compare with the
  W3b gate's 23.547 s (a 1.100.0 server).
- **Merge:** shared file `Makefile.mac` (round 2: `SP1_SERVER_RUST`, 3 lines at the SP1 variables, 3
  in `mac-build-sp1-server`, 1 word in the header's override list; round 0: 2 lines in
  `mac-test-sp1`). Everything else this round is CI files and docs (`macos-sp1.sh`,
  `test-macos-sp1.sh`, `docs/ci-macos.md`, this note).

## How to rerun

```bash
cd /Users/user/zkminer/zk-miner-wt-sp1-ZS7
S=/Users/user/zkminer/scratch/sp1/W4/ZS7; L=$S/local-run
PATH=~/zkminer/bin:$PATH scripts/ci/lint-workflows.sh    # any TMPDIR, with or without a trailing / (fix round 2)
source $L/ci-env.sh            # the sp1 job's env; SP1_DIR from: SP1_GIT_URL=file://<sp1 mirror> scripts/ci/macos-sp1.sh source $L/sp1 <rev>
~/zkminer/bin/gpu-run --light -- scripts/ci/macos-sp1.sh build-worker
~/zkminer/bin/gpu-run --huge --wait 300 -- scripts/ci/macos-sp1.sh unit-tests
~/zkminer/bin/gpu-run --light -- scripts/ci/macos-sp1.sh build-server
# fix round 1: the server with the pinned Rust and an empty CARGO_HOME (sizes): $S/r1-server/run.sh
# the round's mutants: $S/r1-mutants/run.sh "$PWD" $S/r1-mutants
scripts/ci/macos-sp1.sh kit <RISC Zero kit of HEAD> $L/dist
scripts/ci/macos-sp1.sh kit-tests <RISC Zero kit of HEAD> $L/dist/zkminer-*-macos-arm64.tar.gz
~/zkminer/bin/gpu-run --light -- env HOME=$L/home PROBE_PROOF=0 scripts/ci/macos-probe.sh $L/dist/zkminer-*-macos-arm64.tar.gz $L/probe
```

The RISC Zero kit of HEAD: `ASSEMBLE_SKIP_BUILD=1 AOT_ARCHES=none KIT_SP1=0 ENV_SH=/nonexistent
scripts/ci/assemble-macos.sh <dir>` with a kit build's `zkminer` and `zkminer-prove-risc0-metal` in
`target/release`, on a clean tree. Delete `target/` of this worktree at merge.
