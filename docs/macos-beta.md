# macOS beta release kit (maintainers)

How the Apple Silicon (Metal) beta of zk-miner on RISC Zero 3.1 is built, what it contains and why,
and how it was validated. The user-facing text ships in the kit as `README.md`
(`packaging/macos/README.md`). Evidence and numbers are in `docs/metal-port-notes/B9-PKG.md` and (macOS 26) `B9-M26.md`. The
build dependencies (the pinned hemilabs/risc0 rev, the toolchains) are in `RELEASE-DEPS.md`.

## Build the kit

**The release kit has no offline GPU pipeline archives.** CI builds it: `.github/workflows/build-macos.yml`
job `build` (`docs/ci-macos.md`), which `release.yml` calls, so a release ships the kit that workflow
built and checked. On the runner the job runs `assemble-macos.sh` twice, `ASSEMBLE_BUILD_ONLY=1` (build
and its checks) and, after `macos-prune-target.sh`, `ASSEMBLE_SKIP_BUILD=1 AOT_ARCHES=none` (package and
check), then `check-macos-kit.py` and `test-check-macos-kit.sh` on the tarball.

The same kit on an Apple Silicon Mac with the toolchains of `RELEASE-DEPS.md` (the Metal toolchain,
the rzup Rust guest toolchain, protoc, python3), from a clean checkout:

```sh
AOT_ARCHES=none scripts/ci/assemble-macos.sh dist/macos
# -> dist/macos/zkminer-<version>-macos-arm64.tar.gz and dist/macos/SHA256SUMS
python3 -I scripts/ci/check-macos-kit.py --version <version> --commit "$(git rev-parse HEAD)" \
    dist/macos/zkminer-<version>-macos-arm64.tar.gz
```

Pass `AOT_ARCHES=none`. The script's own default, `applegpu_g17s`, adds an archive set, and
`check-macos-kit.py` (which `release.yml` runs) then fails the kit: its README says "This kit has no
offline GPU pipeline archives" and only describes a kit without them (BETA-FIX). A kit with archives
needs that README text back first ("Offline archives" below).

The script runs these steps in order:

1. **Build.** `make -f Makefile.mac mac-build-worker` (`RISC0_SRC=git` by default, the pinned rev),
   with the minimum-macOS settings below. Before and after it, the risc0 commit built must contain
   the M2 NTT fix `f402661b0` (`scripts/ci/macos-validated.sh` `RISC0_M2_NTT_FIX`; checked with
   `git merge-base --is-ancestor` in cargo's git database, or the `RISC0_DIR` checkout with
   `RISC0_SRC=local`; a history it cannot read is refused too). `BUILDINFO` records
   `risc0_m2_ntt_fix=<sha> ok`, which `check-macos-kit.py` requires (KS1F, `RELEASE-DEPS.md`).
2. **Check the build.** Both binaries must be arm64, have LC_BUILD_VERSION `minos` = the minimum,
   link only system libraries, and carry a valid signature. Every metallib the worker embeds must
   target the minimum. (With `ZKMINER_MACOS_MIN=sdk` the script instead reads the binaries' minos
   and the metallibs' target, which must each be one value, and takes the newer as the minimum.)
3. **Archive set.** Skipped with `AOT_ARCHES=none` (the release kit): `metal-aot/` stays empty.
   Otherwise `make mac-build-aot` builds the offline Metal archive set for `AOT_ARCHES`, keyed
   `macos<N>` for each of `AOT_OS_MAJORS` (it needs a Metal device for risc0's dump tests).
4. **Stage.** It lays out `zkminer-<version>-macos-arm64/` (layout below), writes `BUILDINFO` and the
   kit's `SHA256SUMS`, normalizes modes and mtimes, and strips xattrs. It then packs a gzip tarball
   with `COPYFILE_DISABLE=1 tar --no-xattrs` (no `._` entries, no quarantine flag from the build
   host).
5. **Check the tarball.** `scripts/ci/check-macos-release.sh` runs on it (below), then the script
   writes `SHA256SUMS` over the tarball.

Settings (environment):

| variable | default | |
|---|---|---|
| `ZKMINER_MACOS_MIN` | `26.0` | minimum macOS; `27.0` = B9-PKG's kit (revert knob); `sdk` = no target flags (revert knob): minos 11.0 and metallibs for the build SDK, so the kit's `min_macos` is the SDK's version (27.2 here) |
| `AOT_ARCHES` | `applegpu_g17s` | GPU families of the archive set; `none` = no set, **what the release kit and CI use** (the kit README describes a kit without archives) |
| `AOT_OS_MAJORS` | the validated majors (`27`, `scripts/ci/macos-validated.sh`), whatever macOS the build host runs | macOS major versions the set has archives for (key `macos<N>`, built with `metal-tt -macos-version-min <N>.0`); `26 27` adds an unvalidated `macos26` set (below), and needs `AOT_ALLOW_UNVALIDATED_OS=1` |
| `AOT_ALLOW_UNVALIDATED_OS=1` | | opt-in for an archive key outside `VALIDATED_AOT_OS_MAJORS` (assemble and the check refuse it otherwise; `BUILDINFO` `aot_os_unvalidated` lists it) |
| `METAL_COMPILER_UNVALIDATED=1` | | opt-in for metallibs from another compiler than `VALIDATED_METAL_COMPILER` (`BUILDINFO` `metal_compiler_validated=no`) |
| `AOT_VALIDATED` | `applegpu_g17s` | families `install.sh` installs archives for (written to `BUILDINFO`) |
| `AOT_SRC` | | a prebuilt set for this exact worker (digests are checked) |
| `RISC0_SRC` | `git` | `local` builds a risc0 checkout (`RELEASE-DEPS.md`) |
| `ZKMINER_VERSION` | `[workspace.package].version` | |
| `ASSEMBLE_SKIP_BUILD=1` | | package `target/release` as it is (the checks still apply) |
| `KIT_SP1` | `0` | `1` = the kit with SP1 on Metal (below, SP1 Metal port ZS6); `0` = the RISC Zero kit, byte for byte the README and file set of before (CI builds this one unless its SP1 setting is on: `docs/ci-macos.md`, ZS7) |
| `SP1_DIR`, `SP1_SRC`, `SP1_TARGET_DIR`, `SP1_SERVER_TARGET_DIR`, `SP1_ALLOW_DIRTY`, `SP1_ALLOW_UNPINNED` | as in `Makefile.mac` | with `KIT_SP1=1`: the SP1 tree and the two SP1 target dirs (`RELEASE-DEPS.md` "SP1 on Metal"). A local `SP1_DIR` must contain the commit `Cargo.toml` pins (SP1-PIN), so the default `../deps/sp1-metal` (pre-pin branch) is refused; build the pin as CI does with `SP1_SRC=git` and `SP1_DIR=<a checkout at the pin>` (`scripts/ci/macos-sp1.sh source <dir>`) |

Wall time on the M5 Max (W10-DOC, `AOT_ARCHES=none`, risc0 through the local mirror, warm risc0 kernel
cache): 69 s for the CLI and 194 s for the worker from an empty `target/`, then 71 s for
`assemble-macos.sh` itself (cargo no-op, checks, packing). The kit is 121 MB packed and 192 MB
unpacked. A kit with an archive set adds the dump tests and 11 archives (113 s, B9-PKG note).

### The kit with SP1 (`KIT_SP1=1`)

```sh
eval "$(scripts/ci/macos-sp1.sh source ../scratch/sp1-pin)"            # a checkout of the pinned hemilabs/sp1 commit; SP1_SRC=git
KIT_SP1=1 AOT_ARCHES=none scripts/ci/assemble-macos.sh dist/macos   # needs Go (RELEASE-DEPS.md)
```

What `KIT_SP1=1` adds (SP1 Metal port ZS6, `docs/metal-port-notes/SP1-ZS6.md`):

1. **Build.** After the RISC Zero build, `make -f Makefile.mac mac-build-sp1` with the kit's
   `ZKMINER_MACOS_MIN`: the worker into `target/sp1/release/zkminer-prove-sp1` and the Metal
   `sp1-gpu-server` into `target/sp1-server/release`, each through `sp1-check-link.sh` (no object
   newer than the minimum in the binary or any archive it links) and each with its `.sp1-commit`
   stamp (ZS5).
2. **Checks.** Both SP1 binaries pass the same binary checks as the others (arm64, minos, system
   libraries only, signature, every metallib for `metal_target`). The server's metallib must come
   from the same, validated compiler as the RISC Zero worker's. The two stamps must name one SP1
   tree, the server's `--capabilities` `commit=` that tree's commit and `backend=metal`, and its
   `--version` Cargo.lock's `sp1-sdk` (the worker's SDK refuses another). A `+dirty` tree needs
   `SP1_ALLOW_DIRTY=1` (`BUILDINFO` `sp1_rev_dirty=yes`). `SP1_DIR`, when it is a git checkout,
   must still be at that commit. **The worker must carry the kill switch** (`ZKMINER_SP1_METAL`,
   KS1): without it SP1 on Metal could not be turned off, and the M5 Max default (KS1B) would not
   apply. The circuit
   version comes from `SP1_DIR/SP1_CIRCUIT_VERSION`, and `scripts/mac/sp1-groth16-<version>.sha256`
   must exist and pin the `groth16_vk.bin` that SP1's verifier embeds
   (`crates/verifier/vk-artifacts/groth16_vk.bin`).
3. **Stage.** `provers/zkminer-prove-sp1`, `provers/sp1-gpu-server-metal` (the server under the name
   discovery and `bundled_server.rs` use), `tools/sp1-groth16.sh` and the pins as
   `tools/sp1-groth16.sha256`. The README keeps its `<!-- kit:sp1 -->` blocks and drops the
   `<!-- kit:no-sp1 -->` ones (the reverse without SP1); the marker lines go either way.
   `check-macos-kit.py` fails a README with a marker left, an SP1 kit's README without "SP1 on
   Metal is on by default on M5 Max Macs with 36 GB or more" or with "SP1 and OpenVM jobs are not
   proven on a Mac", and the reverse.
4. **BUILDINFO** gets `sp1=yes`, `sp1_rev` (the hemilabs/sp1 commit), `sp1_rev_dirty`, `sp1_tree`,
   `sp1_src`, `sp1_sdk_version`, `sp1_server`, `sp1_metal_default=m5max-36gb` (on by default only
   on M5 Max Macs with 36 GB or more, KS1B; `check-macos-kit.py` and `check-macos-release.sh` reject
   any other value), `sp1_aot=none`,
   `sp1_circuit_version` and `sp1_groth16_url`. The RISC Zero kit gets `sp1=no`; a kit without the
   line (before ZS6) reads as `sp1=no`.

Not in the kit: SP1's Groth16 circuit (6.2 GB download, 8.4 GB unpacked). `install.sh
--with-sp1-groth16` or the SP1 worker's first warm-up fetch it from
`sp1-circuits.s3-us-east-2.amazonaws.com`. Succinct publishes no digest and the SDK checks none, so
the kit pins every unpacked file (`scripts/mac/sp1-groth16-v6.1.0.sha256`, hashed from the install the
W3 Metal Groth16 proofs verified with), and `tools/sp1-groth16.sh` installs only matching files. It
installs as the worker does (`warmup.rs` `ensure_installed`: the same lock file, staging directory
and `.complete` marker), so either may come first. The worker's own download still checks no
digest (hand-off in SP1-ZS6.md). No offline archives for the SP1 server yet (PLAN O8): its first
start compiles the pipelines, 28.5-31.5 s measured cold on the M5 Max (W3 V8).

`install.sh` installs the SP1 worker and server only on a Mac with at least 24 GiB of RAM (D2;
`--force` overrides), into `provers/` and the server also into `~/.sp1/bin`, quarantine cleared on
all three (ZS8). When it does not install SP1 (a smaller Mac, `--no-sp1`, a kit without SP1) it
removes an earlier install's SP1 worker and server from `provers/`, so the miner never pairs this
kit's RISC Zero worker with another kit's SP1 worker. `tools/macos-smoke.sh --sp1` adds SP1's launch
checks and the SP1 worker's own `--benchmark` with `ZKMINER_SP1_METAL=1`; whenever an SP1 worker is
installed, a quarantined SP1 server copy is exit 8 in every mode. When that benchmark's worker does
not start its server because too little memory is free yet (its own start rule, unchanged), the
smoke waits for free + inactive memory to reach the figure it named (polled every 5 s, at most
`SMOKE_SP1_MEMORY_WAIT_SECS`, default 120 s) and tries once more (KS1B; SP1-KIT-36GB.md, K2). Its
"SP1 wall" is then the retry's time only; the wait and the refused first try are on their own
"SP1 memory wait" line (KS1C). It also names the setting each SP1 proof ran with
(`SP1_METAL_TIER_SETTINGS`, `2^28` or the smaller and slower `2^27`), from the worker's own
"starting the server with SP1_METAL_TIER_SETTINGS=…" lines: "SP1 setting: 2^28 for all N proofs" ("for the 1 proof" after one),
or one entry per proof when the level changed during the run (KS1E), so a slower run can be told
apart from a run at `2^27`.
`install.sh`'s last lines say what the installed miner will do with SP1 on Metal, and why (KS1D, U1
of SP1-KS1C-UPGRADE.md): it asks the just-installed `zkminer sp1-metal status`, which resolves the
switch exactly as the miner does (`ZKMINER_SP1_METAL` in the install shell, then `[prover] sp1_metal`
in `~/.zkminer/config.toml`, then the M5 Max and memory default) and only reads (no network, no
worker, nothing written). It names what decided (the environment, the config or the default), what
it would be without the environment variable, and how to change it. When that zkminer cannot
answer, `install.sh` reads the same rule itself (the variable, the config's `[prover]` table with
`awk`, `sysctl`) and says so. When `~/.zkminer/config.toml` does not parse, there is no ON/OFF line:
every zkminer command, `zkminer run` included, stops with the parse error, so `install.sh` says that
zkminer will not start until the config is fixed, gives the TOML error's line and message ("TOML
parse error at line 1, column 13: invalid array; expected `]`"), what SP1 on Metal will be by
default on this Mac once it is fixed (asked of the installed zkminer with no config, else the rule
read in shell), and that `ZKMINER_SP1_METAL`, when set, decides over both (KS1E).

`install.sh` writes `<prefix>/install-manifest`, the absolute paths of the files it installed
(KS1D, U2). `--uninstall` removes the manifest's files and also every name any kit has installed
(`zkminer`, `provers/zkminer-prove-risc0-metal`, `provers/zkminer-prove-risc0-cpu`,
`provers/metal-aot`, `provers/zkminer-prove-sp1`, `provers/sp1-gpu-server-metal`,
`~/.sp1/bin/sp1-gpu-server-metal`), so an install by an older kit
without a manifest goes too, whichever kit's `--uninstall` runs it (the RISC Zero kit's removes an
SP1 install). From the manifest it takes only paths under the prefix or `~/.sp1/bin`, and never a
config, key, lock, log or segment folder. The README says to uninstall with the newest kit: an older
kit's `--uninstall` does not know newer files. Config and keys stay.

`install.sh` and `install.sh --uninstall` refuse while a `zkminer`, `zkminer-prove-*` or
`sp1-gpu-server*` process of this user runs from the install location (the prefix, its `provers/`
or `~/.sp1/bin`), with "stop zkminer run ... first" and the processes' pids and paths (KS1D, U3).
They are found by executable path (`/usr/sbin/lsof`'s txt entry, which still names a file a rename
has replaced), not only by name, so a miner of another install does not count. When the path of
such a process cannot be read (lsof missing, failing or naming nothing) and it still runs when
looked at again, it may be this install's: it is refused the same way, listed as "<pid> path
unknown (<name>)"; one that has exited by then is ignored (KS1E). `--force` goes on with a
warning. Replacing the files under a running miner would mix two builds: it restarts workers from
`provers/`, and a running SP1 server starts its Groth16 helper from its own path. The kit README's
update section says to stop `zkminer run` first.

## Kit layout

```
zkminer-<version>-macos-arm64/
├── zkminer                              CLI            -> ~/.zkminer/zkminer
├── provers/zkminer-prove-risc0-metal    Metal worker   -> ~/.zkminer/provers/
├── provers/zkminer-prove-risc0-cpu      the Keccak STARK proof systems' CPU unit
│                                                       -> ~/.zkminer/provers/
├── metal-aot/                           empty in the release kit; with an archive set: *.binarchive,
│                                        manifest.jsonl, SHA256SUMS, WORKER
│                                                       -> ~/.zkminer/provers/metal-aot (validated family only)
├── install.sh                           packaging/macos/install.sh
├── tools/install-metal-aot.sh           scripts/mac (install.sh uses it)
├── tools/build-metal-aot.sh             scripts/mac (its --worker-digests)
├── tools/macos-smoke.sh                 scripts/ci (launch, device probe, one proof; --sp1: SP1 too)
├── provers/zkminer-prove-sp1            KIT_SP1=1: SP1 worker  -> ~/.zkminer/provers/ (24 GiB+ Macs)
├── provers/sp1-gpu-server-metal         KIT_SP1=1: its Metal server -> ~/.zkminer/provers/ and ~/.sp1/bin/
├── tools/sp1-groth16.sh                 KIT_SP1=1: scripts/mac (install.sh --with-sp1-groth16 uses it)
├── tools/sp1-groth16.sha256             KIT_SP1=1: scripts/mac/sp1-groth16-<circuit version>.sha256
├── README.md                            packaging/macos/README.md (says "This kit has no offline GPU
│                                        pipeline archives" exactly when metal-aot/ has none, and
│                                        "About <x> GB for the kit"; check-macos-kit.py checks both)
├── LICENSE
├── BUILDINFO                            version, commit, risc0 rev, min_macos (the newer of
│                                        binaries_minos and metal_target), Metal compiler,
│                                        aot_arches, aot_validated, groth16_{version,sha256,url},
│                                        sp1=yes|no and (KIT_SP1=1) the sp1_* lines
└── SHA256SUMS                           every file above
```

The kit follows the Linux release's conventions:

- The CLI goes beside the provers directory (`unpack-provers.sh`).
- The workers go in `~/.zkminer/provers/`, which is where discovery looks.
- One `SHA256SUMS` sits beside the release assets.
- A no-GPU check script mirrors `check-release-libs.sh`.

## Minimum macOS: 26.0

- **The Metal kernels need macOS 15.** They are MSL 3.2 (`risc0-build-kernel` `-std=metal3.2`), and
  MSL 3.2 needs macOS 15. The compiler raises a lower target (14.0) to 15.0 by itself.
- **Without a setting the kit only runs on the build host's macOS.** The Metal compiler targets the
  build SDK's macOS by default (xcrun sets `SDKROOT`): the metallibs of a build on this Mac (SDK 27.2)
  say macOS 27.2 in their header. Metal does not load a library built for a newer macOS.
- **Why 26.0 (B9-M26; B9-PKG shipped 27.0).** The beta must run on macOS 26 Tahoe and 27. The
  validation of the 26.0-target kernels is in `docs/metal-port-notes/B9-M26.md`:
  - **AIR.** Compiled for 26.0 the AIR (Metal IR) is version 2.8 (`air64_v28-apple-macosx26.0.0`)
    instead of 2.9. Of the 175 kernel translation units, 144 are identical apart from the triple and
    the version; the other 31 differ only in the signatures of the barrier and atomic intrinsics
    (`air.wg.barrier`, `air.simdgroup.barrier`, `air.atomic.global.{add,or,load}`: AIR 2.9 adds one
    argument), 464 lines in all.
  - **R17.** `ir_scan.py` on the 26.0 IR: `files=175 A=0 B=28 C=29 S=0 Z=7 P=0`, every per-file row
    equal to the 27.0 scan. `run_stress.sh` (all families, kernels built with the 26.0 wrapper) is
    clean, with the positive control reproducing the defect.
  - **Suites and proofs.** The fork's Metal suites pass twice; the stock 3.1.0 verifier accepts every
    3.1 receipt at default, 8 and 4 GiB and rejects every 3.0 one; the interleaved A/B against the
    27.0 kit worker shows no change at any budget, and the six-program benchmark is at the baseline.
  - The language is unchanged (MSL 3.2), and 15.0 would give AIR 2.7, never validated.
  - **Not validated on this Mac: a real macOS 26 runtime.** The 26.0 libraries are validated as
    macOS 27.2 runs them. Before tagging, in the extracted kit on a real macOS 26 Apple Silicon Mac,
    run `./install.sh --with-groth16`, then `tools/macos-smoke.sh` and
    `~/.zkminer/provers/zkminer-prove-risc0-metal --benchmark` (note, user checklist).
- **The binaries.** `minos 26.0` in LC_BUILD_VERSION makes dyld refuse to start them on an older
  macOS with a clear message, instead of failing later at the first Metal library load. `install.sh`
  checks `sw_vers` first and says so in plain words. The audit of every API the binaries use (C
  imports against the macOS 26.5 SDK's `.tbd` files, every Objective-C selector and class name
  against the SDK headers' availability) found nothing newer than macOS 15 (note).

How the build sets it (`assemble-macos.sh`):

- **Not through `MACOSX_DEPLOYMENT_TARGET`.**
  - risc0-build passes the whole environment (minus `CARGO*`) to the guest builds.
  - The release profile's `strip = "debuginfo"` makes rustc run the Command Line Tools' `strip` on
    every linked image. For a target of 12.0 or later, its output has a string table that is not
    8-byte aligned.
  - dyld on macOS 27 refuses such an image ("mis-aligned LINKEDIT string pool"). The first victims are
    the build's own proc-macros (`E0463 can't find crate for zeroize_derive`), in ours and in the
    guests'.
  - The Metal compiler honours it too, but risc0's kernel cache key does not include it, so a library
    cached for another target would be reused. `assemble-macos.sh` (every mode), `Makefile.mac` and
    the compiler wrapper refuse to run with it set.
- **Binaries:** `CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS="-C strip=none -C link-arg=-Wl,-S -C
  link-arg=-mmacosx-version-min=26.0"`.
  - The last `-C strip` wins over cargo's.
  - `ld -S` drops the same debug symbols (STABS) at link time.
  - The guests never see it (risc0-build drops `CARGO*`).
  - `CARGO_PROFILE_RELEASE_STRIP=none` does not work for this: the manifest's
    `[profile.release.package."*"]` keeps the dependencies at the manifest's strip.
- **Metallibs:** `METAL_TC` points at a toolchain directory made by `scripts/ci/metal-tc.sh --in`,
  `target/macos-kit/metal-tc-26.0-<fingerprint>`. Its `metal` runs the real compiler with
  `-mmacosx-version-min=26.0`, and its `--version` line names that flag.
  - **The compiler is in the path.** The fingerprint is a SHA-256 over the real compiler's path, its
    version line and the `metal` driver binary. Cargo reruns risc0-build-kernel's build scripts only
    when the value of `METAL_TC` (or a source) changes, so with one fixed path per target another
    compiler behind it would leave the old compiler's metallibs in the build, labelled with the new
    one (B9-M26 review; `scripts/ci/test-metal-tc.sh` case 5 reproduces it, case 6 shows the fix).
  - **The label comes from the kernels.** Every metallib's AIR carries its compiler's version line
    (`Apple metal version ...`). `assemble-macos.sh` takes `BUILDINFO` `metal_compiler` from there
    (`check-macos-release.sh --compilers`), refuses a build whose kernels are not from the wrapped
    compiler (a stale build) or not from the validated one (`VALIDATED_METAL_COMPILER` in
    `scripts/ci/macos-validated.sh`), and `check-macos-release.sh` checks the same on the tarball
    (`test-assemble-macos.sh` case 11).
  - **Kernel cache keyed by the target.** risc0's kernel cache
    (`~/Library/Caches/com.risczero.RISC-Zero.risc0`) is a SHA-256 over flags, SDK, sources and that
    version line, and not over any deployment target. With the target in the line, a 26.0 build, a
    27.0 build and a plain build (which targets the SDK) never share an entry: building 27.0 then
    26.0 from one clone left two entries per library (B9-M26 note). The cache directory itself is not
    split: risc0 derives it from `$HOME`, and a different `HOME` for the build would also change the
    guests' image ids (B9-DEP).
  - The AOT dump tests build with the same compiler, so their metallibs equal the worker's.
  - `check-macos-release.sh` checks every metallib's target, so a stale library cannot slip in.
- **Revert knobs:** `ZKMINER_MACOS_MIN=27.0` builds B9-PKG's kit (minimum 27.0).
  `ZKMINER_MACOS_MIN=sdk` sets no target flag, so the binaries keep minos 11.0 and the metallibs
  target the build SDK (27.2 with the CLT 27.2 SDK). A Mac must meet both, so the kit's minimum is
  the newer one: `BUILDINFO` records `binaries_minos`, `metal_target` and `min_macos` = the newer of
  the two (which `install.sh` enforces). `check-macos-release.sh` checks all three on every kit.
  `scripts/ci/test-assemble-macos.sh` assembles kits in each mode from prebuilt binaries (no build,
  no GPU) and checks that a BUILDINFO stating any other minimum is rejected.

### Metal compiler

- **The shipped kernels are compiled with Metal Toolchain 27B47** (Xcode 27.2,
  `Apple metal version 32023.922 (metalfe-32023.922.4)`), the compiler every R17 audit and benchmark
  was made with, targeting 26.0. Its binaries need macOS 14.0 (LC_BUILD_VERSION), so it also runs on
  the macOS 26 CI runner.
- **Not Xcode 26's compiler.** Xcode 26.5's Metal Toolchain (17F109, `metal 32023.883`) was fetched
  here the same way (Apple's asset server, no Xcode) and compared: for 26.0 it emits the same AIR
  version and the same `ir_scan.py` rows, but different code in 23 of the 175 units (the Groth16
  MSM window, poseidon254, the eval_check kernels), which would need the whole validation round
  again. CI must therefore not use the runner's own `xcrun metal`.
- **CI fetches the pinned toolchain:** `scripts/ci/fetch-metal-toolchain.sh` downloads build 27B47
  from Apple's CDN, checks the archive's SHA-256, decrypts and unpacks it, checks the disk image's
  SHA-256, mounts it (no sudo) and prints a `METAL_TC` for `assemble-macos.sh`.
- **The SDK version.** xcrun puts the SDK's version into each AIR module (`"SDK Version"`); nothing
  else in the IR depends on it (all 175 units compared against SDK 26.5). A CI build on Xcode 26's SDK
  therefore makes metallibs that differ from a local build in that flag, and so in their digests
  (and archive names). Compare a CI kit with the validated one by its kernels' AIR, not by digest,
  or build the release kit where SDK 27.2 is installed.

## Supported Macs and memory tiers

macOS 27 runs only on Apple Silicon; macOS 26 also runs on some Intel Macs, which `install.sh` and the worker refuse. The worker refuses Intel, Rosetta and Macs with less than
12 GiB of RAM (`gpu_refusal`). The tiers come from `crates/zkminer-prover/src/metal_sizing.rs`
(`active_limit_in`, `job_po2_for_limit_in`):

| Mac | idle limit, po2 | owner-active limit, po2 |
|---|---|---|
| 16 GB | 8 GiB, 19 | 4 GiB, 18 |
| 18 GB | 10 GiB, 19 | 4 GiB, 18 |
| 24 GB | 16 GiB, 20 | 8 GiB, 19 |
| 36 GB+ | 28 GiB, 20 | 20 GiB, 20 |

The limit is min(`recommendedMaxWorkingSetSize`, `hw.memsize` − 8 GiB) (`host_working_set_limit`);
above 36 GB it grows with RAM and po2 stays 20. The owner-active column applies only with
`ZKMINER_OWNER_ACTIVE=auto` (or `1`); by default the miner keeps the idle limit (`metal_sizing.rs`,
`OWNER_ACTIVE_ENV`).

Only a 36 GB M5 Max has been measured. The smaller rows come from runs on it under
`RISC0_METAL_MAX_WORKING_SET_BYTES` (BASELINES '3.1': memory-merkle ~767K c/s at 8 GiB, ~603K at
4 GiB).

## Offline archives: which families

**The release kit ships none** (`AOT_ARCHES=none`, above): every Mac compiles its pipelines once at
first start, about a minute on an M5 Max (kit README, "First start"). CI cannot build a set (no Apple
GPU on the runner, and a set must match the build's own metallibs; `docs/ci-macos.md`). This section is
what a kit with archives would ship, if one is built on a Mac. Shipping one is a user decision, and
`packaging/macos/README.md` must then say so (`check-macos-kit.py` enforces it both ways).

- **Ship `applegpu_g17s` only** (the M5 Max here reports it; the M5 Pro's family was not checked). It is the only family validated on hardware (risc0
  `tools/metal_aot/README.md`: unit suites, seal equality, stress). `metal-tt` can build g13g-g17g as
  well, but no GPU of those families has run their output, and a GPU binary from the offline compiler
  differs from the OS compiler's. Per-family bit-exactness is a validation item: run the README's
  procedure on such a Mac, then add the family to `AOT_ARCHES` and `AOT_VALIDATED`.
- **Other Macs** install no archives (`install-metal-aot.sh` installs only an `AOT_VALIDATED` family)
  and compile their pipelines at first start, as without a kit.
- **A wrong archive is harmless.** The runtime opens only files whose name carries its own family and
  its macOS key, and it checks every file's checksum before Metal reads it. A file it cannot use is a
  clean miss, and that pipeline is compiled at runtime. B9-PKG tested this by forcing a family
  mismatch (note).
- **Which macOS.** The runtime opens only files keyed `os<its build>` or `macos<its major>`. A kit
  with archives has a `macos27` set by default; `install.sh` installs the archives of the running
  macOS's major only (`BUILDINFO` `aot_os_keys`), so macOS 26 installs none.
- **macOS 26 compiles at first start: 51-60 s on the M5 Max, once.** Measured here by running the
  kit worker with only a set it never opens (cold OS shader cache, empty runtime archive dir): a clean
  miss (`no offline archive ... <os26B131|macos27>`), every pipeline compiled, the receipts verified;
  the next starts take 2.34-2.36 s from the runtime's own archive. The miner's deadlines leave room
  for it: the Warmup that builds the pipelines has `WARMUP_TIMEOUT` = 60 min, and the Metal
  benchmark deadline is at least 109,200 GPU-core-seconds / cores (`metal_benchmark_timeout`, about
  45 min on a 40-core GPU), both in `crates/zkminer-prover/src/dispatcher.rs`.
- **No `macos26` set by default, on any build host.** The default keys are the validated ones
  (`VALIDATED_AOT_OS_MAJORS=27` in `scripts/ci/macos-validated.sh`), not the build host's major: on
  the macOS 26 CI runner a default build still ships `macos27` only (`test-assemble-macos.sh` case
  10, with a `sw_vers` shim). `metal-tt -macos-version-min 26.0` builds a `macos26` set
  (`AOT_OS_MAJORS="26 27" AOT_ALLOW_UNVALIDATED_OS=1`; without the opt-in assemble and the check
  refuse it), but it cannot be validated on macOS 27: renamed to the `macos27` key, the runtime opens each
  file and takes 0 pipelines from it (all compiled; proofs correct). Whether macOS 26 uses it, and
  whether its GPU code is bit-exact, is unknown. Validate on a macOS 26 Mac (README procedure, key
  `macos26`) before turning it on.
- **macOS 28 opens none of these files** (key `macos27`): it compiles at first start until a kit with
  a `macos28` set ships.

## Groth16 component

- **Never bundled** (a 2.6 GB download, 6.5 GB = 6,485,376,977 bytes installed, 6.1G in `du -h`).
  `check-macos-release.sh` fails if a component file or a tarball over 1 GiB shows up. While it
  installs, the archive and the unpacked staging directory coexist (`groth16_component.rs` and
  `install.sh` delete the archive after the unpack): 9.1 GB, so the kit README asks for about 9.2 GB
  free.
- **The worker gets it** (`groth16_component.rs`), as on Linux: at its first Warmup (the miner and
  `zkminer benchmark` send it), from RISC Zero's artifact store, SHA-256 pinned. It unpacks into a
  staging directory and renames that into `~/.risc0/extensions/v0.3.0-risc0-groth16` under rzup's
  lock file.
- **`install.sh --with-groth16`** fetches the same URL ahead of time (`BUILDINFO` `groth16_url`, which
  the check script verifies is the string pinned in the worker binary). curl resumes a cut download.
  The script checks the SHA-256 before it unpacks and installs into the same directory by rename,
  holding the worker's lock file (`~/.risc0/tmp/.risc0-groth16-0.3.0.lock`, flock(2) taken through
  perl), so it and a worker installing at the same moment never both replace the directory; the one
  that comes second finds it complete (`test-assemble-macos.sh` case 6). A failed copy or unpack
  leaves no partial file (case 7).
- **`worker --benchmark` run by hand does not fetch it.** The README tells users to install it first.

## Unsigned beta: quarantine

- **Why it matters.** A browser download carries `com.apple.quarantine`, and macOS's `tar` copies it
  onto every extracted file. Gatekeeper then blocks the unsigned binaries.
- **What `install.sh` does.** It installs copies, removes the attribute from exactly those copies (and
  from the installed `metal-aot`), and fails if one still has it.
- **Manual steps.** The README documents `xattr -d com.apple.quarantine` and System Settings → Privacy
  & Security → Open Anyway.
- **Without a desktop session (SSH).** A quarantined unsigned binary hangs before it starts and
  prints nothing; Ctrl-C ends it. Reproduced on this Mac over SSH with Gatekeeper assessments on
  (W10-DOC): the kit's own `zkminer help` and a one-line ad hoc signed test program both printed
  nothing for 25-40 s until stopped, and `spctl -a -t exec` says `rejected`. (B9-M26 noted that SSH
  sessions in its macOS 26 VM were not blocked; that image ships with assessments off, and the note
  does not say which state those runs had.) The kit README says so;
  `macos-smoke.sh` checks the flag first (exit 8) and never launches such a binary.
- **Signing.** No Developer ID signing or notarization in the beta. The binaries carry the linker's
  ad hoc signature, which arm64 macOS requires, and the check script verifies it.
- **Who made the kit.** The kit's `SHA256SUMS` travels inside the tarball, so it catches damage and
  nothing more. The READMEs tell users to download from the GitHub release over HTTPS and compare
  the tarball's SHA-256 with the release's `SHA256SUMS` before unpacking.

## SP1 on Metal: confinement, quarantine, shared Macs

SP1 on Metal is in the kit built with `KIT_SP1=1` (ZS6, "The kit with SP1" above), behind a kill
switch that is on by default only on M5 Max Macs (not Ultra) with at least 36 GB (KS1, KS1A, KS1B); CI builds the kit with SP1 only when its SP1 setting is on (ZS7,
`docs/ci-macos.md`), which is off by default. This section covers the security-relevant differences from Linux for the new
worker and server. It is meant to stay true once the kit ships them. Evidence and the hand-offs to the
items that make the code changes are in `docs/metal-port-notes/SP1-ZS8.md`. The server's own review is
`deps/sp1-metal` `sp1-gpu/docs/metal-port/notes/SEC1.md`.

### No confinement on a Mac (parity with RISC Zero)

- **Linux.** An SP1 worker confines itself before the first command that runs a guest or reaches the
  server (`zkminer-prove-sp1/src/confinement.rs`, `zkminer_witness_sandbox::confine`: Landlock and
  seccomp, no new socket, writes only to a private `TMPDIR`). It starts `sp1-gpu-server` through a
  confining shim (`zkminer-confined-<name>`, socket `zkminer-confined-<name>-<id>.sock` in the
  worker's private temporary directory, no longer in `/tmp`). The
  miner puts every worker in a cgroup of its own, with a reaper and a mount watch
  (`zkminer-prover/src/containment.rs`), and sets `PR_SET_PDEATHSIG`.
- **macOS: none of that.** On macOS `confinement::confine` returns `Ok`, `is_confined` is `false`, and
  `prepare` does nothing. The shim, `route_server_through_shim` and `server_routed_through_shim` are
  compiled only on Linux. `zkminer-witness-sandbox` does not build on macOS, and `containment` is
  `cfg(target_os = "linux")`. The worker runs every guest unconfined. Its server runs unconfined as
  `~/.sp1/bin/sp1-gpu-server-metal`, socket `/tmp/sp1-gpu-server-metal-<id>.sock`. This matches the
  RISC Zero Metal worker (W11-ON37, "What a Mac miner does with #37's features today") and Windows.
  Nothing uses `sandbox-exec`, App Sandbox or any other macOS confinement.
- **What still applies on a Mac.**
  - A guest runs inside SP1's executor (the portable executor on a Mac, as risc0's guests run in
    its executor). To escape, it has to exploit an executor or prover bug.
  - The worker environment is rebuilt without `ZKMINER_PRIVATE_KEY`, without the remote-prover and
    dev-mode variables, and without the guest-visible ones (`zkminer-prover/src/worker.rs`
    `worker_env`). On a Mac this keeps the key out of a guest's own environment and out of the
    server's, and nothing more. It is **not** a protection against an escaped guest (see below).
  - The worker is its own process-group leader (`process_group(0)`), so the miner's watchdogs and
    shutdown can kill the whole group.
  - The miner verifies every proof before it submits it.
  - The server accepts connections only from its own user, with its socket at mode 0600 (SEC1 S2).
  - The network guard for requester connections (`docs/netguard-macos.md`) is the miner's, and it
    applies on a Mac as it does everywhere.
- **What is weaker than Linux.** Through an executor bug, a guest could read and write anything the
  miner's user can: the home directory, `~/.zkminer`, any key file the operator keeps there, and the
  network. It can also read **the miner's own environment, signing key included**. Any process of the
  same user can read another's starting environment through `sysctl` `KERN_PROCARGS2` (what `ps -E`
  shows), and no root is needed. That is the block the process was started with, so neither the
  miner nor `worker_env` can erase it (measured, ZS8: a test binary built with `cc`, ad hoc-signed
  like zkminer, called `unsetenv` on a variable, and `ps -E -ww` from another process of the same user
  still showed it). Apple's own platform binaries hide their environment; zkminer is not one. On
  Linux, a confined worker and its server could not reach any of this. Witness jobs, the other
  confined path, are never served on a Mac (W11-ON37). The SP1 server's orphan reaper and the
  server-group footprint cap on macOS belong to ZS2, not this section.
- **What an operator can do.** On a Mac the signing key is within a guest's reach whichever way the
  miner gets it: from a file, or from `ZKMINER_PRIVATE_KEY`, through the miner's environment as above.
  There are only two real isolations. Run the miner under a dedicated macOS user account that holds
  nothing but this miner and a key with only the funds mining needs, so an escape reaches nothing
  else. Or turn SP1 on Metal off with the kill switch (KS1) on any Mac where that isolation matters
  more than SP1 jobs (RISC Zero jobs on a Mac are unconfined in the same way, W11-ON37).

### The SP1 server binary: unsigned, quarantine

- **Same rules as the kit's other binaries.** `sp1-gpu-server-metal` is linker-signed ad hoc
  (`codesign -dv`: `flags=0x20002(adhoc,linker-signed)`), and `spctl -a -t exec` rejects it (measured,
  ZS8). Any post-link step, such as `strip` or `install_name_tool`, invalidates that signature, so the
  kit has to sign it ad hoc again after such a step (SEC1 → ZS6).
- **A quarantined server is killed at exec, with no output.** Measured on macOS 27.2.1 over SSH (ZS8):
  a fresh copy of the W3b-gate server marked `com.apple.quarantine` was SIGKILLed when started with
  `--version` (signal 9, shell exit 137, nothing on stdout or stderr; the time to the kill varied
  between runs, up to about a second). After `xattr -d com.apple.quarantine`, the same file printed
  `6.8.1`. This differs from the hang described above for `zkminer help` over SSH. SEC1 also
  measured exit 137.
- **The flag can carry over.** `bundled_server::install` copies the server shipped beside the worker into
  `~/.sp1/bin` with `std::fs::copy`. On macOS that copies extended attributes, including
  `com.apple.quarantine` (measured with rustc 1.97.1, ZS8; `cp` does the same). It reinstalls only
  when the bytes differ, so a quarantined copy that is already installed stays quarantined. The kit
  must therefore clear the flag from the server as well: `install.sh`'s `place` and its check loop, the
  README's manual `xattr -d` line, and `macos-smoke.sh`'s exit-8 check (hand-off ZS6).
- **What the user sees today: SP1 stays advertised, and the failure comes later.** The worker's
  handshake (`sp1_usability`) runs `--version` first, and `--capabilities` only after a `--version`
  that succeeded. A SIGKILLed `--version` comes back as a failed run with empty stderr, which is not a
  loader error, so the worker only warns ("… --version exited non-zero without a loader error;
  leaving the verdict to the SDK's own version check and re-download") and **keeps SP1 advertised**.
  The failure surfaces when the prover is built (`build_prover`, on a Benchmark or a Prove), where
  `server_needs_no_download` runs `--version` again and fails with "… reports version "", not
  "6.8.1"; the SDK would download another, and this worker has no network to: install the one this
  release ships". That check runs before the SDK, so the fork's `check_installed_server`, which does
  name the quarantine (SEC1 S4), is not reached. If no benchmark built the prover first, the first
  error is on the first Prove after a claim, and that claim is lost. (Found by reading; the kill
  itself is measured. Hand-off ZS6/ZS1: decline at the handshake in that `--version` arm when the
  server is quarantined, and name the quarantine in both messages.) Nothing strips the flag
  automatically, and nothing should: the kit's `install.sh` is the place to clear it, and since ZS6
  it does (its `place` and check loop cover the worker and both server copies, and
  `tools/macos-smoke.sh` stops with exit 8 on a quarantined one). The worker-side half (decline at the
  handshake, name the quarantine) is still open.

### Shared Macs: the final-wrap queue and the server socket

A Mac often has more than one user account, and `/private/tmp` is shared by all of them.

- **The final-wrap queue.** The server takes a host-wide slot (`.sp1_groth16_slot<i>.lock`, an
  exclusive `flock`) before each Groth16 or PLONK wrap (the fork's `gnark-ffi/src/groth16_queue.rs`).
  On macOS the server's default directory is `/private/tmp`. Since ZS4 the miner sets
  `SP1_GROTH16_QUEUE_DIR=~/.zkminer/locks` for the Metal worker too, as for the SP1 workers on NVIDIA,
  AMD and Intel cards, and makes that directory private before it starts the worker (the fix below).
  Without it (a worker started by hand, or the fix's fallback), another local user can do either of
  two things in `/private/tmp`:
  - **Plant a slot file the server cannot open** (for example mode 0000, owned by that user) or a hard
    link (SEC1 S1 refuses it). This works only before this user's server has created that slot file:
    `/private/tmp` is sticky, and the files stay until a reboot. One such file makes the whole queue
    unusable, because `acquire_in` opens every slot first. The server then warns once ("proving without the host-wide final-wrap
    queue in /private/tmp") and wraps unqueued. The queue orders wraps across processes: this
    server's wraps, its Groth16 helper's one-time `--prepare` (11.8 GiB `phys_footprint` at peak on
    a Mac, measured in W3 V6), and other users' provers. With one SP1 server per Mac, losing the queue removes a memory guard but does not fail a
    proof. RISC Zero's Metal wrap never used this queue, and zk-miner's own memory admission (the
    dispatcher's ledger) is separate from it.
  - **Hold a slot.** Slot files are mode 0666, and `flock` works on a read-only descriptor (measured,
    ZS8), so another user can hold every slot for as long as they like. The queue has one slot per
    48 GiB of installed RAM, at least one, so that is one slot on a Mac below 96 GB and two or more
    above it (holding only slot 0 then leaves the others free). The server's wrap then waits
    without end (`acquire_in` polls and logs every 60 s), until the job's proving deadline, if one is
    set, lets the dispatcher's watchdog kill the worker. That costs the claim. This is the more
    serious case.
  - **Fix (ZS4).** The dispatcher sets `SP1_GROTH16_QUEUE_DIR` to `~/.zkminer/locks` for the Metal
    worker (`gpu_env`; an operator's own value, inherited, wins) and, as it spawns any SP1 worker on a
    Mac, makes that directory private (`dispatcher::prepare_private_queue_dir`): created with mode
    0700 (missing parents too), an existing one with group or other access tightened to 0700 and an
    extended ACL on it (`chmod +a`, which grants access whatever the mode says) removed (both logged),
    and one that is a symbolic link, not a directory, or owned by another user refused. The server is
    given the directory's real path (symbolic links among its parents resolved), and every directory
    above that real path must be owned by this user or root and not writable by group or other unless
    sticky, so no other user can move it or swap in another. When a check fails the variable is
    dropped with a warning and the server keeps its `/private/tmp` default. ACLs on the parents are
    not read (only their owner and mode). `install.sh`
    creates `~/.zkminer` with `mkdir -p` (0755 under the usual umask 022, measured), home directories
    are `drwxr-x---` with group `staff`, and the queue creates missing directories 0755, so without
    the mode check `~/.zkminer/locks` alone would still let a `staff` user open a 0666 slot file. A
    private queue covers only this user's provers, but one zk-miner per home directory (`miner.lock`)
    and one GPU per Mac make that the useful scope. Checked in ZS4's real `zkminer benchmark` runs:
    `~/.zkminer/locks` was created `drwx------`. The cross-user cases (ZS8's owner steps) still need a
    second account. A worker started by hand gets none of this; an operator can do the same by hand:

    ```sh
    mkdir -p ~/.zkminer/locks
    chmod 700 ~/.zkminer/locks    # mkdir -p alone leaves an existing 0755 directory at 0755
    ls -ld ~/.zkminer/locks       # must show drwx------
    ```

    then export `SP1_GROTH16_QUEUE_DIR=$HOME/.zkminer/locks` for the miner (workers inherit it).
- **The server socket.** Since SEC1 S2, the client and the server accept only a peer of their own
  user, the socket is 0600, and the server refuses to bind over another user's file. A forged proof or a
  leaked job input is therefore no longer possible. A denial of service still is: another user who
  creates `/tmp/sp1-gpu-server-metal-0.sock` first stops this user's server from starting, so SP1
  does not prove on that Mac until the file is gone (the server's refusal names it). A reboot clears
  `/tmp`, and the other user can create it again. The only defence is to keep untrusted accounts off
  a mining Mac.

### The SP1-on-Metal kill switch (KS1, KS1A, KS1B)

SP1 on the Apple GPU is **on by default on M5 Max Macs with 36 GB of memory or more, and off by
default on every other Mac**: an M5 Max with 32 GB or less, an Ultra chip, a plain M5, an M5 Pro
and M1-M4 Macs of any size. These are the owner's decisions of 2026-12-01: after the KS1 re-gate
(`docs/metal-port-notes/SP1-KS1-REGATE.md`, item KS1A in `SP1-KS1A.md`) the default was on from
36 GB; since only an M5 Max has run SP1 on Metal, it was then limited to that chip (item KS1B,
`SP1-KS1B.md`). RISC Zero on Metal is not affected by it. Per host, in this order (the first one that
says wins):

1. `ZKMINER_SP1_METAL=1` (or `true`, `on`, `yes`) turns it on and `0` (or `false`, `off`, `no`) turns
   it off, for the miner and for every worker it starts. Any other non-empty value means **off**, so a
   typo can never turn it on.
2. `[prover] sp1_metal = true` / `false` in `~/.zkminer/config.toml`. `zkminer init` does not write
   this line.
3. The default: on when the chip is an M5 Max that is not an Ultra and the Mac's installed RAM
   (`hw.memsize`) is at least `zkminer_prover_protocol::SP1_METAL_DEFAULT_MIN_HOST_RAM_BYTES`
   (36 GiB); off otherwise. The chip is `sysctl machdep.cpu.brand_string` (the Metal device's name
   is the same string), read the same way by the miner and the worker: its name must start with one
   of `SP1_METAL_DEFAULT_CHIPS` (`"Apple M5 Max"`) and have none of
   `SP1_METAL_DEFAULT_UNVERIFIED_MARKERS` (`"Ultra"`) as a word, as in the SP1 fork's own list of
   verified GPUs (`DEVICE_ROUNDS_VERIFIED_CHIPS`, `sys/src/metal/entry.rs`). The test overrides
   `ZKMINER_SP1_METAL_HOST_RAM_BYTES` (lowers the RAM figure, never raises it) and
   `ZKMINER_SP1_METAL_CHIP_NAME` (names another chip, but cannot make another chip pass for an
   M5 Max) can only turn the default off, so an M5 Max can simulate a smaller Mac or another chip.

Turning it on elsewhere (1 or 2 above) does not lift the worker's own memory rules: 16 and 18 GB
Macs are still refused, and a 24 GB Mac still declines unless its smallest settings fit (see the
memory sections below).

Why it is on or off is reported:
- `zkminer sp1-metal status` prints `format=zkminer-sp1-metal-status-v1`, `state=on|off`,
  `source=env|invalid-env|config|default|platform`,
  `default=on|off` (this Mac's chip and RAM rule alone) and `reason=` (the line below), for a miner
  started from that shell with that config; it reads only and starts nothing (KS1D; `install.sh`
  uses it);
- `zkminer benchmark` prints an `SP1:` line in its header, for example "SP1 on Metal is on by default:
  it is on by default only on an Apple M5 Max (not an Ultra) with at least 36 GiB of memory; this
  Mac's chip is Apple M5 Max, and this Mac has 36 GiB (at least 36 GiB); set ZKMINER_SP1_METAL=0 or
  prover.sp1_metal = false to turn it off". On another chip it names that chip, for example "this
  Mac's chip is Apple M5 Pro (not an Apple M5 Max)";
- `zkminer run` logs the same line at start;
- the SP1 worker's memory report (`zkminer-prove-sp1 --sp1-metal-memory`) has it on its `switch:`
  line, in the worker's own words (KS1C): the worker does not read the config, so on its default
  it names the rule, this Mac's chip and RAM, `ZKMINER_SP1_METAL=1` (or `=0`) for the worker, and
  `ZKMINER_SP1_METAL` or `[prover] sp1_metal` for the workers the miner starts. When
  `ZKMINER_SP1_METAL` is set (by hand, or by the miner passing on its own setting or default), it
  says the variable turned it on or off, and what the default here would be, with the rule, chip
  and RAM. The worker's declined handshake gives the same text.

While it is off:
- discovery gives SP1 no slot on the Apple GPU, even with `sp1-gpu-server-metal` beside the worker or
  in `~/.sp1/bin`, and logs the reason once;
- the SP1 worker declines its handshake with the reason, so nothing is claimed for SP1 and `zkminer
  benchmark` reports SP1 as declined;
- the miner hands every SP1 worker it starts on a Mac the value it resolved, in `ZKMINER_SP1_METAL`.
  A worker started by hand without that variable uses the same chip and RAM default.

The miner reads the config at start. A change takes effect after a restart of the miner, or for the
environment variable, of the worker. Linux and Windows ignore both the variable and the config key,
and do not read the chip or the RAM for it: SP1 on Metal does not exist there.

### When the SP1 server runs (ZS9)

The SP1 worker on a Mac starts `sp1-gpu-server-metal` and keeps it, by default, for the worker's life
(`ZKMINER_SP1_SERVER_LIFECYCLE=persistent`). Right after a successful handshake, and only if the Mac
has at least 11.5 GiB available at that moment (the prewarmed server's 8.5 GiB plus a 3 GiB reserve),
it starts the server in the background and has it build its prover with a key setup of the embedded
Fibonacci guest. It also sets `SP1_METAL_PREWARM=1` for the server, so the first job finds warm
pipeline states. With less available, the server starts with the first job, as without the prewarm.
Measured on an M5 Max (36 GB) at the 16 GiB budget, Fibonacci Groth16 proofs through the real worker
and server (`docs/metal-port-notes/SP1-ZS9.md`):

| | first job, warm shader cache | first job, cold shader cache | server between jobs |
|---|---|---|---|
| persistent, prewarm on (default) | 26.1-26.4 s | 28.0-28.4 s | 8.1-8.3 GiB after the prewarm, 5.1 GiB after a job |
| persistent, `ZKMINER_SP1_PREWARM=off` | 30.2 s | 61.6 s | none until the first job, 5.1 GiB after it |
| `ZKMINER_SP1_SERVER_LIFECYCLE=per-job` | 29.8-30.3 s for every job (a warm persistent server: 25.8-26.7 s) | 46.4 s | none: the server ends after each job |

- The Groth16 warm-up never runs beside a server: on a Mac that has not built the stripped circuit yet
  it peaks at 12-14 GiB, so a prewarm still running is ended first (without waiting for its setup)
  and the server is prewarmed again after the warm-up. Quitting the miner, or the miner retiring an
  SP1 worker, also ends a prewarm at once (measured: 0.05-0.09 s, against up to 20 s before).
- `Execute` and `ProgramId` (cycle measurement and program IDs, CPU work) never wait for the server
  or its prewarm.
- `ZKMINER_SP1_SERVER_LIFECYCLE=per-job` starts the server for each proof or benchmark and ends it
  after the answer (the worker waits until it and its Groth16 helper have exited). An idle SP1 worker
  then holds no server memory.
- `ZKMINER_SP1_PREWARM=off` (or `0`, `false`, `no`) turns off both the background start and
  `SP1_METAL_PREWARM`. Any value other than these and `1`, `on`, `true`, `yes` is taken as on, with a
  warning in the log. A value of `SP1_METAL_PREWARM` you set yourself is never changed.
- Which lifecycle should be the default (D12 in the SP1 Metal plan) is the owner's decision; the
  miner's idle reclaim (ZS11) is what frees a persistent server's memory when RISC Zero needs it.

### The SP1 server's settings follow the memory available (ZS3, ZS3d)

At each server start the SP1 worker chooses the server's settings, `2^28` (faster) or `2^27`
(smaller), from the memory available then (ZS3). While it runs it keeps sampling the Mac (free +
inactive memory, its own server group's footprint, the RISC Zero workers', macOS's memory-pressure
level; every 5 s and at once when the pressure level changes) and moves between them **between
proofs**, never during one (`docs/metal-port-notes/SP1-ZS3d.md`):

- **Down fast.** When the running setting does not fit on 3 samples more than it fits (a leaky
  count, so memory that is short on most samples drops too; one sample at critical pressure is
  enough between proofs, even in the 30 s after a server start), the worker ends its server between jobs and starts
  one with `2^27`; when neither fits it **pauses**: it ends the server (and drops a CPU prover it
  holds), refuses SP1 proofs with a "paused for memory" error (not a decline: the handshake stands),
  and the miner claims no SP1 job meanwhile: the dashboard says "Not claiming sp1 jobs: SP1 on Metal
  is paused for memory (...)" once, and "no longer paused" when it ends. A job the miner had already
  claimed waits for memory instead of reaching the paused worker (a free wait, no attempt spent, as
  for any host-memory wait: if the pause outlasts the job's deadline budget the job is released
  like any job that could not get memory). A Prove that reaches the worker anyway (sent in the
  instant before its state file said paused, or whose own server start finds too little memory) is
  refused by the worker; the miner then waits for memory for that job too, with no attempt spent
  (ZS11). A worker started after a paused one has exited (the miner ended it for memory, or
  recycled it) does not take the pause over: it starts at `2^27`, which it pauses again only if its
  own samples say so. The worker logs a pause and the refusals it causes at INFO, not as errors.
- **Samples during a proof** count only against the running setting: the Groth16 helper's phase
  makes the memory figure look larger than it is, so a fitting sample then proves nothing. They
  also allow for the proof's own use: on a warm server a proof reads 0.4-1.5 GiB under the idle
  figure, and for a moment up to 4.7 GiB as the Groth16 helper starts (measured on an M5 Max), so
  a sample taken during a proof counts against the setting only when it is more than 2 GiB short
  and the one before it was too; critical memory pressure during a proof counts the same way. A
  Mac whose memory fits the setting between proofs is therefore not paused by its own proofs.
- **Up slowly, one step at a time** (between proofs: when jobs arrive back to back with no idle
  second between them, a decided rise waits for at most 3 jobs, then the 4th waits for the
  restart). `2^27` rises to `2^28` only after `2^28` has fitted with 1 GiB
  to spare on every sample for 5 minutes, and at least 10 minutes after the last change. A pause
  ends after `2^27` has fitted with 1 GiB to spare for 1 minute, and always to `2^27`; `2^28` then
  follows by the rule above, so leaving a pause never reaches `2^28` sooner than a downshift does.
  Each drop soon after a rise (a resume counts) doubles those waits (up to 16 times), so memory
  that comes and goes does not make the server restart over and over. A RISC Zero worker is charged
  at what it holds at the sample (idle, between proofs): the miner runs one proof at a time on the
  GPU and recycles the other backend's idle workers before a proof that needs their memory.
- **While a RISC Zero proof, benchmark or calibration holds the GPU**, the samples are not judged
  at all, unless macOS reports critical memory pressure: they show RISC Zero's own proof (12-13 GiB
  for a large one), not whether SP1 fits beside it, and would otherwise pause SP1 at each RISC Zero
  proof. Memory taken by other apps still lowers the setting or pauses SP1 from the samples between
  proofs. The miner's SP1 measure worker (it keeps about 7 GiB after a measurement, and the miner
  recycles it before the SP1 proof) counts as memory SP1 will have, not as memory taken.
  `ZKMINER_SP1_METAL_ADAPT_RISC0_SECS=1800` charges RISC Zero at the most it held over the
  last 30 minutes instead, the rule before this beta (on a 36 GB Mac it kept SP1 at `2^27` or
  paused whenever RISC Zero proved).
  The waits run on a monotonic clock that stands still while the Mac sleeps: a sleep or a clock
  change never counts as time memory was free.
- **Cost of a switch:** ending the server (well under a second), waiting for its memory to come
  back (0.1-2 s) and starting the new one in the background (server and key setup, about 4.2 s on
  a warm shader cache): 4.3-6.2 s in all, measured on an M5 Max.
- `ZKMINER_SP1_METAL_ADAPT=off` keeps whatever each server start chose; `SP1_METAL_TIER_SETTINGS=2^27`
  or `2^28` (the operator's own choice) also turns the adaptation off. The waits can be set with
  `ZKMINER_SP1_METAL_ADAPT_{SAMPLE,UP,RESUME,DWELL,SETTLE,RISC0,FLAP}_SECS`,
  `ZKMINER_SP1_METAL_ADAPT_DOWN_SAMPLES`, `ZKMINER_SP1_METAL_ADAPT_MARGIN` and
  `ZKMINER_SP1_METAL_ADAPT_BUSY_ALLOWANCE` (for tests).
- If the worker cannot write its state file it warns once ("could not write the state file"); the
  miner then does not see a pause and may hand it SP1 jobs that it refuses.
- ZS2's footprint guard stays the emergency stop: a proof whose group passes the worker's ceiling is
  still ended (exit 137), whatever the setting.

### RISC Zero and SP1 on the one GPU (ZS11)

A Mac has one GPU and one pool of memory for both backends. The miner proves on it one job at a time
(RISC Zero or SP1), and it does not start a proof in memory that the other backend's idle worker
holds: when the two do not fit together, the idle one is ended first. When they do fit, both stay
warm side by side (a prewarmed SP1 server beside a RISC Zero proof, or an idle RISC Zero worker
beside an SP1 proof), so neither pays a restart for nothing:

- **Before a proof**, an idle worker of the other backend whose memory the proof needs is ended
  first (it starts again on its next job): for a RISC Zero proof the SP1 worker with its server and
  Groth16 helper (5-9 GiB idle, 8-9 GiB right after its prewarm); for an SP1 proof the idle RISC Zero
  worker (2-6 GiB). SP1's own idle cycle-measuring workers, which keep a CPU prover of about 7 GiB
  each, are ended the same way for a proof of either backend. An SP1 proof is charged the SP1 Metal
  sizing table's figure for the setting its worker runs (`2^28` 22.0 GiB, `2^27` 20.5 GiB on a
  28 GiB working set, 19.25 GiB at 16 GiB), never less, so a RISC Zero worker beside it is ended
  when the two would not fit together. While the SP1 worker is down (ended for memory, or not yet
  started) SP1 jobs are charged the `2^27` figure, the smallest setting it can start with; its own
  start-time choice still takes `2^28` when that fits.
- **While a RISC Zero proof runs** (from the moment it takes the GPU, also while its worker is
  being restarted for it, and during a RISC Zero benchmark or calibration), the SP1 worker starts no
  server in the background: its prewarm, a tier switch's new server and the end of a pause wait
  until the proof has ended ("SP1 server prewarm (...) deferred: risc0:metal:0 holds the Apple
  GPU"), then start within a second. While SP1 is paused for memory it starts none at all; the end
  of the pause does. A server start the SP1 worker had begun just before a RISC Zero proof is
  counted as what it grows to (8.5 GiB at `2^27`, 9.5 GiB at `2^28`), and ended with its worker if
  the proof needs that memory. SP1's adaptation does not judge the memory while a RISC Zero proof
  runs within what the miner set aside for it (that proof's own use is passing), unless macOS
  reports critical memory pressure; once the RISC Zero proof uses more than that, SP1 judges the
  memory as usual and pauses (ending its idle server) when its setting no longer fits. Beside SP1, a
  RISC Zero proof is charged at least the most a RISC Zero proof has used on this Mac since the
  miner started (12.1-12.7 GiB measured for a fib(1.5M) proof, against the 6 GiB set aside
  before the first one), so the first large RISC Zero proof may pause SP1 for about a minute and
  the later ones are set aside in full. A RISC Zero worker the miner restarts right after a proof (fresh GPU
  state every so many proofs, a new memory tier, or its idle footprint outgrowing its start) is
  restarted only while no SP1 proof holds the GPU; otherwise its next job does it.
- **SP1 gives way and comes back.** SP1's own adaptation (above) drops to `2^27` or pauses when the
  memory it needs is taken. If it stays paused for a minute while SP1 jobs are waiting, and ending
  the idle RISC Zero worker (or SP1's measuring workers) would give it enough to resume, the miner
  ends them, at most once every 10 minutes ("recycled the idle risc0:metal:0 ... so it can resume",
  also in the dashboard's log). RISC Zero keeps the first claim: a RISC Zero proof ends an idle SP1
  server whenever it needs the memory.
- **A job that reaches a paused SP1 worker** (it paused in the instant after the miner checked) is
  refused by the worker and waits for memory, with no attempt spent; any other failure costs the
  attempt as usual.

Measured on an M5 Max (36 GB) with both real workers (`docs/metal-port-notes/SP1-ZS11.md`, record
runs `e4`, `e5`, `e8`): a RISC Zero proof beside a prewarmed SP1 server that left too little memory
(a memory hog took the rest) ended the SP1 group (9.3 GiB) and proved in 3.3-3.7 s; an SP1 Groth16
proof with too little memory beside the idle RISC Zero worker ended it and proved in 35.5-36.2 s;
during a 20 s RISC Zero proof the SP1 group held 0.01 GiB, and its server came back after the proof.

`tools/macos-smoke.sh --sp1` (with a proof) refuses to run while any zkminer process of yours runs
(exit 10): stop `zkminer run` first.

**Orphans an earlier miner left (KS1E).** Before it starts any prover worker (`zkminer run`, the
TUI, `zkminer benchmark`), `zkminer` on macOS ends the `zkminer-prove-sp1` and
`sp1-gpu-server-metal` processes (with what they started: the server, its Groth16 helper) that an
earlier miner of this install left behind (`crates/zkminer-prover/src/sp1_orphans.rs`). Only a
process of this user whose parent is launchd (pid 1, so its miner or worker is gone) and whose
executable is in this install's directories (where this miner looks for its workers, such as
`~/.zkminer/provers`, and `~/.sp1/bin`); a worker also only as the miner starts one (leading its
own process group, no arguments), never a `--benchmark` run by hand. A process with a live parent,
another user's, or one run from another path is never touched. SIGTERM first, SIGKILL after 2 s,
then up to 3 s for them to exit; each one ended is logged ("ending orphaned … pid …", then "ended
… with SIGTERM" or "with SIGKILL"). Since KS1D-WRK a worker whose miner dies ends itself and its
server at once, and the next SP1 worker's own start-up reaper ends older orphans too; this covers a
worker of an older build that does not end itself, and a server whose worker was SIGKILLed.

### SP1 on Metal: the benchmark (ZS4)

`zkminer benchmark` and the TUI benchmark the SP1 worker on the Apple GPU through the same dispatcher
paths as the RISC Zero one, with the same rules (W10-BENCH): a failed or incomplete SP1 run is
`BENCHMARK FAILED` (exit 1), never a simulated table, and nothing is saved or used for pricing. What is
SP1's own:

- **Advice.** A failed SP1 slot (`sp1:metal:0`) is told to run `tools/macos-smoke.sh --sp1`, and one
  that never started to check both installed SP1 copies for the quarantine mark
  (`~/.zkminer/provers/zkminer-prove-sp1`, `~/.sp1/bin/sp1-gpu-server-metal`).
- **Only Metal compress scores (PLAN R2).** With `SP1_METAL_HYBRID=1` the worker answers the
  benchmark with an error naming the variable (nothing is measured or saved), and its `--benchmark`
  exits 1 before it starts any server. The hybrid's CPU compress is slower than the whole Metal proof,
  so its rate would price every job wrong. Under the miner the worker's background prewarm (after the
  handshake and after the warm-up) still starts the hybrid server for jobs, so a refused benchmark
  can find one running; the refusal does not use it.
- **The warm-up counts (a Mac only).** The SP1 worker's own `--benchmark` used to discard its
  warm-up's result; on a Mac a failed warm-up now fails the run (exit 1, `BENCHMARK FAILED: ...`), as
  the RISC Zero worker's does. `BENCH_ONLY` and `ZKMINER_TEST_FORCE_FAIL` are read by the SP1 worker
  on a Mac only. Off a Mac the SP1 worker (CUDA and the CPU entry) behaves as before ZS4.
- **The Memory column.** An SP1 row on the Apple GPU shows the SP1 server's figure for the largest
  setting the Mac admits (2^28 from a 24 GiB working-set budget, else 2^27; ZS3's table), not the
  setting the run used: the worker picks 2^27 or 2^28 from the memory available when its server
  starts and does not tell the miner. `zkminer benchmark` says so under its table; the worker's log
  line "starting the server with SP1_METAL_TIER_SETTINGS=..." names the setting.
- **Power state.** The worker logs Low Power Mode, battery and the thermal state at start and at each
  benchmark, and every SP1 row carries them (`BenchmarkEntry::power_state`), so the miner marks an
  SP1 row measured below full speed as it marks a RISC Zero one (W7-M11).
- **Scheduling.** Proving runs in `sp1-gpu-server-metal`, a child of the worker, and a child inherits
  the Darwin background policy (`taskpolicy -b`, a launchd `Background` job). The worker leaves that
  policy at start, before it starts any server, and runs its main thread at user-initiated QoS
  (`ZKMINER_WORKER_QOS=0` turns this off, as for the RISC Zero worker). It logs what it found; a clamp
  set with `taskpolicy -c` cannot be lifted from inside and is logged as a warning. The server's own
  threads keep the default class (not changeable from zk-miner; M9 measured no difference to
  user-initiated under a normal launch). Measured: `docs/metal-port-notes/SP1-ZS4.md`.
- **The RISC Zero worker's Metal paths are not SP1's.** M9's memory-growth recycle and W7-M10's
  owner-active tier read or resize the RISC Zero worker itself; for an SP1 slot they do nothing (ZS2's
  group guard and ZS3's start-time choice cover SP1). The 200-proof count recycle, its respawn right
  after the last proof, and the per-step benchmark deadline (`benchmark_timeout_secs`, 1800 s) apply
  to both.

### SP1 on small Macs (ZS12)

- **16 and 18 GB Macs** are declined at the handshake (owner decision D2), whatever
  `SP1_METAL_TIER_SETTINGS` says: "this Mac has 16.0 GiB of memory: SP1 on Metal needs a Mac with
  at least 24 GB". `--benchmark` (with `ZKMINER_SP1_METAL=1`, see below) refuses the same way, and
  no server is started. `install.sh` does not install the SP1 prover there. A working-set budget
  below the server's 14 GiB floor (a 16 GB Mac has about 10.7 GiB) is declined too, naming the
  variable it was read from.
- **`--benchmark` by hand follows the switch (KS1D-WRK).** The SP1 worker's own `--benchmark` resolves
  SP1 on Metal's switch for the Mac it runs on, as the miner does for its workers (without the
  config): on by default on an M5 Max (not an Ultra) with at least 36 GiB, where it proves and says
  so; elsewhere it prints "BENCHMARK DECLINED: SP1 on Metal is off by default: <rule>; this Mac's
  chip is ..., and this Mac has ... GiB ..." and exits 1 before it starts or reaps anything.
  `ZKMINER_SP1_METAL=1` runs it on any Mac, with a note that the worker's memory rules still apply
  (it may still choose `2^27` or refuse); `=0` declines everywhere. `macos-smoke.sh --sp1` and
  `scripts/mac/sp1-metal-sample.py` already set `=1`.
- **24 GB Macs** are declined by the best case unless macOS keeps at most 1.75 GiB wired: the 2^27
  settings need 22.25 GiB free (19.00 GiB server and Groth16 helper, 0.25 GiB worker, the 3 GiB
  reserve). Whether the 24 GB tier should run (a smaller reserve, the reserve against RAM only, or a
  32 GB minimum) is still the owner's decision (`docs/metal-port-notes/SP1-ZS3.md`). An operator's
  `SP1_METAL_TIER_SETTINGS=2^27` runs it: measured here with a simulated 24 GB Mac, the whole
  benchmark suite and its Groth16 proof completed and verified (`docs/metal-port-notes/SP1-ZS12.md`).
- **`zkminer-prove-sp1 --sp1-metal-memory`** prints what a Mac gives the sizing rule: model, RAM,
  `recommendedMaxWorkingSetSize`, wired and free memory, the handshake's verdict and the start-time
  decision in the current environment, and the Mac's row of the measured-Macs table
  (`crates/zkminer-prover/src/sp1_metal_macs.rs`), or the row to add. It starts nothing; exit 0
  when SP1 would be advertised, 3 when declined, 1 when a figure cannot be read. It is the first
  step of the feedback procedure for new Macs (SP1-ZS12.md).

## Debug-only environment variables

These work in release builds, zk-miner never sets them, and an operator should not set them on a
mining Mac. None of them can make the stock verifier accept a bad proof; they affect the operator's
own data or local checks only.

- `RISC0_METAL_REC_CAPTURE=<dir>` writes every recursion proof's inputs and preflight trace to disk
  (a validation aid). The files hold the recursion witness: treat them as secret and delete them.
- `RISC0_SKIP_VERIFY=1` (stock risc0) skips the local receipt check. The worker's own verification
  of every job receipt before it returns it (`zkminer-prove-risc0` main.rs) is unaffected.
- `RISC0_METAL_REC_SEAL_CHECK=1` re-proves every recursion proof on the CPU with the same noise and
  requires identical seals (a validation aid, slow). The noise is keyed from a 256-bit OS seed
  (B9-SEC), so ZK holds.
- `ZKMINER_TEST_FORCE_FAIL=<step>[,<step>...]` (W10-BENCH test aid; the SP1 worker reads it too
  since ZS4, on a Mac only) makes the named benchmark steps fail on purpose without touching the GPU: `warmup` (the
  IPC warm-up and the `--benchmark` warm-up proof) or a program name (`memory-merkle`, `zkop-mix`,
  ...). It is read only on the warm-up and benchmark paths, never on a job's proof. A released
  `zkminer` does not pass it (nor `RISC0_TEST_INJECT_INVALID`) on to the workers it starts, so a
  value left in its environment changes nothing; it works on a worker run by hand (`--benchmark`
  warns at start and reports "forced failure (ZKMINER_TEST_FORCE_FAIL=...)") and under a miner
  built with the `testing` feature of `zkminer-prover`.
- `BENCH_ONLY=<program>` (both workers' `--benchmark`; the SP1 worker since ZS4, on a Mac only) runs the warm-up and
  that one program (`zkop-mix`: only the score; `fibonacci`: only the warm-up). A name that is not a
  benchmark program exits 2 before any GPU work.
- `SP1_METAL_HYBRID=1` (the SP1 fork's bring-up hybrid: Metal core, CPU compress, shrink and wrap)
  slows every SP1 proof; the SP1 worker warns at start and refuses to benchmark under it (ZS4, see
  "SP1 on Metal: the benchmark").
- `RISC0_METAL=0`, `RISC0_METAL_SKIP=groth16` and `RISC0_GROTH16_METAL_PROVER=docker` fall back to the
  stock CPU or Docker paths (slow; Docker is not part of the beta).

## CI

`docs/ci-macos.md` describes the workflows, the runner, the disk budget and the pins; the B9-CI note has
the evidence. In short:

- `.github/workflows/build-macos.yml` runs on the repository's self-hosted macOS runner,
  `${{ vars.ZKMINER_MACOS_RUNNER || 'zk-runner-mac-new' }}` (never a developer's Mac), on push and
  same-repository pull requests to `main` that touch the kit's sources, by hand, and from
  `release.yml`. Jobs: `build` (required: the kit, as in "Build the kit" above, with the pinned
  compiler from `scripts/ci/macos-metal-toolchain.sh`), `cpu-tests` (required: the tests that need
  no GPU, `scripts/ci/macos-cpu-tests.sh`) and `metal-probe` (informational:
  `scripts/ci/macos-probe.sh`, which installs the kit under a temporary prefix and runs
  `tools/macos-smoke.sh`).
- `release.yml` calls it as job `macos` (`metal_probe: false`); its `assemble` job checks the kit
  again with `check-macos-kit.py --require-validated` on Linux and puts it in the release.

Pins (`docs/ci-macos.md` has the actions, rustup, protoc and rzup pins):

| what | value |
|---|---|
| Metal toolchain | build **27B47** (Xcode 27.2), `Apple metal version 32023.922 (metalfe-32023.922.4)`; `fetch-metal-toolchain.sh` pins the `.aar` (SHA-256 `fcea0f3c…6513d9`) and the disk image (SHA-256 `9a7f6186…3b6265`). The workflow input `metal_toolchain: xcode` uses the runner's Xcode compiler instead (unvalidated, refused on a tag) |
| kernel target | `-mmacosx-version-min=26.0` (AIR 2.8), MSL 3.2 (`metal-tc.sh` wrapper, `assemble-macos.sh`) |
| binaries | minos 26.0 (`-C link-arg=-mmacosx-version-min=26.0`, `-C strip=none`, `-Wl,-S`) |
| offline archives | none (`AOT_ARCHES=none`); never `AOT_ALLOW_UNVALIDATED_OS` or `METAL_COMPILER_UNVALIDATED` in a release job |
| SDK | the RC kits were built here with the CLT 27.2 SDK (`BUILDINFO` `metal_sdk`); the runner's Xcode 26 SDK changes only the AIR `"SDK Version"` flag ("Metal compiler" above) |

`scripts/ci/test-assemble-macos.sh <sdk worker> <sdk CLI> [<kit worker> <kit CLI>]` tests the
script's minimum-macOS handling (26.0, 27.0 and sdk), the kit checks and `install.sh` (the macOS
floor, the per-macOS archive selection), the archive keys on a macOS 26 build host and the compiler
label, from prebuilt binaries, without a build (a few minutes; case 8 runs the worker's
`--metal-arch`, `TEST_ASSEMBLE_GPU=0` skips it). `scripts/ci/test-metal-tc.sh [<risc0
build_kernel dir>]` tests the compiler wrapper, and with the crate dir rebuilds a one-kernel crate
through risc0-build-kernel under compilers A, B, C (no GPU, under a minute).

`scripts/ci/macos-smoke.sh` (also `tools/macos-smoke.sh` in the kit): launch checks (`zkminer --help`,
`worker --metal-arch`, crash reports), a device probe through `osascript` (name, architecture,
families, `recommendedMaxWorkingSetSize`; no developer tools needed), then one `fibonacci` proof with
its Groth16 wrap, verified by the worker (and by `STOCK_VERIFY=<stock-verify31>` if given). Exit 0
ok, 1 proof failed, 3 no Metal device, **4 paravirtual or non-Apple-Silicon device** (proof skipped;
`--try-paravirtual` tries it, informational), 5 the worker refuses this Mac, 6 a binary did not
launch, 7 no Groth16 component, **8 quarantined** (the chosen worker or CLI carries
`com.apple.quarantine`; nothing launched), 9 run from a kit, the installed copy it would use is
another build (nothing launched). By default it takes the first of the kit's own binaries,
the installed ones (`--prefix`, default `~/.zkminer`) and `target/release` that is not quarantined,
so in a browser-downloaded kit it uses the installed copies once `install.sh` has run, and says so
when they are from another build. Exit 6 is only for a binary that was launched and failed.

The runner (macOS 26, 5 cores, 14 GB of RAM, 14 GB of disk, likely a VM), in brief
(`docs/ci-macos.md`, "The runner"):

- **Probably a paravirtual Metal device.** A macOS guest of Apple's Virtualization framework gets
  Apple's paravirtualized GPU, not an `applegpu_*` family: `macos-smoke.sh` reports it and exits 4,
  which `metal-probe` passes. The worker's own refusal checks (`metal_host.rs`) look at the device
  name's `Apple` prefix, unified memory and RAM; a paravirtual device may pass the first two, so a
  proof there is not a GPU validation.
- **Not its own compiler.** The pinned 27B47 toolchain (above); never the runner's `xcrun metal` for a
  release.
- **Disk.** 14 GB is tight: `docs/ci-macos.md` has the measured budget per job (the build peaks at
  about 11.8 GB used).
