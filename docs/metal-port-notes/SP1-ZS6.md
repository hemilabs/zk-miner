# SP1-ZS6: the macOS kit with SP1 on Metal

SP1 Metal port, Wave 4, item ZS6 (hemilabs/sp1 `sp1-gpu/docs/metal-port/PLAN.md` §6 W4):

> Z17 packaging `packaging/macos/README.md:5` (SP1 not proven on Mac → updated; `check-macos-kit.py`),
> Z19 `assemble-macos.sh`, `check-macos-*`, `install.sh` (`--with-sp1-groth16`), `macos-smoke.sh`, AOT
> archive set, BUILDINFO SP1 revision; user/kit docs. Dep: ZS5, O8 (archives optional for the first kit).

Inputs: the ZS5 hand-offs (build with `mac-build-sp1` under the kit's `ZKMINER_MACOS_MIN`, ship
`provers/sp1-gpu-server-metal`, BUILDINFO from the `.sp1-commit` stamps), the ZS8 hand-offs (quarantine:
`place`, the check loop, the README's `xattr` line, smoke exit 8), the ZS1 hand-off (server name), the KS1
hand-off (name the switch in the user README), owner decisions D2 (24 GB minimum), D4, D5 (off by
default) and E-W3b-1/-2/-4 (the measured figures quoted to users). O8 (SP1 archives) has not run, so the
first kit has none (`sp1_aot=none`).

Branch `sp1int/ZS6`, from `sp1-metal-int` at `94303d6`, fast-forwarded to `18f90eb` (the KS1 merge)
before any change. Worktree `/Users/user/zkminer/zk-miner-wt-sp1-ZS6`. Logs:
`/Users/user/zkminer/scratch/sp1/W4/ZS6/`. Measured on the M5 Max (36 GB, macOS 27.2.1), 2026-11-24, with
other agents loading the machine and 5-17 GiB free on the data volume throughout.

## What changed

No Rust, no `Cargo.toml`/`Cargo.lock`, no `dispatcher.rs`, no workflow change (the TEMPORARY CI skip
lines are untouched). No new dependency.

| File | Change |
|---|---|
| `scripts/ci/assemble-macos.sh` | `KIT_SP1=1` builds `make -f Makefile.mac mac-build-sp1` after the RISC Zero build, with `ZKMINER_MACOS_MIN` = the kit's minimum and `SP1_DIR`/`SP1_TARGET_DIR`/`SP1_SERVER_TARGET_DIR` from the environment. Both SP1 binaries go through the existing binary checks (`--binaries` / `--requirements`), and the server's metallib through the one-compiler check with the RISC Zero worker's. New checks: the two `.sp1-commit` stamps name one tree; `+dirty` needs `SP1_ALLOW_DIRTY=1` (`sp1_rev_dirty=yes`); the server's `--capabilities` says `backend=metal` and `commit=` the stamp's; its `--version` equals Cargo.lock's `sp1-sdk`; **the worker carries the kill switch** (`ZKMINER_SP1_METAL`, else SP1 on Metal would be on in the kit, against D5); `SP1_DIR`, when a git checkout, is still at that commit; the circuit version from `SP1_DIR/SP1_CIRCUIT_VERSION` has a pins file whose `groth16_vk.bin` equals the verifier's (`crates/verifier/vk-artifacts/groth16_vk.bin`); the worker names the circuit URL base. Stages `provers/zkminer-prove-sp1`, `provers/sp1-gpu-server-metal`, `tools/sp1-groth16.sh`, `tools/sp1-groth16.sha256`. Filters the README (below). BUILDINFO: `sp1=yes` with `sp1_rev`, `sp1_rev_dirty`, `sp1_tree`, `sp1_src` (resolved: local/git), `sp1_sdk_version`, `sp1_server`, `sp1_metal_default=off`, `sp1_aot=none`, `sp1_circuit_version`, `sp1_groth16_url`; `sp1=no` otherwise. **Default `KIT_SP1=0`**: the RISC Zero kit, so CI's macOS job (no SP1 checkout, no Go) is unchanged until ZS7. |
| `packaging/macos/README.md` | Blocks between marker lines `<!-- kit:sp1 -->`…`<!-- /kit:sp1 -->` and `<!-- kit:no-sp1 -->`…`<!-- /kit:no-sp1 -->`; assemble keeps the kit's kind and drops the markers. **The no-SP1 output is byte-identical to the README before ZS6** (diff empty). The SP1 output: Z17's line 5 now says the kit has an SP1 prover, off by default; requirements (24 GB for SP1, disk for the circuit, network); install text and options; a new section "SP1 on Metal (off by default)" (the switch as KS1 resolves it, Macs, the circuit and its pins, first start, measured speed and memory, the smoke check); troubleshooting; the `xattr -d` line with the SP1 files and why the server matters; uninstall; files and BUILDINFO rows. |
| `packaging/macos/install.sh` | From a kit with `sp1=yes`, on a Mac with ≥ 24 GiB (D2; `--force` overrides with a warning): `place`s the worker and server into `provers/` and the server also into `~/.sp1/bin/sp1-gpu-server-metal`, then checks all three for the quarantine flag (ZS8). When SP1 is not installed (smaller Mac, `--no-sp1`, a kit without SP1) an earlier install's SP1 worker and server are removed from `provers/`, so the miner never pairs this kit's RISC Zero worker with another kit's SP1 worker. `--with-sp1-groth16` runs `tools/sp1-groth16.sh install` (refused up front on a kit without SP1 or with `--no-sp1`). `--uninstall` also removes the three SP1 files and says the circuit stays. The closing text says SP1 is installed and OFF and how to turn it on. |
| `scripts/mac/sp1-groth16.sh` (new) | `install <version> <url> <sums>`, `verify <dir> <sums>`, `status <version> <sums>`. Installs SP1's Groth16 circuit into `${SP1_GROTH16_CIRCUIT_PATH:-~/.sp1/circuits/groth16}/<version>` the way the worker's warm-up does (`warmup.rs` `ensure_installed`: the same lock file `.<version>.zkminer-install.lock` via `flock`, staging dir `.<version>.staging.<pid>`, the SDK's `.complete` marker, a torn dir replaced), with a resumable `curl -C -` download, a free-disk check from the pinned sizes, `tar` without `-P`, and **every unpacked file checked against the pins before the rename** (exactly the pinned set). A mismatching download is removed and nothing is installed. |
| `scripts/mac/sp1-groth16-v6.1.0.sha256` (new) | The pins of circuit v6.1.0: SHA-256 of the 7 files of this Mac's install (the one the W3 Metal Groth16 proofs verified with), archive size 6,211,807,514 B (HEAD `Content-Length`), unpacked 8,414,995,033 B. Its `groth16_vk.bin` equals the fork's `crates/verifier/vk-artifacts/groth16_vk.bin`. |
| `scripts/ci/check-macos-release.sh` | With `sp1=yes`: the SP1 files are there and executable; the server's metallib in the one-compiler check; the server's `--version` = `sp1_sdk_version`, `backend=metal`, `commit=` = `sp1_rev`; the kill switch in the worker; `sp1_metal_default=off`; the URL is `<base>/<version>-groth16.tar.gz` and the worker names the base; the pins name `groth16_vk.bin` and have no other kind of line; no circuit file in the kit; `tools/sp1-groth16.sh` parses. With `sp1=no` (or no line, an older kit): none of the SP1 files. |
| `scripts/ci/check-macos-kit.py` | Runs on Linux in the release job. With `sp1=yes` the two SP1 programs are checked like the others (Mach-O, arm64, system libraries only, minos, signature), plus the kill switch bytes and `sp1_metal_default=off` and the BUILDINFO SP1 keys; with `sp1=no` no SP1 file may be there. The README: no `<!-- kit:` marker; an SP1 kit says "SP1 on Metal is off by default" and not "SP1 and OpenVM jobs are not proven on a Mac"; the reverse without SP1. An older kit (rc2, no `sp1` line) still passes. |
| `scripts/ci/macos-smoke.sh` | `--sp1` (and `--sp1-worker`): launch checks of the server (`--version`, `--capabilities` with `backend=metal`) and the worker (`--export-guest no-such-guest /dev/null` answers "unknown guest", exit 2, before anything else; checked on a real debug build of this branch's worker), then after the RISC Zero proof: 24 GiB or exit 5, the circuit or exit 7, the stripped circuit (`--sp1-groth16-cpu-helper --prepare`, as the warm-up does), then `ZKMINER_SP1_METAL=1 zkminer-prove-sp1 --benchmark`, pass = exit 0, no `FAILED` row, at least one row. **Whenever an SP1 worker is installed** (or `--sp1`), the chosen SP1 worker, the server beside it and `~/.sp1/bin/sp1-gpu-server-metal` are in the exit-8 quarantine check (ZS8). The exit-9 "another build" check covers the SP1 worker and server with `--sp1`. Crash reports include the SP1 binaries. |
| `scripts/ci/test-macos-kit-sp1.sh` (new) | 44 checks (below). |
| `scripts/mac/test-sp1-groth16.sh` (new) | 17 checks, 18 with `--real` (below). |
| `Makefile.mac` (**shared**, additive) | `mac-test-sp1` also runs `test-sp1-groth16.sh` (one recipe line and its comment). |
| `docs/macos-beta.md` (**shared**, additive) | Settings rows `KIT_SP1` and the SP1 variables; a new subsection "The kit with SP1 (`KIT_SP1=1`)" (build, checks, stage, BUILDINFO, the circuit and its pins, install and smoke); kit-layout rows; the SP1 section's first sentence ("not in the kit yet" → `KIT_SP1=1`, CI after ZS7); the quarantine bullet now says the kit clears the flag and that the worker-side half is open. |
| `RELEASE-DEPS.md` (**shared**) | One sentence in "SP1 on Metal": the kit includes SP1 with `KIT_SP1=1`; CI does not yet. |

### Decisions taken here (for the owner to confirm)

- **`KIT_SP1` defaults to 0.** CI's `build-macos.yml` calls `assemble-macos.sh` without an SP1 checkout
  or Go; a default of 1 would break it before ZS7 wires them in. The SP1 kit is one variable away.
- **24 GiB install floor** (`hw.memsize`), the D2 tier minimum, not the RISC Zero worker's 12 GiB.
- **The circuit is pinned file by file** because Succinct publishes no digest and the SDK checks none;
  the pins come from this Mac's install, which the W3 Groth16 proofs verified with (assumed to be the
  bytes of the S3 archive: its `.complete` marker and file dates are the SDK installer's).

## Tests and gates

| Gate | Command (log in the scratch dir) | Result |
|---|---|---|
| Kit, SP1 parts | `TMPDIR=<scratch> gpu-run --light -- scripts/ci/test-macos-kit-sp1.sh <rc2 kit> <W3b server>` (`test-kit-sp1-r3.log`; rerun after the last fix below) | **44/44** (`final-kit-sp1.log`; 43/43 at r3, before case 4i was added). Inputs: the rc2 RISC Zero kit (`scratch/w10/rc2`), the W3b gate's Metal server (`deps/sp1-metal/target-merge/release/sp1-gpu-server`, `c268e0b45`), a **stand-in SP1 worker** (cc, minos 26.0, the strings the checks look for; see Assumed). Cases: 1 KIT_SP1=1 kit (assemble runs check-macos-release.sh), files, BUILDINFO, README, check-macos-kit.py; 2 KIT_SP1=0 kit; 3a-3h assemble refusals (no kill switch, two trees, dirty and `SP1_ALLOW_DIRTY=1`, SDK version, SP1_DIR moved, no pins, wrong vk, bad markers); 4a-4i broken copies against both checkers; 5a-5h install.sh in a scratch HOME/prefix with a quarantined kit (cleared on all three SP1 files, 16 GiB shim skips and removes, `--force`, `--no-sp1`, `--with-sp1-groth16` with a file:// stand-in circuit installed/rerun/refused, refused on the RISC Zero kit); 6a-6d smoke `--sp1 --no-proof` launch checks pass, quarantined `~/.sp1/bin` server → exit 8 with and without `--sp1`, `--uninstall`. |
| Circuit installer | `scripts/mac/test-sp1-groth16.sh --real` (`test-sp1-groth16-r0.log`, `-r1.log`) | **18/18** (`--real`), 17/17 after the disk-check change. Install, rerun, torn dir and dead staging replaced, mismatching / extra file / `..` member / not-gzip refused with nothing left, `curl -C -` resume, waits on the worker's lock and takes the other installer's result, bad sums, bad version, too little disk. **`--real`: this Mac's `~/.sp1/circuits/groth16/v6.1.0` matches the committed pins** (16 s). |
| Positive control | the circuit tests against a copy of `sp1-groth16.sh` whose `verify` always succeeds | **3 FAILs** (3a, 3b, 6d), as wanted. The kit test's refusal cases are each their own control (the unbroken kit passes cases 1 and 2). |
| Existing kit test | `scripts/ci/test-check-macos-kit.sh` on the KIT_SP1=0 and on the KIT_SP1=1 kit (`test-check-kit-{r0,sp1}.log`) | **16/16** each |
| Checkers on the kept SP1 kit | `check-macos-release.sh`, `check-macos-kit.py --version 0.1.0` (`check-release-sp1-kit.log`, `check-kit-sp1-kit.log`) | both ok; 4 Mach-O programs; every metallib by `32023.922`. The first run showed `grep: empty (sub)expression` from the pins-line check (BSD grep rejects an empty alternative, so the check could never fire); fixed (`(...)?`) and case 4i added |
| Older kit | `check-macos-kit.py` on the rc2 kit (no `sp1` line) | ok |
| README | the filter by hand: no-SP1 output vs `git show HEAD:packaging/macos/README.md` | **identical** |
| shellcheck `-S warning` | every touched or new script | no new warning: `assemble-macos.sh`, `check-macos-release.sh`, the three new scripts clean; `install.sh` 6 and `macos-smoke.sh` 2, the same counts as at the base (pre-existing SC2010/SC2206/SC2154/SC1007) |
| ZS5 script tests | `scripts/mac/test-sp1-build.sh` | all pass (unchanged) |
| Rust: fmt, clippy, unit tests, Linux/Windows cross-check | — | not applicable: no Rust changed. Linux/Windows behaviour is unchanged by construction: the only file that runs off macOS is `check-macos-kit.py` (the release job on Linux), which passes the RISC Zero kit as before |
| CI skip lines | `.github/workflows` | untouched |

Final run after the last edits (`final-groth16.log`, `final-kit-sp1.log`): circuit installer 17/17,
kit 44/44, shellcheck counts as in the table.

## Verified vs assumed

- **Verified:** the kit plumbing end to end with the real RISC Zero kit binaries and the real Metal
  server (minos 26.0, system libraries only, signature, metallib target and compiler, `--version`,
  `--capabilities`); every refusal and rejection above; install.sh's SP1 placement, quarantine
  clearing, RAM gate, removal and uninstall in a scratch HOME; the circuit installer's protocol
  against stand-in archives and the real pins against the real install; that the real worker
  (debug build of this branch) answers `--export-guest no-such-guest` with "unknown guest", exit 2,
  and carries `ZKMINER_SP1_METAL` and the URL base (2 matches each); the RISC Zero kit's README and
  file set unchanged.
- **Assumed / not run here:**
  - **No real SP1 worker in a kit.** No release build of `zkminer-prove-sp1` at minos 26.0 exists on
    this Mac, and none was built: 5-17 GiB were free on the data volume (other agents' targets), the
    worker target alone took 6.5 GB in ZS5 and the server's tens of GB. The kit tests use a stand-in
    worker; the binary checks the real one must pass are those the real server and RISC Zero worker
    pass here, and ZS5 showed the release worker at minos 26.0 with only system libraries.
  - **No `assemble-macos.sh` run with the build** (`KIT_SP1=1` without `ASSEMBLE_SKIP_BUILD`): the
    `mac-build-sp1` invocation was read and `make -n`'d, not run.
  - **No real circuit download** (6.2 GB; never in CI either). `tools/sp1-groth16.sh install` ran only
    against file:// stand-ins. That the S3 archive unpacks to exactly the 7 pinned files at top level is
    inferred from the SDK's `tar -C <dir>` and the installed directory.
  - **`macos-smoke.sh --sp1` with a proof** was not run (it needs the real worker): only `--no-proof`.
    That the server's `--prepare` is safe to repeat (the warm-up runs it each time) is read from
    `warmup.rs`, not measured.
  - The README's SP1 speed and memory figures are W3b-gate measurements by the fork's V8 test, not by
    this kit; they are labelled so.

## Numbers (measured)

| What | Value |
|---|---|
| SP1 Groth16 circuit v6.1.0 | archive 6,211,807,514 B (S3 `Content-Length`, `Last-Modified` 2026-04-15); 7 files, 8,414,995,033 B unpacked; stripped copy on this Mac 1,545,170,133 B |
| Hashing the installed circuit (`status`) | 15.8-16.1 s |
| Kits from the rc2 binaries | RISC Zero kit 121,322,669 B packed; SP1 kit **with the stand-in worker** 150,048,423 B packed (the real worker adds ~56 MB unpacked, ZS5) |
| `test-macos-kit-sp1.sh` | 3 min 23 s (`gpu-run --light`, loaded machine) |
| `test-sp1-groth16.sh` | ~5 s; `--real` ~22 s |

## Shared files (for the merge)

- `Makefile.mac`: one line in `mac-test-sp1` and two comment lines above it.
- `docs/macos-beta.md`: two settings rows, one new subsection before "Kit layout", five layout lines,
  and two sentences changed in "SP1 on Metal" (its intro and the quarantine bullet's last sentence).
  ZS8 said ZS6 may edit this file; keep both.
- `RELEASE-DEPS.md`: one sentence in the SP1 section.
- Kit scripts (`assemble-macos.sh`, `check-macos-release.sh`, `check-macos-kit.py`, `install.sh`,
  `macos-smoke.sh`, `packaging/macos/README.md`): this item's, additive in structure; `KIT_SP1=0` keeps
  the old kit.
- No `Cargo.toml`, `Cargo.lock`, `dispatcher.rs` or workflow change.

## Hand-offs

- **ZS7 (CI).** `build-macos.yml`: `KIT_SP1=1` once the job has the SP1 tree (a pushed hemilabs/sp1
  commit that contains `zkminer/metal`; C1 green first), Go ≥ 1.24 and the disk for the server target;
  run `scripts/ci/test-macos-kit-sp1.sh` and `scripts/mac/test-sp1-groth16.sh` (no network, no GPU
  except case 6, which needs the RISC Zero worker's `--metal-arch`). Never download the circuit in CI.
  `release.yml`'s `check-macos-kit.py` already takes both kinds.
- **ZS3 / ZS3d (tier choice and runtime adaptation, owner decision 2026-11-24).** The kit README has no
  tier text yet: once zk-miner chooses 2^27 vs 2^28 from available memory and adapts at run time, add
  it to the `<!-- kit:sp1 -->` section "SP1 on Metal" (what the user sees when it downshifts, pauses
  or upshifts). Keep install.sh's 24 GiB floor equal to ZS3's refusal threshold.
- **ZS1 / ZS8 F7 (worker, Rust).** Still open: decline SP1 at the handshake when the server is
  quarantined, and name the quarantine in `server_needs_no_download`. The kit now clears the flag on
  every copy it installs, which removes the common cause.
- **ZS9 (warm-up, Rust).** The worker's own circuit download (`warmup.rs` `download`) still checks no
  digest. It could read the kit's pins (`tools/sp1-groth16.sha256` is in the kit; or the same data in
  the worker) before the rename, as `sp1-groth16.sh` does.
- **ZS11.** `macos-smoke.sh --sp1` tells the user to stop `zkminer run` first; nothing enforces it.
- **O8.** `sp1_aot=none` in BUILDINFO; when SP1 archives exist, stage them and extend both checkers
  as for the RISC Zero set.
- **ZS10.** The RC check runs the owner steps below on the real kit.
- **Owner (D5).** Flipping `SP1_METAL_DEFAULT_ENABLED` must also flip `sp1_metal_default` in
  assemble and the two checkers, which require `off` on purpose.

## Owner steps

0. On a Mac with enough disk (the RISC Zero build, 6.5 GB for the SP1 worker target and tens of GB
   for the server's): `KIT_SP1=1 AOT_ARCHES=none scripts/ci/assemble-macos.sh dist/macos`, then
   `python3 -I scripts/ci/check-macos-kit.py --version <v> --commit "$(git rev-parse HEAD)" dist/macos/*.tar.gz`
   and `scripts/ci/test-macos-kit-sp1.sh dist/macos/<kit> target/sp1-server/release/sp1-gpu-server target/sp1/release/zkminer-prove-sp1`
   (the real worker instead of the stand-in).
1. Download that kit with a browser (so it is quarantined), `./install.sh --with-sp1-groth16` (the real
   6.2 GB download, checked against the pins), then `xattr -l ~/.sp1/bin/sp1-gpu-server-metal` (no
   quarantine line; ZS8 owner step 4) and `tools/macos-smoke.sh --sp1` (the real SP1 benchmark; record
   its wall time in this note).
2. On a 24 GB Mac (ZS12): install.sh installs SP1 and the smoke passes; on a 16 GB Mac: install.sh
   says it skips SP1, and installs RISC Zero.
3. On macOS 26: `tools/macos-smoke.sh --sp1`.

## How to rerun

```bash
cd /Users/user/zkminer/zk-miner-wt-sp1-ZS6
export TMPDIR=/Users/user/zkminer/scratch/sp1/W4/ZS6/tmp
bash scripts/mac/test-sp1-groth16.sh --real
~/zkminer/bin/gpu-run --light -- bash scripts/ci/test-macos-kit-sp1.sh \
  /Users/user/zkminer/scratch/w10/rc2/dist/zkminer-0.1.0-macos-arm64.tar.gz \
  /Users/user/zkminer/deps/sp1-metal/target-merge/release/sp1-gpu-server   # [real zkminer-prove-sp1]
```

No target dir was created in this worktree (nothing to delete at merge).
