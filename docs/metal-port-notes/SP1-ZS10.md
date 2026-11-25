# SP1-ZS10: RC check of SP1 on Metal in zk-miner (Wave 4)

PLAN row (`deps/sp1-metal/sp1-gpu/docs/metal-port/PLAN.md` §6 W4): "RC check: kit build, install on a
clean user, `zkminer benchmark` (real), full SP1 claim simulation, macOS 26 check (owner hardware; VM GPU
is inconclusive), finals (integration, security, user-facing)." Deps: every ZS item, KS1 and V8. All
of them are merged on `sp1-metal-int` at `b2a8316` (ZS11 is the last).

The item also covers these hand-offs to ZS10: ZS4 (failure paths), ZS6 (owner steps on the real kit),
ZS7 (the first proof with a 1.97.1 server), ZS9 (per-job, cold cache, fresh warm-up), KS1 (both
states), ZS3d and ZS11 (RISC Zero beside SP1), and ZS12 (`--sp1-metal-memory`).

- Branch `sp1int/ZS10`, worktree `/Users/user/zkminer/zk-miner-wt-sp1-ZS10`, from `sp1-metal-int` @ `b2a8316`.
- SP1 fork: `zkminer/metal` @ `1d1baac0b`. Its code equals `bf7fa259a` (Z0's merge); the one later
  commit is the W4 gate's docs.
- Logs, tools, kits and scratch HOMEs: `/Users/user/zkminer/scratch/sp1/W4/ZS10/`, in `logs/`,
  `tools/`, `kit/`, `kit2/`, `home*/` and `fixtures/`.

## Verdict

**The kit, with SP1 off by default, is a release candidate.**
- It builds, its checks pass, and it installs from a quarantined download into a scratch HOME.
- Its RISC Zero benchmark matches RC2.
- The kill switch keeps SP1 off.
- No P0 was found.

**SP1 on Metal is not ready to be switched on (KS1 must stay OFF).**
- The real benchmark, the smoke test, a simulated claim and an on-chain-format verification all pass.
- The claim path, however, starves SP1 on a 36 GB Mac. The SP1 pre-claim measurement is charged
  Linux's 24 GiB, which this Mac cannot give beside its own SP1 server (**F1**, major, measured).
- KS1 must stay OFF until F1 is fixed. That keeps the owner's D5 decision where it is.

## What changed in this item

| File | Change | Linux / Windows |
|---|---|---|
| `crates/zkminer-cli/tests/sp1_metal_claim_sim.rs` (**new**, `#![cfg(target_os = "macos")]`, `#[ignore]`) | The simulated SP1 claim on the GPU with no chain (below). Knobs: `ZKMINER_TEST_SP1_{PROGRAM_ID,JOBS,UNCLAIMED,FIB_N,MEASURE_WAIT_SECS}` and `ZKMINER_TEST_SP1_VERIFIER_RUNTIME` | not compiled (cfg) |
| `crates/zkminer-prove-sp1/src/main.rs` | `build_prover`'s failure text now ends with `BUILD_FAILURE_CAUSE`. Off a Mac it is the old VRAM-floor sentence, byte for byte. On a Mac it says the Metal server did not come up or answer, and why that happens (finding U1). One unit test checks both forms | text unchanged (unit-tested) |
| `packaging/macos/README.md` (kit README, shared, one bullet in the `kit:sp1` block) | "Speed and memory" now gives this RC's measured `zkminer benchmark` figures for `2^28` beside the old 24 GB-tier figure (finding U4) | macOS kit only |
| this note | | |

These shared files were edited minimally and additively: `packaging/macos/README.md` (one bullet) and
the worker's `main.rs` (one constant, one test module, and one changed `format!` argument). No
`Cargo.toml`, `Cargo.lock`, `dispatcher.rs`, kit-script or workflow change was made. The TEMPORARY CI
skip lines are as before. No new crate was added, and there is no clippy `allow`.

## Runs (all on the M5 Max, 36 GB, macOS 27.2.1; memguard running, never two heavy SP1 processes)

Every GPU run used `gpu-run --huge --no-budget`. Every zkminer run went through
`tools/clean{,-sp1,2}.sh`:
- `env -i` with HOME set to a scratch HOME;
- the system PATH plus the kit's `~/.zkminer`;
- a private TMPDIR.

As a result the child did **not** get gpu-run's SP1 ceiling (22 GiB). It read this Mac's real
working set (28.08 GiB), as a user's miner does. memguard took no action during any run: its last
action was at 04:12 local, before this item's runs, which were 04:37-05:52 local.

### 1. Kit build

`KIT_SP1=1 AOT_ARCHES=none scripts/ci/assemble-macos.sh`:
- risc0 `RISC0_SRC=git`, pinned at `81ee699e3`; SP1 local mode from `deps/sp1-metal` @ `1d1baac0b`;
- minimum macOS 26.0, Metal compiler 32023.922 (the validated one).

| Step | Result |
|---|---|
| Build (`ASSEMBLE_BUILD_ONLY=1`, with the SP1 targets cloned from the integration worktree) | rc 0. Release times: risc0 worker 1 m 52 s, CLI 1 m 15 s, SP1 worker 48.7 s, server 1 m 11 s (`logs/build-1.log`). The server's link check: 705 crate and 6 native archives, nothing newer than 26.0 |
| Kit 1 (`b2a8316`, the integration tip) | `zkminer-0.1.0-macos-arm64.tar.gz` 170,887,068 B, sha256 `4cd5ad93…0c8b`, 331 MB unpacked. `BUILDINFO`: `commit_dirty=no`, `sp1=yes`, `sp1_rev=1d1baac0b…`, `sp1_metal_default=off`, circuit v6.1.0 (`logs/BUILDINFO`) |
| Kit 2 (`2ae395c`, this item's code) | 170,887,233 B, sha256 `dc147b3b…cd7d` |
| `check-macos-kit.py`, both kits | ok: 4 Mach-O programs, system libraries only, arm64, signed, minos 26.0 |
| `test-macos-kit-sp1.sh <kit> <server> <real worker>`, both kits | **45/45 pass**: assemble refusals, checker rejections, install / uninstall, 16 GiB skip, `--with-sp1-groth16` with a stand-in circuit, smoke launch and quarantine checks |

### 2. Install

Install from a quarantined download into a scratch HOME. A clean second user needs the owner.

The tarball was copied and marked `com.apple.quarantine` (`0083;…;Safari;`). Its `SHA256SUMS`
checked out. It was unpacked with `tar`, and the unpacked files carry the mark. Then `HOME=<scratch>
./install.sh --no-aot` ran:
- rc 0, with 5 files installed. The quarantine mark is gone from all 5. The kit copy keeps its mark;
- `~/.zkminer` became 0700 at the first run, and so did `locks/`. `miner.lock` is 0600;
- the server socket `/tmp/sp1-gpu-server-metal-<id>.sock` was `srw-------` in all 230 per-second
  samples of the final run (SEC1 S2);
- the kit's install message names the off switch and how to turn it on.

`~/.sp1/circuits` and `~/.risc0/extensions` in the scratch HOME are symlinks to this user's copies.
The 6.2 GB circuit was not downloaded again (PLAN §5).

### 3. `--sp1-metal-memory` (ZS12 hand-off)

Measured on this Mac, idle: RAM 36.00 GiB, 26.31 GiB available (free + inactive), working set
28.08 GiB, no footprint ceiling. `2^28` needs 25.00 GiB, `2^27` 23.50. The worker's verdicts:
- handshake: **SP1 advertised**;
- server start now: **`2^28`**;
- table row "Apple M5 Max, 36 GB": **still holds** (`logs/sp1-metal-memory.out`).

### 4. `zkminer benchmark`, both kill-switch states (KS1 hand-off)

**KS1 off** (the default; full kit, RISC Zero and SP1 installed): rc 0.
- The miner said "SP1 on Metal is off by default on this release … SP1 gets no slot on the Apple GPU".
  The SP1 worker declined with the switch's reason. No SP1 server was started (`Running
  sp1-gpu-server` appears 0 times).
- RISC Zero alone: **2.72 MzkOP/s**. zkop-mix took 68.20 s (907,101 c/s). The suite rate was 895.7 K
  c/s, and the Groth16 wrap 1.59 s. These are RC2's figures.
- Logs: `logs/bench-ks-off.*`.

**KS1 on for the run only** (`ZKMINER_SP1_METAL=1`): `home-sp1`, the same install with the RISC Zero
worker moved aside. The two-backend benchmark is past the 10-minute command limit (about 5.6 + 3.6
min), so it is an owner step. Four real `zkminer benchmark` processes ran, all rc 0. In every one the
worker chose **`2^28`** from the memory available ("none -> 2^28: the first server start chose it",
25.5-25.6 GiB usable). Every proof verified.

| Run | zkop-mix `stark_secs` (3 scored) | median | rate | Groth16 wrap (chacha-mix, by difference) |
|---|---|---|---|---|
| `bench-on` (sampled) | 18.66, 18.48, 18.53 s | 18.53 s | 2.698 M c/s, **2.70 MzkOP/s** | 22.19 s |
| `calib-1` (`--calibrate`) | 18.48, 18.46, 18.43 s | 18.46 s | 2.709 M c/s | 21.97 s |
| `calib-2` (`--calibrate`) | 18.47, 18.55, 18.30 s | 18.47 s | 2.708 M c/s | 21.76 s |
| `quarantined` (server copies re-marked after they had run) | 18.51, 18.47, 18.38 s | 18.47 s | 2.707 M c/s | 21.42 s |

The two `calib-*` runs were meant to be failure-path runs. zsh did not split the variable, so they
became plain `--calibrate` benchmarks (`logs/calibrate-runs/`). The `quarantined` run shows only that
a copy that had already run unflagged still runs after the flag is set, which is ZS8's F5. It is
**not** the fresh-quarantined-copy case, which ZS8 measured as killed.

Suite in `bench-on`:

| Program | Rate |
|---|---|
| sha256-chain | 75.01 s, 2.83 M c/s |
| ecdsa-verify | 6.94 s, 2.20 M c/s |
| bigint-mul | 6.40 s, 2.31 M c/s |
| memory-merkle | 6.11 s, 2.23 M c/s |
| chacha-mix | 13.02 s, 2.63 M c/s |
| warm-up zkop-mix(200) | 2.49 s |

The first fibonacci proof took 1.70 s.

Memory in `bench-on`, from the `run-sampled.py` `phys_footprint` sampler every 0.5 s:

| Measure | Value |
|---|---|
| server + Groth16 helper peak | **20.53 GiB** |
| worker peak | 0.44 GiB |
| wired peak | 20.44 GiB |
| free + inactive + speculative, low | 7.49 GiB |
| compressor | 0.06 GiB |
| swap | unchanged (0.2 GiB) |

Against earlier figures:
- **This is the first `zkminer benchmark` at `2^28` chosen by zk-miner itself.** The W4 gate's
  23.67 s was at `2^27`, under gpu-run's 22 GiB ceiling. The rate reaches PLAN §8's M-3 target
  (about 18.5 s).
- It is also ZS7's requested first proof with a 1.97.1 server.
- At `2^27` the 1.97.1 server matched the 1.100.0 W3 figures (W4 gate). The `2^28` figure here has no
  same-setting 1.100.0 run beside it, so it is not an A/B.

**Failure paths (ZS4 hand-off), `zkminer benchmark --calibrate`.** Both ended rc 1, with no
`benchmarks.json` and no process left:
- `ZKMINER_TEST_FORCE_FAIL=warmup`: "BENCHMARK FAILED: nothing was measured or saved", the forced
  warm-up failure line, and the `tools/macos-smoke.sh --sp1` advice.
- `SP1_METAL_HYBRID=1`: "BENCHMARK FAILED", the refusal naming the variable and the CPU compress, and
  the same advice.

### 5. `tools/macos-smoke.sh --sp1` from the kit folder (ZS6 owner step 1, minus the download)

rc 0, **"RESULT: ok, RISC Zero and SP1 (exit 0)"**, 215 s in all:
- launch checks of all four binaries;
- device probe;
- RISC Zero fibonacci: STARK 0.27 s, Groth16 1.58 s, verified;
- SP1: the worker's own benchmark with SP1 on, every program verified, **SP1 wall 211 s**.

Log: `logs/smoke-sp1.log`.

### 6. Simulated SP1 claim end to end, no chain (`tests/sp1_metal_claim_sim.rs`)

The workers are discovered and spawned as `zkminer run` spawns them, with the kill switch on for the
process. The job is an SP1 Groth16 job (`sp1.groth16.v1`) for the fibonacci guest (fixture ELF, input
1000):
- its `programId` is the vkey hash `0x0099cdfa…8271`;
- one descriptor binds the FULL journal hash, a second a FIELDS range, and a third a wrong journal (a
  negative case).

Each job goes through these steps:
1. Pre-claim `Execute` on a measure worker, and the bindings. The wrong-journal job is refused.
2. The claim gate (`backend_fits_for_claim`, `sp1_metal_paused`), then a **simulated** claim.
3. `prove_min_vram` on `sp1:metal:0`, with the programId and the measured peak.
4. The `run.rs` checks before a fulfil: payload cap; seal length 356 bytes; seal prefix =
   `VERIFIER_HASH()[0:4]` of v6.1.0; journal cap; binding. Then `fulfillJobHashed` calldata is built,
   decoded, and its descriptor hash compared.
5. **The pinned on-chain verifier's own code in a local, unforked anvil.** The runtime of
   SP1VerifierGroth16 v6.1.0 is checked against zkminer's pin: keccak `6e1a354c…002b`, 5,463 B.
   `VERIFIER_HASH()` = `4388a21c…e696`. Then:
   - `eth_call verifyProof(programId, publicValues, seal)` succeeds;
   - another programId, other public values and a flipped seal bit all revert.

Nothing was signed or sent, and no RPC was read. The runtime was taken from this Mac's existing Foundry
cache of the 743111 fork (`~/.foundry/cache/rpc/743111/7234420`, account `0x517bc4a8…3e8f`,
`original_len` 5463). Its keccak equals the pin, so it is the deployed bytecode. It is stored as
`fixtures/sp1-v6.1.0-groth16-verifier.runtime.hex`.

| Run | Conditions | Result |
|---|---|---|
| `claim-3` | SP1-only HOME, persistent, `ZKMINER_SP1_MEASURE_PEAK_BYTES=8 GiB` (see F1), 2 jobs | **pass**. Proofs 24.9 / 25.2 s wall (23.2 / 24.1 s in the worker); seal 356 B; calldata 964 B; the verifier accepts, and the 3 negative controls revert. The prove recycled the idle measure worker (ZS11) |
| `claim-4-perjob-cold` | `ZKMINER_SP1_SERVER_LIFECYCLE=per-job`, `MTL_SHADER_CACHE_SIZE=0`, 8 GiB cap, 2 jobs | **pass**. 46.4 / 44.4 s wall (25.8 / 24.6 s in the worker); server ended after each proof. The worker chose `2^27`, with 23.7 GiB usable beside the 7.6 GiB idle measure worker. The Groth16 helper phase pushed the compressor to 14.2 GiB, with 9.5 GiB free + inactive at the low. There was no swap, and memguard took no action (ZS3d's known helper-phase pressure) |
| `claim-5-both` | full kit (RISC Zero worker beside SP1), 8 GiB cap, 2 jobs | **pass**. 25.2 / 24.2 s; idle RISC Zero worker at 2.2 GiB |
| `claim-final` | **kit 2** (this item's code) freshly installed, both backends, 8 GiB cap, 3 jobs, socket modes sampled | **pass**. Job 0 42.5 s (its prove worker had been recycled for the measurement), then 26.2 / 26.2 s. Socket `srw-------` |
| `claim-default-cap` | kit 2, both backends, **default cap**, programId given (the miner's path, no derivation), 3 jobs measured and proved | **pass, with churn**. Each measurement recycled the idle prewarmed SP1 worker, and each proof recycled the measure worker. Job 2's measurement was refused 3 times (23.7 GiB available, needs 24 + 3) until the 60 s eviction cooldown passed: 38.3 s to measure. Proofs 26.1 / 30.0 / 30.4 s wall against about 24 s in the worker |
| `claim-1`, `claim-2` | SP1-only HOME, default cap, programId derived first (`zkminer simulate`'s step) | **refused**: 13.4-13.5 GiB available for 180 s, no eviction |
| `claim-screened` | kit 2, default cap, 1 job measured and not claimed, then the next | **refused for 240 s** (11.5-11.9 GiB available, no eviction). Test fails as designed: F1 |

### 7. Gates

| Gate | Result |
|---|---|
| `cargo check --offline --locked -p zkminer-prove-sp1 -p zkminer-cli --all-targets` | rc 0 |
| `cargo clippy` on the same, `--all-targets`; again on the final test | rc 0. Nothing in this item's files; the existing warnings are elsewhere (`run/witness/policy.rs`, protocol `types.rs`, …) |
| SP1 worker suite `gpu-run cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1 -- --test-threads=1` | **203 passed**, 0 failed, 3 ignored (241 s). The new `zs10_build_failure_tests` is 1/1 |
| `cargo test -p zkminer-cli --bin zkminer` | 213/213 |
| `sp1_metal_claim_sim` | compiles (release, the kit's flags). Real runs as in the table above |
| rustfmt | the new test is fmt-clean. `main.rs` has the same 18 pre-existing rustfmt diffs as the base; this item adds none. `cargo fmt -p` would reformat about 25 untouched files, so it was not applied |
| Linux type-check (stub C compilers, `--offline --locked`) | `zkminer-prove-sp1 --bins --tests` rc 0; `zkminer-cli --bins --tests` rc 0 (twice) |
| Windows type-check | `zkminer-prove-sp1 --bins` rc 0; `zkminer-prover --lib` rc 0. Nothing was linked or run on Linux or Windows |
| CI skip lines | `metal-3.1` counts per workflow are unchanged against `sp1-metal-int` (build-macos 9: ZS7's job carries the skip). `Cargo.lock` is unchanged against `2e24904` |

## Findings (final integration, security and user-facing review)

**F1 (major; blocks turning SP1 on, so KS1 stays off): the SP1 measurement charge starves SP1 on a
36 GB Mac.**

The cause, in `dispatcher.rs` `execute_cycles`:
- A measurement on a dedicated measure worker is charged `memory::sp1_measure_cap_bytes(total)` =
  min(24 GiB, admissible budget) = **24 GiB** here, plus the 3 GiB host reserve.
- `make_measure_room` may recycle only idle **prove** workers. It does not credit the measuring slot's
  own memory.
- Each SP1 measure worker holds its CPU prover (7.1-7.5 GiB) after its first `Execute`.
- A prewarmed SP1 server holds 8-9.3 GiB.

The consequences, measured:
- **Miner path** (`claim-default-cap`): it works only through churn. Every measurement ends the
  prewarmed SP1 server, and every proof ends the measure worker. Back-to-back jobs wait up to the 60 s
  eviction cooldown, and each proof loses its prewarm (+2-6 s).
- **One screened job is enough to block the next one** (`claim-screened`). With one measure worker
  holding its CPU prover and the server prewarmed, available stays at 11.5-11.9 GiB, against 27 needed.
  Even freeing the server, 9.3 GiB, cannot reach that, so nothing is evicted. Every later SP1
  measurement is refused (transient, no strike) until something else frees memory: a RISC Zero proof
  (ZS11 recycles measure workers for proofs) or a restart. On a Mac that only takes SP1 jobs, nothing
  does, and **SP1 jobs stop being measured, so they are never claimed**.
- `zkminer simulate` with SP1 hits the same rule after its derivation (`claim-1`/`-2`).

The operator knob `ZKMINER_SP1_MEASURE_PEAK_BYTES` (it can only lower the cap, which is also the
workers' `MEMORY_LIMIT`) at 8 GiB removed the problem in every run here. The fibonacci guest's
measured peak was 49-1,807 KB.

It is not changed here because it is policy:
- the cap is also what guest memory the Mac accepts (measurable ⇔ provable, memory.rs "locked #1");
- a value for Macs needs measurements of large guests' executor RSS, and the owner's choice.

Options for the item that fixes it (ZS13 suggested, macOS-only):
- a Mac default cap from measurements;
- crediting the measuring slot's own residency;
- letting a measurement recycle an idle measure worker that holds a CPU prover.

**F2 (minor, SP1-on only): Groth16 helper-phase pressure beside an idle measure worker.**
- At `2^27` with a 7.6 GiB idle measure worker (`claim-4`), the compressor reached 14.2 GiB.
  There was no swap and no failure.
- It is the same phase ZS3d recorded.
- The ZS3 rule counts the measure worker only through free + inactive. If F1's fix keeps CPU provers
  resident, ZS3's "worker" term should include the measure pool.

**Security (review).**
- The kit's integrity checks pass:
  - `install.sh` checks `SHA256SUMS` first and clears quarantine only on what it installs (measured);
  - the private dirs (`~/.zkminer` 0700, `locks` 0700, `miner.lock` 0600) and the 0600 server socket
    were measured;
  - the circuit pins are checked by the kit tests.
- The quarantine re-mark run did **not** reproduce ZS8's kill, which matches ZS8 F5: the binary had
  already run. A fresh-copy check stays an owner step on the clean user.
- No SEC1 hand-off regressed in these runs. The S6 sticky-error restart and the reaper ran in ZS9 /
  ZS2, and no SP1 process was left after the runs checked with `pgrep` (`bench-on`, the failure paths, the quarantined run, and the end of the item).
- No network requests were made: no downloads, and no chain RPC.

**User-facing.**
- **U1 (fixed here, macOS only).** Every SP1 start on a Mac printed the SDK's prewarm panic followed
  by "The most likely cause is a card below sp1-gpu-server's hard VRAM floor (16 GB …)". That is
  wrong on a Mac. The cause is the ZS9 prewarm given up while the warm-up retires its server
  (`bench-on.err` line 48). The text now says what happens on a Mac.
- **U2 (open, base behaviour).** The SDK's panic lines ("thread 'sp1-server-prewarm' panicked at
  …builder.rs:117 … Connection refused") are still printed on that path, which recovers by itself
  (ZS4/ZS9 hand-off). Silencing them needs a panic hook in the worker, or the fork's `expect` becoming
  an error.
- **U3 (open, every platform, base).** Worker log lines reach the miner's log at WARN, with the
  worker's own ANSI codes visible as `[2m…[0m` (the escape is stripped, the rest is not). The worker
  enables ANSI on a pipe. The same is true for the RISC Zero worker, so it is not SP1's. In the
  default state, the SP1 decline that carries "SP1 is NOT usable on this host" (logged at ERROR by the
  worker) reaches `zkminer benchmark`'s WARNING line with those codes. For the kill switch's reason
  this could be INFO.
- **U4 (fixed here).** The kit README quoted only the 24 GB tier's 23.5 s from the fork's test. It
  now gives this RC's `zkminer benchmark` figures as well.
- **U5 (note).** With SP1 off, the miner still spawns an SP1 worker, which declines, as
  `sp1:generic`, and it retries every 10 minutes. This is harmless log noise (KS1's design).

## Not done here (needs owner hardware or a chain), with exact steps

1. **Clean second user account.** As the new user, download the kit from the artifact link with
   Safari, so it is quarantined. Then:
   - `tar -xzf` it;
   - `./install.sh --with-sp1-groth16` (the real 6.2 GB download, checked against the pins);
   - `xattr -l ~/.sp1/bin/sp1-gpu-server-metal` (no quarantine line);
   - `tools/macos-smoke.sh --sp1` (record its SP1 wall; 211 s here with a warm shader cache);
   - `ZKMINER_SP1_METAL=1 ~/.zkminer/zkminer benchmark` (record the setting from the line "starting
     the server with SP1_METAL_TIER_SETTINGS=…", the zkop-mix median, and the first job's time with
     the new user's cold shader cache);
   - `~/.zkminer/provers/zkminer-prove-sp1 --sp1-metal-memory`;
   - `./install.sh --uninstall`.

   Also check a fresh quarantined server copy is refused, as ZS8 F4 describes:
   `cp ~/.sp1/bin/sp1-gpu-server-metal /tmp/x && xattr -w com.apple.quarantine "0083;0;Safari;" /tmp/x
   && /tmp/x --version` should die with 137.
2. **macOS 26 (Tahoe) Mac.** The same steps as 1. The kit is built for minimum 26.0 (`minos 26.0`,
   metallibs for 26.0), and was validated only on 27.2.1 here. Also look for macOS crash reports
   (`macos-smoke.sh` lists them). A VM GPU is inconclusive (smoke exit 4).
3. **24 GB and 16 GB Macs (ZS12 rows).**
   - 24 GB: `--sp1-metal-memory`, install.sh installs SP1, and the smoke passes or the worker declines
     with "can never have the 22.25 GiB free".
   - 16 GB: install.sh skips SP1, and RISC Zero works. Attach the `--sp1-metal-memory` output.
4. **Both backends together.** Run `zkminer benchmark` with the full kit, SP1 on (about 9-10 min), to
   get the blended MzkOP/s. It was not run here: it is past the 10-minute command limit. The
   per-backend figures are 2.72 (RISC Zero) and 2.70 (SP1).
5. **A real miner on a testnet with claims** (ZS3d / ZS11 owner step 1, only after F1 is fixed). Run
   `zkminer run` with SP1 on and a RISC Zero worker beside it on a 24 GB and a 36 GB Mac, with SP1
   and RISC Zero jobs, and watch for:
   - the recycle lines;
   - "SP1 Metal adaptation … ->";
   - "recycled the idle … so it can resume";
   - no measurement refused for more than a minute (F1).

   Not done here: no chain.
6. **Linux / Windows builds and runs** (C1 is still OWNER-BLOCKED). This item checked types only.

## Owner decisions

- **KS1 (D5): keep OFF.** SP1 on Metal proves, verifies and scores 2.70 M c/s at `2^28` on this Mac,
  but F1 stops a real miner from claiming SP1 jobs.
- **F1's fix.** Choose one of three:
  - a Mac SP1 measurement cap (it bounds guest memory on Macs);
  - crediting the measuring slot;
  - letting measurements recycle idle measure workers.

  It is suggested as a new item (ZS13), with the claim simulation's `claim-screened` run as its
  acceptance test.

## Hand-offs

- **ZS13 (new, suggested) or ZS11 follow-up: F1.**
  - Acceptance: `ZKMINER_TEST_SP1_UNCLAIMED=2 ZKMINER_TEST_SP1_JOBS=3` passes with the default cap and
    no measurement waits past the eviction cooldown.
  - Command:
    `tools/claim2.sh <name> ZKMINER_TEST_SP1_PROGRAM_ID=0x0099cdfadedca0aedca0f05f337818fafe7d0f539784def63def105af8de8271`,
    or the header of `sp1_metal_claim_sim.rs`.
- **ZS3 (sizing): F2.** Count the idle measure workers' CPU provers if they stay resident.
- **ZS4 / ZS9 / fork: U2.** **All workers: U3** (`with_ansi(false)` when stderr is not a terminal, on
  both workers; a cross-platform change, so it needs its own item).
- **Kit README / docs.** When F1 is fixed, recheck the README's "It follows the memory available"
  bullet for the measurement behaviour.
- **Disk.** This worktree's `target/` holds APFS clones of the integration worktree's
  `sp1`, `sp1-server`, `sp1-native-bins`, `riscv-guest`, `debug` and `x86_64-*` dirs, plus a fresh
  `release/` and `macos-kit/`. Delete it at merge. `/Users/user/zkminer/scratch/sp1/W4/ZS10` holds two
  170 MB kits and the scratch HOMEs. Their circuit dirs are symlinks.

## How to rerun

```bash
S=/Users/user/zkminer/scratch/sp1/W4/ZS10
# kit (build, then package and check)
KIT_SP1=1 AOT_ARCHES=none ASSEMBLE_BUILD_ONLY=1 scripts/ci/assemble-macos.sh $S/kit
KIT_SP1=1 AOT_ARCHES=none ASSEMBLE_SKIP_BUILD=1 scripts/ci/assemble-macos.sh $S/kit
python3 -I scripts/ci/check-macos-kit.py --version 0.1.0 --commit "$(git rev-parse HEAD)" $S/kit/*.tar.gz
~/zkminer/bin/gpu-run --light -- scripts/ci/test-macos-kit-sp1.sh $S/kit/*.tar.gz \
  target/sp1-server/release/sp1-gpu-server target/sp1/release/zkminer-prove-sp1
# benchmark, SP1 on for the run only (SP1-only scratch HOME), memory sampled
~/zkminer/bin/gpu-run --huge --no-budget -- python3 -I $S/tools/run-sampled.py $S/logs/bench-on $S/home-sp1 -- \
  $S/tools/clean-sp1.sh ZKMINER_SP1_METAL=1 $S/home-sp1/.zkminer/zkminer benchmark
# failure paths; smoke
$S/tools/fail-paths.sh
cd $S/dl/zkminer-0.1.0-macos-arm64 && ~/zkminer/bin/gpu-run --huge --no-budget -- $S/tools/clean.sh /bin/bash tools/macos-smoke.sh --sp1
# simulated claim (test binary built with the kit's flags: tools/build-env.sh)
$S/tools/claim2.sh claim-final ZKMINER_SP1_MEASURE_PEAK_BYTES=8589934592 ZKMINER_TEST_SP1_JOBS=3
$S/tools/claim2.sh claim-screened ZKMINER_TEST_SP1_PROGRAM_ID=0x0099cdfa…8271 ZKMINER_TEST_SP1_UNCLAIMED=1 ZKMINER_TEST_SP1_JOBS=1
```
