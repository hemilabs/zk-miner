# SP1-KS1B: SP1 on Metal on by default only on the M5 Max (Wave 8 pre)

**Owner decision (2026-12-01):** "limit it to M5 Max". KS1A turned SP1 on Metal on by default for
every Mac with at least 36 GB. Only an M5 Max has run SP1 on Metal and the KS1 re-gate, so the
default is now on only when **both** hold:
- the installed RAM is at least `SP1_METAL_DEFAULT_MIN_HOST_RAM_BYTES` (36 GiB, KS1A, unchanged);
- the chip's name starts with `"Apple M5 Max"` and has no word `"Ultra"`.

A plain M5, an M5 Pro, an Ultra and M1-M4 Macs of any size are off by default, as is an M5 Max with
32 GB or less. The kit's text, its checks and the smoke test follow (kit findings K1 and K2 of
SP1-KIT-36GB.md), and the claim sim accepts the default (SP1-KS1A-RUNS.md, owner step 3).

Branch `sp1int/KS1B`, from `sp1-metal-int` at `62edc139`. Worktree
`/Users/user/zkminer/zk-miner-wt-sp1-KS1B`, with its own `CARGO_TARGET_DIR` (`target/`, an APFS clone
of the integration worktree's). Scratch and logs: `/Users/user/zkminer/scratch/sp1/W8pre/KS1B/`.

## 1. The chip rule

The order of precedence is unchanged. `ZKMINER_SP1_METAL`, then `[prover] sp1_metal`, then the
default. `1`/`true` forces SP1 on for any chip, and the worker's memory rules still apply (16 and
18 GB refused, the 24 GB tier declines unless its smallest settings fit). `0` forces it off.

**The constants** (`crates/zkminer-prover-protocol/src/types.rs`) mirror the SP1 fork
(`deps/sp1-metal` `sp1-gpu/crates/sys/src/metal/entry.rs` at `78880d565`):

| zk-miner | fork |
|---|---|
| `SP1_METAL_DEFAULT_CHIPS = ["Apple M5 Max"]` (doc comment cites this decision) | `DEVICE_ROUNDS_VERIFIED_CHIPS` |
| `SP1_METAL_DEFAULT_UNVERIFIED_MARKERS = ["Ultra"]` | `DEVICE_ROUNDS_UNVERIFIED_MARKERS` |
| `sp1_metal_default_chip(name)`: prefix match, and no marker as a whole word | the `verified && !excluded` test in `select_logup_gkr_device_rounds` |

`sp1_metal_default_enabled(host_ram, chip)` is RAM `>=` 36 GiB **and** the chip rule. An unknown
chip or RAM is off.

**One source for the chip:** `sysctl machdep.cpu.brand_string` ("Apple M5 Max"). The GPU is part of
the chip, and the Metal device name is the same string on this Mac. It is cheap and needs no Metal
device, so the miner can read it before any worker starts. It is read the same way by:
- the miner: `discovery::sp1_metal_chip()` (`memory::sysctl_string`), `None` off macOS;
- the worker: `metal_device::host_chip()` (its own `sysctl_string`), used by `switch_here()`, so a
  worker started by hand gets the same default.

**Test override `ZKMINER_SP1_METAL_CHIP_NAME`.** It follows the pattern of
`ZKMINER_SP1_METAL_HOST_RAM_BYTES`, which can only lower the RAM. `sp1_metal_chip_name(real, sim)`
uses the simulated name unless that would turn the default on for a real chip that is not on it. An
M5 Max can therefore simulate any other chip (off), but no other chip can pass for an M5 Max. The
override can only turn the default off.

**The reason line** (`Sp1MetalSwitch::describe`) names the rule, the chip and the RAM. It is used in
every place KS1A listed: the benchmark header `SP1:` line, the `zkminer run` start log, discovery's
once-per-process log, the worker's declined handshake and the `--sp1-metal-memory` `switch:` line.
Examples, measured on this Mac (`logs/metal-memory-switch.log`, `logs/reason-*.log`):
- unset: "SP1 on Metal is on by default: it is on by default only on an Apple M5 Max (not an Ultra)
  with at least 36 GiB of memory; this Mac's chip is Apple M5 Max, and this Mac has 36 GiB (at least
  36 GiB); set ZKMINER_SP1_METAL=0 or prover.sp1_metal = false to turn it off";
- simulated M5 Pro: "… off by default: … this Mac's chip is Apple M5 Pro (not an Apple M5 Max), and
  this Mac has 36 GiB (at least 36 GiB); set ZKMINER_SP1_METAL=1 …";
- simulated "Apple M5 Max Ultra": "… this Mac's chip is Apple M5 Max Ultra (an Ultra chip is not
  covered) …";
- 32G: "… this Mac's chip is Apple M5 Max, and this Mac has 32 GiB (below 36 GiB) …";
- `ZKMINER_SP1_METAL=0`: "SP1 on Metal is off (ZKMINER_SP1_METAL)". With `=1` and a simulated
  M5 Pro: "SP1 on Metal is on (ZKMINER_SP1_METAL)".

`Sp1MetalSource::Default` now carries `chip: Option<String>`, so `Sp1MetalSource` and
`Sp1MetalSwitch` are `Clone` and no longer `Copy`. No caller copied them.

| File | Change |
|---|---|
| `zkminer-prover-protocol/src/types.rs` | Adds the constants, `SP1_METAL_CHIP_ENV`, `sp1_metal_default_chip` and `sp1_metal_chip_name`. `sp1_metal_default_enabled` and `Sp1MetalSwitch::resolve` take the chip. The reason line now names the chip. Tests: `the_environment_wins_then_the_config_then_the_default` (now also an M5 Pro and an unknown host), `the_default_is_on_only_for_an_m5_max_from_36_gib` and `the_chip_override_can_only_turn_the_default_off` |
| `zkminer-prover/src/discovery.rs` | Adds `sp1_metal_chip()`, and `sp1_metal_switch()` passes the chip. The test checks the chip is read on a Mac only |
| `zkminer-prove-sp1/src/metal_device.rs` | `switch`/`switch_refusal` take the chip. Adds `host_chip()`. `switch_here()` reads it. The test `the_kill_switch_follows_the_chip_and_ram_unless_set` replaces `…_follows_the_ram_unless_set` |
| `zkminer-prove-sp1/src/main.rs` | The handshake test's expected default uses the chip too |
| `zkminer-prover/tests/sp1_metal_discovery.rs` | Adds `with_switch_host` (also sets and restores the chip override). The off cases now include a simulated M5 Pro, M5, M5 Max Ultra and M4 Max. `1` over a simulated M5 Pro is on. The default test, renamed `sp1_is_on_the_apple_gpu_by_default_on_an_m5_max_from_36_gib`, uses this Mac's chip and RAM |
| `zkminer-prover/tests/sp1_metal_kill_switch.rs` (`#[ignore]`, real worker) | Adds cases: a simulated M5 Pro and M5 Max Ultra unset (declined, chip named), and `1` over an M5 Pro (offered) |
| `zkminer-cli/tests/sp1_metal_claim_sim.rs` | (4) below |
| `zkminer-cli` `benchmark.rs`, `run.rs`; `zkminer-config/src/config.rs`; `zkminer-prover/src/sp1_metal_state.rs` | Comments and doc comments only |

**Unit coverage, as required:**
- M5 Max at 36-128 GiB: on.
- M5 Max at 8/16/18/24/32 GiB: off, with the RAM named.
- M5 Max Ultra, M5 Ultra, plain M5, M5 Pro, M4 Max/Pro, M3 Max/Ultra, M2 Max/Ultra, M1 Max/Ultra/M1
  and an Intel brand string, each at 36/48/64/96/128 GiB: off, with the chip named.
- Unknown chip (None, empty or blank): off.
- Overrides both ways: `1`/`true` on for every off case; `0`/config `false` off for the M5 Max; a
  typo is off.
- Non-macOS: no RAM and no chip, so off. `1` still turns it on, and the chip alone, without the
  RAM, is off.

**Linux/Windows unchanged:** `sp1_metal_chip()` and `sp1_metal_host_ram()` return `None` there.
The switch therefore resolves off exactly as before, and `sp1_metal_status()` is still `None`. The
worker's `metal_device` is macOS-only.

## 2. Kit text and checks (K1)

The canonical sentence is "SP1 on Metal is on by default on M5 Max Macs with 36 GB or more". It is
on one README line so that the line-based `grep` checks find it.

| File | Change |
|---|---|
| `packaging/macos/README.md` | Intro: "**SP1 on Metal is on by default on M5 Max Macs with 36 GB or more, and off on every other Mac**", plus `=1`/`=0`. The section is now `## SP1 on Metal` (anchor `#sp1-on-metal`). It gives the rule, the precedence, the chip source, where the reason is printed, and that forcing it on keeps the memory rules. The install paragraph, the files table and the BUILDINFO row are updated |
| `packaging/macos/install.sh` | The header comments are updated. The last lines now print the rule sentence. They then say "installed and ON by default on this Mac (<chip>, <N> GiB) … set ZKMINER_SP1_METAL=0 …" or "installed and OFF by default on this Mac (…) … set ZKMINER_SP1_METAL=1 …". The default is computed from `sysctl machdep.cpu.brand_string` and `hw.memsize` with the same rule. It is the default only: install.sh cannot see a later env or config setting |
| `scripts/ci/assemble-macos.sh` | `BUILDINFO` `sp1_metal_default=m5max-36gb` (was `off`). Comments and the no-kill-switch refusal text are updated |
| `scripts/ci/check-macos-kit.py` | `SP1_TEXT` is the new sentence. Adds `SP1_METAL_DEFAULT = 'm5max-36gb'` and requires it (any other value fails, `on` and `off` included) |
| `scripts/ci/check-macos-release.sh` | Requires `sp1_metal_default=m5max-36gb`. This is the release-side twin of the check above, which `assemble-macos.sh` runs, so it had to change too |
| `scripts/ci/test-macos-kit-sp1.sh` | Case 1 expects `m5max-36gb` and the new README sentence. 4c rejects both `on` and `off`. 4e's pattern is updated. 5a runs install.sh with a sysctl shim (`FAKE_BRAND`, as `FAKE_MEMSIZE` already was): M5 Max at 36 GiB says ON, and M5 Max at 32, M5 Pro at 64, M5 at 36, "M5 Max Ultra", M4 Max and M1 Ultra at 128 say OFF with the `=1` hint. Adds 6f/6g (below) |
| `scripts/ci/test-workflow-expressions.py` + `.github/workflows/release.yml` | The release notes' SP1 row now reads "SP1 on Metal is on by default on M5 Max Macs with 36 GB or more and off on every other Mac (`ZKMINER_SP1_METAL=1` turns it on, `ZKMINER_SP1_METAL=0` off; the kit's README.md)". The text lives in `release.yml`'s publish step, so that step and the test's expectation changed together |
| `.github/workflows/release.yml` (input description, a comment), `build-macos.yml` (header comment) | "off by default (D5)" becomes the M5 Max rule |
| `docs/macos-beta.md` | The kit steps (README check, BUILDINFO value, smoke wait, install message), the confinement section's summary and the kill-switch section (rule, chip source, overrides, example reason) |

**Workflows:** only the lines named above changed. `git diff .github` touches no `TEMPORARY` line,
so every TEMPORARY CI skip line is as it was.

## 3. The smoke waits for memory (K2)

`scripts/ci/macos-smoke.sh --sp1` still runs `ZKMINER_SP1_METAL=1 zkminer-prove-sp1 --benchmark`.
The worker's rules are unchanged.

When that run fails with the worker's own refusal ("not enough memory available for the SP1 Metal
server now: X GiB usable (free + inactive), Y GiB needed"), the smoke:
1. says so;
2. polls `vm_stat` free + speculative + inactive every 5 s (the worker's `mach_vm_bytes` figure) until
   it reaches Y, or until `SMOKE_SP1_MEMORY_WAIT_SECS` (default 120) has passed;
3. tries **once** more, keeping the first try's log as `sp1-first.log`.

Any other failure is reported as before, with no retry.

This was tested with stand-ins: shell scripts for the CLI, both workers and the server, so nothing
was proved. They are cases 6f and 6g of `test-macos-kit-sp1.sh`, run first as a scratch harness
(`smoke-harness/run.sh`, under `gpu-run --light`, scratch HOME):
- **Refused once, 0.50 GiB needed.** "after 0 s: 28.20 GiB free + inactive; trying again". The retry
  proved, `RESULT: ok, RISC Zero and SP1`, exit 0, 2 tries.
- **Refused every time, 999 GiB needed, 5 s wait.** "after 5 s: …; trying again". Then FAILED,
  exit 1, 2 tries: one retry only.
- **No refusal.** 1 try, exit 0.

The cold-cache state of K2 was **not** reproduced here (no `purge` without root). So no real
first-run smoke on a fresh install has shown the wait working.

## 4. The claim sim accepts the default

`crates/zkminer-cli/tests/sp1_metal_claim_sim.rs`. The task named `crates/zkminer-prover/tests/`,
but the file is in `zkminer-cli`.
- The `ZKMINER_SP1_METAL == "1"` assertion is replaced. The test now asserts that
  `discovery::sp1_metal_switch()` is on. It reads no config, so the environment or the default
  decides. On a Mac where the switch resolves off, the test fails at once with the switch's reason
  and "turn it on for this run only with ZKMINER_SP1_METAL=1 (KS1)".
- The resolved reason is printed at the start.
- The module doc and the run example no longer require `=1`.
- It compiles (`cargo test -p zkminer-cli --test sp1_metal_claim_sim`: 0 run, 1 ignored). **No
  claim-sim proof was run for this item.**

## Tests and checks

All ran on this M5 Max (36 GiB, macOS 27.2.1) on 2026-12-01, with `HOME` set to
`scratch/sp1/W8pre/KS1B/home` for every cargo, zkminer, worker and script run (see Process notes).
`gpu-run` was pointed at the real lock directory (`GPU_RUN_MEMGUARD_DIR`), and memguard was running.
Logs are in `scratch/sp1/W8pre/KS1B/logs/`.

| Gate | Command (log) | Result |
|---|---|---|
| protocol + config unit | `cargo test -p zkminer-prover-protocol -p zkminer-config --lib` (`test-protocol-config*.log`) | **64 + 21 pass**, 0 fail (final run). The first run had 8 `proc::tests` failures from one flaky timing test under load (see Open). The new tests pass in both runs |
| prover lib + discovery | `gpu-run --light cargo test -p zkminer-prover --features testing --lib --test sp1_metal_discovery` (`test-prover.log`) | **407 pass**, 0 fail, 1 ignored. Integration **4/4** |
| worker unit | `gpu-run --light cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1` (`test-sp1-bin.log`) | **206 pass**, 0 fail, 3 ignored |
| real worker handshake | debug worker, then `gpu-run --light cargo test -p zkminer-prover --test sp1_metal_kill_switch -- --ignored --nocapture` (`test-kill-switch-real-worker.log`) | **pass**. 24G/32G unset: declined (RAM named). Simulated M5 Pro and M5 Max Ultra unset: declined (chip named). Unset on this Mac: offered. `0` and `enable`: declined. `1` and `1` + M5 Pro: offered |
| worker report | `zkminer-prove-sp1 --sp1-metal-memory` × 5 (`metal-memory-switch.log`) | the lines quoted in section 1 |
| `zkminer run` start line | debug `zkminer`, scratch `zkminer init`, `rpc_url = http://127.0.0.1:9`, `hemi_prove = ""`, so it exits at the config check right after the line (`reason-{unset,m5pro,ultra,32g,0-env}.log`) | on / off (M5 Pro) / off (Ultra) / off (32 GiB) / off (env), each with its reason. No request was made |
| CLI | `cargo test -p zkminer-cli --bin zkminer`, `--test sp1_metal_claim_sim` (`test-cli.log`) | **216 pass**; claim sim builds (1 ignored) |
| clippy (macOS) | `cargo clippy -p zkminer-prover-protocol -p zkminer-config -p zkminer-prover -p zkminer-prove-sp1 -p zkminer-cli --tests` (`clippy-mac.log`) | rc 0. **No warning on or within 2 lines of any changed line** (matched against the diff's ranges). No `allow` added |
| fmt | rustfmt 1.9.0, edition 2021, per touched `.rs` file, base against branch (`--emit stdout`) | Every touched file has exactly its base drift (run.rs 124, main.rs 17, config.rs 8, discovery.rs 3, types.rs 1 hunks), and the others are clean. That drift was left alone |
| kit scripts | `test-macos-kit-sp1.sh` on the KIT-36GB tarball (`edc61194…`), with its own server and worker (`gpu-run --light`, scratch HOME and TMPDIR) (`test-macos-kit-sp1.log`) | **55 passed, 0 failed** (KIT-36GB: 45). New: 5a ON for an M5 Max at 36 GiB and OFF for 6 other chip/RAM cases; 4c for both `on` and `off`; 6f, 6g |
| check-macos-kit.py self-test | `test-check-macos-kit.sh` on the SP1 kit that the run above assembled (KEEP_KITS) (`test-check-macos-kit.log`) | SP1 kit **21 passed**, RISC Zero kit **18 passed**, 0 failed |
| workflow expressions | `python3 -I scripts/ci/test-workflow-expressions.py` (`test-workflow-expressions.log`) | **1865 passed**, 0 failed |
| shell syntax | `bash -n` on install.sh, macos-smoke.sh, test-macos-kit-sp1.sh | ok |
| Linux type-check | `xcheck.sh x86_64-unknown-linux-gnu`: protocol, config, prover `--lib --tests`; worker and CLI `--bins --tests` (`xcheck-linux-*.log`) | **rc 0** both. Type-check only. No new warning in a touched region |
| Windows type-check | `x86_64-pc-windows-msvc`: the five crates `--lib --bins`; protocol, config, prover `--lib --profile test` (`xcheck-win*.log`) | **rc 0** both |

No new crate, no `Cargo.toml` or `Cargo.lock` change, no clippy `allow`. The SP1 fork was not edited.

## Not changed, and open

- **No live proof, benchmark or claim sim was run for this item.** On this M5 Max at 36 GiB the
  default resolves exactly as under KS1A, which SP1-KS1A-RUNS and SP1-KIT-36GB measured. The change
  only removes the default from other chips.
- **The K2 wait is tested with stand-ins only** (section 3). A real cold first run is still an owner
  step.
- **The kit was not rebuilt.** `test-macos-kit-sp1.sh` reassembles the kit from the KIT-36GB
  binaries with this tree's scripts and README. A released kit with the new text needs the next
  build.
- **`install.sh` reports the default only.** If the user sets `ZKMINER_SP1_METAL` or
  `prover.sp1_metal` later, the miner's reason line is the authority.
- **Other chips** (M5, M5 Pro, an Ultra, M1-M4) stay off until one passes the re-gate. Then add it to
  `SP1_METAL_DEFAULT_CHIPS` (and the tests and kit text). 32 and 24 GB stay as KS1A left them.
- **Stale text left alone:** `Makefile.mac`'s `mac-install-sp1` message ("the kill switch … has not
  landed") and `RELEASE-DEPS.md`'s ZS5 line still say "off by default". Both predate KS1A, and both
  are developer-build notes, not kit text.
- **One flaky timing test:** `zkminer-prover-protocol` `proc::tests::a_healthy_child_is_fast_and_successful`
  (150 ms bound) failed once with 150.2 ms while the kit test was running in parallel. It poisoned
  the module's lock, so 7 more `proc` tests failed in that run. That code is not touched here. The
  final run is in the table.

## Process notes

- Before the scratch-HOME wrapper was in place, I ran `bash -n` (syntax check only, nothing executed)
  on `test-macos-kit-sp1.sh`, `install.sh` and `macos-smoke.sh` once with the real HOME. Nothing
  read or wrote `~/.zkminer`. Every later run, `bash -n` included, used
  `tools/env.sh` (`HOME=…/KS1B/home`, checked).
- `gpu-run` resolves its lock directory from `~`, so with a scratch HOME it was pointed at the real
  one (`GPU_RUN_MEMGUARD_DIR=/Users/user/zkminer/.gpulock`), to keep the mutual exclusion.

## Cleanup at merge

Delete `/Users/user/zkminer/zk-miner-wt-sp1-KS1B/target/`. It is an APFS clone, so only the blocks
rebuilt here use disk.

## Verify (after merge, on `bd6e139e`)

Everything below ran on `sp1-metal-int` at `bd6e139e` (KS1B merged), with the SP1 server from the fork
tip `78880d565`, on this M5 Max (36 GiB, macOS 27.2.1) on 2026-12-01, 15:17-16:06 local. Every run used
a scratch HOME under `scratch/sp1/W8pre/KS1B/verify/`, checked before each command, and never the real
one. No `ZKMINER_SP1_METAL` was set unless a row says so. GPU work ran under exclusive
`gpu-run --huge --no-budget` with `GPU_RUN_SP1_CEILING=0`, and the kit test and the worker reports ran
under `gpu-run --light` (`GPU_RUN_MEMGUARD_DIR` = the real lock directory). memguard was running and took
no action during this item (its last entry is 08:35 local). No chain was touched, nothing was claimed or
sent, and no Groth16 artifact was downloaded.

**Result: PASS on all three steps.** The rebuilt kit installs into an empty HOME, says the M5 Max rule,
passes its smoke test on the first run (after a 5 s wait for memory, which is the K2 fix working on a
real cold run), and benchmarks both backends with SP1 on by default.

Kit, tools and logs: `/Users/user/zkminer/scratch/sp1/W8pre/KIT-M5MAX/` (`dist/`, `logs/`, `tools/`,
`binaries.sha256`). The tools are KIT-36GB's, with the paths changed and scratch HOMEs for the build and
the runs.

### 1. The committed claim sim, on the default: PASS

- **Test binary.** Built from the committed source at `bd6e139e`, with no local patch:
  `cargo test --offline --locked --release -p zkminer-cli --test sp1_metal_claim_sim --no-run`
  (`logs/claim-sim-build.log`). sha256 `d8a1db38…d432`. It contains the KS1B failure text.
- **Run.** It ran against the new kit's installed provers (`ZKMINER_TEST_PROVERS_DIR` = the fresh
  HOME's `~/.zkminer/provers`, server `~/.sp1/bin/sp1-gpu-server-metal`), with `UNCLAIMED=2 JOBS=3` and
  `ZKMINER_SP1_METAL` unset (`logs/claim-u2j3.*`).
- **rc 0**, 1 passed, 79.0 s.
- **Switch.** It printed "SP1 on Metal is on by default: … this Mac's chip is Apple M5 Max, and this Mac
  has 36 GiB (at least 36 GiB) …". Workers `["risc0:metal:0", "sp1:metal:0"]`, and SP1 started
  "none -> 2^28: the first server start chose it".
- **Jobs.** 2 jobs were measured and not claimed. 3 were claimed (simulated) and proved in
  16.4 / 16.8 / 16.1 s (14.7 / 15.0 / 14.7 s in the worker). Charges were 22.00 GiB (2^27 fallback
  20.50 GiB), admitted at the level. The pinned v6.1.0 verifier accepted all 3 (`eth_call`, local
  unforked anvil), and all 9 negative controls reverted. Calldata 964 B was built and not sent.
- **No refusal and no panic.** The only recycles were the proof recycling the idle measure worker.
  Peaks: SP1 group 17.90 GiB, free + inactive low 14.37 GiB.

### 2. Simulations: PASS

**Worker report.** `zkminer-prove-sp1 --sp1-metal-memory` (the installed kit's worker), with
`logs/sim-switch.log`:

| Set | `switch:` line |
|---|---|
| nothing | on by default: "… this Mac's chip is Apple M5 Max, and this Mac has 36 GiB (at least 36 GiB) …" |
| `ZKMINER_SP1_METAL_CHIP_NAME="Apple M5 Pro"` | off by default: "… this Mac's chip is Apple M5 Pro (not an Apple M5 Max) …; set ZKMINER_SP1_METAL=1 …" |
| `…CHIP_NAME="Apple M4 Max"` | off by default, "Apple M4 Max (not an Apple M5 Max)" |
| `…CHIP_NAME="Apple M5 Max Ultra"` | off by default, "Apple M5 Max Ultra (an Ultra chip is not covered)" |
| `ZKMINER_SP1_METAL_HOST_RAM_BYTES=34359738368` (32 GiB) | off by default, "Apple M5 Max, and this Mac has 32 GiB (below 36 GiB)" |
| `ZKMINER_SP1_METAL=1` + `…CHIP_NAME="Apple M5 Pro"` | "SP1 on Metal is on (ZKMINER_SP1_METAL)" |
| `ZKMINER_SP1_METAL=0` | "SP1 on Metal is off (ZKMINER_SP1_METAL)" |

The report's `handshake:` line said "SP1 advertised" in every case. That line is the memory verdict
only, not the switch.

**`zkminer benchmark` from the installed kit** (`logs/sim-*`), each a full run, rc 0:

| Run | `Workers:` / `SP1:` header | Result |
|---|---|---|
| `sim-m5pro-off`: chip "Apple M5 Pro" | `risc0:metal:0, sp1:generic (declined; see below)`; "SP1 on Metal is off by default: … this Mac's chip is Apple M5 Pro (not an Apple M5 Max), and this Mac has 36 GiB (at least 36 GiB); set ZKMINER_SP1_METAL=1 …" | RISC Zero only, zkop-mix 68.04 s, 2.73 MzkOP/s. SP1 "was not benchmarked: declined at startup". SP1 group peak 0.004 GiB |
| `sim-32g-off`: RAM 32 GiB | the same, with "this Mac's chip is Apple M5 Max, and this Mac has 32 GiB (below 36 GiB)" | RISC Zero only, zkop-mix 67.98 s, 2.73 MzkOP/s |
| `sim-m5pro-on`: `=1` and chip "Apple M5 Pro" | `risc0:metal:0, sp1:metal:0`; "SP1 on Metal is on (ZKMINER_SP1_METAL)" | Both backends. SP1 at 2^28, zkop-mix 11.41 / 11.33 / 11.34 s (median 11.34 s), RISC Zero 67.92 s, 3.47 MzkOP/s. No overlap (0 of 766 samples) |

In the two off runs, the SP1 worker's own decline text reads "SP1 on Metal is off (ZKMINER_SP1_METAL)".
This is because the dispatcher passes the miner's resolved value to the worker as `ZKMINER_SP1_METAL`
(KS1, `dispatcher.rs`). The header's `SP1:` line gives the real reason (chip or RAM). This is not new
and was not changed.

### 3. The kit, rebuilt and installed fresh: PASS

**Build.** It was built as KIT-36GB built it, with `KIT-M5MAX/tools/build.sh`:
- a clean detached worktree of `bd6e139e`;
- `KIT_SP1=1 AOT_ARCHES=none`, `RISC0_SRC=git` (pinned `81ee699e3`);
- SP1 local from `deps/sp1-metal` at `78880d565`;
- `CARGO_NET_OFFLINE=true`;
- the SP1 target an APFS clone of the integration worktree's.

The differences from KIT-36GB:
- the build ran with a scratch HOME (toolchains named by `CARGO_HOME`, `RUSTUP_HOME` and `RISC0_HOME`);
- the server's intermediate files were deleted after its link to keep disk free (below).

| Part | Result |
|---|---|
| Kit | `zkminer-0.1.0-macos-arm64.tar.gz`: 172,143,396 B, sha256 **`abe119f0d412a3e583aa174ae5564a25be6ceba7227b7ae7b8fbf5f2631bb0f9`**, in `KIT-M5MAX/dist` with `SHA256SUMS`. 14 files. Unsigned (ad hoc only), as before |
| BUILDINFO | `commit=bd6e139e…`, `commit_dirty=no`, `risc0_rev=81ee699e3…`, `min_macos=26.0`, Metal compiler 32023.922 (validated), `sp1_rev=78880d565…`, `sp1_rev_dirty=no`, `sp1_src=local`, SDK 6.8.1, circuit v6.1.0, **`sp1_metal_default=m5max-36gb`** |
| `zkminer` | `592193c9…5e94` |
| `zkminer-prove-risc0-metal` | `2956aeee…aa4a` |
| `zkminer-prove-sp1` | `1e623c0e…d7db` (KIT-36GB's was `42b69c99…`: KS1B changed its switch code) |
| `sp1-gpu-server-metal` | `b026fd9c…9f24`, rustc 1.97.1, from `78880d565`, `--capabilities` `commit=78880d565…`. It is not byte-identical to KIT-36GB's (`fbcdcc0c…`) from the same commit and Rust. The cause was not looked into. The build paths differ (`zk-miner-wt-sp1-KITM5` against `-KIT`). Its zkop-mix is the same (11.32 s against 11.31 s) |

**Checks** (`logs/`):
- `assemble-macos.sh`'s own checks, then `check-macos-release.sh` on the tarball: "ok: … self-contained
  arm64 kit for macOS 26.0 and later". The release check requires `sp1_metal_default=m5max-36gb`.
- `check-macos-kit.py --version 0.1.0 --commit bd6e139e…`: **rc 0**, 4 programs, system libraries only,
  arm64, signed (ad hoc), minos 26.0.
- With `--require-sp1-pin 78880d565…` added (not run by KIT-36GB), it failed as designed: "BUILDINFO
  sp1_src=local, but a release ships SP1 only from the commit Cargo.toml pins, from git and clean". This
  is a local beta kit (`logs/check-macos-kit-require-sp1-pin.log`).
- `test-macos-kit-sp1.sh <kit> <server> <worker>` (`gpu-run --light`, scratch HOME and TMPDIR):
  **55 passed, 0 failed**. These include:
  - 1: BUILDINFO `m5max-36gb` and the README text;
  - 4c: `on` and `off` rejected;
  - 5a: ON for an M5 Max at 36 GiB, and OFF for 6 other chip/RAM cases;
  - 6f and 6g: the smoke's wait.

**Install into a brand-new empty HOME** (`logs/install-*.log`). `tools/clean.sh` is `env -i` with
`HOME=…/verify/home-fresh`, which was created empty (0 entries). It printed "(no ZKMINER_* or SP1_* vars)".
1. The tarball and `SHA256SUMS` were copied and marked `com.apple.quarantine` (`0083;…;Safari;`).
   `shasum -c` said OK, and `tar -xzf` unpacked the kit with the mark on its files.
2. `./install.sh`: rc 0. It installed the 5 files, each equal to the build's sha256 and with no
   quarantine mark. Its last lines on this Mac:
   > SP1 on Metal is on by default on M5 Max Macs with 36 GB or more, and off on every other Mac.
   > SP1 on Metal is installed and ON by default on this Mac (Apple M5 Max, 36 GiB): RISC Zero and
   > SP1 jobs. To turn SP1 off, set ZKMINER_SP1_METAL=0 for zkminer, or [prover] sp1_metal = false in
   > ~/.zkminer/config.toml.
3. **The kit's README** says it in the intro (line 6, "**SP1 on Metal is on by default on M5 Max Macs
   with 36 GB or more, and off on every other Mac**"), in `## SP1 on Metal` (line 174) and in the files
   table. **BUILDINFO** has `sp1_metal_default=m5max-36gb`. No "off by default" SP1 text is left.
4. The Groth16 artifacts were reused: `~/.sp1/circuits` and `~/.risc0/extensions` are symlinks to this
   user's copies. `tools/sp1-groth16.sh status v6.1.0` said "installed … (checked)". Nothing was
   downloaded.
5. `zkminer init`: rc 0. **Before any other command**, `rpc_url` was changed to
   `http://127.0.0.1:9`, a dead local address. No key and no wallet were set, and there is no
   `sp1_metal` key. After the runs, `~/.zkminer` and `locks/` are 0700 and `miner.lock` is 0600.

**Runs on the fresh install:**

| # | Run | Result |
|---|---|---|
| 1 | `tools/macos-smoke.sh --sp1` from the kit folder, **the first command after init** (`logs/smoke.*`; avail 28.54 GiB at the start) | **rc 0 on the first run, after one wait**. The launch checks and device probe passed. RISC Zero fibonacci: STARK 0.31 s, Groth16 2.39 s, verified, wall 31 s. **The SP1 step was refused once:** "the SP1 worker did not start its server: 22.66 GiB free, 23.49 GiB needed (its own start rule). Waiting up to 120 s for memory to come back …". Then: "after 5 s: 26.01 GiB free + inactive; trying again". The retry passed: zkop-mix 11.31 s, sha256-chain 47.45 s, SP1 wall 143 s, "RESULT: ok, RISC Zero and SP1 (exit 0)". Server peak 21.06 GiB. This is the K2 cold first run, measured, and the K2 wait handled it |
| 2 | `zkminer benchmark`, defaults (`logs/bench-1.*`) | **PASS**, rc 0, 410.5 s. Below |
| 3 | The claim sim | step 1 above |

**`zkminer benchmark`:**
- **Header:** `Workers: risc0:metal:0, sp1:metal:0` and "SP1: SP1 on Metal is on by default: it is on
  by default only on an Apple M5 Max (not an Ultra) with at least 36 GiB of memory; this Mac's chip is
  Apple M5 Max, and this Mac has 36 GiB (at least 36 GiB); set ZKMINER_SP1_METAL=0 …".
- **RISC Zero zkop-mix: 68.19 s** (907.2 K c/s). Groth16 1.58 s.
- **SP1 zkop-mix: 11.42 / 11.32 / 11.31 s, median 11.32 s** (4.42 M c/s), at 2^28 ("none -> 2^28"
  after the respawn). Groth16 13.84 s.
- **Score: 3.47 MzkOP/s** (risc0 0.91 M c/s, sp1 4.42 M c/s). This is the same as KIT-36GB (68.29 s,
  11.31 s, 3.47).
- **Overlap:** 0 of 788 samples. RISC Zero was over 1 GiB from t 0.5 to 267.1 s, and SP1 from t 273.4 to
  407.2 s.
- **Memory:** RISC Zero worker peak 13.42 GiB, SP1 group 21.23 GiB, free + inactive low 7.32 GiB.
- **Logs:** no refusal, no starvation. The pre-existing `sp1-server-prewarm` panic after the respawn
  (`builder.rs:117`, SP1-KS1A-RUNS, SP1-KS1-REGATE) occurred here, and again in `sim-m5pro-on`. It did
  not occur in KIT-36GB's run. The rows were not affected.

### Not covered, and open

- **The prewarm panic** after a respawn is still there (pre-existing, not KS1B's).
- **Only this M5 Max** ran anything. The other chips and 32 GB were simulated with the overrides.
  No other Mac, no real 6.2 GB circuit download, no TUI and no `zkminer run` against a chain.
- **The smoke's wait was seen once.** One first-run smoke needed it (5 s). It is not known how often a
  cold first run needs it, or whether 120 s is always enough.

### Disk and cleanup

- **The first build attempt was stopped by its own disk watchdog** at 40 GiB free
  (`logs/build-0-watchdog.log`). With the scratch HOME, `~/.cargo` was reached through a symlink. The
  source paths therefore changed, and the cloned SP1 target rebuilt from scratch. The second attempt
  named `CARGO_HOME`, `RUSTUP_HOME` and `RISC0_HOME` by their real paths. The SP1 worker then rebuilt
  only its own crates (49 s).
- **Disk stayed at 40 GiB or more throughout.** It was 51 GiB at the start and 40 GiB at the lowest,
  at the end of the server build. The server's `deps/` and `build/` (2.1 GB) were deleted before
  packaging. The build worktree's whole `target/` was deleted after the kit test.
- **Deleted at the end:**
  - the build worktree `zk-miner-wt-sp1-KITM5`;
  - the scratch HOMEs (`home-fresh`, `buildhome`, `testhome`);
  - the unpacked download, `tmp`, `tmp-test`;
  - KIT-36GB's `dist/` tarball, which this kit replaces. Its logs, tools and `binaries.sha256` are
    kept.
- **Kept:** `KIT-M5MAX/` (`dist/` with the kit and `SHA256SUMS`, `logs/`, `tools/`,
  `binaries.sha256`).
- **Nothing else changed.** No code, test, script or workflow file changed in this step, so the
  TEMPORARY CI skip lines are untouched, and Linux and Windows are unchanged. Nothing was pushed.
