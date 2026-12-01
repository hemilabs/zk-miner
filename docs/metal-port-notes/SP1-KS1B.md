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
