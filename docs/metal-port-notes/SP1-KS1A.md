# SP1-KS1A: SP1 on Metal on by default from 36 GB (Wave 8 pre)

**Owner decision (2026-12-01):** SP1 on Metal is ON by default on Macs with at least 36 GB of memory
and OFF below that. The merge of this work is gated to 36 GB+. The basis is the KS1 re-gate
(`SP1-KS1-REGATE.md`, round 2 and "Can KS1 turn on?"). Every check this 36 GB M5 Max could run passed
there. No 32 GB or 24 GB Mac has run it, and decision 9 (`scratch/sp1/F1G1-review/DECISIONS.md`)
keeps 24 GB off until a real 24 GB Mac passes.

Branch `sp1int/KS1A`, from `sp1-metal-int` at `88da9c42`. Worktree
`/Users/user/zkminer/zk-miner-wt-sp1-KS1A`, with its own `CARGO_TARGET_DIR` (`target/`, an APFS clone
of the integration worktree's). Scratch and logs: `/Users/user/zkminer/scratch/sp1/W8pre/KS1A/`.

## What changed

The single boolean `SP1_METAL_DEFAULT_ENABLED = false` is gone. In its place is a RAM-based default.
The order of precedence is the same as in KS1, and the first source that gives a value wins:

1. `ZKMINER_SP1_METAL`. `1`/`true`/`on`/`yes` turns it on and `0`/`false`/`off`/`no` turns it off.
   Any other value is off.
2. `[prover] sp1_metal = true|false` in the config.
3. **The default (new).** It is on when the installed RAM is at least
   `SP1_METAL_DEFAULT_MIN_HOST_RAM_BYTES` (36 GiB) and off below that. It is also off when the RAM is
   not known, which is the case on every non-Mac host.

The RAM figure is read the same way in the miner and in the worker. It is `hw.memsize`, lowered
(never raised) by the existing test override `ZKMINER_SP1_METAL_HOST_RAM_BYTES`. That is the variable
the small-Mac tests and the re-gate's 24 GB simulation already use. A 36 GB Mac reports exactly
36 GiB (`hw.memsize` 38654705664 on this M5 Max), so the comparison is `>=` on the byte.

The explicit setting overrides the default in both directions:
- `1` forces SP1 on, even on a 24 or 32 GB Mac. The worker's own memory rules still apply unchanged:
  16 and 18 GB Macs are refused (D2), and the 24 GB tier declines unless its smallest settings fit.
- `0` forces SP1 off on a 36 GB or larger Mac.

| File | Change | Linux/Windows |
|---|---|---|
| `crates/zkminer-prover-protocol/src/types.rs` | Adds `SP1_METAL_DEFAULT_MIN_HOST_RAM_BYTES` (36 GiB), with a doc comment that cites this decision and SP1-KS1-REGATE.md, and `sp1_metal_default_enabled(host_ram)`. `Sp1MetalSwitch::resolve` takes a third argument, `host_ram: Option<u64>`. `Sp1MetalSource::Default` becomes `Default { host_ram }`. `describe()` gives the reason for the default with the rule, this Mac's RAM and how to change it. Example: "SP1 on Metal is on by default: it is on by default on Macs with at least 36 GiB of memory, and this Mac has 36 GiB (at least 36 GiB); set ZKMINER_SP1_METAL=0 or prover.sp1_metal = false to turn it off". The tests are rewritten (below) | data only. Their `host_ram` is `None`, so the default is off, as before |
| `crates/zkminer-prover/src/discovery.rs` | Adds `sp1_metal_host_ram()`: `hw.memsize` (`memory::mem_total_bytes`) lowered by `ZKMINER_SP1_METAL_HOST_RAM_BYTES` on macOS, and `None` elsewhere. `sp1_metal_switch()` passes that figure. Adds `sp1_metal_status()`, the switch's reason on macOS and `None` elsewhere. Adds the test `the_sp1_metal_default_reads_the_ram_on_a_mac_only` | `sp1_metal_host_ram` returns `None` there, so the switch resolves as before and no status line is printed |
| `crates/zkminer-prove-sp1/src/metal_device.rs` | Adds `switch(env, host_ram)` and `switch_here()`. `switch_refusal` and `switch_refusal_here` now use them, and `switch_here` reads `metal_tier::host_ram()`. A worker started by hand without `ZKMINER_SP1_METAL` therefore uses the same RAM default as the miner. The test `the_kill_switch_follows_the_ram_unless_set` replaces `the_kill_switch_is_off_unless_turned_on` | not compiled there |
| `crates/zkminer-prove-sp1/src/metal_report.rs` | The `switch:` line of `--sp1-metal-memory` prints `switch_here().describe()` in both states. Before this change it printed a fixed "on (ZKMINER_SP1_METAL)" whenever the switch was on | not compiled there |
| `crates/zkminer-prove-sp1/src/main.rs` | `the_handshake_declines_while_the_kill_switch_is_off`: when the variable is unset, the expected result now follows this Mac's RAM default | macOS test module only |
| `crates/zkminer-cli/src/commands/benchmark.rs` | On a Mac, the header prints `SP1:    <reason>` | prints nothing (`None`) |
| `crates/zkminer-cli/src/commands/run.rs` | On a Mac, `zkminer run` logs the reason at `info` at start, after the config's value is set. This is where the TUI's log and the headless log see it | logs nothing |
| `crates/zkminer-config/src/config.rs` | Doc comment of `prover.sp1_metal` only | none |
| `crates/zkminer-prover/src/sp1_metal_state.rs` | Doc comment only | none |
| `crates/zkminer-prover/tests/sp1_metal_discovery.rs` | Adds `with_switch_ram`, which also sets and restores `ZKMINER_SP1_METAL_HOST_RAM_BYTES`. `the_kill_switch_keeps_sp1_off_the_apple_gpu` now checks 16/24/32 GiB defaults as off, `0` over 128 GiB as off, and `1` over 24 GiB as on. Adds `sp1_is_on_the_apple_gpu_by_default_from_36_gib`, which runs on this Mac's own RAM and simulated at 36 GiB | macOS-only file |
| `crates/zkminer-prover/tests/sp1_metal_kill_switch.rs` (`#[ignore]`, real worker) | Cases: unset at 24G and 32G (declined), unset on this Mac (follows its RAM), `0`, `enable` and `1` | macOS-only file |
| `docs/macos-beta.md` | The KS1 subsection describes the RAM default, the override, where the reason is reported, and that the worker's memory rules still apply when SP1 is forced on | docs |

There is no new crate and no `Cargo.toml` or `Cargo.lock` change. No clippy `allow` was added. No kit
script was changed. `.github/workflows` is untouched, so the TEMPORARY CI skip lines are as they were.

### Where the reason is reported

There is no `zkminer doctor`. The reason (`Sp1MetalSwitch::describe`) appears in five places:
- the `zkminer benchmark` header (`SP1:` line, new);
- the start of `zkminer run` (an `info` log line, new);
- discovery's once-per-process log when the Apple GPU gets no SP1 slot (as before, now with the RAM
  reason);
- the worker's declined handshake (as before);
- the worker's `--sp1-metal-memory` report (`switch:` line, now correct in both states).

The dispatcher still hands every SP1 worker it starts on a Mac `ZKMINER_SP1_METAL=<resolved>`. A
worker the miner starts therefore names `ZKMINER_SP1_METAL` as its source, and the miner's own lines
carry the RAM reason.

## Tests and checks

All ran on this M5 Max (36 GiB, macOS 27.2) on 2026-12-01. Logs are in
`scratch/sp1/W8pre/KS1A/logs/`.

| Gate | Command (log) | Result |
|---|---|---|
| protocol + config unit | `cargo test -p zkminer-prover-protocol -p zkminer-config --lib` (`test-protocol-config.log`) | **63 + 21 pass**, 0 fail. New or rewritten: `the_environment_wins_then_the_config_then_the_default` (24 GiB, 36 GiB and unknown RAM) and `the_default_is_on_from_36_gib`. The second covers 8/16/18/24/32 GiB off, 36/48/64/96/128 GiB on, `1` on below 36 GiB, `0` off from 36 GiB, the byte boundary, and an unknown RAM (non-macOS) off |
| prover lib + discovery integration | `gpu-run --light cargo test -p zkminer-prover --features testing --lib --test sp1_metal_discovery` (`test-prover.log`) | **407 pass**, 0 fail, 1 ignored (+1: `the_sp1_metal_default_reads_the_ram_on_a_mac_only`). Integration **4/4 pass**, including `sp1_is_on_the_apple_gpu_by_default_from_36_gib`: on this Mac with nothing set, the worker is a `metal` slot on device 0 |
| worker unit | `gpu-run --light cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1` (`test-sp1-bin.log`) | **206 pass**, 0 fail, 3 ignored, including `the_kill_switch_follows_the_ram_unless_set` and `the_handshake_declines_while_the_kill_switch_is_off` |
| real worker handshake | `gpu-run --light cargo test -p zkminer-prover --test sp1_metal_kill_switch -- --ignored --nocapture` (`test-kill-switch-real-worker.log`) | **pass**. Unset at 24G and 32G were declined with "SP1 on Metal is off by default: … this Mac has 24 GiB (below 36 GiB); set ZKMINER_SP1_METAL=1 …". Unset on this Mac (36 GiB) was offered. `0` and `enable` were declined, and `1` was offered |
| worker report | `zkminer-prove-sp1 --sp1-metal-memory`, unset and with `ZKMINER_SP1_METAL_HOST_RAM_BYTES=24G` (`metal-memory-switch.log`) | `switch: SP1 on Metal is on by default … 36 GiB (at least 36 GiB) …` and `… off by default … 24 GiB (below 36 GiB) …` |
| CLI | `cargo test -p zkminer-cli --bin zkminer` (`test-cli.log`) | **216 pass**, 0 fail |
| clippy (macOS) | `cargo clippy -p zkminer-prover-protocol -p zkminer-config -p zkminer-prover -p zkminer-prove-sp1 -p zkminer-cli --tests` (`clippy-mac.log`, `clippy-protocol-2.log`) | rc 0. **No warning on or next to any changed line**, matched against the diff's line ranges. The first run had one `manual_is_multiple_of` in `gib_label`, which was fixed (`is_multiple_of`, as used elsewhere in the workspace). The remaining warnings were already in the base. No `allow` was added |
| fmt | rustfmt 1.97.1, edition 2021 | Only this item's hunks were formatted: each patch was made against the rustfmt'd base and applied to the base (`fmtfix/`). Each touched file now shows exactly its base drift (`types.rs` 1 hunk, `discovery.rs` 3, `run.rs` 124, `config.rs` 8, worker `main.rs` 17). The other touched files are clean. The base drift is left alone, as in ZS14 |
| Linux type-check | `tools/xcheck.sh x86_64-unknown-linux-gnu`: protocol, config and prover `--lib --tests` (`xcheck-linux-prover.log`); worker and CLI `--bins --tests` (`xcheck-linux-sp1-cli.log`) | **both rc 0**. Type-check only (no Linux box here) |
| Windows type-check | `x86_64-pc-windows-msvc`: the five crates `--lib --bins` (`xcheck-win.log`); protocol, config and prover `--lib --profile test` (`xcheck-win-tests.log`) | **both rc 0** |

**Non-macOS is unchanged.** Off macOS, `sp1_metal_host_ram()` is `None`, so the default is off, exactly
as `SP1_METAL_DEFAULT_ENABLED = false` was. The `"metal"` arm in discovery is never reached there,
`gpu_env`'s switch block is still `#[cfg(target_os = "macos")]`, and `sp1_metal_status()` is `None`,
so the benchmark header and the run log are unchanged. The unit test checks the `None`/off case
directly.

## Not changed, and open

- **The macOS kit still says "off by default".** `packaging/macos/README.md` says "SP1 on Metal is
  off by default". The kit's `BUILDINFO` writes `sp1_metal_default=off`. `scripts/ci/check-macos-kit.py`
  and `scripts/ci/test-macos-kit-sp1.sh` *require* both: they reject `sp1_metal_default=on` ("ships
  off") and a README without that phrase. The release-notes check in `scripts/ci/test-workflow-expressions.py`
  expects "SP1 on Metal is off until it is turned on". Changing these touches the kit's assembly,
  its checks and the CI test scripts, so this item leaves them alone. **Owner/follow-up item:** the
  kit README, BUILDINFO (`sp1_metal_default=ram>=36GiB` or similar), the kit checks and the release
  notes, before a kit with SP1 ships.
- **Re-gate check 5 (TUI `[b]`) is still an owner step** (SP1-KS1-REGATE.md, owner step 3). The owner
  made the decision with it open.
- **32 GB and 24 GB** stay off by default until a real Mac of each size passes the re-gate (owner
  steps 1 and 2). When one passes, lower `SP1_METAL_DEFAULT_MIN_HOST_RAM_BYTES` and update
  `the_default_is_on_from_36_gib`.
- **Only an M5 Max has run SP1 on Metal.** On 36 GB+ M1-M4, plain M5 and M5 Pro Macs, the default
  is now on too: the default checks the RAM only, not the chip. SP1-ZS13.md's owner steps for other
  chips still apply.
- **No live proof was run for this item.** The change only decides whether SP1 gets a slot.
  The re-gate's measurements were taken with `ZKMINER_SP1_METAL=1`, which is now the default state
  on this Mac.

## Cleanup at merge

Delete `/Users/user/zkminer/zk-miner-wt-sp1-KS1A/target/`. It is an APFS clone, so only the blocks
rebuilt here use disk.
