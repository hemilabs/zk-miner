# SP1-KS1: SP1 on Metal, product kill switch (Wave 4)

PLAN row (`deps/sp1-metal/sp1-gpu/docs/metal-port/PLAN.md` §6 W4): "**Product kill switch:** a zk-miner
config/env that disables SP1-on-Metal per host; **default off until the owner's ship decision** (D5). The
worker already verifies before submitting (`main.rs:3168-3183`), but a bad build would still burn
claims." Dep ZS1 (merged in `sp1-metal-int` at `5b399a1`). Inputs: the ZS1 hand-off to KS1
(`SP1-ZS1.md`: gate `discovery::sp1_serves_card`'s `"metal"` arm and `sp1_usability`), D5 (§12),
E-W3b-4 (KS1 can start), owner decision of 2026-11-24 on tier selection (ZS3/ZS3d; see hand-offs).

Branch `sp1int/KS1` from `sp1-metal-int` @ `c4443ad`. Worktree `/Users/user/zkminer/zk-miner-wt-sp1-KS1`.
Logs and scripts: `/Users/user/zkminer/scratch/sp1/W4/KS1/`.

## What changed

The switch, resolved in one place (`zkminer_prover_protocol::Sp1MetalSwitch::resolve`), first match wins:

1. `ZKMINER_SP1_METAL` (`SP1_METAL_ENV`): `1`/`true`/`on`/`yes` on, `0`/`false`/`off`/`no` off. Empty
   counts as unset. **Any other value is off** (`Sp1MetalSource::InvalidEnv`), so a typo cannot turn it
   on.
2. `[prover] sp1_metal = true|false` (`ProverConfig::sp1_metal: Option<bool>`, not written when unset).
3. `SP1_METAL_DEFAULT_ENABLED = false`. Flipping this constant is the owner's ship decision (D5).

| File | Change | Linux/Windows |
|---|---|---|
| `crates/zkminer-prover-protocol/src/types.rs` | `SP1_METAL_ENV`, `SP1_METAL_DEFAULT_ENABLED`, `Sp1MetalSource`, `Sp1MetalSwitch { resolve, env_value, describe }` and a test module. `describe()` gives the reason, naming the variable or key to change | data only; nothing on those platforms reads it |
| `crates/zkminer-config/src/config.rs` | `ProverConfig::sp1_metal: Option<bool>` (`serde(default, skip_serializing_if = "Option::is_none")`), `None` in `Default`; test | the key parses on every platform and is ignored off macOS. An old config without the key reads as before |
| `crates/zkminer-prover/src/discovery.rs` | `set_sp1_metal_config` (process-wide `AtomicU8`, no `set_var`), `sp1_metal_switch()` (environment, then config, then default), and a new `"metal"` arm in `sp1_serves_card`: when the switch is off, the Apple GPU gets no SP1 slot (logged once per process with the reason). The SP1 worker then stays the generic entry, as before ZS1. The ZS1 unit test now also requires the switch | the arm sits after `"metal" if !cfg!(target_os = "macos") => false`, so it is never reached there |
| `crates/zkminer-prover/src/dispatcher.rs` `gpu_env` (**shared, additive**) | One `#[cfg(target_os = "macos")]` block after ZS1's: every SP1 worker started on a Mac (the `metal` slot or the generic entry) gets `ZKMINER_SP1_METAL=<1/0>`, the miner's resolved value, so the config's value reaches the worker and the worker agrees with discovery. One test `gpu_env_hands_sp1_workers_the_metal_switch` | compiled out; the test expects no key off macOS |
| `crates/zkminer-prove-sp1/src/metal_device.rs` | `switch_refusal(env)` (pure) and `switch_refusal_here()` (not UTF-8 is off), with a test | not compiled |
| `crates/zkminer-prove-sp1/src/main.rs` | `sp1_usability`: on macOS the switch is the **first** check, so the worker declines the handshake with the switch's reason before any other check (HOME, the installed server, the device). A worker started by hand without the variable is off (release default). Test `the_handshake_declines_while_the_kill_switch_is_off` in the macOS test module | `#[cfg(target_os = "macos")]` only |
| `crates/zkminer-cli/src/commands/{run,benchmark,simulate}.rs` | `zkminer_prover::discovery::set_sp1_metal_config(config.prover.sp1_metal)` right after the config loads, before any worker is found (the three commands that build a `WorkerPool` from the config; `mock` does not read a config and keeps the default) | one call, no effect off macOS |
| `crates/zkminer-prover/tests/sp1_metal_discovery.rs` | ZS1's two tests now run with the switch on (config) under a lock; new `the_kill_switch_keeps_sp1_off_the_apple_gpu`: default, config off, environment `0` over config on, a typo over config on, environment `false`: all keep the worker generic **with the Metal server beside it**; environment `1` over config off puts it on the GPU | macOS only (file-level cfg) |
| `crates/zkminer-prover/tests/sp1_metal_kill_switch.rs` (new, macOS, `#[ignore]`, run by hand) | The real `zkminer-prove-sp1` binary through `WorkerHandle::spawn` (the dispatcher's handshake code), with a stand-in `~/.sp1/bin/sp1-gpu-server-metal` in a scratch `HOME` (answers `--version` 6.8.1 and the Metal `--capabilities`; no GPU): unset, `0` and `enable` are declined with "SP1 on Metal is off …"; `1` gets `HelloAck` | not compiled |
| `docs/macos-beta.md` | New subsection "The SP1-on-Metal kill switch (KS1)" under "SP1 on Metal" | docs |

No new crate, no `Cargo.toml`/`Cargo.lock` change, no clippy `allow`, no kit script change, `.github/workflows`
untouched (the temporary CI skip lines stay).

`cargo fmt`: the touched crates are not rustfmt-clean at the base (as ZS1 found), so only this item's
hunks were formatted: each patch was made against the rustfmt'd base and applied to the base
(`scratch/.../fmtfix/`). `main.rs` cannot be rustfmt'd outside its crate (its `mod` files), so it was
checked in place: `rustfmt --check` reports no diff at or next to any changed line in any touched file.
The two new or rewritten test files are rustfmt-clean.

## Tests and gates (all on this M5 Max, macOS 27.2, 2026-11-24)

| Gate | Command (log in the scratch dir) | Result |
|---|---|---|
| protocol + config unit | `cargo test -p zkminer-prover-protocol -p zkminer-config --lib` (`test-protocol-config.log`) | **62 + 21 pass**, 0 fail. New: `sp1_metal_switch_tests::the_environment_wins_then_the_config_then_the_default_which_is_off`, `validation_tests::sp1_metal_is_unset_by_default_and_unwritten` |
| prover lib | `cargo test -p zkminer-prover --lib` (`test-prover-lib.log`) | **316 pass**, 0 fail, 1 ignored (ZS1: 315; +1 `gpu_env_hands_sp1_workers_the_metal_switch`) |
| discovery integration, both states | `cargo test -p zkminer-prover --test sp1_metal_discovery` (`test-discovery-int.log`) | **3/3 pass** (off: 5 cases generic; on: `metal` on device 0) |
| real worker handshake, both states | `cargo build -p zkminer-prove-sp1 --bin zkminer-prove-sp1`, then `cargo test -p zkminer-prover --test sp1_metal_kill_switch -- --ignored --nocapture` (`test-kill-switch-real-worker.log`) | **pass**: unset → "SP1 on Metal is off by default on this release (set ZKMINER_SP1_METAL=1 …)", `0` → "SP1 on Metal is off (ZKMINER_SP1_METAL)", `enable` → "… neither on (1, true) nor off (0, false)", `1` → `HelloAck` |
| worker unit | `cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1` (`test-sp1-bin.log`, full run before formatting; `test-sp1-bin-switch.log`, the switch/device/capability tests after it) | full: **48 pass**, 0 fail, 2 ignored (ZS1: 46; +2). After formatting: 9 pass, 1 ignored (the real-server test) |
| positive control, discovery | the new `"metal"` arm disabled (`if false && …`), same integration test (`control-discovery.log`) | `the_kill_switch_keeps_sp1_off_the_apple_gpu` **fails**; restored |
| positive control, worker | the worker's switch check disabled, worker rebuilt, real-worker test (`control-real-worker.log`) | **fails** "None: offered while the switch is off"; restored and rebuilt, passes again |
| CLI | `cargo check -p zkminer-cli --bins --tests` (`check-cli.log`), `cargo test -p zkminer-cli --bin zkminer` (`test-cli-bin.log`) | rc 0; **212 pass**, 0 fail |
| clippy (macOS) | `cargo clippy -p zkminer-prover-protocol -p zkminer-config -p zkminer-prover -p zkminer-prove-sp1 -p zkminer-cli --tests` (`clippy-mac.log`) | **no warning on any changed line** (matched against the diff's line ranges); the rest is pre-existing. One `assertions_on_constants` of this item's first draft was removed |
| Linux type-check | `scripts/xcheck.sh x86_64-unknown-linux-gnu` (stub C compilers and fake OpenSSL of W11-ON37/W10, `--offline --locked`): `-p zkminer-prover-protocol -p zkminer-config -p zkminer-prover --lib --tests`; `-p zkminer-prove-sp1 -p zkminer-cli --bins --tests` | **both rc 0** (`xcheck-linux-prover.log`, `xcheck-linux-sp1-cli.log`). Type-check only, nothing linked or run (no Linux box here) |
| Windows type-check | `x86_64-pc-windows-msvc`: the five crates `--lib --bins`; `--profile test` for protocol, config, prover `--lib` | **rc 0** (`xcheck-win.log`, `xcheck-win-tests.log`). `--profile test` for `zkminer-prove-sp1` fails at the base (ZS1: `std::os::unix` in its tests), not run |

## Verified vs assumed

- **Verified:** the precedence and the typo rule (pure tests); that discovery gives SP1 no Apple GPU
  slot while the switch is off, from each source, with the Metal server beside the worker, and gives it
  one when the environment turns it on (real `system_profiler`); that the dispatcher hands every SP1
  worker on a Mac the resolved value and risc0 none; that the **real worker binary** declines its
  handshake through the dispatcher's own spawn/handshake code when off and is offered when on; that both
  positive controls fail without the gate; that Linux and Windows type-check.
- **Assumed / not run here:** a full `zkminer run`/`zkminer benchmark` on this Mac with the switch on.
  Today it cannot prove anyway: zk-miner still pins the SDK at `d20bbb645`, whose `start_server` panics
  on arm64 (ZS1 hand-off to ZS5), and no kit ships the Metal server (ZS6). The switch's off state is
  what the kit ships, and that state is tested end to end through the worker. Linux and Windows tests
  were not run (no boxes; type-checked only).

## Numbers

None: the switch has no performance or memory path.

## Hand-offs

- **ZS3 / ZS3d (tier choice and runtime adaptation, owner decision 2026-11-24).** The kill switch is the
  outer gate: while it is off there is no SP1 slot on the Apple GPU, so no tier (2^27 or 2^28) is chosen
  and nothing adapts. ZS3d's "pause/refuse" state for low available memory is a separate state and must
  not reuse `ZKMINER_SP1_METAL`: the switch is the operator's or owner's decision, the memory state is
  the miner's. ZS3d's planned server restart must keep `gpu_env`'s `ZKMINER_SP1_METAL` (it is set for
  every SP1 worker on a Mac).
- **ZS4 (dispatcher and benchmark Metal paths).** With the switch off, `zkminer benchmark` sees SP1
  declined with the switch's reason. ZS4's "no simulated fallback on failure" applies unchanged.
- **ZS6 (kit docs).** The user README (`packaging/macos/README.md`) should name the switch once the kit
  ships `sp1-gpu-server-metal`: off by default, `ZKMINER_SP1_METAL=1` or `[prover] sp1_metal = true` to
  try it. Not written here, since the kit does not ship SP1 yet.
- **ZS10 (RC check).** Check both states on the RC kit: default (SP1 declined with the reason) and
  `ZKMINER_SP1_METAL=1` (SP1 slot on the GPU, benchmark runs).
- **Owner (D5).** The ship decision is one line: `SP1_METAL_DEFAULT_ENABLED = true` in
  `crates/zkminer-prover-protocol/src/types.rs`; then update the default case in
  `sp1_metal_switch_tests` and `the_kill_switch_keeps_sp1_off_the_apple_gpu` (they assert today's default
  is off) and the docs' "off by default".

## Shared files (for the merge)

- `crates/zkminer-prover/src/dispatcher.rs`: one `#[cfg(target_os = "macos")]` block in `gpu_env`,
  directly after ZS1's SP1-Metal server-name block, and one test after
  `gpu_env_sp1_metal_names_the_metal_server`. Additive. ZS3/ZS4/ZS11 also add to the macOS SP1 part of
  `gpu_env`; keep this block for every SP1 worker on a Mac (not only the `metal` tag).
- `crates/zkminer-prove-sp1/src/main.rs`: three lines at the top of `sp1_usability` and one test in
  `metal_capability_tests`. ZS2/ZS3/ZS9 also touch `main.rs` elsewhere.
- `crates/zkminer-prover/src/discovery.rs`: the `"metal"` arm in `sp1_serves_card` and the switch
  functions before `SP1_METAL_SERVER_NAME`.
- `crates/zkminer-prover-protocol/src/types.rs`, `crates/zkminer-config/src/config.rs`, the three CLI
  commands: additive.
- No `Cargo.toml`, `Cargo.lock`, kit script or workflow change.

## Owner steps

- Linux and Windows: the owner's normal platform test of the merged branch. Nothing changes there: the
  config key parses and is ignored, and no code path reads the variable (type-checked only here).
- The ship decision itself (D5), as above.

## Cleanup at merge

Delete `/Users/user/zkminer/zk-miner-wt-sp1-KS1/target/` (this item's `CARGO_TARGET_DIR`; an APFS clone
of the integration worktree's target, so only the blocks it rewrote use disk).
