# SP1-KS1C: small fixes after KS1B (Wave 8 pre)

**Owner approval (2026-12-01):** items 1-3 below, the small fixes left open by KS1B and its verify run.
Branch `sp1int/KS1C`, from `sp1-metal-int` at `0f6b8ea2`. Worktree
`/Users/user/zkminer/zk-miner-wt-sp1-KS1C`, with its own `CARGO_TARGET_DIR` (`target/`, an APFS clone
of the integration worktree's). Scratch and logs: `/Users/user/zkminer/scratch/sp1/W8pre/KS1C/`.

Not touched, as instructed: the `sp1-server-prewarm` panic after a respawn (`builder.rs:117`, in the
SP1 fork, SP1-KS1A-RUNS and the KS1B verify) and the worker's memory rules (16/18 GB refused, the 24 GB
tier, the server-start rule). The SP1 fork was not changed.

## 1. Developer docs state the KS1B rule

A grep of the repo for "off by default" and similar wording outside `docs/metal-port-notes/` found two
developer docs that were stale (KS1B, "Stale text left alone"). The kit's text, `docs/macos-beta.md`,
the workflows and the CI checks already had the rule from KS1B.

| File | Change |
|---|---|
| `Makefile.mac` | The header's `mac-install-sp1` entry no longer says "until the kill switch lands (D5: off by default)". It states the rule: SP1 on Metal is on by default only on an Apple M5 Max (not an Ultra) with at least 36 GiB, off by default on every other Mac, and `ZKMINER_SP1_METAL=1`/`0` or `[prover] sp1_metal` overrides that (the environment wins; forcing it on keeps the worker's memory rules). The same for the gate's comment, its `$(error …)` text (which said the kill switch "has not landed") and two new `help` lines |
| `RELEASE-DEPS.md` | The ZS5 section's "off by default" was CI's `sp1` setting, which is still off by default. It now says so, and adds the runtime rule and its overrides |

**The `mac-install-sp1` gate itself is unchanged**: it still refuses `~/.zkminer/provers` and
`~/.sp1/bin` unless `SP1_INSTALL_UNGATED=1`. Its reason is now that a development build installed there
replaces the kit's, and the miner proves SP1 with it wherever the switch resolves on. Whether to drop the
gate now that the kill switch exists is an owner decision and was not made here.

Other hits are not about SP1 on Metal's runtime default: CI's `sp1` / `macos_sp1` inputs (`off` by
default, unchanged and tested by `test-workflow-expressions.py`), witness jobs, the RISC Zero Metal
knobs, Windows tuning, `queue_horizon_secs`, and comments that already state the M5 Max rule.

Checked with a scratch HOME: `make -f Makefile.mac help` shows the two new lines, and
`make -f Makefile.mac -n mac-install-sp1` (default dirs under the scratch HOME) stops at parse time with
the new text. Nothing was built or installed.

## 2. The worker's own words for the switch

`Sp1MetalSwitch::describe` is the miner's text. On the default it already named the rule, chip and RAM,
but told a worker started by hand to set `prover.sp1_metal`, which the worker does not read. When the
miner starts a worker, it passes its resolved value in `ZKMINER_SP1_METAL`, so the worker's decline said
only "SP1 on Metal is off (ZKMINER_SP1_METAL)", even when the miner's default (chip or RAM) was the
reason (KS1B verify, `sim-m5pro-off`).

The fix is `metal_device::describe(switch, host_ram, chip)` in the worker, used for the declined
handshake (`switch_refusal`, `switch_refusal_here`) and the `--sp1-metal-memory` `switch:` line
(`describe_here`). The rule's text moved into `zkminer_prover_protocol::sp1_metal_default_rule`, so
the miner and the worker share it. The miner's `describe()` output is unchanged.

The worker's text, measured with the debug worker (`logs/worker-switch.log`, `gpu-run --light`,
scratch HOME):
- **Unset, off by default** (a simulated M5 Pro): "SP1 on Metal is off by default: it is on by default
  only on an Apple M5 Max (not an Ultra) with at least 36 GiB of memory; this Mac's chip is Apple M5 Pro
  (not an Apple M5 Max), and this Mac has 36 GiB (at least 36 GiB); set ZKMINER_SP1_METAL=1 in this
  worker's environment to turn it on (for the workers the miner starts: ZKMINER_SP1_METAL=1 for
  zkminer, or [prover] sp1_metal = true in ~/.zkminer/config.toml)". With 32 GiB (simulated) it names
  "32 GiB (below 36 GiB)", and with "Apple M5 Max Ultra" it names "(an Ultra chip is not covered)".
- **Unset, on by default** (this M5 Max at 36 GiB): the same rule, and "set ZKMINER_SP1_METAL=0 … to
  turn it off (… [prover] sp1_metal = false …)".
- **Forced off** (`ZKMINER_SP1_METAL=0`, as given by hand or by the miner): "SP1 on Metal is off:
  ZKMINER_SP1_METAL=0 in this worker's environment turns it off (set by hand, or by the miner, which
  passes on its own setting or default to the workers it starts); without it, it would be on by default
  here: <rule>; this Mac's chip is Apple M5 Max, and this Mac has 36 GiB (at least 36 GiB)". On a
  simulated M5 Pro it says "would be off by default here" and names that chip.
- **Forced on** (`=1`, simulated M5 Pro): "SP1 on Metal is on: ZKMINER_SP1_METAL=1 … turns it on (…);
  without it, it would be off by default here: …".
- **A typo** (`maybe`): unchanged, "SP1 on Metal is off: ZKMINER_SP1_METAL is set to a value that is
  neither on (1, true) nor off (0, false)".

The worker cannot tell whether a `0` came from the operator or from the miner's default, so the forced
text says both are possible and adds what the default here would be. Adding a "source" variable to the
dispatcher would let it say which, but that was not asked for and was not done.

**Unit test** `metal_device::tests::the_worker_names_the_chip_and_ram_rule_and_how_to_override` checks
the full text for: an M5 Pro, an M5 Max at 32 GiB, an M5 Max Ultra at 128 GiB and an unknown host
(off by default); an M5 Max at 36 GiB (on by default); `0` on an M5 Pro and `false` on an M5 Max
(forced off, with the default that would apply); `1` at 24 GiB (forced on); a typo. It also checks
that `switch_refusal` returns this text only while the switch is off, and that the miner's
`prover.sp1_metal = …` hint is not given. The existing switch tests pass unchanged.

## 3. The smoke's SP1 wall leaves out the memory wait

`scripts/ci/macos-smoke.sh --sp1`: KS1B's retry timed the SP1 wall from the first try, so it included
the refused first try and the wait for memory. Now:
- the "SP1 wall" is the time of the try that went to the end (the only try when nothing was refused);
- after a refusal, a separate line gives the wait and the first try, both measured with `date`:
  "SP1 memory wait W s, after a refused first try of F s (neither is in the SP1 wall)".

The header and `docs/macos-beta.md` say so.

`scripts/ci/test-macos-kit-sp1.sh` (stand-ins only, as 6f/6g): the stand-in SP1 worker can sleep
(`STANDIN_SLEEP`) on the run that proves. 6f also requires the wait line. Two new 6h cases:
- refused once, 999 GiB needed and a 5 s wait that runs out, then a 2 s proving run: **wait 5 s,
  wall 2 s**, and the wall is under 5 s;
- no refusal, a 1 s run: **wall 1 s**, and no wait line.

These are stand-ins: no real SP1 proof ran for this item.

## Tests and checks

All ran on this M5 Max (36 GiB, macOS 27.2.1) on 2026-12-01/02, with `HOME` set to
`scratch/sp1/W8pre/KS1C/home` for every cargo, make, worker and script run (`tools/env.sh` sets it,
and each command checks it first). `gpu-run` used the real lock directory (`GPU_RUN_MEMGUARD_DIR`), and
memguard was running. Logs are in `scratch/sp1/W8pre/KS1C/logs/`.

| Gate | Command (log) | Result |
|---|---|---|
| protocol unit | `cargo test -p zkminer-prover-protocol --lib` (`test-protocol.log`) | **64 pass**, 0 fail |
| worker unit | `gpu-run --light cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1` (`test-sp1-bin.log`) | **207 pass** (KS1B: 206, plus the new test), 0 fail, 3 ignored |
| real worker handshake | debug worker, `gpu-run --light cargo test -p zkminer-prover --test sp1_metal_kill_switch -- --ignored --nocapture` (`test-kill-switch-real-worker.log`) | **pass**. The declines carry the new text (24G/32G and M5 Pro/Ultra unset: rule, chip and RAM; `0`: forced, with the default) |
| worker report | `zkminer-prove-sp1 --sp1-metal-memory` × 8 (`worker-switch.log`) | the lines in section 2 |
| kit scripts | `test-macos-kit-sp1.sh` on the KIT-M5MAX tarball (`abe119f0…`), with its server and worker (`gpu-run --light`, scratch HOME and TMPDIR) (`test-macos-kit-sp1.log`) | **57 passed, 0 failed** (KS1B: 55, plus the two 6h cases) |
| shell syntax | `bash -n` on `macos-smoke.sh`, `test-macos-kit-sp1.sh` | ok |
| make | `make -f Makefile.mac help`, `-n mac-install-sp1` | section 1 |
| clippy (macOS) | `cargo clippy -p zkminer-prover-protocol -p zkminer-prove-sp1 --tests` (`clippy-mac.log`) | rc 0. No warning in a changed region (all are earlier: doc list items in `types.rs` 52-81, `warmup.rs`, `confinement.rs`, `codec.rs`). No `allow` added |
| fmt | rustfmt, edition 2021 | `metal_device.rs` and `metal_report.rs` formatted. `types.rs` keeps only its one base hunk (line ~2053, not touched here) |
| Linux type-check | `xcheck.sh x86_64-unknown-linux-gnu`: protocol `--lib --tests`, worker `--bins --tests` (`xcheck-linux*.log`) | **rc 0** both. Warnings only in untouched code |
| Windows type-check | `x86_64-pc-windows-msvc`: protocol and worker `--lib --bins`; protocol `--lib --profile test` (`xcheck-win*.log`) | **rc 0** both |

The `zkminer-prover` and `zkminer-cli` crates were not changed. The protocol change only adds a
function, and `describe()`'s text is the same (its tests pass). No new crate, no `Cargo.toml` or
`Cargo.lock` change. `.github/` was not touched, so the TEMPORARY CI skip lines are as they were.

## Open

- **The kit was not rebuilt.** The KIT-M5MAX kit (`abe119f0…`) has KS1B's worker and smoke script.
  The new worker text and the smoke's wall line ship with the next kit build.
- **`zkminer-prove-sp1 --benchmark` does not read the switch.** Started by hand, it builds the prover
  and benchmarks whatever the switch says (the smoke sets `=1`, so this is not seen there). This was
  read in the code (`run_benchmarks_by_hand`), not run and not changed. Whether a hand-run benchmark should obey the default is an owner call.
- **The worker cannot say whether a `0` was the operator's or the miner's default** (section 2). The
  miner's own log and `zkminer benchmark`'s `SP1:` line still give the exact reason.

## Cleanup at merge

Delete `/Users/user/zkminer/zk-miner-wt-sp1-KS1C/target/` (an APFS clone, so only rebuilt blocks use
disk). The unpacked kit and the test's temporary files were already deleted. KIT-M5MAX's `dist/` was
not touched.
