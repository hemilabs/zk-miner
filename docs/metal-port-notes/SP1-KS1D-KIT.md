# SP1-KS1D-KIT: installer and build fixes (Wave 8 pre)

**Owner approval (2026-12-02):** fix all of KS1C-UPGRADE's kit findings U1-U3 ("Fix all of them"), apply
the two-line build-script fix from SP1-KS1C-REPRO.md, and drop the `mac-install-sp1` gate now that SP1
on Metal can be turned off. Branch `sp1int/KS1D-KIT` from `sp1-metal-int` at `b1a5e112`, worktree
`/Users/user/zkminer/zk-miner-wt-sp1-KS1D-KIT` (own `target/`, an APFS clone, deleted at the end).
Scratch and logs: `/Users/user/zkminer/scratch/sp1/W8pre/KS1D/KIT/`.

Not in this item: U4 (orphaned SP1 worker after a SIGKILL, item KS1D-WRK), the hand-run
`--benchmark` switch and the soak's look-back (other KS1D items). The SP1 fork was not changed.
`.github/workflows` was not touched, so the TEMPORARY CI skip lines are as they were.

## U1: install.sh says what the installed miner will do

New read-only subcommand **`zkminer sp1-metal status`** (`crates/zkminer-cli/src/commands/sp1_metal.rs`).
It loads the config (`-c` or `~/.zkminer/config.toml`), hands `[prover] sp1_metal` to discovery and
calls the same `sp1_metal_switch()` the miner and `zkminer benchmark` use. It opens no connection,
starts no worker and writes nothing (checked: the scratch HOME was still empty after it ran without a
config). Output, `key=value`:

```
format=zkminer-sp1-metal-status-v1
state=on|off
source=env|invalid-env|config|default|platform
default=on|off          # this Mac's chip and RAM rule alone
reason=<Sp1MetalSwitch::describe(), the miner's own line>
```

Off macOS it prints `state=off source=platform`. A config that does not parse is an error (exit 1),
as it is for the miner.

`install.sh`'s last lines (when SP1 was installed) now come from that answer:
- **default:** "installed and ON|OFF by default on this Mac: RISC Zero and SP1 jobs | RISC Zero jobs only";
- **config:** "installed and OFF on this Mac … Your setting decides: [prover] sp1_metal = false in
  ~/.zkminer/config.toml (without it, it would be on by default on this Mac)";
- **env:** "installed and OFF for a zkminer started from this shell … ZKMINER_SP1_METAL=0 in this
  shell's environment decides; it applies only where zkminer is started with it. Without it: ON, by
  [prover] sp1_metal in ~/.zkminer/config.toml" (the "without it" comes from a second
  `env -u ZKMINER_SP1_METAL zkminer sp1-metal status`), and "To change it, set ZKMINER_SP1_METAL=1 (on)
  or 0 (off) where zkminer starts, or unset it" instead of telling the user to set what is already set;
- **typo:** "neither on (1, true) nor off (0, false), which counts as off";
- then always "zkminer sp1-metal status: <reason>" and how to change it.

**Fallback.** When the installed zkminer cannot answer (a CLI from before this item, or a config that
does not parse), install.sh says "(the installed zkminer could not say: <its error line>; this is
the rule as install.sh reads it)". The error line is the first stderr line starting `Error:` (anyhow)
or `error:` (clap), else the last non-blank one: a TOML parse error ends with an indented blank line
(review r1) and resolves in shell in the same order: `ZKMINER_SP1_METAL` (trimmed,
lower case), then `sp1_metal` inside the `[prover]` table of `~/.zkminer/config.toml` (`awk`, comments
dropped), then the chip and RAM rule (`sysctl`, as before).

`check-macos-kit.py` now requires, for a kit with SP1, a `zkminer` carrying
`zkminer-sp1-metal-status-v1` and an `install.sh` that calls `sp1-metal status`. KIT-FINAL fails both
(as expected: it predates this item).

## U2: uninstall from any later kit removes every kit file

- `install.sh` writes **`<prefix>/install-manifest`** (comment header with kit version and commit, then
  one absolute path per line). It is written before the first file is placed and after each step
  (binaries, SP1, archives), so an install that stops halfway is still listed.
- `--uninstall` removes the union of the manifest's paths and a built-in list of every name a kit has
  installed (`zkminer`, `provers/zkminer-prove-risc0-metal`, `provers/metal-aot`,
  `provers/zkminer-prove-sp1`, `provers/sp1-gpu-server-metal`, `~/.sp1/bin/sp1-gpu-server-metal`; taken
  from the history of `packaging/macos/install.sh`). So the RISC Zero kit's `--uninstall` also removes
  an SP1 install, and an install by an older kit (no manifest) is removed whole.
- From the manifest it takes only paths under the prefix or `~/.sp1/bin/`, without `.`/`..` parts, and
  never `config.toml`, `key*`, `*.lock`, `locks`, `logs`, `risc0-segments`. It also removes leftover
  `.<name>.tmp.<pid>` copies, the manifest itself, and `provers/` and `~/.sp1/bin` when empty. Config
  and keys stay. The "Left in place" text now names `~/.cache/risc0-groth16` too.
- Kit README, Uninstall: "run `./install.sh --uninstall` from the newest kit you installed"; an older
  kit's `--uninstall` cannot be fixed and does not know newer files.

## U3: no install or uninstall under a running miner

`install.sh` (before the first file is placed) and `--uninstall` refuse with exit 1 while a process of
this user named `zkminer`, `zkminer-prove-*` or `sp1-gpu-server*` runs **from the install location**
(the prefix, its `provers/`, `~/.sp1/bin`). Candidates come from `pgrep -u <uid>
'^(zkminer|sp1-gpu-server)'`, and each is kept only if its executable (`lsof -d txt`, which still names
the path after a rename replaced the file, checked by hand here) is in one of those directories
(physical paths). The message lists "<pid> <path>" and says "stop zkminer run (and any zkminer
benchmark or tools/macos-smoke.sh) first". `--force` goes on with a warning. The kit README has a new
"Updating" section: stop `zkminer run` first, then run the new kit's `./install.sh`.

During the kit test, another session's soak had its own zkminer, workers and SP1 server running from
its own scratch HOME: install.sh correctly did not count them (case 5k, "another dir").

## DEV GATE: `mac-install-sp1` no longer refuses the miner's dirs

`Makefile.mac`: the parse-time `$(error …)` gate (`SP1_CANON`, `SP1_DEFAULT_DIRS`,
`SP1_INSTALL_AT_DEFAULT`) and `SP1_INSTALL_UNGATED` are removed; the header, the overrides list and the
recipe comment now say the defaults are the miner's own dirs and that `ZKMINER_SP1_METAL=0` or
`prover.sp1_metal = false` turns SP1 on Metal off. The other checks of the recipe (one SP1 tree,
`SP1_ALLOW_DIRTY`, copy-then-rename, compare after install) are unchanged. `make -f Makefile.mac -n
mac-install-sp1` with the default dirs under a scratch HOME now exits 0 (`logs/make-n-install-sp1.log`).
A kit's `install.sh --uninstall` removes what it installs there (same names, U2).

## REPRO: reproducible gnark-ffi Go archive

`scripts/mac/sp1-build-env.sh --go` now exports `GOFLAGS="${GOFLAGS:+$GOFLAGS }-trimpath"` (added once,
a caller's GOFLAGS kept) and `ZERO_AR_DATE=1`, with a comment citing SP1-KS1C-REPRO.md and the caveat
that gnark-ffi's build script reruns only on Go source changes (a kit build needs a fresh
`target/sp1-server`). `scripts/mac/test-sp1-build.sh` has four new cases (both set with `--go`, sourced
twice adds nothing, a caller's GOFLAGS kept, without `--go` neither set): **80 ok, 0 FAIL**
(`logs/test-sp1-build.log`).

**Proof** (`tools/go-repro.sh`, `logs/go-repro-*.log`): the fork's `crates/recursion/gnark-ffi/go` copied
into two directories, `…/hA/src/go` and `…/hBBBBBBB/src/go`, each with Go 1.26.11 reached through its
own `zkminer` symlink (so GOROOT differs in length, as between kit builds), separate `GOCACHE`s,
`GOPROXY=off`, `GOTOOLCHAIN=local`, scratch HOME, `CGO_ENABLED=1 go build -tags=debug
-buildmode=c-archive` as build.rs runs it:

| Build | Result |
|---|---|
| without the script (CGO flags only), A vs B | **differ**: 50,672,480 vs 50,705,280 B; A holds its GOROOT path (373 matching lines) |
| `source sp1-build-env.sh --go`, A vs B, run 1 | **byte-identical**, 50,049,760 B, sha256 `d836a18b23c08202fc1ee5d494eb7718270ecaaadf01dd1674f192904c6aba06`, no GOROOT path |
| the same, run 2 (fresh dirs and caches, later) | **byte-identical**, the same sha256 |

The sha256 is the one SP1-KS1C-REPRO.md measured with the two settings set by hand. The server itself
was not rebuilt (disk); that the server follows from identical archives is still the repro note's
inference.

## Stale comments

`scripts/ci/assemble-macos.sh` (the `KIT_SP1` setting and the SP1 check's comment) and
`check-macos-kit.py`'s `check_sp1` docstring no longer say SP1 on Metal is off by default; they state the
M5 Max 36 GB default and its overrides. `docs/macos-beta.md` describes the status subcommand, the new
install.sh text, the manifest and the refusal; `packaging/macos/README.md` has install step 6, the
Updating section, the status subcommand and the newest-kit uninstall rule.

## Tests and checks

All on this M5 Max (36 GiB) with `HOME=scratch/sp1/W8pre/KS1D/KIT/home` for every cargo, make, script
and zkminer run (checked by each command). Logs in `scratch/sp1/W8pre/KS1D/KIT/logs/`.

| Gate | Result |
|---|---|
| `cargo test -p zkminer-cli --bin zkminer` (`test-cli-bin.log`) | **219 pass**, 0 fail (3 new: the status lines for default/config/env/typo, off macOS, the CLI parse) |
| `cargo clippy -p zkminer-cli --bins --tests` (`clippy-mac.log`) | rc 0, no warning in a changed file. No `allow` added |
| Linux `cargo check -p zkminer-cli --bins --tests` (`xcheck-linux.log`) | rc 0 |
| Windows `cargo check -p zkminer-cli --bins` (`xcheck-win.log`) | rc 0 |
| fmt | `sp1_metal.rs` clean; `main.rs`'s rustfmt diffs are all in base code, none in the added hunks |
| `test-sp1-build.sh` | 80 ok |
| shellcheck `-S warning` install.sh | the same 6 findings as the base file (none new) |
| `test-macos-kit-sp1.sh` on a test kit: KIT-FINAL with `zkminer` replaced by this branch's, built with the kit's flags (minos 26.0), and KIT-FINAL's SP1 worker and server | see below |

`test-macos-kit-sp1.sh` (new cases 5a/5i/5j/5k):
- **Run 1** (`gpu-run --light`, `test-macos-kit-sp1.log`): every install.sh case passed, including
  all of 5a (the real zkminer's answer, and the rule table with a zkminer that cannot answer), 5i (8
  cases), 5j (4) and 5k (4), and 6a (the GPU launch check). Case 1's `check-macos-kit.py` failed because
  the first test zkminer's marker was compiled out in release; fixed by the `format=` line, and run 2
  passes it. 6e-6h failed with exit 10 because **another session's SP1 worker** (`zkminer-prove-s`, a
  KS1D-WRK kill test) was running: the smoke refuses beside any zkminer process of the user, by design.
- **Run 2** (`KIT_SP1_TEST_SKIP_GPU=1`, `test-macos-kit-sp1-nogpu.log`; the GPU lock was held by a
  KS1D-D1 soak): **68 passed, 1 failed**. The one failure is 6e, again only because the soak's zkminer
  workers and SP1 server were running (listed at the start and end of the log); 6a and 6f-6h were
  skipped. 6e-6h test `macos-smoke.sh`, which this item did not change; they passed in KS1C.

**Not run:** a full kit build from this branch (the test kit only swaps `zkminer`, and the test
assembles its kits from this branch's packaging), and 6f-6h on this branch with the GPU free.

## Review round 1 fixes

- **major: the 5j cases failed under macOS's default TMPDIR**, which ends in `/`: the test's paths
  carried `//`, install.sh normalizes `--prefix` (cd/pwd), so the expected manifest differed, the
  test's appended `$PU/provers/zkminer-prove-future` line fell outside uninstall's prefix filter and
  stayed, and the no-manifest case after it failed on the non-empty `provers/`. Fixed in the test
  (`T=$(cd "$T" && pwd -P)` after `mktemp`), and `--uninstall` now squeezes `//` in each manifest line,
  in the prefix and in `$HOME` before matching, so a manifest written under a `//` HOME still matches.
- **minor: the fallback showed a blank reason** for a config that does not parse (`tail -1` took the
  indented blank line anyhow's TOML error ends with). Now the error line, as above. New 5i case: a
  config of `garbage = [` gives "(the installed zkminer could not say: Error: Failed to parse config
  from …" and the rule's answer.
- **Rerun** (`KIT_SP1_TEST_SKIP_GPU=1`, `TMPDIR` **with** the trailing slash, scratch HOME
  `scratch/sp1/W8pre/KS1D/kitfix-r2/home`, same test kit and SP1 binaries): **69 passed, 1 failed**
  (`kitfix-r2/logs/kittest-nogpu-slash.log`): all of 5a, 5i (now 9), 5j and 5k pass, including the
  three 5j cases the review saw fail. The one failure is 6e (exit 10), as in run 2: macos-smoke.sh
  refuses beside other sessions' running zkminer, workers and SP1 server (KS1D-D1 soak, KS1D-WRK), by
  design; this round did not change macos-smoke.sh.

## Cleanup

The worktree's `target/` was deleted. The scratch kit (`kittest/`, 172 MB), the release `zkminer` and
the copies of KIT-FINAL's SP1 binaries (`bin/`) are in the scratch folder and can be deleted. The Go
repro directories were deleted. KIT-FINAL and KIT-M5MAX were not changed. No process of this item is
left.
