# zk-miner for macOS (Apple Silicon): beta

<!-- kit:no-sp1 -->
This kit has the zk-miner CLI and its RISC Zero 3.2 prover for Apple GPUs (Metal). The prover makes
the segment proofs, the recursion and the Groth16 wrap on the GPU. Docker, CUDA and Xcode are not
needed. SP1 and OpenVM jobs are not proven on a Mac.
<!-- /kit:no-sp1 -->
<!-- kit:sp1 -->
This kit has the zk-miner CLI, its RISC Zero 3.2 prover for Apple GPUs (Metal), and an SP1 prover
for Apple GPUs. The RISC Zero prover makes the segment proofs, the recursion and the Groth16 wrap on
the GPU. Docker, CUDA and Xcode are not needed.
**SP1 on Metal is on by default on M5 Max Macs with 36 GB or more, and off on every other Mac**:
there the miner proves RISC Zero jobs only until you turn SP1 on. `ZKMINER_SP1_METAL=1` turns it on
and `ZKMINER_SP1_METAL=0` off (see [SP1 on Metal](#sp1-on-metal)). OpenVM jobs are not proven on a
Mac.
<!-- /kit:sp1 -->

**Beta.** The binaries are **not signed with a Developer ID and not notarized**. macOS therefore
quarantines a downloaded copy, and Gatekeeper blocks the programs until the quarantine is removed.
`install.sh` does that for the files it installs (see [Gatekeeper](#gatekeeper-unsigned-beta)).

## Requirements

<!-- kit:no-sp1 -->
| | |
|---|---|
| macOS | **26.0 (Tahoe) or later** (`BUILDINFO` `min_macos`). The GPU kernels are Metal Shading Language 3.2 libraries built for macOS 26, and the binaries refuse to start on an older macOS. `install.sh` checks this first. |
| Mac | Apple Silicon (M1 or later) with **16 GB of RAM or more**. Not supported: Intel Macs, Macs with 8 GB, and a Terminal running under Rosetta. The prover refuses them and says why. |
| Disk | About 0.2 GB for the kit, plus 6.5 GB for RISC Zero's Groth16 component (downloaded once, see below; `du -h` shows it as 6.1G, in GiB). While the component installs, its 2.6 GB archive and the unpacked 6.5 GB are on disk together: about 9.2 GB must be free. |
| Network | The first warm-up downloads the 2.6 GB Groth16 component from RISC Zero's artifact store. |
| Sleep | While the miner holds a claimed job, it keeps the Mac from idle sleep (`caffeinate`; `pmset -g assertions` lists it), and lets it sleep again once it holds none. A sleep you ask for still happens, and so does closing a laptop's lid without an external display: asleep, the Mac proves nothing, and a claimed job whose deadline passes meanwhile loses its whole bond. Keep a laptop open and on power while it mines. |
<!-- /kit:no-sp1 -->
<!-- kit:sp1 -->
| | |
|---|---|
| macOS | **26.0 (Tahoe) or later** (`BUILDINFO` `min_macos`). The GPU kernels are Metal Shading Language 3.2 libraries built for macOS 26, and the binaries refuse to start on an older macOS. `install.sh` checks this first. |
| Mac | Apple Silicon (M1 or later) with **16 GB of RAM or more** for RISC Zero, and **24 GB or more for SP1** (`install.sh` does not install the SP1 prover on a smaller Mac). Not supported: Intel Macs, Macs with 8 GB, and a Terminal running under Rosetta. The provers refuse them and say why. |
| Disk | About 0.35 GB for the kit, plus 6.5 GB for RISC Zero's Groth16 component (downloaded once, see below; `du -h` shows it as 6.1G, in GiB). While the component installs, its 2.6 GB archive and the unpacked 6.5 GB are on disk together: about 9.2 GB must be free. For SP1 add 8.4 GB for its Groth16 circuit and 1.5 GB for the copy its first warm-up builds; while the circuit installs, its 6.2 GB download and the unpacked 8.4 GB are on disk together (`install.sh` wants about 15 GB free). |
| Network | The first warm-up downloads the 2.6 GB Groth16 component from RISC Zero's artifact store, and, with SP1 turned on, SP1's 6.2 GB Groth16 circuit from Succinct's (`sp1-circuits.s3-us-east-2.amazonaws.com`). |
| Sleep | While the miner holds a claimed job, it keeps the Mac from idle sleep (`caffeinate`; `pmset -g assertions` lists it), and lets it sleep again once it holds none. A sleep you ask for still happens, and so does closing a laptop's lid without an external display: asleep, the Mac proves nothing, and a claimed job whose deadline passes meanwhile loses its whole bond. Keep a laptop open and on power while it mines. |
<!-- /kit:sp1 -->

### Memory tiers

The prover picks its segment size (po2) from the GPU memory it may use. That limit is the smaller
of two figures: what macOS recommends for the GPU (`recommendedMaxWorkingSetSize`, about 75 % of
RAM), and the RAM minus an 8 GiB reserve for macOS and your apps. On a 16 GB Mac the second one
decides (8 GiB); from 36 GB up the first one does.

The miner can also lower the limit while you use the Mac yourself (the owner-active tier). That is
off by default: set `ZKMINER_OWNER_ACTIVE=auto` in the miner's environment to turn it on.

| Mac | GPU limit, po2 (default) | with `ZKMINER_OWNER_ACTIVE=auto`, while you use it |
|---|---|---|
| 16 GB | 8 GiB, 19 | 4.5 GiB, 18 |
| 18 GB | 10 GiB, 19 | 4.5 GiB, 18 |
| 24 GB | 16 GiB, 20 | 8 GiB, 19 |
| 36 GB | 28 GiB, 20 | 20 GiB, 20 |
| 48 GB and more | about 75 % of RAM, 20 | 8 GiB less, 20 |

You can set a lower cap yourself with `RISC0_METAL_MAX_WORKING_SET_BYTES` (for example `5G`). A run
that would go over the cap fails early with "Metal working-set budget exceeded" and does not swap.
Below 4.5 GiB no Groth16 wrap fits (the smallest RISC Zero 3.2 plan needs 4.1 GiB, plus room), and the
prover refuses the job before it starts.

<!-- kit:sp1 -->
The SP1 prover reads that variable too while `SP1_METAL_MAX_WORKING_SET_BYTES` is unset, and needs
at least 14 GiB: a lower RISC Zero cap turns SP1 off ("sp1 unavailable on this host: the GPU
working-set budget is ..."). To cap RISC Zero only, also set `SP1_METAL_MAX_WORKING_SET_BYTES`
(for example to the device's figure in the table above).
<!-- /kit:sp1 -->

These figures were measured on an M5 Max (36 GB): memory-merkle at po2 20 runs at ~880K cycles/s.
The 16 and 24 GB rows were simulated with the budget variable on that Mac. A base chip with fewer
GPU cores is slower.

## Install

This beta has no signature. Download it only from the hemilabs/zk-miner release page on GitHub,
over HTTPS, and check the tarball against the release's `SHA256SUMS` before you unpack it. Put
both files in one folder and run, in that folder:

```sh
shasum -a 256 -c --ignore-missing SHA256SUMS
```

It must print `zkminer-<version>-macos-arm64.tar.gz: OK`.

`--ignore-missing` skips the release's Linux and Windows files, which you did not download; without
it the check reports them as missing and fails. If it prints `no file was verified`, the tarball is
not in that folder. (`shasum -a 256 zkminer-<version>-macos-arm64.tar.gz` prints the hash to compare
by eye.)

The `SHA256SUMS` inside the kit, which `install.sh` checks, catches a damaged file but says nothing
about who made the kit.

```sh
tar -xzf zkminer-<version>-macos-arm64.tar.gz
cd zkminer-<version>-macos-arm64
./install.sh
```

(or `./install.sh --with-groth16 --warm`, below). Paste commands without the explanations that
follow them here: zsh, the Mac's shell, does not treat a `#` typed at its prompt as a comment.

`install.sh` does the following:

1. Checks the Mac: arm64 and not Rosetta, macOS ≥ `min_macos`, at least 12 GiB of RAM.
2. Checks every file against `SHA256SUMS`.
3. Copies `zkminer` to `~/.zkminer/zkminer`, the prover to
   `~/.zkminer/provers/zkminer-prove-risc0-metal` and the CPU unit to
   `~/.zkminer/provers/zkminer-prove-risc0-cpu`, which is where the miner looks for them. Each copy
   replaces the old file by a rename, so a running prover is never changed under it.
4. Removes `com.apple.quarantine` from those installed files, and only from them.
5. Installs offline GPU pipeline archives (`metal-aot/`) for this Mac's GPU family, when the kit has
   them. **This beta has none**, so this step installs nothing (see [First start](#first-start)).
6. Writes `~/.zkminer/install-manifest`, the list of the files it installed, which `--uninstall`
   reads (see [Uninstall](#uninstall)).

It refuses to run while `zkminer`, or a prover it started, runs from `~/.zkminer` (see
[Updating](#updating)).

<!-- kit:no-sp1 -->
Options: `--prefix DIR`, `--no-aot` (no effect in this beta), `--with-groth16` (download the
Groth16 component now), `--warm` (prove one small program now), `--uninstall`. `./install.sh --help`
explains each one.
<!-- /kit:no-sp1 -->
<!-- kit:sp1 -->
On a Mac with 24 GB of RAM or more it also copies the SP1 worker to
`~/.zkminer/provers/zkminer-prove-sp1` and its Metal server to
`~/.zkminer/provers/sp1-gpu-server-metal` and `~/.sp1/bin/sp1-gpu-server-metal` (where the worker
runs it from), and clears the quarantine mark from all three. SP1 is then on by default on an M5 Max
with 36 GB or more, and stays off on any other Mac until you turn it on ([SP1 on Metal](#sp1-on-metal)).
Its last lines say what the installed miner will do with SP1 and why: it asks the installed
`zkminer sp1-metal status`, so your `[prover] sp1_metal` setting and a `ZKMINER_SP1_METAL` in the
shell you ran it from count, as they do for the miner.

Options: `--prefix DIR`, `--no-aot` (no effect in this beta), `--with-groth16` (download RISC Zero's
Groth16 component now), `--with-sp1-groth16` (download SP1's Groth16 circuit now), `--no-sp1` (do
not install the SP1 prover), `--warm` (prove one small RISC Zero program now), `--uninstall`.
`./install.sh --help` explains each one.
<!-- /kit:sp1 -->

Then, to mine on Hemi testnet (chain 743111, the HemiProve deployment of 2026-11-16):

```sh
export PATH="$HOME/.zkminer:$PATH"
zkminer init --generate-key
zkminer stake 150
zkminer status
zkminer benchmark
zkminer run
```

In order: put `zkminer` on the PATH (add that line to `~/.zshrc` to keep it); write
`~/.zkminer/config.toml` for testnet and a new key file beside it (it prints the key's address and
lists these steps); approve and stake 150 tHEMI (needs the tHEMI and ETH below); show the balance,
stake and collateral; measure this Mac the way the miner does (optional); mine.

- **The key.** `init --generate-key` makes a new key in a file only you can read
  (`~/.zkminer/key`) and points the config at it. Without it, `init` leaves the key to
  `ZKMINER_PRIVATE_KEY` (the config's `[wallet]` can name another variable). Do not type
  `export ZKMINER_PRIVATE_KEY=0x...` at a zsh prompt: zsh saves the line in `~/.zsh_history` (and
  `~/.zsh_sessions`), which Time Machine backs up. To use a key you already have, read it without
  echoing or saving it and copy it into a key file only you can read:
  `read -rs ZKMINER_PRIVATE_KEY && export ZKMINER_PRIVATE_KEY && zkminer init --import-env-key`
  (paste the key, then Return).
  Use a key that holds nothing else.
- **tHEMI and gas.** Before `zkminer stake`, ask the HemiProve team for testnet ETH (gas; a Hemi
  testnet faucet also works) and tHEMI for the key's address. tHEMI is minted only by its owner.
  A claim typically locks about 150 tHEMI of stake, so stake at least that per job you want in
  flight. The first claim can come one block after the first stake.
- **`zkminer benchmark`** takes about 4.5 to 5 minutes on an M5 Max (262-314 s measured, the first
  pipeline compile not included) and longer on a Mac with fewer GPU cores. `zkminer run` benchmarks
  by itself when no saved results cover this Mac, and claims no jobs until that is done.

Run `zkminer init` once, on the first install (with or without `--with-groth16`). It leaves an
existing `~/.zkminer/config.toml` alone, so an update needs no `init`. Do not run
`zkminer init --force` after an update: it overwrites your config.

### Updating

**Stop `zkminer run` first** (and any `zkminer benchmark` or `tools/macos-smoke.sh`), then run the
new kit's `./install.sh` as above. Your config and keys stay. While `zkminer` or one of its provers
runs from `~/.zkminer`, `install.sh` refuses and lists them: a running miner would start its
provers from the new files beside its own old build. A process whose program path cannot be read
is listed as "path unknown" and counts too, as it may be this install's. `./install.sh --force`
installs anyway.

<!-- kit:no-sp1 -->
`zkminer --version` prints the CLI's version; the worker has no `--version` flag. The kit's
version, commit and risc0 revision are in its `BUILDINFO` file, and `zkminer help` lists the
commands.
<!-- /kit:no-sp1 -->
<!-- kit:sp1 -->
`zkminer --version` prints the CLI's version; the workers have no `--version` flag. The kit's
version, commit, risc0 revision and SP1 revision are in its `BUILDINFO` file, and `zkminer help`
lists the commands.
<!-- /kit:sp1 -->

`~/.zkminer/provers/zkminer-prove-risc0-metal --benchmark` exits with status 1 when any program
(the warm-up included) does not prove and verify, after printing the rows of those that did.
`tools/macos-smoke.sh` checks one proof end to end. See [Troubleshooting](#troubleshooting).

### First start

This kit has no offline GPU pipeline archives. Every Mac therefore compiles the prover's GPU
pipelines once, at the prover's first start. That takes about a minute on an M5 Max (60.3 s
measured for this beta on macOS 27), and longer on a base M1-M4 chip, which has fewer CPU cores.
macOS 26 and macOS 27 behave the same. The result is cached
(`~/Library/Caches/com.risczero.RISC-Zero.risc0` and the macOS shader cache), so later starts take
about 2.5 s. The miner and `zkminer benchmark` wait for this first compile (they allow the
warm-up an hour): it is not a hang.

- **Your GPU family:** `~/.zkminer/provers/zkminer-prove-risc0-metal --metal-arch`.
- `ZKMINER_METAL_AOT=0` makes the prover ignore installed archives. It changes nothing with this kit.

### The Groth16 component

Every proof ends in a Groth16 wrap, which needs RISC Zero's `risc0-groth16` component **v0.3.0**
(2.6 GB download, 6.5 GB installed in `~/.risc0/extensions/v0.3.0-risc0-groth16`). It is not in this
kit. You get it in one of two ways:

- The prover downloads it at its first warm-up. The miner and `zkminer benchmark` start that warm-up
  before any job.
- `./install.sh --with-groth16` downloads it at install time. curl resumes an interrupted download
  when you run the command again.

Either way, the archive's SHA-256 is checked against the value pinned in the prover (and in
`BUILDINFO`) before anything is unpacked. A copy that does not match is deleted.
`RISC0_GROTH16_DIR=<dir>` points the prover at a copy you already have. Running
`zkminer-prove-risc0-metal --benchmark` by hand does not download the component: install it first.
If the prover says "missing the `risc0-groth16` component ... install it with rzup install
risc0-groth16", run `./install.sh --with-groth16` from the kit instead (the kit does not need rzup).

The download prints one line when it starts and nothing more until it is done: 82 s were measured
on a fast link, and a slow link takes minutes. Let it run.

<!-- kit:sp1 -->
## SP1 on Metal

The kit's SP1 prover is the hemilabs SP1 fork's GPU prover, ported to Metal: `zkminer-prove-sp1`
drives `sp1-gpu-server-metal`, which proves the shards, the recursion and the STARK wrap on the
Apple GPU. The final Groth16 step runs on the CPU (gnark). It is new. **SP1 on Metal is on by
default on M5 Max Macs with 36 GB or more**, the only Macs it has been tested on, and **off on every
other Mac** (a plain M5, an M5 Pro, an M5 Max with less memory, an Ultra chip, M1-M4). While it is
off, the miner gives SP1 no slot on the Apple GPU and the SP1 worker declines SP1 jobs. RISC Zero on
Metal is not affected by the switch. The first of these that is set decides:

1. `ZKMINER_SP1_METAL=1` (or `true`, `on`, `yes`) in the miner's environment turns it on on any Mac,
   and `0` (or `false`, `off`, `no`) off. Any other value means off, so a typo never turns it on.
2. `[prover] sp1_metal = true` (or `false`) in `~/.zkminer/config.toml`.
3. Otherwise the default: on when the chip's name (`sysctl machdep.cpu.brand_string`) starts with
   "Apple M5 Max" without the word "Ultra" and the Mac has 36 GB of memory or more, off otherwise.

`zkminer sp1-metal status` (what a miner started from that shell would do; it only reads, and
proves nothing), `zkminer benchmark` (its `SP1:` line), the start of `zkminer run` and
`provers/zkminer-prove-sp1 --sp1-metal-memory` (its `switch:` line) say which of these decided and
why. `install.sh` prints the first of these at the end. Turning it on elsewhere does not lift the SP1 worker's own memory rules below.

`provers/zkminer-prove-sp1 --benchmark`, run by hand, follows the same switch for the Mac it runs on
(it does not read `config.toml`): on an M5 Max with 36 GB or more it proves; on any other Mac it
stops at once with "BENCHMARK DECLINED: SP1 on Metal is off by default: ..." (exit 1), naming the
rule, this Mac's chip and memory. `ZKMINER_SP1_METAL=1 provers/zkminer-prove-sp1 --benchmark` runs it
on any Mac. The worker's memory rules still apply: it may choose the smaller `2^27` settings, or
refuse to start its server, for the Mac's memory. `ZKMINER_SP1_METAL=0` declines on every Mac.

- **Macs.** 24 GB of RAM or more. A Mac with less is not supported, and `install.sh` does not
  install the SP1 prover there. On a 24 GB Mac the SP1 worker may still decline SP1 at start
  ("this Mac can never have the 22.25 GiB free ..."): its smallest settings need that much memory
  free beside macOS, and whether 24 GB Macs are to run SP1 is still open in this beta.
  `provers/zkminer-prove-sp1 --sp1-metal-memory` prints what your Mac has, the worker's verdict and
  why, without proving anything.
- **Its Groth16 circuit.** Every SP1 proof the miner submits ends in a Groth16 wrap, which needs
  SP1's circuit, the version `BUILDINFO` `sp1_circuit_version` names (6.2 GB download, 8.4 GB in
  `~/.sp1/circuits/groth16`). The SP1 worker downloads it at its first warm-up, or
  `./install.sh --with-sp1-groth16` does now. The install script checks every file against the
  kit's `tools/sp1-groth16.sha256` and installs nothing that differs; curl resumes a cut download
  when you run it again. The first warm-up also builds a 1.5 GB copy of the circuit for the CPU
  Groth16 step (about 30 s, and up to about 14 GiB of memory while it runs).
- **First start.** This kit has no offline GPU pipeline archives for SP1. The SP1 server compiles its
  GPU pipelines at its first start: about 30 s on an M5 Max (28.5-31.5 s measured), against about
  4 s once macOS has cached them.
- **Speed and memory, measured on an M5 Max (36 GB).** `zkminer benchmark` with SP1 and RISC Zero
  both installed and SP1 switched on, on an idle Mac, with the SP1 server of `zkminer/metal` at
  `f76993bf8` (its allocator arena is on by default on 32 GB+ Macs): each backend benchmarked
  alone, the worker chose `2^28` and proved the `zkop-mix` program (50 M cycles) compressed in
  11.3 s (11.33, 11.31 and 11.33 s, the medians of three benchmark runs; 4.41-4.42 M cycles/s).
  The Groth16 wrap added 13.0-13.9 s in those runs; with other work running on the Mac an earlier
  run measured 18.7 s, so expect more on a busy Mac. The server and its CPU Groth16 helper reached
  21.1-21.2 GiB together. With the
  smaller `2^27` settings (the 24 GB tier's, a 16 GiB GPU budget), the fork's own test of the
  worker's benchmark measured 23.5 s (2.1 M cycles/s). There a Groth16 proof of a small program
  needed up to 18.2 GiB for the server and its helper.
- **It follows the memory available.** The SP1 worker picks the faster `2^28` settings or the smaller
  `2^27` ones from the memory free when it starts its server, and switches between them between
  proofs as other programs (RISC Zero included) take or give back memory: down within about 15 s,
  up to `2^28` only after 5 minutes with memory to spare and 10 minutes after the last switch. When
  neither fits it pauses (the dashboard says "SP1 on Metal is paused for memory") and takes no SP1
  job until memory returns; it then resumes with `2^27` (after a minute), and `2^28` follows as
  above. A switch restarts the SP1 server (about 5 s). `ZKMINER_SP1_METAL_ADAPT=off` turns this
  off. Before it claims a job the miner runs its guest once on the CPU to size it; on a Mac that run
  may use at most 4 GiB of guest memory, so a job whose guest needs more is not taken here (Linux
  miners can take it). `ZKMINER_SP1_MEASURE_PEAK_BYTES` can only lower that limit. The memory an
  SP1 proof is counted for on a Mac includes its guest's (what that run used, or the 4 GiB limit
  when it is not known), so a large guest may be proved at `2^27`, or wait, where a small one gets
  `2^28`.
- **Check it** with `tools/macos-smoke.sh --sp1` after `./install.sh --with-sp1-groth16` (see
  Troubleshooting). Stop `zkminer run` first: with a proof it refuses to run beside any zkminer
  process of yours (exit 10).
- **RISC Zero and SP1 share the GPU and its memory.** The miner proves one job at a time on it and
  ends the idle worker of the other backend when a proof needs its memory; while a RISC Zero proof
  runs the SP1 server is not started in the background (`docs/macos-beta.md`, "RISC Zero and SP1 on
  the one GPU").

<!-- /kit:sp1 -->
## Troubleshooting

**`zkminer benchmark` says `BENCHMARK FAILED` (exit status 1).** The prover started but could not
prove: the line under it names the prover (`risc0:metal:0`) and its error, for example a warm-up
that failed because a GPU pipeline did not compile. Rows printed above it under `the results above
are incomplete` are the programs that did prove; nothing was saved or used for pricing, so `zkminer
run` does not price jobs from it. Then:

1. Stop `zkminer run` (`zkminer stop`), then run `tools/macos-smoke.sh` from the kit folder; it
   refuses with exit 10 while a zkminer process runs. It proves and verifies one small proof and ends
   with `RESULT:` and an exit status: 1 means the proof failed (send its log with your report), 4
   that this is a virtual machine's GPU (results there say nothing about a real Mac), 5 that the
   prover refuses this Mac, 7 that the Groth16 component is missing (`./install.sh --with-groth16`),
   8 that the kit is quarantined (run `./install.sh`).
2. Check the prover's own lines above the failure in the `zkminer benchmark` output (prefixed
   `[worker:risc0]`): a missing component, a memory refusal or a pipeline that failed to compile is
   named there.
3. After a macOS update, run the benchmark again: the first start after an update recompiles the GPU
   pipelines (see [First start](#first-start)).

**The header says `Workers: risc0:metal:0 (failed to start; see below)`.** The prover is installed
but died before it answered: the failure line says `could not start:` with its error and, when it
printed one, its last output (for example a `dyld:` line for a missing library). A copy that still
carries the browser's quarantine mark is killed by macOS at start: run `./install.sh` from the kit
again (see [Gatekeeper](#gatekeeper-unsigned-beta)), then `tools/macos-smoke.sh`.

**`zkminer benchmark` prints a `SIMULATED` table.** No prover was found in `~/.zkminer/provers`, so
nothing was proved. The table is CPU stand-ins, has no zkOP/s score and is not saved. Run
`./install.sh` from the kit.

**`install.sh --warm` says the warm-up proof failed.** The kit is installed; the prover could not
prove on this Mac. Run `tools/macos-smoke.sh` as above.
<!-- kit:sp1 -->

**SP1 jobs are not proven although you turned SP1 on.** Run `tools/macos-smoke.sh --sp1` from the
kit folder. It checks the SP1 worker and server like the RISC Zero ones (the same exit statuses),
then runs the SP1 worker's own benchmark on the GPU with SP1 turned on for that run: the programs
`zkminer benchmark` proves for SP1, each proved and verified. It needs at least 24 GB of RAM and
nothing else heavy on the GPU meanwhile (stop `zkminer run` first). Exit 7 means SP1's Groth16
circuit is missing (`./install.sh --with-sp1-groth16`). The same applies when `zkminer benchmark` says
`BENCHMARK FAILED` for `sp1:metal:0`: as for RISC Zero, nothing was saved or used for pricing. A
benchmark is refused while `SP1_METAL_HYBRID` is set (unset it).
<!-- /kit:sp1 -->

## Gatekeeper (unsigned beta)

When a browser downloads the tarball, macOS marks it with the `com.apple.quarantine` attribute, and
`tar` passes that mark on to every extracted file. Gatekeeper then blocks an unsigned program with
"“zkminer” Not Opened" ("Apple could not verify ... is free of malware").

- **Using `install.sh`:** nothing else to do. The installed copies have no quarantine mark.
  `install.sh` itself runs because the shell reads it.
- **Running a file from the kit directly**, or installing by hand:

<!-- kit:no-sp1 -->
  ```sh
  xattr -d com.apple.quarantine ./zkminer ./provers/zkminer-prove-risc0-metal \
    ./provers/zkminer-prove-risc0-cpu
  # or the whole kit:
  xattr -dr com.apple.quarantine zkminer-<version>-macos-arm64
  ```
<!-- /kit:no-sp1 -->
<!-- kit:sp1 -->
  ```sh
  xattr -d com.apple.quarantine ./zkminer ./provers/zkminer-prove-risc0-metal \
    ./provers/zkminer-prove-risc0-cpu ./provers/zkminer-prove-sp1 ./provers/sp1-gpu-server-metal
  # or the whole kit:
  xattr -dr com.apple.quarantine zkminer-<version>-macos-arm64
  ```

  A copy of `sp1-gpu-server-metal` that still has the mark is killed by macOS the moment it starts,
  with no message. The SP1 worker copies the server beside it to `~/.sp1/bin` when the two differ,
  and the copy keeps the mark; `install.sh` puts a cleared copy there.
<!-- /kit:sp1 -->

- **If macOS has already blocked a program:** open System Settings → Privacy & Security. Under
  Security it lists "“zkminer-prove-risc0-metal” was blocked ...". Click **Open Anyway**, confirm
  with your password or Touch ID, and run the program again. (Since macOS 15 the old Control-click
  → Open shortcut no longer works for this.)
- **Downloading with `curl -LO`** sets no quarantine mark.
- **Over SSH, or in any shell outside a desktop session:** a quarantined program from the kit
  hangs before it starts and prints nothing. Gatekeeper blocks it, and there is no window to say so.
  Press Ctrl-C, then run `./install.sh` (it runs, because the shell reads it) and use the installed
  copies, or clear the mark with `xattr -d com.apple.quarantine <file>`. `tools/macos-smoke.sh`
  checks for the mark first and stops with exit 8 instead of hanging.

Check that a file is clear with `xattr -l <file>`: no `com.apple.quarantine` line should be listed.

## Uninstall

Stop `zkminer run` first, then run `./install.sh --uninstall` **from the newest kit you installed**:
it removes the files listed in `~/.zkminer/install-manifest` and every file a kit of this beta
installs, so an install made by an older kit goes too. An older kit's `--uninstall` does not know
the files newer kits add. Use `--prefix DIR` as for the install.

<!-- kit:sp1 -->
`./install.sh --uninstall` also removes the SP1 worker and server (`~/.sp1/bin/sp1-gpu-server-metal`
too). SP1's Groth16 circuit (`~/.sp1/circuits`, 8.4 GB plus the 1.5 GB copy) stays; delete it by
hand if you want it gone.

<!-- /kit:sp1 -->
`./install.sh --uninstall` removes the CLI, the prover and any archives it installed. Your config,
keys, the Groth16 component (`~/.risc0`), the compiled-pipeline cache
(`~/Library/Caches/com.risczero.RISC-Zero.risc0`) and the prover's segment folder
(`~/.zkminer/risc0-segments`) stay. The segment folder holds temporary proof files while a proof
runs; it is normally empty, but a prover that was killed can leave files there. Delete any of these
by hand if you want them gone (the segment folder only while the miner is not running).

## Files

<!-- kit:sp1 -->
| file | |
|---|---|
| `provers/zkminer-prove-sp1` | the SP1 worker (on by default only on M5 Max Macs with 36 GB or more, see [SP1 on Metal](#sp1-on-metal)) |
| `provers/sp1-gpu-server-metal` | its Metal server (hemilabs SP1 fork, `BUILDINFO` `sp1_rev`) |
| `tools/sp1-groth16.sh`, `tools/sp1-groth16.sha256` | installs SP1's Groth16 circuit and checks it against its pinned SHA-256s (`install.sh --with-sp1-groth16`) |
| `BUILDINFO`, its `sp1` lines | `sp1=yes`; the SP1 revision (`sp1_rev`), SDK version, server build, `sp1_metal_default=m5max-36gb` (SP1 on Metal on by default on M5 Max Macs with 36 GB or more only), the circuit version and URL |

and:

<!-- /kit:sp1 -->
| file | |
|---|---|
| `zkminer` | the CLI |
| `provers/zkminer-prove-risc0-metal` | the Metal prover |
| `provers/zkminer-prove-risc0-cpu` | the CPU unit of the RISC Zero Keccak STARK proof systems (`risczero.keccak-stark.v1.r2`, `risczero.groth16+keccak-stark.v1.r2`): it re-proves each of their GPU proofs on the CPU (the Metal prover does not run that stage); without it the miner claims none of their jobs |
| `metal-aot/` | empty in this beta (no offline GPU pipeline archives; a kit with archives has them here, with `manifest.jsonl` and `SHA256SUMS`) |
| `install.sh`, `tools/` | the installer, its archive helper, and `macos-smoke.sh` (checks that the prover starts, shows your GPU, and makes and verifies one small proof; run it from the kit folder **after** `./install.sh --with-groth16`: `tools/macos-smoke.sh`. It uses the installed copies, because the kit's own files keep the browser's quarantine flag; before installing it stops with exit 8 "quarantined", or exit 9 if an older build is still installed, and launches nothing) |
| `BUILDINFO` | version, commit, risc0 revision, minimum macOS, Metal compiler, archive families, the Groth16 pin |
| `SHA256SUMS` | checksums of every file in the kit |
