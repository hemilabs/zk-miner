# zkminer

Multi-zkVM, multi-GPU-vendor ZK proof generator for Hemi's ZK proving marketplace
(HemiProve).

zkminer watches the marketplace for open proving jobs, estimates whether each one is
worth taking, claims the ones that are, generates the proof on a local GPU, and submits
it on-chain. Proving runs in separate worker processes — one per GPU — so a wedged or
OOM-killed prover can't take the miner down with it.

Backends: **RISC Zero** (CUDA, ROCm, Intel, and Metal on Apple Silicon Macs) and **SP1**.
**OpenVM** is experimental: its worker builds and starts, but the miner claims no OpenVM job
unless `ZKMINER_ENABLE_OPENVM=1` is set, so leave `zkminer-prove-openvm` out of an install.
`zkminer doctor` shows, card by card, what this host can prove, and why not.

## Requirements

To run (a release, or a build of your own):

| | |
|---|---|
| CPU | x86-64-v3 with ADX: the binaries are built with `-C target-cpu=x86-64-v3 -C target-feature=+adx` (`Dockerfile.build`, `build-windows.yml`); Apple Silicon on a Mac |
| OS | Linux with glibc 2.35 or later (Ubuntu 22.04's, which the release is built on), Windows x86-64, or macOS on Apple Silicon ([macOS](#macos-apple-silicon-metal)) |
| RAM | The miner starts a proof only when the host has room for it, beside a 3 GiB reserve for everything else. Until a card's proofs have been measured it charges, per proof in flight, 6 GiB for RISC Zero and 18 GiB for SP1 on Linux; on Windows 8 GiB for RISC Zero (10 GiB where the workers keep the Groth16 key pinned) and 40 GiB for SP1, plus 30 GiB and 64 GiB of commit (RAM plus page file). A RISC Zero job's measurement before the claim is charged 8 GiB; SP1's one-time warm-up peaks at 15 GiB, and its Groth16 helper at 16 GiB (`crates/zkminer-prover/src/memory.rs`). A proof that does not fit waits until enough is free. On Linux a figure larger than the host can admit is cut to what it can (three quarters of its RAM less 3 GiB), as the worker's memory ceiling ends a proof that takes more; on Windows nothing would stop such a proof, so a zkVM whose proofs take more RAM than that (SP1 on a PC with less than about 57 GiB of RAM), or commit more than the PC can ever commit, is not claimed there at all (see the Windows notes below). A job that would wait behind a running proof is claimed only if it fits in what is free now plus what the miner's running proofs and idle workers hold (read per worker; one whose memory cannot be read, because its cgroup is not the miner's, counts as giving nothing back). A job already claimed whose memory another program holds (a game, a VM) waits for it as long as its window still covers its proof, then is released (no mark on its submitter); only a job with no estimate waits a minute |
| Disk | About 20 GB free for the first run: RISC Zero's Groth16 component (a 2.6 GB download, 6.5 GB installed) and SP1's Groth16 circuit (~8 GB), besides the binaries and caches |
| NVIDIA | The driver only. The provers are built with CUDA 12.8 (the Linux SP1 server with 12.9), which any driver for CUDA 12 runs (525 or newer); an RTX 50 series (Blackwell) card needs 570 or newer |
| AMD | The driver only: on Linux the kernel's amdgpu, on Windows AMD's Adrenalin driver (the minimum version has not been measured yet) |
| Intel | The driver only: on Linux the kernel's i915 (Arc A) or xe (Arc B) with Intel's compute runtime, which the release ships; on Windows Intel's Arc driver (the minimum version has not been measured yet) |

`zkminer doctor` checks the parts it can on the host itself: the cards and their workers, disk space
and, on Windows, commit.

On Windows every zk-miner program asks, in the manifest it embeds, to run with UTF-8 as its code
page and with long paths. Windows 10 version 1903 and later honour the first: the GPU runtimes and
the zkVMs' native code then read a path with letters outside ASCII (a profile such as
`C:\Users\José`) as it is written. On an older Windows such a profile stops every RISC Zero
Groth16 wrap, so RISC Zero declines its warm-up, naming the path, and claims nothing;
`zkminer doctor`'s "code page" line says so too. The temporary and cache directories a
Low-integrity worker is given (below `%LOCALAPPDATA%\zkminer\worker`) are named to it by their
short (8.3) name in such a profile, where the volume has short names, as a GPU runtime's own
compiler may not honour the code page. Long paths
(260 characters or more, as a configured `[retention] segment_dir` or store root can be) work only
where an administrator has turned on Windows' `LongPathsEnabled` policy (the DWORD
`LongPathsEnabled = 1` under `HKLM\SYSTEM\CurrentControlSet\Control\FileSystem`, then a restart).
The miner does not change it; `zkminer doctor`'s "long paths" line reports it.

To build from source:

| | |
|---|---|
| Rust | 1.97.1 (pinned in `rust-toolchain.toml`) |
| RISC Zero toolchain | `rzup`'s Rust toolchain, see below — required to build the guests (on Linux and macOS; Windows builds take them prebuilt). Proving does not need `rzup` |
| CUDA | toolkit with `nvcc` (12.8–13.x tested) for NVIDIA workers |
| ROCm | for AMD workers, a different one per component (below). Only a source build needs ROCm: a release ships the HIP runtime each prover loads |
| Metal | macOS on Apple Silicon: the Metal shader compiler (`xcrun --sdk macosx metal`), see [macOS](#macos-apple-silicon-metal) |
| oneAPI | DPC++/C++ compiler `icpx` (2026.0 tested) and `ocloc` (the `intel-ocloc` package, the same version as the installed compute runtime) for Intel workers; at run time the Level Zero loader, the compute runtime and `intel-ocloc` |
| Build deps | `build-essential cmake pkg-config protobuf-compiler libclang-dev` (+ `libhipcub-dev librocthrust-dev` for ROCm) |
| Foundry | `anvil`, for the localnet tests ([Testing](#testing)) |

The AMD toolchains the release builds with, each validated on the card it was measured on:

| component | Linux | Windows |
|---|---|---|
| RISC Zero prover (`zkminer-prove-risc0-rocm`) | ROCm 7.1, its clang rebuilt with one compile-time fix (`scripts/ci/build-rocm71-clang.sh`); with ROCm 10.1's compiler one of its kernels cannot launch on a card without PCIe atomics | AMD HIP SDK 7.2 |
| SP1 server (`sp1-gpu-server-hip`) | ROCm 7.2 or newer (the release uses AMD's ROCm 10.1); built with 7.1, its proofs fail verification | AMD HIP SDK 7.2 |

### RISC Zero toolchain (easy to miss)

Building needs `rzup`'s Rust toolchain for the guest ELFs (without it, cargo build fails). Install
it the way the release builds do (`Dockerfile.build`, `scripts/ci/macos-toolchains.sh`): `rzup`
built from the hemilabs/risc0 commit this tree pins, with that commit's own lockfile, and then the
guest toolchain version the release is built with. From the repository root:

```bash
RISC0_REV=$(sed -n 's/^risc0-zkvm = { git = "https:\/\/github.com\/hemilabs\/risc0", rev = "\([0-9a-f]*\)" }.*/\1/p' Cargo.toml)
RZUP_RUST_VERSION=$(sed -n 's/^ARG RZUP_RUST_VERSION=//p' Dockerfile.build)
echo "rzup from hemilabs/risc0 $RISC0_REV, guest Rust $RZUP_RUST_VERSION"
cargo install --locked --git https://github.com/hemilabs/risc0 --rev "$RISC0_REV" \
    --no-default-features --features cli,install --root "$HOME/.risc0" rzup
export PATH="$HOME/.risc0/bin:$PATH"
rzup install rust "$RZUP_RUST_VERSION"
rzup default rust "$RZUP_RUST_VERSION"
```

The `echo` must show a 40-digit commit and a version (1.97.0 today, the version the benchmark
guests were built and measured with); stop if either is empty. Do not use RISC Zero's one-line
installer (its install script fetched from their site and piped into a shell) on the machine that
will hold the key: it runs whatever that URL serves at that moment as your user, and installs
upstream's `rzup` and its latest toolchain, not the ones this tree is built and tested with.

Running needs RISC Zero's `risc0-groth16` component, version 0.3.0 for risc0 3.2 (the Groth16
proving key of the 2026-12-01.1 setup; 6.5 GB installed), but not `rzup`: the risc0 worker installs
it in its one-time setup, before the miner claims any risc0 job, when
`~/.risc0/extensions/v0.3.0-risc0-groth16` (or `RISC0_GROTH16_DIR`) does not hold it. It downloads
the 2.6 GB archive rzup itself uses from RISC Zero's artifact store and checks its SHA-256
(`crates/zkminer-prove-risc0/src/groth16_component.rs`). The verified download is kept until the
install is in place, so an attempt that fails after it (too little disk to unpack 5.8 GB beside it)
unpacks the kept copy next time; on Windows the install works in `~/.risc0/tmp/zkminer-install`,
which no Low-integrity process can open. `rzup install risc0-groth16` installs the same files.
risc0 3.2 refuses the 3.1 and 3.0 components (`v0.2.0-risc0-groth16`, `v0.1.0-risc0-groth16`),
which can be deleted. Then every risc0 GPU card (CUDA, ROCm, Intel; the GPU of a Mac) proves one
small Groth16 receipt and verifies it, holding its card only for that proof, so a card or a host that
cannot wrap is found before the miner claims a risc0 job, not by a claimed job's failure. A CUDA or
ROCm card whose proof fails gets no risc0 job; it is tried again with a fresh worker later.

### risc0 3.2 and the on-chain verifier

zk-miner builds against risc0 **3.2** (risc0-zkvm 3.2.0, risc0-groth16 3.0.7,
risc0-circuit-recursion 4.2.0; the GHSA-2hwm-f3w3-mqh4 fix, which changed the control root, the
Groth16 verifier parameters and the Keccak identity stage's control ID and root). Its Groth16 seals
carry the selector `0x2f34b762` and go on chain as risc0-ethereum-contracts 3.2.0's `encode_seal`
makes them: 260 bytes, the selector then the 256-byte proof. Only a risc0-ethereum v3.2.0
`RiscZeroGroth16Verifier` (`SELECTOR()` `0x2f34b762`) accepts them, and it accepts no receipt of
risc0 3.1 (`0xe71e6620`) or 3.0 (`0x73c457ba`); zkminer refuses to claim risc0 jobs with an older
selector (`prover.risc0_groth16_selector` left over in an old config: remove it). On Hemi testnet
(743111), the HemiProve deployment of 2026-11-16 routes `risczero.groth16.v1` to a risc0-ethereum
v3.2.0 verifier and the two `.r2` Keccak STARK ids to the risc0 3.2 Keccak STARK verifier, all
deployed on 2026-12-16 and switched in on 2026-12-17; `crates/zkminer-chain/src/deployment.rs` pins
them. A zkminer older than risc0 3.2 proves receipts those verifiers reject, so it cannot fulfil
RISC Zero jobs there. A risc0-zkvm 3.1 or 3.0 worker is refused at the
handshake (protocol 21 and later; this build's is 22), and a guest built with risc0-zkvm older than 3.2 that needs two or more
keccak batches cannot be proven (its requester rebuilds it with 3.2.0).

On macOS the Groth16 wrap runs natively on the Metal GPU (no Docker, no x86 host). risc0 falls back
to its Docker prover only if Metal is unavailable or one of `RISC0_METAL=0`,
`RISC0_METAL_SKIP=groth16` or `RISC0_GROTH16_METAL_PROVER=docker` is set: do not set them.

Before claiming any risc0 job, `zkminer run` checks the chain end to end: the adapter and verifier
code against their pins, `SELECTOR()` against the build's selector, and an `eth_call` of
`Registry.verifyProof` with a known-good risc0 3.2 receipt of the fibonacci guest
(`zkminer_chain::deployment::risc0_preflight`; `ZKMINER_SKIP_RISC0_RECEIPT_PREFLIGHT=1` skips that
call).

Workers and the CLI must come from the same tree: the CLI refuses a worker with another protocol
version or another risc0 (`risc0-zkvm 3.1.x`, `3.0.x`) at the handshake.

## Build

```bash
cargo build --release -p zkminer-cli        # the CLI; no GPU toolchain needed
```

A miner that serves witness jobs (`[witness] enabled`) also runs four binaries from the CLI's own
directory (`target/release` here): the sandbox probe its self-test runs, the builder and broker
sandboxes, and the risc0 CPU worker that executes requesters' guests. Each is built on its own, so
no feature of one reaches another:

```bash
cargo build --release -p zkminer-witness-sandbox --bin zkminer-witness-sandbox-probe
cargo build --release -p zkminer-witness-builder --bin zkminer-witness-builder
cargo build --release -p zkminer-witness-broker --bin zkminer-witness-broker
env NVCC=off HIPCC=off cargo build --release -p zkminer-prove-risc0 --features cpu \
    --bin zkminer-prove-risc0-cpu
```

On Windows the probe is `zkminer-witness-winsandbox-probe`, and all four run in AppContainers that
may read their own program file and system DLLs (and what is granted to their role, such as the
broker's config and spool), so they must link the C runtime statically
(the miner refuses to start one that imports a DLL from its own directory). In PowerShell:

```powershell
$env:RUSTFLAGS = "-C target-feature=+crt-static"
cargo build --release -p zkminer-witness-winsandbox --bin zkminer-witness-winsandbox-probe
cargo build --release -p zkminer-witness-builder --bin zkminer-witness-builder
cargo build --release -p zkminer-witness-broker --bin zkminer-witness-broker
$env:NVCC = "off"; $env:HIPCC = "off"
# rzup does not run on Windows: the guests come prebuilt (built on Linux, as CI's risc0-guests job does).
$env:ZKMINER_RISC0_GUESTS_DIR = "C:\path\to\risc0-guests"
cargo build --release -p zkminer-prove-risc0 --features cpu --bin zkminer-prove-risc0-cpu
Remove-Item Env:RUSTFLAGS, Env:NVCC, Env:HIPCC   # not for the GPU workers below
```

A miner that also serves `sp1.groth16.v1` witness jobs runs the SP1 worker in its sandboxed execute
mode (`zkminer-prove-sp1 --witness-execute`): `[witness] sp1_execute_binary` (default
`zkminer-prove-sp1` beside zkminer) and `[witness] sp1_execute_memory_bytes` (default 16 GiB). The
simulation gives a guest what that cap holds beside SP1's ~7 GiB trace ring (9 GiB at the
default), or the SP1 prove workers' own limit (up to 24 GiB) when that is less; a guest needing
more is declined as a guest failure, the caller's. The whole cap is charged to the host-RAM ledger,
so it can be at most what one proof may budget on the host, about min(0.75 x RAM - 3 GiB, RAM -
6 GiB): about 20.5 GiB on a 32 GB host (guests up to about 13.5 GiB), 14.5 GiB on 24 GB, 8.5 GiB on
16 GB (below the default: lower it there). A larger cap skips every SP1 witness job, and the miner
warns at start naming the figure that fits. Serving every guest the prove workers accept (their
limit plus 7 GiB, 31 GiB) needs about 48 GB of RAM or more. It
is the SP1 GPU worker itself, built as for proving; on Windows with `-C target-feature=+crt-static`
too (CI's release does), since its execute runs in an AppContainer. Without one that passes its
checks, SP1 witness jobs are not served (risc0 ones are).

See [docs/witness-construction-jobs.md](docs/witness-construction-jobs.md) §10.5 for the Windows
sandbox and its self-test (`zkminer witness self-test`). The Windows sandbox needs Windows 10 22H2
or Windows 11 22H2 with the September 2023 update, or later: it measures the memory each sandboxed
process holds in shared sections against that process's cap, and an older Windows does not report
it. There the self-test fails, naming this, and witness jobs are not served.

GPU prover workers are separate binaries, built with the toolchain for their vendor:

```bash
# NVIDIA. NVCC/HIPCC must be set explicitly: sppark's build.rs resolves them with
# which::which(), not PATH. Set the other to "off" so it isn't auto-detected.
env NVCC=/usr/local/cuda/bin/nvcc HIPCC=off \
    NVCC_APPEND_FLAGS="--expt-relaxed-constexpr -gencode arch=compute_120,code=sm_120" \
    cargo build --release -p zkminer-prove-risc0 --features cuda \
                --bin zkminer-prove-risc0-cuda --target-dir target/release-cuda

# AMD. Use a SEPARATE --target-dir from the CUDA build to avoid lock contention.
env HIPCC=/opt/rocm/bin/hipcc NVCC=off RISC0_HIP_ARCH="gfx1100" \
    cargo build --release -p zkminer-prove-risc0 --features rocm \
                --bin zkminer-prove-risc0-rocm --target-dir target/release-rocm

# Intel (Arc / Data Center GPUs, through SYCL on Level Zero). Source oneAPI first; name your
# cards' ahead-of-time targets (intel_gpu_bmg_g21 = Arc B580/B570, intel_gpu_bmg_g31 = Arc Pro
# B60/B70; the default adds spir64 and a second, slower build for others).
source /opt/intel/oneapi/setvars.sh
env NVCC=off HIPCC=off RISC0_INTEL_SYCL_TARGETS=intel_gpu_bmg_g21 \
    cargo build --release -j 4 -p zkminer-prove-risc0 --features intel \
                --bin zkminer-prove-risc0-intel --target-dir target/release-intel
scripts/stage-intel-worker-libs.sh target/release-intel/release/zkminer-prove-risc0-intel
```

The Intel build takes 1–2 hours the first time (the kernels are compiled ahead of time with
`ocloc`) and needs about 11 GB of RAM at `-j 4`. `scripts/stage-intel-worker-libs.sh` copies the
libraries the worker needs and the system lacks (the risc0 kernel libraries the build leaves in
its target dir, and oneAPI's SYCL runtime) into `zkminer-intel/lib/` beside the binary, which the
binary looks in first; it then runs without `LD_LIBRARY_PATH`.

Each `-gencode` adds a GPU family the worker can run on, so name your card's:
`nvidia-smi --query-gpu=compute_cap --format=csv,noheader` prints it (`8.9` is
`-gencode arch=compute_89,code=sm_89`). The miner reads which families a worker binary carries (for
SP1, its `sp1-gpu-server`) and will not start it on a card that has none of them, logging why. The
release builds these (`Dockerfile.build`, `cook-cuda`; the same in `build-windows.yml`):

```bash
NVCC_APPEND_FLAGS="-gencode arch=compute_75,code=sm_75 -gencode arch=compute_80,code=sm_80 \
    -gencode arch=compute_86,code=sm_86 -gencode arch=compute_89,code=sm_89 \
    -gencode arch=compute_90,code=sm_90 -gencode arch=compute_100,code=sm_100 \
    -gencode arch=compute_120,code=[sm_120,compute_120]"
RISC0_HIP_ARCH=gfx1030,gfx1100,gfx1101,gfx1102,gfx1200,gfx1201   # AMD: RX 6800/6900/6950, 7900, 7800/7700, 7600, 9060, 9070
RISC0_INTEL_SYCL_TARGETS=intel_gpu_bmg_g21,intel_gpu_bmg_g31,intel_gpu_acm_g10,spir64   # Intel: B580/B570, Pro B60/B70, A770/A750/A580, SPIR-V for others
```

Each target lengthens the build, so a build for your own cards names only theirs.

Never set `RISC0_SKIP_BUILD=1` — it produces empty guest ELF stubs, and every
benchmark then silently reports zero work.

`make` wraps portable Docker builds (Linux, and the Windows CLI cross-compiled):
`make cli | cli-windows | witness | cuda | rocm | sp1 | openvm | all`, plus `make test`,
`test-integration`, `e2e`, `clean`, `distclean` and `help`. There is no Intel target: build the
Intel worker as above.
On a Mac, `make -f Makefile.mac` builds, tests and installs the Metal worker natively, see
[macOS](#macos-apple-silicon-metal).

## Install the workers

The miner looks for each worker binary under its exact name, in this order: the path
`[prover] worker_binaries` gives for its backend (e.g. `worker_binaries = { sp1 = "/opt/zkminer/zkminer-prove-sp1" }`),
then the directories in `[prover] worker_search_paths`, then `~/.zkminer/provers/`, then the
directory `zkminer` itself is in, then `PATH`; the first found is used. **A backend with no binary
is skipped without an error**: `zkminer doctor` (and `zkminer run`'s startup table) says, card by
card, which worker is missing and where it looked.

A worker is used only when no other user of the host could have put it there or could swap it.
Empty and relative `PATH` entries (the directory the miner was started from) are not searched at
all. On Linux and macOS a worker found on `PATH`, the directory it is in and every directory above
it must be owned by root or by the miner's user and writable by no one else (not by their group
either; a sticky directory such as `/tmp` is fine above, never as the `PATH` directory itself);
`zkminer doctor` checks the other places. On Windows every program the miner starts is held to
the rule, wherever it was found (`worker_binaries`, `worker_search_paths`, `~/.zkminer/provers`,
beside `zkminer`, `PATH`, `ZKMINER_RISC0_PQ_UNIT`, the witness binaries, and an SP1 worker's
`sp1-gpu-server` builds, helpers and `-lib` folders beside it and in `~/.sp1/bin`), once per run
before it first starts: the file, the libraries beside it, its directory and every directory above
must be owned by this account, SYSTEM, Administrators or TrustedInstaller; no one else may write
the file, its libraries or its directory, rename or delete a directory above, or point a link on
the way (a junction, a symbolic link, a mount point) somewhere else; and none of them may carry a
Low integrity label, which lets every Low-integrity process of this account (a worker that ran a
requester's guest among them) change it. A program on a network drive is refused too. One that
fails this is not started, with `PAGE: WORKER-REPLACEABLE` (once per program) naming the path,
what is wrong and the command that mends it; its backend then has no worker, before anything is
claimed, and a lock already held for it waits for one as for any backend that cannot run here. The profile passes (the
layout below); a folder made at the root of another drive (`D:\zk`) does not, as it inherits
Modify for Authenticated Users from the drive: install the workers below your profile, or in
`C:\Program Files\zkminer` for a service. Nor does a folder a sync client keeps in step with an
online account (OneDrive, a SharePoint or Teams library): whoever can change that account's files
has the client write them on this PC, as you. OneDrive often holds the Desktop and Documents, so
on Windows unzip the release to a local folder only you can change, such as
`%LOCALAPPDATA%\Programs\zkminer`, and run `zkminer.exe` from there. `zkminer doctor` reports the
same, in the same words, under "who can replace the miner".

The tools the miner and its workers start on Windows are found the same way, never by name
alone: `nvidia-smi` is run from the Windows system directory, where NVIDIA's driver installs it
(a copy elsewhere on `PATH` is used only where the system directory has none and only if it
passes the check above; one that does not is named in a warning, and the NVIDIA cards are then
not seen), Windows PowerShell from its own place in the system directory, and `docker` (the CPU
build's Groth16 wrap) from `PATH` under the same check. The miner and every worker look for a
library they load by name only beside themselves and in System32, never in their current
directory or a `PATH` directory (the GPU drivers' NVML, Level Zero, IGCL and ADLX libraries are
taken from System32), and `sp1-gpu-server` is given a `PATH` of its own folders and the system's,
not yours: a program or library of the same name in a `PATH` directory someone else can write is
never what runs.

```
~/.zkminer/provers/
├── zkminer-prove-risc0-cuda
├── zkminer-prove-risc0-rocm
├── zkminer-rocm/               (ROCm 7.1's HIP runtime, which the risc0 AMD prover loads)
├── zkminer-prove-risc0-intel
├── zkminer-prove-risc0-metal    (macOS, Apple Silicon)
├── zkminer-intel/              (the Intel provers' libraries and Intel's compute runtime)
├── zkminer-prove-sp1
├── sp1-gpu-server
├── sp1-gpu-server-hip
├── sp1-gpu-server-hip-lib/    (ROCm 10.1's HIP runtime, which SP1's AMD server loads)
├── sp1-gpu-server-sycl
├── sp1-gpu-server-sycl-lib -> zkminer-intel/lib
├── libcudart.so.12
├── libcudart.so.12.LICENSE.txt
└── zkminer-prove-openvm          (experimental, not mined: leave it out)
```

**From a release**, put the single-file provers there and unpack the AMD or Intel tarball into the
same directory (`tar --zstd -xf zkminer-provers-amd-linux-x86_64.tar.zst -C ~/.zkminer/provers`).
`zkminer` goes in a directory of its own that holds programs only (`~/.zkminer/bin/`, or a
directory on your `PATH` such as `/usr/local/bin`), with the four witness binaries beside it:
`zkminer-witness-sandbox-probe`, `zkminer-witness-builder`, `zkminer-witness-broker` and
`zkminer-prove-risc0-cpu` (and `zkminer-prove-sp1` again, for SP1 witness jobs). A miner serving
witness jobs looks for them in its own directory, and without them serves none, saying which is
missing. Replace them together with `zkminer` when you upgrade: a `zkminer-witness-broker` of
another build fails its self-test, and no witness job is served until it is the miner's own
(`PAGE: WITNESS-DISABLED` says so).

**Keep programs and secrets apart (Linux).** `~/.zkminer` itself holds the miner's own files (the
key file, `config.toml`, `.env`, the lock journal, the logs). A worker that has run a requester's
guest is confined, but it may still read the system's directories (`/usr` and `/opt`, whole), the
directories on `LD_LIBRARY_PATH` and, of the directory its own binary is in, what a release ships
beside a worker: the worker and SP1 server binaries, shared libraries (`lib*.so*`) and their
licence files by name, and the runtime directories (`zkminer-rocm/`, `zkminer-intel/`, `cuda12/`,
a server's `-lib/`) with everything in them. Never that directory as a whole, and nothing of the
miner's there; `zkminer-prove-risc0-cpu` and `zkminer-prove-sp1` are workers too. So:

- workers in `~/.zkminer/provers/`, `zkminer` and the witness binaries in a directory like
  `~/.zkminer/bin/`, and nothing else in either;
- the key file, `.env` and a config whose RPC URLs carry a provider's key never below `/opt` or
  `/usr`, not even beside an install there, never in a directory on `LD_LIBRARY_PATH`, never
  inside one of those runtime directories and never under a library's name: keep them in
  `~/.zkminer` (a systemd unit's key in `/etc/zkminer/env`, which no worker reads).

The miner checks this when it starts: if the key file, `.env`, such a config or a key file of the
witness broker lies where a worker reads, it logs `PAGE: SECRETS-IN-WORKER-REACH`, naming the
file, the path that reaches it and the move that takes it out of reach, and starts no worker
until that is done and the miner restarted. Until then it proves and claims nothing: each lock
it already holds waits (`PAGE: BACKEND-UNAVAILABLE`) and, unless the miner is restarted with the
move done before then, is released at its release point, at the release penalty. The same holds
for a refused directory (`PAGE: WORKER-WRITABLE-DIR`) and, for that worker, a refused default
cache. So act on that page at once; `zkminer doctor` reports the same without starting
anything, and is worth running before an upgrade. An install made as this README used to
describe, with `zkminer` and the witness binaries in `~/.zkminer` itself, beside the key file,
still starts its workers: they read none of the miner's files there. (That holds for the workers
of this release only, and the miner starts no other: one built for another protocol version is
refused, see "Rebuild every worker with the miner" below.) `~/.zkminer/bin/` is still the better
place for them.

An account whose home directory is itself below `/opt` or `/usr` (a service account in
`/opt/zkminer`, say) has all of `~/.zkminer` within every worker's reach. The page then says so,
and names what works there: the key file in `/etc/zkminer` (which no worker reads) or in a
directory outside, such as `/var/lib/zkminer`, or another home directory for the account.

The same goes for a directory you name for workers to write in (`[retention] segment_dir`,
`SP1_GROTH16_QUEUE_DIR`, `RISC0_G16_CACHE_DIR`, `SYCL_CACHE_DIR`, `NEO_CACHE_DIR`,
`XDG_CACHE_HOME`): give each a directory of its own, since a worker may write everything below
it. One that is, or holds, your home directory, `~/.zkminer`, `/tmp` or a directory on `PATH`, or
that lies in a directory programs or libraries are loaded from (`~/.zkminer/provers`,
`~/.zkminer/bin`, `~/.sp1`, `/usr`), is refused at start with `PAGE: WORKER-WRITABLE-DIR`, which
names the setting and the reason, and no worker starts until it is changed (`zkminer doctor`
reports it too). A new directory of its own inside `~/.zkminer` is fine. On Windows an
`SP1_GROTH16_QUEUE_DIR` that another account of the PC can write (a folder made below `C:\` or
`C:\ProgramData` lets other users add to it), or that is a link, stops `zkminer run` at start
with the `icacls` line that makes it yours alone: whoever can hold a slot file there stops every
SP1 final wrap. Leave it unset unless you need it; the miner's own `~/.zkminer\locks` is used then.
Neither it nor `[retention] segment_dir` may be inside a OneDrive (or other cloud-synced) folder:
what workers write there would be uploaded, so `zkminer run` refuses it at start; choose a local
folder. With locks on record such a start does not exit: it pages `CONFIG-REFUSED`, drives the
locks it holds and takes no new claim (with the queue refused, it starts no SP1 worker, so held
SP1 locks are released at their release point). `zkminer doctor` fails on each of these, and
`zkminer stop --keep-locks` refuses to keep locks while the next start would refuse one (checked
with this console's `SP1_GROTH16_QUEUE_DIR`; a service's own environment may differ).
The same holds for the witness broker's `spool_dir`: one other accounts can add to switches
witness serving off with that line; `%LOCALAPPDATA%\zkminer-broker\spool`, which the miner makes
yours alone, is a good place. A cache directory you
did not name is kept below `~/.cache`; where that is no place for a worker to write (a home
directory below `/usr`, or one on `LD_LIBRARY_PATH`), the worker that keeps it (the risc0 CUDA
or Intel worker) refuses it and runs no guest, and the same page names the variable to set
(`RISC0_G16_CACHE_DIR`, `SYCL_CACHE_DIR`, `NEO_CACHE_DIR`); the other workers start.

`zkminer-prove-risc0-cpu` is also the CPU unit of the RISC Zero Keccak STARK proof systems
(`risczero.keccak-stark.v1.r2`, `risczero.groth16+keccak-stark.v1.r2`): it re-proves each of their GPU
proofs with the Keccak identity stage. The miner looks for it in `~/.zkminer/provers/` and then beside
`zkminer` (`ZKMINER_RISC0_PQ_UNIT` names one outright), checks it was built with this `zkminer`, and
claims no job of either proof system without it. It re-proves one job at a time: a job waits its
turn, and for the 4 GiB of host memory the unit is charged, without spending its own time limit
(at least 10 minutes, or twice what the claim gate reserves for the re-proof on this machine's
cores where that is more); only the job's deadline ends the wait. Each
prover carries the GPU runtime it loads, so a host needs only its GPU's driver: NVIDIA's driver for
RTX cards, and for AMD (Radeon RX 6800/6900/6950, 7000 and 9000) and Intel (Arc A and B) cards just
the kernel driver every distribution ships (amdgpu; i915 for Arc A, xe for Arc B): no CUDA toolkit, ROCm or
oneAPI install, and a ROCm the distribution has is not used. A miner run outside a desktop session
(a systemd unit, SSH) needs its user in the `render` group for AMD and Intel cards
(`sudo usermod -aG render $USER`). Run it as such a user, not as root: its workers drop every
capability, but as uid 0 they could still read root's files after an executor escape, so a run as
root on a bare host logs `PAGE: RUNNING-AS-ROOT` and `zkminer doctor` warns of it (only the
dashboard's GPU tuning needs root). The release workflow checks all of this on real GPUs before it
publishes (`.github/workflows/release.yml`).

**SP1** needs three more things, all handled for you:

- `sp1-gpu-server` ships beside `zkminer-prove-sp1`, built from the same hemilabs/sp1 commit as
  the worker. The worker installs it as `~/.sp1/bin/sp1-gpu-server`, where the SP1 SDK runs it
  from. Keep it beside the real binary, not a wrapper script. With no server there the worker declines
  SP1, and with one of another SP1 version it starts none, rather than let the SDK download
  upstream's (which lacks the fork's GPU fixes, and which the worker has no network to fetch).
  `ZKMINER_SP1_SERVER_INSTALL=0` leaves `~/.sp1/bin` alone, for a server you build yourself: build
  it from the hemilabs/sp1 commit `Cargo.toml` pins (the `rev` of `sp1-sdk`), with SP1's portable
  executor (`SP1_USE_PORTABLE_EXECUTOR=1`; the worker refuses a server built with the native x86-64
  one). Build it again when you upgrade the miner: the worker tells its server where to listen (a
  private directory on Linux, a pipe with a new random name at every start on Windows), and a
  server from an older commit, which would listen where it always did, is declined when the
  worker starts (`sp1-gpu-server --capabilities` must list `socket-from-env`), so SP1 is not
  offered until the server is replaced. On Windows the server runs with a `PATH` of its own
  folders and the system's, never yours (a helper or DLL of the same name in a `PATH` folder
  someone else can write would otherwise run as you): a server you build yourself that took its
  HIP or oneAPI DLLs from your `PATH` no longer finds them, and SP1 is declined. Put those DLLs
  beside the server or in `~/.sp1/bin/<name>-lib\` (`<name>` the server's file name without
  `.exe`), as the release does.
- `libcudart.so.12`, the CUDA 12 runtime `sp1-gpu-server` links, ships beside it too. The worker
  puts its own directory on the server's library path, so a host needs only the NVIDIA driver,
  whatever CUDA toolkit it has, or none. Without that file the worker looks for a CUDA 12 runtime
  elsewhere (`ZKMINER_SP1_CUDA_RUNTIME_DIR`, a CUDA 12 toolkit, pip's `nvidia-cuda-runtime-cu12`)
  and SP1 declines if there is none. It is NVIDIA's software, under NVIDIA's CUDA EULA rather
  than zkminer's license: see `libcudart.so.12.LICENSE.txt`.
- The Groth16 circuit artifacts (~8 GB, in `~/.sp1/circuits/groth16/`) are downloaded once, when
  the miner starts, before it claims any SP1 job; until then SP1 jobs are skipped. The 6.2 GB
  download must be exactly the pinned archive (its length and SHA-256, checked as it arrives), and
  it is kept until the install is in place: an attempt that fails after it (too little disk to
  unpack 8.4 GB beside it, a file held open) unpacks the kept copy next time instead of
  downloading again. A transfer that was cut is kept too, and the next attempt asks the server for
  only the rest (an HTTP range); the whole is still checked against the pin. On Windows the unpack uses the system's own `tar.exe` (Windows 10 version
  1803 or later), and the install works in `~/.sp1/circuits/groth16/.zkminer-install/`, which no
  Low-integrity process can open. A setup that fails (SP1's or RISC Zero's) is tried again a minute
  later, then twice as long each time: up to four hours apart for a cause that comes back until it is
  fixed (a download that does not match its pin, the unpack, disk space, a file held open, a path),
  at most 15 minutes for one that passes (the network, memory, a lock); a restart tries at once. The
  second failure in a row of the same kind is paged with what to do (`PAGE: SETUP-FAILING`). Final
  Groth16 proofs on one host take turns through lock files in `~/.zkminer/locks/` (hemilabs/sp1
  v6.8.1 and later).

The first job of an SP1 program this miner has not seen waits for one CPU set-up before it can be
claimed: the miner derives the verifying key of the program's ELF on a measure worker (SP1's
`setup`, minutes for a large guest) and measures and claims its jobs only when that key is the
job's `programId`. One program is set up at a time (witness jobs' set-ups included), on a measure
worker that no job of a program already set up is waiting for, or, once jobs have waited two
minutes, on the next worker free; the waiting job the miner would claim first goes next, and a
submitter gets a few new programs set up an hour. Meanwhile the job's row says "waiting its turn
for an SP1 program set-up", and when jobs have waited five minutes with no set-up able to run the
log says why (no host memory, every measure worker busy) and what to do. The keys are kept in
`~/.zkminer/sp1_vkeys.json`, so a restart does not repeat it; a new SP1 worker build does. So on a
first start, and after an upgrade that brings a new SP1 worker, the SP1 programs in use are set up
one after another before their jobs are claimed (a few minutes each), while RISC Zero jobs and
SP1 jobs of programs already set up are measured and claimed as usual.

Every SP1 measurement, and every set-up, ends the measure worker it ran on (a guest may have taken
it over), and the next one builds SP1's CPU prover again: about 40 s with five free cores, three
minutes with one. So with the default two SP1 measure workers the miner measures at most about
three SP1 jobs a minute on an idle host, and fewer than one a minute while proofs take the cores;
each SP1 job is claimed only once its own input has been measured. `ZKMINER_SP1_MEASURE_WORKERS`
(at most 8) raises that where cores and memory allow: each worker holds about 7.4 GB once set up.

**Intel**: copy `zkminer-intel/` together with `zkminer-prove-risc0-intel`. A release built on a large
CI runner has the kernels compiled in advance for the Arc B580/B570, the B-series Pro cards and the
A770/A750/A580; otherwise, and on any other Intel card, they are compiled for the card on first use,
which took about 8 minutes on an Arc B580. The driver caches them
under `~/.cache/` (`libsycl_cache`, `neo_compiler_cache`) for every later process. The miner warms
each Intel card up with one small verified proof before its first benchmark or proof, outside their
time limits. Discovery reads an Intel card's memory from the xe driver.

**SP1 on AMD and Intel**: put `sp1-gpu-server-hip` (AMD), or `sp1-gpu-server-sycl` with its
`sp1-gpu-server-sycl-lib/` (Intel), beside `zkminer-prove-sp1`, and those cards get SP1 slots too.
Build them from the same hemilabs/sp1 commit as the worker, with `SP1_GPU_BACKEND=hip` and
`HIP_ARCHS` (e.g. `gfx1100`), or `SP1_GPU_BACKEND=sycl`. The HIP server needs ROCm 7.2 or newer:
built against Ubuntu 26.04's ROCm 7.1, its proofs on an RX 7900 XTX fail verification; against
AMD's ROCm 10.1 they verify. Its kernels' device asserts and `printf` also need PCIe atomics
between the card and the CPU; without them (some VM passthrough setups) a launch fails with
"AQL dispatch failed". Where AMD's ROCm is installed beside a distribution's ROCm in `/usr`, point
the build at it explicitly, or the compiler picks up the older HIP headers and runtime:

```bash
# In the hemilabs/sp1 checkout, with the usual SP1 build prerequisites.
R=/opt/rocm/core-10.1
printf 'set(CMAKE_HIP_COMPILER_ROCM_ROOT "%s")\n' "$R" > hip-rocm.cmake
env SP1_GPU_BACKEND=hip HIP_ARCHS=gfx1100 ROCM_PATH=$R HIP_PATH=$R \
    CMAKE_TOOLCHAIN_FILE=$PWD/hip-rocm.cmake HIPCXX=$R/lib/llvm/bin/clang++ \
    HIPFLAGS="--hip-path=$R --rocm-path=$R -isystem $R/include" CXXFLAGS="-isystem $R/include" \
    RUSTFLAGS="-C link-arg=-Wl,--disable-new-dtags,-rpath,$R/lib" \
    cargo build --release -p sp1-gpu-server
```

The rpath matters: ROCm 10.1's `libamdhip64.so.7` has the same name as ROCm 7's, and without it the
loader takes the distribution's. A card both risc0 and SP1 use takes turns: before a proof, the
miner stops the other backend's idle worker if it holds memory the proof needs (SP1's HIP server
keeps all but 2 GB of the card once it has proved). It reads each process's share from the
kernel's DRM fdinfo, as it reads `nvidia-smi` on NVIDIA.

If a worker needs environment the miner's own process won't have (a systemd unit or cron
job does *not* source `~/.bashrc`), install a small wrapper script under the expected
name that sets it up and then `exec`s the real binary — `exec` preserves the PID and
process group the dispatcher relies on.

## macOS (Apple Silicon, Metal)

The RISC Zero worker also runs on Apple Silicon Macs, on the GPU through Metal:
`zkminer-prove-risc0-metal`. It is built from the Metal port in the risc0 3.2 fork, which
`Cargo.toml`'s `[patch.crates-io]` pins by git rev (hemilabs/risc0 `release-3.2`, with the Metal
port merged onto it; one pin for every platform). `make -f Makefile.mac RISC0_SRC=local` builds against a checkout at `../deps/risc0-3.2`
instead (`RELEASE-DEPS.md`). The
segment proofs, the recursion and the Groth16 wrap run on the GPU (two steps still run on the CPU
for now: the rv32im witness generation and the last recursion step before the wrap), and neither
Docker nor a CUDA/ROCm toolkit is involved. The SP1 kit also has an SP1 worker for Apple GPUs, on by
default only on M5 Max Macs with 36 GB or more (`packaging/macos/README.md`, "SP1 on Metal", and
`docs/macos-beta.md` on what it means for the key: provers on a Mac run without a sandbox). OpenVM
has no Mac worker.

### Install the beta (prebuilt kit)

The macOS beta ships as `zkminer-<version>-macos-arm64.tar.gz`, built by
`scripts/ci/assemble-macos.sh`. It needs **macOS 26.0 (Tahoe) or later** on an Apple Silicon Mac
with **16 GB or more**. It contains the CLI, the Metal worker, an installer, a
smoke test (`tools/macos-smoke.sh`, run from the kit folder after `./install.sh --with-groth16`) and a
README. It has no offline GPU pipeline archives (its `metal-aot/` is empty). The kit is about
0.2 GB; the Groth16 component adds 6.5 GB (6.0 GiB), and about 9.2 GB must be free while it installs
(its 2.6 GB archive and the unpacked files are on disk together).

```sh
shasum -a 256 -c --ignore-missing SHA256SUMS
tar -xzf zkminer-<version>-macos-arm64.tar.gz
cd zkminer-<version>-macos-arm64
./install.sh
export PATH="$HOME/.zkminer:$PATH"
zkminer init --generate-key
zkminer stake 150 && zkminer run
```

The check uses the release's `SHA256SUMS`, beside the tarball, and must print `...: OK`.
`install.sh` installs `~/.zkminer/zkminer` and `~/.zkminer/provers/` (`--help` for options).
`init --generate-key` writes a testnet config and a new key file only you can read, and prints the
next steps; stake after testnet ETH and tHEMI arrive from the HemiProve team. (No `# comments` on
these lines: zsh, the Mac's shell, does not take a `#` typed at its prompt as a comment.)

`zkminer init` is needed once, on the first install (`--with-groth16` or not); it leaves an existing
config alone, so an update needs none. There is no `zkminer --version`:
the kit's `BUILDINFO` names its version and commit, and `zkminer help` lists the commands.

- **Sleep.** While the miner holds a claimed job it keeps the Mac from idle sleep (`caffeinate`),
  and lets it sleep again once it holds none. A sleep asked for still happens, and so does closing a
  laptop's lid without an external display: a claimed job whose deadline passes while the Mac
  sleeps loses its whole bond. Keep a laptop open and on power while it mines.
- **Unsigned.** The kit has no Developer ID and is not notarized. Download it only from the GitHub
  release over HTTPS and check its SHA-256 against the release's `SHA256SUMS` before unpacking: the
  kit's own `SHA256SUMS` only catches damage. `install.sh` checks the kit's
  `SHA256SUMS` and removes `com.apple.quarantine` from the files it installs. To run a binary from the
  kit directly, use `xattr -d com.apple.quarantine <file>`, or System Settings → Privacy & Security →
  Open Anyway. Over SSH a quarantined binary hangs without output instead of showing a dialog.
- **Groth16 component.** It is not in the kit (2.6 GB). The worker downloads it at its first warm-up,
  checked against its pinned SHA-256; `./install.sh --with-groth16` fetches it at install time instead.
- **First start.** Every Mac compiles its GPU pipelines once, at the worker's first start: about a
  minute on an M5 Max (60.3 s measured for the beta) and longer on base M1-M4 chips. Later starts
  take about 2.5 s from the cache.

The kit's own `README.md` covers the details for users. Maintainers: see
[docs/macos-beta.md](docs/macos-beta.md) for how the kit is built, why macOS 26, and which GPU
families get archives.

### Supported Macs

| Tier | Hardware | What to expect |
|---|---|---|
| Not supported | Intel Macs; any Mac with 8 GB (including the A18 Pro MacBook Neo); an x86_64 build or a shell under Rosetta | The worker refuses, with the reason in its log: Capabilities reports no GPU, Prove, Warmup and Benchmark answer with the refusal, and `--benchmark` exits 2. Executing guests (job measurement) still works. |
| Minimum | M1–M6 base chip with 16 GB (7–10 GPU cores) | po2 19 at the 8 GiB tier the miner gives it (po2 18 under a 4.5 GiB budget, the smallest that wraps). Simulated on the M5 Max only, see the limitations below. |
| Primary target | M4/M5 base (10 cores) with 24 GB; M4/M5 Pro with 24–48 GB | po2 19–20 |
| High end | Max (36–128 GB), Ultra | po2 20 |

The worker's check: an aarch64 build, not translated by Rosetta (`sysctl.proc_translated`), a Metal
device with unified memory, and `hw.memsize` of at least 12 GiB (so 8 GB Macs are refused, and a
16 GB Mac is never refused over rounding). It never assumes a core count or a share of RAM: it
sizes everything from the device's `recommendedMaxWorkingSetSize` (about 75% of RAM; 28.1 GiB on a
36 GB M5 Max), lowered by `RISC0_METAL_MAX_WORKING_SET_BYTES` if set and by the miner's own figure
(`hw.memsize` minus an 8 GiB host reserve). Only a 36 GB M5 Max has been measured so far; the rows
for smaller Macs come from budget runs on it.

Default segment size (po2) when the job names none, and what risc0 3.1 measured at that size on
the M5 Max (`--benchmark` of memory-merkle under `RISC0_METAL_MAX_WORKING_SET_BYTES`; Metal peak per
phase, segments / recursion / Groth16 wrap; process peak footprint):

| Working-set limit | po2 | STARK, memory-merkle | Wrap | Peak GPU memory, MiB | Footprint | Typical Mac |
|---|---|---|---|---|---|---|
| 4.5 to < 6 GiB (4 GiB measured on risc0 3.1) | 18 | 13.9 s (602K c/s) | 1.72 s | 2404 / 2199 / 3944 | 4.9 GB | 16 GB under a ~4.5 GB budget |
| 6 to < 10 GiB (8 GiB) | 19 | 10.2 s (770K c/s) | 1.74 s | 4738 / 4337 / 5635 | 7.3 GB | 16 / 18 GB |
| ≥ 10 GiB (28.1 GiB) | 20 | 8.35 s (879K c/s) | 1.58 s | 9437 / 9437 / 5635 | 13.2 GB | 24 GB and up |

(The footprint model can keep a smaller po2 than the limit allows on a Mac with little RAM: a
simulated 18 GB Mac proves at po2 19.) `--benchmark` at po2 20 proves main's suite: the discarded
fibonacci warm-up and the five programs (154.5M cycles) in 169.6-171.1 s of STARK (903-911K c/s),
each wrapped in 1.57-1.60 s, then the two zkOP/s scoring proofs of zkop-mix (4.2M and 61.9M cycles,
no wrap) in 73 s: 254 s of wall time (BASELINES '3.1', W10-INT). The worker keeps the
Groth16 proving key loaded between proofs only when the working-set limit holds the largest STARK
phase, the resident key and 12 GiB of host headroom (`keep_groth16_cache` in
`crates/zkminer-prover/src/metal_sizing.rs`: about 29.5 GiB at po2 20), so 36 GB Macs and smaller,
the M5 Max above included, load the key for each wrap and free it after (it logs `Groth16 proving
key released: ... MiB of device memory freed (prover layout ...)` per proof). A po2 larger than
the limit allows is refused as ResourceExhausted instead of being swapped through (`ZKMINER_METAL_NO_PO2_CEILING=1` disables that, for diagnostics only).

### Prerequisites

- Rust from `rust-toolchain.toml`, and RISC Zero's guest toolchain (the pinned `rzup` and
  `rzup install rust <version>`, see [above](#risc-zero-toolchain-easy-to-miss)). The fork's own
  `risc0-zkvm` tests also need the C++ guest toolchain: `rzup install cpp` (`env.sh` below then
  points cargo at its archiver).
- The **Metal shader compiler**. The Command Line Tools do not include it. With Xcode 26 or later,
  download it as a component: `xcodebuild -downloadComponent MetalToolchain`. Check with
  `xcrun --sdk macosx metal --version`; the fork's build scripts call exactly that, and stop with a
  hint if it is missing. Release kits are compiled with Metal Toolchain 27B47 (`Apple metal version
  32023.922`), the compiler the beta was validated with: `scripts/ci/fetch-metal-toolchain.sh`
  fetches it (no Xcode needed), and `assemble-macos.sh` refuses metallibs from another compiler
  unless `METAL_COMPILER_UNVALIDATED=1` is set.
  Xcode 26's own component is another compiler build, whose GPU code was never validated
  ([docs/macos-beta.md](docs/macos-beta.md), "Metal compiler").
- Without Xcode (no admin rights, Command Line Tools only), the toolchain can be fetched the way
  Xcode does it; this is how the development machine got it. Apple's downloadable index
  (`index2.dvtdownloadableindex`) maps an Xcode build to its Metal Toolchain build (Xcode 27.2 →
  27B47); Apple's asset server answers a `com.apple.MobileAsset.MetalToolchain` query for that build
  with an encrypted archive and its key (no Apple ID); `aea decrypt` and `aa extract` give
  `MetalToolchain-<build>.dmg`, and a user-level `hdiutil attach -nobrowse -readonly` mounts
  `Metal.xctoolchain`. With its `usr/bin` on `PATH`, `xcrun --sdk macosx metal` finds it (if xcrun
  keeps resolving an old path, `xcrun --kill-cache`). The exact requests are in
  `deps/metal-toolchain/README.md` beside the fork on that machine.
- No Docker, no CUDA, no ROCm. Builds set `NVCC=off HIPCC=off` so sppark looks for neither.

### env.sh

Source one small script before any cargo command. `Makefile.mac` sources it for you, from
`ENV_SH` (default: `env.sh` in the directory that holds `zk-miner/` and `deps/`). On the
development machine it is:

```bash
# ~/zkminer/env.sh
export PATH="$HOME/.cargo/bin:$HOME/.risc0/bin:$PATH"
# Metal shader compiler mounted from the toolchain dmg (skip this block if Xcode's component is installed).
METAL_TC="$HOME/zkminer/deps/metal-toolchain/mnt/Metal.xctoolchain"
if [ ! -x "$METAL_TC/usr/bin/metal" ]; then          # remount after a reboot
  hdiutil attach -nobrowse -readonly -mountpoint "$HOME/zkminer/deps/metal-toolchain/mnt" \
      "$HOME/zkminer/deps/metal-toolchain/MetalToolchain-27B47.dmg" >/dev/null || echo "WARN: could not mount Metal toolchain dmg" >&2
fi
export PATH="$METAL_TC/usr/bin:$PATH"
# The C++ guest crates (the fork's risc0-zkvm tests) need RISC Zero's riscv32 archiver; without it
# their link fails with undefined blst_* symbols.
_R0_AR="$(ls -d "$HOME"/.risc0/toolchains/*-cpp-aarch64-apple-darwin/riscv32im-osx-arm64/bin/riscv32-unknown-elf-ar 2>/dev/null | tail -1)"
[ -n "$_R0_AR" ] && export AR_riscv32im_risc0_zkvm_elf="$_R0_AR"
```

Never set `RISC0_SKIP_BUILD` (the Makefile refuses to run with it).

### Build, test, install: `Makefile.mac`

```bash
make -f Makefile.mac mac-check
make -f Makefile.mac mac-build-worker
make -f Makefile.mac mac-install-worker
make -f Makefile.mac mac-test-miner
make -f Makefile.mac mac-test-risc0
make -f Makefile.mac mac-bench BENCH_ONLY=fibonacci
```

In order: this Mac and its toolchains, then `cargo check`; build
`target/release/zkminer-prove-risc0-metal` and `zkminer`; install them into `~/.zkminer/provers`
and warm the GPU pipelines; zk-miner's macOS tests; the fork's Metal conformance suites; one
benchmark program.

| Target | What it runs | Time on a 36 GB M5 Max (warm caches, other work running) |
|---|---|---|
| `mac-check` | prerequisite checks (the worker's own refusal rules, the Metal compiler, rzup toolchains, the Groth16 component, the fork), then `cargo check` of the Metal worker and the CLI | ~4.5 min from an empty target dir |
| `mac-build-worker` | `cargo build --release` of `zkminer-prove-risc0-metal` (`--features metal`) and `zkminer-cli` | ~6 min from an empty target dir (with the compiled Metal libraries already in the risc0 build cache, `~/Library/Caches/com.risczero.RISC-Zero.risc0`; a machine's first build also compiles those); ~35 s with nothing changed (the worker's build script always reruns) |
| `mac-install-worker` | copies the worker into `PROVERS_DIR` (default `~/.zkminer/provers`; copy then rename, so a running worker is never modified in place), then proves fibonacci once with it to warm the pipelines (`WARM=0` skips) | ~1 min warm; add the cold warm-up below on a new machine |
| `mac-test-miner` | the worker's unit tests, `zkminer-prover` `discovery::`/`dispatcher::`, and the real worker over its IPC protocol: Capabilities, Warmup (pipelines + a verified Groth16 proof), one Prove (`MINER_IPC=0` skips this one) | ~4 min |
| `mac-test-risc0` | in `RISC0_DIR`: `risc0-zkp` `hal::metal`, `risc0-circuit-rv32im` `prove::`, `risc0-circuit-recursion`, `risc0-circuit-keccak`, `risc0-groth16-sys` and `risc0-groth16`; each also alone as `mac-test-risc0-{zkp,rv32im,recursion,keccak,groth16}` | ~5 min once built |
| `mac-bench` | builds, then `zkminer-prove-risc0-metal --benchmark` (the miner's suite: a discarded fibonacci warm-up, the five programs, then the zkOP/s scoring proofs; about 4.2 min (254 s) at po2 20; `BENCH_ONLY=<program>` runs the warm-up and that program) | ~1 min for fibonacci (the warm-up alone) |

Every target sources `env.sh`, sets `NVCC=off HIPCC=off`, passes `--locked` (never `cargo update`,
see [Layout](#layout)), and builds with `-j` = `CARGO_BUILD_JOBS` if set, else the number of
performance cores, never below 4. Override `ENV_SH`, `RISC0_DIR`, `PROVERS_DIR` or `JOBS` on the
make command line. `zkminer benchmark` drives the installed worker the way the miner does.

### First start: building the GPU pipelines

Metal compiles each kernel for the GPU the first time a process creates its pipeline, and the
translated circuits are large. With no cache at all (`MTL_SHADER_CACHE_SIZE=0 RISC0_METAL_ARCHIVE=0`)
the worker's warm-up took **242 s** on the M5 Max while other builds ran (four circuits in parallel:
rv32im+zkp 242 s, groth16 188 s, recursion 108 s, keccak 59 s); with the caches warm it takes 0.1 s.
The compile runs on the CPU, so a base chip with fewer cores takes longer (not yet measured).

The results are kept in the OS Metal shader cache (per user, shared with every app, can be
evicted) and, for keccak, in a binary archive of the worker's own under
`~/Library/Caches/com.risczero.RISC-Zero.risc0/metal-archives` (`RISC0_METAL_ARCHIVE_DIR` moves it).
A new build of the worker only recompiles what changed. The worker builds every pipeline in its
Warmup, which the miner sends once, before the worker's first benchmark or proof and outside any
job's deadline (it allows the warm-up an hour); `mac-install-worker` does the same at install time.

### Groth16 without Docker

The Metal worker wraps STARKs in Groth16 natively on the GPU (no Docker, no x86 emulation). It needs
RISC Zero's `risc0-groth16` component, which it downloads in its one-time setup like the other
workers (`~/.risc0/extensions/v0.3.0-risc0-groth16`, or `RISC0_GROTH16_DIR`). A wrap takes
1.58 s on the M5 Max (1.72-1.74 s under a 4 or 8 GiB budget on risc0 3.1) and peaks at 5.6 GB of
GPU memory (risc0 3.2's prover plans 4.2-4.3 GiB under a tight budget, where it takes a smaller
layout; no layout fits under 4.5 GiB beside the worker's pipelines); the worker keeps the
~4.1 GB proving key loaded between proofs only when the working-set limit has room for it beside a
full STARK and 12 GiB of host state (about 29.5 GiB at po2 20, so not on 36 GB Macs and
smaller). `RISC0_GROTH16_METAL_PROVER=docker` switches to RISC Zero's Docker prover. The CPU-only
worker (`--features cpu`) has no native wrap and needs Docker for it.

### Environment knobs

Read at run time by the worker (they pass through the miner's environment):

| Variable | Effect |
|---|---|
| `RISC0_METAL_MAX_WORKING_SET_BYTES` | A GPU memory budget below `recommendedMaxWorkingSetSize`, in bytes or with a `K`/`M`/`G`/`T` suffix (`8G`, `4GiB`). The worker picks its default po2 and its po2 ceiling from it, and every Metal allocation that would exceed it fails early with "Metal working-set budget exceeded" (a Prove then answers ResourceExhausted) instead of pushing the Mac into swap. Use it to leave the owner room on a shared Mac. Under 4.5 GiB no Groth16 wrap fits (risc0 3.2), so the worker refuses every proof there instead of failing the wrap after the STARK. |
| `RISC0_METAL_RV32IM_GPU_PHASES=witgen` | Run the rv32im witness generation on the GPU. **Off by default**: the generated GPU witgen kernel is not deterministic on real segments (a proof made with it can fail verification); the default runs that phase's CPU kernel over the GPU buffers and the rest (accum, eval_check, NTTs, hashing) on the GPU. For debugging that issue only. |
| `RISC0_METAL_RV32IM_CPU_PHASES` | Comma list of `witgen`, `accum`, `eval`: run those rv32im phases' CPU kernels over the GPU buffers (wins over `..._GPU_PHASES`). Diagnostics. |
| `RISC0_METAL=0`, `RISC0_METAL_SKIP=<units>` | Disable Metal entirely, or for some of `zkp`, `rv32im`, `recursion`, `keccak`, `groth16` (comma list); those fall back to the CPU prover (groth16: Docker). Diagnostics. |
| `RISC0_GROTH16_METAL_PROVER=docker` | Use the Docker Groth16 prover. |
| `RISC0_GROTH16_DIR` | Directory holding the `risc0-groth16` component. |
| `RISC0_KECCAK_METAL_WITGEN` | `auto` (default: GPU from po2 13), `gpu`, or `host` (the CPU's witness generator). |
| `RISC0_METAL_REC_KERNELS` | `monolith` (default) or `split`: which recursion eval_check kernels to use. |
| `RISC0_METAL_ARCHIVE=0`, `RISC0_METAL_ARCHIVE_DIR` | Disable or move the keccak pipeline archive. |
| `RISC0_METAL_DEBUG=1` (with `MTL_DEBUG_LAYER=1`) | Metal API validation and extra checks; slow, for debugging. |
| `ZKMINER_METAL_PREWARM_KECCAK` | `auto` (default): build the keccak pipelines at start unless the Groth16 prover would then not fit the limit beside them (it fits from 4.5 GiB up); `on` / `off` force it. |
| `ZKMINER_METAL_NO_PO2_CEILING=1` | Let a po2 above what the working-set limit allows run anyway. Diagnostics. |
| `ZKMINER_CUDA_VRAM_BYTES` | Set by the miner for each Mac worker (`hw.memsize` − 8 GiB); also caps the worker's limit. |

### Known limitations

- **Not yet run on a real 16 GB Mac.** The 16 GB rows above come from budget runs on a 36 GB M5 Max
  (`RISC0_METAL_MAX_WORKING_SET_BYTES`, and `ZKMINER_METAL_HOST_RAM_BYTES` for the footprint model);
  a simulated 16 GB Mac proves memory-merkle at po2 19 with a 7.4 GB process footprint. Fewer GPU
  cores and less memory bandwidth will make it slower than these numbers.
- Under a 4.5 GiB budget, the smallest the worker proves under, every job wraps, keccak jobs
  included. risc0 3.2's Groth16 key made the prover's smallest layout 4199.9 MiB (3885 MiB on
  risc0 3.1, when the floor was 4 GiB), so a 16 or 18 GB Mac's owner-active tier is now 4.5 GiB. It
  relies on the worker freeing the key after each proof; two wraps with the key kept do not fit.
- **Beta.** The Mac build is a beta. It is unsigned (no Developer ID, not notarized), so Gatekeeper
  blocks a downloaded binary until its quarantine flag is removed. The kit's `install.sh` removes it,
  and building the worker yourself avoids it.
- The rv32im GPU witness generation is disabled by default (see the knob above).
- The benchmark takes about 4.2 minutes at po2 20 on an M5 Max for `--benchmark` (254 s of wall
  time) and 4.4-5.2 minutes for `zkminer benchmark` with its warm-up (262-314 s), longer on smaller
  Macs.
- GPU power is not read on macOS; the miner's cost model assumes its 300 W default.

## Configure

Copy or write `~/.zkminer/config.toml`:

```toml
[chain]
# The endpoint's own https:// URL, or a node on this machine. The miner follows no redirect, and it
# warns at start when the URL is plain http to another host (anyone on the path can read it, key
# included, and answer in the endpoint's place) or when a proxy carries the requests (a proxy
# variable, or on Windows the system's "Use a proxy server" setting, which it reads at start only).
# `localhost` is 127.0.0.1 to the miner, never ::1; for a node on this machine see "A node on this
# machine" below.
rpc_url  = "https://testnet.rpc.hemi.network/rpc"
chain_id = 743111                   # Hemi testnet (43111 is mainnet)

# [contracts] is left out on 743111: it is filled from the built-in deployment of 2026-11-16
# (router 0xD931725db336B57dBB9A3123F2238A4FE3c6Ed58, tHEMI 0x46955EdCF61b23a8c0b0d71428A9F1C07Bbf36cc).
# On a chain with no deployment built in (Hemi mainnet today) write all five addresses:
# [contracts]
# hemi_prove          = "0x…"       # router (diamond proxy)
# hemi_prove_staking  = "0x…"
# hemi_prove_registry = "0x…"
# hemi_token          = "0x…"
# program_registry    = "0x…"       # where programs' ELF sources are read

[wallet]
key_source  = "env"                 # reads $ZKMINER_PRIVATE_KEY
key_env_var = "ZKMINER_PRIVATE_KEY"
# imported_key_env_var = "..."      # written by `init --import-env-key`: copies of it are looked for

[prover]
max_concurrent_proofs = 0           # 0 = one proof per detected GPU
max_locked_stake_fraction = 0.5     # every held lock together: at most this share of the stake
# daily_penalty_budget_fraction = 0.05 # release penalties of any 24 h: at most this share of the stake, then no new claims
# daily_penalty_budget_revenue_share = 0.25  # the daily budget may also be this share of the 7-day average daily payout,
# daily_penalty_budget_cap_fraction = 0.15   #   up to this share of the stake
# weekly_penalty_budget_fraction = 0.1       # release penalties of any 7 days: at most this share, then no claims until resume-claims
# weekly_penalty_budget_cap_fraction = 0.3   #   (the payout term may raise it up to this share)
# penalty_budget_days_before_stop = 3   # budget reached this many days in a row: no claims until resume-claims (0: never)
# refuse_nonactive_programs = true  # decline jobs of programs the registry marks Deprecated/Revoked
# status_line_secs = 60             # headless: one INFO status line this often (0 = off)
# devices = ["gpu0"]                # only these devices; exclude_devices, backends: see "Choosing devices"
# Keccak STARK ids (risczero.keccak-stark.v1.r2, risczero.groth16+keccak-stark.v1.r2), all optional;
# their jobs are priced in ETH, so they also need [witness] hemi_per_eth (how many HEMI one ETH
# buys, 100 to 100,000,000, e.g. 30000) and hemi_per_eth_expires (an RFC 3339 time at most 31 days
# ahead, e.g. "2027-01-31T00:00:00Z"). Write numbers without thousands separators: TOML reads
# 30.000 as thirty (30_000 groups digits safely). Checked at start even with witness serving off:
# a pair that fails the check holds every hash claim, PAGE: RATE-INVALID; the start log says what
# a hash job's gas comes to in HEMI at the rate:
# pq_gas_headroom = 3               # a hash job's price: this x its modelled gas (claim, session, fulfil)
# pq_uploader_keys = 3              # session uploader keys from the staked key; unset = GPUs + 1
# pq_upload_tip_wei = 100000000     # a session transaction's starting tip (testnet RPC floor);
#                                   # never above [chain] fee_ceiling_gwei (held to it, said at start);
#                                   # a ceiling below it holds hash claims (PAGE: PQ-TIP-ABOVE-CEILING)
# pq_uploader_top_up_wei = 10000000000000000   # the staked key tops a key up to this (0.01 ETH);
#                                   # at most 4x it per transfer and 24x it per key in 24 h

# [prover.sp1_preclaim]             # optional: SP1's pre-claim provability check (see "Worth knowing")
# full_check = "auto"               # "off": the measurement's layers and the precompile check only
# full_check_free_cpu_secs = 150    # the full check's band for listed and paying submitters
# full_check_trust_cpu_secs = 1200  # and for submitters with no paid history (12+ logical CPUs)
# check_wall_secs_max = 90          # a deep check runs only when it fits in this on this host
# full_check_records = 2            # most records in flight (each up to 4.8 GB at 402M); fewer when short
# precompile_check_cpu_secs = 300   # the precompile layer runs on jobs whose events fit this
# check_threads = 0                 # 0: every logical CPU, below the proofs' priority
# unchecked_collateral_fraction = 0.01   # a listed/paying job above its band locks at most this
# above_cap = "prove_first"         # until proving first ships: as above, strangers' not claimed
# check_cpu_hemi_per_hour = 3.6     # a check's CPU, charged against the job's price
# [prover.strangers]                # optional: submitters with no paid history in 90 days
# job_collateral_fraction = 0.02    # one job: max(floor, this x stake)
# locks_fraction = 0.05             # all their locks: max(2 x floor, this x stake)
# pool_fraction = 0.01              # their release penalties over pool_days (7)
# payer_collateral_multiple = 4     # a payer's job: at most this x what they paid in 90 days

[egress]                            # optional
deny_cidrs = ["203.0.113.0/24"]     # the rest of your fleet, your VPC's ranges

[artifacts]                         # optional: read ELFs stored on Hemi (see below)
rpc_url = "https://hemi-testnet.example-provider.com/v1/KEY"   # NOT [chain] rpc_url's host
```

`zkminer init` writes a short config: the network, the key settings, and only the values that
differ from the defaults (`zkminer config show` lists every value and where it comes from).
`init --force` rewrites it for a network and keeps the key settings and the tuning values the old
file had; it refuses to switch the home to another network while the job journal holds locks of
the one it leaves (`--leave-held-locks` to switch anyway, leaving them to be slashed there unless a
miner with the old config drives them). On a chain with a deployment built into this release (743111) an empty or missing
`[contracts]` is filled from that deployment when the config is read, so the file follows the
release; a `[contracts]` with addresses is used as written and checked against the deployment as
before. On another chain **verify the contract addresses you write against the deployment you
intend to use** before running against a live market. There is no
implicit network: without `~/.zkminer/config.toml`, the commands that touch the chain (`run`,
`stake`, `unstake`, `withdraw`, `status`) stop with `no config at <path>; run zkminer init`, and
a `--config` path that does not exist is an error for every command. `benchmark`, `doctor` and
`init` run without one.

`zkminer config show` prints the config the miner runs with: every value with where it comes from
(the default, the file, an environment variable that overrides it, the built-in deployment), the
keys it does not read, the dangerous overrides set, and the deployment the chain is checked
against. It prints no key material, and URLs only to their host.

A key the miner does not read (a misspelt `chainid`, a key in the wrong table, a misspelt table
such as `[chian]`) would be ignored and its default used, so the commands that touch the chain
refuse the file and name each key with the one it probably meant (`unknown key [chain] chainid
(did you mean chain_id?)`); the others, and `zkminer doctor`, warn. A key this release no longer
reads (`[chain] min_staking_age_secs`, `[prover] strategy`) only warns "no longer used". On a
chain zkminer knows (743111), `run` checks the addresses, their wiring and their code
against the live deployment; a mismatch starts the miner without claiming anything (it
still drives locks it already holds) and logs a `PAGE:` line naming the difference, so
delete `[contracts]` (it is filled from the built-in deployment) and restart. On 743111 the live deployment is the 2026-11-16 one (router
`0xD931725db336B57dBB9A3123F2238A4FE3c6Ed58`), whose RISC Zero ids have verified risc0 3.2 proofs
since 2026-12-17: see "risc0 3.2 and the on-chain verifier". Log scans start at block
7226094, the deployment's first block (`chain.scan_from_block`).

Every older 743111 stack is abandoned. A config that still names the 2026-10-29 stack (router
`0xE1a492Dc6D57fCC2B6deb5B64087E69666cA470e`) or the old free-mint tHEMI
`0x60525eEBB1BD630Fb093d433675E28221DE1E698` is refused as abandoned, even with `ZKMINER_ALLOW_UNKNOWN_DEPLOYMENT=1`:
delete its `[contracts]` (it is then filled from the built-in deployment).

The code pins (`crates/zkminer-chain/src/deployment.rs`) are the contracts repo's
`script/lib/ReleaseCorePins.sol` and `VerifierPins.sol` at 3bc441d (8e1808b); `ZKMINER_CONTRACTS_REPO=<checkout>
cargo test -p zkminer-chain --lib the_pins_match_the_contracts_repo` checks them against those files.

### A node on this machine

`[chain] rpc_url` (and `[artifacts] rpc_url`) may be a node on this PC over plain http, such as
`http://127.0.0.1:8545`. Whatever process listens at that address and port answers the miner, and
the miner acts on what it says (SECURITY.md, "Known limits"). Any process may listen at a loopback
port your node does not hold: while the node is stopped, restarting or not yet started, and at an
address it does not listen on.

- `localhost` is `127.0.0.1` to the miner, never `::1`: the system names `::1` first, and a node
  listening on IPv4 alone leaves it to anyone. A node that listens on `::1` alone is written
  `http://[::1]:<port>`.
- On Windows the miner looks up the process listening there before each request. It sends nothing
  to one of its own workers, to one below Medium integrity (a worker whose guest broke out of its
  executor keeps the network, and can end a node you run as an ordinary program), or to one of an
  account other than its own, SYSTEM, LOCAL SERVICE and NETWORK SERVICE. The chain then counts as
  unreachable, and `PAGE: RPC-LISTENER-UNTRUSTED` says who listens. `zkminer doctor` shows it on
  its `RPC listener` line.
- A node run as a Windows service that runs as LocalSystem, LocalService or NetworkService (NSSM's
  default is LocalSystem) needs no configuration: Windows does not let the miner read a service's
  process, but its service manager says which service a process is and the account the service
  starts as, which only an administrator can change.
- A node run as any other account is named in `[chain] rpc_listener_accounts =
  ['NT SERVICE\geth']` (account names as Windows writes them, or SIDs; `'*'` for any account): a
  service with an account of its own (`NT SERVICE\geth`, a user), a node under a second user, or
  under your own account while the miner runs as the `zkminer` service. `PAGE:
  RPC-LISTENER-UNTRUSTED` and `zkminer doctor` give the line to add. For a node that is no service
  the miner cannot see the account (Windows shows a standard account no other account's
  processes): with any name in that list it trusts a listener it cannot read, which while your
  node is down may be any account's.
- A node in WSL2 with mirrored networking holds its port without a socket Windows lists, so the
  miner cannot see who answers there and refuses it (`PAGE: RPC-LISTENER-UNSEEN`). Use NAT
  networking for that distro (`networkingMode=nat` under `[wsl2]` in `%USERPROFILE%\.wslconfig`,
  then `wsl --shutdown`): its localhost relay then listens as the account that runs WSL, so name
  that account in `rpc_listener_accounts` if it is not the miner's; or set `rpc_url` to the
  distro's own address (`hostname -I` in it).
- The safest set-up: the node runs as the miner's own account, starts before the miner, and no
  other account logs on to the mining PC. On Linux and macOS nothing checks who listens.
- A node on this machine is never reached through a proxy: neither a proxy variable nor Windows'
  proxy setting is followed for it (Windows' own programs bypass a proxy for loopback too).
  `zkminer doctor`'s `proxy` line says which proxy, if any, carries each endpoint's requests, and
  `PAGE: CHAIN-UNREACHABLE` names Windows' proxy when the chain requests go through it, or when the
  setting changed after the miner started (restart it to use the new one).

### ELFs stored on Hemi: `[artifacts]`

A program's registrant can store its ELF on the HemiProve chain itself, as contract code, with
`zkminer artifact publish --kind elf` (see "Publish a builder"), and list it as a Custom storage
URI `hemi-code://<chainId>/0x<manifest>` (`addStorageURI(programId, 3, locator, keccak256(elf))`).
The miner reads such a URI only when `[artifacts] rpc_url` is set, and then before the program's
other URIs; without it the URI is skipped (said once in the log) and the others serve the ELF.

| Setting | Default | Meaning |
|---|---|---|
| `[artifacts] rpc_url` | unset | A JSON-RPC endpoint of `[chain] chain_id`, on **another host** than `[chain] rpc_url` (refused otherwise, except in developer mode for a local test node). A program's registrant chooses how many chunks every miner reads before measuring its jobs, so those reads go to an endpoint of their own and never delay claims and fulfils or spend the chain RPC's rate limit. It may carry a provider key: logs name its host only. |
| `[artifacts] max_requests_per_sec` | 2 | Its rate limit (a batch of chunk reads is one request). |
| `[artifacts] max_elf_bytes` | 16 MiB | The largest ELF read this way (at most 30,079,800, one manifest's most); a larger manifest is skipped before any chunk is read. |

One read: the endpoint must serve this chain (`eth_chainId`); the manifest and its chunks are read
with `eth_getCode` pinned to one block hash, at the safe head (else at the latest block, for a
fresh publish); a manifest larger than `max_elf_bytes`, or in more chunks than `zkminer artifact
publish` plans for its length, is refused before any chunk is read; the chunks are read in batches
of up to 256 (halved while the endpoint refuses a batch, as free plans do above a few requests, down
to single requests; the size then served is kept for an hour, and a refusal of every size, as a
refused key or quota answers, keeps nothing), each answer capped at what the manifest's length
allows, and the assembled bytes
checked against the manifest's sha256; the whole read is bounded at 30 s. With single requests at
the default 2 a second that is about 1.4 MB of ELF (57 chunks): for an endpoint that serves no
batches, raise `max_requests_per_sec` to what its plan allows. The bytes are then held
to the registry `elfHash` and the URI's content hash, as any download's. A manifest found invalid
at the safe head is remembered and not read again; one read there is remembered as its ELF's
keccak256, so a program that expects another hash (its registry `elfHash`, its URI's content hash,
or a risc0 measurement) is refused it without a read. A program's `hemi-code` URIs are tried in
order: those refused without a request (malformed, another chain, remembered) are passed over, and
at most one is read per download. A failure of the endpoint itself (down, rate-limited, another
chain, the 30 s bound) is a back-off, never counted against the program. Earlier releases skip
these URIs, so keep an `https://` or IPFS URI registered beside one while miners upgrade.
`zkminer status` names the endpoint, or says the URIs are skipped.

### Network guard: `[egress]` and `[dev]`

Anyone can register a program and post a job, so the URLs a miner downloads programs from
are chosen by strangers. zkminer only ever connects to **public internet** addresses on
their behalf: never loopback, the LAN, link-local or cloud metadata, this host's own
addresses (its public address behind NAT included, which it learns from fixed reflectors), a
neighbour on a network it is connected to or routes to other than through its default route
(the kernel is asked, per destination and port, how it would route the connection, policy rules
included), an address a `local` route delivers to this host, the rest of its IPv6 site (a /32)
or of the IPv4 /16 around a public address on its interfaces, the DNS servers it uses, a
private address behind NAT64, a destination within 2 hops of this host (its router, a neighbour
in the same VPC: hop-limited probes ask right before each connection, and a destination is taken
as farther only when a router past the limit says a probe ran out of hops, never on silence), or a name
only a local resolver answers (`localhost`, `*.local`, `*.internal`, `*.lan`, single-label
names, …). Requester host names are resolved over DNS-over-HTTPS by public resolvers, never
through this host's own resolver. Anycast service addresses (`2001:1::/32`, AMT, AS112) are
refused too. See [SECURITY.md](SECURITY.md) for exactly what is refused and why.

It **fails closed**: while this host's public address of a family it routes is unknown
(outbound DNS and HTTPS to the reflectors blocked or intercepted), no requester connection goes
out over that family, and the miner says so at startup, when it changes, and in `zkminer status`;
`[egress] public_addresses` fixes it. A host with a public IPv4 address on an interface (a campus,
a data centre) or a default route through a tunnel (a full-tunnel VPN) does not start in public
mode until `[egress] internal_ranges` lists its own network's ranges (`[]` if there are none),
and stops making requester connections if that happens later (a VPN that comes up).

Run the miner with the host's network (`--network host` in a container): inside a container
it sees only the container's interfaces and routes, so list the host's networks and addresses
in `[egress] deny_cidrs` if it cannot.

**macOS.** The guard makes the same decisions on a Mac, unprivileged: the routing table comes
from the BSD routing socket's sysctl (what `netstat -rn` shows), the kernel is asked per
destination with an `RTM_GET` (what `route -n get` shows), and the near-hop probes follow the
same rule as on Linux: the routers' ICMP "time exceeded" is read from an unprivileged ICMP socket
and matched to its probe by addresses, ports and initial sequence number, which macOS gives only
through a private `TCP_INFO` option (a Mac where either cannot be read refuses every requester
connection, and says so once at startup). macOS has no
policy-routing rules; its interface-scoped routes (netstat's `I` flag, such as the system's
`utun` interfaces' IPv6 defaults) carry no ordinary connection, so they are neither default
routes nor uplinks, and a connection whose socket would leave by another interface than its
route names (a Network Extension VPN) is refused. A `utun` or `ppp` default route needs
`[egress] internal_ranges`, as a tunnel does on Linux. Details and residual differences:
[docs/netguard-macos.md](docs/netguard-macos.md). On Windows, whose TCP never reports a router's
"time exceeded", the near-hop check sends an ICMP echo beside each hop-limited SYN (through the
ICMP API, unprivileged, as `tracert` does) and takes a router's "time exceeded" for it as the
evidence, only where the SYN of the same hop limit got no answer (see SECURITY.md). Each SYN sets
`TCP_FAIL_CONNECT_ON_ICMP_ERROR`, which Windows has from Windows 10 version 2004 (build 19041):
on an older Windows (LTSC 2019, Server 2019 or 2016) every requester connection is refused, so
no job whose ELF must be downloaded is claimed, and the miner says so at start, in `zkminer
doctor` and in `zkminer status`, naming the build.

*Troubleshooting (macOS):* if every requester connection is refused with `this host's network
facts ... could not be read again`, the message names what failed. A file in `/etc/resolver`
that this user may not read (`Permission denied`) or that is larger than 1 MiB stops the guard,
because the system reads that file's DNS servers and the guard must refuse them: make it
readable (`sudo chmod 644 /etc/resolver/<name>`) or remove it. A symbolic link there that loops
is skipped with a warning. `the system configuration daemon did not answer` means `configd` is
not responding (restarting the Mac clears it). Every requester connection refused as near
(`within 2 hops ... accepted a connection`) while a VPN app is on that adds no `utun` route
points to a Network Extension proxy VPN (flow divert, app proxy): it is expected to accept every
connection itself, so every probe connects, and the guard cannot see past it.
`this kernel refused a route query sent as RTM_GET_SILENT` means the macOS version lacks a
routing-socket call the guard needs (none known among those the miner supports).

*Troubleshooting (Linux and macOS):* the hardening the macOS reviews added applies on every
platform ([docs/netguard-hardening.md](docs/netguard-hardening.md)). If every requester
connection is refused with `this host's network facts ... could not be read again`, the message
names what failed (on Linux a netlink read: the interfaces, routes, rules). A download refused
with `could not tell how near ... is (whether it is within 2 hops of this host): no router past 2
hops said a probe ran out of hops (a time exceeded), and silence is not taken as far (...)` comes
from a path whose routers at hops 2 to 4 sent no ICMP "time exceeded" for the probes (they filter
or rate-limit ICMP, as many cloud and corporate networks do, or the destination was down): the
guard admits a destination only on that evidence, so it refuses. Another attempt usually gets the
evidence on a rate-limited path; on a host whose first hops never send ICMP, every destination is
refused every time (cloud servers such as EC2 are not supported for now). This applies to every
store alike, AWS S3 included: from a path whose routers send ICMP, S3 is judged by distance like
any other server. Right after a host with IPv6
and no IPv4 (or IPv4 only through a CLAT, 464XLAT) joins a network, IPv6 destinations are refused
for up to 2 s (`NAT64 prefix is still being learned`); on any host they are refused while the
network names NAT64 prefixes the guard does not believe or cannot hold (more than two in one DNS
answer, more than four live ones in one router's advertisements): the refusal names the source,
and it clears as soon as that source names what fits (a router's next advertisement replaces what
it named before, and a PREF64 lifetime is believed for 30 minutes at most). Withdrawn, expired
and other networks' prefixes stay refused for an hour, then are forgotten; if a network names so
many that one withdrawn less than an hour ago must make room, IPv6 is refused there until that
hour ends. Once a forger on the network stops, such a refusal ends within about 95 minutes (one
forged advertisement: at the real router's next one). `its public ... address there is being
learned again` follows a move to another network (on Linux and Windows also a default gateway
that shows another link-layer address, until it shows the known one again or the new one holds;
a gateway whose neighbour entry is gone and does not come back when asked; or the uplink's link
going down and up): it clears by itself within seconds. `the connection to ... was dropped
once made` means the route changed between the check and the connection (a VPN coming up): the
next attempt is judged on the new route.

*Troubleshooting (virtual machines, every platform):* every requester connection refused as near
(`within 2 hops ... accepted a connection`) inside a virtual machine whose network adapter is in
NAT mode (VirtualBox, VMware Workstation or Fusion, Parallels Desktop): their NAT re-creates each
TCP connection from the host with a fresh hop count, so every destination answers the probes
itself and looks near, whatever `[egress] near_hop_limit` is (a higher one only refuses more).
Give the virtual machine a bridged network adapter (Hyper-V's virtual switches and Proxmox or KVM
bridges route the guest's packets, and are fine), or run the miner on the host. No setting turns
the check off outside developer mode, which is for a local test chain only. `zkminer doctor` runs
the near-hop decision on this host's real path, per family: to your `[chain] rpc_url` endpoint's
public address first, and, while `[egress] discover_public_addresses` is on (the miner contacts
Cloudflare then anyway), to `1.1.1.1:443` and `8.8.8.8:443` (or their IPv6 twins) when that looks
near. It says whether requester connections pass, every destination looks near, the path is
silent, or one address is answered for; when only the two resolvers were asked and both look
near, it says that may also be a firewall that blocks those two alone.

**Witness jobs.** The witness broker, which talks to your `[[evm_rpc]]`, mirror and artifact
endpoints for builders, has no network of its own: its sandbox denies every socket call. The
miner's *connector* makes each connection for it — the broker can only name one of the endpoints
in its config file, which the miner reads itself — and admits the address with this same guard
(the near-hop probe right before connecting included), using the miner's `[egress]` settings (the broker file's `[egress] deny_cidrs` are added to
them) and the miner's `[dev] private_network`. So a broker an attacker took over still reaches
only your configured endpoints. See SECURITY.md, "Witness jobs: the broker".

Give each chain two `[[evm_rpc]]` endpoints on independent nodes (distinct host and port) if you
can. When a builder asks for a block or state an endpoint lacks, two independent endpoints that
both lack it make the answer final, and so does one whose head is fresh (its latest block stamped
within `head_fresh_secs`, default 36 s; set a few of the chain's block times): the builder is then
judged on its own exit. With one endpoint per chain whose head is stale, the lag is unconfirmed and
the job is retried unblamed (up to 6 times) when its builder gave up or trapped.

| key | default | meaning |
|---|---|---|
| `[egress] deny_cidrs` | `[]` | More addresses no requester-caused connection may reach: CIDRs (`"203.0.113.0/24"`, `"2001:db8::/32"`) or bare addresses. Name the rest of your fleet and, on a cloud host, your VPC's IPv6 range (its other subnets have global addresses and are reached through the default route). Host bits must be zero. |
| `[egress] internal_ranges` | unset | The ranges of your own network this host reaches by the same route as the internet: a campus's or data centre's public ranges, your VPC's, what a full-tunnel VPN leads to. Refused like `deny_cidrs`. **Required** (`internal_ranges = []` states there are none) on a host with a global IPv4 address on an interface or an uplink that is not plainly physical: a default route out of anything but a NIC, bridge, bond, team, VLAN, macvlan, ipvlan, veth or VRF (so any tunnel or VPN, and `ppp` unless it is a PPPoE session), a default route in a routing table other than `main` (strongSwan's table 220), or one through a nexthop object whose interface cannot be read. In public mode the miner refuses to start without it, naming the reason; when such a condition appears later (a VPN that comes up after startup), every requester-caused connection is refused until it is set or the condition clears. |
| `[egress] ipv6_site_prefix_len` | `32` | The site refused around each of this host's global IPv6 addresses: its enclosing /N, 16 to 64. The default is the `/32` an organisation usually holds; it also refuses the rest of your own ISP's `/32` over IPv6 (a name there that also has an IPv4 address still connects over IPv4). Set 48 or 56 if your site is no wider and that is in the way. |
| `[egress] ipv4_site_prefix_len` | `16` | The site refused around each global IPv4 address on this host's interfaces: its enclosing /N, 8 to 32. |
| `[egress] discover_public_addresses` | `true` | Learn this host's public addresses (behind NAT) at startup and every 5 minutes from fixed reflectors — `ns1.google.com` and `1.1.1.1` over DNS, and Cloudflare's `https://1.1.1.1/cdn-cgi/trace` over HTTPS (also over IPv6, and on an IPv6-only host through its NAT64 prefix) — and refuse every address any reports. A family counts as known only when the HTTPS reflector or both DNS reflectors confirm it (and the DNS agreement counts for nothing when the HTTPS reflector's connection was made but its TLS or answer failed), for 10 minutes after the last confirmation, and only on the uplink it was learned on (discovery runs again when the default route changes); while a family this host routes is unknown, requester connections over it are refused. Off: `public_addresses` must name an address of every family this host routes, or the miner does not start. |
| `[egress] public_addresses` | `[]` | This host's public addresses as you know them (behind NAT, your router's; on an IPv6-only host, the NAT64 translator's IPv4 address). Refused as its own, and a family named here counts as known: set it where outbound DNS or HTTPS to the reflectors is filtered or intercepted. |
| `[egress] near_hop_limit` | `2` | Right before every requester-caused connection, probes limited to this many hops, one more and two more (`N`, `N+1`, `N+2`) connect to the destination at once, from the address the connection will use (a second round a second later if the first told nothing): a destination that answers one limited to `N` hops or fewer (accepts, or refuses with a reset) is this host's own network and is refused; it is admitted only when a router past the limit sends an ICMP "time exceeded" for a probe (and the destination answered none at that limit or below), and the connection is then made from the probes' source address and interface, from a new local port. Silence, an unreachable or anything else refuses (`could not tell how near`). A "hop" is a router that decrements the hop count: a box that hides one (a second NAT router behind the ISP's, a VPN) moves the limit; a virtual machine's NAT adapter that re-creates each connection from the host (VirtualBox, VMware Workstation or Fusion, Parallels Desktop) makes every destination near at any limit (see "Troubleshooting (virtual machines)"). 2 to 16. |
| `[egress] doh_resolvers` | Cloudflare, Google, Quad9 | The DNS-over-HTTPS resolvers requester host names are resolved with (never this host's resolver, `/etc/hosts` or a local stub): `https://` URLs whose host is a public IP literal, e.g. `["https://9.9.9.9/dns-query"]`. |
| `[egress] nat64_prefixes` | `[]` | NAT64 prefixes this host's translator uses besides the well-known `64:ff9b::/96` (RFC 6052: a `/32`, `/40`, `/48`, `/56`, `/64` or `/96`, e.g. `"2001:db8:64::/96"`). An address under one is judged by the IPv4 address it carries, so `<prefix>::10.0.0.1` is refused. The prefix a DNS64 resolver uses is learned at startup from this host's DNS servers (`ipv4only.arpa`, RFC 7050); name it here when it cannot be. |
| `[dev] private_network` | `false` | **Developer mode.** Lets those connections reach private destinations, so a local test network can serve programs from this machine (names then resolve through the system resolver, and no near-hop probe is sent). The only way to turn the guard off (there is no environment variable or flag). Needs `[dev] chain_id`; refused on Hemi mainnet (43111); while it is on, every start logs `DEV MODE: private network access enabled — never run on a public market`, `zkminer status` prints it, and the TUI's status bar shows a red `DEV MODE` badge. Never set it on a miner that serves a public market. |
| `[dev] chain_id` | unset | The test network `private_network` is meant for: it must equal `[chain] chain_id` (which the RPC confirms at startup), or the miner refuses the config. A config copied to another network does not open the guard there. |

The prover workers that run requesters' guests are confined before the first one runs: no
sockets of any kind, the filesystem limited by Landlock to what proving needs (nothing of your
home directory but `~/.risc0`/`~/.sp1` and a private temporary directory), and no reaching the
miner or other processes; `sp1-gpu-server` likewise, under a supervisor (its socket is in
the SP1 worker's private temporary directory, not in `/tmp`). This needs Linux with Landlock ABI 6, and ABI 8
(`TSYNC`) for the SP1 worker and GPU workers that start threads before their first guest; a worker
that cannot confine itself refuses to run guests. Workers (and the witness sandboxes) also refuse
to run guests while **any network or remote-capable FUSE filesystem, or an automount map, is
mounted where this user can reach it** (NFS, SMB, 9p and virtiofs shares, sshfs, rclone, a GNOME
session's gvfs, autofs `/net`, ...): Landlock cannot stop a path lookup, which would query that
filesystem's server. Of FUSE filesystems only two that root mounts are fine (lxcfs, and ntfs-3g
or exfat-fuse on a block device); a user's own FUSE mounts (gvfs, the document portal, AppImages,
rclone, ...) are not, whatever they call themselves. Unmount them, or run the miner as a dedicated
user (another user's FUSE mount without `allow_other` is closed to it) or in a container or mount
namespace that leaves them out. Confined workers also
change no file's mode, owner, attributes or times. Nothing a worker starts outlives it: each worker
runs in a cgroup of its own, with its memory ceiling, killed with `cgroup.kill` when the worker
ends (below the miner's when the miner runs in a cgroup delegated to it, such as under
`systemd-run --user --scope -p Delegate=yes zkminer run` or
[`contrib/zkminer.service`](contrib/zkminer.service), which has `Delegate=cpu memory pids`, else
in a scope of your systemd user manager; a system unit has no user manager, so one without
`Delegate=` leaves every worker with no memory ceiling, which the miner reports at start-up as
`PAGE: WORKERS-UNCAPPED` and `zkminer doctor` as a warning); a small reaper process
(`zkminer-worker-reaper`) kills every worker if the miner dies abruptly; and the miner kills every
worker the moment a filesystem that is not local is mounted. The CPU risc0 worker's Docker Groth16 wrap runs in
a helper process that accepts only a strictly checked prover input, with the image pinned by digest
and `--network none`. See [SECURITY.md](SECURITY.md#inline-workers-confined).

Unknown keys in `[dev]` and `[egress]` are errors, so a misspelt setting stops the miner
instead of being ignored. `ZKMINER_ELF_ALLOW_PRIVATE_URLS`, which older builds read, is no
longer read: move a test setup that used it to `[dev] private_network = true` with `[dev]
chain_id` set to the test network's chain id.

## Run

```bash
zkminer init --generate-key   # a key file only you can read (or: read -rs ZKMINER_PRIVATE_KEY; export ZKMINER_PRIVATE_KEY)
                              # on Windows the key file is the default; --key-source env keeps the variable
zkminer init --import-env-key # copy a key you already give as ZKMINER_PRIVATE_KEY into that key file

zkminer doctor                # will this miner claim and prove jobs, and if not, why not
zkminer status                # held locks, recent pages, benchmark age, balance, gas, stake, stats; --ack acknowledges the pages
zkminer status --locks        # also list each lock in the job journal: job id, lock deadline, state
zkminer status --address 0x…  # the same for any prover address, with no key (nothing is signed)
zkminer status --json         # the same as one JSON document (wei as decimal strings), same exit code
zkminer config show           # every config value and where it comes from (--json for a script)
zkminer stake 500             # approve + stake 500 HEMI (--dry-run sends nothing, -y skips the prompt)
zkminer benchmark             # measure real per-GPU proving throughput (--json for a script)
zkminer benchmark --calibrate # also time each segment size (po2); saves benchmarks.json
zkminer run                   # interactive TUI
zkminer -v run --headless     # headless; -v shows per-job claim/skip reasoning
zkminer run --watch-only      # watch the market; claim, sign and send nothing
zkminer stop                  # stop the running miner (drain); --keep-locks, --abandon, --force-exit, --wait
zkminer resume-claims         # allow new claims again after the slash latch or the daily penalty budget stopped them
zkminer unstake 100           # request 100 HEMI back (or --all for all free stake, --cancel to undo)
zkminer withdraw              # 7 days after an unstake: withdraw it, and any payouts the router holds
```

`stake`, `unstake` and `withdraw` take `--dry-run`, `--yes` (`-y`) and `--force` (send even with
the miner running on the key, which risks displacing a pending fulfil). `zkminer --help` lists the
rest (`simulate`, `witness`, `artifact`, `sp1-metal`).

With the miner running in the same home, `zkminer stake N` does not send from a second process:
it asks the miner (a file, `~/.zkminer/stake-request`, private to you), which stakes with its own
transactions and answers with the transaction or why not, and logs `PAGE: STAKE-REQUEST`. The
miner sends it once no fulfil or release of its own is being sent, and stakes on request at most
the larger of what holds its claims back and the stake for one more job at once (and never more
than the wallet holds); for more, stop it and run `zkminer stake N`. The dashboard's Wallet tab
does the same with `[s]`, then `y` within 15 s to confirm, offering that amount. Staked HEMI comes
back only 7 days after an unstake.

### How much to stake

A claim locks the job's collateral at its maximum price, `max(ceil(max price x rate / 10,000),
floor)`, where the floor is the deployment's `MIN_COLLATERAL_AMOUNT` (100 HEMI on 743111). At the
usual 150% rate a job with a maximum price up to 66 HEMI locks the floor; most testnet jobs do. The
collateral caps (see the notes below) let the jobs held at once lock at most half the stake, but
never less than the floor, so one job fits a stake of the floor, and from two jobs at once the stake
must be twice what they lock:

| GPUs (jobs at once) | Stake, jobs at the 100 HEMI floor |
|---|---|
| 1 | 100 HEMI |
| 2 | 400 HEMI |
| 3 | 600 HEMI |
| 4 | 800 HEMI |
| each GPU more | +200 HEMI |

Dearer jobs lock more: at a 150 HEMI lock, one job needs 300 HEMI and two need 600. With other
`max_locked_stake_fraction` or `ZKMINER_MAX_JOB_COLLATERAL_FRACTION` values the figures change:
`zkminer status` prints them for your settings, with how many jobs your stake holds at once and the
`zkminer stake` for one more; `stake --dry-run` shows the change; the setup wizard offers the figure
for the GPUs it found; and when the stake-wide cap holds claims back, the dashboard names the
`zkminer stake` that lifts it.

### ETH for gas

The node admits a transaction only while the balance covers its gas limit at its fee cap, and a
fulfil is sent with a 10M gas limit (`[chain] fulfill_gas_limit`, a floor; above 30M, the block gas
limit, it is refused at start). So the miner claims only while
the key's ETH covers the fulfil of every lock it holds plus one more claim (300k gas) and its fulfil,
at today's fee; below that it holds new claims and logs `FUNDS-SHORT` in ETH, with the address and
what to send (a `PAGE: FUNDS-SHORT` when even the locks already held are short of their fulfils).
Keep about **0.05 ETH per lock held at once** while the base fee is low, and more when it is
high. The node checks the balance against each transaction's gas limit times its max fee, for every
transaction of the key it holds at once, and the max fee is about 2 x the chain's base fee plus the
tip (`[chain] fee_ceiling_gwei` bounds only the tip): 10.3M gas at a 4 gwei max fee is 0.041 ETH. The
miner never bids a max fee above nine tenths of the balance over the gas limit (4.5 gwei for a fulfil
at 0.05 ETH), and a fulfil whose max fee is under the base fee is not mined: in a base-fee spike,
fund the key for 10M gas x (2 x the base fee + the tip) per lock held. Without look-ahead the miner
holds one lock per GPU; with `queue_horizon_secs` it may hold up to 3 x `max_concurrent_proofs`, so
up to about 0.15 ETH per GPU at a low base fee. What a job really spends is much less: its claim and
fulfil use about 1M gas, about 0.00024 ETH at the fees `hemiprove-abi/INTERACTION_GUIDE.md` works
with. `zkminer status` and `zkminer doctor` print the need at today's fees; `zkminer stake` refuses before sending anything
when the ETH cannot pay the approve and the stake, and warns after a stake when the balance is below
one claim's need.

That guide is the contracts' own, kept here as it was published, and where it sends a transaction
by hand (its manual `releaseJob` step) it shows `cast send --private-key "$PK"`. Never send with
the prover's key that way: a command's arguments are visible to every user of the host (`ps`,
`/proc/<pid>/cmdline`) for as long as `cast` waits for the receipt, and the key is the stake. Give
`cast` the key through a keystore it decrypts itself: `cast wallet import <name> --interactive`
once (it asks for the key and a password at a prompt), then `cast send --account <name> ...` with
the rest of the guide's arguments. As the guide says, stop the miner first (`zkminer stop
--keep-locks`): one sender per key.

`[chain] fee_ceiling_gwei` (default 4) is a hard limit on the tip: no transaction of the key carries
a priority fee above it, whatever the RPC endpoint reports. A transaction that stays unmined is
re-sent with a higher tip, up to the ceiling and no further, each time with a max fee from the base
fee of that moment, up to what the node admits for the balance. A fulfil stops two 12.5% steps
below the ceiling (about 79%), so that its own release can still out-bid it; from there it is
re-published as it is, with its max fee raised to half of what the balance still admits after the
key's other pending transactions and one release, so that a base fee that keeps rising does not
leave it unminable while other locks' fulfils and releases can still be sent. Transactions of one key are mined in nonce order, so
a fulfil held there also holds every later transaction of the key: when another lock's release is
due first (the lock nearest its deadline goes first), that release takes the held fulfil's nonce
and the fulfil goes on at a fresh one. The self-transfers the miner sends to keep its nonces in
order (a filler, a gap fill) are raised the same way while they stay unmined. While the going tip is
above the ceiling (a fee spike) the miner's transactions wait, and a lock whose fulfil and release
both wait past its deadline is slashed: raise `fee_ceiling_gwei` if you want the miner to bid
higher in a spike, and fund the key for it (`fulfill_gas_limit` x the ceiling per lock held). A
fulfil that reaches its top bid while the tip is still above it stops new claims and pages
`NONCE-JAMMED` at once, with the time to act by. A fixed `[chain] gas_price_gwei` is every
transaction's first tip, and a fulfil bids at most about 0.79 x the ceiling (3.16 gwei at
the default), so a fixed price from about 0.7 x the ceiling up leaves a fulfil no step: it is
never re-sent higher, and one held out by higher tips is never out-bid by its own ladder. From
about 0.89 x the ceiling up, claims and releases have no step either: an unmined claim is given up
after its first rung. A price at or above the ceiling also raises the ceiling to itself, so a
fulfil is then sent at 0.79 x the price. The miner says so at start and
`zkminer doctor` warns of it; leave `gas_price_gwei` unset, or set `fee_ceiling_gwei` to at least
twice it.

The ceiling is read at start: to bid higher in a spike, raise `fee_ceiling_gwei`, then `zkminer stop
--keep-locks` and start again. The journal keeps each lock's finished proof (except a witness lock's,
which is proven again from its bundle), and `~/.zkminer/lock-sends` the last fulfil and release
signed for it. Before it sends anything, the next start sends a pending fulfil or release again as it
was signed; the lock then goes on at that nonce, re-bid up to the new ceiling, and the nonce is never
filled with a self-transfer.
A keep-locks stop still releases, at the old ceiling, the locks too close to their deadline to keep
(those releases are re-bid the same way at the next start), so stop early in a spike, and fund the
key for the higher bids.

The Keccak STARK ids send their sessions from uploader keys the miner derives from the prover key
(one per GPU, plus one; their addresses are logged at start), and the prover key keeps them funded:
a key below its floor is topped up to `[prover] pq_uploader_top_up_wei` (0.01 ETH). Nothing sweeps
that ETH back, so what leaves the prover key is bounded by your figures, not by what the RPC
reports: one transfer never brings a key above 4 times the top-up level, a key is sent at most 24
times that level in any 24 hours (0.24 ETH per key by default), a key gets no second transfer until
its balance, read at the first one's block, shows it, and the prover key keeps what the fulfils of
the locks it holds need. Each transfer is recorded in `~/.zkminer/pq-seals/top-ups-<chain id>.json`,
so a restart does not forget them. When a bound stops a top-up the miner pages and says what to do:
`PQ-TOPUP-LIMIT` (the 24-hour total), `PQ-TOPUP-UNSEEN` (a mined transfer the key's balance does not
show: check the RPC), `PQ-TOPUP-RESERVE` (send ETH to the prover key), `PQ-TOPUP-CAPPED` (fees above
what four top-ups cover), `PQ-TOPUP-PENDING` (a transfer neither mined nor replaced, or unreadable,
for ten minutes), `PQ-TOPUP-RECORD` (the record of transfers is there and cannot be read, for example
while another program holds it open, or after going back from a newer release that wrote it in a
newer format: nothing is sent, nor written over it, until it reads again; the page says what to do). A
transfer the node answers with an error stays on the record unless the error refuses the
transfer itself (nonce, fee, funds, gas): an answer such as a forwarding endpoint's timeout may come
after the transfer was taken. Every transfer the node may have taken counts toward the 24-hour
total, also one replaced by the miner's own self-transfers during a stall, so a long stall can use
up the day's total without funding anything (`PQ-TOPUP-LIMIT` for up to 24 hours after). The key
goes on with what it holds, no Keccak STARK job is claimed while
no key can pay for a session, and a held Keccak STARK lock whose session finds no key that can is
released at the penalty, as before when no key could be funded. You may always send ETH to an
uploader address yourself, or raise `pq_uploader_top_up_wei`, which raises both bounds.
Each session transaction is recorded in `~/.zkminer/pq-seals` before it is sent, and so is the
seal a session is resumed from, so that a restart knows what is pending. A record that cannot be
written (a full disk; on Windows, another program holding the file open) is tried again, then
paged (`PQ-RECORD-UNWRITABLE`), and the session goes on from memory rather than give up a finished
proof; a crash before records can be written again leaves the restart without them, and the job
is proven again. Free space on that disk as the page says.

`run --watch-only` runs every check up to the claim against the live market and logs each
job's verdict instead of claiming it: `WATCH <job>: WOULD CLAIM at …` for a job this miner
would take, and for every open job, what its descriptor, measurement, journal binding and
claim quote show, whatever this host's GPUs or stake. It signs with a throwaway key, and its
transport refuses every send. It also skips lock recovery and the nonce watchdog, and never
writes the job journal, so it cannot touch the locks or nonces of a miner running on the same
key. It keeps its own ELF cache (`~/.zkminer/watch/elfs`), starts workers only for the proof
systems this build serves, and paces its RPC to 1 request/s, since it shares the endpoint's
per-IP limit with any miner on the same host. A `chain.max_requests_per_sec` in the config
overrides that for both, so give watch-only its own config file (`zkminer --config …`) if
the miner's sets one. It does execute guests, though, so don't run it on a host whose RAM a live
miner needs. It is always headless. It watches as the configured key's address unless you pass `--address 0x…`, which
needs no key at all. It measures guests on the CPU, so it runs on a host without a GPU if
`[prover.worker_binaries]` names a risc0 worker.

Its verdicts are a rehearsal, not a replay. Its per-job report measures every job on the same
measure workers and RPC budget the WOULD CLAIM decisions use, so on a busy market those can
come a tick or two later than a real miner's would, and the per-job reports can lag well
behind the market.

Verbosity is `-v`/`-vv`/`-vvv`, before or after the subcommand. Without `-v`, `RUST_LOG` is honoured
when set (`RUST_LOG=zkminer=debug,warn`; one that does not parse is warned about and the default
used); `-v` overrides it. The dashboard's activity lines are logged too (at their level, a line
the miner has already logged once only), so a headless run and the log file show the same events
as the Logs screen. Where logs go
depends on the command: the dashboard (`zkminer run`) writes them only to
`~/.zkminer/logs/zkminer.log.<date>` (a new file each day, UTC), a headless run to stderr and that
file, and every other command to stderr only, so `zkminer benchmark --json` on stdout stays
machine-readable. A worker's own output
(what a guest prints) is not shown: one line per worker per minute says how many lines and bytes
it printed. To debug a guest, `ZKMINER_WORKER_OUTPUT=stderr` shows its lines on stderr (rate-capped;
not in the dashboard). Don't leave it set with guests you don't trust: what they print then reaches
stderr, and a service's log file.

Worth knowing:

- **The miner benchmarks itself at startup when it has to.** If the saved results don't cover
  every card and prover it started, `zkminer run` benchmarks the GPUs, shows the results on the
  Benchmark screen, and claims no jobs until that finishes. `--watch-only` skips it.
- **`benchmark` and the miner exclude each other.** `zkminer benchmark` holds the miner's
  `~/.zkminer/miner.lock`, so it refuses to start beside a miner of the same home directory, and a
  miner does not start during one: stop the miner first. Nothing stops a benchmark beside a miner
  of another home or user on the same host, and both would drive every GPU: don't.
- **If the miner sits idle with jobs available, suspect collateral.** Available
  collateral is `staked − locked`, and a claimed job that passes its deadline locks
  collateral permanently. This surfaces as a throttled warning at default verbosity.
- **A job that would wait for a GPU is sized on the wait too.** A job claimed behind other work
  (look-ahead's queue, `[prover] queue_horizon_secs`, or a backend that proves fewer jobs at once
  here than there are GPUs, such as SP1 on a Windows host with about 100 GB of RAM) is claimed only
  if `[prover] deadline_safety_margin` (default 1.5) times the wait and its own proof together fits
  its window: the work ahead is an estimate too, and a GPU that runs slow is late on both. Each SP1
  proof ahead also counts its set-up and Groth16 wrap: at least the 120 s its own window allows for
  them, more where several SP1 proofs here may wait their turn for the shared wrap. With look-ahead
  on, a GPU still proving a job that has run past even that margin takes no queued job until that
  proof ends, and the jobs it holds back say "waiting for a proof running past its estimate". A
  job waiting for its turn, or retried on another GPU, holds no GPU meanwhile.
- **Stopping can cost locks, so choose how.** Releasing a lock costs 5% of its collateral
  at its deadline and up to 30% with the whole fulfilment window left. There are three ways
  to stop:
  - **Drain** (the default): stop claiming, let the jobs in flight finish and be paid, then
    exit. That can take up to 50 minutes, after which whatever is still held is released.
  - **Keep locks**: stop claiming and exit without releasing (exit status 75), after any proof
    already being submitted lands; a lock too close to its deadline for a restart to release
    it in time is released first. That takes seconds to several minutes. The next start picks
    the locks up from `~/.zkminer/job_journal.json`: it fulfils a lock whose proof was finished
    with the journal's record of that proof (a fulfil still pending is sent again and re-bid at
    its own nonce), proves again each other lock that still has time, and releases the rest.
    Use it for restarts and upgrades, and start again by the time it prints (the earliest kept
    lock's cutoff less ~15 minutes for the restart and a release): a lock left past its
    deadline is slashed.
  - **Abandon**: release everything now, then exit.

  In the dashboard, `q` or Ctrl+C asks which one when jobs are held: `d` drain, `k` keep
  locks, `a` abandon (then `y` to confirm), `Esc` to keep mining. The dashboard stays open while
  the miner stops, and `a`, `k` and `x` (force exit) still change course, each confirmed with
  `y`; a second Ctrl+C does nothing. An answer that comes within 0.4 s of its question, or of
  the key before it, chooses nothing and closes the question. Keys that arrive faster than
  anyone types, as text pasted into a Windows console does (it sends a paste as key presses),
  only move between tabs and type into the Logs filter: a paste never stops the miner, stakes,
  changes a setting or acknowledges a page.

  From another terminal or a script, `zkminer stop` drains, `zkminer stop --keep-locks` keeps
  the locks, `zkminer stop --abandon` releases everything and `zkminer stop --force-exit`
  exits at once; `--wait` waits for the miner to exit. It works on Windows too. It talks to
  the miner running under the same home directory, so run it as the same user.

  **To change the config**, edit it, then `zkminer stop --keep-locks` and start the miner again
  (a supervisor with `Restart=on-failure` does that for you): the miner reads its config at start
  (only `[witness] enabled` is read again while it runs), and a keep-locks stop hands the held jobs to the next start instead of releasing them.
  On Windows save it in place (Notepad does): an editor that saves by writing a new file and
  renaming it over the old one (Vim by default) leaves the new file without the label that keeps
  the Low-integrity workers out until the miner finds it (before its next worker, within 2
  minutes, `PAGE: SECRET-WAS-OPEN`).
  At start it first drives on the locks its journal names. Then it reads the chain for jobs it
  locked that the journal does not know, newest blocks first and a part every half minute while
  it mines (`recovery scan: blocks A..=B` in the log, progress every few chunks, and `Recovering
  locks` on the dashboard's status bar until all of it is read). `zkminer status --locks` lists
  what the journal holds meanwhile.

  Signals, for headless and supervised runs: SIGINT (Ctrl+C) drains, a second one abandons,
  a third exits at once. A signal during a drain already under way counts as the second: a
  Ctrl+C after `zkminer stop` abandons (the contrib unit's `systemctl stop` does not: it asks
  for a drain and waits). A signal never force-exits an abandon it did not start; the one after
  does. During a keep-locks stop, signals
  never abandon (only `zkminer stop --abandon` or `a` does); the third still exits at once.
  Closing the dashboard's terminal (SIGHUP) starts a drain if no stop was chosen, and
  otherwise changes nothing. SIGTERM, the default stop signal of systemd, `docker stop` and
  Kubernetes, starts releasing every held lock at once, because a supervisor kills the process
  before any drain could finish. The releases go out nearest deadline first, each lock's reads
  and send before the next lock's, but each takes some 7 requests of the endpoint's budget
  (about 2 s at the default 4 per second): within docker's default 10 s some 4 locks are
  released, within Kubernetes' default 30 s some 14; the rest stay held for the next start. Give
  the supervisor a longer stop timeout if more are held, or stop the miner yourself first. A
  claim still on its way when a stop releases the locks is
  waited for (30 s under a supervisor, the claim's whole ladder otherwise) and then released
  with them; one that has not been mined by then stays in the job journal and the miner exits
  with 75: start it again, or that lock is slashed at its deadline.
  [`contrib/zkminer.service`](contrib/zkminer.service) sets
  `KillSignal=SIGINT`, `KillMode=mixed` and a long `TimeoutStopSec`, so `systemctl stop`
  drains, and `Restart=on-failure`, so `zkminer stop --keep-locks` restarts it in place. It
  also sets `Delegate=cpu memory pids`, which gives every worker a memory ceiling, and
  `OOMPolicy=continue`, without which systemd stops the whole unit (a drain, then a restart)
  when the kernel kills one worker for memory; a unit installed from an older copy has neither:
  copy the new one over it, `systemctl daemon-reload`, and restart the miner when its locks
  allow (`zkminer doctor` says whether the installed unit has both). A key in the unit's
  `/etc/zkminer/env` must be readable by root only: create the file with `sudo install -m 600
  -o root -g root /dev/null /etc/zkminer/env` before the key goes in (an editor or `tee`
  alone makes it readable by every user), or pass the key as a systemd credential (the unit
  shows how). The miner pages `KEY-FILE-READABLE`, and `zkminer doctor` fails, when other
  users can read or change the key's file; doctor also checks that only root and the miner's
  user can replace the miner, its workers, its configuration and `~/.sp1/bin`. To
  upgrade, `install -m755` the new miner and every worker over the old ones (all of them: a
  worker from another build is refused), then `zkminer stop --keep-locks`. For Docker, run
  with `--stop-signal SIGINT --stop-timeout 4200 --restart on-failure` and keep `~/.zkminer`
  on a volume (`-v zkminer-home:/root/.zkminer`): the kept locks are found through the job
  journal there, and a new container without it never finds them. The miner runs as root in
  that container, and its workers drop every capability; `--cap-drop=ALL --security-opt
  no-new-privileges`, or `--user` with a uid that owns the volume (mounted at that user's
  `~/.zkminer`), narrows the container further. Restart in place with
  `docker exec <container> zkminer stop --keep-locks` (not `--wait`, which ends with the
  container); for a new image, start the new container on the same volume promptly. On
  Windows, the workers have consoles of their own, so Ctrl+C reaches only the miner. In a console
  you sit at (not a service), Ctrl+C is also the copy key (Windows Terminal sends it whenever
  nothing is selected; copy with Ctrl+Shift+C), so there the ladder goes only as fast as you
  deliberately take it: the first Ctrl+C or Ctrl+Break keeps the locks when any are held (a drain
  when none are; for a drain with locks held, run `zkminer stop`), presses less than a second
  apart count as one, and releasing the locks, then a force exit, each take another press between
  3 and 30 s after the miner said so (after a first Ctrl+C that keeps the locks, the miner waits
  out those 30 s before it exits, so that the press can still release them). A service wrapper's Ctrl+C only ever drains, however often
  it comes. A miner started with `start /b` (or by a program that starts it in a process group of
  its own) in a console it shares ignores Ctrl+C, as Windows passes that on, and Ctrl+C there is
  the foreground program's: stop it with Ctrl+Break or `zkminer stop`. In a console of its own, or
  as a service, the miner turns Ctrl+C back on at start. Closing the console window gives the
  miner only seconds, so it stops as keep-locks: the locks stay held for the next start (the locks
  too close to their deadline are released first, at once, before it waits for any proof being
  submitted, also when the window closes during a stop already under way), and its workers end
  with it. Nothing starts an interactive miner again after that,
  so an unattended Windows miner belongs in the service set-up (below), not in a terminal window:
  a terminal can be closed, by you or by a program, and the locks then wait for you. Windows
  Terminal (the default terminal of Windows 11 22H2 and 23H2, and on Windows 10 if you use it) is
  closed by the Microsoft Store whenever it updates itself; the miner warns at start when it runs
  in it. A close with locks held pages `LOCKS-KEPT` with the time to start again by, so the alert
  reaches `pages.log` and the event log, not only the window that closed. A dashboard
  that can no longer draw (its console's host process was ended, which sends no event, or it
  failed) does not stop the miner on Windows: it carries on without it as a headless miner would,
  mining and driving its locks, and pages `DASHBOARD-GONE`; stop it with `zkminer stop`. With
  Low-integrity workers the miner labels its console's host, and the terminal program that started
  it (as a service, the service host that started the miner), as it labels itself, so that no
  worker can end them. A classic console window (Console Host) holds a program's output while a
  selection is open, and one click in the window opens one: the miner turns QuickEdit off while it
  runs and puts it back as it exits. On any OS a console that takes no output (the Pause key,
  Ctrl+S, a pipe nobody reads) costs only console lines: the miner writes them from a thread of
  its own, drops what does not fit in its queue, says how many once output flows again, and its
  log files keep everything it logged or said from the moment logging started (its stop messages
  and reports included; a worker's output the miner forwards on request is the console's only). Signing out, restarting or shutting Windows down ends the miner
  without warning (Windows does not tell a program that loads its graphics libraries, as the miner
  does, that it is shutting down): it releases nothing, its locks stay in the journal, and a proof
  it was in the middle of counts as an interrupted one. Windows Update restarts a PC by itself.
  Nothing starts the miner again unless you set that up: run it as the service below (it starts at
  boot, before anyone signs in), or start it again yourself by the time `zkminer status` prints. A
  restart of Windows does not wait for a service's drain either: Windows gives a service about
  20 seconds (NSSM takes no longer preshutdown notice, whose default would be 10 s), so while
  Windows is shutting down the service's stop is a keep-locks stop, which first releases each lock
  too close to its deadline to outlast the restart and keeps the rest for the next start. Before a
  restart you choose, `zkminer stop --keep-locks --wait`; keep automatic restarts out of the hours
  the miner holds locks. **Shut down is not a stop for a service:** with fast startup (Windows'
  default) Shut down from the Start menu or the power button hibernates the service miner with its
  locks and proofs and restores it at the next power-on as if no time had passed. Each lock whose
  deadline passed meanwhile is lost (the miner pages `SLEPT-WHILE-HOLDING` as it resumes) and it
  carries on with the rest; Restart does stop it. Before you turn a PC off, `zkminer stop --wait`
  as the service account, then `nssm stop zkminer`, and never start the same key on another PC
  while this one may be switched on again. To be told when no miner is running with locks held, schedule `zkminer
  status` (exit status 2) every few minutes; the event-log alert cannot say it.

  Exit status 75 means it stopped with locks still held (or by keep-locks): start it again
  well before their deadlines. A miner killed outright (SIGKILL) picks its locks up the same way.
  Under `Restart=on-failure` (or Docker's `--restart on-failure`) that exit restarts it, and the
  restarted miner mines again; to stop it for good, use `systemctl disable --now` (a plain
  `systemctl stop` starts again at the next boot) / `docker stop`, which the supervisor never
  restarts. After installing new workers, restart only with `zkminer stop --keep-locks`, not
  `systemctl restart`: the old miner would drain for up to 50 min while any worker it respawns
  is the new build, which it refuses. A reboot or poweroff under the systemd unit drains like
  `systemctl stop` and can hold the shutdown for up to 70 minutes; a hypervisor or cloud stop
  rarely waits that long, and whatever it cuts off keeps its locks. So stop the miner first
  and let it finish, or `zkminer stop --abandon`, or, for maintenance you'll be back from
  soon, `zkminer stop --keep-locks --wait && sudo systemctl stop zkminer` (within the 10 s
  before systemd restarts it). On Windows, see the next two points.
- **Windows: sleep, restarts, the clock and antivirus.** While the miner holds a claimed job (or
  is sending a claim) it asks Windows not to fall asleep by itself, renews the request every
  minute and after a wake, and withdraws it when it holds none: an idle miner lets the PC sleep
  on its usual timer, and a sleeping miner sees no jobs. Windows ignores the request for a sleep
  someone asks for (the Start menu, the power button, closing a lid), at a critical battery
  level, and on a Modern Standby laptop on battery five minutes after its sleep timer. A lock
  whose deadline passes while the PC sleeps loses its whole bond; at the wake the miner drives
  what is left. Set Sleep and Hibernate to Never while it mines, keep a laptop open and on mains,
  and do not mine on battery: on battery Windows runs programs at their most efficient speed, so
  the miner claims nothing new while the PC runs on its battery (`PAGE: ON-BATTERY`; held locks are
  still driven; `ZKMINER_MINE_ON_BATTERY=1` claims anyway), and it takes itself and its workers out
  of Windows' power throttling. Nothing starts an interactive miner again after a restart, a
  sign-out or a power cut: run it as the service below (it starts at boot, before anyone signs
  in), or as a logon task for the signed-in user. Make it in Windows PowerShell without Task
  Scheduler's defaults, which end a task after 72 hours and when a laptop goes onto battery, in a
  task folder of your own name (any account can make a task or folder in the root first, so not
  `\zkminer`):

  ```powershell
  $me = "$env:USERDOMAIN\$env:USERNAME"
  $s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
  Register-ScheduledTask -TaskPath "\zkminer-$env:USERNAME\" -TaskName miner -Settings $s `
    -Trigger (New-ScheduledTaskTrigger -AtLogOn -User $me) `
    -Principal (New-ScheduledTaskPrincipal -UserId $me -LogonType Interactive -RunLevel Limited) `
    -Action (New-ScheduledTaskAction -Execute conhost.exe -Argument '"C:\Program Files\zkminer\zkminer.exe" run --headless')
  $t = Get-ScheduledTask -TaskPath "\zkminer-$env:USERNAME\" -TaskName miner
  $t.Principal.UserId; $t.Settings.ExecutionTimeLimit   # your account; PT0S
  ```

  `conhost.exe` gives the miner the classic console, which a Windows Terminal update cannot close
  (with Terminal as the default terminal, a console program the task starts directly may be handed
  to it). If registering says "Access is denied", or "Cannot create a file when that file already
  exists" and the task is not one you made before, another account took that name: pick another. Task
  Scheduler is believed to restart a task only when it cannot be started, not when the miner
  exits: schedule `zkminer status` as below to be told. A start made before the network is up waits
  for the chain while it holds locks, and pages `CHAIN-UNREACHABLE` after a minute. A PC clock
  that jumps ahead by more than a job's remaining time makes the miner release the job at the
  penalty; a clock more than 15 hours off is not corrected by Windows itself (a dual-boot PC, a
  dead clock battery): set it by hand (`PAGE: CLOCK-SKEW` says which way it is off). Keep your
  antivirus on: a program it removes from `~/.zkminer\elfs` is simply never claimed, and the
  risc0 workers write a proof's segment files masked, so no requester can put a byte pattern of
  its choosing on the disk. If it removes or blocks the miner or a worker binary, every job of
  that backend held is lost: restore the file, report the false positive to the vendor, and look
  at its history after the first day.
- **A Windows service runs as a dedicated standard user, with its key in a file.** The miner's
  workers run requesters' guest programs as the account the miner runs as, so give the miner an
  account of its own with no other rights. `zkminer run` refuses LocalSystem, LocalService and
  NetworkService (NSSM's default is LocalSystem): a guest that broke out of a worker would have
  that account's rights, and under LocalSystem the miner could not keep any worker from its key.
  It refuses an administrator's account as a service too (UAC filters no service logon), and a
  start that cannot tell which account it runs as. `zkminer simulate`, which runs requesters'
  guests as well, refuses the same accounts.
  `ZKMINER_DANGEROUSLY_ALLOW_PRIVILEGED_ACCOUNT=1` runs it anyway, paged at every start. On
  Windows Server the built-in Administrator runs every program elevated by default: do not mine
  as it, make a standard user, or use the service recipe (Windows service). An
  elevated (administrator) console is paged (`PAGE: ELEVATED`), not refused, and so is an
  administrator's OpenSSH, WinRM or PsExec logon or a "highest privileges" scheduled task (only a
  token with the SERVICE group counts as a service); an administrator's console that is not
  elevated is warned of. A refused start whose journal holds locks proves none of them: it holds
  them, starting no worker, pages `PRIVILEGED-ACCOUNT` every 5 minutes, and releases each one only
  as its cutoff comes near (the release penalty is the job's flat one, 5% by default, the same as
  at once), so stopping it and starting the miner as the right account in the meantime still
  proves them, but only if that account signs with the same key: copy the key, `job_journal.json`
  and `slash_latch.json` into its `.zkminer` first (Moving from LocalSystem, below, "Keep the
  address"). With a new key nothing proves them: leave the refused process to release them, or
  release them now with `zkminer run --release-held`. Stop a refused service with `nssm stop
  <service>` (it ends at once, keeping its locks): `zkminer stop --keep-locks` exits 75, which a
  service set to restart starts again. While it holds locks it keeps the PC awake, as the miner does (`PAGE:
  SLEPT-WHILE-HOLDING` if it did not run for minutes anyway), and it keeps the slash latch (below)
  current. `zkminer stop --keep-locks` stops it keeping what is left, `zkminer stop` (a drain)
  lets it go on releasing each lock near its cutoff and exit once none is left, `zkminer stop
  --abandon` releases everything now, and `zkminer run --release-held` releases everything at once
  from the start.
  From an administrator PowerShell:

  ```
  net user zkminer * /add
  Set-LocalUser -Name zkminer -PasswordNeverExpires $true
  copy nssm.exe "C:\Program Files\zkminer\"
  cd "C:\Program Files\zkminer"
  .\nssm install zkminer "C:\Program Files\zkminer\zkminer.exe" run --headless
  .\nssm edit zkminer
  .\nssm set zkminer AppStopMethodConsole 3900000
  .\nssm set zkminer AppExit Default Restart
  .\nssm set zkminer AppExit 0 Exit
  .\nssm set zkminer AppExit 130 Exit
  .\nssm set zkminer AppRestartDelay 30000
  .\nssm set zkminer AppStdout C:\Users\zkminer\.zkminer\logs\service.log
  .\nssm set zkminer AppStderr C:\Users\zkminer\.zkminer\logs\service.log
  .\nssm set zkminer AppRotateFiles 1
  .\nssm set zkminer AppRotateOnline 1
  .\nssm set zkminer AppRotateBytes 10485760
  New-EventLog -LogName Application -Source zkminer
  sc.exe privs zkminer SeChangeNotifyPrivilege/SeCreateGlobalPrivilege/SeIncreaseWorkingSetPrivilege
  ```

  `net user zkminer * /add` asks for the new account's password at a prompt, and `nssm edit
  zkminer` opens NSSM's dialog: on its Log on tab choose "This account", enter `.\zkminer` and
  that password twice, and press "Edit service" (NSSM then also grants the account "Log on as a
  service"). Do not give the password as an argument (`nssm set zkminer ObjectName .\zkminer
  <password>`): PowerShell keeps every line typed in the administrator's history file
  (`ConsoleHost_history.txt`), where any program the administrator runs can read it, and that
  password is all that stands between those programs and the miner's key file. Where there is no
  desktop for the dialog (PowerShell remoting), ask for it at a prompt instead: `$c =
  Get-Credential .\zkminer`, then `.\nssm set zkminer ObjectName .\zkminer
  ($c.GetNetworkCredential().Password)`, which keeps it out of the history.

  A local account's password expires after 42 days by default, and a service whose password has
  expired fails to log on at its next start: nothing runs, and every lock kept for that start is
  slashed. `Set-LocalUser ... -PasswordNeverExpires $true` (or `wmic useraccount where
  name='zkminer' set PasswordExpires=false`; not `net user /expires:never`, which is the
  account's expiry, not its password's) prevents that. `zkminer doctor` fails while the service's
  account has a password that can expire, has expired, or is disabled or locked out, and the
  miner pages it at start-up (`PAGE: PASSWORD-EXPIRES`, again daily once it is two weeks away).
  Log on as the account (`runas /user:zkminer cmd`) only after the flag is set.

  NSSM restarts its program after every exit unless told otherwise. The `AppExit` lines make it
  stop the service when the miner stops on purpose (exit 0: a drain or an abandon; 130: a force
  exit) and start it again otherwise (75, a keep-locks stop or locks left for the next start; a
  crash), 30 s later. Without them `zkminer stop` only restarts the miner, which claims again.
  `AppStopMethodConsole` is how long NSSM waits after its Ctrl+C (which starts a drain) before it
  kills the miner: 65 minutes covers a drain and its releases, where NSSM's default 1.5 s cuts it
  off. `zkminer doctor` and `zkminer stop` warn of a service that restarts on 0 or 130, and
  doctor of a shorter stop timeout.

  A service logon gives the account `SeImpersonatePrivilege` through the SERVICE group, and with
  it a guest that broke out of a worker could make itself SYSTEM. `sc privs` leaves the service
  (NSSM included) only the three privileges named. Whatever the service is given, `zkminer run`
  removes every other privilege from itself at start-up and from each worker before it runs; a
  worker that still holds a dangerous one is not started (`PAGE: WORKER-PRIVILEGES`).

  Install the miner, its workers and `nssm.exe` (the program the service actually starts) in a
  directory only administrators can write (`C:\Program Files\zkminer`), not in a new folder under
  `C:\`, which every local user can write to: a user who can replace any of them runs code as
  the miner's account, key included. Keep its config in the account's own `.zkminer` (`zkminer
  init` run as the account writes it there, private to it), not in `C:\Program Files\zkminer`:
  a file made there inherits reading for every local user and for every AppContainer (`ALL
  APPLICATION PACKAGES`), and an AppContainer, the witness sandboxes among them, reads a file
  its DACL grants whatever the label the miner sets, so they and every other account could read
  the RPC URLs and the provider keys in them. A config the account does not own that others can
  open is paged at start (`PAGE: CONFIG-READABLE`, with the `icacls` commands that make it the
  account's and SYSTEM's alone) and fails `zkminer doctor`, witness serving's self-test fails
  naming it, and no witness sandbox starts beside it; one the account owns is made private at
  start. `zkminer doctor` fails when any of these, or its directory, is owned or can be
  written by anyone but SYSTEM, Administrators, TrustedInstaller and the miner's account, or
  stands below a directory someone else owns or may rename. `zkminer run` itself (as a service or
  not) refuses to start with a configuration file or key file that another account, or a
  Low-integrity process of this one, could replace, or one below such a directory, a link others
  can re-point or a Low label (`PAGE: CONFIG-REPLACEABLE`, naming the file and the command that
  mends it): whoever can replace the configuration chooses the RPC endpoint and the programs the
  miner runs. With locks in the journal it does not end there: as with any refused config, it
  drives them and claims nothing until it is mended and started again. It does so on the last
  config that started (`~/.zkminer/last-good-config.toml`) where the configuration file itself is
  the one refused and that copy passes the check, otherwise on the configuration as read at that
  start with its fee ceiling and gas price held to the built-in 4 gwei; and it signs only with a
  key from the environment, a key file that passes, or the key the locks belong to (otherwise it
  ends the start, and the locks wait for one that can drive them). NSSM grants the account "Log on
  as a service". On a domain PC a Group Policy that defines that right replaces NSSM's grant at
  its next refresh, and the service then fails to log on at its next start (error 1069) with
  every lock it kept: ask the administrator to add the account to that policy (`gpresult /h`
  shows which one defines it). `zkminer doctor` checks the right, and a service miner pages
  `SERVICE-LOGON-RIGHT` at start and daily when the account does not hold it. Its home is `C:\Users\zkminer`, so the
  miner keeps its `.zkminer` there; run `zkminer` commands for it as that account (`runas
  /user:zkminer cmd`, then `zkminer init`, `zkminer doctor`, `zkminer stop`). Give it its key in
  a key file (`key_source = "file"`), never in its environment: NSSM keeps `AppEnvironmentExtra`
  in `HKLM\SYSTEM\CurrentControlSet\Services\<service>\Parameters` and `setx /M` keeps a
  variable in the machine's environment, and every user of the PC can read both. `zkminer init
  --generate-key --network <network>` run as the account writes the key to its `.zkminer` with
  an ACL for that account and SYSTEM only, labelled unreadable to Low-integrity processes from
  its creation. A key you already give as the variable is kept with `zkminer init
  --import-env-key` (it reads the variable from its own environment or the registry, writes the
  key file, prints its address and the command that deletes each copy of the variable, and
  deletes nothing); a plain `zkminer init` refuses while such a variable is set, rather than make
  a new key, and `--generate-key` makes one only when asked. Delete every copy only after `zkminer
  status` shows the same address, and consider the key exposed (plan to rotate it): each is a
  full copy of the key. The config remembers the variable's name (`imported_key_env_var`), and
  the miner looks for copies under it, under `key_env_var` and under `ZKMINER_PRIVATE_KEY`
  whatever the key source: one kept in your user environment (`setx`), the machine's (`setx
  /M`) or a service's (NSSM's `AppEnvironmentExtra`) keeps the Low-integrity workers, which can
  read each of them, from starting until it is deleted (the machine's and a service's are paged
  as well: every user of the PC reads them), and each fails `zkminer doctor`. Every command that
  starts a process removes those variables from its own environment first, so no worker
  inherits one. `init` keeps an existing key file only if it is owned by the
  account (or Administrators) and its ACL grants no one but the account, SYSTEM and
  Administrators (read from the file's security descriptor itself), and, as it did not write
  it, only once you type `yes` at the terminal: another account may have put it there. For a key file made another way, `icacls "<file>"
  /inheritance:r /grant:r "zkminer:(R,WO)" "*S-1-5-18:F"` leaves only the account and SYSTEM on it
  (quoted as here, the line works in cmd and in PowerShell; SYSTEM is named by its SID, as it is
  called otherwise on a Windows in another language, `Système` in French, where a name makes
  icacls fail with error 1332 and change nothing). Keep `WO`: the miner
  labels the key file so that its Low-integrity workers cannot read it, which needs the right to
  change the file's owner (the account's own files have it). A key file it can neither label nor,
  as its owner, open to labelling is paged (`PAGE: SECRETS-UNLABELLED`) and no worker starts
  until it is fixed. The label keeps out only the miner's own Low-integrity workers: who else may
  read the key file is its ACL's, and a key file another account of the PC may read (a folder
  made below `C:\` lets Users read what is made in it) is paged at every start (`PAGE:
  KEY-FILE-READABLE`, with the `icacls` lines that fix it). `zkminer doctor` says when the miner's
  account is refused or elevated, which dangerous privileges it holds, when the key file cannot be
  labelled or other accounts may read it, and when the key's variable is kept in the machine's, a
  service's or the user's environment; the miner's start-up pages each.

  On Windows the workers run at Low integrity. They read neither the key file, `.env`, the job
  journal, the config file (whose RPC URLs may carry a provider's key) nor PowerShell's command
  histories (which the miner labels too: a key typed at a prompt stays in them; a history on a
  network share, with AppData redirected to a server, keeps no label that holds, so the miner
  reads it instead: while it names the key's variable no Low worker starts, and the page gives
  the commands that clear it; otherwise it is warned of; and where policy turns on PowerShell
  script block logging or transcription, as DISA STIG and CIS L2 do, a key typed into PowerShell
  is also kept in the PowerShell Operational event log, which no label closes and every account
  that signs in here may read: for a key given as a variable the miner pages it, `PAGE:
  KEY-IN-POWERSHELL-LOG` once for a key (the miner cannot tell whether it went through PowerShell), with the rotation and the `wevtutil cl` that clears the log, and doctor
  says it. Never type or paste the key into PowerShell; use a key file), nor the witness
  broker's config and key files (given a DACL that grants them to the miner and the broker's
  AppContainer only: the broker runs at Low too, and the DACL's grant to its capability is what
  lets it in and keeps the workers out); a copy of the
  key's variable kept in your registry environment (`setx`), which they could read, keeps them
  from starting, whatever the key source (`PAGE: SECRETS-UNLABELLED`, with the command that
  deletes it). `~/.zkminer` itself is labelled too: a worker can neither list it nor hold it
  open (which would keep the miner from saving its journal), and every file made directly in it
  later (a `.env`, a config an editor rewrote, a restored key file) is born closed to them; its
  `provers` keeps a label of its own that lets the workers load their libraries, so keep no
  program directly in `~/.zkminer`. The miner looks at these labels again before every Low worker
  and every 2 minutes: one lost since (a save that writes a new file and renames it, a restore, an
  unpack) is put back and paged (`PAGE: SECRET-WAS-OPEN`), as a worker that ran meanwhile could
  have read the file; rotate a key it held. `zkminer init` labels what it writes the same way.
  `zkminer doctor` fails while one of them is unlabelled and a miner runs; with none running it
  says it is labelled at the next start (as after an upgrade, or for a file written by hand).
  The default key file `~/.zkminer\key`, `.env` and `~/.zkminer\config.toml` are labelled whatever
  the config says (one left there after the key moved holds a key all the same). They cannot open
  or end the miner, nor open each other or the threads each starts; and
  they write only where Low processes may (their temporary, cache and segment directories, which
  the miner makes and checks before each Low worker it starts; none of them can change such a
  directory itself, only what is in it, and one an older version's worker spoiled is set aside and
  made again, with `PAGE: LOW-DIR-REPAIRED`). What their first warm-up downloads or builds
  in your profile (the SP1 server in `~/.sp1/bin`, the Groth16 artifacts in `~/.risc0` and
  `~/.sp1/circuits`) the miner installs itself, at Medium, before it. What they still can do: use
  the network, read your other profile files that carry no such label or DACL (keep secrets out
  of them, or label them), see and end the processes a sibling starts (SP1's `sp1-gpu-server`)
  and use the
  temporary and cache directories every Low worker shares, and the `inline` folder of the witness
  proofs' segment directory (`[retention] segment_dir`; every risc0 worker's own directory is in
  it, and nothing else there is Low-writable), where one can read or spoil another job's segments.
  Builds before this one labelled whatever `segment_dir` or `SP1_GROTH16_QUEUE_DIR` named
  Low-writable, the directory the miner itself is in included, and that label stays after the
  setting is changed: a setting that names such a directory is refused at start, and if the
  directory still carries exactly the label the miner put there, the miner takes it off (Medium
  again, for everything below it) and says so; one no setting names any more is found when a
  program below it is to be started, which is then refused with the `icacls ... /setintegritylevel
  (OI)(CI)M` command that resets it. Either way delete every file in it you did not install and
  unpack the release over it (or into a new directory): files a Low-integrity process added while
  the label was there get the Medium label with the rest and are not told apart (a file beside a
  program that still carries a Low label is refused). Low workers can also end your other programs
  and read their command lines (pass no secret to a program on its command line); the miner labels
  the terminal program around its console (and, as a service, the service host) as it labels
  itself where it may, and one ended anyway stops the miner as a closed window does. And they
  share your desktop: they can open windows that look like any other and, per Windows'
  documentation, read the keyboard's state. Never type a key or a password into a window that
  appears while the miner mines; a miner run as a service is not on your desktop. It fails closed:
  a worker that cannot
  start at Low is never started at Medium instead; its slot proves nothing, with `PAGE:
  LOW-IL-WORKER-FAILED` naming the worker binary and its last words (`PAGE: LOW-IL-WARMUP-FAILED`
  for one whose warm-up fails), and the miner tries it again at Low with back-off. Most such
  failures pass by themselves (a slow start from a cold or busy disk or an antivirus scan, a
  display driver update); one at every start is worth `zkminer doctor` and a report with the
  worker's last words, not `ZKMINER_WINDOWS_LOW_IL_WORKERS=0` (below). On an AMD card,
  close the Radeon Developer Service and AMD's profiling tools while the miner runs: the HIP
  runtime obeys whoever serves their pipe and checks nothing, so the miner starts no AMD worker
  (and lists no AMD GPU at its start) while that pipe is served by any program of a user's, yours
  included (`PAGE: AMD-DEVDRIVER-PIPE`, naming the process); and a folder `sys` at the root of the
  drive the workers run from, which no part of Windows uses, keeps the RISC Zero AMD worker from
  starting unless only administrators could have made it (`PAGE: KFD-TREE-PLANTED`, with the
  commands that remove it or lock it down). A lock held for such a card waits meanwhile and is
  released at its release point. Every worker is created in a job of its own, which keeps it from
  the desktop and the clipboard and ends what it starts; a miner started inside another program's
  job that limits the user interface (some launchers, remote-application shells and supervisors do
  that) cannot give it those limits: the workers then run in jobs with every other limit, and
  `PAGE: WORKER-UI-LIMITS-OFF` says so (start the miner outside that program to have them back).
  Microsoft documents that no such job nests under any job; Windows 11 nests it under one without
  user-interface limits, and a Windows that follows the documentation gets the same fallback,
  paged with its build (not tested on Windows 10 yet). A worker that cannot be created in any job
  of its own is not started (`PAGE: WORKER-JOB-REFUSED`). The workers share one more job, which
  keeps them at the Normal priority class and lets them use together all of the PC's logical CPUs
  but one, so the miner always has one to itself (a worker's CPU-bound phases, SP1's execution and
  risc0's witness generation, run up to that share slower on a busy CPU). Where Windows refuses a
  CPU cap (Dynamic Fair Share Scheduling, on by default on a Remote Desktop session host), the
  workers run without it and `PAGE: CPU-CAP-UNAVAILABLE` says so. A worker the miner ended that
  does not exit (a call into a GPU driver that does not recover keeps a process from exiting) is
  not waited for: its slot starts no new worker on that card and claims nothing until the process
  is gone, and after 30 s that is paged (`PAGE: WORKER-UNKILLABLE`; restart the PC if it stays).
  Out of memory to commit, Windows refuses new threads: the miner does not start a worker or a
  Keccak STARK stage without the thread that watches it, and pages that once
  (`PAGE: THREAD-REFUSED`). A job whose
  proof (once a worker accepted it) the miner has died in the middle of three runs in a row (a
  crash, or a guest that broke out and ended it) is released, with `PAGE: JOB-CRASH-LOOP`, rather
  than proven again, and is not claimed again for a week (nor its submitter's jobs of the same
  program for a day). No job is claimed and no proof started while the journal cannot be saved or
  `~/.zkminer`'s disk has less than 2 GiB free (`PAGE: JOURNAL-UNWRITABLE`, `PAGE: DISK-LOW`):
  a proof whose start is not recorded would never reach that limit. A lock already held waits for
  room, except within about 22 minutes of its cutoff, where waiting could only release it: it is
  proven if its start can still be recorded (a few kilobytes). A proof start whose save fails once
  the proof is running is saved again every 30 s until it is on disk.
  `ZKMINER_WINDOWS_LOW_IL_WORKERS=0` runs every worker at Medium, where a guest that breaks out
  reads the key: a last resort for a zkVM shown to fail at Low at every start on your card, never
  a remedy for a failed start; it is paged at every start (`PAGE: MEDIUM-WORKERS`) and `zkminer
  doctor` warns. The workers hold one rarely granted group of your
  token deny-only (`This Organization`, else the authentication package's, `LOCAL` or `Local
  account`), which keeps them out of the witness sandboxes' processes as they are created; if a
  worker fails on your host for want of it, `ZKMINER_WORKER_KEEP_MARKER=1` starts them with your
  token as before.

  Restore points (Volume Shadow Copies, made by System Protection and some backup tools) keep
  old copies of files with the label each had when the snapshot was taken, and a Low-integrity
  worker can read an unlabelled copy through the snapshot: the key file as it was between `zkminer
  init` and the first run, an old `.env`, a PowerShell history from before the miner labelled it,
  or `NTUSER.DAT` from while a `setx` copy of the key's variable existed. At start (and in
  `zkminer doctor`) the miner looks at the snapshots of those files' drive: a copy of the key
  file a Low process can read (no label, or the label builds before this release set: no-read-up
  without no-execute-up, which a Low process reads through an execute mapping), `~\.zkminer\key`
  included whatever the config says now (a key moved from there left its copies), or such a
  `.env` or history copy that names the key's variable (it looks for the name only, in plain text
  and in UTF-16, which PowerShell's `>` writes), or a snapshot hive (or its `.LOG1`/`.LOG2`) that
  holds a value of that name, even one deleted since whose bytes stay in the file, keeps the
  workers from starting (`PAGE: SECRETS-IN-SNAPSHOT`); a copy it cannot check is only paged
  (`PAGE: SNAPSHOT-UNCHECKED`) and warned of. An open copy of the config with an RPC URL that carries
  a credential (user information, a query, or a token-like path segment such as `/v2/<key>`; the
  built-in public endpoints carry none), or of a witness broker file from before the miner gave it its DACL, may hold a provider's
  key, never the signing key: it is paged (`PAGE: PROVIDER-KEYS-IN-SNAPSHOT`, and a doctor
  warning) and the workers start; replace the key at the provider, or delete the restore points. To remove them, as an administrator: `vssadmin list shadows` shows each snapshot's
  id and its "Shadow Copy Volume" (the `HarddiskVolumeShadowCopy<N>` device the page names), and
  `vssadmin delete shadows /shadow={id}` deletes one (or System Protection > Configure > Delete,
  which deletes every restore point of the drive). Those restore points are then gone. A key that
  was ever kept in a snapshot without a label should be treated as exposed: rotate it (unstake,
  withdraw, and move the HEMI to a new key).

  Moving from LocalSystem: a miner started in the new account's home does not see the old
  journal (`C:\Windows\System32\config\systemprofile\.zkminer\job_journal.json`), so locks still
  held there are never driven, unless a miner signs with the old key (its recovery reads them from
  the chain). Drain them first, from an administrator console:

  1. `nssm set zkminer AppExit 0 Exit` and `nssm set zkminer AppExit 130 Exit`, so that the
     miner's stop stops the service instead of restarting it.
  2. `psexec -s "C:\Program Files\zkminer\zkminer.exe" stop --wait`: it proves what it holds,
     or releases it, and exits; the service stays stopped. (A service already running this build
     as LocalSystem is refused and proves nothing: its drain releases each lock near its cutoff
     and exits once none is left; see the next paragraph.)
  3. Check that the old journal holds nothing: `psexec -s "C:\Program Files\zkminer\zkminer.exe"
     status` says "Held locks: none". If some are left (a release that did not confirm), start
     the service again and repeat step 2, or end them with `stop --abandon --wait`.
  4. Move the key, or leave it behind; never delete the old copy before one of these is done:
     - **Keep the address.** As an administrator, copy
       `C:\Windows\System32\config\systemprofile\.zkminer\key` to `C:\Users\zkminer\.zkminer\key`
       and run `icacls "C:\Users\zkminer\.zkminer\key" /inheritance:r /grant:r "zkminer:(R,WO)"
       "*S-1-5-18:F"` (SYSTEM by its SID). For a key in `AppEnvironmentExtra`, run `zkminer init --import-env-key` as the
       account instead (it reads the service's environment). Copy `slash_latch.json`,
       `job_journal.json` (step 3 left it holding nothing) and `logs\pages.log` from the old
       `.zkminer` to the new one too: the slash latch is the home's, and a key that arrives with
       no record of it, while the chain counts a slashed lock of it, starts with claims stopped
       until `zkminer resume-claims`. Then `zkminer doctor` as the account must show the same
       address as before; only then delete the old copy.
     - **Rotate.** While still LocalSystem, `psexec -s ... unstake --all`, `withdraw` 7 days on,
       move the HEMI, and only then delete the old copy; give the new account a new key
       (`zkminer init --generate-key` as the account).
  5. Only then change the account (`nssm edit zkminer`, Log on tab, as above: the password is
     typed into the dialog, not on a command line) and `nssm start zkminer`.

  A LocalSystem service upgraded in place to this build while it holds locks does not prove
  them: it holds them and releases each one near its cutoff (above), then exits with the refusal
  and the list of what it released; what it could not release is tried again at its next start.
  Leave it running as LocalSystem until `psexec -s ... status` shows no held locks (or `psexec -s
  ... stop --abandon --wait` to release them now), and change the account after that. Consider a
  key that was in `AppEnvironmentExtra` exposed.

  A service wrapper's stop (NSSM sends Ctrl+C, then kills the process after its timeout) starts
  a drain: keep NSSM's timeout long enough for one (`AppStopMethodConsole` above), or run
  `zkminer stop --wait` (as the service account) first. Under a service logon a Ctrl+C is only
  ever a drain request: one that comes while a stop is already under way (`nssm stop` after
  `zkminer stop`, a restart of Windows during a drain) changes nothing, where an interactive
  miner's second Ctrl+C abandons; `zkminer stop --abandon` still releases everything. To
  upgrade: `nssm stop zkminer` (it waits for the drain), replace the files, `nssm start zkminer`.
- **Back the key up, but not as a plain file in a synced folder.** The key file is the only
  copy: stake and payouts belong to it. Put the key in a password manager, or copy the file to a
  removable drive you keep offline, and label that copy (a bare key file says nothing of what it
  is for). Not to Documents, Desktop, OneDrive, Dropbox or Google Drive: a sync client uploads it
  and keeps old versions and deleted files for weeks, and on Windows a plain copy there has no
  label keeping the Low-integrity workers from reading it. `zkminer init` refuses to make a key
  file inside OneDrive (`%OneDrive%`, `%OneDriveCommercial%`), Dropbox, Google Drive, iCloud
  Drive or Nextcloud folders, or (Windows) any folder a sync client registers, such as the
  SharePoint and Teams libraries OneDrive syncs; `zkminer doctor` fails one that is there, and
  `zkminer run` pages it (`PAGE: KEY-IN-CLOUD-FOLDER`) when a key file was moved there later.
- **Windows: a profile of the account's own.** `zkminer init` and `zkminer run` refuse a
  temporary profile (Windows signs in with one when the account's own cannot be loaded, and
  deletes it at sign-out: the key and the journal of held locks are in the real profile) and a
  mandatory one (every change discarded at sign-out); for a roaming profile they warn, and doctor
  too: the key file, the config, `.env`, the journal and some 20 GB of proving artifacts go to
  the profile server and every PC the account signs in to. Run the miner as a local account
  (the service set-up above), or have `.zkminer;.sp1;.risc0;.cache` added to "Exclude
  directories in roaming profile".
- **The journal belongs to one key.** `~/.zkminer/job_journal.json` records the address whose
  locks it holds. A miner started with another key while it holds locks refuses to start
  (`PAGE: KEY-CHANGED`): start it with the old key to drive them, or pass `zkminer run
  --forget-foreign-locks` to give them up (each is slashed at its deadline unless that key
  drives it; those are the old address's losses, and do not stop the new one's claims as a slash
  of its own does). Each entry also records the chain and router it was claimed through: a miner
  started with a config for another deployment pages `JOURNAL-OTHER-DEPLOYMENT` and leaves those
  entries as they are (it neither drives nor drops them; each is slashed there at its deadline
  unless a miner with that deployment's config drives it), and `zkminer init` refuses to point the
  home at another network while they are live. An entry written before entries recorded their
  deployment is kept as unknown until its recorded deadline passes, then dropped with a log line,
  again without counting as a lock lost. Use a home of its own for each deployment. `zkminer init
  --force` keeps the config's key settings unless given a key option.
- **One miner per key.** Two miners on one key drive the same locks and replace each
  other's transactions. `run` holds `~/.zkminer/miner.lock`, so a second one from the same
  home refuses to start (including while the first is still draining); it can't see one in
  another home or on another host. `--watch-only` takes no lock. Do not delete the lock file: on
  Windows it cannot be deleted or renamed while a miner holds it (the file is in use by
  zkminer.exe). An account with no home directory (no user profile) is refused at start rather
  than given the current folder for its lock, journal and stop requests.
  A miner in another home or on another host (a second PC, a cloned virtual machine or disk) is
  noticed when recovery finds a lock of the key that this home's journal does not record and
  that this miner cannot have claimed: one claimed while it ran (it records every claim before
  sending it), or any while its journal is a copy from another machine (the journal is stamped
  with the firmware's system UUID on Windows, `/etc/machine-id` on Linux: a snapshot of the same
  machine restored keeps it, a clone does not; macOS has no stamp). Such a lock is neither proven
  nor released here, and `PAGE: SECOND-SENDER` stops new claims until `zkminer resume-claims`;
  locks the journal records are still driven. Stop the other miner. If none runs (the home was
  moved, or restored from a copy), start once with `zkminer run --adopt` before the cutoff the page
  names: the locks of the key claimed before that start are then taken up, and the journal becomes
  this machine's (locks claimed while it runs are still judged: `--adopt` acts once). A journal
  stamped by another machine is a copy of the home: its locks are neither proven nor released
  (a `zkminer stop` releases none of them) and nothing is claimed, `PAGE: SECOND-SENDER` with
  their cutoffs, until recovery has read the chain's history and found no lock of the key the
  journal does not record; then it is taken as this machine's (a moved home) and its locks are
  driven. A copy of a miner that is still running stays idle: stop it.
- **`PAGE:` lines need a human.** They say claiming has stopped (the deployment or proof
  system failed its check, the protocol is paused, the clock is off, funds are short) or a
  lock is at risk. The dashboard shows them; headless, they go to stderr. Either way `zkminer
  run` also keeps its log in `~/.zkminer/logs/zkminer.log.<date>` (a file per UTC day, two weeks; worker output
  stays out of it) and every page in `~/.zkminer/logs/pages.log` (1 MB and one `.1`), with URLs
  cut to their host in both (an RPC URL's key never reaches a file). Neither stops the miner when
  it cannot be written: a log file that cannot be opened (another program holds today's file
  open, the folder is not writable) is paged (`LOG-FILE-UNWRITABLE`) and tried again every
  minute; a page `pages.log` cannot take is marked in the log file, raises one
  `PAGE: PAGES-UNWRITABLE`, and the next page written there follows a `PAGES-LOST` line that says
  how many it missed; a `pages.log` a reader holds open is not rotated but appended to, up to
  4 MB, until it can be. A page is a log line whose
  message starts with `PAGE`, right after the timestamp and the `WARN` or `ERROR` level. A log
  line may also quote what a worker or an RPC sent, and that text can hold the words `PAGE:`.
  Every log event is written as one line (a line break or other control character inside it
  becomes a space, and a line is cut at 16,384 characters), so quoted text never starts a line
  of its own, but a search for `PAGE:` anywhere in a line still matches it. So alert on
  `pages.log`, which holds only the miner's own pages, or on `zkminer status` (below), not on a
  search of stderr, the journal or `service.log`; a rule that does read those must match `PAGE`
  at the start of the message. On Windows each page also
  goes to the Application event log, source `zkminer`, at most once per code every 5 minutes,
  with a fixed event id per code (every code that has one is in
  [Page event ids](#page-event-ids-windows); any other code is 199). Alert on every event of
  source `zkminer` (a Task Scheduler task "On an event", log Application, source zkminer, no event
  id; or a monitoring agent's rule), not on a list of ids: a new code is not on your list. `zkminer status` prints the last ten
  pages and exits 2 while one is unacknowledged or locks are held with no miner running to drive
  them, also once their cutoffs have passed (they are being slashed unless settled: start the
  miner, which clears what was settled) (0 otherwise, 1 when it cannot run); `zkminer status --ack` acknowledges every page up to the latest,
  and first prints, beside the last ten, each earlier one not acknowledged yet (the latest of each
  code, with how many more of it there were).
  The dashboard keeps each page of the run as a red line on every tab until `A` acknowledges it,
  in the same `pages.ack` (so `zkminer status` then counts it acknowledged too, and the reverse).
  A page is stamped after the last acknowledgement even when the PC clock was set back since, so
  a corrected clock never makes a new page count as acknowledged.
  The NSSM recipe above keeps the service's own stdout and stderr in the account's
  `.zkminer\logs\service.log` (a start-up error or a refusal is said there only), rotated at 10
  MB while the miner runs too (without `AppRotateOnline 1` NSSM rotates only when the service
  starts, and the file grows until then). NSSM deletes none of its rotated copies; each headless
  start keeps the newest ten in that folder, if the account owns it. Make the folder as the
  account before the first start (`runas /user:zkminer cmd`, then `mkdir
  %USERPROFILE%\.zkminer\logs`), so that NSSM can open the file there and the account owns it. `zkminer doctor` warns of a service that keeps neither stream,
  that does not rotate them while it runs, and of an unregistered event source.
  `PAGE: CHAIN-UNREACHABLE` says no chain read has succeeded for a minute while locks are held
  (repeated every 5 minutes): fulfils and releases go through the same RPC, so the locks can be
  neither proven nor given back until it returns. With no lock held it pages after 10 minutes
  awake (a sleep of the PC is no outage), then hourly: nothing is at stake, but the miner claims
  nothing until a read succeeds. `PAGE:
  LOCK-AT-RISK <job>` follows for each lock
  whose cutoff comes inside its release margin meanwhile. The dashboard's link badge shows the age
  of the last chain read (`STALE`, then `DISCONNECTED` after 2 minutes). On Windows, where a Low
  worker has the network, an outage of 10 minutes (awake, with no lock held), locks held or not,
  also checks the sockets each
  worker holds (its job's processes included; TCP sockets that are only bound count too, from the
  table `Get-NetTCPConnection` shows as `Bound`). First the miner binds one TCP port of its own:
  if none is free, this PC's ephemeral ports are gone, which no link outage does: the workers
  holding sockets past the limits are stopped, busy or not; if none of them does, no proof is
  stopped (another program, of any account, holds them, which the miner cannot stop), unless the
  only-bound sockets could not be counted, when every worker is. `PAGE: PORTS-EXHAUSTED` says
  which, with the command that names the holder.
  Otherwise only a worker holding more than 8 TCP or 4 UDP
  sockets after its first 2 minutes is stopped, busy or not: `PAGE: WORKERS-RECYCLED` names the
  slot, its pids and its sockets. It starts again on demand, and a proof stopped this way is
  retried without counting against its job or card (twice per job at most). When no worker holds
  sockets, no proof is stopped (only idle workers), and `PAGE: CHAIN-UNREACHABLE` says the link
  or the RPC is down. Checks repeat at least 30 minutes apart, the gap doubling with each recycle
  in the last 24 hours up to 4 hours; a worker found holding sockets waits only 30 minutes after
  the last such stop. `ZKMINER_RECYCLE_TCP_MAX`, `ZKMINER_RECYCLE_UDP_MAX` and
  `ZKMINER_RECYCLE_GRACE_SECS` change the limits.
  `PAGE: MINER-TASK-DIED <task>` says one of the miner's own long-lived tasks (`brain`, `refresh`,
  `chain-monitor`, `monitor-events`, `chain-watch`, and `pq-uploader-funding`, which keeps the
  Keccak STARK uploader keys funded) ended by itself, which only a defect in the
  miner does. The miner then stops to be started again: no new claims, the proofs in flight are
  finished and fulfilled, the locks nothing works on any more are kept (one too close to its
  deadline to survive a restart is released, as in a keep-locks stop), and it exits with 75. A
  service with `Restart=on-failure` starts it again, and that start takes the kept locks up
  again; without one, start it again yourself (its last lines say by when). `PAGE: MINER-PANIC`
  reports any panic in the miner and where it happened (the same place at most every 10
  minutes). A job whose task panicked (its proving thread included) is handed back to the
  recovery pass and proven again, and is released with `PAGE: JOB-CRASH-LOOP` if its task panics
  three times; a panic because Windows refused the miner a new thread (the commit limit) is not
  counted against the job. A panic in the miner's own start or stop ends the process within 10
  seconds (exit code 101): a service starts it again, otherwise start it yourself. Please report
  either page.
  `PAGE: ESTIMATE-OVERRUN <card>` says jobs claimed on that card's benchmark rate overran their
  cutoff (a release penalty each) after its learned rate had refused them: the card is proving
  slower than benchmarked (a VRAM spill, heat, a smaller shard size). For the next 6 hours claims
  for it are sized on the learned rate; re-run `zkminer benchmark` once the cause is fixed.
  `PAGE: FULFIL-REVERTED` names a lock whose fulfil was mined and reverted, and so were the two
  sent after it, with nothing the miner could act on: the RPC returned no reason for the revert, or
  the reason was the verifier's refusal while the Registry's state could not be read. A mined
  revert leaves nothing pending, so each further send is a new transaction that pays its gas;
  the miner sends no fourth. It keeps the lock, reads the reason again every 30 seconds and acts
  on one it can read, and otherwise releases the lock at its release point (the release
  penalty, 5% by default). Check that the endpoint answers `eth_call` at a recent block and
  returns revert data. The count is kept in memory: a restart allows the lock three more.
- **After a slash the miner stops claiming until you say so.** `PAGE: SLASHED` says a lock of
  this prover was slashed (the on-chain `jobsSlashed` rose, the staking contract's `StakeReduced`
  event marked a reduction as a slash, a lock ended past its deadline with no release of ours on
  chain, or the miner slashed its own expired lock); a release of ours that landed after the
  cutoff is not read as a slash when the router's `JobReleased` says it was one. `PAGE:
  STAKE-DROP` says the stake fell by more than the chain's own events explain (`StakeReduced` for
  release penalties, `Withdrawn` for withdrawals). A fall is checked against those events on the
  next refresh; meanwhile new claims wait (no page, it clears itself), and if the events cannot
  be read for 10 minutes, the release penalties the miner noted itself decide. Either trips the
  slash latch,
  `~/.zkminer/slash_latch.json`: no new claims, across restarts, until `zkminer resume-claims`
  (it prints what tripped it, then clears it; `--yes` skips the prompt). Locks already held are
  still fulfilled or released. The page repeats every 30 minutes while it holds; `zkminer status`
  shows it and exits 2, `zkminer doctor` fails on it, and the dashboard shows `SLASHED`. Find out
  why the lock was lost (the link, the RPC, the card) before resuming: see the cut-off point below.
  The record is the home's, one entry per chain and key, and losing it resumes no claims that a
  slash the chain counts stopped (a `STAKE-DROP` trip of a key the chain counts no slash of is
  lost with the file, so copy it when you move): a
  `slash_latch.json` that cannot be read (or that a newer zkminer wrote) holds every chain and key
  of the home, and the miner does not write over it; `resume-claims` then moves it aside (to
  `slash_latch.json.unusable-<time>`, kept) and writes a clear one, after which a key whose chain counts
  a slashed lock trips again at its next reading (no record of it) and needs a second `resume-claims`. A key with no record in the
  home (a new home, a key moved from another account or PC, a deleted record) trips at the first
  reading if the chain already counts a slashed lock of it, since nothing here says whether that
  slash was looked into: when you move a miner to another home, copy `slash_latch.json` with the
  key. `PAGE: LATCH-MARK-MOVED` says the block the latch last read was far ahead of what the
  endpoint now serves (a reset test chain, a fork, a wrong answer): check `[chain] rpc_url`.
- **The daily penalty budget.** A release is not a slash, so the latch lets it through; but a
  requester whose jobs measure clean and fail after the claim can force one release after another,
  each costing 5% of a lock of up to half the stake. The same record counts every penalised release
  of this miner (whatever its cause: a proof that failed, too little GPU or host memory, a stage
  after the proof, a crash loop, a stop that releases) over the last 24 hours. The first one of a
  day is paged (`PAGE: RELEASE-PENALTY`). When they come to the daily budget, `PAGE:
  PENALTY-BUDGET` says so and new claims wait, across restarts, until the penalties of the last 24
  hours fall under it again or `zkminer resume-claims` (which then counts from that moment). The
  budget is `[prover] daily_penalty_budget_fraction` of the stake (default `0.05`; `0` stops at the
  first release, `1` sets no bound), never under three releases at the deployment's floor
  collateral, and a busy miner's grows with what it earns: a quarter of its average daily payout
  over the last 7 days (`daily_penalty_budget_revenue_share`), at most 15% of the stake
  (`daily_penalty_budget_cap_fraction`), so its volume's honest releases do not stop it while a
  host-wide fault still does. Once one release is counted, what the locks still held would cost if
  each were released counts too, so the budget is not overshot by the locks already out. Do not
  raise these for volume: the payout term scales them. Locks already held are still proven,
  fulfilled or released. A release whose penalty could not be read
  is read again from the router's events; still unread after an hour, it counts as 2.5% of the
  stake. When the budget is reached on `[prover] penalty_budget_days_before_stop` days in a row
  (default 3; `0`: never), claiming stops until `zkminer resume-claims` (`PAGE: PENALTY-BUDGET`).
  `zkminer status` and `zkminer doctor` show the day's count. **The weekly penalty budget:** when
  the penalties of the last 7 days come to `[prover] weekly_penalty_budget_fraction` of the stake
  (default `0.1`; never under six floor releases; the payout term may raise it to
  `weekly_penalty_budget_cap_fraction`, default `0.3`), claiming stops until `zkminer resume-claims`
  (`PAGE: PENALTY-BUDGET`). Releases of jobs of submitters with no paid history are left out of it:
  their own pool bounds them (below). The post-claim failure holds (a submitter whose job failed
  after the claim, a program that failed for two submitters, the hour's hold after three programs
  failed, the SP1 jobs that got past the pre-claim checks) are kept in the same file, so a restart
  no longer clears them; `zkminer resume-claims` does (after your own cards failed, for instance).
- **SP1 jobs are checked before the claim, in two phases.** Every SP1 measurement also runs the
  cheap layers of SP1's provability check in the same execution: the executor's notes, the
  completeness of the run's commits, the shape of the shards at every shard size a card of this
  host may prove the job at (a card that runs out of GPU memory steps down a size, and the check
  covers the smallest it can reach), and the final memory state. They add about 0.2 GiB at most to
  the measurement (measured), which is charged 1 GiB for them. The measurement also prices the deeper layers from
  its shard plan, and a job that needs them gets a deep check right after: the job runs again on a
  measure worker with the full check, when its predicted cost fits the submitter's band (every
  shard the prover would prove is traced on the CPU and checked against the whole circuit, which
  covers the precompile calls too), or else with the precompile calls checked against their
  circuits. Its memory is reserved for it alone, from the prediction: about 1.5 GB and up to
  4.8 GB a shard record at the largest shard size, two records in flight when that fits now, one
  (slower) when it does not, and none reserved before a job needs one. A job any layer refuses is
  not claimed, and the log names the layer and the reason; a layer that was asked for and did not
  run refuses too. A cap is not a refusal: a job whose full check costs more than its band
  (`[prover.sp1_preclaim] full_check_free_cpu_secs`, 150 CPU-seconds for listed and paying
  submitters; `full_check_trust_cpu_secs`, 1,200 for submitters with no paid history on a host of
  at least 12 logical CPUs; run only when the worker's set-up, the execution again and the check
  fit in `check_wall_secs_max`, 90 s, on this host's threads, half of them while a proof runs), or
  whose precompile calls cost more than `precompile_check_cpu_secs` (300; priced by CPU and memory,
  never by gas), or whose deep check no reservation on this host could hold, is claimed with at
  most `unchecked_collateral_fraction` (1%) of the stake locked when its submitter is listed or
  pays, and not at all when it is a stranger's (`above_cap = "refuse"` refuses both); on macOS no
  deep check runs, so such jobs take that route there. A deep check whose memory is not free now
  waits, and the job is measured again. A deep check that passed is
  kept for the same work and build, and not run again. The checks run below the proofs' priority
  (Below Normal on Windows, nice 10 elsewhere) on every logical CPU (`check_threads`, 0), so a
  running proof keeps the CPU it asks for. Submitters with no paid history share a quarter of the check CPU an hour
  (`unpaid_check_cpu_share`), 600 CPU-seconds each (`unpaid_submitter_check_cpu_secs`); paying
  ones get 3,600, more with what they paid; a deep check's execution again counts too. A check's
  CPU is charged against the job's price at `check_cpu_hemi_per_hour` (3.6), as its gas is. A claimed job's proof time is sized at the
  smallest shard size its cards may step down to. An SP1 job that passed every check and still
  failed its proof for a reason of its own is paged (`PAGE: PRECLAIM-MISS`): one such job of a
  submitter with no paid history stops claiming such submitters' SP1 jobs for 7 days, two within 7
  days stop every SP1 claim until `zkminer resume-claims` or an update (`miss_breaker`). Report the
  job and update when a fix is out.
- **An SP1 proof's failure is attributed by its cause.** A server that names the cause of a failed
  proof (every server this release ships) puts it in a closed table: a failure of the job's own
  (`job/*`: the run cannot be proven on any card) is released after that one attempt, its submitter
  is marked, and its (program, ELF, input) is not claimed again on this build
  (`~/.zkminer/sp1-unprovable.json`, 7 days); nothing is held against the card. An ambiguous one
  gets one more card, then the job is released. A failure the server puts on the device is proven
  again on the same card first: a failure that does not repeat, or repeats otherwise, counts
  against the card; one that repeats exactly is followed by a known-good proof there, and if the
  card passes it the job is released and blocked as the backend's (`PAGE: BACKEND-DIVERGENCE`),
  nothing held against the card. An out-of-memory failure takes the out-of-memory path.
- **Submitters with no paid history are held to small caps.** A submitter is listed (`[chain]
  assigned_job_callers`), paying (this miner was paid for a job of theirs in the last 90 days,
  `~/.zkminer/paid-history.json`; a file that cannot be read counts everyone a stranger), or a
  stranger. One stranger's job may lock at most the larger of the floor collateral and 2% of the
  stake (`[prover.strangers] job_collateral_fraction`), all strangers' locks together the larger
  of twice the floor and 5% (`locks_fraction`), and their release penalties over 7 days the larger
  of two floor releases and 1% of the stake (`pool_fraction`, `pool_days`); past that no stranger's
  job is claimed until the window rolls (other submitters' still are). A paying submitter's job may
  lock at most four times what they paid in 90 days, or a stranger job's cap if that is more
  (`payer_collateral_multiple`), and once their release penalties over 90 days pass a quarter of
  what they paid (`payer_penalty_ledger_fraction`) they are held to the strangers' caps. A fresh
  home starts with no payers: list your own submitting addresses.
- **Drain before an upgrade that changes the `sys_rand` rule.** risc0 guests' randomness is a
  public function of the program and input (`crates/zkminer-prover-protocol/src/sys_rand.rs`), so
  a measurement and the proof after it agree on any host, and no key needs keeping (an old
  `~/.zkminer/risc0-sys-rand.key` is unused and can be deleted). A new rule re-seeds whatever a lock
  was measured under: a guest whose journal or path follows its random bytes may then fail or commit
  something else, and that lock is released at the job's release penalty (5% by default). So for such a release let the locks finish first
  (SIGINT, and wait), not SIGINT then SIGKILL. A restart that finds such a lock says so on a `PAGE:` line.
- **Escape hatches, for after you've checked by hand:** the variables in
  [Dangerous overrides](#dangerous-overrides) (`ZKMINER_SKIP_CODE_PINS`,
  `ZKMINER_ALLOW_UNKNOWN_DEPLOYMENT`, `ZKMINER_RISC0_SKIP_PROGRAM_ID_CHECK`,
  `ZKMINER_SP1_SKIP_PROGRAM_ID_CHECK`, ...). Each one turns off a guard against losing collateral.
- **Rebuild every worker with the miner.** A worker built for another protocol version is
  refused at start, and its proof system is not offered on that card. Workers in
  `~/.zkminer/provers` are found before the ones shipped beside the miner: replace them too, or
  remove them, when you upgrade.
- **One job locks at most half the stake, and so do one program's and one submitter's jobs
  together.** A submitter chooses a job's collateral rate (up to 500%) and its maximum price, and a
  forced release burns a share of what is locked. The cap is `ZKMINER_MAX_JOB_COLLATERAL_FRACTION`
  (a fraction: default `0.5`, `0.05` for 5%, `0` turns it off; any other value, such as `5`
  meant as 5%, is not taken: the miner warns, `zkminer doctor` fails, and the cap is 5% until it
  is fixed) of the total stake, but never less than the deployment's
  per-job floor (`MIN_COLLATERAL_AMOUNT`, 100 HEMI on 743111), so a stake of 100–199 HEMI can still
  claim one job (the miner says so once at startup). A job whose collateral at its maximum price is
  over the cap is set aside, not claimed; one that would take the jobs of its program, or of its
  submitter, that this miner holds and has not settled yet (fulfilled, released or slashed) over
  the cap waits until they settle. Witness jobs are held to the same cap, inline and witness locks
  counting together, and `run --watch-only` reports a job over it. A value that is not a number
  from 0 up is warned about and the default used.
- **Every lock held at once comes to at most half the stake.** Programs and submitters cost
  nothing to make, so the per-program and per-submitter caps alone let a few of them lock nearly
  the whole stake together. `[prover] max_locked_stake_fraction` (default `0.5`, more than 0 and
  at most 1; `1` lets the whole stake be locked) bounds the collateral of every lock this prover
  holds on chain, and of its claims in flight, across programs and submitters, with the same
  per-job floor. A lock counts until it settles, not until its proof is done or its task hands it
  back to recovery, and the miner counts the larger of the locks it knows of and the stake's own
  locked figure (while that read is fresh) plus the claims that figure does not show yet, so locks
  not yet found again after a restart count too. A job that would take them over the cap waits. `zkminer status` and the startup log show
  the cap in HEMI.
- **Anyone can assign a job to this miner.** A requester may name one prover for a job with no
  journal binding, and only that prover can ever lock it, again after every release. With the
  default settings such a job is claimed on its merits when its submitter is listed or has paid
  this miner in the last 90 days, and not when it is a stranger's. With `[chain]
  claim_predicate_jobs = false` (journal-bound jobs, which is every open-market job, turned off)
  the miner claims a job assigned to it only when the job's submitter is listed in `[chain]
  assigned_job_callers = ["0x…"]`. The list is empty by default, so a miner that turned the open
  market off does not work for whoever names it: list the addresses you submit your own jobs from.
- **A miner cut off from the chain is slashed for every lock it holds.** A lock that is neither
  fulfilled nor released by its deadline (plus grace) is slashed in full, and the miner reaches the
  chain through one `[chain] rpc_url`. A submitter can single a miner out (a job assigned to it, or
  one only it measures), learn its IP from the ELF download, and then flood that link, or drop its
  traffic from an on-path position, until the deadlines pass: a home connection or a small VPS
  without DDoS protection is the realistic target. The cap above bounds what one such round costs
  to its share of the stake, not what an incident costs: the cap is taken of the stake that is
  left, so every further round could take that share again. The slash latch (above) is what stops
  the next round: after a slash the miner claims nothing new until `zkminer resume-claims`, so do
  not clear it while the cause is still there. Neither stops the slash itself. Stake only what you
  accept losing, lower `max_locked_stake_fraction` on a link a booter can saturate, and prefer a
  DDoS-protected host with an RPC endpoint you trust.
- **The chain endpoint is trusted.** Job terms, receipts, the stake and what the slash latch
  watches are all read from `[chain] rpc_url`, and a claim names only the job and two price
  floors. An endpoint that lies, or anyone on the path of a plain `http://` one, can therefore
  cost the whole stake and the key's ETH, not the capped share of one round. Use an endpoint you
  run or a provider you trust, over `https://` (SECURITY.md, "Known limits").
- **The miner checks a proof before it uses it.** A RISC Zero Groth16 proof is verified in the
  miner's own process, for the job's program and the journal it came with. One that fails is a
  failed attempt of its card ("refused by the miner's own check" in the log): that card's worker
  is restarted, the job is proven again on another card, and nothing is sent for it. An SP1 seal
  is held to its size and prefix only (SECURITY.md, "Known limits").
- **A fulfil does not carry the job's input.** Every fulfil is sent as `fulfillJobHashed`: the
  requester's `inputData` (up to 64 KiB) stays out of the transaction and only its hash travels.
  While Hemi's batcher is throttled the sequencer leaves a transaction above its per-transaction
  DA cap out of its blocks, and every later transaction of the same key with it. So a fulfil of
  the ordinary size (about 600 estimated DA bytes) is sent as before; a larger one (a long
  journal, long callback or verifier data) goes out only as the key's highest pending nonce, is
  held while the throttle would leave it out, and is replaced at its nonce if it stays unmined
  (docs/witness-construction-jobs.md §5.5). What these rules read never holds a first send back
  for long: the size estimate and the batcher backlog reading together wait at most 5 seconds
  (never into the time the fulfil's last attempt needs), and what is not read by then counts as
  unknown, which sends; the rest of the backlog is read in the background, at the lowest
  priority. A reading cut off that way is no reason to replace a fulfil already sent either: it
  is read again at the next attempt. A replaced fulfil is sent again once a complete reading
  shows the throttle would take it (a witness job's fulfil also needs the safe-head lag back under
  ten minutes), or after 50 blocks. The estimate carries no byte of the proof
  (the seal is sized with its proof replaced by filler of its length), and when the endpoint
  cannot give one, a fulfil no longer than an ordinary one is still treated as ordinary. A high
  safe-head lag (a batcher that has not posted for ten minutes) replaces a large inline fulfil
  only when the backlog reading does not show the throttle would take it, and does not hold back
  its re-send once a reading shows that. The size of an ordinary job's fulfil does not keep it
  from being claimed (the router's own limits apply: a journal of at most 32,768 bytes): if the
  batcher stays throttled for the whole of such a job's window, its large fulfil is not mined
  and the lock is released at the penalty, without holding up the key's other transactions.
  Witness jobs are held to `[witness] fulfil_da_cap_bytes` when they are claimed. With
  `ZKMINER_SKIP_CODE_PINS=1`, or for a lock driven before the deployment has passed its check,
  the full `fulfillJob` is sent, as it was.
- **SP1 jobs are sized by gas** (protocol 15): SP1's measured cost weights precompiles (keccak,
  sha, bigint) by what they cost to prove, where the instruction count counted each as one.
  Benchmarks saved by an older miner count SP1 instructions per second, which is close for code
  without precompiles; run `zkminer benchmark` (again with `--calibrate` if you calibrated) to
  record SP1 in gas.
- **risc0 proofs write their segments to disk**, not to the temporary directory: a long proof
  stages gigabytes there, which on a tmpfs would be RAM the miner does not count. Each worker has
  a directory of its own (mode 0700): `<segment_dir>/inline/<pid>-<start>` when `[retention]` is
  configured, beside the witness proofs', else `~/.zkminer/risc0-segments/<pid>-<start>`
  (`~/.zkminer` may be a link of yours to a directory of yours, on another disk; at every start
  the miner makes that directory yours alone, as Linux makes it 0700: on Windows owner and
  protected ACL of your account, SYSTEM and Administrators, since a folder made below a disk's
  root lets every account of the PC change it, and it refuses to start when that cannot be done,
  saying why). Keep room there:
  an inline risc0 job is claimed only while its segments (estimated at 4 bytes per sized cycle)
  fit beside those of every proof planned or running, witness ones included, with 1 GiB to spare,
  and a worker does not start a proof with under 1 GiB free (Windows included). A proof that fails
  while the disk has no room for its segments (a full disk or quota) is this host's failure: it is
  not held against the job's program or submitter, and the job waits for room, not counted as an
  attempt, for up to 5 minutes in all (past that its attempts count again; a job released for it
  is paged as the host's). The same goes for
  an SP1 proof on Windows when the volume of the workers' temporary directory has under 1 GiB free,
  judged the same way (below): only a volume already that short as the attempt began.
  Whose a disk-full failure is goes by when the disk ran short: short already as the attempt began,
  it is this host's; with room then (for its segments beside every other proof's and 1 GiB) and
  short by its end, it is the job's, as a guest that broke out of its worker and filled the disk
  would make it (what the page file grew by meanwhile counts as this host's). So keep other
  programs from filling the segment disk while proofs run: that too reads as the job's. Each proof
  empties its directory, and a worker that was killed has its directory removed when the next one
  starts. That sweep tells a live worker by its pid and start time (`/proc` on Linux, the
  process's creation time on Windows). On another OS it cannot, and keeps every directory: remove
  a killed worker's by hand. Workers that share one home from different pid namespaces (containers)
  cannot see each other and would remove each other's: give each its own home, or its own
  `[retention] segment_dir`.
- **A card that proves nothing says why.** At startup the log lists, card by card, whether
  each zkVM proves there, and if not, why and what changes it: a worker binary that isn't
  found (with the directories searched) or isn't executable, a card the build has no GPU code
  for, too little VRAM. The ones that need attention also go to the dashboard's activity log.
  `zkminer doctor` prints the same table on demand, with the config, chain, gas and stake
  checks, and starts nothing. A zkVM with no prove worker up here (every card refused, its
  worker declined, or each of its workers set aside for 5 minutes after 3 failures in a row) gets
  none of its jobs claimed, though its measure workers may still be up ("no worker here proves
  it" on the job's row). A failure here is a worker that does not start, or one that dies, or
  stops answering and is killed by its watchdog, in a proof before it completes one (a card
  whose driver hangs: from the second such proof in a row it pages `CARD-HUNG`; restart the
  display driver, Win+Ctrl+Shift+B on Windows, or the PC, and keep Windows' GPU hang recovery,
  TDR, on). Each time in a row a card is set aside again with no proof completed between, it
  stays out twice as long, up to 2 hours. After that time the miner starts a fresh worker on the
  card by itself, within about 30 seconds, and the card takes new jobs again only once that worker has started; a
  benchmark run does not bring a card set aside back early. A lock already held whose only cards
  are set aside waits for one to come back (no attempt spent, its submitter not marked), and is
  released before its deadline if none does. When that is true of every zkVM the miner serves it claims nothing and
  pages `nothing on this host can prove a job this miner claims`, at start and again each time
  it happens while it runs; locks it already holds are still driven to a fulfil or a release.
- **11 GB NVIDIA cards prove SP1 too** (measured on an RTX 2080 Ti): at the smaller shard size,
  from about 9.3 GiB free, at 3.3M cycles/s. SP1's server now carries code for RTX 20 series
  (Turing) cards as well.
- **12 GB NVIDIA cards prove both zkVMs** (measured on an RTX 4070). SP1 runs at its larger
  shard size when about 11.6 GiB of the card is free, which an idle 12 GB card has, and at the
  smaller one (about 20% slower) from 9 GiB, so a card driving a display steps down by itself.
  On NVIDIA cards above 16 GiB, SP1 needs 17.1 GiB free for the smaller shard size and 22.9 GiB
  for the larger one (measured on an RTX 5090), so an idle 24 GB card runs the larger. AMD and
  Intel cards of any size (not yet measured) need 15.2 GiB free, so a smaller one gets no SP1
  jobs. `ZKMINER_MIN_AVAILABLE_VRAM_MB` lowers that floor, untested: a larger job can run out
  part-way and lose its lock. A 12–16 GB NVIDIA card
  gets none either while `SP1_GPU_DROP_LDES` or `SP1_GPU_RECOMPUTE_FIRST_LAYER` is set to `0`:
  that switches off the server memory savers the figures above were measured with. An SP1 proof
  that runs out of GPU memory is retried on the same card one shard size smaller, which the card
  keeps for the rest of the run. Only a benchmark that runs out keeps it in later runs too (a
  job's program is its requester's, who could run the card out on purpose;
  `~/.zkminer/sp1_shard_caps.json`; `zkminer doctor` lists it; stop the miner and remove the
  card's entry to lift it). Until it is
  re-benchmarked, such a card's SP1 jobs are planned about 20% slower per size step. Under
  Windows too, whatever the driver's settings (below). RISC Zero
  proves at po2 19 on a 12 GB card, 20 from 14 GiB, and benchmarks at that size. A 12 GB card
  benchmarked by an earlier version (at 20, which doesn't fit) has saved rates far too low:
  re-benchmark it with `b` on the Benchmark screen, or `zkminer benchmark --calibrate` with the
  miner stopped (a plain `zkminer benchmark` saves nothing). Under Windows, at the NVIDIA driver's
  default CUDA - Sysmem Fallback Policy, a proof that outgrows its card isn't refused memory: the
  driver puts part of it in system memory and it runs many times slower (an SP1 proof on an RTX
  4070: 408 s instead of 33), which can cost a lock. The SP1 server refuses that memory itself, so
  an SP1 proof fails at once and is retried one shard size smaller (60 s, the same proof), with no
  setting changed. For RISC Zero, which has no such check, "Prefer No Sysmem Fallback" (NVIDIA
  Control Panel → Manage 3D settings, globally or for `zkminer-prove-risc0-cuda.exe`) makes the
  driver refuse it instead (not measured for RISC Zero). `zkminer doctor` can't read the setting:
  the driver hides it. Memory another program takes while a proof runs doesn't fail the
  proof under either setting: Windows pages the two programs' memory in turns, and the proof runs
  8–12 times slower. The miner watches for that (Windows' per-process GPU memory counters): the
  dashboard's GPU row shows "⚠ … GiB paged to RAM", and once it has gone on for a few seconds the
  proof is stopped and run again where it fits, on another card or on this one at a size that
  fits beside the other program (on an RTX 4070: stopped 6 s after a 2 GB program started, then
  proved in 62 s, against 242 s left to page). Benchmarks are guarded the same way, since the
  miner saves their rates and plans with them: one that another program's memory paged, or that
  ran while another program took more of the card, is measured again (up to four runs, 30 s
  apart), and an SP1 benchmark that runs out of GPU memory is measured again one shard size
  smaller, that size then kept for the card. Still, leave the card the room these figures say.
  The miner helps:
  a RISC Zero proof on an NVIDIA card starts only when its segment size's measured peak fits in
  what is free (else it waits, or goes to another card, and no RISC Zero job is claimed for that
  card until a check every 5 minutes finds the room; a job that waits about 2 minutes without room
  is released), and under Windows an NVIDIA card that another program also uses (a display) is
  sized 1 GiB smaller, for that program to grow into (on a 12 GB card that means SP1's smaller
  shard size: re-benchmark such a card after upgrading, as its saved SP1 rate was measured at the
  larger one). `ZKMINER_MIN_AVAILABLE_VRAM_MB=0` turns all of this off.

- **Under Windows, a proof needs both RAM and commit** (Task Manager → Performance → Memory,
  "Committed"). Windows charges every allocation to its commit limit, RAM plus the page file, and
  under WDDM it charges a program's GPU memory too, which never touches RAM. Measured on an RTX
  5090: an SP1 proof uses 37 GB of RAM and commits 63 GB (22 GB of it VRAM), and a RISC Zero proof
  at po2 20 uses 2–6 GB of RAM and commits 28 GB. A proof starts when its card's RAM figure fits in
  free RAM and its commit figure fits in what can still be committed, beside what the proofs
  already running have still to take. Until a card has proved, those figures are 8 / 30 GiB for
  RISC Zero and 40 / 64 GiB for SP1; after that, they are that card's own peaks plus an eighth,
  learned from proofs that settled on chain (never below the defaults from the first one; one proof
  raises them by an eighth at most, less what its own guest held, and ordinary proofs bring them
  back), and kept in `~/.zkminer/host_peaks.json` (stop the miner and remove a card's entry to start
  it from the defaults again). A measurement is charged commit too: up to 44 GiB for SP1 and
  16 GiB for RISC Zero, what its worker's limit lets it take.
  Windows' default page file (system-managed) grows by itself when commit runs short, so it needs
  no setting: the miner counts how far it can still grow (Windows caps it at three times RAM and an
  eighth of its disk, so on a small or full system disk it may not grow far). It grows into the
  free space of its drive (C:), which by default also holds `~/.zkminer` and the risc0 segments:
  a claim counts
  each free byte once, as room for the page file to grow, for a proof's segments or for the ELF
  cache to grow to its budget (`~/.zkminer/elfs`, 4 GiB), and keeps 4 GiB of it free. A held
  lock whose proof would grow the page file into that space waits up to 5 minutes for room (not
  counted as an attempt), then starts as before. Keep that drive's free space above the commit your proofs need beyond RAM,
  plus their segments and 2 GiB. A fixed page file can't grow, so with one, keep it at least as
  large as the commit the proofs you run at once need
  beyond RAM and what the PC commits without the miner, or make it system-managed again (System
  Properties → Advanced → Performance → Virtual memory); never switch it off. A zkVM whose proofs
  commit more than the PC can ever commit (its card's figure plus 3 GiB past RAM plus the page file
  at its largest) is not claimed, and a job of it already held waits, its attempts not counted,
  until its release point: `PAGE: HOST-COMMIT-TOO-SMALL` names the page-file size that would let
  it run, and the same page names a measurement that can never fit (no job of that zkVM is then
  measured, so none is claimed). One whose proofs take more RAM than the PC can give one proof (its
  figure past three quarters of RAM less 3 GiB) is treated the same way (`PAGE:
  HOST-RAM-TOO-SMALL`): Windows would page the whole PC rather than fail the proof. `zkminer
  doctor` says both before you start. Only the
  VRAM part of a proof's commit counts on the page file growing: the miner waits to start a proof
  until the commit free now holds the RAM it and the running proofs have still to take, plus
  4 GiB, since pinned memory fails at the limit instead of waiting for the page file to grow
  (measured). An idle worker of the other zkVM is stopped
  when a proof needs what it holds (an idle SP1 server keeps 11 GB of RAM and 22 GB of VRAM on an
  RTX 5090). If a proof fails while the host is out of commit, the failure isn't held against the
  card, but it costs the job an attempt; when the miner's own reading puts what was taken outside
  its processes, it pages `HOST-COMMIT-SHORT`.

Each card proves risc0 jobs at its own segment size (po2), between 16 and 22:
- the size set for it, keyed by its benchmark device id in lower case (`gpu0`, `gpu1`, … for
  NVIDIA cards, `gpu-rocm0`, … for AMD, `gpu-intel0`, … for Intel, `gpu-metal0` for a Mac's GPU):

  ```toml
  [prover.risc0_job_po2]
  gpu1 = 19
  ```

  or a po2 under Settings → Advanced, which applies for the session while Advanced mode is on.
  The config is read when the miner starts. The log lists each card's size whenever it changes,
  and names a configured card that isn't here;
- else, on an NVIDIA card, the largest measured size that fits it with 1.9 GiB to spare: 20
  from 14 GiB of VRAM (po2 20 peaks around 12.1 GiB), 19 from 9.8 GiB (8.0 GiB), 18 from
  6.5 GiB (4.6 GiB), and none below that; on an AMD or Intel card, whose sizes haven't been
  measured, 20 from 14 GiB and none below.
  A card whose VRAM isn't known gets 20: an Intel card on the i915 driver, a CUDA query that
  failed, or the card
  behind a risc0 worker named in `[prover.worker_binaries]` (which isn't pinned to a card).
  A Mac's GPU instead takes the Metal tier of its RAM (19 on a 16 GB Mac, 20 from 24 GB; see
  [Supported Macs](#supported-macs));
- `benchmark --calibrate` proves a 62M-cycle Groth16 job at each size, on a card whose VRAM
  is known (NVIDIA; an AMD card under 14 GiB needs a size set for it). Run it with
  the miner stopped. A card then uses its fastest size, up to one step below the largest that
  proved when a larger one failed (or at 22, past which the prover refuses). On an NVIDIA card
  the sweep also stops at the largest measured size its free VRAM holds, below 20. Calibration can raise a card above 20, or give a smaller card a size, but
  never takes a card below its default size if that size proved during calibration. A plain re-benchmark drops the
  calibration. A slow card may need a larger `benchmark_timeout_secs` at sizes below 18.

A guest can tell the segment size it runs at, so every job is measured at each card size on the
rig before it's claimed. It's claimed only if it measures clean at all of them, with one
journal. A rig whose cards share a size measures once. A claimed job is proven at a measured
size that fits the card. If a restart or a re-benchmark has since moved every card below those
sizes, each card proves the job at its own size rather than releasing it. If no enabled card has
a size, the job waits for one (switch a card back on, or give one a po2 under Settings →
Advanced; a config size or a calibration applies only after a restart, which releases it) and
is released before its deadline.

A backend measures a couple of jobs at a time, and the measure workers are shared between
submitters: while jobs of several submitters wait, one submitter's jobs take at most half of a
backend's workers and the next free one goes to the submitter that holds the fewest, so a
submitter's later jobs wait behind other submitters' first ones. A measurement that runs out of
its time limit costs a worker two minutes: a submitter whose jobs did that three times in an hour
gets no new measurement for 30 minutes, doubling each time up to a day, and so does a program on
which the jobs of several submitters did. The Jobs page says so on such a job's row. Jobs already
measured are claimed as before.

An ELF is checked before any worker reads it, for what its decoder would spend on parts of the
file that its program id does not cover: an SP1 ELF whose symbol lookup would read more than
256 MiB (a padded symbol table, which SP1's decoder would spend minutes on at every decode), or an
ELF with loadable segments that overlap (which risc0 maps over and over), is refused, and the
program's jobs are not measured or claimed. The log says `the program's ELF is refused before any
worker reads it` and why. An ordinary guest reads its string table once, tens of KB. An SP1 job's
proof is also allowed three times its measured execute, as a risc0 job's is (a proof decodes the
ELF at least twice where the measurement did once), so its window has to hold that too: seconds for
an ordinary guest.

### Choosing devices and backends

By default the miner starts a worker on every card it finds, for every backend installed. To
choose, list devices by the same benchmark device ids as `risc0_job_po2` (`gpu0`, `gpu1`, … for
NVIDIA, `gpu-rocm0` for AMD, `gpu-intel0` for Intel, `gpu-metal0` for a Mac's GPU, `cpu` for the
CPU provers; the start-up log and `zkminer doctor` list them):

```toml
[prover]
devices = ["gpu0", "gpu-rocm0"]     # only these (empty or unset: every device found)
exclude_devices = ["gpu1"]          # never these; wins over devices
backends = ["risc0"]                # only these backends (risc0, sp1, openvm)
```

A device or backend left out gets no worker; an id that names nothing here, and a selection that
leaves no worker, are warned about at start. `run`, `benchmark` and `doctor` all apply them.
`ZKMINER_GPU_NAME_FILTER=<text>` keeps only the cards (of any vendor) whose name contains it, any
case, before that (`ZKMINER_GPU_NAME_FILTER=4090`). The miner pins each worker to its card itself,
so a `CUDA_VISIBLE_DEVICES`, `HIP_VISIBLE_DEVICES` or `ZE_AFFINITY_MASK` of your own chooses
nothing; the miner warns once when one is set and points here.

On Windows the miner takes an Intel card's memory size from its driver's registry key (else from
the kernel's list of display adapters) once, when it lists the cards. SP1 is not started on an
Intel card whose size Windows does not report, since nothing before a proof would then keep it off
a card too small for it; the log says so, and `ZKMINER_MIN_AVAILABLE_VRAM_MB=0` lifts it, at the
risk of proofs that run out of memory part-way.

Intel cards' workers are pinned by the index Level Zero gives each card, which the risc0 Intel
worker (`zkminer-prove-risc0-intel --list-ze-devices`) lists at start. A card Level Zero does not
list gets no worker; and if the listing cannot be had at all on a PC with another Intel GPU (an
integrated one, which Level Zero counts first), no Intel worker is started, since one pinned by
the miner's own numbering would run on the other GPU. `PAGE: INTEL-GPU-UNPINNED` says which cards
and why; where no Intel worker is installed (an Arc card kept for the display), an info line does
instead, as no worker was going to run there.

Do not take a card away while the miner runs (disabled in Device Manager, an eGPU unplugged, a
laptop's GPU mode switched): the vendor renumbers the cards left, and each worker is pinned by its
card's number. Every worker started says which card its GPU runtime shows it, and one that is not
on its slot's card is not used, with `PAGE: GPU-GONE` naming the card. To take a card out of
mining, set `[prover] exclude_devices` and restart the miner.

The dashboard's Settings screen turns devices, backends and device x backend pairs off and on while
the miner runs; it saves them to `~/.zkminer/devices.toml`, which every start applies (headless
too) among the workers the config started. So the config decides what starts, and the file what
of that is off; a device the config leaves out cannot be turned on there. Delete the file to turn
everything back on. The file records each card it turns off by its PCI bus id as well as its place
(`gpu1`), so a toggle stays with its card when a card is added, removed or moved to another slot;
a card not found at a start keeps its toggle for when it is back. A file written by an earlier
build, which names cards by place only, is bound to cards by the benchmark's record of which card
had each place (logged as a warning, card by card) and written again with them; a place the
benchmark of this hardware does not record is kept in the file but not applied, with a warning to
switch that card off again in Settings.

### Page event ids (Windows)

The event id each page code is reported under in the Application event log (source `zkminer`);
a code not listed is 199. 100-109 locks and funds, 110-123 the account, its secrets, the workers
and their directories, 130-136 the journal, 140-143 the stake and the slash latch, 144-146 the
daily penalty budget and a second miner on the key, 150-159 the chain watch, workers, host and the
miner's own log files, 160-168 copies of the key and of other secrets, 170-177 and 180 claims
stopped, 181-184 a held lock that needs you before its deadline, 185-186 which card a worker is
on, 187-189 a worker not started for something on the host it does not trust, 190 a hung card,
191-197 the workers' start and end and the outage recycle's port probe, 198 and 203-205 the
service account, battery and configuration, 200-202 and 210 host memory (RAM and commit),
206-209 the Keccak STARK route, 218-219 the RPC endpoint's listener. (A test keeps this table
equal to `event_id` in `crates/zkminer-cli/src/logging.rs`.)

<!-- event-ids: start -->
| Code | Event id |
|---|---|
| `SLASHED` | 100 |
| `LOCK-LATE` | 101 |
| `CHAIN-UNREACHABLE` | 102 |
| `PENDING-UNMINED` | 103 |
| `FUNDS-SHORT` | 104 |
| `CLOCK-SKEW` | 105 |
| `JOB-CRASH-LOOP` | 106 |
| `ESTIMATE-OVERRUN` | 107 |
| `ESTIMATE-REFUSAL` | 108 |
| `RATE-EXPIRED` | 109 |
| `SECRETS-UNLABELLED` | 110 |
| `PRIVILEGED-ACCOUNT` | 111 |
| `ELEVATED` | 112 |
| `MEDIUM-WORKERS` | 113 |
| `WORKER-PRIVILEGES` | 114 |
| `PRIVILEGES` | 115 |
| `KEY-IN-MACHINE-ENVIRONMENT` | 116 |
| `PASSWORD-EXPIRES` | 117 |
| `LOW-IL-WORKER-FAILED` | 118 |
| `LOW-IL-WARMUP-FAILED` | 119 |
| `RUNNING-AS-ROOT` | 120 |
| `WORKERS-UNCAPPED` | 121 |
| `LOW-DIR-REPAIRED` | 122 |
| `LOW-DIR-REPLACED` | 123 |
| `JOURNAL-CORRUPT` | 130 |
| `JOURNAL-UNUSABLE` | 131 |
| `JOURNAL-DIVERGED` | 132 |
| `JOURNAL-ENTRY-UNREADABLE` | 133 |
| `KEY-CHANGED` | 134 |
| `JOURNAL-UNWRITABLE` | 135 |
| `JOURNAL-OTHER-DEPLOYMENT` | 136 |
| `STAKE-DROP` | 140 |
| `SLEPT-WHILE-HOLDING` | 141 |
| `STAKE-REQUEST` | 142 |
| `LATCH-MARK-MOVED` | 143 |
| `PENALTY-BUDGET` | 144 |
| `RELEASE-PENALTY` | 145 |
| `SECOND-SENDER` | 146 |
| `PRECLAIM-MISS` | 147 |
| `BACKEND-DIVERGENCE` | 148 |
| `LOCK-AT-RISK` | 150 |
| `WORKERS-RECYCLED` | 151 |
| `DISK-LOW` | 152 |
| `MINER-CRASHED` | 153 |
| `HOST-RELEASE` | 154 |
| `BACKEND-UNAVAILABLE` | 155 |
| `SETUP-FAILING` | 156 |
| `SEGMENT-DISK-UNREADABLE` | 157 |
| `PAGES-UNWRITABLE` | 158 |
| `LOG-FILE-UNWRITABLE` | 159 |
| `KEY-FILE-READABLE` | 160 |
| `SECRETS-IN-SNAPSHOT` | 161 |
| `SNAPSHOT-UNCHECKED` | 162 |
| `SECRET-WAS-OPEN` | 163 |
| `CONFIG-READABLE` | 164 |
| `PROVIDER-KEYS-IN-SNAPSHOT` | 165 |
| `KEY-IN-CLOUD-FOLDER` | 166 |
| `CONFIG-UNLABELLED` | 167 |
| `KEY-IN-POWERSHELL-LOG` | 168 |
| `DEPLOYMENT-UNVERIFIED` | 170 |
| `RISC0-UNVERIFIED` | 171 |
| `SP1-UNVERIFIED` | 172 |
| `PQ-UNIT-NOT-READY` | 173 |
| `NOTHING-PROVES` | 174 |
| `POST-CLAIM-FAILURES` | 175 |
| `PROTOCOL-PAUSED` | 176 |
| `CONNECTOR-SELF-TEST` | 177 |
| `FUNDS-LOW-IDLE` | 180 |
| `NONCE-JAMMED` | 181 |
| `LOCKS-KEPT` | 182 |
| `SYS-RAND-RULE` | 183 |
| `FULFIL-DESCRIPTOR` | 184 |
| `GPU-GONE` | 185 |
| `INTEL-GPU-UNPINNED` | 186 |
| `WORKER-REPLACEABLE` | 187 |
| `AMD-DEVDRIVER-PIPE` | 188 |
| `KFD-TREE-PLANTED` | 189 |
| `CARD-HUNG` | 190 |
| `PORTS-EXHAUSTED` | 191 |
| `APP-CONTROL-BLOCKED` | 192 |
| `WORKER-JOB-REFUSED` | 193 |
| `WORKER-UNKILLABLE` | 194 |
| `THREAD-REFUSED` | 195 |
| `CPU-CAP-UNAVAILABLE` | 196 |
| `WORKER-UI-LIMITS-OFF` | 197 |
| `SERVICE-LOGON-RIGHT` | 198 |
| `MEASURE-MEMORY-LIMIT` | 200 |
| `HOST-COMMIT-TOO-SMALL` | 201 |
| `HOST-RAM-TOO-SMALL` | 202 |
| `ON-BATTERY` | 203 |
| `CONFIG-KEYS-IGNORED` | 204 |
| `CONFIG-READ` | 205 |
| `PQ-RECORD-UNWRITABLE` | 206 |
| `PQ-UNIT-FAILED` | 207 |
| `PQ-TIP-ABOVE-CEILING` | 208 |
| `RATE-INVALID` | 209 |
| `HOST-COMMIT-SHORT` | 210 |
| `RPC-LISTENER-UNTRUSTED` | 218 |
| `RPC-LISTENER-UNSEEN` | 219 |
<!-- event-ids: end -->

### Dangerous overrides

Each of these environment variables turns a safety check off. The miner logs a WARN for each
one set at every start, `zkminer doctor` lists them, and the workers warn for the two they read.
Set one only after checking by hand what it skips, and unset it after.

| Variable | Turns off |
|---|---|
| `ZKMINER_SKIP_CODE_PINS` | the audited-code checks of the router, Staking, Registry, their facets and the risc0 and SP1 adapters and verifiers |
| `ZKMINER_ALLOW_UNKNOWN_DEPLOYMENT` | the check that `[contracts]` are the known deployment's addresses |
| `ZKMINER_SKIP_RISC0_RECEIPT_PREFLIGHT` | the check, before risc0 claims, that the chain's verifier accepts this build's receipts |
| `ZKMINER_RISC0_SELECTOR_OVERRIDE_UNSAFE` | the refusal of a `[prover] risc0_groth16_selector` that is not the linked risc0's |
| `ZKMINER_ALLOW_BROKEN_GPU` | the refusal of GPU and prover combinations known to crash or make bad proofs |
| `ZKMINER_DANGEROUSLY_ALLOW_PRIVILEGED_ACCOUNT` | the refusal to mine as a Windows service or administrator account, or with privileges that could not be removed |
| `ZKMINER_RISC0_SKIP_PROGRAM_ID_CHECK` | the risc0 worker's check that an ELF's image id is the job's program id |
| `ZKMINER_SP1_SKIP_PROGRAM_ID_CHECK` | the SP1 worker's check that an ELF's verifying key hash is the job's program id |

These lift a limit at the value shown; the miner WARNs for each one at every start too and
`zkminer doctor` lists it (a value that keeps or lowers the limit is not warned about):

| Variable = value | Lifts |
|---|---|
| `ZKMINER_MIN_AVAILABLE_VRAM_MB=0` | every free-VRAM check: the free memory a card must have, risc0's per-size need and, on Windows, the margin that keeps a proof from spilling into system memory and running past its deadline |
| `ZKMINER_ELF_CACHE_MAX_BYTES=0` | the 4 GiB cap of the downloaded-program cache, which then grows until the disk is under 2 GiB free and claims stop |
| `ZKMINER_ELF_FETCH_TIMEOUT_SECS` above `60` | the 60 s limit of one program download (at most 24 h): a slow requester endpoint holds a download, and the measurement waiting on it, that long |
| `ZKMINER_RISC0_EXECUTE_MAX_CYCLES=0`, `ZKMINER_SP1_EXECUTE_MAX_CYCLES=0` | the cycle cap of a measurement (read by the workers): a guest that loops holds a measure worker until its time limit, at every job it is posted with |
| `ZKMINER_MAX_JOB_COLLATERAL_FRACTION=0` | the cap on the share of the stake one job, program or submitter may lock. A value above `1` (`5` meant as 5%) is not taken: the miner warns at start, `zkminer doctor` fails, and the cap is the strict 5% until it is fixed; write `0.05` for 5% |
| `ZKMINER_CRASH_DUMP=1` | dump-free crash handling (Windows): a crash of the miner writes its threads' stacks to `~/.zkminer\crashes`, and the signing key may be in them. The dumps stay after the run, readable by every program of the account: delete them once read, and never send one to anybody |

These and the other yes/no `ZKMINER_*` flags read `1`, `true`, `yes`, `on` as on and `0`,
`false`, `no`, `off` as off (any case). Any other value is warned about and ignored, so
`ZKMINER_ALLOW_BROKEN_GPU=0` is off. (`ZKMINER_REFUSE_NONACTIVE_PROGRAMS`, which declines jobs of a
program the registry marks Deprecated or Revoked, is a stricter setting, not an override: it is
also `[prover] refuse_nonactive_programs = true`, and the variable, when set, wins.)

## Upgrading: stricter config and flags

Check these before restarting a miner (or a script) on this version:

- Windows, an `rpc_url` on this machine whose node runs as another account than the miner (a
  service with an account of its own such as `NT SERVICE\geth`, a second user, or your own account
  while the miner is the `zkminer` service): this version sends that node nothing until the account
  is named in `[chain] rpc_listener_accounts` ("A node on this machine"; a node run as a
  LocalSystem, LocalService or NetworkService service needs nothing). Add it BEFORE you stop the
  old miner keeping its locks, and run this version's `zkminer doctor` first, as the miner's
  account and with its `--config`: its `RPC listener` line must pass. A start whose node is refused
  proves, fulfils and releases nothing, and its kept locks are slashed in full at their cutoffs.
- The commands that touch the chain (`run`, `stake`, `unstake`, `withdraw`, `status`, `sp1-demo`,
  `artifact publish`) need a config file: with no `--config` and no `~/.zkminer/config.toml` they
  stop with an error instead of running on mainnet defaults. Run `zkminer init` to write one (or
  pass `--config`). A `--config` that does not exist is an error for every command.
- Those commands also refuse a config with a key nothing reads (a misspelt `chainid`, a key in the
  wrong table, a misspelt `[chian]`), naming each key and the one it probably meant; other commands
  warn. `zkminer doctor` lists them. Fix or delete the key.
- Yes/no `ZKMINER_*` flags read `0`, `false`, `no`, `off` as off: `ZKMINER_ALLOW_BROKEN_GPU=0` (and
  the like) used to turn the override on, and now leaves it off. Any other value is warned about
  and ignored.
- `[prover] min_profit_threshold`, `electricity_cost_kwh`, `system_power_watts` and `gas_cost_usd`
  must be finite numbers, and the three costs zero or more. A config with `nan`, `inf` or a negative
  cost there is refused, naming the key (TOML reads `nan` as a number, and with one the miner
  claimed every job whatever it cost to prove). Write a number, or delete the key for its default.
- `max_concurrent_proofs` above the number of GPUs, with look-ahead off and every prove worker
  pinned to a GPU, is clamped to the GPUs (the start-up INFO line says so). Otherwise it is kept,
  with a warning when look-ahead is off.
- `zkminer simulate` refuses while a miner holds this home's `miner.lock`; add `--beside-miner` to
  run it beside the miner anyway.
- Refused now, accepted before: `chain.fulfill_gas_limit` above 30,000,000, `chain.fee_ceiling_gwei`
  under 0.02, and on Windows a `[retention] segment_dir` or `SP1_GROTH16_QUEUE_DIR` that is, holds or
  lies in `~/.zkminer`, `~/.sp1`, `~/.risc0`, the miner's own folder or a `PATH` entry (a
  Low-integrity worker must not be able to write there). A start whose config is refused while the
  journal holds locks does not exit: it drives the locks it holds and claims nothing, with this
  release's new refusals set to what is accepted, or else on the last config that started (each
  accepted start keeps it as `~/.zkminer/last-good-config.toml`), and pages `CONFIG-REFUSED` with
  what it uses; the refused Windows directory is paged, and that run proves nothing, releasing each
  lock near its cutoff unless you fix it and restart first. Fix the file and start again to claim.
  With locks on record, keys this build does not read (a newer release's, after going back to this
  one, or a misspelt key) are left out with their defaults and paged (`CONFIG-KEYS-IGNORED`)
  instead of refusing the start; before going back to an older release, remove the keys only the
  newer one reads. A config that cannot be read at that moment (a `--config` drive or share not
  there yet at boot)
  is read again every two minutes, and the run claims again once it reads as the copy it runs on.
  `zkminer stop --keep-locks` checks the config first (the one the running miner was started
  with, unless `-c` names another), with who can replace the config and key files and, on
  Windows, the folders the workers write, and refuses to stop a miner whose next start would not
  prove the locks it keeps.
- **Windows: a key used with Low-integrity workers on a build before this one may have been
  readable to them.** Those builds labelled the key file, `.env`, the job journal and the config
  no-read-up without no-execute-up, and a Low process reads such a file through an execute
  mapping (measured). If that host ran requesters' jobs, a guest that broke out of a worker could
  have read the key: treat it as exposed and move to a new one. `zkminer stop`, `zkminer unstake
  --all`, `zkminer withdraw` 7 days later; make the new key in a config of its own (`zkminer -c
  <new folder>\config.toml init --generate-key`: an existing key file is never overwritten); move
  the HEMI and the ETH to its address with a wallet that holds the old key; `zkminer -c
  <new folder>\config.toml stake <amount>`; keep the old key until nothing is left on its address,
  then move it off the PC or delete it. This build labels `~/.zkminer\key` and every other file
  directly in `~/.zkminer` anew at each start, whatever the config says; a copy of the key
  elsewhere keeps the old label. Restore points taken on those builds keep the old label too: this
  build starts no Low worker while one holds a copy of the key (`PAGE: SECRETS-IN-SNAPSHOT`, with
  the `vssadmin` lines that delete it).
- **Windows: run this build's `zkminer doctor` before stopping the old miner with `zkminer stop
  --keep-locks`.** This build starts no Low-integrity worker while a copy of the key they could
  read exists: a restore point that kept a key file under an older label, a `setx` copy of the
  key's variable (also one left from before the key moved to a key file), a copy in the machine's
  or a service's environment. The page says so, names the fix, and says what happens to the locks
  held meanwhile: each waits for a worker until it must be released, then is released before its
  deadline at the job's release penalty. So fix what doctor names first, or let the old miner
  drain (`zkminer stop`) instead of keeping its locks.
- A config written by this build's `zkminer init --import-env-key` has an `imported_key_env_var`
  line in its `[wallet]` table, which an older build refuses as a key it does not know: to go back
  to one, delete that line.
- To go back to an older build, stop this one with its own `zkminer stop --keep-locks --wait`
  (under systemd, then `sudo systemctl stop zkminer`) before the older binaries go back, then
  start the old one. This build obeys only a stop request this account wrote (owned by it; on
  Windows with no entry for another account) and answers one it ignores, so an older `zkminer
  stop` is told it was refused rather than waiting.

## Upgrading from a version without `zkminer stop`

The miner already running is the old binary, which never reads `zkminer stop` requests (they
time out with that as a likely cause). For that one upgrade, stop it the old way: Ctrl+C or
SIGINT to stop claiming (`systemctl kill -s INT --kill-whom=main zkminer` under systemd), then
SIGKILL (`systemctl kill -s KILL zkminer`) to keep its locks for the next start, or let it
drain. Then install the new miner and every worker, `contrib/zkminer.service` if you use it
(`systemctl daemon-reload`), and start it promptly. What changes for an operator:

- Quitting the dashboard with jobs held asks how to stop; a second `q` or Ctrl+C does nothing
  (`k` is the quick restart that keeps the locks). The setup wizard's stake takes two presses.
- `zkminer run` with no terminal (cron, `nohup`) runs headless instead of failing: check for
  forgotten `@reboot` entries. A dropped SSH session (SIGHUP) now drains instead of killing the
  miner: from a new session, `zkminer stop --keep-locks` or `--abandon` changes course.
- On Windows, Ctrl+C no longer kills the workers (a drain now really finishes its proofs), the
  workers end with the miner, and closing the window keeps the locks for the next start.
- `stake`, `unstake` and `withdraw` refuse while a miner holds this home's lock, even with
  `--force` (which now only overrides the cross-home and mempool checks), and `stake` refuses a
  deployment that fails the check `run` makes (set the same `ZKMINER_ALLOW_UNKNOWN_DEPLOYMENT`
  / `ZKMINER_SKIP_CODE_PINS` for it as for the miner, if you rely on them). A top-up script
  that staked beside the running miner should stake from the dashboard, or stop with
  `--keep-locks`, stake, and start again.
- `zkminer status` prints `Network:`, `Deployment:`, `Unstake pending:` and `Payouts held:`
  lines, and checks the deployment (more RPC reads per call). Exit 75 also means a keep-locks
  stop, with or without locks held.
- Logs: a `claims:` line (why open jobs are not claimed) at most every minute or on a change, a
  per-card table at start, no colour codes when stderr is not a terminal, and some reworded
  lines ("drain interrupted — abandoning", "another zkminer holds ...", stake amounts in HEMI).
- `~/.zkminer` gains `stop-request`, `stop-response` and `miner.lock.holder`, and is made
  private (0700) on Linux. `zkminer init --generate-key` refuses an existing key file others can
  read on Linux.

## Simulate (measure jobs without mining)

`zkminer simulate` runs the miner's own pre-claim measurement on any job, whatever its state, and
prints one JSON line per job on stdout: the cycle count proving would report, or why there is none.
It is for an indexer or a dashboard that wants the work a job took: the chain records none
(`JobFulfilled.actualCycles` is 0 under every governance adapter; only a custom verifier, chosen by
the job's caller, reports one).

```bash
zkminer --config simulate.toml simulate --job 0x… --job 0x…
zkminer --config simulate.toml simulate --stdin   # one request per line: a job id, or
                       # {"jobId":"0x…","submitTx":"0x…","publicValues":"0x…"} (both optional)
```

It signs and sends nothing and starts measure workers only, so it runs on a host without a GPU.
**Never run it on a host that runs a miner**: the miner's host-RAM ledger does not see its
measurements. It refuses to start while a miner (or a benchmark) holds `~/.zkminer/miner.lock`;
`--beside-miner` starts it anyway. [docs/simulate.md](docs/simulate.md) has the rest: the report's
outcomes and fields, when a count is evidence of the proven run, the segment-size check, the
failure memory, the time bounds, the `--stdin` protocol and how to read the counts. `zkminer
simulate --descriptor` (a witness job not on chain) is under [Witness jobs: requester
tools](#witness-jobs-requester-tools).

## Witness jobs: requester tools

A witness-construction job carries an envelope in `inputData` instead of the guest input: the miner
runs the requester's builder (a WASM module) in a sandbox to construct the witness `W`, executes the
guest on `W` and checks the journal against the binding before it claims (see
`docs/witness-construction-jobs.md`). These commands are for the requester; none of them needs a
miner's key.

**The envelope.** `zkminer witness envelope encode SPEC` writes `inputData = WITNESS_JOB_TAG_V1 ‖
abi.encode(WitnessJobV1)` as 0x hex from a TOML (by its extension) or JSON spec, and checks it with
the miner's own strict decoder (a spec the miner would skip is refused with its reason). With
`--builder b.wasm` the builder id is the module's sha256 (and must equal a given one). A *job* spec
adds the program, the binding and the envelope, and with `--descriptor-out` also writes the
descriptor file `zkminer simulate --descriptor` reads:

```toml
program_id = "0x…"                 # the guest's risc0 image id (SP1: its vkey hash)
# proof_system = "sp1"             # sp1.groth16.v1 (default risc0, risczero.groth16.v1; or a label)
# assigned_prover = "0x…"          # needed for a NONE binding
[binding]
prefix = true                      # the journal-prefix marker (the default for open witness jobs)
# proof_nonce = true               # SP1 only: the proof-nonce marker instead (prefix is then off)
header = ["uint:1", "bytes32:0x…", "address:0x…", "keccak:my-layout-rule", "uint:3"]   # FIELDS
# full_statement = "0x…"           # or FULL, for a journal known in full at submit
[envelope]
builder_uris = ["hemi-code://743111/0x…"]
builder_params_abi = ["uint64:8453", "bytes32:0x…", "address:0x…"]   # abi.encode of static values
[[envelope.sources]]
class = "evm-rpc/v1"
chain_id = 8453
archive = true
method_set = "state-read"
max_proof_age = 300
[envelope.limits]                  # every limit explicit: 0 means none allowed
max_fetches = 64
max_fetch_bytes = 16777216
max_request_bytes = 65536
max_response_bytes = 4194304
max_builder_fuel = 10000000000
max_builder_memory_bytes = 268435456
max_builder_seconds = 60
max_witness_bytes = 1048576
max_guest_cycles = 67108864
```

`zkminer witness envelope decode 0x…|FILE [--chain-id N]` explains an existing `inputData`: the
decoder's verdict, each builder URI as a miner on that chain reads it (usable, or why it is
ignored), size warnings, and the envelope as an editable spec (TOML; JSON when a value is above
2^63 − 1, which TOML cannot hold). Control and bidirectional-format characters in what it prints are
escaped (`\u{1b}`): an envelope's URIs are the requester's bytes. It exits non-zero when the miner
would skip the job, and 0 for any envelope the miner decodes.

**The binding.** `zkminer witness binding compute --word TYPE:VALUE …` derives `journalFields` and
`expectedJournalHash` from your own parameters, FIELDS over the whole header (`H = 32 × words`,
pinned at statement offset 0, with the journal-prefix marker unless `--no-prefix`); `--full-statement
0x… --program-id …` is FULL, `--none --assigned 0x…` is NONE. For an SP1 job (`--proof-system sp1`)
`--proof-nonce` uses the proof-nonce marker instead of the prefix: the guest's input is `W` alone,
the proof carries `getProofNonce(jobId, prover)` in its seal, and FULL and FIELDS apply to the whole
journal. Never take these from a prover's journal. Word types: `uintN`, `bool`, `address`, `bytesN`, `bytes32`, `word` (raw), `keccak:<text>`.
`zkminer witness binding check` is the mutation check: give the binding (`--journal-fields` and
`--expected-journal-hash`, or `--descriptor`) and the statement (`--word …`, `--statement 0x…`, or a
whole `--journal`), and it changes each byte in turn, recomputes the router's hash, and reports the
pinned and free byte ranges, the header's free bytes, the free bytes of each header word, and
whether the expected hash matches. It exits non-zero when:
- a header byte is free; the header's length is `--header-bytes`, or 32 × the `--word`s;
- the header's length is unknown under FIELDS (give it: a binding cannot be shown to pin a header of
  unknown length), or it is longer than the statement given;
- no expected hash is given (the mode is reported `unknown`: FULL and NONE look alike without it);
- the binding is NONE without `--assigned` (or the descriptor's assigned prover);
- the router would refuse the binding at submit (`InvalidJournalBinding`), a range ends past the
  statement, or the hash does not match;
- the proof-nonce marker is on a job that is not `sp1.groth16.v1`;
- the binding is FULL and the statement is longer than the journal can be (32,768 bytes, or that less
  the 64-byte prefix under the journal-prefix marker): no prover could fulfil it.

`binding check --witness W` also reports the guest input's sha256 as a bundle records it
(`sha256(abi.encode(jobId, prover) ‖ W)` under the journal-prefix marker, give `--job-id` or the
descriptor and `--prover`; `sha256(W)` otherwise), and under the proof-nonce marker `--chain-id N
--router 0x… --prover 0x…` (and the job) report the nonce word the seal must carry and its limbs.

A descriptor file whose binding the router would refuse at submit (NONE without an assigned prover,
FIELDS without a hash, a range past the journal) does not load anywhere.

**Simulate a job before submitting it.** `zkminer simulate --descriptor d.json` runs the job through
the miner's own pre-claim pipeline: the static gates, the builder (from `--builder`, or fetched by
the broker from the envelope's `hemi-code` locators exactly as a miner fetches it), the sandboxed
builder and execute at every `--po2` (one size, a range or a list), the router's binding check, a
bundle published to a throwaway retention store under `--cache-dir` (removed at the end; it must
not be tmpfs), and the claim gate's DA check (the exact fulfil against `[witness]
fulfil_da_cap_bytes`). The guest ELF is `--elf`, else the ProgramRegistry's. The broker uses your own
endpoints: `--broker-config` (the broker's TOML; default `[broker] config`), copied into the run's
work directory with a spool of its own, so a simulation never shares a running miner's. The
configuration's `[witness]` limits apply, the miner's per-job artifact budget (bytes and chunk reads)
holds `hemi-code` reads, and `[witness] sandbox_mode = "rootless"` on a host without root; the
sandbox and broker self-tests must pass first. `[witness] max_guest_cycles` is one setting, read in
the job's unit: risc0's sized cycles, SP1's proving-cost units for an `sp1.groth16.v1` job (the
report's `cycles.unit`). A miner without it derives its cycle maximum from its cards and proving
timeout; give `--max-guest-cycles` to judge the job by
one (else 2^34 applies, and the check is listed as not done). Without `--po2`, `maxGuestCycles` is
judged at the sizes this configuration's risc0 cards prove at (its benchmark cache and
`prover.risc0_job_po2`), else every job size is executed and judged at po2 20, the size every card
without a calibration or an operator's size proves at (`po2Source` says which). The miner also sizes
a card by its VRAM, which the benchmark cache does not record: a card under 14 GiB proves at its
calibrated size, below 20 when 20 failed there, or no job at all uncalibrated. `po2Source` names
the size each such card would have, and `--po2` judges at it. Run it in a delegated cgroup:

```bash
systemd-run --user --scope -q -p Delegate=yes -- \
    zkminer -c simulate.toml simulate --descriptor d.json --builder b.wasm --elf guest.elf \
    --prover 0x… --out report.json
```

An `sp1.groth16.v1` job runs on the SP1 worker instead of the risc0 CPU worker (`--sp1-worker`,
else `[witness] sp1_execute_binary`): its sandboxed execute, once (`po2s` is the pseudo-po2 0),
on `prefix ‖ W` or, under the proof-nonce marker, on `W` with the job's nonce; the ELF (`--elf`'s
too) is held to `programId` by its vkey hash, derived on an SP1 measure worker of the same binary
before the builder runs (`--program-id-timeout-secs`, minutes for a large guest); the fulfil is
estimated with a 356-byte SP1 seal (a Keccak STARK job's with the adapter's 4-byte selector).
`--po2` and `--adversarial` are refused for SP1 jobs (the adversarial run does not support them
yet).

The report (one JSON document, `"kind": "witness"`) has the outcome (`simulated`, or `skipped` with
the verdict, its step — `static_gates`, `artifact`, `builder`, `execute`, `binding`, `publish` or
`claim_gate` — and its retry class — `never`, `once_jittered`, `backoff` with `retryMaxAttempts`,
`on_host_change` or `deferred` — or `aborted`), the builder's fuel, fetches, fetched bytes, compile
and run time and peak memory, `|W|` and its hashes, cycles per po2 in the `maxGuestCycles` unit,
the journal, the pinned bytes and the binding's mutation check (the header's length from a scheme-1
`W`'s word count, or `--header-bytes`), the fulfil's estimated DA size (by the chain's
`GasPriceOracle` when `[chain] rpc_url` answers, else an upper bound) against the cap, this
configuration's admission parameters, and `notChecked`: what was not checked and a miner would
(claimability, submission form, deployment pins, admission, reservation, the DA backlog, deadline,
prove resources; the builder's availability through its URIs or a mirror with `--builder`; the
registry's ELF with `--elf`; a card-derived cycle maximum without `--max-guest-cycles`). The
`sys_rand` seed is the public rule's, as a miner's (`sysRandRule`), and a journal-prefix job is
reproduced exactly only with the real `jobId` (the file's `jobId`) and `--prover`. It exits non-zero
when a miner with this configuration would skip the job: a journal the router's binding check
refuses included (`BindingMismatch`). A binding the router accepts but that leaves header bytes
free, or whose header's length is unknown, is reported (`binding.ok`, `binding.warnings`, and a
line on stderr) with exit 0, since a miner serves it; `--adversarial` fails it. In `--job`/`--stdin` mode a witness job on
chain is reported `not_served`: its proven input is the builder's `W`, not its `inputData`.

**`--adversarial`** then attacks the witness and the host inputs, within `--adversarial-secs`
(default 600; every execute and broker start gets what is left of it and is killed there). It
checks the binding's coverage, then the host inputs and the providers (a few runs each), then
spends what is left on the mutations, each execute getting a share of the time left (the time over
the mutations still to run, and at least four times the unchanged `W`'s execute): one mutation that
runs away cannot starve the others, and one cut at its share is inconclusive. Every re-execution
runs under the attack's cycle cap: this host's maximum when one is configured (`--max-guest-cycles`,
`[witness] max_guest_cycles`), else 4 × the job's `maxGuestCycles` (`attackCycleCap`):

- **the binding's coverage** first: it must pin the whole journal header `[0, H)` with a non-zero
  `expectedJournalHash` (`H` from a scheme-1 `W`, or `--header-bytes`), else the verdict is `fail`.
  A free header word is exploitable only with a consistent change of `W` (another block and its
  header, another `k` and its proofs), which no mutation makes, so the mutations alone would pass it;
- **mutations of `W`**, each made just before it runs (repeats recognised by their sha256) and
  re-executed by the same sandboxed worker under the attack's cycle cap, not the job's (the router
  does not check cycles: a run past `maxGuestCycles` is judged on its journal, and only one stopped
  at the cap, cut at its share of the time, or that ends in an executor panic or a run no proof can
  verify is inconclusive, which under FULL decides nothing): byte flips at `--flips`
  sampled offsets (default 32; the first and last byte always), truncations, trailing bytes, and
  the drop, duplication and reordering of items in every length-delimited framing `W` parses as
  (u32/u64 length prefixes, risc0's word-padded `Vec<u8>`, a top-level RLP list), plus, first, the
  structured mutations of the job's scheme, by the scheme id in the header's first word (or
  `--scheme`). Scheme 1 (`eth-block`) is registered, from the reference prelude's codec
  (`reference/eth-prelude`): byte flips in header words, headers and trie nodes, nodes dropped,
  duplicated and appended, proof kinds flipped (inclusion for exclusion), proofs truncated,
  dropped, duplicated and swapped (another slot's proof), and the block header replaced by its
  parent's and the next block's, fetched through the job's own `evm-rpc/v1` source. At most
  `--max-mutations` run (default 256). Each must fail in the guest, give the same journal byte for
  byte, or change pinned bytes (which the router refuses); a changed journal that still satisfies
  the binding is a **soundness failure**, reported with the mutation that caused it;
- **host inputs**: the same `W` under two `sys_rand` seeds (the rule's and a random one: the proof
  binds no seed, so a prover on other software can answer with anything), two po2s (the first
  `--po2` and the one farthest from it, else the far end of 16..22; one request each) and two keccak
  po2s; any journal change is a dependence on an input the prover controls (a run past the cycle
  maximum is reported as such, not as a dependence). These compare journals only, and a guest can
  check `W` by the seed while its journal ignores it (a spot check at a drawn index passes an honest
  `W` under every seed, and a forged one under the seed its prover picks). So every execute counts
  the guest's own `sys_rand` calls (`perPo2[].sysRandDraws`, past the one its runtime makes before
  `main`): a job whose guest makes any is skipped before any attack (`GuestUsesSysRand`, the
  caller's, as a miner skips it), and a pair whose run draws is dependent. The count is of calls; a
  guest that reads its runtime's own draw from memory is not caught by it;
- **providers**: the whole pipeline against two `[[evm_rpc]]` endpoints of the broker configuration
  (`--providers a,b`, default the first two serving the job's chain), each alone; different
  journals that both satisfy the binding are a soundness failure. So a `pass` needs two `evm-rpc`
  endpoints for the job's chain in the broker configuration (with fewer the differential is not run,
  and the verdict is `incomplete`).

`adversarial.verdict` is `pass`, `fail`, or `incomplete`: something not run in time or
inconclusive, no mutation run (`--max-mutations 0`), or, unless the binding is FULL (which decides
every journal), no structured mutations (the job's scheme is not registered, or `W` is not of it:
the generic ones change bytes, never a consistent `W`). The command exits non-zero unless it is
`pass`. A `W` above `--adversarial-max-w-bytes` (default 8 MiB) is not attacked (`refused`): the
attack runs in this process, unsandboxed, and its peak memory grows with `W`: about 4 × `|W|` for
the generic mutations, and up to about 32 × `|W|` for a scheme-1 `W` of many small trie nodes
(the decoded proofs it rearranges), so set the bound by the memory you can give it.

**Publish a builder.** `zkminer artifact publish FILE --kind builder|elf --rpc-url URL --chain-id N
--keystore KEY.json` stores the file on the HemiProve chain as contract code (`hemi-code`): chunks
of at most 24,575 bytes as `0x00`-prefixed data contracts, then a manifest. It is permanent and
public. `--kind elf` takes a risc0 program binary (`R0BF`) or a bare RISC-V ELF, 32-bit or 64-bit
(an SP1 6.x guest); miners read it through `[artifacts] rpc_url` (see "ELFs stored on Hemi"). The
rules it follows are the format's own (§13.5 of the design):

- the key is an encrypted keystore of its own (password from the terminal, or `--password-fd N`:
  N ≥ 3, a pipe or a file the caller opened for the command, checked before anything else
  starts), never the miner's key file, the environment or argv; it is refused when it is
  `[witness] prover_address`, staked as a prover, authorized as a prover's operator (read from the
  chain; an authorization voided by `revokeAllOperators` no longer counts), or has pending
  transactions it did not send. A stuck chunk blocks every later nonce of its sender, so a prover
  key would stall its fulfils. The keystore's parameters are checked before any work, and the
  password, the derived key and the decrypted key are zeroed after use;
- every request goes through the network guard with a rate limit of its own
  (`--max-requests-per-sec`, default 4); the RPC must be `https://` unless the configuration's
  `[dev] private_network` is for that very chain (which also lets it be on loopback or the LAN);
  `--rpc-url` may not be the miner's `[chain] rpc_url` while a miner runs. The URL can come from
  `--rpc-url-file FILE` or `ZKMINER_PUBLISH_RPC_URL` instead of argv, where every local user sees
  it (it may carry a provider key);
- **the RPC is trusted**: the pacing gate's readings and the key checks are its answers, so a
  lying one could open the gate or pass a prover key. Two things bound that. Sends are paced by
  the local clock too, at least a block time apart whatever the RPC reports (12 s on Hemi, else
  measured, never under 1 s outside developer mode; `--block-time-ms` sets it, never below a known
  chain's). And `--verify-rpc-url URL` (or `--verify-rpc-url-file`) names a second provider:
  each deployment must show there, in the same block and with the same code, before the next
  chunk is signed, and the artifact is read back there too;
- a cost preview (L2 gas at the chosen tip, the L1 data fee from `GasPriceOracle`, the balance one
  in-flight chunk needs) comes first, confirmed on the terminal or with `--yes`;
- one chunk in flight, at most one send per block and per block time, and only while the DA
  backlog plus its own unmined estimates is under 250 KB, the safe head lags at most 300 s, the
  router is not paused and the head is at most 60 s old: about twenty minutes per MiB. Each chunk's
  transaction estimates at most 19,500 DA bytes. A chunk unmined for 3 blocks with the gate open is
  replaced at its nonce with both fee fields raised, at most 16 times, the tip never past 64 times
  the measured tip floor and the max fee never past 8 times the starting base fee plus that; a
  refused replacement leaves the pooled fees as they were. Past the replacements or the caps it
  waits while the pool holds the chunk; one the pool dropped is sent again as it was, at most 3
  times, and the publish stops with an error if the pool refuses it or keeps dropping it. A failed
  creation is redeployed at a new nonce;
- it waits until every deploying block is at or below the safe head with its hash unchanged, reads
  the artifact back there with the miner's manifest, chunk and assembly checks, and only then
  prints the locator, sha256, length, addresses, total cost, and the `builderId` (or, for an ELF,
  the `addStorageURI` arguments). Submit the job only after that. `--json` prints it as JSON;
- `--progress FILE` records each mined deployment, and each transaction before it is sent (synced
  to disk); run the same command again after a failure and it reuses the recorded chunks whose code
  is on chain, and the transaction a killed run left in flight when it created the next one, sending
  only the rest (while that transaction is still pending, the run refuses to start: let it settle).
  Without it, a run that stopped part-way is run again from the start: every chunk is sent (and
  paid) again.

The router is the known deployment's on the chain, else `--router`. A configuration's `[dev]
da_backlog_bytes` stands in for the backlog reading only in developer mode, and on Hemi testnet's
chain id only against a node on loopback (a local fork).

## Layout

| crate | role |
|---|---|
| `zkminer-cli` | binary entry point: `init`, `doctor`, `status`, `stake`, `unstake`, `withdraw`, `benchmark`, `run`, `stop`, `resume-claims`, `simulate`, `witness`, `artifact`, `sp1-metal` (and `sp1-demo` with its feature) |
| `zkminer-chain` | chain client, auction math, staking, monitor, tx/nonce layer, RPC metering |
| `zkminer-netguard` | the network guard: what a requester-caused connection may reach (see SECURITY.md) |
| `zkminer-contracts` | `sol!()` bindings — the source of truth for the on-chain ABI |
| `zkminer-prover` | worker dispatcher, ELF registry, benchmarks, guest programs |
| `zkminer-prover-protocol` | worker↔dispatcher IPC types |
| `zkminer-prove-risc0` / `-sp1` | standalone worker binaries (GPU, and risc0's CPU worker) |
| `zkminer-prove-openvm` | the experimental OpenVM worker; not a workspace member (`--manifest-path`) |
| `zkminer-strategy` | profitability evaluation, cost model, timing prediction |
| `zkminer-tui` | ratatui interface |
| `zkminer-config` | TOML config and wallet key loading |
| `zkminer-witness` | witness jobs' shared formats: the envelope, the builder context, `hemi-code`, journal bindings, IPC frames |
| `zkminer-witness-builder` | runs a requester's WASM witness builder inside the sandbox |
| `zkminer-witness-broker` | the fetch broker builders read the chain through (`evm-rpc/v1`, `blob/v1`, `hemi-code` reads) |
| `zkminer-witness-sandbox` / `-winsandbox` | the process sandbox for builders, execute workers and the broker (Linux: Landlock, seccomp, cgroup v2; Windows: AppContainer, job objects) |
| `zkminer-witness-store` | the witness retention store: bundles, pins, verdicts |
| `zkminer-witness-host` | the miner's side of witness jobs: sandboxed spawns, the broker process, the store, the pre-claim pipeline |
| `zkminer-e2e` | end-to-end tests that drive the built `zkminer` binary from the outside |

`sdk/` is the witness-builder SDK (a Cargo workspace of its own) and its example builders, and
`reference/` the reference statements and guests builders share with them.

RISC Zero, SP1 and sppark are patched to the `hemilabs` forks (GPU + AMD support, and Metal for
risc0) via `[patch.crates-io]`, each pinned by an immutable git rev in `Cargo.toml` and recorded in
`Cargo.lock`. **Don't run `cargo update`**: builds use `--locked`, and the lockfile is what holds every
other dependency on the versions that were validated.

## Testing

```bash
cargo test                                    # unit + integration
ZKVM_ALLOW_SKIP=1 cargo test                  # skip tests needing GPUs/guest ELFs

# comprehensive zkVM suite — dispatches to the installed GPU workers
cargo test -p zkminer-prover --features risc0,sp1 --test comprehensive_zkvm_test \
    -- --test-threads=1 --nocapture
```

On a Mac, `make -f Makefile.mac mac-test-miner mac-test-risc0` runs the macOS and Metal suites
(see [macOS](#macos-apple-silicon-metal)).

The zkVM suite is **fail-closed**: a missing worker or guest ELF fails the test rather
than skipping, so a half-installed box can't look green. Set `ZKVM_ALLOW_SKIP=1` to skip
instead. Run it single-threaded to avoid GPU contention, and log to a file rather than
piping to `tail`, which buffers and can hide a hang.

### Witness requester tools end to end

`crates/zkminer-cli/tests/simulate_witness.rs` runs `zkminer witness envelope encode`, `zkminer
simulate --descriptor` (with `--adversarial`) and `zkminer artifact publish` on anvil with the real
sandboxed runner, broker and CPU risc0 worker, and checks that a builder published with `artifact
publish` is fetched by the broker's own `hemi-code` reader. It needs a delegated cgroup, anvil and
the SDK's pinned toolchain:

```bash
systemd-run --user --scope -q -p Delegate=yes -- env ZKMINER_SANDBOX_TESTS_REQUIRED=1 \
    cargo test -p zkminer-cli --test simulate_witness -- --test-threads=1
```

The publisher's own tests (pacing, a chunk dropped from the pool and replaced at its nonce, an
out-of-gas creation redeployed, the key refusals) run against anvil in `cargo test -p zkminer-cli
--bin zkminer artifact::` (skipped without anvil unless `ZKMINER_ANVIL_TESTS_REQUIRED` is set).

### Localnet end-to-end test

`crates/zkminer-cli/tests/localnet.rs` runs the real `zkminer` binary against a local anvil
fork of Hemi testnet 743111. The fork carries the live HemiProve v2 contracts. On the fork,
the tests:

- mints tHEMI and stakes a prover;
- registers its programs, with storage URIs the test serves itself;
- submits jobs covering the binding, assignment and collateral cases: four the miner must claim
  (one of them assigned to another prover with no exclusivity window, which anyone may claim),
  and the rest (wrong FULL or FIELDS journals, jobs reserved for another prover, a job inside
  another prover's exclusivity window, a job whose 500% collateral exceeds the prover's whole
  stake, the journal-prefix marker, an unreachable ELF, and — with the real risc0 worker, so in
  the watch-only and mining tests — a decoy ELF whose image id is not the job's program) it must
  refuse.

Some jobs are submitted before the miner starts and some after, so both the startup backfill
and the live monitor are covered; the backfill starts at the first job's block, so one that
starts a block late loses it. Nothing touches the real chain, and no key of yours is involved;
each miner runs with its own HOME and a cleaned environment. The programs are served from
127.0.0.1, so each miner's config sets `[dev] private_network = true` and `[dev] chain_id =
743111` (the fork's chain id, where developer mode is allowed).

```bash
env NVCC=/usr/local/cuda/bin/nvcc HIPCC=off \
    cargo build --release -p zkminer-prove-risc0 --features cuda --bin zkminer-prove-risc0-cuda
cargo build -p zkminer-prover --features testing --bin mock-worker
cargo test -p zkminer-cli --test localnet -- --ignored --nocapture --test-threads=1
```

On a Mac, build the Metal worker (`--features metal --bin zkminer-prove-risc0-metal`) and point
`ZKMINER_LOCALNET_RISC0_WORKER` at `target/release/zkminer-prove-risc0-metal`. Foundry 1.5.1
(`anvil`) is the version the HemiProve reference daemons support.

- **`watch_only_reports_every_job`** (CPU only) runs `zkminer run --watch-only`, as the staked
  prover and then as an unstaked address, with an unknown `RISC0_EXECUTOR` that the worker must
  ignore. It checks every job's verdict, that exactly the claimable jobs would be claimed, that
  every measured cycle count is a power of two, and that nothing was sent.
- **`fulfils_with_a_replayed_receipt`** (CPU only) mines for real on a risc0 3.2 Groth16 receipt
  of the fibonacci guest, which the v3.2.0 verifier that `risczero.groth16.v1` routes to on 743111
  accepts: the mock worker replays the
  receipt instead of proving. It requires exactly the claimable jobs to be claimed and then fulfilled in a
  later transaction, the exclusive and over-collateralised jobs never even dispatched, nothing
  released, and no collateral left locked.
- **`holds_its_lock_through_a_pause`**: a lock held while the router pauses is kept, then
  fulfilled after the lift.
- **`holds_off_while_the_router_is_paused`**, **`refuses_to_claim_while_its_adapter_is_disabled`**,
  **`refuses_to_claim_on_a_skewed_clock`**: the miner's own gates hold every claim (none is even
  dispatched).
- **`refuses_to_claim_without_a_matching_verifier`**: a miner configured with the risc0 3.0
  selector refuses every risc0 claim.
- **`mines_the_claimable_jobs`** (`ZKMINER_LOCALNET_MINE=1`, needs a GPU) is the replay test with
  real risc0 proofs of the fibonacci guest; it also checks each `JobFulfilled` payout
  (settled price + speed bonus - 1% protocol fee).
- **`serves_witness_jobs`** (Linux, CPU only, a delegated cgroup) serves witness-construction jobs
  with the real broker, builder runner and CPU worker under the rootless sandbox: one simulated,
  claimed, proven and fulfilled with `fulfillJobHashed`; one whose binding the guest does not meet,
  never claimed; one from a caller not allowed, never simulated.
- **`serves_keccak_stark_witness_jobs`** and **`serves_sp1_witness_jobs`** (Linux, and Windows with
  `ZKMINER_LOCALNET_WINDOWS_ISOLATED_HOME=1`; a GPU) serve a `risczero.keccak-stark.v1.r2` witness
  job and its hybrid (the Keccak stage's session to the Facts registry, then the fulfil), and an
  `sp1.groth16.v1` one under the proof-nonce marker with FULL (`ZKMINER_LOCALNET_SP1_WORKER`, also
  the sandboxed execute; on Windows a release `+crt-static` build with its servers beside it).
- **`serves_the_proxy_slots_witness_job`** (Linux, a delegated cgroup, the risc0 toolchain) runs the
  plan's §12 job: an EIP-1967 proxy changed by real transactions on a second anvil (the `evm-rpc`
  chain), the reference builder published with `zkminer artifact publish`, the job made with
  `zkminer witness envelope encode` and `binding compute` (FIELDS over its 160-byte header, the
  journal-prefix marker, an exclusivity window), proven on the CPU worker, and `publicValues`
  checked against the second chain's state at the job's block. **`..._on_a_gpu`** proves it on
  `ZKMINER_LOCALNET_RISC0_WORKER` (default the release CUDA worker).

The tests need Foundry's `anvil` and the testnet RPC, which serves archive state; anvil caches
what it fetches. Settings (fork URL and block, worker paths, echoing the log) are in the file's
header. Move its `FORK_BLOCK` forward whenever `zkminer-chain/src/deployment.rs` changes or the
live Registry switches a pinned proof system to another adapter: a fork from before that change runs
the old contracts, and zkminer refuses them.

## License

MIT — see [LICENSE](LICENSE).

Releases also ship `libcudart.so.12`, NVIDIA's CUDA runtime, unmodified. It is NVIDIA's software,
distributed under the NVIDIA CUDA Toolkit End User License Agreement, which lists it as
distributable with an application, and not under this license. Its notice and that agreement ship
beside it as `libcudart.so.12.LICENSE.txt`. The AMD tarball ships AMD's ROCm HIP runtime, and the
Intel tarball oneAPI's SYCL runtime and Intel's compute runtime, Level Zero loader and graphics
compiler, each unmodified (Intel's built from source) and under its own license, in
`zkminer-rocm/LICENSES/`, `sp1-gpu-server-hip-lib/LICENSES/` and `zkminer-intel/LICENSES/`.
