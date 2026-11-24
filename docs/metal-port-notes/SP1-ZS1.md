# SP1-ZS1: SP1 on Metal, discovery and name (Wave 4)

PLAN row (`deps/sp1-metal/sp1-gpu/docs/metal-port/PLAN.md` §6 W4): "Discovery and name: Z9 `sp1_server_name`
metal → `sp1-gpu-server-metal` (fix the test at `discovery.rs:2861`); Z12/Z13 discovery metal mapping; Z2
worker Metal device check (`main.rs:1466-1488`)." Dep V0 (merged at `e59da461f`, server at the W3b gate
`c268e0b45`). Inputs: `p0/integration.md` (Z2, Z9, Z12, Z13), V0's hand-offs to ZS1 (`notes/V0.md`), the
errata after W3 and W3b (E-W3b-4: ZS1 can start).

Branch `sp1int/ZS1` from `sp1-metal-int` @ `2e24904`. Worktree `/Users/user/zkminer/zk-miner-wt-sp1-ZS1`.
Logs and scripts: `/Users/user/zkminer/scratch/sp1/W4/ZS1/`.

## What changed

| ID | File | Change | Linux/Windows |
|---|---|---|---|
| Z9 | `crates/zkminer-prover/src/discovery.rs` | `sp1_server_name("metal")` → `Some("sp1-gpu-server-metal")` (new `pub const SP1_METAL_SERVER_NAME`). The test at the old `:2861` now asserts the name. | The mapping is data. No Apple GPU is ever detected there, and no caller asks for `"metal"` there |
| Z12/Z13 | same file, `sp1_serves_card` | The Apple GPU (`gpu_tag == "metal"`) is served on macOS **only when `sp1-gpu-server-metal` is shipped beside the worker or installed in `~/.sp1/bin`**, the same rule as the HIP/SYCL builds (nothing downloads the Metal build: V0 S1). A served Mac then expands the SP1 worker onto the GPU as a `metal` worker on device 0 (pseudo bus id `apple-gpu0`), as risc0's Metal worker is. Otherwise SP1 stays the generic, unexpanded entry it was before. | `"metal"` is `false` off macOS, as before (`cfg!(target_os = "macos")` guard) |
| Z9 | `crates/zkminer-prover/src/dispatcher.rs` `gpu_env` (**shared, additive**) | One `#[cfg(target_os = "macos")]` block: an SP1 worker on the `metal` tag gets `SP1_GPU_SERVER_NAME=sp1-gpu-server-metal`, so worker, SDK and server agree on the binary and the socket `/tmp/sp1-gpu-server-metal-<id>.sock` (V0). Nothing else: the Metal sizing variables are ZS3/ZS4's. Placed before the HIP/SYCL block. | compiled out |
| Z2 | `crates/zkminer-prove-sp1/src/warmup.rs` | `server_name()`'s default on macOS is `sp1-gpu-server-metal`, matching the V0 SDK's default on Apple Silicon (`platform_server_name`). Elsewhere it stays `sp1-gpu-server`. Split into `server_name_from` for a pure test. | `DEFAULT_SERVER_NAME` unchanged off macOS |
| Z2 | `crates/zkminer-prove-sp1/src/metal_device.rs` (new, `cfg(target_os = "macos")`) | The Mac device check, without touching the GPU and **without a new crate** (`libc::sysctlbyname`, as `zkminer-prove-risc0/src/metal_host.rs` does): an aarch64 build, not under Rosetta (`sysctl.proc_translated`), and an Apple chip (`machdep.cpu.brand_string`, which also names the GPU in the handshake, e.g. "Apple M5 Max"). `server_refusal`: on a Mac, only the Metal build runs. `SERVER_CAPABILITIES` = `backend=metal`, `executor=portable` (V0's `--capabilities`) and `missing_capabilities`. | not compiled |
| Z2 | `crates/zkminer-prove-sp1/src/main.rs` | `sp1_usability` (the old `:1466-1488`): on macOS, before the CUDA-only NVIDIA check, decline with `metal_device::server_refusal` / `support()`. An Intel Mac, an x86_64 build under Rosetta or a CUDA/HIP/SYCL server name is declined by name, not as "no NVIDIA GPU". The `--capabilities` probe, Linux-only before (`fd-shared-memory`), now also runs on macOS and wants the Metal build's lines (`server_capability`/`metal_capability_of`), in the handshake and again in `server_needs_no_download` before the server starts. The same rules as on Linux: an unsettled probe leaves SP1 advertised in the handshake and refuses at server start. `detect_gpu` reports the Apple GPU on a supported Mac (it ran `nvidia-smi` there before). `SERVER_CAPABILITY`/`capability_of` are now `cfg(target_os = "linux")` (they were dead code on macOS and Windows), `Capability` is `cfg(any(linux, macos))`. | Linux: the same code. Windows: only the dead `Capability`/`capability_of` items are compiled out |
| test | `crates/zkminer-prover/tests/sp1_metal_discovery.rs` (new, macOS only) | Real discovery (`system_profiler`) with an explicitly configured SP1 worker: with `sp1-gpu-server-metal` beside it, one `metal` worker on device 0 named "Apple…"; with only the CUDA build beside it, the generic entry as before. | not compiled |

No new crate, no `Cargo.toml`/`Cargo.lock` change, no clippy `allow`, `.github/workflows` untouched (the
temporary CI skip lines stay). `cargo fmt`: the touched crates are not fmt-clean at the base (rustfmt
1.9.0 changes 109 diff lines of `dispatcher.rs` and 78 of `main.rs` at the base, none of them this item's),
so only this item's hunks were formatted: each patch was made against the rustfmt'd base and applied to
the base (`scratch/.../fmtfix/`). The new files are rustfmt-clean.

## Tests and gates (all on this M5 Max, macOS 27.2, 2026-11-24)

| Gate | Command | Result |
|---|---|---|
| unit, worker (macOS) | `cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1` (`test-sp1-bin.log`) | **46 pass**, 0 fail, 2 ignored. New: `metal_device::tests::{an_apple_silicon_mac_is_supported, intel_macs_and_rosetta_are_refused_by_name, this_mac_is_supported, only_the_metal_server_runs_on_a_mac, the_metal_servers_capabilities_are_checked_by_line}`, `metal_capability_tests::{only_the_metal_build_passes, the_probe_runs_the_server}` (stand-in server scripts), `warmup::tests::the_server_name_defaults_to_the_platforms_build` |
| real server (ignored test, by hand) | `ZKMINER_SP1_METAL_SERVER=deps/sp1-metal/target-merge/release/sp1-gpu-server cargo test … real_metal_server -- --ignored` (`test-real-server.log`) | **pass**: the W3b-gate server (`commit=c268e0b45…`) lists `backend=metal`, `executor=portable`; `--version` `6.8.1` equals this workspace's `SP1_CRATE_VERSION`. `--capabilities` touches no GPU |
| unit, prover lib (macOS) | `cargo test -p zkminer-prover --lib` (`test-prover-lib.log`) | **315 pass**, 0 fail, 1 ignored; incl. `metal_is_a_gpu_tag_with_a_suffixed_binary` (fixed test), `sp1_serves_the_apple_gpu_only_with_its_metal_server_shipped`, `gpu_env_sp1_metal_names_the_metal_server`, `gpu_env_metal` (risc0's, unchanged) |
| integration (macOS) | `cargo test -p zkminer-prover --test sp1_metal_discovery` (`test-discovery-int.log`) | **2/2 pass** |
| positive control | `sp1_serves_card`'s `"metal"` arm removed, same test (`control-discovery.log`) | `an_sp1_worker_with_the_metal_server_beside_it_drives_the_apple_gpu` **fails**; restored |
| worker lifecycle | `cargo test -p zkminer-prover --test worker_lifecycle` | 0 tests on macOS (the file is Linux-only); nothing lifecycle-related changed here. SP1-on-Metal lifecycle is ZS2/ZS9's |
| clippy (macOS) | `cargo clippy -p zkminer-prove-sp1 -p zkminer-prover --tests` (`clippy-mac.log`) | no warning in any changed line. The remaining warnings are pre-existing (base). The three dead-code warnings for `SERVER_CAPABILITY`/`Capability`/`capability_of` on macOS are gone |
| Linux type-check | `scripts/xcheck.sh x86_64-unknown-linux-gnu … -p zkminer-prover --lib --tests` and `-p zkminer-prove-sp1 --bins --tests` (stub C compilers and fake OpenSSL of W11-ON37/W10, `--offline --locked`) | **both rc 0** (`xcheck-linux-prover.log`, `xcheck-linux-sp1.log`). Type-check only: nothing linked, no Linux test run (no Linux box here) |
| Windows type-check | `x86_64-pc-windows-msvc -p zkminer-prover -p zkminer-prove-sp1 --lib --bins` and `--profile test -p zkminer-prover --lib` | **rc 0** (`xcheck-win-bins.log`, `xcheck-win-prover-tests.log`). `--profile test` for `zkminer-prove-sp1` fails at the base too: `bundled_server.rs:239` and `tests/server_faults.rs` use `std::os::unix` in tests (pre-existing, untouched) |

## Verified vs assumed

- **Verified:** the name mapping and env; that discovery expands an SP1 worker onto this Mac's GPU only
  with the Metal server beside it (real `system_profiler`); that the device check passes on this Apple
  Silicon Mac and refuses Intel/Rosetta/foreign chip facts (pure-function tests); that the capability probe
  accepts the real V0 server and refuses a CUDA-style list, an old server and a failing one; that Linux and
  Windows type-check.
- **Assumed / not run here:** Linux and Windows tests (no such boxes; C1 and the owner's platform testing
  cover the builds); an Intel Mac and Rosetta on real hardware (only the sysctl facts are simulated); a
  proof through the worker on Metal (needs the SDK pin with V0 and ZS3's sizing; below).

## Numbers

None: this item has no performance or memory path.

## Hand-offs

- **SDK pin (ZS5 / the pin bump).** zk-miner still pins hemilabs/sp1 `d20bbb645` (`Cargo.toml:271-288`),
  whose `sp1-cuda` `start_server` panics on arm64 (S1). Until the workspace takes the fork with V0, a
  worker on a Mac passes the handshake checks of this item but cannot start its server. The V0 SDK's
  default name on Apple Silicon is `sp1-gpu-server-metal`, the same as this item's.
- **KS1 (kill switch, default off, D5).** With this item, a Mac whose SP1 worker has
  `sp1-gpu-server-metal` beside it (or in `~/.sp1/bin`) gets an SP1 slot on its GPU. No kit ships that
  server yet (ZS5/ZS6), so nothing is enabled by default today, but KS1 must gate it: the natural points
  are `discovery::sp1_serves_card`'s `"metal"` arm (no slot) and `sp1_usability` (decline), before ZS6
  ships the binary.
- **ZS3/ZS4 (sizing, dispatcher).** `gpu_env` sets only the server name for SP1 on `metal`. The Metal
  budget (`ZKMINER_CUDA_VRAM_BYTES` is already set by the existing `metal` arm, for every backend), the
  2^27/2^28 tier choice and its runtime adaptation (owner decision 2026-11-24), `MEMORY_LIMIT`,
  `TRACE_CHUNK_SLOTS`, the host budget and the queue dir that the HIP/SYCL block sets are theirs. The
  16 GB refusal (D2) is ZS3's: this item's device check has no memory floor.
- **ZS2 (reaper).** The server's socket is `/tmp/sp1-gpu-server-metal-<id>.sock` when the dispatcher
  names it (always, for a discovered Mac worker), and the SDK's `/tmp/sp1-cuda-<id>.sock` for a worker
  started by hand without `SP1_GPU_SERVER_NAME`. The worker's `server_socket_path` is Linux-only today.
- **ZS9 (lifecycle):** V0's Destroy/re-Setup hazard on the same ELF (`notes/V0.md` hand-offs) is
  unchanged.
- **ZS6 (kit):** ship the server as `sp1-gpu-server-metal` beside `zkminer-prove-sp1`;
  `bundled_server` installs it into `~/.sp1/bin` under that name (it uses `warmup::server_name`).

## Shared files (for the merge)

- `crates/zkminer-prover/src/dispatcher.rs`: one `#[cfg(target_os = "macos")]` block in `gpu_env`,
  just before the comment "SP1 on an AMD or Intel card (hemilabs/sp1 #19)", and one test after
  `gpu_env_metal`. Additive.
- `crates/zkminer-prover/src/discovery.rs`, `crates/zkminer-prove-sp1/src/{main,warmup}.rs`: edits as
  listed above. ZS2 (reaper, `main.rs`) and ZS3 (sizing, `main.rs` `apply_sp1_worker_tuning`) also touch
  `main.rs`; this item's hunks are in `sp1_usability`, the capability probe, `server_needs_no_download`,
  `detect_gpu`, the `mod` list and a new test module before `capability_tests`.
- No `Cargo.toml`, `Cargo.lock`, kit script or workflow change.

## Owner steps

- On an Intel Mac (if one is at hand): `zkminer-prove-sp1`'s handshake must decline SP1 with "Intel Macs
  … are not supported" (only the sysctl facts were simulated here).
- Linux and Windows: the owner's normal platform test of the merged branch; this item changes no code path
  there (type-checked only).

## Cleanup at merge

Delete `/Users/user/zkminer/zk-miner-wt-sp1-ZS1/target/` (this item's `CARGO_TARGET_DIR`).
