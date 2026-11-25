# SP1-ZS9: worker lifecycle of sp1-gpu-server-metal (SP1 Metal port, Wave 4)

PLAN row (`deps/sp1-metal/sp1-gpu/docs/metal-port/PLAN.md` §6 W4): "Worker lifecycle: start the server
per job vs persistent (D12); prewarm in the background at worker start; CudaPk key cache on unified
memory; `Destroy` releases pools; vkey == programId check unchanged." Dep ZS2 (merged). Also SEC1's S6
hand-off (E-W3b-5: "a server that keeps running after a sticky error holds every block it frees ...
restart or exit"), PLAN §2.1 ("cold start must be warmed at install or start, never inside a job
deadline"), §3.6 (`SP1_METAL_PREWARM`), H1d's hand-off (prewarm at worker start), and the owner's tier
decision of 2026-11-24 (a tier switch is a planned server restart between proofs: ZS3/ZS3d).

Branch `sp1int/ZS9` from `sp1-metal-int` @ `b9f6276`; `sp1-metal-int` @ `a1684a1` (ZS6) merged in afterwards, no conflict, worker tests rerun (zs2/zs9 14/14, server_lifecycle 11/11). Worktree `/Users/user/zkminer/zk-miner-wt-sp1-ZS9`.
Logs, scripts and E2E records: `/Users/user/zkminer/scratch/sp1/W4/ZS9/`.

## What changed (macOS only; Linux and Windows behaviour unchanged)

| What | Where |
|---|---|
| **Lifecycle (D12).** `ZKMINER_SP1_SERVER_LIFECYCLE` = `persistent` (default, as before) or `per-job` (`per_job`, `job`; case and blanks ignored; any other value is persistent with a warning). Per job: the worker ends `sp1-gpu-server-metal` after each `Prove` and `Benchmark` answer, and `Execute` / `ProgramId` start no server (a Mac worker is not confined, so they need none; on Linux they still start it before the confinement). | `crates/zkminer-prove-sp1/src/server_lifecycle.rs` (new): `Lifecycle`, `lifecycle_of`, `guest_commands_start_server`, `retire_after_job`; wired in `run_worker_loop` |
| **Retirement = the planned restart.** `retire_server(held, why)`: reads this worker's server processes (descendants named `sp1-gpu-server*` and everything they started, i.e. the Groth16 helper), drops every client handle (keys and prover: the SDK SIGKILLs the server, `kill_on_drop`), SIGKILLs a helper left behind, and waits up to 10 s until all have finished exiting (gone, zombie or pid reused; never signals a reused pid). So two servers never hold memory together and no client reaches a dying one. Never during a proof. This is the primitive ZS3d's tier switch needs (the 2^27/2^28 setting is read once, at the server's first Setup). | `main.rs` `retire_server`; `server_lifecycle::{server_processes, end_processes, RETIRE_WAIT}` |
| **Prewarm at worker start.** `ZKMINER_SP1_PREWARM` (on unless `0`/`off`/`false`/`no`): (1) `main` sets `SP1_METAL_PREWARM=1` for the server, unless the operator set it, before any thread starts; (2) in the persistent lifecycle, after a **successful** handshake (so the KS1 kill switch and the Mac checks of `sp1_usability` passed; never in a measure-only worker), a background thread starts the server and runs a guest-free key setup + Destroy of the embedded Fibonacci guest (`probe_server`), which builds the server's prover and its pipeline states. The first command that needs the server takes it (`get_prover!` waits for the thread); `Warmup` waits for it before the circuit preparation, so the two never overlap; the worker's exit waits for it so it is ended with the rest. | `main.rs` `prewarm_server`, `adopt_prewarm`, Hello/Warmup arms, `get_prover!`, loop exit; `server_lifecycle::{Prewarm, prewarm_at_handshake, apply_server_prewarm_env, server_prewarm_value}` |
| **S6 (sticky device error).** A confirmed Metal device failure during a job still ends the worker (ZS2's `server_error`, exit 75), which ends the server; the host retries on a fresh worker. New: a device failure found by the prewarm's setup ends that server at once (`ServerProbe::DeviceFailed` → drop + `end_processes`) and the next command starts a fresh one; a per-job or planned retirement waits for the old server to be gone. No path keeps a server whose device failed. | `prewarm_server` |
| **Key cache on unified memory.** No change (cap 4, `ZKMINER_SP1_PK_CACHE_MAX`). Read in the fork: a key is the ELF and its vk on both sides (server `CachedProgram { elf, vk }`, `server.rs:146-203`; the node's setup task frees its artifacts with the request's bookkeeping, `prover/src/worker/node/full/mod.rs:158-194`), so a cached key holds its ELF's bytes (120-330 KB for the 7 guests), not GPU memory. The device caches of preprocessed data are per proof and released before every gnark phase (V5/V6), i.e. in every real (Groth16) job. Not measured key by key (below). | — |
| **`Destroy` releases pools.** No change, documented: the server's `Destroy` only removes the key's map entry (`server.rs:204-208`). Pools are released by the server after each proof (`release_free_memory`, `server.rs:126-138`), before shrink-wrap and gnark (V5/V6), and all of it when the server ends. Measured through the worker: 5.05-5.06 GiB server footprint after every Groth16 job (9 jobs, 6 processes); 0 after a retirement. | — |
| **vkey == programId** unchanged; a new test holds the check before `.prove(pk, stdin)`. | `run_proof` (untouched) |
| Docs: "When the SP1 server runs (ZS9)" subsection after the kill switch's. | `docs/macos-beta.md` (shared, additive) |

Shared files: `crates/zkminer-prove-sp1/src/main.rs` (additive: one `mod` line, one call in `main`
before `macos_procs::start_guard`, three new macOS-only functions after `build_prover`, macOS-only lines
in `run_worker_loop` at the Hello/Benchmark/Prove/Execute/ProgramId/Warmup arms, the `get_prover!` macro
and the loop exit, a new test module `macos_zs9_tests` before `server_lost_tests`) and
`docs/macos-beta.md` (one new subsection). No `Cargo.toml`/`Cargo.lock`, dispatcher, kit-script or
`.github/workflows` change (the TEMPORARY CI skip lines are untouched). No new crate, no clippy `allow`.

## Decisions (owner to confirm)

- **D12 default: persistent.** It is the existing behaviour and keeps the first job warm; per-job is the
  opt-in for Macs where idle memory matters more than ~3-4 s per job. Measured costs are in "Numbers".
- **The prewarm builds the prover (a key setup), not only the server.** Measured: a server that has had
  no Setup does not touch the GPU (0.03 s CPU in 25 s with `SP1_METAL_PREWARM=1`, warm or cold shader
  cache, `srv-idle.log`), so a bare server start warms nothing. The price is the built prover's
  footprint, **8.1 GiB from the handshake until the first job** (against 5.1 GiB after a job and 0
  before, with the old lazy start). On a 24 GB Mac with RISC Zero this is the memory ZS11's idle reclaim
  and ZS3's admission must count; `ZKMINER_SP1_PREWARM=off` or `per-job` avoids it.
- The prewarm also fixes the server's tier settings at the handshake (they are read at the first
  Setup). A later change of the wanted tier is a planned restart (`retire_server`), ZS3d's.

## Tests and gates (this Mac: M5 Max 36 GB, macOS 27.2; memguard running throughout)

| Gate | Result | Log (`scratch/sp1/W4/ZS9/`) |
|---|---|---|
| Worker unit tests, all (`target/debug/deps/zkminer_prove_sp1-*` under `gpu-run`, `--test-threads=2`) | **91 passed**, 0 failed, 2 ignored | `test-bin-all.log` |
| New: `server_lifecycle::tests` (11) | pass: lifecycle/prewarm parsing and the decision tables; `Prewarm` waits, is taken once, survives a start that builds nothing or panics; **against the kernel**: a stand-in server (copy of the test binary under a unique `sp1-gpu-server-zs9test-*` name) and its differently named helper are found, a bystander child is not, both are ended and waited for, a reused pid is never signalled | `test-bin-all.log` |
| New: `macos_zs9_tests` (8, source wiring) | pass: prewarm variable before any thread; prewarm only after `HelloAck` (which a declined handshake never reaches); `get_prover!` takes the prewarm first; per-job retire after Prove/Benchmark answers and no server for Execute/ProgramId; Warmup and exit wait for the prewarm; retirement reads, drops, waits in that order; the prewarm never keeps a device-failed server; vkey bound before proving | `test-bin-all.log` |
| Positive controls | removing the Prove-arm retire, the Warmup's wait and the prewarm's device-failure drop makes `a_per_job_worker_ends_its_server_after_each_job`, `the_warmup_and_the_exit_wait_for_the_prewarm` and `the_prewarm_never_keeps_a_server_whose_device_failed` **fail** (3/8); restored | `control-zs9.log` |
| `worker_lifecycle` (zkminer-prover, `--features testing`, `gpu-run --light --no-budget`) | 45 passed, 3 ignored, 0 failed (no dispatcher change; regression) | `test-lifecycle.log` |
| **E2E, real worker + real server** (below) | 7 worker processes, 9 Groth16 proofs, all `ProofResult` with a 356-byte seal (the worker verifies each before answering); no server left after any exit | `e2e/*.json`, `e2e/*.err`, `e2e/*.samples.json` |
| Linux type-check `--target x86_64-unknown-linux-gnu -p zkminer-prove-sp1 --bins --tests` (stub C compilers, ZS2's `xcheck.sh`) | rc 0, no warning in the crate | `xcheck-linux.log` |
| Windows type-check `--target x86_64-pc-windows-msvc -p zkminer-prove-sp1 --bins` | rc 0; the 2 dead-code warnings are in untouched code (as ZS2) | `xcheck-win.log` |
| clippy (macOS, `-p zkminer-prove-sp1 --all-targets`) | no finding in `server_lifecycle.rs` or changed lines; pre-existing warnings as at base | `clippy-mac.log` |
| rustfmt | `server_lifecycle.rs` clean; `main.rs` has the base's 16 pre-existing diffs and none of this item's lines (only this item's hunks were formatted) | `fmt-check.log` |

Not run: Linux/Windows tests (no such boxes; owner's platform testing and C1); the stand-in-server
harness `tests/server_faults.rs` on macOS (the pinned SDK panics on arm64, as ZS2 recorded).

### E2E setup

- Worker: `make -f Makefile.mac mac-build-sp1-worker` in local mode (`SP1_SRC` auto → the fork checkout,
  which moved to `bf7fa259a` = Z0's merge during the item), release, minos 26.0, `target/sp1/release/`.
  The committed pin cannot start a server on arm64, so only the local mode can run this.
- Server: the W3b-gate release build (`deps/sp1-metal/target-merge/release/sp1-gpu-server`,
  `commit=c268e0b45`), cloned to a scratch `HOME`'s `.sp1/bin/sp1-gpu-server-metal`; the developer's
  `~/.sp1/circuits` symlinked (nothing downloaded).
- Driver: `scripts/e2e.py` speaks the worker's IPC (protocol 17): Hello, optional Warmup, N × `Prove`
  of the fixture Fibonacci guest (`fixtures/sp1/elf`, inputs 1000, 1001; Groth16), Shutdown. Worker
  environment `ZKMINER_SP1_METAL=1`, `SP1_GPU_SERVER_NAME=sp1-gpu-server-metal`. Server footprint
  sampled every 0.5 s with `footprint`. Each run under exclusive `gpu-run --huge` (GPU budget 16 GiB:
  the 24 GB tier, 2^27). Load 3-14, not a quiet machine: timings are per-process figures, not an A/B.

### Numbers (measured; "wall" = from the `Prove` frame to the `ProofResult`)

| Run | Lifecycle / prewarm | Shader cache | Proof walls | Server before job 1 | Server after each job | Server after exit |
|---|---|---|---|---|---|---|
| persistent-1 | persistent, on (45 s gap after Hello) | warm | **26.43**, 25.82 s | 8.15 GiB (prewarm: server up 0.3 s, prover + key 4.1 s) | 5.06, 5.06 GiB | none |
| persistent-noprewarm-1 | persistent, off | warm | **30.21**, 26.73 s | no server | 5.05, 5.05 GiB | none |
| perjob-1 | per-job (prewarm n/a) | warm | **30.16**, 29.46 s | no server | **gone 0.017 s after the answer** (retire logged 0.00 s), both jobs | none |
| cold-prewarm-1 | persistent, on (90 s gap) | `MTL_SHADER_CACHE_SIZE=0` | **28.00** s | 8.14 GiB (prover + key 20.1 s) | 5.05 GiB | none |
| cold-noprewarm-1 | persistent, off | `MTL_SHADER_CACHE_SIZE=0` | **61.60** s | no server | 5.05 GiB | none |
| warmup-prewarm-1 | persistent, on; Warmup right after Hello | warm | 27.76 s | 8.15 GiB | 5.06 GiB | none |
| shutdown-during-prewarm-1 | persistent, on; Shutdown right after Hello | warm | — | — | — | none; exit rc 0 after 5.0 s (waited 4.4 s for the prewarm) |

- Prewarm gain on the first job: **3.8 s warm** (26.43 vs 30.21 s) and **33.6 s cold** (28.00 vs 61.60 s).
  Without it the cold first job pays the pipeline states inside the job (§2.1's rule).
- Per-job cost: 29.5-30.2 s per job against 25.8-26.7 s for the later jobs of a warm persistent server
  (different processes, loaded machine): about 3-4 s per job, for 0 GiB held between jobs instead of
  5.05-5.06 GiB.
- The prewarmed, idle server holds 8.1 GiB footprint (warm and cold), the server after any Groth16 job
  5.05-5.06 GiB. Sampled server peak during a job 18.05-19.06 GiB (server + Groth16 helper).
- memguard took no action during these runs (its log has no stop or kill after 16:10 local; the runs
  were 16:53-17:22).
- Warmup waited 4.3 s for the in-flight prewarm, then ran (its circuit preparation was already done).
- Worker log lines: `SP1 server prewarm: server up in 0.3s, prover built and a key set up in 4.1s`,
  `ended sp1-gpu-server (per-job lifecycle, after a proof): 1 process(es) gone in 0.00s`.

## Verified vs assumed

- **Verified:** everything in the tables above; that a server without a Setup does not start its
  pipeline-state prewarm (CPU time, `srv-idle.log`); that per-job ends the server before the next
  command and that the persistent server holds 5.05-5.06 GiB between Groth16 jobs.
- **Assumed / not covered:**
  - A sticky device error at the prewarm's setup (no way to fail a command buffer in a release
    server; the fork's `fail_next_command_buffer` is a test hook): the path is covered by the source
    test and the control only, as ZS2's S6 path.
  - The per-key memory: not measured key by key (keys are ELF + vk by reading the fork). The cap stays 4.
  - Only the 24 GB tier (16 GiB budget) through the worker; 2^28 (Z0's row) not run through it.
  - Speed figures come from single processes at load 3-14; the cold gain (33.6 s) is far above the
    spread, the warm gain (3.8 s) and the per-job cost are not an interleaved A/B.
  - A shutdown waits for an in-flight prewarm (4.4 s warm; up to ~20 s with a cold shader cache). The
    dispatcher's own shutdown deadline still ends the process group if it is shorter.

## Owner steps

1. D12: confirm `persistent` as the default (or choose `per-job`), with the numbers above.
2. Confirm the prewarm's price: 8.1 GiB from the handshake until the first job (24 GB tier). On a
   24 GB Mac check that with RISC Zero idle-reclaim (ZS11) the prewarmed server does not push RISC Zero
   out; else set `ZKMINER_SP1_PREWARM=off` there or make ZS3 gate the prewarm on available memory.
3. After the pin moves to the Metal fork, rerun `scripts/run-e2e.sh` (`scratch/sp1/W4/ZS9/scripts/`)
   against the kit's server on a 24 GB Mac (owner hardware) for both lifecycles.

## Hand-offs

- **ZS3d (runtime tier adaptation):** a switch is `retire_server(&mut held, why)` between jobs, then
  `get_prover!` starts the server with the new `SP1_METAL_TIER_SETTINGS`. Two things are ZS3d's: how
  the wanted setting reaches the server's environment (the SDK starts it with the worker's environment;
  `set_var` after start-up is not thread-safe, so a new spawn path or an env snapshot is needed), and
  when to switch (never mid-proof). The prewarm fixes the setting at the handshake.
- **ZS3 (start-time choice):** the prewarm is the first Setup, so the tier is chosen at the handshake
  from the memory available then. ZS3 should read available memory before `prewarm.start`, and may want
  to skip the prewarm (or start in per-job) when the 8.1 GiB idle figure does not fit.
- **ZS11 (coexistence):** a prewarmed persistent server holds 8.1 GiB before its first job and 5.1 GiB
  after each Groth16 job; per-job holds none. The dispatcher's idle reclaim of the SP1 group must count
  the prewarmed state too.
- **ZS10:** include a per-job run and a cold-cache first job in the RC check.
- **SP1 fork (optional):** a server that exits by itself on a sticky device error (distinct exit code)
  would let a persistent worker restart it without the probe; not needed for correctness here.
- **Disk:** this worktree's `target/` is APFS clones of `zk-miner-wt-sp1/target/{debug,x86_64-*}` plus
  `target/sp1` (local-mode release, 1.9 GB); delete at merge.
