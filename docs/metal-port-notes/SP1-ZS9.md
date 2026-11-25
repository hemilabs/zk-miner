# SP1-ZS9: worker lifecycle of sp1-gpu-server-metal (SP1 Metal port, Wave 4)

PLAN row (`deps/sp1-metal/sp1-gpu/docs/metal-port/PLAN.md` §6 W4): "Worker lifecycle: start the server
per job vs persistent (D12); prewarm in the background at worker start; CudaPk key cache on unified
memory; `Destroy` releases pools; vkey == programId check unchanged." Dep ZS2 (merged). Also SEC1's S6
hand-off (E-W3b-5: "a server that keeps running after a sticky error holds every block it frees ...
restart or exit"), PLAN §2.1 ("cold start must be warmed at install or start, never inside a job
deadline"), §3.6 (`SP1_METAL_PREWARM`), H1d's hand-off (prewarm at worker start), and the owner's tier
decision of 2026-11-24 (a tier switch is a planned server restart between proofs: ZS3/ZS3d).

Branch `sp1int/ZS9` from `sp1-metal-int` @ `b9f6276`; `sp1-metal-int` @ `a1684a1` (ZS6) merged in afterwards, no conflict, worker tests rerun (zs2/zs9 14/14, server_lifecycle 11/11). Fix round 1 (below) on top: `sp1-metal-int` had not moved (still `a1684a1`), nothing to merge. Worktree `/Users/user/zkminer/zk-miner-wt-sp1-ZS9`.
Logs, scripts and E2E records: `/Users/user/zkminer/scratch/sp1/W4/ZS9/` (fix round 1: `r1/`).

## What changed (macOS only; Linux and Windows behaviour unchanged)

| What | Where |
|---|---|
| **Lifecycle (D12).** `ZKMINER_SP1_SERVER_LIFECYCLE` = `persistent` (default, as before) or `per-job` (`per_job`, `job`; case and blanks ignored; any other value is persistent with a warning). Per job: the worker ends `sp1-gpu-server-metal` after each `Prove` and `Benchmark` answer. | `crates/zkminer-prove-sp1/src/server_lifecycle.rs` (new): `Lifecycle`, `lifecycle_of`, `retire_after_job`; wired in `run_worker_loop` |
| **Retirement = the planned restart** (with `start_prewarm` after it). `retire_server(held, why)`: reads this worker's server processes (descendants named `sp1-gpu-server*` and everything they started, i.e. the Groth16 helper), drops every client handle (keys and prover: the SDK SIGKILLs the server, `kill_on_drop`), SIGKILLs a helper left behind, and waits up to 10 s until all have finished exiting (gone, zombie or pid reused; never signals a reused pid). So two servers never hold memory together and no client reaches a dying one. Never during a proof. This is the primitive ZS3d's tier switch needs (the 2^27/2^28 setting is read once, at the server's first Setup). | `main.rs` `retire_server`; `server_lifecycle::{server_processes, end_processes, RETIRE_WAIT}` |
| **Prewarm at worker start.** `ZKMINER_SP1_PREWARM` (off: `0`/`off`/`false`/`no`; on: unset, empty, `1`/`on`/`true`/`yes`; anything else on **with a warning**): (1) `main` sets `SP1_METAL_PREWARM=1` for the server, unless the operator set it, before any thread starts (both lifecycles: measured to help a cold per-job server, below); (2) in the persistent lifecycle, after a **successful** handshake (so the KS1 kill switch and the Mac checks of `sp1_usability` passed; never in a measure-only worker), and **only if the host has 11.5 GiB available now** (`prewarm_fits`: the prewarmed server's 8.5 GiB + a 3 GiB reserve; available = free + file-backed + purgeable pages, the dispatcher's macOS figure; `ZKMINER_SP1_METAL_AVAILABLE_BYTES` overrides it, ZS3's name), a background thread starts the server and runs a guest-free key setup + Destroy of the embedded Fibonacci guest (`probe_server`), which builds the server's prover and its pipeline states. `start_prewarm` is the one entry: after the handshake, after a `Warmup`, and beside an `Execute`/`ProgramId` of a persistent worker that has no server (so a skipped or ended prewarm is tried again when memory allows; never while `held` has a client). The first `Prove`/`Benchmark` takes it (`get_prover!` → `Prewarm::take`, at most **120 s**, then the prewarm is ended and a server started directly). `Execute`/`ProgramId` never wait for it. `Warmup`, Shutdown/EOF and any error return (`Drop`) **end** it without waiting for its setup (`Prewarm::abandon`: the start is told it was given up on, its server processes are SIGKILLed and waited for, repeatedly while the thread runs, the thread waited for at most 10 s; what it built is released on a tokio runtime by whichever thread holds it). | `main.rs` `prewarm_server`, `start_prewarm`, `end_server_processes`, Hello/Execute/ProgramId/Warmup arms, `get_prover!`, loop exit; `server_lifecycle::{Prewarm, prewarm_of, prewarm_fits, available_bytes, prewarm_at_handshake, apply_server_prewarm_env, server_prewarm_value}` |
| **Warm-up without a server.** `Warmup` ends a prewarm in flight and retires a held server before `warmup::warm_up` (whose stripped-circuit build peaks at 12-14 GiB on a host that has not built it yet), then prewarms again. Fixes the 20.2 GiB warm-up peak the review measured (now 12.0 GiB). | `main.rs` Warmup arm |
| **`Execute` / `ProgramId` start no server on macOS** (either lifecycle; the Mac worker is not confined, so they need none; on Linux they still start it before the confinement). A persistent worker starts the background prewarm there instead, without waiting. | `main.rs` Execute/ProgramId arms (`let keep_server = keep_server && { start_prewarm(..); false }`) |
| **S6 (sticky device error).** A confirmed Metal device failure during a job still ends the worker (ZS2's `server_error`, exit 75), which ends the server; the host retries on a fresh worker. New: a device failure found by the prewarm's setup ends that server at once (`ServerProbe::DeviceFailed` → drop + `end_processes`) and the next command starts a fresh one; a per-job or planned retirement waits for the old server to be gone. No path keeps a server whose device failed. | `prewarm_server` |
| **Key cache on unified memory.** No change (cap 4, `ZKMINER_SP1_PK_CACHE_MAX`). Read in the fork: a key is the ELF and its vk on both sides (server `CachedProgram { elf, vk }`, `server.rs:146-203`; the node's setup task frees its artifacts with the request's bookkeeping, `prover/src/worker/node/full/mod.rs:158-194`), so a cached key holds its ELF's bytes (120-330 KB for the 7 guests), not GPU memory. The device caches of preprocessed data are per proof and released before every gnark phase (V5/V6), i.e. in every real (Groth16) job. Not measured key by key (below). | — |
| **`Destroy` releases pools.** No change, documented: the server's `Destroy` only removes the key's map entry (`server.rs:204-208`). Pools are released by the server after each proof (`release_free_memory`, `server.rs:126-138`), before shrink-wrap and gnark (V5/V6), and all of it when the server ends. Measured through the worker: 5.05-5.06 GiB server footprint after every Groth16 job (9 jobs, 6 processes); 0 after a retirement. | — |
| **vkey == programId** unchanged; a new test holds the check before `.prove(pk, stdin)`. | `run_proof` (untouched) |
| Docs: "When the SP1 server runs (ZS9)" subsection after the kill switch's. | `docs/macos-beta.md` (shared, additive) |

Shared files: `crates/zkminer-prove-sp1/src/main.rs` (additive: one `mod` line, one call in `main`
before `macos_procs::start_guard`, four new macOS-only functions after `build_prover`
(`prewarm_server`, `start_prewarm`, `end_server_processes`, `retire_server`), macOS-only lines
in `run_worker_loop` at the Hello/Benchmark/Prove/Execute/ProgramId/Warmup arms, the `get_prover!` macro
and the loop exit, a new test module `macos_zs9_tests` before `server_lost_tests`) and
`docs/macos-beta.md` (one new subsection). ZS3 (`sp1int/ZS3`, not merged yet) also edits `main.rs`
(`build_prover`, `sp1_usability`, `apply_sp1_worker_tuning`, `mod` lines): different hunks, but at the
merge `server_lifecycle::available_bytes` should become ZS3's reading (`metal_tier`) so one figure
is used, and ZS3's choice then runs inside the prewarm (it is in `build_prover`). No `Cargo.toml`/`Cargo.lock`, dispatcher, kit-script or
`.github/workflows` change (the TEMPORARY CI skip lines are untouched). No new crate, no clippy `allow`.

## Decisions (owner to confirm)

- **D12 default: persistent.** It is the existing behaviour and keeps the first job warm; per-job is the
  opt-in for Macs where idle memory matters more than ~3-4 s per job. Measured costs are in "Numbers".
- **The prewarm builds the prover (a key setup), not only the server.** Measured: a server that has had
  no Setup does not touch the GPU (0.03 s CPU in 25 s with `SP1_METAL_PREWARM=1`, warm or cold shader
  cache, `srv-idle.log`), so a bare server start warms nothing. The price is the built prover's
  footprint, **8.1-8.3 GiB from the handshake until the first job** (against 5.1 GiB after a job and 0
  before, with the old lazy start). Since fix round 1 it is only paid when the host has 11.5 GiB
  available at that moment (else the server starts with the first job, as before ZS9); on a 24 GB Mac
  with RISC Zero this is still memory ZS11's idle reclaim must count; `ZKMINER_SP1_PREWARM=off` or
  `per-job` avoids it.
- **The 11.5 GiB gate** (8.5 GiB idle footprint rounded up from 8.14-8.26 measured, + ZS3's 3 GiB
  reserve) is a ZS9 choice, read once before each start. It does not reserve anything in the
  dispatcher's host-RAM ledger (that would be a dispatcher change, ZS11's).
- The prewarm also fixes the server's tier settings at its start (they are read at the first Setup).
  A later change of the wanted tier is a planned restart (`retire_server` + `start_prewarm`), ZS3d's.
- **`SP1_METAL_PREWARM=1` stays on in per-job.** Measured (single runs, not interleaved): warm shader
  cache, per-job jobs 30.06/29.98 s with it and 29.84/30.29 s without (no difference); cold shader cache
  46.4 s with it and 56.7 s without (it helps a cold per-job server by ~10 s).

## Tests and gates (this Mac: M5 Max 36 GB, macOS 27.2; memguard running throughout)

| Gate | Result | Log (`scratch/sp1/W4/ZS9/`) |
|---|---|---|
| Worker unit tests, all (`target/debug/deps/zkminer_prove_sp1-*` under `gpu-run`, `--test-threads=2`) | first round 91 passed; **fix round 1: 100 passed**, 0 failed, 2 ignored | `test-bin-all.log`, `r1/test-bin-all.log` |
| Fix round 1, `server_lifecycle::tests` (now 19) | pass, new: unknown prewarm value warns; the 11.5 GiB gate and its message; the available-memory reading is within the RAM; an abandoned prewarm ends its server, is told, and discards what it built; abandoning a finished one discards it; **dropping a pending one abandons it**; a take gives up on one that hangs; one that outlives its abandon discards its own result | `r1/test-bin-all.log` |
| Fix round 1, `macos_zs9_tests` (8, updated) | pass: the start goes through `start_prewarm`, which reads available memory and never starts beside a client of `held`; Execute/ProgramId neither start a server nor wait (they may start the prewarm); the Warmup ends the prewarm and retires the server before `warm_up` and prewarms after it; the exit abandons, `adopt_prewarm` is gone | `r1/test-bin-all.log` |
| Fix round 1, positive controls | removing the Warmup's abandon, the memory gate (reading replaced by `u64::MAX`), `Prewarm`'s `Drop`, the abandon's server end, and halving the gate threshold each make their test **fail** (5/5); restored | `r1/control.log`, `r1/control.py` |
| New: `server_lifecycle::tests` (11) | pass: lifecycle/prewarm parsing and the decision tables; `Prewarm` waits, is taken once, survives a start that builds nothing or panics; **against the kernel**: a stand-in server (copy of the test binary under a unique `sp1-gpu-server-zs9test-*` name) and its differently named helper are found, a bystander child is not, both are ended and waited for, a reused pid is never signalled | `test-bin-all.log` |
| New: `macos_zs9_tests` (8, source wiring) | pass: prewarm variable before any thread; prewarm only after `HelloAck` (which a declined handshake never reaches); `get_prover!` takes the prewarm first; per-job retire after Prove/Benchmark answers and no server for Execute/ProgramId; Warmup and exit wait for the prewarm; retirement reads, drops, waits in that order; the prewarm never keeps a device-failed server; vkey bound before proving | `test-bin-all.log` |
| Positive controls | removing the Prove-arm retire, the Warmup's wait and the prewarm's device-failure drop makes `a_per_job_worker_ends_its_server_after_each_job`, `the_warmup_and_the_exit_wait_for_the_prewarm` and `the_prewarm_never_keeps_a_server_whose_device_failed` **fail** (3/8); restored | `control-zs9.log` |
| `worker_lifecycle` (zkminer-prover, `--features testing`, `gpu-run --light --no-budget`) | 45 passed, 3 ignored, 0 failed (no dispatcher change; regression). Not rerun in fix round 1: no change outside `zkminer-prove-sp1` and docs | `test-lifecycle.log` |
| **Fix round 1 E2E**, release worker built after the last source edit + the real server (below) | 13 worker processes: 6 Groth16 proofs (all `ProofResult`), warm-up, Execute, ProgramId, Shutdown/EOF/EPIPE exits; no server left after any of them | `r1/out/*.json`, `*.err`, `*.samples.json` |
| **E2E, real worker + real server** (below) | 7 worker processes, 9 Groth16 proofs, all `ProofResult` with a 356-byte seal (the worker verifies each before answering); no server left after any exit | `e2e/*.json`, `e2e/*.err`, `e2e/*.samples.json` |
| Linux type-check `--target x86_64-unknown-linux-gnu -p zkminer-prove-sp1 --bins --tests` (stub C compilers, ZS2's `xcheck.sh`) | rc 0, no warning in the crate (both rounds) | `xcheck-linux.log`, `r1/xcheck-linux.log` |
| Windows type-check `--target x86_64-pc-windows-msvc -p zkminer-prove-sp1 --bins` | rc 0; the 2 dead-code warnings are in untouched code (as ZS2; both rounds) | `xcheck-win.log`, `r1/xcheck-win.log` |
| clippy (macOS, `-p zkminer-prove-sp1 --all-targets`) | no finding in `server_lifecycle.rs` or changed lines; the crate's 5 pre-existing findings as at base (both rounds) | `clippy-mac.log`, `r1/clippy-mac.log` |
| rustfmt | `server_lifecycle.rs` clean; `main.rs` has the base's 16 pre-existing diffs and none of this item's lines (only this item's hunks were formatted; both rounds) | `fmt-check.log` |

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

Fix round 1 E2E: the same server and fixtures, release worker `r1/build-sp1-worker.log` (local mode,
minos 26.0 check passed), driver `r1/drv.py` (from review r1's `drv.py`: adds `execute`, `programid`,
`epipe`; samples the `footprint` of every process in the worker's group every 0.5 s), `r1/run.sh`
(exclusive `gpu-run --huge`). `r1/home-warm` symlinks `~/.sp1/circuits`; `r1/home-fresh` has an APFS
clone of `v6.1.0` and no stripped circuit (a fresh install). Load 7-15.

### Numbers (measured; "wall" = from the `Prove` frame to the `ProofResult`)

| Run | Lifecycle / prewarm | Shader cache | Proof walls | Server before job 1 | Server after each job | Server after exit |
|---|---|---|---|---|---|---|
| persistent-1 | persistent, on (45 s gap after Hello) | warm | **26.43**, 25.82 s | 8.15 GiB (prewarm: server up 0.3 s, prover + key 4.1 s) | 5.06, 5.06 GiB | none |
| persistent-noprewarm-1 | persistent, off | warm | **30.21**, 26.73 s | no server | 5.05, 5.05 GiB | none |
| perjob-1 | per-job (prewarm n/a) | warm | **30.16**, 29.46 s | no server | **gone 0.017 s after the answer** (retire logged 0.00 s), both jobs | none |
| cold-prewarm-1 | persistent, on (90 s gap) | `MTL_SHADER_CACHE_SIZE=0` | **28.00** s | 8.14 GiB (prover + key 20.1 s) | 5.05 GiB | none |
| cold-noprewarm-1 | persistent, off | `MTL_SHADER_CACHE_SIZE=0` | **61.60** s | no server | 5.05 GiB | none |
| warmup-prewarm-1 | persistent, on; Warmup right after Hello | warm | 27.76 s | 8.15 GiB | 5.06 GiB | none |
| shutdown-during-prewarm-1 | persistent, on; Shutdown right after Hello | warm | — | — | — | none; exit rc 0 after 5.0 s (waited 4.4 s for the prewarm; fix round 1: 0.09 s) |

Fix round 1 (`r1/out/`; walls as the driver measured them):

| Run | Setting | Result |
|---|---|---|
| fresh-warmup-prewarm | Hello, 2 s, Warmup (fresh circuit dir), 10 s, Shutdown | prewarm ended 0.04 s after the Warmup arrived; stripped circuit built (Warmup 8.95 s); **worker-group peak 12.02 GiB** (review r1: 20.17 GiB); re-prewarm after it (server 0.3 s, prover + key 4.0 s); Shutdown 0.011 s |
| persistent-1 | Hello, 30 s, 2 proofs | **26.11**, 25.99 s; prewarmed server 8.14 GiB, 5.05 GiB after a job; prewarm 0.3 + 4.1 s, taken with 0.0 s wait |
| cold-exec-during-prewarm | cold shader cache; Hello, Execute, ProgramId, 25 s, proof | Execute 5.95 s, ProgramId 0.52 s, both before the prewarm finished (20.6 s setup); proof 28.39 s |
| cold-shutdown-during-prewarm / cold-shutdown-mid-setup / cold-eof-during-prewarm | cold; Shutdown 0.5 s / 6 s after Hello; EOF 1.5 s after | exit rc 0 in **0.086 / 0.086 / 0.047 s** (review r1: 19.7 s); no server left |
| epipe-during-prewarm / epipe-after-prewarm | stdout closed 1.5 s / 15 s after Hello, then a command | **rc 1 / rc 1** (review r1: orphaned server / SIGABRT rc -6), 0.08 / 0.005 s; no server left |
| gate-low | `ZKMINER_SP1_METAL_AVAILABLE_BYTES`=8 GiB | prewarm skipped (logged); proof 30.04 s |
| prewarm-unknown | `ZKMINER_SP1_PREWARM=auto` | warning logged, prewarm on |
| perjob-pso-on-1 / perjob-pso-off-1 | per-job, warm; `SP1_METAL_PREWARM` default / `0` | 30.06, 29.98 s / 29.84, 30.29 s |
| cold-perjob-pso-on-1 / cold-perjob-pso-off-1 | per-job, cold | **46.40 s / 56.70 s** |

memguard took no action during either round (its log's last action is at 16:10 local; round 1 ran
18:06-18:27).

- Prewarm gain on the first job: **3.8 s warm** (26.43 vs 30.21 s) and **33.6 s cold** (28.00 vs 61.60 s).
  Without it the cold first job pays the pipeline states inside the job (§2.1's rule).
- Per-job cost: 29.5-30.2 s per job against 25.8-26.7 s for the later jobs of a warm persistent server
  (different processes, loaded machine): about 3-4 s per job, for 0 GiB held between jobs instead of
  5.05-5.06 GiB.
- The prewarmed, idle server holds 8.1 GiB footprint (warm and cold), the server after any Groth16 job
  5.05-5.06 GiB. Sampled server peak during a job 18.05-19.06 GiB (server + Groth16 helper).
- memguard took no action during these runs (its log has no stop or kill after 16:10 local; the runs
  were 16:53-17:22).
- First round: Warmup waited 4.3 s for the in-flight prewarm, then ran (its circuit preparation was
  already done). Fix round 1 ends the prewarm instead and prewarms again after the warm-up.
- Worker log lines: `SP1 server prewarm: server up in 0.3s, prover built and a key set up in 4.1s`,
  `ended sp1-gpu-server (per-job lifecycle, after a proof): 1 process(es) gone in 0.00s`.

## Verified vs assumed

- **Verified:** everything in the tables above; that a server without a Setup does not start its
  pipeline-state prewarm (CPU time, `srv-idle.log`); that per-job ends the server before the next
  command and that the persistent server holds 5.05-5.06 GiB between Groth16 jobs. Fix round 1: the
  warm-up peak without a server beside it, the fast exit on every path tried (Shutdown, EOF, EPIPE
  during and after the prewarm), the memory gate, the unknown-value warning, that `Execute` and
  `ProgramId` do not wait for a cold prewarm, all on the release worker built from this commit's
  source (below).
- **Assumed / not covered:**
  - A sticky device error at the prewarm's setup (no way to fail a command buffer in a release
    server; the fork's `fail_next_command_buffer` is a test hook): the path is covered by the source
    test and the control only, as ZS2's S6 path.
  - A server that hangs in the prewarm's setup (no way to make the release server hang): the 120 s
    bound and the abandon are covered by unit tests with a stand-in start only.
  - The per-key memory: not measured key by key (keys are ELF + vk by reading the fork). The cap stays 4.
  - Only the 24 GB tier (16 GiB budget) through the worker; 2^28 (Z0's row) not run through it.
  - Speed figures come from single processes at load 7-39; the cold gains (33.6 s persistent, 10.3 s
    per-job PSO) are far above the spread, the warm gain (3.8 s) and the per-job cost are not an
    interleaved A/B.
  - SIGKILL of the worker process alone (not its group) still leaves the server running until the
    group is killed (pre-existing; review r1 measured 30 s and more): the dispatcher kills the whole
    group (`force_kill_group`) and the next worker's `reap_orphaned_gpu_servers` ends any left. The
    prewarm makes that window start at the handshake instead of the first job. Not rerun in fix round 1
    (no change there). A server that exits when its client's process dies is a fork change (hand-off).
  - Seen in every run, before and after this round, from the server: `sp1_recursion_gnark_ffi` warns
    "only 4 GiB of memory is available ... Groth16 CPU helper ... will likely be OOM-killed" while
    `vm_stat` shows far more; the proofs pass. That is the server's own available-memory reading (V2),
    not the worker's; reported to ZS3/ZS8 (hand-offs).

## Owner steps

1. D12: confirm `persistent` as the default (or choose `per-job`), with the numbers above.
2. Confirm the prewarm's price and gate: 8.1-8.3 GiB from the handshake until the first job (24 GB
   tier), only when 11.5 GiB is available then. On a 24 GB Mac check that with RISC Zero idle-reclaim
   (ZS11) the prewarmed server does not push RISC Zero out; else set `ZKMINER_SP1_PREWARM=off` there.
3. After the pin moves to the Metal fork, rerun `r1/run.sh` (`scratch/sp1/W4/ZS9/r1/`, steps as in the
   table) against the kit's server on a 24 GB Mac (owner hardware) for both lifecycles, including the
   fresh warm-up (a HOME whose circuit dir has no `sp1_groth16_r1cs_*` beside `v6.1.0`).

## Hand-offs

- **ZS3d (runtime tier adaptation):** a switch is `retire_server(&mut held, why)` between jobs, then
  `start_prewarm(&held, &mut prewarm, lifecycle, cuda_device_id, why, true)` so the new server is warm
  before the next job (the Warmup arm does exactly this pair; without the second call the first proof
  on the new server pays its start, prover build and first Setup: ~4 s warm, ~20 s cold). If a prewarm
  may be in flight, `prewarm.abandon(why)` first. How the wanted setting reaches the server's
  environment is ZS3d's (the SDK starts it with the worker's environment; `set_var` after start-up is
  not thread-safe, and the prewarm thread starts the server, so the value must be fixed before
  `start_prewarm`), and when to switch (never mid-proof).
- **ZS3 (start-time choice):** ZS3's `choose_for_server_start` runs inside `build_prover`, i.e. inside
  the prewarm thread, from the memory available then; its refusal makes the prewarm give nothing (the
  first job then refuses as ZS3 says). At the merge, replace `server_lifecycle::available_bytes` with
  ZS3's reading so the gate and the choice use one figure, and consider gating the prewarm on the
  chosen tier's idle footprint (2^28's is larger than the 8.5 GiB used here: not measured).
- **ZS11 (coexistence):** a prewarmed persistent server holds 8.1-8.3 GiB before its first job and 5.1
  GiB after each Groth16 job; per-job holds none. The dispatcher's idle reclaim of the SP1 group must
  count the prewarmed state too, and the host-RAM ledger does not charge the prewarm (the worker's gate
  only reads what is available). An early respawn (`respawn_early_in_background`) prewarms too, when
  the gate passes.
- **ZS8/ZS3 (server memory reading):** the server's gnark-ffi reads "only 4 GiB available" on this Mac
  while 30 GiB is (above); check that reading before the Groth16 helper's heap limit relies on it.
- **ZS10:** include a per-job run, a cold-cache first job and a fresh warm-up in the RC check.
- **SP1 fork (optional):** a server that exits by itself on a sticky device error (distinct exit code)
  would let a persistent worker restart it without the probe, and one that exits when its parent dies
  would close the SIGKILL-of-the-worker window; neither needed for correctness here.
- **Disk:** this worktree's `target/` is APFS clones of `zk-miner-wt-sp1/target/{debug,x86_64-*}` plus
  `target/sp1` (local-mode release, 1.9 GB); delete at merge. `scratch/sp1/W4/ZS9/r1/home-fresh` holds
  an APFS clone of the circuit and the stripped circuit it built: delete with the scratch dir.

## Fix round 1 (review r1)

| Finding | Resolution | Evidence (`r1/`) |
|---|---|---|
| **major** Warm-up held the prewarmed 8.1 GiB server while building the stripped circuit: group peak 20.2 GiB > the 15 GiB `SP1_WARMUP_PEAK_BYTES` | `Warmup` ends the prewarm (`abandon`, no wait) and retires a held server before `warm_up`, then prewarms again | `fresh-warmup-prewarm`: group peak **12.02 GiB** (the helper alone); prewarm ended in 0.04 s; re-prewarmed after the warm-up in 4.0 s |
| Prewarm at every handshake regardless of available memory (x2), and the early respawn path | `start_prewarm` reads available memory and skips below 11.5 GiB; the ledger charge stays ZS11's (hand-off) | `gate-low` (`ZKMINER_SP1_METAL_AVAILABLE_BYTES` = 8 GiB): "skipped: 8.0 GiB available, 11.5 GiB needed", proof 30.04 s, no server before it |
| No prewarm after a planned restart | `start_prewarm` is the one entry, used after the Warmup's retirement; ZS3d hand-off names the pair | source test `the_warmup_runs_without_a_server_and_the_exit_ends_the_prewarm`; `fresh-warmup-prewarm` log |
| `Execute`/`ProgramId` waited for the whole prewarm (4 s warm, 20 s cold), also on the sizing path | on macOS they never start or wait for a server; a persistent worker with none starts the prewarm in the background | `cold-exec-during-prewarm` (`MTL_SHADER_CACHE_SIZE=0`): Execute answered in 5.95 s (its CPU prover's first build; "7038 cycles in 0.06s"), ProgramId 0.52 s, while the prewarm finished 20.6 s later; proof after it 28.39 s |
| Unknown `ZKMINER_SP1_PREWARM` taken silently | `prewarm_of` warns (on, as before) | `prewarm-unknown`: `ZKMINER_SP1_PREWARM="auto" is not on (...) or off (...): prewarming` |
| Per-job exports `SP1_METAL_PREWARM=1` unmeasured | measured both ways; kept (Decisions) | `perjob-pso-{on,off}-1`, `cold-perjob-pso-{on,off}-1` |
| Early `?` return (EPIPE) left the server orphaned (prewarm running) or aborted with SIGABRT (prewarm done) | `Prewarm` has a `Drop` that abandons; a result nobody takes is released on a runtime by whichever thread holds it | `epipe-during-prewarm`: rc 1 in 0.08 s, no server left; `epipe-after-prewarm`: **rc 1** (was -6), no server left |
| No timeout on the prewarm's setup | `take` waits at most 120 s, then abandons and starts a server directly; abandon waits at most 10 s | unit tests `a_take_gives_up_on_a_prewarm_that_hangs`, `a_prewarm_that_outlives_its_abandon_discards_its_own_result` |
| Shutdown/EOF during a cold prewarm blocked 19.7 s (dispatcher kills after 5 s with a WARN) | exit abandons instead of waiting | `cold-shutdown-during-prewarm` 0.086 s, `cold-shutdown-mid-setup` (6 s in) 0.086 s, `cold-eof-during-prewarm` 0.047 s; no server left |
| SIGKILL of the worker alone orphans the server (x2) | not changed (pre-existing, covered by the group kill and the reaper); disclosed above, fork hand-off | review r1 `adv-2.log`, `kill9-during-prewarm` |
| E2E numbers from a binary older than the source (x2) | all fix-round E2E on a release worker built after the last source edit: built 18:05:32, sources last modified 17:59:45, sha256 `9ce38df0...a848`, SDK `bf7fa259a`; no source change after it (only this note and `docs/macos-beta.md`) | `r1/build-sp1-worker.log` |
