# SP1-KS1C-SOAK: one-hour soak of the installed final kit (Wave 8 pre, check 2)

The final kit (`KIT-FINAL`, `sp1-metal-int` at `c68d1d48`, sha256 `16139117…1a62`) was installed into a
brand-new scratch HOME. It then ran SP1 and RISC Zero jobs in turn for an hour, with idle gaps longer
than `SP1_METAL_IDLE_TRIM_SECS` (30 s). There was no chain: no RPC, no key, no transaction.

**Result.**
- **No failed proof, no overlap, no leak.** Every job that was proved came back with the right seal
  and journal. No SP1 proof and RISC Zero proof held their memory at the same time. Memory, file
  descriptors (FDs), threads and process counts stayed flat. Swap grew only once, early in run A. No
  thermal warning was recorded, and proof times did not drift.
- **One defect for the owner (D1): SP1 is starved when it alternates with RISC Zero on this 36 GB
  M5 Max under the SP1 default.**
  - SP1 started at 2^28. The first RISC Zero proof paused it, and it never got back to 2^28.
  - One pause lasted **31 minutes**. Two SP1 jobs were declined after waiting 700 s each, and another
    waited 175 s.
  - The SP1 proofs that did run were at 2^27 and took 24.2-28.2 s, against 17.4 s at 2^28.
  - A second hour with only the adaptation turned off (run B) proved all 28 SP1 jobs at 2^28, with no
    pause and no overlap.

No code was changed. The two runs, the setup and the analysis are under
`/Users/user/zkminer/scratch/sp1/W8pre/KS1C/soak/`. This note is the only file this item adds to the
repo, so the TEMPORARY CI skip lines are as they were. Nothing was pushed.

## CSVs and logs

| What | Path (under `scratch/sp1/W8pre/KS1C/soak/`) |
|---|---|
| **Run A (the SP1 default)**: 12 s samples | `logs/soak.csv` |
| Run A: 1 s samples (footprint per role, free + inactive) | `logs/soak.fast.csv` |
| Run A: per-process detail every 12 s (pid, role, footprint, RSS, FDs, threads) | `logs/soak.procs.jsonl` |
| Run A: per-job series | `logs/jobs.csv` (from `logs/events.jsonl`) |
| Run A: dispatcher, worker and server log; analysis | `logs/soak.err`, `logs/analysis.txt` |
| **Run B (adaptation off)** | the same files under `logs-B/` |
| Fresh install (download, install, init, hashes) | `logs/00-home.log` … `logs/04-installed-hashes.txt` |
| Tools (harness source, sampler, analysis, runner) | `src/ks1c_soak.rs`, `tools/` |

The 12 s CSV columns are, for each role, the process count, phys_footprint, RSS, open FDs (`lsof -p`)
and threads. The roles are `miner`, `risc0_worker`, `sp1_worker` and `sp1_server`; `sp1_server`
includes the Groth16 helper. Then come the process counts (ours and any other zkminer/SP1 process on
the Mac), free + inactive + speculative, wired, compressor, swap used, swapouts, and `pmset -g therm`.

## How it ran

**The kit and the install.**
- A scratch HOME `soak/home` with 0 entries was created.
- **Simulated download:** the tarball and SHA256SUMS were copied in with a Safari quarantine mark, and
  `shasum -c` passed.
- **Install:** `./install.sh` returned rc 0. All five installed files match the kit's hashes and carry
  no quarantine mark:
  - `zkminer` `787d576d…`;
  - `zkminer-prove-risc0-metal` `e5ab094d…`;
  - `zkminer-prove-sp1` `c47db7ed…`;
  - `sp1-gpu-server-metal` `9ad962d3…`, in both places.
- **Config:** `zkminer init` was run. `rpc_url` was then set to `http://127.0.0.1:9`; the config names
  no other endpoint.
- **Groth16 artifacts:** `~/.risc0/extensions` and `~/.sp1/circuits` were symlinked to this user's
  copies, as in KIT-FINAL and the upgrade check. Nothing was downloaded.

**Isolation.** Every command ran through `tools/clean.sh`, which runs:
- `env -i`;
- `HOME=soak/home`;
- the system PATH plus `~/.zkminer`;
- a `launchctl` shim that logs any call. It was never called.

`ZKMINER_SP1_METAL` was not set in either run. The switch line read: "SP1 on Metal is on by default …
this Mac's chip is Apple M5 Max, and this Mac has 36 GiB".

**The driver.** No kit command runs real proofs on a schedule without a chain:
- `zkminer run --mock` simulates its proofs;
- `zkminer simulate` reads the chain;
- `zkminer benchmark` starts a new pool on each run, so a server never idles for 30 s.

So the soak used a scratch test harness, `src/ks1c_soak.rs`. It was built from the worktree at
`92d373ef`, whose code is the kit's `c68d1d48` (the commits after it change docs only). It was compiled
as a `zkminer-cli` integration test, and the source file was removed from the worktree after the build.
- **The pool.** The harness is the "miner" process. It builds the dispatcher's `WorkerPool` from the
  **installed** `~/.zkminer/provers` and spawns the workers as `zkminer run` does: the RISC Zero Metal
  worker and its 2 measure workers, the SP1 worker and its measure worker. The SP1 worker runs the
  installed `~/.sp1/bin/sp1-gpu-server-metal`.
- **Each job** goes through the steps of `run.rs`:
  1. `execute_cycles` with the job's programId (derived once at the start, as `zkminer simulate`
     derives it);
  2. the claim gate: `backend_fits_for_claim`, `sp1_proof_charge` and `sp1_metal_paused`;
  3. `prove_min_vram`.
- **While SP1 is paused**, the gate retries every 5 s and calls `make_room_for_paused_sp1`, as `run.rs`
  does. The harness gives up after 700 s and records the job as `declined`.
- **The jobs alternate:**
  - SP1: the fibonacci SP1 guest, input 1000 (10,345 cycles), Groth16;
  - RISC Zero: the fibonacci guest, input 1,500,000 (15,728,640 cycles at po2 20).
- **Idle gaps:** 45 s after every job, and once before the first.
- Run A and run B were the same, except that run B set `ZKMINER_SP1_METAL_ADAPT=off`.

**GPU and memory discipline.**
- Each run held one exclusive `gpu-run --huge --no-budget` with `GPU_RUN_SP1_CEILING=0` for the whole
  hour, in the background, polled.
- memguard was running and took no action. Its last entry is 08:35 local, before this item.
- The sampler ran outside the lock: every 12 s full, every 1 s light.

**Before run A.**
- **Machine state.** free + inactive was 26.4 GiB, with 6.6 GiB "active". That was mostly file cache
  from the harness build. The quiet baseline is 31.4 GiB.
- **A short shakedown run at that level** (`logs-shakedown1/`) started SP1 at 2^27 ("2^28 needs
  24.99 GiB available", 23.85 GiB usable). It then paused SP1 for the rest of the run (180 s) as the
  RISC Zero worker's first-job prewarm grew.
- **To start from the quiet baseline,** `tools/hog.py` held 21 GiB, then 25 GiB, of anonymous memory
  for 6 s each (`logs/05-hog-settle*.jsonl`). Swap did not grow, and memguard took no action.
  Afterwards free + inactive was 30.3 GiB.
- **Harness changes after the shakedown:**
  - it now calls `make_room_for_paused_sp1`, as `run.rs` does;
  - the gate gives up after 700 s instead of 180 s.

## Run A: the SP1 default (04:19-05:21 UTC, 3644 s of jobs, rc 0)

### Per-job wall times (`logs/jobs.csv`)

| Jobs | Status | Prove wall (`prove_min_vram`) | Worker's own time | Notes |
|---|---|---|---|---|
| SP1 0 | proved at **2^28** | 17.41 s | 15.43 s | first server start: "none -> 2^28" |
| SP1 2 | proved at 2^27 | 28.20 s | 24.25 s | waited **70.2 s** at the gate (paused) |
| SP1 4 | proved at 2^27 | 26.29 s | 24.65 s | |
| SP1 6, 8 | **declined** | – | – | each waited 700 s at the gate, SP1 paused throughout |
| SP1 10 | proved at 2^27 | 24.21 s | 23.62 s | waited **175.3 s** at the gate |
| SP1 12-28 (9 jobs) | proved at 2^27 | 24.74-25.18 s | 23.14-23.98 s | no wait |
| RISC Zero 1-27 (14 jobs) | proved | 19.10-20.18 s | 18.83-19.41 s | no wait, no refusal |

- **Counts:** 13 SP1 proved (1 at 2^28, 12 at 2^27), 2 SP1 declined, and 14 of 14 RISC Zero proved.
- **No failed job.** There were no measurement refusals, panics or worker deaths.
- **Every proof's journal equals the measured journal.** SP1's equals fib(1000); its seal is 356 bytes,
  the v6.1.0 Groth16 length. The RISC Zero seal is 256 bytes.
- **No external verifier ran** in this soak: no anvil and no chain.
- **Job wall times.** The SP1 job wall (measure + gate + prove) was 18.4 s at 2^28 and about 31 s at
  2^27. Most of the 6.2 s measurement is the SP1 measure worker's respawn: the proof before it recycles
  that worker. The RISC Zero job wall was 20.1-21.2 s.

### D1: SP1 is starved beside RISC Zero (evidence)

The SP1 worker's adaptation log (`logs/soak.err`, `metal_tier`) and the dispatcher's lines:

| UTC | Event |
|---|---|
| 04:19:47 | "SP1 Metal adaptation: none -> 2^28: the first server start chose it" |
| 04:21:59 | During RISC Zero job 1: "2^28 -> paused: … the SP1 Metal server's 2^28 settings, what the RISC Zero workers hold and the 3 GiB reserve come to **37.19 GiB**, more than this Mac's 36.00 GiB". RISC Zero workers 12.19 GiB. The server was ended |
| 04:23:01 | Dispatcher: "paused for memory for 62 s with SP1 jobs waiting: recycled the idle sp1:measure:0 (7.1 GiB …); again at most every 10 min" |
| 04:24:05 | "paused -> 2^27: 2^27 has fitted with a 1.00 GiB margin for 60s (2^28 only after the up hold and the dwell)" |
| 04:27:56 | During RISC Zero job 5: "2^27 -> paused: … 2^27 settings, what the RISC Zero workers hold and the 3 GiB reserve come to **36.76 GiB**". RISC Zero workers 13.26 GiB |
| 04:33:04, 04:43:06, 04:56:09 | Dispatcher: recycled the idle `sp1:measure:0` after 308, 910 and 1692 s of pause. The pause did not end |
| **04:58:59** | "paused -> 2^27" again: **31 min 3 s** after the pause |
| 04:59-05:21 | SP1 stayed at 2^27 and proved every job. The worker logged "the rule would start 2^28, the level is 2^27" and never rose |

**Why the 31 minutes.**
- `sp1_metal_adapt.rs` ("Beside RISC Zero") judges a rise or a resume with the RISC Zero workers
  "charged at the most they held over `risc0_horizon`". That horizon is 1800 s by default.
- 2^27's commitment is 23.50 GiB without RISC Zero: 26.93 GiB with RISC Zero at 3.43 GiB, at 04:24:05.
- So after a RISC Zero peak of 13.26 GiB, 2^27 needs 36.76 GiB, which is more than 36 GiB, and SP1
  cannot resume until that peak leaves the 30-minute window.
- The peak was read at about 04:27:56. 30 minutes later is 04:57:56, and the 60 s resume hold then
  ends at 04:58:56. The log says 04:58:59.
- The first pause resumed after 2 minutes because its RISC Zero peak, 12.19 GiB, puts 2^27 at
  35.69 GiB, which fits.

**What the dispatcher's remedy does.**
- `make_room_for_paused_sp1` recycled the warm SP1 measure worker (7.1 GiB) 4 times. That raises
  free + inactive, but not the term that blocks the resume.
- It runs at most once every 10 minutes.
- The idle RISC Zero worker held 2.92-2.96 GiB, and recycling it would not lower the 30-minute peak
  either.

**2^28 is out of reach once RISC Zero has proved.**
- With RISC Zero's peak of 12.2-13.3 GiB on this 36 GB Mac, 2^28's commitment is 37.2-38.3 GiB.
- So SP1 cannot rise back to 2^28 within 30 minutes of any RISC Zero proof. A miner taking both
  kinds of job runs SP1 at 2^27 at best, about 43% slower: 24.9 s median against 17.4 s.

**Not deterministic.**
- RISC Zero proofs whose 1 s peak was 12.69-12.70 GiB (jobs 11-27) and job 3 (13.20 GiB) did not pause
  SP1 at 2^27. Job 5 (13.27 GiB) did.
- The worker samples every 5 s and needs 3 misses, so whether a 19 s RISC Zero proof pauses SP1
  depends on where its samples fall.
- The worker does not log the samples that decide this.

**What the miner would do.** In `zkminer run`:
- the SP1 jobs would not be claimed while SP1 is paused (no claim, so nothing is forfeited);
- RISC Zero jobs would go on.

A RISC Zero job every few minutes can therefore keep SP1 from proving indefinitely: each such proof
refreshes the 30-minute peak. That is the failure mode this soak shows. This item does not change the
rule. **Owner's call:** it may be intended ("SP1 never rises into memory that a RISC Zero worker has
used recently"). If it is, the effect on this Mac should be stated, because the M5 Max with 36 GB or
more is the only configuration where SP1 is on by default.

### Overlap

| Check | Result |
|---|---|
| Job level: any two prove windows overlapping | **0** of 27 (the harness is sequential) |
| Memory level, 1 s samples: RISC Zero workers > 8 GiB and SP1 server group > 8 GiB at once | **0** of 3697 samples |
| During each SP1 proof, the RISC Zero workers' highest footprint | 2.21-3.53 GiB (idle) |
| During each RISC Zero proof, the SP1 server group's highest footprint | 0.00-5.78 GiB (idle, trimmed, or no server while paused) |
| Peaks | SP1 server + helper 20.60 GiB (2^27, 04:26:48); RISC Zero workers 13.27 GiB; SP1 measure worker 7.52 GiB |
| free + inactive, lowest | 12.08 GiB (1 s sample, 04:26:47, SP1 job 4's Groth16 phase) |

### Trims and idle footprint (memory creep)

- **The 30 s trim fired after every job that left a server running: 13 times**, after 30.0-30.3 s idle,
  "1 key(s) held". It released 0.00 GiB each time; the claim-path Groth16 wrap already releases the
  device caches, as SP1-KS1-REGATE found. The prewarm trim at the first start released 3.88 GiB
  (8.67 to 4.80 GiB).
- **SP1 server `phys_footprint` after the trim:**
  - 2^28 server (04:21): 5.52 GiB;
  - first 2^27 server (04:25-04:27): 5.17 and then 5.78 GiB;
  - the 2^27 server that ran from 04:59 to the end (pid 67671, 10 proofs): 5.07 GiB, then **5.22 GiB
    on every trim from 05:02 to 05:21**.
- **Other idle footprints:**
  - the RISC Zero prove worker after each proof: 2.91-2.96 GiB, from 04:28 to the end;
  - the SP1 worker: 0.03-0.05 GiB;
  - the harness (miner): at most 0.004 GiB.
- **No creep.**

### FDs, threads, processes, swap, heat

| | Start | End | Range |
|---|---|---|---|
| Miner (harness) FDs / threads | 10 / 4 | 20 / 7 | 10-23 / 4-9 |
| RISC Zero prove worker (pid 31976, whole hour) FDs / threads | 23 / 40 | 26 / 59 | 23-28 / 40-60 |
| SP1 prove worker (pid 31979, whole hour) FDs / threads | 19 / 23 | 23 / 41 | 19-23 / 23-43 |
| SP1 server (pid 67671, 22 min), idle samples per 5 min | FDs 24-27 | FDs 31-36 | threads 51-61, flat |
| Our processes | 1 | 0 after shutdown | 1-7 (the helper and the measure worker come and go) |
| Other zkminer/SP1 processes on the Mac | 0 | 0 | 0 |
| Swap used | 222 MiB | 329 MiB | **max 992 MiB** |
| `pmset -g therm` | no warning | no warning | no thermal, performance or CPU power warning recorded |

**Swap.**
- The one swap event: during SP1 job 2, the first proof at 2^27 after the resume, swapouts grew by
  62,688 pages (about 0.96 GiB) between 04:24:24 and 04:24:36. The compressor reached 6.8 GiB.
- There were no further swapouts for the rest of the hour, and swap use fell back to 329 MiB.
- memguard took no action.
- Run B (below) had no swapouts at all.

**FDs and threads.** No growth: the FDs come back down when the server is idle (run B shows the cycle
over a full hour).

### Heat drift (first 5 against last 5)

| Backend | First 5 | Last 5 | Change |
|---|---|---|---|
| SP1, 2^27 proofs only (wall / worker) | 25.72 / 24.02 s | 24.91 / 23.57 s | −3.1% / −1.9% |
| RISC Zero (wall / worker) | 19.36 / 18.98 s | 19.13 / 18.87 s | −1.2% / −0.6% |

There was no slowdown from heat. The first proofs at each level are the slowest, from warm-up.

## Run B: the same hour with `ZKMINER_SP1_METAL_ADAPT=off` (05:22-06:24 UTC, rc 0)

This run is supplementary. It shows the SP1 side over a full hour with one long-lived server, which
run A could not, because of D1. It is not the default.

- **Jobs:** 28 of 28 SP1 proved, **all at 2^28**, and 27 of 27 RISC Zero proved. There was no
  declined job, no gate wait, no measurement refusal and no failure.
- **SP1 times:**
  - prove wall 15.63-25.26 s, median 15.98 s;
  - worker time 14.18-15.34 s.
- **The SP1 wall above the worker's time** (up to 11 s) is the dispatcher making room before the
  proof. Every SP1 proof starts by recycling the warm SP1 measure worker. In jobs 2, 6, 40 and 50 the
  server's "Proving request" then came 3.7, 10.2, 6.4 and 3.2 s after the recycle; in the others it
  came within about 1.5 s.
- **RISC Zero times:** prove wall 19.08-19.16 s, worker time 18.76-19.06 s.
- **Drift (first 5 against last 5):**
  - SP1 worker 14.57 to 14.35 s (−1.5%); wall 18.61 to 16.39 s, where the first 5 include the
    make-room waits;
  - RISC Zero worker 18.90 to 18.83 s; wall 19.12 to 19.14 s.
- **Overlap: 0** of 3708 one-second samples, and no overlapping prove windows.
- **Peaks:**
  - SP1 server + helper 18.88 GiB;
  - RISC Zero workers 12.71 GiB;
  - free + inactive, lowest 13.73 GiB (12 s samples).
- **Trims and creep.** One server (pid 88808) ran for the whole hour.
  - The 30 s trim fired 28 times, plus the prewarm trim, and released 0.00 GiB each time.
  - Its `phys_footprint` after the trim was **5.25 GiB at 05:24 and 5.26 GiB at 06:23**.
  - The RISC Zero prove worker's idle footprint was 2.92 GiB from the first quarter to the end.
- **FDs and threads.** The server's idle FDs rose from 24-28 to 30-32 over the first 20 minutes. They
  then fell back to 24-28 and stayed there to the end. Its threads stayed at 52-63. The other processes
  were as in run A.
- **Swap:** 329 to 321 MiB, with no swapouts. There was no thermal warning.

## Smaller observations

- **The 30 s trim releases nothing on the claim path:** 0.00 GiB in 41 of 41 trims with a key held,
  across both runs. The Groth16 wrap already leaves the server at about 5.2 GiB. This is as
  SP1-KS1-REGATE described, and is not a defect.
- **Stale socket.** After run B's normal `shutdown_all`, `/tmp/sp1-gpu-server-metal-0.sock` was left
  behind. Earlier sockets of this kind are also in `/tmp`, from November. The next server start uses
  the same path. Minor, and not checked further. This run's socket was deleted.
- **Startup depends on the Mac's free memory.** At free + inactive of 26.4 GiB, the default start picks
  2^27. The RISC Zero worker's first-job prewarm (a cold Metal archive in a fresh HOME: 30 s of
  pipeline builds) then pauses it (shakedown). A fresh install on a Mac with some desktop load will
  start this way.

## Cleanup

- **Deleted:**
  - the scratch HOME `soak/home` (its two symlinks were removed first; the real
    `~/.risc0/extensions` and `~/.sp1/circuits` are intact);
  - `home.tmp`, the unpacked download and the build HOME;
  - the harness test binary and its fingerprint in the worktree's `target/`.
- **Processes:** no helper, worker, server or sampler is left running.
- **Kits:** KIT-FINAL (`16139117…`) and KIT-M5MAX (`abe119f0…`) were re-hashed and are unchanged.
- **Disk:** 48 GiB free at the end. The lowest was 47 GiB.
- **Kept:** the logs, CSVs, tools, harness source and binaries: `soak/bin/ks1c_soak` (`3986f499…`,
  runs A and B) and `soak/bin/ks1c_soak.v1` (`155ad93f…`, the shakedown).

## How to rerun

```bash
S=/Users/user/zkminer/scratch/sp1/W8pre/KS1C/soak
$S/tools/build.sh                 # copies src/ks1c_soak.rs into the worktree's zkminer-cli tests, builds, removes it
cp <printed executable> $S/bin/ks1c_soak
bash $S/tools/setup.sh            # fresh HOME + simulated download + install.sh + init + dead rpc_url + Groth16 symlinks
bash $S/tools/soak.sh             # run A (default); soakB.sh = run B (ZKMINER_SP1_METAL_ADAPT=off)
python3 -I $S/tools/analyze.py $S/logs   # or logs-B
```
