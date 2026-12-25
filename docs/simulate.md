# `zkminer simulate`: measure jobs without mining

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

A request line is at most 132,096 bytes; `publicValues` (the fulfil's on-chain public values, to
compare the measured journal with) is `0x` and an even number of hex digits, at most 65,536 bytes
decoded. Any other field, or a malformed one, is an `invalid_request`.

Each job goes through the steps a claim depends on: its descriptor rebuilt from the submit
transaction and checked against its on-chain hash, the program's ELF from the ProgramRegistry, those
bytes bound to the job's `programId`, and execution on a measure worker: at all seven segment sizes
for risc0 (below), once for SP1. A `submitTx` hint whose receipt holds the job's `JobSubmitted` log is the submit
transaction, so its calldata decides alone: calldata that does not decode is `undecodable` at once,
with no log scan (any other hint is only tried first). The ELF is the bytes that bound before, else
the bytes the registry's `elf_hash` names from any URI that serves them, else what the first URI that
answers serves. The binding is derived, never trusted: the risc0 image id, or the SP1 verifying-key
hash from SP1's `setup` on the CPU (minutes per program, cached on disk per ELF under `--cache-dir`,
default `~/.zkminer/simulate`). SP1 PLONK jobs are measured by the SP1 worker (the same ELF and vkey
hash as Groth16), though the miner does not claim them. A journal-prefix job runs on its prover's
input, `abi.encode(jobId, prover)` and then `inputData` (risc0; an SP1 one is `not_served`, since its
prefix is a stdin buffer of its own, which one execution input cannot reproduce).

A report's `outcome` is one of:

| outcome | meaning | `retryable` |
|---|---|---|
| `measured` | executed; `cycles` is the count (a decimal string) | no |
| `not_served` | this build can never measure it: its proof system is not one it measures (OpenVM, a custom verifier, unknown), or it is an SP1 journal-prefix job | no |
| `no_worker` | no measure worker for its backend runs here | yes |
| `undecodable` | its descriptor can never be rebuilt | no |
| `no_program` | the program is not in the registry, or has no storage URIs | yes |
| `program_mismatch` | the risc0 ELF the registry declares (its keccak256 is the registry `elf_hash` or a URI's content hash) is not the job's program (an image id depends on the bytes alone) | no |
| `too_heavy` | past the executor's cycle cap, or above `--max-cycles` (default 1e9, risc0's keccak charge included) | no |
| `failed` | the guest or the worker failed; bytes the registry does not vouch for did not bind; or a declared SP1 ELF derived another vkey (a vkey depends on the SDK's circuit version too: the reason names `sdkVersion`) | yes, a few times |
| `timeout` | the execution or the program-id derivation hit its bound | yes, a few times |
| `unavailable` | nothing conclusive: the RPC, the registry or the ELF host failed (no URI served usable bytes, or none could be fetched, its URI unparseable or of a kind not fetched included: the registrant can change them), a worker was busy or found dead, or the program's last failure is remembered (the reason begins `remembered from`) | yes |

A `measured` report also says whether its count is evidence of the proven run:

- `proven`: the measured journal against the request's `publicValues`, byte for byte, an SP1
  proof-nonce job's included (the nonce is in the seal; the guest cannot read it): `matches`,
  `differs`, or `unknown` (none sent, or no whole journal came back: over 32 KiB). The router's fulfil
  takes the journal as `publicValues` for both risc0 (the receipt's journal) and SP1 (its public
  values).
- `hostInput` and `hostInputReads`: whether the guest called `sys_rand` past the one 4-word draw its
  runtime makes before `main`, and how often. risc0 only: an SP1 guest's generator runs inside the
  guest from a fixed seed, so it is `false`, 0 (and the proof covers it). `hostInputReads` is absent
  when nothing could be counted: a guest without risc0's runtime, or a keccak request the guest never
  assumes, which costs its prover nothing. std's `HashMap` seeds itself from `sys_rand`, so a risc0
  guest that builds one reads it once. Reading is not a fault: see below.
- `sysRandRule`: the rule that seeded a risc0 run (also on the READY line); absent for SP1.
- `sizeCheck` (risc0 only): `same`, `differs` or `skipped`; see below.
- `binding`: the job's journal binding against the measured journal, as the router checks it:
  `satisfied`, `fails`, `none` (nothing binds the journal; an SP1 proof-nonce job with no statement
  included), `unchecked` (no whole journal). For a proof-nonce job the statement is checked with the
  marker cleared, as the router does.
- `sdkVersion`: the measure worker's SDK, as its handshake names it (on every report once the job's
  backend is known to have a worker).

A count is evidence when `proven` is `matches`, `binding` is not `fails`, `hostInputReads` is
present and `sizeCheck` is not `differs`. risc0 guests' `sys_rand` is seeded by a public rule (`SYS_RAND_RULE`) that zkminer's proofs
use from protocol 13 (on the macOS line from its 14; one line since 17): a function of the image id and every byte the guest reads, so a guest's random
bytes, and the path it takes on them, are the same here as in a proof zkminer makes under that rule.
The figure is the cost of that run at the size the report names (a miner proves at its own card's).

What this does not show: the proof binds neither the seed nor the input. A job proven before the
rule, by an older zkminer, was seeded by its miner's key, so when `hostInputReads` is above 0 its
count is the public-seed run, not necessarily the proven one. A prover on other software
can answer `sys_rand` with anything, and a requester who is also the prover can prove another input
with the same journal and choose a count up to `--max-cycles`. An SP1 proof binds the ELF image and
address 0, but not the first value of any other register or memory word: this run starts them at
zero, as an honest prover does, and another prover can start them at anything.

**The segment-size check.** A guest can read the segment size it runs at, and a miner proves at its
own card's size, so a guest could cost one thing here and another there. `simulate` therefore runs a
risc0 job at all seven sizes a miner can prove at (2^16 to 2^22) and compares the journal, the guest's
own cycles, its keccak charges and its random reads. Any difference reports `sizeCheck: differs`. If
none differs it reports `same`, and `cycles` and `po2` are those of the LOWEST of the seven: a guest
can keep every compared value equal and still read more memory at one size, inflating that size
through paging alone, but a miner paid at least the lowest figure at whichever size it proved at. A
request with `singleRun: true` is measured once at `--po2` and reports `skipped`, for a program the
caller trusts, and only the caller decides that. A guest failure at another size is `differs` too; a
timeout or a host problem there is reported as it would be for any execution. `--max-cycles` applies
to the `--po2` run. Seven executions bound one request by `7·E`, and small segments are slower, so a
job takes about 8 to 21 times as long as one run at 2^20 (measured).
`RISC0_KECCAK_PO2`, which a guest can also see, is pinned to the SDK's default here.

**The failure memory.** A program whose ELF did not bind (refused, another id, a derivation past its
bound, or for a shorter 15 minutes a worker that died deriving it, which may be the host's doing) is remembered under `<cache-dir>/program-failures` for
`--program-failure-ttl-secs` (default 6 h, 0 = off), and one whose ELF could not be fetched for
15 minutes (at most that TTL). Its other jobs are answered from the memory, `unavailable` (or
`program_mismatch` when that was the verdict), instead of each paying a download and a derivation, or
the fetch budget. An entry holds only while the program's registry entry reads as it did (its
`elf_hash`, its URIs and their content hashes; a final verdict only while the registry still vouches
for the very bytes it judged), and only for the zkminer build that wrote it (its version and binary),
backend and worker SDK; an entry dated more than 60 s ahead of the clock is dropped. Bytes that bind
clear it. **Re-queuing jobs after a fix outside the registry (an upgraded worker, a host problem)
includes deleting `<cache-dir>/program-failures`**, or the new run may answer from it.

**Bounds.** `--execute-timeout-secs` (default 600) and `--program-id-timeout-secs` (default 900)
bound one execution and one derivation: at least 60 (a lower value is raised to it) and at most
86400. A measure worker answers one request and is then replaced by a fresh one, so that no guest
can decide what a later job's report says. An SP1 measure worker's setup (its CPU prover: about 170
CPU-seconds, so 38 s with five free cores and nearly three minutes with one) is therefore paid for
each SP1 execution and each derivation, and is not in those bounds: it runs before READY, and again
before each SP1 request, bounded at 120 s. A host with fewer than
two free cores can need longer: the setup is then stopped, and the request's derivation or execution
builds the prover within its own bound. Every
other wait is bounded too, so the longest one request can take, in seconds, is

```text
4·R + 2·F + 4·W + 2·S + P + 7·E  =  584 + P + 7·E      (+ local work)
R = 30   each chain read outside the two fetches: the status view, the head refresh,
         the registry entry, its re-read after a derivation that did not bind
F = 90   the descriptor fetch, and the ELF fetch (every URI, twice when elf_hash is set)
W = 11   one worker (re)start: process and handshake (10 s), before each worker request
S = 120  the SP1 set-up, before the derivation and the execution (0 for risc0)
P = --program-id-timeout-secs     E = --execute-timeout-secs
```

where local work is a keccak, a cache read and a cache write of an ELF of at most 248 MiB, and a
few small files: seconds on a working disk. With the defaults that is 2084 s. (risc0 requests stay
under `3·R + 2·F + 2·W + P + E`.)

With `--stdin`, a READY line comes first, once the measure workers run (an SP1 one set up) and before
any request is read; a reader should send nothing before it:

```json
{"schema":1,"ready":true,"backends":["risc0","sp1"],"zkminerVersion":"0.1.0","protocolVersion":15}
```

(`backends`: those with a live measure worker, sorted.) A line that is not a request is answered
`{"error":"invalid_request","reason":"…","schema":1}` in its place. Reasons are sanitized and carry
no URL path, query or userinfo.

It signs and sends nothing (the watch-only client), and starts measure workers only, never a prover,
so it runs on a host without a GPU: build the CPU risc0 worker and, for SP1 jobs, the SP1 worker
(not a default workspace member; it needs the SP1 toolchain, installed with `sp1up`), and name them.

```bash
cargo build --release -p zkminer-prove-risc0 --features cpu --bin zkminer-prove-risc0-cpu
CARGO_TARGET_DIR=target-sp1 cargo build --release -p zkminer-prove-sp1
zkminer --config simulate.toml simulate --stdin \
    --risc0-worker target/release/zkminer-prove-risc0-cpu \
    --sp1-worker target-sp1/release/zkminer-prove-sp1
```

Reading the counts:

- **Units differ by backend.** risc0's count is cycles with every segment padded to its power of two
  at the report's `po2`, plus a charge of 2^20 for each keccak proof request (a price, not cycles: about a 2^20
  segment's proving time; doubled per step of a larger keccak po2). SP1's is SP1's gas, which
  weights each operation by what it costs to prove: about the instruction count for plain code, far
  more for precompiles (keccak, sha, ...), which the instruction count counted once. Never add or
  compare the two.
- **po2.** risc0 counts depend on the segment size: a job proven on a small card (po2 16) has about
  1.8 times the po2-20 count. A report carries the `po2` of its figure, which is the lowest of the
  seven sizes unless the request was `singleRun`.
- **`--max-cycles`.** Every count up to it is the guest's to choose (a keccak request costs a few
  hundred cycles of guest work and is charged 2^20), so it bounds what one job adds to a sum. The
  default, 1e9, is ten times the largest proof seen on this market.

**Never run `simulate` on a host that runs a miner.** The miner's host-RAM ledger is per process: a
simulate measurement (an SP1 one stages gigabytes of shared memory and may hold up to 24 GiB) is
invisible to a miner beside it, and the two can together run the host out of memory under its proofs.
