# tx-inclusion builder

An example witness builder (type 1, ABI v1) for the guest in `../../../reference/tx-inclusion/`:
"the block whose hash is `B` holds transaction `h_j` at position `i_j`, for `j = 0..k`". A
requester who knows some transactions' hashes and positions (from their receipts) has a miner prove
that they really are in that Hemi block. The statement, the journal and `W` are documented in
`reference/tx-inclusion/statement/src/lib.rs`.

| path | what |
|---|---|
| `reference/tx-inclusion/statement/` | `hemiprove-tx-inclusion`: the statement (`run(input) -> journal`), `Statement` with the requester's helpers, and, with feature `builder`, the transactions trie (`trie`), the transaction encoder (`txenc`) and `build_witness`. Tested against real Hemi testnet blocks (`tests/fixtures`) |
| `reference/tx-inclusion/guest/` | the risc0 guest (risc0-zkvm 3.1.0, its own workspace and lockfile): reads `abi.encode(jobId, prover) ‖ W`, runs the statement, commits the journal or panics |
| `reference/tx-inclusion/methods/` | builds the guest with risc0-build; `examples/export-guest.rs` writes its program binary and prints its image id |
| `sdk/examples/tx-inclusion/` | this builder (wasm32) |

## The job

**The journal** (a journal-prefix job): the 64-byte prefix `abi.encode(jobId, prover)`, then the
header, all of it pinned: `schemeId = 1`, `B`, `k`, then `(i_j, h_j)` for each pinned transaction,
in the requester's order: `32 × (3 + 2k)` bytes. `1 ≤ k ≤ MAX_TXS` (16), which keeps the fulfil
well under the default 2,048-byte DA cap.

**The binding:** FIELDS over the whole header with the journal-prefix marker:
`Statement::journal_fields` (`0xffffffff ‖ header length ‖ 0…`) and
`Statement::expected_journal_hash` (`keccak256(header)`), or `zkminer witness binding compute` from
the same words. A proof then exists only for exactly the requester's `B` and `(i_j, h_j)` list.

**`builderParams`** = `abi.encode(uint64 chainId, bytes32 B, uint64 k, (uint64 i, bytes32 h) × k)`,
static words only (`Statement::builder_params`). They bind nothing: the header does.

**Capability 0** must be `evm-rpc/v1` for `chainId`, method set `state-read`.

## What the builder does

One request: `eth_getBlockByHash(B, true)`.

1. The header is RLP-encoded with the SDK's encoder and refused unless it hashes to `B`.
2. Every transaction is EIP-2718-encoded from the node's fields (`txenc`: types 0, 1, 2, 3, 4 and
   the OP stack's deposit `0x7e`); an unknown type fails the builder, with its type in the log.
3. The transactions trie is rebuilt from all of them and must have the header's
   `transactionsRoot`; each pinned position must hold a transaction with the pinned hash.
4. `W` (scheme 1) is the header words, `[header(B)]`, no accounts, no receipts, and one inclusion
   proof per pinned transaction, in pinned order, under key `rlp(i_j)`.
5. The statement runs over that `W` before it is written: a node that lies fails the builder, with
   the reason in the log, instead of the guest.

Nothing it receives is trusted by the guest, which checks the header against `B`, each proof against
the header's `transactionsRoot` at the pinned position, each transaction's hash against the pinned
hash, and that nothing in `W` goes unread.

## Building

The builder, on Linux or Windows (Git Bash; see the SDK README, "On Windows"):

```sh
cd sdk
./build-reproducible.sh -p tx-inclusion-builder   # alone: see the SDK README on feature unification
sha256sum target/wasm32-unknown-unknown/release/tx_inclusion_builder.wasm
```

Its `builderId` is that sha256. A Windows build is reproducible between Windows checkouts but not
byte-identical to a Linux build, so publish from the platform verifiers will rebuild on, and say
which one it is.

The guest needs the risc0 toolchain (rzup), which runs on Linux (no CI job builds the reference
guests: build it there by hand). From
the repository root:

```sh
cargo run -p hemiprove-tx-inclusion-methods --example export-guest -- tx-inclusion.bin
```

It writes the program binary and prints its image id, the job's `programId`. A local build embeds
the checkout's paths, so the image id is that of the binary you built: publish that binary.

## Publishing to `hemi-code`

Both go on Hemi as contract code with `zkminer artifact publish` (plan §13.5), from a keystore of
their own (never a prover's or operator's key):

```sh
zkminer artifact publish sdk/target/wasm32-unknown-unknown/release/tx_inclusion_builder.wasm \
    --kind builder --rpc-url <https url> --chain-id <id> --keystore <keystore.json>
zkminer artifact publish tx-inclusion.bin \
    --kind elf --rpc-url <https url> --chain-id <id> --keystore <keystore.json>
```

The password comes from the terminal, or `--password-fd N` on Linux, `--password-file <path>` on
Windows. Each run prints the locator once every deployment is at or below the safe head and the
artifact was read back with the miner's checks: for the builder, its `builderId` (the envelope's
`builderURIs` take the locator); for the guest, the `addStorageURI(<programId>, 3, locator,
keccak256(elf))` arguments the program's registrant calls (plan §13.6). Miners read `hemi-code` ELF
entries only with `[artifacts] rpc_url` set. Publishing is paced (about twenty minutes per MiB) and permanent.

Then make the job with `zkminer witness envelope encode` and dry-run it with `zkminer simulate
--descriptor` before submitting.

## Tested

- `cargo test -p hemiprove-tx-inclusion`: the statement, trie and encoder against the real Hemi
  testnet blocks in `tests/fixtures`.
- `cargo test -p zkminer-witness-builder --test tx_inclusion_example`: this builder, built with the
  SDK's pinned profile, passes the runner's pre-pass and runs in the runner against a fake broker
  that answers with a fixture block; the statement accepts its `W` and the journal is the
  requester's header; a pinned hash the block does not hold fails the builder.
- The guest lints (nothing the prover's host controls may reach the journal):
  `cargo test -p hemiprove-tx-inclusion-methods --test guest_lints` checks the built guest ELF and
  the sources it links (`TX_INCLUSION_GUEST_ELF=<program binary>` checks an ELF built elsewhere, as
  on Windows, with `RISC0_SKIP_BUILD=1`), and `reference/tx-inclusion/check-guest-lints.sh` runs
  clippy with `guest/clippy.toml`'s lints denied (risc0 toolchain).
