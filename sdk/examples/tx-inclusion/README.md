# tx-inclusion builder

An example witness builder (type 1, ABI v1) for the guest in `../../../reference/tx-inclusion/`:
"the block whose hash is `B` holds transaction `h_j` at position `i_j`, for `j = 0..k`". A
requester who knows some transactions' hashes and positions (from their receipts) has a miner prove
that they really are in the block whose hash is `B`. A proof says that and nothing more: not which
chain `B` is a block of, not that it is canonical, not its number, not that a transaction succeeded
and not who sent it. Read "What a proof means, and what a consumer contract must check" below
before building on it. The statement, the journal and `W` are documented in
`reference/tx-inclusion/statement/src/lib.rs`.

| path | what |
|---|---|
| `reference/tx-inclusion/statement/` | `hemiprove-tx-inclusion`: the statement (`run(input) -> journal`), `Statement` with the requester's helpers, and, with feature `builder`, the transactions trie (`trie`), the transaction encoder (`txenc`) and `build_witness`. Tested against real Hemi testnet blocks (`tests/fixtures`) |
| `reference/tx-inclusion/guest/` | the risc0 guest (risc0-zkvm 3.2.0, its own workspace and lockfile): reads `abi.encode(jobId, prover) ‖ W`, runs the statement, commits the journal or panics |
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

## What a proof means, and what a consumer contract must check

A proof of this guest under this binding means exactly this: some bytes that hash to `B` have the
form of a block header, and the trie under that header's `transactionsRoot` holds, at key
`rlp(i_j)`, bytes that have the form of a transaction (legacy, type 1, 2, 3 or 4, or a deposit
`0x7e`) and hash to `h_j`, for every pinned pair. When `B` is the hash of a block, those are that
block's transactions at those positions. A proof does **not** mean:

- **that `B` is a block of Hemi, or of any chain.** The guest knows a header by its hash alone
  (anchor 1 of plan §8.5: the target's hash is pinned) and knows no chain. Anyone can write a header
  over transactions of their own making and hash it, and that hash proves like a real block's: a
  deposit carries no signature, and the signature of a signed transaction is not checked. The
  `chainId` in `builderParams` tells the builder where to fetch; it is not in the journal.
- **that `B` is canonical.** A block that was reorganised away proves the same way.
- **the block's number, or its time.** The journal is the prefix, `schemeId`, `B`, `k` and the
  `(i_j, h_j)` pairs. A contract cannot hold it against `blockhash(n)` unless it knows `n` from
  somewhere it trusts.
- **that the transaction succeeded.** A reverted transaction is in its block like any other. Its
  status is in its receipt, which this statement does not read.
- **who sent it.** The guest recovers no sender (the prelude has no sender recovery yet), and the
  journal holds hashes only.

So a contract that acts on such a proof must see to the rest itself.
`hemiprove-abi/INTERACTION_GUIDE.md` §5 ("Callback") lists what every callback checks (the router
as `msg.sender`, a job the contract submitted, the `programId` of the guest it audited, the proof
system). This statement adds:

1. **`B` comes from the consumer, never from a user.** `B` is whatever the requester pinned. Take
   it from the `finalized` head of the chain you mean (on an OP Stack chain such as Hemi at least
   `safe`, never the unsafe head), through a source the contract trusts. A consumer that lets a
   user name `B`, or takes it from an unsafe head, attests whatever that user wrote into a header.
2. **Inclusion is not success.** When the consumer's action depends on what the transaction did (a
   payment made, a deposit taken), it needs the receipt too: the receipt at the same index under
   the header's `receiptsRoot`, with its status. The prelude reads receipts and scheme 1 carries
   their proofs, but that is another statement and another guest; this one accepts a reverted
   transaction.
3. **No sender is authenticated.** Do not credit or blame "the sender of `h_j`" on this proof: it
   names none. A consumer that needs one works it out itself, from the transaction's bytes checked
   against `h_j`, under a `B` it fixed as in item 1.
4. **No block number.** If the height matters (a deadline, an ordering, a check against
   `blockhash`), the consumer records it with `B` when it fixes `B`; the journal will not supply it.
5. **The binding is the requester's own.** `journalFields` and `expectedJournalHash` from
   `Statement`, with the journal-prefix marker, never from a prover's journal: the proof answers
   only the question the header pins.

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
