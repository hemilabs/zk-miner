//! `hemiprove-tx-inclusion`: an example witness-job statement (scheme 1, `eth-block`).
//!
//! "The block whose hash is `B` holds transaction `h_j` at position `i_j`, for `j = 0..k`."
//!
//! A requester who knows some transactions' hashes and positions (from their receipts) has a miner
//! prove that they are really in block `B`: the builder fetches the block with its transactions
//! (`eth_getBlockByHash(B, true)`) through the job's `evm-rpc/v1` capability, RLP-encodes the header
//! and every transaction, rebuilds the block's transactions trie, and writes the header and one
//! trie proof per pinned transaction into `W`; the guest checks the header against `B`, each proof
//! against the header's `transactionsRoot` at the pinned position, and each transaction's hash
//! against the pinned hash.
//!
//! # The journal (a journal-prefix job)
//!
//! | offset | bytes | |
//! |---|---|---|
//! | 0 | 64 | `abi.encode(jobId, prover)`, copied from the input |
//! | 64 | 96 | `schemeId = 1`, `B`, `k` (1..=[`MAX_TXS`]) |
//! | 160 | 64 × k | `(i_j, h_j)`: position (a `uint64` word) and transaction hash, in the order pinned |
//!
//! Everything after the prefix is the **header**, all of it pinned: the binding is FIELDS over the
//! whole header (`journal_fields(k)`, `expected_journal_hash`), so a proof exists only for exactly
//! the requester's `B` and `(i_j, h_j)` list.
//!
//! # The witness `W` (scheme 1)
//!
//! - header words: the `3 + 2k` above;
//! - headers: `[header(B)]` (`B` is pinned);
//! - no accounts, no receipts;
//! - transactions: `k` inclusion proofs, in pinned order, each under the header's
//!   `transactionsRoot` at key `rlp(i_j)`.
//!
//! Position and hash are both pinned: `W` carries no keys (the guest computes every trie key from a
//! pinned value).

#![cfg_attr(not(any(test, feature = "std")), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt;

use hemiprove_eth_prelude::guard::{split_prefixed, GuardError, GuestPrefix, ToWord};
use hemiprove_eth_prelude::keccak::keccak256;
use hemiprove_eth_prelude::scheme1::{self, ReadError, Reader};

#[cfg(any(test, feature = "builder"))]
pub mod trie;
#[cfg(any(test, feature = "builder"))]
pub mod txenc;

/// The most transactions one job proves. The fulfil's DA cap (2,048 bytes by default) holds the
/// 64-byte prefix and `32 × (3 + 2k)` header bytes up to `k` = 29; 16 leaves room.
pub const MAX_TXS: u64 = 16;
/// The journal-prefix bytes before the header.
pub const PREFIX_BYTES: usize = 64;

/// The number of header words for `k` transactions.
pub const fn header_words(k: u64) -> usize {
    3 + 2 * k as usize
}

/// The header's length in bytes.
pub const fn header_bytes(k: u64) -> usize {
    32 * header_words(k)
}

/// The journal's length.
pub const fn journal_len(k: u64) -> usize {
    PREFIX_BYTES + header_bytes(k)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The witness failed a check (malformed, unauthenticated, not consumed).
    Witness(ReadError),
    /// The input has no valid journal prefix, or the journal was assembled out of order.
    Guard(GuardError),
    /// `W` carries another number of header words than `3 + 2k`.
    HeaderLayout,
    /// The proof for pinned entry `j` shows no transaction at its position.
    NoTransaction(usize),
    /// The transaction at pinned entry `j`'s position has another hash than the pinned one.
    WrongHash(usize),
    /// `builderParams` are not this statement's.
    BadParams,
    /// A journal of the wrong length or layout (decoding only).
    BadJournal,
}

impl From<ReadError> for Error {
    fn from(e: ReadError) -> Self {
        Self::Witness(e)
    }
}

impl From<GuardError> for Error {
    fn from(e: GuardError) -> Self {
        Self::Guard(e)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Witness(e) => e.fmt(f),
            Self::Guard(e) => e.fmt(f),
            Self::HeaderLayout => f.write_str("tx-inclusion: W does not carry 3 + 2k header words"),
            Self::NoTransaction(j) => write!(
                f,
                "tx-inclusion: no transaction at pinned entry {j}'s position"
            ),
            Self::WrongHash(j) => write!(
                f,
                "tx-inclusion: the transaction at pinned entry {j}'s position has another hash"
            ),
            Self::BadParams => f.write_str("tx-inclusion: malformed builderParams"),
            Self::BadJournal => f.write_str("tx-inclusion: malformed journal"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}

/// The requester's parameters: everything the header pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    pub block_hash: [u8; 32],
    /// `(position, transaction hash)`, in the order the journal lists them.
    pub txs: Vec<(u64, [u8; 32])>,
}

impl Statement {
    pub fn k(&self) -> u64 {
        self.txs.len() as u64
    }

    /// The header words, in order.
    pub fn header_words(&self) -> Vec<[u8; 32]> {
        let mut w = Vec::with_capacity(header_words(self.k()));
        w.push(scheme1::scheme_word());
        w.push(self.block_hash);
        w.push(self.k().to_word());
        for (i, h) in &self.txs {
            w.push(i.to_word());
            w.push(*h);
        }
        w
    }

    /// The header the binding pins.
    pub fn header(&self) -> Vec<u8> {
        self.header_words().concat()
    }

    /// `expectedJournalHash` for the FIELDS binding: `keccak256(header)`.
    pub fn expected_journal_hash(&self) -> [u8; 32] {
        keccak256(&self.header())
    }

    /// `journalFields` for this statement: the journal-prefix marker, then the header's length at
    /// offset 0 of the statement.
    pub fn journal_fields(&self) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[..4].copy_from_slice(&0xffff_ffffu32.to_be_bytes());
        w[4..8].copy_from_slice(&(header_bytes(self.k()) as u32).to_be_bytes());
        w
    }

    /// `builderParams` = `abi.encode(uint64 chainId, bytes32 B, uint64 k, (uint64 i, bytes32 h) × k)`
    /// (static words only, as `zkminer witness envelope encode`'s `builder_params_abi` writes
    /// them). They bind nothing: the header does.
    pub fn builder_params(&self, chain_id: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 * (3 + 2 * self.txs.len()));
        out.extend_from_slice(&chain_id.to_word());
        out.extend_from_slice(&self.block_hash);
        out.extend_from_slice(&self.k().to_word());
        for (i, h) in &self.txs {
            out.extend_from_slice(&i.to_word());
            out.extend_from_slice(h);
        }
        out
    }

    /// Strictly decodes [`builder_params`](Self::builder_params): whole words, zero padding,
    /// `1 ≤ k ≤ MAX_TXS`, exactly `3 + 2k` words.
    pub fn from_builder_params(p: &[u8]) -> Result<(u64, Self), Error> {
        if p.len() % 32 != 0 || p.len() < 96 {
            return Err(Error::BadParams);
        }
        let word = |i: usize| -> [u8; 32] { p[32 * i..32 * i + 32].try_into().expect("32 bytes") };
        let small = |w: [u8; 32]| -> Result<u64, Error> {
            if w[..24].iter().any(|&b| b != 0) {
                return Err(Error::BadParams);
            }
            Ok(u64::from_be_bytes(w[24..].try_into().expect("8 bytes")))
        };
        let chain_id = small(word(0))?;
        let k = small(word(2))?;
        if k == 0 || k > MAX_TXS || p.len() != 32 * (3 + 2 * k as usize) {
            return Err(Error::BadParams);
        }
        let txs = (0..k as usize)
            .map(|j| Ok((small(word(3 + 2 * j))?, word(4 + 2 * j))))
            .collect::<Result<_, Error>>()?;
        Ok((
            chain_id,
            Self {
                block_hash: word(1),
                txs,
            },
        ))
    }
}

/// A decoded journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Journal {
    pub prefix: GuestPrefix,
    pub statement: Statement,
}

/// Decodes a journal this statement wrote.
pub fn decode_journal(j: &[u8]) -> Result<Journal, Error> {
    let (prefix, rest) = split_prefixed(j).map_err(|_| Error::BadJournal)?;
    if rest.len() < 96 || rest[..32] != scheme1::scheme_word() {
        return Err(Error::BadJournal);
    }
    let mut params = Vec::with_capacity(rest.len());
    params.extend_from_slice(&0u64.to_word());
    params.extend_from_slice(&rest[32..]);
    let (_, statement) = Statement::from_builder_params(&params).map_err(|_| Error::BadJournal)?;
    if j.len() != journal_len(statement.k()) {
        return Err(Error::BadJournal);
    }
    Ok(Journal { prefix, statement })
}

/// The statement: checks the witness in `input` (`abi.encode(jobId, prover) ‖ W`) and returns the
/// journal to commit. Every failure is an `Err`; the guest panics on it, so no journal exists.
pub fn run(input: &[u8]) -> Result<Vec<u8>, Error> {
    let (prefix, w) = split_prefixed(input)?;
    let mut r = Reader::new(w)?;
    let mut journal = r.journal(Some(&prefix));

    // The header: every parameter, pinned by the binding.
    let scheme = r.pin_scheme_id()?;
    journal.commit_pinned(&scheme)?;
    let block_hash = r.pin_word()?;
    journal.commit_pinned(&block_hash)?;
    let k = r.pin_u64(MAX_TXS)?;
    journal.commit_pinned(&k)?;
    if *k.get() == 0 || r.header_words() != header_words(*k.get()) {
        return Err(Error::HeaderLayout);
    }
    let mut pinned = Vec::with_capacity(*k.get() as usize);
    for _ in 0..*k.get() {
        let index = r.pin_u64(u64::MAX)?;
        journal.commit_pinned(&index)?;
        let hash = r.pin_word()?;
        journal.commit_pinned(&hash)?;
        pinned.push((index, hash));
    }

    // The header hashes to the pinned B; the transactions are under its transactions root.
    let header = r.block_header(&block_hash.authenticated())?;
    let tx_root = header.derive(|h| h.transactions_root);

    // Each pinned position holds a transaction with the pinned hash.
    for (j, (index, hash)) in pinned.iter().enumerate() {
        let tx = r.transaction(&tx_root, &index.authenticated())?;
        match tx.get() {
            None => return Err(Error::NoTransaction(j)),
            Some(t) if t.hash != *hash.get() => return Err(Error::WrongHash(j)),
            Some(_) => {}
        }
    }

    // Nothing in W may go unread.
    Ok(r.finish(journal)?)
}

/// What a builder writes as `W` for `statement`: `header_rlp` (the block's RLP header, which must
/// hash to `B`) and the inclusion proof of each pinned position, from the block's EIP-2718-encoded
/// transactions `txs` (all of them, in block order).
#[cfg(any(test, feature = "builder"))]
pub fn build_witness(
    statement: &Statement,
    header_rlp: &[u8],
    txs: &[Vec<u8>],
) -> Result<Vec<u8>, BuildError> {
    use alloc::borrow::Cow;
    use hemiprove_eth_prelude::scheme1::{ProofKind, TrieProof, Witness};

    if keccak256(header_rlp) != statement.block_hash {
        return Err(BuildError::HeaderHash);
    }
    let header = hemiprove_eth_prelude::header::decode_with_hash(header_rlp, &statement.block_hash)
        .map_err(|_| BuildError::HeaderHash)?;
    let t = trie::ordered(txs);
    if t.root() != header.transactions_root {
        return Err(BuildError::TransactionsRoot);
    }
    let mut proofs = Vec::with_capacity(statement.txs.len());
    for (j, (i, h)) in statement.txs.iter().enumerate() {
        let tx = txs.get(*i as usize).ok_or(BuildError::NoTransaction(j))?;
        if keccak256(tx) != *h {
            return Err(BuildError::WrongHash(j));
        }
        let nodes = t.proof(&hemiprove_eth_prelude::rlp::index_key(*i));
        proofs.push(TrieProof {
            kind: ProofKind::Inclusion,
            nodes: nodes.into_iter().map(Cow::Owned).collect(),
        });
    }
    Witness {
        header_words: statement.header_words(),
        headers: alloc::vec![Cow::Owned(header_rlp.to_vec())],
        accounts: Vec::new(),
        receipts: Vec::new(),
        transactions: proofs,
    }
    .encode()
    .map_err(|_| BuildError::Encode)
}

/// Why a builder could not write `W` (the node's answer does not fit the requester's parameters).
#[cfg(any(test, feature = "builder"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildError {
    /// The RLP header does not hash to `B`.
    HeaderHash,
    /// The transactions do not rebuild the header's transactions root.
    TransactionsRoot,
    /// Pinned entry `j`'s position is past the block's last transaction.
    NoTransaction(usize),
    /// The transaction at pinned entry `j`'s position has another hash.
    WrongHash(usize),
    /// `W` could not be encoded.
    Encode,
}

#[cfg(any(test, feature = "builder"))]
impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HeaderHash => f.write_str("the header does not hash to B"),
            Self::TransactionsRoot => {
                f.write_str("the transactions do not rebuild the header's transactions root")
            }
            Self::NoTransaction(j) => write!(
                f,
                "pinned entry {j}'s position is past the block's transactions"
            ),
            Self::WrongHash(j) => write!(
                f,
                "the transaction at pinned entry {j}'s position has another hash"
            ),
            Self::Encode => f.write_str("W could not be encoded"),
        }
    }
}

#[cfg(test)]
mod tests;
