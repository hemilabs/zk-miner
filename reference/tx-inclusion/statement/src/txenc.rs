//! The builder's side of a block's transactions: each transaction's EIP-2718 encoding (the trie
//! value, and what its hash is of) from the fields a node reports for it.
//!
//! Types: 0 (legacy, plain RLP), 1 (EIP-2930), 2 (EIP-1559), 3 (EIP-4844), 4 (EIP-7702) and `0x7e`
//! (the OP stack's deposit). A wrong encoding cannot pass: the trie it builds would not have the
//! header's transactions root, and `build_witness` refuses that.

use alloc::vec::Vec;

use hemiprove_eth_prelude::rlp::{encode_bool, encode_bytes, encode_list, encode_u64, encode_uint};

/// An access-list entry.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AccessItem {
    pub address: [u8; 20],
    pub storage_keys: Vec<[u8; 32]>,
}

/// An EIP-7702 authorization.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Authorization {
    pub chain_id: [u8; 32],
    pub address: [u8; 20],
    pub nonce: u64,
    pub y_parity: u64,
    pub r: [u8; 32],
    pub s: [u8; 32],
}

/// A transaction's fields as a node reports them (big-endian 256-bit words for quantities that can
/// exceed 64 bits). Fields a type does not have are ignored.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TxFields {
    pub tx_type: u8,
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_price: [u8; 32],
    pub max_priority_fee_per_gas: [u8; 32],
    pub max_fee_per_gas: [u8; 32],
    pub gas: u64,
    /// `None` for a contract creation.
    pub to: Option<[u8; 20]>,
    pub value: [u8; 32],
    pub input: Vec<u8>,
    pub access_list: Vec<AccessItem>,
    pub max_fee_per_blob_gas: [u8; 32],
    pub blob_versioned_hashes: Vec<[u8; 32]>,
    pub authorization_list: Vec<Authorization>,
    /// Legacy `v`; typed transactions use `y_parity`.
    pub v: [u8; 32],
    pub y_parity: u64,
    pub r: [u8; 32],
    pub s: [u8; 32],
    // Deposits (0x7e).
    pub source_hash: [u8; 32],
    pub from: [u8; 20],
    pub mint: [u8; 32],
    pub is_system_tx: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownType(pub u8);

fn access_list(out: &mut Vec<u8>, list: &[AccessItem]) {
    let mut items = Vec::new();
    for a in list {
        let mut keys = Vec::new();
        for k in &a.storage_keys {
            encode_bytes(&mut keys, k);
        }
        let mut entry = Vec::new();
        encode_bytes(&mut entry, &a.address);
        encode_list(&mut entry, &keys);
        encode_list(&mut items, &entry);
    }
    encode_list(out, &items);
}

fn to(out: &mut Vec<u8>, to: &Option<[u8; 20]>) {
    match to {
        Some(a) => encode_bytes(out, a),
        None => encode_bytes(out, &[]),
    }
}

fn signature(out: &mut Vec<u8>, t: &TxFields) {
    encode_u64(out, t.y_parity);
    encode_uint(out, &t.r);
    encode_uint(out, &t.s);
}

/// The EIP-2718 encoding of `t`.
pub fn encode(t: &TxFields) -> Result<Vec<u8>, UnknownType> {
    let mut p = Vec::new();
    match t.tx_type {
        0 => {
            encode_u64(&mut p, t.nonce);
            encode_uint(&mut p, &t.gas_price);
            encode_u64(&mut p, t.gas);
            to(&mut p, &t.to);
            encode_uint(&mut p, &t.value);
            encode_bytes(&mut p, &t.input);
            encode_uint(&mut p, &t.v);
            encode_uint(&mut p, &t.r);
            encode_uint(&mut p, &t.s);
            let mut out = Vec::new();
            encode_list(&mut out, &p);
            return Ok(out);
        }
        1 => {
            encode_u64(&mut p, t.chain_id);
            encode_u64(&mut p, t.nonce);
            encode_uint(&mut p, &t.gas_price);
            encode_u64(&mut p, t.gas);
            to(&mut p, &t.to);
            encode_uint(&mut p, &t.value);
            encode_bytes(&mut p, &t.input);
            access_list(&mut p, &t.access_list);
            signature(&mut p, t);
        }
        2 | 3 | 4 => {
            encode_u64(&mut p, t.chain_id);
            encode_u64(&mut p, t.nonce);
            encode_uint(&mut p, &t.max_priority_fee_per_gas);
            encode_uint(&mut p, &t.max_fee_per_gas);
            encode_u64(&mut p, t.gas);
            to(&mut p, &t.to);
            encode_uint(&mut p, &t.value);
            encode_bytes(&mut p, &t.input);
            access_list(&mut p, &t.access_list);
            if t.tx_type == 3 {
                encode_uint(&mut p, &t.max_fee_per_blob_gas);
                let mut hashes = Vec::new();
                for h in &t.blob_versioned_hashes {
                    encode_bytes(&mut hashes, h);
                }
                encode_list(&mut p, &hashes);
            }
            if t.tx_type == 4 {
                let mut auths = Vec::new();
                for a in &t.authorization_list {
                    let mut e = Vec::new();
                    encode_uint(&mut e, &a.chain_id);
                    encode_bytes(&mut e, &a.address);
                    encode_u64(&mut e, a.nonce);
                    encode_u64(&mut e, a.y_parity);
                    encode_uint(&mut e, &a.r);
                    encode_uint(&mut e, &a.s);
                    encode_list(&mut auths, &e);
                }
                encode_list(&mut p, &auths);
            }
            signature(&mut p, t);
        }
        0x7e => {
            encode_bytes(&mut p, &t.source_hash);
            encode_bytes(&mut p, &t.from);
            to(&mut p, &t.to);
            encode_uint(&mut p, &t.mint);
            encode_uint(&mut p, &t.value);
            encode_u64(&mut p, t.gas);
            encode_bool(&mut p, t.is_system_tx);
            encode_bytes(&mut p, &t.input);
        }
        other => return Err(UnknownType(other)),
    }
    let mut out = alloc::vec![t.tx_type];
    encode_list(&mut out, &p);
    Ok(out)
}
