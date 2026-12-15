//! The builder's side of a block trie: an Ethereum Merkle-Patricia trie built from all of a block's
//! entries (keys `rlp(index)`), its root, and inclusion proofs in `eth_getProof`'s form (the root
//! node, then every node referenced by hash on the way to the leaf, root first; a node whose
//! encoding is shorter than 32 bytes is embedded in its parent and not listed).
//!
//! Only the builder uses this: the guest verifies proofs with `hemiprove_eth_prelude::mpt::verify`
//! and never trusts anything built here.

use alloc::boxed::Box;
use alloc::vec::Vec;

use hemiprove_eth_prelude::keccak::keccak256;
use hemiprove_eth_prelude::rlp::{encode_bytes, encode_list, index_key};

enum Node {
    Leaf {
        path: Vec<u8>,
        value: Vec<u8>,
    },
    Extension {
        path: Vec<u8>,
        child: Box<Node>,
    },
    Branch {
        children: [Option<Box<Node>>; 16],
        value: Option<Vec<u8>>,
    },
}

/// A built trie.
pub struct Trie {
    root: Option<Node>,
}

fn nibbles(key: &[u8]) -> Vec<u8> {
    key.iter().flat_map(|b| [b >> 4, b & 0x0f]).collect()
}

/// Hex-prefix encoding of a nibble path (yellow paper appendix C).
fn hex_prefix(path: &[u8], leaf: bool) -> Vec<u8> {
    let flag = if leaf { 2u8 } else { 0 };
    let mut out = Vec::with_capacity(path.len() / 2 + 1);
    let rest = if path.len() % 2 == 1 {
        out.push(((flag + 1) << 4) | path[0]);
        &path[1..]
    } else {
        out.push(flag << 4);
        path
    };
    for pair in rest.chunks_exact(2) {
        out.push((pair[0] << 4) | pair[1]);
    }
    out
}

fn build(items: &[(Vec<u8>, Vec<u8>)], depth: usize) -> Node {
    if items.len() == 1 {
        return Node::Leaf {
            path: items[0].0[depth..].to_vec(),
            value: items[0].1.clone(),
        };
    }
    // The longest common prefix of every key past `depth`.
    let first = &items[0].0;
    let mut common = first.len() - depth;
    for (k, _) in &items[1..] {
        let n = k[depth..]
            .iter()
            .zip(&first[depth..])
            .take_while(|(a, b)| a == b)
            .count();
        common = common.min(n);
    }
    if common > 0 {
        return Node::Extension {
            path: first[depth..depth + common].to_vec(),
            child: Box::new(build(items, depth + common)),
        };
    }
    let mut children: [Option<Box<Node>>; 16] = Default::default();
    let mut value = None;
    let mut start = 0;
    while start < items.len() {
        if items[start].0.len() == depth {
            value = Some(items[start].1.clone());
            start += 1;
            continue;
        }
        let nib = items[start].0[depth];
        let mut end = start + 1;
        while end < items.len() && items[end].0.len() > depth && items[end].0[depth] == nib {
            end += 1;
        }
        children[nib as usize] = Some(Box::new(build(&items[start..end], depth + 1)));
        start = end;
    }
    Node::Branch { children, value }
}

impl Node {
    fn encode(&self) -> Vec<u8> {
        let mut payload = Vec::new();
        match self {
            Node::Leaf { path, value } => {
                encode_bytes(&mut payload, &hex_prefix(path, true));
                encode_bytes(&mut payload, value);
            }
            Node::Extension { path, child } => {
                encode_bytes(&mut payload, &hex_prefix(path, false));
                child.put_ref(&mut payload);
            }
            Node::Branch { children, value } => {
                for c in children {
                    match c {
                        Some(c) => c.put_ref(&mut payload),
                        None => payload.push(0x80),
                    }
                }
                match value {
                    Some(v) => encode_bytes(&mut payload, v),
                    None => payload.push(0x80),
                }
            }
        }
        let mut out = Vec::with_capacity(payload.len() + 3);
        encode_list(&mut out, &payload);
        out
    }

    /// The child reference in a parent: the encoding itself when shorter than 32 bytes, else its
    /// hash as a 32-byte string.
    fn put_ref(&self, out: &mut Vec<u8>) {
        let enc = self.encode();
        if enc.len() < 32 {
            out.extend_from_slice(&enc);
        } else {
            encode_bytes(out, &keccak256(&enc));
        }
    }

    /// Appends the hashed nodes from this one to the leaf at `path` (this one first when `listed`).
    fn prove(&self, path: &[u8], listed: bool, out: &mut Vec<Vec<u8>>) {
        let enc = self.encode();
        let hashed = listed || enc.len() >= 32;
        if hashed {
            out.push(enc);
        }
        match self {
            Node::Leaf { .. } => {}
            Node::Extension { path: p, child } => {
                if path.starts_with(p) {
                    child.prove(&path[p.len()..], false, out);
                }
            }
            Node::Branch { children, .. } => {
                if let Some((&n, rest)) = path.split_first() {
                    if let Some(c) = &children[n as usize] {
                        c.prove(rest, false, out);
                    }
                }
            }
        }
    }
}

/// The trie of `values` at keys `rlp(0)`, `rlp(1)`, …: a block's transactions or receipts trie.
pub fn ordered(values: &[Vec<u8>]) -> Trie {
    let mut items: Vec<(Vec<u8>, Vec<u8>)> = values
        .iter()
        .enumerate()
        .map(|(i, v)| (nibbles(&index_key(i as u64)), v.clone()))
        .collect();
    items.sort_by(|a, b| a.0.cmp(&b.0));
    Trie {
        root: (!items.is_empty()).then(|| build(&items, 0)),
    }
}

impl Trie {
    /// The root hash (`keccak256(rlp(""))` for an empty trie).
    pub fn root(&self) -> [u8; 32] {
        match &self.root {
            Some(n) => keccak256(&n.encode()),
            None => keccak256(&[0x80]),
        }
    }

    /// The inclusion proof for `key` (empty for an empty trie).
    pub fn proof(&self, key: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if let Some(n) = &self.root {
            n.prove(&nibbles(key), true, &mut out);
        }
        out
    }
}
