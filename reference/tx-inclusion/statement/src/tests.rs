//! The statement against real Hemi testnet blocks (`tests/fixtures`: the node's raw transactions and
//! the block's RLP header, each checked against its hash when the fixture was made).

use super::*;
use alloc::string::String;
use hemiprove_eth_prelude::scheme1::{ProofKind, TrieProof, Witness};

struct Fixture {
    hash: [u8; 32],
    transactions_root: [u8; 32],
    header_rlp: Vec<u8>,
    txs: Vec<Vec<u8>>,
    tx_hashes: Vec<[u8; 32]>,
}

fn hex(s: &str) -> Vec<u8> {
    hex::decode(s.trim_start_matches("0x")).unwrap()
}

fn h32(s: &str) -> [u8; 32] {
    hex(s).try_into().unwrap()
}

fn fixture(n: u64) -> Fixture {
    let path = format!(
        "{}/tests/fixtures/hemi-testnet-{n}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let s = |k: &str| String::from(v[k].as_str().unwrap());
    Fixture {
        hash: h32(&s("hash")),
        transactions_root: h32(&s("transactionsRoot")),
        header_rlp: hex(&s("header_rlp")),
        txs: v["txs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| hex(t.as_str().unwrap()))
            .collect(),
        tx_hashes: v["tx_hashes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| h32(t.as_str().unwrap()))
            .collect(),
    }
}

/// `abi.encode(jobId, prover)`.
fn prefix() -> Vec<u8> {
    let mut p = vec![0x11u8; 32];
    p.extend_from_slice(&[0u8; 12]);
    p.extend_from_slice(&[0x22u8; 20]);
    p
}

fn input(w: &[u8]) -> Vec<u8> {
    let mut i = prefix();
    i.extend_from_slice(w);
    i
}

fn statement(f: &Fixture, picks: &[usize]) -> Statement {
    Statement {
        block_hash: f.hash,
        txs: picks.iter().map(|&i| (i as u64, f.tx_hashes[i])).collect(),
    }
}

#[test]
fn the_trie_rebuilds_each_blocks_transactions_root() {
    for n in [7_333_038, 7_333_138] {
        let f = fixture(n);
        assert_eq!(
            trie::ordered(&f.txs).root(),
            f.transactions_root,
            "block {n}"
        );
        for i in 0..f.txs.len() {
            let proof =
                trie::ordered(&f.txs).proof(&hemiprove_eth_prelude::rlp::index_key(i as u64));
            let got = hemiprove_eth_prelude::tx::verify_transaction(
                &f.transactions_root,
                i as u64,
                &proof,
            )
            .unwrap();
            assert_eq!(got.unwrap().hash, f.tx_hashes[i], "block {n} tx {i}");
        }
    }
}

#[test]
fn an_honest_witness_proves_the_pinned_transactions() {
    let f = fixture(7_333_038);
    // A legacy and an EIP-1559 transaction; then the deposit alone.
    for picks in [&[1usize, 2][..], &[0][..], &[2, 0, 1][..]] {
        let st = statement(&f, picks);
        let w = build_witness(&st, &f.header_rlp, &f.txs).unwrap();
        let journal = run(&input(&w)).unwrap();
        assert_eq!(journal.len(), journal_len(st.k()));
        assert_eq!(&journal[..64], &prefix()[..]);
        assert_eq!(&journal[64..], &st.header()[..]);
        let d = decode_journal(&journal).unwrap();
        assert_eq!(d.statement, st);
        // The binding the requester computes covers exactly the header.
        assert_eq!(st.expected_journal_hash(), keccak256(&journal[64..]));
        assert_eq!(
            &st.journal_fields()[4..8],
            &(header_bytes(st.k()) as u32).to_be_bytes()
        );
    }
}

#[test]
fn builder_params_round_trip_and_reject_bad_layouts() {
    let f = fixture(7_333_038);
    let st = statement(&f, &[1, 2]);
    let p = st.builder_params(743_111);
    assert_eq!(
        Statement::from_builder_params(&p).unwrap(),
        (743_111, st.clone())
    );
    assert_eq!(
        Statement::from_builder_params(&p[..p.len() - 32]),
        Err(Error::BadParams)
    );
    let mut zero_k = p.clone();
    zero_k[64 + 31] = 0;
    assert_eq!(
        Statement::from_builder_params(&zero_k[..96]),
        Err(Error::BadParams)
    );
    let mut dirty = p.clone();
    dirty[96] = 1; // padding of the first position word
    assert_eq!(
        Statement::from_builder_params(&dirty),
        Err(Error::BadParams)
    );
}

#[test]
fn the_builder_refuses_what_does_not_fit() {
    let f = fixture(7_333_038);
    let mut st = statement(&f, &[1]);
    st.txs[0].1[0] ^= 1;
    assert_eq!(
        build_witness(&st, &f.header_rlp, &f.txs),
        Err(BuildError::WrongHash(0))
    );
    let st = Statement {
        block_hash: f.hash,
        txs: vec![(9, f.tx_hashes[1])],
    };
    assert_eq!(
        build_witness(&st, &f.header_rlp, &f.txs),
        Err(BuildError::NoTransaction(0))
    );
    let mut other = statement(&f, &[1]);
    other.block_hash[5] ^= 1;
    assert_eq!(
        build_witness(&other, &f.header_rlp, &f.txs),
        Err(BuildError::HeaderHash)
    );
    let mut fewer = f.txs.clone();
    fewer.pop();
    assert_eq!(
        build_witness(&statement(&f, &[1]), &f.header_rlp, &fewer),
        Err(BuildError::TransactionsRoot)
    );
}

/// A witness built for `st` but with its header words replaced by `words`.
fn with_words(st: &Statement, f: &Fixture, words: Vec<[u8; 32]>) -> Vec<u8> {
    let w = build_witness(st, &f.header_rlp, &f.txs).unwrap();
    let mut d = Witness::decode(&w).unwrap().into_owned();
    d.header_words = words;
    d.encode().unwrap()
}

#[test]
fn the_guest_refuses_a_wrong_hash_position_or_block() {
    let f = fixture(7_333_038);
    let st = statement(&f, &[1, 2]);
    // A pinned hash that is not the transaction's: the proof is honest, the claim is not.
    let mut words = st.header_words();
    words[4][0] ^= 1;
    assert_eq!(
        run(&input(&with_words(&st, &f, words))),
        Err(Error::WrongHash(0))
    );
    // A pinned position whose transaction is another one (2 holds the second pick's transaction).
    let mut words = st.header_words();
    words[3] = 2u64.to_word();
    assert!(run(&input(&with_words(&st, &f, words))).is_err());
    // Another block hash: the header no longer authenticates.
    let mut words = st.header_words();
    words[1][0] ^= 1;
    assert!(matches!(
        run(&input(&with_words(&st, &f, words))),
        Err(Error::Witness(_))
    ));
}

#[test]
fn the_guest_refuses_a_tampered_or_padded_witness() {
    let f = fixture(7_333_038);
    let st = statement(&f, &[1, 2]);
    let honest = build_witness(&st, &f.header_rlp, &f.txs).unwrap();
    // Flip a byte inside a proof node.
    let mut d = Witness::decode(&honest).unwrap().into_owned();
    let mut node = d.transactions[0].nodes.last().unwrap().to_vec();
    let mid = node.len() / 2;
    node[mid] ^= 1;
    *d.transactions[0].nodes.last_mut().unwrap() = node.into();
    assert!(run(&input(&d.encode().unwrap())).is_err());
    // An extra proof nobody asked for: W must be consumed in full.
    let mut d = Witness::decode(&honest).unwrap().into_owned();
    let extra = d.transactions[0].clone();
    d.transactions.push(TrieProof {
        kind: ProofKind::Inclusion,
        nodes: extra.nodes,
    });
    assert!(matches!(
        run(&input(&d.encode().unwrap())),
        Err(Error::Witness(_))
    ));
    // A k that disagrees with the number of header words.
    let mut words = st.header_words();
    words[2] = 1u64.to_word();
    assert_eq!(
        run(&input(&with_words(&st, &f, words))),
        Err(Error::HeaderLayout)
    );
}

/// The node's JSON for a transaction, as `txenc::TxFields` (what the builder does with the SDK's
/// JSON helpers, done here with serde_json).
fn fields(t: &serde_json::Value) -> txenc::TxFields {
    let q = |k: &str| -> u64 {
        t.get(k)
            .and_then(|v| v.as_str())
            .map(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap())
            .unwrap_or(0)
    };
    let w = |k: &str| -> [u8; 32] {
        let mut out = [0u8; 32];
        if let Some(s) = t.get(k).and_then(|v| v.as_str()) {
            let mut h = String::from(s.trim_start_matches("0x"));
            if h.len() % 2 == 1 {
                h.insert(0, '0');
            }
            let b = hex::decode(h).unwrap();
            out[32 - b.len()..].copy_from_slice(&b);
        }
        out
    };
    let addr = |s: &str| -> [u8; 20] { hex(s).try_into().unwrap() };
    let ty = q("type") as u8;
    txenc::TxFields {
        tx_type: ty,
        chain_id: q("chainId"),
        nonce: q("nonce"),
        gas_price: w("gasPrice"),
        max_priority_fee_per_gas: w("maxPriorityFeePerGas"),
        max_fee_per_gas: w("maxFeePerGas"),
        gas: q("gas"),
        to: t.get("to").and_then(|v| v.as_str()).map(addr),
        value: w("value"),
        input: hex(t["input"].as_str().unwrap()),
        access_list: t
            .get("accessList")
            .and_then(|v| v.as_array())
            .map(|l| {
                l.iter()
                    .map(|a| txenc::AccessItem {
                        address: addr(a["address"].as_str().unwrap()),
                        storage_keys: a["storageKeys"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|k| h32(k.as_str().unwrap()))
                            .collect(),
                    })
                    .collect()
            })
            .unwrap_or_default(),
        max_fee_per_blob_gas: w("maxFeePerBlobGas"),
        blob_versioned_hashes: Vec::new(),
        authorization_list: Vec::new(),
        v: w("v"),
        y_parity: if t.get("yParity").is_some() {
            q("yParity")
        } else {
            q("v")
        },
        r: w("r"),
        s: w("s"),
        source_hash: if ty == 0x7e {
            h32(t["sourceHash"].as_str().unwrap())
        } else {
            [0; 32]
        },
        from: addr(t["from"].as_str().unwrap()),
        mint: w("mint"),
        is_system_tx: t
            .get("isSystemTx")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    }
}

#[test]
fn the_encoder_reproduces_the_nodes_raw_transactions() {
    for n in [7_333_038, 7_333_138] {
        let path = format!(
            "{}/tests/fixtures/hemi-testnet-{n}.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let f = fixture(n);
        for (i, t) in v["block"]["transactions"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
        {
            let enc = txenc::encode(&fields(t)).unwrap();
            assert_eq!(
                hex::encode(&enc),
                hex::encode(&f.txs[i]),
                "block {n} tx {i} (type {})",
                t["type"]
            );
        }
    }
}
