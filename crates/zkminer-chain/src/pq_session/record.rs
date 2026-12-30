//! The uploader's crash journal (App. E.2 *Crash safety*): every signed session transaction is
//! written, and fsynced (a crash before its rename: see [`scan`]), before its broadcast, as
//! `<root>/<jobId>/tx-<key>-<nonce>.json` holding the job, the key, the nonce, what it carries and
//! the raw signed bytes. A replacement at the same nonce overwrites it, so the file always holds
//! the last transaction signed there. On a restart the pool reads them back ([`scan`]) and settles
//! every recorded nonce the chain has not consumed before its key sends anything new.
//!
//! Files from before the record format (`<jobId>-tx-<nonce>.hex`: a label line, then the raw
//! transaction) are read too: the key and the nonce come from the signed bytes.

use std::path::{Path, PathBuf};

use alloy::consensus::transaction::SignerRecoverable;
use alloy::consensus::{Transaction, TxEnvelope};
use alloy::eips::eip2718::Decodable2718;
use alloy::primitives::{keccak256, Address, Bytes, B256};
use alloy::sol_types::SolCall;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use super::IRiscZeroStarkFacts;

/// What a recorded transaction carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxKind {
    /// `openSession`.
    Open,
    /// A `verifyQueries` chunk whose openings may be public before the session ends.
    Chunk,
    /// The withheld final chunk of an unbound job: never re-sent after the lock is lost.
    Final,
    /// A zero-value self-transfer that fills (or displaces) a nonce.
    Fill,
}

/// One signed session transaction, as written before its broadcast.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxRecord {
    pub job_id: B256,
    /// The uploader key that signed it.
    pub key: Address,
    pub nonce: u64,
    pub kind: TxKind,
    pub what: String,
    /// The chunk's query mask (0 for an opening or a fill).
    #[serde(default)]
    pub mask: u64,
    /// The session (zero for a fill).
    #[serde(default)]
    pub session_id: B256,
    /// The EIP-2718 signed transaction.
    pub raw: Bytes,
}

impl TxRecord {
    pub fn hash(&self) -> B256 {
        keccak256(&self.raw)
    }

    /// The signed transaction, checked to be `key`'s at `nonce`.
    pub fn envelope(&self) -> Result<TxEnvelope> {
        let env = TxEnvelope::decode_2718(&mut self.raw.as_ref())
            .context("the recorded transaction does not decode")?;
        let signer = env
            .recover_signer()
            .context("the recorded transaction's signature")?;
        if signer != self.key || env.nonce() != self.nonce {
            bail!(
                "the recorded transaction is {signer}'s at nonce {}, not {}'s at {}",
                env.nonce(),
                self.key,
                self.nonce
            );
        }
        Ok(env)
    }

    /// The chain it was signed for (`None`: it does not decode, or names none).
    pub fn chain_id(&self) -> Option<u64> {
        TxEnvelope::decode_2718(&mut self.raw.as_ref())
            .ok()?
            .chain_id()
    }

    /// `(tip, maxFee)` it was signed with.
    pub fn fees(&self) -> Result<(u128, u128)> {
        let env = self.envelope()?;
        Ok((
            env.max_priority_fee_per_gas().unwrap_or_default(),
            env.max_fee_per_gas(),
        ))
    }
}

/// Where `job`'s record of `key`'s transaction at `nonce` lives under `root`.
pub fn record_path(root: &Path, job: B256, key: Address, nonce: u64) -> PathBuf {
    root.join(format!("{job:x}"))
        .join(format!("tx-{key:x}-{nonce}.json"))
}

/// Write `rec` (fsynced) under `root`.
pub fn write(root: &Path, rec: &TxRecord) -> Result<()> {
    let path = record_path(root, rec.job_id, rec.key, rec.nonce);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    }
    let body = serde_json::to_vec_pretty(rec).context("encode the transaction record")?;
    super::write_synced(&path, &body)
}

/// Every record under `root` (one level of job directories). A file that does not read as a
/// record is skipped with a warning: it cannot be settled, and the chain's nonce still is.
///
/// A record is written to `tx-<key>-<nonce>.tmp`, flushed, then renamed over the `.json` (see
/// [`super::write_synced`]). Where a power cut or a crash came between the two, the `.tmp` is
/// whole, and it is the last transaction signed at that nonce, which may have been broadcast: one
/// that reads as a record (its signed bytes are its key's at its nonce) is that nonce's record, and
/// its rename is finished. One that does not is what a write cut short leaves, and the `.json`, if
/// any, stands.
pub fn scan(root: &Path) -> Vec<TxRecord> {
    let mut out = Vec::new();
    let Ok(dirs) = std::fs::read_dir(root) else {
        return out;
    };
    for d in dirs.flatten() {
        let dir = d.path();
        if !dir.is_dir() {
            continue;
        }
        let Some(job) = dir
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| format!("0x{n}").parse::<B256>().ok())
        else {
            continue;
        };
        let Ok(files) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut found: std::collections::BTreeMap<String, TxRecord> = Default::default();
        let mut unfinished = Vec::new();
        for f in files.flatten() {
            let path = f.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let rec = if name.starts_with("tx-") && name.ends_with(".json") {
                read_record(&path)
            } else if name.starts_with("tx-") && name.ends_with(".tmp") {
                unfinished.push(path);
                continue;
            } else if name.contains("-tx-") && name.ends_with(".hex") {
                legacy(&path, job)
            } else {
                continue;
            };
            match rec {
                Ok(r) => {
                    found.insert(name.to_string(), r);
                }
                Err(e) => tracing::warn!(
                    "Keccak STARK: the session transaction record {} is unreadable ({e:#}); \
                     skipping it",
                    path.display()
                ),
            }
        }
        for tmp in unfinished {
            let json = tmp.with_extension("json");
            let Some(name) = json
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_string)
            else {
                continue;
            };
            match read_record(&tmp) {
                Ok(r) if record_path(root, r.job_id, r.key, r.nonce) == json => {
                    tracing::warn!(
                        "Keccak STARK: the session transaction record {} was written but not \
                         renamed (a crash or a power cut): it is the last one signed at its \
                         nonce, and is taken as {}",
                        tmp.display(),
                        json.display()
                    );
                    if let Err(e) = std::fs::rename(&tmp, &json) {
                        tracing::warn!(
                            "Keccak STARK: renaming {} to {}: {e}; it is read again at the next \
                             start",
                            tmp.display(),
                            json.display()
                        );
                    }
                    found.insert(name, r);
                }
                Ok(_) => tracing::warn!(
                    "Keccak STARK: {} reads as a record of another job, key or nonce than its \
                     name says; skipping it",
                    tmp.display()
                ),
                Err(e) => tracing::warn!(
                    "Keccak STARK: {} is a record write that did not finish ({e:#}); skipping it",
                    tmp.display()
                ),
            }
        }
        out.extend(found.into_values());
    }
    out.sort_by_key(|r| (r.key, r.nonce));
    out
}

/// A record file: it parses, and its signed bytes are its key's at its nonce.
fn read_record(path: &Path) -> Result<TxRecord> {
    std::fs::read(path)
        .context("read")
        .and_then(|b| serde_json::from_slice::<TxRecord>(&b).context("parse"))
        .and_then(|r| r.envelope().map(|_| r))
}

/// A record in the format before [`TxRecord`]: a label line, then `0x` and the raw transaction.
fn legacy(path: &Path, job: B256) -> Result<TxRecord> {
    let body = std::fs::read_to_string(path).context("read")?;
    let mut lines = body.lines();
    let what = lines.next().unwrap_or_default().to_string();
    let raw = lines.next().context("no transaction line")?.trim();
    let raw: Bytes = raw.parse().context("the transaction line is not hex")?;
    let env = TxEnvelope::decode_2718(&mut raw.as_ref()).context("decode")?;
    let key = env.recover_signer().context("signature")?;
    let input = env.input().clone();
    let (kind, mask, session_id) = match IRiscZeroStarkFacts::verifyQueriesCall::abi_decode(&input)
    {
        Ok(c) if what.contains("final chunk") => (TxKind::Final, c.queryMask, c.sessionId),
        Ok(c) => (TxKind::Chunk, c.queryMask, c.sessionId),
        Err(_) => match IRiscZeroStarkFacts::openSessionCall::abi_decode(&input) {
            Ok(c) => (TxKind::Open, 0, keccak256(&c.fp)),
            Err(_) => (TxKind::Fill, 0, B256::ZERO),
        },
    };
    Ok(TxRecord {
        job_id: job,
        key,
        nonce: env.nonce(),
        kind,
        what,
        mask,
        session_id,
        raw,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::consensus::{SignableTransaction, TxEip1559};
    use alloy::eips::eip2718::Encodable2718;
    use alloy::network::TxSignerSync;
    use alloy::primitives::{TxKind as To, U256};
    use alloy::signers::local::PrivateKeySigner;

    fn signed(key: &PrivateKeySigner, nonce: u64, input: Vec<u8>) -> Bytes {
        signed_for(31337, key, nonce, input)
    }

    fn signed_for(chain_id: u64, key: &PrivateKeySigner, nonce: u64, input: Vec<u8>) -> Bytes {
        let mut tx = TxEip1559 {
            chain_id,
            nonce,
            gas_limit: 100_000,
            max_fee_per_gas: 2_000,
            max_priority_fee_per_gas: 1_000,
            to: To::Call(Address::repeat_byte(9)),
            value: U256::ZERO,
            access_list: Default::default(),
            input: input.into(),
        };
        let sig = key.sign_transaction_sync(&mut tx).unwrap();
        TxEnvelope::from(tx.into_signed(sig)).encoded_2718().into()
    }

    #[test]
    fn records_round_trip_and_legacy_files_are_read_from_their_bytes() {
        let root = std::env::temp_dir().join(format!("pq-records-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let key = PrivateKeySigner::from_bytes(&B256::repeat_byte(7)).unwrap();
        let job = B256::repeat_byte(0xab);
        let sid = B256::repeat_byte(0x5e);
        let call = IRiscZeroStarkFacts::verifyQueriesCall {
            sessionId: sid,
            queryMask: 1 << 16,
            data: vec![1, 2, 3].into(),
        }
        .abi_encode();
        let rec = TxRecord {
            job_id: job,
            key: key.address(),
            nonce: 4,
            kind: TxKind::Final,
            what: "final chunk".into(),
            mask: 1 << 16,
            session_id: sid,
            raw: signed(&key, 4, call.clone()),
        };
        write(&root, &rec).unwrap();
        assert_eq!(rec.fees().unwrap(), (1_000, 2_000));
        // The chain is the signed transaction's own.
        assert_eq!(rec.chain_id(), Some(31337));
        let elsewhere = TxRecord {
            raw: signed_for(43111, &key, 4, vec![]),
            ..rec.clone()
        };
        assert_eq!(elsewhere.chain_id(), Some(43111));
        // A legacy file of the same job, and a stray file.
        let dir = root.join(format!("{job:x}"));
        let legacy_raw = signed(&key, 3, call);
        std::fs::write(
            dir.join(format!("{job:x}-tx-3.hex")),
            format!("final chunk (1 query, withheld until now)\n{legacy_raw}\n"),
        )
        .unwrap();
        std::fs::write(dir.join("seal.bin"), b"x").unwrap();
        // A record claiming another key is refused.
        let mut bad = rec.clone();
        bad.nonce = 9;
        bad.key = Address::repeat_byte(1);
        std::fs::write(dir.join("tx-bad-9.json"), serde_json::to_vec(&bad).unwrap()).unwrap();
        let got = scan(&root);
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(got[0].nonce, 3);
        assert_eq!(got[0].kind, TxKind::Final);
        assert_eq!(got[0].mask, 1 << 16);
        assert_eq!(got[0].key, key.address());
        assert_eq!(got[0].job_id, job);
        assert_eq!(got[1], rec);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A record whose rename a crash or a power cut lost is left as `tx-<key>-<nonce>.tmp`: whole,
    /// it is that nonce's record (the last one signed there, newer than a `.json` beside it) and
    /// its rename is finished; one cut short, or holding another nonce than its name, is skipped.
    #[test]
    fn a_record_left_as_its_tmp_file_is_that_nonces_record() {
        let root = std::env::temp_dir().join(format!("pq-records-tmp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let key = PrivateKeySigner::from_bytes(&B256::repeat_byte(7)).unwrap();
        let job = B256::repeat_byte(0xcd);
        let rec = |nonce: u64, input: u8| TxRecord {
            job_id: job,
            key: key.address(),
            nonce,
            kind: TxKind::Chunk,
            what: "chunk".into(),
            mask: 3,
            session_id: B256::repeat_byte(1),
            raw: signed(&key, nonce, vec![input]),
        };
        let tmp = |nonce: u64| record_path(&root, job, key.address(), nonce).with_extension("tmp");
        let body = |r: &TxRecord| serde_json::to_vec_pretty(r).unwrap();
        // Nonce 4: the first rung renamed, the replacement's rename lost.
        write(&root, &rec(4, 1)).unwrap();
        std::fs::write(tmp(4), body(&rec(4, 2))).unwrap();
        // Nonce 5: its only record never renamed.
        std::fs::write(tmp(5), body(&rec(5, 1))).unwrap();
        // Nonce 6: a write cut short.
        let cut = body(&rec(6, 1));
        std::fs::write(tmp(6), &cut[..cut.len() / 2]).unwrap();
        // Nonce 7's name, nonce 8's record.
        std::fs::write(tmp(7), body(&rec(8, 1))).unwrap();

        let got = scan(&root);
        assert_eq!(got, vec![rec(4, 2), rec(5, 1)]);
        // Renamed: the next scan reads the same from the `.json` files.
        assert!(!tmp(4).exists() && !tmp(5).exists());
        assert_eq!(scan(&root), got);
        assert!(tmp(6).exists() && tmp(7).exists(), "left as they are");
        let _ = std::fs::remove_dir_all(&root);
    }
}
