//! What the staked key sent its uploader keys: the memory behind the top-up bounds.
//!
//! A top-up is a plain ETH transfer out of the staked key, sized from a balance the RPC reports.
//! Decided afresh on every pass, an endpoint that misreports that balance (or one replica behind
//! the transfer's block) has the same transfer sent again and again, until the staked key cannot
//! pay for its own fulfils. So every transfer is written here, fsynced, before its broadcast, as
//! `<root>/top-ups-<chainId>.json`, and the pool reads it back at a restart:
//!
//! - a key gets no second transfer until the first one's fate is read at a pinned block
//!   ([`Ledger::pending`], [`Ledger::last_block`]);
//! - what a key was sent in the last 24 hours is bounded ([`Ledger::total`]), whatever the
//!   balances read since.
//!
//! Every transfer the node may have taken counts toward that total, also one that never landed:
//! whether it landed is the RPC's word, and the total is the bound that does not depend on it.

use std::path::{Path, PathBuf};

use alloy::primitives::{Address, B256, U256};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// The stretch a key's total is taken over.
pub const WINDOW_SECS: u64 = 24 * 3600;

const VERSION: u32 = 1;

/// Where a remembered transfer stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Seen {
    /// Signed and handed to the node: the key's balance has not shown it yet.
    #[default]
    Pending,
    /// A balance read at or after its block showed it.
    Shown,
    /// It can no longer land: its nonce went to another transaction, or it reverted.
    Gone,
}

/// One transfer from the staked key to an uploader key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopUp {
    /// The uploader key it funds.
    pub key: Address,
    /// When it was signed (unix seconds).
    pub at: u64,
    /// Wei sent.
    pub value: U256,
    pub tx: B256,
    /// The staked key's nonce it was signed at.
    pub nonce: u64,
    /// The key's balance read right before it was sent.
    pub before: U256,
    /// The block its fate is known from: its receipt's, or one at which the staked key's count
    /// was past its nonce. A balance read at or after it counts the transfer if it landed.
    #[serde(default)]
    pub block: Option<u64>,
    #[serde(default)]
    pub seen: Seen,
}

#[derive(Serialize, Deserialize)]
struct File {
    version: u32,
    sent: Vec<TopUp>,
}

/// The transfers of the last [`WINDOW_SECS`], kept on disk when the pool has a records root.
#[derive(Debug, Default)]
pub struct Ledger {
    path: Option<PathBuf>,
    sent: Vec<TopUp>,
    /// Why the file could not be read, while it cannot ([`Ledger::unreadable`]): it may hold
    /// pending transfers and the day's totals, so nothing is written over it, and the pool sends
    /// no top-up.
    unreadable: Option<String>,
}

/// Where the ledger of chain `chain_id` lives under the records root.
pub fn ledger_path(root: &Path, chain_id: u64) -> PathBuf {
    root.join(format!("top-ups-{chain_id}.json"))
}

fn in_window(t: &TopUp, now: u64) -> bool {
    // An entry stamped after `now` (the clock was set back) still counts.
    now < t.at.saturating_add(WINDOW_SECS)
}

impl Ledger {
    /// The ledger at `path` (`None`: in memory only), as of `now` (unix seconds). A file that
    /// does not read as one is set aside and the ledger starts empty: the bounds then count from
    /// this start. A file that is there but cannot be read (another program holds it, its
    /// permissions changed) is neither: see [`Self::unreadable`].
    pub fn open(path: Option<PathBuf>, now: u64) -> Self {
        let mut ledger = Self {
            path,
            sent: Vec::new(),
            unreadable: None,
        };
        ledger.load(now);
        if let (Some(why), Some(p)) = (&ledger.unreadable, &ledger.path) {
            tracing::warn!(
                "Keccak STARK: the record of uploader top-ups {} could not be read ({why}): no \
                 top-up is sent, and nothing is written over it, until it can be",
                p.display()
            );
        }
        ledger
    }

    /// Read the file into the ledger, or note why it cannot be.
    fn load(&mut self, now: u64) {
        let Some(p) = self.path.clone() else {
            return;
        };
        match std::fs::read(&p) {
            Ok(body) => {
                self.unreadable = None;
                self.sent = match serde_json::from_slice::<File>(&body) {
                    Ok(f) if f.version == VERSION => f.sent,
                    other => {
                        let why = match other {
                            Ok(f) => format!("its version is {}", f.version),
                            Err(e) => e.to_string(),
                        };
                        let aside = p.with_extension("unreadable");
                        let _ = std::fs::rename(&p, &aside);
                        tracing::warn!(
                            "Keccak STARK: the record of uploader top-ups {} is unreadable \
                             ({why}): set aside as {}; the 24 h totals count from now",
                            p.display(),
                            aside.display()
                        );
                        Vec::new()
                    }
                };
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.unreadable = None;
                self.sent = Vec::new();
            }
            Err(e) => self.unreadable = Some(e.to_string()),
        }
        self.sent.retain(|t| in_window(t, now));
    }

    /// Why the file is there and cannot be read, if so, as of a read made now (a passing hold on
    /// the file ends the stop by itself). While it cannot, the pool sends no top-up and nothing is
    /// written over the file: it holds the pending transfers and the day's totals, which an empty
    /// ledger written in its place would forget, so that a transfer sent on a misread balance
    /// would be sent again.
    pub fn unreadable(&mut self, now: u64) -> Option<String> {
        if self.unreadable.is_some() {
            self.load(now);
        }
        self.unreadable.clone()
    }

    /// Wei sent to `key` in the window ending at `now`, whatever became of each transfer.
    pub fn total(&self, key: Address, now: u64) -> U256 {
        self.sent
            .iter()
            .filter(|t| t.key == key && in_window(t, now))
            .fold(U256::ZERO, |sum, t| sum.saturating_add(t.value))
    }

    /// When the oldest transfer to `key` counted at `now` leaves the window (unix seconds).
    pub fn frees_at(&self, key: Address, now: u64) -> Option<u64> {
        self.sent
            .iter()
            .filter(|t| t.key == key && in_window(t, now))
            .map(|t| t.at.saturating_add(WINDOW_SECS))
            .min()
    }

    /// `key`'s transfer still [`Seen::Pending`] at `now`, if any (there is at most one: no other
    /// is sent while one is). One older than the window is no longer waited for.
    pub fn pending(&self, key: Address, now: u64) -> Option<TopUp> {
        self.sent
            .iter()
            .rev()
            .find(|t| t.key == key && t.seen == Seen::Pending && in_window(t, now))
            .cloned()
    }

    /// The latest block a transfer to `key` is known from: the next transfer is sized on a
    /// balance read at or after it.
    pub fn last_block(&self, key: Address) -> Option<u64> {
        self.sent
            .iter()
            .filter(|t| t.key == key)
            .filter_map(|t| t.block)
            .max()
    }

    /// Remember `t`, on disk before it is broadcast. An error means it was not written: the
    /// caller sends nothing.
    pub fn add(&mut self, t: TopUp, now: u64) -> Result<()> {
        self.sent.retain(|x| in_window(x, now));
        self.sent.push(t);
        if let Err(e) = self.save() {
            self.sent.pop();
            return Err(e);
        }
        Ok(())
    }

    /// Update the transfer `tx`. Kept in memory when the file cannot be written: a restart then
    /// looks at the transfer again.
    pub fn set(&mut self, tx: B256, f: impl FnOnce(&mut TopUp)) {
        let Some(t) = self.sent.iter_mut().find(|t| t.tx == tx) else {
            return;
        };
        f(t);
        if let Err(e) = self.save() {
            tracing::warn!("Keccak STARK: recording an uploader top-up's state: {e:#}");
        }
    }

    /// Forget the transfer `tx`: the node refused it, so it was never sent.
    pub fn remove(&mut self, tx: B256) {
        self.sent.retain(|t| t.tx != tx);
        if let Err(e) = self.save() {
            tracing::warn!("Keccak STARK: recording a refused uploader top-up: {e:#}");
        }
    }

    fn save(&self) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(why) = &self.unreadable {
            anyhow::bail!(
                "the record of uploader top-ups {} could not be read ({why}): it is not written \
                 over",
                path.display()
            );
        }
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        }
        let body = serde_json::to_vec_pretty(&File {
            version: VERSION,
            sent: self.sent.clone(),
        })
        .context("encode the top-up record")?;
        super::write_synced(path, &body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn top_up(key: u8, at: u64, value: u64, tx: u8) -> TopUp {
        TopUp {
            key: Address::repeat_byte(key),
            at,
            value: U256::from(value),
            tx: B256::repeat_byte(tx),
            nonce: u64::from(tx),
            before: U256::ZERO,
            block: None,
            seen: Seen::Pending,
        }
    }

    /// A key's total counts every transfer of the last 24 hours, whatever became of it, and a
    /// restart reads the same ledger back.
    #[test]
    fn the_total_counts_a_day_of_transfers_and_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!("pq-top-ups-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = ledger_path(&dir, 743_111);
        let (a, b) = (Address::repeat_byte(1), Address::repeat_byte(2));
        let t0 = 1_800_000_000;
        let mut l = Ledger::open(Some(path.clone()), t0);
        l.add(top_up(1, t0, 100, 0xa1), t0).unwrap();
        l.add(top_up(1, t0 + 3_600, 50, 0xa2), t0 + 3_600).unwrap();
        l.add(top_up(2, t0 + 3_600, 7, 0xb1), t0 + 3_600).unwrap();
        l.set(B256::repeat_byte(0xa1), |t| {
            t.block = Some(40);
            t.seen = Seen::Gone;
        });
        l.set(B256::repeat_byte(0xa2), |t| {
            t.block = Some(90);
            t.seen = Seen::Shown;
        });
        assert_eq!(l.total(a, t0 + 3_600), U256::from(150), "a gone one counts");
        assert_eq!(l.total(b, t0 + 3_600), U256::from(7));
        assert_eq!(l.pending(a, t0 + 3_600), None);
        assert_eq!(
            l.pending(b, t0 + 3_600).unwrap().tx,
            B256::repeat_byte(0xb1)
        );
        assert_eq!(l.pending(b, t0 + 3_600 + WINDOW_SECS), None, "aged out");
        assert_eq!(l.last_block(a), Some(90));
        assert_eq!(l.last_block(b), None);
        assert_eq!(l.frees_at(a, t0 + 3_600), Some(t0 + WINDOW_SECS));

        // Read back by the next run; the first transfer has left the window an hour later.
        let again = Ledger::open(Some(path.clone()), t0 + WINDOW_SECS - 1);
        assert_eq!(again.total(a, t0 + WINDOW_SECS - 1), U256::from(150));
        assert_eq!(
            again.pending(b, t0 + WINDOW_SECS - 1).unwrap().value,
            U256::from(7)
        );
        let later = Ledger::open(Some(path.clone()), t0 + WINDOW_SECS);
        assert_eq!(later.total(a, t0 + WINDOW_SECS), U256::from(50));
        assert_eq!(
            later.frees_at(a, t0 + WINDOW_SECS),
            Some(t0 + 3_600 + WINDOW_SECS)
        );
        // A clock set back does not free anything.
        assert_eq!(later.total(a, t0 - 10), U256::from(50));

        // A refused transfer was never sent.
        let mut l = Ledger::open(Some(path.clone()), t0 + 3_600);
        l.remove(B256::repeat_byte(0xb1));
        assert_eq!(
            Ledger::open(Some(path.clone()), t0 + 3_600).total(b, t0 + 3_600),
            U256::ZERO
        );

        // A file that is not a ledger is set aside, not trusted and not deleted.
        std::fs::write(&path, b"{ not json").unwrap();
        let l = Ledger::open(Some(path.clone()), t0);
        assert_eq!(l.total(a, t0), U256::ZERO);
        assert!(!path.exists() && path.with_extension("unreadable").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A transfer that cannot be written is not remembered, so the caller does not send it.
    #[test]
    fn a_transfer_that_cannot_be_written_is_refused() {
        let dir = std::env::temp_dir().join(format!("pq-top-ups-ro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // The ledger's own path is a directory: the write fails.
        let path = dir.join("top-ups-1.json");
        std::fs::create_dir_all(&path).unwrap();
        let mut l = Ledger::open(Some(path), 10);
        assert!(l.add(top_up(1, 10, 100, 0xa1), 10).is_err());
        assert_eq!(l.total(Address::repeat_byte(1), 10), U256::ZERO);
        // In memory only: nothing to write.
        let mut m = Ledger::open(None, 10);
        m.add(top_up(1, 10, 100, 0xa1), 10).unwrap();
        assert_eq!(m.total(Address::repeat_byte(1), 10), U256::from(100));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A record that is there and cannot be read is not taken for an empty one: nothing is written
    /// over it (no transfer is recorded, so none is sent), and it is read again when asked.
    #[test]
    fn a_record_that_cannot_be_read_is_not_taken_for_an_empty_one() {
        let dir = std::env::temp_dir().join(format!("pq-top-ups-unread-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = ledger_path(&dir, 743_111);
        // Reading it fails, and not for want of a file.
        std::fs::create_dir_all(&path).unwrap();
        let mut l = Ledger::open(Some(path.clone()), 10);
        assert!(l.unreadable(10).is_some());
        assert!(l.add(top_up(1, 10, 100, 0xa1), 10).is_err());
        l.remove(B256::repeat_byte(0xa1));
        assert!(path.is_dir(), "written over");
        // It is a record again: read on the next look, with what it holds.
        std::fs::remove_dir(&path).unwrap();
        let mut other = Ledger::open(Some(path.clone()), 10);
        other.add(top_up(1, 10, 100, 0xa1), 10).unwrap();
        assert_eq!(l.unreadable(20), None);
        assert_eq!(l.total(Address::repeat_byte(1), 20), U256::from(100));
        assert_eq!(
            l.pending(Address::repeat_byte(1), 20).map(|t| t.tx),
            Some(B256::repeat_byte(0xa1))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Windows: another program holds the record open and shares nothing (a backup tool, a
    /// scanner). An empty ledger written in its place once it lets go would forget the day's
    /// transfers; instead nothing is recorded while it is held, and afterwards the record's
    /// transfers count again, the next one added to them.
    #[cfg(windows)]
    #[test]
    fn a_record_another_program_holds_is_not_written_over() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = std::env::temp_dir().join(format!("pq-top-ups-held-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = ledger_path(&dir, 743_111);
        let (a, t0) = (Address::repeat_byte(1), 1_800_000_000);
        Ledger::open(Some(path.clone()), t0)
            .add(top_up(1, t0, 100, 0xa1), t0)
            .unwrap();
        let held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&path)
            .unwrap();
        let mut l = Ledger::open(Some(path.clone()), t0 + 60);
        assert!(l.unreadable(t0 + 60).is_some());
        assert!(l.add(top_up(1, t0 + 60, 7, 0xa2), t0 + 60).is_err());
        drop(held);
        assert_eq!(l.unreadable(t0 + 120), None);
        assert_eq!(l.total(a, t0 + 120), U256::from(100));
        l.add(top_up(1, t0 + 120, 7, 0xa3), t0 + 120).unwrap();
        let again = Ledger::open(Some(path.clone()), t0 + 180);
        assert_eq!(again.total(a, t0 + 180), U256::from(107));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
