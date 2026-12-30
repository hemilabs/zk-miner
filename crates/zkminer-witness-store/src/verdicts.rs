//! Persisted local verdicts (plan §15.2, §16): one small file per job under `<root>/verdicts/`, the
//! serde encoding of the fixed-shape [`VerdictRecord`] (no attacker strings, bounded size), dropped
//! when the job is deleted as terminal or once it expires.

use alloy_primitives::B256;
use zkminer_witness::verdict::{SkipReason, VerdictRecord};

use crate::error::{Defect, StoreError};
use crate::fsutil::{is_enoent, read_capped, Kind, ReadError};
use crate::layout::{parse_verdict_name, verdict_name};
use crate::store::{Inner, State, Store, Usage, MAX_SMALL_RECORD_BYTES};

/// A verdict file this release cannot read as a record, but that a later release could have
/// written (one of a shape this release does not know): a JSON object whose `expires_at` is a
/// number still ahead of `now_unix`. [`Store::expire_verdicts`] keeps it until then, so going back
/// to this release does not delete a later release's post-lock verdicts; it is not acted on here.
fn later_record_holds(bytes: &[u8], now_unix: u64) -> bool {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()
        .and_then(|v| v.get("expires_at")?.as_u64())
        .is_some_and(|t| t > now_unix)
}

impl Inner {
    /// Removes a job's verdict if present.
    pub(crate) fn drop_verdict(&self, st: &mut State, job_id: &B256) -> Result<bool, StoreError> {
        let verdicts = self.verdicts()?;
        Ok(self
            .remove_entry(st, &verdicts, &verdict_name(job_id), false, &mut |_| {})?
            .is_some())
    }
}

impl Store {
    /// Records (or replaces) a job's verdict, durably. Counted against the quota, except a
    /// post-lock failure's records ([`SkipReason::PostLockFailure`]: the verdict that keeps a job
    /// whose lock failed from being locked again, and the per-caller and per-device tallies): like
    /// pins, they protect stake, so only a full filesystem refuses them. They are few (one per
    /// released lock, caller and device class) and small.
    ///
    /// For the same reason a poisoned store still writes them (and [`Store::verdict`] reads
    /// them): otherwise the restart that clears the poison would reopen a store without the
    /// verdict, and the job could be locked again. The write is best effort there: a new file,
    /// fsynced and renamed as always, durable when its own fsyncs succeed. Every other verdict is
    /// refused on a poisoned store.
    pub fn put_verdict(&self, v: &VerdictRecord) -> Result<(), StoreError> {
        let inner = &self.inner;
        let post_lock = v.reason == SkipReason::PostLockFailure;
        if post_lock {
            inner.check_root()?;
        } else {
            inner.check_usable()?;
        }
        let json = serde_json::to_vec(v).expect("verdict serializes");
        debug_assert!(json.len() as u64 <= MAX_SMALL_RECORD_BYTES);
        let verdicts = inner.verdicts()?;
        let name = verdict_name(&v.job_id);
        let mut st = inner.state();
        let add = match verdicts.stat_opt(&name) {
            Ok(Some(s)) if s.kind == Kind::File => {
                Usage::new((json.len() as u64).saturating_sub(s.len), 0)
            }
            Ok(Some(_)) => return Err(StoreError::layout(&verdicts.child(&name))),
            Ok(None) => Usage::new(json.len() as u64, 1),
            Err(e) => return Err(StoreError::io(e, &verdicts.child(&name))),
        };
        if !post_lock {
            inner.admit(&st, add)?;
        }
        inner.write_atomic(&mut st, &verdicts, &name, &json, 0o600)
    }

    /// A job's verdict: `None` when there is none, [`StoreError::Corrupt`] when its file does not
    /// read back as a record for this job. Read on a poisoned store too, where post-lock verdicts
    /// are still written ([`Store::put_verdict`]): a post-lock tally read as nothing would be
    /// counted up from zero and written back.
    pub fn verdict(&self, job_id: B256) -> Result<Option<VerdictRecord>, StoreError> {
        let inner = &self.inner;
        inner.check_root()?;
        let verdicts = inner.verdicts()?;
        let name = verdict_name(&job_id);
        let p = verdicts.child(&name);
        let bytes = match read_capped(&verdicts, &name, MAX_SMALL_RECORD_BYTES) {
            Ok(b) => b,
            Err(ReadError::Io(e)) if is_enoent(&e) => return Ok(None),
            Err(ReadError::Io(e)) => return Err(StoreError::io(e, &p)),
            Err(ReadError::TooLarge) => return Err(StoreError::corrupt(Defect::TooLarge, &p)),
            Err(ReadError::NotRegular) => {
                return Err(StoreError::corrupt(Defect::NotRegularFile, &p))
            }
        };
        match serde_json::from_slice::<VerdictRecord>(&bytes) {
            Ok(v) if v.job_id == job_id => Ok(Some(v)),
            Ok(_) => Err(StoreError::corrupt(Defect::KeyMismatch, &p)),
            Err(_) => Err(StoreError::corrupt(Defect::Unparseable, &p)),
        }
    }

    /// Every verdict that reads back as a record for its job (an unreadable one is skipped:
    /// [`Store::expire_verdicts`] drops it). For a caller that keeps some verdicts until an event
    /// rather than a time (`expires_at = u64::MAX`) and must find them again.
    pub fn verdicts(&self) -> Result<Vec<VerdictRecord>, StoreError> {
        let inner = &self.inner;
        inner.check_usable()?;
        let verdicts = inner.verdicts()?;
        let mut out = Vec::new();
        for e in verdicts
            .entries()
            .map_err(|e| StoreError::io(e, verdicts.path()))?
        {
            let Some(name) = e.utf8() else { continue };
            let Some(job_id) = parse_verdict_name(name) else {
                continue;
            };
            match read_capped(&verdicts, name, MAX_SMALL_RECORD_BYTES) {
                Ok(b) => {
                    if let Ok(v) = serde_json::from_slice::<VerdictRecord>(&b) {
                        if v.job_id == job_id {
                            out.push(v);
                        }
                    }
                }
                Err(ReadError::Io(err)) if is_enoent(&err) => {}
                Err(ReadError::Io(err)) => return Err(StoreError::io(err, &verdicts.child(name))),
                Err(ReadError::TooLarge | ReadError::NotRegular) => {}
            }
        }
        Ok(out)
    }

    /// Drops every verdict with `expires_at <= now_unix`, and every verdict file that does not read
    /// back as a record for its job (a verdict is advisory; an unreadable one is worth nothing),
    /// except one that reads as a later release's record: a JSON object whose `expires_at` is still
    /// ahead ([`later_record_holds`]), which this release keeps (a reason it does not know already
    /// reads, as [`SkipReason::Unknown`]). Returns how many were dropped.
    pub fn expire_verdicts(&self, now_unix: u64) -> Result<usize, StoreError> {
        let inner = &self.inner;
        inner.check_usable()?;
        let verdicts = inner.verdicts()?;
        let mut st = inner.state();
        let mut dropped = 0;
        for e in verdicts
            .entries()
            .map_err(|e| StoreError::io(e, verdicts.path()))?
        {
            let Some(name) = e.utf8() else { continue };
            let Some(job_id) = parse_verdict_name(name) else {
                continue;
            };
            let keep = match read_capped(&verdicts, name, MAX_SMALL_RECORD_BYTES) {
                Ok(b) => match serde_json::from_slice::<VerdictRecord>(&b) {
                    Ok(v) => v.job_id == job_id && v.expires_at > now_unix,
                    Err(_) => later_record_holds(&b, now_unix),
                },
                Err(ReadError::Io(err)) if is_enoent(&err) => continue,
                Err(ReadError::Io(err)) => return Err(StoreError::io(err, &verdicts.child(name))),
                Err(ReadError::TooLarge | ReadError::NotRegular) => false,
            };
            // A directory planted under a verdict's name is a layout problem, not a verdict.
            if !keep
                && e.kind != Kind::Dir
                && inner
                    .remove_entry(&mut st, &verdicts, name, false, &mut |_| {})?
                    .is_some()
            {
                dropped += 1;
            }
        }
        Ok(dropped)
    }
}
