//! Eviction (plan §15.2: nothing before one full recovery scan; never a pinned bundle; lowest value
//! first) and terminal deletion (only on an authoritative terminal read, with no pin, re-checked
//! under the lock).

use std::collections::{HashMap, HashSet};

use alloy_primitives::{Address, B256};

use crate::error::{FullReason, Reject, StoreError, UnavailableKind};
use crate::fsutil::errc;
use crate::layout::{b256_name, elf_name, parse_pin_name, version_name};
use crate::store::{
    BundleKey, BundleMeta, BundleRef, Inner, PinStatus, State, Store, TerminalProof, Usage,
    VersionInfo,
};

/// What [`Store::evict_to`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvictReport {
    pub evicted: Vec<BundleRef>,
    pub elfs_removed: Vec<B256>,
    /// Versions this pass could not remove because something else held them (on Windows a file
    /// below the version's directory open by name elsewhere, such as a backup agent or a scanner,
    /// refuses its rename): skipped, and tried after every other candidate in later passes.
    pub busy: Vec<BundleRef>,
    pub freed: Usage,
    /// [`Store::headroom`] afterwards.
    pub headroom: u64,
    /// `headroom >= target_free_bytes`, and the inode quota has room for one more bundle.
    pub reached: bool,
}

/// How many removals one eviction pass skips because something else holds the entry before it
/// stops: each refusal costs the rename's retry (about a second on Windows) under the store lock.
const MAX_BUSY_SKIPS: usize = 3;

/// A removal refused before anything changed because something else holds the entry: the rename
/// into `tmp/`, or the walk below the entry that sizes it, failed with `EACCES` or `EBUSY` (on
/// Windows after the rename's own retry).
fn refused_as_busy(e: &StoreError) -> bool {
    matches!(
        e,
        StoreError::Unavailable {
            kind: UnavailableKind::Io {
                errno: Some(errc::EACCES | errc::EBUSY)
            },
            ..
        }
    )
}

/// Unprotected versions of jobs not spared, in eviction order: lowest `value_fn` first (ties: the
/// older block, then the lower reference), and those whose removal an earlier pass found held
/// (`busy`) after all the others.
fn rank(
    metas: &[BundleMeta],
    spared: &HashSet<B256>,
    busy: &HashSet<BundleRef>,
    value_fn: &dyn Fn(&BundleMeta) -> u64,
) -> Vec<BundleRef> {
    let mut ranked: Vec<(bool, u64, u64, BundleRef)> = metas
        .iter()
        .filter(|m| !m.protected() && !spared.contains(&m.bundle.job_id))
        .map(|m| {
            (
                busy.contains(&m.bundle),
                value_fn(m),
                m.record.as_ref().map_or(0, |s| s.created_at_block),
                m.bundle,
            )
        })
        .collect();
    ranked.sort();
    ranked.into_iter().map(|(.., r)| r).collect()
}

/// One eviction pass: its report so far, and the removals it skipped because something else held
/// the entry.
struct Pass {
    report: EvictReport,
    before: Usage,
    skips: usize,
    /// The first skipped removal's error: the pass's answer when it frees nothing.
    first_busy: Option<StoreError>,
}

impl Pass {
    fn new(st: &State) -> Pass {
        Pass {
            report: EvictReport::default(),
            before: st.total(),
            skips: 0,
            first_busy: None,
        }
    }

    /// The pass has skipped as many held entries as it may: it tries nothing more.
    fn stopped(&self) -> bool {
        self.skips >= MAX_BUSY_SKIPS
    }

    fn skip(&mut self, e: StoreError) {
        self.skips += 1;
        if self.first_busy.is_none() {
            self.first_busy = Some(e);
        }
    }

    /// The report, or the first busy refusal when the pass freed nothing and fell short: as before
    /// skipping existed, a pass that something else blocks altogether fails, naming the entry.
    fn end(
        mut self,
        inner: &Inner,
        st: &mut State,
        target_free_bytes: u64,
    ) -> Result<EvictReport, StoreError> {
        let after = st.total();
        self.report.freed = Usage::new(
            self.before.bytes.saturating_sub(after.bytes),
            self.before.inodes.saturating_sub(after.inodes),
        );
        self.report.headroom = inner.headroom(st)?;
        self.report.reached =
            self.report.headroom >= target_free_bytes && !inner.short_of_inodes(st);
        st.forget_busy();
        match self.first_busy {
            Some(e)
                if !self.report.reached
                    && self.report.evicted.is_empty()
                    && self.report.elfs_removed.is_empty() =>
            {
                Err(e)
            }
            _ => Ok(self.report),
        }
    }
}

/// What [`Store::delete_job`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeleteReport {
    pub versions_removed: usize,
    pub freed: Usage,
    pub elfs_removed: Vec<B256>,
    pub verdict_removed: bool,
}

fn job_range(job_id: B256) -> std::ops::RangeInclusive<BundleRef> {
    let lo = BundleRef {
        job_id,
        descriptor_hash: B256::ZERO,
        prover: Address::ZERO,
        version: 0,
    };
    let hi = BundleRef {
        job_id,
        descriptor_hash: B256::repeat_byte(0xff),
        prover: Address::repeat_byte(0xff),
        version: u32::MAX,
    };
    lo..=hi
}

impl Inner {
    /// Removes one indexed version: its index entry goes the moment the rename into `tmp/`
    /// succeeds, and a version already gone from disk is dropped from the index as removed. Returns
    /// its index entry and whether this call removed it.
    fn remove_version(
        &self,
        st: &mut State,
        r: &BundleRef,
    ) -> Result<(Option<VersionInfo>, bool), StoreError> {
        let key_dir = match self.open_key(&r.key()) {
            Ok(d) => d,
            Err(StoreError::Missing { .. }) => return Ok((st.index_remove(r), false)),
            Err(e) => return Err(e),
        };
        let mut info = None;
        let removed =
            self.remove_entry(st, &key_dir, &version_name(r.version), true, &mut |st| {
                info = st.index_remove(r);
            })?;
        if removed.is_none() {
            info = st.index_remove(r);
        }
        Ok((info, removed.is_some()))
    }

    /// Evicts `r` if it is still indexed and unprotected (re-checked under the lock), then (with
    /// `collect`) the ELF it leaves unreferenced. A removal something else refused before anything
    /// changed is skipped and remembered ([`State::busy_versions`]).
    fn evict_one(
        &self,
        st: &mut State,
        r: &BundleRef,
        pass: &mut Pass,
        collect: bool,
    ) -> Result<(), StoreError> {
        let Some(info) = st.versions.get(r) else {
            return Ok(());
        };
        if st.meta(r, info).protected() || st.spared.contains(&r.job_id) {
            return Ok(());
        }
        let (info, removed) = match self.remove_version(st, r) {
            Ok(v) => v,
            Err(e) if refused_as_busy(&e) && st.versions.contains_key(r) => {
                st.busy_versions.insert(*r);
                pass.report.busy.push(*r);
                pass.skip(e);
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        st.busy_versions.remove(r);
        self.prune_empty(st, &r.key())?;
        if removed {
            pass.report.evicted.push(*r);
        }
        if let Some(Ok(s)) = info.map(|i| i.record).filter(|_| collect) {
            self.collect_elfs_in(st, &[s.image_id], pass)?;
        }
        Ok(())
    }

    /// Makes room in `caller`'s share (`[retention] per_caller_bytes`) for a new version of `key` of
    /// `room` bytes: evicts `caller`'s own versions, in the order `order` gives (asked only when
    /// needed), until they and the new one fit. `Ok(true)` when they do, or when no share applies:
    /// no cap set, or a key that is pinned (its new version is protected at once) or of a spared
    /// job. `Ok(false)` when they cannot: the new version alone is over the share, eviction is not
    /// enabled yet, or what holds the share is protected or held open by something else.
    fn keep_caller_share(
        &self,
        st: &mut State,
        key: &BundleKey,
        caller: Address,
        room: u64,
        order: impl FnOnce(&State) -> Vec<BundleRef>,
        collect: bool,
    ) -> Result<bool, StoreError> {
        let Some(cap) = st.caller_cap else {
            return Ok(true);
        };
        if st.pin_status(key) != PinStatus::Unpinned || st.spared.contains(&key.job_id) {
            return Ok(true);
        }
        let fits = |st: &State| st.caller_bytes(caller).saturating_add(room) <= cap;
        if fits(st) {
            return Ok(true);
        }
        if room > cap || !st.scan_complete {
            return Ok(false);
        }
        let order = order(st);
        let mut pass = Pass::new(st);
        for r in &order {
            if fits(st) || pass.stopped() {
                break;
            }
            let of_caller = st
                .versions
                .get(r)
                .is_some_and(|i| i.record.as_ref().is_ok_and(|s| s.caller == caller));
            if of_caller {
                self.evict_one(st, r, &mut pass, collect)?;
            }
        }
        Ok(fits(st))
    }

    /// The share check of a version about to be published (`finish`, under the store lock, which
    /// learns the caller from the record): evicts the caller's own versions, oldest block first,
    /// leaving their ELFs to a later pass, and refuses with [`FullReason::CallerQuota`] when that
    /// cannot make room.
    pub(crate) fn keep_share_at_publish(
        &self,
        st: &mut State,
        key: &BundleKey,
        caller: Address,
        bytes: u64,
    ) -> Result<(), StoreError> {
        let oldest_first = |st: &State| {
            let by_block = |m: &BundleMeta| m.record.as_ref().map_or(0, |s| s.created_at_block);
            rank(&st.metas(), &st.spared, &st.busy_versions, &by_block)
        };
        if self.keep_caller_share(st, key, caller, bytes, oldest_first, false)? {
            Ok(())
        } else {
            Err(StoreError::RetentionFull(FullReason::CallerQuota))
        }
    }

    /// [`Inner::collect_elfs`] within an eviction pass: an ELF whose removal something else holds
    /// up is skipped and remembered ([`State::busy_elfs`]); unreferenced, it costs nothing but its
    /// space until a later pass removes it.
    fn collect_elfs_in(
        &self,
        st: &mut State,
        candidates: &[B256],
        pass: &mut Pass,
    ) -> Result<(), StoreError> {
        let mut elfs = None;
        for id in candidates {
            if pass.stopped() {
                break;
            }
            if !st.elf_collectable(id) {
                continue;
            }
            let dir = match &elfs {
                Some(d) => d,
                None => elfs.insert(self.elfs()?),
            };
            let mut renamed = false;
            match self.remove_entry(st, dir, &elf_name(id), false, &mut |_| renamed = true) {
                Ok(removed) => {
                    st.busy_elfs.remove(id);
                    if removed.is_some() {
                        pass.report.elfs_removed.push(*id);
                    }
                }
                Err(e) if !renamed && refused_as_busy(&e) => {
                    st.busy_elfs.insert(*id);
                    pass.skip(e);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

impl Store {
    /// Enables eviction. Call once this process has completed its full recovery scan.
    pub fn mark_recovery_scan_complete(&self) {
        self.inner.state().scan_complete = true;
    }

    pub fn recovery_scan_complete(&self) -> bool {
        self.inner.state().scan_complete
    }

    /// Replaces the set of jobs whose versions eviction leaves alone, pinned or not: jobs the
    /// caller's recovery could not yet decide about (a lock of ours it could not read), which may be
    /// held locks whose pin was lost. Everything else follows the usual rules.
    pub fn spare_jobs(&self, jobs: impl IntoIterator<Item = B256>) {
        self.inner.state().spared = jobs.into_iter().collect();
    }

    /// Frees space until [`Store::headroom`] reaches `target_free_bytes` and the inode quota has room
    /// for one more bundle's entries (a store over a lowered `quota_inodes` is evicted back under
    /// it, whatever its bytes): first ELFs nothing
    /// references or holds, then unprotected versions in ascending `value_fn` order (ties: older
    /// block, then lower version). Never a pinned version, never the latest version of a pinned
    /// key, never any version of a key whose pin is unreadable or unknown, never a version of a
    /// spared job ([`Store::spare_jobs`]); protection is re-checked under the lock before each
    /// removal, so a pin taken while `value_fn` ran is honoured.
    /// `value_fn` runs without the store lock held. [`StoreError::EvictionDisabled`] until
    /// [`Store::mark_recovery_scan_complete`].
    ///
    /// A version is renamed into `tmp/` and dropped from the index at once, its old parent is
    /// fsynced, and only then is it deleted. One already gone from disk is dropped from the index
    /// and not reported as evicted. A version behind a symlink is never followed:
    /// [`crate::UnavailableKind::BadLayout`].
    ///
    /// A version or ELF whose removal something else refuses before anything changed (Windows
    /// refuses to rename a directory while a file below it is open by name elsewhere, such as by a
    /// backup agent or a scanner, and a file opened without delete sharing) is skipped
    /// ([`EvictReport::busy`]) and the pass goes on with the next candidate; later passes try such
    /// a version after every other one, and such an ELF only once room is still short. A pass
    /// skips at most three (each refusal costs the rename's retry, about a second, under the store
    /// lock), and fails with the first refusal only when it freed nothing and fell short.
    pub fn evict_to(
        &self,
        target_free_bytes: u64,
        value_fn: &dyn Fn(&BundleMeta) -> u64,
    ) -> Result<EvictReport, StoreError> {
        let inner = &self.inner;
        inner.check_usable()?;
        let (metas, spared, busy) = {
            let st = inner.state();
            if !st.scan_complete {
                return Err(StoreError::EvictionDisabled);
            }
            let headroom = inner.headroom(&st)?;
            if headroom >= target_free_bytes && !inner.short_of_inodes(&st) {
                return Ok(EvictReport {
                    headroom,
                    reached: true,
                    ..Default::default()
                });
            }
            (st.metas(), st.spared.clone(), st.busy_versions.clone())
        };
        let ranked = rank(&metas, &spared, &busy, value_fn);

        let mut st = inner.state();
        inner.check_usable()?;
        let mut pass = Pass::new(&st);
        let short = |st: &State| {
            inner
                .headroom(st)
                .map(|h| h < target_free_bytes || inner.short_of_inodes(st))
        };
        let (held_before, ids): (Vec<B256>, Vec<B256>) = inner
            .elf_ids()?
            .into_iter()
            .partition(|id| st.busy_elfs.contains(id));
        inner.collect_elfs_in(&mut st, &ids, &mut pass)?;
        for r in &ranked {
            if !short(&st)? || pass.stopped() {
                break;
            }
            inner.evict_one(&mut st, r, &mut pass, true)?;
        }
        if short(&st)? {
            inner.collect_elfs_in(&mut st, &held_before, &mut pass)?;
        }
        pass.end(inner, &mut st, target_free_bytes)
    }

    /// Sets each caller's share of the store (`[retention] per_caller_bytes`, plan §15.2): the most
    /// bytes the cached versions of one caller (the requester a bundle's record names) may hold.
    /// Only versions eviction may take count: pinned versions (held locks) and the jobs eviction
    /// spares never do. A version whose publication would put its caller past the share first
    /// evicts that caller's own cached versions, oldest first ([`crate::BundleWriter::finish`]), or
    /// [`Store::begin_caller_bundle`] does so, lowest value first, before anything else is evicted
    /// for it; when that cannot make room it is refused with [`FullReason::CallerQuota`] (nothing
    /// is published). Until this is called there is no per-caller share.
    pub fn set_per_caller_bytes(&self, bytes: u64) {
        self.inner.state().caller_cap = Some(bytes);
    }

    /// Evicts `caller`'s own versions, lowest `value_fn` first, until its share has `room` for a
    /// new version of `key`, before [`Store::begin_caller_bundle`] evicts anything else. Best
    /// effort: when its share cannot be made here, [`crate::BundleWriter::finish`] decides with the
    /// version's real size.
    pub(crate) fn make_caller_room(
        &self,
        key: &BundleKey,
        caller: Address,
        room: u64,
        value_fn: &dyn Fn(&BundleMeta) -> u64,
    ) -> Result<(), StoreError> {
        let inner = &self.inner;
        inner.check_usable()?;
        let (metas, spared, busy) = {
            let st = inner.state();
            match st.caller_cap {
                Some(cap)
                    if room <= cap
                        && st.scan_complete
                        && st.caller_bytes(caller).saturating_add(room) > cap => {}
                _ => return Ok(()),
            }
            let metas: Vec<BundleMeta> = st
                .metas()
                .into_iter()
                .filter(|m| m.caller() == Some(caller))
                .collect();
            (metas, st.spared.clone(), st.busy_versions.clone())
        };
        let order = rank(&metas, &spared, &busy, value_fn);
        let mut st = inner.state();
        inner.check_usable()?;
        inner
            .keep_caller_share(&mut st, key, caller, room, |_| order, true)
            .map(drop)
    }

    /// Bytes of retained versions per `BundleV1.caller` (readable versions, pinned or not; the
    /// share [`Store::set_per_caller_bytes`] keeps counts only the versions eviction may take).
    pub fn bytes_by_caller(&self) -> HashMap<Address, u64> {
        let st = self.inner.state();
        let mut m: HashMap<Address, u64> = HashMap::new();
        for info in st.versions.values() {
            if let Ok(s) = &info.record {
                *m.entry(s.caller).or_default() += info.usage.bytes;
            }
        }
        m
    }

    /// Deletes every version of a job, drops the ELF references they held (collecting ELFs left
    /// unreferenced and unheld), and drops the job's verdict.
    ///
    /// `terminal` is the caller's assertion of an authoritative read showing the job terminal.
    /// Refused with [`StoreError::Pinned`] while any (descriptor, prover) of the job is pinned,
    /// readable or not; the pins are re-checked in memory and on disk under the store's lock, so a
    /// concurrent [`Store::pin`] either lands first (and the delete is refused) or finds the
    /// bundle gone ([`StoreError::Missing`]). A [`crate::BundleWriter`] still streaming for the job
    /// publishes afterwards as a new, unpinned version: a cache entry that eviction or a later
    /// delete removes. The job directory is renamed into `tmp/` (its index entries dropped at once),
    /// its parent fsynced, then deleted; a symlink there is never followed
    /// ([`crate::UnavailableKind::BadLayout`]).
    pub fn delete_job(
        &self,
        job_id: B256,
        terminal: &TerminalProof,
    ) -> Result<DeleteReport, StoreError> {
        if terminal.job_id != job_id {
            return Err(StoreError::Rejected(Reject::TerminalJobMismatch));
        }
        let inner = &self.inner;
        inner.check_usable()?;
        let pins = inner.pins_area()?;
        let bundles = inner.bundles()?;
        let mut st = inner.state();
        let mut pinned: Vec<BundleKey> = st
            .pins
            .keys()
            .filter(|k| k.job_id == job_id)
            .copied()
            .collect();
        let prefix = format!("{}.", b256_name(&job_id));
        for e in pins.entries().map_err(|e| StoreError::io(e, pins.path()))? {
            let Some(n) = e.utf8().filter(|n| n.starts_with(&prefix)) else {
                continue;
            };
            // A pin file of this job that does not even parse still blocks the delete.
            let k = parse_pin_name(n).unwrap_or(BundleKey::new(job_id, B256::ZERO, Address::ZERO));
            if !pinned.contains(&k) {
                pinned.push(k);
            }
        }
        if !pinned.is_empty() {
            return Err(StoreError::Pinned(pinned));
        }

        let mut report = DeleteReport::default();
        let mut image_ids = Vec::new();
        let mut drop_index = |st: &mut State| {
            let refs: Vec<BundleRef> = st
                .versions
                .range(job_range(job_id))
                .map(|(r, _)| *r)
                .collect();
            for r in refs {
                if let Some(info) = st.index_remove(&r) {
                    report.versions_removed += 1;
                    if let Ok(s) = info.record {
                        image_ids.push(s.image_id);
                    }
                }
            }
        };
        let freed = inner.remove_entry(
            &mut st,
            &bundles,
            &b256_name(&job_id),
            true,
            &mut drop_index,
        )?;
        if freed.is_none() {
            drop_index(&mut st);
        }
        report.freed = freed.unwrap_or_default();
        report.elfs_removed = inner.collect_elfs(&mut st, &image_ids)?;
        report.verdict_removed = inner.drop_verdict(&mut st, &job_id)?;
        Ok(report)
    }
}
