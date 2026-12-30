//! F1, F5, F8: what an fsync or rename failure leaves, and the order of removal.

use super::common::*;
use super::{poisoned, unavailable};
use crate::faults::{self, Op};
use crate::fsutil::errc;
use crate::*;

fn key_sub(r: &BundleRef) -> String {
    format!(
        "{}/{}",
        hex::encode(r.descriptor_hash),
        hex::encode(r.prover)
    )
}

fn terminal(job_id: alloy_primitives::B256) -> TerminalProof {
    TerminalProof {
        job_id,
        state: TerminalState::Fulfilled,
        read_at_block: 1,
    }
}

/// Every public call on a poisoned store is refused, and none of them touches the disk, except the
/// verified reads of a version a readable pin names (`pinned_readable`): a held lock is proven from
/// them while the store waits for a restart. Verdicts are read (and post-lock ones written: see
/// `a_poisoned_store_still_keeps_post_lock_verdicts`); any other verdict is refused.
fn assert_all_refused(
    s: &Store,
    f: &faults::Faults,
    r: &BundleRef,
    rec: &zkminer_witness::bundle::PinRecord,
    pinned_readable: bool,
) {
    f.trace(true);
    poisoned(s.latest(r.job_id, r.descriptor_hash, r.prover));
    poisoned(s.versions(r.job_id, r.descriptor_hash, r.prover));
    if pinned_readable {
        let b = s.read(r, &desc_hash).unwrap();
        s.open_w(r).unwrap();
        s.w_path(r).unwrap();
        let (v, elf_bytes) = s.verify_with_elf(r, &desc_hash, &image_id).unwrap();
        assert_eq!(v, b);
        assert_eq!(s.open_bundle_elf(&b, &image_id).unwrap(), elf_bytes);
        // Another version of the key is not what the pin names: refused.
        poisoned(s.read(&r.key().at(r.version + 1000), &desc_hash));
    } else {
        poisoned(s.read(r, &desc_hash));
        poisoned(s.open_w(r));
        poisoned(s.w_path(r));
        poisoned(s.verify(r, &desc_hash, &image_id));
    }
    poisoned(s.pin_record(r, 1));
    poisoned(s.pin(rec));
    poisoned(s.unpin(r.job_id, r.descriptor_hash, r.prover));
    poisoned(s.scan());
    poisoned(s.headroom());
    poisoned(s.recount_usage());
    poisoned(s.begin_bundle(r.job_id, r.descriptor_hash, r.prover, 10));
    poisoned(s.begin_version_from(r));
    poisoned(s.evict_to(u64::MAX, &|_| 0));
    poisoned(s.delete_job(r.job_id, &terminal(r.job_id)));
    poisoned(s.put_elf(sha256(&elf(1)), &elf(1), &image_id));
    poisoned(s.hold_elf(sha256(&elf(1))));
    poisoned(s.open_elf(sha256(&elf(1)), &image_id));
    assert_eq!(s.verdict(r.job_id).unwrap(), None);
    poisoned(s.put_verdict(&zkminer_witness::verdict::VerdictRecord {
        job_id: r.job_id,
        reason: zkminer_witness::verdict::SkipReason::HostInternal,
        attempts: 1,
        recorded_at: 1,
        expires_at: 2,
        wasmtime_version: None,
        count_of: None,
        simulation_failures: 0,
        backoff_verdicts: 0,
    }));
    poisoned(s.expire_verdicts(0));
    assert!(s.is_poisoned());
    assert_eq!(
        f.take_mutations(),
        Vec::<String>::new(),
        "a poisoned store changes nothing"
    );
    f.trace(false);
}

/// F1: the key directory's fsync fails after the publishing rename. The version is taken back
/// out of view and never indexed, the store is poisoned, and a reopen finds no trace of it.
#[test]
fn a_publish_whose_final_fsync_fails_is_rolled_back_and_poisons() {
    let d = tmpdir();
    let s = open(d.path());
    let spec = Spec::new(job(1));
    let w = witness(1, 10_000);
    let b = spec.bundle(&w);
    let old = put_and_publish(&s, &spec, &w);
    let rec = pin_rec(&s, &old);
    s.pin(&rec).unwrap();

    let f = faults::install();
    f.fail(Op::Fsync, &key_sub(&old), errc::EIO, 0, 1);
    let mut wr = s
        .begin_bundle(b.job_id, b.descriptor_hash, b.prover, 1 << 20)
        .unwrap();
    wr.write_w(&w).unwrap();
    let v = wr.version();
    let e = wr.finish(&at(&b, v), &desc_hash).unwrap_err();
    assert_eq!(unavailable(e), UnavailableKind::Eio);
    let new = old.key().at(v);
    assert!(!vdir(d.path(), &new).exists(), "renamed back out of view");
    assert!(
        !s.inner.state().versions.contains_key(&new),
        "never indexed"
    );
    assert_eq!(tmp_entries(d.path()), 0, "the writer removed it");
    assert_all_refused(&s, &f, &old, &rec, true);
    drop(f);
    drop(s);

    let s = open(d.path());
    assert_eq!(
        s.versions(old.job_id, old.descriptor_hash, old.prover)
            .unwrap(),
        vec![old.version]
    );
    s.verify(&old, &desc_hash, &image_id).unwrap();
    assert_eq!(s.pins(), vec![rec]);
    let again = publish(&s, &b, &w, 1000).unwrap();
    assert!(again.version > v, "the number is never reused");
    assert_accounting(&s);
}

/// F1 (b, c, d): `pins/`'s fsync fails after the rename. The store is poisoned, the key's pin is
/// unknown (every version protected), and neither a retried pin nor a scan can make it look
/// durable; after a reopen the pin read back from disk protects the version.
#[test]
fn a_pin_whose_directory_fsync_fails_poisons_and_protects() {
    let d = tmpdir();
    let s = open(d.path());
    let r = put_and_publish(&s, &Spec::new(job(2)), &witness(2, 5000));
    let rec = pin_rec(&s, &r);
    s.mark_recovery_scan_complete();

    let f = faults::install();
    f.fail(Op::Fsync, "/pins", errc::EIO, 0, 1);
    assert_eq!(unavailable(s.pin(&rec).unwrap_err()), UnavailableKind::Eio);
    assert!(pin_file(d.path(), &r).exists(), "the rename happened");
    assert_eq!(s.pin_status(&r.key()), PinStatus::Unreadable);
    assert_eq!(s.unreadable_pins(), vec![r.key()]);
    // F1c/F1d: the retry, the scan that would reload the pin, and the retry after it.
    f.trace(true);
    poisoned(s.pin(&rec));
    poisoned(s.scan());
    poisoned(s.pin(&rec));
    assert_eq!(f.take_mutations(), Vec::<String>::new());
    assert_all_refused(&s, &f, &r, &rec, false);
    drop(f);
    drop(s);

    let s = open(d.path());
    assert_eq!(s.pins(), vec![rec.clone()]);
    s.scan().unwrap();
    s.mark_recovery_scan_complete();
    assert!(s.evict_to(u64::MAX, &|_| 0).unwrap().evicted.is_empty());
    s.verify(&r, &desc_hash, &image_id).unwrap();
}

/// A held lock's re-pin (its lock block recorded in its pin) whose `pins/` fsync fails poisons the
/// store. The pin it replaced is the last durable one for the key, and what a crash leaves is it or
/// the new one (both name the same published version): it stays readable, so the lock is still
/// proven from its version while the store waits for a restart, and every version of the key stays
/// protected.
#[test]
fn a_failed_re_pin_keeps_the_last_durable_pin_readable() {
    let d = tmpdir();
    let s = open(d.path());
    let r = put_and_publish(&s, &Spec::new(job(7)), &witness(7, 4000));
    let first = pin_rec(&s, &r);
    s.pin(&first).unwrap();
    let mut again = first.clone();
    again.lock_block = 77;
    again.reopen_count = Some(1);

    let f = faults::install();
    f.fail(Op::Fsync, "/pins", errc::EIO, 0, 1);
    assert_eq!(
        unavailable(s.pin(&again).unwrap_err()),
        UnavailableKind::Eio
    );
    assert!(s.is_poisoned());
    assert_eq!(
        s.pin_status(&r.key()),
        PinStatus::Unreadable,
        "every version protected"
    );
    assert_eq!(s.unreadable_pins(), vec![r.key()]);
    assert_eq!(
        s.pins(),
        vec![first.clone()],
        "the last durable pin stays readable"
    );
    assert_all_refused(&s, &f, &r, &again, true);
    drop(f);
    drop(s);
    let s = open(d.path());
    assert_eq!(s.pins(), vec![again], "the new pin had reached the disk");
    s.verify(&r, &desc_hash, &image_id).unwrap();
}

/// A re-pin to a new version that fails before its rename leaves the old pin on disk: it stays
/// readable (its version served), and the key is protected until a pin or a scan settles it.
#[test]
fn a_re_pin_to_a_new_version_that_fails_keeps_the_old_pin_readable() {
    let d = tmpdir();
    let s = open(d.path());
    let spec = Spec::new(job(8));
    let r1 = put_and_publish(&s, &spec, &witness(8, 3000));
    let rec1 = pin_rec(&s, &r1);
    s.pin(&rec1).unwrap();
    let r2 = put_and_publish(&s, &spec, &witness(9, 3000));
    let f = faults::install();
    f.fail(Op::Write, ".part", errc::ENOSPC, 0, 1);
    assert!(s.pin(&pin_rec(&s, &r2)).is_err());
    drop(f);
    assert!(!s.is_poisoned());
    assert_eq!(s.pins(), vec![rec1.clone()]);
    assert_eq!(s.pin_status(&r1.key()), PinStatus::Unreadable);
    s.verify(&r1, &desc_hash, &image_id).unwrap();
    s.mark_recovery_scan_complete();
    assert!(
        s.evict_to(u64::MAX, &|_| 0).unwrap().evicted.is_empty(),
        "both versions protected"
    );
    // An unpin that fails keeps it too.
    let f = faults::install();
    f.fail(Op::Fsync, "/pins", errc::EIO, 0, 1);
    assert!(s.unpin(r1.job_id, r1.descriptor_hash, r1.prover).is_err());
    assert_eq!(s.pins(), vec![rec1]);
    drop(f);
}

/// A pin whose write fails before anything is visible does not poison, but its key is protected
/// until the pin succeeds or a scan reads the old state back.
#[test]
fn a_pin_that_fails_before_its_rename_protects_without_poisoning() {
    let d = tmpdir();
    let s = open(d.path());
    let spec = Spec::new(job(3));
    let r1 = put_and_publish(&s, &spec, &witness(3, 3000));
    let rec1 = pin_rec(&s, &r1);
    s.pin(&rec1).unwrap();
    let r2 = put_and_publish(&s, &spec, &witness(4, 3000));
    let r3 = put_and_publish(&s, &spec, &witness(5, 3000));
    let rec2 = pin_rec(&s, &r2);
    s.mark_recovery_scan_complete();

    let f = faults::install();
    f.fail(Op::Write, ".part", errc::ENOSPC, 0, 1);
    assert!(matches!(
        s.pin(&rec2).unwrap_err(),
        StoreError::RetentionFull(FullReason::Filesystem)
    ));
    assert!(!s.is_poisoned());
    assert_eq!(s.pin_status(&r1.key()), PinStatus::Unreadable);
    // Unknown protects every version of the key, r1 included (the old pin is still on disk).
    let rep = s.evict_to(u64::MAX, &|_| 0).unwrap();
    assert!(rep.evicted.is_empty());
    // A scan reads the old, still-valid pin back.
    s.scan().unwrap();
    assert_eq!(
        s.pin_status(&r1.key()),
        PinStatus::Pinned {
            version: r1.version
        }
    );
    // The retry writes it (the earlier temp file and its fd were abandoned, never re-fsynced).
    f.trace(true);
    s.pin(&rec2).unwrap();
    assert!(f
        .take_mutations()
        .iter()
        .any(|m| m.starts_with("Fsync") && m.ends_with("/pins")));
    assert_eq!(s.pins(), vec![rec2]);
    let rep = s.evict_to(u64::MAX, &|_| 0).unwrap();
    assert_eq!(rep.evicted, vec![r1], "r2 pinned, r3 its latest");
    let _ = r3;
}

/// An identical pin is skipped only when this `Store` wrote and fsynced it; one read back from
/// disk is rewritten.
#[test]
fn an_identical_pin_is_skipped_only_when_written_here() {
    let d = tmpdir();
    let s = open(d.path());
    let r = put_and_publish(&s, &Spec::new(job(4)), &witness(4, 1000));
    let rec = pin_rec(&s, &r);
    let f = faults::install();
    f.trace(true);
    s.pin(&rec).unwrap();
    assert!(f
        .take_mutations()
        .iter()
        .any(|m| m.starts_with("Fsync") && m.ends_with("/pins")));
    s.pin(&rec).unwrap();
    assert_eq!(
        f.take_mutations(),
        Vec::<String>::new(),
        "written and fsynced here: nothing to do"
    );
    // A scan reloads the pin from disk: no longer known durable by this store.
    s.scan().unwrap();
    s.pin(&rec).unwrap();
    assert!(f
        .take_mutations()
        .iter()
        .any(|m| m.starts_with("Fsync") && m.ends_with("/pins")));
    drop(s);
    let s = open(d.path());
    s.pin(&rec).unwrap();
    assert!(
        f.take_mutations()
            .iter()
            .any(|m| m.starts_with("Fsync") && m.ends_with("/pins")),
        "after a reopen"
    );
}

/// A post-lock failure's verdict keeps a job whose witness lock failed from being locked again, and
/// the miner records it before it releases the lock. On a poisoned store it was refused, and the
/// restart that clears the poison reopened a store without it: the job could be locked again. A
/// poisoned store now still writes (best effort) and reads post-lock verdicts and tallies (a tally
/// read as nothing would be counted up from zero), and refuses every other verdict as before.
#[test]
fn a_poisoned_store_still_keeps_post_lock_verdicts() {
    use zkminer_witness::verdict::{SkipReason, VerdictRecord};
    let d = tmpdir();
    let s = open(d.path());
    let r = put_and_publish(&s, &Spec::new(job(0x33)), &witness(3, 2000));
    let f = faults::install();
    f.fail(Op::Fsync, "/pins", errc::EIO, 0, 1);
    assert!(s.pin(&pin_rec(&s, &r)).is_err());
    drop(f);
    assert!(s.is_poisoned());
    let mk = |reason, attempts| VerdictRecord {
        job_id: r.job_id,
        reason,
        attempts,
        recorded_at: 1,
        expires_at: u64::MAX,
        wasmtime_version: None,
        count_of: None,
        simulation_failures: 0,
        backoff_verdicts: 0,
    };
    poisoned(s.put_verdict(&mk(SkipReason::HostInternal, 1)));
    s.put_verdict(&mk(SkipReason::PostLockFailure, 1)).unwrap();
    assert_eq!(
        s.verdict(r.job_id).unwrap(),
        Some(mk(SkipReason::PostLockFailure, 1))
    );
    s.put_verdict(&mk(SkipReason::PostLockFailure, 2)).unwrap();
    drop(s);
    let s = open(d.path());
    assert!(!s.is_poisoned());
    assert_eq!(
        s.verdict(r.job_id).unwrap(),
        Some(mk(SkipReason::PostLockFailure, 2)),
        "it survived the restart"
    );
    assert_accounting(&s);
}

/// An unpin whose directory fsync fails leaves the key unknown and poisons.
#[test]
fn an_unpin_whose_fsync_fails_poisons_and_protects() {
    let d = tmpdir();
    let s = open(d.path());
    let r = put_and_publish(&s, &Spec::new(job(5)), &witness(5, 1000));
    s.pin(&pin_rec(&s, &r)).unwrap();
    let f = faults::install();
    f.fail(Op::Fsync, "/pins", errc::EIO, 0, 1);
    assert_eq!(
        unavailable(s.unpin(r.job_id, r.descriptor_hash, r.prover).unwrap_err()),
        UnavailableKind::Eio
    );
    assert!(s.is_poisoned());
    assert_eq!(s.pin_status(&r.key()), PinStatus::Unreadable);
}

/// F5: eviction renames the version into `tmp/`, fsyncs the old parent, and only then deletes the
/// contents.
#[test]
fn removal_fsyncs_the_old_parent_before_deleting() {
    let d = tmpdir();
    let s = open(d.path());
    let spec = Spec::new(job(6));
    let r1 = put_and_publish(&s, &spec, &witness(6, 5000));
    let _r2 = put_and_publish(&s, &spec, &witness(7, 5000));
    s.mark_recovery_scan_complete();
    let f = faults::install();
    f.trace(true);
    let target = s.headroom().unwrap() + 1;
    assert_eq!(
        s.evict_to(target, &|m| m.bundle.version as u64)
            .unwrap()
            .evicted,
        vec![r1]
    );
    let m = f.take_mutations();
    // The seam names paths with `/`.
    let key_dir = vdir(d.path(), &r1)
        .parent()
        .unwrap()
        .to_string_lossy()
        .replace('\\', "/");
    let pos = |pred: &dyn Fn(&String) -> bool| {
        m.iter().position(pred).unwrap_or_else(|| panic!("{m:#?}"))
    };
    let rename = pos(&|l| l.starts_with("Rename") && l.ends_with(&format!("/v{}", r1.version)));
    let fsync = pos(&|l| *l == format!("Fsync {key_dir}"));
    let unlink = pos(&|l| l.starts_with("Unlink") && l.contains(".del/"));
    assert!(rename < fsync && fsync < unlink, "{m:#?}");
}

/// F8: the parent's fsync fails after an eviction's rename: the index entry is already gone (it
/// went with the rename), the store is poisoned, and a reopen agrees.
#[test]
fn an_eviction_whose_fsync_fails_has_already_left_the_index() {
    let d = tmpdir();
    let s = open(d.path());
    let r1 = put_and_publish(&s, &Spec::new(job(30)), &witness(30, 3000));
    let r2 = put_and_publish(&s, &Spec::new(job(31)), &witness(31, 3000));
    s.mark_recovery_scan_complete();
    let f = faults::install();
    f.fail(Op::Fsync, &key_sub(&r1), errc::EIO, 0, 1);
    let e = s
        .evict_to(u64::MAX, &|m| m.bundle.version as u64)
        .unwrap_err();
    assert_eq!(unavailable(e), UnavailableKind::Eio);
    assert!(s.is_poisoned());
    let st = s.inner.state();
    assert!(!st.versions.contains_key(&r1) && st.versions.contains_key(&r2));
    drop(st);
    drop(f);
    drop(s);
    let s = open(d.path());
    assert_eq!(
        s.open_report().tmp_entries_removed,
        1,
        "the renamed version, never deleted"
    );
    assert!(s.read(&r1, &desc_hash).unwrap_err().is_missing());
    s.verify(&r2, &desc_hash, &image_id).unwrap();
    assert_accounting(&s);
}

/// Eviction skips a version whose removal something else refuses before anything changes (on
/// Windows a file below it open by name elsewhere: the rename fails `EBUSY` or `EACCES` after its
/// retry), evicts the next one instead, and tries the held one after every other candidate in
/// later passes. A pass skips at most three and fails, with the first refusal, only when it freed
/// nothing.
#[test]
fn eviction_skips_versions_something_else_holds() {
    let d = tmpdir();
    drop(open(d.path()));
    let s = open_with(
        d.path(),
        StoreOptions {
            quota_bytes: 1 << 20,
            ..opts()
        },
    );
    let rs: Vec<BundleRef> = (0..6u8)
        .map(|i| {
            let spec = Spec {
                block: u64::from(i),
                ..Spec::new(job(0x60 + i))
            };
            put_and_publish(&s, &spec, &witness(i, 4000))
        })
        .collect();
    s.mark_recovery_scan_complete();
    let by_block = |m: &BundleMeta| m.record.as_ref().map_or(0, |r| r.created_at_block);
    let hold = |f: &faults::Faults, r: &BundleRef| {
        let at = format!("{}/v{}", key_sub(r), r.version);
        f.fail(Op::Rename, &at, errc::EBUSY, 0, 1)
    };
    let one_more = || s.headroom().unwrap() + 1;
    let f = faults::install();

    // The oldest is held: the next one goes instead.
    hold(&f, &rs[0]);
    let rep = s.evict_to(one_more(), &by_block).unwrap();
    assert_eq!(
        (rep.evicted, rep.busy, rep.reached),
        (vec![rs[1]], vec![rs[0]], true)
    );
    // Released, it is still tried after the others.
    let rep = s.evict_to(one_more(), &by_block).unwrap();
    assert_eq!((rep.evicted, rep.busy), (vec![rs[2]], vec![]));

    // Three held in a row: the pass stops there, untried the fourth (the one held before), and
    // having freed nothing fails with the first refusal.
    for r in &rs[3..6] {
        hold(&f, r);
    }
    let e = s.evict_to(u64::MAX, &by_block).unwrap_err();
    assert_eq!(
        unavailable(e),
        UnavailableKind::Io {
            errno: Some(errc::EBUSY)
        }
    );
    assert!(!s.is_poisoned());
    for r in [rs[0], rs[3], rs[4], rs[5]] {
        s.verify(&r, &desc_hash, &image_id).unwrap();
    }
    // All released: everything goes, the shared ELF last.
    let rep = s.evict_to(u64::MAX, &by_block).unwrap();
    assert_eq!(rep.evicted, vec![rs[0], rs[3], rs[4], rs[5]]);
    assert_eq!(rep.elfs_removed, vec![sha256(&elf(1))]);
    assert!(rep.busy.is_empty());
    assert!(s.inner.state().busy_versions.is_empty());
    drop(f);
    assert_accounting(&s);
}

/// An unreferenced ELF whose removal something else holds up is skipped, never stopping versions
/// from being evicted, and taken by a later pass that is still short of room.
#[test]
fn eviction_skips_an_elf_something_else_holds() {
    let d = tmpdir();
    let s = open(d.path());
    let r = put_and_publish(&s, &Spec::new(job(0x70)), &witness(1, 4000));
    let id = sha256(&elf(9));
    drop(s.put_elf(id, &elf(9), &image_id).unwrap());
    s.mark_recovery_scan_complete();
    let f = faults::install();
    f.fail(
        Op::Rename,
        &format!("/elfs/{}", hex::encode(id)),
        errc::EACCES,
        0,
        1,
    );
    let rep = s.evict_to(s.headroom().unwrap() + 1, &|_| 0).unwrap();
    assert_eq!(rep.evicted, vec![r]);
    assert_eq!(
        rep.elfs_removed,
        vec![sha256(&elf(1))],
        "the version's own ELF"
    );
    assert_eq!(s.inner.state().busy_elfs.len(), 1);
    let rep = s.evict_to(u64::MAX, &|_| 0).unwrap();
    assert_eq!(rep.elfs_removed, vec![id]);
    assert!(s.inner.state().busy_elfs.is_empty());
    drop(f);
    assert_accounting(&s);
}

/// A failed mkdir of a missing parent before anything is visible is a plain error; once a parent
/// was created, its parent's fsync failing poisons.
#[test]
fn publish_failures_before_and_after_a_visible_change() {
    let d = tmpdir();
    let s = open(d.path());
    let spec = Spec::new(job(7));
    let w = witness(7, 2000);
    let b = spec.bundle(&w);
    drop(s.put_elf(sha256(&elf(1)), &elf(1), &image_id).unwrap());
    let f = faults::install();
    f.fail(Op::Mkdir, &hex::encode(job(7)), errc::ENOSPC, 0, 1);
    let mut wr = s
        .begin_bundle(b.job_id, b.descriptor_hash, b.prover, 1 << 20)
        .unwrap();
    wr.write_w(&w).unwrap();
    let v = wr.version();
    assert!(wr.finish(&at(&b, v), &desc_hash).unwrap_err().is_full());
    assert!(!s.is_poisoned());
    assert_eq!(tmp_entries(d.path()), 0);
    assert_accounting(&s);

    f.fail(Op::Fsync, "/bundles", errc::EIO, 0, 1);
    let mut wr = s
        .begin_bundle(b.job_id, b.descriptor_hash, b.prover, 1 << 20)
        .unwrap();
    wr.write_w(&w).unwrap();
    let v = wr.version();
    assert_eq!(
        unavailable(wr.finish(&at(&b, v), &desc_hash).unwrap_err()),
        UnavailableKind::Eio
    );
    assert!(s.is_poisoned());
    drop(f);
    drop(s);
    let s = open(d.path());
    assert!(s
        .latest(b.job_id, b.descriptor_hash, b.prover)
        .unwrap_err()
        .is_missing());
    assert_accounting(&s);
}

/// A writer whose seal fails is dead: its fsync is never retried.
#[test]
fn a_failed_seal_is_never_retried() {
    let d = tmpdir();
    let s = open(d.path());
    let b = Spec::new(job(8)).bundle(&[1, 2, 3]);
    let mut wr = s
        .begin_bundle(b.job_id, b.descriptor_hash, b.prover, 10)
        .unwrap();
    wr.write_w(&[1, 2, 3]).unwrap();
    let f = faults::install();
    f.fail(Op::Fsync, "w.bin", errc::EIO, 0, 1);
    assert_eq!(unavailable(wr.seal_w().unwrap_err()), UnavailableKind::Eio);
    f.trace(true);
    assert!(matches!(
        wr.seal_w().unwrap_err(),
        StoreError::Rejected(Reject::WriterFailed)
    ));
    let v = wr.version();
    assert!(matches!(
        wr.finish(&at(&b, v), &desc_hash).unwrap_err(),
        StoreError::Rejected(Reject::WriterFailed)
    ));
    assert!(!f.take_mutations().iter().any(|m| m.starts_with("Fsync")));
}
