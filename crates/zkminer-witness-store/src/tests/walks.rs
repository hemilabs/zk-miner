//! The store's tree walks keep to bounds no tree the store makes comes near: a directory deeper
//! than its layout, or more entries in one open or scan than its quota allows, is refused as a bad
//! layout, never walked (a walk that recursed once per level let a planted chain of a few thousand
//! directories overflow the stack and end the whole miner, at every start).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::common::*;
use super::unavailable;
use crate::fsutil::{errc, errno, Dir, Walk, MAX_WALK_DEPTH};
use crate::*;

/// `base/a/a/…` with `levels` directories below `base`.
fn chain(base: &Path, levels: usize) -> PathBuf {
    let mut p = base.to_path_buf();
    for _ in 0..levels {
        p.push("a");
    }
    fs::create_dir_all(&p).unwrap();
    p
}

/// Levels [`deep_chain`] makes and [`remove_chain`] removes at a time.
const STEP: usize = 100;

/// `fs::rename`, retried for a while (a scanner may hold a directory just made).
fn rename(from: &Path, to: &Path) {
    for _ in 0..100 {
        if fs::rename(from, to).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    fs::rename(from, to).unwrap();
}

/// Makes `top` and `top/a/a/…`, `levels` directories in all, out of pieces of [`STEP`] levels made
/// in `scratch`, each moved below the next, so no path it passes is more than `STEP` levels deep: a
/// chain made a level at a time costs time in proportion to the square of its depth (6,000 levels
/// took 75 s so).
fn deep_chain(top: &Path, scratch: &Path, levels: usize) {
    let mut made: Option<PathBuf> = None;
    let mut left = levels;
    for n in 0.. {
        if left == 0 {
            break;
        }
        let step = STEP.min(left);
        let piece = scratch.join(format!("piece{n}"));
        let bottom = chain(&piece, step - 1);
        if let Some(below) = made.take() {
            rename(&below, &bottom.join("a"));
        }
        made = Some(piece);
        left -= step;
    }
    rename(&made.expect("at least one level"), top);
}

/// Removes a chain [`deep_chain`] made, [`STEP`] levels at a time from its top, through no path
/// more than `STEP` levels deep.
fn remove_chain(top: &Path, scratch: &Path) {
    let mut cur = top.to_path_buf();
    for n in 0.. {
        let mut rest = cur.clone();
        for _ in 0..STEP {
            rest.push("a");
        }
        if !rest.exists() {
            fs::remove_dir_all(&cur).unwrap();
            return;
        }
        let next = scratch.join(format!("rest{n}"));
        rename(&rest, &next);
        fs::remove_dir_all(&cur).unwrap();
        cur = next;
    }
}

fn open_err(dir: &Path) -> StoreError {
    Store::open(dir, &expected(dir), opts()).unwrap_err()
}

/// What the finding measured: another account plants a chain of directories thousands deep in a
/// store whose root it can write (6,000 levels take it about a minute). A walk that recursed once
/// per level ran out of the stack of the miner's blocking threads (2 MiB, tokio's default) after
/// about 5,000 levels and ended the whole process, at every start while the chain was there. On
/// such a thread, `open` now refuses the chain at once as a bad layout, and opens again once it is
/// gone.
#[test]
fn a_chain_thousands_deep_is_refused_without_taking_the_stack() {
    let d = tmpdir();
    let root = d.path().to_path_buf();
    drop(open(&root));
    let scratch = tmpdir();
    let top = root.join("pins").join("a");
    deep_chain(&top, scratch.path(), 6000);
    let opened = {
        let root = root.clone();
        std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(move || Store::open(&root, &expected(&root), opts()).map(drop))
            .unwrap()
            .join()
            .unwrap()
    };
    assert_eq!(unavailable(opened.unwrap_err()), UnavailableKind::BadLayout);
    remove_chain(&top, scratch.path());
    drop(open(&root));
}

/// A chain of directories deeper than the store's layout, under an area, under `tmp/` or inside a
/// version, makes `open` (and a scan) unavailable as a bad layout, at once and without walking it;
/// once it is gone the store opens as before, its bundle intact.
#[test]
fn a_tree_deeper_than_the_layout_is_refused_not_walked() {
    let d = tmpdir();
    let root = d.path();
    let s = open(root);
    let r = put_and_publish(&s, &Spec::new(job(0x5a)), &witness(1, 3000));
    s.pin(&pin_rec(&s, &r)).unwrap();
    drop(s);
    let vd = vdir(root, &r);
    // (A scan does not look into `tmp/`, which holds the writers in progress.)
    for (base, scanned) in [
        (root.join("pins"), true),
        (root.join("tmp"), false),
        (root.join("verdicts"), true),
        (vd, true),
    ] {
        let top = base.join("a");
        chain(&base, 64);
        assert_eq!(
            unavailable(open_err(root)),
            UnavailableKind::BadLayout,
            "{}",
            base.display()
        );
        fs::remove_dir_all(&top).unwrap();
        let s = open(root);
        s.verify(&r, &desc_hash, &image_id).unwrap();
        if scanned {
            // A scan meets the same bound.
            chain(&base, 64);
            assert_eq!(
                unavailable(s.scan().unwrap_err()),
                UnavailableKind::BadLayout,
                "{}",
                base.display()
            );
            fs::remove_dir_all(&top).unwrap();
        }
        s.scan().unwrap();
        assert_accounting(&s);
    }
}

/// One open or scan reads no more entries in all than its bound (`store::walk_of`, here set
/// low), however they are spread over the store's areas: past it, the store is unavailable as a
/// bad layout, however few entries each area holds; at it, the store opens and scans.
#[test]
fn an_open_or_scan_reads_no_more_entries_in_all_than_its_bound() {
    let d = tmpdir();
    let root = d.path();
    drop(open(root));
    let bound = |n| crate::store::SCAN_ENTRIES.with(|c| c.set(n));
    let junk = |area: &str, i: usize| root.join(area).join(format!("x{i}"));
    bound(Some(10));
    for i in 0..6 {
        fs::write(junk("elfs", i), b"").unwrap();
        fs::write(junk("verdicts", i), b"").unwrap();
    }
    // Six in each area, twelve in all.
    assert_eq!(unavailable(open_err(root)), UnavailableKind::BadLayout);
    fs::remove_file(junk("elfs", 0)).unwrap();
    fs::remove_file(junk("elfs", 1)).unwrap();
    // Ten in all.
    let s = open(root);
    s.scan().unwrap();
    s.recount_usage().unwrap();
    fs::write(junk("elfs", 0), b"").unwrap();
    assert_eq!(
        unavailable(s.scan().unwrap_err()),
        UnavailableKind::BadLayout
    );
    assert_eq!(
        unavailable(s.recount_usage().unwrap_err()),
        UnavailableKind::BadLayout
    );
    bound(None);
    s.scan().unwrap();
    assert_accounting(&s);
}

/// No name the store makes is longer than a pin's (175 characters): a longer one anywhere in the
/// store (here 193 and 255 characters, under `verdicts/` and below a version) makes open and scan
/// a bad layout before it is kept, so what a listing holds is bounded by its entry count; the
/// longest the store accepts (192) still opens. The root's own listing at `init` takes any name.
#[test]
fn a_name_longer_than_the_store_makes_is_refused() {
    let d = tmpdir();
    let root = d.path();
    let s = open(root);
    let r = put_and_publish(&s, &Spec::new(job(0x5b)), &witness(1, 3000));
    let pin = pin_rec(&s, &r);
    s.pin(&pin).unwrap();
    assert!(
        fs::read_dir(root.join("pins"))
            .unwrap()
            .all(|e| e.unwrap().file_name().len() == 175),
        "a pin's name is the longest the store makes"
    );
    drop(s);
    let ok = root
        .join("verdicts")
        .join("x".repeat(crate::fsutil::MAX_NAME_LEN));
    fs::write(&ok, b"").unwrap();
    drop(open(root));
    fs::remove_file(&ok).unwrap();
    for long in [
        root.join("verdicts").join("x".repeat(193)),
        vdir(root, &r).join("y".repeat(255)),
    ] {
        fs::write(&long, b"").unwrap();
        assert_eq!(
            unavailable(open_err(root)),
            UnavailableKind::BadLayout,
            "{}",
            long.display()
        );
        fs::remove_file(&long).unwrap();
        let s = open(root);
        fs::write(&long, b"").unwrap();
        assert_eq!(
            unavailable(s.scan().unwrap_err()),
            UnavailableKind::BadLayout
        );
        fs::remove_file(&long).unwrap();
        s.scan().unwrap();
        s.verify(&r, &desc_hash, &image_id).unwrap();
    }
    let dir = Dir::open_path(root).unwrap();
    let stray = root.join("z".repeat(200));
    fs::write(&stray, b"").unwrap();
    assert!(dir
        .entries_any_name()
        .unwrap()
        .iter()
        .any(|e| e.name.len() == 200));
    assert!(matches!(dir.entries(), Err(e) if errno(&e) == Some(errc::ELOOP)));
    fs::remove_file(&stray).unwrap();
}

fn bounds(entries: u64) -> Walk {
    Walk {
        depth: MAX_WALK_DEPTH,
        entries,
    }
}

/// The walks themselves: a tree exactly as deep as the bound is walked (and removed), one level
/// more is refused (`ELOOP`) with nothing below the bound touched; a tree or a directory with more
/// entries than allowed is refused the same way, and walks that share their bounds share what is
/// left of them.
#[test]
fn walks_keep_to_their_bounds() {
    let d = tmpdir();
    let base = d.path();
    let dir = Dir::open_path(base).unwrap();
    // `deep` and the directories below it: MAX_WALK_DEPTH directories in all.
    let bottom = chain(&base.join("deep"), MAX_WALK_DEPTH - 1);
    fs::write(bottom.join("f"), b"12345").unwrap();
    let u = dir.tree_usage_in("deep", &mut bounds(1000)).unwrap();
    assert_eq!(u, Usage::new(5, MAX_WALK_DEPTH as u64 + 1));
    let below = chain(&bottom, 1);
    for e in [
        dir.tree_usage_in("deep", &mut bounds(1000)).unwrap_err(),
        dir.remove_tree_in("deep", &mut bounds(1000)).unwrap_err(),
    ] {
        assert_eq!(errno(&e), Some(errc::ELOOP), "{e:?}");
    }
    assert!(below.is_dir(), "nothing below the bound was touched");
    fs::remove_dir(&below).unwrap();
    dir.remove_tree_in("deep", &mut bounds(1000)).unwrap();
    assert!(!base.join("deep").exists());

    // Width: ten entries in one directory.
    fs::create_dir(base.join("wide")).unwrap();
    for i in 0..10 {
        fs::write(base.join("wide").join(format!("f{i}")), b"").unwrap();
    }
    let wide = dir.sub("wide").unwrap();
    assert_eq!(wide.entries_max(10).unwrap().len(), 10);
    assert!(
        matches!(wide.entries_max(9), Err(e) if errno(&e) == Some(errc::ELOOP)),
        "a listing past its bound is refused"
    );
    // Two walks sharing one bound: the second has what the first left.
    let mut shared = bounds(15);
    assert_eq!(dir.tree_usage_in("wide", &mut shared).unwrap().inodes, 11);
    assert_eq!(shared.entries, 5);
    assert_eq!(
        errno(&dir.tree_usage_in("wide", &mut shared).unwrap_err()),
        Some(errc::ELOOP)
    );
    // Twelve entries over two directories.
    fs::create_dir(base.join("wide").join("sub")).unwrap();
    fs::write(base.join("wide").join("sub").join("g"), b"").unwrap();
    assert_eq!(
        errno(&dir.tree_usage_in("wide", &mut bounds(11)).unwrap_err()),
        Some(errc::ELOOP)
    );
    dir.remove_tree_in("wide", &mut bounds(12)).unwrap();
    assert!(!base.join("wide").exists());
}

/// A store's open or scan may read about three times its inode quota of entries (or of what it
/// held, where that is more), with room for what no quota refuses: no more, however small.
#[test]
fn a_stores_walk_bounds_follow_its_quota() {
    let held = |quota_inodes, held| {
        crate::store::walk_of(
            &StoreOptions {
                quota_inodes,
                ..opts()
            },
            held,
        )
    };
    let with = |quota_inodes| held(quota_inodes, 0);
    // What the store held when its caller last had it open counts where it is more.
    assert_eq!(held(1_000, 50_000).entries, 150_000 + (1 << 16));
    assert_eq!(held(1_000, 10).entries, 3_000 + (1 << 16));
    assert_eq!(
        with(1_000).entries,
        3_000 + (1 << 16),
        "a small store, a small bound"
    );
    assert_eq!(with(1_000_000).entries, 3_000_000 + (1 << 16));
    assert_eq!(with(10_000_000).entries, 30_000_000 + (1 << 16));
    assert_eq!(with(u64::MAX).entries, u64::MAX);
    assert_eq!(with(1).depth, MAX_WALK_DEPTH);
}

/// The review's F2: an operator lowers `quota_inodes` below what the store holds. With the quota
/// alone bounding the walks the store no longer opens (a bad layout, at every start), so it is never
/// evicted back down and the witness locks it holds are never proven. Opened with what it held when
/// its caller last had it open ([`Store::open_holding`]) it opens, scans, and once the recovery scan
/// enables eviction a new bundle evicts the cache until the inode quota has room for it (eviction
/// that looked at bytes alone never freed an inode), the pinned version kept.
#[test]
fn a_store_over_a_lowered_inode_quota_opens_and_is_evicted_down() {
    let d = tmpdir();
    let root = d.path();
    let s = open(root);
    let w = witness(2, 2000);
    let spec = |i: u8| Spec {
        block: u64::from(i),
        ..Spec::new(job(0x70 + i))
    };
    let pinned = put_and_publish(&s, &spec(0), &w);
    s.pin(&pin_rec(&s, &pinned)).unwrap();
    let one = s.usage().inodes;
    for i in 1..=10 {
        put_and_publish(&s, &spec(i), &w);
    }
    let held = s.usage().inodes;
    drop(s);
    crate::store::SCAN_SLACK.with(|c| c.set(Some(0)));
    // Room for the pinned bundle and one more.
    let lowered = StoreOptions {
        quota_inodes: one + crate::store::BUNDLE_MAX_INODES,
        ..opts()
    };
    let e = Store::open(root, &expected(root), lowered).unwrap_err();
    assert_eq!(unavailable(e), UnavailableKind::BadLayout);
    let s = Store::open_holding(root, &expected(root), lowered, held).unwrap();
    s.scan().unwrap();
    s.mark_recovery_scan_complete();
    let by_block = |m: &BundleMeta| m.record.as_ref().map_or(0, |r| r.created_at_block);
    let b = spec(99).bundle(&w);
    let mut wr = s
        .begin_bundle_evicting(b.job_id, b.descriptor_hash, b.prover, 2000, &by_block)
        .unwrap();
    wr.write_w(&w).unwrap();
    let v = wr.version();
    let new = wr.finish(&at(&b, v), &desc_hash).unwrap();
    let left: Vec<BundleRef> = s.scan().unwrap().bundles.iter().map(|m| m.bundle).collect();
    assert_eq!(left, vec![pinned, new]);
    assert!(s.usage().inodes <= lowered.quota_inodes);
    crate::store::SCAN_SLACK.with(|c| c.set(None));
    assert_accounting(&s);
}
