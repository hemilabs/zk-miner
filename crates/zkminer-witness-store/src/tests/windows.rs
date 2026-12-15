//! The Windows file layer (`fsutil::win`) on its own: reparse points are never followed, renames
//! and links never replace unless asked, handles the store holds never pin a directory, the lock
//! is exclusive, and the volume checks.

use std::fs;
use std::io::{Read, Write};
use std::path::Path;

use super::common::*;
use crate::fsutil::{errc, errno, fsync_file, is_not_a_real_dir, supported_fs_type, Dir, Kind};

fn dir(p: &Path) -> Dir {
    Dir::open_path(p).unwrap()
}

/// A junction (or a symlink) as a path component is refused wherever the store meets it, is
/// reported as a link, and is removed as itself, never followed.
#[test]
fn a_junction_component_is_never_followed() {
    let base = tmpdir();
    let outside = base.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("secret"), b"outside").unwrap();
    let root = base.path().join("root");
    fs::create_dir(&root).unwrap();
    plant_junction(&outside, &root.join("j"));
    let d = dir(&root);

    let e = d.sub("j").unwrap_err();
    assert!(is_not_a_real_dir(&e), "{e:?}");
    assert_eq!(errno(&e), Some(errc::ELOOP));
    assert_eq!(
        errno(&Dir::open_path(&root.join("j")).unwrap_err()),
        Some(errc::ELOOP)
    );
    assert_eq!(errno(&d.open_ro("j").unwrap_err()), Some(errc::ELOOP));
    assert_eq!(
        errno(&d.open_lock("j", true).unwrap_err()),
        Some(errc::EISDIR)
    );
    assert_eq!(d.stat("j").unwrap().kind, Kind::Symlink);
    let listed: Vec<_> = d
        .entries()
        .unwrap()
        .into_iter()
        .map(|e| (e.name.into_string().unwrap(), e.kind))
        .collect();
    assert_eq!(listed, vec![("j".to_string(), Kind::Symlink)]);
    // Creating "through" it is impossible: names are single components.
    assert_eq!(
        errno(&d.create_new("j\\secret2", 0o600).unwrap_err()),
        Some(errc::EINVAL)
    );
    assert_eq!(
        errno(&d.create_new("j/secret2", 0o600).unwrap_err()),
        Some(errc::EINVAL)
    );
    // rmdir refuses a link (as Linux rmdir(symlink) does); unlink and remove_tree delete it as
    // itself.
    assert_eq!(errno(&d.rmdir("j").unwrap_err()), Some(errc::ENOTDIR));
    d.remove_tree("j").unwrap();
    assert!(fs::symlink_metadata(root.join("j")).is_err());
    assert_eq!(
        fs::read(outside.join("secret")).unwrap(),
        b"outside",
        "the target is untouched"
    );
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 1);
}

/// A directory the store holds keeps meaning that directory even when its name is swapped for a
/// junction afterwards: every later operation goes through the handle, never the path.
#[test]
fn a_component_swapped_for_a_junction_cannot_redirect_a_held_directory() {
    let base = tmpdir();
    let outside = base.path().join("outside");
    fs::create_dir(&outside).unwrap();
    let root = base.path().join("root");
    fs::create_dir(&root).unwrap();
    let d = dir(&root);
    d.mkdir("a").unwrap();
    let a = d.sub("a").unwrap();
    fs::rename(root.join("a"), root.join("a.moved")).unwrap();
    plant_junction(&outside, &root.join("a"));
    drop(a.create_new("x", 0o600).unwrap());
    a.fsync().unwrap();
    assert!(root.join("a.moved").join("x").is_file());
    assert_eq!(
        fs::read_dir(&outside).unwrap().count(),
        0,
        "nothing written through the junction"
    );
    // A fresh walk meets the junction and refuses it.
    assert_eq!(errno(&d.sub("a").unwrap_err()), Some(errc::ELOOP));
}

#[test]
fn rename_without_replace_refuses_an_existing_target() {
    let d0 = tmpdir();
    let d = dir(d0.path());
    for (from, to) in [("f1", "f2"), ("f1", "d2")] {
        let _ = fs::remove_file(d0.path().join("f1"));
        fs::write(d0.path().join("f1"), b"1").unwrap();
        fs::write(d0.path().join("f2"), b"2").unwrap();
        let _ = fs::create_dir(d0.path().join("d2"));
        let e = d.rename_to(from, &d, to, true).unwrap_err();
        assert_eq!(errno(&e), Some(errc::EEXIST), "{from} -> {to}: {e:?}");
        assert_eq!(fs::read(d0.path().join("f1")).unwrap(), b"1");
    }
    // A directory onto an existing name, too.
    d.mkdir("d1").unwrap();
    assert_eq!(
        errno(&d.rename_to("d1", &d, "f2", true).unwrap_err()),
        Some(errc::EEXIST)
    );
    // Without noreplace a file replaces a file, even a read-only one (as rename(2) does).
    let mut ro = fs::metadata(d0.path().join("f2")).unwrap().permissions();
    ro.set_readonly(true);
    fs::set_permissions(d0.path().join("f2"), ro).unwrap();
    d.rename_to("f1", &d, "f2", false).unwrap();
    assert_eq!(fs::read(d0.path().join("f2")).unwrap(), b"1");
    assert!(!d0.path().join("f1").exists());
    // Across directories, relative to the destination's handle.
    let sub = d.sub("d1").unwrap();
    d.rename_to("f2", &sub, "moved", true).unwrap();
    assert_eq!(fs::read(d0.path().join("d1").join("moved")).unwrap(), b"1");
}

#[test]
fn hard_links_never_replace_and_share_the_file() {
    let d0 = tmpdir();
    let d = dir(d0.path());
    let mut f = d.create_new("w.bin", 0o600).unwrap();
    f.write_all(b"witness").unwrap();
    crate::fsutil::fchmod(&f, 0o444, &d0.path().join("w.bin")).unwrap();
    fsync_file(&f, &d0.path().join("w.bin")).unwrap();
    drop(f);
    d.mkdir("v2").unwrap();
    let v2 = d.sub("v2").unwrap();
    d.link_to("w.bin", &v2, "w.bin").unwrap();
    assert_eq!(
        file_identity(&d0.path().join("w.bin")),
        file_identity(&d0.path().join("v2").join("w.bin"))
    );
    assert_eq!(
        errno(&d.link_to("w.bin", &v2, "w.bin").unwrap_err()),
        Some(errc::EEXIST)
    );
    assert!(fs::metadata(d0.path().join("v2").join("w.bin"))
        .unwrap()
        .permissions()
        .readonly());
    // A read-only file is unlinked as on Linux.
    d.unlink("w.bin").unwrap();
    assert_eq!(
        fs::read(d0.path().join("v2").join("w.bin")).unwrap(),
        b"witness"
    );
}

/// What the store holds open (a directory, a file being read or written) never stops a rename
/// or removal of the directory around it, and an unlinked open file is gone from its directory at
/// once (POSIX delete), so the directory can be removed while the file is still being read.
#[test]
fn held_handles_never_pin_a_directory() {
    let d0 = tmpdir();
    let d = dir(d0.path());
    d.mkdir("v1").unwrap();
    let v1 = d.sub("v1").unwrap();
    let mut w = v1.create_new("w.bin", 0o600).unwrap();
    w.write_all(b"abc").unwrap();
    d.rename_to("v1", &d, "v1.moved", true).unwrap();
    drop(w);
    let mut r = v1.open_ro("w.bin").unwrap();
    v1.mkdir("sub").unwrap();
    let sub = v1.sub("sub").unwrap();
    d.rename_to("v1.moved", &d, "v1.del", true).unwrap();
    v1.unlink("w.bin").unwrap();
    assert!(
        v1.stat_opt("w.bin").unwrap().is_none(),
        "gone from the directory at once"
    );
    drop(sub);
    v1.rmdir("sub").unwrap();
    d.rmdir("v1.del").unwrap();
    let mut back = Vec::new();
    r.read_to_end(&mut back).unwrap();
    assert_eq!(back, b"abc", "the open file still serves its bytes");
}

/// The store lock: `LockFileEx`, exclusive and failing at once, through any second handle.
#[test]
fn the_lock_is_exclusive() {
    let d0 = tmpdir();
    let d = dir(d0.path());
    let a = d.open_lock(".lock", true).unwrap();
    a.try_lock().unwrap();
    let b = d.open_lock(".lock", false).unwrap();
    assert!(matches!(b.try_lock(), Err(fs::TryLockError::WouldBlock)));
    drop(a);
    b.try_lock().unwrap();
}

/// The test disk is a local NTFS (or ReFS) volume: accepted, with free space and a working
/// directory flush.
#[test]
fn the_test_volume_is_accepted() {
    let d0 = tmpdir();
    let d = dir(d0.path());
    let t = d.fs_type().unwrap();
    assert!(supported_fs_type(t), "f_type {t:#x}");
    assert!(d.avail_bytes().unwrap() > 0);
    d.fsync().unwrap();
    let s = d.fstat().unwrap();
    assert_eq!(s.kind, Kind::Dir);
    assert_eq!(
        (s.dev, s.ino),
        (d.fstat().unwrap().dev, d.fstat().unwrap().ino)
    );
}
