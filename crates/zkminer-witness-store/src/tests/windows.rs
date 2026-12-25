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
    let mut walk = crate::fsutil::Walk::DEFAULT;
    d.remove_tree_in("j", &mut walk).unwrap();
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

/// Puts (`on`) or takes off the data-deduplication reparse tag on `p`, with a dummy payload and
/// the file's bytes left where they are: what Windows Server's optimisation job leaves, except that
/// no deduplication filter runs on this host to serve it (an ordinary open fails, as for a
/// deduplicated volume moved to a system without deduplication). Needs no privilege.
fn set_dedup_tag(p: &Path, on: bool) {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::CreateFileW;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
    const FSCTL_DELETE_REPARSE_POINT: u32 = 0x0009_00AC;
    const ACCESS: u32 = 0x0002 | 0x0080 | 0x0100; // FILE_WRITE_DATA, FILE_{READ,WRITE}_ATTRIBUTES
    const FLAGS: u32 = 0x0200_0000 | 0x0020_0000; // BACKUP_SEMANTICS, OPEN_REPARSE_POINT
    make_writable(p);
    let w: Vec<u16> = p.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: a NUL-terminated path; the handle is closed below.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            ACCESS,
            7,
            std::ptr::null(),
            3,
            FLAGS,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(h, INVALID_HANDLE_VALUE, "{}", p.display());
    // REPARSE_DATA_BUFFER: the tag, the data length, a reserved u16, then the data.
    let data: &[u8] = if on { &[1, 0, 0, 0, 0, 0, 0, 0] } else { &[] };
    let mut buf = 0x8000_0013u32.to_le_bytes().to_vec();
    buf.extend((data.len() as u16).to_le_bytes());
    buf.extend([0, 0]);
    buf.extend(data);
    let code = if on {
        FSCTL_SET_REPARSE_POINT
    } else {
        FSCTL_DELETE_REPARSE_POINT
    };
    let mut n = 0u32;
    // SAFETY: `buf` is valid for its length; no output buffer; a synchronous handle.
    let ok = unsafe {
        DeviceIoControl(
            h,
            code,
            buf.as_ptr().cast(),
            buf.len() as u32,
            std::ptr::null_mut(),
            0,
            &mut n,
            std::ptr::null_mut(),
        )
    };
    let err = std::io::Error::last_os_error();
    // SAFETY: the handle opened above.
    unsafe { CloseHandle(h) };
    assert_ne!(ok, 0, "{} (on={on}): {err}", p.display());
}

/// A store file that Windows Server data deduplication optimised carries the dedup reparse tag.
/// The store reads it through the deduplication filter as any reader would, and never calls it
/// corrupt (the class that gives a held lock up): it is listed and stat-ed as a file, and where no
/// filter can serve it (here) a read is unavailable (the lock is kept, the volume paged). Taken off
/// again, the version verifies as before.
#[test]
fn a_deduplicated_store_file_is_never_corrupt() {
    let d = tmpdir();
    let s = open(d.path());
    let spec = Spec::new(job(0x40));
    let w = witness(0x40, 70_000);
    let r = put_and_publish(&s, &spec, &w);
    s.pin(&pin_rec(&s, &r)).unwrap();
    let vd = vdir(d.path(), &r);
    let elf_file = d
        .path()
        .join("elfs")
        .join(hex::encode(sha256(&elf(spec.elf))));
    for p in [vd.join("w.bin"), vd.join("bundle.json"), elf_file] {
        set_dedup_tag(&p, true);
        let parent = dir(p.parent().unwrap());
        let name = p.file_name().unwrap();
        assert_eq!(
            parent.stat(name).unwrap().kind,
            Kind::File,
            "{}",
            p.display()
        );
        let listed = parent.entries().unwrap();
        assert!(
            listed
                .iter()
                .any(|e| e.name.as_os_str() == name && e.kind == Kind::File),
            "{}",
            p.display()
        );
        match s.verify(&r, &desc_hash, &image_id) {
            // A host with the deduplication filter reads the file's bytes back.
            Ok(b) => assert_eq!(b.w_len, w.len() as u64),
            Err(e) => assert!(e.is_unavailable(), "{}: {e:?}", p.display()),
        }
        if let Err(e) = s.open_w(&r) {
            assert!(e.is_unavailable(), "{}: {e:?}", p.display());
        }
        set_dedup_tag(&p, false);
        s.verify(&r, &desc_hash, &image_id).unwrap();
    }
    assert_eq!(read_back(&s, &r), w);
}

fn read_back(s: &crate::Store, r: &crate::BundleRef) -> Vec<u8> {
    let mut v = Vec::new();
    s.open_w(r).unwrap().read_to_end(&mut v).unwrap();
    v
}

/// `compact /c /exe` (WOF compression) over every file of a store, as an operator short of space
/// might run it: the files still read back and verify, and the store reopens and scans clean.
/// (Where WOF marks a compressed file as a reparse point, the store reads it through the WOF
/// filter; on systems where it does not, the file is unchanged to the store.)
#[test]
fn a_store_compressed_with_compact_still_verifies() {
    let d = tmpdir();
    let s = open(d.path());
    let w: Vec<u8> = b"a compressible witness "
        .iter()
        .copied()
        .cycle()
        .take(300_000)
        .collect();
    let spec = Spec::new(job(0x41));
    let r = put_and_publish(&s, &spec, &w);
    let rec = pin_rec(&s, &r);
    s.pin(&rec).unwrap();
    let vd = vdir(d.path(), &r);
    let files = [
        vd.join("w.bin"),
        vd.join("bundle.json"),
        d.path()
            .join("elfs")
            .join(hex::encode(sha256(&elf(spec.elf)))),
        pin_file(d.path(), &r),
        d.path().join("identity.json"),
        d.path().join("next_version"),
    ];
    let out = std::process::Command::new("compact")
        .args(["/c", "/exe:xpress4k"])
        .args(&files)
        .output()
        .expect("compact");
    if !out.status.success() {
        eprintln!("compact /exe is not available on this volume, nothing to check: {out:?}");
        return;
    }
    let reparse = files
        .iter()
        .filter(|p| {
            use std::os::windows::fs::MetadataExt;
            fs::symlink_metadata(p).unwrap().file_attributes() & 0x400 != 0
        })
        .count();
    eprintln!(
        "compact /exe: {reparse} of {} files became reparse points",
        files.len()
    );
    s.verify(&r, &desc_hash, &image_id).unwrap();
    assert_eq!(read_back(&s, &r), w);
    drop(s);
    let s = open(d.path());
    let scan = s.scan().unwrap();
    assert!(scan.anomalies.is_empty(), "{:?}", scan.anomalies);
    assert!(scan.bundles.iter().all(|m| m.record.is_ok()));
    assert_eq!(scan.pins, vec![rec]);
    s.verify(&r, &desc_hash, &image_id).unwrap();
    assert_eq!(read_back(&s, &r), w);
}

/// A file below an unpinned version's directory that something else holds open by name (a backup
/// agent, a scanner, a process that opened `W` by its path) makes NTFS refuse the version's rename:
/// eviction skips that version, evicts the next one, and takes it once the file is closed.
#[test]
fn eviction_goes_on_past_a_version_held_open_elsewhere() {
    let d = tmpdir();
    let s = open_with(
        d.path(),
        crate::StoreOptions {
            quota_bytes: 1 << 20,
            ..opts()
        },
    );
    let a = put_and_publish(
        &s,
        &Spec {
            block: 1,
            ..Spec::new(job(0x50))
        },
        &witness(1, 4000),
    );
    let b = put_and_publish(
        &s,
        &Spec {
            block: 2,
            ..Spec::new(job(0x51))
        },
        &witness(2, 4000),
    );
    s.mark_recovery_scan_complete();
    let by_block = |m: &crate::BundleMeta| m.record.as_ref().map_or(0, |r| r.created_at_block);
    let held = fs::File::open(vdir(d.path(), &a).join("w.bin")).unwrap();
    let rep = s.evict_to(s.headroom().unwrap() + 1, &by_block).unwrap();
    assert_eq!((rep.evicted, rep.busy), (vec![b], vec![a]));
    s.verify(&a, &desc_hash, &image_id).unwrap();
    drop(held);
    let rep = s.evict_to(s.headroom().unwrap() + 1, &by_block).unwrap();
    assert_eq!(rep.evicted, vec![a]);
    assert_accounting(&s);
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
