//! Quota'd spool files for large bodies (plan §11.3, §11.4): a body is streamed to an anonymous
//! file in `spool_dir` while it is hashed, so nothing buffers it whole. The quota covers every
//! spooled body at once; a file's bytes are released when it is dropped.
//!
//! **Held-lock reserve.** `held_lock_share × quota` of the quota is held-lock work's alone: other
//! work may spool only while `used + n ≤ quota − reserve`, held-lock work up to the whole quota. A
//! flood of simulation bodies parked behind slow-reading builders therefore never leaves a held
//! lock without spool room (the in-flight byte permit, held until a result is written, bounds that
//! flood too).
//!
//! **Off the runtime.** Creating, writing and reading spool files is disk I/O: the async variants
//! run it on the blocking pool (bounded by [`crate::MAX_BLOCKING_THREADS`]), never on a runtime
//! worker.
//!
//! **The broker's own directory.** Spool files are made in [`work_dir`], a directory of the
//! broker's own inside the configured `spool_dir`, and that directory alone is what the sandbox
//! grants the broker: on Linux the broker makes it (mode 0700) and checks it through a descriptor
//! before its sandbox ([`open_work_dir`]); on Windows the miner makes it anew with an ACL of its
//! account alone and grants it to the broker's AppContainer. What else `spool_dir` holds, or
//! leads to, is out of the broker's reach.
//!
//! **Windows.** No `O_TMPFILE`: a spool file is created in that directory under a random name with
//! `FILE_FLAG_DELETE_ON_CLOSE`, `FILE_ATTRIBUTE_TEMPORARY` (kept in memory where it fits) and share
//! mode 0 (nobody else can open it while it exists), and vanishes when its last handle closes; reads
//! and writes are positioned (`seek_read`/`seek_write`), like `pread`/`pwrite`.

use std::fs::{File, OpenOptions};
use std::io;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt};
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// The name of the broker's own directory inside `spool_dir`.
pub const WORK_DIR_NAME: &str = "zkminer-witness-broker";

/// The broker's own directory inside `spool_dir`: where it spools, and all it is granted.
pub fn work_dir(spool_dir: &Path) -> PathBuf {
    spool_dir.join(WORK_DIR_NAME)
}

/// What keeps a directory from being the broker's own, by what a descriptor on it says: it must
/// be a directory, this user's, and closed to everyone else (mode 0700 or less).
pub fn work_dir_problem(is_dir: bool, owner: u32, me: u32, mode: u32) -> Option<String> {
    if !is_dir {
        return Some("it is not a directory".into());
    }
    if owner != me {
        return Some(format!(
            "it belongs to another user (uid {owner}, not {me}): remove it, the broker makes its own"
        ));
    }
    if mode & 0o077 != 0 {
        return Some(format!(
            "other users can reach it (mode {:04o}): chmod 700",
            mode & 0o7777
        ));
    }
    None
}

/// Linux: makes `spool_dir` if it is missing and the broker's own directory inside it (mode 0700),
/// and opens that directory without following a link. An existing one must be this user's; one
/// that others can reach is closed to them first. Returns its path and the descriptor the checks
/// were made on: the caller grants the sandbox that very directory (through
/// `/proc/self/fd/<n>`), so nobody who can write `spool_dir` can have another directory granted
/// by swapping the name between the check and the grant.
#[cfg(unix)]
pub fn open_work_dir(spool_dir: &Path) -> io::Result<(PathBuf, File)> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .create(spool_dir)?;
    let work = work_dir(spool_dir);
    match std::fs::DirBuilder::new().mode(0o700).create(&work) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let named = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", work.display()));
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&work)
        .map_err(named)?;
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    let meta = dir.metadata().map_err(named)?;
    if meta.uid() == me && meta.mode() & 0o077 != 0 {
        dir.set_permissions(std::fs::Permissions::from_mode(0o700))
            .map_err(named)?;
    }
    let meta = dir.metadata().map_err(named)?;
    if let Some(why) = work_dir_problem(meta.is_dir(), meta.uid(), me, meta.mode()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{}: {why}", work.display()),
        ));
    }
    Ok((work, dir))
}

#[derive(Debug)]
pub struct Spool {
    dir: PathBuf,
    quota: u64,
    reserve: u64,
    used: AtomicU64,
    seq: AtomicU64,
}

/// One spooled body.
#[derive(Debug)]
pub struct SpoolFile {
    file: Arc<File>,
    spool: Arc<Spool>,
    len: u64,
    held: bool,
}

fn blocking_err(e: tokio::task::JoinError) -> io::Error {
    io::Error::other(format!("blocking task: {e}"))
}

impl Spool {
    /// Creates `dir` (mode 0700) if it is missing. `held_lock_share` of `quota` is reserved for
    /// held-lock work.
    pub fn new(dir: &Path, quota: u64, held_lock_share: f64) -> io::Result<Arc<Self>> {
        #[cfg(unix)]
        if !dir.exists() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
        }
        // The directory's ACL is inherited from its parent; the miner grants it to the broker's
        // AppContainer SID.
        #[cfg(windows)]
        if !dir.exists() {
            std::fs::DirBuilder::new().recursive(true).create(dir)?;
        }
        let reserve = ((quota as f64) * held_lock_share.clamp(0.0, 1.0)) as u64;
        Ok(Arc::new(Self {
            dir: dir.to_path_buf(),
            quota,
            reserve: reserve.min(quota),
            used: AtomicU64::new(0),
            seq: AtomicU64::new(0),
        }))
    }

    /// Bytes spooled now, across all files.
    pub fn used(&self) -> u64 {
        self.used.load(Ordering::SeqCst)
    }

    /// An anonymous file in the spool directory (`O_TMPFILE`; where the filesystem lacks it, a
    /// named file unlinked at once). Blocking.
    #[cfg(unix)]
    pub fn create(self: &Arc<Self>, held: bool) -> io::Result<SpoolFile> {
        let file = match OpenOptions::new()
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_TMPFILE | libc::O_CLOEXEC)
            .open(&self.dir)
        {
            Ok(f) => f,
            // No O_TMPFILE on this filesystem, or a sandbox that refuses it: a named file instead.
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(
                        libc::EOPNOTSUPP | libc::EISDIR | libc::EINVAL | libc::EACCES | libc::EPERM
                    )
                ) =>
            {
                let name = self.dir.join(format!(
                    ".spool-{}-{}",
                    std::process::id(),
                    self.seq.fetch_add(1, Ordering::Relaxed)
                ));
                let f = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_CLOEXEC)
                    .open(&name)?;
                std::fs::remove_file(&name)?;
                f
            }
            Err(e) => return Err(e),
        };
        Ok(SpoolFile {
            file: Arc::new(file),
            spool: self.clone(),
            len: 0,
            held,
        })
    }

    /// A file in the spool directory under a random name, deleted when its handle closes
    /// (`FILE_FLAG_DELETE_ON_CLOSE`), opened by nobody else (share mode 0). Blocking.
    #[cfg(windows)]
    pub fn create(self: &Arc<Self>, held: bool) -> io::Result<SpoolFile> {
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_TEMPORARY, FILE_FLAG_DELETE_ON_CLOSE,
        };
        let nonce = u128::from_ne_bytes(crate::winpipe::random_bytes::<16>()?);
        let name = self.dir.join(format!(
            ".spool-{}-{}-{nonce:032x}",
            std::process::id(),
            self.seq.fetch_add(1, Ordering::Relaxed)
        ));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .share_mode(0)
            .attributes(FILE_ATTRIBUTE_TEMPORARY)
            .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
            .open(&name)?;
        Ok(SpoolFile {
            file: Arc::new(file),
            spool: self.clone(),
            len: 0,
            held,
        })
    }

    /// [`Spool::create`] on the blocking pool.
    pub async fn create_async(self: &Arc<Self>, held: bool) -> io::Result<SpoolFile> {
        let me = self.clone();
        tokio::task::spawn_blocking(move || me.create(held))
            .await
            .map_err(blocking_err)?
    }

    fn charge(&self, n: u64, held: bool) -> bool {
        let limit = if held {
            self.quota
        } else {
            self.quota - self.reserve
        };
        self.used
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |u| {
                u.checked_add(n).filter(|&t| t <= limit)
            })
            .is_ok()
    }
}

/// `pread`/`pwrite` on Windows: positioned reads and writes (`seek_read`/`seek_write`; they move
/// the file position, which nothing here uses).
#[cfg(windows)]
pub trait PositionedIo {
    fn write_all_at(&self, buf: &[u8], off: u64) -> io::Result<()>;
    /// One read; past the end it reads 0 (as `pread`), never an error.
    fn read_at(&self, buf: &mut [u8], off: u64) -> io::Result<usize>;
    fn read_exact_at(&self, buf: &mut [u8], off: u64) -> io::Result<()>;
}

#[cfg(windows)]
impl PositionedIo for File {
    fn write_all_at(&self, mut buf: &[u8], mut off: u64) -> io::Result<()> {
        use std::os::windows::fs::FileExt;
        while !buf.is_empty() {
            match self.seek_write(buf, off)? {
                0 => return Err(io::ErrorKind::WriteZero.into()),
                n => {
                    buf = &buf[n..];
                    off += n as u64;
                }
            }
        }
        Ok(())
    }

    fn read_at(&self, buf: &mut [u8], off: u64) -> io::Result<usize> {
        use std::os::windows::fs::FileExt;
        match self.seek_read(buf, off) {
            Err(e)
                if e.raw_os_error()
                    == Some(windows_sys::Win32::Foundation::ERROR_HANDLE_EOF as i32) =>
            {
                Ok(0)
            }
            r => r,
        }
    }

    fn read_exact_at(&self, mut buf: &mut [u8], mut off: u64) -> io::Result<()> {
        while !buf.is_empty() {
            match self.read_at(buf, off)? {
                0 => return Err(io::ErrorKind::UnexpectedEof.into()),
                n => {
                    buf = &mut buf[n..];
                    off += n as u64;
                }
            }
        }
        Ok(())
    }
}

fn full() -> io::Error {
    io::Error::new(io::ErrorKind::StorageFull, "spool quota reached")
}

impl SpoolFile {
    /// Appends `chunk`, refusing (`StorageFull`) past the spool quota (its non-reserved part for
    /// work that holds no lock). Blocking.
    pub fn write(&mut self, chunk: &[u8]) -> io::Result<()> {
        if !self.spool.charge(chunk.len() as u64, self.held) {
            return Err(full());
        }
        let off = self.len;
        self.len += chunk.len() as u64;
        self.file.write_all_at(chunk, off)
    }

    /// [`SpoolFile::write`] of `buf` on the blocking pool (charged before it is written).
    pub async fn append(&mut self, buf: Vec<u8>) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        if !self.spool.charge(buf.len() as u64, self.held) {
            return Err(full());
        }
        let off = self.len;
        self.len += buf.len() as u64;
        let file = self.file.clone();
        tokio::task::spawn_blocking(move || file.write_all_at(&buf, off))
            .await
            .map_err(blocking_err)?
    }

    /// Up to `max` bytes at `off`, read on the blocking pool (`pread`: the offset is explicit).
    pub async fn read_at(&self, off: u64, max: usize) -> io::Result<Vec<u8>> {
        let file = self.file.clone();
        let want = max.min(self.len.saturating_sub(off) as usize);
        tokio::task::spawn_blocking(move || {
            let mut buf = vec![0u8; want];
            let n = file.read_at(&mut buf, off)?;
            buf.truncate(n);
            Ok(buf)
        })
        .await
        .map_err(blocking_err)?
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The file, to read back with `pread`.
    pub fn file(&self) -> &File {
        &self.file
    }
}

impl Drop for SpoolFile {
    fn drop(&mut self) {
        self.spool.used.fetch_sub(self.len, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spooled_bytes_count_against_the_quota_until_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let spool = Spool::new(&dir.path().join("s"), 10, 0.0).unwrap();
        let mut a = spool.create(false).unwrap();
        a.write(b"123456").unwrap();
        let mut b = spool.create(false).unwrap();
        assert_eq!(
            b.write(b"12345").unwrap_err().kind(),
            io::ErrorKind::StorageFull
        );
        b.write(b"1234").unwrap();
        assert_eq!(spool.used(), 10);
        let mut out = [0u8; 6];
        a.file().read_exact_at(&mut out, 0).unwrap();
        assert_eq!(&out, b"123456");
        drop(a);
        assert_eq!(spool.used(), 4);
        drop(b);
        assert_eq!(spool.used(), 0);
        // Anonymous: nothing is left in the directory.
        assert_eq!(std::fs::read_dir(dir.path().join("s")).unwrap().count(), 0);
    }

    /// The broker's own directory is inside `spool_dir`, and must be a directory of this user's
    /// that nobody else can reach.
    #[test]
    fn the_work_directory_is_the_brokers_alone() {
        assert_eq!(
            work_dir(Path::new("/var/lib/zkminer-broker/spool")),
            Path::new("/var/lib/zkminer-broker/spool").join("zkminer-witness-broker")
        );
        assert_eq!(work_dir_problem(true, 1000, 1000, 0o40700), None);
        assert_eq!(work_dir_problem(true, 1000, 1000, 0o40500), None);
        for (is_dir, owner, mode, why) in [
            (false, 1000, 0o100600, "not a directory"),
            (true, 0, 0o40700, "another user"),
            (true, 1001, 0o40700, "another user"),
            (true, 1000, 0o40750, "mode 0750"),
            (true, 1000, 0o40701, "mode 0701"),
            (true, 1000, 0o41777, "mode 1777"),
        ] {
            let p = work_dir_problem(is_dir, owner, 1000, mode).expect("refused");
            assert!(p.contains(why), "{p}");
        }
    }

    /// Linux: made 0700 inside `spool_dir`, closed to others when it was not, and never a link
    /// (a link there could name any directory of the user's, which the sandbox would then grant).
    #[cfg(unix)]
    #[test]
    fn the_work_directory_is_made_private_and_a_link_is_refused() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let spool = dir.path().join("deep").join("spool");
        let (work, fd) = open_work_dir(&spool).unwrap();
        assert_eq!(work, spool.join(WORK_DIR_NAME));
        assert_eq!(fd.metadata().unwrap().mode() & 0o7777, 0o700);
        assert_eq!(fd.metadata().unwrap().ino(), work.metadata().unwrap().ino());
        // Found open to others (made by hand): closed to them.
        std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (_, fd) = open_work_dir(&spool).unwrap();
        assert_eq!(fd.metadata().unwrap().mode() & 0o7777, 0o700);
        drop(fd);
        // A link in its place, to a directory of the user's own: refused, not followed.
        std::fs::remove_dir(&work).unwrap();
        let elsewhere = dir.path().join("secrets");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &work).unwrap();
        let e = open_work_dir(&spool).unwrap_err();
        assert!(e.to_string().contains(WORK_DIR_NAME), "{e}");
        // A file in its place is no directory.
        std::fs::remove_file(&work).unwrap();
        std::fs::write(&work, b"x").unwrap();
        assert!(open_work_dir(&spool).is_err());
    }

    /// Review F4: a share of the quota is held-lock work's alone.
    #[tokio::test]
    async fn the_held_lock_reserve_and_async_io() {
        let dir = tempfile::tempdir().unwrap();
        let spool = Spool::new(&dir.path().join("s"), 100, 0.25).unwrap();
        let mut sim = spool.create_async(false).await.unwrap();
        sim.append(vec![1; 75]).await.unwrap();
        assert_eq!(
            sim.append(vec![1; 1]).await.unwrap_err().kind(),
            io::ErrorKind::StorageFull,
            "the last 25 are reserved"
        );
        let mut held = spool.create_async(true).await.unwrap();
        held.append(vec![2; 25]).await.unwrap();
        assert_eq!(
            held.append(vec![2; 1]).await.unwrap_err().kind(),
            io::ErrorKind::StorageFull,
            "the quota itself"
        );
        assert_eq!(sim.read_at(70, 100).await.unwrap(), vec![1; 5]);
        assert_eq!(held.read_at(0, 10).await.unwrap(), vec![2; 10]);
        drop(held);
        assert_eq!(spool.used(), 75);
    }
}
