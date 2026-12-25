//! Replacing a state file whole: the new contents go to a temporary file beside it, which is flushed
//! to disk and then renamed over it, so a crash or a power cut leaves the old file or the new one,
//! never a torn or an empty one. The lock journal, the slash latch, the Keccak STARK session's
//! records (the session record, the top-up ledger, the seals and transaction records) and the saved
//! benchmark are written this way.
//!
//! The rename itself is made durable too: on Unix by flushing the directory after it, on Windows,
//! where a directory cannot be opened to flush, by moving with `MOVEFILE_WRITE_THROUGH`, which
//! returns once the move is on disk.
//!
//! On Windows a rename is refused while another process has the file it replaces, or the temporary
//! file, open without delete sharing (`ERROR_ACCESS_DENIED`, `ERROR_SHARING_VIOLATION`), and a stale
//! temporary file held that way cannot be replaced either. Virus scanners, indexers and backup or sync
//! agents open files they did not write for a few milliseconds, and not every one shares delete: one
//! such moment failed a save outright. So on Windows each step is tried again while it fails that way,
//! for about a second in all ([`BUSY_RETRY_FOR`]). A hold that lasts longer still fails the save, and
//! its caller reports it as before (the journal pages `JOURNAL-UNWRITABLE`). A read-only attribute on
//! the file (`attrib +r`, a restore that kept it), which Windows' rename refuses with the same access
//! denied where Unix renames over a read-only file, is cleared first: the file is replaced whole, and
//! the attribute would only have made every save fail.

use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

/// How long one replace keeps trying while another process holds its files: many times what a scan
/// of a small file takes, short enough that a caller holding a lock is not held up for long.
pub const BUSY_RETRY_FOR: Duration = Duration::from_millis(1000);

/// The longest wait between two tries.
const BUSY_WAIT_MAX: Duration = Duration::from_millis(100);

/// Which step of [`replace_file`] failed.
#[derive(Debug)]
pub enum ReplaceError {
    /// Making or filling the temporary file.
    Write(io::Error),
    /// Renaming it over the file (the temporary file is left as written).
    Rename(io::Error),
}

impl ReplaceError {
    /// As an `anyhow` error, with the caller's words for the step that failed as its context.
    pub fn context(
        self,
        write: impl FnOnce() -> String,
        rename: impl FnOnce() -> String,
    ) -> anyhow::Error {
        match self {
            Self::Write(e) => anyhow::Error::new(e).context(write()),
            Self::Rename(e) => anyhow::Error::new(e).context(rename()),
        }
    }
}

/// Write `path` whole: `write` makes and fills `tmp` (a sibling of `path`; it replaces a stale one),
/// which is then flushed to disk and renamed over `path`, the rename made durable ([`rename_over`]).
/// The flushes are best effort: a volume that refuses one (macOS's `F_FULLFSYNC` on a network or
/// FUSE volume) does not stop a save, whose file is complete either way. A writer that must know its
/// data is on disk flushes it itself, inside `write`. On Windows a step refused because another
/// process holds a file in its way ([`is_busy`]) is tried again, for [`BUSY_RETRY_FOR`] in all.
pub fn replace_file(
    path: &Path,
    tmp: &Path,
    mut write: impl FnMut(&Path) -> io::Result<()>,
) -> Result<(), ReplaceError> {
    let until = Instant::now() + BUSY_RETRY_FOR;
    retry_busy(until, || write(tmp)).map_err(ReplaceError::Write)?;
    // Through a handle of its own (opened sharing everything, so it holds up nobody): the writer may
    // have closed the file unflushed.
    let _ = retry_busy(until, || {
        std::fs::OpenOptions::new()
            .write(true)
            .open(tmp)?
            .sync_all()
    });
    retry_busy(until, || rename_over(tmp, path)).map_err(ReplaceError::Rename)
}

/// `tmp` renamed over `path`, durably. Unix: `rename`, then the directory flushed (best effort).
/// Windows: the target's read-only attribute cleared (see the module docs), then `MoveFileExW` with
/// `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`.
pub fn rename_over(tmp: &Path, path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        extern "system" {
            fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
            fn GetFileAttributesW(name: *const u16) -> u32;
            fn SetFileAttributesW(name: *const u16, attributes: u32) -> i32;
        }
        const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
        const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
        const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
        const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;
        let wide = |p: &Path| -> Vec<u16> { p.as_os_str().encode_wide().chain([0]).collect() };
        let (from, to) = (wide(tmp), wide(path));
        // SAFETY: NUL-terminated paths that outlive the calls.
        let attributes = unsafe { GetFileAttributesW(to.as_ptr()) };
        if attributes != INVALID_FILE_ATTRIBUTES && attributes & FILE_ATTRIBUTE_READONLY != 0 {
            // SAFETY: as above. A failure shows as the move's own refusal below.
            unsafe { SetFileAttributesW(to.as_ptr(), attributes & !FILE_ATTRIBUTE_READONLY) };
        }
        // SAFETY: as above.
        if unsafe {
            MoveFileExW(
                from.as_ptr(),
                to.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(tmp, path)?;
        #[cfg(unix)]
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
        }
        Ok(())
    }
}

/// Whether `e` is Windows refusing an open, a rename or a delete because another process holds the
/// file (access denied, a sharing or a lock violation): what waiting can fix. Never on another OS,
/// where such a refusal is a permission and lasts.
pub fn is_busy(e: &io::Error) -> bool {
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const ERROR_LOCK_VIOLATION: i32 = 33;
    cfg!(windows)
        && matches!(
            e.raw_os_error(),
            Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
        )
}

/// Runs `op` until it succeeds, fails otherwise than [`is_busy`], or `until` has passed, waiting
/// 1 ms, doubling to 100 ms, between tries. The last result.
pub fn retry_busy<T>(until: Instant, mut op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let mut wait = Duration::from_millis(1);
    loop {
        match op() {
            Err(e) if is_busy(&e) => {
                let left = until.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(e);
                }
                std::thread::sleep(wait.min(left));
                wait = (wait * 2).min(BUSY_WAIT_MAX);
            }
            done => return done,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A plain replace writes the new contents and leaves no temporary file; an error of the writer
    /// that is not a busy file comes back at once, as a write error, and leaves the file as it was.
    #[test]
    fn a_replace_writes_the_file_whole_and_reports_its_failed_step() {
        let dir = tempfile_dir();
        let path = dir.join("state.json");
        let tmp = dir.join("state.json.tmp");
        std::fs::write(&path, b"old").unwrap();
        replace_file(&path, &tmp, |t| std::fs::write(t, b"new")).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert!(!tmp.exists());
        let started = Instant::now();
        let refused = replace_file(&path, &tmp, |_| {
            Err(io::Error::new(io::ErrorKind::StorageFull, "full"))
        });
        assert!(
            matches!(refused, Err(ReplaceError::Write(_))),
            "{refused:?}"
        );
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "not retried"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Only Windows' "held by another process" codes are waited out, and only there.
    #[test]
    fn only_a_file_held_by_another_process_is_waited_out() {
        for code in [5, 32, 33] {
            assert_eq!(
                is_busy(&io::Error::from_raw_os_error(code)),
                cfg!(windows),
                "{code}"
            );
        }
        for code in [2, 3, 80, 112] {
            assert!(!is_busy(&io::Error::from_raw_os_error(code)), "{code}");
        }
        assert!(!is_busy(&io::Error::other("busy")));
    }

    /// A fresh directory of this test's own under the system's temporary directory.
    fn tempfile_dir() -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "zkminer-replace-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(windows)]
    mod windows {
        use super::super::*;
        use super::tempfile_dir;
        use std::os::windows::fs::OpenOptionsExt;

        const FILE_SHARE_READ: u32 = 1;

        /// Holds `path` open for `hold` on another thread the way a scanner may (reading, sharing
        /// read only: no delete sharing); returns once it is open.
        fn hold(path: &Path, hold: Duration) -> std::thread::JoinHandle<()> {
            let path = path.to_path_buf();
            let (tx, rx) = std::sync::mpsc::channel();
            let holder = std::thread::spawn(move || {
                let f = std::fs::OpenOptions::new()
                    .read(true)
                    .share_mode(FILE_SHARE_READ)
                    .open(&path)
                    .unwrap();
                tx.send(()).unwrap();
                std::thread::sleep(hold);
                drop(f);
            });
            rx.recv().unwrap();
            holder
        }

        /// A reader that holds the file without delete sharing for 300 ms: one rename is refused
        /// (the save used to fail there), the retry waits it out, and the file is replaced.
        #[test]
        fn a_replace_waits_out_a_reader_that_does_not_share_delete() {
            let dir = tempfile_dir();
            let path = dir.join("job_journal.json");
            let tmp = dir.join("job_journal.json.tmp");
            std::fs::write(&path, b"old").unwrap();
            let holder = hold(&path, Duration::from_millis(300));
            // As it was: a single rename while the reader holds the file.
            std::fs::write(&tmp, b"new").unwrap();
            let once = std::fs::rename(&tmp, &path).unwrap_err();
            assert!(is_busy(&once), "{once:?}");
            let started = Instant::now();
            replace_file(&path, &tmp, |t| std::fs::write(t, b"new")).unwrap();
            assert!(started.elapsed() >= Duration::from_millis(100), "it waited");
            assert_eq!(std::fs::read(&path).unwrap(), b"new");
            holder.join().unwrap();
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// A stale temporary file held the same way does not stop the next save either: its writer
        /// cannot replace it until the holder lets go, and is tried again meanwhile.
        #[test]
        fn a_held_stale_temporary_file_is_waited_out() {
            let dir = tempfile_dir();
            let path = dir.join("slash_latch.json");
            let tmp = dir.join("slash_latch.json.tmp");
            std::fs::write(&tmp, b"stale").unwrap();
            let holder = hold(&tmp, Duration::from_millis(300));
            replace_file(&path, &tmp, |t| {
                // As the labelled writer does: remove, then create anew.
                match std::fs::remove_file(t) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
                std::fs::write(t, b"fresh")
            })
            .unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), b"fresh");
            holder.join().unwrap();
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// A read-only attribute on the file (an honest `attrib +r`): Windows' rename refuses to
        /// replace it (access denied; Unix renames over a read-only file), which failed every save of
        /// the journal. The helper clears it and replaces the file.
        #[test]
        fn a_read_only_file_is_replaced() {
            let dir = tempfile_dir();
            let path = dir.join("job_journal.json");
            let tmp = dir.join("job_journal.json.tmp");
            std::fs::write(&path, b"old").unwrap();
            let mut ro = std::fs::metadata(&path).unwrap().permissions();
            ro.set_readonly(true);
            std::fs::set_permissions(&path, ro).unwrap();
            // As it was: a plain rename over it is refused.
            std::fs::write(&tmp, b"new").unwrap();
            let refused = std::fs::rename(&tmp, &path).unwrap_err();
            assert_eq!(refused.raw_os_error(), Some(5), "{refused:?}");
            replace_file(&path, &tmp, |t| std::fs::write(t, b"new")).unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), b"new");
            assert!(!tmp.exists());
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// A hold that outlasts the retries still fails the save, as a rename error, after about
        /// [`BUSY_RETRY_FOR`], and the old file is untouched: the caller's page reports it.
        #[test]
        fn a_lasting_hold_still_fails_the_save() {
            let dir = tempfile_dir();
            let path = dir.join("job_journal.json");
            let tmp = dir.join("job_journal.json.tmp");
            std::fs::write(&path, b"old").unwrap();
            let holder = hold(&path, BUSY_RETRY_FOR * 3);
            let started = Instant::now();
            let failed = replace_file(&path, &tmp, |t| std::fs::write(t, b"new"));
            let took = started.elapsed();
            match failed {
                Err(ReplaceError::Rename(e)) => assert!(is_busy(&e), "{e:?}"),
                other => panic!("{other:?}"),
            }
            assert!(
                took >= BUSY_RETRY_FOR - Duration::from_millis(50),
                "{took:?}"
            );
            assert!(took < BUSY_RETRY_FOR * 2, "{took:?}");
            holder.join().unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), b"old");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
