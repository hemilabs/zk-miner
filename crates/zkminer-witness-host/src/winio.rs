//! Windows: the objects the miner hands its sandboxed children (`zkminer-witness-winsandbox`), as
//! the Linux side hands pipes and sealed memfds.
//!
//! - [`pipe`]: a pipe whose write end goes to a child and whose read end the miner keeps, whose
//!   pending reads a [`StopReads`] ends once the child is gone (re-exported from
//!   `zkminer_witness_winsandbox::pipe`, which says why).
//! - [`readonly_temp`]: bytes in a delete-on-close file in a miner-private directory, handed out as
//!   a read-only handle: what a sealed memfd is on Linux (the runner reads it with `seek_read`).
//! - [`granted`]: grants a program to a role's AppContainer once per process.
//! - [`total_bytes`]: the size of the volume holding a directory.

use std::fs::File;
use std::io::{self, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, ReOpenFile, DELETE, FILE_ATTRIBUTE_TEMPORARY, FILE_FLAG_DELETE_ON_CLOSE,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};
// The pipes live in the sandbox crate, which the execute worker's launcher (`zkminer-prover`) uses too.
pub use zkminer_witness_winsandbox::pipe::{pipe, PipeReader, StopReads};
use zkminer_witness_winsandbox::{Role, SandboxError};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}

/// A name no other file of this process has, with a random part.
fn unique(prefix: &str) -> String {
    use std::hash::{BuildHasher, Hasher};
    let r = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    format!(
        "{prefix}-{}-{}-{r:016x}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

/// The directory the miner's [`readonly_temp`] files live in (under the user's temp directory,
/// which only the user can open; a sandboxed child gets a handle, never a path). It is labelled
/// no-read-up before each file is written: the user's temp directory lets a Low process of the user
/// (a GPU worker) read what is written there.
pub fn input_dir() -> PathBuf {
    std::env::temp_dir().join("zkminer-witness")
}

/// `bytes` in a new file of [`input_dir`], returned as a read-only handle: the file is deleted when
/// the last handle to it closes (the writable handle is closed before this returns, so nothing
/// else can open it by name), and nothing holding the handle can write it.
pub fn readonly_temp(name: &str, bytes: &[u8]) -> io::Result<File> {
    let dir = input_dir();
    std::fs::create_dir_all(&dir)?;
    // Every time (one call): a directory removed meanwhile (a temp cleaner) and created again above
    // would otherwise lose its label, and a failure is not kept past this file.
    zkminer_witness_winsandbox::label_no_read_up(&dir)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let path = dir.join(unique(name));
    let mut w = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .access_mode(GENERIC_READ | GENERIC_WRITE | DELETE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .attributes(FILE_ATTRIBUTE_TEMPORARY)
        .create_new(true)
        .open(&path)?;
    w.write_all(bytes)?;
    // SAFETY: plain FFI; a second, read-only handle to the same file object's file.
    let ro = unsafe {
        ReOpenFile(
            w.as_raw_handle() as HANDLE,
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            0,
        )
    };
    if ro == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just opened.
    let ro = unsafe { File::from_raw_handle(ro as RawHandle) };
    drop(w);
    Ok(ro)
}

/// Grants `program` (the file only, never the DLLs beside it: see
/// `zkminer_witness_winsandbox::grant_program`) to `role`'s AppContainer, once per process for each
/// pair (a grant persists in the file's ACL).
pub fn granted(program: &Path, role: Role) -> Result<(), SandboxError> {
    zkminer_witness_winsandbox::grant_program_once(program, role)
}

/// The size in bytes of the volume holding `dir` (what `statvfs`'s `f_blocks × f_frsize` is).
pub fn total_bytes(dir: &Path) -> io::Result<u64> {
    let p = wide(dir.as_os_str());
    let (mut avail, mut total, mut free) = (0u64, 0u64, 0u64);
    // SAFETY: plain FFI with valid out-pointers.
    if unsafe { GetDiskFreeSpaceExW(p.as_ptr(), &mut avail, &mut total, &mut free) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::fs::FileExt;

    #[test]
    fn a_readonly_temp_file_is_read_only_and_goes_with_its_handle() {
        let ours = || {
            let prefix = format!("winio-test-{}-", std::process::id());
            std::fs::read_dir(input_dir())
                .unwrap()
                .filter(|e| {
                    e.as_ref()
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .starts_with(&prefix)
                })
                .count()
        };
        let f = readonly_temp("winio-test", b"module bytes").unwrap();
        let mut buf = [0u8; 6];
        assert_eq!(f.seek_read(&mut buf, 7).unwrap(), 5);
        assert_eq!(&buf[..5], b"bytes");
        assert!((&f).write(b"x").is_err(), "the handle is read-only");
        drop(f);
        assert_eq!(ours(), 0, "deleted on close");
    }

    #[test]
    fn the_volume_has_a_size() {
        assert!(total_bytes(&std::env::temp_dir()).unwrap() > 1 << 30);
    }
}
