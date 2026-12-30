//! The Windows implementation of [`super::Dir`] and the file helpers, on the NT API.
//!
//! The Linux guarantees carry over as follows:
//!
//! - **No reparse point is ever followed.** Every entry below the root is opened with
//!   `NtCreateFile` relative to its parent's directory handle (`OBJECT_ATTRIBUTES.RootDirectory`,
//!   one component, no separator, no `:` stream syntax) and with `FILE_OPEN_REPARSE_POINT`, so a
//!   symlink, junction, mount point or any other reparse point is opened as itself, never
//!   traversed; the opened object is then checked *through the handle* and refused when it carries
//!   `FILE_ATTRIBUTE_REPARSE_POINT` (`ELOOP`, as `O_NOFOLLOW`). One exception, for files only: the
//!   two reparse points Windows itself puts on an ordinary file to store it differently (WOF
//!   compression, `IO_REPARSE_TAG_WOF`; data deduplication, `IO_REPARSE_TAG_DEDUP`) leave it a
//!   regular file, read through its filter by a reopen of the same file id and verified like any
//!   other (`stored_differently`). A component swapped for a junction between two checks cannot
//!   redirect a walk: the walk never re-resolves a path. The root itself is opened by path
//!   (`CreateFileW` with `FILE_FLAG_OPEN_REPARSE_POINT`): as on Linux, the components above the
//!   root are resolved by the system, the root itself must not be a reparse point. A volume mounted
//!   on a folder is such a reparse point, so a store on a folder-mounted volume is addressed by its
//!   drive letter or `\\?\Volume{GUID}\` path.
//! - **Rename without replace** is `FileRenameInformationEx` without
//!   `FILE_RENAME_REPLACE_IF_EXISTS`, relative to the destination directory's handle
//!   (`STATUS_OBJECT_NAME_COLLISION` is `EEXIST`). Rename with replace adds
//!   `FILE_RENAME_POSIX_SEMANTICS` (replace even when the old file is open, as `rename(2)`) and
//!   `FILE_RENAME_IGNORE_READONLY_ATTRIBUTE` (a 0444 file is replaced, as on Linux). Without
//!   `FileRenameInformationEx` (before Windows 10 1709, or a filesystem lacking it) the plain
//!   `FileRenameInformation` with `ReplaceIfExists` is used.
//! - **Hard links** are `FileLinkInformation` relative to the destination directory's handle,
//!   never replacing.
//! - **Open files never pin a directory.** NTFS refuses to rename a directory while anything
//!   below it is open by name (with or without `FILE_SHARE_DELETE`); Linux does not care. So every
//!   handle the store keeps or hands out (the root, a directory from `sub`, `.lock`, a file from
//!   `open_ro` or `create_new`, hence `W` given to a prove worker) is reopened by its file id once the
//!   no-reparse check has passed on the by-name handle; a by-id handle is not under any directory.
//!   Short-lived by-name opens (a `stat` in flight on another thread) and foreign ones (an indexer,
//!   a virus scanner, a worker that opened `W` by path) can still refuse a rename, link or delete
//!   for a moment: those calls are retried for about a second before the error (`EACCES` or
//!   `EBUSY`) is returned. A foreign process that keeps a file open *by path* blocks the eviction or
//!   deletion of its version until it closes it (on Linux the removal would go ahead).
//! - **Unlink and rmdir** set `FileDispositionInfoEx` with `FILE_DISPOSITION_FLAG_POSIX_SEMANTICS`
//!   (the name is gone when the call returns, even while another handle has the file open, as
//!   `unlink(2)`) and `IGNORE_READONLY_ATTRIBUTE`. A reparse point is deleted as itself.
//! - **Durability**: `FlushFileBuffers` on files, and on directories through a fresh handle with
//!   `FILE_ADD_FILE` access (NTFS and ReFS flush the directory's metadata), at exactly the points
//!   where Linux `fsync`s a directory.
//! - **Filesystems**: NTFS and ReFS on a local volume (the file system name from
//!   `GetVolumeInformationByHandleW`; a remote or DFS device from `FileFsDeviceInformation` is
//!   refused whatever name it reports). See [`classify_fs_name`] for the `f_type` codes.
//! - **Free space**: `FileFsFullSizeInformation`'s caller-available units (quota-aware, as
//!   `f_bavail`).
//! - **The store lock** is `std::fs::File::try_lock` in `store.rs`, which is `LockFileEx`
//!   (exclusive, fail immediately) on Windows. Unlike `flock`, a Windows byte-range lock is
//!   mandatory: nobody else can read or write `.lock` while it is held (nothing does).
//! - **Random bytes**: `BCryptGenRandom` with the system-preferred RNG.
//! - **Permissions**: the store's safety never depends on mode bits (they only keep published
//!   files from being rewritten by accident), so ACLs are inherited from the root's. Where Linux
//!   makes every directory below the root mode 0700, the miner makes a root it creates (`zkminer
//!   witness init-store`) with a protected DACL granting only its account, SYSTEM and
//!   Administrators, and checks the root's ACL at every open and in `zkminer doctor` (a volume's
//!   root gives Authenticated Users Modify on everything below it): `zkminer-cli`'s
//!   `run::store_access`. `fchmod` to a mode without write bits sets `FILE_ATTRIBUTE_READONLY`,
//!   the Windows analogue of 0444 for the same purpose.
//! - **Mount point** (`require_dedicated_mount`): the root must be the root directory of its
//!   volume (its volume-relative name is `\`). Crossing into another volume below the root needs a
//!   mount-point reparse point, which the walk refuses, so no `st_dev` comparison is needed.
//! - **Errors** are mapped onto the Linux errno values (see [`errc`]) by [`errno`], so the store
//!   classifies them exactly as on Linux.
//!
//! - **Handles are never inherited** by child processes (no `OBJ_INHERIT`, no inheritable
//!   security attributes), as `O_CLOEXEC`.
//!
//! Differences that remain: NTFS name lookup is case-insensitive by default, so a `V1` written
//! by someone else is what a lookup of `v1` finds (the store only creates lowercase names, and a
//! creation over it is `EEXIST`, never a second entry; the scan lists it under its own spelling,
//! which does not parse, as an anomaly; its contents are verified like any other). Entry names
//! from listings may be any UTF-16 (debris is removed whatever its name); store-created names are
//! ASCII.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::mem::{offset_of, size_of, MaybeUninit};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::Path;
use std::ptr;

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    NtCreateFile, NtQueryVolumeInformationFile, NtSetInformationFile, FILE_LINK_INFORMATION,
    FILE_RENAME_INFORMATION,
};
use windows_sys::Win32::Foundation::{
    GetLastError, RtlNtStatusToDosError, HANDLE, INVALID_HANDLE_VALUE, NTSTATUS, UNICODE_STRING,
};
use windows_sys::Win32::Security::Cryptography::{
    BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ExtendedFileIdType, FlushFileBuffers, GetFileInformationByHandle,
    GetFileInformationByHandleEx, GetVolumeInformationByHandleW, OpenFileById,
    SetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_TAG_INFO,
    FILE_BASIC_INFO, FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_ID_DESCRIPTOR,
    FILE_ID_DESCRIPTOR_0, FILE_ID_INFO, FILE_STANDARD_INFO,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use super::{Dir, Entry, Kind, Stat};
use crate::faults::{self, Op};

/// The Linux errno values, which the store's classification uses on every platform.
pub(crate) mod errc {
    #![allow(dead_code)]
    pub(crate) const EPERM: i32 = 1;
    pub(crate) const ENOENT: i32 = 2;
    pub(crate) const EINTR: i32 = 4;
    pub(crate) const EIO: i32 = 5;
    pub(crate) const ENXIO: i32 = 6;
    pub(crate) const EBADF: i32 = 9;
    pub(crate) const EAGAIN: i32 = 11;
    pub(crate) const ENOMEM: i32 = 12;
    pub(crate) const EACCES: i32 = 13;
    pub(crate) const EBUSY: i32 = 16;
    pub(crate) const EEXIST: i32 = 17;
    pub(crate) const EXDEV: i32 = 18;
    pub(crate) const ENOTDIR: i32 = 20;
    pub(crate) const EISDIR: i32 = 21;
    pub(crate) const EINVAL: i32 = 22;
    pub(crate) const EMFILE: i32 = 24;
    pub(crate) const ENOSPC: i32 = 28;
    pub(crate) const EROFS: i32 = 30;
    pub(crate) const ENAMETOOLONG: i32 = 36;
    pub(crate) const ENOTEMPTY: i32 = 39;
    pub(crate) const ELOOP: i32 = 40;
    pub(crate) const EOPNOTSUPP: i32 = 95;
    pub(crate) const EDQUOT: i32 = 122;
}

// Access rights, share modes, attributes and NtCreateFile options (winnt.h / ntifs.h).
const FILE_READ_DATA: u32 = 0x0001; // FILE_LIST_DIRECTORY on a directory
const FILE_WRITE_DATA: u32 = 0x0002; // FILE_ADD_FILE on a directory
const FILE_TRAVERSE: u32 = 0x0020;
const FILE_READ_ATTRIBUTES: u32 = 0x0080;
const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
const DELETE: u32 = 0x0001_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const FILE_GENERIC_READ: u32 = 0x0012_0089;
const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
const FILE_SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;
const FILE_ATTRIBUTE_READONLY: u32 = 0x0001;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x0080;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
/// `IsReparseTagNameSurrogate`: the reparse point stands for another name (symlink, junction).
const REPARSE_TAG_NAME_SURROGATE: u32 = 0x2000_0000;
/// `IO_REPARSE_TAG_DEDUP`: a file Windows Server data deduplication has optimised.
const IO_REPARSE_TAG_DEDUP: u32 = 0x8000_0013;
/// `IO_REPARSE_TAG_WOF`: a file the Windows Overlay Filter keeps compressed (`compact /exe`).
const IO_REPARSE_TAG_WOF: u32 = 0x8000_0017;

const FILE_OPEN: u32 = 1;
const FILE_CREATE: u32 = 2;
const FILE_OPEN_IF: u32 = 3;
const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

const OPEN_EXISTING: u32 = 3;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

// GetFileInformationByHandleEx / SetFileInformationByHandle classes.
const FILE_BASIC_INFO_CLASS: i32 = 0;
const FILE_STANDARD_INFO_CLASS: i32 = 1;
const FILE_NAME_INFO_CLASS: i32 = 2;
const FILE_DISPOSITION_INFO_CLASS: i32 = 4;
const FILE_ATTRIBUTE_TAG_INFO_CLASS: i32 = 9;
const FILE_FULL_DIRECTORY_INFO_CLASS: i32 = 14;
const FILE_ID_INFO_CLASS: i32 = 18;
const FILE_DISPOSITION_INFO_EX_CLASS: i32 = 21;
// NtSetInformationFile / NtQueryVolumeInformationFile classes.
const FILE_RENAME_INFORMATION_CLASS: i32 = 10;
const FILE_LINK_INFORMATION_CLASS: i32 = 11;
const FILE_RENAME_INFORMATION_EX_CLASS: i32 = 65;
const FILE_FS_DEVICE_INFORMATION_CLASS: i32 = 4;
const FILE_FS_FULL_SIZE_INFORMATION_CLASS: i32 = 7;

const FILE_RENAME_REPLACE_IF_EXISTS: u32 = 0x1;
const FILE_RENAME_POSIX_SEMANTICS: u32 = 0x2;
const FILE_RENAME_IGNORE_READONLY_ATTRIBUTE: u32 = 0x40;
const FILE_DISPOSITION_DELETE: u32 = 0x1;
const FILE_DISPOSITION_POSIX_SEMANTICS: u32 = 0x2;
const FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE: u32 = 0x10;

const FILE_REMOTE_DEVICE: u32 = 0x10;
const FILE_DEVICE_DFS: u32 = 0x06;
const FILE_DEVICE_NETWORK: u32 = 0x12;
const FILE_DEVICE_NETWORK_FILE_SYSTEM: u32 = 0x14;
const FILE_DEVICE_DFS_FILE_SYSTEM: u32 = 0x35;
const FILE_DEVICE_DFS_VOLUME: u32 = 0x36;

// NTSTATUS values that Win32 error codes do not tell apart.
const STATUS_NOT_IMPLEMENTED: u32 = 0xC000_0002;
const STATUS_INVALID_INFO_CLASS: u32 = 0xC000_0003;
const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
const STATUS_DELETE_PENDING: u32 = 0xC000_0056;
const STATUS_FILE_IS_A_DIRECTORY: u32 = 0xC000_00BA;
const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;
const STATUS_NOT_A_DIRECTORY: u32 = 0xC000_0103;

// Win32 error codes (winerror.h).
const ERROR_INVALID_FUNCTION: u32 = 1;
const ERROR_NO_MORE_FILES: u32 = 18;
const ERROR_NOT_SUPPORTED: u32 = 50;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_STOPPED_ON_SYMLINK: u32 = 681;

/// `f_type` of an NTFS volume: the file system name's ASCII bytes, big-endian (`"NTFS"`).
pub(crate) const NTFS_FS_TYPE: u32 = u32::from_be_bytes(*b"NTFS");
/// `f_type` of a ReFS volume (`"ReFS"`).
pub(crate) const REFS_FS_TYPE: u32 = u32::from_be_bytes(*b"ReFS");
/// `f_type` of any remote or DFS volume, whatever file system name it reports (`"REMT"`).
pub(crate) const REMOTE_FS_TYPE: u32 = u32::from_be_bytes(*b"REMT");
/// `f_type` of a local file system whose name is longer than four bytes but begins like an
/// accepted one, so it can never be mistaken for it.
const OTHER_FS_TYPE: u32 = u32::MAX;

/// NTFS and ReFS only (the Windows counterpart of the Linux allowlist): local, journaled or
/// copy-on-write, with the rename, link and flush semantics the store relies on. FAT, exFAT,
/// UDF, CDFS, network redirectors (SMB, NFS, WebDAV, DFS) and every other file system are refused.
pub(crate) fn supported_fs_type(f_type: u32) -> bool {
    matches!(f_type, NTFS_FS_TYPE | REFS_FS_TYPE)
}

/// The `f_type` reported for a volume: [`REMOTE_FS_TYPE`] for a remote device, otherwise the
/// first four bytes of the file system name, big-endian (`"FAT32"` is `0x46415433`), with only an
/// exact `NTFS` or `ReFS` giving the accepted codes.
pub(crate) fn classify_fs_name(name: &str, remote: bool) -> u32 {
    if remote {
        return REMOTE_FS_TYPE;
    }
    match name {
        "NTFS" => NTFS_FS_TYPE,
        "ReFS" => REFS_FS_TYPE,
        _ => {
            let mut b = [b' '; 4];
            for (d, s) in b.iter_mut().zip(name.bytes()) {
                *d = s;
            }
            match u32::from_be_bytes(b) {
                NTFS_FS_TYPE | REFS_FS_TYPE | REMOTE_FS_TYPE => OTHER_FS_TYPE,
                t => t,
            }
        }
    }
}

/// An OS error together with the errno it maps to (the NT status codes `RtlNtStatusToDosError`
/// folds together, such as a directory where a file was expected, are kept apart here).
#[derive(Debug)]
struct SysError {
    errno: i32,
    os: Option<i32>,
}

impl std::fmt::Display for SysError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.os {
            Some(c) => write!(
                f,
                "{} (errno {})",
                io::Error::from_raw_os_error(c),
                self.errno
            ),
            None => write!(f, "errno {}", self.errno),
        }
    }
}

impl std::error::Error for SysError {}

fn sys_error(errno: i32, os: Option<i32>) -> io::Error {
    let kind = match errno {
        errc::ENOENT => io::ErrorKind::NotFound,
        errc::EEXIST => io::ErrorKind::AlreadyExists,
        errc::EACCES | errc::EPERM => io::ErrorKind::PermissionDenied,
        errc::EINTR => io::ErrorKind::Interrupted,
        errc::EAGAIN => io::ErrorKind::WouldBlock,
        errc::EINVAL => io::ErrorKind::InvalidInput,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, SysError { errno, os })
}

/// An injected errno as an `io::Error` (the fault seam).
#[cfg(test)]
pub(crate) fn errno_error(errno: i32) -> io::Error {
    sys_error(errno, None)
}

/// The errno an error stands for: the one it carries, or its Win32 code mapped onto errno values.
/// A Win32 code without an errno equivalent is returned negated (`-code`), so it can be told
/// apart from every errno while still being reported.
pub(crate) fn errno(e: &io::Error) -> Option<i32> {
    if let Some(s) = e.get_ref().and_then(|r| r.downcast_ref::<SysError>()) {
        return Some(s.errno);
    }
    e.raw_os_error().map(|c| win32_to_errno(c as u32))
}

pub(crate) fn is_enoent(e: &io::Error) -> bool {
    errno(e) == Some(errc::ENOENT)
}

/// The open refused the entry: it is a reparse point (`ELOOP`) or not a directory (`ENOTDIR`).
pub(crate) fn is_not_a_real_dir(e: &io::Error) -> bool {
    matches!(errno(e), Some(errc::ELOOP) | Some(errc::ENOTDIR))
}

fn win32_to_errno(code: u32) -> i32 {
    use errc::*;
    match code {
        2 | 3 | 15 => ENOENT,       // FILE_NOT_FOUND, PATH_NOT_FOUND, INVALID_DRIVE
        5 => EACCES,                // ACCESS_DENIED
        1314 => EPERM,              // PRIVILEGE_NOT_HELD
        80 | 183 => EEXIST,         // FILE_EXISTS, ALREADY_EXISTS
        145 => ENOTEMPTY,           // DIR_NOT_EMPTY
        267 => ENOTDIR,             // DIRECTORY
        681 | 1921 | 4395 => ELOOP, // STOPPED_ON_SYMLINK, CANT_RESOLVE_FILENAME, REPARSE_POINT_ENCOUNTERED
        39 | 112 => ENOSPC,         // HANDLE_DISK_FULL, DISK_FULL
        1295 => EDQUOT,             // DISK_QUOTA_EXCEEDED
        19 => EROFS,                // WRITE_PROTECT
        8 | 14 | 1450 => ENOMEM,    // NOT_ENOUGH_MEMORY, OUTOFMEMORY, NO_SYSTEM_RESOURCES
        32 => EBUSY,                // SHARING_VIOLATION
        33 => EAGAIN,               // LOCK_VIOLATION
        17 => EXDEV,                // NOT_SAME_DEVICE
        87 | 123 | 161 => EINVAL,   // INVALID_PARAMETER, INVALID_NAME, BAD_PATHNAME
        206 => ENAMETOOLONG,        // FILENAME_EXCED_RANGE
        1 | 50 => EOPNOTSUPP,       // INVALID_FUNCTION, NOT_SUPPORTED
        4 => EMFILE,                // TOO_MANY_OPEN_FILES
        6 => EBADF,                 // INVALID_HANDLE
        // Media and device failures: the outcome of the call is unknown, as with EIO on Linux.
        21 | 23 | 25 | 27 | 29 | 30 | 31 | 55 | 433 | 483 | 1117 | 1167 | 1392 | 1393 | 1617 => EIO,
        c => -(c.min(i32::MAX as u32) as i32),
    }
}

fn nt_error(status: NTSTATUS) -> io::Error {
    // SAFETY: a pure status-code translation.
    let win = unsafe { RtlNtStatusToDosError(status) };
    let errno = match status as u32 {
        STATUS_FILE_IS_A_DIRECTORY => errc::EISDIR,
        STATUS_NOT_A_DIRECTORY => errc::ENOTDIR,
        // Being deleted by someone else (non-POSIX delete): the name is already as good as gone.
        STATUS_DELETE_PENDING => errc::ENOENT,
        _ => return io::Error::from_raw_os_error(win as i32),
    };
    sys_error(errno, Some(win as i32))
}

fn last_error() -> io::Error {
    io::Error::last_os_error()
}

/// One path component as UTF-16: never empty, `.`, `..`, or containing `\`, `/`, `:` (an
/// alternate data stream) or NUL.
fn cname(name: &OsStr) -> io::Result<Vec<u16>> {
    let w: Vec<u16> = name.encode_wide().collect();
    let dot = u16::from(b'.');
    let bad = |c: &u16| matches!(*c, 0 | 0x2f | 0x5c | 0x3a);
    if w.is_empty() || w == [dot] || w == [dot, dot] || w.iter().any(bad) {
        return Err(sys_error(errc::EINVAL, None));
    }
    Ok(w)
}

/// `NtCreateFile` of the single component `name` relative to the directory handle `root` (an
/// empty `name` reopens `root` itself). A reparse point is opened as itself, never followed.
fn nt_open(
    root: RawHandle,
    name: &[u16],
    access: u32,
    disposition: u32,
    options: u32,
) -> io::Result<OwnedHandle> {
    let bytes = name.len() * 2;
    if bytes > u16::MAX as usize {
        return Err(sys_error(errc::ENAMETOOLONG, None));
    }
    let us = UNICODE_STRING {
        Length: bytes as u16,
        MaximumLength: bytes as u16,
        Buffer: name.as_ptr() as *mut u16,
    };
    let oa = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: root as HANDLE,
        ObjectName: &us,
        Attributes: 0,
        SecurityDescriptor: ptr::null(),
        SecurityQualityOfService: ptr::null(),
    };
    let mut h: HANDLE = ptr::null_mut();
    // SAFETY: plain old data, filled by the call.
    let mut iosb: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // SAFETY: valid pointers for the duration of the call; the handle is owned below.
    let status = unsafe {
        NtCreateFile(
            &mut h,
            access | SYNCHRONIZE,
            &oa,
            &mut iosb,
            ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_ALL,
            disposition,
            options | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
            ptr::null(),
            0,
        )
    };
    if status < 0 {
        return Err(nt_error(status));
    }
    // SAFETY: a fresh handle owned by nothing else.
    Ok(unsafe { OwnedHandle::from_raw_handle(h as RawHandle) })
}

/// Opens `path` by name, never following a final reparse point (the components above it are
/// resolved by the system, as `open(O_NOFOLLOW)` resolves them).
fn open_path_nofollow(path: &Path, access: u32) -> io::Result<OwnedHandle> {
    let mut w: Vec<u16> = path.as_os_str().encode_wide().collect();
    if w.is_empty() || w.contains(&0) {
        return Err(sys_error(errc::EINVAL, None));
    }
    w.push(0);
    // SAFETY: a NUL-terminated path; the handle is owned below.
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            access | SYNCHRONIZE,
            FILE_SHARE_ALL,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(last_error());
    }
    // SAFETY: a fresh handle owned by nothing else.
    Ok(unsafe { OwnedHandle::from_raw_handle(h as RawHandle) })
}

/// Reopens the file behind `h` by its 128-bit file id (`OpenFileById`) and checks that the new
/// handle names the same file (it cannot be another unless a reparse point was followed: `h` keeps
/// the id allocated). A handle opened by id is not opened *under* any directory, so it does not
/// stop that directory or its ancestors from being renamed, which NTFS refuses while anything below
/// a directory is open by name (even with `FILE_SHARE_DELETE`, unlike Linux). `flags` is
/// `FILE_FLAG_OPEN_REPARSE_POINT` (never follow one), or 0 to open a file through the filter of its
/// reparse point ([`through_filter`]).
fn reopen_by_id(h: RawHandle, access: u32, flags: u32) -> io::Result<OwnedHandle> {
    let id: FILE_ID_INFO = info(h, FILE_ID_INFO_CLASS)?;
    let desc = FILE_ID_DESCRIPTOR {
        dwSize: size_of::<FILE_ID_DESCRIPTOR>() as u32,
        Type: ExtendedFileIdType,
        Anonymous: FILE_ID_DESCRIPTOR_0 {
            ExtendedFileId: id.FileId,
        },
    };
    // SAFETY: a valid descriptor and volume hint; the handle is owned below.
    let r = unsafe {
        OpenFileById(
            h as HANDLE,
            &desc,
            access | SYNCHRONIZE,
            FILE_SHARE_ALL,
            ptr::null(),
            FILE_FLAG_BACKUP_SEMANTICS | flags,
        )
    };
    if r == INVALID_HANDLE_VALUE {
        return Err(last_error());
    }
    // SAFETY: a fresh handle owned by nothing else.
    let new = unsafe { OwnedHandle::from_raw_handle(r as RawHandle) };
    let again: FILE_ID_INFO = info(new.as_raw_handle(), FILE_ID_INFO_CLASS)?;
    if again.VolumeSerialNumber != id.VolumeSerialNumber
        || again.FileId.Identifier != id.FileId.Identifier
    {
        return Err(sys_error(errc::EIO, None));
    }
    Ok(new)
}

/// Every handle the store keeps or hands out (directories, files read or being written) is
/// detached from its name this way, so a reader holding `W` open never blocks the rename that
/// evicts, deletes or publishes the version, as on Linux. Where the file system has no file ids
/// (only under `allow_any_filesystem`), the by-name handle is kept.
fn detach(h: OwnedHandle, access: u32) -> OwnedHandle {
    reopen_by_id(h.as_raw_handle(), access, FILE_FLAG_OPEN_REPARSE_POINT).unwrap_or(h)
}

/// A file Windows stores differently ([`stored_differently`]), reopened by its file id *through*
/// its filter driver (without `FILE_FLAG_OPEN_REPARSE_POINT`), so reads return the file's bytes as
/// any ordinary open sees them, not the stream behind the reparse point (which, for a compressed or
/// deduplicated file, need not hold them). The reopened handle must name the same file
/// ([`reopen_by_id`]): a link put in the reparse point's place meanwhile would name another and is
/// refused (`EIO`). Without the filter (a deduplicated volume on a system without deduplication:
/// `ERROR_CANT_ACCESS_FILE`, measured) the reopen fails with an I/O error, so the store says
/// unavailable, never corrupt. There is no fallback to the by-name handle.
fn through_filter(h: OwnedHandle, access: u32) -> io::Result<OwnedHandle> {
    reopen_by_id(h.as_raw_handle(), access, 0)
}

/// Runs `op` again while it fails as if something had the entry open (`EACCES`, `EBUSY`): an
/// open by name elsewhere (a store call in flight on another thread, a worker that opened `W` by
/// path, an indexer or virus scanner) refuses a rename, link or delete on Windows where Linux
/// would proceed. Gives up after about a second and returns the last error.
fn retry_busy<T>(mut op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let mut wait = std::time::Duration::from_millis(1);
    let mut left = std::time::Duration::from_millis(1000);
    loop {
        match op() {
            Err(e) if matches!(errno(&e), Some(errc::EACCES | errc::EBUSY)) && !left.is_zero() => {
                std::thread::sleep(wait.min(left));
                left = left.saturating_sub(wait);
                wait = (wait * 2).min(std::time::Duration::from_millis(100));
            }
            r => return r,
        }
    }
}

/// A fixed-size `GetFileInformationByHandleEx` class.
fn info<T: Copy>(h: RawHandle, class: i32) -> io::Result<T> {
    let mut v = MaybeUninit::<T>::zeroed();
    // SAFETY: a buffer of exactly `size_of::<T>()` bytes for the class whose struct is `T`.
    if unsafe {
        GetFileInformationByHandleEx(
            h as HANDLE,
            class,
            v.as_mut_ptr().cast(),
            size_of::<T>() as u32,
        )
    } == 0
    {
        return Err(last_error());
    }
    // SAFETY: filled by the call (and zeroed before it).
    Ok(unsafe { v.assume_init() })
}

fn set_info<T>(h: RawHandle, class: i32, v: &T) -> io::Result<()> {
    // SAFETY: `v` is the struct of `class`, valid for the call.
    if unsafe {
        SetFileInformationByHandle(
            h as HANDLE,
            class,
            (v as *const T).cast(),
            size_of::<T>() as u32,
        )
    } == 0
    {
        return Err(last_error());
    }
    Ok(())
}

fn attr_tag(h: RawHandle) -> io::Result<(u32, u32)> {
    let t: FILE_ATTRIBUTE_TAG_INFO = info(h, FILE_ATTRIBUTE_TAG_INFO_CLASS)?;
    Ok((t.FileAttributes, t.ReparseTag))
}

fn loop_error() -> io::Error {
    sys_error(errc::ELOOP, Some(ERROR_STOPPED_ON_SYMLINK as i32))
}

/// What a walk or a listing returns for a tree beyond its bounds (`super::Walk`): `ELOOP` (too
/// many levels), which the store reads as a bad layout.
pub(crate) fn refused_tree() -> io::Error {
    sys_error(errc::ELOOP, None)
}

/// Fails with `ELOOP` when the opened object is a reparse point; returns its attributes.
fn refuse_reparse(h: RawHandle) -> io::Result<u32> {
    let (attrs, _) = attr_tag(h)?;
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(loop_error());
    }
    Ok(attrs)
}

/// The two reparse tags Windows itself puts on an ordinary file to store its bytes another way:
/// WOF compression (`compact /c /exe`) and Windows Server data deduplication (files of 32 KB and
/// more, optimised by a scheduled job). Such a file is still a regular file whose bytes its filter
/// driver serves to any ordinary open, so the store reads it through the filter and verifies it as
/// usual ([`through_filter`]) instead of calling it corrupt. Every other reparse point (a link, a
/// cloud placeholder, HSM) stays refused.
fn stored_differently(tag: u32) -> bool {
    matches!(tag, IO_REPARSE_TAG_DEDUP | IO_REPARSE_TAG_WOF)
}

/// [`refuse_reparse`] for an entry opened as a file: `Ok(true)` when it is a file Windows stores
/// differently ([`stored_differently`]), to be read through its filter; `ELOOP` for any other
/// reparse point.
fn refuse_reparse_file(h: RawHandle) -> io::Result<bool> {
    let (attrs, tag) = attr_tag(h)?;
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return Ok(false);
    }
    if kind_of(attrs, tag) == Kind::File {
        return Ok(true);
    }
    Err(loop_error())
}

fn kind_of(attrs: u32, tag: u32) -> Kind {
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        if tag & REPARSE_TAG_NAME_SURROGATE != 0 {
            Kind::Symlink
        } else if attrs & FILE_ATTRIBUTE_DIRECTORY == 0 && stored_differently(tag) {
            Kind::File
        } else {
            Kind::Other
        }
    } else if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
        Kind::Dir
    } else {
        Kind::File
    }
}

/// `fstat` of a handle: type, size, and identity (volume serial number and 128-bit file id;
/// `GetFileInformationByHandle`'s 32-bit serial and 64-bit index where `FileIdInfo` is absent).
fn handle_stat(h: RawHandle) -> io::Result<Stat> {
    let (attrs, tag) = attr_tag(h)?;
    let st: FILE_STANDARD_INFO = info(h, FILE_STANDARD_INFO_CLASS)?;
    let (dev, ino) = match info::<FILE_ID_INFO>(h, FILE_ID_INFO_CLASS) {
        Ok(id) => (
            id.VolumeSerialNumber,
            u128::from_le_bytes(id.FileId.Identifier),
        ),
        Err(_) => {
            // SAFETY: plain old data filled by the call.
            let mut bh: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
            if unsafe { GetFileInformationByHandle(h as HANDLE, &mut bh) } == 0 {
                return Err(last_error());
            }
            (
                u64::from(bh.dwVolumeSerialNumber),
                (u128::from(bh.nFileIndexHigh) << 32) | u128::from(bh.nFileIndexLow),
            )
        }
    };
    Ok(Stat {
        kind: kind_of(attrs, tag),
        len: st.EndOfFile.max(0) as u64,
        dev,
        ino,
    })
}

/// `FILE_RENAME_INFORMATION` and `FILE_LINK_INFORMATION` share this layout: flags (or a
/// `BOOLEAN`), the destination directory handle, and the destination name.
fn name_info_buffer(flags: u32, dir: RawHandle, name: &[u16]) -> (Vec<u64>, u32) {
    let off = offset_of!(FILE_RENAME_INFORMATION, FileName);
    debug_assert_eq!(off, offset_of!(FILE_LINK_INFORMATION, FileName));
    let len = (off + name.len() * 2).max(size_of::<FILE_RENAME_INFORMATION>());
    let mut buf = vec![0u64; len.div_ceil(8)];
    let base = buf.as_mut_ptr().cast::<u8>();
    // SAFETY: `buf` is 8-aligned and at least `len` bytes, covering the header and the name.
    unsafe {
        let p = base.cast::<FILE_RENAME_INFORMATION>();
        (*p).Anonymous.Flags = flags;
        (*p).RootDirectory = dir as HANDLE;
        (*p).FileNameLength = (name.len() * 2) as u32;
        ptr::copy_nonoverlapping(name.as_ptr(), base.add(off).cast::<u16>(), name.len());
    }
    (buf, len as u32)
}

fn nt_set(h: RawHandle, class: i32, buf: &[u64], len: u32) -> Result<(), NTSTATUS> {
    // SAFETY: plain old data filled by the call.
    let mut iosb: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // SAFETY: `buf` holds `len` valid bytes of the class's struct.
    let status =
        unsafe { NtSetInformationFile(h as HANDLE, &mut iosb, buf.as_ptr().cast(), len, class) };
    if status < 0 {
        Err(status)
    } else {
        Ok(())
    }
}

fn unsupported_class(status: NTSTATUS) -> bool {
    matches!(
        status as u32,
        STATUS_INVALID_INFO_CLASS
            | STATUS_INVALID_PARAMETER
            | STATUS_NOT_SUPPORTED
            | STATUS_NOT_IMPLEMENTED
    )
}

/// Deletes the object behind `h` (opened with `DELETE`): POSIX semantics (the name goes now),
/// ignoring the read-only attribute. Where `FileDispositionInfoEx` is unsupported, clears the
/// read-only attribute and falls back to the classic delete-on-close.
fn dispose(h: RawHandle) -> io::Result<()> {
    let ex = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_DELETE
            | FILE_DISPOSITION_POSIX_SEMANTICS
            | FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE,
    };
    match set_info(h, FILE_DISPOSITION_INFO_EX_CLASS, &ex) {
        Ok(()) => Ok(()),
        Err(e)
            if matches!(
                e.raw_os_error().map(|c| c as u32),
                Some(ERROR_INVALID_PARAMETER | ERROR_NOT_SUPPORTED | ERROR_INVALID_FUNCTION)
            ) =>
        {
            let b: FILE_BASIC_INFO = info(h, FILE_BASIC_INFO_CLASS)?;
            if b.FileAttributes & FILE_ATTRIBUTE_READONLY != 0 {
                set_attributes(h, b.FileAttributes & !FILE_ATTRIBUTE_READONLY)?;
            }
            set_info(
                h,
                FILE_DISPOSITION_INFO_CLASS,
                &FILE_DISPOSITION_INFO { DeleteFile: 1 },
            )
        }
        Err(e) => Err(e),
    }
}

/// Sets the attributes, leaving the times alone (a zero time means "unchanged").
fn set_attributes(h: RawHandle, attrs: u32) -> io::Result<()> {
    let attrs = if attrs == 0 {
        FILE_ATTRIBUTE_NORMAL
    } else {
        attrs
    };
    let b = FILE_BASIC_INFO {
        CreationTime: 0,
        LastAccessTime: 0,
        LastWriteTime: 0,
        ChangeTime: 0,
        FileAttributes: attrs,
    };
    set_info(h, FILE_BASIC_INFO_CLASS, &b)
}

fn query_volume<T: Copy>(h: RawHandle, class: i32) -> io::Result<T> {
    let mut v = MaybeUninit::<T>::zeroed();
    // SAFETY: plain old data filled by the call.
    let mut iosb: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // SAFETY: a buffer of `size_of::<T>()` bytes for the class whose struct is `T`.
    let status = unsafe {
        NtQueryVolumeInformationFile(
            h as HANDLE,
            &mut iosb,
            v.as_mut_ptr().cast(),
            size_of::<T>() as u32,
            class,
        )
    };
    if status < 0 {
        return Err(nt_error(status));
    }
    // SAFETY: filled by the call (and zeroed before it).
    Ok(unsafe { v.assume_init() })
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FsDeviceInformation {
    device_type: u32,
    characteristics: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FsFullSizeInformation {
    total_allocation_units: i64,
    caller_available_allocation_units: i64,
    actual_available_allocation_units: i64,
    sectors_per_allocation_unit: u32,
    bytes_per_sector: u32,
}

/// The offsets of `FILE_FULL_DIR_INFO`'s fields (a variable-size record).
const DIR_NEXT: usize = 0;
const DIR_ATTRS: usize = 56;
const DIR_NAME_LEN: usize = 60;
const DIR_EA_SIZE: usize = 64;
const DIR_NAME: usize = 68;

const DIR_ACCESS: u32 = FILE_READ_DATA | FILE_TRAVERSE | FILE_READ_ATTRIBUTES;

impl Dir {
    fn raw(&self) -> RawHandle {
        self.h.as_raw_handle()
    }

    /// Opens `path` itself as a directory, refusing a final reparse point (the store root).
    pub(crate) fn open_path(path: &Path) -> io::Result<Dir> {
        faults::hit(Op::Open, || path.to_path_buf())?;
        let h = open_path_nofollow(path, DIR_ACCESS)?;
        let attrs = refuse_reparse(h.as_raw_handle())?;
        if attrs & FILE_ATTRIBUTE_DIRECTORY == 0 {
            return Err(sys_error(errc::ENOTDIR, None));
        }
        Ok(Dir {
            h: detach(h, DIR_ACCESS),
            path: path.to_path_buf(),
        })
    }

    /// Opens the subdirectory `name`, refusing a reparse point (`ELOOP`) or a non-directory
    /// (`ENOTDIR`).
    pub(crate) fn sub(&self, name: impl AsRef<OsStr>) -> io::Result<Dir> {
        let name = name.as_ref();
        faults::hit(Op::Open, || self.child(name))?;
        let w = cname(name)?;
        let h = nt_open(self.raw(), &w, DIR_ACCESS, FILE_OPEN, FILE_DIRECTORY_FILE)?;
        refuse_reparse(h.as_raw_handle())?;
        Ok(Dir {
            h: detach(h, DIR_ACCESS),
            path: self.child(name),
        })
    }

    /// The entry `name` itself, never followed (`fstatat(AT_SYMLINK_NOFOLLOW)`).
    pub(crate) fn stat(&self, name: impl AsRef<OsStr>) -> io::Result<Stat> {
        let w = cname(name.as_ref())?;
        let h = nt_open(self.raw(), &w, FILE_READ_ATTRIBUTES, FILE_OPEN, 0)?;
        handle_stat(h.as_raw_handle())
    }

    /// The directory itself.
    pub(crate) fn fstat(&self) -> io::Result<Stat> {
        handle_stat(self.raw())
    }

    /// The directory is the root directory of its volume (`require_dedicated_mount`).
    pub(crate) fn is_volume_root(&self) -> io::Result<bool> {
        // FILE_NAME_INFO: a u32 length in bytes, then the volume-relative name.
        let mut buf = [0u32; 130];
        // SAFETY: a buffer of `size_of_val(&buf)` bytes for FILE_NAME_INFO.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                self.raw() as HANDLE,
                FILE_NAME_INFO_CLASS,
                buf.as_mut_ptr().cast(),
                std::mem::size_of_val(&buf) as u32,
            )
        };
        if ok == 0 {
            // A longer name cannot be `\`.
            let e = last_error();
            return if e.raw_os_error() == Some(234) {
                Ok(false)
            } else {
                Err(e)
            }; // ERROR_MORE_DATA
        }
        Ok(buf[0] == 2 && (buf[1] & 0xffff) == u32::from(b'\\'))
    }

    /// Opens an existing file read-only without following a final reparse point (`ELOOP`); a file
    /// Windows stores differently (WOF compression, data deduplication) is read through its filter
    /// ([`stored_differently`]). Callers check the type with [`super::fstat_file`].
    pub(crate) fn open_ro(&self, name: impl AsRef<OsStr>) -> io::Result<File> {
        let name = name.as_ref();
        faults::hit(Op::Open, || self.child(name))?;
        let w = cname(name)?;
        let h = nt_open(self.raw(), &w, FILE_GENERIC_READ, FILE_OPEN, 0)?;
        if refuse_reparse_file(h.as_raw_handle())? {
            return through_filter(h, FILE_GENERIC_READ).map(File::from);
        }
        Ok(File::from(detach(h, FILE_GENERIC_READ)))
    }

    /// Opens (with `create`, creates) the lock file read-write, never through a reparse point (one
    /// Windows put there to store the file differently is the file itself: nothing is read from
    /// it, only locked).
    pub(crate) fn open_lock(&self, name: impl AsRef<OsStr>, create: bool) -> io::Result<File> {
        let name = name.as_ref();
        if create {
            faults::hit(Op::Create, || self.child(name))?;
        }
        let w = cname(name)?;
        let disposition = if create { FILE_OPEN_IF } else { FILE_OPEN };
        let access = FILE_GENERIC_READ | FILE_GENERIC_WRITE;
        let h = nt_open(self.raw(), &w, access, disposition, FILE_NON_DIRECTORY_FILE)?;
        refuse_reparse_file(h.as_raw_handle())?;
        Ok(File::from(detach(h, access)))
    }

    /// Creates a new file for writing (never an existing one, never through a reparse point).
    /// `mode` is not applied: the file inherits the directory's ACL (see the module docs).
    pub(crate) fn create_new(&self, name: impl AsRef<OsStr>, _mode: u32) -> io::Result<File> {
        let name = name.as_ref();
        faults::hit(Op::Create, || self.child(name))?;
        let w = cname(name)?;
        let access = FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES;
        let h = nt_open(self.raw(), &w, access, FILE_CREATE, FILE_NON_DIRECTORY_FILE)?;
        Ok(File::from(detach(h, access)))
    }

    pub(crate) fn mkdir(&self, name: impl AsRef<OsStr>) -> io::Result<()> {
        let name = name.as_ref();
        faults::hit(Op::Mkdir, || self.child(name))?;
        let w = cname(name)?;
        nt_open(
            self.raw(),
            &w,
            FILE_READ_DATA,
            FILE_CREATE,
            FILE_DIRECTORY_FILE,
        )
        .map(drop)
    }

    /// Renames `self/name` to `to/to_name`; with `noreplace`, an existing destination is `EEXIST`
    /// instead of being replaced.
    pub(crate) fn rename_to(
        &self,
        name: impl AsRef<OsStr>,
        to: &Dir,
        to_name: impl AsRef<OsStr>,
        noreplace: bool,
    ) -> io::Result<()> {
        let (name, to_name) = (name.as_ref(), to_name.as_ref());
        faults::hit(Op::Rename, || self.child(name))?;
        let (a, b) = (cname(name)?, cname(to_name)?);
        let flags = if noreplace {
            0
        } else {
            FILE_RENAME_REPLACE_IF_EXISTS
                | FILE_RENAME_POSIX_SEMANTICS
                | FILE_RENAME_IGNORE_READONLY_ATTRIBUTE
        };
        retry_busy(|| {
            let src = nt_open(self.raw(), &a, DELETE | FILE_READ_ATTRIBUTES, FILE_OPEN, 0)?;
            let (buf, len) = name_info_buffer(flags, to.raw(), &b);
            match nt_set(
                src.as_raw_handle(),
                FILE_RENAME_INFORMATION_EX_CLASS,
                &buf,
                len,
            ) {
                Ok(()) => Ok(()),
                Err(s) if unsupported_class(s) => {
                    // `ReplaceIfExists` is the first byte of the same field.
                    let (buf, len) = name_info_buffer(u32::from(!noreplace), to.raw(), &b);
                    nt_set(
                        src.as_raw_handle(),
                        FILE_RENAME_INFORMATION_CLASS,
                        &buf,
                        len,
                    )
                    .map_err(nt_error)
                }
                Err(s) => Err(nt_error(s)),
            }
        })
    }

    /// A hard link `to/to_name` of the file `self/name`; a reparse point is linked as itself,
    /// never followed; an existing destination is `EEXIST`.
    pub(crate) fn link_to(
        &self,
        name: impl AsRef<OsStr>,
        to: &Dir,
        to_name: impl AsRef<OsStr>,
    ) -> io::Result<()> {
        let (name, to_name) = (name.as_ref(), to_name.as_ref());
        faults::hit(Op::Link, || self.child(name))?;
        let (a, b) = (cname(name)?, cname(to_name)?);
        retry_busy(|| {
            let src = nt_open(self.raw(), &a, FILE_WRITE_ATTRIBUTES, FILE_OPEN, 0)?;
            let (buf, len) = name_info_buffer(0, to.raw(), &b);
            nt_set(src.as_raw_handle(), FILE_LINK_INFORMATION_CLASS, &buf, len).map_err(nt_error)
        })
    }

    /// Removes the non-directory `name` (a reparse point, even a directory junction, as itself);
    /// a real directory is `EISDIR`.
    pub(crate) fn unlink(&self, name: impl AsRef<OsStr>) -> io::Result<()> {
        let name = name.as_ref();
        faults::hit(Op::Unlink, || self.child(name))?;
        let w = cname(name)?;
        retry_busy(|| {
            let h = nt_open(
                self.raw(),
                &w,
                DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
                FILE_OPEN,
                0,
            )?;
            let (attrs, _) = attr_tag(h.as_raw_handle())?;
            if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 && attrs & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
                return Err(sys_error(errc::EISDIR, None));
            }
            dispose(h.as_raw_handle())
        })
    }

    /// Removes the empty directory `name`: `ENOTEMPTY` when it is not empty, `ENOTDIR` when it is
    /// not a directory or is a reparse point.
    pub(crate) fn rmdir(&self, name: impl AsRef<OsStr>) -> io::Result<()> {
        let name = name.as_ref();
        faults::hit(Op::Rmdir, || self.child(name))?;
        let w = cname(name)?;
        retry_busy(|| {
            let access = DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES;
            let h = nt_open(self.raw(), &w, access, FILE_OPEN, FILE_DIRECTORY_FILE)?;
            let (attrs, _) = attr_tag(h.as_raw_handle())?;
            if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(sys_error(errc::ENOTDIR, None));
            }
            dispose(h.as_raw_handle())
        })
    }

    /// Flushes the directory, so the entries created, renamed or removed in it are durable: a
    /// fresh handle with `FILE_ADD_FILE` (flushing needs write access), then `FlushFileBuffers`.
    /// Never retried after a failure (the caller poisons the store instead).
    pub(crate) fn fsync(&self) -> io::Result<()> {
        faults::hit(Op::Fsync, || self.path.clone())?;
        let h = nt_open(
            self.raw(),
            &[],
            FILE_WRITE_DATA,
            FILE_OPEN,
            FILE_DIRECTORY_FILE,
        )?;
        // SAFETY: a valid handle.
        if unsafe { FlushFileBuffers(h.as_raw_handle() as HANDLE) } == 0 {
            return Err(last_error());
        }
        Ok(())
    }

    /// Every entry except `.` and `..`, with its type from the listing (a reparse point is a
    /// `Symlink` when it is a name surrogate, `Other` otherwise), through a fresh handle so this
    /// listing has its own position. A directory of more than `max` entries, or with a name longer
    /// than `max_name` UTF-16 units, is refused ([`refused_tree`]) when the listing meets it, so
    /// neither is ever read whole.
    pub(super) fn list(&self, max: u64, max_name: usize) -> io::Result<Vec<Entry>> {
        faults::hit(Op::Open, || self.path.clone())?;
        let h = nt_open(
            self.raw(),
            &[],
            FILE_READ_DATA,
            FILE_OPEN,
            FILE_DIRECTORY_FILE,
        )?;
        let mut buf = vec![0u64; 8192];
        let bytes = buf.len() * 8;
        let mut out = Vec::new();
        loop {
            // SAFETY: a buffer of `bytes` bytes for FILE_FULL_DIR_INFO records.
            let ok = unsafe {
                GetFileInformationByHandleEx(
                    h.as_raw_handle() as HANDLE,
                    FILE_FULL_DIRECTORY_INFO_CLASS,
                    buf.as_mut_ptr().cast(),
                    bytes as u32,
                )
            };
            if ok == 0 {
                // SAFETY: reads the calling thread's last error.
                let code = unsafe { GetLastError() };
                if code == ERROR_NO_MORE_FILES {
                    return Ok(out);
                }
                return Err(io::Error::from_raw_os_error(code as i32));
            }
            let base = buf.as_ptr().cast::<u8>();
            let mut off = 0usize;
            loop {
                // SAFETY: the records the call wrote lie within `buf`; fields are read unaligned.
                let (next, attrs, name_len, ea) = unsafe {
                    let rec = base.add(off);
                    (
                        rec.add(DIR_NEXT).cast::<u32>().read_unaligned() as usize,
                        rec.add(DIR_ATTRS).cast::<u32>().read_unaligned(),
                        rec.add(DIR_NAME_LEN).cast::<u32>().read_unaligned() as usize,
                        rec.add(DIR_EA_SIZE).cast::<u32>().read_unaligned(),
                    )
                };
                if off + DIR_NAME + name_len > bytes {
                    return Err(sys_error(errc::EIO, None));
                }
                let mut name = vec![0u16; name_len / 2];
                // SAFETY: `name_len` bytes of name follow the record header, within `buf`.
                unsafe {
                    ptr::copy_nonoverlapping(
                        base.add(off + DIR_NAME),
                        name.as_mut_ptr().cast::<u8>(),
                        name_len,
                    )
                };
                let dot = u16::from(b'.');
                if name != [dot] && name != [dot, dot] {
                    if out.len() as u64 >= max || name.len() > max_name {
                        return Err(refused_tree());
                    }
                    // With FILE_ATTRIBUTE_REPARSE_POINT set, EaSize holds the reparse tag.
                    out.push(Entry {
                        name: OsString::from_wide(&name),
                        kind: kind_of(attrs, ea),
                    });
                }
                if next == 0 {
                    break;
                }
                off += next;
            }
        }
    }

    /// The file system's `f_type` code ([`classify_fs_name`]).
    pub(crate) fn fs_type(&self) -> io::Result<u32> {
        let dev: FsDeviceInformation = query_volume(self.raw(), FILE_FS_DEVICE_INFORMATION_CLASS)?;
        let remote = dev.characteristics & FILE_REMOTE_DEVICE != 0
            || matches!(
                dev.device_type,
                FILE_DEVICE_DFS
                    | FILE_DEVICE_NETWORK
                    | FILE_DEVICE_NETWORK_FILE_SYSTEM
                    | FILE_DEVICE_DFS_FILE_SYSTEM
                    | FILE_DEVICE_DFS_VOLUME
            );
        let mut name = [0u16; 64];
        // SAFETY: a buffer of `name.len()` UTF-16 units; every other output is optional.
        let ok = unsafe {
            GetVolumeInformationByHandleW(
                self.raw() as HANDLE,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                name.as_mut_ptr(),
                name.len() as u32,
            )
        };
        if ok == 0 {
            return Err(last_error());
        }
        let n = name.iter().position(|&c| c == 0).unwrap_or(name.len());
        Ok(classify_fs_name(
            &String::from_utf16_lossy(&name[..n]),
            remote,
        ))
    }

    /// Bytes available to this caller (quota-aware, as `f_bavail × f_frsize`).
    pub(crate) fn avail_bytes(&self) -> io::Result<u64> {
        let s: FsFullSizeInformation =
            query_volume(self.raw(), FILE_FS_FULL_SIZE_INFORMATION_CLASS)?;
        let _ = (
            s.total_allocation_units,
            s.actual_available_allocation_units,
        );
        Ok((s.caller_available_allocation_units.max(0) as u64)
            .saturating_mul(u64::from(s.sectors_per_allocation_unit))
            .saturating_mul(u64::from(s.bytes_per_sector)))
    }
}

/// The entry at `path` itself, never following a final reparse point (`symlink_metadata`, with
/// the 128-bit file id).
pub(crate) fn path_stat(path: &Path) -> io::Result<Stat> {
    let h = open_path_nofollow(path, FILE_READ_ATTRIBUTES)?;
    handle_stat(h.as_raw_handle())
}

/// The type, size and identity of an open file.
pub(crate) fn fstat_file(f: &File) -> io::Result<Stat> {
    handle_stat(f.as_raw_handle())
}

/// `fchmod` through the fault seam: a mode without write bits sets `FILE_ATTRIBUTE_READONLY`, one
/// with them clears it; the ACL is left to inheritance.
pub(crate) fn fchmod(f: &File, mode: u32, path: &Path) -> io::Result<()> {
    faults::hit(Op::Chmod, || path.to_path_buf())?;
    let h = f.as_raw_handle();
    let b: FILE_BASIC_INFO = info(h, FILE_BASIC_INFO_CLASS)?;
    let attrs = if mode & 0o222 == 0 {
        b.FileAttributes | FILE_ATTRIBUTE_READONLY
    } else {
        b.FileAttributes & !FILE_ATTRIBUTE_READONLY
    };
    if attrs == b.FileAttributes {
        return Ok(());
    }
    set_attributes(h, attrs)
}

/// `FlushFileBuffers` through the fault seam. Never retried after a failure.
pub(crate) fn fsync_file(f: &File, path: &Path) -> io::Result<()> {
    faults::hit(Op::Fsync, || path.to_path_buf())?;
    // SAFETY: a valid handle.
    if unsafe { FlushFileBuffers(f.as_raw_handle() as HANDLE) } == 0 {
        return Err(last_error());
    }
    Ok(())
}

/// Fills `buf` from the system-preferred RNG (`BCryptGenRandom`).
pub(crate) fn random_bytes(buf: &mut [u8]) -> io::Result<()> {
    for chunk in buf.chunks_mut(u32::MAX as usize) {
        // SAFETY: `chunk` is a valid writable buffer of `chunk.len()` bytes.
        let status = unsafe {
            BCryptGenRandom(
                ptr::null_mut(),
                chunk.as_mut_ptr(),
                chunk.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status < 0 {
            return Err(nt_error(status));
        }
    }
    Ok(())
}

/// Nothing to clear: Windows file handles carry no non-blocking status flag.
pub(crate) fn clear_nonblock(_f: &File) -> io::Result<()> {
    Ok(())
}

/// Labels the open file `f` Medium, refusing read, write and execute up: no Low-integrity process
/// of the user (a GPU worker) can open it with the access `LockFileEx` takes, so none can hold
/// `.lock` while the miner does not and keep the store from opening, nor open it at all (read and
/// write up alone leave it the execute rights, and a handle opened with them and no sharing keeps
/// the store from opening the file). Through a second handle to the same file object
/// (`ReOpenFile`, never a path), with the right a label needs.
pub(crate) fn label_no_read_up(f: &File) -> io::Result<()> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        ReOpenFile, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl: *const u16,
            revision: u32,
            descriptor: *mut *mut core::ffi::c_void,
            size: *mut u32,
        ) -> i32;
        fn SetKernelObjectSecurity(
            handle: HANDLE,
            information: u32,
            descriptor: *mut core::ffi::c_void,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(mem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    }
    const WRITE_OWNER: u32 = 0x0008_0000;
    const LABEL_SECURITY_INFORMATION: u32 = 0x10;
    // SAFETY: a live handle; the new one is owned below.
    let h = unsafe {
        ReOpenFile(
            f.as_raw_handle() as HANDLE,
            WRITE_OWNER,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            0,
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just opened.
    let h = unsafe { OwnedHandle::from_raw_handle(h as _) };
    let sddl: Vec<u16> = "S:(ML;;NWNRNX;;;ME)".encode_utf16().chain([0]).collect();
    let mut sd = std::ptr::null_mut();
    // SAFETY: a NUL-terminated string; the descriptor is freed below.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut sd,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a handle with WRITE_OWNER and a valid descriptor; Medium is at or below the caller's.
    let ok = unsafe {
        SetKernelObjectSecurity(h.as_raw_handle() as HANDLE, LABEL_SECURITY_INFORMATION, sd)
    };
    let err = (ok == 0).then(io::Error::last_os_error);
    // SAFETY: from ConvertStringSecurityDescriptorToSecurityDescriptorW.
    unsafe { LocalFree(sd) };
    err.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fs_names() {
        assert_eq!(classify_fs_name("NTFS", false), NTFS_FS_TYPE);
        assert_eq!(classify_fs_name("ReFS", false), REFS_FS_TYPE);
        assert!(supported_fs_type(classify_fs_name("NTFS", false)));
        assert!(supported_fs_type(classify_fs_name("ReFS", false)));
        for refused in [
            "FAT", "FAT32", "exFAT", "UDF", "CDFS", "NTFSX", "ReFSv2", "ntfs", "refs", "", "9P",
            "CSVFS",
        ] {
            assert!(
                !supported_fs_type(classify_fs_name(refused, false)),
                "{refused}"
            );
        }
        // A remote volume is refused whatever name it reports.
        assert!(!supported_fs_type(classify_fs_name("NTFS", true)));
        assert_eq!(
            classify_fs_name("FAT32", false),
            u32::from_be_bytes(*b"FAT3")
        );
        assert_eq!(classify_fs_name("FAT", false), u32::from_be_bytes(*b"FAT "));
    }

    #[test]
    fn errno_mapping() {
        for (code, want) in [
            (2, errc::ENOENT),
            (3, errc::ENOENT),
            (80, errc::EEXIST),
            (183, errc::EEXIST),
            (145, errc::ENOTEMPTY),
            (112, errc::ENOSPC),
            (1295, errc::EDQUOT),
            (19, errc::EROFS),
            (1117, errc::EIO),
            (32, errc::EBUSY),
        ] {
            assert_eq!(
                errno(&io::Error::from_raw_os_error(code)),
                Some(want),
                "{code}"
            );
        }
        assert_eq!(errno(&io::Error::from_raw_os_error(9999)), Some(-9999));
        assert_eq!(errno(&errno_error(errc::EIO)), Some(errc::EIO));
        assert_eq!(
            errno(&nt_error(STATUS_FILE_IS_A_DIRECTORY as i32)),
            Some(errc::EISDIR)
        );
        assert_eq!(
            errno(&nt_error(STATUS_NOT_A_DIRECTORY as i32)),
            Some(errc::ENOTDIR)
        );
        assert_eq!(errno(&nt_error(0xC000_0035u32 as i32)), Some(errc::EEXIST)); // OBJECT_NAME_COLLISION
        assert_eq!(errno(&nt_error(0xC000_0034u32 as i32)), Some(errc::ENOENT)); // OBJECT_NAME_NOT_FOUND
        assert_eq!(
            errno(&nt_error(0xC000_0101u32 as i32)),
            Some(errc::ENOTEMPTY)
        ); // DIRECTORY_NOT_EMPTY
    }

    /// What a listing or a stat calls an entry, by its attributes and reparse tag: a file Windows
    /// stores differently (WOF compression, data deduplication) is a file; a name surrogate is a
    /// link; every other reparse point, and either tag on a directory, is refused.
    #[test]
    fn kinds_by_reparse_tag() {
        const RP: u32 = FILE_ATTRIBUTE_REPARSE_POINT;
        const DIR: u32 = FILE_ATTRIBUTE_DIRECTORY;
        const ARCHIVE: u32 = 0x20;
        assert_eq!(kind_of(ARCHIVE, 0), Kind::File);
        assert_eq!(kind_of(DIR, 0), Kind::Dir);
        for tag in [IO_REPARSE_TAG_WOF, IO_REPARSE_TAG_DEDUP] {
            assert_eq!(kind_of(RP | ARCHIVE, tag), Kind::File, "{tag:#x}");
            assert_eq!(kind_of(RP | DIR, tag), Kind::Other, "{tag:#x}");
        }
        // Symlink, junction (mount point), WSL symlink.
        for tag in [0xA000_000C, 0xA000_0003, 0xA000_001D] {
            assert_eq!(kind_of(RP, tag), Kind::Symlink, "{tag:#x}");
            assert_eq!(kind_of(RP | DIR, tag), Kind::Symlink, "{tag:#x}");
        }
        // Cloud files, Azure File Sync, HSM, single-instance storage, a WSL FIFO, a third party's.
        for tag in [
            0x9000_001A,
            0x8000_001E,
            0xC000_0004,
            0x8000_0007,
            0x8000_0024,
            0x0000_1234,
        ] {
            assert_eq!(kind_of(RP | ARCHIVE, tag), Kind::Other, "{tag:#x}");
        }
    }

    #[test]
    fn component_names() {
        for bad in ["", ".", "..", "a/b", "a\\b", "a:b", "a\0b"] {
            assert!(cname(OsStr::new(bad)).is_err(), "{bad:?}");
        }
        assert!(cname(OsStr::new("v1")).is_ok());
        assert!(cname(OsStr::new("ünïcode")).is_ok());
    }
}
