//! The directories Low-integrity workers write ([`super::prepare_low_dirs`], [`super::label_env_dirs`]):
//! usable by every Low worker, and closed to any change of the directory itself.
//!
//! A Low process may write in these directories, and under the Low label it could also do what this
//! user may do to the directory object: delete or move it, turn it into a link in place, or give it
//! an access list that refuses this user everything (with an `OWNER RIGHTS` entry the owner's
//! implicit right to change the list goes too, and no ordinary tool of the account's opens it again).
//! Every later Low worker then failed to start, across restarts. So:
//!
//! - their parents are not Low-writable (`%LOCALAPPDATA%\zkminer\worker` is labelled Medium on the
//!   object alone, [`prepare_base`]; `~/.zkminer` has its own label): no Low process can put a file
//!   or a link where one of them goes, or move one away;
//! - each carries a protected access list ([`low_dir_dacl`]) that gives this user, on the directory
//!   object itself, only what using it takes: no process of the user's, the miner included, can
//!   rewrite its access list, delete it through itself, or turn it into a link. What is made in it is
//!   the user's in full. The miner still moves or deletes one through its parent, which is the user's
//!   at Medium. The Low label is set on the object alone ([`set_own_label`]), never walked through what
//!   is in it;
//! - one found as a file or a link, or with an access list or label the miner cannot use (left by an
//!   older version's Low worker), is removed as itself or set aside beside itself with a native
//!   rename that asks only for the right to delete it ([`set_aside`]: every Win32 call adds
//!   `SYNCHRONIZE`, which such an access list refuses), and made again, which is paged;
//! - what a Low process may have made is deleted only off the worker spawner thread
//!   ([`remove_later`]): a Low process can hold an oplock on a file it made and make each delete of
//!   it wait about ten seconds.

use std::ffi::c_void;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use super::{
    is_reparse_point, label_of_handle, same_label, sddl_tokens, set_security, wide, Descriptor,
    Handle, DACL_SECURITY_INFORMATION, LABEL_SECURITY_INFORMATION, LOW_WRITABLE_DIR,
    SE_FILE_OBJECT, WRITE_DAC, WRITE_OWNER,
};

const READ_CONTROL: u32 = 0x0002_0000;
const DELETE: u32 = 0x0001_0000;
const FILE_READ_ATTRIBUTES: u32 = 0x80;
const FILE_SHARE_ALL: u32 = 0x7;
const SE_DACL_PROTECTED: u16 = 0x1000;

/// The label of the directory the Low directories are made in: Medium, no write up, on the object
/// alone (what a directory without a label has, made explicit so an older version's inheritable Low
/// label is gone): a Low process can neither add an entry nor remove one.
pub(super) const MEDIUM_DIR_LABEL: &str = "S:(ML;;NW;;;ME)";

/// The access list of every Low directory, for the user `user` (a SID): on the directory object,
/// list it, add a file or a subdirectory, read its extended attributes and attributes, traverse it,
/// delete what is in it, read its access list and set its label (`0x1A00EF`, with `SYNCHRONIZE`), and
/// nothing else: no `WRITE_DAC`, no `DELETE`, no `FILE_WRITE_ATTRIBUTES` (a link is made in place
/// with it), no `FILE_WRITE_EA`. Full control of what is made in it. SYSTEM full control. And an
/// `OWNER RIGHTS` entry with `SYNCHRONIZE` only, which takes away the owner's implicit `WRITE_DAC`
/// and `READ_CONTROL`. Protected: nothing is inherited.
pub(super) fn low_dir_dacl(user: &str) -> String {
    format!("D:P(A;;0x1a00ef;;;{user})(A;OICIIO;FA;;;{user})(A;OICI;FA;;;SY)(A;;0x100000;;;OW)")
}

#[link(name = "advapi32")]
extern "system" {
    fn GetSecurityInfo(
        handle: Handle,
        object_type: i32,
        information: u32,
        owner: *mut *mut c_void,
        group: *mut *mut c_void,
        dacl: *mut *mut c_void,
        sacl: *mut *mut c_void,
        descriptor: *mut *mut c_void,
    ) -> u32;
    fn GetSecurityDescriptorControl(
        descriptor: *mut c_void,
        control: *mut u16,
        revision: *mut u32,
    ) -> i32;
    fn GetSecurityDescriptorDacl(
        descriptor: *mut c_void,
        present: *mut i32,
        dacl: *mut *mut c_void,
        defaulted: *mut i32,
    ) -> i32;
}

#[link(name = "ntdll")]
extern "system" {
    fn NtOpenFile(
        handle: *mut Handle,
        access: u32,
        attributes: *const ObjectAttributes,
        status: *mut [usize; 2],
        share: u32,
        options: u32,
    ) -> i32;
    fn NtSetInformationFile(
        handle: Handle,
        status: *mut [usize; 2],
        information: *const c_void,
        length: u32,
        class: u32,
    ) -> i32;
    fn RtlNtStatusToDosError(status: i32) -> u32;
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: Handle,
    object_name: *const UnicodeString,
    attributes: u32,
    security_descriptor: *mut c_void,
    security_quality_of_service: *mut c_void,
}

/// Opens `path` itself (a link there as the link, never followed) with `access`, sharing everything.
fn open_itself(path: &Path, access: u32) -> io::Result<std::fs::File> {
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let name = wide(path.as_os_str());
    // SAFETY: a NUL-terminated path; the handle is owned by the `File` at once.
    unsafe {
        let handle = super::CreateFileW(
            name.as_ptr(),
            access,
            FILE_SHARE_ALL,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        );
        if handle as isize == -1 || handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(std::fs::File::from(OwnedHandle::from_raw_handle(handle)))
    }
}

/// `path` opened itself with `access`, checked through that handle to be a plain directory (not a
/// file, not a link).
fn open_plain_dir(path: &Path, access: u32) -> io::Result<std::fs::File> {
    let dir = open_itself(path, access | FILE_READ_ATTRIBUTES)?;
    let m = dir.metadata()?;
    if is_reparse_point(&m) || !m.is_dir() {
        return Err(io::Error::other("it is not a plain directory"));
    }
    Ok(dir)
}

/// The access control entries of `acl` (an ACL in memory), each as its bytes.
///
/// # Safety
/// `acl` points to a valid ACL.
unsafe fn aces(acl: *const u8) -> Vec<Vec<u8>> {
    // ACL: revision, padding, size (u16), count (u16), padding (u16); each ACE: type, flags, size.
    let count = usize::from(u16::from_le_bytes([*acl.add(4), *acl.add(5)]));
    let size = usize::from(u16::from_le_bytes([*acl.add(2), *acl.add(3)]));
    let mut at = 8usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if at + 4 > size {
            break;
        }
        let len = usize::from(u16::from_le_bytes([*acl.add(at + 2), *acl.add(at + 3)]));
        if len < 4 || at + len > size {
            break;
        }
        out.push(std::slice::from_raw_parts(acl.add(at), len).to_vec());
        at += len;
    }
    out
}

/// The DACL of the descriptor `descriptor`: whether it is protected, and its entries (`None`: no
/// DACL at all, which grants everyone everything).
///
/// # Safety
/// `descriptor` is a valid security descriptor.
unsafe fn dacl_of(descriptor: *mut c_void) -> io::Result<(bool, Option<Vec<Vec<u8>>>)> {
    let (mut control, mut revision) = (0u16, 0u32);
    if GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) == 0 {
        return Err(io::Error::last_os_error());
    }
    let (mut present, mut defaulted, mut dacl) = (0, 0, std::ptr::null_mut());
    if GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) == 0 {
        return Err(io::Error::last_os_error());
    }
    let entries = (present != 0 && !dacl.is_null()).then(|| aces(dacl.cast::<u8>()));
    Ok((control & SE_DACL_PROTECTED != 0, entries))
}

/// Whether the object `handle` (opened with `READ_CONTROL`) has `want`'s DACL, protected, entry for
/// entry.
fn has_dacl(handle: Handle, want: &Descriptor) -> io::Result<bool> {
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: an open handle and out-pointers; the descriptor is owned by `Descriptor` at once.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let have = Descriptor(descriptor);
    // SAFETY: two valid descriptors, alive for the calls.
    let (have, want) = unsafe { (dacl_of(have.0)?, dacl_of(want.0)?) };
    Ok(have.0 && want.0 && have.1.is_some() && have.1 == want.1)
}

/// Whether the mandatory label in `sddl` that applies to the object is inherited from its parent.
fn label_inherited(sddl: &str) -> bool {
    sddl.split('(').skip(1).any(|ace| {
        let fields: Vec<&str> = ace.trim_end_matches(')').split(';').collect();
        let ["ML", flags, ..] = fields.as_slice() else {
            return false;
        };
        let flags = sddl_tokens(flags);
        !flags.contains("IO") && flags.contains("ID")
    })
}

/// Sets the label in `sddl` on the object `handle` (opened with `READ_CONTROL | WRITE_OWNER`) alone,
/// unless the object carries that label already, set on itself (an inherited one goes when its
/// parent's changes), and reads it back. `SetKernelObjectSecurity`: nothing below the object is
/// opened or rewritten.
fn set_own_label(handle: Handle, sddl: &str) -> io::Result<()> {
    let ours = |have: &str| same_label(have, sddl) && !label_inherited(have);
    if ours(&label_of_handle(handle)?) {
        return Ok(());
    }
    let label = Descriptor::from_sddl(sddl)?;
    set_security(handle, LABEL_SECURITY_INFORMATION, label.0)?;
    if ours(&label_of_handle(handle)?) {
        Ok(())
    } else {
        Err(io::Error::other("its label did not take"))
    }
}

/// Makes the plain directory `dir` a Low directory: `dacl` and the Low label ([`LOW_WRITABLE_DIR`]),
/// each set on the object alone where it is not there already, and read back.
fn make_low(dir: &Path, dacl: &Descriptor) -> io::Result<()> {
    let handle = open_plain_dir(dir, READ_CONTROL | WRITE_OWNER)?;
    if !has_dacl(handle.as_raw_handle(), dacl)? {
        // A directory made by an older version (or just now) still lets this user rewrite it.
        let writable = open_plain_dir(dir, WRITE_DAC)?;
        set_security(writable.as_raw_handle(), DACL_SECURITY_INFORMATION, dacl.0)?;
        if !has_dacl(handle.as_raw_handle(), dacl)? {
            return Err(io::Error::other("its access list did not take"));
        }
    }
    set_own_label(handle.as_raw_handle(), LOW_WRITABLE_DIR)
}

/// The NT path of `path` (`\??\C:\...`, `\??\UNC\server\share\...`), for the native calls.
fn nt_path(path: &Path) -> io::Result<Vec<u16>> {
    let path = std::path::absolute(path)?;
    let text = path.to_string_lossy();
    let nt = if let Some(rest) = text.strip_prefix(r"\\?\") {
        format!(r"\??\{rest}")
    } else if let Some(rest) = text.strip_prefix(r"\\") {
        format!(r"\??\UNC\{rest}")
    } else {
        format!(r"\??\{text}")
    };
    Ok(nt.encode_utf16().collect())
}

/// An NTSTATUS as the Win32 error it stands for.
fn nt_error(status: i32) -> io::Error {
    // SAFETY: a plain conversion of a status code.
    io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32)
}

/// `path` itself (never followed) opened with exactly `access` and nothing added: no `SYNCHRONIZE`,
/// which every Win32 open asks for and an access list a Low process wrote may refuse. `DELETE` is
/// granted through the parent's right to delete what is in it, which this user has where the
/// parent is its own at Medium.
fn nt_open(path: &Path, access: u32) -> io::Result<OwnedHandle> {
    const OBJ_CASE_INSENSITIVE: u32 = 0x40;
    const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let name = nt_path(path)?;
    let bytes = u16::try_from(name.len() * 2)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "the path is too long"))?;
    let unicode = UnicodeString {
        length: bytes,
        maximum_length: bytes,
        buffer: name.as_ptr(),
    };
    let attributes = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: std::ptr::null_mut(),
        object_name: &unicode,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: std::ptr::null_mut(),
        security_quality_of_service: std::ptr::null_mut(),
    };
    let mut handle = std::ptr::null_mut();
    let mut io_status = [0usize; 2];
    // SAFETY: valid structures that outlive the call; the handle is owned at once.
    let status = unsafe {
        NtOpenFile(
            &mut handle,
            access,
            &attributes,
            &mut io_status,
            FILE_SHARE_ALL,
            FILE_OPEN_REPARSE_POINT,
        )
    };
    if status < 0 {
        return Err(nt_error(status));
    }
    // SAFETY: a handle the call just opened.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// A name beside `path`'s that nothing has yet: `<name>.broken-<seconds since 1970>-<random>`.
fn aside_name(path: &Path) -> Option<PathBuf> {
    use std::hash::{BuildHasher, Hasher};
    let name = path.file_name()?.to_string_lossy().into_owned();
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let random = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    Some(path.with_file_name(format!("{name}.broken-{seconds}-{random:016x}")))
}

/// Moves `path` (a file, a link or a directory, never followed) aside, to a new name beside it
/// ([`aside_name`]), with a native rename on a handle that has `DELETE` and nothing else
/// ([`nt_open`]). It fails while another process holds `path`, or a file in it, open without
/// sharing delete. Where it went.
pub(super) fn set_aside(path: &Path) -> io::Result<PathBuf> {
    const FILE_RENAME_INFORMATION: u32 = 10;
    let to = aside_name(path).ok_or_else(|| io::Error::other("no name to set it aside to"))?;
    let handle = nt_open(path, DELETE)?;
    let name = nt_path(&to)?;
    // FILE_RENAME_INFORMATION: ReplaceIfExists (a BOOLEAN, padded to 8), RootDirectory (a HANDLE),
    // FileNameLength (a ULONG, in bytes), then the name. In u64s, so the handle is aligned.
    let name_bytes = name.len() * 2;
    let length = 20 + name_bytes;
    let mut info = vec![0u64; length.div_ceil(8) + 1];
    // SAFETY: `info` holds `length` bytes and more; the writes stay inside it.
    unsafe {
        let base = info.as_mut_ptr().cast::<u8>();
        base.add(16)
            .cast::<u32>()
            .write_unaligned(name_bytes as u32);
        std::ptr::copy_nonoverlapping(name.as_ptr().cast::<u8>(), base.add(20), name_bytes);
    }
    let mut io_status = [0usize; 2];
    // SAFETY: a handle with DELETE, and a FILE_RENAME_INFORMATION of `length` bytes.
    let status = unsafe {
        NtSetInformationFile(
            handle.as_raw_handle(),
            &mut io_status,
            info.as_ptr().cast(),
            length as u32,
            FILE_RENAME_INFORMATION,
        )
    };
    if status < 0 {
        return Err(nt_error(status));
    }
    Ok(to)
}

/// Deletes `path` itself (a file, a link, or an empty directory) through a handle with `DELETE`
/// alone ([`nt_open`]): what a Low process left with an access list that refuses every Win32 call.
fn delete_natively(path: &Path) -> io::Result<()> {
    const FILE_DISPOSITION_INFORMATION: u32 = 13;
    let handle = nt_open(path, DELETE)?;
    let delete: u8 = 1;
    let mut io_status = [0usize; 2];
    // SAFETY: a handle with DELETE and a one-byte FILE_DISPOSITION_INFORMATION.
    let status = unsafe {
        NtSetInformationFile(
            handle.as_raw_handle(),
            &mut io_status,
            std::ptr::from_ref(&delete).cast(),
            1,
            FILE_DISPOSITION_INFORMATION,
        )
    };
    if status < 0 {
        return Err(nt_error(status));
    }
    Ok(())
}

/// The reparse tag of `path` itself (never followed), or `None` where it is no reparse point.
fn reparse_tag(path: &Path) -> io::Result<Option<u32>> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandleEx(
            file: Handle,
            class: i32,
            information: *mut c_void,
            size: u32,
        ) -> i32;
    }
    const FILE_ATTRIBUTE_TAG_INFO: i32 = 9;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let file = open_itself(path, FILE_READ_ATTRIBUTES)?;
    // FILE_ATTRIBUTE_TAG_INFO: the attributes, then the reparse tag.
    let mut info = [0u32; 2];
    // SAFETY: an open handle and an 8-byte buffer that outlives the call.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FILE_ATTRIBUTE_TAG_INFO,
            info.as_mut_ptr().cast(),
            8,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok((info[0] & FILE_ATTRIBUTE_REPARSE_POINT != 0).then_some(info[1]))
}

/// Whether `tag` is a cloud files reparse tag (`IO_REPARSE_TAG_CLOUD`, and `_1` to `_F`): the mark
/// of a file or folder a sync client keeps (OneDrive's, and any other on the Cloud Files API), not of
/// a link.
fn is_cloud_tag(tag: u32) -> bool {
    tag & !0x0000_F000 == 0x9000_001A
}

/// Whether `path` itself is kept by a sync client ([`is_cloud_tag`]).
pub(super) fn cloud_synced(path: &Path) -> bool {
    reparse_tag(path).is_ok_and(|tag| tag.is_some_and(is_cloud_tag))
}

/// Why `what` at `dir`, a folder a sync client keeps, is not used: not a link to remove, but a
/// place a worker's directory cannot be (what is written there is uploaded, and the client may
/// turn it back into a placeholder at any time).
pub(super) fn cloud_refusal(what: &str, dir: &Path) -> String {
    format!(
        "{what} {} is in a cloud-synced folder (OneDrive, or another sync client): the miner does \
         not use it, and does not remove it. Choose a local folder outside every synced one and \
         start the miner again",
        dir.display()
    )
}

/// What was at `dir` that is not a plain directory.
fn what_is(m: &std::fs::Metadata) -> &'static str {
    if is_reparse_point(m) {
        "a link (a junction or a symbolic link)"
    } else {
        "a file"
    }
}

/// Removes `path`, a file or a link (`m` its own metadata), as itself: a link to a directory with
/// `remove_dir`, which takes the link away and leaves what it points at alone.
fn remove_itself(path: &Path, m: &std::fs::Metadata) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    if m.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0 {
        std::fs::remove_dir(path)
    } else {
        std::fs::remove_file(path)
    }
}

/// Makes `dir` (its parent exists and is this user's at Medium: no Low process can add or remove an
/// entry there) a Low directory, before a Low worker: missing, it is made; a plain directory, it is
/// given [`low_dir_dacl`]'s access list and the Low label where it lacks them; anything else there
/// (a file, a link, a directory whose access list or label the miner cannot set) is removed as
/// itself or set aside ([`set_aside`]) and the directory made again. `Some(what was done)` when
/// something was there that only a Low process (or the operator) puts there, for a page; the
/// error when the directory cannot be made usable.
pub(super) fn prepare(dir: &Path, dacl: &Descriptor) -> Result<Option<String>, String> {
    let shown = dir.display();
    let found = match std::fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() && !is_reparse_point(&m) => match make_low(dir, dacl) {
            Ok(()) => return Ok(None),
            Err(e) => format!("{shown} could not be used ({e})"),
        },
        Ok(m) if is_reparse_point(&m) && cloud_synced(dir) => {
            return Err(cloud_refusal(
                "a directory the Low-integrity workers write,",
                dir,
            ))
        }
        Ok(m) => {
            let what = what_is(&m);
            if remove_itself(dir, &m).is_ok() {
                make(dir, dacl)?;
                return Ok(Some(format!(
                    "{shown} was {what}, not a directory: it was removed (never followed) and the \
                     directory made again"
                )));
            }
            format!("{shown} was {what}, not a directory")
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            make(dir, dacl)?;
            return Ok(None);
        }
        Err(e) => format!("{shown} could not be examined ({e})"),
    };
    let aside = set_aside(dir).map_err(|e| held(&found, &e))?;
    remove_later(aside.clone());
    make(dir, dacl)?;
    Ok(Some(format!(
        "{found}: it was set aside as {} and the directory made again",
        aside.display()
    )))
}

/// Makes the directory `dir`, which is missing, and makes it a Low directory ([`make_low`]).
fn make(dir: &Path, dacl: &Descriptor) -> Result<(), String> {
    std::fs::create_dir(dir)
        .and_then(|()| make_low(dir, dacl))
        .map_err(|e| format!("{}: {e}", dir.display()))
}

/// The directory a Low directory is used from for this start when `dir` itself cannot be made
/// usable ([`prepare`] failed with `why`: a file or a link in its place held open by a process that
/// outlived an older version's worker): `<dir>-<random>`, made beside it. The same one for every
/// later Low worker of this process while `dir` stays unusable; paged once. Every Low worker started
/// meanwhile uses it, so they still share one directory.
pub(super) fn stand_in(dir: &Path, dacl: &Descriptor, why: &str) -> Result<PathBuf, String> {
    use std::hash::{BuildHasher, Hasher};
    static STAND_INS: Mutex<Vec<(PathBuf, PathBuf)>> = Mutex::new(Vec::new());
    let mut stand_ins = STAND_INS.lock().unwrap_or_else(|p| p.into_inner());
    if let Some((_, other)) = stand_ins.iter().find(|(d, _)| d == dir) {
        let other = other.clone();
        prepare(&other, dacl)?;
        return Ok(other);
    }
    let random = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    let name = dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let other = dir.with_file_name(format!("{name}-{random:016x}"));
    make(&other, dacl)?;
    tracing::error!(
        "PAGE: LOW-DIR-REPLACED — {why}. Low-integrity workers use {} instead until it can be; a \
         guest that broke out of a worker (or another program of this account) is the likely cause",
        other.display()
    );
    stand_ins.push((dir.to_path_buf(), other.clone()));
    Ok(other)
}

/// Makes `dir`, the directory the Low directories are made in, a plain directory this user's at
/// Medium with [`MEDIUM_DIR_LABEL`] on the object (an older version labelled it Low-writable, with
/// inheritance: the label is replaced on the directory alone, what is below keeps what it has).
/// [`prepare_medium`].
pub(super) fn prepare_base(dir: &Path) -> Result<Option<String>, String> {
    prepare_medium(dir, MEDIUM_DIR_LABEL)
}

/// Makes `dir` a plain directory this user's at Medium with the label `label` on the object alone
/// (what is below keeps what it has). A file or a link there, or a directory the miner cannot open
/// or label, is removed as itself or set aside and made again. Its parent must exist and be this
/// user's at Medium. `Some(what was done)` as [`prepare`].
fn prepare_medium(dir: &Path, label: &str) -> Result<Option<String>, String> {
    let shown = dir.display();
    let medium = |dir: &Path| -> io::Result<()> {
        let handle = open_plain_dir(dir, READ_CONTROL | WRITE_OWNER)?;
        set_own_label(handle.as_raw_handle(), label)
    };
    let remake = |dir: &Path| {
        std::fs::create_dir(dir)
            .and_then(|()| medium(dir))
            .map_err(|e| format!("{shown}: {e}"))
    };
    let found = match std::fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() && !is_reparse_point(&m) => match medium(dir) {
            Ok(()) => return Ok(None),
            Err(e) => format!("{shown} could not be used ({e})"),
        },
        Ok(m) if is_reparse_point(&m) && cloud_synced(dir) => {
            return Err(cloud_refusal(
                "the folder of the Low-integrity workers' directories,",
                dir,
            ))
        }
        Ok(m) => {
            let what = what_is(&m);
            if remove_itself(dir, &m).is_ok() {
                remake(dir)?;
                return Ok(Some(format!(
                    "{shown} was {what}, not a directory: it was removed (never followed) and the \
                     directory made again"
                )));
            }
            format!("{shown} was {what}, not a directory")
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return remake(dir).map(|()| None),
        Err(e) => format!("{shown} could not be examined ({e})"),
    };
    let aside = set_aside(dir).map_err(|e| held(&found, &e))?;
    remove_later(aside.clone());
    remake(dir)?;
    Ok(Some(format!(
        "{found}: it was set aside as {} and the directory made again",
        aside.display()
    )))
}

/// Why `found` (what [`prepare`] found at a directory) could not be set aside (`e`), and what to do.
fn held(found: &str, e: &io::Error) -> String {
    format!(
        "{found}, and it could not be set aside ({e}): a process holds it, or something in it, \
         open. Stop the miner, end that process (signing out of Windows ends every process of this \
         account) and start it again; or, with the miner stopped, rename the folder that holds it"
    )
}

/// The label of the directory the SP1 workers' progress directories are made in: Medium, no write,
/// read or execute up, on the object alone. A Low process can neither list it nor add to it; it
/// reaches a progress directory in it only by its full name (every token bypasses traverse
/// checking), which only that directory's worker is told.
const PROGRESS_PARENT_LABEL: &str = "S:(ML;;NWNRNX;;;ME)";

/// A directory of its own for the SP1 worker about to be started, for its server's progress file
/// (`SP1_PROGRESS_FILE`): `<base>\progress\<pid>-<start>-<random>` (`base` the directory the Low
/// directories are in; `pid` and `start` this miner's), a Low directory of its own ([`make`]) in
/// [`PROGRESS_PARENT_LABEL`]'s parent. In the Low workers' shared `tmp`, where it was (named by the
/// worker's pid), any other Low worker could write a worker's progress, keeping a busy card "free
/// soon" or failing a long proof with stage changes; here one has to be told its name. Removed once
/// its worker has ended ([`remove_when_gone`]); those of miners that are gone, at the first one.
pub(super) fn progress_dir(base: &Path, dacl: &Descriptor) -> Result<PathBuf, String> {
    use std::hash::{BuildHasher, Hasher};
    static SWEPT: std::sync::Once = std::sync::Once::new();
    let parent = base.join("progress");
    if let Some(note) = prepare_medium(&parent, PROGRESS_PARENT_LABEL)? {
        super::page_low_dir_repaired(&note);
    }
    SWEPT.call_once(|| queue(Chore::SweepProgressDirs(parent.clone())));
    let me = std::process::id();
    let random = || {
        std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish()
    };
    let dir = parent.join(format!(
        "{me}-{}-{:016x}{:016x}",
        own_start().unwrap_or(0),
        random(),
        random()
    ));
    make(&dir, dacl)?;
    Ok(dir)
}

/// This process's start time, as `zkminer_prover_protocol::liveness` reads one.
fn own_start() -> Option<u64> {
    use zkminer_prover_protocol::liveness::{liveness, Liveness};
    match liveness(std::process::id()) {
        Liveness::Running(start) => start,
        Liveness::Gone => None,
    }
}

/// Whether the miner that made the progress directory `name` (`<pid>-<start>-<random>`) is gone:
/// no process runs under its pid, or one started at another time. One not named so is kept.
fn progress_owner_gone(name: &str) -> bool {
    use zkminer_prover_protocol::liveness::{liveness, Liveness};
    let mut parts = name.splitn(3, '-');
    let (Some(pid), Some(start), Some(_)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let (Ok(pid), Ok(start)) = (pid.parse::<u32>(), start.parse::<u64>()) else {
        return false;
    };
    match liveness(pid) {
        Liveness::Gone => true,
        Liveness::Running(Some(now)) => start != 0 && now != start,
        Liveness::Running(None) => false,
    }
}

/// Gives a directory the operator named for the Low workers (`dir`: an operator's own
/// `SP1_GROTH16_QUEUE_DIR`), which the miner made private if it was missing, the access list and the
/// label of a Low directory. It is the operator's, so nothing there is removed or set aside: one
/// that is not a plain directory the miner can use is refused, naming it and what to do.
pub(super) fn prepare_named(dir: &Path, dacl: &Descriptor, what: &str) -> Result<(), String> {
    named_plain_dir(dir, what)?;
    make_low(dir, dacl).map_err(|e| {
        format!(
            "{what} {} could not be made a directory the Low-integrity workers may write ({e}): \
             with the miner stopped, rename it aside and start the miner again (it makes a new \
             one), or name another directory",
            dir.display()
        )
    })
}

/// Closes a directory the operator named (`dir`: the segment directory) to Low processes: the
/// label of a Medium directory ([`MEDIUM_DIR_LABEL`]) on the object alone, in place of the
/// inheritable Low label an older version gave it as a whole (what is below keeps its own). It is
/// the operator's: one that is not a plain directory the miner can label is refused, naming it.
pub(super) fn prepare_medium_named(dir: &Path, what: &str) -> Result<(), String> {
    named_plain_dir(dir, what)?;
    open_plain_dir(dir, READ_CONTROL | WRITE_OWNER)
        .and_then(|handle| set_own_label(handle.as_raw_handle(), MEDIUM_DIR_LABEL))
        .map_err(|e| {
            format!(
                "{what} {} could not be closed to Low-integrity processes ({e}): with the miner \
                 stopped, rename it aside and start the miner again (it makes a new one), or name \
                 another directory",
                dir.display()
            )
        })
}

/// Refuses `dir`, a directory the operator named (`what`), unless it is a plain directory: a link
/// there is neither followed nor removed, and the refusal says how to remove it.
fn named_plain_dir(dir: &Path, what: &str) -> Result<(), String> {
    let shown = dir.display();
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() && !is_reparse_point(&m) => Ok(()),
        Ok(m) if is_reparse_point(&m) && cloud_synced(dir) => Err(cloud_refusal(what, dir)),
        Ok(m) => Err(format!(
            "{what} {shown} is {}, not a directory: the miner does not follow it or remove it. \
             Remove it (`rmdir \"{shown}\"` removes a link, not what it points at) or name a \
             directory, and start the miner again",
            what_is(&m)
        )),
        Err(e) => Err(format!("{what} {shown} could not be examined ({e})")),
    }
}

/// What the background clean-up does ([`remove_later`]).
enum Chore {
    /// Remove this tree (a set-aside directory, a dead worker's progress directory).
    Remove(PathBuf),
    /// Remove this directory once the worker whose handle this is has ended.
    RemoveWhenGone(PathBuf, std::sync::Weak<OwnedHandle>),
    /// Remove the SP1 progress files dead workers of older versions left in the shared `tmp`.
    SweepProgressFiles(PathBuf),
    /// Remove the progress directories ([`progress_dir`]) of miners that are gone.
    SweepProgressDirs(PathBuf),
}

/// At most this many entries are removed per chore, and a chore stops starting new deletes after
/// [`CHORE_BUDGET`]: what is left stays for the next one.
const CHORE_ENTRIES: usize = 512;
const CHORE_BUDGET: Duration = Duration::from_secs(60);

/// The background clean-up's queue, started with its thread on first use.
fn chores() -> Option<&'static Mutex<std::sync::mpsc::Sender<Chore>>> {
    static QUEUE: OnceLock<Option<Mutex<std::sync::mpsc::Sender<Chore>>>> = OnceLock::new();
    QUEUE
        .get_or_init(|| {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::Builder::new()
                .name("low-dirs-clean-up".into())
                .spawn(move || clean_up(rx))
                .map_err(|e| {
                    tracing::warn!(
                        "no thread to clean the Low-integrity workers' directories up ({e}): what \
                         dead workers left there stays"
                    );
                })
                .ok()?;
            Some(Mutex::new(tx))
        })
        .as_ref()
}

fn queue(chore: Chore) {
    if let Some(tx) = chores() {
        let _ = tx.lock().unwrap_or_else(|p| p.into_inner()).send(chore);
    }
}

/// Removes `path` (a tree, never following a link in it) on the background clean-up thread, never on
/// the caller's: a file a Low process made there may be held with an oplock that makes each delete
/// wait. Best effort.
pub(super) fn remove_later(path: PathBuf) {
    queue(Chore::Remove(path));
}

/// Removes `dir` on the background clean-up thread once the worker `worker` (its process handle)
/// has ended.
pub(super) fn remove_when_gone(dir: PathBuf, worker: std::sync::Weak<OwnedHandle>) {
    queue(Chore::RemoveWhenGone(dir, worker));
}

/// Removes, on the background clean-up thread, the progress files (`zkminer-sp1-progress-<pid>.txt`)
/// of SP1 workers that are gone from `tmp`, the Low workers' shared temporary directory, where
/// workers of older versions wrote them.
pub(super) fn sweep_progress_files(tmp: PathBuf) {
    queue(Chore::SweepProgressFiles(tmp));
}

/// The background clean-up: each chore as it comes, and every minute the directories of workers
/// that have ended since.
fn clean_up(rx: std::sync::mpsc::Receiver<Chore>) {
    let mut waiting: Vec<(PathBuf, std::sync::Weak<OwnedHandle>, u32)> = Vec::new();
    loop {
        match rx.recv_timeout(Duration::from_secs(60)) {
            Ok(Chore::Remove(path)) => remove_tree(&path),
            Ok(Chore::RemoveWhenGone(dir, worker)) => waiting.push((dir, worker, 0)),
            Ok(Chore::SweepProgressFiles(tmp)) => sweep_dead_progress_files(&tmp),
            Ok(Chore::SweepProgressDirs(parent)) => sweep_dead_progress_dirs(&parent),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
        }
        waiting.retain_mut(|(dir, worker, tries)| {
            if worker.upgrade().is_some_and(|h| !ended(&h)) {
                return true;
            }
            remove_tree(dir);
            *tries += 1;
            // Its server may still be closing the file: tried again a few times, then left.
            std::fs::symlink_metadata(&*dir).is_ok() && *tries < 5
        });
    }
}

/// Whether the process `handle` has ended.
fn ended(handle: &OwnedHandle) -> bool {
    const WAIT_OBJECT_0: u32 = 0;
    // SAFETY: a valid process handle; a wait of no time.
    unsafe { super::WaitForSingleObject(handle.as_raw_handle(), 0) == WAIT_OBJECT_0 }
}

/// Removes the tree at `path`, never following a link in it, within [`CHORE_ENTRIES`] and
/// [`CHORE_BUDGET`]: what a Win32 delete is refused (an access list a Low process wrote) is deleted
/// natively ([`delete_natively`]). Best effort: what cannot be removed stays.
fn remove_tree(path: &Path) {
    let start = Instant::now();
    let mut left = CHORE_ENTRIES;
    remove_tree_in(path, start, &mut left);
}

fn remove_tree_in(path: &Path, start: Instant, left: &mut usize) {
    if *left == 0 || start.elapsed() > CHORE_BUDGET {
        return;
    }
    *left -= 1;
    let Ok(m) = std::fs::symlink_metadata(path) else {
        return;
    };
    if m.is_dir() && !is_reparse_point(&m) {
        if let Ok(entries) = std::fs::read_dir(path) {
            for entry in entries.flatten() {
                remove_tree_in(&entry.path(), start, left);
            }
        }
        if std::fs::remove_dir(path).is_err() {
            let _ = delete_natively(path);
        }
    } else if remove_itself(path, &m).is_err() {
        let _ = delete_natively(path);
    }
}

/// What dead SP1 workers of older versions left in the Low workers' shared `tmp` directory: their
/// progress files (`zkminer-sp1-progress-<pid>.txt`), removed once no process runs under the pid,
/// within [`CHORE_ENTRIES`] and [`CHORE_BUDGET`]. Only plain files of that name: a link there is not
/// a file to this (never followed, never removed).
fn sweep_dead_progress_files(tmp: &Path) {
    use zkminer_prover_protocol::liveness::{liveness, Liveness};
    let Ok(read) = std::fs::read_dir(tmp) else {
        return;
    };
    let start = Instant::now();
    for entry in read.flatten().take(CHORE_ENTRIES) {
        if start.elapsed() > CHORE_BUDGET {
            return;
        }
        let name = entry.file_name();
        let pid = name
            .to_str()
            .and_then(|n| n.strip_prefix("zkminer-sp1-progress-"))
            .and_then(|n| n.strip_suffix(".txt"))
            .and_then(|n| n.parse::<u32>().ok());
        let Some(pid) = pid else { continue };
        if entry.file_type().is_ok_and(|t| t.is_file()) && liveness(pid) == Liveness::Gone {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// The progress directories in `parent` of miners that are gone ([`progress_owner_gone`]), removed
/// within [`CHORE_ENTRIES`] and [`CHORE_BUDGET`].
fn sweep_dead_progress_dirs(parent: &Path) {
    let Ok(read) = std::fs::read_dir(parent) else {
        return;
    };
    let start = Instant::now();
    for entry in read.flatten().take(CHORE_ENTRIES) {
        if start.elapsed() > CHORE_BUDGET {
            return;
        }
        if entry.file_name().to_str().is_some_and(progress_owner_gone) {
            remove_tree(&entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cloud files tags (OneDrive's placeholders, and any sync client's) are told from links:
    /// `IO_REPARSE_TAG_CLOUD` and `_1` to `_F` are a sync client's; a junction, a symbolic link, a
    /// deduplicated file or an app-execution alias is not.
    #[test]
    fn cloud_files_tags_are_told_from_links() {
        for cloud in [0x9000_001A, 0x9000_101A, 0x9000_701A, 0x9000_F01A] {
            assert!(is_cloud_tag(cloud), "{cloud:#x}");
        }
        for other in [
            0xA000_0003u32, // mount point (junction)
            0xA000_000C,    // symbolic link
            0x8000_0013,    // deduplication
            0x8000_001B,    // app-execution alias
            0x9000_001B,
            0x0000_001A,
        ] {
            assert!(!is_cloud_tag(other), "{other:#x}");
        }
        // A plain directory has no tag, so is not cloud-synced; a junction is not either.
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(reparse_tag(dir.path()).unwrap(), None);
        assert!(!cloud_synced(dir.path()));
        let link = dir.path().join("link");
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(dir.path())
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        assert_eq!(reparse_tag(&link).unwrap(), Some(0xA000_0003));
        assert!(!cloud_synced(&link));
        let refused = named_plain_dir(&link, "the segment directory").unwrap_err();
        assert!(refused.contains("rmdir"), "{refused}");
        let cloud = cloud_refusal("the segment directory", dir.path());
        assert!(
            cloud.contains("cloud-synced") && !cloud.contains("rmdir"),
            "{cloud}"
        );
    }
}

#[cfg(test)]
pub(super) fn sweep_dead_progress_files_now(tmp: &Path) {
    sweep_dead_progress_files(tmp)
}

/// Tests: has the background clean-up look at the directories of workers that ended, now.
#[cfg(test)]
pub(super) fn clean_up_now() {
    queue(Chore::Remove(PathBuf::new()));
}

#[cfg(test)]
pub(super) fn delete_natively_for_tests(path: &Path) -> io::Result<()> {
    delete_natively(path)
}
