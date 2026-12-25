//! The calls of [`super`] that ask the host: its mount table, `statx`, `statfs`, the open files.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use super::{
    fuse_of_another_user, judge, kind_of, local_magic, magic_name, parse_mountinfo, reachable,
    reached_by_statx, why_not_local, Kind, Mount, SourceFacts,
};
use crate::SandboxError;

/// The host as it is.
struct Host;

impl SourceFacts for Host {
    fn is_block_device(&self, path: &Path) -> bool {
        use std::os::unix::fs::FileTypeExt;
        path.is_absolute() && std::fs::metadata(path).is_ok_and(|m| m.file_type().is_block_device())
    }
}

fn cpath(p: &Path) -> Result<CString, SandboxError> {
    CString::new(p.as_os_str().as_bytes()).map_err(|e| SandboxError::InvalidArgument(e.to_string()))
}

/// `statx` of `path` relative to `dirfd` (`AT_EMPTY_PATH` with `""`), from the attributes the
/// kernel has, without asking a network filesystem's server and without triggering an automount:
/// the file type and the id of the mount it is on.
fn statx_mount(
    dirfd: libc::c_int,
    path: &std::ffi::CStr,
    flags: libc::c_int,
) -> std::io::Result<(u32, u64)> {
    // SAFETY: a zeroed statx buffer the kernel fills; a NUL-terminated path.
    let mut stx: libc::statx = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::statx(
            dirfd,
            path.as_ptr(),
            flags | libc::AT_STATX_DONT_SYNC | libc::AT_NO_AUTOMOUNT | libc::AT_SYMLINK_NOFOLLOW,
            libc::STATX_TYPE | libc::STATX_MNT_ID,
            &mut stx,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if stx.stx_mask & libc::STATX_MNT_ID == 0 {
        return Err(std::io::Error::other("statx gave no mount id"));
    }
    Ok((u32::from(stx.stx_mode) & libc::S_IFMT, stx.stx_mnt_id))
}

/// The `statfs` magic of a path, or of an fd.
fn magic(path: Option<&std::ffi::CStr>, fd: libc::c_int) -> std::io::Result<u64> {
    // SAFETY: a zeroed statfs buffer the kernel fills; a NUL-terminated path or an open fd.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        match path {
            Some(p) => libc::statfs(p.as_ptr(), &mut st),
            None => libc::fstatfs(fd, &mut st),
        }
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(st.f_type as u64)
}

/// Every mount of this process's table, and the id of its root mount.
fn mount_table() -> Result<(Vec<Mount>, u32), SandboxError> {
    // As bytes: a mount whose name is not text must not make the table unreadable.
    let table = std::fs::read("/proc/self/mountinfo")?;
    let mounts = parse_mountinfo(&table).map_err(SandboxError::InvalidArgument)?;
    let (_, root) = statx_mount(libc::AT_FDCWD, c"/", 0)?;
    let root = u32::try_from(root)
        .map_err(|_| SandboxError::InvalidArgument(format!("root mount id {root}")))?;
    if !mounts.iter().any(|m| m.id == root) {
        return Err(SandboxError::InvalidArgument(format!(
            "this process's root (mount {root}) is not in its mount table"
        )));
    }
    Ok((mounts, root))
}

/// Triggers every reachable *direct* automount point that has nothing mounted on it, so that what
/// it mounts can be judged; whether any was.
fn trigger_idle_direct_automounts(mounts: &[Mount], root: u32) -> bool {
    let reach = reachable(mounts, root);
    let mut any = false;
    for (m, _) in mounts.iter().zip(&reach).filter(|(_, r)| **r) {
        let idle = kind_of(&m.fstype) == Kind::Automount
            && m.has_super_option("direct")
            && !mounts
                .iter()
                .any(|t| t.parent == m.id && t.point == m.point && t.id != m.id);
        if idle {
            if let Ok(p) = cpath(&m.mount_point()) {
                // statfs follows the automount; its answer does not matter.
                let _ = magic(Some(&p), -1);
                any = true;
            }
        }
    }
    any
}

/// What [`check_local_filesystems`] looked at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalFsReport {
    /// Mounts this process can reach by path.
    pub reachable_mounts: usize,
    /// Granted paths `statfs` judged.
    pub paths: usize,
    /// Open files, directories and links judged (and the working directory).
    pub open_files: usize,
}

/// The mount table and its root, and every reachable mount that is not local, by type and
/// (another user's FUSE mount) by whether the kernel still lets this process reach its root.
fn mount_problems() -> Result<(Vec<Mount>, u32, Vec<String>), SandboxError> {
    let (mut mounts, mut root) = mount_table()?;
    if trigger_idle_direct_automounts(&mounts, root) {
        (mounts, root) = mount_table()?;
    }
    // SAFETY: geteuid has no arguments.
    let euid = unsafe { libc::geteuid() };
    let mut problems = judge(&mounts, root, euid, &Host);
    // Another user's FUSE mount that `judge` let pass, by its table entry: the kernel is asked
    // too, with a `statx` of its root (from cached attributes, so its daemon is not asked either
    // way). An answer from that mount means this process can get in (`reached_by_statx`).
    let reach = reachable(&mounts, root);
    for (m, _) in mounts.iter().zip(&reach).filter(|(_, r)| **r) {
        if !fuse_of_another_user(m, euid) {
            continue;
        }
        let answer = cpath(&m.mount_point())
            .map_err(|_| libc::EINVAL)
            .and_then(|p| {
                statx_mount(libc::AT_FDCWD, &p, 0)
                    .map(|(_, mount)| mount)
                    .map_err(|e| e.raw_os_error().unwrap_or(0))
            });
        if reached_by_statx(m.id, answer) {
            problems.push(format!(
                "{}: a FUSE filesystem of another user that this process can still reach",
                m.describe()
            ));
        }
    }
    Ok((mounts, root, problems))
}

/// The mount-table half of [`check_local_filesystems`], for a process that confines nothing itself
/// but starts processes that do, in its own mount namespace: fails if a mount they could reach is
/// not local. Returns how many mounts are reachable.
pub fn check_mount_table() -> Result<usize, SandboxError> {
    let (mounts, root, problems) = mount_problems()?;
    if problems.is_empty() {
        Ok(reachable(&mounts, root).iter().filter(|r| **r).count())
    } else {
        Err(SandboxError::NotLocal(problems.join("; ")))
    }
}

/// Fails if this process can reach a filesystem that is not local (see the module docs), naming
/// each one and its type. `granted`: the paths it is (or will be) granted; missing ones are skipped,
/// as Landlock skips them.
pub fn check_local_filesystems(granted: &[PathBuf]) -> Result<LocalFsReport, SandboxError> {
    let (mounts, root, mut problems) = mount_problems()?;

    let mut paths = 0;
    for p in granted {
        let c = cpath(p)?;
        match magic(Some(c.as_c_str()), -1) {
            Ok(m) if local_magic(m) => paths += 1,
            Ok(m) => problems.push(format!("{} is on {}", p.display(), magic_name(m))),
            // Missing: nothing can be reached through it.
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
            Err(e) => problems.push(format!("{}: statfs failed ({e})", p.display())),
        }
    }

    // The working directory, and every file, directory or link held open.
    let mut held: Vec<(String, libc::c_int, CString, libc::c_int)> = vec![(
        "the working directory".into(),
        libc::AT_FDCWD,
        c".".to_owned(),
        0,
    )];
    for entry in std::fs::read_dir("/proc/self/fd")? {
        let Some(fd) = entry?
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<libc::c_int>().ok())
        else {
            continue;
        };
        held.push((format!("fd {fd}"), fd, c"".to_owned(), libc::AT_EMPTY_PATH));
    }
    let mut open_files = 0;
    for (what, fd, path, flags) in held {
        let (kind, mnt) = match statx_mount(fd, &path, flags) {
            Ok(v) => v,
            // An fd closed meanwhile (the directory listing's own).
            Err(e) if e.raw_os_error() == Some(libc::EBADF) => continue,
            Err(e) => {
                problems.push(format!("{what}: statx failed ({e})"));
                continue;
            }
        };
        if !matches!(kind, libc::S_IFREG | libc::S_IFDIR | libc::S_IFLNK) {
            continue;
        }
        open_files += 1;
        let target = std::fs::read_link(format!("/proc/self/fd/{fd}"))
            .map(|t| t.display().to_string())
            .unwrap_or_default();
        match mounts.iter().find(|m| u64::from(m.id) == mnt) {
            Some(m) if kind_of(&m.fstype) == Kind::Local => {}
            Some(m) => problems.push(format!(
                "{what} {target} is on {}: {}",
                m.describe(),
                why_not_local(&m.fstype)
            )),
            // A mount of the kernel's own (a memfd's, a pidfd's), or of another namespace.
            None => match if fd == libc::AT_FDCWD {
                magic(Some(c"."), -1)
            } else {
                magic(None, fd)
            } {
                Ok(m) if local_magic(m) => {}
                Ok(m) => problems.push(format!("{what} {target} is on {}", magic_name(m))),
                Err(e) => problems.push(format!("{what} {target}: fstatfs failed ({e})")),
            },
        }
    }

    if problems.is_empty() {
        Ok(LocalFsReport {
            reachable_mounts: reachable(&mounts, root).iter().filter(|r| **r).count(),
            paths,
            open_files,
        })
    } else {
        Err(SandboxError::NotLocal(problems.join("; ")))
    }
}
