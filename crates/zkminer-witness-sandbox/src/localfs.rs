//! No network filesystem within reach of a process that runs untrusted code.
//!
//! Landlock decides what a process may open, read, write or execute below a path, but not the path
//! walk that leads there: `stat`, `access`, `readlink`, `getxattr`, `statfs`, `chdir` and the lookup
//! of an `open` that Landlock then refuses all go through every directory on the way, on whatever
//! filesystem holds it. On a network filesystem (NFS, SMB, Ceph, 9p, ...) each of those lookups is a
//! request to its server, carrying the name the process chose and answering whether it exists; on
//! a FUSE filesystem it is a request to a user-space daemon (sshfs, rclone, gvfs, ...) that may go
//! anywhere; on an automount point it mounts whatever the lookup names (`/net/<host>`). A process
//! confined to no network could still query those servers by name. So before such a process runs
//! anything untrusted, [`check_local_filesystems`] refuses if any filesystem it can reach is not
//! local:
//!
//! - **every mount this process can reach by path**, from `/proc/self/mountinfo` (not only those
//!   under the paths it is granted, since a lookup needs no grant). A mount hidden under another
//!   (mounted over it, or over one of its parent directories) cannot be reached by any path and is
//!   left out; an automount point never is (its mount expires and it is reachable again). The
//!   filesystem type must be one known to be local ([`LOCAL_TYPES`]: disk, memory and kernel
//!   filesystems); anything else is refused, unknown types included. Exceptions: a FUSE mount
//!   without `allow_other` that belongs to another user (the kernel refuses this user's lookups
//!   before the daemon sees them; a `statx` of its root that the mount answers after all refuses
//!   it); two FUSE filesystems that
//!   only root can mount and that serve only what is on this host ([`local_fuse`]: lxcfs, and a
//!   FUSE driver of a block device), while every FUSE mount of an unprivileged user, whatever
//!   subtype and source it gives itself, is refused, as is every other one; and a *direct*
//!   automount point (one fixed mount, such as systemd's for `binfmt_misc` or the EFI system
//!   partition) whose target is a local filesystem; an idle one is triggered once to see what it
//!   mounts. An indirect automount map (a lookup names what it mounts) is refused, and so is 9p
//!   (a VM host's or WSL's file shares: a transport to another machine's files).
//! - **every path the process is granted**: `statfs` must report a local filesystem
//!   ([`LOCAL_MAGICS`]);
//! - **its working directory and every regular file, directory or link it holds open**: on a
//!   mount of the table that is local, or (an fd of the kernel's own, such as a memfd) on a local
//!   filesystem by `fstatfs`. These are read without asking a network filesystem's server
//!   (`AT_STATX_DONT_SYNC`).
//!
//! What it cannot see: a mount added after the check (the process is confined for the rest of its
//! life, so an operator who mounts a network filesystem while workers run exposes it to them until
//! they are restarted), and filesystems whose own storage is remote (an overlay or `ecryptfs` with a
//! layer on a network filesystem not in the table, a block device backed by iSCSI, NBD, RBD or a
//! file on NFS): those are judged by their own type.
//!
//! The mount table is read as bytes: a mount point, a source and a FUSE subtype are whatever bytes
//! their maker chose, and any local user can make a FUSE mount. One whose name is not text is
//! judged like any other, and does not make the table unreadable (which ended every worker, and
//! kept new ones from running a guest, for as long as such a mount stayed). Messages give names
//! with such bytes escaped ([`printable`]).

use std::path::{Path, PathBuf};

/// The calls that ask the host. The rest of this module decides from what they return, and is
/// tested on every host.
#[cfg(target_os = "linux")]
mod sys;
#[cfg(target_os = "linux")]
pub use sys::{check_local_filesystems, check_mount_table, LocalFsReport};

/// Filesystem types that are local: disk filesystems, memory filesystems and the kernel's own.
/// A lookup on them reaches no other host and no user-space daemon. Overlay and `ecryptfs` stack
/// on other directories, whose own mounts are judged where they are in the table.
pub const LOCAL_TYPES: &[&str] = &[
    // On a disk.
    "ext2",
    "ext3",
    "ext4",
    "xfs",
    "btrfs",
    "f2fs",
    "zfs",
    "bcachefs",
    "jfs",
    "reiserfs",
    "nilfs2",
    "hfs",
    "hfsplus",
    "minix",
    "ufs",
    "udf",
    "iso9660",
    "vfat",
    "msdos",
    "exfat",
    "ntfs3",
    "ntfs",
    "squashfs",
    "erofs",
    "cramfs",
    "romfs",
    "zonefs",
    // Stacked on local directories.
    "overlay",
    "ecryptfs",
    // In memory.
    "tmpfs",
    "ramfs",
    "rootfs",
    "devtmpfs",
    "hugetlbfs",
    "mqueue",
    "devpts",
    // The kernel's.
    "proc",
    "sysfs",
    "cgroup",
    "cgroup2",
    "securityfs",
    "debugfs",
    "tracefs",
    "bpf",
    "configfs",
    "pstore",
    "efivarfs",
    "binfmt_misc",
    "fusectl",
    "nsfs",
    "rpc_pipefs",
    "nfsd",
    "selinuxfs",
    "smackfs",
];

/// `statfs` magic numbers of the [`LOCAL_TYPES`] (`<linux/magic.h>`), and of the kernel's internal
/// filesystems an open fd can be on (memfds, pidfds, namespaces, sockets, pipes, anonymous inodes,
/// DMA buffers).
pub const LOCAL_MAGICS: &[(u64, &str)] = &[
    (0xef53, "ext2/3/4"),
    (0x5846_5342, "xfs"),
    (0x9123_683e, "btrfs"),
    (0xf2f5_2010, "f2fs"),
    (0x2fc1_2fc1, "zfs"),
    (0xca45_1a4e, "bcachefs"),
    (0x3153_464a, "jfs"),
    (0x5265_4973, "reiserfs"),
    (0x3434, "nilfs2"),
    (0x4244, "hfs"),
    (0x482b, "hfsplus"),
    (0x137f, "minix"),
    (0x138f, "minix"),
    (0x2468, "minix2"),
    (0x2478, "minix2"),
    (0x4d5a, "minix3"),
    (0x0001_1954, "ufs"),
    (0x1501_3346, "udf"),
    (0x9660, "iso9660"),
    (0x4d44, "vfat/msdos"),
    (0x2011_bab0, "exfat"),
    (0x7366_746e, "ntfs3"),
    (0x5346_544e, "ntfs"),
    (0x7371_7368, "squashfs"),
    (0xe0f5_e1e2, "erofs"),
    (0x28cd_3d45, "cramfs"),
    (0x7275, "romfs"),
    (0x5a4f_4653, "zonefs"),
    (0x794c_7630, "overlay"),
    (0xf15f, "ecryptfs"),
    (0x0102_1994, "tmpfs/devtmpfs"),
    (0x8584_58f6, "ramfs"),
    (0x9584_58f6, "hugetlbfs"),
    (0x1980_0202, "mqueue"),
    (0x1cd1, "devpts"),
    (0x9fa0, "proc"),
    (0x6265_6572, "sysfs"),
    (0x0027_e0eb, "cgroup"),
    (0x6367_7270, "cgroup2"),
    (0x7363_6673, "securityfs"),
    (0x6462_6720, "debugfs"),
    (0x7472_6163, "tracefs"),
    (0xcafe_4a11, "bpf"),
    (0x6265_6570, "configfs"),
    (0x6165_676c, "pstore"),
    (0xde5e_81e4, "efivarfs"),
    (0x4249_4e4d, "binfmt_misc"),
    (0x6573_5543, "fusectl"),
    (0x6e73_6673, "nsfs"),
    (0x6759_6969, "rpc_pipefs"),
    (0x6e66_7364, "nfsd"),
    (0xf97c_ff8c, "selinuxfs"),
    (0x4341_5d53, "smackfs"),
    // The kernel's internal ones.
    (0x5049_4446, "pidfs"),
    (0x534f_434b, "sockfs"),
    (0x5049_5045, "pipefs"),
    (0x0904_1934, "anon_inodefs"),
    (0x444d_4142, "dma-buf"),
    (0x5345_434d, "secretmem"),
    (0xa10a_10a1, "aio"),
    (0x6264_6576, "bdev"),
];

/// Names for magic numbers that are not local, for messages.
const OTHER_MAGICS: &[(u64, &str)] = &[
    (0x6969, "nfs"),
    (0x517b, "smbfs"),
    (0xff53_4d42, "cifs"),
    (0xfe53_4d42, "smb2"),
    (0x6573_5546, "fuse"),
    (0x0187, "autofs"),
    (0x00c3_6400, "ceph"),
    (0x0102_1997, "9p"),
    (0x5346_414f, "afs"),
    (0x7375_7245, "coda"),
    (0x7461_636f, "ocfs2"),
    (0x0116_1970, "gfs2"),
    (0x0bd0_0bd0, "lustre"),
    (0x564c, "ncpfs"),
    (0x786f_4256, "vboxsf"),
    (0x2003_0528, "orangefs"),
];

/// What a filesystem type is, for the check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Local,
    Fuse,
    Automount,
    Other,
}

fn kind_of(fstype: &str) -> Kind {
    if LOCAL_TYPES.contains(&fstype) {
        Kind::Local
    } else if fstype == "fuse"
        || fstype == "fuseblk"
        || fstype.starts_with("fuse.")
        || fstype.starts_with("fuseblk.")
    {
        Kind::Fuse
    } else if fstype == "autofs" {
        Kind::Automount
    } else {
        Kind::Other
    }
}

/// Why a filesystem of `fstype` is refused.
/// What [`judge`] asks of the host about a mount's source.
pub(crate) trait SourceFacts {
    /// Whether `path` is a block device.
    fn is_block_device(&self, path: &Path) -> bool;
}

/// The FUSE filesystems whose daemon serves only what is on this host, by construction: the reason,
/// or `None` (refused). Only mounts root made qualify: a user's own FUSE program chooses its subtype
/// and source (`fusermount3 -o subtype=,fsname=`), so a name can prove nothing about what a mount of
/// this or another unprivileged user serves.
///
/// - `fuse.lxcfs`, root's, source `lxcfs`: LXD's and Incus's daemon for containers' views of
///   `/proc` and `/sys`, which it computes from this kernel's cgroup and process data.
/// - `fuseblk` (`fuseblk.<subtype>`) with a block device as source: a disk filesystem driver in
///   user space (ntfs-3g, exfat-fuse) reading that device. Only root can mount one (the kernel opens
///   the device for it, and `fusermount3` refuses `blkdev` to users). A device that is itself remote
///   (iSCSI, NBD) is as invisible here as under any local filesystem.
fn local_fuse(m: &Mount, facts: &dyn SourceFacts) -> Option<&'static str> {
    let owner = m
        .super_option("user_id")
        .and_then(|u| u.parse::<u32>().ok());
    let source = unescape(&m.source);
    let t = m.fstype.as_str();
    if t == "fuse.lxcfs" && source == b"lxcfs" && owner == Some(0) {
        Some("lxcfs")
    } else if (t == "fuseblk" || t.starts_with("fuseblk."))
        && owner == Some(0)
        && facts.is_block_device(&path_of(source))
    {
        Some("a FUSE driver of a block device")
    } else {
        None
    }
}

fn why_not_local(fstype: &str) -> &'static str {
    const NETWORK: &[&str] = &[
        "nfs",
        "nfs4",
        "cifs",
        "smb3",
        "smbfs",
        "ceph",
        "glusterfs",
        "9p",
        "afs",
        "kafs",
        "lustre",
        "ncpfs",
        "coda",
        "orangefs",
        "pvfs2",
        "beegfs",
        "gpfs",
        "virtiofs",
        "vboxsf",
        "davfs",
    ];
    match kind_of(fstype) {
        Kind::Local => "local",
        Kind::Fuse => "a FUSE filesystem, served by a user-space daemon",
        Kind::Automount => "an automount point",
        Kind::Other if fstype == "9p" || fstype == "virtiofs" => {
            "a share of another machine's files (a VM host's, or WSL's drives)"
        }
        Kind::Other if NETWORK.contains(&fstype) => "a network filesystem",
        Kind::Other if fstype == "ocfs2" || fstype == "gfs2" => "a cluster filesystem",
        Kind::Other => "a filesystem type not known to be local",
    }
}

/// One line of `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub id: u32,
    pub parent: u32,
    /// The mount point as `mountinfo` writes it (octal escapes kept), relative to this process's
    /// root. Bytes: a name is whatever its maker chose.
    point: Vec<u8>,
    /// `fuse.sshfs` for a FUSE filesystem with a subtype. What is not text in it is replaced
    /// (`U+FFFD`): no local type has such a name.
    pub fstype: String,
    /// The source as `mountinfo` writes it (octal escapes kept): bytes, as the mount point is.
    pub source: Vec<u8>,
    super_options: String,
}

impl Mount {
    /// The mount point.
    pub fn mount_point(&self) -> PathBuf {
        path_of(unescape(&self.point))
    }

    fn has_super_option(&self, name: &str) -> bool {
        self.super_options.split(',').any(|o| o == name)
    }

    fn super_option(&self, name: &str) -> Option<&str> {
        self.super_options
            .split(',')
            .find_map(|o| o.strip_prefix(name)?.strip_prefix('='))
    }

    /// The mount for a message: its mount point, type and source, each exactly ([`printable`]).
    fn describe(&self) -> String {
        format!(
            "{} ({} from {})",
            printable(&unescape(&self.point)),
            printable(self.fstype.as_bytes()),
            printable(&unescape(&self.source))
        )
    }
}

/// `mountinfo`'s octal escapes (`\040` for a space, ...) undone.
fn unescape(s: impl AsRef<[u8]>) -> Vec<u8> {
    let b = s.as_ref();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            let v = (b[i + 1] - b'0') as u32 * 64
                + (b[i + 2] - b'0') as u32 * 8
                + (b[i + 3] - b'0') as u32;
            if let Ok(byte) = u8::try_from(v) {
                out.push(byte);
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

/// `bytes` as a path. On Linux any bytes are one; elsewhere only this crate's unit tests are built,
/// whose paths are text.
fn path_of(bytes: Vec<u8>) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        PathBuf::from(std::ffi::OsString::from_vec(bytes))
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(String::from_utf8_lossy(&bytes).into_owned())
    }
}

/// `bytes` for a message: printable ASCII as it is, a backslash doubled, and every other byte as
/// `\xNN`. A name another user chose is then given exactly (as bash's `$'...'` takes it), and can
/// neither be misread nor change the line it is logged on.
pub(crate) fn printable(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(char::from(b)),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out
}

/// The lines of a `mountinfo` file, read as bytes: the kernel writes a mount point, a source and a
/// FUSE subtype as their maker gave them (escaping only space, tab, newline and backslash), so a
/// line need not be text. The numbers are ASCII. The type and the options, which a verdict rests
/// on, are compared as text, with what is not text replaced; the mount point and the source keep
/// their bytes. A line that has not the fields of one is an error, as before: a table that cannot
/// be read is not judged local.
pub fn parse_mountinfo(text: impl AsRef<[u8]>) -> Result<Vec<Mount>, String> {
    let mut mounts = Vec::new();
    let lines = text.as_ref().split(|b| *b == b'\n').enumerate();
    for (n, line) in lines.filter(|(_, l)| !l.is_empty()) {
        let bad = || format!("mountinfo line {}: {}", n + 1, printable(line));
        let fields: Vec<&[u8]> = line.split(|b| *b == b' ').collect();
        let sep = fields
            .iter()
            .skip(6)
            .position(|f| **f == b"-"[..])
            .map(|p| p + 6)
            .ok_or_else(bad)?;
        if fields.len() < sep + 4 {
            return Err(bad());
        }
        let number = |f: &[u8]| {
            std::str::from_utf8(f)
                .ok()
                .and_then(|s| s.parse::<u32>().ok())
        };
        let text = |f: &[u8]| String::from_utf8_lossy(f).into_owned();
        mounts.push(Mount {
            id: number(fields[0]).ok_or_else(bad)?,
            parent: number(fields[1]).ok_or_else(bad)?,
            point: fields[4].to_vec(),
            fstype: text(fields[sep + 1]),
            source: fields[sep + 2].to_vec(),
            super_options: text(fields[sep + 3]),
        });
    }
    Ok(mounts)
}

/// The prefixes of `point`, one per component: `/a`, `/a/b`, ...
fn prefixes(point: &[u8]) -> Vec<Vec<u8>> {
    let comps: Vec<&[u8]> = point
        .split(|b| *b == b'/')
        .filter(|c| !c.is_empty())
        .collect();
    (1..=comps.len())
        .map(|i| {
            let mut prefix = Vec::new();
            for comp in &comps[..i] {
                prefix.push(b'/');
                prefix.extend_from_slice(comp);
            }
            prefix
        })
        .collect()
}

/// Where a path walk to `point` from the mount `root` ends: the mount it is in, and the mounts it
/// entered at the last component (a stack of mounts on one mount point, bottom first). `None` where
/// two mounts share a parent and a mount point (the walk cannot be told from the table).
/// `follow_root_stack`: whether mounts stacked on the root are entered (a process whose root was
/// mounted over keeps the one it had; both are tried).
fn walk(
    mounts: &[Mount],
    root: usize,
    point: &[u8],
    follow_root_stack: bool,
) -> Option<(usize, Vec<usize>)> {
    let mut cur = root;
    let mut stack = Vec::new();
    let mut steps: Vec<Vec<u8>> = Vec::new();
    if follow_root_stack {
        steps.push(b"/".to_vec());
    }
    steps.extend(prefixes(point));
    for prefix in &steps {
        stack.clear();
        for _ in 0..=mounts.len() {
            let parent = mounts[cur].id;
            let mut on = mounts
                .iter()
                .enumerate()
                .filter(|(i, m)| *i != cur && m.parent == parent && m.point == *prefix);
            match (on.next(), on.next()) {
                (None, _) => break,
                (Some((i, _)), None) => {
                    cur = i;
                    stack.push(i);
                }
                (Some(_), Some(_)) => return None,
            }
        }
    }
    Some((cur, stack))
}

/// Which mounts a path walk can reach, from the mount `root_id` (this process's root): a mount is
/// reachable if a walk to its mount point ends in it, or (an automount point, which its own mount
/// covers only until that expires) passes through it there. Where the table cannot tell, it is
/// reachable.
fn reachable(mounts: &[Mount], root_id: u32) -> Vec<bool> {
    let Some(root) = mounts.iter().position(|m| m.id == root_id) else {
        return vec![true; mounts.len()];
    };
    mounts
        .iter()
        .enumerate()
        .map(|(i, m)| {
            i == root
                || [false, true]
                    .iter()
                    .any(|&follow| match walk(mounts, root, &m.point, follow) {
                        None => true,
                        Some((end, stack)) => {
                            end == i
                                || (kind_of(&m.fstype) == Kind::Automount && stack.contains(&i))
                        }
                    })
        })
        .collect()
}

/// Whether `m` is a FUSE mount that, by its table entry, belongs to another user and is closed to
/// this one (`euid`, not root): no `allow_other`, another `user_id`. The kernel then refuses this
/// user's lookups before the daemon sees them. The table prints `user_id` as the mount's own user
/// namespace sees it, so [`check_local_filesystems`] also asks the kernel before believing it.
fn fuse_of_another_user(m: &Mount, euid: u32) -> bool {
    kind_of(&m.fstype) == Kind::Fuse
        && euid != 0
        && !m.has_super_option("allow_other")
        && m.super_option("user_id")
            .and_then(|u| u.parse::<u32>().ok())
            .is_some_and(|owner| owner != euid)
}

/// The reachable mounts of `mounts` that are not local, each with why (see the module docs), for a
/// process whose root is the mount `root_id` and whose effective uid is `euid`.
pub(crate) fn judge(
    mounts: &[Mount],
    root_id: u32,
    euid: u32,
    facts: &dyn SourceFacts,
) -> Vec<String> {
    let reach = reachable(mounts, root_id);
    let mut problems = Vec::new();
    for (m, _) in mounts.iter().zip(&reach).filter(|(_, r)| **r) {
        match kind_of(&m.fstype) {
            Kind::Local => {}
            // The kernel refuses this user's lookups before its daemon sees them.
            Kind::Fuse if fuse_of_another_user(m, euid) => {}
            // Served from this host only (see `local_fuse`).
            Kind::Fuse if local_fuse(m, facts).is_some() => {}
            Kind::Automount => {
                let target = mounts
                    .iter()
                    .find(|t| t.parent == m.id && t.point == m.point && t.id != m.id);
                match (m.has_super_option("direct"), target) {
                    (true, Some(t)) if kind_of(&t.fstype) == Kind::Local => {}
                    (true, Some(t)) => problems.push(format!(
                        "{}: an automount point that mounts {} ({})",
                        m.describe(),
                        t.fstype,
                        why_not_local(&t.fstype)
                    )),
                    (true, None) => problems.push(format!(
                        "{}: an automount point whose target could not be seen (triggering it \
                         mounted nothing)",
                        m.describe()
                    )),
                    (false, _) => problems.push(format!(
                        "{}: an automount map that mounts whatever a lookup names",
                        m.describe()
                    )),
                }
            }
            Kind::Fuse | Kind::Other => {
                problems.push(format!("{}: {}", m.describe(), why_not_local(&m.fstype)))
            }
        }
    }
    problems
}

/// Whether a `statx` of the root of the mount `id`, another user's FUSE mount by its table entry
/// ([`fuse_of_another_user`]), shows that this process can get into it after all: only an answer
/// from that mount itself does (`statx`: the id of the mount that answered, or the error's number).
/// The kernel's refusal (`EACCES`) is no way in. Neither is an answer from another mount (this one
/// was unmounted or mounted over since the table was read: the table changes again, and is judged
/// again), nor any other error (a path longer than the kernel takes, a root its owner made
/// unusable): those used to count as within reach, so the mount's owner, another local user, could
/// end every worker with them.
pub(crate) fn reached_by_statx(id: u32, statx: Result<u64, i32>) -> bool {
    statx == Ok(u64::from(id))
}

fn magic_name(m: u64) -> String {
    LOCAL_MAGICS
        .iter()
        .chain(OTHER_MAGICS)
        .find(|(v, _)| *v == m)
        .map(|(_, n)| n.to_string())
        .unwrap_or_else(|| format!("filesystem magic {m:#x}"))
}

fn local_magic(m: u64) -> bool {
    LOCAL_MAGICS.iter().any(|(v, _)| *v == m)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// This host's table when the check was written (Ubuntu 26.04, a VM): systemd's binfmt_misc
    /// automount triggered, snaps, Docker's overlay and network namespaces.
    pub(crate) const HOST: &str = "\
25 1 252:0 / / rw,relatime shared:1 - ext4 /dev/mapper/ubuntu--vg-ubuntu--lv rw
26 25 0:6 / /dev rw,nosuid,relatime shared:2 - devtmpfs udev rw,size=32834652k,nr_inodes=8208663,mode=755,inode64
27 26 0:25 / /dev/pts rw,nosuid,noexec,relatime shared:3 - devpts devpts rw,gid=5,mode=620,ptmxmode=000
28 25 0:26 / /run rw,nosuid,nodev,noexec,relatime shared:5 - tmpfs tmpfs rw,size=6574812k,mode=755,inode64
29 25 0:24 / /sys rw,nosuid,nodev,noexec,relatime shared:6 - sysfs sysfs rw
30 25 0:23 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw
31 26 0:28 / /dev/shm rw,nosuid,nodev shared:4 - tmpfs tmpfs rw,inode64
32 29 0:7 / /sys/kernel/security rw,nosuid,nodev,noexec,relatime shared:7 - securityfs securityfs rw
33 29 0:30 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:8 - cgroup2 cgroup2 rw,nsdelegate,memory_recursiveprot
34 29 0:31 / /sys/fs/pstore rw,nosuid,nodev,noexec,relatime shared:9 - pstore none rw
35 29 0:32 / /sys/firmware/efi/efivars rw,nosuid,nodev,noexec,relatime shared:10 - efivarfs efivarfs rw
36 29 0:33 / /sys/fs/bpf rw,nosuid,nodev,noexec,relatime shared:11 - bpf bpf rw,mode=700
37 30 0:34 / /proc/sys/fs/binfmt_misc rw,relatime shared:13 - autofs systemd-1 rw,fd=36,pgrp=1,timeout=0,minproto=5,maxproto=5,direct,pipe_ino=4917
38 26 0:20 / /dev/mqueue rw,nosuid,nodev,noexec,relatime shared:14 - mqueue mqueue rw
39 26 0:35 / /dev/hugepages rw,nosuid,nodev,relatime shared:15 - hugetlbfs hugetlbfs rw,pagesize=2M
40 29 0:8 / /sys/kernel/debug rw,nosuid,nodev,noexec,relatime shared:16 - debugfs debugfs rw
41 29 0:13 / /sys/kernel/tracing rw,nosuid,nodev,noexec,relatime shared:17 - tracefs tracefs rw
42 29 0:36 / /sys/fs/fuse/connections rw,nosuid,nodev,noexec,relatime shared:18 - fusectl fusectl rw
43 29 0:21 / /sys/kernel/config rw,nosuid,nodev,noexec,relatime shared:19 - configfs configfs rw
44 25 0:37 / /tmp rw,nosuid,nodev shared:20 - tmpfs tmpfs rw,nr_inodes=1048576,inode64
45 25 7:0 / /snap/core24/1643 ro,nodev,relatime shared:21 - squashfs /dev/loop0 ro,errors=continue,threads=single
46 25 8:2 / /boot rw,relatime shared:22 - ext4 /dev/sda2 rw
47 46 8:1 / /boot/efi rw,relatime shared:23 - vfat /dev/sda1 rw,fmask=0077,dmask=0077,codepage=437,iocharset=iso8859-1,shortname=mixed,errors=remount-ro
48 37 0:38 / /proc/sys/fs/binfmt_misc rw,nosuid,nodev,noexec,relatime shared:24 - binfmt_misc binfmt_misc rw
49 28 0:39 / /run/user/1000 rw,nosuid,nodev,relatime shared:25 - tmpfs tmpfs rw,size=6574808k,nr_inodes=1643702,mode=700,uid=1000,gid=1000,inode64
50 28 0:4 net:[4026532401] /run/docker/netns/5315c78841c2 rw shared:26 - nsfs nsfs rw
51 25 0:40 / /var/lib/docker/rootfs/overlayfs/d7e1f228 rw,relatime shared:27 - overlay overlay rw,lowerdir=/var/lib/docker/a:/var/lib/docker/b,upperdir=/var/lib/docker/c,workdir=/var/lib/docker/d
";

    /// A host whose block devices are `/dev/sd*` and `/dev/nvme*`.
    struct Fake;

    impl SourceFacts for Fake {
        fn is_block_device(&self, path: &Path) -> bool {
            let p = path.to_string_lossy();
            p.starts_with("/dev/sd") || p.starts_with("/dev/nvme")
        }
    }

    fn judged(extra: &str) -> Vec<String> {
        let mounts = parse_mountinfo(format!("{HOST}{extra}")).unwrap();
        judge(&mounts, 25, 1000, &Fake)
    }

    #[test]
    fn a_local_host_passes() {
        assert_eq!(judged(""), Vec::<String>::new());
        let mounts = parse_mountinfo(HOST).unwrap();
        assert_eq!(mounts.len(), 27);
        let snap = mounts.iter().find(|m| m.id == 45).unwrap();
        assert_eq!(
            (snap.mount_point(), snap.fstype.as_str()),
            (PathBuf::from("/snap/core24/1643"), "squashfs")
        );
        assert!(reachable(&mounts, 25).iter().all(|r| *r));
    }

    #[test]
    fn a_network_filesystem_anywhere_is_refused_by_path_and_type() {
        for (line, point, fstype) in [
            (
                "60 25 0:50 / /mnt/share rw - nfs4 fileserver.corp:/export rw,vers=4.2,addr=10.0.0.5",
                "/mnt/share",
                "nfs4",
            ),
            ("60 25 0:50 / /opt/models rw - nfs 10.0.0.5:/models rw,addr=10.0.0.5", "/opt/models", "nfs"),
            ("60 25 0:50 / /home rw - cifs //nas/home rw,addr=192.168.1.2", "/home", "cifs"),
            ("60 25 0:50 / /home rw - smb3 //nas/home rw", "/home", "smb3"),
            ("60 25 0:50 / /data rw - ceph 10.0.0.1:6789:/ rw", "/data", "ceph"),
            ("60 25 0:50 / /data rw - glusterfs gl:/vol rw", "/data", "glusterfs"),
            ("60 25 0:50 / /mnt/c rw - 9p drvfs rw,aname=drvfs", "/mnt/c", "9p"),
            ("60 25 0:50 / /afs rw - afs AFS rw", "/afs", "afs"),
            ("60 25 0:50 / /lustre rw - lustre 10.0.0.1@tcp:/fs rw", "/lustre", "lustre"),
            ("60 25 0:50 / /shared rw - virtiofs tag rw", "/shared", "virtiofs"),
            ("60 25 0:50 / /cluster rw - ocfs2 /dev/sdb rw", "/cluster", "ocfs2"),
            ("60 25 0:50 / /cluster rw - gfs2 /dev/sdb rw", "/cluster", "gfs2"),
            ("60 25 0:50 / /odd rw - somethingnew src rw", "/odd", "somethingnew"),
            // Below a granted path, and deep below one.
            ("60 30 0:50 / /proc/fs/remote rw - nfs 10.0.0.5:/x rw", "/proc/fs/remote", "nfs"),
            ("60 49 0:50 / /run/user/1000/net rw - nfs 10.0.0.5:/x rw", "/run/user/1000/net", "nfs"),
        ] {
            let problems = judged(&format!("{line}\n"));
            assert_eq!(problems.len(), 1, "{line}: {problems:?}");
            assert!(problems[0].starts_with(&format!("{point} ({fstype} from ")), "{problems:?}");
        }
    }

    #[test]
    fn fuse_is_refused_unless_the_kernel_keeps_this_user_out() {
        let gvfs = "60 49 0:51 / /run/user/1000/gvfs rw,nosuid,nodev,relatime shared:30 - \
                    fuse.gvfsd-fuse gvfsd-fuse rw,user_id=1000,group_id=1000\n";
        let p = judged(gvfs);
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(
            p[0].contains("fuse.gvfsd-fuse") && p[0].contains("FUSE"),
            "{p:?}"
        );
        for line in [
            "60 25 0:51 / /mnt/remote rw - fuse.sshfs me@host:/ rw,user_id=1000,group_id=1000",
            "60 25 0:51 / /mnt/remote rw - fuse.rclone remote: rw,user_id=1000,group_id=1000",
            // A block-device FUSE driver whose source is not a block device.
            "60 25 0:51 / /mnt/win rw - fuseblk /srv/disk.img rw,user_id=0,group_id=0,allow_other",
            // Another user's, but open to every user.
            "60 25 0:51 / /mnt/x rw - fuse.sshfs h:/ rw,user_id=1001,group_id=1001,allow_other",
            "60 25 0:51 / /mnt/x rw - fuse src rw",
        ] {
            assert_eq!(judged(&format!("{line}\n")).len(), 1, "{line}");
        }
        // Another user's, without allow_other: the kernel refuses this user's lookups.
        assert!(judged(
            "60 25 0:51 / /home/other/remote rw - fuse.sshfs h:/ rw,user_id=1001,group_id=1001\n"
        )
        .is_empty());
        // ...unless this process is root.
        let mounts = parse_mountinfo(format!(
            "{HOST}60 25 0:51 / /home/other/remote rw - fuse.sshfs h:/ rw,user_id=1001,group_id=1001\n"
        ))
        .unwrap();
        assert_eq!(judge(&mounts, 25, 0, &Fake).len(), 1);
    }

    /// The two root-mounted FUSE filesystems that serve only this host pass; every FUSE mount of an
    /// unprivileged user, whatever subtype and source it gives itself, is refused (see `local_fuse`).
    #[test]
    fn only_root_mounted_fuse_serving_this_host_passes() {
        let allowed = [
            // LXD's lxcfs (deb and snap locations).
            "60 25 0:53 / /var/lib/lxcfs rw,nosuid,nodev,relatime - fuse.lxcfs lxcfs rw,user_id=0,group_id=0,allow_other",
            "60 25 0:53 / /var/snap/lxd/common/var/lib/lxcfs rw - fuse.lxcfs lxcfs rw,user_id=0,group_id=0,allow_other",
            // ntfs-3g and exfat-fuse mounted by udisks (as root).
            "60 25 0:54 / /media/me/Windows rw,nosuid,nodev,relatime - fuseblk /dev/sdb1 rw,user_id=0,group_id=0,default_permissions,allow_other,blksize=4096",
            "60 25 0:54 / /media/me/CARD rw - fuseblk.exfat /dev/nvme1n1p1 rw,user_id=0,group_id=0,allow_other",
        ];
        for line in allowed {
            assert_eq!(judged(&format!("{line}\n")), Vec::<String>::new(), "{line}");
        }
        let refused = [
            // A user's FUSE mounts, local or not: the subtype and source are the program's choice.
            "60 49 0:52 / /run/user/1000/doc rw,nosuid,nodev,relatime - fuse.portal portal rw,user_id=1000,group_id=1000",
            "60 25 0:55 / /mnt/img rw - fuse.squashfuse squashfuse rw,user_id=1000,group_id=1000",
            "60 44 0:56 / /tmp/.mount_ObsidiAbC123 ro,nosuid,nodev,relatime - fuse.Obsidian-1.4.16.AppImage Obsidian-1.4.16.AppImage ro,user_id=1000,group_id=1000",
            // rclone over HTTP, renamed as an AppImage (fusermount3 -o subtype=,fsname=).
            "60 44 0:56 / /tmp/.mount_r3vAbC1 ro,nosuid,nodev,relatime - fuse.R3V-Tool.AppImage R3V-Tool.AppImage ro,user_id=1000,group_id=1000",
            // ...or as lxcfs or a block device driver, by an unprivileged user.
            "60 25 0:53 / /var/lib/lxcfs rw - fuse.lxcfs lxcfs rw,user_id=1000,group_id=1000",
            "60 25 0:54 / /mnt/w rw - fuseblk /dev/sdb1 rw,user_id=1000,group_id=1000",
            // Remote-capable daemons.
            "60 49 0:51 / /run/user/1000/gvfs rw - fuse.gvfsd-fuse gvfsd-fuse rw,user_id=1000,group_id=1000",
            "60 25 0:51 / /mnt/r rw - fuse.sshfs me@host:/ rw,user_id=1000,group_id=1000",
            "60 25 0:51 / /mnt/r rw - fuse.rclone s3:bucket rw,user_id=1000,group_id=1000",
            "60 25 0:51 / /mnt/r rw - fuse.s3fs s3fs rw,user_id=1000,group_id=1000",
            "60 25 0:51 / /mnt/r rw - fuse https://dav.example.com/ rw,user_id=1000,group_id=1000",
            "60 25 0:51 / /mnt/r rw - fuse.smbnetfs smbnetfs rw,user_id=1000,group_id=1000",
            "60 25 0:51 / /mnt/r rw - fuse.curlftpfs curlftpfs#ftp://h/ rw,user_id=1000,group_id=1000",
            "60 25 0:51 / /mnt/r rw - fuse.gocryptfs /home/me/cipher rw,user_id=1000,group_id=1000",
            "60 25 0:51 / /mnt/r rw - fuse.encfs encfs rw,user_id=1000,group_id=1000",
            // Root's, but not one of the two, or with the wrong source.
            "60 25 0:51 / /mnt/r rw - fuse.mything src rw,user_id=0,group_id=0,allow_other",
            "60 25 0:53 / /var/lib/lxcfs rw - fuse.lxcfs me@host:/ rw,user_id=0,group_id=0,allow_other",
            "60 25 0:54 / /mnt/w rw - fuseblk /srv/disk.img rw,user_id=0,group_id=0,allow_other",
            // 9p and virtiofs: a VM host's (or WSL's) shares.
            "60 25 0:57 / /mnt/c rw - 9p drvfs rw,aname=drvfs;path=C:\\",
            "60 25 0:57 / /mnt/host rw - 9p hostshare rw,trans=virtio",
            "60 25 0:57 / /mnt/host rw - virtiofs myfs rw",
        ];
        for line in refused {
            assert_eq!(judged(&format!("{line}\n")).len(), 1, "{line}");
        }
        assert!(
            judged("60 25 0:57 / /mnt/host rw - 9p hostshare rw,trans=virtio\n")[0]
                .contains("another machine's files")
        );
    }

    #[test]
    fn automount_points_are_judged_by_what_they_mount() {
        // The host's binfmt_misc automount, triggered: fine (HOST). Not triggered: refused until it
        // is (the check triggers a direct one before judging).
        let idle = HOST.replace(
            "48 37 0:38 / /proc/sys/fs/binfmt_misc rw,nosuid,nodev,noexec,relatime shared:24 - binfmt_misc binfmt_misc rw\n",
            "",
        );
        let p = judge(&parse_mountinfo(&idle).unwrap(), 25, 1000, &Fake);
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains("could not be seen"), "{p:?}");
        // A direct automount of the EFI partition, mounted: fine.
        assert!(judged(
            "60 46 0:52 / /boot/efi2 rw - autofs systemd-1 rw,fd=50,pgrp=1,timeout=120,minproto=5,maxproto=5,direct\n\
             61 60 8:1 / /boot/efi2 rw - vfat /dev/sda1 rw\n"
        )
        .is_empty());
        // A direct automount of an NFS share: refused, twice over.
        let p = judged(
            "60 25 0:52 / /srv/data rw - autofs systemd-1 rw,fd=50,pgrp=1,timeout=0,minproto=5,maxproto=5,direct\n\
             61 60 0:53 / /srv/data rw - nfs4 nas:/data rw\n",
        );
        assert_eq!(p.len(), 2, "{p:?}");
        assert!(p.iter().any(|l| l.contains("mounts nfs4")), "{p:?}");
        // An indirect map (/net with the hosts map): refused, mounted entries or not.
        let p = judged(
            "60 25 0:52 / /net rw - autofs -hosts rw,fd=7,pgrp=900,timeout=300,minproto=5,maxproto=5,indirect\n",
        );
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains("whatever a lookup names"), "{p:?}");
        // An automount point mounted over and then covered by its own mount stays reachable.
        let mounts = parse_mountinfo(format!(
            "{HOST}60 25 0:52 / /srv/data rw - autofs systemd-1 rw,direct\n61 60 0:53 / /srv/data rw - ext4 /dev/sdc rw\n"
        ))
        .unwrap();
        let reach = reachable(&mounts, 25);
        assert!(reach[mounts.len() - 2] && reach[mounts.len() - 1]);
    }

    #[test]
    fn a_hidden_mount_is_left_out_and_nothing_else() {
        // An NFS share mounted over by a tmpfs at the same point (systemd's InaccessiblePaths=):
        // no path reaches it.
        assert!(judged(
            "60 25 0:50 / /mnt/share rw - nfs nas:/x rw\n61 60 0:54 / /mnt/share rw - tmpfs tmpfs rw\n"
        )
        .is_empty());
        // ...or below a directory mounted over later (TemporaryFileSystem=/mnt).
        assert!(judged(
            "60 25 0:50 / /mnt/share rw - nfs nas:/x rw\n61 25 0:54 / /mnt rw - tmpfs tmpfs rw\n"
        )
        .is_empty());
        // But a share mounted below that tmpfs (its child) is reachable.
        assert_eq!(
            judged("61 25 0:54 / /mnt rw - tmpfs tmpfs rw\n60 61 0:50 / /mnt/share rw - nfs nas:/x rw\n")
                .len(),
            1
        );
        // A mount over a sibling path hides nothing.
        assert_eq!(
            judged("60 25 0:50 / /mnt/share rw - nfs nas:/x rw\n61 25 0:54 / /mnt/sha rw - tmpfs tmpfs rw\n")
                .len(),
            1
        );
        // Two mounts on one point of one parent: the table cannot tell, so both count.
        assert_eq!(
            judged(
                "60 25 0:50 / /mnt/a rw - nfs nas:/x rw\n61 25 0:54 / /mnt/a rw - tmpfs tmpfs rw\n"
            )
            .len(),
            1
        );
        // A mount stacked on the root itself: whether this process sees it depends on when its root
        // was set, so it counts.
        assert_eq!(judged("60 25 0:50 / / rw - nfs nas:/root rw\n").len(), 1);
        // A share on the original root, which a later mount on the root covers, counts too: this
        // process may still have the original root.
        assert_eq!(
            judged("60 25 0:54 / / rw - ext4 /dev/sdz rw\n61 25 0:50 / /mnt/share rw - nfs nas:/x rw\n")
                .len(),
            1
        );
        // An unknown root: everything counts.
        let mounts = parse_mountinfo(
            "1 0 0:1 / / rw - ext4 /dev/sda rw\n2 1 0:2 / /x rw - tmpfs t rw\n3 2 0:3 / /x rw - nfs n:/ rw\n",
        )
        .unwrap();
        assert!(reachable(&mounts, 99).iter().all(|r| *r));
        assert!(!reachable(&mounts, 1)[1], "covered by the share");
    }

    #[test]
    fn escapes_and_odd_lines() {
        let mounts = parse_mountinfo(
            "60 25 0:50 / /mnt/my\\040share rw shared:1 master:2 - nfs nas:/a\\040b rw,addr=10.0.0.5\n",
        )
        .unwrap();
        assert_eq!(mounts[0].mount_point(), PathBuf::from("/mnt/my share"));
        assert_eq!(mounts[0].fstype, "nfs");
        assert_eq!(unescape("a\\134b\\011c\\012"), b"a\\b\tc\n");
        assert_eq!(unescape("\\999\\04"), b"\\999\\04");
        assert!(parse_mountinfo("60 25 0:50 / /x rw nfs a b\n").is_err());
        assert!(parse_mountinfo("x 25 0:50 / /x rw - nfs a b\n").is_err());
        assert!(parse_mountinfo("60 25 0:50 / /x rw -\n").is_err());
        // Mount options that are a lone dash are not mistaken for the separator.
        assert!(parse_mountinfo("60 25 0:50 / /x - - nfs a b\n").is_ok());
    }

    /// A mount point, a source or a FUSE subtype that is not UTF-8 (any local user can make one
    /// with FUSE) is one more line of the table, judged like any other. Read as text, it made the
    /// whole table unreadable: every worker was ended, and none ran a guest while it stayed.
    #[test]
    fn a_name_that_is_not_text_is_judged_like_any_other() {
        let judged = |extra: &[u8]| {
            let mut table = HOST.as_bytes().to_vec();
            table.extend_from_slice(extra);
            table.push(b'\n');
            let mounts = parse_mountinfo(&table).expect("the table parses");
            judge(&mounts, 25, 1000, &Fake)
        };
        // Another user's FUSE mount on a directory with such a name, closed to this user: the
        // kernel keeps this user out of it, whatever it is called.
        assert_eq!(
            judged(b"60 25 0:51 / /home/eve/\xff\xfe rw - fuse.sshfs h:/ rw,user_id=1001,group_id=1001"),
            Vec::<String>::new()
        );
        // Open to every user, it is refused, and named exactly.
        let p = judged(
            b"60 25 0:51 / /home/eve/\xff\xfe\\040x rw - fuse.sshfs h\xfd:/ rw,user_id=1001,allow_other",
        );
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(
            p[0].starts_with("/home/eve/\\xff\\xfe x (fuse.sshfs from h\\xfd:/): "),
            "{p:?}"
        );
        // So is a network filesystem there, and a FUSE subtype that is not text is still FUSE.
        let p = judged(b"60 25 0:50 / /mnt/\xc3\x28 rw - nfs4 nas:/x rw");
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].starts_with("/mnt/\\xc3( (nfs4 from nas:/x)"), "{p:?}");
        let p = judged(b"60 25 0:51 / /mnt/r rw - fuse.\xff\xff src rw,user_id=1000,group_id=1000");
        assert!(p.len() == 1 && p[0].contains("FUSE"), "{p:?}");
        // A local filesystem with such a name passes. Names that differ in such bytes stay apart:
        // a share is hidden by a mount over itself, not by one beside it.
        assert!(judged(b"60 25 0:54 / /mnt/\xff rw - tmpfs tmpfs rw").is_empty());
        assert!(judged(
            b"60 25 0:50 / /mnt/\xff rw - nfs nas:/x rw\n61 60 0:54 / /mnt/\xff rw - tmpfs tmpfs rw"
        )
        .is_empty());
        let p = judged(
            b"60 25 0:50 / /mnt/\xff rw - nfs nas:/x rw\n61 25 0:54 / /mnt/\xfe rw - tmpfs tmpfs rw",
        );
        assert_eq!(p.len(), 1, "{p:?}");
    }

    /// A table that really cannot be parsed is still an error (no guest runs), and the error gives
    /// the line without passing its bytes on.
    #[test]
    fn a_line_that_is_no_mount_still_fails_the_table() {
        let e = parse_mountinfo(b"60 25 0:50 / /x\xff\x1b[2J rw nfs a b\n").unwrap_err();
        assert_eq!(
            e,
            "mountinfo line 1: 60 25 0:50 / /x\\xff\\x1b[2J rw nfs a b"
        );
        assert!(parse_mountinfo(b"\xff 25 0:50 / /x rw - nfs a b\n").is_err());
        assert!(parse_mountinfo(b"60 2\xff5 0:50 / /x rw - nfs a b\n").is_err());
        assert!(parse_mountinfo(b"").unwrap().is_empty());
    }

    #[test]
    fn names_are_shown_exactly_and_harmlessly() {
        assert_eq!(printable(b"/mnt/my share"), "/mnt/my share");
        assert_eq!(
            printable(b"/mnt/\xff\n\x1b\\x"),
            "/mnt/\\xff\\x0a\\x1b\\\\x"
        );
        assert_eq!(printable(&[b'a', 0xc3, 0xa9, 0x7f]), "a\\xc3\\xa9\\x7f");
        assert_eq!(printable(b""), "");
    }

    /// Only an answer from the mount itself shows a way into another user's FUSE mount.
    #[test]
    fn another_users_fuse_mount_is_within_reach_only_if_it_answers() {
        assert!(reached_by_statx(60, Ok(60)));
        // Unmounted or mounted over meanwhile: the answer is another mount's.
        assert!(!reached_by_statx(60, Ok(25)));
        // The kernel's refusal (EACCES), and what the mount's owner can make the lookup fail
        // with: a path too long, a root made unusable, a directory moved away.
        for errno in [13, 36, 5, 2, 20, 40, 107] {
            assert!(!reached_by_statx(60, Err(errno)), "{errno}");
        }
    }

    #[test]
    fn local_types_have_local_magics() {
        for t in [
            "ext4", "xfs", "btrfs", "tmpfs", "proc", "sysfs", "overlay", "squashfs",
        ] {
            assert_eq!(kind_of(t), Kind::Local);
        }
        for (m, _) in OTHER_MAGICS {
            assert!(!local_magic(*m), "{m:#x}");
        }
        assert_eq!(magic_name(0x6969), "nfs");
        assert_eq!(magic_name(0x1234_5678), "filesystem magic 0x12345678");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn this_host_is_local() {
        // The test's own process: its table, its paths, its fds.
        let r = check_local_filesystems(&[PathBuf::from("/usr"), PathBuf::from("/proc")]);
        assert!(r.is_ok(), "{r:?}");
        let r = r.unwrap();
        assert!(
            r.reachable_mounts > 3 && r.paths == 2 && r.open_files >= 1,
            "{r:?}"
        );
    }
}
