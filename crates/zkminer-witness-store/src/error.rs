//! The store's error states (plan §15.2). Every reason is a fixed enum: no attacker-controlled
//! string is ever carried, and the miner maps each state to its page without parsing text.

use std::io;
use std::path::{Path, PathBuf};

use crate::fsutil::{errc, errno};
use crate::store::BundleKey;

/// What the miner sees from the store. The four states of §15.2 are [`StoreError::Unavailable`]
/// (keep every lock, `PAGE: RETENTION-UNAVAILABLE`), [`StoreError::Missing`] and
/// [`StoreError::Corrupt`] (`PAGE: BUNDLE-MISSING` on an available store), and
/// [`StoreError::RetentionFull`] (skip new work). The rest refuse a caller's request.
///
/// The store errs toward [`StoreError::Unavailable`]: `Missing` and `Corrupt` can lead the miner to
/// release a lock, so they are returned only when the store itself is known good (its root, layout
/// and every directory on the path are what the store created) and the entry is absent or fails
/// verification. A symlink or non-directory anywhere on a directory path is
/// [`UnavailableKind::BadLayout`]; an I/O error is `Unavailable`; [`crate::Store::open`] and
/// [`crate::Store::init`] return nothing but `Unavailable` (and `init` its two refusals).
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The store cannot be used: absent, unmounted or wrong root, wrong identity, lock held, a
    /// damaged layout, a poisoned store, or an I/O error such as EIO, EROFS or ENOENT.
    #[error("retention store unavailable ({kind}): {}", .path.display())]
    Unavailable {
        kind: UnavailableKind,
        path: PathBuf,
    },
    /// A new write would cross the store's quota or the free-space floor, or the filesystem itself
    /// is full (ENOSPC, EDQUOT).
    #[error("retention store full: {0}")]
    RetentionFull(FullReason),
    /// A complete entry exists but fails verification when re-read.
    #[error("corrupt ({defect}): {}", .path.display())]
    Corrupt { defect: Defect, path: PathBuf },
    /// No complete entry exists on an available store.
    #[error("missing: {}", .path.display())]
    Missing { path: PathBuf },
    /// The caller's request is refused: a record that does not match what was written, a witness
    /// over its limit, and the like. Nothing was published.
    #[error("rejected: {0}")]
    Rejected(Reject),
    /// [`crate::Store::delete_job`] refused: the job still has pins (re-checked under the lock).
    #[error("refused: the job has {} pin(s)", .0.len())]
    Pinned(Vec<BundleKey>),
    /// [`crate::Store::evict_to`] before [`crate::Store::mark_recovery_scan_complete`].
    #[error("eviction is disabled until the recovery scan completes")]
    EvictionDisabled,
}

impl StoreError {
    /// Maps an I/O error on `path` to a store state. ENOSPC and EDQUOT are a full filesystem; the
    /// rest make the store unavailable; ELOOP (a tree deeper or wider than any the store makes,
    /// refused by a walk, or a link where none belongs) is a bad layout. (A symlink met by an
    /// `O_NOFOLLOW` open is classified by the caller, which knows whether a directory or a file of an
    /// entry was expected.)
    pub(crate) fn io(e: io::Error, path: &Path) -> StoreError {
        let kind = match errno(&e) {
            Some(errc::ENOSPC) | Some(errc::EDQUOT) => {
                return StoreError::RetentionFull(FullReason::Filesystem)
            }
            Some(errc::ELOOP) => UnavailableKind::BadLayout,
            Some(errc::EIO) => UnavailableKind::Eio,
            Some(errc::EROFS) => UnavailableKind::ReadOnly,
            Some(errc::ENOENT) => UnavailableKind::NotFound,
            errno => UnavailableKind::Io { errno },
        };
        StoreError::Unavailable {
            kind,
            path: path.to_path_buf(),
        }
    }

    pub(crate) fn unavailable(kind: UnavailableKind, path: &Path) -> StoreError {
        StoreError::Unavailable {
            kind,
            path: path.to_path_buf(),
        }
    }

    pub(crate) fn corrupt(defect: Defect, path: &Path) -> StoreError {
        StoreError::Corrupt {
            defect,
            path: path.to_path_buf(),
        }
    }

    /// `path` is not what the layout puts there (a symlink, a file where a directory belongs, a
    /// missing area).
    pub(crate) fn layout(path: &Path) -> StoreError {
        StoreError::unavailable(UnavailableKind::BadLayout, path)
    }

    /// The error contract of `open` and `init`: only [`StoreError::Unavailable`] (and `init`'s two
    /// refusals). A full filesystem is an I/O error there, anything that would be corrupt or missing
    /// on a running store is a bad layout.
    pub(crate) fn only_unavailable(self, root: &Path) -> StoreError {
        match self {
            e @ StoreError::Unavailable { .. } => e,
            e @ StoreError::Rejected(Reject::AlreadyInitialised | Reject::NotEmpty) => e,
            StoreError::RetentionFull(_) => StoreError::unavailable(
                UnavailableKind::Io {
                    errno: Some(errc::ENOSPC),
                },
                root,
            ),
            StoreError::Corrupt { path, .. } => StoreError::layout(&path),
            StoreError::Missing { path } => StoreError::layout(&path),
            _ => StoreError::layout(root),
        }
    }
    pub fn is_unavailable(&self) -> bool {
        matches!(self, StoreError::Unavailable { .. })
    }

    pub fn is_missing(&self) -> bool {
        matches!(self, StoreError::Missing { .. })
    }

    pub fn is_corrupt(&self) -> bool {
        matches!(self, StoreError::Corrupt { .. })
    }

    pub fn is_full(&self) -> bool {
        matches!(self, StoreError::RetentionFull(_))
    }
}

/// Why the store is unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum UnavailableKind {
    #[error("the root does not exist")]
    RootAbsent,
    #[error("the root is not a directory")]
    NotADirectory,
    #[error("the root is a symlink")]
    SymlinkRoot,
    /// The root's filesystem (`statfs` magic) is not ext2/3/4, xfs, btrfs, zfs or f2fs, and
    /// `allow_any_filesystem` is off. On Windows: not NTFS or ReFS on a local volume, `f_type`
    /// being the file system name's first four ASCII bytes big-endian (`FAT32` gives `0x46415433`),
    /// or `0x52454d54` (`REMT`) for any remote volume.
    #[error("the root is on an unsupported filesystem (f_type {f_type:#x})")]
    UnsupportedFilesystem { f_type: u32 },
    /// `require_dedicated_mount` is on and the root is not the root of a mounted filesystem (its
    /// `st_dev` equals its parent's): typically a disk that failed to mount, leaving the bare mount
    /// point. On Windows: the root is not the root directory of its volume.
    #[error("the root is not a mount point")]
    NotMounted,
    /// An entry the layout requires is missing or is not what the store creates there: an area
    /// (`bundles/`, `pins/`, …) absent, a symlink or a file where a directory belongs at any level,
    /// `.lock` or `next_version` of the wrong type, a tree deeper or wider than any the store makes
    /// (never walked whole).
    #[error("the store layout is damaged")]
    BadLayout,
    /// The root path no longer names the directory that was opened (unmounted or replaced).
    #[error("the root changed since it was opened")]
    RootChanged,
    /// No identity record (or no `.lock`): the directory is not an initialised store. `open`
    /// never initialises one; [`crate::Store::init`] does, as an explicit operator step.
    #[error("the identity record is missing")]
    IdentityMissing,
    #[error("the identity record is unreadable")]
    IdentityInvalid,
    #[error("the identity record does not match this miner")]
    IdentityMismatch,
    /// Another `Store` (this process or another) holds `<root>/.lock`.
    #[error("the store lock is held by another opener")]
    LockHeld,
    /// An earlier change failed after it had become visible (an fsync or a rename failed, or a
    /// metadata call failed with EIO), so what is on disk is no longer known to match what the store
    /// promised. Every call fails this way until the store is reopened, and nothing is fsynced again
    /// in this `Store` (a retried fsync can falsely succeed).
    #[error("an earlier write failed after a visible change; reopen the store")]
    Poisoned,
    #[error("I/O error (EIO)")]
    Eio,
    #[error("read-only filesystem (EROFS)")]
    ReadOnly,
    /// A path the store relies on is gone (ENOENT).
    #[error("not found (ENOENT)")]
    NotFound,
    /// Any other I/O error, with its errno. On Windows the OS error is mapped onto the Linux errno
    /// values; a Win32 error code without an equivalent is carried negated (`-code`).
    #[error("I/O error (errno {errno:?})")]
    Io { errno: Option<i32> },
}

/// Which limit a refused write would cross.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum FullReason {
    #[error("byte quota")]
    QuotaBytes,
    #[error("inode quota")]
    QuotaInodes,
    #[error("free-space floor")]
    FreeSpaceFloor,
    /// The new version would put its caller's cached versions past their share
    /// (`[retention] per_caller_bytes`, [`crate::Store::set_per_caller_bytes`]), and evicting
    /// the caller's own could not make room.
    #[error("per-caller quota")]
    CallerQuota,
    #[error("filesystem full (ENOSPC/EDQUOT)")]
    Filesystem,
}

/// What is wrong with a record or a file: a [`StoreError::Corrupt`] on re-read, or a
/// [`Reject::Record`] when the caller hands it to the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum Defect {
    #[error("unknown bundle format version")]
    FormatVersion,
    /// The record's (jobId, descriptorHash, prover) is not the one it is stored or written under.
    #[error("the record's key does not match its location")]
    KeyMismatch,
    #[error("the descriptor is not hex")]
    DescriptorHex,
    #[error("the descriptor does not hash to descriptorHash")]
    DescriptorHash,
    #[error("a po2 appears twice")]
    Po2Duplicate,
    #[error("a journal is not hex")]
    JournalHex,
    #[error("a journal exceeds 32 KiB")]
    JournalTooLarge,
    #[error("a journal does not hash to its journal_sha256")]
    JournalHash,
    #[error("|W| does not match w_len")]
    WLength,
    #[error("sha256(W) does not match w_sha256")]
    WHash,
    #[error("sha256(prefix ‖ W) does not match input_sha256")]
    InputHash,
    #[error("the ELF does not have its image id")]
    ImageId,
    /// The bundle's ELF is not in the store (it is never collected while a version references it).
    #[error("the bundle's ELF is absent")]
    ElfMissing,
    /// `bundle.json`'s `version` is not the version directory it is stored in.
    #[error("the record's version does not match its location")]
    VersionMismatch,
    /// The pinned version's `bundle.json` or `input_sha256` is not what its pin recorded.
    #[error("the bundle does not match its pin")]
    PinMismatch,
    #[error("the record does not parse")]
    Unparseable,
    #[error("the file exceeds its size bound")]
    TooLarge,
    #[error("not a regular file")]
    NotRegularFile,
    #[error("not a directory")]
    NotDirectory,
    /// A file a complete entry must hold (`w.bin`, `bundle.json`) is absent.
    #[error("a file of a complete entry is absent")]
    FileMissing,
}

/// Why a caller's request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum Reject {
    #[error("{0}")]
    Record(Defect),
    /// The witness passed the writer's `max_w_bytes` (the job's `maxWitnessBytes`, clamped).
    #[error("the witness exceeds {max} bytes")]
    WitnessTooLarge { max: u64 },
    /// `finish` needs the bundle's ELF in the store first ([`crate::Store::put_elf`]).
    #[error("the bundle's ELF is not in the store")]
    ElfMissing,
    /// A previous write on this writer failed; it can only be dropped.
    #[error("the writer failed earlier")]
    WriterFailed,
    /// `W` was sealed ([`crate::BundleWriter::seal_w`], or the writer reuses an existing `W`).
    #[error("the witness is sealed")]
    Sealed,
    /// [`crate::Store::init`]: the root already holds an identity record.
    #[error("the root is already an initialised store")]
    AlreadyInitialised,
    /// [`crate::Store::init`]: the root holds entries other than `lost+found` and what an
    /// interrupted `init` leaves.
    #[error("the root is not empty")]
    NotEmpty,
    #[error("the terminal proof names another job")]
    TerminalJobMismatch,
    #[error("bundle versions exhausted")]
    VersionsExhausted,
}
