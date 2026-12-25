//! Disk for risc0 proof segments, reserved for every proof planned or running here.
//!
//! A risc0 proof writes every segment of its execution to disk before it proves them (the worker's
//! `segments.rs`): under `[retention] segment_dir` when it is configured (each witness proof in a
//! directory of its own, inline proofs in `inline/`), else under `~/.zkminer/risc0-segments`. A
//! proof is claimed only while its segments fit beside what every proof planned or running here
//! reserved, keeping 1 GiB free (`SEGMENT_FLOOR_BYTES`): a witness proof reserves its measured segment
//! bytes at its claim gate; an inline risc0 proof reserves [`inline_need`] at its claim. Each is
//! given back when its proof is over (its card is released) or its claim does not land.
//!
//! The same reading tells a failed inline proof attempt that this host's disk could not hold its
//! segments ([`inline_short`]) from a failure of the job's, which no worker text can fake. Space a
//! worker's directory still holds when its proof has failed is the job's (a worker empties its
//! directory when a proof ends; a killed one's goes when the next worker starts): a guest that broke
//! out of its worker and filled the disk from there before failing reads as the job's failure, not
//! as this host's full disk. On Windows the same goes for what the Low workers' own directories grew
//! by during the attempt ([`AttemptDisk`]), which every Low worker may write.
//!
//! On Windows the page file grows into the same free space: a claim's commit figures do not count
//! on it growing into the space reserved here ([`disk_held`], `memory::claim_commit_figures`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use alloy::primitives::B256;

use super::witness::policy::segments_fit;

/// An upper estimate of what an inline proof's segments take on disk, per sized cycle. A segment
/// file holds the pages its execution touched (paging one in costs more cycles than its bytes), the
/// bytes its syscalls returned (input and host entropy: a word per cycle at most) and a fixed part
/// (about 40 KB). The reference guests measure at most 1.3 bytes per cycle at po2 16 (the fixed part
/// over the smallest job segment) and under 0.2 at po2 20. Witness proofs measure theirs instead.
pub(crate) const INLINE_SEGMENT_BYTES_PER_CYCLE: u64 = 4;

/// What an inline proof of `cycles` sized cycles may write to its segment directory.
pub(crate) fn inline_need(cycles: u64) -> u64 {
    cycles.saturating_mul(INLINE_SEGMENT_BYTES_PER_CYCLE)
}

/// Where inline proofs' segment directories are, as the workers choose it.
static INLINE_ROOT: OnceLock<PathBuf> = OnceLock::new();

/// At startup: inline segments go under the retention store's segment directory when it is
/// configured, else under `~/.zkminer/risc0-segments`.
pub(crate) fn set_inline_root(retention_segment_dir: Option<&Path>) {
    let root = match retention_segment_dir {
        Some(dir) => Some(dir.join("inline")),
        None => dirs::home_dir().map(|h| h.join(".zkminer").join("risc0-segments")),
    };
    if let Some(root) = root {
        let _ = INLINE_ROOT.set(root);
    }
}

fn inline_root() -> Option<&'static Path> {
    INLINE_ROOT.get().map(PathBuf::as_path)
}

/// The bytes reserved, by job, and the directory they are reserved under (`None`: where inline
/// segments go).
static RESERVED: Mutex<Option<HashMap<B256, Reservation>>> = Mutex::new(None);

#[derive(Debug, Clone)]
struct Reservation {
    bytes: u64,
    dir: Option<PathBuf>,
}

fn with_reserved<T>(f: impl FnOnce(&mut HashMap<B256, Reservation>) -> T) -> T {
    let out = {
        let mut g = RESERVED.lock().unwrap_or_else(|p| p.into_inner());
        f(g.get_or_insert_with(HashMap::new))
    };
    // A claim's commit figures count the page files' growth beside these: read again.
    zkminer_prover::memory::disk_held_changed();
    out
}

/// The bytes reserved by every job but `jid`.
fn others_of(reserved: &HashMap<B256, Reservation>, jid: B256) -> u64 {
    reserved
        .iter()
        .filter(|(j, _)| **j != jid)
        .fold(0u64, |sum, (_, r)| sum.saturating_add(r.bytes))
}

/// The segment bytes reserved on each drive (`C:`), for the page files' growth
/// (`memory::set_disk_held`): a claim's commit figures do not count on a page file growing into
/// them. Every reservation counts whole, though a running proof has written part of it already
/// (and that part is no longer free): for a claim, the cautious side.
pub(crate) fn disk_held() -> Vec<(String, u64)> {
    let entries: Vec<(u64, Option<PathBuf>)> = {
        let g = RESERVED.lock().unwrap_or_else(|p| p.into_inner());
        g.as_ref()
            .map(|r| r.values().map(|r| (r.bytes, r.dir.clone())).collect())
            .unwrap_or_default()
    };
    let mut held: Vec<(String, u64)> = Vec::new();
    for (bytes, dir) in entries {
        let Some(dir) = dir.or_else(|| inline_root().map(Path::to_path_buf)) else {
            continue;
        };
        let Some(drive) = drive_of(&existing(&dir)) else {
            continue;
        };
        match held.iter_mut().find(|(d, _)| *d == drive) {
            Some((_, sum)) => *sum = sum.saturating_add(bytes),
            None => held.push((drive, bytes)),
        }
    }
    held
}

/// Reserves `need` bytes for `jid`'s proof under `dir` when they fit beside every other
/// reservation and the floor, in one step with the check. Where the free space cannot be read at
/// all nothing is reserved (no risc0 job is claimed that way), and that is paged
/// ([`unreadable`]): unlike a full disk, it does not pass by itself.
pub(crate) fn try_reserve(jid: B256, need: u64, dir: &Path) -> Result<(), String> {
    with_reserved(|reserved| {
        let others = others_of(reserved, jid);
        match free_bytes(dir) {
            Ok(free) if segments_fit(need, others, free) => {
                reserved.insert(
                    jid,
                    Reservation {
                        bytes: need,
                        dir: Some(dir.to_path_buf()),
                    },
                );
                Ok(())
            }
            Ok(free) => Err(format!(
                "segments need {need} bytes beside {others} reserved; {free} free under {}",
                dir.display()
            )),
            Err(e) => {
                let why = format!("segment directory {}: {e}", dir.display());
                unreadable(&why, std::time::Instant::now());
                Err(why)
            }
        }
    })
}

/// How often a free-space read that keeps failing is said again, after its page.
const UNREADABLE_AGAIN: std::time::Duration = std::time::Duration::from_secs(600);

/// The segment disk's free space could not be read (`why`) at `now`: every risc0 job whose claim
/// reserves room there is declined. Paged the first time and whenever the reason changes, then a
/// WARN at most every [`UNREADABLE_AGAIN`] while it goes on (the claim gate asks for every job).
fn unreadable(why: &str, now: std::time::Instant) {
    static LAST: Mutex<Option<(String, std::time::Instant)>> = Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(|p| p.into_inner());
    match unreadable_says(last.as_ref().map(|(w, at)| (w.as_str(), *at)), why, now) {
        Some(true) => tracing::error!(
            "PAGE: SEGMENT-DISK-UNREADABLE — {why}. No risc0 job is claimed while the free space \
             where its segments go cannot be read: check that the directory exists and is a \
             directory on a volume that is there ([retention] segment_dir, or ~/.zkminer)"
        ),
        Some(false) => tracing::warn!(
            "still no risc0 job is claimed: the free space where risc0 segments go cannot be read \
             ({why})"
        ),
        None => return,
    }
    *last = Some((why.to_string(), now));
}

/// Whether [`unreadable`] pages (`Some(true)`), warns (`Some(false)`) or says nothing, given what it
/// said last (`last`: the reason and when) and the reason now.
fn unreadable_says(
    last: Option<(&str, std::time::Instant)>,
    why: &str,
    now: std::time::Instant,
) -> Option<bool> {
    match last {
        Some((said, _)) if said != why => Some(true),
        Some((_, at)) if now.saturating_duration_since(at) < UNREADABLE_AGAIN => None,
        Some(_) => Some(false),
        None => Some(true),
    }
}

/// Reserves an inline risc0 proof of `cycles` sized cycles ([`inline_need`]) where inline segments
/// go. Where that is not known (no home directory), nothing is checked.
pub(crate) fn try_reserve_inline(jid: B256, cycles: u64) -> Result<(), String> {
    match inline_root() {
        Some(root) => try_reserve(jid, inline_need(cycles), &existing(root)),
        None => Ok(()),
    }
}

/// Reserves `need` bytes for `jid` without a check (a lock held already: its proof runs anyway).
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn reserve(jid: B256, need: u64) {
    with_reserved(|reserved| {
        reserved.insert(
            jid,
            Reservation {
                bytes: need,
                dir: None,
            },
        );
    });
}

/// Gives `jid`'s reservation back.
pub(crate) fn release(jid: B256) {
    with_reserved(|reserved| {
        reserved.remove(&jid);
    });
}

/// What `jid` has reserved, if anything.
#[cfg(test)]
pub(crate) fn reserved(jid: B256) -> Option<u64> {
    with_reserved(|reserved| reserved.get(&jid).map(|r| r.bytes))
}

/// Whether this host's segment disk, as it reads now, is short of room for an inline proof of
/// `cycles` sized cycles beside the other reservations: a failed attempt then failed for want of
/// this host's disk, whatever its worker said. `false` where it cannot be read.
///
/// What the workers' segment directories hold counts as room ([`workers_bytes`]): the failed
/// proof's worker empties its own when the proof ends, a killed worker's goes when the next starts,
/// and another proof's files are within its reservation, which is counted whole. So a disk that a
/// worker filled from its own directory does not read short; one that something else filled does.
/// `attempt`: what the Low workers' directories held when the attempt began (Windows).
pub(crate) fn inline_short(jid: B256, cycles: u64, attempt: &AttemptDisk) -> bool {
    inline_root().is_some_and(|root| {
        let credit = workers_bytes(root).saturating_add(attempt.grown());
        short_in(&existing(root), jid, inline_need(cycles), credit)
    })
}

/// [`inline_short`] for a witness proof: whether the segment disk under `dir`, as it reads now, is
/// short of `need` bytes (its measured segments) beside the other reservations.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn short_under(dir: &Path, jid: B256, need: u64) -> bool {
    short_in(&existing(dir), jid, need, 0)
}

/// Whether `need` bytes for `jid` do not fit under `dir` now beside the other reservations, with
/// `credit` bytes that are not this host's shortage added to its free space.
fn short_in(dir: &Path, jid: B256, need: u64, credit: u64) -> bool {
    let others = with_reserved(|r| others_of(r, jid));
    free_bytes(dir).is_ok_and(|free| !segments_fit(need, others, free.saturating_add(credit)))
}

/// The room an SP1 proof's files need in the workers' temporary directory (its Groth16 wrap writes
/// its witness and proof there): under this free, a failed SP1 attempt failed for want of this
/// host's disk.
pub(crate) const SP1_TMP_FLOOR_BYTES: u64 = 1 << 30;

/// The SP1 counterpart of [`inline_short`]: the volume of the workers' temporary directory has
/// under [`SP1_TMP_FLOOR_BYTES`] free, counting what the Low workers' directories grew by during the
/// attempt as room (`attempt`). `false` where it cannot be read.
pub(crate) fn sp1_short(attempt: &AttemptDisk) -> bool {
    let dir = existing(&workers_tmp());
    free_bytes(&dir).is_ok_and(|free| free.saturating_add(attempt.grown()) < SP1_TMP_FLOOR_BYTES)
}

/// Where the workers write their temporary files: on Windows the Low workers' `tmp` (their `TMP`),
/// elsewhere this process's temporary directory, which they inherit.
fn workers_tmp() -> PathBuf {
    #[cfg(windows)]
    if let Some(local) = dirs::data_local_dir() {
        return local.join("zkminer").join("worker").join("tmp");
    }
    std::env::temp_dir()
}

/// What the directories every Low worker may write held when a proof attempt began (Windows; 0
/// elsewhere, where a worker writes only its own directories): what they grew by until the attempt
/// failed is the attempt's, not this host's shortage.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct AttemptDisk {
    low_before: Option<u64>,
}

impl AttemptDisk {
    /// Read at the start of an attempt.
    pub(crate) fn now() -> Self {
        Self {
            low_before: low_dirs_bytes(),
        }
    }

    /// How much the Low workers' directories grew since [`Self::now`].
    fn grown(&self) -> u64 {
        match (self.low_before, low_dirs_bytes()) {
            (Some(before), Some(now)) => now.saturating_sub(before),
            _ => 0,
        }
    }
}

/// What the directories the miner makes for every Low worker to write hold (Windows): those under
/// `%LOCALAPPDATA%\zkminer\worker` (their temporary and cache directories) and SP1's Groth16 queue
/// (`~/.zkminer/locks`). (The risc0 segment directories are counted apart: [`workers_bytes`].)
fn low_dirs_bytes() -> Option<u64> {
    #[cfg(windows)]
    {
        let base = dirs::data_local_dir()?.join("zkminer").join("worker");
        let queue =
            dirs::home_dir().map(|h| zkminer_prover_protocol::types::sp1_groth16_queue_dir(&h));
        Some(std::iter::once(base).chain(queue).fold(0u64, |sum, d| {
            sum.saturating_add(tree_bytes(&d, TREE_ENTRIES))
        }))
    }
    #[cfg(not(windows))]
    None
}

/// The most directory entries one reading walks (a reading that reaches it counts what it saw):
/// about 0.1 s on NTFS (measured: 5,000 entries listed with their sizes in 7 ms).
const TREE_ENTRIES: usize = 50_000;

/// What the workers' segment directories under `root` hold: those named as a worker names its own
/// (`<pid>-<start>`, or `<pid>`), whose files a worker empties at the end of each proof or the next
/// worker removes once it is gone. Anything else there is not counted.
fn workers_bytes(root: &Path) -> u64 {
    let mut sum = 0u64;
    for entry in std::fs::read_dir(root).into_iter().flatten().flatten() {
        let named = entry.file_name().to_str().is_some_and(worker_dir_name);
        // `file_type` does not follow a link: a link is not counted, nor walked.
        if named
            && entry
                .file_type()
                .is_ok_and(|t| t.is_dir() && !t.is_symlink())
        {
            sum = sum.saturating_add(tree_bytes(&entry.path(), TREE_ENTRIES));
        }
    }
    sum
}

/// Whether `name` is a worker's segment directory's: `<pid>-<start>` or `<pid>`, digits only.
fn worker_dir_name(name: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    match name.split_once('-') {
        Some((pid, start)) => digits(pid) && digits(start),
        None => digits(name),
    }
}

/// The bytes of the files below `dir`, walking at most `budget` entries and following no link.
fn tree_bytes(dir: &Path, budget: usize) -> u64 {
    let mut sum = 0u64;
    let mut left = budget;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            if left == 0 {
                return sum;
            }
            left -= 1;
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_symlink() {
                continue;
            }
            if kind.is_dir() {
                stack.push(entry.path());
            } else if kind.is_file() {
                sum = sum.saturating_add(entry.metadata().map_or(0, |m| m.len()));
            }
        }
    }
    sum
}

/// The drive (`C:`) of the volume holding `dir`, where that volume is mounted at a drive's root
/// (Windows; where page files are). `None` elsewhere, or for a volume mounted in a folder.
#[cfg(windows)]
fn drive_of(dir: &Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    extern "system" {
        fn GetVolumePathNameW(file: *const u16, volume: *mut u16, len: u32) -> i32;
    }
    let wide: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
    let mut out = [0u16; 1024];
    // SAFETY: a NUL-terminated path and a buffer of the length given.
    let ok = unsafe { GetVolumePathNameW(wide.as_ptr(), out.as_mut_ptr(), out.len() as u32) };
    if ok == 0 {
        return None;
    }
    let len = out.iter().position(|&c| c == 0).unwrap_or(out.len());
    drive_root(&String::from_utf16_lossy(&out[..len]))
}

#[cfg(not(windows))]
fn drive_of(_dir: &Path) -> Option<String> {
    None
}

/// `C:` for a volume path `C:\` (also `\\?\C:\`); `None` for any other (a folder mount point).
#[cfg_attr(not(windows), allow(dead_code))]
fn drive_root(volume: &str) -> Option<String> {
    let v = volume.strip_prefix(r"\\?\").unwrap_or(volume);
    let b = v.as_bytes();
    (b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\')
        .then(|| v[..2].to_ascii_uppercase())
}

/// `dir`, or its nearest ancestor that is a directory (a worker makes its directory at its start).
/// Not a file in its place, whose free space cannot be read (on Windows one a Low process left
/// where the workers' `inline` folder goes, which the miner replaces before the next worker):
/// every inline risc0 claim was declined over it.
fn existing(dir: &Path) -> PathBuf {
    dir.ancestors()
        .find(|a| a.is_dir())
        .unwrap_or(dir)
        .to_path_buf()
}

/// Bytes available to this user on the filesystem holding `dir`.
#[cfg(unix)]
pub(crate) fn free_bytes(dir: &Path) -> std::io::Result<u64> {
    let c = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes())
        .map_err(|_| std::io::Error::other("path contains NUL"))?;
    // SAFETY: statvfs fills a plain struct, and `c` is a NUL-terminated path.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    #[allow(clippy::unnecessary_cast)]
    Ok((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
}

/// Bytes available to this user (quotas included) on the volume holding `dir`.
#[cfg(windows)]
pub(crate) fn free_bytes(dir: &Path) -> std::io::Result<u64> {
    use std::os::windows::ffi::OsStrExt;
    extern "system" {
        fn GetDiskFreeSpaceExW(
            dir: *const u16,
            free_to_caller: *mut u64,
            total: *mut u64,
            total_free: *mut u64,
        ) -> i32;
    }
    let wide: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
    let mut free = 0u64;
    // SAFETY: a NUL-terminated path, one out-pointer to a local; the others may be null.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(free)
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn free_bytes(_dir: &Path) -> std::io::Result<u64> {
    Err(std::io::Error::other(
        "free space is not read on this platform",
    ))
}

/// The reservations are process-wide: the tests that fill the disk with them take turns.
#[cfg(test)]
static SERIAL: Mutex<()> = Mutex::new(());

#[cfg(test)]
fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|p| p.into_inner())
}

#[cfg(all(test, unix))]
mod tests {
    use super::super::witness::policy::SEGMENT_FLOOR_BYTES;
    use super::*;

    #[test]
    fn an_inline_proof_reserves_beside_witness_proofs_and_gives_it_back() {
        let _serial = serial();
        let dir = tempfile::tempdir().unwrap();
        let free = free_bytes(dir.path()).unwrap();
        let room = free.saturating_sub(SEGMENT_FLOOR_BYTES);
        let (a, b) = (B256::repeat_byte(0x5a), B256::repeat_byte(0x5b));
        // A witness proof reserves most of the room; an inline proof that needs the rest and more
        // does not fit beside it, and fits once it is given back.
        try_reserve(a, room / 2, dir.path()).unwrap();
        let e = try_reserve(b, room / 2 + room / 4 + 1, dir.path()).unwrap_err();
        assert!(e.contains("reserved"), "{e}");
        release(a);
        try_reserve(b, room / 2 + room / 4 + 1, dir.path()).unwrap();
        release(b);
        // A reservation's own size is not counted against itself again.
        try_reserve(a, room / 2, dir.path()).unwrap();
        try_reserve(a, room / 2, dir.path()).unwrap();
        release(a);
    }

    /// A failed attempt is judged by this host's own reading: short when the job's segments do not
    /// fit beside the other reservations and the floor now.
    #[test]
    fn a_disk_without_room_for_the_jobs_segments_reads_short() {
        let _serial = serial();
        let dir = tempfile::tempdir().unwrap();
        let free = free_bytes(dir.path()).unwrap();
        let (job, other) = (B256::repeat_byte(0x6a), B256::repeat_byte(0x6b));
        assert!(!short_in(dir.path(), job, 1 << 20, 0));
        assert!(short_in(dir.path(), job, free, 0));
        // Room taken by another proof's reservation counts; the job's own does not.
        reserve(other, free.saturating_sub(SEGMENT_FLOOR_BYTES));
        assert!(short_in(dir.path(), job, 1 << 30, 0));
        release(other);
        reserve(job, free.saturating_sub(SEGMENT_FLOOR_BYTES));
        assert!(!short_in(dir.path(), job, 1 << 20, 0));
        release(job);
    }

    #[test]
    fn an_inline_proof_needs_four_bytes_a_cycle() {
        assert_eq!(inline_need(1 << 20), 4 << 20);
        assert_eq!(inline_need(u64::MAX), u64::MAX);
        let missing = Path::new("/definitely/not/here/inline");
        assert_eq!(existing(missing), Path::new("/"));
    }
}

#[cfg(test)]
mod credit_tests {
    use super::super::witness::policy::SEGMENT_FLOOR_BYTES;
    use super::*;

    /// A worker that filled the disk from its own segment directory before its proof failed: the
    /// space its directory holds is the job's, so the disk does not read short for want of it. A
    /// file elsewhere under the root, or behind a link, is not counted.
    #[test]
    fn a_disk_a_worker_filled_from_its_own_directory_is_not_short() {
        let _serial = serial();
        let root = tempfile::tempdir().unwrap();
        let own = root.path().join("4242-133700000000000000");
        std::fs::create_dir_all(own.join("witness")).unwrap();
        // A small stand-in for the file a guest would grow to the volume's free space (measured:
        // SetEndOfFile of 512 MiB in 0.1 ms); the credit is what is found, whatever its size.
        let planted = 32 << 20;
        std::fs::write(own.join("witness").join("fill"), vec![0u8; planted]).unwrap();
        std::fs::write(own.join("segment-0"), vec![0u8; 1000]).unwrap();
        std::fs::create_dir(root.path().join("not-a-worker")).unwrap();
        std::fs::write(root.path().join("not-a-worker").join("x"), vec![0u8; 5000]).unwrap();
        std::fs::write(root.path().join("123"), vec![0u8; 7000]).unwrap();
        assert_eq!(workers_bytes(root.path()), planted as u64 + 1000);
        // The decision: with the planted space counted back, the job's segments fit; without it
        // they would not.
        let free = free_bytes(root.path()).unwrap();
        let job = B256::repeat_byte(0x7c);
        let need = free.saturating_sub(SEGMENT_FLOOR_BYTES) + (8 << 20);
        assert!(short_in(root.path(), job, need, 0));
        assert!(!short_in(
            root.path(),
            job,
            need,
            workers_bytes(root.path())
        ));
    }

    #[test]
    fn worker_directories_are_told_by_their_names() {
        assert!(worker_dir_name("4242-133700000000000000"));
        assert!(worker_dir_name("4242"));
        for name in ["inline", "4242-", "-1", "42a-1", "", "0xab"] {
            assert!(!worker_dir_name(name), "{name}");
        }
    }

    #[test]
    fn a_tree_walk_stops_at_its_budget() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..10 {
            std::fs::write(dir.path().join(format!("{i}")), [0u8; 10]).unwrap();
        }
        assert_eq!(tree_bytes(dir.path(), 1000), 100);
        assert!(tree_bytes(dir.path(), 3) <= 30);
    }
}

#[cfg(test)]
mod drive_tests {
    use super::*;

    /// The page files' drive is read from a volume's root path; a folder mount is no drive's.
    #[test]
    fn a_volume_root_names_its_drive() {
        assert_eq!(drive_root(r"C:\").as_deref(), Some("C:"));
        assert_eq!(drive_root(r"\\?\d:\").as_deref(), Some("D:"));
        assert_eq!(drive_root(r"C:\mnt\data\"), None);
        assert_eq!(drive_root(""), None);
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    /// A reservation counts on the drive its directory is on, and is given back.
    #[test]
    fn a_reservation_is_held_on_its_drive() {
        let _serial = serial();
        let dir = std::env::temp_dir();
        let drive = drive_of(&dir).expect("the temporary directory's drive");
        let job = B256::repeat_byte(0x7d);
        let before = disk_held()
            .iter()
            .find(|(d, _)| *d == drive)
            .map_or(0, |(_, b)| *b);
        try_reserve(job, 1 << 20, &dir).unwrap();
        let held = disk_held()
            .iter()
            .find(|(d, _)| *d == drive)
            .map_or(0, |(_, b)| *b);
        release(job);
        assert!(held >= before + (1 << 20), "{held} {before}");
    }

    /// A junction in a worker's directory is not followed: what it points at is not counted.
    #[test]
    fn a_junction_is_not_counted() {
        let root = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        std::fs::write(target.path().join("big"), vec![0u8; 1 << 20]).unwrap();
        let own = root.path().join("77-1");
        std::fs::create_dir(&own).unwrap();
        let link = own.join("j");
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(target.path())
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        assert_eq!(workers_bytes(root.path()), 0);
        std::fs::remove_dir(&link).unwrap();
    }

    /// The free-space read works here: a failed read refuses every inline risc0 claim.
    #[test]
    fn free_space_is_read() {
        let free = free_bytes(&std::env::temp_dir()).expect("free space read");
        assert!(free > 0);
    }

    /// A path whose volume does not exist reads as an error, not as zero bytes free.
    #[test]
    fn a_missing_volume_is_an_error() {
        assert!(free_bytes(Path::new(
            r"\\?\Volume{00000000-0000-0000-0000-000000000000}\"
        ))
        .is_err());
    }

    /// A file where the workers' `inline` folder goes (a Low process can leave one) is not read for
    /// free space, which fails on a file (error 267) and declined every inline risc0 claim: the
    /// folder it is in is.
    #[test]
    fn a_file_in_place_of_the_inline_folder_is_not_read_for_free_space() {
        let root = tempfile::tempdir().unwrap();
        let inline = root.path().join("inline");
        std::fs::write(&inline, b"planted").unwrap();
        assert!(free_bytes(&inline).is_err());
        assert_eq!(existing(&inline), root.path());
        assert!(free_bytes(&existing(&inline)).is_ok());
        assert_eq!(existing(&inline.join("1-2")), root.path());
    }
}

#[cfg(test)]
mod unreadable_tests {
    use super::*;

    /// A free space that cannot be read is paged at once and when its reason changes, and said
    /// again only every ten minutes while it goes on.
    #[test]
    fn an_unreadable_segment_disk_is_paged_then_warned_now_and_then() {
        let t0 = std::time::Instant::now();
        let minute = std::time::Duration::from_secs(60);
        assert_eq!(unreadable_says(None, "a", t0), Some(true));
        assert_eq!(unreadable_says(Some(("a", t0)), "a", t0 + minute), None);
        assert_eq!(
            unreadable_says(Some(("a", t0)), "a", t0 + UNREADABLE_AGAIN),
            Some(false)
        );
        assert_eq!(
            unreadable_says(Some(("a", t0)), "b", t0 + minute),
            Some(true)
        );
    }
}
