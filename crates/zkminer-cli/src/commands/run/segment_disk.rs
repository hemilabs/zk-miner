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
//! segments ([`inline_short`]) from a failure of the job's, which no worker text can fake. It is
//! judged by WHEN the disk ran short ([`verdict`]): already short as the attempt began, it is this
//! host's; short only by its end, it is the job's, whatever the space was taken by. No walk of the
//! directories can tell who wrote what (a guest that broke out of its worker can write anywhere a
//! Low worker may, in streams a listing does not show), but the miner's own writers are in the
//! reservations: a proof's segments fit what it reserved (at most four bytes a sized cycle, with
//! [`SEGMENT_FLOOR_BYTES`](super::witness::policy::SEGMENT_FLOOR_BYTES) beside), and what the page
//! file grew by during the attempt is counted as the host's.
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
        add_held(&mut held, drive, bytes);
    }
    // The ELF cache may still grow to its budget on its own drive: pre-claim measurements write
    // each program's ELF there, so a requester can fill it after a claim.
    let elfs = zkminer_chain::programs::ElfCache::new();
    if let Some(drive) = drive_of(&existing(elfs.cache_dir())) {
        add_held(&mut held, drive, elfs.headroom_bytes());
    }
    held
}

fn add_held(held: &mut Vec<(String, u64)>, drive: String, bytes: u64) {
    match held.iter_mut().find(|(d, _)| *d == drive) {
        Some((_, sum)) => *sum = sum.saturating_add(bytes),
        None => held.push((drive, bytes)),
    }
}

/// What the ELF cache may still take ([`ElfCache::headroom_bytes`]) when it is on the volume
/// holding `dir`, else 0: beside a proof's segments it is room the miner itself may write into.
///
/// [`ElfCache::headroom_bytes`]: zkminer_chain::programs::ElfCache::headroom_bytes
fn elf_cache_beside(dir: &Path) -> u64 {
    let elfs = zkminer_chain::programs::ElfCache::new();
    if same_volume(&existing(elfs.cache_dir()), dir) {
        elfs.headroom_bytes()
    } else {
        0
    }
}

/// Whether `a` and `b` (both existing) are on one volume; `false` where that cannot be told.
#[cfg(unix)]
fn same_volume(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(a), Ok(b)) => a.dev() == b.dev(),
        _ => false,
    }
}

#[cfg(not(unix))]
fn same_volume(a: &Path, b: &Path) -> bool {
    matches!((drive_of(a), drive_of(b)), (Some(a), Some(b)) if a == b)
}

/// Reserves `need` bytes for `jid`'s proof under `dir` when they fit beside every other
/// reservation and the floor, in one step with the check. Where the free space cannot be read at
/// all nothing is reserved (no risc0 job is claimed that way), and that is paged
/// ([`unreadable`]): unlike a full disk, it does not pass by itself.
pub(crate) fn try_reserve(jid: B256, need: u64, dir: &Path) -> Result<(), String> {
    let elfs = elf_cache_beside(dir);
    with_reserved(|reserved| {
        let others = others_of(reserved, jid).saturating_add(elfs);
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
/// `cycles` sized cycles beside the other reservations, with `credit` bytes (what the page file grew
/// by during the attempt: [`verdict`]) counted as room. `false` where it cannot be read.
pub(crate) fn inline_short(jid: B256, cycles: u64, credit: u64) -> bool {
    inline_root().is_some_and(|root| short_in(&existing(root), jid, inline_need(cycles), credit))
}

/// [`inline_short`] for a witness proof: whether the segment disk under `dir`, as it reads now, is
/// short of `need` bytes (its measured segments) beside the other reservations.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn short_under(dir: &Path, jid: B256, need: u64) -> bool {
    short_in(&existing(dir), jid, need, 0)
}

/// Whether `need` bytes for `jid` do not fit under `dir` now beside the other reservations, with
/// `credit` bytes added to its free space.
fn short_in(dir: &Path, jid: B256, need: u64, credit: u64) -> bool {
    let others = with_reserved(|r| others_of(r, jid)).saturating_add(elf_cache_beside(dir));
    free_bytes(dir).is_ok_and(|free| !segments_fit(need, others, free.saturating_add(credit)))
}

/// The room an SP1 proof's files need in the workers' temporary directory (its Groth16 wrap writes
/// its witness and proof there).
pub(crate) const SP1_TMP_FLOOR_BYTES: u64 = 1 << 30;

/// The SP1 counterpart of [`inline_short`]: the volume of the workers' temporary directory has
/// under [`SP1_TMP_FLOOR_BYTES`] free, with `credit` bytes counted as room. `false` where it cannot
/// be read.
pub(crate) fn sp1_short(credit: u64) -> bool {
    let dir = existing(&workers_tmp());
    free_bytes(&dir).is_ok_and(|free| free.saturating_add(credit) < SP1_TMP_FLOOR_BYTES)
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

/// The disk as a proof attempt began: read before it is dispatched, and again when a worker
/// accepts it (after its commit was admitted and the page file grown for it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AttemptStart {
    /// Whether the disk was already short of room for the proof's files.
    pub(crate) short: bool,
    /// How large the page files were (`memory::page_files_size`).
    pub(crate) page_files: Option<u64>,
}

/// Whose a disk-full failure is ([`verdict`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiskVerdict {
    /// The disk has room for the proof's files: not a failure for want of disk.
    Room,
    /// This host's: it was short as the attempt began, or its page file grew into the room.
    Host,
    /// The job's: the room was there at the attempt's start and its run took it. The miner's own
    /// writers keep to their reservations, so only the job's guest is left to have taken it.
    Job,
}

/// Whose it is that a failed attempt finds the disk short (`short_beside(credit)`: whether it is,
/// with `credit` bytes counted as room). `start`: the disk as the attempt began (`None`: not read);
/// `page_files_now`: the page files' size now; `job_took_room`: an earlier attempt of this job ran
/// the disk short itself, so a disk still short from it is the job's too.
pub(crate) fn verdict(
    start: Option<AttemptStart>,
    page_files_now: Option<u64>,
    job_took_room: bool,
    short_beside: impl Fn(u64) -> bool,
) -> DiskVerdict {
    if !short_beside(0) {
        return DiskVerdict::Room;
    }
    if job_took_room {
        return DiskVerdict::Job;
    }
    let Some(start) = start else {
        // Never read (it failed before it began): as before, the reading now decides.
        return DiskVerdict::Host;
    };
    if start.short {
        return DiskVerdict::Host;
    }
    // Room at the start: the page file growing into it is this host's; anything else, the job's.
    let grew = match (start.page_files, page_files_now) {
        (Some(before), Some(now)) => now.saturating_sub(before),
        _ => 0,
    };
    if grew > 0 && !short_beside(grew) {
        DiskVerdict::Host
    } else {
        DiskVerdict::Job
    }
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
mod verdict_tests {
    use super::*;

    const GIB: u64 = 1 << 30;

    fn at_start(short: bool, page_files: u64) -> Option<AttemptStart> {
        Some(AttemptStart {
            short,
            page_files: Some(page_files),
        })
    }

    /// Already short as the attempt began: this host's. Short only by its end: the job's, however
    /// the space was taken (a file anywhere, a stream, past any listing). The page file growing
    /// into the room is this host's; growing by less than the shortage, the rest is the job's.
    #[test]
    fn a_disk_that_ran_short_during_the_attempt_is_the_jobs() {
        // 1 GiB short now.
        let short = |credit: u64| credit < GIB;
        assert_eq!(
            verdict(at_start(true, 5 * GIB), Some(5 * GIB), false, short),
            DiskVerdict::Host
        );
        assert_eq!(
            verdict(at_start(false, 5 * GIB), Some(5 * GIB), false, short),
            DiskVerdict::Job
        );
        assert_eq!(
            verdict(at_start(false, 5 * GIB), Some(6 * GIB), false, short),
            DiskVerdict::Host
        );
        assert_eq!(
            verdict(
                at_start(false, 5 * GIB),
                Some(5 * GIB + GIB / 2),
                false,
                short
            ),
            DiskVerdict::Job
        );
        // Room now: not a disk failure, whatever came before.
        assert_eq!(
            verdict(at_start(true, 0), None, true, |_| false),
            DiskVerdict::Room
        );
        // An earlier attempt of the job ran it short: a disk still short is the job's.
        assert_eq!(
            verdict(at_start(true, 5 * GIB), Some(5 * GIB), true, short),
            DiskVerdict::Job
        );
        // Not read at the start (it failed before it began): the reading now decides.
        assert_eq!(verdict(None, None, false, short), DiskVerdict::Host);
        // Page files unreadable: no growth counted.
        assert_eq!(
            verdict(
                Some(AttemptStart {
                    short: false,
                    page_files: None
                }),
                None,
                false,
                short
            ),
            DiskVerdict::Job
        );
    }

    /// The reading the verdict rests on: the job's segments beside the other reservations, the ELF
    /// cache's headroom and the floor, with the credit counted as room.
    #[test]
    fn a_disk_short_of_the_jobs_segments_reads_short_and_a_credit_is_room() {
        let _serial = serial();
        let dir = tempfile::tempdir().unwrap();
        let free = free_bytes(dir.path()).unwrap();
        let job = B256::repeat_byte(0x7c);
        // The ELF cache's headroom counts beside the segments when it is on this volume.
        let elfs = elf_cache_beside(dir.path());
        let need = free
            .saturating_sub(super::super::witness::policy::SEGMENT_FLOOR_BYTES)
            .saturating_sub(elfs)
            + (64 << 20);
        assert!(short_in(dir.path(), job, need, 0));
        assert!(!short_in(dir.path(), job, need, 128 << 20));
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
