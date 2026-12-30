//! Where a proof's segments go: a directory of this worker's own on disk, not the temporary
//! directory.
//!
//! risc0's prover first executes the guest, writing every segment to a file, and then proves them.
//! Left to itself it writes them to a temporary directory under `TMPDIR`, which on most hosts is a
//! RAM-backed tmpfs: a long proof stages gigabytes there, which the host's memory admission does
//! not count. So every proof writes its segments to a directory of this worker's ([`prepare`], made
//! at startup; the confinement lets the worker write it), and the directory is emptied after each
//! proof ([`Emptied`]). The directory is:
//! - `<segment_dir>/inline/<pid>-<start>` when the miner names the segment directory of its witness
//!   proofs ([`WITNESS_SEGMENT_DIR_ENV`], from `[retention] segment_dir`): inline and witness proofs
//!   then share the disk the miner reserves segment space on;
//! - else `~/.zkminer/risc0-segments/<pid>-<start>` (`~/.zkminer` may be a link of this user's to a
//!   directory of this user's).
//!
//! `<start>` is the process's start time, so the directory of a killed worker whose pid this one
//! reuses is never taken for this one's. A worker that was killed cannot empty its own: the next
//! worker to start removes the directories of workers that are gone, told by their pid and start
//! time (`/proc` on Linux; on Windows the process's creation time, `zkminer_prover_protocol::
//! liveness`). On macOS a directory is named by the pid alone and removed once no process has
//! that pid (a killed Metal worker's segments would otherwise stay under `~/.zkminer` for good; a
//! reused pid keeps it until that process is gone too). On another OS every directory is kept.
//! Workers sharing the directory from different pid namespaces cannot see each other, and would
//! remove each other's.
//!
//! On Windows the directory is writable by every Low-integrity worker, so one of them may have put
//! a junction or a symbolic link there, named like a dead worker's directory or inside one. Neither
//! is ever followed: a link is not a directory to [`remove_stale`], `remove_dir_all` removes a
//! link inside a directory, not what it points at, and emptying a directory removes a link in it
//! as itself ([`remove_entry`]: a junction with `remove_dir`, which `remove_file` would refuse).
//!
//! Without a directory (no home directory, or a directory on the way that is not this user's
//! alone), segments go where risc0 puts them by default; [`log_fallback`] says so once logging is up.
//!
//! A witness proof writes its segments to a directory of its own inside this worker's
//! (`witness.rs`): the worker's confinement lets it write this directory and no other worker's.
//!
//! A job's segments are kept masked ([`execute_masked`]): a segment holds the guest's memory pages
//! and the input it read, byte for byte, so written as risc0 writes them (`FileSegmentRef`, plain
//! bincode) a requester could put any byte pattern it likes on this host's disk, written only when
//! the proof runs, after the claim: a pattern a real-time scanner acts on would have the file
//! locked or removed in the middle of the proof, and the lock released at its penalty. Each file is
//! XORed with a keystream from a key of its own drawn when it is written (in its header): no
//! secrecy, only no byte on disk the guest chose. Versioned ([`MASKED_VERSION`]), so a file of
//! another format is refused, never misread. The cost is one pass over each segment's bytes in
//! memory on the way out and one on the way in (a few megabytes a segment, at memory speed:
//! milliseconds, against the hundreds of milliseconds to seconds that proving one takes).

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use zkminer_prover_protocol::types::{SEGMENT_DIR_DECLINE, WITNESS_SEGMENT_DIR_ENV};

/// The directory under the home directory that holds each worker's segment directory.
const BASE: &str = ".zkminer/risc0-segments";

/// The directory under the miner's segment directory that holds each worker's, beside the witness
/// proofs' (which are named by a job id's hex digits, never this).
const INLINE: &str = "inline";

/// The free space below which a proof is not started: it would fill the disk part-way through its
/// execution. The miner reserves each proof's estimated segments, keeping this much free beside them.
pub const MIN_FREE_BYTES: u64 = 1 << 30;

/// This worker's segment directory, once [`prepare`] made it.
static DIR: OnceLock<PathBuf> = OnceLock::new();

/// Why there is none, for [`log_fallback`] and [`refusal`].
static FALLBACK: OnceLock<String> = OnceLock::new();

/// At startup, before the confinement (which must be told of the directory) and while the process
/// has one thread: removes the segment directories of workers that are gone (on Windows after, on a
/// thread of its own: [`prepare_in`]), then makes this worker's, empty. Without one, segments go
/// where risc0 puts them by default, and this says so on stderr (logging is not set up yet;
/// [`log_fallback`] says it again once it is), unless the miner named the segment directory: such a
/// worker declines its handshake instead ([`refusal`]).
pub fn prepare() {
    let root = named_root();
    let me = std::process::id();
    match prepare_in(
        dirs::home_dir().as_deref(),
        root.as_deref(),
        me,
        start_time(me),
    ) {
        Ok(dir) => {
            let _ = DIR.set(dir);
        }
        Err(e) => {
            if root.is_some() {
                eprintln!("no segment directory of this worker's: {e}");
            } else {
                eprintln!("risc0's segment files go to the temporary directory: {e}");
            }
            let _ = FALLBACK.set(e);
        }
    }
}

/// The miner's segment directory, when it names one ([`WITNESS_SEGMENT_DIR_ENV`]).
fn named_root() -> Option<PathBuf> {
    std::env::var_os(WITNESS_SEGMENT_DIR_ENV)
        .filter(|d| !d.is_empty())
        .map(PathBuf::from)
}

/// Says, through the log, that segments go to the temporary directory, if they do.
pub fn log_fallback() {
    if let (Some(why), None) = (FALLBACK.get(), refusal()) {
        tracing::warn!(
            "risc0's segment files go to the temporary directory ({why}): on a tmpfs a long proof \
             stages gigabytes of RAM there that the miner does not count"
        );
    }
}

/// Why this worker declines its handshake, if it does: the miner named its segment directory (it
/// proves witness jobs) and [`prepare`] could not make this worker's own directory below it.
/// Without it every witness proof is refused, after the job was claimed; so the worker takes no job
/// at all, and the miner pages, with this reason, and starts a fresh worker later.
pub fn refusal() -> Option<String> {
    refusal_for(named_root().as_deref(), FALLBACK.get().map(String::as_str))
}

/// [`refusal`] for a worker told the segment directory `root` whose own directory could not be made
/// for the reason `failed`.
fn refusal_for(root: Option<&Path>, failed: Option<&str>) -> Option<String> {
    let (root, why) = (root?, failed?);
    Some(format!(
        "this risc0 worker {SEGMENT_DIR_DECLINE} below the segment directory {} ({why}), and \
         without it would refuse every witness proof after its job was claimed: it takes no job. \
         The miner makes {}{}{INLINE} again before each worker on Windows; if this goes on, check \
         that the segment directory ([retention] segment_dir) is a directory this account can \
         write, on a volume with room",
        root.display(),
        root.display(),
        std::path::MAIN_SEPARATOR,
    ))
}

/// [`prepare`]'s work for a worker `pid` started at `start`: its directory under `root` (the miner's
/// segment directory) when given, else under `home`. The stale directories go first on Unix, before
/// the confinement narrows what this worker may delete. On Windows they go after, on a thread of
/// their own ([`sweep_later`]): every Low worker may write where they are, and a Low process can
/// hold an oplock on a file it made there that makes each delete of it wait about ten seconds; done
/// first, that cost every worker its handshake.
fn prepare_in(
    home: Option<&Path>,
    root: Option<&Path>,
    pid: u32,
    start: Option<u64>,
) -> Result<PathBuf, String> {
    let (top, base) = match root {
        Some(root) => {
            if !root.is_absolute() {
                return Err(format!(
                    "{WITNESS_SEGMENT_DIR_ENV} {} is not an absolute path",
                    root.display()
                ));
            }
            std::fs::create_dir_all(root).map_err(|e| format!("{}: {e}", root.display()))?;
            if !std::fs::metadata(root).is_ok_and(|m| m.is_dir()) {
                return Err(format!("{} is not a directory", root.display()));
            }
            (root.to_path_buf(), root.join(INLINE))
        }
        None => {
            let home = home.ok_or_else(|| "no home directory".to_string())?;
            (home.to_path_buf(), home.join(BASE))
        }
    };
    let name = dir_name(pid, start);
    #[cfg(not(windows))]
    remove_stale(&base, &name);
    let dir = make(&top, &base, &name, root.is_none())?;
    // Fresh by its name; emptied all the same, in case a worker of the same name left it.
    empty(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    #[cfg(windows)]
    sweep_later(base, name);
    Ok(dir)
}

/// Windows: [`remove_stale`] of `base` on a thread of its own, within [`SWEEP_BUDGET`] and
/// [`SWEEP_ENTRIES`]: what is left goes with the next worker's.
#[cfg(windows)]
fn sweep_later(base: PathBuf, own: String) {
    let spawned = std::thread::Builder::new()
        .name("segment-sweep".into())
        .spawn(move || {
            remove_stale_within(
                &base,
                &own,
                Some(std::time::Instant::now() + SWEEP_BUDGET),
                SWEEP_ENTRIES,
            )
        });
    if let Err(e) = spawned {
        eprintln!("the segment directories of dead workers are left for the next worker ({e})");
    }
}

/// How long a worker's sweep of dead workers' segment directories may go on starting deletes.
#[cfg(windows)]
const SWEEP_BUDGET: std::time::Duration = std::time::Duration::from_secs(120);

/// How many dead workers' directories one worker's sweep removes at most.
#[cfg(windows)]
const SWEEP_ENTRIES: usize = 64;

/// `<pid>-<start>`, or `<pid>` where the start time cannot be read.
fn dir_name(pid: u32, start: Option<u64>) -> String {
    match start {
        Some(start) => format!("{pid}-{start}"),
        None => pid.to_string(),
    }
}

/// This worker's segment directory, if it has one.
pub fn dir() -> Option<&'static Path> {
    DIR.get().map(PathBuf::as_path)
}

/// Point a proof's executor at this worker's segment directory, and return what empties it when the
/// proof is over (hold it until then). Without a directory, risc0's default stays.
pub fn spill_here(env: &mut risc0_zkvm::ExecutorEnvBuilder<'_>) -> Emptied {
    spill_to(env, dir())
}

fn spill_to(env: &mut risc0_zkvm::ExecutorEnvBuilder<'_>, dir: Option<&Path>) -> Emptied {
    if let Some(dir) = dir {
        env.segment_path(dir);
    }
    Emptied(dir.map(Path::to_path_buf))
}

/// A masked segment file's mark, then its format ([`MASKED_VERSION`]), a zero byte and its key.
const MASKED_MAGIC: [u8; 6] = *b"ZKMSEG";

/// The masked format this worker writes and reads: 1, a SplitMix64 keystream from the header's key.
const MASKED_VERSION: u8 = 1;

/// The header's length: the mark (6), the version (1), a zero (1), the key (8, little-endian).
const MASKED_HEADER: usize = 16;

/// A masked segment file's extension: not `.bincode`, risc0's plain one.
pub(crate) const MASKED_EXT: &str = "seg";

/// A job's segment, kept in a file of a proof's segment directory, masked (see the module docs).
struct MaskedSegmentRef {
    path: PathBuf,
}

impl risc0_zkvm::SegmentRef for MaskedSegmentRef {
    fn resolve(&self) -> anyhow::Result<risc0_zkvm::Segment> {
        use anyhow::Context;
        let mut bytes = std::fs::read(&self.path)
            .with_context(|| format!("read segment {}", self.path.display()))?;
        let body =
            unmask(&mut bytes).with_context(|| format!("segment file {}", self.path.display()))?;
        Ok(bincode::deserialize(body)?)
    }
}

/// The executor's callback for a job's proof: `segment` kept in `dir`, masked.
fn store_masked(
    segment: risc0_zkvm::Segment,
    dir: &Path,
) -> anyhow::Result<Box<dyn risc0_zkvm::SegmentRef>> {
    let path = dir.join(format!("{}.{MASKED_EXT}", segment.index));
    let bytes = mask(&segment, file_key())?;
    std::fs::write(&path, &bytes)?;
    Ok(Box::new(MaskedSegmentRef { path }))
}

/// `segment` as a masked file's bytes under `key`.
fn mask(segment: &risc0_zkvm::Segment, key: u64) -> anyhow::Result<Vec<u8>> {
    let size = usize::try_from(bincode::serialized_size(segment)?)?;
    let mut bytes = Vec::with_capacity(MASKED_HEADER.saturating_add(size));
    bytes.extend_from_slice(&MASKED_MAGIC);
    bytes.push(MASKED_VERSION);
    bytes.push(0);
    bytes.extend_from_slice(&key.to_le_bytes());
    bincode::serialize_into(&mut bytes, segment)?;
    keystream_xor(&mut bytes[MASKED_HEADER..], key);
    Ok(bytes)
}

/// The plain bytes of a masked file (unmasked in place), or why it is not one this worker reads.
fn unmask(bytes: &mut [u8]) -> anyhow::Result<&[u8]> {
    anyhow::ensure!(
        bytes.len() >= MASKED_HEADER && bytes[..MASKED_MAGIC.len()] == MASKED_MAGIC,
        "not a masked segment file"
    );
    anyhow::ensure!(
        bytes[6] == MASKED_VERSION,
        "a masked segment file of format {}, and this worker reads format {MASKED_VERSION}",
        bytes[6]
    );
    let key = u64::from_le_bytes(bytes[8..MASKED_HEADER].try_into()?);
    keystream_xor(&mut bytes[MASKED_HEADER..], key);
    Ok(&bytes[MASKED_HEADER..])
}

/// XORs `bytes` with SplitMix64's output from `key`, eight bytes a step (its own inverse).
fn keystream_xor(bytes: &mut [u8], key: u64) {
    let mut state = key;
    let mut next = || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    let mut words = bytes.chunks_exact_mut(8);
    for word in &mut words {
        let w = u64::from_le_bytes([
            word[0], word[1], word[2], word[3], word[4], word[5], word[6], word[7],
        ]) ^ next();
        word.copy_from_slice(&w.to_le_bytes());
    }
    let rest = words.into_remainder();
    if !rest.is_empty() {
        for (b, k) in rest.iter_mut().zip(next().to_le_bytes()) {
            *b ^= k;
        }
    }
}

/// A key the guest cannot foresee, for one file: a SipHash, under this process's random keys
/// (`RandomState`, which std draws from the OS), of a counter.
fn file_key() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static FILES: AtomicU64 = AtomicU64::new(0);
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(FILES.fetch_add(1, Ordering::Relaxed));
    h.finish()
}

/// Executes a job's guest for its proof, as `ExecutorImpl::run` does, with its segments kept in
/// `dir` masked rather than in risc0's plain files (see the module docs).
pub fn execute_masked(
    env: risc0_zkvm::ExecutorEnv<'_>,
    elf: &[u8],
    dir: &Path,
) -> anyhow::Result<risc0_zkvm::Session> {
    risc0_zkvm::ExecutorImpl::from_elf(env, elf)?
        .run_with_callback(|segment| store_masked(segment, dir))
}

/// Where this worker has no segment directory ([`dir`] is `None`: it could not be made): a fresh
/// one under the temp directory, removed when dropped, so the segments are still written masked
/// ([`execute_masked`]) and never in risc0's plain files. Kept until the session is proven: its
/// segments are read from it.
pub struct TempSegmentDir(PathBuf);

impl TempSegmentDir {
    pub fn new() -> std::io::Result<Self> {
        Self::new_in(&std::env::temp_dir())
    }

    fn new_in(base: &Path) -> std::io::Result<Self> {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let dir = base.join(format!(
            "zkminer-segments-{}-{nanos}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        // Made, never taken over: a name already there is refused.
        std::fs::create_dir(&dir)?;
        Ok(Self(dir))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempSegmentDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Refuses to start a proof while this worker's segment filesystem has less than
/// [`MIN_FREE_BYTES`] free: the proof would fill it part-way through its execution. The error is an
/// `ENOSPC` [`std::io::Error`], which the prove path reports as this host's failure, not the job's.
/// Without a directory, or where the free space cannot be read, nothing is refused.
pub fn check_room() -> std::io::Result<()> {
    match dir() {
        Some(dir) => check_room_in(dir),
        None => Ok(()),
    }
}

fn check_room_in(dir: &Path) -> std::io::Result<()> {
    match free_bytes(dir) {
        Some(free) if free < MIN_FREE_BYTES => Err(std::io::Error::new(
            std::io::ErrorKind::StorageFull,
            NoRoom {
                dir: dir.to_path_buf(),
                free,
            },
        )),
        _ => Ok(()),
    }
}

/// The free space under a segment directory was below [`MIN_FREE_BYTES`] before a proof.
#[derive(Debug)]
struct NoRoom {
    dir: PathBuf,
    free: u64,
}

impl std::fmt::Display for NoRoom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} has {} bytes free, under the {MIN_FREE_BYTES} a proof needs to start",
            self.dir.display(),
            self.free
        )
    }
}

impl std::error::Error for NoRoom {}

/// Whether `e` failed because a filesystem was full or this user's quota was used up (`ENOSPC`,
/// `EDQUOT`), judged from the types in its chain (an [`std::io::Error`]'s code, or [`check_room`]'s
/// refusal), never from its text, which can carry a guest's.
pub fn storage_exhausted(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<NoRoom>().is_some()
            || c.downcast_ref::<std::io::Error>().is_some_and(|io| {
                io.get_ref().is_some_and(|inner| inner.is::<NoRoom>())
                    || io.raw_os_error().is_some_and(storage_full_code)
            })
    })
}

/// Whether an OS error code says a filesystem is full or a quota used up.
#[cfg(unix)]
fn storage_full_code(n: i32) -> bool {
    n == libc::ENOSPC || n == libc::EDQUOT
}

/// Windows: an `io::Error`'s code is a Win32 error, never an errno. `ERROR_DISK_FULL` (112) and
/// `ERROR_HANDLE_DISK_FULL` (39) are its full disk (a quota used up reports `ERROR_DISK_FULL` too).
#[cfg(windows)]
fn storage_full_code(n: i32) -> bool {
    n == 112 || n == 39
}

#[cfg(not(any(unix, windows)))]
fn storage_full_code(n: i32) -> bool {
    n == 28
}

/// Bytes available to this user on the filesystem holding `dir`, where they can be read (also for
/// the Groth16 component's install, `groth16_component`).
#[cfg(unix)]
pub(crate) fn free_bytes(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: statvfs fills a plain struct, and `c` is a NUL-terminated path.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    #[allow(clippy::unnecessary_cast)]
    Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
}

/// Bytes available to this user (quotas included) on the volume holding `dir` (Windows): the room
/// check ([`check_room`]) refuses there as it does on Unix.
#[cfg(windows)]
pub(crate) fn free_bytes(dir: &Path) -> Option<u64> {
    zkminer_prover_protocol::windows_program::free_bytes(dir)
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn free_bytes(_dir: &Path) -> Option<u64> {
    None
}

/// Empties a segment directory when dropped: at the end of a proof, whatever its outcome. Segment
/// files are named by their index, so a later, shorter proof would otherwise leave the tail of a
/// longer one behind.
#[must_use = "the directory is emptied when this is dropped"]
pub struct Emptied(Option<PathBuf>);

impl Drop for Emptied {
    fn drop(&mut self) {
        if let Some(dir) = &self.0 {
            if let Err(e) = empty(dir) {
                tracing::warn!("could not empty {}: {e}", dir.display());
            }
        }
    }
}

/// Removes everything in `dir`, never following a link.
fn empty(dir: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        remove_entry(&entry?)?;
    }
    Ok(())
}

/// Removes `entry`, of a directory being emptied, never following a link: a directory with all it
/// holds, a file, and a link as itself. `file_type` does not follow a link, so a link is never
/// taken for a directory to recurse into. On Windows a junction or a symbolic link to a directory
/// (a Low worker may plant either in a directory it can write) is a directory to the system, which
/// `remove_file` refuses: it is removed with `remove_dir`, which takes away the link and leaves
/// what it points at alone.
pub(crate) fn remove_entry(entry: &std::fs::DirEntry) -> std::io::Result<()> {
    let path = entry.path();
    if entry.file_type()?.is_dir() {
        std::fs::remove_dir_all(path)
    } else if is_directory_link(&path)? {
        std::fs::remove_dir(path)
    } else {
        std::fs::remove_file(path)
    }
}

/// Whether `path` (not followed) is a link the system treats as a directory: a junction or a
/// directory symbolic link.
#[cfg(windows)]
fn is_directory_link(path: &Path) -> std::io::Result<bool> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const BOTH: u32 = FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT;
    Ok(std::fs::symlink_metadata(path)?.file_attributes() & BOTH == BOTH)
}

/// Elsewhere a link to a directory is removed like any other link.
#[cfg(not(windows))]
fn is_directory_link(_path: &Path) -> std::io::Result<bool> {
    Ok(false)
}

/// Makes `base/<name>`, and every directory from `top` down to it, a directory of this user's alone
/// (mode 0700, no link): a segment holds the guest's input and memory, which no other user may read
/// or replace. The first directory below `top` may be a link of this user's to a directory of this
/// user's when `link_first` (an operator's `~/.zkminer` on another disk). Its path.
fn make(top: &Path, base: &Path, name: &str, link_first: bool) -> Result<PathBuf, String> {
    let dir = base.join(name);
    let mut at = top.to_path_buf();
    for (i, part) in dir
        .strip_prefix(top)
        .map_err(|e| e.to_string())?
        .iter()
        .enumerate()
    {
        at.push(part);
        private_dir(&at, link_first && i == 0)?;
    }
    Ok(dir)
}

/// Makes `dir` with mode 0700 if it is missing, or checks that it is a directory (not a link) of
/// this user's and makes it 0700. With `allow_link`, `dir` may instead be a link of this user's to
/// a directory of this user's, which is then made 0700.
#[cfg(unix)]
fn private_dir(dir: &Path, allow_link: bool) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    }
    let link = std::fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    let follows = allow_link && link.file_type().is_symlink() && link.uid() == me;
    // Through the link only when it is allowed and this user's; what it reaches must be too.
    let read = |d: &Path| {
        if follows {
            std::fs::metadata(d)
        } else {
            std::fs::symlink_metadata(d)
        }
        .map_err(|e| format!("{}: {e}", d.display()))
    };
    let meta = read(dir)?;
    if !meta.is_dir() || meta.uid() != me {
        return Err(format!(
            "{} is not a directory of this user's",
            dir.display()
        ));
    }
    if meta.mode() & 0o077 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        // Again, as it was checked: what was changed must be what was checked.
        let meta = read(dir)?;
        if !meta.is_dir() || meta.uid() != me || meta.mode() & 0o077 != 0 {
            return Err(format!("{} could not be made private", dir.display()));
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn private_dir(dir: &Path, _allow_link: bool) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))
}

/// Removes every directory in `base` of a worker that is gone (and is not `own`, this worker's): one
/// named `<pid>-<start>` whose pid is not running or runs a process started at another time (a
/// reused pid), or one named `<pid>` (an older worker's) whose pid is not running.
#[cfg_attr(windows, allow(dead_code))]
fn remove_stale(base: &Path, own: &str) {
    remove_stale_within(base, own, None, usize::MAX);
}

/// [`remove_stale`], starting no delete after `deadline` (if any) and removing at most `most`
/// directories.
fn remove_stale_within(base: &Path, own: &str, deadline: Option<std::time::Instant>, most: usize) {
    let mut removed = 0;
    for entry in std::fs::read_dir(base).into_iter().flatten().flatten() {
        if removed >= most || deadline.is_some_and(|d| std::time::Instant::now() >= d) {
            return;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if name == own || !gone(&name) {
            continue;
        }
        // `file_type` does not follow a link: only a real directory is removed.
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            removed += 1;
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

/// Whether the worker a directory `name` belongs to is gone. Anything not named by a worker is kept.
fn gone(name: &str) -> bool {
    let (pid, start) = match name.split_once('-') {
        Some((pid, start)) => match (pid.parse::<u32>(), start.parse::<u64>()) {
            (Ok(pid), Ok(start)) => (pid, Some(start)),
            _ => return false,
        },
        None => match name.parse::<u32>() {
            Ok(pid) => (pid, None),
            Err(_) => return false,
        },
    };
    if !running(pid) {
        return true;
    }
    // Running: another process with that pid unless it started when the directory's did.
    match (start, start_time(pid)) {
        (Some(want), Some(now)) => want != now,
        _ => false,
    }
}

#[cfg(target_os = "linux")]
fn running(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

/// macOS: whether any process has `pid` (`kill(pid, 0)`; `EPERM` is another user's process). No start
/// time is read here, so a directory is named `<pid>` and a reused pid keeps it.
#[cfg(target_os = "macos")]
fn running(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if pid <= 0 {
        return true;
    }
    // SAFETY: signal 0 only checks that the process exists and may be signalled.
    if unsafe { libc::kill(pid, 0) } == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

/// Whether a process runs under `pid` (one this worker may not open counts as running).
#[cfg(windows)]
fn running(pid: u32) -> bool {
    use zkminer_prover_protocol::liveness::{liveness, Liveness};
    liveness(pid) != Liveness::Gone
}

/// Where a pid's liveness cannot be read, every directory is kept.
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn running(_pid: u32) -> bool {
    true
}

/// When process `pid` started, in clock ticks since boot (`/proc/<pid>/stat` field 22).
#[cfg(target_os = "linux")]
fn start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name, field 2, is in parentheses and may hold spaces and parentheses itself.
    let after = &stat[stat.rfind(')')? + 1..];
    after.split_whitespace().nth(19)?.parse().ok()
}

/// When process `pid` started: its creation time (100 ns since 1601).
#[cfg(windows)]
fn start_time(pid: u32) -> Option<u64> {
    use zkminer_prover_protocol::liveness::{liveness, Liveness};
    match liveness(pid) {
        Liveness::Running(start) => start,
        Liveness::Gone => None,
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
fn start_time(_pid: u32) -> Option<u64> {
    None
}

#[cfg(test)]
mod masked_tests {
    use super::*;

    /// With no segment directory the segments still go masked, to a directory of their own that
    /// is removed after; the inline prove path never takes risc0's plain `run()`.
    #[test]
    fn without_a_segment_directory_the_segments_are_still_masked() {
        let _serial = crate::serial_guest_execution();
        let base = tempfile::tempdir().unwrap();
        let temp = TempSegmentDir::new_in(base.path()).unwrap();
        let mut env = risc0_zkvm::ExecutorEnv::builder();
        env.write_slice(&2000u32.to_le_bytes())
            .segment_limit_po2(16);
        let session =
            execute_masked(env.build().unwrap(), crate::FIBONACCI_ELF, temp.path()).unwrap();
        assert!(!session.segments.is_empty());
        for e in std::fs::read_dir(temp.path()).unwrap() {
            let name = e.unwrap().file_name().into_string().unwrap();
            assert!(name.ends_with(&format!(".{MASKED_EXT}")), "{name}");
        }
        let path = temp.path().to_path_buf();
        drop(temp);
        assert!(!path.exists());
        let main = include_str!("main.rs");
        let prove = &main[main.find("let fallback = match segments::dir() {").unwrap()..];
        let prove = &prove[..prove.find("prove_session_to(&session, output)").unwrap()];
        assert!(!prove.contains(".run()?"), "{prove}");
        assert!(prove.contains("TempSegmentDir::new()"), "{prove}");
    }

    fn find(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    /// A job's segments are written masked (`.seg`, one key per file) and read back whole: no
    /// stretch of their plain bytes (the guest's memory pages among them) is on disk, and a file of
    /// another format, risc0's plain one included, is refused, never misread.
    #[test]
    fn a_segment_is_kept_masked_and_read_back_whole() {
        let _serial = crate::serial_guest_execution();
        let dir = tempfile::tempdir().unwrap();
        let mut env = risc0_zkvm::ExecutorEnv::builder();
        env.write_slice(&2000u32.to_le_bytes())
            .segment_limit_po2(16);
        let session =
            execute_masked(env.build().unwrap(), crate::FIBONACCI_ELF, dir.path()).unwrap();
        let mut names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        let mut want: Vec<String> = (0..session.segments.len())
            .map(|i| format!("{i}.{MASKED_EXT}"))
            .collect();
        want.sort();
        assert_eq!(names, want);
        let mut keys = std::collections::HashSet::new();
        for (i, s) in session.segments.iter().enumerate() {
            let segment = s.resolve().unwrap();
            let plain = bincode::serialize(&segment).unwrap();
            let file = dir.path().join(format!("{i}.{MASKED_EXT}"));
            let on_disk = std::fs::read(&file).unwrap();
            assert_eq!(on_disk.len(), MASKED_HEADER + plain.len());
            assert!(
                keys.insert(on_disk[8..MASKED_HEADER].to_vec()),
                "a key of its own"
            );
            for at in (0..plain.len().saturating_sub(64)).step_by(2048) {
                assert!(
                    !find(&on_disk, &plain[at..at + 64]),
                    "plain bytes at {at} of segment {i} are on disk"
                );
            }
            // Read back, the same segment.
            let mut again = on_disk.clone();
            assert_eq!(unmask(&mut again).unwrap(), plain.as_slice());
            // Another format, or risc0's plain file, is refused.
            let mut newer = on_disk.clone();
            newer[6] = MASKED_VERSION + 1;
            assert!(format!("{:#}", unmask(&mut newer).unwrap_err()).contains("format 2"));
            let mut bare = plain.clone();
            assert!(unmask(&mut bare).is_err());
            assert!(unmask(&mut on_disk[..10].to_vec()).is_err());
        }
    }

    /// A byte pattern of the guest's choosing, repeated through its pages, is not on disk masked;
    /// unmasking gives it back. The cost: one XOR pass at memory speed.
    #[test]
    fn a_pattern_the_guest_chose_is_not_on_disk() {
        let pattern = b"A-PATTERN-OF-THE-GUESTS-CHOOSING-0123456789";
        let page: Vec<u8> = pattern.iter().copied().cycle().take(1024 * 64).collect();
        let mut masked = page.clone();
        keystream_xor(&mut masked, file_key());
        assert!(!find(&masked, &pattern[..16]));
        // Two files never share a key.
        assert_ne!(file_key(), file_key());
        // Undone by the same key.
        let k = 0x1234_5678_9ABC_DEF0;
        let mut b = page.clone();
        keystream_xor(&mut b, k);
        keystream_xor(&mut b, k);
        assert_eq!(b, page);
        // Odd lengths too.
        let mut odd = page[..1023].to_vec();
        keystream_xor(&mut odd, k);
        keystream_xor(&mut odd, k);
        assert_eq!(odd, page[..1023]);
        let mut big = vec![0u8; 64 << 20];
        let started = std::time::Instant::now();
        keystream_xor(&mut big, k);
        let secs = started.elapsed().as_secs_f64().max(1e-9);
        eprintln!("masking: {:.0} MiB/s in this build", 64.0 / secs);
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    /// A pid no process has: not a multiple of 4.
    const GONE: u32 = 4_000_000_001;

    /// The room check reads the free space on Windows too: a disk with room passes, and the
    /// threshold refuses below it as on Unix.
    #[test]
    fn the_room_check_reads_the_free_space() {
        let dir = std::env::temp_dir();
        let free = free_bytes(&dir).expect("free space read");
        assert!(free > 0);
        if free >= MIN_FREE_BYTES {
            check_room_in(&dir).unwrap();
        } else {
            let e = check_room_in(&dir).unwrap_err();
            assert_eq!(e.kind(), std::io::ErrorKind::StorageFull);
        }
        assert!(free_bytes(Path::new(
            r"\\?\Volume{00000000-0000-0000-0000-000000000000}\"
        ))
        .is_none());
    }

    /// A full disk is told by its Win32 code (an errno never reaches an `io::Error` here).
    #[test]
    fn a_full_disk_is_known_by_its_win32_code() {
        for code in [112, 39] {
            let full = anyhow::Error::from(std::io::Error::from_raw_os_error(code))
                .context("write segment");
            assert!(storage_exhausted(&full), "{code}");
        }
        // ENOSPC's number (28) is ERROR_OUT_OF_PAPER on Windows; 5 is ERROR_ACCESS_DENIED.
        for code in [28, 5] {
            let other = anyhow::Error::from(std::io::Error::from_raw_os_error(code));
            assert!(!storage_exhausted(&other), "{code}");
        }
    }

    fn me() -> (u32, u64) {
        let pid = std::process::id();
        (pid, start_time(pid).expect("this process's start time"))
    }

    /// The directories of workers that are gone (by pid, or by a reused pid's start time) are
    /// removed, and a live worker's, this one's and anything not named by a worker are kept.
    #[test]
    fn the_directories_of_workers_that_are_gone_are_removed() {
        let home = tempfile::tempdir().unwrap();
        let base = home.path().join(BASE);
        let (pid, start) = me();
        let gone = base.join(GONE.to_string());
        let gone_new = base.join(format!("{GONE}-5"));
        // This process's pid, but started at another time: a worker whose pid this one reuses.
        let reused = base.join(format!("{pid}-{}", start + 1));
        let own = base.join(format!("{pid}-{start}"));
        let other = base.join("not-a-pid");
        for d in [&gone, &gone_new, &reused, &own, &other] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::write(d.join("0.bincode"), b"segment").unwrap();
        }
        remove_stale(&base, &dir_name(pid, Some(start)));
        for d in [&gone, &gone_new, &reused] {
            assert!(
                !d.exists(),
                "a dead worker's segments are kept: {}",
                d.display()
            );
        }
        for d in [&own, &other] {
            assert!(d.exists(), "{} was removed", d.display());
        }
    }

    /// A junction a Low worker planted, as a dead worker's directory or inside one, is never
    /// followed: what it points at survives.
    #[test]
    fn a_planted_junction_is_never_followed() {
        let home = tempfile::tempdir().unwrap();
        let base = home.path().join(BASE);
        std::fs::create_dir_all(&base).unwrap();
        let precious = home.path().join("precious");
        std::fs::create_dir_all(&precious).unwrap();
        std::fs::write(precious.join("key"), b"keep me").unwrap();
        // `BASE` is spelled with a `/`, which `mklink` would take for a switch.
        let native = |p: &Path| p.to_string_lossy().replace('/', "\\");
        let junction = |link: &Path| {
            let out = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(native(link))
                .arg(native(&precious))
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
        };
        // As a dead worker's directory itself.
        junction(&base.join(GONE.to_string()));
        // Inside a dead worker's real directory.
        let dead = base.join(format!("{GONE}-7"));
        std::fs::create_dir_all(&dead).unwrap();
        junction(&dead.join("0.bincode"));
        remove_stale(&base, "1-1");
        assert!(!dead.exists(), "the dead worker's directory is kept");
        assert_eq!(std::fs::read(precious.join("key")).unwrap(), b"keep me");
    }

    /// A junction a Low worker planted in a directory being emptied is removed as itself, not
    /// followed and not left there to fail the empty (`remove_file` refuses a junction).
    #[test]
    fn emptying_removes_a_planted_junction_without_following_it() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("segments");
        let precious = home.path().join("precious");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&precious).unwrap();
        std::fs::write(precious.join("key"), b"keep me").unwrap();
        std::fs::write(dir.join("0.bincode"), b"stale").unwrap();
        let out = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(dir.join("link"))
            .arg(&precious)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert!(is_directory_link(&dir.join("link")).unwrap());
        assert!(!is_directory_link(&dir.join("0.bincode")).unwrap());
        assert!(!is_directory_link(&precious).unwrap());
        empty(&dir).unwrap();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "emptied");
        assert_eq!(std::fs::read(precious.join("key")).unwrap(), b"keep me");
    }

    #[test]
    fn a_workers_directory_is_named_by_its_pid_and_start() {
        let (pid, start) = me();
        assert_eq!(dir_name(pid, start_time(pid)), format!("{pid}-{start}"));
        assert!(!gone(&dir_name(pid, Some(start))));
        assert!(gone(&dir_name(pid, Some(start + 1))));
        assert!(gone(&GONE.to_string()));
    }

    /// A worker the miner gave a segment directory, whose own directory cannot be made there (a
    /// file where `inline` goes), has none, and declines its handshake with the reason: it would
    /// otherwise refuse every witness proof after the claim. Without a segment directory named, a
    /// worker falls back to the temporary directory, as before.
    #[test]
    fn a_worker_without_its_segment_directory_declines_when_one_was_named() {
        let home = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join(INLINE), b"planted").unwrap();
        let (pid, start) = me();
        let failed =
            prepare_in(Some(home.path()), Some(root.path()), pid, Some(start)).unwrap_err();
        let why = refusal_for(Some(root.path()), Some(&failed)).unwrap();
        assert!(
            why.contains(&root.path().display().to_string()) && why.contains("witness"),
            "{why}"
        );
        assert_eq!(refusal_for(None, Some(&failed)), None);
        assert_eq!(refusal_for(Some(root.path()), None), None);
    }

    /// A dead worker's directory with a file in it a Low process holds with an oplock (each delete
    /// of it waits about ten seconds) does not hold up the next worker's start: its sweep runs on a
    /// thread of its own, after its directory is made, and removes the dead one once it can.
    #[test]
    fn a_held_file_in_a_dead_workers_directory_does_not_hold_up_a_start() {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        #[link(name = "kernel32")]
        extern "system" {
            fn DeviceIoControl(
                device: *mut std::ffi::c_void,
                code: u32,
                input: *const std::ffi::c_void,
                input_size: u32,
                output: *mut std::ffi::c_void,
                output_size: u32,
                returned: *mut u32,
                overlapped: *mut std::ffi::c_void,
            ) -> i32;
        }
        let home = tempfile::tempdir().unwrap();
        let base = home.path().join(BASE);
        let dead = base.join(format!("{GONE}-3"));
        std::fs::create_dir_all(&dead).unwrap();
        let held = dead.join("0.bincode");
        std::fs::write(&held, b"segment").unwrap();
        let holder = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0x7)
            .custom_flags(0x4000_0000)
            .open(&held)
            .unwrap();
        // REQUEST_OPLOCK_INPUT_BUFFER (version 1, 12 bytes, Read-Handle, a request); the buffers
        // live as long as the test process, the request staying pending.
        let input: [u32; 3] = [1 | (12 << 16), 0x3, 0x1];
        let output: &'static mut [u64; 4] = Box::leak(Box::new([0; 4]));
        let overlapped: &'static mut [u64; 4] = Box::leak(Box::new([0; 4]));
        // SAFETY: an open overlapped handle and buffers that outlive the request.
        let ok = unsafe {
            DeviceIoControl(
                holder.as_raw_handle(),
                0x0009_0240,
                input.as_ptr().cast(),
                12,
                output.as_mut_ptr().cast(),
                32,
                std::ptr::null_mut(),
                overlapped.as_mut_ptr().cast(),
            )
        };
        assert!(
            ok == 0 && std::io::Error::last_os_error().raw_os_error() == Some(997),
            "no oplock"
        );
        // Let go after 8 s whatever happens (a delete on this thread would wait until then).
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(8));
            drop(holder);
        });
        let (pid, start) = me();
        let begun = std::time::Instant::now();
        let dir = prepare_in(Some(home.path()), None, pid, Some(start)).unwrap();
        let took = begun.elapsed();
        release.join().unwrap();
        assert!(dir.is_dir());
        assert!(took < std::time::Duration::from_secs(3), "took {took:?}");
        let mut swept = false;
        for _ in 0..300 {
            if !dead.exists() {
                swept = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(swept, "the dead worker's directory was not swept");
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode(p: &Path) -> u32 {
        std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
    }

    /// A pid no process has: above the kernel's largest.
    const GONE: u32 = 4_194_304 + 7;

    fn me() -> (u32, u64) {
        let pid = std::process::id();
        (pid, start_time(pid).expect("this process's start time"))
    }

    #[test]
    fn the_directories_of_workers_that_are_gone_are_removed() {
        let home = tempfile::tempdir().unwrap();
        let base = home.path().join(BASE);
        let (pid, start) = me();
        let gone = base.join(GONE.to_string());
        let gone_new = base.join(format!("{GONE}-5"));
        let live = base.join("1");
        let live_new = base.join(format!("1-{}", start_time(1).unwrap_or(0)));
        // This process's pid, but started at another time: a worker whose pid this one reuses.
        let reused = base.join(format!("{pid}-{}", start + 1));
        let own = base.join(format!("{pid}-{start}"));
        let other = base.join("not-a-pid");
        let other_dash = base.join("1-x");
        for d in [
            &gone,
            &gone_new,
            &live,
            &live_new,
            &reused,
            &own,
            &other,
            &other_dash,
        ] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::write(d.join("0.bincode"), b"segment").unwrap();
        }
        remove_stale(&base, &dir_name(pid, Some(start)));
        for d in [&gone, &gone_new, &reused] {
            assert!(
                !d.exists(),
                "a dead worker's segments are kept: {}",
                d.display()
            );
        }
        for d in [&live, &live_new, &own, &other, &other_dash] {
            assert!(d.exists(), "{} was removed", d.display());
        }
    }

    #[test]
    fn the_directory_is_this_users_alone() {
        let home = tempfile::tempdir().unwrap();
        let base = home.path().join(BASE);
        // A loose `.zkminer`, as an older miner may have left it.
        std::fs::create_dir(home.path().join(".zkminer")).unwrap();
        std::fs::set_permissions(
            home.path().join(".zkminer"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let dir = make(home.path(), &base, "42", true).unwrap();
        assert_eq!(dir, base.join("42"));
        for d in [home.path().join(".zkminer"), base.clone(), dir.clone()] {
            assert_eq!(mode(&d), 0o700, "{}", d.display());
        }
        // A link in the way (below `.zkminer`) is refused, and what it points at is left as it is.
        let elsewhere = tempfile::tempdir().unwrap();
        std::fs::set_permissions(elsewhere.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), base.join("43")).unwrap();
        assert!(make(home.path(), &base, "43", true).is_err());
        assert_eq!(mode(elsewhere.path()), 0o755);
    }

    /// `prepare` against a throwaway home: the stale directories go (a dead worker's, and one whose
    /// pid this worker reuses, full of segments), and this worker's is made private and empty.
    #[test]
    fn prepare_clears_the_stale_and_makes_its_own() {
        let home = tempfile::tempdir().unwrap();
        let base = home.path().join(BASE);
        let (pid, start) = me();
        let dead = base.join(format!("{GONE}-9"));
        let reused = base.join(format!("{pid}-{}", start + 1));
        // This worker's own name, left full: emptied.
        let own = base.join(dir_name(pid, Some(start)));
        for d in [&dead, &reused, &own] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::write(d.join("4095.bincode"), vec![0u8; 1 << 16]).unwrap();
        }
        let dir = prepare_in(Some(home.path()), None, pid, Some(start)).unwrap();
        assert_eq!(dir, own);
        assert!(
            !dead.exists() && !reused.exists(),
            "a gone worker's segments were kept"
        );
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "not emptied");
        assert_eq!(mode(&dir), 0o700);
        // No home: no directory, and why.
        assert!(prepare_in(None, None, pid, Some(start)).is_err());
    }

    /// An operator's `~/.zkminer` that is a link of this user's to a directory of this user's (on
    /// another disk) is used; the directories below it are made there.
    #[test]
    fn a_linked_zkminer_directory_of_this_users_is_used() {
        let home = tempfile::tempdir().unwrap();
        let disk = tempfile::tempdir().unwrap();
        std::fs::set_permissions(disk.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(disk.path(), home.path().join(".zkminer")).unwrap();
        let (pid, start) = me();
        let dir = prepare_in(Some(home.path()), None, pid, Some(start)).unwrap();
        assert!(disk
            .path()
            .join("risc0-segments")
            .join(dir_name(pid, Some(start)))
            .is_dir());
        assert_eq!(
            mode(disk.path()),
            0o700,
            "the linked directory is made private"
        );
        assert!(std::fs::symlink_metadata(home.path().join(".zkminer"))
            .unwrap()
            .file_type()
            .is_symlink());
        let _ = dir;
    }

    /// With the miner's segment directory named, the worker's directory is below it, beside the
    /// witness proofs' (which it never touches).
    #[test]
    fn with_a_segment_directory_the_workers_is_below_it() {
        let home = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        let witness = root.path().join("00112233aabbccdd");
        std::fs::create_dir(&witness).unwrap();
        std::fs::write(witness.join("0.bincode"), b"segment").unwrap();
        let (pid, start) = me();
        let dir = prepare_in(Some(home.path()), Some(root.path()), pid, Some(start)).unwrap();
        assert_eq!(
            dir,
            root.path().join(INLINE).join(dir_name(pid, Some(start)))
        );
        assert!(witness.join("0.bincode").exists());
        assert!(!home.path().join(".zkminer").exists());
        assert!(prepare_in(
            Some(home.path()),
            Some(Path::new("relative")),
            pid,
            Some(start)
        )
        .is_err());
    }

    /// A full disk is told apart by type, never by text: an `ENOSPC` or `EDQUOT` anywhere in the
    /// chain, or the room check's refusal; a guest's message saying so is not.
    #[test]
    fn a_full_disk_is_known_by_its_error_code() {
        let full = anyhow::Error::from(std::io::Error::from_raw_os_error(libc::ENOSPC))
            .context("write segment");
        assert!(storage_exhausted(&full));
        let quota = anyhow::Error::from(std::io::Error::from_raw_os_error(libc::EDQUOT));
        assert!(storage_exhausted(&quota));
        let dir = tempfile::tempdir().unwrap();
        let refused = anyhow::Error::from(std::io::Error::new(
            std::io::ErrorKind::StorageFull,
            NoRoom {
                dir: dir.path().into(),
                free: 1,
            },
        ));
        assert!(storage_exhausted(&refused));
        let guest = anyhow::anyhow!("Guest panicked: No space left on device (os error 28)");
        assert!(!storage_exhausted(&guest));
        let other = anyhow::Error::from(std::io::Error::from_raw_os_error(libc::EIO));
        assert!(!storage_exhausted(&other));
    }

    /// A proof's executor writes its segments to the directory `spill_here` names, not to the
    /// temporary directory, and they are gone once the proof is over.
    #[test]
    fn a_proofs_segments_go_to_the_segment_directory_and_are_emptied() {
        let home = tempfile::tempdir().unwrap();
        let dir = make(home.path(), &home.path().join(BASE), "7", true).unwrap();
        let mut env = risc0_zkvm::ExecutorEnv::builder();
        env.write_slice(&2000u32.to_le_bytes())
            .segment_limit_po2(16);
        let emptied = spill_to(&mut env, Some(&dir));
        let session =
            risc0_zkvm::ExecutorImpl::from_elf(env.build().unwrap(), crate::FIBONACCI_ELF)
                .unwrap()
                .run()
                .unwrap();
        let written: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().collect();
        assert!(
            !written.is_empty() && written.len() == session.segments.len(),
            "{} segment files under {} for {} segments",
            written.len(),
            dir.display(),
            session.segments.len()
        );
        drop(session);
        drop(emptied);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    }
}

/// W11-ON37: on macOS the segment directories of workers that are gone are removed by pid.
#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    use super::*;

    /// Above macOS's largest pid (99999).
    const GONE: u32 = 4_194_311;

    #[test]
    fn a_gone_workers_directory_is_removed_and_a_live_ones_kept() {
        let home = tempfile::tempdir().unwrap();
        let base = home.path().join(BASE);
        let me = std::process::id();
        assert_eq!(start_time(me), None);
        assert_eq!(dir_name(me, start_time(me)), me.to_string());
        let gone = base.join(GONE.to_string());
        let launchd = base.join("1");
        let other = base.join("not-a-pid");
        for d in [&gone, &launchd, &other] {
            std::fs::create_dir_all(d.join("sub")).unwrap();
            std::fs::write(d.join("0.segment"), b"x").unwrap();
        }
        assert!(running(me) && running(1) && !running(GONE));
        let dir = prepare_in(Some(home.path()), None, me, None).unwrap();
        assert_eq!(dir, base.join(me.to_string()));
        assert!(!gone.exists(), "a gone worker's directory is removed");
        assert!(launchd.exists(), "a running pid's directory is kept");
        assert!(other.exists(), "a directory no worker names is kept");
        assert!(dir.is_dir());
    }
}
