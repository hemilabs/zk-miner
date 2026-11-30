//! The SP1 worker's side of sharing the Apple GPU with the RISC Zero worker (SP1 Metal port, ZS11;
//! the format and the reasons are in `sp1_metal_coexist.rs`, shared with the dispatcher):
//!
//! - [`gpu_busy`]: whether the dispatcher says RISC Zero work holds the Apple GPU now (its busy
//!   marker, [`BUSY_FILE_ENV`](crate::sp1_metal_coexist::BUSY_FILE_ENV)). While it does, the worker
//!   starts no server in the background (`start_prewarm` in `main.rs`: ZS9's prewarm, ZS3d's
//!   planned restarts and the end of a pause), and starts the deferred one when the marker is gone
//!   ([`defer`], [`take_deferred`]). A server the worker starts for a `Prove` or `Benchmark` is not
//!   affected: the dispatcher sends those only while it holds the GPU for SP1.
//! - [`Starting`]: the worker's starting marker, kept from the start of a background server start
//!   until that start has ended, so that a RISC Zero proof admitted meanwhile counts the memory the
//!   server is still growing into.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::sp1_metal_adapt::STATE_FILE_ENV;
use crate::sp1_metal_coexist::{self as coexist, Kind, Marker, BUSY_FILE_ENV};
use crate::sp1_metal_sizing::Setting;

/// A background server start was deferred because the GPU was busy (see [`defer`]).
static DEFERRED: AtomicBool = AtomicBool::new(false);

/// What RISC Zero work holds the Apple GPU now, per the busy marker in `path`, written by the
/// dispatcher `parent` (this worker's parent: a marker of any other process, a stale one or none
/// is no work). `None` when the GPU is not busy.
pub(crate) fn gpu_busy_in(path: &Path, parent: u32, now: Duration) -> Option<String> {
    gpu_busy_marker_in(path, parent, now).map(|m| {
        format!(
            "{} holds the Apple GPU ({:.1} GiB reserved)",
            m.what,
            m.bytes as f64 / (1u64 << 30) as f64
        )
    })
}

/// The busy marker itself ([`gpu_busy_in`]): its `bytes` are what the dispatcher reserved for that
/// RISC Zero work.
fn gpu_busy_marker_in(path: &Path, parent: u32, now: Duration) -> Option<Marker> {
    let m = coexist::read(path, Kind::Busy, now)?;
    (m.pid == parent).then_some(m)
}

/// Where this worker's busy marker is (the one the dispatcher named, [`BUSY_FILE_ENV`]) and who
/// must have written it (its parent). `None` when no marker is named (a worker started by hand).
fn busy_source() -> Option<(PathBuf, u32)> {
    let path = std::env::var_os(BUSY_FILE_ENV)?;
    // SAFETY: no preconditions.
    let parent = unsafe { libc::getppid() };
    Some((PathBuf::from(path), u32::try_from(parent).ok()?))
}

/// [`gpu_busy_in`] for this worker ([`busy_source`]).
pub(crate) fn gpu_busy() -> Option<String> {
    let (path, parent) = busy_source()?;
    gpu_busy_in(&path, parent, coexist::now_unix())
}

/// What the dispatcher reserved for the RISC Zero work that holds the Apple GPU now (the busy
/// marker's bytes), or `None` when the GPU is not busy (ZS11 fix round 2: the ZS3d sampler skips a
/// sample only while RISC Zero stays within this).
pub(crate) fn gpu_busy_reserved() -> Option<u64> {
    let (path, parent) = busy_source()?;
    gpu_busy_marker_in(&path, parent, coexist::now_unix()).map(|m| m.bytes)
}

/// What the dispatcher told this worker about the SP1 proof it is sending (ZS13b): its guest
/// memory, and (fix round 1) whether it admitted the proof at `2^27`'s charge only, which caps the
/// proof's server to `2^27`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Guest {
    pub(crate) bytes: u64,
    pub(crate) admitted_at_2p27: bool,
}

/// The guest the dispatcher `parent` told about the SP1 proof it is sending, per the guest marker in
/// `path`; nothing for a marker of any other process, a stale one or none.
pub(crate) fn guest_in(path: &Path, parent: u32, now: Duration) -> Guest {
    coexist::read(path, Kind::Guest, now)
        .filter(|m| m.pid == parent)
        .map_or(Guest::default(), |m| Guest {
            bytes: m.bytes,
            admitted_at_2p27: coexist::guest_admitted_at_2p27(&m.what),
        })
}

/// [`guest_in`] for this worker: the guest marker beside its state file ([`STATE_FILE_ENV`]),
/// written by its parent. Nothing when no state file is named (a worker started by hand) or the
/// dispatcher wrote no marker for this proof.
pub(crate) fn guest() -> Guest {
    let Some(state) = std::env::var_os(STATE_FILE_ENV) else {
        return Guest::default();
    };
    // SAFETY: no preconditions.
    let parent = unsafe { libc::getppid() };
    let Ok(parent) = u32::try_from(parent) else {
        return Guest::default();
    };
    guest_in(
        &coexist::guest_file(Path::new(&state)),
        parent,
        coexist::now_unix(),
    )
}

/// Remember that a background server start was skipped because the GPU was busy, so the idle loop
/// starts it when the GPU is free again.
pub(crate) fn defer() {
    DEFERRED.store(true, Ordering::SeqCst);
}

/// Whether a deferred start is waiting, clearing the mark (the caller starts it, or defers it
/// again).
pub(crate) fn take_deferred() -> bool {
    DEFERRED.swap(false, Ordering::SeqCst)
}

/// What a prewarmed, idle server of `2^28` holds: 9.34 GiB measured in all three ZS11 record runs
/// (e4, e5, e8: "SP1 group prewarmed, 9.34 GiB", M5 Max 36 GB), rounded up.
const PREWARM_IDLE_BYTES_2P28: u64 = 9 * (1 << 30) + (1 << 29);

/// The footprint a background server start of `setting` grows to, for its starting marker:
/// `server_lifecycle::PREWARM_IDLE_BYTES` (8.5 GiB, ZS9's 24 GB-tier figure) for `2^27`,
/// [`PREWARM_IDLE_BYTES_2P28`] for `2^28` (fix round 1: 8.5 GiB for both before, 0.9 GiB short).
pub(crate) fn starting_bytes(setting: Setting) -> u64 {
    match setting {
        Setting::Pow27 => crate::server_lifecycle::PREWARM_IDLE_BYTES,
        Setting::Pow28 => PREWARM_IDLE_BYTES_2P28,
    }
}

/// Just before this worker refuses `Prove` `request_id` because it is paused for memory (fix round
/// 1): the refused marker beside its state file, by which the dispatcher tells this refusal (free,
/// no attempt spent) from a proof that ran and failed. Logged when it cannot be written (the
/// dispatcher then spends the attempt, as for any failure).
pub(crate) fn note_refused_while_paused(request_id: u64) {
    let Some(state) = std::env::var_os(STATE_FILE_ENV) else {
        return;
    };
    let path = coexist::refused_file(Path::new(&state));
    let marker = Marker {
        kind: Kind::Refused,
        pid: std::process::id(),
        at: coexist::now_unix().as_secs().max(1),
        bytes: 0,
        what: request_id.to_string(),
    };
    if let Err(e) = coexist::write(&path, &marker) {
        tracing::warn!(
            "SP1 Metal: could not write the refused marker {} ({e})",
            path.display()
        );
    }
}

/// The starting marker of a background server start, removed when this is dropped (when the
/// start has ended, whatever it gave).
pub(crate) struct Starting {
    path: PathBuf,
}

impl Starting {
    /// Write the marker at `path`: `bytes` is the footprint the started server grows to, `what` why
    /// it starts. `None` when it cannot be written (logged; the start goes on).
    pub(crate) fn at(path: PathBuf, bytes: u64, what: &str) -> Option<Starting> {
        let marker = Marker {
            kind: Kind::Starting,
            pid: std::process::id(),
            at: coexist::now_unix().as_secs().max(1),
            bytes,
            what: what.to_string(),
        };
        match coexist::write(&path, &marker) {
            Ok(()) => Some(Starting { path }),
            Err(e) => {
                tracing::warn!(
                    "SP1 Metal: could not write the server-start marker {} ({e})",
                    path.display()
                );
                None
            }
        }
    }

    /// The marker beside this worker's state file ([`STATE_FILE_ENV`], set by the dispatcher on a
    /// Mac); `None` without one.
    pub(crate) fn begin(bytes: u64, what: &str) -> Option<Starting> {
        let state = std::env::var_os(STATE_FILE_ENV)?;
        Starting::at(coexist::starting_file(Path::new(&state)), bytes, what)
    }
}

impl Drop for Starting {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("zkminer-zs11-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Only a fresh busy marker written by this worker's own dispatcher says the GPU is busy.
    #[test]
    fn only_the_parents_fresh_busy_marker_holds_the_gpu() {
        let d = dir("busy");
        let path = d.join("zkminer-metal-busy-77-metal_0.marker");
        let now = coexist::now_unix();
        assert_eq!(gpu_busy_in(&path, 77, now), None, "no marker");
        let busy = Marker {
            kind: Kind::Busy,
            pid: 77,
            at: now.as_secs(),
            bytes: 12 << 30,
            what: "risc0:metal:0".into(),
        };
        coexist::write(&path, &busy).unwrap();
        let why = gpu_busy_in(&path, 77, now).expect("busy");
        assert!(
            why.contains("risc0:metal:0") && why.contains("12.0 GiB"),
            "{why}"
        );
        // The reservation the sampler compares RISC Zero's groups with (fix round 2).
        assert_eq!(
            gpu_busy_marker_in(&path, 77, now).map(|m| m.bytes),
            Some(12 << 30)
        );
        // Another dispatcher's (a pid reused after a crash, or a stray file): not ours.
        assert_eq!(gpu_busy_in(&path, 78, now), None);
        assert!(gpu_busy_marker_in(&path, 78, now).is_none());
        // Stale: a dispatcher killed before it could remove it.
        assert_eq!(
            gpu_busy_in(
                &path,
                77,
                now + coexist::BUSY_STALE_AFTER + Duration::from_secs(1)
            ),
            None
        );
        // A starting marker in its place is not a busy one.
        coexist::write(
            &path,
            &Marker {
                kind: Kind::Starting,
                ..busy
            },
        )
        .unwrap();
        assert_eq!(gpu_busy_in(&path, 77, now), None);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// ZS13b: the guest a proof is charged is read only from a fresh guest marker of this worker's
    /// own dispatcher; anything else is no guest.
    #[test]
    fn only_the_parents_fresh_guest_marker_counts() {
        let d = dir("guest");
        let state = d.join("zkminer-sp1-metal-77-metal_0.state");
        let path = coexist::guest_file(&state);
        let now = coexist::now_unix();
        let bytes = |g: Guest| g.bytes;
        assert_eq!(guest_in(&path, 77, now), Guest::default(), "no marker");
        let guest = Marker {
            kind: Kind::Guest,
            pid: 77,
            at: now.as_secs(),
            bytes: 3 << 30,
            what: "sp1:metal:0".into(),
        };
        coexist::write(&path, &guest).unwrap();
        assert_eq!(
            guest_in(&path, 77, now),
            Guest {
                bytes: 3 << 30,
                admitted_at_2p27: false
            }
        );
        assert_eq!(bytes(guest_in(&path, 78, now)), 0, "another dispatcher's");
        assert_eq!(
            bytes(guest_in(
                &path,
                77,
                now + coexist::GUEST_STALE_AFTER + Duration::from_secs(1)
            )),
            0,
            "stale"
        );
        // Fix round 1: the setting the dispatcher admitted the proof at.
        coexist::write(
            &path,
            &Marker {
                what: format!("sp1:metal:0{}", coexist::GUEST_AT_2P27),
                ..guest.clone()
            },
        )
        .unwrap();
        assert_eq!(
            guest_in(&path, 77, now),
            Guest {
                bytes: 3 << 30,
                admitted_at_2p27: true
            }
        );
        coexist::write(
            &path,
            &Marker {
                kind: Kind::Busy,
                ..guest
            },
        )
        .unwrap();
        assert_eq!(bytes(guest_in(&path, 77, now)), 0, "another kind");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// The starting marker exists from `at` until it is dropped, with this worker's pid.
    #[test]
    fn the_starting_marker_lives_as_long_as_its_guard() {
        let d = dir("starting");
        let path = coexist::starting_file(&d.join("zkminer-sp1-metal-77-metal_0.state"));
        let guard = Starting::at(path.clone(), 9 << 30, "after the handshake").expect("written");
        let m = coexist::read(&path, Kind::Starting, coexist::now_unix()).expect("marker");
        assert_eq!(m.pid, std::process::id());
        assert_eq!(m.bytes, 9 << 30);
        assert_eq!(m.what, "after the handshake");
        drop(guard);
        assert!(!path.exists());
        // An unwritable place: no marker and no guard, nothing else happens.
        assert!(Starting::at(d.join("absent").join("x.starting"), 1, "x").is_none());
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A start of `2^28` is marked with its measured footprint, `2^27` with ZS9's.
    #[test]
    fn the_starting_marker_carries_the_settings_footprint() {
        assert_eq!(starting_bytes(Setting::Pow27), 17 << 29, "8.5 GiB");
        assert_eq!(starting_bytes(Setting::Pow28), 19 << 29, "9.5 GiB");
        assert!(starting_bytes(Setting::Pow28) > 9 * (1 << 30) + 340 * (1 << 20));
    }

    #[test]
    fn a_deferred_start_is_taken_once() {
        let _ = take_deferred();
        assert!(!take_deferred());
        defer();
        defer();
        assert!(take_deferred());
        assert!(!take_deferred());
    }
}
