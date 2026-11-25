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

/// A background server start was deferred because the GPU was busy (see [`defer`]).
static DEFERRED: AtomicBool = AtomicBool::new(false);

/// What RISC Zero work holds the Apple GPU now, per the busy marker in `path`, written by the
/// dispatcher `parent` (this worker's parent: a marker of any other process, a stale one or none
/// is no work). `None` when the GPU is not busy.
pub(crate) fn gpu_busy_in(path: &Path, parent: u32, now: Duration) -> Option<String> {
    let m = coexist::read(path, Kind::Busy, now)?;
    (m.pid == parent).then(|| {
        format!(
            "{} holds the Apple GPU ({:.1} GiB reserved)",
            m.what,
            m.bytes as f64 / (1u64 << 30) as f64
        )
    })
}

/// [`gpu_busy_in`] for this worker: the marker the dispatcher named ([`BUSY_FILE_ENV`]), written
/// by its parent. `None` when no marker is named (a worker started by hand).
pub(crate) fn gpu_busy() -> Option<String> {
    let path = std::env::var_os(BUSY_FILE_ENV)?;
    // SAFETY: no preconditions.
    let parent = unsafe { libc::getppid() };
    gpu_busy_in(
        Path::new(&path),
        u32::try_from(parent).ok()?,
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
        // Another dispatcher's (a pid reused after a crash, or a stray file): not ours.
        assert_eq!(gpu_busy_in(&path, 78, now), None);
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
