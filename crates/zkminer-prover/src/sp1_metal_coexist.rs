//! SP1 and RISC Zero on the one Apple GPU (SP1 Metal port, item ZS11; sp1-gpu
//! `docs/metal-port/PLAN.md` W4: "so RISC Zero and SP1 never both hold unified memory").
//!
//! On a Mac both backends' workers prove on the same GPU, out of the same RAM. The dispatcher
//! already runs one proof at a time on it (the per-GPU lock `metal:0` is shared by `risc0:metal:0`
//! and `sp1:metal:0`), and before a proof it recycles idle workers of the other backend whose memory
//! the proof needs (`make_host_room`). Two things happen outside that lock, and this file is how the
//! two processes tell each other about them:
//!
//! - **The SP1 worker starts its server in the background** (ZS9's prewarm after the handshake, a
//!   warm-up or a CPU command, ZS3d's planned restarts and the end of a pause). The server grows to
//!   8 GiB or more within seconds. Started while a RISC Zero proof runs, it would take memory that
//!   proof was admitted with. So while a RISC Zero proof (or benchmark, or calibration) holds the
//!   Apple GPU, the dispatcher keeps a **busy** marker ([`Kind::Busy`]) in the file it names to each
//!   SP1 worker ([`BUSY_FILE_ENV`]); the worker starts no server in the background while the marker
//!   is there, and starts the deferred one when it is gone.
//! - **A server start the SP1 worker began just before such a proof** is still growing when the
//!   dispatcher admits it: its pages are not yet missing from the free figure. So the worker keeps a
//!   **starting** marker ([`Kind::Starting`], beside its ZS3d state file: [`starting_file`]) from the
//!   start of a background server start until it has ended, with the footprint the server grows to;
//!   the dispatcher counts what is still to come as taken, and as given back if it recycles that
//!   worker.
//! - **An SP1 proof's guest** (ZS13b, owner option (c)): the dispatcher charges an SP1 proof on a
//!   Mac its guest's memory on top of ZS3's table figure (the claim-time measurement, else the 4 GiB
//!   Mac measurement cap), because the guest's pages live in the server during the proof. So that
//!   the worker's choice of its server's setting counts them too (`2^27`, or a pause, when they keep
//!   `2^28` out), the dispatcher keeps a **guest** marker ([`Kind::Guest`], beside the worker's
//!   state file: [`guest_file`]) from just before it sends the `Prove` until the proof ends.
//!
//! Both are one-line files, replaced whole (write, then rename) and read failing open: no file, a
//! malformed one, a stale one, or one whose writer is not what the marker says, means no marker.
//!
//! **Shared.** The SP1 worker (`zkminer-prove-sp1`) compiles this file into itself with `#[path]`,
//! as it does `sp1_metal_sizing.rs` and `sp1_metal_adapt.rs`, so it uses `std` only, and every item
//! is used by both sides (the worker has no dead-code allowance).

use std::path::{Path, PathBuf};
use std::time::Duration;

/// The busy marker's path, which the dispatcher hands each SP1 worker it spawns on a Mac.
pub const BUSY_FILE_ENV: &str = "ZKMINER_METAL_BUSY_FILE";

/// The first word of a marker line, with the format's version.
const MAGIC: &str = "zkminer-metal-coexist/1";

/// The starting marker's file name: the SP1 worker's state file name plus this.
const STARTING_SUFFIX: &str = ".starting";

/// The refused marker's file name: the SP1 worker's state file name plus this.
const REFUSED_SUFFIX: &str = ".refused";

/// The guest marker's file name: the SP1 worker's state file name plus this.
const GUEST_SUFFIX: &str = ".guest";

/// A busy marker older than this is not believed. The dispatcher removes it when the RISC Zero work
/// ends (the marker's guard is dropped on every path); this only bounds what a dispatcher killed
/// before it could remove it leaves behind, beyond the parent check below. Longer than the longest
/// work it covers: a proof's watchdog (30 min) and a Metal benchmark suite.
pub const BUSY_STALE_AFTER: Duration = Duration::from_secs(4 * 3600);

/// A starting marker older than this is not believed: a background server start takes 4-5 s warm
/// and 20-31.5 s with a cold shader cache (ZS9, V8), and the worker removes the marker when it ends.
pub const STARTING_STALE_AFTER: Duration = Duration::from_secs(180);

/// A refused marker older than this is not believed: the dispatcher reads it as soon as the
/// refusal it goes with arrives (the worker writes it just before it sends that refusal).
pub const REFUSED_STALE_AFTER: Duration = Duration::from_secs(600);

/// A guest marker older than this is not believed: the dispatcher removes it when the proof ends;
/// this only bounds what a dispatcher killed before it could remove it leaves behind, beyond the
/// parent check. As long as the busy marker's: longer than a proof's watchdog.
pub const GUEST_STALE_AFTER: Duration = BUSY_STALE_AFTER;

/// Which marker a line is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Written by the dispatcher while RISC Zero work holds the Apple GPU. `pid` is the
    /// dispatcher's; `bytes` the host memory that work reserved; `what` its slot key.
    Busy,
    /// Written by the SP1 worker while it starts a server in the background. `pid` is the worker's;
    /// `bytes` the footprint the started server grows to; `what` why it starts.
    Starting,
    /// Written by the SP1 worker just before it refuses a `Prove` because it is paused for memory
    /// (fix round 1). `pid` is the worker's; `bytes` 0; `what` the refused request's id. The
    /// dispatcher turns that refusal into a free wait for memory only with this marker, so a proof
    /// that ran and failed is never mistaken for one (a pause written after its error was sent).
    Refused,
    /// Written by the dispatcher just before it sends an SP1 `Prove` on a Mac (ZS13b), removed when
    /// the proof ends. `pid` is the dispatcher's; `bytes` the proof's guest memory (its measurement,
    /// else the 4 GiB Mac measurement cap); `what` the slot key, and whether the proof was admitted
    /// at `2^27`'s charge ([`GUEST_AT_2P27`]).
    Guest,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Busy => "busy",
            Kind::Starting => "starting",
            Kind::Refused => "refused",
            Kind::Guest => "guest",
        }
    }

    fn from_name(name: &str) -> Option<Kind> {
        match name {
            "busy" => Some(Kind::Busy),
            "starting" => Some(Kind::Starting),
            "refused" => Some(Kind::Refused),
            "guest" => Some(Kind::Guest),
            _ => None,
        }
    }

    fn stale_after(self) -> Duration {
        match self {
            Kind::Busy => BUSY_STALE_AFTER,
            Kind::Starting => STARTING_STALE_AFTER,
            Kind::Refused => REFUSED_STALE_AFTER,
            Kind::Guest => GUEST_STALE_AFTER,
        }
    }
}

/// One marker line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marker {
    pub kind: Kind,
    /// The process that wrote it (see [`Kind`]).
    pub pid: u32,
    /// When it was written (Unix seconds).
    pub at: u64,
    /// See [`Kind`].
    pub bytes: u64,
    /// One line of free text, last on the line.
    pub what: String,
}

impl Marker {
    /// The line (newline-terminated).
    pub fn to_line(&self) -> String {
        let what: String = self
            .what
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        format!(
            "{MAGIC} kind={} pid={} at={} bytes={} what={what}\n",
            self.kind.name(),
            self.pid,
            self.at,
            self.bytes
        )
    }

    /// A line written by [`Marker::to_line`]; `None` for anything else.
    pub fn parse(line: &str) -> Option<Marker> {
        let line = line.trim_end_matches(['\n', '\r']);
        let rest = line.strip_prefix(MAGIC)?.strip_prefix(' ')?;
        let (fields, what) = rest.split_once(" what=").unwrap_or((rest, ""));
        let (mut kind, mut pid, mut at, mut bytes) = (None, None, None, None);
        for field in fields.split(' ') {
            let (k, v) = field.split_once('=')?;
            match k {
                "kind" => kind = Some(Kind::from_name(v)?),
                "pid" => pid = Some(v.parse().ok()?),
                "at" => at = Some(v.parse().ok()?),
                "bytes" => bytes = Some(v.parse().ok()?),
                _ => return None,
            }
        }
        let m = Marker {
            kind: kind?,
            pid: pid?,
            at: at?,
            bytes: bytes?,
            what: what.to_string(),
        };
        (m.pid > 0 && m.at > 0).then_some(m)
    }

    /// Written within its kind's stale time of `now` (Unix time), and not after it (a clock step
    /// back of more than a minute makes it stale too).
    pub fn is_fresh(&self, now: Duration) -> bool {
        let now = now.as_secs();
        self.at <= now.saturating_add(60)
            && now.saturating_sub(self.at) <= self.kind.stale_after().as_secs()
    }
}

/// The SP1 worker's starting marker, beside its ZS3d state file (`ZKMINER_SP1_METAL_STATE_FILE`).
pub fn starting_file(state_file: &Path) -> PathBuf {
    let mut name = state_file.as_os_str().to_os_string();
    name.push(STARTING_SUFFIX);
    PathBuf::from(name)
}

/// The SP1 worker's refused marker, beside its ZS3d state file.
pub fn refused_file(state_file: &Path) -> PathBuf {
    let mut name = state_file.as_os_str().to_os_string();
    name.push(REFUSED_SUFFIX);
    PathBuf::from(name)
}

/// The guest marker of the SP1 worker whose ZS3d state file is `state_file` (ZS13b).
pub fn guest_file(state_file: &Path) -> PathBuf {
    let mut name = state_file.as_os_str().to_os_string();
    name.push(GUEST_SUFFIX);
    PathBuf::from(name)
}

/// The end of a guest marker's `what` (after the slot key) when the dispatcher admitted the proof
/// at `2^27`'s charge because its `2^28` charge with the guest did not fit (ZS13b fix round 1). The
/// worker then caps that proof's server to `2^27` ([`guest_admitted_at_2p27`]), so the server's
/// peak stays under the charge the dispatcher reserved even when the worker reads more memory free
/// than the dispatcher did.
pub const GUEST_AT_2P27: &str = " admitted=2^27";

/// Whether a guest marker's `what` (the slot key, then [`GUEST_AT_2P27`] or nothing) says the proof was admitted at `2^27`'s charge.
pub fn guest_admitted_at_2p27(what: &str) -> bool {
    what.ends_with(GUEST_AT_2P27)
}

/// Unix time now (0 if the clock is before 1970).
pub fn now_unix() -> Duration {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
}

/// Replace `path` with `marker` whole: written to a temporary file beside it, then renamed, so a
/// reader sees the old line or the new one, never part of one.
///
/// The temporary file is created new (`O_CREAT | O_EXCL`, owner-only on Unix), never opened through
/// whatever already has its name: `O_EXCL` does not follow a symlink, so one planted at that
/// predictable name in a shared temporary directory (`/tmp`, when `TMPDIR` is unset) makes the
/// write fail instead of writing through it (fix round 1). A leftover of our own (a crash between
/// the write and the rename) is removed first; removing a symlink removes the link only. The rename
/// replaces `path` itself, a symlink there included, without following it.
pub fn write(path: &Path, marker: &Marker) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(format!(".{}.tmp", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let _ = std::fs::remove_file(&tmp);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let written = options
        .open(&tmp)
        .and_then(|mut f| f.write_all(marker.to_line().as_bytes()));
    written
        .and_then(|()| std::fs::rename(&tmp, path))
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })
}

/// The marker in `path` if it is one of `kind` and fresh at `now`; `None` for no file, another
/// kind, a stale or malformed line, or anything that is not a small regular file.
pub fn read(path: &Path, kind: Kind, now: Duration) -> Option<Marker> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > 4096 {
        return None;
    }
    let m = Marker::parse(&std::fs::read_to_string(path).ok()?)?;
    (m.kind == kind && m.is_fresh(now)).then_some(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marker(kind: Kind, at: u64) -> Marker {
        Marker {
            kind,
            pid: 4242,
            at,
            bytes: 9 << 30,
            what: "risc0:metal:0".into(),
        }
    }

    #[test]
    fn a_marker_reads_back_and_nothing_else_parses() {
        for kind in [Kind::Busy, Kind::Starting, Kind::Refused, Kind::Guest] {
            let m = marker(kind, 1_000_000);
            assert_eq!(Marker::parse(&m.to_line()), Some(m.clone()));
        }
        // Control characters in the text cannot start another line.
        let mut m = marker(Kind::Starting, 1_000_000);
        m.what = "after\nthe handshake".into();
        let line = m.to_line();
        assert_eq!(line.matches('\n').count(), 1);
        assert_eq!(Marker::parse(&line).unwrap().what, "after the handshake");
        for bad in [
            "",
            "garbage",
            "zkminer-metal-coexist/1",
            "zkminer-metal-coexist/2 kind=busy pid=1 at=1 bytes=1 what=x",
            "zkminer-metal-coexist/1 kind=idle pid=1 at=1 bytes=1 what=x",
            "zkminer-metal-coexist/1 kind=busy pid=0 at=1 bytes=1 what=x",
            "zkminer-metal-coexist/1 kind=busy pid=1 at=0 bytes=1 what=x",
            "zkminer-metal-coexist/1 kind=busy pid=1 at=1 what=x",
            "zkminer-metal-coexist/1 kind=busy pid=1 at=1 bytes=-1 what=x",
            "zkminer-metal-coexist/1 kind=busy pid=1 at=1 bytes=1 extra=1 what=x",
            // A ZS3d state record is not a marker.
            "zkminer-sp1-metal-state/1 level=paused pid=1 at=1 changed=1 dropped=1 risen=0 \
             backoff=0 reason=x",
        ] {
            assert_eq!(Marker::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn each_kind_goes_stale_after_its_own_time() {
        let now = Duration::from_secs(10_000_000);
        let busy = marker(Kind::Busy, now.as_secs() - BUSY_STALE_AFTER.as_secs());
        assert!(busy.is_fresh(now));
        assert!(!busy.is_fresh(now + Duration::from_secs(1)));
        let starting = marker(Kind::Starting, now.as_secs() - 100);
        assert!(starting.is_fresh(now));
        assert!(!starting.is_fresh(now + STARTING_STALE_AFTER));
        // ZS13b: a guest marker lives as long as a busy one (a proof).
        let guest = marker(Kind::Guest, now.as_secs() - GUEST_STALE_AFTER.as_secs());
        assert!(guest.is_fresh(now));
        assert!(!guest.is_fresh(now + Duration::from_secs(1)));
        // Written "in the future" by more than a minute: a clock stepped back.
        assert!(!marker(Kind::Busy, now.as_secs() + 61).is_fresh(now));
        assert!(marker(Kind::Busy, now.as_secs() + 60).is_fresh(now));
    }

    #[test]
    fn a_marker_file_is_replaced_whole_and_read_failing_open() {
        let dir = std::env::temp_dir().join(format!("zkminer-zs11-coexist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let state = dir.join("zkminer-sp1-metal-7-metal_0.state");
        let path = starting_file(&state);
        assert_eq!(
            path.file_name().unwrap().to_str().unwrap(),
            "zkminer-sp1-metal-7-metal_0.state.starting"
        );
        assert_eq!(
            guest_file(&state).file_name().unwrap().to_str().unwrap(),
            "zkminer-sp1-metal-7-metal_0.state.guest"
        );
        // Fix round 1: the setting the dispatcher admitted the proof at rides in `what`, and
        // survives the line.
        for at_2p27 in [false, true] {
            let what = format!("sp1:metal:0{}", if at_2p27 { GUEST_AT_2P27 } else { "" });
            assert_eq!(guest_admitted_at_2p27(&what), at_2p27, "{what}");
            let m = Marker {
                what,
                ..marker(Kind::Guest, 1_000_000)
            };
            let back = Marker::parse(&m.to_line()).unwrap();
            assert_eq!(guest_admitted_at_2p27(&back.what), at_2p27);
        }
        assert!(!guest_admitted_at_2p27("sp1:metal:0"));
        let now = now_unix();
        assert_eq!(read(&path, Kind::Starting, now), None, "no file");
        let m = marker(Kind::Starting, now.as_secs());
        write(&path, &m).unwrap();
        assert_eq!(read(&path, Kind::Starting, now), Some(m));
        // Another kind is not this one.
        assert_eq!(read(&path, Kind::Busy, now), None);
        // Replaced, with no temporary file left behind.
        let m2 = marker(Kind::Busy, now.as_secs());
        write(&path, &m2).unwrap();
        assert_eq!(read(&path, Kind::Busy, now), Some(m2));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        // Stale, malformed, too large, a directory, a symlink: no marker.
        write(&path, &marker(Kind::Busy, 1)).unwrap();
        assert_eq!(read(&path, Kind::Busy, now), None);
        std::fs::write(&path, "garbage\n").unwrap();
        assert_eq!(read(&path, Kind::Busy, now), None);
        std::fs::write(&path, "x".repeat(5000)).unwrap();
        assert_eq!(read(&path, Kind::Busy, now), None);
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert_eq!(read(&path, Kind::Busy, now), None);
        std::fs::remove_dir(&path).unwrap();
        #[cfg(unix)]
        {
            let real = dir.join("real");
            write(&real, &marker(Kind::Busy, now.as_secs())).unwrap();
            std::os::unix::fs::symlink(&real, &path).unwrap();
            assert_eq!(read(&path, Kind::Busy, now), None);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Fix round 1: the temporary file is never written through a symlink planted at its name.
    #[cfg(unix)]
    #[test]
    fn a_marker_is_never_written_through_a_planted_symlink() {
        let dir = std::env::temp_dir().join(format!("zkminer-zs11-plant-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim");
        std::fs::write(&victim, "keep\n").unwrap();
        let path = dir.join("zkminer-metal-busy-7-metal_0.marker");
        let tmp = dir.join(format!(
            "zkminer-metal-busy-7-metal_0.marker.{}.tmp",
            std::process::id()
        ));
        std::os::unix::fs::symlink(&victim, &tmp).unwrap();
        let now = now_unix();
        write(&path, &marker(Kind::Busy, now.as_secs())).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep\n");
        assert!(read(&path, Kind::Busy, now).is_some());
        assert!(
            std::fs::symlink_metadata(&tmp).is_err(),
            "no temporary left"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
