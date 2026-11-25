//! The dispatcher's side of SP1 on Metal's runtime adaptation (SP1 Metal port, item ZS3d): where
//! each SP1 worker it spawns on a Mac writes its level ([`crate::sp1_metal_adapt::Record`]), and
//! whether one of them is paused, so that no SP1 job is claimed while the worker would refuse it.
//!
//! The file is per dispatcher process and per slot, in the user's temporary directory (on macOS a
//! per-user `0700` directory under `/var/folders`): `zkminer-sp1-metal-<dispatcher pid>-<slot>.state`.
//! The worker replaces it whole (write, then rename) at every change and at least every
//! [`crate::sp1_metal_adapt::HEARTBEAT`]; a record older than
//! [`crate::sp1_metal_adapt::STALE_AFTER`] is not believed (the worker is gone or hung), so a
//! stale file never stops claims, and neither does one whose writer has exited (a worker ended by
//! the dispatcher, recycled or reclaimed, leaves its record for a respawn in the slot to inherit,
//! but claims do not wait for it). Reading it fails open: no file, or one that does not parse,
//! claims as before.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::sp1_metal_adapt::{Level, Record};

/// The state file of the SP1 worker in slot `slot` of the dispatcher `dispatcher_pid`.
pub fn state_file(dir: &Path, dispatcher_pid: u32, slot: &str) -> PathBuf {
    let slot: String = slot
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    dir.join(format!("{}{slot}.state", prefix(dispatcher_pid)))
}

fn prefix(dispatcher_pid: u32) -> String {
    format!("zkminer-sp1-metal-{dispatcher_pid}-")
}

/// Why an SP1 worker of `dispatcher_pid` is paused, if a fresh record in `dir` says one is (at
/// `now`, Unix time).
pub fn paused(dir: &Path, dispatcher_pid: u32, now: Duration) -> Option<String> {
    let prefix = prefix(dispatcher_pid);
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.starts_with(&prefix) || !name.ends_with(".state") {
            continue;
        }
        // Small: one line. A larger file is not one of ours.
        if entry
            .metadata()
            .map_or(true, |m| !m.is_file() || m.len() > 4096)
        {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(entry.path()) else {
            continue;
        };
        if let Some(r) = Record::parse(&text) {
            if r.level == Level::Paused && r.is_fresh(now) && alive(r.pid) {
                return Some(format!("SP1 worker {} is paused: {}", r.pid, r.reason));
            }
        }
    }
    None
}

/// Whether process `pid` exists (a signal-0 probe; `EPERM` means it exists). Elsewhere than Unix
/// always true: nothing there writes a record.
#[cfg(unix)]
fn alive(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if pid <= 0 {
        return false;
    }
    // SAFETY: signal 0 sends nothing; it only checks that the process exists.
    let rc = unsafe { libc::kill(pid, 0) };
    rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(not(unix))]
fn alive(_pid: u32) -> bool {
    true
}

/// [`paused`] for this dispatcher now, in the temporary directory.
pub fn paused_now() -> Option<String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    paused(&std::env::temp_dir(), std::process::id(), now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sp1_metal_sizing::Setting;

    fn record(level: Level, at: u64) -> Record {
        Record {
            level,
            // A process that exists (this test's): a record's writer must be alive to hold claims.
            pid: std::process::id(),
            at,
            changed: at,
            dropped: at,
            risen: 0,
            backoff: 0,
            reason: "not enough memory".into(),
        }
    }

    #[test]
    fn a_fresh_paused_record_stops_claims_and_nothing_else_does() {
        let dir = std::env::temp_dir().join(format!("zkminer-zs3d-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let now = Duration::from_secs(1_000_000);
        assert_eq!(paused(&dir, 5, now), None);
        let path = state_file(&dir, 5, "sp1:metal/0");
        assert!(path
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .ends_with("sp1_metal_0.state"));
        std::fs::write(
            &path,
            record(Level::Run(Setting::Pow27), 1_000_000).to_line(),
        )
        .unwrap();
        assert_eq!(paused(&dir, 5, now), None);
        std::fs::write(&path, record(Level::Paused, 1_000_000).to_line()).unwrap();
        let why = paused(&dir, 5, now).expect("paused");
        assert!(
            why.contains(&std::process::id().to_string()) && why.contains("not enough memory"),
            "{why}"
        );
        // A record whose writer has exited does not hold claims (a child that has been reaped).
        #[cfg(unix)]
        {
            let mut gone = std::process::Command::new("true").spawn().unwrap();
            let gone_pid = gone.id();
            gone.wait().unwrap();
            let dead = Record {
                pid: gone_pid,
                ..record(Level::Paused, 1_000_000)
            };
            std::fs::write(&path, dead.to_line()).unwrap();
            assert_eq!(paused(&dir, 5, now), None);
            std::fs::write(&path, record(Level::Paused, 1_000_000).to_line()).unwrap();
        }
        // Another dispatcher's file, a stale one and garbage are ignored.
        assert_eq!(paused(&dir, 6, now), None);
        assert_eq!(paused(&dir, 5, now + Duration::from_secs(121)), None);
        std::fs::write(&path, "garbage\n").unwrap();
        assert_eq!(paused(&dir, 5, now), None);
        // No directory: claims as before.
        assert_eq!(paused(&dir.join("absent"), 5, now), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
