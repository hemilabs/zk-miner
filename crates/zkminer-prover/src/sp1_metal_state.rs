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

/// The `slot` part of [`state_file`]'s name for a dispatcher slot key (`sp1:metal:0` ->
/// `metal-0`), as `gpu_env` names it when it spawns the worker; `None` for a key without a GPU tag.
pub fn slot_of_key(key: &str) -> Option<String> {
    let mut parts = key.splitn(3, ':');
    let _backend = parts.next()?;
    let gpu_tag = parts.next()?;
    Some(format!("{gpu_tag}-{}", parts.next().unwrap_or("x")))
}

/// SP1 Metal port ZS11: the busy marker of GPU `gpu` (`metal-0`) of the dispatcher
/// `dispatcher_pid` (`crate::sp1_metal_coexist`). Not a `*.state` file, so [`paused`] never reads
/// it as a worker's record.
pub fn busy_file(dir: &Path, dispatcher_pid: u32, gpu: &str) -> PathBuf {
    let gpu: String = gpu
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    dir.join(format!("zkminer-metal-busy-{dispatcher_pid}-{gpu}.marker"))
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

/// SP1 Metal port ZS11: the record in the state file `path` (one slot's), if it is fresh at `now`
/// (Unix time) and its writer is a live worker of this dispatcher. Fails open like [`paused`]:
/// `None` means "not known".
pub fn record_in(path: &Path, now: Duration) -> Option<Record> {
    fresh_record_in(path, now).filter(|r| alive(r.pid))
}

/// SP1 Metal port ZS13 (G1): the record in the state file `path`, if it is fresh at `now` (Unix
/// time), whether its writer still lives or not: what a worker respawned in the slot would inherit
/// (`sp1_metal_adapt::Adapter::inherit` takes a fresh record from a dead writer too). `None`: no
/// file, a stale one, or one that is not a record.
pub fn fresh_record_in(path: &Path, now: Duration) -> Option<Record> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > 4096 {
        return None;
    }
    let r = Record::parse(&std::fs::read_to_string(path).ok()?)?;
    r.is_fresh(now).then_some(r)
}

/// Whether the record's writer `pid` is a live worker of this dispatcher. On macOS (where the
/// records are written): it exists, is not a zombie (exited and not reaped yet) and is this
/// process's child, so neither a dead worker nor a pid reused by another process holds claims
/// (`sp1_metal_adapt::writer_alive`). Elsewhere on Unix a signal-0 probe (`EPERM` means it
/// exists), and always true off Unix: nothing there writes a record.
#[cfg(target_os = "macos")]
fn alive(pid: u32) -> bool {
    crate::sp1_metal_adapt::writer_alive(pid, std::process::id())
}

#[cfg(all(unix, not(target_os = "macos")))]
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

/// SP1 Metal port ZS11, fix round 1: remove what dispatchers that are gone left in `dir`: their
/// busy markers (`zkminer-metal-busy-<pid>-*.marker`), their SP1 workers' state files
/// (`zkminer-sp1-metal-<pid>-*.state`), starting and refused markers (`*.state.starting`,
/// `*.state.refused`), and the
/// temporary files of either (`*.tmp`), for every `<pid>` that `alive` says is not running. Each
/// reader ignores them already (the pid checks); this only keeps them from piling up in the
/// user's temporary directory. Only small regular files are touched (never a symlink or a
/// directory). Returns how many were removed.
pub fn sweep_dead(dir: &Path, alive: impl Fn(u32) -> bool) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(pid) = dead_candidate_pid(name) else {
            continue;
        };
        if alive(pid) {
            continue;
        }
        let path = entry.path();
        let small_file = std::fs::symlink_metadata(&path)
            .is_ok_and(|m| m.file_type().is_file() && m.len() <= 4096);
        if small_file && std::fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// The dispatcher pid in the name of one of the files [`sweep_dead`] removes, else `None`.
fn dead_candidate_pid(name: &str) -> Option<u32> {
    let (rest, suffixes): (&str, &[&str]) =
        if let Some(rest) = name.strip_prefix("zkminer-metal-busy-") {
            (rest, &[".marker"])
        } else {
            let rest = name.strip_prefix("zkminer-sp1-metal-")?;
            (rest, &[".state", ".state.starting", ".state.refused"])
        };
    let (pid, tail) = rest.split_once('-')?;
    let pid: u32 = pid.parse().ok().filter(|p| *p > 0)?;
    // The SP1 worker's own temporary state file (`<slot>.tmp-<writer pid>`, ZS3d's
    // `write_record`; fix round 2).
    if suffixes.contains(&".state") {
        if let Some((_, writer)) = tail.rsplit_once(".tmp-") {
            if !writer.is_empty() && writer.bytes().all(|b| b.is_ascii_digit()) {
                return Some(pid);
            }
        }
    }
    // `<marker>` or `<marker>.<writer pid>.tmp`.
    let tail = match tail.rsplit_once('.') {
        Some((head, "tmp")) => head.rsplit_once('.').map(|(head, _writer)| head)?,
        _ => tail,
    };
    suffixes.iter().any(|s| tail.ends_with(s)).then_some(pid)
}

/// [`sweep_dead`] in the temporary directory, for the dispatchers that no longer run (a pid that
/// exists, whoever runs it now, keeps its files: the readers' own checks ignore those). Called by
/// every dispatcher on a Mac at the start of `discover_and_spawn`, with SP1 on Metal or not (KS1
/// is off by default below 36 GiB and on chips other than the M5 Max, KS1A and KS1B; the files of
/// a dispatcher that ran with it on are removed all the same).
#[cfg(unix)]
pub fn sweep_dead_now() -> usize {
    sweep_dead(&std::env::temp_dir(), |pid| {
        let Ok(pid) = libc::pid_t::try_from(pid) else {
            return false;
        };
        // SAFETY: signal 0 sends nothing; it only checks that the process exists.
        let rc = unsafe { libc::kill(pid, 0) };
        rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    })
}

/// SP1 Metal port ZS11, fix round 2: remove this dispatcher's own files ([`sweep_dead`]'s set, for
/// this process's pid only) when it closes its pool after its workers have ended (`WorkerPool::
/// close`, the miner's pool only), so a clean exit leaves none behind for the next start's sweep.
/// Returns how many were removed.
#[cfg(unix)]
pub fn remove_own_now() -> usize {
    let me = std::process::id();
    sweep_dead(&std::env::temp_dir(), |pid| pid != me)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sp1_metal_sizing::Setting;

    /// A live writer: a child of this test process (on macOS a record's writer must be the
    /// dispatcher's child, alive and not a zombie, to hold claims). Killed and reaped on drop.
    #[cfg(unix)]
    struct Writer(std::process::Child);

    #[cfg(unix)]
    impl Drop for Writer {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[cfg(unix)]
    fn writer() -> Writer {
        Writer(
            std::process::Command::new("sleep")
                .arg("60")
                .spawn()
                .unwrap(),
        )
    }

    fn record(level: Level, at: u64, pid: u32) -> Record {
        Record {
            level,
            pid,
            at,
            changed: at,
            dropped: at,
            risen: 0,
            backoff: 0,
            reason: "not enough memory".into(),
        }
    }

    /// ZS11: the slot part of a key is `gpu_env`'s, and the busy marker is never a state record.
    #[test]
    fn the_busy_marker_is_named_per_dispatcher_and_gpu_and_is_no_state_record() {
        assert_eq!(slot_of_key("sp1:metal:0").as_deref(), Some("metal-0"));
        assert_eq!(slot_of_key("sp1:metal").as_deref(), Some("metal-x"));
        assert_eq!(slot_of_key("sp1"), None);
        let dir = Path::new("/d");
        let busy = busy_file(dir, 7, "metal-0");
        assert_eq!(busy, Path::new("/d/zkminer-metal-busy-7-metal_0.marker"));
        assert!(!busy.to_str().unwrap().ends_with(".state"));
        assert_ne!(busy_file(dir, 8, "metal-0"), busy);
        // The worker's state file of the same slot, and its starting marker beside it.
        let state = state_file(dir, 7, &slot_of_key("sp1:metal:0").unwrap());
        assert_eq!(state, Path::new("/d/zkminer-sp1-metal-7-metal_0.state"));
        let starting = crate::sp1_metal_coexist::starting_file(&state);
        assert!(!starting.to_str().unwrap().ends_with(".state"));
    }

    #[test]
    fn a_fresh_paused_record_stops_claims_and_nothing_else_does() {
        let dir = std::env::temp_dir().join(format!("zkminer-zs3d-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let now = Duration::from_secs(1_000_000);
        #[cfg(unix)]
        let live = writer();
        #[cfg(unix)]
        let pid = live.0.id();
        // Off Unix every writer counts as alive.
        #[cfg(not(unix))]
        let pid = std::process::id();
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
            record(Level::Run(Setting::Pow27), 1_000_000, pid).to_line(),
        )
        .unwrap();
        assert_eq!(paused(&dir, 5, now), None);
        std::fs::write(&path, record(Level::Paused, 1_000_000, pid).to_line()).unwrap();
        let why = paused(&dir, 5, now).expect("paused");
        assert!(
            why.contains(&pid.to_string()) && why.contains("not enough memory"),
            "{why}"
        );
        // A record whose writer has exited does not hold claims (a child that has been reaped).
        #[cfg(unix)]
        {
            let mut gone = std::process::Command::new("true").spawn().unwrap();
            let gone_pid = gone.id();
            gone.wait().unwrap();
            let dead = record(Level::Paused, 1_000_000, gone_pid);
            std::fs::write(&path, dead.to_line()).unwrap();
            assert_eq!(paused(&dir, 5, now), None);
            std::fs::write(&path, record(Level::Paused, 1_000_000, pid).to_line()).unwrap();
        }
        // Fix round 2, on macOS: a writer that has exited but is not reaped yet (a zombie), and a
        // live process that is not this dispatcher's child (a reused pid), hold no claims either.
        #[cfg(target_os = "macos")]
        {
            let mut zombie = std::process::Command::new("true").spawn().unwrap();
            let zpid = zombie.id();
            std::thread::sleep(Duration::from_millis(500));
            std::fs::write(&path, record(Level::Paused, 1_000_000, zpid).to_line()).unwrap();
            assert_eq!(paused(&dir, 5, now), None);
            zombie.wait().unwrap();
            // launchd (pid 1) exists and is nobody's child here.
            std::fs::write(&path, record(Level::Paused, 1_000_000, 1).to_line()).unwrap();
            assert_eq!(paused(&dir, 5, now), None);
            std::fs::write(&path, record(Level::Paused, 1_000_000, pid).to_line()).unwrap();
            assert!(paused(&dir, 5, now).is_some());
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

    /// Fix round 1: only the files of dispatchers that are gone are swept, and only ours.
    #[test]
    fn the_sweep_removes_only_dead_dispatchers_files() {
        let dir = std::env::temp_dir().join(format!("zkminer-zs11-sweep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dead = [
            "zkminer-metal-busy-11-metal_0.marker",
            "zkminer-metal-busy-11-metal_0.marker.99.tmp",
            "zkminer-sp1-metal-11-metal_0.state",
            "zkminer-sp1-metal-11-metal_0.state.starting",
            "zkminer-sp1-metal-11-metal_0.state.starting.98.tmp",
            "zkminer-sp1-metal-11-metal_0.state.refused",
            "zkminer-sp1-metal-11-metal_0.tmp-4321",
        ];
        let kept = [
            "zkminer-metal-busy-22-metal_0.marker",
            "zkminer-sp1-metal-22-metal_0.state",
            "zkminer-sp1-metal-22-metal_0.state.starting",
            "zkminer-sp1-metal-11-metal_0.log",
            "zkminer-sp1-metal-11-metal_0.tmp-",
            "zkminer-sp1-metal-11-metal_0.tmp-x1",
            "zkminer-other-11.state",
            "unrelated",
        ];
        for name in dead.iter().chain(kept.iter()) {
            std::fs::write(dir.join(name), "x\n").unwrap();
        }
        // A directory with a dead pid's name is not touched.
        std::fs::create_dir(dir.join("zkminer-sp1-metal-11-x.state")).unwrap();
        assert_eq!(sweep_dead(&dir, |pid| pid == 22), dead.len());
        for name in dead {
            assert!(!dir.join(name).exists(), "{name}");
        }
        for name in kept {
            assert!(dir.join(name).exists(), "{name}");
        }
        assert!(dir.join("zkminer-sp1-metal-11-x.state").is_dir());
        assert_eq!(sweep_dead(&dir.join("absent"), |_| false), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
