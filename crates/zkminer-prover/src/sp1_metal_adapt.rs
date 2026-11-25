//! SP1 on Metal: runtime adaptation of the server's settings to the memory available (SP1 Metal
//! port, item ZS3d; sp1-gpu `docs/metal-port/PLAN.md` W4, owner tier-selection decision of
//! 2026-11-24).
//!
//! ZS3 chooses `2^28` or `2^27` when the SP1 worker starts `sp1-gpu-server-metal`
//! ([`crate::sp1_metal_sizing::choose`]). The server reads its setting once, at Setup, so a running
//! server cannot change it: a switch is a planned server restart between proofs. This module is the
//! pure state machine that decides **when** to switch, from periodic readings of the Mac
//! ([`Sample`]: the same [`HostMemory`] reading ZS3 chooses from, which counts the worker group's
//! own footprint, plus macOS's memory-pressure level):
//!
//! - **Downshift fast.** When the running level ([`Level`]) no longer fits (its
//!   [`sizing::misfit`] with no margin) on [`Config::down_samples`] consecutive samples, or on one
//!   sample at critical memory pressure, the level drops to what fits now: `2^28` to `2^27`, or
//!   to [`Level::Paused`] (no SP1 job is taken; the server is ended so its memory is given back)
//!   when neither does.
//! - **Upshift slowly.** `2^27` rises to `2^28` only after `2^28` has fitted with
//!   [`Config::margin`] on condition 1 on **every** sample for [`Config::up_hold`], at normal
//!   pressure, and at least [`Config::dwell`] after the last change. A pause ends (to the smallest
//!   setting that fitted over the window) after [`Config::resume_hold`] likewise.
//! - **No flapping.** A drop within [`Config::flap_window`] of a rise doubles both holds (up to
//!   2^[`Config::max_backoff`] times), and the doubling decays by one step per quiet flap window.
//! - **Beside RISC Zero.** A rise is judged with the RISC Zero workers charged at the most they
//!   held over [`Config::risc0_horizon`], not only now: SP1 never rises into memory that a RISC
//!   Zero worker has used recently and is likely to need again, so the two backends do not take
//!   turns pushing each other out. A drop is judged on the reading as it is.
//!
//! The worker (`zkminer-prove-sp1`, `metal_tier`) feeds it, applies its level as a cap on ZS3's
//! start-time choice, restarts the server between jobs when the level and the running setting
//! differ, and writes the level to a state file ([`Record`]) that the dispatcher reads before it
//! claims an SP1 job (it claims none while the worker is paused) and that a respawned worker in the
//! same slot inherits (so a respawn does not undo a recent drop).
//!
//! **Shared.** The SP1 worker compiles this file into itself with `#[path]`, as it does
//! `sp1_metal_sizing.rs`, so it uses `std` only, and every non-test item is used by that worker.

use std::collections::VecDeque;
use std::time::Duration;

use crate::sp1_metal_sizing::{self as sizing, HostMemory, Setting};

/// `off` (or `0`, `false`, `no`) turns the adaptation off: the setting chosen at each server start
/// (ZS3) stays for that server's life, as before ZS3d. On by default.
pub const ADAPT_ENV: &str = "ZKMINER_SP1_METAL_ADAPT";

/// The state file the dispatcher hands each SP1 worker it spawns on a Mac ([`Record`]).
pub const STATE_FILE_ENV: &str = "ZKMINER_SP1_METAL_STATE_FILE";

/// A record older than this is not believed: neither by the dispatcher (the worker is gone, or
/// hung) nor by a respawned worker inheriting it. The worker rewrites its record at least every
/// [`HEARTBEAT`].
pub const STALE_AFTER: Duration = Duration::from_secs(120);

/// How often the worker rewrites its record when nothing changes.
pub const HEARTBEAT: Duration = Duration::from_secs(30);

/// The first word of a record line, with the format's version.
const RECORD_MAGIC: &str = "zkminer-sp1-metal-state/1";

/// The level the adaptation holds the worker at: the largest setting a server start may use, or
/// paused. Ordered: `Paused < Run(2^27) < Run(2^28)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Neither setting fits: no SP1 job is taken and no server runs.
    Paused,
    /// Server starts use at most this setting.
    Run(Setting),
}

impl Level {
    /// The name in logs and in the [`Record`]: `paused`, `2^27`, `2^28`.
    pub fn name(self) -> &'static str {
        match self {
            Level::Paused => "paused",
            Level::Run(s) => s.selector(),
        }
    }

    fn from_name(name: &str) -> Option<Level> {
        match name {
            "paused" => Some(Level::Paused),
            other => Setting::from_operator(Some(other))
                .ok()
                .flatten()
                .map(Level::Run),
        }
    }
}

/// macOS's memory-pressure level (`kern.memorystatus_vm_pressure_level`: 1 normal, 2 warning, 4
/// critical).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Pressure {
    #[default]
    Normal,
    Warning,
    Critical,
}

impl Pressure {
    /// From the sysctl's value; anything unknown reads as normal (the memory figures still decide).
    pub fn from_sysctl(value: u64) -> Pressure {
        match value {
            2 => Pressure::Warning,
            4 => Pressure::Critical,
            _ => Pressure::Normal,
        }
    }
}

/// One reading for [`Adapter::observe`].
#[derive(Debug, Clone, Copy)]
pub struct Sample {
    /// When it was taken (any monotonic clock the caller keeps; the worker uses Unix time).
    pub at: Duration,
    /// The Mac's memory (`None` when it could not be read: the sample then decides nothing).
    pub memory: Option<HostMemory>,
    pub pressure: Pressure,
}

/// The adaptation's knobs. [`Config::DEFAULT`] unless the environment sets them
/// ([`Config::from_lookup`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// How often the worker samples (it also samples at once when the pressure level changes).
    pub sample: Duration,
    /// Consecutive samples on which the running level does not fit before it drops.
    pub down_samples: u32,
    /// How long 2^28 must fit with [`Config::margin`] on every sample before 2^27 rises to it.
    pub up_hold: Duration,
    /// How long a setting must fit with [`Config::margin`] before a pause ends.
    pub resume_hold: Duration,
    /// The least time from any change to a rise to 2^28.
    pub dwell: Duration,
    /// The extra free memory condition 1 must show for a rise or a resume (hysteresis).
    pub margin: u64,
    /// How far back a rise looks at what the RISC Zero workers held.
    pub risc0_horizon: Duration,
    /// A drop this soon after a rise doubles the holds; each such window without a drop halves
    /// them again.
    pub flap_window: Duration,
    /// The holds are at most `2^max_backoff` times their base.
    pub max_backoff: u32,
    /// For this long after a server start the samples neither count towards a drop nor towards a
    /// rise: a starting server's footprint and the memory macOS spends beside it (its pipeline
    /// states, file-backed pages) move by about a GiB for a few seconds (ZS3d E2E), which would
    /// otherwise read as a shortage right after a downshift.
    pub settle: Duration,
}

/// The variables [`Config::from_lookup`] reads, with the field each sets: seconds, except the
/// margin (a byte count, `1G` style) and the sample count.
pub const CONFIG_ENVS: [(&str, &str); 9] = [
    ("ZKMINER_SP1_METAL_ADAPT_SAMPLE_SECS", "sample"),
    ("ZKMINER_SP1_METAL_ADAPT_DOWN_SAMPLES", "down_samples"),
    ("ZKMINER_SP1_METAL_ADAPT_UP_SECS", "up_hold"),
    ("ZKMINER_SP1_METAL_ADAPT_RESUME_SECS", "resume_hold"),
    ("ZKMINER_SP1_METAL_ADAPT_DWELL_SECS", "dwell"),
    ("ZKMINER_SP1_METAL_ADAPT_MARGIN", "margin"),
    ("ZKMINER_SP1_METAL_ADAPT_RISC0_SECS", "risc0_horizon"),
    ("ZKMINER_SP1_METAL_ADAPT_FLAP_SECS", "flap_window"),
    ("ZKMINER_SP1_METAL_ADAPT_SETTLE_SECS", "settle"),
];

impl Config {
    /// Downshift after 3 samples (15 s), upshift after 5 minutes at 1 GiB of margin and 10 minutes
    /// after any change, resume after 1 minute; RISC Zero looked back on for 30 minutes; 30 s of
    /// settling after each server start.
    pub const DEFAULT: Config = Config {
        sample: Duration::from_secs(5),
        down_samples: 3,
        up_hold: Duration::from_secs(300),
        resume_hold: Duration::from_secs(60),
        dwell: Duration::from_secs(600),
        margin: sizing::GIB,
        risc0_horizon: Duration::from_secs(1800),
        flap_window: Duration::from_secs(1800),
        max_backoff: 4,
        settle: Duration::from_secs(30),
    };

    /// [`Config::DEFAULT`] with what `get` returns for [`CONFIG_ENVS`] (the worker passes the
    /// environment), and a warning for each value that does not parse (the default is kept).
    /// A sample interval of 0 or a down count of 0 is taken as 1.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> (Config, Vec<String>) {
        let mut cfg = Config::DEFAULT;
        let mut warnings = Vec::new();
        for (name, field) in CONFIG_ENVS {
            let Some(text) = get(name) else { continue };
            let secs = || text.trim().parse::<u64>().ok();
            let ok = match field {
                "margin" => {
                    // 0 is a valid margin, which `parse_bytes` reads as malformed.
                    let m = if text.trim() == "0" {
                        Some(0)
                    } else {
                        sizing::parse_bytes(&text)
                    };
                    m.map(|m| cfg.margin = m).is_some()
                }
                "down_samples" => secs().map(|n| cfg.down_samples = n.max(1) as u32).is_some(),
                _ => match secs() {
                    Some(n) => {
                        let d = Duration::from_secs(n);
                        match field {
                            "sample" => cfg.sample = d.max(Duration::from_secs(1)),
                            "up_hold" => cfg.up_hold = d,
                            "resume_hold" => cfg.resume_hold = d,
                            "dwell" => cfg.dwell = d,
                            "risc0_horizon" => cfg.risc0_horizon = d,
                            "settle" => cfg.settle = d,
                            _ => cfg.flap_window = d,
                        }
                        true
                    }
                    None => false,
                },
            };
            if !ok {
                warnings.push(format!(
                    "{name}={text:?} is not a valid {field}; the default is kept"
                ));
            }
        }
        (cfg, warnings)
    }
}

/// Whether [`ADAPT_ENV`]'s value leaves the adaptation on (unset, empty, `on`, `1`, `true`,
/// `yes`; anything else but `off`/`0`/`false`/`no` is on too, with the second value a warning).
pub fn enabled_of(value: Option<&str>) -> (bool, Option<String>) {
    let Some(v) = value else { return (true, None) };
    match v.trim().to_ascii_lowercase().as_str() {
        "" | "on" | "1" | "true" | "yes" => (true, None),
        "off" | "0" | "false" | "no" => (false, None),
        _ => (
            true,
            Some(format!(
                "{ADAPT_ENV}={v:?} is not on (on, 1, true, yes) or off (off, 0, false, no): adapting"
            )),
        ),
    }
}

/// A change of level [`Adapter::observe`] decided (or a start recorded).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub from: Option<Level>,
    pub to: Level,
    /// Why, with the figures.
    pub reason: String,
}

impl Change {
    /// Whether this lowers the level (a downshift or a pause).
    pub fn is_drop(&self) -> bool {
        self.from.is_some_and(|f| self.to < f)
    }
}

/// The runtime adaptation's state (see the module documentation).
#[derive(Debug, Clone)]
pub struct Adapter {
    cfg: Config,
    level: Option<Level>,
    /// Consecutive samples on which the level did not fit.
    bad: u32,
    /// The start of the current run of samples on which the next level up fitted with the margin,
    /// and the smallest setting that fitted over it (for a resume).
    good_since: Option<Duration>,
    good_floor: Option<Setting>,
    last_change: Option<Duration>,
    last_rise: Option<Duration>,
    last_drop: Option<Duration>,
    /// The last server start ([`Adapter::started`]), for [`Config::settle`].
    last_start: Option<Duration>,
    backoff: u32,
    /// What the RISC Zero workers held at each sample within the horizon.
    risc0: VecDeque<(Duration, u64)>,
}

impl Adapter {
    pub fn new(cfg: Config) -> Adapter {
        Adapter {
            cfg,
            level: None,
            bad: 0,
            good_since: None,
            good_floor: None,
            last_change: None,
            last_rise: None,
            last_drop: None,
            last_start: None,
            backoff: 0,
            risc0: VecDeque::new(),
        }
    }

    /// The level now: `None` until the first server start (or an inherited [`Record`]).
    pub fn level(&self) -> Option<Level> {
        self.level
    }

    /// The setting a server start may use, given the one ZS3's rule chose (`rule`): at most the
    /// level's. `None` when paused (the start is refused).
    pub fn cap(&self, rule: Setting) -> Option<Setting> {
        match self.level {
            None => Some(rule),
            Some(Level::Paused) => None,
            Some(Level::Run(cap)) => Some(rule.min(cap)),
        }
    }

    /// The doubling step at `at`, after its decay (one step per quiet flap window since the last
    /// drop).
    fn backoff_at(&self, at: Duration) -> u32 {
        let Some(last_drop) = self.last_drop else {
            return 0;
        };
        let quiet = at.saturating_sub(last_drop);
        let windows = quiet.as_secs() / self.cfg.flap_window.as_secs().max(1);
        self.backoff
            .saturating_sub(u32::try_from(windows).unwrap_or(u32::MAX))
    }

    /// The upshift hold now, with the backoff.
    pub fn up_hold(&self, at: Duration) -> Duration {
        self.cfg.up_hold.saturating_mul(1 << self.backoff_at(at))
    }

    /// The resume hold now, with the backoff.
    pub fn resume_hold(&self, at: Duration) -> Duration {
        self.cfg
            .resume_hold
            .saturating_mul(1 << self.backoff_at(at))
    }

    fn set_level(&mut self, at: Duration, to: Level, reason: String) -> Change {
        let from = self.level;
        if let Some(f) = from {
            if to < f {
                let flapped = self
                    .last_rise
                    .is_some_and(|r| at.saturating_sub(r) < self.cfg.flap_window);
                self.backoff = (self.backoff_at(at) + u32::from(flapped)).min(self.cfg.max_backoff);
                self.last_drop = Some(at);
            } else if to > f {
                self.last_rise = Some(at);
            }
        }
        self.level = Some(to);
        self.last_change = Some(at);
        self.bad = 0;
        self.good_since = None;
        self.good_floor = None;
        Change { from, to, reason }
    }

    /// A server start used `setting` (ZS3's rule under [`Adapter::cap`]): the level follows it when
    /// it is lower than the level (a start that found less memory than the samples), and is set by
    /// it before any level exists. A change only when the level moved.
    pub fn started(&mut self, at: Duration, setting: Setting) -> Option<Change> {
        self.last_start = Some(at);
        let to = Level::Run(setting);
        match self.level {
            Some(Level::Run(cap)) if setting >= cap => None,
            from => {
                let reason = match from {
                    None => "the first server start chose it".to_string(),
                    Some(Level::Paused) => "a server start chose it".to_string(),
                    Some(_) => "a server start found only it fitting".to_string(),
                };
                Some(self.set_level(at, to, reason))
            }
        }
    }

    /// A server start was refused for a shortage (transient): the adapter pauses, and resumes when
    /// the samples say so. A change only when the level moved.
    pub fn start_refused(&mut self, at: Duration, why: &str) -> Option<Change> {
        if self.level == Some(Level::Paused) {
            return None;
        }
        Some(self.set_level(
            at,
            Level::Paused,
            format!("a server start was refused: {why}"),
        ))
    }

    /// `m` with the RISC Zero workers charged at the most they held over the horizon.
    fn with_risc0_peak(&self, m: &HostMemory) -> HostMemory {
        let peak = self.risc0.iter().map(|&(_, b)| b).max().unwrap_or(0);
        HostMemory {
            risc0_held: m.risc0_held.max(peak),
            ..*m
        }
    }

    fn record_risc0(&mut self, at: Duration, held: u64) {
        self.risc0.push_back((at, held));
        while self
            .risc0
            .front()
            .is_some_and(|&(t, _)| at.saturating_sub(t) > self.cfg.risc0_horizon)
        {
            self.risc0.pop_front();
        }
    }

    /// One sample: a [`Change`] when the level moves.
    pub fn observe(&mut self, s: &Sample) -> Option<Change> {
        let Some(m) = s.memory else {
            // Nothing to judge by: no step towards a rise, none towards a drop.
            self.good_since = None;
            self.good_floor = None;
            return None;
        };
        self.record_risc0(s.at, m.risc0_held);
        // Before the first server start ZS3's rule decides; there is nothing to adapt yet.
        let level = self.level?;
        // A server that has just started: its memory is still moving (see `Config::settle`).
        if self
            .last_start
            .is_some_and(|t| s.at.saturating_sub(t) < self.cfg.settle)
        {
            self.good_since = None;
            self.good_floor = None;
            return None;
        }
        let gib = |b: u64| b as f64 / sizing::GIB as f64;
        match level {
            Level::Run(running) => {
                let misfit = sizing::misfit(&m, running, 0, 0);
                if misfit.is_some() || s.pressure == Pressure::Critical {
                    self.good_since = None;
                    self.good_floor = None;
                    self.bad += 1;
                    let needed = if s.pressure == Pressure::Critical {
                        1
                    } else {
                        self.cfg.down_samples
                    };
                    if self.bad < needed {
                        return None;
                    }
                    let to = match sizing::choose(&m, 0) {
                        Ok(fits) if fits < running => Level::Run(fits),
                        // Critical pressure with the figures still fitting: one step down.
                        Ok(_) if running == Setting::Pow28 => Level::Run(Setting::Pow27),
                        _ => Level::Paused,
                    };
                    let why = match misfit {
                        Some(r) => r.message(),
                        None => "macOS reports critical memory pressure".to_string(),
                    };
                    let reason = format!(
                        "{} no longer fits on {} consecutive sample(s): {why}",
                        running.selector(),
                        self.bad
                    );
                    return Some(self.set_level(s.at, to, reason));
                }
                self.bad = 0;
                if running == Setting::Pow28 {
                    return None;
                }
                let charged = self.with_risc0_peak(&m);
                let fits_up = s.pressure == Pressure::Normal
                    && sizing::choose(&charged, self.cfg.margin) == Ok(Setting::Pow28);
                if !fits_up {
                    self.good_since = None;
                    return None;
                }
                let since = *self.good_since.get_or_insert(s.at);
                let held = s.at.saturating_sub(since);
                let dwelt = self
                    .last_change
                    .is_none_or(|c| s.at.saturating_sub(c) >= self.cfg.dwell);
                if held < self.up_hold(s.at) || !dwelt {
                    return None;
                }
                let reason = format!(
                    "2^28 has fitted with a {:.2} GiB margin for {}s (RISC Zero charged at {:.2} \
                     GiB, its most in the last {}s)",
                    gib(self.cfg.margin),
                    held.as_secs(),
                    gib(charged.risc0_held),
                    self.cfg.risc0_horizon.as_secs()
                );
                Some(self.set_level(s.at, Level::Run(Setting::Pow28), reason))
            }
            Level::Paused => {
                let charged = self.with_risc0_peak(&m);
                let fits = (s.pressure == Pressure::Normal)
                    .then(|| sizing::choose(&charged, self.cfg.margin).ok())
                    .flatten();
                let Some(fits) = fits else {
                    self.good_since = None;
                    self.good_floor = None;
                    return None;
                };
                let since = *self.good_since.get_or_insert(s.at);
                let floor = self.good_floor.map_or(fits, |f| f.min(fits));
                self.good_floor = Some(floor);
                let held = s.at.saturating_sub(since);
                if held < self.resume_hold(s.at) {
                    return None;
                }
                let reason = format!(
                    "{} has fitted with a {:.2} GiB margin for {}s",
                    floor.selector(),
                    gib(self.cfg.margin),
                    held.as_secs()
                );
                Some(self.set_level(s.at, Level::Run(floor), reason))
            }
        }
    }

    /// The record of this state at `at` (Unix time), for the state file.
    pub fn record(&self, at: Duration, pid: u32, reason: &str) -> Option<Record> {
        Some(Record {
            level: self.level?,
            pid,
            at: at.as_secs(),
            changed: self.last_change.map_or(0, |c| c.as_secs()),
            dropped: self.last_drop.map_or(0, |d| d.as_secs()),
            risen: self.last_rise.map_or(0, |r| r.as_secs()),
            backoff: self.backoff,
            reason: reason.to_string(),
        })
    }

    /// Take over a predecessor's fresh record at `at` (a worker respawned in the same slot): its
    /// level, change times and backoff, so that a respawn does not undo a recent drop. Ignored when
    /// stale or from the future. Whether it was taken.
    pub fn inherit(&mut self, r: &Record, at: Duration) -> bool {
        if !r.is_fresh(at) {
            return false;
        }
        let secs = |s: u64| (s > 0).then(|| Duration::from_secs(s));
        self.level = Some(r.level);
        self.last_change = secs(r.changed);
        self.last_drop = secs(r.dropped);
        self.last_rise = secs(r.risen);
        self.backoff = r.backoff.min(self.cfg.max_backoff);
        true
    }
}

/// One line of the state file: the worker's level and the times of its changes (Unix seconds).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub level: Level,
    /// The worker that wrote it.
    pub pid: u32,
    /// When it was written.
    pub at: u64,
    pub changed: u64,
    pub dropped: u64,
    pub risen: u64,
    pub backoff: u32,
    /// Why the level is what it is (one line; free text, last on the line).
    pub reason: String,
}

impl Record {
    /// The line (newline-terminated).
    pub fn to_line(&self) -> String {
        let reason: String = self
            .reason
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        format!(
            "{RECORD_MAGIC} level={} pid={} at={} changed={} dropped={} risen={} backoff={} \
             reason={reason}\n",
            self.level.name(),
            self.pid,
            self.at,
            self.changed,
            self.dropped,
            self.risen,
            self.backoff
        )
    }

    /// A line written by [`Record::to_line`]; `None` for anything else.
    pub fn parse(line: &str) -> Option<Record> {
        let line = line.trim_end_matches(['\n', '\r']);
        let rest = line.strip_prefix(RECORD_MAGIC)?.strip_prefix(' ')?;
        let (fields, reason) = rest.split_once(" reason=").unwrap_or((rest, ""));
        let mut r = Record {
            level: Level::Paused,
            pid: 0,
            at: 0,
            changed: 0,
            dropped: 0,
            risen: 0,
            backoff: 0,
            reason: reason.to_string(),
        };
        let mut level = None;
        for field in fields.split(' ') {
            let (k, v) = field.split_once('=')?;
            match k {
                "level" => level = Some(Level::from_name(v)?),
                "pid" => r.pid = v.parse().ok()?,
                "at" => r.at = v.parse().ok()?,
                "changed" => r.changed = v.parse().ok()?,
                "dropped" => r.dropped = v.parse().ok()?,
                "risen" => r.risen = v.parse().ok()?,
                "backoff" => r.backoff = v.parse().ok()?,
                _ => return None,
            }
        }
        r.level = level?;
        (r.pid > 0 && r.at > 0).then_some(r)
    }

    /// Written within [`STALE_AFTER`] of `now` (Unix time), and not after it (a clock step back of
    /// more than a minute makes it stale too).
    pub fn is_fresh(&self, now: Duration) -> bool {
        let now = now.as_secs();
        self.at <= now.saturating_add(60) && now.saturating_sub(self.at) <= STALE_AFTER.as_secs()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sp1_metal_sizing::GIB;

    /// This M5 Max: 36 GiB of RAM, a 28.08 GiB working set, the dispatcher's ceiling, a fresh
    /// worker. `usable` is free + inactive plus the own server's footprint.
    const WS: u64 = 30_150_672_384;

    fn mac(usable_gib: f64) -> HostMemory {
        HostMemory {
            host_ram: 36 * GIB,
            available: (usable_gib * GIB as f64) as u64,
            working_set: WS,
            risc0_held: 0,
            own_server_held: 0,
            worker_held: 55 << 20,
            ceiling: Some(33 * GIB),
        }
    }

    /// The lines on this Mac: 2^28 fits from 24.95 GiB usable, 2^27 from 23.45 GiB.
    fn lines() -> (f64, f64) {
        let m = mac(0.0);
        let g = |b: u64| b as f64 / GIB as f64;
        (
            g(m.need(Setting::Pow28, 0, 0)),
            g(m.need(Setting::Pow27, 0, 0)),
        )
    }

    fn quick() -> Config {
        Config {
            sample: Duration::from_secs(5),
            down_samples: 3,
            up_hold: Duration::from_secs(60),
            resume_hold: Duration::from_secs(30),
            dwell: Duration::from_secs(120),
            margin: GIB,
            risc0_horizon: Duration::from_secs(600),
            flap_window: Duration::from_secs(900),
            max_backoff: 4,
            settle: Duration::ZERO,
        }
    }

    /// Runs `trace` (one usable figure per 5 s sample, from t = 5 s) through an adapter started at
    /// `start`, and returns every change with its sample time.
    fn run(cfg: Config, start: Setting, trace: &[f64]) -> (Adapter, Vec<(u64, Change)>) {
        let mut a = Adapter::new(cfg);
        a.started(Duration::ZERO, start);
        let mut out = Vec::new();
        for (i, &u) in trace.iter().enumerate() {
            let at = Duration::from_secs(5 * (i as u64 + 1));
            let s = Sample {
                at,
                memory: Some(mac(u)),
                pressure: Pressure::Normal,
            };
            if let Some(c) = a.observe(&s) {
                out.push((at.as_secs(), c));
            }
        }
        (a, out)
    }

    fn levels(changes: &[(u64, Change)]) -> Vec<(u64, &'static str)> {
        changes.iter().map(|(t, c)| (*t, c.to.name())).collect()
    }

    #[test]
    fn the_lines_are_zs3s() {
        let (l28, l27) = lines();
        assert!((l28 - 24.95).abs() < 0.01, "{l28}");
        assert!((l27 - 23.45).abs() < 0.01, "{l27}");
    }

    /// Falling memory: 2^28 -> 2^27 -> paused, each after 3 samples, never back up while it falls.
    #[test]
    fn a_falling_trace_downshifts_then_pauses() {
        let mut trace = vec![28.0; 6];
        trace.extend(std::iter::repeat_n(24.5, 6)); // 2^27 only
        trace.extend(std::iter::repeat_n(22.0, 6)); // neither
        trace.extend(std::iter::repeat_n(18.0, 20));
        let (a, ch) = run(quick(), Setting::Pow28, &trace);
        assert_eq!(levels(&ch), vec![(45, "2^27"), (75, "paused")]);
        assert!(ch.iter().all(|(_, c)| c.is_drop()));
        assert_eq!(a.level(), Some(Level::Paused));
        assert!(
            ch[0]
                .1
                .reason
                .contains("2^28 no longer fits on 3 consecutive"),
            "{}",
            ch[0].1.reason
        );
        assert_eq!(a.cap(Setting::Pow28), None);
    }

    /// Rising memory: paused -> 2^27 after the resume hold, -> 2^28 after the up hold and the dwell.
    #[test]
    fn a_rising_trace_resumes_then_upshifts() {
        let mut a = Adapter::new(quick());
        a.start_refused(Duration::ZERO, "short");
        let mut ch = Vec::new();
        let mut trace = vec![20.0; 6];
        trace.extend(std::iter::repeat_n(25.0, 20)); // 2^27 with margin (24.45), not 2^28's (25.95)
        trace.extend(std::iter::repeat_n(30.0, 60));
        for (i, &u) in trace.iter().enumerate() {
            let at = Duration::from_secs(5 * (i as u64 + 1));
            let s = Sample {
                at,
                memory: Some(mac(u)),
                pressure: Pressure::Normal,
            };
            if let Some(c) = a.observe(&s) {
                ch.push((at.as_secs(), c));
            }
        }
        // Resume: 25.0 from t=35, held 30 s at t=65. Upshift: 30.0 from t=135; held 60 s at t=195
        // (dwell 120 s since t=65 is passed).
        assert_eq!(levels(&ch), vec![(65, "2^27"), (195, "2^28")]);
        assert!(ch.iter().all(|(_, c)| !c.is_drop()));
    }

    /// A paused worker resumes to the smallest setting that fitted over the whole window.
    #[test]
    fn a_resume_takes_the_window_floor() {
        let mut a = Adapter::new(quick());
        a.start_refused(Duration::ZERO, "short");
        let mut got = None;
        for (i, u) in [30.0, 30.0, 25.0, 30.0, 30.0, 30.0, 30.0, 30.0]
            .iter()
            .enumerate()
        {
            let at = Duration::from_secs(5 * (i as u64 + 1));
            let s = Sample {
                at,
                memory: Some(mac(*u)),
                pressure: Pressure::Normal,
            };
            if let Some(c) = a.observe(&s) {
                got = Some((at.as_secs(), c.to));
                break;
            }
        }
        assert_eq!(got, Some((35, Level::Run(Setting::Pow27))));
    }

    /// Oscillation around 2^28's line (one sample in, one out; 2 in, 2 out; noise of +-0.4 GiB):
    /// at most the one downshift, never an upshift, so no flapping.
    #[test]
    fn an_oscillating_trace_does_not_flap() {
        let (l28, _) = lines();
        let patterns: [Vec<f64>; 3] = [
            [l28 + 0.5, l28 - 0.5].repeat(200),
            [l28 + 0.5, l28 + 0.5, l28 - 0.5, l28 - 0.5].repeat(100),
            (0..400)
                .map(|i| l28 + 0.4 * ((i * 7919 % 11) as f64 / 5.0 - 1.0))
                .collect(),
        ];
        for trace in &patterns {
            let (_, ch) = run(quick(), Setting::Pow28, trace);
            assert!(ch.len() <= 1, "{:?}", levels(&ch));
            assert!(ch.iter().all(|(_, c)| c.is_drop()));
        }
        // Started at 2^27 and oscillating across the upshift line (2^28 + margin): never rises,
        // since the margin must hold on every sample of the window.
        let up = l28 + 1.0;
        let (_, ch) = run(quick(), Setting::Pow27, &[up + 0.2, up - 0.2].repeat(200));
        assert!(ch.is_empty(), "{:?}", levels(&ch));
    }

    /// A slow square wave (10 minutes above, 10 minutes below 2^28's line): every drop is prompt
    /// (15 s), and each rise followed by a drop within the flap window doubles the hold, so the
    /// rises come later each period (60, 120, 240, 480 s) and stop once the hold is longer than a
    /// high phase, instead of following every period.
    #[test]
    fn a_slow_square_wave_backs_off() {
        let period = 120; // samples of 5 s
        let trace: Vec<f64> = (0..period * 12)
            .map(|i| if (i / period) % 2 == 0 { 30.0 } else { 24.0 })
            .collect();
        let mut cfg = quick();
        cfg.flap_window = Duration::from_secs(1800);
        let (a, ch) = run(cfg, Setting::Pow28, &trace);
        let rises: Vec<u64> = ch
            .iter()
            .filter(|(_, c)| !c.is_drop())
            .map(|(t, _)| *t)
            .collect();
        let drops: Vec<u64> = ch
            .iter()
            .filter(|(_, c)| c.is_drop())
            .map(|(t, _)| *t)
            .collect();
        // Sample i is taken at 5 (i + 1) s, so phase p starts at 5 (120 p + 1) s.
        let phase_start = |p: u64| 5 * (period as u64 * p + 1);
        let want_drops: Vec<u64> = (0..5).map(|k| phase_start(2 * k + 1) + 10).collect();
        assert_eq!(drops, want_drops, "{:?}", levels(&ch));
        let delays: Vec<u64> = rises
            .iter()
            .enumerate()
            .map(|(k, r)| r - phase_start(2 * k as u64 + 2))
            .collect();
        assert_eq!(delays, vec![60, 120, 240, 480], "{:?}", levels(&ch));
        // The hold is now 960 s, longer than a high phase: the last high phase brings no rise.
        let end = Duration::from_secs(5 * trace.len() as u64);
        assert_eq!(a.up_hold(end), Duration::from_secs(960));
        assert_eq!(a.level(), Some(Level::Run(Setting::Pow27)));
        // With a flap window shorter than the period the doubling decays between drops.
        let (_, ch) = run(quick(), Setting::Pow28, &trace);
        assert_eq!(
            ch.iter().filter(|(_, c)| c.is_drop()).count(),
            6,
            "{:?}",
            levels(&ch)
        );
    }

    /// A single dip shorter than the down count changes nothing; a reading that fails changes
    /// nothing and breaks a rise's window.
    #[test]
    fn dips_and_missing_readings() {
        let (_, ch) = run(
            quick(),
            Setting::Pow28,
            &[28.0, 20.0, 20.0, 28.0, 20.0, 20.0, 28.0],
        );
        assert!(ch.is_empty());
        let mut a = Adapter::new(quick());
        a.started(Duration::ZERO, Setting::Pow27);
        let mut rose = None;
        for i in 1..200u64 {
            let at = Duration::from_secs(5 * i);
            // Every 10th reading fails: the 60 s window (12 samples) never completes.
            let memory = (i % 10 != 0).then(|| mac(30.0));
            if let Some(c) = a.observe(&Sample {
                at,
                memory,
                pressure: Pressure::Normal,
            }) {
                rose = Some((at.as_secs(), c));
            }
        }
        assert!(rose.is_none(), "{rose:?}");
    }

    /// A dip right after a server start (the restart's own transient) does not drop the level; one
    /// that outlasts the settling time does.
    #[test]
    fn a_start_settles_before_its_samples_count() {
        let mut cfg = quick();
        cfg.settle = Duration::from_secs(10);
        let mut a = Adapter::new(cfg);
        a.started(Duration::ZERO, Setting::Pow27);
        let s = |t, u| Sample {
            at: Duration::from_secs(t),
            memory: Some(mac(u)),
            pressure: Pressure::Normal,
        };
        // 2^27's line is 23.45 GiB: four samples under it within 10 s of the start, then fine.
        for t in [2, 4, 6, 8] {
            assert!(a.observe(&s(t, 22.9)).is_none(), "{t}");
        }
        assert!(a.observe(&s(10, 24.0)).is_none());
        assert_eq!(a.level(), Some(Level::Run(Setting::Pow27)));
        // A shortage that goes on past the settling time pauses as usual (3 samples).
        assert!(a.observe(&s(12, 22.9)).is_none());
        assert!(a.observe(&s(14, 22.9)).is_none());
        assert_eq!(a.observe(&s(16, 22.9)).map(|c| c.to), Some(Level::Paused));
        // A rise does not count the settling samples either: started at 2^27 at t=100, 2^28 fits
        // from t=100 on, the 60 s hold counts from t=110.
        let mut b = Adapter::new(cfg);
        b.started(Duration::from_secs(100), Setting::Pow27);
        let mut rose = None;
        for t in (102..300).step_by(2) {
            if let Some(c) = b.observe(&s(t, 30.0)) {
                rose = Some((t, c.to));
                break;
            }
        }
        // ... and the 120 s dwell from the start at t=100 holds it until t=220.
        assert_eq!(rose, Some((220, Level::Run(Setting::Pow28))));
    }

    /// Critical pressure drops one step on one sample; warning pressure stops a rise.
    #[test]
    fn memory_pressure() {
        let mut a = Adapter::new(quick());
        a.started(Duration::ZERO, Setting::Pow28);
        let s = |t, p| Sample {
            at: Duration::from_secs(t),
            memory: Some(mac(30.0)),
            pressure: p,
        };
        assert!(a.observe(&s(5, Pressure::Warning)).is_none());
        let c = a.observe(&s(10, Pressure::Critical)).expect("drop");
        assert_eq!(c.to, Level::Run(Setting::Pow27));
        assert!(
            c.reason.contains("critical memory pressure"),
            "{}",
            c.reason
        );
        for t in 3..200 {
            assert!(a.observe(&s(5 * t, Pressure::Warning)).is_none());
        }
        // Critical at 2^27 with the figures fitting: paused.
        let c = a.observe(&s(1000, Pressure::Critical)).expect("pause");
        assert_eq!(c.to, Level::Paused);
    }

    /// RISC Zero charged at its recent peak: while a RISC Zero worker holds 12 GiB, 2^28 does not
    /// fit the 36 GiB of RAM (22 + 12 + 3 committed), 2^27 does. Once it idles at 1 GiB, SP1 still
    /// does not rise until the 12 GiB samples have left the look-back horizon: it never rises into
    /// memory RISC Zero used a moment ago.
    #[test]
    fn a_rise_respects_risc0s_recent_peak() {
        let mut a = Adapter::new(quick());
        a.started(Duration::ZERO, Setting::Pow27);
        let mut first_rise = None;
        for i in 1..400u64 {
            let at = Duration::from_secs(5 * i);
            let mut m = mac(30.0);
            // RISC Zero proves at 12 GiB for the first two minutes, then idles at 1 GiB.
            m.risc0_held = if i <= 24 { 12 * GIB } else { GIB };
            if let Some(c) = a.observe(&Sample {
                at,
                memory: Some(m),
                pressure: Pressure::Normal,
            }) {
                first_rise.get_or_insert((at.as_secs(), c));
            }
        }
        let (t, c) = first_rise.expect("rises once the peak is out of the horizon");
        // The 12 GiB samples leave the 600 s horizon at t = 120 + 600; then the 60 s hold.
        assert!(t >= 720 + 60, "{t}");
        assert_eq!(c.to, Level::Run(Setting::Pow28));
        // Without the look-back it would have risen at the first quiet window.
        let mut cfg = quick();
        cfg.risc0_horizon = Duration::ZERO;
        let mut b = Adapter::new(cfg);
        b.started(Duration::ZERO, Setting::Pow27);
        let mut rose = None;
        for i in 1..400u64 {
            let at = Duration::from_secs(5 * i);
            let mut m = mac(30.0);
            m.risc0_held = if i <= 24 { 12 * GIB } else { GIB };
            if let Some(c) = b.observe(&Sample {
                at,
                memory: Some(m),
                pressure: Pressure::Normal,
            }) {
                rose.get_or_insert(at.as_secs());
                let _ = c;
            }
        }
        assert!(rose.is_some_and(|r| r < 720), "{rose:?}");
    }

    /// The cap on ZS3's choice, and the start's effect on the level.
    #[test]
    fn the_level_caps_the_start() {
        let mut a = Adapter::new(quick());
        assert_eq!(a.cap(Setting::Pow28), Some(Setting::Pow28));
        assert!(a.started(Duration::ZERO, Setting::Pow28).is_some());
        assert!(a.started(Duration::from_secs(1), Setting::Pow28).is_none());
        // A start that found only 2^27 lowers the level (counts as a drop for the dwell).
        let c = a.started(Duration::from_secs(2), Setting::Pow27).unwrap();
        assert!(c.is_drop());
        assert_eq!(a.cap(Setting::Pow28), Some(Setting::Pow27));
        assert_eq!(a.cap(Setting::Pow27), Some(Setting::Pow27));
        assert!(a.start_refused(Duration::from_secs(3), "x").is_some());
        assert!(a.start_refused(Duration::from_secs(4), "x").is_none());
        assert_eq!(a.cap(Setting::Pow27), None);
    }

    #[test]
    fn the_record_round_trips_and_is_inherited() {
        let mut a = Adapter::new(quick());
        a.started(Duration::from_secs(1_000), Setting::Pow28);
        a.started(Duration::from_secs(1_100), Setting::Pow27);
        let r = a.record(Duration::from_secs(1_200), 4242, "a\nb").unwrap();
        let line = r.to_line();
        assert!(
            line.ends_with('\n') && line.matches('\n').count() == 1,
            "{line:?}"
        );
        let back = Record::parse(&line).unwrap();
        assert_eq!(back.reason, "a b");
        assert_eq!(
            Record {
                reason: "a b".into(),
                ..r.clone()
            },
            back
        );
        assert_eq!(back.level, Level::Run(Setting::Pow27));
        for bad in [
            "",
            "x level=paused pid=1 at=1",
            "zkminer-sp1-metal-state/1 level=2^29 pid=1 at=1",
            "zkminer-sp1-metal-state/1 level=paused pid=0 at=5",
        ] {
            assert!(Record::parse(bad).is_none(), "{bad}");
        }
        // Fresh within two minutes, not from the future.
        assert!(back.is_fresh(Duration::from_secs(1_300)));
        assert!(!back.is_fresh(Duration::from_secs(1_200 + 121)));
        assert!(!back.is_fresh(Duration::from_secs(1_000)));
        let mut b = Adapter::new(quick());
        assert!(b.inherit(&back, Duration::from_secs(1_250)));
        assert_eq!(b.level(), Some(Level::Run(Setting::Pow27)));
        assert_eq!(b.cap(Setting::Pow28), Some(Setting::Pow27));
        let mut c = Adapter::new(quick());
        assert!(!c.inherit(&back, Duration::from_secs(9_999)));
        assert_eq!(c.level(), None);
    }

    #[test]
    fn the_knobs() {
        let (cfg, w) = Config::from_lookup(|_| None);
        assert_eq!(cfg, Config::DEFAULT);
        assert!(w.is_empty());
        let env = |k: &str| match k {
            "ZKMINER_SP1_METAL_ADAPT_SAMPLE_SECS" => Some("0".into()),
            "ZKMINER_SP1_METAL_ADAPT_UP_SECS" => Some("30".into()),
            "ZKMINER_SP1_METAL_ADAPT_MARGIN" => Some("512M".into()),
            "ZKMINER_SP1_METAL_ADAPT_DOWN_SAMPLES" => Some("x".into()),
            _ => None,
        };
        let (cfg, w) = Config::from_lookup(env);
        assert_eq!(cfg.sample, Duration::from_secs(1));
        assert_eq!(cfg.up_hold, Duration::from_secs(30));
        assert_eq!(cfg.margin, 512 << 20);
        assert_eq!(cfg.down_samples, Config::DEFAULT.down_samples);
        assert_eq!(w.len(), 1, "{w:?}");
        assert_eq!(enabled_of(None), (true, None));
        assert_eq!(enabled_of(Some(" OFF ")), (false, None));
        assert!(enabled_of(Some("maybe")).1.is_some());
        assert_eq!(Pressure::from_sysctl(4), Pressure::Critical);
        assert_eq!(Pressure::from_sysctl(1), Pressure::Normal);
    }
}
