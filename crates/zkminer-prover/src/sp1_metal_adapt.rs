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
//! - **Downshift fast.** When the running level ([`Level`]) does not fit (its [`sizing::misfit`]
//!   with no margin) on [`Config::down_samples`] samples, counted by a leaky counter (a misfit adds
//!   one, a fitting idle sample takes one back, so memory that is short on most samples drops even
//!   when it is not short on consecutive ones), or on one idle sample at critical memory pressure
//!   (during a proof critical pressure counts as a miss, below), the level drops to what fits now: `2^28` to `2^27`, or to [`Level::Paused`] (no SP1 job is taken;
//!   the server is ended so its memory is given back) when neither does.
//! - **Samples during a proof** ([`Sample::busy`]) count only against the level, and only by more
//!   than the proof's own use: the Groth16 helper's phase makes the reading (free + inactive + the
//!   own server group's footprint) rise above its idle value, so a fitting sample then proves
//!   nothing (it neither takes a misfit back nor counts towards a rise); the core phase on a warm
//!   server makes it fall 0.4-1.4 GiB below its idle value (memory the proof uses outside the
//!   group's footprint, inside the reserve the lines already hold), so a busy sample is a misfit
//!   only when it misses the line by more than [`Config::busy_allowance`], and counts only when the
//!   busy sample before it missed too: as the Groth16 helper starts, one reading can fall 2-5 GiB
//!   for a moment (its pages are allocated faster than the group's footprint is read; measured,
//!   ZS3d E2E `e10`), which is no shortage. Without these, a level that fits idle by less than the
//!   dip paused itself on its own back-to-back proofs (fix round 2). A real shortage during
//!   back-to-back proofs still counts, from its second sample in a row. Critical memory pressure
//!   during a proof is a miss under the same rule, not a drop on one sample: on a tight Mac the
//!   proof's own Groth16 phase can bring it for a few seconds (measured, `e12`); critical pressure
//!   that outlasts the proof acts on its first idle sample.
//! - **Upshift slowly, one step at a time.** `2^27` rises to `2^28` only after `2^28` has fitted
//!   with [`Config::margin`] on condition 1 on **every** sample for [`Config::up_hold`], at normal
//!   pressure, and at least [`Config::dwell`] after the last change. A pause ends after
//!   [`Config::resume_hold`] likewise, always to `2^27`: `2^28` then follows through the up hold
//!   and the dwell, so a deeper drop never comes back to the top setting sooner than a shallow one.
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
//! `sp1_metal_sizing.rs`, so it uses `std` and (on macOS, for [`writer_alive`]) `libc` only, both
//! crates having it, and every non-test item is used by that worker.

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
    /// When it was taken, on a monotonic clock the caller keeps (the worker's runs from its start
    /// and stands still while the Mac sleeps, so a wall-clock step or a sleep never counts as time
    /// a setting has fitted). [`Adapter::record`] / [`Adapter::inherit`] convert to Unix time.
    pub at: Duration,
    /// The Mac's memory (`None` when it could not be read: the sample then decides nothing).
    pub memory: Option<HostMemory>,
    pub pressure: Pressure,
    /// A proof (or its Groth16 helper) was running when it was taken: the sample can only count
    /// against the level (see the module documentation).
    pub busy: bool,
}

/// The adaptation's knobs. [`Config::DEFAULT`] unless the environment sets them
/// ([`Config::from_lookup`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// How often the worker samples (it also samples at once when the pressure level changes).
    pub sample: Duration,
    /// Samples on which the running level does not fit before it drops (a leaky count: each
    /// fitting idle sample takes one back).
    pub down_samples: u32,
    /// How long 2^28 must fit with [`Config::margin`] on every sample before 2^27 rises to it.
    pub up_hold: Duration,
    /// How long 2^27 must fit with [`Config::margin`] before a pause ends (to 2^27).
    pub resume_hold: Duration,
    /// The least time from any change to a rise to 2^28.
    pub dwell: Duration,
    /// The extra free memory condition 1 must show for a rise or a resume (hysteresis).
    pub margin: u64,
    /// How far below the running level's line a sample taken during a proof may read before it
    /// counts as a misfit: the proof's own use outside the server group's footprint (measured on
    /// a warm server, M5 Max: 0.4-1.4 GiB at 2^27, 0.3-1.05 GiB at 2^28). Within the 3 GiB reserve
    /// every line holds; ZS2's footprint guard stays the emergency stop.
    pub busy_allowance: u64,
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
    /// otherwise read as a shortage right after a downshift. Critical memory pressure is the
    /// exception: it acts on its one sample, settling or not.
    pub settle: Duration,
}

/// The variables [`Config::from_lookup`] reads, with the field each sets: seconds, except the
/// margin and the busy allowance (byte counts, `1G` style) and the sample count.
pub const CONFIG_ENVS: [(&str, &str); 10] = [
    ("ZKMINER_SP1_METAL_ADAPT_SAMPLE_SECS", "sample"),
    ("ZKMINER_SP1_METAL_ADAPT_DOWN_SAMPLES", "down_samples"),
    ("ZKMINER_SP1_METAL_ADAPT_UP_SECS", "up_hold"),
    ("ZKMINER_SP1_METAL_ADAPT_RESUME_SECS", "resume_hold"),
    ("ZKMINER_SP1_METAL_ADAPT_DWELL_SECS", "dwell"),
    ("ZKMINER_SP1_METAL_ADAPT_MARGIN", "margin"),
    ("ZKMINER_SP1_METAL_ADAPT_BUSY_ALLOWANCE", "busy_allowance"),
    ("ZKMINER_SP1_METAL_ADAPT_RISC0_SECS", "risc0_horizon"),
    ("ZKMINER_SP1_METAL_ADAPT_FLAP_SECS", "flap_window"),
    ("ZKMINER_SP1_METAL_ADAPT_SETTLE_SECS", "settle"),
];

impl Config {
    /// Downshift after 3 samples (15 s), upshift after 5 minutes at 1 GiB of margin and 10 minutes
    /// after any change, resume after 1 minute; a sample during a proof a misfit only 2 GiB under
    /// the line; RISC Zero looked back on for 30 minutes; 30 s of settling after each server
    /// start.
    pub const DEFAULT: Config = Config {
        sample: Duration::from_secs(5),
        down_samples: 3,
        up_hold: Duration::from_secs(300),
        resume_hold: Duration::from_secs(60),
        dwell: Duration::from_secs(600),
        margin: sizing::GIB,
        busy_allowance: 2 * sizing::GIB,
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
                "margin" | "busy_allowance" => {
                    // 0 is a valid byte count, which `parse_bytes` reads as malformed.
                    let m = if text.trim() == "0" {
                        Some(0)
                    } else {
                        sizing::parse_bytes(&text)
                    };
                    match (m, field) {
                        (Some(m), "margin") => cfg.margin = m,
                        (Some(m), _) => cfg.busy_allowance = m,
                        (None, _) => {}
                    }
                    m.is_some()
                }
                "down_samples" => secs()
                    .and_then(|n| u32::try_from(n.max(1)).ok())
                    .map(|n| cfg.down_samples = n)
                    .is_some(),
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
    /// The leaky count of samples on which the level did not fit.
    bad: u32,
    /// The last sample was taken during a proof and missed the line by more than the allowance
    /// (a busy miss counts only after another one).
    busy_miss: bool,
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
            busy_miss: false,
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
        self.busy_miss = false;
        self.good_since = None;
        self.good_floor = None;
        Change { from, to, reason }
    }

    /// A server start used `setting` (ZS3's rule under [`Adapter::cap`]): the level follows it when
    /// it is lower than the level (a start that found less memory than the samples), and is set by
    /// it before any level exists. A change only when the level moved.
    pub fn started(&mut self, at: Duration, setting: Setting) -> Option<Change> {
        self.last_start = Some(at);
        // Misfits counted against the previous server do not carry over to this one.
        self.bad = 0;
        self.busy_miss = false;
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
        // A server that has just started: its memory is still moving (see `Config::settle`); only
        // critical pressure acts meanwhile.
        if s.pressure != Pressure::Critical
            && self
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
                // During a proof the proof's own use is allowed for (`Config::busy_allowance`).
                let judged = if s.busy {
                    HostMemory {
                        available: m.available.saturating_add(self.cfg.busy_allowance),
                        ..m
                    }
                } else {
                    m
                };
                let misfit = sizing::misfit(&judged, running, 0, 0);
                let critical = s.pressure == Pressure::Critical;
                let missed = misfit.is_some() || critical;
                // During a proof one missing sample is a transient; two in a row count, and
                // critical pressure counts as a miss, not at once (the proof's own Groth16 phase
                // can bring it on a tight Mac; measured, ZS3d E2E `e12`).
                let counts = if s.busy {
                    let counts = missed && self.busy_miss;
                    self.busy_miss = missed;
                    if missed && !counts {
                        self.good_since = None;
                        return None;
                    }
                    counts
                } else {
                    self.busy_miss = false;
                    missed
                };
                if counts {
                    self.good_since = None;
                    self.good_floor = None;
                    self.bad += 1;
                    let needed = if critical && !s.busy {
                        1
                    } else {
                        self.cfg.down_samples
                    };
                    if self.bad < needed {
                        return None;
                    }
                    let to = match sizing::choose(&judged, 0) {
                        Ok(fits) if fits < running => Level::Run(fits),
                        // Critical pressure with the figures still fitting: one step down.
                        Ok(_) if running == Setting::Pow28 => Level::Run(Setting::Pow27),
                        _ => Level::Paused,
                    };
                    let why = match misfit {
                        Some(r) => r.message(),
                        None => "macOS reports critical memory pressure".to_string(),
                    };
                    let during = if s.busy {
                        format!(
                            " (during a proof, with {:.2} GiB allowed for it)",
                            gib(self.cfg.busy_allowance)
                        )
                    } else {
                        String::new()
                    };
                    let reason = format!(
                        "{} no longer fits ({} misfit sample(s) more than fitting ones){during}: \
                         {why}",
                        running.selector(),
                        self.bad
                    );
                    return Some(self.set_level(s.at, to, reason));
                }
                // A fitting sample during a proof proves nothing (see `Sample::busy`).
                if !s.busy {
                    self.bad = self.bad.saturating_sub(1);
                }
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
                if s.busy {
                    // Neither a step towards the rise nor a break in its window.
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
                // A pause ends at 2^27 at most: 2^28 follows through the up hold and the dwell.
                let fits = fits.min(Setting::Pow27);
                let floor = self.good_floor.map_or(fits, |f| f.min(fits));
                self.good_floor = Some(floor);
                let held = s.at.saturating_sub(since);
                if held < self.resume_hold(s.at) {
                    return None;
                }
                let reason = format!(
                    "{} has fitted with a {:.2} GiB margin for {}s (2^28 only after the up hold and \
                     the dwell)",
                    floor.selector(),
                    gib(self.cfg.margin),
                    held.as_secs()
                );
                Some(self.set_level(s.at, Level::Run(floor), reason))
            }
        }
    }

    /// The record of this state for the state file: `now` on the adapter's clock, `wall` the Unix
    /// time at that moment. The change times are written as Unix times, each the same age as on
    /// the adapter's clock.
    pub fn record(&self, now: Duration, wall: Duration, pid: u32, reason: &str) -> Option<Record> {
        let unix = |t: Option<Duration>| {
            t.map_or(0, |t| {
                wall.saturating_sub(now.saturating_sub(t)).as_secs().max(1)
            })
        };
        Some(Record {
            level: self.level?,
            pid,
            at: wall.as_secs(),
            changed: unix(self.last_change),
            dropped: unix(self.last_drop),
            risen: unix(self.last_rise),
            backoff: self.backoff,
            reason: reason.to_string(),
        })
    }

    /// Take over a predecessor's fresh record (a worker respawned in the same slot): its level,
    /// change times (converted to the adapter's clock: `now` on it, `wall` the Unix time then, so
    /// each keeps its age) and backoff, so that a respawn does not undo a recent drop. Ignored when
    /// stale or from the future. Whether it was taken.
    ///
    /// A pause is taken over only from a writer that is still alive (`writer_alive`, see
    /// [`writer_alive`]): the dispatcher stops claiming on a paused record only while its writer
    /// lives, so a respawn after the paused worker was ended (an idle eviction, room made for RISC
    /// Zero) would otherwise refuse a job the dispatcher had just claimed. From a dead writer the
    /// level is taken as `2^27` (its times and backoff kept), so 2^28 still waits for the up hold
    /// and the dwell, and the next server start pauses again if 2^27 does not fit.
    pub fn inherit(
        &mut self,
        r: &Record,
        now: Duration,
        wall: Duration,
        writer_alive: bool,
    ) -> bool {
        if !r.is_fresh(wall) {
            return false;
        }
        let ours = |s: u64| {
            (s > 0).then(|| now.saturating_sub(wall.saturating_sub(Duration::from_secs(s))))
        };
        self.level = Some(match r.level {
            Level::Paused if !writer_alive => Level::Run(Setting::Pow27),
            level => level,
        });
        self.last_change = ours(r.changed);
        self.last_drop = ours(r.dropped);
        self.last_rise = ours(r.risen);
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

/// Whether the process `pid` that wrote a [`Record`] is still a live worker of the same miner: it
/// exists, is not a zombie (exited, not reaped yet), and its parent is `parent` (the dispatcher that
/// spawned every worker of the slot, so a pid reused by an unrelated process does not count). On
/// macOS from `proc_pidinfo`; elsewhere nothing writes a record, so it is `false`.
#[cfg(target_os = "macos")]
pub fn writer_alive(pid: u32, parent: u32) -> bool {
    let Ok(pid) = libc::c_int::try_from(pid) else {
        return false;
    };
    if pid <= 0 {
        return false;
    }
    // SAFETY: an all-zero `proc_bsdinfo` is a valid value (plain integers and byte arrays).
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>();
    let Ok(size_c) = libc::c_int::try_from(size) else {
        return false;
    };
    // SAFETY: `info` is a writable buffer of `size` bytes, the size this flavor fills.
    let got = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            std::ptr::addr_of_mut!(info).cast(),
            size_c,
        )
    };
    got == size_c && info.pbi_status != libc::SZOMB && info.pbi_ppid == parent
}

#[cfg(not(target_os = "macos"))]
pub fn writer_alive(_pid: u32, _parent: u32) -> bool {
    false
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
            busy_allowance: 2 * GIB,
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
                busy: false,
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
                .contains("2^28 no longer fits (3 misfit sample(s)"),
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
                busy: false,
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
                busy: false,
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

    /// A dip shorter than the down count changes nothing; a reading that fails changes nothing and
    /// breaks a rise's window.
    #[test]
    fn dips_and_missing_readings() {
        let (_, ch) = run(
            quick(),
            Setting::Pow28,
            &[28.0, 20.0, 20.0, 28.0, 28.0, 28.0, 20.0, 20.0, 28.0],
        );
        assert!(ch.is_empty(), "{:?}", levels(&ch));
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
                busy: false,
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
            busy: false,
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

    /// Critical pressure drops one step on one idle sample; warning pressure stops a rise.
    #[test]
    fn memory_pressure() {
        let mut a = Adapter::new(quick());
        a.started(Duration::ZERO, Setting::Pow28);
        let s = |t, p| Sample {
            at: Duration::from_secs(t),
            memory: Some(mac(30.0)),
            pressure: p,
            busy: false,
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
                busy: false,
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
                busy: false,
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
        let r = a
            .record(
                Duration::from_secs(1_200),
                Duration::from_secs(1_200),
                4242,
                "a\nb",
            )
            .unwrap();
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
        assert!(b.inherit(
            &back,
            Duration::from_secs(1_250),
            Duration::from_secs(1_250),
            true
        ));
        assert_eq!(b.level(), Some(Level::Run(Setting::Pow27)));
        assert_eq!(b.cap(Setting::Pow28), Some(Setting::Pow27));
        let mut c = Adapter::new(quick());
        assert!(!c.inherit(
            &back,
            Duration::from_secs(9_999),
            Duration::from_secs(9_999),
            true
        ));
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
        // A count past u32 is refused with a warning, not wrapped.
        let (cfg, w) = Config::from_lookup(|k| {
            (k == "ZKMINER_SP1_METAL_ADAPT_DOWN_SAMPLES").then(|| "99999999999".to_string())
        });
        assert_eq!(cfg.down_samples, Config::DEFAULT.down_samples);
        assert_eq!(w.len(), 1, "{w:?}");
        assert_eq!(enabled_of(None), (true, None));
        assert_eq!(enabled_of(Some(" OFF ")), (false, None));
        assert!(enabled_of(Some("maybe")).1.is_some());
        assert_eq!(Pressure::from_sysctl(4), Pressure::Critical);
        assert_eq!(Pressure::from_sysctl(1), Pressure::Normal);
    }

    fn sample(t: u64, usable: f64, busy: bool) -> Sample {
        Sample {
            at: Duration::from_secs(t),
            memory: Some(mac(usable)),
            pressure: Pressure::Normal,
            busy,
        }
    }

    /// Fix round 1: a pause ends at 2^27 even when 2^28 fits, and 2^28 then waits for the up hold
    /// and the dwell, exactly as after a one-step downshift (defaults, no settling).
    #[test]
    fn a_pause_ends_at_2p27_and_2p28_waits_for_the_hold_and_the_dwell() {
        let cfg = Config {
            settle: Duration::ZERO,
            ..Config::DEFAULT
        };
        let mut a = Adapter::new(cfg);
        a.started(Duration::ZERO, Setting::Pow28);
        let mut ch = Vec::new();
        // 22 GiB (neither fits) for 2 minutes, then 30 GiB (2^28 with the margin) for an hour.
        for t in (5..3600).step_by(5) {
            let u = if t < 120 { 22.0 } else { 30.0 };
            if let Some(c) = a.observe(&sample(t, u, false)) {
                ch.push((t, c));
            }
        }
        // Paused after 3 samples (t=15); 2^27 after the 60 s resume hold from t=120; 2^28 600 s
        // (the dwell, longer than the 300 s up hold) after that.
        assert_eq!(
            levels(&ch),
            vec![(15, "paused"), (180, "2^27"), (780, "2^28")]
        );
        assert!(
            ch[1].1.reason.contains("2^28 only after"),
            "{}",
            ch[1].1.reason
        );
    }

    /// The staircase holds on the way up: a 3-minute square wave over 2 hours, between "2^28 fits"
    /// and "neither fits" (through a pause) or "2^27 only" (one step), from 2^28 (reviewer's probe,
    /// defaults).
    #[test]
    fn a_deep_square_wave_does_not_cycle_through_the_pause() {
        let count = |low: f64| {
            let mut a = Adapter::new(Config {
                settle: Duration::ZERO,
                ..Config::DEFAULT
            });
            a.started(Duration::ZERO, Setting::Pow28);
            let mut n = 0;
            let mut tops = 0;
            for t in (5..7200).step_by(5) {
                let u = if (t / 180) % 2 == 0 { 30.0 } else { low };
                if let Some(c) = a.observe(&sample(t, u, false)) {
                    n += 1;
                    tops += usize::from(c.to == Level::Run(Setting::Pow28));
                }
            }
            (n, tops)
        };
        let (shallow, shallow_tops) = count(24.0);
        let (deep, deep_tops) = count(22.0);
        // Neither path comes back to 2^28 (the 300 s up hold is longer than a 180 s high phase);
        // before the fix the paused path rose to 2^28 4 times (9 changes, all through 2^28).
        assert_eq!((shallow, shallow_tops), (1, 0));
        assert_eq!(deep_tops, 0);
        // The paused path's 2^27 <-> paused cycles are what the memory asks for (2^27 does not fit
        // on a low phase); each resume followed by a pause doubles the resume hold (60, 120, 240 s),
        // so they stop once it outlasts a high phase and come back once per decayed flap window:
        // measured here, pauses at 190, 550, 910, 3070, 5230 s, resumes at 420, 840, 3000, 5160 s.
        assert!(deep <= 9, "deep {deep}");
    }

    /// Memory short on 2 samples of every 3 drops (the counter is leaky, not "consecutive").
    #[test]
    fn mostly_short_memory_drops() {
        let mut trace = vec![28.0];
        trace.extend([20.0, 20.0, 28.0].repeat(10));
        let (_, ch) = run(quick(), Setting::Pow28, &trace);
        assert_eq!(ch.len(), 1, "{:?}", levels(&ch));
        assert!(ch[0].1.is_drop());
    }

    /// The Groth16 helper's phase inflates the reading (own server group credited, free + inactive
    /// not down by as much): those fitting samples during a proof do not take misfits back, so a
    /// shortage that starts during back-to-back short proofs still drops (reviewer's p2 series:
    /// ~2 misfit core-phase samples, then inflated helper-phase ones). Fix round 2: a real shortage
    /// is one that misses the line by more than the busy allowance during the proof (the core
    /// phase's own dip, about 1.2 GiB, on top of an idle reading 1 GiB under the line).
    #[test]
    fn inflated_samples_during_a_proof_do_not_hide_a_shortage() {
        let mut a = Adapter::new(quick());
        a.started(Duration::ZERO, Setting::Pow28);
        let mut t = 0;
        let mut dropped = None;
        // Proofs back to back: 2 core samples 2.2 GiB below 2^28's line (24.95), 2 helper samples
        // at 36 GiB.
        'outer: for _ in 0..10 {
            for (u, busy) in [(22.75, true), (22.75, true), (36.0, true), (36.0, true)] {
                t += 5;
                if let Some(c) = a.observe(&sample(t, u, busy)) {
                    dropped = Some((t, c.to));
                    break 'outer;
                }
            }
        }
        // Each proof's two core samples count once (the second, after the first): 3 counts by the
        // third proof's second sample.
        assert_eq!(dropped, Some((50, Level::Run(Setting::Pow27))));
        // The same samples marked idle would hide it for ever (what the reviewer saw).
        let mut b = Adapter::new(quick());
        b.started(Duration::ZERO, Setting::Pow28);
        let mut t = 0;
        for _ in 0..10 {
            for u in [22.75, 22.75, 36.0, 36.0] {
                t += 5;
                assert!(b.observe(&sample(t, u, false)).is_none());
            }
        }
        // Busy samples never count towards a rise either: 2^27 with 2^28 fitting only while busy.
        let mut c = Adapter::new(quick());
        c.started(Duration::ZERO, Setting::Pow27);
        for t in (5..2000).step_by(5) {
            assert!(c.observe(&sample(t, 30.0, true)).is_none(), "{t}");
        }
    }

    /// Misfits counted before a server start do not carry over to the new server.
    #[test]
    fn a_start_resets_the_misfit_count() {
        let mut a = Adapter::new(quick());
        a.started(Duration::ZERO, Setting::Pow28);
        assert!(a.observe(&sample(5, 20.0, false)).is_none());
        assert!(a.observe(&sample(10, 20.0, false)).is_none());
        assert!(a.started(Duration::from_secs(12), Setting::Pow28).is_none());
        assert!(a.observe(&sample(15, 20.0, false)).is_none());
        assert!(a.observe(&sample(20, 20.0, false)).is_none());
        assert!(a.observe(&sample(25, 20.0, false)).is_some());
    }

    /// Critical pressure acts during the settling time too.
    #[test]
    fn critical_pressure_acts_while_settling() {
        let mut cfg = quick();
        cfg.settle = Duration::from_secs(30);
        let mut a = Adapter::new(cfg);
        a.started(Duration::ZERO, Setting::Pow28);
        let mut s = sample(5, 30.0, false);
        s.pressure = Pressure::Warning;
        assert!(a.observe(&s).is_none());
        s.pressure = Pressure::Critical;
        assert_eq!(
            a.observe(&s).map(|c| c.to),
            Some(Level::Run(Setting::Pow27))
        );
    }

    /// The record carries ages across clocks: a predecessor's change 100 s before it wrote the
    /// record is 100 s old on the successor's clock, whatever that clock reads.
    #[test]
    fn the_record_keeps_ages_across_clocks() {
        let mut a = Adapter::new(quick());
        // The predecessor's clock reads 50 s at the change and 150 s at the record, at Unix 10_000.
        a.started(Duration::from_secs(50), Setting::Pow28);
        a.started(Duration::from_secs(50), Setting::Pow27);
        let r = a
            .record(
                Duration::from_secs(150),
                Duration::from_secs(10_000),
                1,
                "x",
            )
            .unwrap();
        assert_eq!((r.at, r.changed, r.dropped), (10_000, 9_900, 9_900));
        // The successor starts 10 s later (Unix 10_010), its clock at 7 s: the change is 110 s old.
        let mut b = Adapter::new(quick());
        assert!(b.inherit(
            &r,
            Duration::from_secs(7_000),
            Duration::from_secs(10_010),
            true
        ));
        assert_eq!(b.last_change, Some(Duration::from_secs(7_000 - 110)));
        // A dwell of 120 s since that change then ends 10 s later on the successor's clock.
        assert_eq!(
            b.record(
                Duration::from_secs(7_000),
                Duration::from_secs(10_010),
                2,
                ""
            )
            .unwrap()
            .changed,
            9_900
        );
    }

    /// Back-to-back proofs on a warm server (fix round 2, the reviewer's simulation): each proof
    /// 25 s, its core phase reading `dip` GiB below the idle figure for its first 10 s (memory the
    /// proof uses outside the server group's footprint), then the Groth16 helper's inflated
    /// reading; `gap` seconds idle between proofs; samples every 5 s at the defaults after a
    /// settled start. Returns the changes over 40 proofs and the time spent paused.
    fn warm_proofs(start: Setting, idle: f64, dip: f64, gap: u64) -> (Vec<(u64, Change)>, u64) {
        warm_proofs_spiked(start, idle, dip, 0.0, gap)
    }

    /// [`warm_proofs`] with the Groth16 helper's start transient: the first helper-phase sample
    /// of each proof reads `spike` GiB below the idle figure (measured up to 4.7 GiB, `e10`).
    fn warm_proofs_spiked(
        start: Setting,
        idle: f64,
        dip: f64,
        spike: f64,
        gap: u64,
    ) -> (Vec<(u64, Change)>, u64) {
        let cfg = Config {
            settle: Duration::ZERO,
            ..Config::DEFAULT
        };
        let mut a = Adapter::new(cfg);
        a.started(Duration::ZERO, start);
        // When proofs run: from t = 5 s, every 25 + gap s (the start is settled: settle 0).
        let period = 25 + gap;
        let first = 5;
        let end = first + 40 * period;
        let mut ch = Vec::new();
        let mut paused = 0;
        for t in (5..end).step_by(5) {
            let into = t.checked_sub(first).map(|d| d % period);
            let (u, busy) = match into {
                Some(d) if d < 10 => (idle - dip, true),
                Some(10) if spike > 0.0 => (idle - spike, true),
                Some(d) if d < 25 => (idle + 4.0, true),
                _ => (idle, false),
            };
            if let Some(c) = a.observe(&sample(t, u, busy)) {
                ch.push((t, c));
            }
            if a.level() == Some(Level::Paused) {
                paused += 5;
            }
        }
        (ch, paused)
    }

    /// The worker's own proofs do not pause it: a level that fits idle by less than the core
    /// phase's dip (2^27's line is 23.45 GiB; idle 24.3 or 24.6 GiB, dip 1.2 GiB, gaps of 0-5 s)
    /// stays put, where before fix round 2 it was paused for ~88% of 40 proofs; likewise 2^28
    /// (line 24.95 GiB) with idle 25.5-25.8 GiB and a 0.9 GiB dip does not drop to 2^27.
    #[test]
    fn back_to_back_proofs_on_a_warm_server_do_not_pause_it() {
        for idle in [23.6, 24.3, 24.6, 25.0] {
            for gap in [0, 2, 5, 10] {
                let (ch, paused) = warm_proofs(Setting::Pow27, idle, 1.2, gap);
                assert!(ch.is_empty(), "idle {idle} gap {gap}: {:?}", levels(&ch));
                assert_eq!(paused, 0);
            }
        }
        for idle in [25.5, 25.8] {
            for gap in [0, 5] {
                let (ch, _) = warm_proofs(Setting::Pow28, idle, 0.9, gap);
                assert!(ch.is_empty(), "idle {idle} gap {gap}: {:?}", levels(&ch));
            }
        }
        // Memory that really falls during back-to-back proofs still drops the level: idle 1 GiB
        // under 2^27's line, the dip on top of it misses by more than the allowance.
        let (ch, _) = warm_proofs(Setting::Pow27, 22.45, 1.2, 0);
        assert_eq!(levels(&ch).first().map(|c| c.1), Some("paused"), "{ch:?}");
        assert!(
            ch[0].1.reason.contains("during a proof"),
            "{}",
            ch[0].1.reason
        );
        // ... and an idle shortage drops it whatever the proofs do (the idle samples between them).
        let (ch, _) = warm_proofs(Setting::Pow28, 24.5, 0.0, 10);
        assert_eq!(levels(&ch).first().map(|c| c.1), Some("2^27"), "{ch:?}");
        // The helper's start transient (one sample per proof, 4.7 GiB under idle) on top of the
        // core dip: no drop or pause either, back to back or with gaps.
        for idle in [23.6, 24.3, 24.6] {
            for gap in [0, 5] {
                let (ch, paused) = warm_proofs_spiked(Setting::Pow27, idle, 1.2, 4.7, gap);
                assert!(ch.is_empty(), "idle {idle} gap {gap}: {:?}", levels(&ch));
                assert_eq!(paused, 0);
            }
        }
    }

    /// A pause is inherited only from a writer that is alive; from a dead one the successor starts
    /// at 2^27 with the predecessor's times and backoff (fix round 2).
    #[test]
    fn a_pause_is_not_inherited_from_a_dead_writer() {
        let r = Record {
            level: Level::Paused,
            pid: 4242,
            at: 10_000,
            changed: 9_990,
            dropped: 9_990,
            risen: 9_000,
            backoff: 2,
            reason: "seeded".into(),
        };
        let (now, wall) = (Duration::from_secs(500), Duration::from_secs(10_005));
        let mut live = Adapter::new(quick());
        assert!(live.inherit(&r, now, wall, true));
        assert_eq!(live.level(), Some(Level::Paused));
        let mut dead = Adapter::new(quick());
        assert!(dead.inherit(&r, now, wall, false));
        assert_eq!(dead.level(), Some(Level::Run(Setting::Pow27)));
        assert_eq!(dead.cap(Setting::Pow28), Some(Setting::Pow27));
        assert_eq!(dead.backoff, 2);
        assert_eq!(dead.last_drop, Some(Duration::from_secs(500 - 15)));
        // A dead writer's 2^28 or 2^27 is taken as it is.
        let mut b = Adapter::new(quick());
        assert!(b.inherit(
            &Record {
                level: Level::Run(Setting::Pow28),
                ..r.clone()
            },
            now,
            wall,
            false
        ));
        assert_eq!(b.level(), Some(Level::Run(Setting::Pow28)));
    }

    /// The liveness probe: this process's child is alive until it exits (a zombie is not), and a
    /// process that is not the expected parent's child is not this miner's worker.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_writer_probe_sees_zombies_and_strangers() {
        let me = std::process::id();
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        assert!(writer_alive(child.id(), me));
        assert!(!writer_alive(child.id(), me + 1));
        child.kill().unwrap();
        std::thread::sleep(Duration::from_millis(300));
        assert!(!writer_alive(child.id(), me), "a zombie is not alive");
        child.wait().unwrap();
        assert!(!writer_alive(child.id(), me));
        assert!(!writer_alive(1, me));
        assert!(!writer_alive(0, me));
    }

    /// A measured proof (ZS3d E2E `e10`, proof 3 at 2^27 on a warm server, a sample every 2 s:
    /// each figure is the reading less the idle one before the proof) replayed back to back at a
    /// tight idle level (0.65 GiB over 2^27's line), with no idle sample between proofs: the core
    /// phase's dip and the helper's start transient (-2.08, -4.73 GiB) never drop the level. The
    /// rule of fix round 1 (any busy miss at margin 0) paused on the first proof.
    #[test]
    fn a_measured_proof_replayed_at_a_tight_level_does_not_drop() {
        const E10_P3: [f64; 18] = [
            -1.35, -1.37, -1.37, -1.37, -1.37, -0.3, -2.08, -4.73, -1.67, -1.35, -0.79, -0.8,
            -0.74, -1.08, -0.52, 0.17, 1.88, 6.38,
        ];
        let (_, l27) = lines();
        let idle = l27 + 0.65;
        for allowance in [2 * GIB, 0] {
            let mut a = Adapter::new(Config {
                busy_allowance: allowance,
                ..quick()
            });
            a.started(Duration::ZERO, Setting::Pow27);
            let mut t = 0;
            let mut first = None;
            for _ in 0..20 {
                for d in E10_P3 {
                    t += 2;
                    if let Some(c) = a.observe(&sample(t, idle + d, true)) {
                        first.get_or_insert((t, c.to));
                    }
                }
            }
            if allowance > 0 {
                assert_eq!(first, None);
            } else {
                // Without the allowance (two misses in a row still needed) it pauses at once.
                assert_eq!(first.map(|f| f.1), Some(Level::Paused), "{first:?}");
            }
        }
    }

    /// Fix round 2 (`e12`): critical pressure during a proof is a busy miss (two in a row count,
    /// three counts drop), not a drop on one sample; once the proof is over one critical sample
    /// acts as before.
    #[test]
    fn critical_pressure_during_a_proof_counts_as_a_miss() {
        let crit = |t, busy| Sample {
            pressure: Pressure::Critical,
            ..sample(t, 30.0, busy)
        };
        let mut a = Adapter::new(quick());
        a.started(Duration::ZERO, Setting::Pow27);
        // The measured shape: 3 critical samples inside the helper's phase, then warning, then the
        // proof ends; repeated over back-to-back proofs with idle samples between: no drop.
        let mut t = 0;
        for _ in 0..10 {
            for (p, busy) in [
                (Pressure::Normal, true),
                (Pressure::Critical, true),
                (Pressure::Critical, true),
                (Pressure::Critical, true),
                (Pressure::Warning, true),
                (Pressure::Normal, false),
                (Pressure::Normal, false),
            ] {
                t += 2;
                let s = Sample {
                    pressure: p,
                    ..sample(t, 30.0, busy)
                };
                assert!(a.observe(&s).is_none(), "{t}");
            }
        }
        // Critical through a whole proof: three counts drop it.
        let mut b = Adapter::new(quick());
        b.started(Duration::ZERO, Setting::Pow28);
        assert!(b.observe(&crit(2, true)).is_none());
        assert!(b.observe(&crit(4, true)).is_none());
        assert!(b.observe(&crit(6, true)).is_none());
        let c = b.observe(&crit(8, true)).expect("drop");
        assert_eq!(c.to, Level::Run(Setting::Pow27));
        assert!(c.reason.contains("during a proof"), "{}", c.reason);
        // After the proof one idle critical sample acts at once.
        let mut d = Adapter::new(quick());
        d.started(Duration::ZERO, Setting::Pow28);
        assert!(d.observe(&crit(2, true)).is_none());
        assert_eq!(
            d.observe(&crit(4, false)).map(|c| c.to),
            Some(Level::Run(Setting::Pow27))
        );
    }
}
