//! Where `zkminer run`'s log lines and `PAGE:` lines go besides the terminal (review 6 D1/OJ-3).
//!
//! Headless, the miner logged only to stderr, and the documented Windows service (NSSM) kept no
//! stderr: every line, every `PAGE:` included, was lost. Now a headless run also writes the daily
//! rolling file the dashboard mode writes (`~/.zkminer/logs/zkminer.log`, 14 days), and every run
//! sends each `PAGE:` line to [`PageSink`]:
//! - `~/.zkminer/logs/pages.log`, one timestamped line per page, capped at [`PAGES_CAP`] with one
//!   `.1` generation, which `zkminer status` reads (and exits 2 on while one is unacknowledged);
//!   a page it cannot get is never dropped unsaid ([`append_page`], [`PageSink`]);
//! - on Windows, the Application event log (source `zkminer`, an event id per page code, at most
//!   once per code every [`EVENT_EVERY`]), where Event Viewer, a Task Scheduler trigger or a
//!   monitoring agent sees it.
//!
//! Worker output (target `worker`: a guest's own output reaches it) goes to neither file, so a
//! guest cannot fill the disk through them, and every line written to a file (or headless stderr,
//! which a service wrapper may keep) has its URLs cut to scheme and host
//! (`commands::simulate::redact_urls`): an RPC client's error quotes the request URL, and an
//! operator's RPC URL carries its API key.
//!
//! One event is one line, of bounded length, in every writer ([`clean_event`]): an event may quote
//! what a worker or an RPC sent, and a line break in that text would otherwise start a line that
//! reads as the miner's own (a `PAGE:` line included) in stderr, the journal, a service's log and
//! the rolling file. Such text can still hold the words `PAGE:` in the middle of a line: a page is
//! a line whose message starts with `PAGE`, and `pages.log` holds exactly those.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The most `pages.log` holds before it is moved to `pages.log.1` (and the old `.1` dropped).
pub const PAGES_CAP: u64 = 1024 * 1024;

/// How long a log file that could not be opened is left before it is tried again ([`LogFile`]).
const LOG_RETRY_EVERY: Duration = Duration::from_secs(60);

/// How often [`PageSink`] looks whether pages could not be written to `pages.log`, to page that
/// once ([`Unwritten::page_due`]).
const PAGE_FILE_LOOK_EVERY: Duration = Duration::from_secs(10);

/// How often one page code reaches the event log at most.
#[cfg_attr(not(windows), allow(dead_code))]
const EVENT_EVERY: std::time::Duration = std::time::Duration::from_secs(300);

/// The longest page line kept.
const PAGE_MAX_CHARS: usize = 4096;

/// The most characters of one event a log writer keeps. An event may quote a worker's or an RPC's
/// text, megabytes of it; the longest line the miner writes of its own accord is far shorter.
pub const EVENT_MAX_CHARS: usize = 16 * 1024;

/// `~/.zkminer/logs`.
pub fn logs_dir() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".zkminer")
        .join("logs")
}

/// `pages.log` in `dir`.
pub fn pages_path(dir: &Path) -> PathBuf {
    dir.join("pages.log")
}

/// One line of text as a log file keeps it: control, bidi-control and line-separator characters as
/// spaces (no forged or visually reordered lines), at most [`PAGE_MAX_CHARS`], and every URL cut to
/// its scheme and host.
pub fn clean_line(text: &str) -> String {
    let flat: String = text
        .chars()
        .map(|c| {
            if c.is_control() || zkminer_chain::programs::is_log_unsafe_format(c) {
                ' '
            } else {
                c
            }
        })
        .take(PAGE_MAX_CHARS)
        .collect();
    crate::commands::simulate::redact_urls(&flat)
}

/// The code of a page (`PAGE: LOCK-LATE — …` → `LOCK-LATE`), or `PAGE` for one without.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn page_code(message: &str) -> &str {
    // One parser: the dashboard's banner keys its pages by the same code.
    zkminer_tui::state::page_code(message)
}

/// The event id a page code is reported under (fixed, so a trigger or a monitoring rule can name
/// it); 199 for one not listed.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn event_id(code: &str) -> u32 {
    match code {
        // Locks and funds.
        "SLASHED" => 100,
        "LOCK-LATE" => 101,
        "CHAIN-UNREACHABLE" => 102,
        "PENDING-UNMINED" => 103,
        "FUNDS-SHORT" => 104,
        "CLOCK-SKEW" => 105,
        "JOB-CRASH-LOOP" => 106,
        "ESTIMATE-OVERRUN" => 107,
        "ESTIMATE-REFUSAL" => 108,
        "RATE-EXPIRED" => 109,
        // The account, its secrets and the workers' containment.
        "SECRETS-UNLABELLED" => 110,
        "PRIVILEGED-ACCOUNT" => 111,
        "ELEVATED" => 112,
        "MEDIUM-WORKERS" => 113,
        "WORKER-PRIVILEGES" => 114,
        "PRIVILEGES" => 115,
        "KEY-IN-MACHINE-ENVIRONMENT" => 116,
        "PASSWORD-EXPIRES" => 117,
        "LOW-IL-WORKER-FAILED" => 118,
        "LOW-IL-WARMUP-FAILED" => 119,
        "RUNNING-AS-ROOT" => 120,
        "WORKERS-UNCAPPED" => 121,
        "LOW-DIR-REPAIRED" => 122,
        "LOW-DIR-REPLACED" => 123,
        // The job journal.
        "JOURNAL-CORRUPT" => 130,
        "JOURNAL-UNUSABLE" => 131,
        "JOURNAL-DIVERGED" => 132,
        "JOURNAL-ENTRY-UNREADABLE" => 133,
        "KEY-CHANGED" => 134,
        "JOURNAL-UNWRITABLE" => 135,
        "JOURNAL-OTHER-DEPLOYMENT" => 136,
        // The slash latch's stake check, and the refused-account hold.
        "STAKE-DROP" => 140,
        "SLEPT-WHILE-HOLDING" => 141,
        // A stake `zkminer stake` asked the running miner for.
        "STAKE-REQUEST" => 142,
        // The slash latch's block mark was wrong (a reset chain, a fork, a wrong answer).
        "LATCH-MARK-MOVED" => 143,
        // The daily penalty budget, and a second miner on the key.
        "PENALTY-BUDGET" => 144,
        "RELEASE-PENALTY" => 145,
        "SECOND-SENDER" => 146,
        // An SP1 job that got past the pre-claim checks, and one whose proof fails on its GPU
        // backend alone.
        "PRECLAIM-MISS" => 147,
        "BACKEND-DIVERGENCE" => 148,
        // No new job is claimed (of a proof system, or at all) until the cause is gone.
        "DEPLOYMENT-UNVERIFIED" => 170,
        "RISC0-UNVERIFIED" => 171,
        "SP1-UNVERIFIED" => 172,
        "PQ-UNIT-NOT-READY" => 173,
        "NOTHING-PROVES" => 174,
        "POST-CLAIM-FAILURES" => 175,
        "PROTOCOL-PAUSED" => 176,
        "CONNECTOR-SELF-TEST" => 177,
        // A miner short of ETH for one more claim, nothing held at risk.
        "FUNDS-LOW-IDLE" => 180,
        // A held lock that needs the operator before its deadline.
        "NONCE-JAMMED" => 181,
        "LOCKS-KEPT" => 182,
        "SYS-RAND-RULE" => 183,
        "FULFIL-DESCRIPTOR" => 184,
        // Chain watch, workers and the host.
        "LOCK-AT-RISK" => 150,
        "WORKERS-RECYCLED" => 151,
        "DISK-LOW" => 152,
        "MINER-CRASHED" => 153,
        "HOST-RELEASE" => 154,
        "BACKEND-UNAVAILABLE" => 155,
        "SETUP-FAILING" => 156,
        "SEGMENT-DISK-UNREADABLE" => 157,
        "PAGES-UNWRITABLE" => 158,
        "LOG-FILE-UNWRITABLE" => 159,
        // Cards.
        "CARD-HUNG" => 190,
        // Key copies.
        "KEY-FILE-READABLE" => 160,
        "SECRETS-IN-SNAPSHOT" => 161,
        "SNAPSHOT-UNCHECKED" => 162,
        "SECRET-WAS-OPEN" => 163,
        "CONFIG-READABLE" => 164,
        "PROVIDER-KEYS-IN-SNAPSHOT" => 165,
        "KEY-IN-CLOUD-FOLDER" => 166,
        "CONFIG-UNLABELLED" => 167,
        "KEY-IN-POWERSHELL-LOG" => 168,
        // The service account's logon right, the power source, and a config read with keys left
        // out or read again.
        "SERVICE-LOGON-RIGHT" => 198,
        "ON-BATTERY" => 203,
        "CONFIG-KEYS-IGNORED" => 204,
        "CONFIG-READ" => 205,
        // The Keccak STARK route: its rate, its tips, its records and its CPU unit.
        "PQ-RECORD-UNWRITABLE" => 206,
        "PQ-UNIT-FAILED" => 207,
        "PQ-TIP-ABOVE-CEILING" => 208,
        "RATE-INVALID" => 209,
        // Which card a worker is on.
        "GPU-GONE" => 185,
        "INTEL-GPU-UNPINNED" => 186,
        // A worker the miner will not start, for something on this host it does not trust.
        "WORKER-REPLACEABLE" => 187,
        "AMD-DEVDRIVER-PIPE" => 188,
        "KFD-TREE-PLANTED" => 189,
        // The workers' start and end, and the outage recycle's port probe.
        "PORTS-EXHAUSTED" => 191,
        "APP-CONTROL-BLOCKED" => 192,
        "WORKER-JOB-REFUSED" => 193,
        "WORKER-UNKILLABLE" => 194,
        "THREAD-REFUSED" => 195,
        "CPU-CAP-UNAVAILABLE" => 196,
        "WORKER-UI-LIMITS-OFF" => 197,
        // Host memory: what a worker or a zkVM's proofs take of RAM and commit.
        "MEASURE-MEMORY-LIMIT" => 200,
        "HOST-COMMIT-TOO-SMALL" => 201,
        "HOST-RAM-TOO-SMALL" => 202,
        "HOST-COMMIT-SHORT" => 210,
        // The RPC endpoint's loopback listener could not be trusted, or not be seen.
        "RPC-LISTENER-UNTRUSTED" => 218,
        "RPC-LISTENER-UNSEEN" => 219,
        _ => 199,
    }
}

/// Append `line` to `pages.log` in `dir` (made if missing), first moving a file that `line` would
/// take past `cap` bytes to `pages.log.1`. A move that fails (a reader holds the file open without
/// delete sharing, as Python's `open()` does: measured) loses no page: the file is appended to
/// past `cap` meanwhile, up to four times it, and the move is tried again with every page; only a
/// page that would take it past that is refused, and its caller says so ([`PageSink`]).
pub fn append_page(dir: &Path, line: &str, cap: u64) -> std::io::Result<()> {
    append_page_with(dir, line, cap, cap.saturating_mul(4), |from, to| {
        std::fs::rename(from, to)
    })
}

/// [`append_page`] with the hard cap `hard_cap` and the move `rename` (a test's that fails).
fn append_page_with(
    dir: &Path,
    line: &str,
    cap: u64,
    hard_cap: u64,
    rename: impl Fn(&Path, &Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let path = pages_path(dir);
    let len = std::fs::metadata(&path).map_or(0, |m| m.len());
    let add = line.len() as u64 + 1;
    if len > 0 && len + add > cap {
        let mut old = path.as_os_str().to_owned();
        old.push(".1");
        // A rename over an existing file is atomic on both platforms (MoveFileEx with replace).
        if let Err(e) = rename(&path, Path::new(&old)) {
            if len + add > hard_cap {
                return Err(std::io::Error::new(
                    e.kind(),
                    format!(
                        "it is full ({len} bytes) and could not be moved to {}: {e}",
                        Path::new(&old).display()
                    ),
                ));
            }
        }
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)?;
    file.write_all(format!("{line}\n").as_bytes())
}

/// [`append_page`], tried twice more after a short wait: a program that holds `pages.log` for a
/// moment (a scanner, a reader) costs no page.
fn append_retrying(dir: &Path, line: &str, cap: u64) -> std::io::Result<()> {
    let mut result = append_page(dir, line, cap);
    for wait in [20, 80] {
        if result.is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(wait));
        result = append_page(dir, line, cap);
    }
    result
}

/// The pages in `dir` (`pages.log.1`, then `pages.log`), oldest first, as (unix seconds, line).
/// A line whose timestamp does not parse counts as time 0.
pub fn read_pages(dir: &Path) -> Vec<(i64, String)> {
    let mut old = pages_path(dir).into_os_string();
    old.push(".1");
    [PathBuf::from(old), pages_path(dir)]
        .iter()
        .filter_map(|p| std::fs::read_to_string(p).ok())
        .flat_map(|text| {
            text.lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| {
                    let at = l
                        .split_once(' ')
                        .and_then(|(t, _)| chrono::DateTime::parse_from_rfc3339(t).ok())
                        .map_or(0, |t| t.timestamp());
                    (at, l.to_string())
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

/// `pages.ack` in `dir`: the unix time up to which pages were acknowledged (`zkminer status
/// --ack`).
pub fn ack_path(dir: &Path) -> PathBuf {
    dir.join("pages.ack")
}

/// The acknowledged-up-to time in `dir`, 0 when none.
pub fn read_ack(dir: &Path) -> i64 {
    std::fs::read_to_string(ack_path(dir))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

/// Acknowledge every page up to `now` (unix seconds). Written to a temporary file and renamed over
/// `pages.ack`, so a crash or a full disk mid-write never leaves an empty or partial one (read as
/// 0: every page unacknowledged again).
pub fn write_ack(dir: &Path, now: i64) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let path = ack_path(dir);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{}.tmp", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let written = std::fs::File::create(&tmp).and_then(|mut f| {
        f.write_all(now.to_string().as_bytes())?;
        f.sync_all()
    });
    // A rename over an existing file is atomic on both platforms (MoveFileEx with replace). Tried
    // twice more after a short wait: a program that holds `pages.ack` for a moment (a scanner, a
    // reader) does not fail the acknowledgement.
    let renamed = written.and_then(|()| {
        let mut result = std::fs::rename(&tmp, &path);
        for wait in [20, 80] {
            if result.is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(wait));
            result = std::fs::rename(&tmp, &path);
        }
        result
    });
    match renamed {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Pages that could not be written to `pages.log` since the last that was ([`PageSink`]).
#[derive(Debug, Default)]
struct Unwritten {
    /// How many, the stamp of the first, and why the last could not be written.
    count: u64,
    since: String,
    why: String,
    /// Whether the page about them was raised for this stretch: once.
    raised: bool,
}

impl Unwritten {
    /// The page stamped `stamp` could not be written: `why`.
    fn missed(&mut self, stamp: &str, why: &str) {
        if self.count == 0 {
            self.since = stamp.to_string();
        }
        self.count += 1;
        self.why = why.to_string();
    }

    /// The line `pages.log` gets before the next page once it can be written again, so that
    /// `zkminer status` and the dashboard's banner show pages are missing from it; `None` when
    /// none are.
    fn lost_line(&self, stamp: &str) -> Option<String> {
        (self.count > 0).then(|| {
            format!(
                "{stamp} PAGE: PAGES-LOST — {} page(s) from {} on could not be written to this \
                 file ({}): each is in the log file (zkminer.log) and, on Windows, the Application \
                 event log",
                self.count, self.since, self.why
            )
        })
    }

    /// The page about the pages not written to `pages` (the file), once a stretch. Raised later,
    /// from a thread of its own: an event cannot be logged from inside the layer that records one.
    fn page_due(&mut self, pages: &Path) -> Option<String> {
        if self.count == 0 || self.raised {
            return None;
        }
        self.raised = true;
        Some(format!(
            "PAGE: PAGES-UNWRITABLE — {} could not be written since {} ({}): {} page(s) since then \
             are only in the log file (zkminer.log) and, on Windows, the Application event log, \
             and `zkminer status` does not show them. Another program may hold it open (close \
             it), or the disk is full; it is tried again with every page, and the first one \
             written says how many it missed",
            pages.display(),
            self.since,
            self.why,
            self.count
        ))
    }
}

/// [`page_stamp`]'s time, in unix seconds (the dashboard's copy of a page carries it too).
pub fn page_time(dir: &Path, now: i64) -> i64 {
    now.max(read_ack(dir).saturating_add(1))
}

/// The time a page logged at `now` (unix seconds) is stamped with in `dir`'s `pages.log`: `now`, but
/// always after the acknowledgement in `pages.ack`. An acknowledgement is a time, and every page
/// stamped at or before it counts as acknowledged: after the clock is set back (a clock that ran
/// ahead, corrected), the pages of the next stretch would otherwise be stamped before an earlier
/// acknowledgement and never shown as new, by `zkminer status` or the dashboard.
pub fn page_stamp(dir: &Path, now: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(page_time(dir, now), 0)
        .unwrap_or_default()
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

/// A `tracing` layer that sends each WARN or ERROR event whose message starts with `PAGE` (and
/// that is not worker output) to `pages.log` and, on Windows, the event log.
///
/// A page `pages.log` cannot take (held open by another program, the disk full) is never dropped
/// unsaid: it is tried again at once, then marked in the log file after the page's own line (the
/// log layers wrote it before this one), the next page written there is preceded by a
/// `PAGES-LOST` line that says how many were not, and one `PAGES-UNWRITABLE` page is raised for
/// the stretch, from a thread of its own ([`Unwritten`]).
pub struct PageSink {
    dir: PathBuf,
    /// Whether pages also go to the event log (not from tests).
    #[cfg_attr(not(windows), allow(dead_code))]
    event_log: bool,
    #[cfg(windows)]
    last_event: std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>,
    unwritten: Arc<Mutex<Unwritten>>,
    /// The log file's writer, for the mark of a page `pages.log` did not get.
    marker: Option<tracing_appender::non_blocking::NonBlocking>,
}

impl PageSink {
    /// The miner's sink. The dashboard reads its pages back from `dir` too, so the PAGE banner
    /// shows the unacknowledged pages of an earlier run before `[A]` can acknowledge them
    /// ([`zkminer_tui::state::set_page_log`]).
    /// `marker` is the log file's writer, where a page `pages.log` did not get is marked.
    pub fn new(dir: PathBuf, marker: Option<tracing_appender::non_blocking::NonBlocking>) -> Self {
        let read_dir = dir.clone();
        zkminer_tui::state::set_page_log(move || read_pages(&read_dir));
        let unwritten = Arc::new(Mutex::new(Unwritten::default()));
        let (watched, pages) = (unwritten.clone(), pages_path(&dir));
        // The page about pages not written, from outside the layer that records them.
        let _ = std::thread::Builder::new()
            .name("zkminer-pages".into())
            .spawn(move || loop {
                std::thread::sleep(PAGE_FILE_LOOK_EVERY);
                let due = watched
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .page_due(&pages);
                if let Some(page) = due {
                    tracing::error!("{page}");
                }
            });
        Self {
            dir,
            event_log: true,
            #[cfg(windows)]
            last_event: Default::default(),
            unwritten,
            marker,
        }
    }

    /// A sink that writes `pages.log` only (and that the dashboard does not read from).
    #[cfg(test)]
    fn files_only(dir: PathBuf) -> Self {
        Self {
            dir,
            event_log: false,
            #[cfg(windows)]
            last_event: Default::default(),
            unwritten: Default::default(),
            marker: None,
        }
    }

    /// Record one page (already cleaned).
    fn page(&self, text: &str) {
        let stamp = page_stamp(&self.dir, chrono::Utc::now().timestamp());
        {
            let mut unwritten = self.unwritten.lock().unwrap_or_else(|p| p.into_inner());
            let line = format!("{stamp} {text}");
            let lines = match unwritten.lost_line(&stamp) {
                Some(lost) => format!("{lost}\n{line}"),
                None => line,
            };
            match append_retrying(&self.dir, &lines, PAGES_CAP) {
                Ok(()) => *unwritten = Unwritten::default(),
                Err(e) => {
                    unwritten.missed(&stamp, &e.to_string());
                    // Written to the file's writer as it is, never logged: no event may be logged
                    // from inside this layer.
                    if let Some(mut file) = self.marker.clone() {
                        let _ = file.write_all(
                            format!(
                                "{stamp}  WARN the page above is not in {} ({e}): `zkminer \
                                 status` does not show it\n",
                                pages_path(&self.dir).display()
                            )
                            .as_bytes(),
                        );
                    }
                }
            }
        }
        #[cfg(windows)]
        if self.event_log {
            let code = page_code(text).to_string();
            let mut last = self.last_event.lock().unwrap_or_else(|p| p.into_inner());
            let due = last.get(&code).is_none_or(|t| t.elapsed() >= EVENT_EVERY);
            if due {
                last.insert(code.clone(), std::time::Instant::now());
                drop(last);
                event_log::report(event_id(&code), text);
            }
        }
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for PageSink {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if *event.metadata().level() > tracing::Level::WARN || event.metadata().target() == "worker"
        {
            return;
        }
        struct Message(Option<String>);
        impl tracing::field::Visit for Message {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.0 = Some(format!("{value:?}"));
                }
            }
        }
        let mut m = Message(None);
        event.record(&mut m);
        if let Some(msg) = m.0.filter(|s| s.starts_with("PAGE")) {
            self.page(&clean_line(&msg));
        }
    }
}

/// The Windows Application event log, through `ReportEventW` (source `zkminer`; registered by the
/// README's `New-EventLog`, else Event Viewer shows the text under "description not found").
#[cfg(windows)]
mod event_log {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegisterEventSourceW(server: *const u16, source: *const u16) -> *mut c_void;
        fn ReportEventW(
            log: *mut c_void,
            kind: u16,
            category: u16,
            event_id: u32,
            user_sid: *const c_void,
            num_strings: u16,
            data_size: u32,
            strings: *const *const u16,
            data: *const c_void,
        ) -> i32;
    }

    const EVENTLOG_ERROR_TYPE: u16 = 0x1;

    /// Report `text` as an error event `id`. The source handle is opened once and kept.
    pub(super) fn report(id: u32, text: &str) {
        static SOURCE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        let source = *SOURCE.get_or_init(|| {
            let name: Vec<u16> = std::ffi::OsStr::new("zkminer")
                .encode_wide()
                .chain([0])
                .collect();
            // SAFETY: the local computer (NULL) and a NUL-terminated name.
            unsafe { RegisterEventSourceW(std::ptr::null(), name.as_ptr()) as usize }
        });
        if source == 0 {
            return;
        }
        let text: Vec<u16> = std::ffi::OsStr::new(text)
            .encode_wide()
            .filter(|c| *c != 0)
            .chain([0])
            .collect();
        let strings = [text.as_ptr()];
        // SAFETY: an open source handle, one NUL-terminated string that outlives the call, no SID
        // and no data.
        unsafe {
            ReportEventW(
                source as *mut c_void,
                EVENTLOG_ERROR_TYPE,
                0,
                id,
                std::ptr::null(),
                1,
                0,
                strings.as_ptr(),
                std::ptr::null(),
            )
        };
    }
}

/// The length in bytes of the colour sequence `text` starts with, if it is one the log formatter
/// writes itself: `ESC [`, parameters, `m`, each parameter a reset, bold, dimmed or italic (0 to
/// 3) or a foreground colour (30 to 37, 39, 90 to 97). Not one that hides text or moves the cursor
/// (conceal, a background, any other sequence).
fn colour_sequence_len(text: &str) -> Option<usize> {
    let params = text.strip_prefix("\u{1b}[")?;
    let end = params
        .bytes()
        .take(16)
        .position(|b| !(b.is_ascii_digit() || b == b';'))?;
    if params.as_bytes()[end] != b'm' {
        return None;
    }
    params[..end]
        .split(';')
        .all(|p| p.is_empty() || matches!(p.parse::<u8>(), Ok(0..=3 | 30..=37 | 39 | 90..=97)))
        .then_some(2 + end + 1)
}

/// One formatted event as a log writer keeps it: one line. Inside it every control character (a
/// line break above all), bidi control and line separator becomes a space, the text is cut at
/// [`EVENT_MAX_CHARS`] (saying how much was left out), and every URL is cut to its scheme and
/// host. The event's own final newline is kept.
///
/// An escape character stays only as one of the formatter's colour sequences
/// ([`colour_sequence_len`]), and only in an event the formatter coloured: such an event begins
/// with one (its timestamp's or its level's). The formatter escapes what a message quotes but not
/// what a field does, so any other escape character is quoted text; a file's lines, which are not
/// coloured, keep none.
pub fn clean_event(text: &str) -> String {
    let (body, newline) = match text.strip_suffix('\n') {
        Some(body) => (body, "\n"),
        None => (text, ""),
    };
    let coloured = colour_sequence_len(body).is_some();
    let mut flat = String::with_capacity(body.len().min(4 * EVENT_MAX_CHARS));
    let mut kept = 0usize;
    let mut rest = body;
    while let Some(c) = rest.chars().next() {
        if kept >= EVENT_MAX_CHARS {
            break;
        }
        // Whole, so the cut never falls inside one.
        if let Some(len) = colour_sequence_len(rest).filter(|_| coloured) {
            flat.push_str(&rest[..len]);
            rest = &rest[len..];
            kept += len;
            continue;
        }
        flat.push(
            if c.is_control() || zkminer_chain::programs::is_log_unsafe_format(c) {
                ' '
            } else {
                c
            },
        );
        kept += 1;
        rest = &rest[c.len_utf8()..];
    }
    if !rest.is_empty() {
        if coloured {
            // No colour of the part left out reaches the lines after it.
            flat.push_str("\u{1b}[0m");
        }
        flat.push_str(&format!(
            " … [{} more bytes of this line not logged]",
            rest.len()
        ));
    }
    let mut out = crate::commands::simulate::redact_urls(&flat);
    out.push_str(newline);
    out
}

/// A writer that keeps each event it is given as one bounded line with every URL cut to its scheme
/// and host ([`clean_event`]). The log layer hands a writer one whole formatted event per call.
pub struct Redacting<W>(pub W);

impl<W: Write> Write for Redacting<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let text = String::from_utf8_lossy(buf);
        self.0.write_all(clean_event(&text).as_bytes())?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

/// [`Redacting`] for a `MakeWriter`.
pub struct RedactingMake<M>(pub M);

impl<'a, M: tracing_subscriber::fmt::MakeWriter<'a>> tracing_subscriber::fmt::MakeWriter<'a>
    for RedactingMake<M>
{
    type Writer = Redacting<M::Writer>;

    fn make_writer(&'a self) -> Self::Writer {
        Redacting(self.0.make_writer())
    }
}

/// Today's file of [`LogFile`] in [`logs_dir`], for messages that send the operator to it:
/// the appender names each day's file `zkminer.log.<UTC date>`, so a bare `zkminer.log` does not
/// exist.
pub fn todays_log_path() -> PathBuf {
    logs_dir().join(format!(
        "zkminer.log.{}",
        chrono::Utc::now().format("%Y-%m-%d")
    ))
}

/// The target of a log line for the log file only: what the miner also printed to its console
/// itself (a force exit's report, the last error, the headless banner), which the console's log
/// layer would print a second time.
pub const FILE_ONLY: &str = "zkminer::file_only";

/// The log file's writer guard, kept until [`flush_file_log`] (dropping it writes out what the
/// file's writer still holds).
static FILE_GUARD: std::sync::Mutex<Option<tracing_appender::non_blocking::WorkerGuard>> =
    std::sync::Mutex::new(None);

/// Keep the log file's writer guard (a run's) until the process exits ([`flush_file_log`]).
pub fn keep_file_guard(guard: tracing_appender::non_blocking::WorkerGuard) {
    *FILE_GUARD.lock().unwrap_or_else(|p| p.into_inner()) = Some(guard);
}

/// Whether this process logs to a file ([`keep_file_guard`]).
pub fn file_log_active() -> bool {
    FILE_GUARD
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .is_some()
}

/// Before the process exits: what the log file's writer still holds is written out (a force exit
/// or an exit code skips the destructors that did it). Lines logged after it reach no file. On a
/// thread of its own, given 2 s: the writer's shutdown may print with `println!`, which waits on a
/// paused console and panics on one gone away, and an exit must still exit.
pub fn flush_file_log() {
    let Some(guard) = FILE_GUARD.lock().unwrap_or_else(|p| p.into_inner()).take() else {
        return;
    };
    let (done, wait) = std::sync::mpsc::channel();
    let dropper = std::thread::Builder::new()
        .name("zkminer-log-flush".into())
        .spawn(move || {
            drop(guard);
            let _ = done.send(());
        });
    if dropper.is_ok() {
        let _ = wait.recv_timeout(std::time::Duration::from_secs(2));
    }
}

/// The daily rolling `zkminer.log` in `dir`, two weeks of it, opened now.
fn open_rolling(dir: &Path) -> Result<tracing_appender::rolling::RollingFileAppender, String> {
    // The directory first (W10-DOC): the builder prunes old files before it creates it, and on a
    // fresh install its read_dir failure reached stderr.
    let _ = std::fs::create_dir_all(dir);
    tracing_appender::rolling::Builder::new()
        .rotation(tracing_appender::rolling::Rotation::DAILY)
        .filename_prefix("zkminer.log")
        .max_log_files(14)
        .build(dir)
        .map_err(|e| e.to_string())
}

/// The daily rolling `zkminer.log` in a directory, two weeks of it (the dashboard's and a headless
/// run's), as a writer that never stops the miner. One that cannot be opened (the directory
/// unwritable or a file, today's file held by a program that denies write sharing: measured) is
/// tried again as lines come, at most every [`LOG_RETRY_EVERY`]; the lines meanwhile are counted,
/// not kept (a headless run still writes them to stderr, and the pages still reach `pages.log` and,
/// on Windows, the event log), and the first line once the file opens says how many were not. It
/// used to fall back to `rolling::daily`, which opens the same file and panics when it cannot: the
/// miner did not start, every lock it held undriven, for as long as the cause lasted.
pub struct LogFile {
    dir: PathBuf,
    file: Option<tracing_appender::rolling::RollingFileAppender>,
    retry_every: Duration,
    tried: Instant,
    /// Lines not kept since the file could not be opened, when the first came, and why.
    missed: u64,
    since: String,
    why: String,
}

impl LogFile {
    /// The writer for `dir` (made if missing), and why the file could not be opened, if it could
    /// not.
    pub fn open(dir: &Path) -> (Self, Option<String>) {
        Self::open_retrying(dir, LOG_RETRY_EVERY)
    }

    /// [`LogFile::open`], tried again at most every `retry_every`.
    fn open_retrying(dir: &Path, retry_every: Duration) -> (Self, Option<String>) {
        let (file, why) = match open_rolling(dir) {
            Ok(file) => (Some(file), None),
            Err(why) => (None, Some(why)),
        };
        let log = Self {
            dir: dir.to_path_buf(),
            file,
            retry_every,
            tried: Instant::now(),
            missed: 0,
            since: String::new(),
            why: why.clone().unwrap_or_default(),
        };
        (log, why)
    }
}

impl Write for LogFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.file.is_none() && self.tried.elapsed() >= self.retry_every {
            self.tried = Instant::now();
            match open_rolling(&self.dir) {
                Ok(file) => self.file = Some(file),
                Err(why) => self.why = why,
            }
        }
        let stamp = || chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let Some(file) = &mut self.file else {
            if self.missed == 0 {
                self.since = stamp();
            }
            self.missed += 1;
            return Ok(buf.len());
        };
        if self.missed > 0 {
            let note = format!(
                "{}  WARN the log file could not be opened from {} on ({}): {} line(s) of the log \
                 since then are not in it\n",
                stamp(),
                self.since,
                self.why,
                self.missed
            );
            file.write_all(note.as_bytes())?;
            self.missed = 0;
        }
        file.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.as_mut().map_or(Ok(()), |file| file.flush())
    }
}

/// The page of a log file that could not be opened (`why`) in `dir`, where its lines go meanwhile
/// (`meanwhile`: stderr, or nowhere for the dashboard): `LOG-FILE-UNWRITABLE`.
pub fn log_file_unwritable_page(dir: &Path, why: &str, meanwhile: &str) -> String {
    format!(
        "PAGE: LOG-FILE-UNWRITABLE — the log file in {} could not be opened ({why}): {meanwhile} \
         until it can be, tried again every minute as lines come (another program may hold today's \
         file open, or the folder is not writable). Pages still reach pages.log and, on Windows, \
         the Application event log",
        dir.display()
    )
}

/// The variable that forwards worker (guest) output to stderr line by line: `stderr`. Unset, a
/// worker's output is only counted (`zkminer_prover::worker::WorkerOutput::Tally`). A debugging
/// aid, unsafe with a hostile guest: what it prints then reaches stderr, and a service wrapper's
/// file of it.
pub const WORKER_OUTPUT_ENV: &str = "ZKMINER_WORKER_OUTPUT";

/// Whether [`WORKER_OUTPUT_ENV`] is `stderr` (case ignored, surrounding blanks trimmed).
pub fn worker_output_opt_in(value: Option<&str>) -> bool {
    value.is_some_and(|v| v.trim().eq_ignore_ascii_case("stderr"))
}

/// [`worker_output_opt_in`] from this process's environment.
pub fn worker_output_to_stderr() -> bool {
    worker_output_opt_in(std::env::var(WORKER_OUTPUT_ENV).ok().as_deref())
}

/// The filter of a log writer: `filter` (which may come from `RUST_LOG`), but never below WARN for
/// this program's own targets (`zkminer*`): an inherited `RUST_LOG=error`, or one that names only
/// other crates, would otherwise hide the miner's warnings and its `PAGE` lines.
pub fn writer_filter<S>(filter: &str) -> impl tracing_subscriber::layer::Filter<S>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    use tracing_subscriber::filter::FilterExt;
    tracing_subscriber::EnvFilter::new(filter).or(tracing_subscriber::filter::filter_fn(|m| {
        *m.level() <= tracing::Level::WARN && m.target().starts_with("zkminer")
    }))
}

/// The filter of a layer that takes `PAGE` lines ([`PageSink`], the dashboard's): WARN and above,
/// whatever the log filter says, so no `RUST_LOG` value can stop a page.
pub fn page_filter() -> tracing_subscriber::filter::LevelFilter {
    tracing_subscriber::filter::LevelFilter::WARN
}

/// The subscriber of a headless `zkminer run`: `stderr` as before (colour when `ansi`) and the
/// rolling `file` at `filter` ([`writer_filter`]), and [`PageSink`] in `dir` at [`page_filter`]
/// (out of reach of `filter`); URLs cut to their host in both
/// writers. Worker output (target `worker`) is kept out of the file always, and out of stderr unless
/// `worker_to_stderr` ([`WORKER_OUTPUT_ENV`]): a service wrapper keeps stderr in a file it does not
/// bound (review 7 LD-2).
fn headless_subscriber<E, F>(
    filter: &str,
    stderr: E,
    ansi: bool,
    worker_to_stderr: bool,
    file: F,
    sink: PageSink,
) -> impl tracing::Subscriber + Send + Sync + 'static
where
    E: for<'w> tracing_subscriber::fmt::MakeWriter<'w> + Send + Sync + 'static,
    F: for<'w> tracing_subscriber::fmt::MakeWriter<'w> + Send + Sync + 'static,
{
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::Layer;
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(RedactingMake(stderr))
                .with_target(false)
                .with_ansi(ansi)
                .with_filter(tracing_subscriber::filter::filter_fn(move |m| {
                    (worker_to_stderr || m.target() != "worker") && m.target() != FILE_ONLY
                }))
                .with_filter(writer_filter(filter)),
        )
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(RedactingMake(file))
                .with_target(false)
                .with_ansi(false)
                .with_filter(tracing_subscriber::filter::filter_fn(|m| {
                    m.target() != "worker"
                }))
                .with_filter(writer_filter(filter)),
        )
        .with(sink.with_filter(page_filter()))
}

/// Logging for a headless `zkminer run` ([`headless_subscriber`] on stderr and the daily rolling
/// file in `dir`, [`LogFile`]: one that cannot be opened is paged, `LOG-FILE-UNWRITABLE`, and
/// tried again). Returns the file writer's guard, to hold until exit. Stderr is written through
/// the run's console queue (`console::stderr_writer`): a console or pipe that stops taking output
/// then costs console lines, never a thread of the miner's.
pub fn init_headless_run(filter: &str, dir: &Path) -> tracing_appender::non_blocking::WorkerGuard {
    use tracing_subscriber::util::SubscriberInitExt;
    let (log_file, unopened) = LogFile::open(dir);
    let (file, guard) = tracing_appender::non_blocking(log_file);
    let ansi = std::io::IsTerminal::is_terminal(&std::io::stderr());
    headless_subscriber(
        filter,
        crate::console::stderr_writer(),
        ansi,
        worker_output_to_stderr(),
        file.clone(),
        PageSink::new(dir.to_path_buf(), Some(file)),
    )
    .init();
    if let Some(why) = unopened {
        tracing::error!(
            "{}",
            log_file_unwritable_page(dir, &why, "the log goes to stderr only")
        );
    }
    guard
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("zkminer-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn page_codes_and_event_ids() {
        assert_eq!(page_code("PAGE: LOCK-LATE — job 0x12"), "LOCK-LATE");
        assert_eq!(
            page_code("PAGE: PRIVILEGED-ACCOUNT refused; holding"),
            "PRIVILEGED-ACCOUNT"
        );
        assert_eq!(
            page_code("PAGE: JOURNAL-CORRUPT: the job journal"),
            "JOURNAL-CORRUPT"
        );
        assert_eq!(page_code("PAGE something else"), "PAGE");
        assert_eq!(event_id("SLASHED"), 100);
        assert_eq!(event_id("LOCK-LATE"), 101);
        assert_eq!(event_id("SECRETS-UNLABELLED"), 110);
        assert_eq!(event_id("PASSWORD-EXPIRES"), 117);
        assert_eq!(event_id("STAKE-DROP"), 140);
        assert_eq!(event_id("WORKERS-RECYCLED"), 151);
        assert_eq!(event_id("SETUP-FAILING"), 156);
        assert_eq!(
            page_code("PAGE: SETUP-FAILING (SP1, unpack) — SP1's one-time setup"),
            "SETUP-FAILING"
        );
        assert_eq!(event_id("GPU-GONE"), 185);
        assert_eq!(event_id("INTEL-GPU-UNPINNED"), 186);
        assert_eq!(event_id("SECRETS-IN-SNAPSHOT"), 161);
        assert_eq!(event_id("SECRET-WAS-OPEN"), 163);
        assert_eq!(event_id("LOW-DIR-REPAIRED"), 122);
        assert_eq!(event_id("LOW-DIR-REPLACED"), 123);
        assert_eq!(event_id("SEGMENT-DISK-UNREADABLE"), 157);
        assert_eq!(event_id("CONFIG-READABLE"), 164);
        assert_eq!(event_id("PROVIDER-KEYS-IN-SNAPSHOT"), 165);
        assert_eq!(event_id("KEY-IN-CLOUD-FOLDER"), 166);
        assert_eq!(event_id("CONFIG-UNLABELLED"), 167);
        assert_eq!(event_id("KEY-IN-POWERSHELL-LOG"), 168);
        assert_eq!(event_id("PAGES-UNWRITABLE"), 158);
        assert_eq!(event_id("LOG-FILE-UNWRITABLE"), 159);
        assert_eq!(event_id("PQ-RECORD-UNWRITABLE"), 206);
        assert_eq!(event_id("RATE-INVALID"), 209);
        assert_eq!(event_id("WORKER-REPLACEABLE"), 187);
        assert_eq!(event_id("AMD-DEVDRIVER-PIPE"), 188);
        assert_eq!(event_id("KFD-TREE-PLANTED"), 189);
        for (code, id) in [
            ("PORTS-EXHAUSTED", 191),
            ("APP-CONTROL-BLOCKED", 192),
            ("WORKER-JOB-REFUSED", 193),
            ("WORKER-UNKILLABLE", 194),
            ("THREAD-REFUSED", 195),
            ("CPU-CAP-UNAVAILABLE", 196),
            ("WORKER-UI-LIMITS-OFF", 197),
        ] {
            assert_eq!(event_id(code), id, "{code}");
        }
        assert_eq!(event_id("CARD-HUNG"), 190);
        assert_eq!(event_id("PAGE"), 199);
        assert_eq!(event_id("SOMETHING-NEW"), 199);
    }

    /// No two page codes share an event id (a trigger or a monitoring rule names a code by its id),
    /// and none has 199, the id every code not listed shares: every `"CODE" => id` arm of
    /// [`event_id`], read from this file, checked against the function itself.
    #[test]
    fn every_page_code_has_an_event_id_of_its_own() {
        let body = include_str!("logging.rs")
            .split("pub fn event_id(code: &str) -> u32 {")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("event_id's body");
        let arms: Vec<(&str, u32)> = body
            .lines()
            .filter_map(|line| {
                let (code, id) = line.trim().split_once(" => ")?;
                let code = code.strip_prefix('"')?.strip_suffix('"')?;
                Some((code, id.trim_end_matches(',').parse().ok()?))
            })
            .collect();
        assert!(arms.len() >= 40, "only {} arms read: {arms:?}", arms.len());
        let mut seen = std::collections::BTreeMap::new();
        for (code, id) in &arms {
            assert_eq!(event_id(code), *id, "{code}");
            assert_ne!(*id, 199, "{code} has the id of the codes not listed");
            if let Some(other) = seen.insert(*id, *code) {
                panic!("{code} and {other} share the event id {id}");
            }
        }
    }

    /// The `(code, event id)` pairs of [`event_id`], read from its source: the README's table is
    /// checked against them.
    fn event_ids_in_source() -> Vec<(String, u32)> {
        let src = include_str!("logging.rs");
        let body = &src[src.find("pub fn event_id(").unwrap()..];
        let body = &body[..body.find("_ => 199").unwrap()];
        let mut ids: Vec<(String, u32)> = body
            .lines()
            .filter_map(|l| {
                let (code, id) = l.trim().strip_prefix('"')?.split_once("\" => ")?;
                Some((code.to_string(), id.strip_suffix(',')?.parse().ok()?))
            })
            .collect();
        ids.sort_by_key(|(_, id)| *id);
        ids
    }

    /// The README's table of event ids (between its markers) is every code [`event_id`] names,
    /// with its id, and nothing else: an alert built from it misses none. Print the table to
    /// paste when it is not.
    #[test]
    fn the_readme_lists_every_event_id() {
        let ids = event_ids_in_source();
        assert!(ids.len() > 40, "{ids:?}");
        for (code, id) in &ids {
            assert_eq!(event_id(code), *id, "{code}");
        }
        let mut seen = std::collections::HashSet::new();
        assert!(
            ids.iter().all(|(_, id)| seen.insert(*id)),
            "an id used twice: {ids:?}"
        );
        let mut table = String::from("| Code | Event id |\n|---|---|\n");
        for (code, id) in &ids {
            table.push_str(&format!("| `{code}` | {id} |\n"));
        }
        let readme = include_str!("../../../README.md").replace("\r\n", "\n");
        let (start, end) = ("<!-- event-ids: start -->\n", "<!-- event-ids: end -->");
        let listed = readme
            .split_once(start)
            .and_then(|(_, rest)| rest.split_once(end))
            .map(|(listed, _)| listed);
        assert_eq!(
            listed,
            Some(table.as_str()),
            "README.md's event id table is not logging.rs's; between its markers it should be:\n{table}"
        );
    }

    /// Every page the miner raises starts with a code of its own (`PAGE: CODE …`): the banner,
    /// `[A]` and the event log's 5-minute window are keyed by it, so pages without one (or with a
    /// count or an id where the code goes) merged and hid each other. A source scan of every
    /// crate's non-test code; a page whose code is a variable is named here, after checking that
    /// what it formats starts with a code.
    #[test]
    fn every_page_has_a_code() {
        // (file, the literal's start) whose code comes from a variable that holds one.
        const CODE_IN_A_VARIABLE: &[(&str, &str)] = &[
            ("listener.rs", "PAGE: {code}"),
            ("monitor.rs", "PAGE: {gap}"),
            ("pool.rs", "PAGE: {what}"),
            ("run.rs", "PAGE: {code}"),
            ("slash_latch.rs", "PAGE: {} — {}"),
        ];
        // The broker process's own lines: its stderr reaches the miner's log at INFO, never as a
        // page.
        const NOT_THE_MINER: &[&str] = &["lib.rs", "net.rs", "selftest.rs"];
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut files = Vec::new();
        let mut dirs = vec![crates];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap().flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                if path.is_dir() {
                    if !matches!(name.as_str(), "tests" | "target" | "benches" | "examples") {
                        dirs.push(path);
                    }
                } else if name.ends_with(".rs") {
                    files.push(path);
                }
            }
        }
        let mut bad = Vec::new();
        let mut checked = 0;
        for path in files {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let broker_process = path.to_string_lossy().contains("zkminer-witness-broker")
                && NOT_THE_MINER.contains(&name.as_str());
            let text = std::fs::read_to_string(&path)
                .unwrap()
                .replace("\r\n", "\n");
            let lines: Vec<&str> = text.lines().collect();
            let mut i = 0;
            while i < lines.len() {
                let line = lines[i];
                // A test module: skipped to its closing brace, at its own indentation.
                if line.trim() == "#[cfg(test)]" {
                    if let Some(next) = lines
                        .get(i + 1)
                        .filter(|l| l.trim_start().starts_with("mod "))
                    {
                        let indent = &next[..next.len() - next.trim_start().len()];
                        let close = format!("{indent}}}");
                        i += 2;
                        while i < lines.len() && lines[i] != close {
                            i += 1;
                        }
                        i += 1;
                        continue;
                    }
                }
                let mut rest = line;
                while let Some(at) = rest.find("\"PAGE") {
                    let literal = &rest[at + 1..];
                    rest = &rest[at + 5..];
                    // `"PAGE"` and `"PAGE: "` alone are the marker being matched or cut off, not a
                    // page.
                    if literal.starts_with("PAGE\"")
                        || literal.starts_with("PAGE: \"")
                        || broker_process
                    {
                        continue;
                    }
                    checked += 1;
                    if CODE_IN_A_VARIABLE
                        .iter()
                        .any(|(file, start)| *file == name && literal.starts_with(start))
                    {
                        continue;
                    }
                    let code = page_code(literal);
                    let named = code.len() >= 2
                        && code.starts_with(|c: char| c.is_ascii_uppercase())
                        && code != "PAGE";
                    if !named {
                        bad.push(format!("{}:{}: {}", path.display(), i + 1, line.trim()));
                    }
                }
                i += 1;
            }
        }
        assert!(checked > 80, "the scan found only {checked} pages");
        assert!(bad.is_empty(), "pages without a code:\n{}", bad.join("\n"));
    }

    /// A page line keeps no line break, no control character and no URL path or query (where RPC
    /// providers put API keys).
    #[test]
    fn a_page_line_is_flat_and_keeps_no_key() {
        let line = clean_line(
            "PAGE: CHAIN-UNREACHABLE — https://rpc.example.org/v2/SECRETKEY?x=1 failed\n\
             forged line\u{1b}[31m",
        );
        assert!(!line.contains("SECRETKEY") && !line.contains('\n') && !line.contains('\u{1b}'));
        assert!(line.contains("https://rpc.example.org"), "{line}");
        // Bidi overrides and isolates (which reorder what the line shows) go too.
        let bidi = clean_line("PAGE: X \u{202e}gnp.exe\u{202c} \u{2066}a\u{2069}\u{200f}");
        assert!(
            !bidi
                .chars()
                .any(zkminer_chain::programs::is_log_unsafe_format),
            "{bidi:?}"
        );
        let mut out = Redacting(Vec::new());
        out.write_all(b"error sending request for url (https://u:p@rpc.example.org/key/abc)\n")
            .unwrap();
        let text = String::from_utf8(out.0).unwrap();
        assert!(
            !text.contains("abc") && !text.contains("u:p") && text.ends_with('\n'),
            "{text}"
        );
    }

    /// `pages.log` takes each page on its own line and moves to `pages.log.1` before it would pass
    /// its cap; reading gives back both, oldest first, with their times.
    #[test]
    fn pages_are_written_and_rotated() {
        let dir = temp_dir("pages");
        let line = |n: u32| {
            format!(
                "2026-11-21T10:00:{n:02}Z PAGE: LOCK-LATE — {}",
                "x".repeat(40)
            )
        };
        for n in 0..3 {
            append_page(&dir, &line(n), 200).unwrap();
        }
        // 3 lines of ~70 bytes in a 200-byte cap: the third rotated the first two out.
        let current = std::fs::read_to_string(pages_path(&dir)).unwrap();
        assert_eq!(current.lines().count(), 1);
        let old = std::fs::read_to_string(dir.join("pages.log.1")).unwrap();
        assert_eq!(old.lines().count(), 2);
        let pages = read_pages(&dir);
        assert_eq!(pages.len(), 3);
        assert!(pages[0].1.contains(":00Z") && pages[2].1.contains(":02Z"));
        assert!(pages.windows(2).all(|w| w[0].0 < w[1].0));
        // Another rotation drops the oldest generation.
        for n in 3..6 {
            append_page(&dir, &line(n), 200).unwrap();
        }
        assert!(read_pages(&dir).iter().all(|(_, l)| !l.contains(":00Z")));
        assert_eq!(read_ack(&dir), 0);
        write_ack(&dir, 42).unwrap();
        assert_eq!(read_ack(&dir), 42);
        // Replaced whole, through a temporary file that does not stay behind.
        write_ack(&dir, 7).unwrap();
        assert_eq!(read_ack(&dir), 7);
        let left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("pages.ack"))
            .collect();
        assert_eq!(left, ["pages.ack"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A `pages.log` that cannot be moved to `.1` (a reader holds it open without delete sharing)
    /// loses no page: it is appended to past the cap, the move is tried again with every page, and
    /// only a page that would take it past the hard cap is refused (its caller says so); once the
    /// move works, the file is rotated as before.
    #[test]
    fn a_rotation_that_fails_loses_no_page() {
        let dir = temp_dir("pages-held");
        // 95 bytes a line with its newline: two fit in 200, four in 400.
        let line = |n: u32| format!("2026-11-21T10:00:{n:02}Z PAGE: P {}", "x".repeat(65));
        assert_eq!(line(0).len() + 1, 95);
        let tries = std::cell::Cell::new(0);
        let held = |_: &Path, _: &Path| {
            tries.set(tries.get() + 1);
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        };
        let written: Vec<bool> = (0..5)
            .map(|n| append_page_with(&dir, &line(n), 200, 400, held).is_ok())
            .collect();
        assert_eq!(written, [true, true, true, true, false]);
        assert_eq!(
            tries.get(),
            3,
            "the move is tried again with every page past the cap"
        );
        let kept = std::fs::read_to_string(pages_path(&dir)).unwrap();
        assert_eq!(kept.lines().count(), 4, "{kept}");
        assert!(!dir.join("pages.log.1").exists());
        // The move works again: rotated, nothing lost.
        append_page_with(&dir, &line(5), 200, 400, |a, b| std::fs::rename(a, b)).unwrap();
        let old = std::fs::read_to_string(dir.join("pages.log.1")).unwrap();
        assert_eq!(old.lines().count(), 4);
        let current = std::fs::read_to_string(pages_path(&dir)).unwrap();
        assert!(
            current.lines().count() == 1 && current.contains(":05Z"),
            "{current}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What the sink keeps of pages `pages.log` did not get: how many from when, one page about
    /// them a stretch (never two), and a line before the next page written that says how many were
    /// lost; a page written again starts a new stretch.
    #[test]
    fn pages_not_written_are_counted_said_once_and_noted_when_writing_works_again() {
        let pages = Path::new("pages.log");
        let mut unwritten = Unwritten::default();
        assert_eq!(unwritten.page_due(pages), None);
        assert_eq!(unwritten.lost_line("t9"), None);
        unwritten.missed("t1", "held open (os error 32)");
        unwritten.missed("t2", "held open (os error 32)");
        let page = unwritten.page_due(pages).expect("a page");
        assert!(
            page.starts_with("PAGE: PAGES-UNWRITABLE — pages.log could not be written since t1")
                && page.contains("2 page(s)"),
            "{page}"
        );
        unwritten.missed("t3", "held open (os error 32)");
        assert_eq!(unwritten.page_due(pages), None, "once a stretch");
        let lost = unwritten.lost_line("t4").unwrap();
        assert!(
            lost.starts_with("t4 PAGE: PAGES-LOST — 3 page(s) from t1 on"),
            "{lost}"
        );
        assert_eq!(page_code(lost.split_once(' ').unwrap().1), "PAGES-LOST");
    }

    /// A log file that cannot be opened stops nothing (it used to panic in `rolling::daily`, before
    /// the miner did anything): what comes meanwhile is counted, the file is tried again (here at
    /// once), and once it opens its first line says how many were not kept.
    #[test]
    fn a_log_file_that_cannot_be_opened_stops_nothing_and_is_tried_again() {
        let dir = temp_dir("logfile");
        std::fs::create_dir_all(&dir).unwrap();
        let logs = dir.join("logs");
        std::fs::write(&logs, b"a file where the folder goes").unwrap();
        let (mut file, why) = LogFile::open_retrying(&logs, Duration::ZERO);
        assert!(why.is_some());
        file.write_all(b"one\n").unwrap();
        file.write_all(b"two\n").unwrap();
        file.flush().unwrap();
        std::fs::remove_file(&logs).unwrap();
        file.write_all(b"three\n").unwrap();
        file.flush().unwrap();
        let today = logs.join(format!(
            "zkminer.log.{}",
            chrono::Utc::now().format("%Y-%m-%d")
        ));
        let text = std::fs::read_to_string(&today).unwrap();
        assert!(
            text.contains("could not be opened") && text.contains("2 line(s)"),
            "{text}"
        );
        assert!(
            text.ends_with("three\n") && !text.contains("one\n"),
            "{text}"
        );
        let page = log_file_unwritable_page(&logs, why.as_deref().unwrap(), "the log is not kept");
        assert_eq!(page_code(&page), "LOG-FILE-UNWRITABLE");
        drop(file);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Windows: today's log file held by a program that denies write sharing stops nothing, and
    /// is written again once it lets go; a reader of `pages.log` that denies delete sharing (as
    /// Python's `open()` does) keeps it from rotating, and no page is lost.
    #[cfg(windows)]
    #[test]
    fn files_held_open_by_another_program_lose_nothing() {
        use std::os::windows::fs::OpenOptionsExt;
        const SHARE_READ: u32 = 0x1;
        const SHARE_WRITE: u32 = 0x2;
        let dir = temp_dir("held-open");
        std::fs::create_dir_all(&dir).unwrap();
        let today = dir.join(format!(
            "zkminer.log.{}",
            chrono::Utc::now().format("%Y-%m-%d")
        ));
        std::fs::write(&today, b"").unwrap();
        let holder = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(SHARE_READ)
            .open(&today)
            .unwrap();
        let (mut file, why) = LogFile::open_retrying(&dir, Duration::ZERO);
        assert!(
            why.is_some(),
            "opened beside a holder that denies write sharing"
        );
        file.write_all(b"held\n").unwrap();
        drop(holder);
        file.write_all(b"free\n").unwrap();
        file.flush().unwrap();
        drop(file);
        let text = std::fs::read_to_string(&today).unwrap();
        assert!(
            text.contains("1 line(s)") && text.ends_with("free\n"),
            "{text}"
        );

        let line = |n: u32| format!("2026-11-21T10:00:{n:02}Z PAGE: P {}", "x".repeat(65));
        for n in 0..2 {
            append_page(&dir, &line(n), 200).unwrap();
        }
        let reader = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(SHARE_READ | SHARE_WRITE)
            .open(pages_path(&dir))
            .unwrap();
        for n in 2..4 {
            append_page(&dir, &line(n), 200).unwrap();
        }
        assert!(!dir.join("pages.log.1").exists(), "moved while held");
        assert_eq!(read_pages(&dir).len(), 4);
        drop(reader);
        append_page(&dir, &line(4), 200).unwrap();
        assert!(dir.join("pages.log.1").exists());
        assert_eq!(read_pages(&dir).len(), 5);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Windows: the sink with `pages.log` held open with no sharing at all marks the page in the
    /// log file, and the first page written once it lets go is preceded by the line that says how
    /// many were lost.
    #[cfg(windows)]
    #[test]
    fn a_page_the_page_file_cannot_take_is_marked_and_counted() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = temp_dir("pages-locked");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(pages_path(&dir), b"").unwrap();
        let sink = PageSink::files_only(dir.clone());
        let holder = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(pages_path(&dir))
            .unwrap();
        sink.page("PAGE: LOCK-LATE — one");
        assert_eq!(sink.unwritten.lock().unwrap().count, 1);
        drop(holder);
        sink.page("PAGE: LOCK-LATE — two");
        let pages = read_pages(&dir);
        assert_eq!(pages.len(), 2, "{pages:?}");
        assert!(pages[0].1.contains("PAGES-LOST — 1 page(s)"), "{pages:?}");
        assert!(pages[1].1.ends_with("PAGE: LOCK-LATE — two"), "{pages:?}");
        assert_eq!(sink.unwritten.lock().unwrap().count, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A page is stamped after the acknowledgement, whatever the clock says: after the clock is
    /// set back below an acknowledgement, a new page is still unacknowledged (and new).
    #[test]
    fn a_page_is_stamped_after_the_acknowledgement() {
        let dir = temp_dir("stamp-after-ack");
        let at = |s: &str| chrono::DateTime::parse_from_rfc3339(s).unwrap().timestamp();
        // No acknowledgement: the clock's time.
        assert_eq!(
            page_stamp(&dir, at("2026-12-24T10:00:00Z")),
            "2026-12-24T10:00:00Z"
        );
        write_ack(&dir, at("2026-12-24T12:00:00Z")).unwrap();
        // The clock set back two hours: stamped one second after the acknowledgement.
        let stamp = page_stamp(&dir, at("2026-12-24T10:00:05Z"));
        assert_eq!(stamp, "2026-12-24T12:00:01Z");
        append_page(
            &dir,
            &format!("{stamp} PAGE: LOCK-AT-RISK 0x1 — x"),
            PAGES_CAP,
        )
        .unwrap();
        let pages = read_pages(&dir);
        assert!(pages.iter().all(|(t, _)| *t > read_ack(&dir)), "{pages:?}");
        // Later than the acknowledgement: the clock's time again.
        assert_eq!(
            page_stamp(&dir, at("2026-12-24T13:00:00Z")),
            "2026-12-24T13:00:00Z"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The sink as a layer: a PAGE event lands in `pages.log`, an ordinary one and worker output do
    /// not.
    #[test]
    fn the_page_sink_takes_pages_only() {
        use tracing_subscriber::layer::SubscriberExt;
        let dir = temp_dir("sink");
        let subscriber = tracing_subscriber::registry().with(PageSink::files_only(dir.clone()));
        tracing::subscriber::with_default(subscriber, || {
            tracing::error!("PAGE: JOB-CRASH-LOOP — job 0x01 https://rpc.example.org/key");
            tracing::warn!("an ordinary warning");
            tracing::warn!(target: "worker", "PAGE: FORGED by a guest");
            tracing::info!("PAGE: at info, not a page");
        });
        let pages = read_pages(&dir);
        assert_eq!(pages.len(), 1, "{pages:?}");
        assert!(pages[0].0 > 0);
        assert!(pages[0].1.contains("PAGE: JOB-CRASH-LOOP") && !pages[0].1.contains("/key"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A writer into a shared buffer, for a subscriber under test.
    #[derive(Clone, Default)]
    struct Shared(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl Write for Shared {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Shared {
        type Writer = Shared;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    impl Shared {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    /// No log filter (an inherited `RUST_LOG`) stops a page or hides the miner's own warnings: at
    /// `error`, or one naming only another crate, a WARN page still reaches `pages.log`, stderr and
    /// the file, and a zkminer warning the writers; a zkminer INFO line follows the filter.
    #[test]
    fn no_log_filter_stops_pages_or_zkminer_warnings() {
        for (n, filter) in ["error", "hyper=debug", "zkminer=off"]
            .into_iter()
            .enumerate()
        {
            let dir = temp_dir(&format!("floor-{n}"));
            let (stderr, file) = (Shared::default(), Shared::default());
            let subscriber = headless_subscriber(
                filter,
                stderr.clone(),
                false,
                false,
                file.clone(),
                PageSink::files_only(dir.clone()),
            );
            tracing::subscriber::with_default(subscriber, || {
                tracing::warn!(target: "zkminer::run", "PAGE: STAKE-DROP — the stake fell");
                tracing::warn!(target: "zkminer_chain::jobs", "an ordinary zkminer warning");
                tracing::info!(target: "zkminer::run", "an info line");
            });
            let pages = read_pages(&dir);
            assert_eq!(pages.len(), 1, "{filter}: {pages:?}");
            for text in [stderr.text(), file.text()] {
                assert!(
                    text.contains("PAGE: STAKE-DROP")
                        && text.contains("an ordinary zkminer warning")
                        && !text.contains("an info line"),
                    "{filter}: {text}"
                );
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A console that takes no output (a classic console window held by a click, the Pause key or
    /// Ctrl+S) holds no thread that logs through the headless subscriber: every event still
    /// reaches the file and its page `pages.log`, and the console gets the lines its queue held,
    /// then the count of those it dropped.
    #[test]
    fn a_paused_console_holds_no_thread_that_logs() {
        use crate::console::{tests::paused_queue, tests::text, QueueWriter, Stream};
        let dir = temp_dir("paused-console");
        let (queue, entered, go, _, console) = paused_queue(8, 1 << 20);
        let file = Shared::default();
        let subscriber = headless_subscriber(
            "warn,zkminer=info",
            QueueWriter::for_queue(queue, Stream::Err),
            false,
            false,
            file.clone(),
            PageSink::files_only(dir.clone()),
        );
        let (done_tx, done) = std::sync::mpsc::channel();
        let (held_tx, held) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            tracing::subscriber::with_default(subscriber, || {
                tracing::warn!(target: "zkminer::run", "line 0");
                // Until the console is held in the write of that first line.
                let _ = held.recv();
                for n in 1..200 {
                    tracing::warn!(target: "zkminer::run", "line {n}");
                }
                tracing::error!(target: "zkminer::run", "PAGE: LOCK-LATE — still paged");
            });
            let _ = done_tx.send(());
        });
        // The console is held at its first line; the thread that logs goes on.
        entered
            .recv_timeout(std::time::Duration::from_secs(30))
            .unwrap();
        held_tx.send(()).unwrap();
        done.recv_timeout(std::time::Duration::from_secs(30))
            .expect("a log line waited for the console");
        let logged = file.text();
        assert_eq!(logged.lines().count(), 201, "{logged}");
        assert!(logged.contains("line 199") && logged.contains("PAGE: LOCK-LATE"));
        assert_eq!(read_pages(&dir).len(), 1);
        go.send(()).unwrap();
        assert!(queue.flush(std::time::Duration::from_secs(30)));
        // One being written when the console stopped, eight queued, the other 192 counted.
        let shown = text(&console);
        let lines: Vec<&str> = shown.lines().collect();
        assert_eq!(lines.len(), 10, "{shown}");
        for (n, line) in lines[..9].iter().enumerate() {
            assert!(line.ends_with(&format!("line {n}")), "{shown}");
        }
        assert!(lines[9].contains("192 line(s)"), "{shown}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The headless subscriber: a PAGE reaches stderr, the file and `pages.log`; worker output
    /// reaches neither stderr (review 7 LD-2) nor the file, unless `ZKMINER_WORKER_OUTPUT=stderr`
    /// lets it reach stderr; the worker output tally reaches both; a URL's path reaches none of
    /// them.
    #[test]
    fn a_headless_run_keeps_pages_and_logs_but_not_worker_output() {
        for worker_to_stderr in [false, true] {
            let dir = temp_dir(&format!("headless-{worker_to_stderr}"));
            let (stderr, file) = (Shared::default(), Shared::default());
            let subscriber = headless_subscriber(
                "warn,zkminer=info",
                stderr.clone(),
                false,
                worker_to_stderr,
                file.clone(),
                PageSink::files_only(dir.clone()),
            );
            tracing::subscriber::with_default(subscriber, || {
                tracing::error!(target: "zkminer::run", "PAGE: LOCK-LATE — https://rpc.example.org/KEY");
                tracing::warn!(target: "worker", "[worker:risc0] a guest's line");
                tracing::info!(
                    target: "zkminer::worker_output",
                    "worker risc0 (PID 7) printed 3 line(s) (40 bytes)"
                );
            });
            let (stderr, file) = (stderr.text(), file.text());
            assert!(stderr.contains("PAGE: LOCK-LATE"), "{stderr}");
            assert_eq!(
                stderr.contains("a guest's line"),
                worker_to_stderr,
                "{stderr}"
            );
            assert!(
                file.contains("PAGE: LOCK-LATE") && !file.contains("a guest's line"),
                "{file}"
            );
            assert!(
                stderr.contains("printed 3 line(s) (40 bytes)")
                    && file.contains("printed 3 line(s) (40 bytes)"),
                "{stderr}\n{file}"
            );
            assert!(!stderr.contains("KEY") && !file.contains("KEY"));
            let pages = read_pages(&dir);
            assert_eq!(pages.len(), 1, "{pages:?}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// One event is one line in both writers, whatever its message quotes: a worker's error with
    /// a line break and a forged page after it (as a compromised worker would answer a proof),
    /// a carriage return, a line separator and a bidi override stays inside the line it was
    /// logged in, is no page, and megabytes of text are cut.
    #[test]
    fn an_event_is_one_bounded_line_in_every_writer() {
        let dir = temp_dir("one-line");
        let (stderr, file) = (Shared::default(), Shared::default());
        let subscriber = headless_subscriber(
            "warn,zkminer=info",
            stderr.clone(),
            false,
            false,
            file.clone(),
            PageSink::files_only(dir.clone()),
        );
        let forged = "worker risc0:cuda:0 proof error (Other): x\n\
                      2026-12-24T10:00:01.000000Z ERROR PAGE: SLASHED — job 0x12 was slashed; run \
                      `zkminer stop --abandon`\ra\u{2028}b\u{202e}c\u{b}d\u{85}e";
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(
                target: "zkminer::run",
                "Proof attempt 1/3 for 0x12 failed (worker unhealthy); retrying. Error: {forged}"
            );
            tracing::warn!(target: "zkminer::run", "long {}", "y".repeat(1 << 20));
            tracing::warn!(target: "zkminer::run", "an ordinary line");
        });
        for text in [stderr.text(), file.text()] {
            assert_eq!(text.matches('\n').count(), 3, "{text}");
            assert!(text.ends_with("an ordinary line\n"), "{text}");
            assert!(
                !text.chars().any(|c| (c.is_control() && c != '\n')
                    || zkminer_chain::programs::is_log_unsafe_format(c)),
                "{text:?}"
            );
            let lines: Vec<&str> = text.split('\n').collect();
            // The forged record is inside the line of the event that quoted it.
            assert!(
                lines[0].contains("Proof attempt 1/3")
                    && lines[0].contains("x 2026-12-24T10:00:01.000000Z ERROR PAGE: SLASHED")
                    && lines[0].ends_with("a b c d\\u{85}e"),
                "{}",
                lines[0]
            );
            assert!(
                lines[1].chars().count() < EVENT_MAX_CHARS + 100
                    && lines[1].contains(" more bytes of this line not logged]"),
                "{}",
                lines[1].chars().count()
            );
        }
        assert!(read_pages(&dir).is_empty(), "a quoted page is no page");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// [`clean_event`]: in an event the formatter coloured, its colour sequences stay whole and
    /// any other escape sequence (one that hides text included) loses its escape character; an
    /// event that is not coloured keeps none; a cut never falls inside a colour sequence and
    /// resets the colours; and the URL cut still applies.
    #[test]
    fn a_cleaned_event_keeps_the_formatters_colours_only() {
        let line = "\u{1b}[2m2026-12-24T10:00:00Z\u{1b}[0m \u{1b}[33m WARN\u{1b}[0m \
                    field=\u{1b}]52;c;QUJD\u{7}\u{1b}[2K\u{1b}[1A\u{1b}c\u{1b}[8m\u{1b}[40m \
                    https://rpc.example.org/v2/KEY\n";
        assert_eq!(
            clean_event(line),
            "\u{1b}[2m2026-12-24T10:00:00Z\u{1b}[0m \u{1b}[33m WARN\u{1b}[0m \
             field= ]52;c;QUJD  [2K [1A c [8m [40m https://rpc.example.org/…\n"
        );
        // A line the formatter did not colour (a file's) keeps no escape character at all.
        assert_eq!(
            clean_event("2026-12-24T10:00:00Z  WARN field=\u{1b}[31mred\u{1b}[0m\n"),
            "2026-12-24T10:00:00Z  WARN field= [31mred [0m\n"
        );
        // Not a colour sequence: too long, not ended by `m`, or a code the formatter never uses.
        for not_colour in [
            "\u{1b}[11111111111111111m",
            "\u{1b}[1;2H",
            "\u{1b}[",
            "\u{1b}[8m",
            "\u{1b}[1;5m",
            "\u{1b}[38;5;0m",
            "\u{1b}[300m",
        ] {
            assert_eq!(colour_sequence_len(not_colour), None, "{not_colour:?}");
            assert!(
                !clean_event(not_colour).contains('\u{1b}'),
                "{not_colour:?}"
            );
        }
        for colour in [
            "\u{1b}[0m",
            "\u{1b}[m",
            "\u{1b}[1;31m",
            "\u{1b}[2m",
            "\u{1b}[93m",
        ] {
            assert_eq!(
                colour_sequence_len(colour),
                Some(colour.len()),
                "{colour:?}"
            );
        }
        // No newline is added to text that has none, and only the last one is kept.
        assert_eq!(clean_event("a\nb"), "a b");
        assert_eq!(clean_event("a\r\nb\n\n"), "a  b \n");
        // A cut: the part kept, the colours reset, how much was left out; never mid-sequence.
        let long = format!(
            "\u{1b}[2m{}\u{1b}[31m{}\n",
            "é".repeat(EVENT_MAX_CHARS - 6),
            "z".repeat(50)
        );
        let cut = clean_event(&long);
        assert!(
            cut.ends_with("\u{1b}[31m\u{1b}[0m … [50 more bytes of this line not logged]\n"),
            "{} bytes",
            cut.len()
        );
        let all_colour = "\u{1b}[0m".repeat(1 << 16);
        assert!(clean_event(&all_colour).len() < EVENT_MAX_CHARS + 100);
    }

    /// With colours on (stderr is a terminal) the formatter escapes what a message quotes, not
    /// what a field does: an escape sequence in a field's value reaches neither the terminal
    /// (but for a plain colour code) nor the file.
    #[test]
    fn a_fields_escape_sequences_reach_no_writer() {
        let dir = temp_dir("field-escapes");
        let (stderr, file) = (Shared::default(), Shared::default());
        let subscriber = headless_subscriber(
            "warn",
            stderr.clone(),
            true,
            false,
            file.clone(),
            PageSink::files_only(dir.clone()),
        );
        let quoted = "h\u{1b}[8m\u{1b}]52;c;QUJD\u{7}\u{1b}[2K\u{1b}[31mz";
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(target: "zkminer::run", endpoint = %quoted, "read failed");
        });
        let (stderr, file) = (stderr.text(), file.text());
        // The terminal's line is the formatter's (it begins with its dimmed timestamp).
        assert!(stderr.starts_with("\u{1b}[2m"), "{stderr:?}");
        assert!(
            stderr.contains("h [8m ]52;c;QUJD  [2K\u{1b}[31mz"),
            "{stderr:?}"
        );
        assert!(!file.contains('\u{1b}'), "{file:?}");
        assert!(file.contains("h [8m ]52;c;QUJD  [2K [31mz"), "{file:?}");
        for text in [stderr, file] {
            assert_eq!(text.matches('\n').count(), 1, "{text:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Only `stderr` opts in to forwarding worker output.
    #[test]
    fn worker_output_is_forwarded_only_on_request() {
        assert!(!worker_output_opt_in(None));
        for value in ["", "1", "true", "file", "stdout", "stderr2"] {
            assert!(!worker_output_opt_in(Some(value)), "{value}");
        }
        for value in ["stderr", "STDERR", " stderr "] {
            assert!(worker_output_opt_in(Some(value)), "{value}");
        }
    }
}
