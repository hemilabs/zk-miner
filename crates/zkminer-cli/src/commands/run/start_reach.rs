//! A start that cannot reach the chain (review r7 D4).
//!
//! The first chain read of a start (the chain-id check in `ChainClient::new`) ended the run when it
//! failed, whatever the journal held. The starts that follow an unchosen restart are the ones made
//! before the network is up (a service at boot, a task at logon before the Wi-Fi associates or DNS
//! answers), and a start that nothing repeats left every kept lock to a slash.
//!
//! So when the endpoint does not answer and the journal holds a lock that can still be acted on (its
//! cutoff ahead or not known), or the journal could not be read (its locks unknown), the start tries
//! again, 5 s doubling to 60 s apart; pages `CHAIN-UNREACHABLE` once the reads have failed for a
//! minute, and `LOCK-AT-RISK` for a lock whose cutoff comes inside its release margin meanwhile
//! (judged on this host's clock, as the chain watch does); keeps the PC awake; and answers
//! `zkminer stop`: a drain or a keep-locks stop exits at once keeping the locks (exit 75: nothing is
//! proving, and nothing can be released without the chain), an abandon is refused for the same
//! reason, a force exit exits. A configuration error (a URL or an address that does not parse, the
//! network guard, a chain id that differs) still ends the start at once, and so does an endpoint that
//! does not answer when nothing on record is at stake, with a message that says so (status 1, as
//! before).
//!
//! Each try runs as a task of its own and counts as failed if it has not ended within
//! [`ATTEMPT_DEADLINE`]: the client's set-up reads this host's network facts (the network guard)
//! with no time-out of its own. A try that hangs is waited on, never started twice (a second would
//! hang the same way and take a runtime thread more), so a read held up for good keeps the locks
//! undriven for as long as it is held; what the start does meanwhile is say so (CHAIN-UNREACHABLE
//! after a minute, LOCK-AT-RISK) and answer `zkminer stop`.
//!
//! The single-instance lock is held throughout: a second start is refused, and `zkminer stop`
//! reaches this one. Ctrl+C, SIGTERM and a closed console window end the process by their default
//! action, as before: no handler is installed yet, and there is nothing to release.

use std::time::{Duration, Instant};

use super::*;

/// A lock whose cutoff is not recorded (a claim intent) counts as at stake for this long after it was
/// recorded: a job's window is at most 7 days (`CRASH_LOOP_JOB_HOLD_SECS` holds a job id as long).
const UNKNOWN_CUTOFF_FOR_SECS: u64 = crate::journal::CRASH_LOOP_JOB_HOLD_SECS as u64;

/// The wait after the first failed read, doubled after each further one up to [`LONGEST_WAIT`].
const FIRST_WAIT: Duration = Duration::from_secs(5);

/// The longest wait between two reads.
const LONGEST_WAIT: Duration = Duration::from_secs(60);

/// The exit status of a stop asked for while the start waits: the locks are kept, as after a
/// keep-locks stop (a service set to restart on it starts the miner again).
const KEPT_EXIT: i32 = 75;

/// What the journal holds when a start cannot reach the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct OnRecord {
    /// Locks on record: the journal's entries, parsed or not.
    pub locks: usize,
    /// The journal could not be read (held-locks-only): the locks it holds are unknown.
    pub unknown: bool,
    /// Whether any lock on record can still be acted on: its cutoff ahead or not known.
    pub ahead: bool,
    /// The earliest recorded cutoff still ahead (unix seconds), 0 when none is known.
    pub earliest: u64,
    /// The locks still ahead, with their recorded cutoff (0 unknown), for the at-risk pages.
    pub held: Vec<chain_watch::HeldLock>,
}

/// What `journal` holds at `now` (the chain time estimated from below: a cutoff is "past" only when
/// it surely is), `unusable` when it could not be read.
pub(super) fn on_record(journal: &JobJournal, unusable: bool, now: u64) -> OnRecord {
    let mut held = Vec::new();
    for e in journal.entries.values() {
        let ahead = if e.lock_deadline != 0 {
            e.lock_deadline > now
        } else {
            (e.claimed_at.max(0) as u64).saturating_add(UNKNOWN_CUTOFF_FOR_SECS) > now
        };
        if ahead {
            held.push(chain_watch::HeldLock {
                job: e.job_id,
                cutoff: e.lock_deadline,
            });
        }
    }
    OnRecord {
        locks: journal.entries.len() + journal.unparsed.len(),
        unknown: unusable,
        ahead: unusable || !journal.unparsed.is_empty() || !held.is_empty(),
        earliest: held
            .iter()
            .map(|h| h.cutoff)
            .filter(|c| *c != 0)
            .min()
            .unwrap_or(0),
        held,
    }
}

/// What a start does after its `failures`-th failed read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Step {
    /// Nothing on record can still be acted on: end the start with the error, as before.
    Exit,
    /// Try again after this long.
    Retry(Duration),
}

/// See [`Step`].
pub(super) fn after_failure(record: &OnRecord, failures: u32) -> Step {
    if record.ahead {
        Step::Retry(backoff(failures))
    } else {
        Step::Exit
    }
}

/// The wait after the `failures`-th failed read: 5, 10, 20, 40, then 60 s.
pub(super) fn backoff(failures: u32) -> Duration {
    FIRST_WAIT
        .saturating_mul(1u32 << failures.saturating_sub(1).min(4))
        .min(LONGEST_WAIT)
}

/// Whether `CHAIN-UNREACHABLE` is raised now, the reads having failed for `failing_for`: once, after
/// the chain watch's minute (`UNREACHABLE_AFTER`).
pub(super) fn page_due(failing_for: Duration, paged: bool) -> bool {
    !paged && failing_for >= chain_watch::UNREACHABLE_AFTER
}

/// What a start that waits for the chain does with a `zkminer stop` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OnStop {
    /// Exit at once with this status, keeping every lock.
    Keep(i32),
    /// Go on trying.
    Refuse,
    /// Exit at once, releasing nothing (as `--force-exit` everywhere).
    Force,
}

/// [`OnStop`] for `mode`, and the answer `zkminer stop` prints.
pub(super) fn on_stop(mode: zkminer_tui::state::StopMode) -> (OnStop, &'static str) {
    use zkminer_tui::state::StopMode;
    match mode {
        StopMode::Drain | StopMode::KeepLocks => (
            OnStop::Keep(KEPT_EXIT),
            "it cannot reach the chain: nothing is proving, and nothing can be fulfilled or \
             released without it, so it exits now (75) keeping its locks; start it again once the \
             endpoint answers",
        ),
        StopMode::Abandon => (
            OnStop::Refuse,
            "it cannot reach the chain, so no lock can be released now; it goes on trying to \
             connect. `zkminer stop --keep-locks` exits keeping them; once the chain answers, \
             `zkminer stop --abandon` releases them",
        ),
        StopMode::Force => (OnStop::Force, "exiting at once, releasing nothing"),
    }
}

/// What is on record, for a log line or a page.
fn what(record: &OnRecord) -> String {
    if record.unknown {
        return "a job journal that could not be read (its locks are unknown)".to_string();
    }
    let earliest = if record.earliest == 0 {
        "unknown".to_string()
    } else {
        zkminer_chain::exit::fmt_unix(record.earliest)
    };
    format!(
        "{} lock(s) on record (earliest cutoff {earliest})",
        record.locks
    )
}

/// Why the start ends although the chain did not answer.
pub(super) fn exit_reason(record: &OnRecord) -> String {
    if record.locks == 0 {
        "cannot reach the chain to start, and no lock is on record, so nothing is at stake: \
         exiting. Check this host's link and `[chain] rpc_url`, then start the miner again (a \
         service is started again by its manager)"
            .to_string()
    } else {
        format!(
            "cannot reach the chain to start, and each of the {} lock(s) on record is past its \
             cutoff, so nothing a start could do for them is left: exiting. The next start that \
             reaches the chain settles them",
            record.locks
        )
    }
}

/// The log line of a failed read.
fn retry_line(record: &OnRecord, why: &str, wait: Duration) -> String {
    format!(
        "cannot reach the chain to start ({why}), with {}: trying again in {}s. Nothing can be \
         fulfilled or released until it answers; `zkminer stop --keep-locks` (or Ctrl+C) exits \
         keeping the locks",
        what(record),
        wait.as_secs()
    )
}

/// `PAGE: CHAIN-UNREACHABLE` for a start whose reads have failed for `secs`.
pub(super) fn unreachable_page(record: &OnRecord, secs: u64, why: &str) -> String {
    format!(
        "PAGE: CHAIN-UNREACHABLE — the miner has not reached the chain for {secs}s since it \
         started ({why}), with {}: nothing can be fulfilled or released until it answers, and a \
         lock still held at its cutoff plus grace is slashed in full. Still trying, every {}s at \
         most. Check this host's link and the RPC endpoint ([chain] rpc_url); `zkminer stop \
         --keep-locks` (or Ctrl+C) exits keeping the locks",
        what(record),
        LONGEST_WAIT.as_secs()
    )
}

/// A stop asked for while the start waited for the chain: `run` exits with `code`, the locks kept.
#[derive(Debug)]
pub(crate) struct StoppedWaiting {
    pub code: i32,
    /// What the operator reads on the way out.
    pub report: String,
}

impl std::fmt::Display for StoppedWaiting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.report)
    }
}

impl std::error::Error for StoppedWaiting {}

/// The report of a stop while waiting.
fn stopped_report(record: &OnRecord) -> String {
    let by = start_by(record.held.iter().map(|h| h.cutoff))
        .map(|t| format!("by {t}"))
        .unwrap_or_else(|| "soon".into());
    format!(
        "Stopped while waiting for the chain at start: {} kept, not released. Start the miner \
         again {by}: once the chain answers it finishes or releases them; a lock left past its \
         cutoff is slashed.",
        what(record)
    )
}

/// How long one try at the chain client may take before it counts as failed: above the RPC
/// client's own 45 s request time-out, which bounds the chain-id read, with room for the network
/// guard's read of this host's network facts before it, which has no time-out of its own. A try that
/// hangs past it counts as a failed read and is waited on (never started twice) while the start
/// pages and answers `zkminer stop` as for an endpoint that does not answer; the locks are driven
/// once it returns.
pub(super) const ATTEMPT_DEADLINE: Duration = Duration::from_secs(60);

/// A try at the chain client that did not end within [`ATTEMPT_DEADLINE`]: waited out like an
/// endpoint that does not answer.
#[derive(Debug)]
pub(super) struct AttemptHung(pub Duration);

impl std::fmt::Display for AttemptHung {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the chain client was not ready within {}s (the read of this host's network facts, or \
             the endpoint's connection, did not end)",
            self.0.as_secs()
        )
    }
}

impl std::error::Error for AttemptHung {}

/// Whether a failed try is one the start waits out (while a lock is at stake): the endpoint did not
/// answer, or the try did not end in time. Anything else is the configuration's.
pub(super) fn waited_out(e: &anyhow::Error) -> bool {
    zkminer_chain::client::unreachable_at_start(e) || e.is::<AttemptHung>()
}

/// What `connect` keeps between its tries.
struct Waiting<'a> {
    journal: &'a JobJournal,
    unusable: bool,
    failures: u32,
    /// When the first try failed.
    since: Option<Instant>,
    paged: bool,
    watch: Option<chain_watch::Watch>,
    /// The last failure, cleaned for the log.
    why: String,
}

impl Waiting<'_> {
    fn record(&self) -> OnRecord {
        on_record(
            self.journal,
            self.unusable,
            zkminer_chain::client::chain_now_floor(),
        )
    }

    /// Once a second while the start waits (for a try, or before the next): the pages due, and a
    /// `zkminer stop` request, which may end the start (an error `run` exits on).
    fn tend(&mut self) -> Result<()> {
        let margin = DEADLINE_RELEASE_MARGIN_SECS;
        if let Some(first) = self.since {
            let record = self.record();
            if page_due(first.elapsed(), self.paged) {
                self.paged = true;
                let page = unreachable_page(&record, first.elapsed().as_secs(), &self.why);
                tracing::error!("{page}");
                note_page(page);
            }
            let actions = self
                .watch
                .get_or_insert_with(|| chain_watch::Watch::new(first))
                .step(
                    Instant::now(),
                    None,
                    &record.held,
                    zkminer_chain::client::chain_now(),
                    margin,
                );
            for a in actions {
                // Its own CHAIN-UNREACHABLE is the one above.
                if matches!(a, chain_watch::Action::AtRisk { .. }) {
                    let page = chain_watch::describe(&a, margin);
                    tracing::error!("{page}");
                    note_page(page);
                }
            }
        }
        let Some(request) = take_stop_request_file() else {
            return Ok(());
        };
        let mode = match request {
            Ok(mode) => mode,
            Err(why) => {
                write_stop_response("unknown", &Err(why));
                return Ok(());
            }
        };
        let word = stop_mode_word(mode);
        let (action, answer) = on_stop(mode);
        tracing::warn!("`zkminer stop` asked for {word}: {answer}");
        match action {
            OnStop::Refuse => write_stop_response(word, &Err(answer.to_string())),
            OnStop::Force => {
                write_stop_response(word, &Ok(answer.to_string()));
                force_exit();
            }
            OnStop::Keep(code) => {
                write_stop_response(word, &Ok(answer.to_string()));
                let report = stopped_report(&self.record());
                tracing::warn!("{report}");
                return Err(anyhow::Error::new(StoppedWaiting { code, report }));
            }
        }
        Ok(())
    }
}

/// `ChainClient::new` for `run` and the refused-account hold, waiting for an endpoint that does not
/// answer while the journal holds locks (see the module docs). Each try runs as a task of its own,
/// so that no call inside it (the network guard's facts read has no time-out) can hold the start
/// past [`ATTEMPT_DEADLINE`]; stop requests are answered while it runs. `journal`: as loaded;
/// `unusable`: it could not be loaded. `splash`: where a dashboard start shows what it is doing.
pub(super) async fn connect(
    config: &ZkMinerConfig,
    signer: alloy::signers::local::PrivateKeySigner,
    journal: &JobJournal,
    unusable: bool,
    splash: Option<&zkminer_tui::splash::Splash>,
) -> Result<ChainClient> {
    let mut w = Waiting {
        journal,
        unusable,
        failures: 0,
        since: None,
        paged: false,
        watch: None,
        why: String::new(),
    };
    // A try still running from before (it did not end in time): waited on, never started again.
    let mut running: Option<tokio::task::JoinHandle<Result<ChainClient>>> = None;
    loop {
        let mut attempt = running.take().unwrap_or_else(|| {
            let (config, signer) = (config.clone(), signer.clone());
            tokio::spawn(async move { ChainClient::new(&config, signer).await })
        });
        let started = Instant::now();
        let joined = loop {
            match tokio::time::timeout(Duration::from_secs(1), &mut attempt).await {
                Ok(joined) => break Some(joined),
                Err(_) if started.elapsed() >= ATTEMPT_DEADLINE => break None,
                Err(_) => w.tend()?,
            }
        };
        let err = match joined {
            Some(Ok(Ok(client))) => {
                if let Some(since) = w.since {
                    tracing::warn!(
                        "the chain answered after {}s of failed reads: starting",
                        since.elapsed().as_secs()
                    );
                }
                return Ok(client);
            }
            Some(Ok(Err(e))) if !waited_out(&e) => return Err(e),
            Some(Ok(Err(e))) => e,
            // A panic in it (paged as MINER-PANIC) is a defect, not something a wait mends.
            Some(Err(e)) => return Err(anyhow::anyhow!("setting up the chain client failed: {e}")),
            None => {
                running = Some(attempt);
                anyhow::Error::new(AttemptHung(ATTEMPT_DEADLINE))
            }
        };
        w.failures = w.failures.saturating_add(1);
        w.since.get_or_insert_with(Instant::now);
        let record = w.record();
        let wait = match after_failure(&record, w.failures) {
            Step::Exit => return Err(err.context(exit_reason(&record))),
            Step::Retry(wait) => wait,
        };
        if w.failures == 1 {
            // Asleep it would try nothing, and its locks would run to their cutoffs meanwhile.
            keep_awake(true);
        }
        // The error can quote the endpoint's URL, whose key it must not carry into a log.
        w.why = zkminer_chain::programs::clean_error_text(&format!("{err:#}"));
        tracing::warn!("{}", retry_line(&record, &w.why, wait));
        if let Some(splash) = splash {
            splash.status(format!(
                "Cannot reach the chain, with {}: trying again in {}s (Ctrl+C or `zkminer stop \
                 --keep-locks` exits keeping them)",
                what(&record),
                wait.as_secs()
            ));
        }
        let until = Instant::now() + wait;
        loop {
            w.tend()?;
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            tokio::time::sleep(left.min(Duration::from_secs(1))).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::JournalEntry;

    const NOW: u64 = 1_900_000_000;

    fn journal(entries: &[(u8, u64, i64)]) -> JobJournal {
        let mut j = JobJournal::default();
        for &(byte, lock_deadline, claimed_at) in entries {
            let job_id = B256::repeat_byte(byte);
            j.entries.insert(
                job_id,
                JournalEntry {
                    job_id,
                    lock_deadline,
                    claimed_at,
                    ..Default::default()
                },
            );
        }
        j
    }

    /// What is at stake: a lock whose cutoff is ahead, or not recorded and recorded less than a
    /// job's longest window ago; an entry that did not parse; a journal that could not be read. A
    /// lock past its cutoff is not, and an empty journal holds nothing.
    #[test]
    fn what_a_start_that_cannot_reach_the_chain_holds() {
        let empty = on_record(&JobJournal::default(), false, NOW);
        assert_eq!((empty.locks, empty.ahead, empty.unknown), (0, false, false));
        let unreadable = on_record(&JobJournal::default(), true, NOW);
        assert!(unreadable.ahead && unreadable.unknown);
        let past = on_record(&journal(&[(1, NOW - 1, 0), (2, NOW, 0)]), false, NOW);
        assert_eq!((past.locks, past.ahead), (2, false));
        let mixed = on_record(
            &journal(&[(1, NOW - 1, 0), (2, NOW + 600, 0), (3, NOW + 60, 0)]),
            false,
            NOW,
        );
        assert!(mixed.ahead);
        assert_eq!(mixed.earliest, NOW + 60);
        assert_eq!(mixed.held.len(), 2);
        // A claim intent (no cutoff yet): at stake for a week after it was recorded.
        let week = UNKNOWN_CUTOFF_FOR_SECS as i64;
        let fresh = on_record(&journal(&[(4, 0, NOW as i64 - 3_600)]), false, NOW);
        assert!(fresh.ahead);
        assert_eq!(fresh.earliest, 0, "unknown");
        let stale = on_record(&journal(&[(4, 0, NOW as i64 - week - 1)]), false, NOW);
        assert!(!stale.ahead);
        // An entry that did not parse: its cutoff is unknown.
        let mut unparsed = JobJournal::default();
        unparsed
            .unparsed
            .insert("0xdead".into(), serde_json::json!({"x": 1}));
        let unparsed = on_record(&unparsed, false, NOW);
        assert!(unparsed.ahead);
        assert_eq!(unparsed.locks, 1);
    }

    /// With something at stake the start tries again, 5 s doubling to 60 s apart, and pages once
    /// after a minute; with nothing it ends as before, saying why.
    #[test]
    fn the_start_waits_for_the_chain_only_while_a_lock_is_at_stake() {
        let held = on_record(&journal(&[(1, NOW + 3_600, 0)]), false, NOW);
        let waits: Vec<u64> = (1..=7)
            .map(|n| match after_failure(&held, n) {
                Step::Retry(w) => w.as_secs(),
                Step::Exit => panic!("exited with a lock at stake"),
            })
            .collect();
        assert_eq!(waits, [5, 10, 20, 40, 60, 60, 60]);
        assert_eq!(
            after_failure(&held, u32::MAX),
            Step::Retry(Duration::from_secs(60))
        );
        let none = on_record(&JobJournal::default(), false, NOW);
        assert_eq!(after_failure(&none, 1), Step::Exit);
        assert!(exit_reason(&none).contains("no lock is on record"));
        let past = on_record(&journal(&[(1, NOW - 5, 0)]), false, NOW);
        assert_eq!(after_failure(&past, 3), Step::Exit);
        assert!(exit_reason(&past).contains("past its cutoff"));
        assert!(!page_due(Duration::from_secs(59), false));
        assert!(page_due(Duration::from_secs(60), false));
        assert!(!page_due(Duration::from_secs(600), true), "once");
        let page = unreachable_page(&held, 75, "connection refused");
        assert!(page.starts_with("PAGE: CHAIN-UNREACHABLE — "), "{page}");
        assert!(page.contains("1 lock(s) on record") && page.contains("--keep-locks"));
        assert!(
            unreachable_page(&on_record(&JobJournal::default(), true, NOW), 75, "x")
                .contains("could not be read")
        );
    }

    /// A try that did not end in time is waited out like an endpoint that does not answer; an
    /// error of the configuration is not.
    #[test]
    fn a_try_that_hangs_is_waited_out_like_an_endpoint_that_does_not_answer() {
        let hung = anyhow::Error::new(AttemptHung(ATTEMPT_DEADLINE));
        assert!(waited_out(&hung));
        assert!(format!("{hung:#}").contains("within 60s"), "{hung:#}");
        assert!(!waited_out(&anyhow::anyhow!("Invalid RPC URL")));
        // Longer than the RPC client's own request time-out, which bounds the chain-id read.
        assert!(ATTEMPT_DEADLINE > Duration::from_secs(45));
    }

    /// `zkminer stop` while the start waits: a drain or a keep-locks stop exits at once with 75,
    /// keeping the locks (nothing could be released), an abandon is refused (nor could that), a
    /// force exit is a force exit; the report says by when to start again.
    #[test]
    fn a_stop_while_waiting_keeps_the_locks() {
        use zkminer_tui::state::StopMode;
        assert_eq!(on_stop(StopMode::Drain).0, OnStop::Keep(75));
        assert_eq!(on_stop(StopMode::KeepLocks).0, OnStop::Keep(75));
        let (abandon, why) = on_stop(StopMode::Abandon);
        assert_eq!(abandon, OnStop::Refuse);
        assert!(why.contains("--keep-locks"), "{why}");
        assert_eq!(on_stop(StopMode::Force).0, OnStop::Force);
        let report = stopped_report(&on_record(&journal(&[(1, NOW + 7_200, 0)]), false, NOW));
        assert!(report.contains("kept, not released"), "{report}");
        assert!(
            report.contains(&zkminer_chain::exit::fmt_unix(
                NOW + 7_200 - RESTART_BY_SECS
            )),
            "{report}"
        );
    }

    /// The start's one chain read goes through this, in `run` and in the refused-account hold,
    /// after the instance lock is taken and the journal is read.
    #[test]
    fn both_starts_wait_for_the_chain_through_this() {
        let run = include_str!("../run.rs");
        let start = &run[run.find("\npub async fn run(").unwrap()..];
        let lock = start.find("hold_instance_lock(\"miner\")?;").unwrap();
        let loaded = start
            .find("let loaded_journal = if watch.is_none() {")
            .unwrap();
        let connect = start
            .find("start_reach::connect(")
            .expect("run's start waits through start_reach");
        assert!(lock < connect && loaded < connect);
        assert!(!start[..start.find("\n}\n").unwrap()]
            .contains("None => ChainClient::new(&config, load_signer(&config.wallet)?).await?,"));
        let refused = include_str!("refused.rs");
        let hold = &refused[refused
            .find("pub(super) async fn hold_and_release(")
            .unwrap()..];
        let lock = hold.find("hold_instance_lock(\"miner\")?;").unwrap();
        let connect = hold
            .find("start_reach::connect(")
            .expect("the refused account's hold too");
        assert!(lock < connect);
    }

    /// The provers' one-time set-up (downloads, kernel builds: an hour per attempt, nothing
    /// bounding their sum) is waited for on the splash only on the dashboard with nothing on
    /// record. With a lock in the journal, an entry that did not parse, or a journal that could not
    /// be read, the start goes straight on to the brain (recovery, fulfils, releases), the set-up
    /// runs in the background as it does headless, holding back only new claims of its backend,
    /// and the start-up problems are logged rather than paused on.
    #[test]
    fn locks_on_record_never_wait_for_the_provers_set_up() {
        use crate::commands::run::{locks_on_record, setup_on_splash};
        let empty = JobJournal::default();
        assert!(setup_on_splash(false, &empty, false));
        assert!(
            !setup_on_splash(true, &empty, false),
            "headless never waits"
        );
        assert!(!setup_on_splash(
            false,
            &journal(&[(1, NOW + 3_600, 0)]),
            false
        ));
        assert!(
            !setup_on_splash(false, &empty, true),
            "an unreadable journal"
        );
        let mut unparsed = JobJournal::default();
        unparsed
            .unparsed
            .insert("0xdead".into(), serde_json::json!({"x": 1}));
        assert!(!setup_on_splash(false, &unparsed, false));
        assert!(locks_on_record(&unparsed, false) && !locks_on_record(&empty, false));
        // `run` asks it at the splash's set-up; the background warm-up follows in every case, and
        // the brain is spawned after both.
        let run = include_str!("../run.rs");
        let start = &run[run.find("\npub async fn run(").unwrap()..];
        let start = &start[..start.find("\n}\n").unwrap()];
        let ask = start
            .find("if setup_on_splash(headless, &loaded_journal, held_locks_only()) {")
            .expect("the splash's set-up asks");
        let setup = start
            .find("zkminer_tui::splash::run_setup(&status, &backends)")
            .unwrap();
        let background = start.find("spawn_sp1_warmup();").unwrap();
        let brain = start
            .find("let brain_handle = tokio::spawn(async move {")
            .unwrap();
        assert!(ask < setup && setup < background && background < brain);
        assert_eq!(start.matches("run_setup(").count(), 1);
        assert!(start.contains("let pause = !locks_on_record(&loaded_journal, held_locks_only());"));
    }
}
