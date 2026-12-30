//! Watching the miner's own tasks, so that none of them dies unnoticed.
//!
//! The miner is a few tasks that run for its whole life (the brain, which claims, runs the recovery
//! passes and the nonce watchdog; the chain monitor and the reader of its events; the state refresh;
//! the chain watch) and one task per job (its lifecycle). Nothing looked at how any of them ended: a
//! panic in the brain left the process up and proving what it had in flight, with claiming, every
//! recovery pass and the nonce watchdog gone and nothing said, and a panic in a lifecycle left its
//! lock with no driver until the next periodic recovery pass.
//!
//! - Every panic of a run is logged as a page, `PAGE: MINER-PANIC`, with its message cleaned and
//!   bounded ([`install_panic_hook`]); then it is printed and unwinds as without the hook.
//! - A long-lived task that ends without having been asked to (the shutdown aborts each of them) is
//!   paged, `PAGE: MINER-TASK-DIED <task>`, and the miner stops to be started again
//!   ([`restart_wanted`]): a drain, so the proofs in flight are finished and paid (their tasks do
//!   not need the one that died), which then keeps the locks nothing works on any more instead of
//!   releasing them and exits with 75, as a keep-locks stop does. A service restarts on that code
//!   (`contrib/zkminer.service`), and the next start's recovery drives what was kept. A task that
//!   dies while a stop is already under way is paged, and the stop goes on as it was chosen.
//! - A lifecycle that panics hands its lock back to recovery, as it does on a state it cannot read
//!   (`HandBack`), up to [`MAX_LIFECYCLE_PANICS`] times a job; then the job is released and marked a
//!   crash loop, as a job the whole miner keeps dying on is (`crash_loop_refusal`).

use std::any::Any;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use alloy::primitives::B256;
use tokio::sync::mpsc;

/// Most characters of a panic's message a page or a log line keeps.
const PANIC_TEXT_MAX: usize = 300;

/// A panic's message as a page or a log line may carry it. The message can quote text from outside
/// (an RPC's answer, a worker's words, a requester's bytes), so it is one line with no control or
/// bidi characters, its URLs cut to their host (`logging::clean_line`), and bounded.
pub(crate) fn clean_panic_text(text: &str) -> String {
    let clean = crate::logging::clean_line(text);
    let mut out: String = clean.chars().take(PANIC_TEXT_MAX).collect();
    if clean.chars().count() > PANIC_TEXT_MAX {
        out.push('…');
    }
    out
}

/// [`clean_panic_text`] of a panic's payload (`panic!`'s message, when it is text).
pub(crate) fn panic_text(payload: &(dyn Any + Send)) -> String {
    let text = payload
        .downcast_ref::<&'static str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "no message".to_string());
    clean_panic_text(&text)
}

/// How long a panic at one place in the code is not paged again (it is still logged): a panic that
/// repeats (once a job, once a tick) must not fill `pages.log`.
const PANIC_PAGE_EVERY: Duration = Duration::from_secs(600);

/// Places remembered for [`PANIC_PAGE_EVERY`] at most: the oldest goes first.
const PANIC_SITES_MAX: usize = 64;

/// Where this run's panics were paged, and when ([`panic_paged`]).
static PANIC_SITES: Mutex<Vec<(String, Instant)>> = Mutex::new(Vec::new());

/// Whether a panic at `site` is paged at `now`, given the `sites` paged before: not when the same
/// place was paged within [`PANIC_PAGE_EVERY`].
fn panic_paged(sites: &mut Vec<(String, Instant)>, site: &str, now: Instant) -> bool {
    if let Some((_, at)) = sites.iter_mut().find(|(s, _)| s == site) {
        if now.saturating_duration_since(*at) < PANIC_PAGE_EVERY {
            return false;
        }
        *at = now;
        return true;
    }
    if sites.len() >= PANIC_SITES_MAX {
        sites.remove(0);
    }
    sites.push((site.to_string(), now));
    true
}

/// The log line for a panic in `thread` at `site` (file and line) with `message`: a page, or a
/// plain error for a place already paged (`paged` false).
fn panic_line(thread: &str, site: &str, message: &str, paged: bool) -> String {
    let (thread, site) = (clean_panic_text(thread), clean_panic_text(site));
    if paged {
        format!(
            "PAGE: MINER-PANIC — the miner panicked in thread '{thread}' at {site}: {message}. This \
             is a defect in the miner: please report this line. What it was doing there has ended: \
             a job's task hands its lock back to recovery, when one of the miner's long-lived tasks \
             ends the miner stops to be started again (PAGE: MINER-TASK-DIED), and a panic in the \
             miner's start or stop ends the process (exit 101): start it again"
        )
    } else {
        format!(
            "the miner panicked again in thread '{thread}' at {site}: {message} (paged as PAGE: \
             MINER-PANIC within the last {} minutes)",
            PANIC_PAGE_EVERY.as_secs() / 60
        )
    }
}

/// What std's own hook prints for a panic: the thread, the place, the message (cleaned as a log
/// line is: it may quote text from outside) and a backtrace when `RUST_BACKTRACE` asks for one.
fn usual_panic_text(info: &std::panic::PanicHookInfo<'_>) -> String {
    let thread = std::thread::current();
    let payload = info.payload();
    let message = payload
        .downcast_ref::<&'static str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "Box<dyn Any>".to_string());
    let mut text = format!(
        "\nthread '{}' panicked at {}:\n{}",
        thread.name().unwrap_or("<unnamed>"),
        info.location().map_or_else(
            || "an unknown place".to_string(),
            |l| format!("{}:{}:{}", l.file(), l.line(), l.column())
        ),
        crate::logging::clean_line(&message)
    );
    let backtrace = std::backtrace::Backtrace::capture();
    if backtrace.status() == std::backtrace::BacktraceStatus::Captured {
        text.push_str(&format!("\nstack backtrace:\n{backtrace}"));
    } else {
        text.push_str(
            "\nnote: run with `RUST_BACKTRACE=1` environment variable to display a backtrace",
        );
    }
    text
}

/// From now on a panic anywhere in this process is also logged, as `PAGE: MINER-PANIC`, so that it
/// reaches the log file, `pages.log` and the dashboard and not only stderr, which a service may
/// drop and the dashboard covers. The usual message comes first, and the panic then unwinds as
/// before: nothing here decides what becomes of the task. That message goes to stderr through the
/// run's console queue (`console`): printed by the panicking thread itself, a stderr nobody reads
/// (a paused console window, a service wrapper's stalled pipe) held that thread for good, and the
/// page after it was never written.
pub(crate) fn install_panic_hook() {
    std::panic::set_hook(Box::new(move |info| {
        crate::console::err_line(&usual_panic_text(info));
        let message = panic_text(info.payload());
        let site = info.location().map_or_else(
            || "an unknown place".to_string(),
            |l| format!("{}:{}", l.file(), l.line()),
        );
        let paged = match PANIC_SITES.try_lock() {
            Ok(mut sites) => panic_paged(&mut sites, &site, Instant::now()),
            Err(std::sync::TryLockError::Poisoned(p)) => {
                panic_paged(&mut p.into_inner(), &site, Instant::now())
            }
            // Another thread is panicking right now: page rather than wait in a panic hook.
            Err(std::sync::TryLockError::WouldBlock) => true,
        };
        let thread = std::thread::current();
        tracing::error!(
            "{}",
            panic_line(thread.name().unwrap_or("unnamed"), &site, &message, paged)
        );
    }));
}

/// One of the miner's long-lived tasks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Task {
    /// Its name in the page.
    pub name: &'static str,
    /// What no longer happens without it, for the operator.
    pub without_it: &'static str,
}

/// The brain: claims, the recovery passes and the nonce watchdog.
pub(super) const BRAIN: Task = Task {
    name: "brain",
    without_it:
        "no job is claimed, no held lock is taken up again by a recovery pass and no stuck \
                 transaction is replaced",
};
/// The chain monitor (`JobMonitor::run`).
pub(super) const MONITOR: Task = Task {
    name: "chain-monitor",
    without_it: "no new job is seen",
};
/// The reader of the monitor's events.
pub(super) const MONITOR_EVENTS: Task = Task {
    name: "monitor-events",
    without_it: "no new job is seen",
};
/// The periodic state refresh.
pub(super) const REFRESH: Task = Task {
    name: "refresh",
    without_it: "the stake, the balances and the chain's time are no longer refreshed, and the \
                 chain soon reads as unreachable",
};
/// The chain watch (`chain_watch`).
pub(super) const CHAIN_WATCH: Task = Task {
    name: "chain-watch",
    without_it: "a lost chain connection is no longer paged",
};
/// The Keccak STARK uploader keys' settling and funding (`pq::init_uploaders`).
pub(super) const PQ_FUNDING: Task = Task {
    name: "pq-uploader-funding",
    without_it: "the Keccak STARK uploader keys are no longer topped up nor their balances read, \
                 and hash jobs would go on being claimed by the last reading",
};

/// How a watched task ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Ended {
    /// Its future returned.
    Returned,
    /// It was aborted: the shutdown does that to each of them.
    Aborted,
    /// It panicked, with the panic's message ([`panic_text`]).
    Panicked(String),
}

/// A watched task that ended without having been asked to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Death {
    /// The `PAGE: MINER-TASK-DIED` line.
    pub page: String,
    /// Whether the miner now stops to be started again: not when a stop is already under way.
    pub begin_stop: bool,
}

/// Whether `task` ending as `ended` is a death, and its page. `stopping`: a stop is under way.
///
/// A task that was asked to end is not one: the shutdown aborts each of them, and during it one may
/// also return because the task it reads from is gone. Before a stop none of them returns (each
/// loops for the life of the process), so a return then is a death, and a panic always is.
pub(super) fn death(task: Task, ended: &Ended, stopping: bool) -> Option<Death> {
    let how = match ended {
        Ended::Aborted => return None,
        Ended::Returned if stopping => return None,
        Ended::Returned => "ended without being asked to".to_string(),
        Ended::Panicked(text) => format!("panicked ({text})"),
    };
    let then = if stopping {
        "The stop under way goes on as it was chosen."
    } else {
        "The miner is stopping to be started again: it finishes the proofs in flight, keeps the \
         locks nothing works on any more for the next start, and exits with 75. A service with \
         Restart=on-failure starts it again by itself; otherwise start it again yourself."
    };
    Some(Death {
        page: format!(
            "PAGE: MINER-TASK-DIED {} — this task of the miner {how}; without it {}. {then}",
            task.name, task.without_it
        ),
        begin_stop: !stopping,
    })
}

/// The miner's long-lived tasks, watched from when [`Self::spawn`] is called.
pub(super) struct Watched {
    tx: mpsc::UnboundedSender<(Task, Ended)>,
    rx: mpsc::UnboundedReceiver<(Task, Ended)>,
}

impl Watched {
    pub(super) fn new() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self { tx, rx }
    }

    /// Watch `handle`, the task `task`. Returns what the shutdown aborts it with.
    pub(super) fn add(
        &self,
        task: Task,
        handle: tokio::task::JoinHandle<()>,
    ) -> tokio::task::AbortHandle {
        let abort = handle.abort_handle();
        let tx = self.tx.clone();
        tokio::spawn(async move {
            let ended = match handle.await {
                Ok(()) => Ended::Returned,
                Err(e) if e.is_cancelled() => Ended::Aborted,
                Err(e) => match e.try_into_panic() {
                    Ok(payload) => Ended::Panicked(panic_text(payload.as_ref())),
                    Err(_) => Ended::Aborted,
                },
            };
            let _ = tx.send((task, ended));
        });
        abort
    }

    /// Page each death, and stop the miner for a restart on the first one outside a stop.
    pub(super) fn spawn(
        self,
        sig_tx: tokio::sync::watch::Sender<u8>,
        state: zkminer_tui::state::SharedState,
    ) {
        let Self { tx, mut rx } = self;
        // Only the watchers send from here on: the channel closes once the last has reported.
        drop(tx);
        tokio::spawn(async move {
            let stopping = || *sig_tx.borrow() >= 1 || super::SHUTTING_DOWN.load(Ordering::SeqCst);
            while let Some(death) = next_death(&mut rx, stopping).await {
                tracing::error!("{}", death.page);
                if death.begin_stop {
                    begin_restart_stop(&sig_tx, &state).await;
                }
            }
        });
    }
}

/// The next watched task to die ([`death`]); `None` once every one of them has ended otherwise.
async fn next_death(
    ends: &mut mpsc::UnboundedReceiver<(Task, Ended)>,
    stopping: impl Fn() -> bool,
) -> Option<Death> {
    loop {
        let (task, ended) = ends.recv().await?;
        if let Some(death) = death(task, &ended, stopping()) {
            return Some(death);
        }
    }
}

/// Set when the miner stops because one of its tasks died ([`restart_wanted`]).
static RESTART_WANTED: AtomicBool = AtomicBool::new(false);

/// Whether the stop under way began because a task of the miner died. Its drain then ends by
/// keeping the locks nothing works on any more (exit 75) where an operator's would release them:
/// the miner is to be started again, and that start's recovery drives them.
pub(super) fn restart_wanted() -> bool {
    RESTART_WANTED.load(Ordering::SeqCst)
}

/// What the stop for a restart says where the operator looks.
const RESTART_STOP_MSG: &str =
    "\nA task of the miner ended unexpectedly (PAGE: MINER-TASK-DIED, in the log): stopping to be \
     started again. No new claims; the proofs in flight are finished first, the locks nothing works \
     on any more are kept for the next start, and the miner exits with 75. `zkminer stop --abandon` \
     (or a stop signal) releases them now instead.";

/// Begin the stop for a restart: the ladder's drain, marked so that it ends by keeping
/// ([`restart_wanted`]). Not when a stop is under way already: that one goes on as it was chosen.
async fn begin_restart_stop(
    sig_tx: &tokio::sync::watch::Sender<u8>,
    state: &zkminer_tui::state::SharedState,
) {
    // Marked before the ladder can see the stop, and taken back if the stop is not this one: one
    // step decides whether this raised the ladder from mining to its drain or a stop already had.
    RESTART_WANTED.store(true, Ordering::SeqCst);
    let began = sig_tx.send_if_modified(|stage| {
        if *stage == 0 {
            *stage = 1;
            true
        } else {
            false
        }
    });
    if !began {
        RESTART_WANTED.store(false, Ordering::SeqCst);
        return;
    }
    // A stop is decided, as at every other (`raise_stage`): the proofs still running are not a
    // crash, whatever ends the process from here (a closing console, Windows' shutdown, a service
    // manager's kill at the end of its stop time-out).
    super::end_counted_prove_starts();
    tracing::warn!("stopping to be started again: draining, then keeping the locks still held");
    super::shutdown_say(state, RESTART_STOP_MSG).await;
}

/// The jobs a lifecycle task is running for now, and how many each (one, but for a race).
static LIVE_LIFECYCLES: Mutex<Option<HashMap<B256, u32>>> = Mutex::new(None);

/// A lifecycle task's mark that it is driving `job_id`, for as long as the task lives: taken when
/// it starts and given up when it ends, however it ends.
pub(super) struct LiveLifecycle(B256);

impl LiveLifecycle {
    pub(super) fn enter(job_id: B256) -> Self {
        *LIVE_LIFECYCLES
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_or_insert_with(Default::default)
            .entry(job_id)
            .or_insert(0) += 1;
        Self(job_id)
    }
}

impl Drop for LiveLifecycle {
    fn drop(&mut self) {
        if let Some(live) = LIVE_LIFECYCLES
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_mut()
        {
            match live.get_mut(&self.0) {
                Some(n) if *n > 1 => *n -= 1,
                _ => {
                    live.remove(&self.0);
                }
            }
        }
        // The task is ending in a panic that nothing caught (in what it does after the lifecycle:
        // a release, a state update): a recovery pass takes its lock up soon, not at the next
        // periodic one.
        if std::thread::panicking() {
            super::request_recovery();
        }
    }
}

/// Whether a lifecycle task is driving `job_id` now.
pub(super) fn lifecycle_alive(job_id: B256) -> bool {
    LIVE_LIFECYCLES
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_ref()
        .is_some_and(|live| live.contains_key(&job_id))
}

/// Whether a lifecycle task of this process has a claim of `job_id` out that it has not confirmed
/// yet: its task is alive, and the journal's entry is still the claim's intent (written before the
/// claim is sent, and replaced once the lock has been read back). The claim may mine at any
/// moment, and until its task has recorded the lock nothing else in the process can tell.
pub(super) fn claim_in_flight(journal: &super::SharedJournal, job_id: B256) -> bool {
    lifecycle_alive(job_id)
        && journal
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entries
            .get(&job_id)
            .is_some_and(|e| e.state == crate::journal::JournalState::Claiming)
}

/// A future whose panic is returned (`Err`, with the panic's payload) instead of ending the task
/// that polls it ([`catch_panic`]).
pub(super) struct CatchPanic<F>(Pin<Box<F>>);

/// `future`, with a panic inside it caught. What the panic unwound through has been dropped as in
/// any unwind (its guards ran); the future is not polled again.
pub(super) fn catch_panic<F: Future>(future: F) -> CatchPanic<F> {
    CatchPanic(Box::pin(future))
}

impl<F: Future> Future for CatchPanic<F> {
    type Output = Result<F::Output, Box<dyn Any + Send>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let inner = self.0.as_mut();
        // Nothing of the future is looked at after a panic but its drop.
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| inner.poll(cx))) {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(out)) => Poll::Ready(Ok(out)),
            Err(panic) => Poll::Ready(Err(panic)),
        }
    }
}

/// How many times one job's lifecycle may panic while it holds the job's lock before the job is
/// released rather than driven again. As many as the runs the miner may die in during one job's
/// proof (`MAX_UNFINISHED_PROVE_STARTS`).
pub(super) const MAX_LIFECYCLE_PANICS: u8 = 3;

/// What tokio's blocking pool panics with when the OS refuses it a new thread (its message's
/// start: `OS can't spawn worker thread: <the OS error>`). Matched at the start of the text only:
/// a panic that merely quotes it (an unwrapped error carrying a worker's or an endpoint's text)
/// is a defect like any other, and counts.
const THREAD_REFUSED_PANIC: &str = "OS can't spawn worker thread: ";

/// Jobs counted at most: past it the counts start over (a count lost only delays a release).
const LIFECYCLE_PANICS_CAP: usize = 4096;

/// Each held job's lifecycle panics in this process, until it is released or its lifecycle ends
/// well ([`lifecycle_ended_well`]).
static LIFECYCLE_PANICS: Mutex<Option<HashMap<B256, u8>>> = Mutex::new(None);

/// What becomes of a job whose lifecycle task panicked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum AfterPanic {
    /// Its lock is handed back to recovery, which drives it again (`HandBack`), with the reason.
    HandBack(String),
    /// Its lifecycle ends as failed, with the reason: a lock it holds is released. `crash_loop`:
    /// it panicked [`MAX_LIFECYCLE_PANICS`] times, and the job is marked so it is not claimed again.
    Release { why: String, crash_loop: bool },
}

/// Decide what becomes of `job_id` after its lifecycle task panicked with `text`
/// ([`panic_text`]). `held`: the journal has an entry for it, so a lock may be held.
///
/// A panic is no verdict on the job (it is a defect of the miner, or text it did not expect), so a
/// lock held is not given up for one: recovery reads its state again and drives it again. A job
/// whose lifecycle panics every time would be driven for ever, though, each time through its whole
/// proof, so at [`MAX_LIFECYCLE_PANICS`] it is released while there is still time to.
pub(super) fn after_lifecycle_panic(job_id: B256, text: &str, held: bool) -> AfterPanic {
    if !held {
        return AfterPanic::Release {
            why: format!("its task panicked before it held a lock ({text})"),
            crash_loop: false,
        };
    }
    // The host refused a thread (at the Windows commit limit tokio's `spawn_blocking` panics in
    // its caller with this text): a condition of the host, not of the job, so it is no strike
    // toward the crash-loop release. Recovery drives the lock again, and releases it in time if
    // the host stays short.
    if text.starts_with(THREAD_REFUSED_PANIC) {
        return AfterPanic::HandBack(format!(
            "the host refused a thread ({text}): not counted against the job"
        ));
    }
    let mut guard = LIFECYCLE_PANICS.lock().unwrap_or_else(|p| p.into_inner());
    let counts = guard.get_or_insert_with(Default::default);
    if counts.len() >= LIFECYCLE_PANICS_CAP && !counts.contains_key(&job_id) {
        counts.clear();
    }
    let n = counts.entry(job_id).or_insert(0);
    *n = n.saturating_add(1);
    let n = *n;
    if n < MAX_LIFECYCLE_PANICS {
        return AfterPanic::HandBack(format!(
            "its task panicked ({text}); time {n} of the {MAX_LIFECYCLE_PANICS} after which it is \
             released instead"
        ));
    }
    counts.remove(&job_id);
    AfterPanic::Release {
        why: format!(
            "job {}: its task panicked {n} times, the last with: {text}. Releasing it rather than \
             driving it again, so that it cannot keep the miner at its proof for ever",
            super::short_id(job_id)
        ),
        crash_loop: true,
    }
}

/// What a job's lifecycle ended as, for its task: `caught` is its result, or the panic that ended
/// it ([`catch_panic`]). A panic becomes a hand-back to recovery (`HandBack`: the task keeps the
/// breadcrumb and asks for a recovery pass) or, at the limit or with nothing held, a plain failure
/// (the task releases what is held), and the flag then says whether the job is to be marked a
/// crash loop ([`after_lifecycle_panic`]). `held`: whether the journal has an entry for the job.
pub(super) fn lifecycle_outcome(
    job_id: B256,
    caught: Result<anyhow::Result<()>, Box<dyn Any + Send>>,
    held: impl FnOnce() -> bool,
) -> (anyhow::Result<()>, bool) {
    match caught {
        Ok(outcome) => {
            if outcome.is_ok() {
                lifecycle_ended_well(job_id);
            }
            (outcome, false)
        }
        Err(panic) => match after_lifecycle_panic(job_id, &panic_text(panic.as_ref()), held()) {
            AfterPanic::HandBack(why) => (Err(super::HandBack(why).into()), false),
            AfterPanic::Release { why, crash_loop } => (Err(anyhow::anyhow!("{why}")), crash_loop),
        },
    }
}

/// `job_id`'s lifecycle ended without failing: its earlier panics no longer count.
pub(super) fn lifecycle_ended_well(job_id: B256) {
    if let Some(counts) = LIFECYCLE_PANICS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_mut()
    {
        counts.remove(&job_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A watched task that panics is a death whatever the miner is doing; one that returns is a
    /// death only while the miner runs; one the shutdown aborted never is.
    #[test]
    fn only_a_task_that_was_not_asked_to_end_is_a_death() {
        let panicked = Ended::Panicked("index out of bounds".into());
        let d = death(BRAIN, &panicked, false).expect("a panic is a death");
        assert!(
            d.page.starts_with("PAGE: MINER-TASK-DIED brain — "),
            "{}",
            d.page
        );
        assert!(
            d.page.contains("panicked (index out of bounds)"),
            "{}",
            d.page
        );
        assert!(d.page.contains("exits with 75"), "{}", d.page);
        assert!(d.begin_stop);
        // During a stop it is paged, and the stop is left as chosen.
        let d = death(BRAIN, &panicked, true).expect("a panic is a death during a stop too");
        assert!(!d.begin_stop);
        assert!(d.page.contains("goes on as it was chosen"), "{}", d.page);
        // A return: a death while mining, expected once the shutdown took its source away.
        let d = death(MONITOR_EVENTS, &Ended::Returned, false).expect("returned unasked");
        assert!(d.begin_stop && d.page.contains("ended without being asked to"));
        assert_eq!(death(MONITOR_EVENTS, &Ended::Returned, true), None);
        // The shutdown's abort is being asked to.
        assert_eq!(death(REFRESH, &Ended::Aborted, false), None);
        assert_eq!(death(REFRESH, &Ended::Aborted, true), None);
    }

    /// The Keccak STARK uploaders' funding is one of the watched tasks: a panic in it (it used to
    /// end it unwatched, the funding stopped for good while hash claims went by its last reading)
    /// is a death that names it and what stops without it.
    #[tokio::test]
    async fn the_uploader_funding_task_is_watched() {
        let mut watched = Watched::new();
        watched.add(
            PQ_FUNDING,
            tokio::spawn(async { panic!("a key's balance read as more than 2^256") }),
        );
        let death = next_death(&mut watched.rx, || false)
            .await
            .expect("the panic is reported");
        assert!(death.begin_stop);
        assert!(
            death
                .page
                .starts_with("PAGE: MINER-TASK-DIED pq-uploader-funding — "),
            "{}",
            death.page
        );
        assert!(death.page.contains("no longer topped up"), "{}", death.page);
    }

    /// The supervisor sees a watched task panic, and passes over one that was aborted.
    #[tokio::test]
    async fn a_task_that_panics_is_reported_and_an_aborted_one_is_not() {
        let mut watched = Watched::new();
        let aborted = watched.add(REFRESH, tokio::spawn(std::future::pending::<()>()));
        aborted.abort();
        watched.add(
            BRAIN,
            tokio::spawn(async {
                // After the abort above was reported, whichever the scheduler ran first.
                tokio::time::sleep(Duration::from_millis(50)).await;
                panic!("lying RPC\u{1b}[2J: word over 2^128 at https://rpc.example/v1/KEY");
            }),
        );
        let death = next_death(&mut watched.rx, || false)
            .await
            .expect("the panic is reported");
        assert!(death.begin_stop);
        assert!(
            death.page.starts_with("PAGE: MINER-TASK-DIED brain — "),
            "{}",
            death.page
        );
        // The panic's text reached the page cleaned: no escape character, no URL path.
        assert!(!death.page.contains('\u{1b}'), "{}", death.page);
        assert!(death.page.contains("https://rpc.example"), "{}", death.page);
        assert!(!death.page.contains("KEY"), "{}", death.page);
    }

    /// A task of the miner that panics makes the supervisor stop the miner for a restart: the
    /// ladder goes to its drain, marked to end by keeping the locks, and never to an abandon.
    #[tokio::test]
    // The guard serialises this test with the others that count proof starts, on other threads: it
    // is held through the test's awaits on purpose (this test's runtime has one thread).
    #[allow(clippy::await_holding_lock)]
    async fn a_task_that_panics_stops_the_miner_for_a_restart() {
        // The stop ends every counted proof start, which the tests that count them share.
        let _serial = super::super::tests::JOURNAL_SAVE_TESTS
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        super::super::TEST_JOURNAL_SAVES.set(Some(true));
        // Nothing else in the tests reads the marks; they go back however this ends.
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                RESTART_WANTED.store(false, Ordering::SeqCst);
                super::super::PROVE_STARTS_ENDED.store(false, Ordering::SeqCst);
                super::super::TEST_JOURNAL_SAVES.set(None);
            }
        }
        let _reset = Reset;
        // A proof in flight, its start counted: the stop for a restart is a decided stop like any
        // other, so it is not left counted as a crash (a console close or a shutdown in the drain
        // would otherwise end the process with it counted).
        let job = B256::repeat_byte(0x5d);
        let journal: super::super::SharedJournal = {
            let mut j = crate::journal::JobJournal::default();
            j.mark_claimed(job, None, u64::MAX);
            std::sync::Arc::new(Mutex::new(j))
        };
        let start = super::super::ProveStart::new(&journal, job);
        start.count_now();
        assert_eq!(journal.lock().unwrap().prove_starts(job), 1);
        let (sig_tx, mut sig_rx) = tokio::sync::watch::channel(0u8);
        let state = zkminer_tui::state::new_shared_state();
        let watched = Watched::new();
        watched.add(
            BRAIN,
            tokio::spawn(async { panic!("the brain's tick failed") }),
        );
        watched.spawn(sig_tx.clone(), state.clone());
        tokio::time::timeout(Duration::from_secs(10), async {
            while *sig_rx.borrow() == 0 {
                sig_rx
                    .changed()
                    .await
                    .expect("the supervisor holds the sender");
            }
        })
        .await
        .expect("the supervisor begins a stop");
        assert_eq!(*sig_rx.borrow(), 1, "a drain, not an abandon");
        assert!(restart_wanted(), "the drain is to end by keeping the locks");
        assert_eq!(
            journal.lock().unwrap().prove_starts(job),
            0,
            "the stop for a restart ended the proof-start count"
        );
        drop(start);
    }

    /// A stop already under way is not turned into a restart by a task dying during it.
    #[tokio::test]
    async fn a_death_during_a_stop_leaves_the_stop_as_chosen() {
        let (sig_tx, sig_rx) = tokio::sync::watch::channel(2u8);
        let state = zkminer_tui::state::new_shared_state();
        begin_restart_stop(&sig_tx, &state).await;
        assert_eq!(*sig_rx.borrow(), 2);
        assert!(state.read().await.shutdown.is_none(), "nothing was said");
    }

    #[tokio::test]
    async fn a_panic_inside_a_caught_future_is_returned() {
        assert_eq!(catch_panic(async { 7 }).await.ok(), Some(7));
        let caught = catch_panic(async {
            tokio::task::yield_now().await;
            if std::hint::black_box(true) {
                panic!("boom {}", 1);
            }
            7
        })
        .await;
        let payload = caught.expect_err("the panic is caught");
        assert_eq!(panic_text(payload.as_ref()), "boom 1");
        // A message that is not text.
        let caught = catch_panic(async { std::panic::panic_any(5u8) }).await;
        assert_eq!(
            panic_text(caught.expect_err("caught").as_ref()),
            "no message"
        );
    }

    /// A lifecycle that panics hands its lock back to recovery; at the limit the job is released
    /// and marked; a panic with nothing held releases nothing and marks nothing.
    #[test]
    fn a_lifecycle_that_panics_hands_back_until_the_limit_then_releases() {
        let job = B256::repeat_byte(0xa7);
        for n in 1..MAX_LIFECYCLE_PANICS {
            match after_lifecycle_panic(job, "boom", true) {
                AfterPanic::HandBack(why) => {
                    assert!(why.contains(&format!("time {n} of")), "{why}")
                }
                other => panic!("panic {n} must hand back, got {other:?}"),
            }
        }
        match after_lifecycle_panic(job, "boom", true) {
            AfterPanic::Release { why, crash_loop } => {
                assert!(crash_loop);
                assert!(why.contains("panicked 3 times"), "{why}");
            }
            other => panic!("the limit must release, got {other:?}"),
        }
        // The count starts over after the release, and after a lifecycle that ended well.
        assert!(matches!(
            after_lifecycle_panic(job, "boom", true),
            AfterPanic::HandBack(_)
        ));
        lifecycle_ended_well(job);
        assert!(matches!(
            after_lifecycle_panic(job, "boom", true),
            AfterPanic::HandBack(why) if why.contains("time 1 of")
        ));
        lifecycle_ended_well(job);
        // Nothing held: nothing to hand back, and no mark.
        assert_eq!(
            after_lifecycle_panic(B256::repeat_byte(0xa8), "boom", false),
            AfterPanic::Release {
                why: "its task panicked before it held a lock (boom)".into(),
                crash_loop: false
            }
        );
    }

    /// A held lock whose task panicked because the host refused a thread (tokio's text at the
    /// Windows commit limit) is handed back however often, and the refusals are no strike: a
    /// later defect's panic is still counted from 1.
    #[test]
    fn a_thread_the_host_refused_is_no_strike_against_the_job() {
        let job = B256::repeat_byte(0xa9);
        let refused = "OS can't spawn worker thread: The paging file is too small (os error 1455)";
        for _ in 0..(2 * MAX_LIFECYCLE_PANICS) {
            match after_lifecycle_panic(job, refused, true) {
                AfterPanic::HandBack(why) => assert!(why.contains("not counted"), "{why}"),
                other => panic!("a refused thread must hand back, got {other:?}"),
            }
        }
        assert!(matches!(
            after_lifecycle_panic(job, "boom", true),
            AfterPanic::HandBack(why) if why.contains("time 1 of")
        ));
        // Quoted inside another panic's text, it is that panic's: counted.
        let quoted = format!("called `Result::unwrap()` on an `Err` value: \"{refused}\"");
        assert!(matches!(
            after_lifecycle_panic(job, &quoted, true),
            AfterPanic::HandBack(why) if why.contains("time 2 of")
        ));
        lifecycle_ended_well(job);
    }

    /// A lifecycle that panics ends, for its task, as a hand-back of its lock to recovery (the
    /// task then keeps the breadcrumb and asks for a recovery pass); at the limit as a plain
    /// failure with the crash-loop mark (the task releases the lock); one that returns is passed on.
    #[tokio::test]
    async fn a_lifecycle_that_panics_hands_its_lock_back() {
        use super::super::HandBack;
        let job = B256::repeat_byte(0xab);
        let panicking = || {
            catch_panic(async {
                tokio::task::yield_now().await;
                if std::hint::black_box(true) {
                    panic!("word over 2^128");
                }
                anyhow::Ok(())
            })
        };
        for _ in 1..MAX_LIFECYCLE_PANICS {
            let (outcome, crash_loop) = lifecycle_outcome(job, panicking().await, || true);
            let e = outcome.expect_err("a panic is a failure of the lifecycle");
            let h = e.downcast_ref::<HandBack>().expect("handed back");
            assert!(h.0.contains("word over 2^128"), "{h}");
            assert!(!crash_loop);
        }
        let (outcome, crash_loop) = lifecycle_outcome(job, panicking().await, || true);
        let e = outcome.expect_err("a panic is a failure of the lifecycle");
        assert!(e.downcast_ref::<HandBack>().is_none(), "released: {e:#}");
        assert!(crash_loop);
        // Before any lock: nothing to hand back or to mark.
        let other = B256::repeat_byte(0xac);
        let (outcome, crash_loop) = lifecycle_outcome(other, panicking().await, || false);
        assert!(outcome
            .expect_err("failed")
            .downcast_ref::<HandBack>()
            .is_none());
        assert!(!crash_loop);
        // A lifecycle that returned is passed on as it is.
        let (outcome, crash_loop) = lifecycle_outcome(other, Ok(Ok(())), || true);
        assert!(outcome.is_ok() && !crash_loop);
        let failed = Err(anyhow::anyhow!("proof failed"));
        let (outcome, crash_loop) = lifecycle_outcome(other, Ok(failed), || true);
        assert_eq!(outcome.expect_err("failed").to_string(), "proof failed");
        assert!(!crash_loop);
    }

    #[test]
    fn a_panic_message_is_one_bounded_clean_line() {
        let long = "x".repeat(2 * PANIC_TEXT_MAX);
        let clean = clean_panic_text(&long);
        assert_eq!(clean.chars().count(), PANIC_TEXT_MAX + 1);
        assert!(clean.ends_with('…'));
        assert_eq!(
            clean_panic_text("a\nPAGE: SLASHED\r\u{202e}b"),
            "a PAGE: SLASHED  b"
        );
    }

    /// A panic is paged where it happened once every ten minutes, and logged in between; the page
    /// starts as every page does, and what it quotes cannot start a line of its own.
    #[test]
    fn a_panic_is_paged_once_per_place_and_logged_after() {
        let t0 = Instant::now();
        let mut sites = Vec::new();
        assert!(panic_paged(&mut sites, "run.rs:1", t0));
        assert!(!panic_paged(
            &mut sites,
            "run.rs:1",
            t0 + Duration::from_secs(5)
        ));
        assert!(
            panic_paged(&mut sites, "run.rs:2", t0 + Duration::from_secs(5)),
            "another place"
        );
        assert!(panic_paged(&mut sites, "run.rs:1", t0 + PANIC_PAGE_EVERY));
        // Bounded: the oldest place is forgotten first.
        for n in 0..2 * PANIC_SITES_MAX {
            panic_paged(&mut sites, &format!("x.rs:{n}"), t0);
        }
        assert_eq!(sites.len(), PANIC_SITES_MAX);

        let message = clean_panic_text("bad word\nPAGE: SLASHED");
        let page = panic_line("tokio-runtime-worker", "src/x.rs:7", &message, true);
        assert!(
            page.starts_with(
                "PAGE: MINER-PANIC — the miner panicked in thread 'tokio-runtime-worker' at \
                 src/x.rs:7: bad word PAGE: SLASHED."
            ),
            "{page}"
        );
        assert!(!page.contains('\n'));
        let again = panic_line("main", "src/x.rs:7", &message, false);
        assert!(!again.starts_with("PAGE"), "{again}");
        assert!(again.contains("within the last 10 minutes"), "{again}");
    }

    /// A claim is in flight from when its intent is journalled until its task has recorded the
    /// lock, and only while that task lives: a stop waits for exactly these before it releases.
    #[test]
    fn a_claim_is_in_flight_until_its_task_records_the_lock() {
        let job = B256::repeat_byte(0xaa);
        let journal: super::super::SharedJournal = Default::default();
        journal.lock().unwrap().record_claim_intent(job, 0, None);
        assert!(
            !claim_in_flight(&journal, job),
            "an intent no task drives (an earlier run's) is not waited for"
        );
        let task = LiveLifecycle::enter(job);
        assert!(claim_in_flight(&journal, job));
        journal.lock().unwrap().mark_claimed(job, None, 1_000);
        assert!(!claim_in_flight(&journal, job), "the lock is recorded");
        // A claim its task gave up (lost, refused): the entry is gone, or the task is.
        journal.lock().unwrap().remove(job);
        assert!(!claim_in_flight(&journal, job));
        journal.lock().unwrap().record_claim_intent(job, 0, None);
        drop(task);
        assert!(!claim_in_flight(&journal, job));
    }

    /// A job is driven for as long as a lifecycle task of it lives.
    #[test]
    fn a_job_is_driven_while_its_lifecycle_task_lives() {
        let job = B256::repeat_byte(0xa9);
        assert!(!lifecycle_alive(job));
        let (first, second) = (LiveLifecycle::enter(job), LiveLifecycle::enter(job));
        drop(first);
        assert!(lifecycle_alive(job), "one task of it is left");
        drop(second);
        assert!(!lifecycle_alive(job));
    }
}
