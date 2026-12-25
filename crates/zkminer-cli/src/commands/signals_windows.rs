//! The shutdown ladder's signals on Windows: the console's control events in place of SIGINT and
//! SIGTERM (see the unix task in `run.rs`, which this mirrors).
//!
//! - Ctrl+C / Ctrl+Break from a script or a launcher (stdin not a console, and not a service): it
//!   sends them on purpose, so each one escalates. 1st DRAIN (stop claiming, let in-flight proofs
//!   finish), 2nd ABANDON (release what can be released), 3rd force exit. During a keep-locks stop,
//!   stage 2 keeps the locks.
//! - Under a service logon (`crate::console::service_logon`; a check that fails counts as one)
//!   every interrupt is a drain request that never escalates (`interrupt_is_drain_request`: a
//!   service manager sends one Ctrl+C at every stop of the service).
//! - At a console a person is at (stdin a console, not a service), Ctrl+C is also the copy key: in
//!   Windows Terminal it interrupts whenever nothing is selected, and a habit of pressing it twice
//!   used to drain the miner and then release every held lock at its penalty. There the ladder goes
//!   only as fast as the operator deliberately takes it ([`console_press`]): the first interrupt
//!   keeps the locks when any are held (a drain when none are), and says that the next step
//!   (abandon, then force exit) needs another press between [`AGAIN_AFTER`] and [`AGAIN_WITHIN`]
//!   after that message was shown; presses closer together than [`SAME_PRESS`] are one. A
//!   keep-locks stop begun so waits out that window before it exits, so that the press can still
//!   release the locks (a close ends the wait). In the
//!   dashboard Ctrl+C is a key (raw mode) that asks how to stop, like `q`; Ctrl+Break is still a
//!   signal, and takes this ladder.
//! - Closing the console window: nobody is there to press anything, and Windows ends the process
//!   seconds later (tokio's handler holds it until then), enough for one release at most. A
//!   keep-locks stop: the locks stay for the next start (as when a close killed the miner
//!   outright), except one too close to its deadline to wait for it.
//! - Windows shutting down, restarting or signing the user out: the miner is not told. It loads
//!   gdi32.dll and user32.dll itself (its own VRAM accounting links gdi32), and Windows does not
//!   call the console handler of a process that does for `CTRL_SHUTDOWN_EVENT` or
//!   `CTRL_LOGOFF_EVENT` (SetConsoleCtrlHandler, Remarks): an interactive miner is ended with no
//!   handler run, releasing nothing; its locks stay in the journal, whose every state is saved
//!   before the action it describes, and a proof in flight counts as an interrupted one. The
//!   shutdown listener below stays for a build that would not load them. Under a service manager
//!   the stop it sends at a shutdown (NSSM's Ctrl+C) still arrives, and Windows ends the service
//!   seconds later: while Windows is shutting down (`SM_SHUTTINGDOWN`) that interrupt is taken as a
//!   close ([`service_event`]), a keep-locks stop that releases the too-close locks first.
//!
//! Logoff is NOT listened for: Windows sends it to every console process when ANY user logs off,
//! including a miner running as a service, which must not stop because an administrator signed out.
//!
//! Without this, Windows had a single `ctrl_c()` in headless mode and nothing at all after the TUI
//! quit: a second Ctrl+C could not abandon the drain (although the drain said to press it), and
//! closing the window stranded every held lock until the next start.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use zkminer_tui::state::SharedState;

/// Interrupts closer together than this are one press: a copy chord pressed twice, a key held.
const SAME_PRESS: Duration = Duration::from_secs(1);
/// At a console the next step needs a press at least this long after the operator was told of
/// it...
const AGAIN_AFTER: Duration = Duration::from_secs(3);
/// ...and at most this long after; another press only tells it again.
const AGAIN_WITHIN: Duration = Duration::from_secs(30);

/// What an interrupt does at a console a person is at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Press {
    /// Nothing: the same press as the one before it.
    Ignore,
    /// Stop: keep the locks when any are held, else drain.
    Begin,
    /// Say what the next press does, and when it counts.
    Explain,
    /// The next step: abandon, then force exit.
    Escalate,
}

/// What an interrupt at `now` does at a console a person is at, given the interrupt before it
/// (`last`), when the operator was last told what the next press does and whether that message
/// has been shown (`told`), and whether a stop is under way (`stopping`): the same press within
/// [`SAME_PRESS`] of the one before; the next step only between [`AGAIN_AFTER`] and
/// [`AGAIN_WITHIN`] after a message that was shown; else, once a stop is under way, the
/// explanation again.
fn console_press(
    last: Option<Instant>,
    told: Option<(Instant, bool)>,
    stopping: bool,
    now: Instant,
) -> Press {
    if last.is_some_and(|l| now.saturating_duration_since(l) < SAME_PRESS) {
        return Press::Ignore;
    }
    match told {
        Some((at, true))
            if (AGAIN_AFTER..=AGAIN_WITHIN).contains(&now.saturating_duration_since(at)) =>
        {
            Press::Escalate
        }
        Some(_) => Press::Explain,
        None if stopping => Press::Explain,
        None => Press::Begin,
    }
}

/// What the operator is told after an interrupt at a console: what the next press does (`next`)
/// and when it counts, with the key to press (`key`).
fn next_press_text(key: &str, next: &str) -> String {
    format!(
        "Press {key} again, no sooner than {} s and no later than {} s from now, {next}; presses \
         closer together count as one.",
        AGAIN_AFTER.as_secs(),
        AGAIN_WITHIN.as_secs()
    )
}

/// The state of a console's interrupts ([`console_press`]).
#[derive(Default)]
struct ConsoleLadder {
    last: Option<Instant>,
    /// When the operator was last told what the next press does, and that message's place in the
    /// console queue (`crate::console::written_through`; `None`: it was dropped, never shown).
    told: Option<(Instant, Option<u64>)>,
}

/// `msg`, as `run::shutdown_say` says it, and its place in the console queue to tell when it has
/// been shown: on the dashboard's panel it is drawn within a second (`Some(0)`).
async fn say_placed(state: &SharedState, msg: String) -> Option<u64> {
    if super::run::tui_up() {
        super::run::shutdown_say(state, msg).await;
        Some(0)
    } else {
        super::run::log_said(&msg);
        crate::console::out_line_placed(&msg)
    }
}

/// Whether the journal holds a lock a stop could keep or release (a live one). A journal that
/// cannot be used counts as holding one (`JobJournal::report`), so the first interrupt keeps the
/// locks rather than drain past them.
fn locks_held() -> bool {
    let now = zkminer_chain::client::chain_now_floor();
    let held = crate::journal::JobJournal::report();
    held.caveat().is_some() || !held.live(now).is_empty()
}

/// How long the window-close path waits for the job journal before paging without it.
const CLOSE_JOURNAL_READ: Duration = Duration::from_millis(500);

/// `PAGE: LOCKS-KEPT` for a close of the console window with `held` live
/// locks on record, the earliest cutoff among them `cutoffs` (unix seconds, 0 unknown), and
/// `caveat` when the journal cannot be used or was not read in time. A window close is not an operator's stop: it is also
/// what a Microsoft Store update of Windows Terminal does to every tab, with nobody there, and
/// nothing starts an interactive miner again. So it reaches `pages.log` and the event log, with
/// the time to start again by.
pub(crate) fn locks_kept_page(held: usize, cutoffs: &[u64], caveat: bool) -> String {
    let by = super::run::start_by(cutoffs.iter().copied())
        .map(|t| format!("by {t} at the latest"))
        .unwrap_or_else(|| "soon".to_string());
    let what = if caveat {
        "with the job journal unusable or not read in time (locks may be held)".to_string()
    } else {
        format!("with {held} lock(s) held")
    };
    format!(
        "PAGE: LOCKS-KEPT — the miner's console window closed {what}: \
         they are kept for the next start, and nothing starts this miner again by itself. START \
         IT AGAIN {by}, or each lock still held at its cutoff is slashed in full. A Microsoft \
         Store update of Windows Terminal closes its windows this way: for unattended mining run \
         the miner as a service (README: Windows service)"
    )
}

/// The warning at start for a miner in Windows Terminal (`WT_SESSION` set, not a service): the
/// Store closes Terminal to update it (on Windows 10, and on Windows 11 before builds that defer
/// it), which stops the miner with nobody there.
pub(crate) fn terminal_warning(wt_session: bool, service: bool) -> Option<&'static str> {
    (wt_session && !service).then_some(
        "this miner runs in Windows Terminal, which a Microsoft Store update of Terminal closes \
         (on Windows 10 and Windows 11 before 24H2): the miner then stops keeping its locks and \
         nothing starts it again. For unattended mining run it as a service (README: Windows \
         service), or start it in the classic console (`conhost.exe zkminer run`)",
    )
}

/// An interrupt at a console a person is at ([`console_press`]).
async fn console_interrupt(
    sig_tx: &tokio::sync::watch::Sender<u8>,
    state: &SharedState,
    ladder: &mut ConsoleLadder,
) {
    let now = Instant::now();
    let stage = *sig_tx.borrow();
    let told = ladder
        .told
        .map(|(at, place)| (at, place.is_some_and(crate::console::written_through)));
    let press = console_press(ladder.last, told, stage >= 1, now);
    ladder.last = Some(now);
    // On the dashboard Ctrl+C is a key: only Ctrl+Break reaches here.
    let key = if super::run::tui_up() {
        "Ctrl+Break"
    } else {
        "Ctrl+C"
    };
    let release = "to release the locks held now instead (abandon: a penalty of 5% of each lock's collateral by default)";
    let force = "to force an exit (it stops waiting for the releases to land)";
    let next = match press {
        Press::Ignore => return,
        Press::Begin => {
            {
                let mut st = state.write().await;
                st.shutdown_requested = true;
                st.paused = true;
            }
            if locks_held() && !super::run::watch_only() {
                // Before the request: with nothing being submitted the keep commits at once, and
                // the press this message announces must find the miner still there.
                super::run::hold_console_keep_until(now + AGAIN_WITHIN + SAME_PRESS);
                let _ = super::run::apply_stop_request(
                    zkminer_tui::state::StopMode::KeepLocks,
                    sig_tx,
                    state,
                )
                .await;
            } else {
                super::run::shutdown_say(
                    state,
                    "\nDRAINING — finishing in-flight proofs, no new claims.",
                )
                .await;
                super::run::raise_stage(sig_tx, 1);
            }
            release
        }
        Press::Escalate if stage >= 2 => super::run::force_exit(),
        Press::Escalate => {
            match super::run::begin_abandon() {
                Ok(()) => {
                    super::run::shutdown_say(
                        state,
                        "\nABANDONING — releasing jobs, nearest deadline first...",
                    )
                    .await
                }
                Err(why) => super::run::shutdown_say(state, why).await,
            }
            super::run::raise_stage(sig_tx, 2);
            force
        }
        Press::Explain if stage >= 2 => force,
        Press::Explain => release,
    };
    let mut text = next_press_text(key, next);
    // A keep-locks stop waits for that press before it exits ([`super::run::CONSOLE_KEEP_HOLD`]),
    // from this message on.
    let holds = next == release && super::run::keep_pending();
    if holds {
        super::run::hold_console_keep_until(now + AGAIN_WITHIN + SAME_PRESS);
        text.push_str(" Until then the miner waits; then it exits keeping the locks.");
    }
    if key == "Ctrl+C" {
        text.push_str(
            " (In Windows Terminal, Ctrl+C with nothing selected is this key: copy with \
             Ctrl+Shift+C.)",
        );
    }
    ladder.told = Some((now, say_placed(state, text).await));
}

/// Which console event arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
    /// Ctrl+C or Ctrl+Break.
    Interrupt,
    /// The window closing, or a system shutdown.
    Close,
}

/// The ladder stage after `event`, given the stage `n` already reached; `None` leaves it unchanged.
fn next_stage(n: u8, event: Event) -> Option<u8> {
    match event {
        Event::Interrupt => Some(n.saturating_add(1)),
        // A close never force-exits: Windows ends the process itself, and the seconds it leaves are
        // for the releases already under way.
        Event::Close if n >= 2 => None,
        Event::Close => Some(n + 1),
    }
}

/// Await an optional listener; a missing one never fires.
macro_rules! recv_opt {
    ($l:expr) => {
        async {
            match $l.as_mut() {
                Some(l) => {
                    l.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        }
    };
}

/// Whether a console interrupt is a drain request that never escalates: under a service logon, where
/// nobody can press keys on the service's console and every stop of the service manager (NSSM's
/// `nssm stop`, Stop in Services, `nssm restart`, and a restart of Windows, which NSSM handles as
/// a stop) is one Ctrl+C. Taken as a person's second keypress, one of them during a stop already
/// under way (`zkminer stop`, or the drain after a task of the miner died) released every held
/// lock at the penalty. `zkminer stop --abandon` and `--force-exit` still release or exit.
fn interrupt_is_drain_request(service: bool, event: Event) -> bool {
    service && event == Event::Interrupt
}

/// The event a service manager's interrupt stands for: while Windows is shutting down or restarting
/// (`shutting_down`, read only for a service's interrupt) it is the end of the process within
/// seconds, as a closing window is, so it takes the close's keep-locks stop (releasing first each
/// lock too close to its deadline to outlast the restart) instead of a drain, which would release
/// nothing before the end and leave those locks to a slash. Windows gives a service about 20 s at
/// a restart (`WaitToKillServiceTimeout`), and NSSM takes no preshutdown notice (whose default
/// time-out would be 10 s anyway).
fn service_event(service: bool, event: Event, shutting_down: impl FnOnce() -> bool) -> Event {
    if service && event == Event::Interrupt && shutting_down() {
        Event::Close
    } else {
        event
    }
}

/// Whether Windows is shutting down or restarting (`GetSystemMetrics(SM_SHUTTINGDOWN)`).
fn system_shutting_down() -> bool {
    const SM_SHUTTINGDOWN: i32 = 0x2000;
    #[link(name = "user32")]
    extern "system" {
        fn GetSystemMetrics(index: i32) -> i32;
    }
    // SAFETY: takes an index, returns a value; no pointers.
    unsafe { GetSystemMetrics(SM_SHUTTINGDOWN) != 0 }
}

/// Install the console handlers now and drive the shutdown ladder on `sig_tx`: at a console a
/// person is at (stdin a console, and not a service logon: a check that fails counts as a service,
/// whose wrapper's one Ctrl+C must stay a drain), interrupts only as the operator deliberately
/// takes them ([`console_press`]).
pub(crate) fn spawn(sig_tx: tokio::sync::watch::Sender<u8>, state: SharedState) {
    spawn_ladder(sig_tx, state, at_console());
}

/// Whether a person is at this process's console: stdin is a console, and this is not a service
/// logon (`crate::console::service_logon`, where a check that fails counts as one).
fn at_console() -> bool {
    static AT: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *AT.get_or_init(|| {
        std::io::IsTerminal::is_terminal(&std::io::stdin()) && !crate::console::service_logon()
    })
}

/// What the first Ctrl+C does, for the headless miner's first line.
pub(crate) fn first_interrupt_does() -> &'static str {
    if at_console() {
        "it keeps the locks held for the next start; `zkminer stop` finishes the jobs in flight \
         first instead"
    } else {
        "it finishes the jobs in flight first"
    }
}

/// [`spawn`], at a console a person is at or not (`at_console`).
fn spawn_ladder(sig_tx: tokio::sync::watch::Sender<u8>, state: SharedState, at_console: bool) {
    use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close, ctrl_shutdown};
    // The same answer as `at_console`'s: a failed check is a service, whose interrupts drain.
    let service = crate::console::service_logon();
    // Registered here, synchronously, so an event that arrives before the task first polls is
    // still seen (a listener created after the event never observes it).
    let (mut c, mut brk, mut close, mut shutdown) = (
        ctrl_c().ok(),
        ctrl_break().ok(),
        ctrl_close().ok(),
        ctrl_shutdown().ok(),
    );
    if c.is_none() || brk.is_none() || close.is_none() || shutdown.is_none() {
        tracing::error!(
            "could not install every console control handler (Ctrl+C {}, Ctrl+Break {}, close {}, \
             shutdown {}); the missing ones end the process without releasing held jobs",
            c.is_some(),
            brk.is_some(),
            close.is_some(),
            shutdown.is_some()
        );
    }
    if let Some(warning) = terminal_warning(std::env::var_os("WT_SESSION").is_some(), service) {
        tracing::warn!("{warning}");
    }
    // The task holds `sig_tx` for the life of the process: dropping it would read as "shut down now".
    tokio::spawn(async move {
        let mut n = 0u8;
        let mut console = ConsoleLadder::default();
        loop {
            let event = tokio::select! {
                _ = recv_opt!(c) => Event::Interrupt,
                _ = recv_opt!(brk) => Event::Interrupt,
                _ = recv_opt!(close) => Event::Close,
                _ = recv_opt!(shutdown) => Event::Close,
            };
            let event = service_event(service, event, system_shutting_down);
            if service && event == Event::Close {
                tracing::warn!(
                    "Windows is shutting down or restarting: keeping the locks for the next start, \
                     releasing first each one too close to its deadline to outlast the restart"
                );
            }
            // A service manager's stop: a drain if the miner is mining, "already stopping" otherwise,
            // never more (see `interrupt_is_drain_request`).
            if interrupt_is_drain_request(service, event) {
                tracing::warn!("the service manager asked the miner to stop (Ctrl+C)");
                let _ = super::run::apply_stop_request(
                    zkminer_tui::state::StopMode::Drain,
                    &sig_tx,
                    &state,
                )
                .await;
                continue;
            }
            if event == Event::Interrupt && at_console {
                console_interrupt(&sig_tx, &state, &mut console).await;
                n = n.max(*sig_tx.borrow());
                continue;
            }
            // From the stage the ladder is at, however it got there (the dashboard's quit prompt
            // and `zkminer stop` advance it too) — but a stage-2 ABANDON another reached is not
            // this task's to escalate past: the first interrupt to see it does not force an exit.
            if event == Event::Interrupt && *sig_tx.borrow() >= 2 && n < 2 {
                n = 2;
                super::run::shutdown_say(&state, super::run::ALREADY_RELEASING_MSG).await;
                continue;
            }
            n = n.max(*sig_tx.borrow());
            let supervised = event == Event::Close;
            // Closing the window, or Windows shutting down (an update's reboot, a service stop):
            // Windows ends the process within seconds, enough for one release at most, so
            // abandoning would pay penalties for little. Keep the locks instead, as a keep-locks
            // stop (which still releases a lock too close to its deadline to wait for the next
            // start): the next start finishes them, as it did when the window close killed the
            // miner outright. Once a stop is under way, a close changes nothing but the wait.
            if supervised && *sig_tx.borrow() < 2 && !super::run::keep_in_progress() {
                super::run::SUPERVISED_STOP.store(true, Ordering::SeqCst);
                // Paged first: Windows ends the process within seconds, before the stop's own
                // verdict is reached.
                // The journal read is bounded: on a slow disk it would eat the seconds Windows
                // gives, and a journal not read in time counts as one that may hold locks.
                if !super::run::watch_only() {
                    let read = tokio::time::timeout(
                        CLOSE_JOURNAL_READ,
                        tokio::task::spawn_blocking(|| {
                            let report = crate::journal::JobJournal::report();
                            let live = report.live(zkminer_chain::client::chain_now_floor());
                            (live, report.caveat().is_some())
                        }),
                    )
                    .await;
                    let (live, caveat) = match read {
                        Ok(Ok(read)) => read,
                        _ => (Vec::new(), true),
                    };
                    if caveat || !live.is_empty() {
                        tracing::error!("{}", locks_kept_page(live.len(), &live, caveat));
                    }
                }
                {
                    let mut st = state.write().await;
                    st.shutdown_requested = true;
                    st.paused = true;
                }
                super::run::shutdown_say(
                    &state,
                    "\nWINDOW CLOSING / SHUTDOWN — keeping the locks for the next start (Windows \
                     ends the process within seconds). Start the miner again soon.",
                )
                .await;
                let _ = super::run::apply_stop_request(
                    zkminer_tui::state::StopMode::KeepLocks,
                    &sig_tx,
                    &state,
                )
                .await;
                n = n.max(1);
                continue;
            }
            let Some(stage) = next_stage(n, event) else {
                // A close past ABANDON changes nothing but the release wait, now Windows' seconds.
                if supervised {
                    super::run::SUPERVISED_STOP.store(true, Ordering::SeqCst);
                }
                continue;
            };
            if supervised {
                super::run::SUPERVISED_STOP.store(true, Ordering::SeqCst);
            }
            // Break the TUI out of its event loop so `run()` reaches the ladder.
            {
                let mut st = state.write().await;
                st.shutdown_requested = true;
                st.paused = true;
            }
            match stage {
                1 | 2 if supervised => {
                    let closing = "\nWINDOW CLOSING / SHUTDOWN — releasing held jobs now (Windows \
                                   ends the process within seconds; no proof could finish).";
                    // During a keep the stop goes on keeping, but as a close's: the locks too
                    // close to keep are released first (`run`'s keep wait sees SUPERVISED_STOP).
                    match stage {
                        2 if super::run::keep_in_progress() => {
                            super::run::shutdown_say(&state, super::run::KEEP_CLOSE_MSG).await
                        }
                        2 => match super::run::begin_abandon() {
                            Ok(()) => super::run::shutdown_say(&state, closing).await,
                            Err(why) => super::run::shutdown_say(&state, why).await,
                        },
                        _ if super::run::keep_in_progress() => {
                            super::run::shutdown_say(&state, super::run::KEEP_CLOSE_MSG).await
                        }
                        _ => super::run::shutdown_say(&state, closing).await,
                    }
                }
                1 => {
                    // On the dashboard Ctrl+C is a key, which does not escalate; Ctrl+Break does.
                    let again = if super::run::tui_up() {
                        "Press Ctrl+Break again (or [a] on the dashboard)"
                    } else {
                        "Press Ctrl+C again (or run `zkminer stop --abandon`)"
                    };
                    super::run::shutdown_say(
                        &state,
                        format!(
                            "\nDRAINING — finishing in-flight proofs, no new claims. {again} to \
                             ABANDON (release jobs), a third time to force-exit."
                        ),
                    )
                    .await
                }
                2 if super::run::keep_in_progress() => {
                    super::run::shutdown_say(&state, super::run::KEEP_SIGNAL_MSG).await
                }
                2 => match super::run::begin_abandon() {
                    Ok(()) => {
                        super::run::shutdown_say(
                            &state,
                            "\nABANDONING — releasing jobs, nearest deadline first...",
                        )
                        .await
                    }
                    Err(why) => super::run::shutdown_say(&state, why).await,
                },
                _ => super::run::force_exit(),
            }
            n = stage;
            super::run::raise_stage(&sig_tx, n);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{locks_kept_page, next_stage, terminal_warning, Event};

    /// A window close with locks held is paged with the time to start again by and the service
    /// advice; with the journal unusable it says locks may be held.
    #[test]
    fn a_window_close_with_locks_held_is_paged() {
        let now = 1_900_000_000u64;
        let page = locks_kept_page(2, &[now + 7_200, 0, now + 3_600], false);
        assert!(page.starts_with("PAGE: LOCKS-KEPT — "), "{page}");
        assert_eq!(crate::logging::page_code(&page), "LOCKS-KEPT");
        let by = crate::commands::run::start_by([now + 3_600]).unwrap();
        assert!(
            page.contains(&format!("START IT AGAIN by {by} at the latest")),
            "{page}"
        );
        assert!(
            page.contains("with 2 lock(s) held") && page.contains("as a service"),
            "{page}"
        );
        let unusable = locks_kept_page(0, &[], true);
        assert!(unusable.contains("locks may be held") && unusable.contains("AGAIN soon"));
    }

    /// The Windows Terminal warning: in a Terminal tab, not under a service.
    #[test]
    fn a_miner_in_windows_terminal_is_told_to_run_as_a_service() {
        assert!(terminal_warning(true, false).is_some_and(|w| w.contains("as a service")));
        assert_eq!(terminal_warning(true, true), None);
        assert_eq!(terminal_warning(false, false), None);
    }
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};
    use std::time::Duration;

    extern "system" {
        fn GenerateConsoleCtrlEvent(event: u32, process_group: u32) -> i32;
        fn GetConsoleWindow() -> *mut std::ffi::c_void;
    }
    const CTRL_BREAK_EVENT: u32 = 1;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CHILD: &str = "ZKMINER_TEST_SIGNAL_LADDER_CHILD";

    /// The ladder asks whether this is a service once, through `console::service_logon` (a failed
    /// check is a service), for the drain rule and the console check alike, as Ctrl+C's take-back
    /// does: two reads with opposite defaults gave a failed check the scripted ladder.
    #[test]
    fn the_service_check_is_one_answer_with_one_default() {
        let here = include_str!("signals_windows.rs");
        let console = include_str!("../console.rs");
        let call = ["is_service_logon", "()"].concat();
        assert!(!here.contains(&call), "signals_windows asks itself");
        assert_eq!(console.matches(&call).count(), 1, "console.rs asks once");
        assert!(console.contains(".unwrap_or_else(|e| {"));
        let ask = ["crate::console::", "service_logon()"].concat();
        assert_eq!(here.matches(&ask).count(), 2);
    }

    /// A service manager's interrupt while Windows shuts down is the close's keep-locks stop, not a
    /// drain; at any other time, and for an interactive miner, it is what it was.
    #[test]
    fn a_service_interrupt_at_a_shutdown_keeps_the_locks() {
        use super::service_event;
        assert_eq!(service_event(true, Event::Interrupt, || true), Event::Close);
        assert_eq!(
            service_event(true, Event::Interrupt, || false),
            Event::Interrupt
        );
        assert_eq!(
            service_event(false, Event::Interrupt, || panic!("not asked")),
            Event::Interrupt
        );
        assert_eq!(service_event(true, Event::Close, || true), Event::Close);
        // Before the drain request is looked at.
        let src = include_str!("signals_windows.rs");
        let mapped = src
            .find("let event = service_event(service, event, system_shutting_down);")
            .unwrap();
        assert!(
            mapped
                < src
                    .find("if interrupt_is_drain_request(service, event) {")
                    .unwrap()
        );
        // The reading itself answers (not shutting down while tests run).
        assert!(!super::system_shutting_down());
    }

    /// Under a service logon an interrupt is a drain request and never escalates; a close, and
    /// every interrupt of an interactive miner, walk the ladder as before.
    #[test]
    fn a_service_managers_interrupt_never_escalates() {
        use super::interrupt_is_drain_request;
        assert!(interrupt_is_drain_request(true, Event::Interrupt));
        assert!(!interrupt_is_drain_request(true, Event::Close));
        assert!(!interrupt_is_drain_request(false, Event::Interrupt));
        // And the drain request itself never raises a stop that is under way.
        let src = include_str!("signals_windows.rs");
        let ask = src
            .find("if interrupt_is_drain_request(service, event) {")
            .expect("the task asks");
        let arm = &src[ask..ask + src[ask..].find("continue;").expect("it goes on")];
        assert!(arm.contains("zkminer_tui::state::StopMode::Drain"));
        assert!(!arm.contains("begin_abandon") && !arm.contains("raise_stage"));
        assert!(
            ask < src
                .find("let Some(stage) = next_stage(n, event) else {")
                .unwrap()
        );
    }

    /// At a console: the first press stops (keeping any locks); a second within a second is the
    /// same press; the next step only between 3 and 30 s after a message that was shown; a press
    /// too early, too late or after a message that was not shown only tells it again; a stop
    /// begun elsewhere is explained first, never escalated by one press.
    #[test]
    fn at_a_console_the_ladder_goes_only_as_fast_as_the_operator_takes_it() {
        use super::{console_press, Press};
        let t0 = std::time::Instant::now();
        let at = |s: f64| t0 + Duration::from_secs_f64(s);
        assert_eq!(console_press(None, None, false, at(0.0)), Press::Begin);
        // A copy chord pressed twice, a held key: one press.
        assert_eq!(
            console_press(Some(at(0.0)), Some((at(0.0), true)), true, at(0.4)),
            Press::Ignore
        );
        // Too soon, but not the same press: told again.
        assert_eq!(
            console_press(Some(at(0.0)), Some((at(0.0), true)), true, at(2.0)),
            Press::Explain
        );
        // Deliberate: the next step.
        assert_eq!(
            console_press(Some(at(0.0)), Some((at(0.0), true)), true, at(5.0)),
            Press::Escalate
        );
        // The message was never shown (a console that took no output): told again.
        assert_eq!(
            console_press(Some(at(0.0)), Some((at(0.0), false)), true, at(5.0)),
            Press::Explain
        );
        // Too late: told again, and that starts a new window.
        assert_eq!(
            console_press(Some(at(0.0)), Some((at(0.0), true)), true, at(31.0)),
            Press::Explain
        );
        // A burst spread over seconds (a key held down) never escalates: each press is within a
        // second of the one before it.
        let mut last = at(0.0);
        for step in 1..=50 {
            let now = at(f64::from(step) * 0.1);
            assert_eq!(
                console_press(Some(last), Some((at(0.0), true)), true, now),
                Press::Ignore
            );
            last = now;
        }
        // A stop begun elsewhere (`zkminer stop`, the dashboard): the first press only explains.
        assert_eq!(console_press(None, None, true, at(0.0)), Press::Explain);
        let text = super::next_press_text("Ctrl+C", "to force an exit");
        assert!(
            text.contains("3 s") && text.contains("30 s") && text.contains("force"),
            "{text}"
        );
    }

    /// The stage arithmetic, both modes: the same values the unix task sends.
    #[test]
    fn stages_match_the_unix_ladder() {
        use Event::*;
        // Headless: drain, abandon, force.
        assert_eq!(next_stage(0, Interrupt), Some(1));
        assert_eq!(next_stage(1, Interrupt), Some(2));
        assert_eq!(next_stage(2, Interrupt), Some(3));
        // Headless close: a supervised drain (stage 1, like SIGTERM), then never past 2.
        assert_eq!(next_stage(0, Close), Some(1));
        assert_eq!(next_stage(1, Close), Some(2));
        assert_eq!(next_stage(2, Close), None, "a close never force-exits");
        // A stop begun elsewhere (the dashboard's quit prompt, `zkminer stop`) set stage 1: the
        // caller passes that in, and the next Ctrl+C abandons.
        assert_eq!(next_stage(1, Interrupt), Some(2));
    }

    /// The child half of `ctrl_break_walks_the_ladder`: install the handlers and print each stage.
    #[tokio::test]
    #[ignore = "run by ctrl_break_walks_the_ladder in its own process group"]
    async fn ladder_child() {
        if std::env::var(CHILD).is_err() {
            return;
        }
        let (tx, mut rx) = tokio::sync::watch::channel(0u8);
        // The ladder of what sends interrupts on purpose (a service wrapper, a script).
        super::spawn_ladder(tx, zkminer_tui::state::new_shared_state(), false);
        println!("ready");
        loop {
            rx.changed().await.unwrap();
            println!("stage {}", *rx.borrow());
        }
    }

    /// Kills the child if the test fails part-way.
    struct KillOnDrop(Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// Real console events: Ctrl+Break (what one console process can send another's group; Ctrl+C
    /// is handled the same way) drains, then abandons, then force-exits with 130.
    #[test]
    fn ctrl_break_walks_the_ladder() {
        use std::os::windows::process::CommandExt;
        // SAFETY: plain kernel32 call.
        if unsafe { GetConsoleWindow() }.is_null() {
            eprintln!("no console attached: console control events cannot be sent; skipped");
            return;
        }
        let mut child = KillOnDrop(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "commands::signals_windows::tests::ladder_child",
                ])
                .args(["--nocapture", "--test-threads=1"])
                .env(CHILD, "1")
                .creation_flags(CREATE_NEW_PROCESS_GROUP)
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        let out = child.0.stdout.take().unwrap();
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let wait_for = |want: &str| loop {
            let line = rx
                .recv_timeout(Duration::from_secs(30))
                .unwrap_or_else(|e| panic!("no {want:?} from the child: {e}"));
            if line.contains(want) {
                return;
            }
        };
        let pid = child.0.id();
        // SAFETY: plain kernel32 call; the group is the child's own (its pid).
        let send = || assert!(unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid) } != 0);
        wait_for("ready");
        send();
        wait_for("stage 1");
        send();
        wait_for("stage 2");
        send();
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(s) = child.0.try_wait().unwrap() {
                break s;
            }
            assert!(std::time::Instant::now() < deadline, "no force exit");
            std::thread::sleep(Duration::from_millis(50));
        };
        assert_eq!(status.code(), Some(130), "the third Ctrl+Break force-exits");
    }
}
