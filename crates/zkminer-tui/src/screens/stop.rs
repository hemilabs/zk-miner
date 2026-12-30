//! Stopping the miner from the dashboard: the quit prompt, and the shutdown panel that stays on
//! screen while the miner drains, abandons or hands its locks to the next start.
//!
//! Quitting used to close the dashboard at once and leave a drain of up to 50 minutes running
//! behind a blank terminal, where a reflexive second Ctrl+C abandoned every lock (a release
//! penalty on each lock's collateral). Now quit asks first when jobs are held, a second
//! Ctrl+C at the prompt does nothing, and the dashboard stays open until the miner exits.

use crate::state::{
    LogLevel, MinerJobStatus, MinerState, ShutdownStage, ShutdownView, StopMode, StopPrompt,
};
use crate::theme;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    layout::Rect,
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph, Wrap},
    Frame,
};

/// The jobs a stop has to deal with, from what the dashboard knows.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct HeldJobs {
    /// Claimed and not yet proved: queued or proving.
    pub proving: usize,
    /// Proved, with the proof being submitted (an abandon leaves these to finish).
    pub submitting: usize,
    /// What releasing the `proving` jobs now would cost, over the ones whose collateral is known.
    pub release_penalty: u128,
    /// `proving` jobs whose collateral is not known here (so not in `release_penalty`).
    pub penalty_unknown: usize,
    /// The earliest working cutoff among them (unix seconds: the last moment a proof is
    /// accepted or a release is possible), if any is known.
    pub earliest_deadline: Option<u64>,
    /// Queued or proving jobs whose cutoff is too close for a restart to save them: a keep-locks
    /// stop releases these first.
    pub too_close_to_keep: usize,
    /// The earliest cutoff among the locks a keep-locks stop would keep.
    pub earliest_kept: Option<u64>,
    /// Locks held but not being worked on (`MinerState::kept_locks`): kept through a pause, past
    /// their deadline, a release that failed.
    pub held_idle: usize,
}

impl HeldJobs {
    pub fn total(&self) -> usize {
        self.proving + self.submitting + self.held_idle
    }
}

/// The held jobs as of `now` (unix seconds).
pub fn held_jobs(state: &MinerState, now: u64) -> HeldJobs {
    let mut held = HeldJobs {
        // Collateral the status bar counts too: a quit with only these used to skip the question.
        held_idle: state
            .kept_locks
            .iter()
            .filter(|k| {
                !state
                    .active_jobs
                    .iter()
                    .any(|j| j.info.job_id == k.info.job_id)
            })
            .count(),
        ..HeldJobs::default()
    };
    // Held locks nothing works on count as queued ones do for the penalty and the keep (Abandon and
    // Keep locks act on them too), but as `held_idle`, not `proving`.
    let idle = state.kept_locks.iter().filter(|k| {
        !state
            .active_jobs
            .iter()
            .any(|j| j.info.job_id == k.info.job_id)
    });
    for (job, is_idle) in state
        .active_jobs
        .iter()
        .map(|j| (j, false))
        .chain(idle.map(|j| (j, true)))
    {
        let status = if is_idle {
            &MinerJobStatus::Queued
        } else {
            &job.status
        };
        match status {
            MinerJobStatus::Queued | MinerJobStatus::Proving { .. } => {
                if !is_idle {
                    held.proving += 1;
                }
                // The router charges a flat penalty snapshotted when the job was submitted
                // (`releasePenaltyBps` of the locked collateral; 5% by default), whatever time is
                // left: the dashboard quotes the default (`RELEASE_PENALTY_DEFAULT_BPS`).
                if job.info.locked_collateral > 0 {
                    held.release_penalty += default_release_penalty(job.info.locked_collateral);
                } else {
                    held.penalty_unknown += 1;
                }
            }
            MinerJobStatus::Submitting => held.submitting += 1,
            _ => continue,
        }
        if matches!(
            status,
            MinerJobStatus::Queued | MinerJobStatus::Proving { .. }
        ) && job.info.lock_deadline > now
            && state.keep_horizon_secs > 0
        {
            if job.info.lock_deadline <= now.saturating_add(state.keep_horizon_secs) {
                held.too_close_to_keep += 1;
            } else {
                held.earliest_kept = Some(
                    held.earliest_kept
                        .map_or(job.info.lock_deadline, |d| d.min(job.info.lock_deadline)),
                );
            }
        }
        if job.info.lock_deadline > 0 {
            held.earliest_deadline = Some(
                held.earliest_deadline
                    .map_or(job.info.lock_deadline, |d| d.min(job.info.lock_deadline)),
            );
        }
    }
    held
}

fn now_secs() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

/// A time to act by, local with its zone (`crate::clock::local_cutoff`).
fn fmt_time(unix: u64) -> String {
    crate::clock::local_cutoff(unix)
}

/// The router's default release penalty, in basis points of the lock's collateral (its
/// `releasePenaltyBps`, snapshotted per job when it is submitted; governance may set another).
const RELEASE_PENALTY_DEFAULT_BPS: u128 = 500;

/// What releasing a lock of `collateral` costs at the default rate, rounded down as the router
/// rounds.
fn default_release_penalty(collateral: u128) -> u128 {
    collateral.saturating_mul(RELEASE_PENALTY_DEFAULT_BPS) / 10_000
}

fn fmt_penalty(held: &HeldJobs) -> String {
    let known = zkminer_chain::staking::fmt_hemi_ceil(held.release_penalty);
    match held.penalty_unknown {
        0 => format!("≈ {known} HEMI (5% of each lock's collateral by default)"),
        n if n == held.proving + held.held_idle => {
            "5% of each lock's collateral by default".to_string()
        }
        n => format!("≈ {known} HEMI + 5% of {n} more lock(s), by default"),
    }
}

fn choose(state: &mut MinerState, mode: StopMode) {
    state.stop_prompt = None;
    state.stop_prompt_at = None;
    state.stop_request = Some(mode);
}

/// What an answer that came too soon says ([`answer`]).
const ANSWER_TOO_SOON: &str = "That answer came too soon after the question, or after the key \
     before it (typed ahead, or pasted text?): nothing was chosen, and the question is closed. Ask \
     again with its key.";

/// Ask `question` at `now` (the asking key's arrival).
fn ask(state: &mut MinerState, question: StopPrompt, now: std::time::Instant) {
    state.stop_prompt = Some(question);
    state.stop_prompt_at = Some(now);
}

/// An answer at `now` (its key's arrival) to the open question: `mode`, unless it came sooner than
/// `stake::CONFIRM_MIN_DELAY` after the question or after the key before it. Keys that fast are
/// typed ahead or pasted (the Windows console sends a paste as key presses, and "equal" or a log
/// line's "…qua…" would otherwise open the question and answer it): the question is then closed
/// and nothing is chosen.
fn answer(state: &mut MinerState, mode: StopMode, now: std::time::Instant) {
    let too_soon = match state.stop_prompt_at {
        Some(asked) => crate::stake::confirm_too_soon(asked, state.key_before, now),
        None => state
            .key_before
            .is_some_and(|k| now.saturating_duration_since(k) < crate::stake::CONFIRM_MIN_DELAY),
    };
    if too_soon {
        state.stop_prompt = None;
        state.stop_prompt_at = None;
        state.add_log(LogLevel::Warn, ANSWER_TOO_SOON);
        return;
    }
    choose(state, mode);
}

/// Handle a key while the miner owns the shutdown (`stop_handled_by_miner`). Returns true when
/// the key was used here and must not reach the screen it was pressed on.
pub fn handle_key(state: &mut MinerState, key: KeyEvent) -> bool {
    let ctrl_c = key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL);
    let quit = ctrl_c || matches!(key.code, KeyCode::Char('q') | KeyCode::Char('Q'));
    // When this key arrived: an answer must come a pause after its question and the key before.
    let now = state.key_now();
    if state.shutdown.is_some() && state.stop_prompt == Some(StopPrompt::Quit) {
        // A stop began elsewhere (`zkminer stop`, a signal) while the question was open: it no
        // longer applies, and its keys would skip the confirmations the panel asks for.
        state.stop_prompt = None;
    }
    if let Some(prompt) = state.stop_prompt {
        match prompt {
            StopPrompt::Quit => match key.code {
                KeyCode::Char('d') | KeyCode::Char('D') | KeyCode::Enter => {
                    answer(state, StopMode::Drain, now)
                }
                KeyCode::Char('k') | KeyCode::Char('K') => answer(state, StopMode::KeepLocks, now),
                // Every lock's penalty at once: asked again, as during a stop.
                KeyCode::Char('a') | KeyCode::Char('A') => {
                    ask(state, StopPrompt::Confirm(StopMode::Abandon), now)
                }
                KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                    state.stop_prompt = None;
                    state.stop_prompt_at = None;
                }
                // Anything else, a second q or Ctrl+C included, leaves the question open: a
                // reflexive double press must not choose for the operator.
                _ => {}
            },
            StopPrompt::Confirm(mode) => match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => answer(state, mode, now),
                _ => {
                    state.stop_prompt = None;
                    state.stop_prompt_at = None;
                }
            },
        }
        return true;
    }
    if let Some(stage) = state.shutdown.as_ref().map(|v| v.stage) {
        let confirm = |state: &mut MinerState, mode| ask(state, StopPrompt::Confirm(mode), now);
        match key.code {
            KeyCode::Char('a') | KeyCode::Char('A')
                if matches!(stage, ShutdownStage::Draining | ShutdownStage::KeepingLocks) =>
            {
                confirm(state, StopMode::Abandon)
            }
            KeyCode::Char('k') | KeyCode::Char('K') if stage == ShutdownStage::Draining => {
                confirm(state, StopMode::KeepLocks)
            }
            KeyCode::Char('x') | KeyCode::Char('X') => confirm(state, StopMode::Force),
            KeyCode::Char('a') | KeyCode::Char('A') => state.add_log(
                LogLevel::Warn,
                "Too late to abandon: the miner is already releasing, or exiting.",
            ),
            _ if quit => state.add_log(
                LogLevel::Warn,
                match stage {
                    ShutdownStage::Draining => {
                        "Already stopping — the dashboard closes when the miner exits. [a] \
                         abandon, [k] keep locks, [x] force exit."
                    }
                    ShutdownStage::KeepingLocks => {
                        "Already stopping, keeping the locks. [a] abandon instead, [x] force exit."
                    }
                    _ => {
                        "Already stopping — the dashboard closes when the miner exits. [x] force \
                          exit."
                    }
                },
            ),
            // Moving around still works. Everything else is swallowed: `p` must not resume
            // claiming, and the screens' actions (a benchmark, GPU tuning, the setup wizard's
            // mint and stake) would compete with the stop for the workers and the signer.
            _ if navigation(state, key.code) => return false,
            _ => {}
        }
        return true;
    }
    if quit {
        if state.stop_request.is_some() {
            // Asked already; the miner has not picked it up yet.
            return true;
        }
        if held_jobs(state, now_secs()).total() > 0 {
            ask(state, StopPrompt::Quit, now);
        } else {
            choose(state, StopMode::Drain);
        }
        return true;
    }
    false
}

/// Keys that only move around the dashboard.
fn navigation(state: &MinerState, code: KeyCode) -> bool {
    use crate::state::Screen;
    match code {
        KeyCode::Char('1'..='7')
        | KeyCode::Up
        | KeyCode::Down
        | KeyCode::Char('j')
        | KeyCode::PageUp
        | KeyCode::PageDown
        | KeyCode::Char('T')
        | KeyCode::Char('?') => true,
        // Settings uses Tab between sections; Enter on Jobs opens a job's detail.
        KeyCode::Tab | KeyCode::BackTab => state.current_screen == Screen::Settings,
        KeyCode::Enter => state.current_screen == Screen::Jobs,
        _ => false,
    }
}

/// A box of `w` x `h` centred in `area`, clipped to it.
fn centred(area: Rect, w: u16, h: u16) -> Rect {
    let w = w.min(area.width);
    let h = h.min(area.height);
    Rect {
        x: area.x + (area.width - w) / 2,
        y: area.y + (area.height - h) / 2,
        width: w,
        height: h,
    }
}

fn key_line<'a>(key: &'a str, text: String) -> Line<'a> {
    Line::from(vec![
        Span::styled(
            format!(" [{key}] "),
            theme::accent().add_modifier(Modifier::BOLD),
        ),
        Span::styled(text, Style::default().fg(theme::text())),
    ])
}

/// The quit prompt and its confirmations, drawn over the screen.
pub fn render_prompt(f: &mut Frame, area: Rect, state: &MinerState) {
    let Some(prompt) = state.stop_prompt else {
        return;
    };
    if prompt == StopPrompt::Quit && state.shutdown.is_some() {
        // A stop began elsewhere while the question was open: it no longer applies (the next key
        // clears it), and the panel must show.
        return;
    }
    let held = held_jobs(state, now_secs());
    // The last moment the next start can still release the earliest lock in time: its cutoff
    // less the margin a release and a restart need (the miner publishes it). Finishing it needs
    // earlier still.
    let restart_by = held
        .earliest_kept
        .filter(|_| state.release_margin_secs > 0)
        .map(|d| {
            format!(
                " (start it again by {})",
                fmt_time(d.saturating_sub(state.release_margin_secs))
            )
        })
        .unwrap_or_default();
    let too_close = match held.too_close_to_keep {
        0 => String::new(),
        n => format!("; {n} too close to their deadline to keep are released first"),
    };
    let (title, mut lines) = match prompt {
        StopPrompt::Quit => {
            let mut lines = vec![
                Line::from(Span::styled(
                    format!(
                        " {} job(s) hold collateral: {} queued or proving, {} submitting a proof{}.",
                        held.total(),
                        held.proving,
                        held.submitting,
                        match held.held_idle {
                            0 => String::new(),
                            n => format!(", {n} held but not being proven"),
                        }
                    ),
                    Style::default().fg(theme::text()),
                )),
                Line::from(""),
                key_line(
                    "d",
                    if held.proving + held.submitting == 0 {
                        // Nothing to finish: a drain hands held locks to the release step at once.
                        "Drain: nothing is being proven; the held locks are released (a penalty), \
                         or kept where they cannot be, then exit"
                            .into()
                    } else {
                        "Drain: finish them, get paid, then exit (as long as the proofs take; \
                         after ~50 min whatever is left is released, at a penalty)"
                            .into()
                    },
                ),
                key_line(
                    "k",
                    format!(
                        "Keep locks: exit within minutes; the next start finishes them\
                         {restart_by}{too_close}"
                    ),
                ),
            ];
            if held.proving + held.held_idle > 0 {
                lines.push(key_line(
                    "a",
                    format!(
                        "Abandon: release them now, penalty {} (asks again first)",
                        fmt_penalty(&held)
                    ),
                ));
            }
            lines.push(key_line("Esc", "Keep mining".into()));
            (" Stop the miner? ", lines)
        }
        StopPrompt::Confirm(StopMode::Abandon) => (
            " Abandon? ",
            vec![Line::from(format!(
                " Release {} job(s) now, penalty {}? Proofs being submitted are left to finish.",
                held.proving + held.held_idle,
                fmt_penalty(&held)
            ))],
        ),
        StopPrompt::Confirm(StopMode::KeepLocks) => (
            " Keep locks? ",
            vec![Line::from(format!(
                " Stop claiming and exit within minutes, leaving {} lock(s) for the next start\
                 {restart_by}{too_close}? A lock nobody finishes or releases before its deadline \
                 is slashed.",
                (held.proving + held.held_idle).saturating_sub(held.too_close_to_keep)
            ))],
        ),
        StopPrompt::Confirm(StopMode::Force) => (
            " Force exit? ",
            vec![Line::from(
                " Exit at once, without waiting for releases or receipts? Whatever is still held \
                 stays locked until the next start.",
            )],
        ),
        StopPrompt::Confirm(StopMode::Drain) => (" Drain? ", vec![Line::from(" Drain?")]),
    };
    if matches!(prompt, StopPrompt::Confirm(_)) {
        lines.push(Line::from(""));
        lines.push(key_line("y", "Yes".into()));
        lines.push(key_line("any other key", "No".into()));
    }
    let width = area.width.saturating_sub(4).min(92);
    let inner = width.saturating_sub(2).max(1) as usize;
    let height = lines
        .iter()
        .map(|l| rows_for(l.width(), inner))
        .sum::<u16>()
        + 2;
    let rect = centred(area, width, height);
    f.render_widget(Clear, rect);
    f.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(theme::border_type())
                .border_style(theme::warning())
                .title(Span::styled(
                    title,
                    theme::warning().add_modifier(Modifier::BOLD),
                ))
                .style(theme::canvas()),
        ),
        rect,
    );
}

/// The shutdown panel's title and lines: what the stop is doing, the keys that change it (before
/// the history, so a short panel never cuts them off), then the last few things it reported.
fn panel_content(view: &ShutdownView) -> (&'static str, Vec<Line<'static>>) {
    let (title, hints): (&str, &str) = match view.stage {
        ShutdownStage::Draining => (
            " STOPPING — DRAINING ",
            "[a] abandon (release now)  [k] keep locks and exit  [x] force exit  — or wait: it \
             exits by itself when the proofs are done",
        ),
        ShutdownStage::KeepingLocks => (
            " STOPPING — KEEPING LOCKS ",
            "[a] abandon instead  [x] force exit",
        ),
        ShutdownStage::Abandoning => (" STOPPING — RELEASING ", "[x] force exit"),
        ShutdownStage::Finishing => (" STOPPING ", "[x] force exit"),
    };
    let mut lines = Vec::new();
    if !view.status.is_empty() {
        lines.push(Line::from(Span::styled(
            view.status.clone(),
            Style::default()
                .fg(theme::text())
                .add_modifier(Modifier::BOLD),
        )));
    }
    lines.push(Line::from(Span::styled(hints, theme::accent())));
    let skip = view.lines.len().saturating_sub(4);
    lines.extend(
        view.lines
            .iter()
            .skip(skip)
            .map(|l| Line::from(Span::styled(l.clone(), theme::dim()))),
    );
    (title, lines)
}

/// How many rows the shutdown panel needs at `width` columns, borders and wrapping included.
pub fn panel_height(view: &ShutdownView, width: u16) -> u16 {
    let inner = width.saturating_sub(2).max(1) as usize;
    let (_, lines) = panel_content(view);
    2 + lines
        .iter()
        .map(|l| rows_for(l.width(), inner))
        .sum::<u16>()
}

/// Rows a line of `width` columns takes wrapped at `inner`: word wrapping can need one more than
/// the characters alone, so a line that wraps gets a spare row (better a blank row than a cut-off
/// last line of keys).
fn rows_for(width: usize, inner: usize) -> u16 {
    let rows = width.div_ceil(inner).max(1);
    (if rows > 1 { rows + 1 } else { rows }) as u16
}

/// The shutdown panel: what the stop is doing and the keys that change it.
pub fn render_panel(f: &mut Frame, area: Rect, view: &ShutdownView) {
    let (title, lines) = panel_content(view);
    f.render_widget(Clear, area);
    f.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: true }).block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(theme::border_type())
                .border_style(theme::warning())
                .title(Span::styled(
                    title,
                    theme::warning().add_modifier(Modifier::BOLD),
                ))
                .style(theme::canvas()),
        ),
        area,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::TrackedJob;
    use crossterm::event::{KeyEventKind, KeyEventState};

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent {
            code,
            modifiers: KeyModifiers::NONE,
            kind: KeyEventKind::Press,
            state: KeyEventState::NONE,
        }
    }

    fn ctrl_c() -> KeyEvent {
        KeyEvent {
            modifiers: KeyModifiers::CONTROL,
            ..key(KeyCode::Char('c'))
        }
    }

    fn job(status: MinerJobStatus, collateral: u128, deadline: u64) -> TrackedJob {
        let info = zkminer_chain::jobs::JobInfo {
            locked_collateral: collateral,
            lock_deadline: deadline,
            fulfillment_timeout: 3600,
            ..Default::default()
        };
        TrackedJob {
            info,
            status,
            current_price: 0,
            gpu_bus_id: None,
            prover_backend: String::new(),
            estimated_cycles: 0,
        }
    }

    fn miner() -> MinerState {
        MinerState {
            stop_handled_by_miner: true,
            ..MinerState::default()
        }
    }

    /// The open question asked a pause ago, as a person answers it.
    fn a_pause_later(s: &mut MinerState) {
        s.stop_prompt_at = s
            .stop_prompt_at
            .map(|at| at.checked_sub(crate::stake::CONFIRM_MIN_DELAY).unwrap());
    }

    fn proving() -> TrackedJob {
        job(
            MinerJobStatus::Proving {
                progress: 0.5,
                elapsed_secs: 9,
            },
            0,
            0,
        )
    }

    /// Nothing held: quit stops at once (a drain with nothing to wait for).
    #[test]
    fn quit_with_nothing_held_stops_without_asking() {
        let mut s = miner();
        assert!(handle_key(&mut s, key(KeyCode::Char('q'))));
        assert_eq!(s.stop_request, Some(StopMode::Drain));
        assert_eq!(s.stop_prompt, None);
    }

    /// Jobs held: quit asks, a second Ctrl+C leaves the question open, and each key picks its mode
    /// (abandon asks again first).
    #[test]
    fn quit_with_jobs_held_asks_and_a_double_ctrl_c_chooses_nothing() {
        for (k, want) in [
            ('d', Some(StopMode::Drain)),
            ('k', Some(StopMode::KeepLocks)),
            ('a', Some(StopMode::Abandon)),
        ] {
            let mut s = miner();
            s.active_jobs.push(proving());
            assert!(handle_key(&mut s, ctrl_c()));
            assert_eq!(s.stop_prompt, Some(StopPrompt::Quit));
            assert!(handle_key(&mut s, ctrl_c()));
            assert!(handle_key(&mut s, key(KeyCode::Char('q'))));
            assert_eq!(s.stop_request, None, "a repeated quit key must not choose");
            a_pause_later(&mut s);
            assert!(handle_key(&mut s, key(KeyCode::Char(k))));
            if k == 'a' {
                assert_eq!(s.stop_request, None, "abandon is asked again");
                assert_eq!(s.stop_prompt, Some(StopPrompt::Confirm(StopMode::Abandon)));
                a_pause_later(&mut s);
                assert!(handle_key(&mut s, key(KeyCode::Char('y'))));
            }
            assert_eq!(s.stop_request, want);
            assert_eq!(s.stop_prompt, None);
        }
        let mut s = miner();
        s.active_jobs.push(job(MinerJobStatus::Queued, 0, 0));
        handle_key(&mut s, key(KeyCode::Char('q')));
        assert!(handle_key(&mut s, key(KeyCode::Esc)));
        assert_eq!((s.stop_prompt, s.stop_request), (None, None));
    }

    /// During a drain: `a`/`k`/`x` ask before acting, `p` cannot resume claiming, quit keys only
    /// say what to press, and other keys still navigate.
    #[test]
    fn keys_during_a_drain() {
        let mut s = miner();
        s.paused = true;
        s.shutdown = Some(ShutdownView::new(ShutdownStage::Draining));
        assert!(handle_key(&mut s, key(KeyCode::Char('p'))));
        assert!(s.paused);
        assert!(handle_key(&mut s, ctrl_c()));
        assert_eq!((s.stop_prompt, s.stop_request), (None, None));
        assert!(
            !handle_key(&mut s, key(KeyCode::Char('3'))),
            "navigation still works"
        );
        assert!(handle_key(&mut s, key(KeyCode::Char('a'))));
        assert_eq!(s.stop_prompt, Some(StopPrompt::Confirm(StopMode::Abandon)));
        assert!(handle_key(&mut s, key(KeyCode::Char('n'))));
        assert_eq!((s.stop_prompt, s.stop_request), (None, None));
        handle_key(&mut s, key(KeyCode::Char('k')));
        a_pause_later(&mut s);
        handle_key(&mut s, key(KeyCode::Char('y')));
        assert_eq!(s.stop_request, Some(StopMode::KeepLocks));
        // Once releasing, keeping the locks is no longer on offer (and `k` does nothing).
        let mut s = miner();
        s.shutdown = Some(ShutdownView::new(ShutdownStage::Abandoning));
        assert!(handle_key(&mut s, key(KeyCode::Char('k'))));
        assert_eq!(s.stop_prompt, None);
    }

    /// An answer that comes sooner than a person answers (typed ahead, or a paste's next key) after
    /// its question, or after the key before it, chooses nothing and closes the question: from the
    /// quit prompt, from its abandon's confirmation, and from a drain's force exit.
    #[test]
    fn an_answer_too_soon_chooses_nothing() {
        let mut s = miner();
        s.active_jobs.push(proving());
        handle_key(&mut s, key(KeyCode::Char('q')));
        handle_key(&mut s, key(KeyCode::Char('d')));
        assert_eq!((s.stop_prompt, s.stop_request), (None, None));
        assert!(
            s.activity_log
                .back()
                .is_some_and(|e| e.message.contains("too soon")),
            "said why"
        );
        handle_key(&mut s, key(KeyCode::Char('q')));
        handle_key(&mut s, key(KeyCode::Char('a')));
        handle_key(&mut s, key(KeyCode::Char('y')));
        assert_eq!((s.stop_prompt, s.stop_request), (None, None));
        // The key before counts too: a question asked long ago, answered right after a key.
        handle_key(&mut s, key(KeyCode::Char('q')));
        a_pause_later(&mut s);
        s.key_before = Some(std::time::Instant::now());
        handle_key(&mut s, key(KeyCode::Char('k')));
        assert_eq!((s.stop_prompt, s.stop_request), (None, None));
        let mut s = miner();
        s.shutdown = Some(ShutdownView::new(ShutdownStage::Draining));
        handle_key(&mut s, key(KeyCode::Char('x')));
        handle_key(&mut s, key(KeyCode::Char('y')));
        assert_eq!((s.stop_prompt, s.stop_request), (None, None));
    }

    /// The penalty quoted is the router's flat one (5% of the locked collateral by default),
    /// whatever time is left in the window: once quoted with an older formula at up to 30%. A
    /// job being submitted is not released, so not counted.
    #[test]
    fn the_quoted_penalty_follows_the_contract() {
        let now = 1_000_000;
        let hemi = 1_000_000_000_000_000_000u128;
        let mut s = miner();
        s.active_jobs.push(job(
            MinerJobStatus::Queued,
            100 * hemi,
            now + 3600 + zkminer_chain::auction::PROVER_GRACE_SECS,
        ));
        s.active_jobs.push(job(
            MinerJobStatus::Queued,
            100 * hemi,
            now + 10 + zkminer_chain::auction::PROVER_GRACE_SECS,
        ));
        s.active_jobs
            .push(job(MinerJobStatus::Submitting, 100 * hemi, now + 5));
        let held = held_jobs(&s, now);
        assert_eq!((held.proving, held.submitting), (2, 1));
        assert_eq!(held.release_penalty, 5 * hemi + 5 * hemi);
        assert_eq!(held.earliest_deadline, Some(now + 5));
        assert_eq!(
            fmt_penalty(&held),
            "≈ 10.00 HEMI (5% of each lock's collateral by default)"
        );
    }

    fn rendered(state: &MinerState) -> String {
        use ratatui::{backend::TestBackend, Terminal};
        let mut t = Terminal::new(TestBackend::new(100, 30)).unwrap();
        t.draw(|f| render_prompt(f, f.area(), state)).unwrap();
        let buf = t.backend().buffer().clone();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    /// The keep-locks choice counts the locks too close to keep (released first) and gives the
    /// start-by time of the earliest lock it keeps, not of one it releases.
    #[test]
    fn the_keep_locks_choice_names_what_it_keeps_and_by_when() {
        let now = chrono::Utc::now().timestamp() as u64;
        let mut s = miner();
        s.release_margin_secs = 930;
        s.keep_horizon_secs = 1050;
        s.active_jobs
            .push(job(MinerJobStatus::Queued, 0, now + 600));
        s.active_jobs
            .push(job(MinerJobStatus::Queued, 0, now + 7200));
        let held = held_jobs(&s, now);
        assert_eq!(held.too_close_to_keep, 1);
        assert_eq!(held.earliest_kept, Some(now + 7200));
        s.stop_prompt = Some(StopPrompt::Quit);
        let out = rendered(&s);
        let by = fmt_time(now + 7200 - 930);
        assert!(out.contains(&by), "start-by {by} missing:\n{out}");
        assert!(out.contains("1 too close"), "{out}");
    }

    #[test]
    fn the_quit_prompt_shows_every_choice() {
        let mut s = miner();
        s.active_jobs.push(job(MinerJobStatus::Queued, 0, 0));
        s.stop_prompt = Some(StopPrompt::Quit);
        let out = rendered(&s);
        for want in [
            "[d]",
            "Drain",
            "[k]",
            "Keep locks",
            "[a]",
            "Abandon",
            "[Esc]",
        ] {
            assert!(out.contains(want), "{want} missing:\n{out}");
        }
    }
}
