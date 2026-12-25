//! Main TUI application.

use anyhow::Result;
use crossterm::{
    event::{KeyCode, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    style::Style,
    text::{Line, Span},
    widgets::{Paragraph, Tabs},
    Frame, Terminal,
};
use std::io;
use std::time::Duration;

use crate::event::{spawn_event_reader, AppEvent, KeyArrival};
use crate::gpu_tuning::GpuTuningState;
use crate::screens;
use crate::screens::settings::SettingsAction;
use crate::state::{BenchmarkRequest, LogLevel, MinerState, Screen, SharedState};
use crate::theme;
use zkminer_chain::client::ChainClient;

/// Action to take after releasing the state lock.
enum PostKeyAction {
    None,
    Quit,
    /// Measure every GPU once (the streaming GPU benchmark): `[b]`, or after a tuning change.
    RunBenchmark,
    /// Apply all pending GPU tuning changes for a device.
    ApplyGpuTuningAll {
        device_id: String,
        tuning: GpuTuningState,
    },
    /// Reset a GPU's tuning to hardware defaults.
    ResetGpuTuning {
        device_id: String,
    },
    /// Setup wizard: approve + stake HEMI.
    SetupStake,
    /// Wallet tab, `[s]` then `y`: stake this many wei in the miner's process.
    WalletStake {
        amount: u128,
    },
}

/// Whether `run_tui` has the terminal (raw mode, alternate screen). Cleared however it ends,
/// error and panic included, so a caller can tell the dashboard is gone.
static RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Held while drawing; `true` once [`restore_terminal`] has taken the terminal back, after which
/// nothing draws again (a draw after it would scribble over the restored screen).
static TERMINAL: std::sync::Mutex<bool> = std::sync::Mutex::new(false);

/// Set once a `run_tui` that had the terminal has ended (however: quit, error, panic), or once
/// [`restore_terminal`] took the terminal back from it.
static ENDED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether the dashboard was up and is not any more: a caller still sending it messages should
/// print them instead.
pub fn dashboard_ended() -> bool {
    ENDED.load(std::sync::atomic::Ordering::SeqCst)
}

/// Run the full interactive TUI.
///
/// If `chain_client` is provided, the setup wizard can perform on-chain actions
/// (approve + stake). Without it, setup is display-only.
pub async fn run_tui(state: SharedState, chain_client: Option<ChainClient>) -> Result<()> {
    let chain_client = std::sync::Arc::new(chain_client);
    // The PAGE banner starts with the pages `zkminer status` counts unacknowledged (an earlier
    // run's, and those logged before the dashboard came up), so `[A]` acknowledges only pages it
    // has shown.
    state.write().await.seed_pages_from_log();
    // Setup terminal — reset attributes first in case prior tracing output
    // left ANSI escape state (colors, bold, etc.) that would bleed into the TUI.
    let mut stdout = io::stdout();
    execute!(
        stdout,
        crossterm::style::ResetColor,
        crossterm::style::SetAttribute(crossterm::style::Attribute::Reset),
        // No mouse capture: the dashboard has no mouse actions, and capturing the mouse kept the
        // terminal from selecting and copying text (a job id, an address).
        EnterAlternateScreen,
    )?;
    // Bracketed paste (not on Windows, `set_bracketed_paste`): a terminal that supports it delivers
    // pasted text as one paste event, not as key presses that could offer and confirm a stake
    // (`s`, `y`) or stop the miner. Where it does not, a paste still comes as keys, faster than
    // anyone types: such keys only move around (`burst_may_act`), and every answer needs a pause
    // after its question and the key before it (`stake::confirm_too_soon`, on arrival times).
    set_bracketed_paste(&mut stdout, true);
    enable_raw_mode()?;
    // Restore on EVERY exit path, not just the `q` break below. `run()` in zkminer-cli
    // deliberately falls THROUGH a `run_tui` error into its shutdown ladder (drain → abandon →
    // reap) and installs the SIGINT/SIGTERM handler at that point. If an in-loop
    // `terminal.draw()?` returns with raw mode still on, ISIG stays cleared, the tty never
    // raises SIGINT, and the operator's Ctrl+C cannot escalate that drain (up to 3000s) to
    // ABANDON — with collateral riding toward its lock deadline. The explicit cleanup below
    // stays: `disable_raw_mode` restores crossterm's saved termios and the escape sequences
    // are idempotent, so the guard's second pass on the normal path is a no-op.
    struct TermRestore;
    impl Drop for TermRestore {
        fn drop(&mut self) {
            RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
            ENDED.store(true, std::sync::atomic::Ordering::SeqCst);
            // Not again after `restore_terminal`: leaving the alternate screen a second time
            // would move the cursor over what was printed since.
            if !*TERMINAL.lock().unwrap_or_else(|p| p.into_inner()) {
                let _ = disable_raw_mode();
                set_bracketed_paste(&mut io::stdout(), false);
                let _ = execute!(io::stdout(), LeaveAlternateScreen, crossterm::cursor::Show);
            }
        }
    }
    let _restore = TermRestore;
    RUNNING.store(true, std::sync::atomic::Ordering::SeqCst);
    // The theme chosen last time (`~/.zkminer/tui.toml`).
    theme::load_saved_theme();
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut events = spawn_event_reader(Duration::from_secs(1));

    loop {
        // Draw: render the frame under the state lock, then write it to the terminal with the lock
        // released (ratatui's `draw`, split). A terminal that stops reading (a frozen SSH session)
        // blocks the write; holding the state lock through it would stall every shutdown step
        // waiting to write the state.
        {
            if *TERMINAL.lock().unwrap_or_else(|p| p.into_inner()) {
                // `restore_terminal` took it back (a force exit): stop, drawing nothing more.
                return Ok(());
            }
            terminal.autoresize()?;
        }
        {
            let state = state.read().await;
            let mut frame = terminal.get_frame();
            draw(&mut frame, &state);
        }
        {
            let taken = TERMINAL.lock().unwrap_or_else(|p| p.into_inner());
            if *taken {
                return Ok(());
            }
            terminal.flush()?;
            terminal.hide_cursor()?;
            terminal.swap_buffers();
            io::Write::flush(terminal.backend_mut())?;
        }

        // Handle events
        if let Some(event) = events.recv().await {
            let action = match event {
                AppEvent::Key(key, arrival) => {
                    let mut s = state.write().await;
                    handle_key_at(&mut s, key, arrival)
                }
                AppEvent::Tick => {
                    let mut s = state.write().await;
                    s.tick_count = s.tick_count.wrapping_add(1);
                    s.block_just_updated = false;
                    if s.live_devices.is_none() {
                        if let Some(pool) = zkminer_prover::engine::worker_pool() {
                            s.live_devices = Some(
                                pool.registered_backends()
                                    .iter()
                                    .map(|k| zkminer_prover::dispatcher::WorkerPool::slot_benchmark_device(k))
                                    .collect(),
                            );
                        }
                    }
                    if let (Some(tracker), Some(pool)) = (
                        s.benchmark_tracker.as_mut(),
                        zkminer_prover::engine::worker_pool(),
                    ) {
                        tracker.refresh_setup_status(|key| {
                            pool.setup_status(key).map(|step| step.describe())
                        });
                    }
                    benchmark_when_free(&mut s)
                }
                AppEvent::Resize(_, _) => PostKeyAction::None,
                AppEvent::Paste(text) => {
                    handle_paste(&mut *state.write().await, &text);
                    PostKeyAction::None
                }
            };

            // A signal asked us to shut down: leave the TUI so `run()` continues into its
            // drain/abandon ladder. Without this the TUI owns the terminal forever and the
            // ladder never runs. Under `zkminer run` the ladder runs while the dashboard stays
            // open instead, and closes it (`shutdown.done`) when the miner is about to exit.
            {
                let s = state.read().await;
                if s.stop_handled_by_miner {
                    if s.shutdown.as_ref().is_some_and(|v| v.done) {
                        break;
                    }
                } else if s.shutdown_requested {
                    break;
                }
            }

            // Process actions that need the lock released
            match action {
                PostKeyAction::Quit => break,
                PostKeyAction::RunBenchmark => {
                    let st = state.clone();
                    tokio::spawn(async move {
                        run_streaming_gpu_benchmark(st).await;
                    });
                }
                PostKeyAction::ApplyGpuTuningAll { device_id, tuning } => {
                    let st = state.clone();
                    tokio::spawn(async move {
                        apply_gpu_tuning_all_async(st, device_id, tuning).await;
                    });
                }
                PostKeyAction::ResetGpuTuning { device_id } => {
                    let st = state.clone();
                    tokio::spawn(async move {
                        reset_gpu_tuning_async(st, device_id).await;
                    });
                }
                PostKeyAction::SetupStake => {
                    let st = state.clone();
                    let cc = chain_client.clone();
                    tokio::spawn(async move {
                        setup_stake_async(st, cc).await;
                    });
                }
                PostKeyAction::WalletStake { amount } => {
                    let st = state.clone();
                    let cc = chain_client.clone();
                    tokio::spawn(async move {
                        wallet_stake_async(st, cc, amount).await;
                    });
                }
                PostKeyAction::None => {}
            }
        }
    }

    // Cleanup terminal (unless `restore_terminal` already did)
    if *TERMINAL.lock().unwrap_or_else(|p| p.into_inner()) {
        return Ok(());
    }
    disable_raw_mode()?;
    set_bracketed_paste(terminal.backend_mut(), false);
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    Ok(())
}

/// Put the terminal back the way `run_tui` found it, for a caller about to `process::exit` while
/// the dashboard is still open (a force exit); harmless when it is not.
pub fn restore_terminal() {
    // Taken under the draw lock: a draw in progress finishes first, and none starts after. Not
    // forever: a draw stuck writing to a terminal that stopped reading would hold it for good, and
    // the caller (a force exit) must still exit; then the terminal is past restoring anyway.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut taken = loop {
        match TERMINAL.try_lock() {
            Ok(g) => break g,
            Err(std::sync::TryLockError::Poisoned(p)) => break p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20))
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                ENDED.store(true, std::sync::atomic::Ordering::SeqCst);
                return;
            }
        }
    };
    if *taken || !RUNNING.load(std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    *taken = true;
    ENDED.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = disable_raw_mode();
    set_bracketed_paste(&mut io::stdout(), false);
    let _ = execute!(io::stdout(), LeaveAlternateScreen, crossterm::cursor::Show);
}

/// Turn bracketed paste on or off, on every platform but Windows. There crossterm reads input with
/// `ReadConsoleInputW`, key records only, and never parses a paste (no `Event::Paste`); the mode
/// sequence would still reach a VT terminal (Windows Terminal, through ConPTY), whose paste markers
/// (`ESC[200~`, `ESC[201~`) could then come back as key presses: an Esc, a `[`, digits, a `~`, each
/// switching tabs or cancelling something.
fn set_bracketed_paste(out: &mut impl io::Write, on: bool) {
    #[cfg(not(windows))]
    {
        use crossterm::event::{DisableBracketedPaste, EnableBracketedPaste};
        let _ = if on {
            execute!(out, EnableBracketedPaste)
        } else {
            execute!(out, DisableBracketedPaste)
        };
    }
    #[cfg(windows)]
    let _ = (out, on);
}

/// Pasted text (bracketed paste): typed into the Logs filter while it is being typed (control
/// characters dropped), else ignored. Never a command, a stake's offer or its confirmation: a
/// stake's arm is left as it was.
fn handle_paste(state: &mut MinerState, text: &str) {
    // Input all the same: a `y` right after it is no answer to a stake's offer.
    state.last_key_at = Some(std::time::Instant::now());
    let stopping = state.shutdown.is_some() || state.stop_prompt.is_some();
    if !state.log_filter_editing || stopping {
        return;
    }
    let f = state.log_filter.get_or_insert_with(String::new);
    f.extend(text.chars().filter(|c| !c.is_control()));
    if f.is_empty() {
        state.log_filter = None;
    }
    state.log_scroll = 0;
}

/// What a stake cancelled by another key says (the Wallet tab's note, the wizard's message line).
const STAKE_CANCELLED: &str = "Stake cancelled; nothing was sent.";

/// What keys that came as a paste ([`burst_may_act`]) say, once per run of them.
const PASTED_KEYS_IGNORED: &str = "Keys that came faster than anyone types (pasted text?) were \
     ignored: pasted text only moves around the dashboard and types into the Logs filter.";

/// Whether a key that came in a burst faster than anyone types (pasted text, on a terminal that
/// sends a paste as key presses: the Windows console) still acts: only what moves around the
/// dashboard or closes what is open. A paste must never stop the miner or choose how, stake,
/// change a setting, start a benchmark, pause claiming or acknowledge pages. Typing into the Logs
/// filter is handled before this.
fn burst_may_act(state: &MinerState, key: &crossterm::event::KeyEvent) -> bool {
    if key
        .modifiers
        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
    {
        return false;
    }
    if state.stop_prompt.is_some() {
        // Only what closes the question.
        return matches!(
            key.code,
            KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N')
        );
    }
    let stopping = state.shutdown.is_some();
    match key.code {
        KeyCode::Char('1'..='7')
        | KeyCode::Char('j')
        | KeyCode::Char('?')
        | KeyCode::Up
        | KeyCode::Down
        | KeyCode::PageUp
        | KeyCode::PageDown => true,
        // During a stop `k` asks to keep the locks; otherwise it moves up.
        KeyCode::Char('k') => !stopping,
        KeyCode::Tab | KeyCode::BackTab => state.current_screen == Screen::Settings,
        KeyCode::Char('/') => state.current_screen == Screen::Logs && !stopping,
        // Opens a job's detail; with a benchmark's question open it would hold new claims.
        KeyCode::Enter => {
            state.current_screen == Screen::Jobs && state.benchmark_request.is_none() && !stopping
        }
        // Closes a question (a benchmark's) or the wizard: never more than that.
        KeyCode::Esc => true,
        _ => false,
    }
}

/// [`handle_key_at`] for a key that arrives now, on its own.
#[cfg(test)]
fn handle_key(state: &mut MinerState, key: crossterm::event::KeyEvent) -> PostKeyAction {
    handle_key_at(state, key, KeyArrival::now())
}

/// A key, which arrived as `arrival` says (when, and whether in a burst: pasted text).
fn handle_key_at(
    state: &mut MinerState,
    key: crossterm::event::KeyEvent,
    arrival: KeyArrival,
) -> PostKeyAction {
    // The key event before this one, for a confirmation (`stake::confirm_too_soon`): when each
    // ARRIVED, so that frames slow to draw do not space out a paste's keys.
    state.key_before = state.last_key_at.replace(arrival.at);
    state.key_in_burst = arrival.burst;
    // A two-press stake (Wallet `[s]`, the wizard's `s`, both confirmed with `y`) is disarmed by
    // every key but its own `s` and `y`: each key takes the arm here, before any key handler can return early, and only
    // the stake's own handler gives it back (or sends). A key handled anywhere else (`?`, a help
    // close, `A`, the stop prompt's keys) leaves it disarmed, and its note says so.
    let wallet_armed = state.wallet_stake_armed.take();
    let setup_armed = state.setup_status.stake_armed.take();
    let wallet_note = state.wallet_stake_note.clone();
    let setup_note = state.setup_status.last_error.clone();
    let action = handle_key_inner(state, key, wallet_armed, setup_armed);
    if wallet_armed.is_some()
        && state.wallet_stake_armed.is_none()
        && state.wallet_stake_note == wallet_note
    {
        state.wallet_stake_note = Some(STAKE_CANCELLED.into());
    }
    if setup_armed.is_some()
        && state.setup_status.stake_armed.is_none()
        && state.setup_status.last_error == setup_note
    {
        state.setup_status.last_error = Some(STAKE_CANCELLED.into());
    }
    action
}

fn handle_key_inner(
    state: &mut MinerState,
    key: crossterm::event::KeyEvent,
    wallet_armed: Option<(u128, std::time::Instant)>,
    setup_armed: Option<std::time::Instant>,
) -> PostKeyAction {
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    // A character typed with AltGr (`@ [ ] { } \ | ~ €` on German, Nordic or Polish keyboards)
    // comes from the Windows console as Ctrl+Alt with that character: text where text is typed,
    // not a Ctrl chord that ends the typing.
    let typed = !ctrl
        || (matches!(key.code, KeyCode::Char(_))
            && key
                .modifiers
                .contains(KeyModifiers::CONTROL | KeyModifiers::ALT));
    // The `?` overlay is on top of everything: any key closes it.
    if state.help_open {
        state.help_open = false;
        return PostKeyAction::None;
    }
    let stopping = state.shutdown.is_some() || state.stop_prompt.is_some();
    // A stop began (`zkminer stop`, a signal) while the Logs filter was being typed: the keys being
    // typed are no commands, and must never reach the stop's keys ('a' then 'y', as in "payout",
    // would abandon every lock). They are dropped until Enter (keep the filter) or Esc (clear it)
    // ends the typing; then the stop's keys work. Nothing in pasted text (a burst) ends it.
    if state.log_filter_editing && stopping && (typed || state.key_in_burst) {
        match key.code {
            KeyCode::Enter if !state.key_in_burst => state.log_filter_editing = false,
            KeyCode::Esc if !state.key_in_burst => {
                state.log_filter_editing = false;
                state.log_filter = None;
            }
            _ => {
                const DROPPED: &str = "The miner is stopping: keys typed into the log filter are \
                     ignored. Press Enter or Esc to end the filter, then the stop's keys work.";
                if state.activity_log.back().map(|e| e.message.as_str()) != Some(DROPPED) {
                    state.add_log(LogLevel::Warn, DROPPED);
                }
            }
        }
        return PostKeyAction::None;
    }
    // Typing the Logs tab's filter (`/`): keys are text until Enter (keep it) or Esc (clear it). In
    // pasted text (a burst) every other key is dropped, a line break included, so the rest of a
    // multi-line paste is typed into the filter too rather than run as commands.
    if state.log_filter_editing && !stopping && (typed || state.key_in_burst) {
        match key.code {
            KeyCode::Char(c) if c.is_control() => {}
            KeyCode::Char(c) if typed => state.log_filter.get_or_insert_with(String::new).push(c),
            _ if state.key_in_burst => {}
            KeyCode::Backspace => {
                if let Some(f) = state.log_filter.as_mut() {
                    f.pop();
                }
            }
            KeyCode::Enter => state.log_filter_editing = false,
            KeyCode::Esc => {
                state.log_filter_editing = false;
                state.log_filter = None;
            }
            _ => {}
        }
        if state.log_filter.as_deref() == Some("") {
            state.log_filter = None;
        }
        state.log_scroll = 0;
        return PostKeyAction::None;
    }
    state.log_filter_editing = false;
    // Keys faster than anyone types are pasted text (the Windows console sends a paste as key
    // presses): of them, only those that move around act ([`burst_may_act`]).
    if state.key_in_burst && !burst_may_act(state, &key) {
        if state.activity_log.back().map(|e| e.message.as_str()) != Some(PASTED_KEYS_IGNORED) {
            state.add_log(LogLevel::Warn, PASTED_KEYS_IGNORED);
        }
        return PostKeyAction::None;
    }
    // A benchmark's question (proofs are in flight), then its wait: Enter and Esc answer it.
    if !stopping {
        match (state.benchmark_request, key.code) {
            (Some(BenchmarkRequest::Asking), KeyCode::Enter) => {
                state.benchmark_request = Some(BenchmarkRequest::Waiting);
                state.benchmark_wait_pass = state.claim_passes;
                state.add_log(
                    LogLevel::Info,
                    format!(
                        "Benchmark: holding new claims; it starts when the {} proof(s) in flight \
                         finish ([Esc] cancels)",
                        state.proofs_in_flight()
                    ),
                );
                return PostKeyAction::None;
            }
            (Some(_), KeyCode::Esc) => {
                cancel_benchmark_request(state);
                return PostKeyAction::None;
            }
            _ => {}
        }
    }
    // Under `zkminer run`, quitting asks how to stop and the stop runs with the dashboard open
    // (screens::stop); the keys below then never see a quit.
    if state.stop_handled_by_miner && screens::stop::handle_key(state, key) {
        return PostKeyAction::None;
    }
    match key.code {
        KeyCode::Char('?') => {
            state.help_open = true;
            return PostKeyAction::None;
        }
        // Acknowledge the PAGE banner (and `zkminer status`'s pages with it).
        KeyCode::Char('A') if !state.active_pages.is_empty() => {
            state.acknowledge_pages();
            return PostKeyAction::None;
        }
        _ => {}
    }
    let quitting = matches!(key.code, KeyCode::Char('q') | KeyCode::Char('Q'))
        || (key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL));
    if state.return_to_setup_after_benchmark
        && !state.startup_benchmark_pending
        && state.current_screen == Screen::Benchmark
        && !quitting
    {
        state.return_to_setup_after_benchmark = false;
        state.current_screen = Screen::Setup;
        return PostKeyAction::None;
    }

    // Setup screen has its own key handling — intercept before global keys
    if state.current_screen == Screen::Setup {
        // Allow quit from setup
        match key.code {
            KeyCode::Char('q') | KeyCode::Char('Q') => return PostKeyAction::Quit,
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                return PostKeyAction::Quit;
            }
            // Allow switching to other screens via number keys
            KeyCode::Char(c @ '1'..='7') => {
                if let Some(screen) = Screen::from_key(c) {
                    state.setup_status.dismissed = true;
                    state.current_screen = screen;
                    return PostKeyAction::None;
                }
            }
            _ => {}
        }

        // The wizard's own key handler: the only one that may keep its stake armed.
        state.setup_status.stake_armed = setup_armed;
        let action = screens::setup::handle_setup_key(state, key.code);
        return match action {
            screens::setup::SetupAction::Dismiss => {
                state.current_screen = Screen::Dashboard;
                PostKeyAction::None
            }
            screens::setup::SetupAction::ApproveAndStake => PostKeyAction::SetupStake,
            screens::setup::SetupAction::NavigateUp
            | screens::setup::SetupAction::NavigateDown
            | screens::setup::SetupAction::None => PostKeyAction::None,
        };
    }

    // Wallet: `[s]` offers a stake and `y` sends it; any other key in between disarms it.
    if state.current_screen == Screen::Wallet {
        if matches!(key.code, KeyCode::Char('s') | KeyCode::Char('S')) {
            return wallet_stake_key(state, wallet_armed);
        }
        if let (KeyCode::Char(c), Some((amount, at))) = (key.code, wallet_armed) {
            if crate::stake::is_confirm_key(c) {
                return wallet_confirm_key(state, amount, at);
            }
        }
        if wallet_armed.is_some() {
            state.wallet_stake_note = Some(STAKE_CANCELLED.into());
        }
    }

    match key.code {
        KeyCode::Char('q') | KeyCode::Char('Q') => return PostKeyAction::Quit,
        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            return PostKeyAction::Quit;
        }

        // Pause toggle
        KeyCode::Char('p') | KeyCode::Char('P') => {
            state.paused = !state.paused;
            let msg = if state.paused {
                "Miner PAUSED — no new jobs will be claimed"
            } else {
                "Miner RESUMED — job claiming active"
            };
            let level = if state.paused {
                LogLevel::Warn
            } else {
                LogLevel::Info
            };
            state.add_log(level, msg);
        }

        // Theme cycle, kept for the next start in ~/.zkminer/tui.toml.
        KeyCode::Char('T') => {
            let t = theme::cycle_theme();
            match theme::save_theme(t) {
                Ok(()) => state.add_log_logged(LogLevel::Info, format!("Theme: {}", t.name())),
                Err(e) => state.add_log(
                    LogLevel::Warn,
                    format!(
                        "Theme: {} (not kept for the next start: writing {}: {e})",
                        t.name(),
                        theme::tui_settings_path().display()
                    ),
                ),
            }
        }

        // Logs: type a filter.
        KeyCode::Char('/') if state.current_screen == Screen::Logs => {
            state.log_filter_editing = true;
        }

        // Screen navigation
        KeyCode::Char(c @ '1'..='7') => {
            if let Some(screen) = Screen::from_key(c) {
                state.current_screen = screen;
            }
        }

        // Screen-specific keys
        KeyCode::Up | KeyCode::Char('k') => match state.current_screen {
            Screen::Jobs => {
                state.move_jobs_cursor(-1);
                // Job Detail then follows the highlight, not the job Enter picked earlier.
                state.selected_job_id = None;
            }
            Screen::Logs => {
                state.log_scroll = state.log_scroll.saturating_add(1);
            }
            Screen::Benchmark => {
                screens::benchmark::benchmark_navigate_up(state);
            }
            Screen::Settings => {
                screens::settings::settings_navigate_up(state);
            }
            _ => {}
        },
        KeyCode::Down | KeyCode::Char('j') => match state.current_screen {
            Screen::Jobs => {
                state.move_jobs_cursor(1);
                state.selected_job_id = None;
            }
            Screen::Logs => {
                state.log_scroll = state.log_scroll.saturating_sub(1);
            }
            Screen::Benchmark => {
                screens::benchmark::benchmark_navigate_down(state);
            }
            Screen::Settings => {
                screens::settings::settings_navigate_down(state);
            }
            _ => {}
        },
        KeyCode::Enter | KeyCode::Char(' ') => match state.current_screen {
            Screen::Jobs => {
                if key.code == KeyCode::Enter {
                    let picked = state
                        .jobs_page_rows()
                        .get(state.jobs_cursor())
                        .map(|job| job.info.job_id);
                    if let Some(id) = picked {
                        state.selected_job_id = Some(id);
                        state.current_screen = Screen::JobDetail;
                    }
                }
            }
            Screen::Settings => {
                let action = screens::settings::settings_activate(state);
                return settings_action_to_post_key(action, state);
            }
            _ => {}
        },
        KeyCode::Left | KeyCode::Char('h') => {
            if state.current_screen == Screen::Settings {
                let action = screens::settings::settings_adjust_left(state);
                return settings_action_to_post_key(action, state);
            }
        }
        KeyCode::Right | KeyCode::Char('l') => {
            if state.current_screen == Screen::Settings {
                let action = screens::settings::settings_adjust_right(state);
                return settings_action_to_post_key(action, state);
            }
        }
        KeyCode::Tab => {
            if state.current_screen == Screen::Settings {
                screens::settings::settings_next_section(state);
            }
        }
        KeyCode::BackTab => {
            if state.current_screen == Screen::Settings {
                screens::settings::settings_prev_section(state);
            }
        }

        // Benchmark: measure every GPU once. (The workers cannot measure one card alone, so there
        // is no per-card key.)
        KeyCode::Char('b')
            if state.current_screen == Screen::Benchmark
                && !state.benchmark_running
                && state.benchmark_device_in_progress.is_none()
                && state.benchmark_request.is_none() =>
        {
            return request_benchmark(state);
        }

        _ => {}
    }

    PostKeyAction::None
}

/// `[s]` on the Wallet tab: offers the stake (`MinerState::stake_suggestion`) and says what it
/// commits to; `y` then stakes it ([`wallet_confirm_key`]). An `s` while the offer stands (a held
/// key's auto-repeat, or a second press) keeps it and sends nothing.
fn wallet_stake_key(
    state: &mut MinerState,
    armed: Option<(u128, std::time::Instant)>,
) -> PostKeyAction {
    use zkminer_chain::staking::fmt_hemi_ceil;
    let now = state.key_now();
    if let Some((amount, at)) = armed {
        if crate::stake::offer_stands(at, now) {
            state.wallet_stake_armed = Some((amount, at));
            return PostKeyAction::None;
        }
        // Lapsed: this press asks again.
    }
    if let Some(a) = &state.stake_action {
        state.wallet_stake_note = Some(match &a.stage {
            crate::state::StakeStage::Pending(_) => format!(
                "A stake of {} HEMI was sent and has not been seen to land yet; no other stake \
                 until it is known.",
                fmt_hemi_ceil(a.amount)
            ),
            _ => format!(
                "A stake of {} HEMI is already under way; one at a time.",
                fmt_hemi_ceil(a.amount)
            ),
        });
        return PostKeyAction::None;
    }
    let Some(offer) = state.stake_suggestion() else {
        state.wallet_stake_note = Some(
            "Nothing to offer yet: the stake or the deployment's floor has not been read.              `zkminer stake <amount>` stakes any amount."
                .into(),
        );
        return PostKeyAction::None;
    };
    if offer.amount > state.hemi_balance {
        state.wallet_stake_note = Some(format!(
            "The wallet holds {} HEMI, less than the {} HEMI to stake: send HEMI to {} first.",
            screens::dashboard::format_token_amount(state.hemi_balance),
            fmt_hemi_ceil(offer.amount),
            state.address
        ));
        return PostKeyAction::None;
    }
    state.wallet_stake_armed = Some((offer.amount, now));
    state.wallet_stake_note = Some(format!(
        "Press y to stake {} HEMI ({}). Staked HEMI comes back only 7 days after an unstake \
         (`zkminer unstake`, then `zkminer withdraw`). Any other key cancels.",
        fmt_hemi_ceil(offer.amount),
        offer.why
    ));
    PostKeyAction::None
}

/// `y` on the Wallet tab while `[s]`'s offer of `amount` (made at `at`) is armed: stake it, unless
/// the offer has lapsed, or it came too soon after the offer or the key before it
/// (`stake::confirm_too_soon`: then the offer is cancelled).
fn wallet_confirm_key(
    state: &mut MinerState,
    amount: u128,
    at: std::time::Instant,
) -> PostKeyAction {
    use zkminer_chain::staking::fmt_hemi_ceil;
    let now = state.key_now();
    if !crate::stake::offer_stands(at, now) {
        state.wallet_stake_note =
            Some("The stake offer lapsed; nothing was sent. Press s to be asked again.".into());
        return PostKeyAction::None;
    }
    if crate::stake::confirm_too_soon(at, state.key_before, now) {
        state.wallet_stake_note = Some(crate::stake::CONFIRM_TOO_SOON.into());
        return PostKeyAction::None;
    }
    state.wallet_stake_note = Some(format!("Staking {} HEMI...", fmt_hemi_ceil(amount)));
    PostKeyAction::WalletStake { amount }
}

/// A benchmark asked for (`[b]`, or a GPU tuning's re-measure): at once when no proof is in flight
/// (and in mock mode, whose proofs are simulated), else ask first. The benchmark needs the cards: a
/// proof beside it slows both and measures the card wrong.
fn request_benchmark(state: &mut MinerState) -> PostKeyAction {
    if benchmark_busy(state) {
        state.add_log(
            LogLevel::Warn,
            "A benchmark is already running or waiting to start: not starting another",
        );
        return PostKeyAction::None;
    }
    if state.mock || state.proofs_in_flight() == 0 {
        return start_benchmark(state);
    }
    state.benchmark_request = Some(BenchmarkRequest::Asking);
    PostKeyAction::None
}

/// Whether a benchmark runs, waits for the cards, or the startup one is still to come: a second
/// one beside it would measure the cards against each other, and the first to finish would let
/// claims resume while the other still measures.
fn benchmark_busy(state: &MinerState) -> bool {
    state.benchmark_running || state.startup_benchmark_pending || state.benchmark_request.is_some()
}

/// Starts the benchmark: from here the brain holds new claims (`MinerState::benchmark_hold`).
fn start_benchmark(state: &mut MinerState) -> PostKeyAction {
    state.benchmark_request = None;
    state.benchmark_running = true;
    PostKeyAction::RunBenchmark
}

/// `[Esc]` on a benchmark's question or wait: claims resume, nothing is measured.
fn cancel_benchmark_request(state: &mut MinerState) {
    state.benchmark_request = None;
    state.benchmark_device_in_progress = None;
    state.gpu_tuning_bench_before = None;
    state.add_log(
        LogLevel::Info,
        "Benchmark cancelled: claims resume, nothing was measured",
    );
}

/// Each tick: a benchmark waiting for the cards starts once nothing is in flight and the brain's
/// latest pass began after the wait did (two passes on: the first may have begun before it) and
/// claimed nothing. A pass that began earlier could still be claiming.
fn benchmark_when_free(state: &mut MinerState) -> PostKeyAction {
    let held_since = state.claim_passes >= state.benchmark_wait_pass.saturating_add(2)
        && state.claim_outlook.claimed == 0;
    if state.benchmark_request == Some(BenchmarkRequest::Waiting)
        && state.shutdown.is_none()
        && held_since
        && state.proofs_in_flight() == 0
    {
        state.add_log(
            LogLevel::Info,
            "Benchmark: the proofs in flight have finished; measuring every GPU",
        );
        return start_benchmark(state);
    }
    PostKeyAction::None
}

/// Run the REAL GPU streaming benchmark (actual proving on each GPU worker) and
/// merge the fresh per-GPU results into `benchmark_results`.
/// Mirrors the miner's own startup benchmark so device identity (worker index +
/// name, one row per GPU) stays consistent. Reports a GPU-tuning before/after delta
/// if one was requested.
async fn run_streaming_gpu_benchmark(state: SharedState) {
    use zkminer_prover::benchmark;

    {
        let mut s = state.write().await;
        s.benchmark_running = true;
        s.benchmark_tracker = Some(crate::state::BenchmarkTracker {
            devices: Vec::new(),
            all_complete: false,
            started_at: Some(std::time::Instant::now()),
            active_device_index: 0,
        });
        s.add_log(LogLevel::Info, "Running GPU benchmarks (real proving)...");
    }

    let state_for_progress = state.clone();
    let suite = tokio::task::spawn_blocking(move || {
        let (sync_tx, sync_rx) =
            std::sync::mpsc::channel::<zkminer_prover::dispatcher::BenchmarkProgressEvent>();
        let (bridge_tx, mut bridge_rx) =
            tokio::sync::mpsc::channel::<zkminer_prover::dispatcher::BenchmarkProgressEvent>(32);
        let bridge_state = state_for_progress.clone();

        tokio::spawn(async move {
            while let Some(event) = bridge_rx.recv().await {
                let mut s = bridge_state.write().await;
                if let Some(tracker) = s.benchmark_tracker.as_mut() {
                    tracker.apply(&event);
                }
            }
        });

        let bridge = std::thread::spawn(move || {
            while let Ok(event) = sync_rx.recv() {
                if bridge_tx.blocking_send(event).is_err() {
                    break;
                }
            }
        });

        let on_progress = move |event: zkminer_prover::dispatcher::BenchmarkProgressEvent| {
            let _ = sync_tx.send(event);
        };
        let suite = benchmark::run_benchmark_gpu_only_streaming(&on_progress);
        drop(on_progress);
        let _ = bridge.join();
        suite
    })
    .await
    .unwrap_or_default();

    let mut s = state.write().await;
    let gpu_count = suite.device_benchmarks.len();

    // W10-BENCH: a worker failed. Keep the previous results, save nothing, and say what failed and
    // what to try (the progress view already marked the card failed).
    if suite.failed() {
        report_unusable_benchmark(&mut s, &suite);
        s.benchmark_running = false;
        s.benchmark_tracker = None;
        s.benchmark_device_in_progress = None;
        return;
    }

    // W10-BENCH round 1: slots that were down from the start (declined, or never started) do not
    // fail a run in which another card measured; say which.
    for line in benchmark::describe_not_benchmarked(&suite.not_benchmarked) {
        tracing::warn!("{line}");
        s.add_log_logged(LogLevel::Warn, line);
    }

    // A run that produced no GPU rows must not overwrite ones that had them, and must never be
    // saved. The suite arrives from `spawn_blocking(..).await.unwrap_or_default()`, so a panicked
    // task yields `BenchmarkSuite::default()` — and a wedged driver or VRAM starvation yields a
    // real suite with zero device rows. Persisting either prices every card at 0 W (the cost
    // model's own words: "which on a GPU box would price every job as if the cards were switched
    // off"), reverts the cost/throughput pairing to the optimistic suite average, and on a cold
    // start leaves `average_throughput() == 0` so every job is skipped as infeasible — reproduced
    // from the cache on every restart until the file is deleted by hand. `None` has a safety net
    // (`synthetic_conservative_benchmark` supplies conservative rows); `Some(no-gpu-rows)` has
    // none, so it must not be created.
    if !suite
        .device_benchmarks
        .iter()
        .any(|d| d.device_id.starts_with("gpu"))
    {
        tracing::warn!(
            "GPU benchmark produced no device rows — keeping the previous results and NOT saving, \
             rather than persisting a suite that prices every card at 0W"
        );
        s.add_log_logged(
            LogLevel::Warn,
            "GPU benchmark produced no results — see the log; press [b] on this screen to retry",
        );
        s.benchmark_running = false;
        s.benchmark_tracker = None;
        s.benchmark_device_in_progress = None;
        return;
    }

    // Merge freshly-measured GPU benchmarks into the existing suite (keep CPU data).
    if let Some(existing) = s.benchmark_results.as_mut() {
        existing
            .device_benchmarks
            .retain(|d| !d.device_id.starts_with("gpu"));
        existing.device_benchmarks.extend(suite.device_benchmarks);
        existing.zkops = benchmark::machine_zkops(&existing.device_benchmarks);
        existing.gpu_power_watts = suite.gpu_power_watts;
        existing.timestamp = suite.timestamp;
    } else {
        s.benchmark_results = Some(suite);
    }
    if let Some(merged) = s.benchmark_results.take() {
        save_unless_mock(&mut s, &merged, benchmark::save_benchmark);
        s.benchmark_results = Some(merged);
    }

    // Report a GPU-tuning before/after delta if one was requested for a device.
    if let Some((before_dev, before_tp)) = s.gpu_tuning_bench_before.take() {
        let after_tp: f64 = s
            .benchmark_results
            .as_ref()
            .map(|b| {
                b.device_benchmarks
                    .iter()
                    .filter(|d| d.device_id == before_dev)
                    .map(|d| d.throughput)
                    .sum()
            })
            .unwrap_or(0.0);
        let pct = if before_tp > 0.0 {
            (after_tp - before_tp) / before_tp * 100.0
        } else {
            0.0
        };
        let delta_str = if pct >= 0.0 {
            format!("+{pct:.1}%")
        } else {
            format!("{pct:.1}%")
        };
        s.add_log(
            LogLevel::Success,
            format!("Benchmark complete for {before_dev} ({delta_str})"),
        );
        s.gpu_tuning_bench_result = Some((before_dev, before_tp, after_tp));
    } else {
        s.add_log(
            LogLevel::Success,
            format!("GPU benchmarks complete ({gpu_count} device entries)"),
        );
    }

    s.benchmark_running = false;
    s.benchmark_tracker = None;
    s.benchmark_device_in_progress = None;
}

/// Saves `suite` as the miner's benchmark cache (`save`, `benchmark::save_benchmark`), except in
/// mock mode: a mock run shares `~/.zkminer` with the real miner, whose job pricing reads that
/// file. Returns whether it saved.
fn save_unless_mock(
    s: &mut MinerState,
    suite: &zkminer_prover::benchmark::BenchmarkSuite,
    save: fn(&zkminer_prover::benchmark::BenchmarkSuite),
) -> bool {
    if s.mock {
        s.add_log(
            LogLevel::Info,
            "Mock mode: these results are for this session only; benchmarks.json is not changed",
        );
        return false;
    }
    save(suite);
    true
}

/// Logs why a benchmark run is not used: the failed workers with their errors and what to try, or
/// that it was simulated (W10-BENCH).
fn report_unusable_benchmark(
    s: &mut crate::state::MinerState,
    suite: &zkminer_prover::benchmark::BenchmarkSuite,
) {
    if suite.failed() {
        let message = "Benchmark FAILED: previous results kept, nothing saved";
        tracing::error!("{message}");
        s.add_log_logged(LogLevel::Error, message);
        for line in zkminer_prover::benchmark::describe_failures(&suite.failures) {
            tracing::error!("{line}");
            s.add_log_logged(LogLevel::Error, line);
        }
    } else {
        let message =
            "No prover worker answered: the benchmark would be SIMULATED, so nothing was \
                       measured or saved. Install a prover worker and press [b] again";
        tracing::warn!("{message}");
        s.add_log_logged(LogLevel::Warn, message);
    }
}

/// Benchmarks the GPUs, in the background, if the saved results don't cover every card and prover
/// this miner started. `show` opens the Benchmark screen for it. Call before the miner can claim:
/// `startup_benchmark_pending` holds claims back until the cards are free.
///
/// `held_first`: the locks this start must drive (kept across a restart) are proven first, and the
/// benchmark starts once it resolves. A benchmark takes every card for its whole suite (minutes; over
/// half an hour on some cards), and a kept lock waiting behind it can run out of time and be released
/// at the penalty. New claims wait for both.
pub async fn start_benchmark_if_incomplete(
    state: &SharedState,
    show: bool,
    held_first: Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>>,
) {
    use zkminer_prover::engine;

    let targets = engine::worker_pool()
        .map(|p| p.benchmark_targets())
        .unwrap_or_default();
    {
        let mut s = state.write().await;
        let missing = match startup_benchmark_plan(&s, &targets) {
            StartupBenchmark::Complete => return,
            StartupBenchmark::Held { missing, off } => {
                let message = format!(
                    "Benchmark: no saved results for {}, but it is not run at start: a benchmark \
                     proves on every card, and {} are turned off (Settings, kept in devices.toml). \
                     Turn them on and press [b] on the Benchmark tab, or press [b] to benchmark \
                     every card anyway.",
                    pairs_text(&missing),
                    pairs_text(&off)
                );
                tracing::warn!("{message}");
                s.add_log_logged(LogLevel::Warn, message);
                return;
            }
            StartupBenchmark::Run(missing) => missing,
        };
        s.startup_benchmark_pending = true;
        if held_first.is_some() {
            let message = format!(
                "Benchmark: no saved results for {}; it runs once the locks kept from the last run \
                 are proven (it takes every card). New claims wait for it",
                pairs_text(&missing)
            );
            tracing::info!("{message}");
            s.add_log_logged(LogLevel::Info, message);
            drop(s);
            let state = state.clone();
            tokio::spawn(async move {
                if let Some(first) = held_first {
                    first.await;
                }
                {
                    let mut s = state.write().await;
                    s.add_log_logged(
                        LogLevel::Info,
                        "Benchmarking: the locks kept from the last run are proven",
                    );
                }
                spawn_startup_benchmark(state);
            });
            return;
        }
        s.benchmark_running = true;
        if show {
            s.return_to_setup_after_benchmark = s.current_screen == Screen::Setup;
            s.current_screen = Screen::Benchmark;
        }
        let message = format!(
            "Benchmarking: no saved results for {}",
            pairs_text(&missing)
        );
        tracing::info!("{message}");
        s.add_log_logged(LogLevel::Info, message);
    }

    let state = state.clone();
    spawn_startup_benchmark(state);
}

/// The start-up benchmark's run, in a task of its own: every card, then claims are let go. Every
/// start path spawns it (at once, or after the kept locks' proofs).
fn spawn_startup_benchmark(state: SharedState) {
    tokio::spawn(async move {
        // Run in a task of its own: a panic in it ends that task, not this one, and the hold it
        // put on claims is lifted here either way. It used to stay for the process's life.
        // MERGE NOTE: where this body moves into a function that every start path spawns (a
        // start with kept locks runs the benchmark after their proofs), this catch and
        // `startup_benchmark_failed` go inside that function, so every path has them.
        let ran = tokio::spawn(run_streaming_gpu_benchmark(state.clone())).await;
        let mut s = state.write().await;
        if let Some(why) = startup_benchmark_failed(&mut s, ran) {
            tracing::warn!("{why}");
            s.add_log_logged(LogLevel::Warn, why);
            return;
        }
        s.startup_benchmark_pending = false;
        let rows: Vec<String> = s
            .benchmark_results
            .iter()
            .flat_map(|suite| &suite.device_benchmarks)
            .filter(|d| d.device_id.starts_with("gpu"))
            .map(|d| {
                let rate = d.throughput / 1_000_000.0;
                format!("{} / {}: {rate:.1}M c/s", d.device_label, d.prover_backend)
            })
            .collect();
        for row in rows {
            tracing::info!("Benchmark result: {row}");
            s.add_log_logged(LogLevel::Success, row);
        }
    });
}

/// After the start-up benchmark's own task ended with `ran`: when it did not finish (a panic),
/// the claim hold it set is lifted (`startup_benchmark_pending`, `benchmark_running`) and what to
/// log is returned; `None` when it finished.
fn startup_benchmark_failed(
    s: &mut MinerState,
    ran: Result<(), tokio::task::JoinError>,
) -> Option<String> {
    let e = ran.err()?;
    s.startup_benchmark_pending = false;
    s.benchmark_running = false;
    Some(format!(
        "The start-up benchmark stopped ({e}): new claims are no longer held for it. Press [b] on \
         the Benchmark tab to run it again"
    ))
}

/// What the startup benchmark does ([`startup_benchmark_plan`]).
#[derive(Debug, Clone, PartialEq, Eq)]
enum StartupBenchmark {
    /// Every card that is on has its rows: nothing to run.
    Complete,
    /// Run it: these (device, backend) pairs have no rows.
    Run(Vec<(String, String)>),
    /// Rows are missing (`missing`, pairs that are on), but the benchmark would also prove on the
    /// pairs the operator turned off (`off`): not run at start.
    Held {
        missing: Vec<(String, String)>,
        off: Vec<(String, String)>,
    },
}

/// The startup benchmark for the pool's `targets` (device, backend), the saved rows and the
/// operator's toggles in `s`. A pair turned off needs no rows; and since the benchmark proves on
/// every card the pool has (it takes no list), it does not start by itself while any pair is off:
/// a card turned off because it shares the desktop, or because it crashed the PC under load, must
/// not get minutes of full-load proofs at every start.
fn startup_benchmark_plan(s: &MinerState, targets: &[(String, String)]) -> StartupBenchmark {
    let (off, on): (Vec<_>, Vec<_>) = targets
        .iter()
        .cloned()
        .partition(|(d, b)| s.runtime_settings.pair_turned_off(d, b));
    let missing =
        zkminer_prover::benchmark::missing_device_benchmarks(s.benchmark_results.as_ref(), &on);
    if missing.is_empty() {
        StartupBenchmark::Complete
    } else if off.is_empty() {
        StartupBenchmark::Run(missing)
    } else {
        StartupBenchmark::Held { missing, off }
    }
}

/// `gpu0/risc0, gpu1/sp1`.
fn pairs_text(pairs: &[(String, String)]) -> String {
    pairs
        .iter()
        .map(|(d, b)| format!("{d}/{b}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Convert a SettingsAction into a PostKeyAction.
fn settings_action_to_post_key(action: SettingsAction, state: &mut MinerState) -> PostKeyAction {
    match action {
        SettingsAction::None => PostKeyAction::None,
        SettingsAction::GpuTuningApply { device_id, tuning } => {
            PostKeyAction::ApplyGpuTuningAll { device_id, tuning }
        }
        SettingsAction::GpuTuningReset { device_id } => PostKeyAction::ResetGpuTuning { device_id },
        SettingsAction::GpuTuningBenchmark { device_id } => {
            if benchmark_busy(state) || state.benchmark_device_in_progress.is_some() {
                state.add_log(
                    LogLevel::Warn,
                    "A benchmark is already running or waiting to start: not starting another",
                );
                return PostKeyAction::None;
            }
            // `device_id` here is a TUNING id (PCI bus). Benchmark rows are keyed
            // in the prover's namespace, so map across before summing -- comparing
            // them directly made the baseline read a neighbouring card, and made
            // the one card whose id matched no row always report "+0.0%".
            let bench_id = state.benchmark_id_for_tuning_id(&device_id);
            let before = match (&state.benchmark_results, &bench_id) {
                (Some(suite), Some(bid)) => suite
                    .device_benchmarks
                    .iter()
                    .filter(|d| d.device_id == *bid)
                    .map(|d| d.throughput)
                    .sum::<f64>(),
                _ => 0.0,
            };

            // Store the BENCHMARK id: the before/after comparison and the
            // "is this device benchmarking" checks all live in that namespace.
            let progress_id = bench_id.clone().unwrap_or_else(|| device_id.clone());
            state.gpu_tuning_bench_before = Some((progress_id.clone(), before));
            state.gpu_tuning_bench_result = None;
            state.benchmark_device_in_progress = Some(progress_id);
            state.add_log(
                LogLevel::Info,
                format!("Re-benchmarking {device_id} after tuning changes..."),
            );
            request_benchmark(state)
        }
    }
}

/// Apply all pending GPU tuning changes asynchronously.
async fn apply_gpu_tuning_all_async(state: SharedState, device_id: String, tuning: GpuTuningState) {
    let hardware = { state.read().await.hardware.clone() };
    let dev_id = device_id.clone();

    let results = tokio::task::spawn_blocking(move || {
        crate::gpu_tuning::apply_full_state(&dev_id, &tuning, &hardware)
    })
    .await
    .unwrap_or_else(|e| vec![Err(anyhow::anyhow!("{e}"))]);

    let mut s = state.write().await;
    let mut any_error = false;
    for result in results {
        match result {
            Ok(msg) => s.add_log(LogLevel::Success, msg),
            Err(e) => {
                s.add_log(LogLevel::Error, format!("Tuning failed: {e}"));
                any_error = true;
            }
        }
    }

    // Re-mark dirty if any write failed so user can retry
    if any_error {
        if let Some(ts) = s
            .gpu_tuning
            .iter_mut()
            .find(|t| t.caps.device_id == device_id)
        {
            ts.dirty = true;
        }
    }
}

/// Reset a GPU's tuning to hardware defaults asynchronously.
async fn reset_gpu_tuning_async(state: SharedState, device_id: String) {
    let hardware = { state.read().await.hardware.clone() };
    let dev_id = device_id.clone();

    let result = tokio::task::spawn_blocking(move || {
        crate::gpu_tuning::apply_tuning(
            &dev_id,
            &crate::gpu_tuning::TuningChange::ResetAll,
            &hardware,
        )
    })
    .await
    .unwrap_or_else(|e| Err(anyhow::anyhow!("{e}")));

    let mut s = state.write().await;
    match result {
        Ok(msg) => s.add_log(LogLevel::Success, msg),
        Err(e) => s.add_log(LogLevel::Error, format!("Tuning reset failed: {e}")),
    }
}

/// Approve + stake HEMI tokens asynchronously (setup wizard action): the miner's stake action
/// (`crate::stake::stake_with_client`) at the amount the wizard's first press offered.
async fn setup_stake_async(state: SharedState, chain_client: std::sync::Arc<Option<ChainClient>>) {
    let Some(client) = chain_client.as_ref() else {
        let mut s = state.write().await;
        s.setup_status.pending_action = None;
        s.setup_status.last_error = Some("No chain client available".to_string());
        return;
    };
    // The amount the first press offered (the rig's GPU slots' figure, or the minimum); none
    // offered (the stake was not read), nothing sent.
    let Some(stake_amount) = state.write().await.setup_status.stake_offered.take() else {
        let mut s = state.write().await;
        s.setup_status.pending_action = None;
        s.setup_status.last_error = Some("No stake was offered; nothing was sent.".to_string());
        return;
    };
    let out =
        crate::stake::stake_with_client(&state, client, stake_amount, "the setup wizard").await;
    let mut s = state.write().await;
    s.setup_status.pending_action = None;
    match out {
        Ok(_) => {
            let (eth, need, hemi, stake) = (
                s.eth_balance,
                s.gas_need,
                s.hemi_balance,
                s.stake_info.clone(),
            );
            s.setup_status.last_error = None;
            s.setup_status
                .refresh_from_balances(eth, need, hemi, stake.as_ref());
        }
        Err(e) => s.setup_status.last_error = Some(e.to_string()),
    }
}

/// `[s]` then `y` on the Wallet tab: stake `amount` through the miner's client, and say how it
/// went on the tab.
async fn wallet_stake_async(
    state: SharedState,
    chain_client: std::sync::Arc<Option<ChainClient>>,
    amount: u128,
) {
    let note = match chain_client.as_ref() {
        None => "Not staked: there is no chain client here (mock mode).".to_string(),
        Some(client) => {
            match crate::stake::stake_with_client(&state, client, amount, "the Wallet tab").await {
                Ok(done) => format!("Done: {done}"),
                Err(e @ crate::stake::StakeError::Unknown(_)) => format!("Not confirmed: {e}"),
                Err(e) => format!("Not staked: {e}"),
            }
        }
    };
    let mut s = state.write().await;
    // Its stake line holds the setup wizard's figures too.
    let (eth, need, hemi, stake) = (
        s.eth_balance,
        s.gas_need,
        s.hemi_balance,
        s.stake_info.clone(),
    );
    s.setup_status
        .refresh_from_balances(eth, need, hemi, stake.as_ref());
    s.wallet_stake_note = Some(note);
}

fn draw(f: &mut Frame, state: &MinerState) {
    use ratatui::widgets::Block;

    // Paint the entire terminal background with the theme's base color.
    f.render_widget(Block::default().style(theme::canvas()), f.area());

    // A line each for an unacknowledged PAGE and a benchmark waiting for the cards, on every tab.
    let page_h = u16::from(!state.active_pages.is_empty());
    let wait_h = u16::from(state.benchmark_request == Some(BenchmarkRequest::Waiting));
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),      // Tab bar (compact)
            Constraint::Length(page_h), // PAGE banner
            Constraint::Length(wait_h), // Benchmark waiting
            Constraint::Min(0),         // Content
            Constraint::Length(1),      // Status bar
        ])
        .split(f.area());

    // --- Tab bar (1 line, borderless) ---
    let titles: Vec<Line> = Screen::all()
        .iter()
        .enumerate()
        .map(|(i, s)| {
            if *s == state.current_screen {
                Line::from(Span::styled(
                    format!(" {} {} ", i + 1, s.title()),
                    theme::tab_active(),
                ))
            } else {
                Line::from(vec![
                    Span::styled(format!(" {}", i + 1), theme::tab_inactive_num()),
                    Span::styled(format!(" {} ", s.title()), theme::tab_inactive()),
                ])
            }
        })
        .collect();

    let selected_idx = Screen::all()
        .iter()
        .position(|s| *s == state.current_screen)
        .unwrap_or(0);

    let tabs = Tabs::new(titles)
        .select(selected_idx)
        .divider("")
        .style(theme::tab_bar_bg());

    f.render_widget(tabs, chunks[0]);

    if page_h > 0 {
        f.render_widget(Paragraph::new(page_banner(state)), chunks[1]);
    }
    if wait_h > 0 {
        f.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(" BENCHMARK WAITING ", theme::badge_warn()),
                Span::styled(
                    format!(
                        " for {} proof(s) in flight to finish; new claims are held. ",
                        state.proofs_in_flight()
                    ),
                    theme::warning(),
                ),
                Span::styled("[Esc]", theme::accent()),
                Span::styled(" cancel", theme::dim()),
            ])),
            chunks[2],
        );
    }

    // --- Content --- (with the shutdown panel under it while the miner stops)
    let content = chunks[3];
    let (content_area, panel_area) = match &state.shutdown {
        Some(view) => {
            let h = screens::stop::panel_height(view, content.width).min(content.height / 2);
            let split = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Min(0), Constraint::Length(h)])
                .split(content);
            (split[0], Some(split[1]))
        }
        None => (content, None),
    };
    match state.current_screen {
        Screen::Setup => screens::setup::render(f, content_area, state),
        Screen::Dashboard => screens::dashboard::render(f, content_area, state),
        Screen::Jobs => screens::jobs::render(f, content_area, state),
        Screen::JobDetail => screens::job_detail::render(f, content_area, state),
        Screen::Wallet => screens::wallet::render(f, content_area, state),
        Screen::Benchmark => screens::benchmark::render(f, content_area, state),
        Screen::Logs => screens::logs::render(f, content_area, state),
        Screen::Settings => screens::settings::render(f, content_area, state),
    }
    if let (Some(view), Some(area)) = (&state.shutdown, panel_area) {
        screens::stop::render_panel(f, area, view);
    }
    if state.benchmark_request == Some(BenchmarkRequest::Asking) {
        screens::help::render_benchmark_question(f, content, state);
    }
    screens::stop::render_prompt(f, content, state);
    if state.help_open {
        screens::help::render(f, content, state);
    }

    // --- Status bar ---
    f.render_widget(
        Paragraph::new(status_bar(state, state.chain_link())).style(theme::status_bar()),
        chunks[4],
    );

    // Last, over everything drawn: text from an RPC, a worker or a driver is cleaned where it
    // enters the state, and this holds for whatever was not.
    scrub(f.buffer_mut());
}

/// Take every character that is not [`drawable`] out of the frame's cells. ratatui stores a
/// string's characters as they are (a control character gets a cell of its own, or is appended to
/// the one before), and the backend prints each cell's symbol to the terminal.
fn scrub(buf: &mut ratatui::buffer::Buffer) {
    for cell in &mut buf.content {
        if cell.symbol().chars().all(drawable) {
            continue;
        }
        let kept: String = cell.symbol().chars().filter(|c| drawable(*c)).collect();
        // A cell is never empty: the terminal would keep what it showed there before.
        cell.set_symbol(if kept.is_empty() { " " } else { &kept });
    }
}

/// Whether `c` may stand in a cell: not a control character (the terminal would act on it: an
/// escape sequence, a carriage return, a tab) and not a bidi control or a line separator.
pub(crate) fn drawable(c: char) -> bool {
    !c.is_control() && !zkminer_chain::programs::is_log_unsafe_format(c)
}

/// The PAGE banner: the latest unacknowledged page, how many more, and how to acknowledge them.
fn page_banner(state: &MinerState) -> Line<'static> {
    let mut spans = vec![Span::styled(" PAGE ", theme::badge_error())];
    if let Some(latest) = state.active_pages.values().max_by_key(|p| p.at) {
        let text = latest
            .text
            .strip_prefix("PAGE")
            .unwrap_or(&latest.text)
            .trim_start_matches(':')
            .trim();
        spans.push(Span::styled(format!(" {text}"), theme::error()));
    }
    let more = state.active_pages.len().saturating_sub(1);
    if more > 0 {
        spans.push(Span::styled(
            format!("  (+{more} more: 6:logs)"),
            theme::error(),
        ));
    }
    // During a stop `A` is the abandon key: the banner stays, its key waits.
    if state.shutdown.is_none() && state.stop_prompt.is_none() {
        spans.push(Span::styled("  [A]", theme::accent()));
        spans.push(Span::styled(" acknowledge", theme::dim()));
    }
    Line::from(spans)
}

/// The badge's style for a mining state.
fn mining_badge_style(state: crate::state::MiningState, tick: u64) -> Style {
    use crate::state::MiningState as M;
    match state {
        M::Slashed => theme::badge_error(),
        // Blinks: the miner can see nothing.
        M::Disconnected if tick.is_multiple_of(2) => theme::badge_error(),
        M::Disconnected => theme::error(),
        M::Stopping | M::Paused | M::Held(_) => theme::badge_warn(),
        M::Proving(_) | M::Claiming => theme::badge_ok(),
        M::Idle => Style::default().fg(theme::text()),
    }
}

/// The status bar: what the miner is doing (one badge), the RPC and block, the job counts, keys.
fn status_bar(state: &MinerState, link: crate::state::ChainLink) -> Line<'static> {
    let mut left_spans: Vec<Span> = Vec::new();

    // A simulated market: never out of sight, so it is not mistaken for the real miner.
    if state.mock {
        left_spans.push(Span::styled(" MOCK ", theme::badge_error()));
        left_spans.push(Span::raw(" "));
    }
    // Developer mode: never on a public market, so it is never out of sight.
    if state.dev_private_network {
        left_spans.push(Span::styled(
            " DEV MODE: PRIVATE NETWORK ",
            theme::badge_error(),
        ));
        left_spans.push(Span::raw(" "));
    }

    let mining = state.mining_state_with(link);
    let label = match mining {
        // The way out, beside it.
        crate::state::MiningState::Slashed => {
            format!(" {} (zkminer resume-claims) ", mining.label())
        }
        _ => format!(" {} ", mining.label()),
    };
    left_spans.push(Span::styled(
        label,
        mining_badge_style(mining, state.tick_count),
    ));

    // The RPC as a small tag (the badge says DISCONNECTED once it is lost).
    let rpc_style = match link {
        crate::state::ChainLink::Up => theme::dim(),
        crate::state::ChainLink::Stale(_) => theme::warning(),
        crate::state::ChainLink::Down => theme::error(),
    };
    left_spans.push(Span::styled(
        format!(
            "  {} ({}/min)",
            state.rpc_tag_with(link),
            state.rpc_last_minute
        ),
        rpc_style,
    ));

    // Block number with heartbeat
    let spinner = ["|", "/", "-", "\\"];
    let spin_char = spinner[(state.tick_count % 4) as usize];
    let block_style = if state.block_just_updated {
        theme::metric()
    } else {
        Style::default().fg(theme::text())
    };
    left_spans.push(Span::styled(
        format!("  Block: {} {} ", state.block_number, spin_char),
        block_style,
    ));

    if let Some(scan) = &state.recovery_scan {
        left_spans.push(Span::styled(format!("{scan}  "), theme::metric()));
    }

    // Job counts: locks held (claimed or held idle, each once), and the open market.
    left_spans.push(Span::styled(
        format!(
            "Jobs held: {}  Open: {}  ",
            state.jobs_held(),
            state.open_jobs.len()
        ),
        Style::default().fg(theme::text()),
    ));

    // Right-aligned keybind hints
    // While stopping, the panel above names the keys; quit and pause no longer apply.
    if state.shutdown.is_none() {
        left_spans.extend(theme::status_keybind("q", ":quit  "));
        left_spans.extend(theme::status_keybind("p", ":pause  "));
    }
    left_spans.extend(theme::status_keybind("?", ":help  "));
    left_spans.push(Span::styled("T", Style::default().fg(theme::peach())));
    left_spans.push(Span::styled(
        format!(":{name}  ", name = theme::active_theme().name()),
        Style::default().fg(theme::text()),
    ));
    left_spans.extend(theme::status_keybind("1-7", ":screens"));
    Line::from(left_spans)
}

/// W10-BENCH: what the Benchmark screen's log says about a run it does not use.
#[cfg(test)]
mod unusable_benchmark_tests {
    use super::*;

    fn logged(s: &MinerState) -> Vec<(LogLevel, String)> {
        s.activity_log
            .iter()
            .map(|e| (e.level, e.message.clone()))
            .collect()
    }

    #[test]
    fn a_failed_run_names_the_worker_its_error_and_what_to_try() {
        let state = crate::state::new_shared_state();
        let mut s = state.try_write().unwrap();
        let suite = zkminer_prover::benchmark::BenchmarkSuite {
            failures: vec![zkminer_prover::dispatcher::SlotBenchmarkFailure {
                slot_key: "risc0:metal:0".to_string(),
                gpu_name: Some("Apple M5 Max".to_string()),
                gpu_tag: "metal".to_string(),
                error: "warm-up of risc0:metal:0 failed: stepAccumA".to_string(),
            }],
            ..Default::default()
        };
        report_unusable_benchmark(&mut s, &suite);
        let log = logged(&s);
        assert!(log.iter().all(|(l, _)| *l == LogLevel::Error), "{log:?}");
        let text: Vec<&str> = log.iter().map(|(_, m)| m.as_str()).collect();
        assert!(
            text[0].contains("FAILED") && text[0].contains("nothing saved"),
            "{text:?}"
        );
        assert!(text
            .iter()
            .any(|m| m.starts_with("risc0:metal:0") && m.contains("stepAccumA")));
        assert!(text.iter().any(|m| m.contains("tools/macos-smoke.sh")));
        assert!(
            s.benchmark_results.is_none(),
            "nothing replaced the results"
        );
    }

    #[test]
    fn a_simulated_run_is_called_simulated() {
        let state = crate::state::new_shared_state();
        let mut s = state.try_write().unwrap();
        let suite = zkminer_prover::benchmark::BenchmarkSuite {
            results: vec![zkminer_prover::benchmark::BenchmarkResult {
                program_name: "sha256-chain".to_string(),
                prover_backend: "simulated".to_string(),
                cycles: 1,
                duration: Duration::from_millis(1),
                throughput: 1000.0,
                weight: 0.2,
                precompile: true,
            }],
            ..Default::default()
        };
        report_unusable_benchmark(&mut s, &suite);
        let log = logged(&s);
        assert_eq!(log.len(), 1, "{log:?}");
        assert!(log[0].1.contains("SIMULATED") && log[0].1.contains("nothing was"));
    }
}

#[cfg(test)]
mod stop_view_tests {
    use super::*;
    use crate::state::{ShutdownStage, ShutdownView, StopPrompt};
    use ratatui::backend::TestBackend;

    fn screen(state: &MinerState, w: u16, h: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| draw(f, state)).unwrap();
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

    /// While the miner stops, every screen shows the shutdown panel (stage, status, what it said,
    /// the keys) and the STOPPING badge; a confirmation draws over it.
    #[test]
    fn the_shutdown_panel_and_its_prompt_show_on_every_screen() {
        for screen_kind in Screen::all() {
            let mut view = ShutdownView::new(ShutdownStage::Draining);
            view.status = "draining: 2 job(s) still in flight".into();
            view.lines
                .push("DRAINING — finishing in-flight proofs, no new claims.".into());
            let mut state = MinerState {
                stop_handled_by_miner: true,
                paused: true,
                shutdown: Some(view),
                current_screen: *screen_kind,
                ..MinerState::default()
            };
            let out = screen(&state, 100, 30);
            for want in [
                "STOPPING — DRAINING",
                "2 job(s) still in flight",
                "[a] abandon",
                "[k] keep locks",
            ] {
                assert!(
                    out.contains(want),
                    "{screen_kind:?}: {want} missing:\n{out}"
                );
            }
            let status_bar = out.lines().last().unwrap_or_default();
            assert!(status_bar.contains(" STOPPING "), "the badge: {status_bar}");
            assert!(!status_bar.contains("q:quit"), "{status_bar}");
            state.stop_prompt = Some(StopPrompt::Confirm(crate::state::StopMode::Abandon));
            let out = screen(&state, 100, 30);
            assert!(out.contains("Abandon?") && out.contains("[y]"), "{out}");
        }
    }

    /// The status bar shows the recovery scan's progress while it runs.
    #[test]
    fn the_status_bar_shows_the_recovery_scan() {
        let mut state = MinerState::default();
        let out = screen(&state, 140, 30);
        assert!(!out.contains("Recovering locks"), "{out}");
        state.recovery_scan = Some("Recovering locks: blocks 1..9 (1/3)".into());
        let out = screen(&state, 140, 30);
        let bar = out.lines().last().unwrap_or_default();
        assert!(bar.contains("Recovering locks: blocks 1..9 (1/3)"), "{bar}");
    }

    /// The smallest terminal still shows the panel without panicking.
    #[test]
    fn a_small_terminal_still_draws() {
        let state = MinerState {
            stop_handled_by_miner: true,
            shutdown: Some(ShutdownView::new(ShutdownStage::Abandoning)),
            stop_prompt: Some(StopPrompt::Quit),
            ..MinerState::default()
        };
        let out = screen(&state, 40, 10);
        assert!(out.contains("RELEASING"), "the panel itself: {out}");
    }
}

#[cfg(test)]
mod batch4_tests {
    use super::*;
    use crate::state::{ActivePage, JobNoteKind, MinerJobStatus, TrackedJob};
    use crossterm::event::{KeyEvent, KeyEventKind, KeyEventState};
    use ratatui::backend::TestBackend;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent {
            code,
            modifiers: KeyModifiers::NONE,
            kind: KeyEventKind::Press,
            state: KeyEventState::NONE,
        }
    }

    fn screen(state: &MinerState, w: u16, h: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| draw(f, state)).unwrap();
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

    fn proving_job(id: u8) -> TrackedJob {
        TrackedJob {
            info: zkminer_chain::jobs::JobInfo {
                job_id: alloy_primitives::B256::repeat_byte(id),
                ..Default::default()
            },
            status: MinerJobStatus::Proving {
                progress: 0.0,
                elapsed_secs: 0,
            },
            current_price: 0,
            gpu_bus_id: None,
            prover_backend: String::new(),
            estimated_cycles: 0,
        }
    }

    fn on_benchmark() -> MinerState {
        MinerState {
            current_screen: Screen::Benchmark,
            ..MinerState::default()
        }
    }

    /// `[b]` with nothing in flight measures at once (once: the streaming GPU benchmark).
    #[test]
    fn b_measures_at_once_when_nothing_is_in_flight() {
        let mut s = on_benchmark();
        assert!(matches!(
            handle_key(&mut s, key(KeyCode::Char('b'))),
            PostKeyAction::RunBenchmark
        ));
        assert!(s.benchmark_running);
        assert_eq!(
            s.benchmark_hold(),
            Some("a benchmark is running (Benchmark screen); held jobs continue")
        );
        // A second press while it runs starts nothing.
        assert!(matches!(
            handle_key(&mut s, key(KeyCode::Char('b'))),
            PostKeyAction::None
        ));
        // There is no per-card key any more.
        assert!(matches!(
            handle_key(&mut s, key(KeyCode::Char('r'))),
            PostKeyAction::None
        ));
    }

    /// With proofs in flight `[b]` asks; Enter holds claims and waits; the benchmark starts only
    /// after a brain pass begun since then claimed nothing and nothing is in flight; Esc cancels.
    #[test]
    fn b_with_proofs_in_flight_asks_then_waits_for_them() {
        let mut s = on_benchmark();
        s.active_jobs.push(proving_job(1));
        assert!(matches!(
            handle_key(&mut s, key(KeyCode::Char('b'))),
            PostKeyAction::None
        ));
        assert_eq!(s.benchmark_request, Some(BenchmarkRequest::Asking));
        let out = screen(&s, 120, 30);
        assert!(
            out.contains("1 proof(s) in flight") && out.contains("[Esc]"),
            "{out}"
        );
        assert!(!s.benchmark_running);

        s.claim_passes = 7;
        handle_key(&mut s, key(KeyCode::Enter));
        assert_eq!(s.benchmark_request, Some(BenchmarkRequest::Waiting));
        assert!(
            s.benchmark_hold().is_some(),
            "claims are held while it waits"
        );
        assert!(screen(&s, 120, 30).contains("BENCHMARK WAITING"));
        // Still proving: no start.
        assert!(matches!(benchmark_when_free(&mut s), PostKeyAction::None));
        s.active_jobs.clear();
        // Nothing in flight, but no pass has begun since the wait.
        s.claim_passes = 8;
        assert!(matches!(benchmark_when_free(&mut s), PostKeyAction::None));
        // A pass begun since claimed one: that job is in flight next.
        s.claim_passes = 9;
        s.claim_outlook.claimed = 1;
        assert!(matches!(benchmark_when_free(&mut s), PostKeyAction::None));
        s.claim_outlook.claimed = 0;
        s.claim_passes = 10;
        assert!(matches!(
            benchmark_when_free(&mut s),
            PostKeyAction::RunBenchmark
        ));
        assert!(s.benchmark_running && s.benchmark_request.is_none());

        // Esc on the question cancels it, and claims go on.
        let mut s = on_benchmark();
        s.set_job_note(
            alloy_primitives::B256::repeat_byte(9),
            JobNoteKind::Claim,
            "claiming",
        );
        handle_key(&mut s, key(KeyCode::Char('b')));
        assert_eq!(s.benchmark_request, Some(BenchmarkRequest::Asking));
        handle_key(&mut s, key(KeyCode::Esc));
        assert_eq!(s.benchmark_request, None);
        assert_eq!(s.benchmark_hold(), None);
    }

    /// A second benchmark is not started beside one that runs, waits for the cards, or is still
    /// to come at startup: the first to finish would let claims resume while the other measures.
    #[test]
    fn a_second_benchmark_is_refused_while_one_runs_or_waits() {
        for set in [
            |s: &mut MinerState| s.benchmark_running = true,
            |s: &mut MinerState| s.startup_benchmark_pending = true,
            |s: &mut MinerState| s.benchmark_request = Some(BenchmarkRequest::Asking),
        ] {
            let mut s = MinerState::default();
            set(&mut s);
            assert!(matches!(request_benchmark(&mut s), PostKeyAction::None));
            assert!(matches!(
                settings_action_to_post_key(
                    SettingsAction::GpuTuningBenchmark {
                        device_id: "0000:01:00.0".into()
                    },
                    &mut s
                ),
                PostKeyAction::None
            ));
            assert!(s.benchmark_device_in_progress.is_none());
        }
        let mut s = MinerState::default();
        assert!(matches!(
            request_benchmark(&mut s),
            PostKeyAction::RunBenchmark
        ));
    }

    /// Mock mode never writes the miner's benchmarks.json; a real run does.
    #[test]
    fn mock_mode_does_not_save_benchmarks() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static SAVED: AtomicUsize = AtomicUsize::new(0);
        fn save(_: &zkminer_prover::benchmark::BenchmarkSuite) {
            SAVED.fetch_add(1, Ordering::SeqCst);
        }
        let suite = zkminer_prover::benchmark::BenchmarkSuite::default();
        let mut s = MinerState {
            mock: true,
            ..MinerState::default()
        };
        assert!(!save_unless_mock(&mut s, &suite, save));
        assert_eq!(SAVED.load(Ordering::SeqCst), 0);
        assert!(s
            .activity_log
            .back()
            .is_some_and(|e| e.message.contains("benchmarks.json is not changed")));
        s.mock = false;
        assert!(save_unless_mock(&mut s, &suite, save));
        assert_eq!(SAVED.load(Ordering::SeqCst), 1);
    }

    /// The status bar: one mining badge, the RPC as a tag, "Jobs held", and MOCK always in mock.
    #[test]
    fn the_status_bar_has_one_badge_and_the_rpc_tag() {
        let mut s = MinerState {
            last_refresh: Some(chrono::Utc::now()),
            ..MinerState::default()
        };
        s.active_jobs.push(proving_job(1));
        let bar = screen(&s, 160, 30)
            .lines()
            .last()
            .unwrap_or_default()
            .to_string();
        assert!(bar.contains(" PROVING 1 "), "{bar}");
        assert!(bar.contains("RPC ok"), "{bar}");
        assert!(bar.contains("Jobs held: 1"), "{bar}");
        assert!(!bar.contains("CONNECTED") && !bar.contains("MOCK"), "{bar}");
        s.mock = true;
        s.claim_outlook.held_code = Some("GAS");
        let bar = screen(&s, 160, 30)
            .lines()
            .last()
            .unwrap_or_default()
            .to_string();
        assert!(
            bar.contains(" MOCK ") && bar.contains(" HELD:GAS "),
            "{bar}"
        );
        s.last_refresh = None;
        let bar = screen(&s, 160, 30)
            .lines()
            .last()
            .unwrap_or_default()
            .to_string();
        assert!(
            bar.contains(" DISCONNECTED ") && bar.contains("RPC down"),
            "{bar}"
        );
    }

    /// An unacknowledged page is a red line on every tab until `[A]`.
    #[test]
    fn the_page_banner_is_on_every_tab_until_acknowledged() {
        let mut s = MinerState::default();
        s.active_pages.insert(
            "FUNDS-SHORT".into(),
            ActivePage {
                at: 5,
                text: "PAGE: FUNDS-SHORT — send ETH to 0xabc".into(),
            },
        );
        for tab in Screen::all() {
            s.current_screen = *tab;
            let out = screen(&s, 120, 30);
            let line = out.lines().nth(1).unwrap_or_default();
            assert!(
                line.contains("PAGE")
                    && line.contains("FUNDS-SHORT — send ETH")
                    && line.contains("[A]"),
                "{tab:?}: {line}"
            );
        }
        handle_key(&mut s, key(KeyCode::Char('A')));
        assert!(s.active_pages.is_empty());
        assert!(!screen(&s, 120, 30)
            .lines()
            .nth(1)
            .unwrap_or_default()
            .contains("PAGE"));
    }

    /// `/` on the Logs tab types a filter (q included); Enter keeps it, Esc clears it.
    #[test]
    fn slash_types_a_log_filter() {
        let mut s = MinerState {
            current_screen: Screen::Logs,
            ..MinerState::default()
        };
        handle_key(&mut s, key(KeyCode::Char('/')));
        assert!(s.log_filter_editing);
        for c in "gasq".chars() {
            assert!(matches!(
                handle_key(&mut s, key(KeyCode::Char(c))),
                PostKeyAction::None
            ));
        }
        handle_key(&mut s, key(KeyCode::Backspace));
        handle_key(&mut s, key(KeyCode::Enter));
        assert_eq!(s.log_filter.as_deref(), Some("gas"));
        assert!(!s.log_filter_editing);
        handle_key(&mut s, key(KeyCode::Char('/')));
        handle_key(&mut s, key(KeyCode::Esc));
        assert_eq!(s.log_filter, None);
    }

    /// `?` opens the help over any tab; the next key closes it and does nothing else.
    #[test]
    fn question_mark_opens_help_and_any_key_closes_it() {
        let mut s = MinerState::default();
        handle_key(&mut s, key(KeyCode::Char('?')));
        assert!(s.help_open);
        let out = screen(&s, 120, 40);
        assert!(
            out.contains("Glossary") && out.contains("free collateral"),
            "{out}"
        );
        assert!(matches!(
            handle_key(&mut s, key(KeyCode::Char('q'))),
            PostKeyAction::None
        ));
        assert!(!s.help_open);
    }
}

#[cfg(test)]
mod batch5_tests {
    use super::*;
    use crate::state::{MinerJobStatus, TrackedJob};
    use crossterm::event::{KeyEvent, KeyEventKind, KeyEventState};
    use ratatui::backend::TestBackend;
    use zkminer_chain::staking::StakeInfo;

    const H: u128 = 1_000_000_000_000_000_000;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent {
            code,
            modifiers: KeyModifiers::NONE,
            kind: KeyEventKind::Press,
            state: KeyEventState::NONE,
        }
    }

    fn screen(state: &MinerState, w: u16, h: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| draw(f, state)).unwrap();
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

    fn wallet(staked: u128) -> MinerState {
        MinerState {
            current_screen: Screen::Wallet,
            hemi_balance: 1_000 * H,
            stake_info: Some(StakeInfo {
                total_staked: staked,
                locked_collateral: 0,
                available_collateral: staked,
                unstake_amount: 0,
                unstake_request_time: 0,
                deposit_block: 1,
                read_block: None,
            }),
            stake_ladder: vec![100 * H, 400 * H, 600 * H],
            ..Default::default()
        }
    }

    /// `[s]` asks first, naming the amount and the 7-day exit; `y` stakes that amount; any other
    /// key in between cancels.
    #[test]
    fn wallet_s_asks_then_stakes_the_amount_it_named() {
        let mut s = wallet(100 * H);
        assert!(matches!(
            handle_key(&mut s, key(KeyCode::Char('s'))),
            PostKeyAction::None
        ));
        let note = s.wallet_stake_note.clone().unwrap();
        assert!(note.contains("stake 300.00 HEMI"), "{note}");
        assert!(note.contains("7 days after an unstake"), "{note}");
        assert!(matches!(
            handle_key(&mut s, key(KeyCode::Char('x'))),
            PostKeyAction::None
        ));
        assert_eq!(s.wallet_stake_armed, None);
        assert!(s
            .wallet_stake_note
            .as_deref()
            .unwrap()
            .contains("cancelled"));
        handle_key(&mut s, key(KeyCode::Char('s')));
        assert!(s.wallet_stake_note.as_deref().unwrap().contains("Press y"));
        // A `y` right after the offer (pasted "sy", typed through the console as keys) sends
        // nothing and cancels the offer, so the rest of a pasted "syyyy…" finds none, however
        // long the paste takes.
        assert!(matches!(
            handle_key(&mut s, key(KeyCode::Char('y'))),
            PostKeyAction::None
        ));
        assert_eq!(s.wallet_stake_armed, None);
        assert!(s.wallet_stake_note.as_deref().unwrap().contains("too soon"));
        assert!(s.wallet_stake_note.as_deref().unwrap().contains("Press s"));
        // An old offer, but the `y` right after the key before it (here the `s`): too soon.
        handle_key(&mut s, key(KeyCode::Char('s')));
        let (_, at) = s.wallet_stake_armed.as_mut().unwrap();
        *at = at.checked_sub(crate::stake::CONFIRM_MIN_DELAY).unwrap();
        assert!(matches!(
            handle_key(&mut s, key(KeyCode::Char('y'))),
            PostKeyAction::None
        ));
        assert_eq!(s.wallet_stake_armed, None, "the y came right after the s");
        // Long after the offer, but right after another key (a held `s`'s repeat): too soon.
        handle_key(&mut s, key(KeyCode::Char('s')));
        backdate_wallet_arm(&mut s, crate::stake::CONFIRM_MIN_DELAY);
        handle_key(&mut s, key(KeyCode::Char('s')));
        assert!(s.wallet_stake_armed.is_some());
        assert!(matches!(
            handle_key(&mut s, key(KeyCode::Char('y'))),
            PostKeyAction::None
        ));
        assert_eq!(s.wallet_stake_armed, None);
        // After a pause in the typing as well as after the offer: sent.
        handle_key(&mut s, key(KeyCode::Char('s')));
        backdate_wallet_arm(&mut s, crate::stake::CONFIRM_MIN_DELAY);
        assert!(matches!(
            handle_key(&mut s, key(KeyCode::Char('y'))),
            PostKeyAction::WalletStake { amount } if amount == 300 * H
        ));
        // `y` with no offer standing sends nothing.
        assert!(matches!(
            handle_key(&mut s, key(KeyCode::Char('y'))),
            PostKeyAction::None
        ));
        // More than the wallet holds is not offered.
        let mut s = wallet(100 * H);
        s.hemi_balance = 10 * H;
        handle_key(&mut s, key(KeyCode::Char('s')));
        assert_eq!(s.wallet_stake_armed, None);
        assert!(s
            .wallet_stake_note
            .as_deref()
            .unwrap()
            .contains("send HEMI to"));
    }

    /// Move the Wallet tab's stake arm `by` into the past, as if its first press came that long ago,
    /// and with it the last key (no key since).
    fn backdate_wallet_arm(s: &mut MinerState, by: Duration) {
        let (_, at) = s.wallet_stake_armed.as_mut().unwrap();
        *at = at.checked_sub(by).unwrap();
        s.last_key_at = Some(*at);
    }

    /// The Wallet tab's `[s]` arm is disarmed by keys handled before the Wallet tab's own (`?`, the
    /// help close, `A`), so a later `s` asks again; a held `s` never sends, however long it is held
    /// (its auto-repeats come as plain presses, the first after the OS repeat delay); and a `y` on
    /// an offer older than the timeout sends nothing.
    #[test]
    fn the_wallet_stake_arm_survives_no_other_key_nor_a_held_s() {
        let armed = |s: &mut MinerState| {
            handle_key(s, key(KeyCode::Char('s')));
            assert!(s.wallet_stake_armed.is_some());
        };
        let mut s = wallet(100 * H);
        // `?` then any key to close the help: both handled before the Wallet tab's keys.
        armed(&mut s);
        handle_key(&mut s, key(KeyCode::Char('?')));
        assert_eq!(s.wallet_stake_armed, None);
        assert!(s
            .wallet_stake_note
            .as_deref()
            .unwrap()
            .contains("cancelled"));
        handle_key(&mut s, key(KeyCode::Char('y')));
        assert!(!s.help_open);
        assert_eq!(s.wallet_stake_armed, None);
        assert!(matches!(
            handle_key(&mut s, key(KeyCode::Char('y'))),
            PostKeyAction::None
        ));
        armed(&mut s);
        // A held `s`: repeats at any gap (the first after the OS repeat delay, about 500 ms, then
        // faster) send nothing and keep the offer.
        for gap in [600, 30, 30, 1_000, 30] {
            backdate_wallet_arm(&mut s, Duration::from_millis(gap));
            assert!(matches!(
                handle_key(&mut s, key(KeyCode::Char('s'))),
                PostKeyAction::None
            ));
            assert!(s.wallet_stake_armed.is_some());
        }
        // Released, a pause, then `y`.
        s.last_key_at = s
            .last_key_at
            .and_then(|t| t.checked_sub(crate::stake::CONFIRM_MIN_DELAY));
        assert!(matches!(
            handle_key(&mut s, key(KeyCode::Char('y'))),
            PostKeyAction::WalletStake { .. }
        ));
        // A `y` on an offer past the timeout sends nothing; `s` then asks again.
        let mut s = wallet(100 * H);
        armed(&mut s);
        backdate_wallet_arm(
            &mut s,
            crate::stake::CONFIRM_TIMEOUT + Duration::from_secs(1),
        );
        assert!(matches!(
            handle_key(&mut s, key(KeyCode::Char('y'))),
            PostKeyAction::None
        ));
        assert!(s.wallet_stake_note.as_deref().unwrap().contains("lapsed"));
        assert_eq!(s.wallet_stake_armed, None);
        armed(&mut s);
        backdate_wallet_arm(
            &mut s,
            crate::stake::CONFIRM_TIMEOUT + Duration::from_secs(1),
        );
        assert!(matches!(
            handle_key(&mut s, key(KeyCode::Char('s'))),
            PostKeyAction::None
        ));
        assert!(s.wallet_stake_note.as_deref().unwrap().contains("Press y"));
        let (_, at) = s.wallet_stake_armed.unwrap();
        assert!(at.elapsed() < crate::stake::CONFIRM_TIMEOUT, "asked again");
        // A key handled before the Wallet tab's, with a stop under way: disarmed too.
        let mut s = wallet(100 * H);
        s.stop_handled_by_miner = true;
        armed(&mut s);
        s.shutdown = Some(crate::state::ShutdownView::new(
            crate::state::ShutdownStage::Draining,
        ));
        handle_key(&mut s, key(KeyCode::Char('q')));
        handle_key(&mut s, key(KeyCode::Esc));
        assert_eq!(s.wallet_stake_armed, None);
    }

    /// Pasted text (bracketed paste) never offers nor confirms a stake, nor disarms one; it goes
    /// into the Logs filter while that is being typed, control characters dropped.
    #[test]
    fn a_paste_is_no_key() {
        let mut s = wallet(100 * H);
        handle_paste(&mut s, "sy");
        assert_eq!(s.wallet_stake_armed, None);
        handle_key(&mut s, key(KeyCode::Char('s')));
        backdate_wallet_arm(&mut s, crate::stake::CONFIRM_MIN_DELAY);
        let armed = s.wallet_stake_armed;
        handle_paste(&mut s, "y");
        assert_eq!(s.wallet_stake_armed, armed);
        assert_eq!(s.log_filter, None);
        s.log_filter_editing = true;
        handle_paste(&mut s, "ga\u{1b}[2Js\n");
        assert_eq!(s.log_filter.as_deref(), Some("ga[2Js"));
    }

    /// The setup wizard's `s` arm is disarmed by keys handled before the wizard's own (`?`).
    #[test]
    fn the_setup_stake_arm_survives_no_other_key() {
        let mut s = MinerState {
            current_screen: Screen::Setup,
            stake_info: wallet(0).stake_info,
            ..Default::default()
        };
        s.setup_status.checked = true;
        s.setup_status.has_hemi = true;
        handle_key(&mut s, key(KeyCode::Char('s')));
        assert!(s.setup_status.stake_armed.is_some());
        handle_key(&mut s, key(KeyCode::Char('?')));
        assert!(s.setup_status.stake_armed.is_none());
        assert!(s
            .setup_status
            .last_error
            .as_deref()
            .unwrap()
            .contains("cancelled"));
        handle_key(&mut s, key(KeyCode::Char('s')));
        assert!(!s.help_open);
        assert!(matches!(
            handle_key(&mut s, key(KeyCode::Char('s'))),
            PostKeyAction::None
        ));
        assert!(
            s.setup_status.stake_armed.is_some(),
            "a fresh first press asks again"
        );
        // Too soon after the offer: nothing sent, and the offer is cancelled.
        assert!(matches!(
            handle_key(&mut s, key(KeyCode::Char('y'))),
            PostKeyAction::None
        ));
        assert!(s.setup_status.stake_armed.is_none());
        handle_key(&mut s, key(KeyCode::Char('s')));
        let at = s.setup_status.stake_armed.as_mut().expect("asked again");
        *at = at.checked_sub(crate::stake::CONFIRM_MIN_DELAY).unwrap();
        s.last_key_at = Some(*at);
        assert!(matches!(
            handle_key(&mut s, key(KeyCode::Char('y'))),
            PostKeyAction::SetupStake
        ));
    }

    /// A stop that begins while the Logs filter is being typed never turns the typed keys into the
    /// stop's: "pay" (an 'a' then a 'y') is dropped, not an abandon; Esc ends the typing, and then
    /// the stop's keys work.
    #[test]
    fn filter_keys_typed_into_a_stop_are_not_stop_commands() {
        let mut s = MinerState {
            current_screen: Screen::Logs,
            stop_handled_by_miner: true,
            ..MinerState::default()
        };
        handle_key(&mut s, key(KeyCode::Char('/')));
        handle_key(&mut s, key(KeyCode::Char('d')));
        s.shutdown = Some(crate::state::ShutdownView::new(
            crate::state::ShutdownStage::Draining,
        ));
        for c in "payout".chars() {
            handle_key(&mut s, key(KeyCode::Char(c)));
        }
        assert_eq!(s.stop_prompt, None);
        assert_eq!(s.stop_request, None);
        assert_eq!(s.log_filter.as_deref(), Some("d"));
        assert!(s.log_filter_editing);
        let warned = s
            .activity_log
            .iter()
            .filter(|e| {
                e.message
                    .contains("keys typed into the log filter are ignored")
            })
            .count();
        assert_eq!(warned, 1, "said once, not per key");
        handle_key(&mut s, key(KeyCode::Esc));
        assert!(!s.log_filter_editing);
        assert_eq!(s.log_filter, None);
        // Now the stop's keys: 'a' asks, 'y' confirms.
        handle_key(&mut s, key(KeyCode::Char('a')));
        assert!(s.stop_prompt.is_some());
    }

    /// The NOT READY banner names a key that does something: `4 then s` for a stake.
    #[test]
    fn the_not_ready_banner_names_the_stake_key() {
        let mut s = wallet(0);
        s.current_screen = Screen::Dashboard;
        s.setup_status.checked = true;
        s.setup_status.has_gas = true;
        s.setup_status.has_hemi = true;
        s.setup_status.has_stake = false;
        let out = screen(&s, 160, 40);
        assert!(
            out.contains("Press 4 then s: stake from the Wallet tab"),
            "{out}"
        );
        assert!(!out.contains("for actions"), "{out}");
        s.setup_status.has_gas = false;
        let out = screen(&s, 160, 40);
        assert!(
            out.contains("Press 4:wallet shows the address to fund"),
            "{out}"
        );
    }

    fn finished(id: u8, collateral: u128) -> TrackedJob {
        TrackedJob {
            info: zkminer_chain::jobs::JobInfo {
                job_id: alloy_primitives::B256::repeat_byte(id),
                locked_collateral: collateral,
                ..Default::default()
            },
            status: MinerJobStatus::Queued,
            current_price: 20,
            gpu_bus_id: None,
            prover_backend: String::new(),
            estimated_cycles: 0,
        }
    }

    /// H23: the session's net is payouts less penalties and slashed collateral, gas beside it; a
    /// job whose end is recorded again replaces what it said; "—" before anything finished.
    #[test]
    fn the_session_net_counts_payouts_penalties_and_slashes() {
        let mut s = wallet(400 * H);
        assert_eq!(
            screens::dashboard::session_net_text(&s),
            "— (no job finished yet)"
        );
        let id = |b: u8| alloy_primitives::B256::repeat_byte(b);
        s.active_jobs = vec![
            finished(1, 100 * H),
            finished(2, 100 * H),
            finished(3, 100 * H),
        ];
        s.record_finished(id(1), MinerJobStatus::Fulfilled { payout: 20 * H });
        s.record_finished(id(2), MinerJobStatus::Released { penalty: 5 * H });
        s.record_finished(id(3), MinerJobStatus::EndedPastDeadline);
        let m = s.session_money;
        assert_eq!((m.fulfilled, m.released, m.slashed), (1, 1, 1));
        assert_eq!(m.net_before_gas(), -85 * H as i128);
        // Re-read: the past-deadline end was a late release of ours after all.
        s.active_jobs = vec![finished(3, 100 * H)];
        s.record_finished(id(3), MinerJobStatus::Released { penalty: 5 * H });
        let m = s.session_money;
        assert_eq!((m.fulfilled, m.released, m.slashed), (1, 2, 0));
        assert_eq!(m.net_before_gas(), 10 * H as i128);
        s.gas_spent = 240_000_000_000_000;
        assert_eq!(
            screens::dashboard::session_net_text(&s),
            "+10.0 $HEMI before gas · gas 0.000240 ETH"
        );
        let out = screen(&s, 160, 45);
        assert!(out.contains("This session:"), "{out}");
        assert!(
            out.contains("earned 20.0 − penalties 10.0 − slashed 0.0"),
            "{out}"
        );
    }

    /// The startup benchmark never proves on a card the operator turned off: a pair turned off
    /// needs no rows, and while any is off the benchmark (which runs on every card) is held.
    #[test]
    fn the_startup_benchmark_spares_cards_turned_off() {
        let pair = |d: &str, b: &str| (d.to_string(), b.to_string());
        let targets = [
            pair("gpu0", "risc0"),
            pair("gpu1", "risc0"),
            pair("gpu1", "sp1"),
        ];
        let mut s = MinerState::default();
        assert_eq!(
            startup_benchmark_plan(&s, &targets),
            StartupBenchmark::Run(targets.to_vec())
        );
        // gpu1 off: gpu0's row is still missing, but the run would prove on gpu1 too.
        s.runtime_settings.disabled_devices.insert("gpu1".into());
        assert_eq!(
            startup_benchmark_plan(&s, &targets),
            StartupBenchmark::Held {
                missing: vec![pair("gpu0", "risc0")],
                off: vec![pair("gpu1", "risc0"), pair("gpu1", "sp1")],
            }
        );
        // A backend, or one pair, turned off counts the same.
        s.runtime_settings.disabled_devices.clear();
        s.runtime_settings.disabled_backends.insert("sp1".into());
        assert!(matches!(
            startup_benchmark_plan(&s, &targets),
            StartupBenchmark::Held { off, .. } if off == [pair("gpu1", "sp1")]
        ));
        s.runtime_settings.disabled_backends.clear();
        s.runtime_settings
            .disabled_device_backends
            .insert(pair("gpu0", "risc0"));
        assert!(matches!(
            startup_benchmark_plan(&s, &targets),
            StartupBenchmark::Held { off, .. } if off == [pair("gpu0", "risc0")]
        ));
        // Only the pair turned off lacks rows: nothing to run.
        assert_eq!(
            startup_benchmark_plan(&s, &[pair("gpu0", "risc0")]),
            StartupBenchmark::Complete
        );
    }

    /// A start-up benchmark whose task panicked lifts the claim hold it set (claims were held for
    /// the process's life); one that finished leaves the rest to its task.
    #[tokio::test]
    async fn a_startup_benchmark_that_panicked_lifts_its_claim_hold() {
        let mut s = MinerState {
            startup_benchmark_pending: true,
            benchmark_running: true,
            ..MinerState::default()
        };
        assert!(s.benchmark_hold().is_some());
        let ran = tokio::spawn(async {
            if std::hint::black_box(true) {
                panic!("the benchmark panicked");
            }
        })
        .await;
        let why = startup_benchmark_failed(&mut s, ran).expect("a panic is said");
        assert!(why.contains("no longer held"), "{why}");
        assert!(!s.startup_benchmark_pending && !s.benchmark_running);
        assert!(s.benchmark_hold().is_none());
        let mut s = MinerState {
            startup_benchmark_pending: true,
            ..MinerState::default()
        };
        assert!(startup_benchmark_failed(&mut s, Ok(())).is_none());
        assert!(s.startup_benchmark_pending);
    }
}

/// Text an RPC or a worker sent must never put a control character into a cell: ratatui stores a
/// string's characters as they are, and the terminal acts on them (an OSC 52 sets the clipboard, a
/// cursor move rewrites the lines above).
#[cfg(test)]
mod hostile_text_tests {
    use super::*;
    use crate::state::{
        ActivePage, ActivityEntry, JobNote, JobNoteKind, MinerJobStatus, ShutdownStage,
        ShutdownView, TrackedJob, WorkerStatus,
    };
    use alloy_primitives::B256;
    use ratatui::backend::TestBackend;

    /// Between visible marks: a clipboard write (OSC 52), a cursor move and a line erase, CR LF, a
    /// tab, a C1 CSI, a bidi override and a line separator.
    const HOSTILE: &str = "mark1\u{1b}]52;c;QUJD\u{7}\u{1b}[1A\u{1b}[2K\r\n\tmark2\u{9b}31m\u{202e}mark3\u{2028}mark4";

    fn job(id: u8, status: MinerJobStatus) -> TrackedJob {
        TrackedJob {
            info: zkminer_chain::jobs::JobInfo {
                job_id: B256::repeat_byte(id),
                ..Default::default()
            },
            status,
            current_price: 20,
            gpu_bus_id: Some("0000:01:00.0".into()),
            prover_backend: HOSTILE.into(),
            estimated_cycles: 0,
        }
    }

    /// A state with the hostile text wherever a string an RPC, a worker or a driver supplied is
    /// kept: set directly, past the setters that clean it.
    fn hostile_state() -> MinerState {
        use crate::hardware::gpu_identity_tests::{gpu, row};
        let mut s = MinerState {
            address: HOSTILE.into(),
            recovery_scan: Some(HOSTILE.into()),
            open_jobs: vec![
                job(1, MinerJobStatus::Open),
                job(
                    5,
                    MinerJobStatus::Skipped {
                        reason: HOSTILE.into(),
                    },
                ),
            ],
            active_jobs: vec![job(2, MinerJobStatus::Queued)],
            kept_locks: vec![job(3, MinerJobStatus::Queued)],
            startup_problems: vec![HOSTILE.into()],
            claims_latched: Some(HOSTILE.into()),
            errors: vec![HOSTILE.into()],
            wallet_stake_note: Some(HOSTILE.into()),
            last_refresh: Some(chrono::Utc::now()),
            ..MinerState::default()
        };
        s.kept_reasons
            .insert(B256::repeat_byte(3), format!("kept ({HOSTILE})"));
        s.job_why.insert(B256::repeat_byte(1), HOSTILE.into());
        s.job_notes.insert(
            B256::repeat_byte(2),
            JobNote {
                kind: JobNoteKind::Wait,
                text: HOSTILE.into(),
                since: std::time::Instant::now(),
            },
        );
        s.claim_outlook.declined = vec![(HOSTILE.into(), 2)];
        s.activity_log.push_back(ActivityEntry {
            timestamp: chrono::Utc::now(),
            level: LogLevel::Error,
            message: HOSTILE.into(),
        });
        s.active_pages.insert(
            "X".into(),
            ActivePage {
                at: 1,
                text: format!("PAGE: X {HOSTILE}"),
            },
        );
        s.setup_status.last_error = Some(HOSTILE.into());
        s.setup_status.pending_action = Some(HOSTILE.into());
        s.worker_status.push(WorkerStatus {
            backend: HOSTILE.into(),
            source: zkminer_prover::engine::BackendSource::Subprocess,
            healthy: true,
            pid: Some(1),
            version: Some(HOSTILE.into()),
        });
        s.hardware.cpu.model = HOSTILE.into();
        let mut card = gpu(
            0,
            HOSTILE,
            crate::hardware::GpuVendor::Nvidia,
            "0000:01:00.0",
        );
        card.pcie_speed = HOSTILE.into();
        card.vbios = HOSTILE.into();
        card.throttle_reasons = vec![HOSTILE.into()];
        s.hardware.gpus.push(card);
        let mut bench = row("gpu0", HOSTILE, "0000:01:00.0", 1e6);
        bench.prover_backend = "risc0".into();
        bench.program_stages = vec![zkminer_prover::benchmark::ProgramStage {
            program_name: HOSTILE.into(),
            cycles: 1 << 20,
            stark_secs: 1.0,
            wrap_secs: Some(1.0),
            power_reduced: None,
        }];
        s.benchmark_results = Some(zkminer_prover::benchmark::BenchmarkSuite {
            results: vec![zkminer_prover::benchmark::BenchmarkResult {
                program_name: HOSTILE.into(),
                prover_backend: HOSTILE.into(),
                cycles: 1,
                duration: Duration::from_millis(1),
                throughput: 1000.0,
                weight: 0.2,
                precompile: true,
            }],
            device_benchmarks: vec![bench],
            cpu_info: HOSTILE.into(),
            timestamp: HOSTILE.into(),
            ..Default::default()
        });
        s
    }

    /// The cells of `state` drawn at `w` x `h`, as one string per row.
    fn rows(state: &MinerState, w: u16, h: u16) -> Vec<String> {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| draw(f, state)).unwrap();
        let buf = t.backend().buffer();
        buf.content
            .chunks(buf.area.width as usize)
            .map(|row| row.iter().map(|cell| cell.symbol()).collect())
            .collect()
    }

    #[test]
    fn no_screen_draws_a_control_character() {
        let mut state = hostile_state();
        let mut shown = std::collections::BTreeSet::new();
        for stopping in [false, true] {
            if stopping {
                let mut view = ShutdownView::new(ShutdownStage::Draining);
                view.status = HOSTILE.into();
                view.lines.push(HOSTILE.into());
                state.shutdown = Some(view);
                state.stop_handled_by_miner = true;
            }
            for screen in Screen::all().iter().chain([&Screen::Setup]) {
                state.current_screen = *screen;
                // The held lock on Job Detail.
                state.selected_job_id = Some(B256::repeat_byte(3));
                for (w, h) in [(300, 60), (120, 40), (80, 24)] {
                    for (y, row) in rows(&state, w, h).iter().enumerate() {
                        let bad: Vec<char> = row.chars().filter(|c| !drawable(*c)).collect();
                        assert!(
                            bad.is_empty(),
                            "{screen:?} {w}x{h} row {y}: {bad:?} in {row:?}"
                        );
                        if row.contains("mark1") {
                            shown.insert(format!("{screen:?}"));
                        }
                    }
                }
            }
        }
        // The text was drawn, cleaned, where the report traced it and beyond: the test is not
        // passing for want of anything hostile on screen.
        for screen in ["Jobs", "JobDetail", "Logs", "Dashboard", "Benchmark"] {
            assert!(
                shown.contains(screen),
                "{screen} drew none of it: {shown:?}"
            );
        }
    }

    /// The Jobs page's held row and Job Detail's status line keep the reason's visible text; each
    /// control character's cell is blank.
    #[test]
    fn a_held_locks_reason_is_drawn_without_its_escape_sequences() {
        let mut state = hostile_state();
        state.current_screen = Screen::Jobs;
        let jobs = rows(&state, 300, 40).join("\n");
        assert!(
            jobs.contains("Held, not being proven: kept (mark1 ]52;c;QUJD  [1A [2K"),
            "{jobs}"
        );
        state.current_screen = Screen::JobDetail;
        state.selected_job_id = Some(B256::repeat_byte(3));
        let detail = rows(&state, 300, 40).join("\n");
        assert!(
            detail.contains("Held, not being proven: kept (mark1 ]52;c;QUJD  [1A [2K"),
            "{detail}"
        );
    }
}

#[cfg(test)]
mod pasted_key_tests {
    use super::*;
    use crate::state::{MinerJobStatus, StopMode, StopPrompt, TrackedJob};
    use crossterm::event::{KeyEvent, KeyEventKind, KeyEventState};
    use std::time::{Duration, Instant};

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent {
            code,
            modifiers: KeyModifiers::NONE,
            kind: KeyEventKind::Press,
            state: KeyEventState::NONE,
        }
    }

    /// A miner (`zkminer run`'s dashboard) holding a job being proven.
    fn holding() -> MinerState {
        let mut s = MinerState {
            stop_handled_by_miner: true,
            ..MinerState::default()
        };
        s.active_jobs.push(TrackedJob {
            info: zkminer_chain::jobs::JobInfo::default(),
            status: MinerJobStatus::Proving {
                progress: 0.5,
                elapsed_secs: 9,
            },
            current_price: 0,
            gpu_bus_id: None,
            prover_backend: String::new(),
            estimated_cycles: 0,
        });
        s
    }

    /// `text` as the Windows console delivers a paste: a key per character, microseconds apart,
    /// from `from` on; when the last arrived.
    fn paste(s: &mut MinerState, text: &str, from: Instant) -> Instant {
        let mut at = from;
        for c in text.chars() {
            at += Duration::from_micros(30);
            handle_key_at(s, key(KeyCode::Char(c)), KeyArrival { at, burst: true });
        }
        at
    }

    /// A key typed at `at`, on its own.
    fn typed(s: &mut MinerState, code: KeyCode, at: Instant) -> PostKeyAction {
        handle_key_at(s, key(code), KeyArrival { at, burst: false })
    }

    /// A paste never opens the stop question nor answers it: "equal", a log line's "…requester
    /// 0x3a…", during a drain "payout" and "proxy". Said once, not per key.
    #[test]
    fn a_paste_reaches_no_stop_key() {
        let t0 = Instant::now();
        let mut s = holding();
        paste(&mut s, "equal", t0);
        paste(&mut s, "requester 0x3a quick", t0 + Duration::from_secs(1));
        assert_eq!((s.stop_prompt, s.stop_request), (None, None));
        let said = s
            .activity_log
            .iter()
            .filter(|e| e.message == PASTED_KEYS_IGNORED)
            .count();
        assert_eq!(said, 1, "said once, not per key");
        let mut s = holding();
        s.shutdown = Some(crate::state::ShutdownView::new(
            crate::state::ShutdownStage::Draining,
        ));
        paste(&mut s, "payout", t0);
        paste(&mut s, "proxy", t0 + Duration::from_secs(1));
        assert_eq!((s.stop_prompt, s.stop_request), (None, None));
    }

    /// Typed, the stop still works, abandon asked again; pasted keys inside the question answer
    /// nothing; an answer typed too soon after the question chooses nothing.
    #[test]
    fn typed_stop_keys_still_work_and_abandon_is_asked_again() {
        let t0 = Instant::now();
        let ms = |n: u64| t0 + Duration::from_millis(n);
        let mut s = holding();
        typed(&mut s, KeyCode::Char('q'), ms(0));
        assert_eq!(s.stop_prompt, Some(StopPrompt::Quit));
        typed(&mut s, KeyCode::Char('a'), ms(600));
        assert_eq!(s.stop_prompt, Some(StopPrompt::Confirm(StopMode::Abandon)));
        assert_eq!(s.stop_request, None, "abandon is asked again");
        paste(&mut s, "yy", ms(1200));
        assert_eq!(s.stop_prompt, Some(StopPrompt::Confirm(StopMode::Abandon)));
        assert_eq!(s.stop_request, None, "a pasted y answers nothing");
        typed(&mut s, KeyCode::Char('y'), ms(1800));
        assert_eq!(s.stop_request, Some(StopMode::Abandon));
        // Typed ahead: "qd" a person types fast is no answer.
        let mut s = holding();
        typed(&mut s, KeyCode::Char('q'), ms(0));
        typed(&mut s, KeyCode::Char('d'), ms(120));
        assert_eq!((s.stop_prompt, s.stop_request), (None, None));
        typed(&mut s, KeyCode::Char('q'), ms(1000));
        typed(&mut s, KeyCode::Char('d'), ms(1600));
        assert_eq!(s.stop_request, Some(StopMode::Drain));
    }

    /// A paste pauses nothing, acknowledges no page and stakes nothing; it still moves between
    /// tabs. A stake's `s` and `y` that ARRIVED a moment apart are no confirmation, however late
    /// the dashboard got to them.
    #[test]
    fn a_paste_changes_nothing_and_arrival_times_count() {
        let t0 = Instant::now();
        let mut s = holding();
        s.active_pages.insert(
            "LOCK-LATE".into(),
            crate::state::ActivePage {
                text: "PAGE: LOCK-LATE — job".into(),
                at: 1,
            },
        );
        paste(&mut s, "happy A", t0);
        assert!(!s.paused);
        assert_eq!(s.active_pages.len(), 1);
        paste(&mut s, "4", t0 + Duration::from_secs(1));
        assert_eq!(
            s.current_screen,
            Screen::Wallet,
            "a paste still moves around"
        );
        paste(&mut s, "sy", t0 + Duration::from_secs(2));
        assert!(s.wallet_stake_armed.is_none());
        // Typed, but arriving 30 ms apart (handled now, much later): too soon.
        let mut s = MinerState {
            current_screen: Screen::Wallet,
            hemi_balance: u128::MAX / 4,
            stake_ladder: vec![1, 2, 3],
            stake_info: Some(zkminer_chain::staking::StakeInfo {
                total_staked: 1,
                locked_collateral: 0,
                available_collateral: 1,
                unstake_amount: 0,
                unstake_request_time: 0,
                deposit_block: 1,
                read_block: None,
            }),
            ..MinerState::default()
        };
        let before = t0.checked_sub(Duration::from_secs(5)).unwrap();
        typed(&mut s, KeyCode::Char('s'), before);
        assert!(s.wallet_stake_armed.is_some(), "{:?}", s.wallet_stake_note);
        let action = typed(
            &mut s,
            KeyCode::Char('y'),
            before + Duration::from_millis(30),
        );
        assert!(matches!(action, PostKeyAction::None));
        assert_eq!(
            s.wallet_stake_note.as_deref(),
            Some(crate::stake::CONFIRM_TOO_SOON)
        );
    }

    /// The Logs filter types an AltGr character (Ctrl+Alt with it, from the Windows console) and
    /// a whole pasted line, its line break and Esc dropped; typed, Enter still ends it.
    #[test]
    fn the_logs_filter_takes_altgr_characters_and_whole_pastes() {
        let t0 = Instant::now();
        let mut s = MinerState {
            current_screen: Screen::Logs,
            stop_handled_by_miner: true,
            ..MinerState::default()
        };
        typed(&mut s, KeyCode::Char('/'), t0);
        assert!(s.log_filter_editing);
        let altgr = KeyEvent {
            modifiers: KeyModifiers::CONTROL | KeyModifiers::ALT,
            ..key(KeyCode::Char('@'))
        };
        handle_key_at(
            &mut s,
            altgr,
            KeyArrival {
                at: t0 + Duration::from_millis(500),
                burst: false,
            },
        );
        assert_eq!(s.log_filter.as_deref(), Some("@"));
        assert!(s.log_filter_editing, "an AltGr character ends nothing");
        let mut at = t0 + Duration::from_secs(1);
        for code in [
            KeyCode::Char('a'),
            KeyCode::Enter,
            KeyCode::Esc,
            KeyCode::Char('q'),
        ] {
            at += Duration::from_micros(30);
            handle_key_at(&mut s, key(code), KeyArrival { at, burst: true });
        }
        assert_eq!(s.log_filter.as_deref(), Some("@aq"));
        assert!(s.log_filter_editing);
        assert_eq!((s.stop_prompt, s.stop_request), (None, None));
        typed(&mut s, KeyCode::Enter, t0 + Duration::from_secs(2));
        assert!(!s.log_filter_editing);
        assert_eq!(s.log_filter.as_deref(), Some("@aq"));
    }
}
