//! Terminal event handling.

use crossterm::event::{self, Event, KeyEvent};
use std::time::Duration;
use tokio::sync::mpsc;

/// Application-level events.
#[derive(Debug)]
pub enum AppEvent {
    /// A key was pressed.
    Key(KeyEvent),
    /// Periodic tick for refreshing data.
    Tick,
    /// Resize event.
    Resize(u16, u16),
    /// Text pasted into a terminal with bracketed paste on: one event, never key presses, so a
    /// pasted `s`/`y` cannot offer or confirm a stake.
    Paste(String),
}

/// Spawn a background task that reads terminal events and sends them to a channel.
///
/// Uses `spawn_blocking` so the synchronous `crossterm::event::poll()` call
/// runs on a dedicated OS thread and never blocks tokio worker threads.
pub fn spawn_event_reader(tick_rate: Duration) -> mpsc::Receiver<AppEvent> {
    let (tx, rx) = mpsc::channel(100);

    tokio::task::spawn_blocking(move || {
        loop {
            // Check if there's a crossterm event within the tick interval
            if event::poll(tick_rate).unwrap_or(false) {
                let ev = match event::read() {
                    // Windows also reports each key's release, which would act a second time.
                    #[cfg(windows)]
                    Ok(Event::Key(key)) if key.kind == event::KeyEventKind::Release => None,
                    Ok(Event::Key(key)) => Some(AppEvent::Key(key)),
                    Ok(Event::Resize(w, h)) => Some(AppEvent::Resize(w, h)),
                    Ok(Event::Paste(text)) => Some(AppEvent::Paste(text)),
                    _ => None,
                };
                if let Some(ev) = ev {
                    if tx.blocking_send(ev).is_err() {
                        return;
                    }
                }
            } else {
                // No event within tick_rate → send a tick
                if tx.blocking_send(AppEvent::Tick).is_err() {
                    return;
                }
            }
        }
    });

    rx
}
