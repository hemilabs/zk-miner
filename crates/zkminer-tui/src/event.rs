//! Terminal event handling.

use crossterm::event::{self, Event, KeyEvent};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// Application-level events.
#[derive(Debug)]
pub enum AppEvent {
    /// A key was pressed, and when and how it arrived.
    Key(KeyEvent, KeyArrival),
    /// Periodic tick for refreshing data.
    Tick,
    /// Resize event.
    Resize(u16, u16),
    /// Text pasted into a terminal with bracketed paste on: one event, never key presses, so a
    /// pasted `s`/`y` cannot offer or confirm a stake.
    Paste(String),
}

/// Keys closer together than this came faster than anyone types: pasted text where the terminal
/// sends a paste as key presses (the Windows console, which has no bracketed paste; the keys of a
/// paste there arrive microseconds apart), or keys typed ahead while the dashboard was busy. A
/// held key repeats some 30 ms apart at the fastest setting, and two keys pressed one after the
/// other are further apart still.
pub const BURST_GAP: Duration = Duration::from_millis(20);

/// When a key arrived (read from the terminal by the event reader, not when the dashboard got to
/// it: a slow frame must not space out a paste), and whether it came in a burst ([`BURST_GAP`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyArrival {
    pub at: Instant,
    pub burst: bool,
}

impl KeyArrival {
    /// A key that arrives now on its own (a test's).
    pub fn now() -> Self {
        Self {
            at: Instant::now(),
            burst: false,
        }
    }
}

/// Tells the keys of a burst from typed ones: a key is in a burst when the key before it or the
/// key after it came less than [`BURST_GAP`] away, so a paste's first key counts as well as its
/// last.
#[derive(Debug, Default)]
pub struct BurstClassifier {
    last: Option<Instant>,
}

impl BurstClassifier {
    /// The arrival of the key read at `at`, given when the key after it was read (`next`: `None`
    /// when none came within [`BURST_GAP`]), and whether the dashboard was behind when it was read
    /// (`backlog`: the event before found the queue full). A backlogged key was typed ahead or
    /// pasted: the queue's pace, not the typing's, spaced it from its neighbours, so it is part of
    /// a burst whatever the gaps.
    pub fn arrival(&mut self, at: Instant, next: Option<Instant>, backlog: bool) -> KeyArrival {
        let close = |a: Instant, b: Instant| b.saturating_duration_since(a) < BURST_GAP;
        let burst = backlog
            || self.last.is_some_and(|last| close(last, at))
            || next.is_some_and(|next| close(at, next));
        self.last = Some(at);
        KeyArrival { at, burst }
    }
}

/// What one read from the terminal gave.
enum Read {
    Key(KeyEvent, Instant),
    Other(AppEvent),
}

/// How many events wait for the dashboard at most. Past that the reader waits too, and a long
/// paste's later keys are read at the dashboard's pace: they count as a burst
/// ([`BurstClassifier::arrival`]'s `backlog`).
const QUEUE: usize = 100;

/// Spawn a background task that reads terminal events and sends them to a channel.
///
/// Uses `spawn_blocking` so the synchronous `crossterm::event::poll()` call
/// runs on a dedicated OS thread and never blocks tokio worker threads. Each key is held back for
/// up to [`BURST_GAP`] after it arrives, until the next key or the gap says whether it came in a
/// burst ([`BurstClassifier`]).
pub fn spawn_event_reader(tick_rate: Duration) -> mpsc::Receiver<AppEvent> {
    let (tx, rx) = mpsc::channel(QUEUE);

    tokio::task::spawn_blocking(move || {
        let mut bursts = BurstClassifier::default();
        // The last key read, with when and whether the dashboard was behind then, not sent yet.
        let mut held: Option<(KeyEvent, Instant, bool)> = None;
        // Whether the last event sent found the queue full.
        let mut backlog = false;
        loop {
            let wait = match &held {
                Some((_, at, _)) => BURST_GAP.saturating_sub(at.elapsed()),
                None => tick_rate,
            };
            // Check if there's a crossterm event within the wait
            let read = if event::poll(wait).unwrap_or(false) {
                match event::read() {
                    // Windows also reports each key's release, which would act a second time.
                    #[cfg(windows)]
                    Ok(Event::Key(key)) if key.kind == event::KeyEventKind::Release => continue,
                    Ok(Event::Key(key)) => Some(Read::Key(key, Instant::now())),
                    Ok(Event::Resize(w, h)) => Some(Read::Other(AppEvent::Resize(w, h))),
                    Ok(Event::Paste(text)) => Some(Read::Other(AppEvent::Paste(text))),
                    _ => continue,
                }
            } else {
                None
            };
            let next_key_at = match &read {
                Some(Read::Key(_, at)) => Some(*at),
                _ => None,
            };
            let mut out = Vec::with_capacity(2);
            if let Some((key, at, behind)) = held.take() {
                out.push(AppEvent::Key(key, bursts.arrival(at, next_key_at, behind)));
            }
            match read {
                Some(Read::Key(key, at)) => held = Some((key, at, backlog)),
                Some(Read::Other(ev)) => out.push(ev),
                // No event within tick_rate → send a tick (or the key held, at the end of its gap)
                None if out.is_empty() => out.push(AppEvent::Tick),
                None => {}
            }
            for ev in out {
                match tx.try_send(ev) {
                    Ok(()) => backlog = false,
                    Err(mpsc::error::TrySendError::Full(ev)) => {
                        backlog = true;
                        if tx.blocking_send(ev).is_err() {
                            return;
                        }
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => return,
                }
            }
        }
    });

    rx
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Keys microseconds apart (a paste) are a burst, its first and last key included; keys a
    /// person types, or one held down repeating, are not; a key alone between two far ones is not.
    #[test]
    fn a_burst_is_told_from_typing() {
        let t0 = Instant::now();
        let ms = |n: u64| t0 + Duration::from_millis(n);
        let us = |n: u64| t0 + Duration::from_micros(n);
        let mut c = BurstClassifier::default();
        // A paste of three keys.
        assert!(
            c.arrival(us(0), Some(us(40)), false).burst,
            "the first key of a paste"
        );
        assert!(c.arrival(us(40), Some(us(80)), false).burst);
        assert!(
            c.arrival(us(80), None, false).burst,
            "the last key of a paste"
        );
        // Typed, 150 ms apart, then a key repeating at 30 ms.
        let mut c = BurstClassifier::default();
        assert!(!c.arrival(ms(0), None, false).burst);
        assert!(!c.arrival(ms(150), None, false).burst);
        assert!(!c.arrival(ms(300), Some(ms(330)), false).burst);
        assert!(!c.arrival(ms(330), Some(ms(360)), false).burst);
        // One more just under the gap after it, which a person cannot.
        assert!(c.arrival(ms(360), Some(ms(375)), false).burst);
        assert!(c.arrival(ms(375), None, false).burst);
        // A key well after the burst is on its own again...
        assert!(!c.arrival(ms(500), None, false).burst);
        // ...unless the dashboard was behind when it was read: a long paste's tail, read at the
        // dashboard's pace once the queue filled, is spaced like typing but is not.
        assert!(c.arrival(ms(900), None, true).burst);
        assert!(!c.arrival(ms(1500), None, false).burst);
    }
}
