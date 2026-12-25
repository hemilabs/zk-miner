//! What a reader does with the descriptors that arrive with a frame (`SCM_RIGHTS`, `fdpass` on
//! Linux): the rules, apart from the system calls, so that they are tested on every platform.
//!
//! A descriptor is installed in the reader's process by the `recvmsg` that returns the byte it
//! rode on, whatever the reader thinks of it later. A reader that judged a frame's descriptors
//! only once the frame was whole therefore held every one a peer attached to any byte of a frame
//! the peer never finished: a header announcing a long payload, then one-byte messages of 28
//! descriptors each (what the reader's control buffer takes), put a thousand descriptors into a
//! miner whose limit is 1,024, for as long as the peer liked. So:
//!
//! - **How many a frame may carry:** [`MAX_FRAME_FDS`], with its header ([`Part::Header`]). The
//!   read that brings more, or brings one with payload bytes, or loses some for want of room
//!   (`MSG_CTRUNC`), ends the frame there ([`FrameFds::take`]): nothing is read after it.
//! - **How long an unfinished frame may stay open:** [`FRAME_TIMEOUT`] from its first byte. A
//!   channel may idle between frames for as long as it likes; a frame that has begun may not.
//! - **What is closed when a frame is given up:** every descriptor it brought, the one its header
//!   carried included ([`FrameFds`] owns them: they are dropped with it), at once. The stream is
//!   out of frame from there, so the channel is over; the miner counts it against the broker
//!   ([`refusal`], and `client`'s reader).
//!
//! An unfinished frame so holds at most one descriptor, for at most [`FRAME_TIMEOUT`].
// Windows passes handle values, not descriptors (`fdpass_windows`): only the frame's time
// (`FRAME_TIMEOUT`, `Refused::Unfinished`) and `refusal` are used there.
#![cfg_attr(not(unix), allow(dead_code))]

use std::io;
use std::time::Duration;

use zkminer_witness::ipc::FrameError;

/// Descriptors one frame may carry.
pub const MAX_FRAME_FDS: usize = 1;
/// How long a frame may take from its first byte to its last. Longer than the 10 s a writer gives
/// one frame (`client::SEND_TIMEOUT`), so an honest peer's frame is never the one given up.
pub const FRAME_TIMEOUT: Duration = Duration::from_secs(30);

/// The part of a frame a read filled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Header,
    Payload,
}

/// Why a frame is given up before it is whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    #[error("more than one descriptor on a frame")]
    TooMany,
    #[error("a descriptor past a frame's header")]
    PastHeader,
    #[error("more descriptors on one message than a frame may carry (ancillary data truncated)")]
    Truncated,
    #[error("a frame left unfinished for {} s", FRAME_TIMEOUT.as_secs())]
    Unfinished,
}

/// As the readers report it. A descriptor where none may be is a malformed frame, as it was when
/// it was judged at the frame's end; the other two are I/O errors that carry the reason.
impl From<Refused> for FrameError {
    fn from(r: Refused) -> Self {
        match r {
            Refused::TooMany | Refused::PastHeader => FrameError::Malformed,
            Refused::Truncated => FrameError::Io(io::Error::new(io::ErrorKind::InvalidData, r)),
            Refused::Unfinished => FrameError::Io(io::Error::new(io::ErrorKind::TimedOut, r)),
        }
    }
}

/// Whether `e` is a frame given up by these rules (and why), not a channel that failed or closed.
pub fn refusal(e: &io::Error) -> Option<Refused> {
    e.get_ref()?.downcast_ref::<Refused>().copied()
}

/// The descriptors of the frame being read. `T` is the descriptor: dropping it closes it.
#[derive(Debug)]
pub struct FrameFds<T> {
    held: Vec<T>,
}

impl<T> Default for FrameFds<T> {
    fn default() -> Self {
        Self { held: Vec::new() }
    }
}

impl<T> FrameFds<T> {
    /// Takes what one read brought: the descriptors that `arrived` with bytes of `part`, and
    /// whether the system dropped some for want of room (`truncated`). On a refusal every
    /// descriptor of the frame, those just arrived and the one held, is dropped before this
    /// returns.
    pub fn take(&mut self, part: Part, arrived: Vec<T>, truncated: bool) -> Result<(), Refused> {
        let refused = if truncated {
            Some(Refused::Truncated)
        } else if arrived.is_empty() {
            None
        } else if part == Part::Payload {
            Some(Refused::PastHeader)
        } else if self.held.len() + arrived.len() > MAX_FRAME_FDS {
            Some(Refused::TooMany)
        } else {
            None
        };
        match refused {
            Some(r) => {
                drop(arrived);
                self.held.clear();
                Err(r)
            }
            None => {
                self.held.extend(arrived);
                Ok(())
            }
        }
    }

    /// The frame is whole: the descriptor it carried, if any.
    pub fn finish(mut self) -> Option<T> {
        self.held.pop()
    }

    /// How many are held for the frame being read.
    #[cfg(test)]
    pub fn held(&self) -> usize {
        self.held.len()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use super::*;

    /// A descriptor that counts itself closed when dropped.
    struct Fd(Arc<AtomicUsize>);

    impl Drop for Fd {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn fds(n: usize, closed: &Arc<AtomicUsize>) -> Vec<Fd> {
        (0..n).map(|_| Fd(closed.clone())).collect()
    }

    #[test]
    fn a_frame_carries_one_descriptor_with_its_header() {
        let closed = Arc::new(AtomicUsize::new(0));
        // With its first bytes, or with a later piece of a header that arrived in pieces.
        for pieces_before in [0, 2] {
            let mut frame = FrameFds::default();
            for _ in 0..pieces_before {
                frame.take(Part::Header, Vec::new(), false).unwrap();
            }
            frame.take(Part::Header, fds(1, &closed), false).unwrap();
            assert_eq!(frame.held(), 1);
            // Any number of reads without one may follow, of the header and of the payload.
            frame.take(Part::Header, Vec::new(), false).unwrap();
            for _ in 0..100 {
                frame.take(Part::Payload, Vec::new(), false).unwrap();
            }
            assert_eq!(closed.load(Ordering::SeqCst), 0);
            let fd = frame.finish().expect("handed on with the frame");
            assert_eq!(closed.load(Ordering::SeqCst), 0, "still open");
            drop(fd);
            assert_eq!(closed.swap(0, Ordering::SeqCst), 1);
        }
        // A frame without one.
        let mut frame = FrameFds::<Fd>::default();
        frame.take(Part::Header, Vec::new(), false).unwrap();
        frame.take(Part::Payload, Vec::new(), false).unwrap();
        assert!(frame.finish().is_none());
    }

    /// The read that brings a second descriptor ends the frame, and both are closed by the time
    /// it is refused: whether they came on one message or on two.
    #[test]
    fn a_second_descriptor_ends_the_frame_and_closes_both() {
        let closed = Arc::new(AtomicUsize::new(0));
        let mut frame = FrameFds::default();
        assert_eq!(
            frame.take(Part::Header, fds(2, &closed), false),
            Err(Refused::TooMany)
        );
        assert_eq!(closed.swap(0, Ordering::SeqCst), 2);
        assert_eq!(frame.held(), 0);

        let mut frame = FrameFds::default();
        frame.take(Part::Header, fds(1, &closed), false).unwrap();
        assert_eq!(
            frame.take(Part::Header, fds(1, &closed), false),
            Err(Refused::TooMany)
        );
        assert_eq!(closed.load(Ordering::SeqCst), 2);
        assert_eq!(frame.held(), 0);
    }

    /// The attack this is for: a header (with or without its one descriptor), then payload bytes
    /// one at a time with 28 descriptors each, never finished. The first of those reads ends the
    /// frame; nothing is held after it, so nothing is ever read after it either.
    #[test]
    fn descriptors_on_payload_bytes_end_the_frame_at_the_first_of_them() {
        for with_header_fd in [false, true] {
            let closed = Arc::new(AtomicUsize::new(0));
            let mut frame = FrameFds::default();
            frame
                .take(
                    Part::Header,
                    fds(usize::from(with_header_fd), &closed),
                    false,
                )
                .unwrap();
            frame.take(Part::Payload, Vec::new(), false).unwrap();
            assert_eq!(
                frame.take(Part::Payload, fds(28, &closed), false),
                Err(Refused::PastHeader)
            );
            assert_eq!(
                closed.load(Ordering::SeqCst),
                28 + usize::from(with_header_fd),
                "the header's own goes with them"
            );
            assert_eq!(frame.held(), 0);
        }
    }

    /// Ancillary data the system truncated (more descriptors than the reader has room for): what
    /// did arrive is closed, with what was held, in either part of the frame.
    #[test]
    fn truncated_ancillary_data_ends_the_frame_and_closes_what_arrived() {
        for part in [Part::Header, Part::Payload] {
            let closed = Arc::new(AtomicUsize::new(0));
            let mut frame = FrameFds::default();
            if part == Part::Payload {
                frame.take(Part::Header, fds(1, &closed), false).unwrap();
            }
            assert_eq!(
                frame.take(part, fds(28, &closed), true),
                Err(Refused::Truncated)
            );
            let held_before = usize::from(part == Part::Payload);
            assert_eq!(closed.load(Ordering::SeqCst), 28 + held_before);
            // Truncated with nothing delivered is refused as well.
            assert_eq!(
                FrameFds::<Fd>::default().take(part, Vec::new(), true),
                Err(Refused::Truncated)
            );
        }
    }

    /// A frame given up for its time (its reader drops what it read of it) closes the descriptor
    /// its header brought.
    #[test]
    fn an_abandoned_frame_closes_its_descriptor() {
        let closed = Arc::new(AtomicUsize::new(0));
        let mut frame = FrameFds::default();
        frame.take(Part::Header, fds(1, &closed), false).unwrap();
        frame.take(Part::Payload, Vec::new(), false).unwrap();
        drop(frame);
        assert_eq!(closed.load(Ordering::SeqCst), 1);
    }

    /// How each refusal reaches a reader's caller, and that only these are told from a channel
    /// that failed or closed.
    #[test]
    fn refusals_are_reported_as_what_they_are() {
        assert!(matches!(
            FrameError::from(Refused::TooMany),
            FrameError::Malformed
        ));
        assert!(matches!(
            FrameError::from(Refused::PastHeader),
            FrameError::Malformed
        ));
        for (r, kind) in [
            (Refused::Truncated, io::ErrorKind::InvalidData),
            (Refused::Unfinished, io::ErrorKind::TimedOut),
        ] {
            let FrameError::Io(e) = FrameError::from(r) else {
                panic!("{r:?} is an I/O error");
            };
            assert_eq!(e.kind(), kind);
            assert_eq!(refusal(&e), Some(r));
        }
        assert_eq!(
            Refused::Unfinished.to_string(),
            "a frame left unfinished for 30 s"
        );
        // A closed or failed channel is not a refusal, whatever its kind.
        assert_eq!(refusal(&io::ErrorKind::UnexpectedEof.into()), None);
        assert_eq!(refusal(&io::ErrorKind::TimedOut.into()), None);
        assert_eq!(
            refusal(&io::Error::new(
                io::ErrorKind::InvalidData,
                "ancillary data truncated"
            )),
            None
        );
        // The frame's time is longer than a writer's for one frame.
        assert!(FRAME_TIMEOUT > Duration::from_secs(10));
        assert_eq!(MAX_FRAME_FDS, 1);
    }
}
