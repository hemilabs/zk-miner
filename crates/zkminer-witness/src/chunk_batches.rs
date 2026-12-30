//! How the two `hemi-code` readers batch their chunk reads (plan §13.4): the miner's ELF reader
//! (`zkminer_chain::hemi_code`) and the witness broker's builder reader. Both send `eth_getCode`
//! reads to the operator's artifact endpoint in JSON-RPC batches and learn from its refusals what
//! size of batch it takes; the rules for that live here, so that both follow the same ones.
//!
//! - **A floor under each batch answer's cap** ([`MIN_BATCH_CAP`]). An answer is capped at what
//!   the manifest's length leaves for its batch, and at least this much, so that an endpoint's
//!   error answer to a batch of a few short chunks (a rate limiter's single error object, with
//!   HTTP 200) is read and parsed as the error it is, not cut off and taken for chunks longer than
//!   the manifest declares.
//! - **The endpoint's batch limit** ([`BatchLimit`]). A batch the endpoint refuses (an HTTP 4xx
//!   other than 408 and 429; free plans answer so above a few requests) is sent again in halves,
//!   down to single reads. Only a smaller batch the endpoint then serves lowers the size later reads
//!   start at: a refusal of every size (a refused key, quota or payment, a misrouted gateway) says
//!   nothing about batches and leaves the limit as it was. A lowered limit goes back to the largest
//!   batch after [`BATCH_LIMIT_RECOVERY`], and the next read finds the endpoint's limit again in a
//!   few refused requests.

use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The least a batch answer's cap may be (see the module doc): a few chunks of a few bytes would
/// otherwise have a cap under a provider's JSON-RPC error answer, and that answer would read as
/// chunks longer than declared.
pub const MIN_BATCH_CAP: u64 = 16 << 10;

/// How long a lowered batch limit holds before larger batches are tried again ([`BatchLimit`]).
pub const BATCH_LIMIT_RECOVERY: Duration = Duration::from_secs(3600);

/// The most chunk reads one JSON-RPC batch to an artifact endpoint carries: the largest batch
/// until the endpoint refused one and then served a smaller one, then that smaller size, for
/// [`BATCH_LIMIT_RECOVERY`] after it was last lowered or confirmed (see the module doc).
#[derive(Debug)]
pub struct BatchLimit {
    max: usize,
    /// The limit, and since when it has been below `max`.
    state: Mutex<(usize, Option<Instant>)>,
}

impl BatchLimit {
    /// A limit of `max` reads a batch (at least 1).
    pub const fn new(max: usize) -> Self {
        let max = if max == 0 { 1 } else { max };
        BatchLimit {
            max,
            state: Mutex::new((max, None)),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, (usize, Option<Instant>)> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The limit at `now`: back at the largest batch once [`BATCH_LIMIT_RECOVERY`] has passed
    /// since it was lowered.
    pub fn get(&self, now: Instant) -> usize {
        let mut s = self.state();
        if let (_, Some(since)) = *s {
            if now.saturating_duration_since(since) >= BATCH_LIMIT_RECOVERY {
                *s = (self.max, None);
            }
        }
        s.0
    }

    /// A read whose larger batch the endpoint refused was then served a batch at `size` (the
    /// halved size; the last chunks of a manifest may have made the batch itself smaller): later
    /// reads start at `size` (at least 1). Never raises the limit; the same size again confirms
    /// it, from `now`.
    pub fn lower_to(&self, size: usize, now: Instant) {
        let size = size.clamp(1, self.max);
        let mut s = self.state();
        if size < self.max && size <= s.0 {
            *s = (size, Some(now));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The limit starts at the largest batch, is lowered only to a smaller size, and is back at
    /// the largest one an hour after it was last lowered or confirmed.
    #[test]
    fn a_lowered_limit_holds_for_an_hour() {
        let t0 = Instant::now();
        let l = BatchLimit::new(256);
        assert_eq!(l.get(t0), 256);
        l.lower_to(2, t0);
        assert_eq!(l.get(t0), 2);
        // A larger size than the limit does not raise it; 0 is 1.
        l.lower_to(64, t0);
        assert_eq!(l.get(t0), 2);
        let almost = t0 + BATCH_LIMIT_RECOVERY - Duration::from_secs(1);
        assert_eq!(l.get(almost), 2);
        assert_eq!(
            l.get(t0 + BATCH_LIMIT_RECOVERY),
            256,
            "larger batches are tried again"
        );
        // Confirmed (the same size served again after a refusal): the hour runs from then.
        let l = BatchLimit::new(256);
        l.lower_to(8, t0);
        let t1 = t0 + Duration::from_secs(1800);
        l.lower_to(8, t1);
        assert_eq!(l.get(t0 + BATCH_LIMIT_RECOVERY), 8);
        assert_eq!(l.get(t1 + BATCH_LIMIT_RECOVERY), 256);
        let l = BatchLimit::new(256);
        l.lower_to(0, t0);
        assert_eq!(l.get(t0), 1);
        // The largest batch is no lowering.
        let l = BatchLimit::new(4);
        l.lower_to(4, t0);
        assert_eq!(*l.state(), (4, None));
        assert_eq!(BatchLimit::new(0).get(t0), 1);
    }
}
