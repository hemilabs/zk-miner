//! What a recovery pass reads of the chain's history, and how much of it per pass.
//!
//! Recovery finds the locks this miner holds in two places: the job journal, and the chain's
//! `JobClaimed` events of the lookback window (for a lock the journal lost: a cleared journal, one
//! this build could not load, a claim made from another machine). A start used to read the whole
//! window first: every job the miner claimed in 15 days, each one's state read in batches of 25 and
//! the journal rewritten once for each, before the first lock the journal already named was driven.
//! On a busy history that took longer than the restart allowance of a lock kept across the restart,
//! which was then past its release window, and slashed.
//!
//! Now a start with locks in its journal reads none of the window before its pass has decided
//! them ([`journal_first`]), and the brain drives them as soon as that pass returns. The passes
//! that follow read the window newest first (a lock still held is among the recent claims), a
//! bounded part per pass ([`BACKLOG_SLICES_PER_PASS`], [`BACKLOG_IDS_PER_PASS`]), until all of it
//! is read; a pass with more to read asks for the next one soon. And a job that turns out settled
//! costs a journal write only when the journal had an entry for it, one write for all of a pass's
//! ([`forget`]).

use std::collections::{HashSet, VecDeque};

use alloy::primitives::B256;
use zkminer_chain::stake_logs::{chunk_count, ScanProgress, LOG_CHUNK};

/// Parts of the window (one `getLogs` request each) a pass reads at most.
pub(super) const BACKLOG_SLICES_PER_PASS: usize = 4;

/// Jobs found in the window whose state a pass reads at most: one batched request per 25, so about
/// 5 s of the default request rate.
pub(super) const BACKLOG_IDS_PER_PASS: usize = 500;

/// The part of the lookback window not read yet: `floor..=top`, read from `top` down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ScanBacklog {
    /// The window's first block.
    floor: u64,
    /// The newest block not read yet.
    top: u64,
    /// The window's last block (the head at the start), for the progress lines.
    head: u64,
}

impl ScanBacklog {
    /// The next part to read, `(from, to)`: the newest [`LOG_CHUNK`] + 1 blocks left, which is one
    /// `getLogs` request.
    pub(super) fn slice(&self) -> (u64, u64) {
        (self.top.saturating_sub(LOG_CHUNK).max(self.floor), self.top)
    }

    /// What is left once [`Self::slice`] is read; `None` when that was the last part.
    pub(super) fn after_slice(self) -> Option<Self> {
        let (from, _) = self.slice();
        (from > self.floor).then(|| Self {
            top: from - 1,
            ..self
        })
    }

    /// How far the window's reading has got, as the log's progress lines count it.
    pub(super) fn progress(&self) -> ScanProgress {
        let chunks = chunk_count(self.floor, self.head);
        ScanProgress {
            from: self.floor,
            to: self.head,
            chunks_done: chunks.saturating_sub(chunk_count(self.floor, self.top)),
            chunks,
        }
    }
}

/// Incremental discovery of the locks we hold. Every pass scans the blocks since `cursor` and
/// re-reads only `known` (ids last seen locked to us, or whose claim may still be pending) plus the
/// journal, and reads a bounded part of what is left of the window from before the start
/// (`backlog`, `unread`): a pass costs O(locks held) plus that part, never O(every job claimed in
/// the window).
#[derive(Debug)]
pub(super) struct RecoveryScan {
    pub(super) cursor: u64,
    pub(super) known: HashSet<B256>,
    /// The part of the lookback window not read yet; `None` once all of it is.
    pub(super) backlog: Option<ScanBacklog>,
    /// Jobs this miner locked in the part read so far whose state no pass has read yet.
    pub(super) unread: VecDeque<B256>,
    /// The head when this run started: claims in later blocks were made while it ran.
    pub(super) start_head: u64,
    /// Jobs whose claim is in a block after [`Self::start_head`]: every one this miner made then has
    /// a journal entry from before its send, so one with none was claimed by another miner.
    pub(super) since_start: HashSet<B256>,
}

impl RecoveryScan {
    /// A start's scan state, with the chain at `head` and the window beginning at `floor`: nothing
    /// is read yet. The blocks after `head` are the incremental scan's from the next pass on, and
    /// `floor..=head` is read newest first by the passes that follow.
    pub(super) fn at_start(floor: u64, head: u64) -> Self {
        Self {
            cursor: head,
            known: HashSet::new(),
            backlog: Some(ScanBacklog {
                floor: floor.min(head),
                top: head,
                head,
            }),
            unread: VecDeque::new(),
            start_head: head,
            since_start: HashSet::new(),
        }
    }

    /// The incremental scan's range `from..=to` split at the start head: the part at or before it
    /// (`None` when there is none) and the part after it (`None` likewise).
    pub(super) fn split_at_start(&self, from: u64, to: u64) -> [Option<(u64, u64)>; 2] {
        let before = (from <= self.start_head).then(|| (from, to.min(self.start_head)));
        let after = (to > self.start_head).then(|| (from.max(self.start_head + 1), to));
        [before, after]
    }

    /// Note the jobs a part of the window held (`ids`, in the order of their claims), and that the
    /// part is read. Newest first within the part too, as the parts are read: a lock still held is
    /// among the recent claims, and a pass takes only the first [`BACKLOG_IDS_PER_PASS`].
    pub(super) fn note_slice(&mut self, ids: Vec<B256>) {
        let known = &self.known;
        self.unread
            .extend(ids.into_iter().rev().filter(|id| !known.contains(id)));
        self.backlog = self.backlog.and_then(ScanBacklog::after_slice);
    }

    /// Hand this pass its share of the jobs found in the window ([`BACKLOG_IDS_PER_PASS`] at most,
    /// in the order found): they join `known`, which the pass reads.
    pub(super) fn admit_unread(&mut self) -> usize {
        let take = self.unread.len().min(BACKLOG_IDS_PER_PASS);
        self.known.extend(self.unread.drain(..take));
        take
    }

    /// Whether the whole window is read and every job found in it has been handed to a pass: only
    /// then has recovery seen every lock this miner can hold.
    pub(super) fn window_read(&self) -> bool {
        self.backlog.is_none() && self.unread.is_empty()
    }

    /// What is left of the window, for the dashboard's status bar; `None` when nothing is.
    pub(super) fn left_line(&self) -> Option<String> {
        match (&self.backlog, self.unread.len()) {
            (Some(b), _) => Some(format!(
                "Recovering locks: blocks {}..{} still to read",
                b.floor, b.top
            )),
            (None, 0) => None,
            (None, n) => Some(format!(
                "Recovering locks: {n} earlier claim(s) still to check"
            )),
        }
    }
}

/// Whether a pass leaves the window alone: a start's (it has no `scan` state yet) whose journal
/// names locks (`journal_locks` of them). Those are decided first and driven as soon as the pass
/// returns. With none there is nothing to put first, and a start reads its first part at once: a
/// lock the journal lost is then found before the first claim, as it always was.
pub(super) fn journal_first(scan: Option<&RecoveryScan>, journal_locks: usize) -> bool {
    scan.is_none() && journal_locks > 0
}

/// Drop `ids` from the journal: one save for all of them, and none when it held none of them. A
/// recovery pass looks at every job this miner claimed in the part of the window it reads, and
/// almost none of those has an entry.
pub(super) fn forget(journal: &super::SharedJournal, ids: &[B256]) {
    let mut j = journal.lock().unwrap_or_else(|p| p.into_inner());
    let before = j.entries.len();
    for id in ids {
        j.remove(*id);
    }
    if j.entries.len() != before {
        super::save_journal_or_warn(&j);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Within a part of the window the newest claims are handed to a pass first.
    #[test]
    fn within_a_part_the_newest_claims_go_first() {
        let mut scan = RecoveryScan::at_start(1_000, 5_000);
        let ids: Vec<B256> = (1..=3u8).map(B256::repeat_byte).collect();
        scan.note_slice(ids.clone());
        assert_eq!(
            scan.unread.iter().copied().collect::<Vec<_>>(),
            ids.into_iter().rev().collect::<Vec<_>>()
        );
    }

    /// The incremental scan is read in two parts around the start head, so that a claim made while
    /// this run ran is told from an earlier one.
    #[test]
    fn the_incremental_scan_splits_at_the_start_head() {
        let scan = RecoveryScan::at_start(1_000, 5_000);
        assert_eq!(
            scan.split_at_start(4_937, 5_100),
            [Some((4_937, 5_000)), Some((5_001, 5_100))]
        );
        assert_eq!(
            scan.split_at_start(5_001, 5_100),
            [None, Some((5_001, 5_100))]
        );
        assert_eq!(
            scan.split_at_start(4_900, 5_000),
            [Some((4_900, 5_000)), None]
        );
    }

    /// A start whose journal names locks decides them before it reads any of the window; one with
    /// none, and every later pass, reads its part of it.
    #[test]
    fn a_start_scans_nothing_before_the_journals_own_locks() {
        assert!(journal_first(None, 3));
        assert!(!journal_first(None, 0), "nothing to put first");
        let scan = RecoveryScan::at_start(1_000, 109_150);
        assert!(!journal_first(Some(&scan), 3), "a later pass");
        // And a start has read nothing: the whole window is left, newest block first.
        assert!(scan.known.is_empty() && scan.unread.is_empty());
        assert_eq!(
            scan.cursor, 109_150,
            "later blocks are the incremental scan's"
        );
        assert!(!scan.window_read());
        assert_eq!(
            scan.left_line().as_deref(),
            Some("Recovering locks: blocks 1000..109150 still to read")
        );
        let p = scan.backlog.expect("the window is left").progress();
        assert_eq!((p.from, p.to, p.chunks_done), (1_000, 109_150, 0));
    }

    /// The window is read newest first, in parts of one request each that cover it exactly once.
    #[test]
    fn the_window_is_read_newest_first_in_parts() {
        let (floor, head) = (7_226_094u64, 7_334_243u64);
        let mut backlog = RecoveryScan::at_start(floor, head).backlog;
        let chunks = chunk_count(floor, head);
        let mut next_top = head;
        let mut parts = 0u64;
        while let Some(b) = backlog {
            assert_eq!(b.progress().chunks_done, parts);
            let (from, to) = b.slice();
            assert_eq!(to, next_top, "each part ends where the last began");
            assert!(from >= floor && from <= to);
            assert!(to - from <= LOG_CHUNK, "one request");
            parts += 1;
            backlog = b.after_slice();
            if backlog.is_some() {
                next_top = from - 1;
            } else {
                assert_eq!(from, floor, "the last part reaches the window's start");
            }
        }
        assert_eq!(parts, chunks);
        // A window of one block, and a floor past the head, are one part.
        for floor in [50, 60] {
            let b = RecoveryScan::at_start(floor, 50).backlog.unwrap();
            assert_eq!(b.slice(), (50, 50));
            assert_eq!(b.after_slice(), None);
        }
    }

    /// A pass takes a bounded share of the jobs found, in the order found, and the window counts as
    /// read only once every part is read and every job handed over.
    #[test]
    fn a_pass_reads_a_bounded_share_of_the_jobs_found() {
        let id = |n: usize| B256::left_padding_from(&(n as u64).to_be_bytes());
        let mut scan = RecoveryScan::at_start(0, 5);
        scan.known.insert(id(0));
        // One part, holding more jobs than a pass takes; one of them is known already.
        scan.note_slice((0..2 * BACKLOG_IDS_PER_PASS + 10).map(id).collect());
        assert_eq!(scan.backlog, None, "the only part is read");
        assert_eq!(scan.unread.len(), 2 * BACKLOG_IDS_PER_PASS + 9);
        assert!(!scan.window_read(), "its jobs are not checked yet");
        assert_eq!(scan.admit_unread(), BACKLOG_IDS_PER_PASS);
        assert_eq!(scan.known.len(), BACKLOG_IDS_PER_PASS + 1);
        // Newest first: the last claims of the part are the first a pass reads.
        assert!(scan.known.contains(&id(2 * BACKLOG_IDS_PER_PASS + 9)));
        assert!(scan.known.contains(&id(BACKLOG_IDS_PER_PASS + 10)));
        assert!(!scan.known.contains(&id(BACKLOG_IDS_PER_PASS + 9)));
        assert_eq!(
            scan.left_line(),
            Some(format!(
                "Recovering locks: {} earlier claim(s) still to check",
                BACKLOG_IDS_PER_PASS + 9
            ))
        );
        assert_eq!(scan.admit_unread(), BACKLOG_IDS_PER_PASS);
        assert_eq!(scan.admit_unread(), 9);
        assert!(scan.window_read());
        assert_eq!(scan.left_line(), None);
        assert_eq!(scan.admit_unread(), 0);
    }

    /// Jobs that turn out settled cost one journal save for all of them, and none when the journal
    /// had no entry for any (the case for nearly every job of the window).
    #[test]
    fn settled_jobs_cost_one_journal_save_and_none_without_an_entry() {
        use std::sync::atomic::Ordering;
        let _serial = super::super::tests::JOURNAL_SAVE_TESTS
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                super::super::TEST_JOURNAL_SAVES.set(None);
                super::super::JOURNAL_SAVE_FAILED.store(false, Ordering::SeqCst);
            }
        }
        let _reset = Reset;
        let failed = || super::super::JOURNAL_SAVE_FAILED.load(Ordering::SeqCst);
        let (held, other, gone) = (
            B256::repeat_byte(1),
            B256::repeat_byte(2),
            B256::repeat_byte(3),
        );
        let journal: super::super::SharedJournal = Default::default();
        {
            let mut j = journal.lock().unwrap();
            j.mark_claimed(held, None, 1_000);
            j.mark_claimed(other, None, 2_000);
        }
        // Every save fails from here on, so a save shows.
        super::super::TEST_JOURNAL_SAVES.set(Some(false));
        super::super::JOURNAL_SAVE_FAILED.store(false, Ordering::SeqCst);
        forget(&journal, &[gone, B256::repeat_byte(4)]);
        assert!(!failed(), "no entry dropped: nothing was saved");
        assert_eq!(journal.lock().unwrap().entries.len(), 2);
        forget(&journal, &[gone, held, other]);
        assert!(failed(), "entries dropped: saved");
        assert!(journal.lock().unwrap().entries.is_empty());
    }
    /// An entry recovery drops past its recorded cutoff counts as a lock lost (which stops claims
    /// until `zkminer resume-claims`) only when it was this prover's lock on this router: not when
    /// the router has no such job (another deployment's entry), and not when this run took the
    /// entry over from another address, until a claim of its own is confirmed on the job.
    #[test]
    fn only_a_lock_of_this_prover_on_this_router_ends_as_lost() {
        use alloy::primitives::Address;
        use zkminer_tui::state::MinerJobStatus;
        let us = Address::repeat_byte(0x11);
        let requester = Address::repeat_byte(0x22);
        let (ours, elsewhere, theirs) = (
            B256::repeat_byte(0xb1),
            B256::repeat_byte(0xb2),
            B256::repeat_byte(0xb3),
        );
        let journal: super::super::SharedJournal = Default::default();
        {
            let mut j = journal.lock().unwrap();
            for id in [ours, elsewhere, theirs] {
                // Held, with a cutoff long past.
                j.mark_claimed(id, None, 1);
            }
        }
        // (caller, status, prover) of a job reopened after its lock ended.
        let reopened = (requester, 0u8, Address::ZERO);
        let end = |id, view| super::super::recovered_lock_end(&journal, id, view, us);
        assert!(matches!(
            end(ours, reopened),
            Some(MinerJobStatus::EndedPastDeadline)
        ));
        // The router has no such job: an entry of another deployment.
        assert!(end(elsewhere, (Address::ZERO, 0, Address::ZERO)).is_none());
        // Taken over from the previous owner at this start: not this prover's lock...
        crate::journal::set_taken_over([theirs]);
        assert!(end(theirs, reopened).is_none());
        assert!(super::super::lock_end(&journal, theirs, None, us).is_none());
        // ...until a claim of this run's own is confirmed on the job.
        journal.lock().unwrap().mark_claimed(theirs, None, 1);
        assert!(!crate::journal::taken_over(theirs));
        assert!(matches!(
            end(theirs, reopened),
            Some(MinerJobStatus::EndedPastDeadline)
        ));
    }
}
