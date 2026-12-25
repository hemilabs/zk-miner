//! Persistent job journal for restart recovery.
//!
//! Records every job we have claimed on-chain, along with the claim tx hash and
//! its current lifecycle state. On restart the brain reads this journal,
//! queries the on-chain state for each entry, and either resumes (re-fulfills,
//! releases before deadline) or garbage-collects entries whose on-chain state
//! has moved past our control (already released by a keeper, fulfilled, etc.).
//!
//! Writes are atomic (tmp + rename) so a crash mid-write cannot leave an
//! unparseable journal.
//!
//! # Format versions
//!
//! - **1**: the original format, with no `format_version` field (a file without one is version 1).
//! - **2** ([`JOURNAL_FORMAT_VERSION`]): adds `format_version` and, per entry, `witness`: the
//!   retention-store bundle a witness-construction lock is proven from (plan §15.2). Version 1 files
//!   load unchanged; they are written back as version 2.
//!
//! Loading never silently drops anything: an entry that does not parse is kept verbatim (and written
//! back) and reported with a `PAGE: JOURNAL-ENTRY-UNREADABLE`, until an authoritative read shows its
//! job terminal ([`JobJournal::drop_unparsed`]); a file that does not parse at all is moved aside,
//! never overwritten, with a `PAGE: JOURNAL-CORRUPT`; a file from a NEWER format, or one that cannot
//! be read, is an error ([`JobJournal::load_checked`]): an older build must not rewrite a newer
//! build's record of the locks it holds. The miner then starts in held-locks-only mode with this
//! run's journal written beside the file ([`JobJournal::write_aside`]), never over it: refusing to
//! start would leave every lock it holds undriven until slashed, while the chain scan (and the
//! retention store, for witness locks) still finds each of them. The journal is not the
//! authoritative index of witness locks (the retention store's pins are).
//!
//! The version is read before anything else, so a newer format is refused whatever its shape. A
//! journal is missing only when nothing is at its path and its folder is there ([`absent`]):
//! through a junction or link whose target is gone it is out of reach, and treated as unreadable.
//! The reports (`zkminer stop`, a forced exit, `doctor`, `status`) read the side file a run that
//! could not load the journal writes, and never take a journal that cannot be used for an empty
//! one ([`JobJournal::report`]).
//!
//! A field or top-level key a later build adds, and this one does not read, is kept as read and
//! written back at every save (`extra`): a later build's new field survives a rollback to this one.
//! (Not inside `witness`, whose few fields name a store record.)

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use alloy::primitives::{Address, B256};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// The format this build writes (see the module docs).
pub const JOURNAL_FORMAT_VERSION: u32 = 2;

/// The format of a journal written before versions existed.
fn format_v1() -> u32 {
    1
}

/// Where this process writes the journal instead of the default path, once
/// [`JobJournal::write_aside`] set it.
static SAVE_PATH_OVERRIDE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// The retention-store bundle a witness lock is proven from: the store key and version. Recovery
/// does not depend on it (the store's pins are the authoritative index); it tells the journal's
/// readers, and an operator, that the lock is a witness lock and where its bundle is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessBundleRef {
    pub job_id: B256,
    pub descriptor_hash: B256,
    pub prover: Address,
    pub version: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JournalState {
    /// Claim tx has been sent but we haven't confirmed it landed.
    Claiming,
    /// Claim confirmed on-chain — we hold the lock.
    Claimed,
    /// Proof is currently being generated.
    Proving,
    /// Fulfillment tx has been sent.
    Fulfilling,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct JournalEntry {
    pub job_id: B256,
    /// Unix timestamp (seconds) when we first recorded this entry.
    pub claimed_at: i64,
    /// The claim tx hash (populated once the tx is broadcast).
    pub claim_tx: Option<B256>,
    /// The job's submitting tx (from the monitor), so a restart can rebuild the descriptor of a held
    /// lock with one tx read, without depending on a long log scan.
    pub submit_tx: Option<B256>,
    /// On-chain lock deadline (unix seconds) — a hint; authoritative value is
    /// always re-read from chain before acting.
    pub lock_deadline: u64,
    pub state: JournalState,
    /// A block at which the job was read Locked by us (0 = not seen yet). A read pinned at or after
    /// it that shows another prover proves our lock is gone; an unpinned one may come from a replica
    /// still showing the job's previous holder.
    pub lock_block: u64,
    /// The job's `reopenCount` when it read Locked by us. Every way a lock leaves its prover except a
    /// pause's grace release (which only the prover sends) bumps it, so a higher count on ANY read,
    /// pinned or not, proves our lock is gone.
    pub lock_reopens: Option<u8>,
    /// The risc0 segment sizes (po2) the job measured clean at before it was claimed, so a restart
    /// proves it on a card at one of them: a guest can tell the size it runs at. Empty for SP1, and
    /// in a breadcrumb written before sizes were recorded.
    pub measured_po2s: Vec<u8>,
    /// The `sys_rand` rule the risc0 sizes above were measured under, so a restart on a build with
    /// another rule can say that this lock's guest may now commit something else. `None` in a
    /// breadcrumb written before the rule was recorded.
    pub sys_rand_rule: Option<String>,
    /// The cycles the job measured at before it was claimed, and how long that execution took in
    /// seconds, so a restart still shows how far its proof is. `None` in a breadcrumb written before
    /// they were recorded.
    pub measured_cycles: Option<u64>,
    pub measured_execute_secs: Option<u64>,
    /// For a witness-construction lock, the bundle it is proven from (format 2). `None` for an
    /// inline job and in every format-1 entry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub witness: Option<WitnessBundleRef>,
    /// Proofs of this job that started and never ended: each start counts one, and the proof's end
    /// in the same run (proved, failed or stopped) takes it back, so what is left counts runs that
    /// ended in the middle of its proof (the miner killed or crashed). A guest that breaks out of
    /// its worker and ends the miner every time the job is proven again leaves one more each time,
    /// and the job is released at a limit rather than proven forever (`run::crash_loop_refusal`).
    /// Absent (0) in an entry written before it was recorded; an older build ignores it.
    #[serde(skip_serializing_if = "is_zero")]
    pub prove_starts: u8,
    /// The chain and router the lock was claimed through ([`set_deployment`]): a home pointed at
    /// another deployment keeps the entry for a miner of that one instead of taking it for a lock
    /// of its own ([`JobJournal::set_aside_other_deployments`]). `None` in an entry written before
    /// they were recorded; an older build ignores them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub router: Option<Address>,
    /// Fields of a later build this one does not read, written back as they were.
    #[serde(flatten)]
    pub extra: Unknown,
    /// The lock's finished proof (the worker's journal and seal), recorded once it passed the
    /// miner's checks and before its fulfil was sent: a restart fulfils with it instead of proving
    /// the job again. Not for a Keccak STARK id, whose stage records its own seal (`pq-seals`). An
    /// older build ignores it.
    #[serde(skip_serializing_if = "Option::is_none")]
    ///
    /// Kept as written and read only when used ([`JobJournal::recorded_proof`]): a `proof` of
    /// another shape (a later build's) neither drops the entry nor changes at a save.
    pub proof: Option<serde_json::Value>,
}

/// A lock's finished proof (see [`JournalEntry::proof`]), hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedProof {
    pub journal: String,
    pub seal: String,
}

/// Which transaction of a lock a recorded send is (see [`record_send`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordedKind {
    Fulfil,
    Release,
}

/// Fields (or top-level keys) a later build added that this one does not read: kept as read and
/// written back at every save, so a field a later build adds survives a rollback to this one.
pub type Unknown = BTreeMap<String, serde_json::Value>;
/// Where the last fulfil and the last release signed for each lock are kept, each written before
/// it is broadcast: a restart sends it again and re-bids from it at its nonce, and never lets the
/// nonce watchdog replace it. One small file per lock and kind beside the journal, not the journal
/// itself: the record is written while the key's other sends wait for this one, and rewriting the
/// whole journal there (every lock's entry, each lock's proof among them) would hold them all.
pub fn sends_dir() -> PathBuf {
    JobJournal::default_path().with_file_name("lock-sends")
}

fn send_path(dir: &Path, job: B256, kind: RecordedKind) -> PathBuf {
    let kind = match kind {
        RecordedKind::Fulfil => "fulfil",
        RecordedKind::Release => "release",
    };
    dir.join(format!("{job:x}.{kind}.tx"))
}

/// The chain id a signed transaction is for, if it decodes and names one.
fn chain_of(raw: &[u8]) -> Option<u64> {
    use alloy::consensus::Transaction as _;
    use alloy::eips::eip2718::Decodable2718 as _;
    alloy::consensus::TxEnvelope::decode_2718(&mut &raw[..])
        .ok()?
        .chain_id()
}

/// A record's body: the nonce (8 bytes, little-endian), then the signed transaction (EIP-2718).
fn read_send(path: &Path) -> Option<(u64, Vec<u8>)> {
    let b = std::fs::read(path).ok()?;
    let nonce = u64::from_le_bytes(b.get(..8)?.try_into().ok()?);
    (b.len() > 8).then(|| (nonce, b[8..].to_vec()))
}

/// Record (fsynced) the send of `kind` signed for `job` at `nonce`: the last of its kind replaces
/// the one before (a re-bid supersedes the bid it replaced). The same bytes again (a transaction
/// re-published as it is) write nothing: `Ok(false)`. Another lock's record at the same nonce is
/// removed: the nonce is this send's now (that lock's send was refused or given up, and the nonce
/// handed out again), and a restart must not send the old bytes over this one.
pub fn record_send(
    dir: &Path,
    job: B256,
    kind: RecordedKind,
    nonce: u64,
    raw: &[u8],
) -> Result<bool> {
    let path = send_path(dir, job, kind);
    let mut body = nonce.to_le_bytes().to_vec();
    body.extend_from_slice(raw);
    if std::fs::read(&path).is_ok_and(|b| b == body) {
        return Ok(false);
    }
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    zkminer_chain::pq_session::write_synced(&path, &body)?;
    // Only on the same chain: a lock set aside for a miner of another deployment counts its nonces
    // on its own chain.
    let own = format!("{job:x}.");
    let chain = chain_of(raw);
    if let Ok(list) = std::fs::read_dir(dir) {
        for f in list.flatten() {
            let name = f.file_name().to_string_lossy().into_owned();
            if name.ends_with(".tx")
                && !name.starts_with(&own)
                && read_send(&f.path()).is_some_and(|(n, other)| {
                    n == nonce
                        && (chain.is_none() || chain_of(&other).is_none_or(|c| Some(c) == chain))
                })
            {
                let _ = std::fs::remove_file(f.path());
            }
        }
    }
    Ok(true)
}

/// The send of `kind` recorded for `job` at `nonce` was refused outright and the node holds
/// nothing of it: its record goes (a record of the lock at another nonce stays).
pub fn withdraw_send(dir: &Path, job: B256, kind: RecordedKind, nonce: u64) {
    let path = send_path(dir, job, kind);
    if read_send(&path).is_some_and(|(n, _)| n == nonce) {
        let _ = std::fs::remove_file(path);
    }
}

/// Every recorded send of a lock `held` names that reads, `(job, kind, nonce, raw)`. Those of a lock
/// `kept` names (an entry set aside for a miner of another deployment) stay on disk for it and are
/// not returned; those of any other lock (one that ended) are removed: nothing is sent again for it.
pub fn recorded_sends(
    dir: &Path,
    held: impl Fn(B256) -> bool,
    kept: impl Fn(B256) -> bool,
) -> Vec<(B256, RecordedKind, u64, Vec<u8>)> {
    let mut out = Vec::new();
    let Ok(list) = std::fs::read_dir(dir) else {
        return out;
    };
    for f in list.flatten() {
        let path = f.path();
        let name = f.file_name().to_string_lossy().into_owned();
        let mut parts = name.split('.');
        let (Some(hex), Some(kind), Some("tx"), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let kind = match kind {
            "fulfil" => RecordedKind::Fulfil,
            "release" => RecordedKind::Release,
            _ => continue,
        };
        let Some(job) = (hex.len() == 64)
            .then(|| hex.parse::<B256>().ok())
            .flatten()
        else {
            continue;
        };
        if !held(job) {
            if !kept(job) {
                let _ = std::fs::remove_file(&path);
            }
            continue;
        }
        if let Some((nonce, raw)) = read_send(&path) {
            out.push((job, kind, nonce, raw));
        }
    }
    out.sort_by_key(|(_, _, n, _)| *n);
    out
}

fn is_zero(n: &u8) -> bool {
    *n == 0
}

impl Default for JournalEntry {
    fn default() -> Self {
        Self {
            job_id: B256::ZERO,
            claimed_at: 0,
            claim_tx: None,
            submit_tx: None,
            lock_deadline: 0,
            state: JournalState::Claiming,
            lock_block: 0,
            lock_reopens: None,
            measured_po2s: Vec::new(),
            sys_rand_rule: None,
            measured_cycles: None,
            measured_execute_secs: None,
            witness: None,
            prove_starts: 0,
            chain_id: None,
            router: None,
            extra: Unknown::new(),
            proof: None,
        }
    }
}

impl JournalEntry {
    /// The deployment it records ([`JournalEntry::chain_id`], [`JournalEntry::router`]), when both
    /// are.
    pub fn deployment(&self) -> Option<(u64, Address)> {
        self.chain_id.zip(self.router)
    }

    /// Whether its lock may still be driven at `now` (unix seconds): its recorded cutoff is ahead,
    /// or, not read yet, its claim intent is younger than the longest job window (7 days).
    pub fn live_at(&self, now: u64) -> bool {
        match self.lock_deadline {
            0 => (self.claimed_at.max(0) as u64).saturating_add(UNREAD_CUTOFF_SECS) > now,
            d => d > now,
        }
    }
}

/// How long a claim whose cutoff was never read may still be a lock: the longest job window.
const UNREAD_CUTOFF_SECS: u64 = 7 * 24 * 3600;

/// The chain and router of the deployment this process's miner claims through, stamped into every
/// entry it creates ([`JournalEntry::chain_id`]).
static DEPLOYMENT: std::sync::OnceLock<(u64, Address)> = std::sync::OnceLock::new();

/// Record `chain_id` and `router` as the deployment of every entry this process creates from now on
/// (once per process: a later call is ignored).
pub fn set_deployment(chain_id: u64, router: Address) {
    let _ = DEPLOYMENT.set((chain_id, router));
}

/// Give `e`, written before deployments were recorded, this process's deployment: a lock of ours
/// on it was just seen or confirmed through this deployment's router.
fn stamp_deployment(e: &mut JournalEntry) {
    stamp(e, DEPLOYMENT.get().copied());
}

/// [`stamp_deployment`] with `deployment`.
fn stamp(e: &mut JournalEntry, deployment: Option<(u64, Address)>) {
    if let (None, Some((chain_id, router))) = (e.deployment(), deployment) {
        e.chain_id = Some(chain_id);
        e.router = Some(router);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobJournal {
    /// The format the file was read in (1 when it has no such field); always written as
    /// [`JOURNAL_FORMAT_VERSION`].
    #[serde(default = "format_v1")]
    pub format_version: u32,
    #[serde(default)]
    pub entries: HashMap<B256, JournalEntry>,
    /// Entries that did not parse, by their key as written, kept verbatim and written back so that
    /// nothing is lost (an operator, or a newer build, can still read them).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unparsed: BTreeMap<String, serde_json::Value>,
    /// Jobs released because the miner kept ending in the middle of their proofs (JOB-CRASH-LOOP),
    /// by job id: not claimed again, nor their submitter's jobs of the same program for a while
    /// ([`Self::crash_loop_hold`]). Outlives the job's entry, which its release removes. An older
    /// build ignores it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub crash_looped: BTreeMap<B256, CrashLoopMark>,
    /// The address whose locks these are: the signer of the miner that last saved it
    /// ([`set_owner`]). `None` in a journal written before it was recorded (stamped at its next
    /// save). A miner started with another key refuses to take the journal over while it holds
    /// entries ([`JobJournal::key_changed_refusal`]). An older build ignores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prover: Option<Address>,
    /// Top-level keys of a later build this one does not read, written back as they were.
    #[serde(flatten)]
    pub extra: Unknown,
    /// Entries recorded for another deployment than this run's, taken out of `entries` at its start
    /// ([`Self::set_aside_other_deployments`]): nothing of this run drives, releases or drops them,
    /// and every save writes them back in `entries` as they were, for a miner of that deployment.
    #[serde(skip)]
    pub other_deployment: HashMap<B256, JournalEntry>,
    /// The machine whose miner wrote it (`run::machine::this_machine`), kept as first written: a
    /// copy of the home on another machine (a cloned VM or disk) keeps the stamp of the one it came
    /// from, and takes up no lock the journal does not record ([`Self::written_elsewhere`]), until a
    /// start with `--adopt` restamps it. `None` in a journal written before it was recorded, or where
    /// the machine cannot be told. An older build ignores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    /// The entries of a journal written on another machine, taken out of `entries` at the start
    /// ([`Self::set_aside_for_copy`]): this copy of the home neither drives nor releases them (the
    /// miner they came from may be proving them), and every save writes them back as they were,
    /// until they are taken back ([`Self::take_back_copy`]).
    #[serde(skip)]
    pub held_for_copy: HashMap<B256, JournalEntry>,
}

/// This machine, stamped into a journal that has no stamp yet ([`JobJournal::machine`]), and over
/// another machine's only when [`ADOPTING`].
static MACHINE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// The machine stamp a save writes: the one there, unless there is none or the run adopts
/// (`--adopt`), when it is `this` machine's.
fn stamp_machine(current: Option<String>, this: Option<&str>, adopting: bool) -> Option<String> {
    match (current, this) {
        (Some(m), Some(t)) if adopting && m != t => Some(t.to_string()),
        (None, Some(t)) => Some(t.to_string()),
        (current, _) => current,
    }
}

/// The run was started with `--adopt`: the operator says no other miner uses this key.
static ADOPTING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Record this machine (once per process) and whether this run adopts ([`MACHINE`], [`ADOPTING`]).
pub fn set_machine(machine: Option<String>, adopting: bool) {
    if let Some(m) = machine {
        let _ = MACHINE.set(m);
    }
    ADOPTING.store(adopting, std::sync::atomic::Ordering::SeqCst);
}

/// `--adopt` has done its part: the lookback window has been read once and what it held taken
/// up. From now on a lock this run did not record is judged as on any run.
pub fn adopt_done() {
    ADOPTING.store(false, std::sync::atomic::Ordering::SeqCst);
}

/// Whether this run was started with `--adopt`.
pub fn adopting() -> bool {
    ADOPTING.load(std::sync::atomic::Ordering::SeqCst)
}

/// The jobs this process wrote a claim intent for ([`JobJournal::record_claim_intent`]) or took up
/// as its own: a lock of one of them is this miner's even once its entry is gone (a replica behind
/// its release).
static CLAIMED_HERE: std::sync::Mutex<Option<std::collections::HashSet<B256>>> =
    std::sync::Mutex::new(None);

/// The most ids [`CLAIMED_HERE`] keeps (cleared when full: a missing id is then judged like a claim
/// of another miner only if it is also newer than this run, see `run`'s recovery).
const CLAIMED_HERE_MAX: usize = 100_000;

/// Note `job_id` as claimed (or taken up) by this process ([`CLAIMED_HERE`]).
pub fn note_claimed_here(job_id: B256) {
    let mut g = CLAIMED_HERE.lock().unwrap_or_else(|p| p.into_inner());
    let set = g.get_or_insert_with(Default::default);
    if set.len() >= CLAIMED_HERE_MAX {
        set.clear();
    }
    set.insert(job_id);
}

/// Whether this process claimed (or took up) `job_id` ([`note_claimed_here`]).
pub fn claimed_here(job_id: B256) -> bool {
    CLAIMED_HERE
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_ref()
        .is_some_and(|s| s.contains(&job_id))
}

/// The signer of this process's miner, stamped into every journal it saves ([`JobJournal::prover`]).
static OWNER: std::sync::OnceLock<Address> = std::sync::OnceLock::new();

/// The address this journal's locks belonged to before a key change the operator accepted
/// (`run --forget-foreign-locks`): recovery pages each lock still held by it.
static PREVIOUS_OWNER: std::sync::OnceLock<Address> = std::sync::OnceLock::new();

/// Record `address` as the owner of every journal this process saves from now on (once per
/// process: a later call is ignored).
pub fn set_owner(address: Address) {
    let _ = OWNER.set(address);
}

/// Record that the journal's locks belonged to `address` before a key change that was accepted.
pub fn set_previous_owner(address: Address) {
    let _ = PREVIOUS_OWNER.set(address);
}

/// See [`set_previous_owner`].
pub fn previous_owner() -> Option<Address> {
    PREVIOUS_OWNER.get().copied()
}

/// The jobs whose entries this run took over from the journal's previous owner, less those it has
/// claimed itself since ([`taken_over`]).
static TAKEN_OVER: std::sync::Mutex<Option<std::collections::HashSet<B256>>> =
    std::sync::Mutex::new(None);

/// Record the jobs (`entries`) the journal held when a key change was accepted: they were the
/// previous owner's locks.
pub fn set_taken_over(entries: impl IntoIterator<Item = B256>) {
    TAKEN_OVER
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get_or_insert_with(Default::default)
        .extend(entries);
}

/// Whether `job_id`'s entry was the previous owner's when this run took the journal over, with no
/// claim of this run's own confirmed on the job since ([`JobJournal::mark_claimed`]). Such an entry
/// was never this address's lock: however it ends, that is not a lock this prover lost.
pub fn taken_over(job_id: B256) -> bool {
    TAKEN_OVER
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_ref()
        .is_some_and(|t| t.contains(&job_id))
}

/// A read showed `job_id` locked by this address: whatever the journal held for it before a key
/// change, it is this prover's lock now ([`taken_over`] no longer says otherwise).
pub fn note_lock_ours(job_id: B256) {
    if let Some(t) = TAKEN_OVER
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_mut()
    {
        t.remove(&job_id);
    }
}

/// A job released as a crash loop ([`JobJournal::crash_looped`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashLoopMark {
    pub program_id: B256,
    pub submitter: Address,
    /// Unix seconds.
    pub at: i64,
    #[serde(flatten)]
    pub extra: Unknown,
}

/// How long a crash-looped job id is not claimed again (a job's window is at most 7 days).
pub const CRASH_LOOP_JOB_HOLD_SECS: i64 = 7 * 24 * 3600;

/// How long a crash-looped job's submitter is not claimed from for the same program.
pub const CRASH_LOOP_PAIR_HOLD_SECS: i64 = 24 * 3600;

/// How many crash-loop marks are kept at most: the oldest go first.
const CRASH_LOOP_MARKS_MAX: usize = 1000;

impl Default for JobJournal {
    fn default() -> Self {
        Self {
            format_version: JOURNAL_FORMAT_VERSION,
            entries: HashMap::new(),
            unparsed: BTreeMap::new(),
            crash_looped: BTreeMap::new(),
            prover: None,
            other_deployment: HashMap::new(),
            extra: Unknown::new(),
            machine: None,
            held_for_copy: HashMap::new(),
        }
    }
}

/// Whether nothing is at `path` and the folder that would hold it is there, or is itself missing
/// from a folder that is: reading a file that is not there is then a true "no file". Reading one
/// through a junction or link whose target is gone (a data folder moved to a volume not mounted yet),
/// or on a drive that is not there, is `NotFound` too, but that is a record out of reach, and a link
/// left in place of the file is not "no file" either.
pub(crate) fn absent(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => return false,
    }
    match path.parent() {
        Some(dir) if dir.as_os_str().is_empty() => true,
        Some(dir) => std::fs::metadata(dir).is_ok_and(|m| m.is_dir()) || absent(dir),
        // A root that is not there.
        None => false,
    }
}

/// The error of a read of `path` that failed with `e`, saying so when `NotFound` means a folder out
/// of reach rather than no file ([`absent`]).
fn out_of_reach(path: &Path, e: std::io::Error) -> std::io::Error {
    if e.kind() == std::io::ErrorKind::NotFound && !absent(path) {
        return std::io::Error::new(
            e.kind(),
            format!(
                "{e}: its folder is out of reach (a junction or link whose target is gone, or a \
                 drive that is not there)"
            ),
        );
    }
    e
}

/// The newest `<path>.aside-<stamp>` beside `path` ([`aside_path`]): the journal of the last run that
/// could not load `path`.
fn newest_side_file(path: &Path) -> Option<PathBuf> {
    let prefix = format!("{}.aside-", path.file_name()?.to_str()?);
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter_map(|e| {
            let stamp: i64 = e
                .file_name()
                .to_str()?
                .strip_prefix(&prefix)?
                .parse()
                .ok()?;
            Some((stamp, e.path()))
        })
        .max_by_key(|(stamp, _)| *stamp)
        .map(|(_, p)| p)
}

/// What the journal says is held, for a report ([`JobJournal::report`]).
#[derive(Debug, Default)]
pub struct HeldReport {
    /// The journal file looked at.
    pub path: PathBuf,
    /// The journal read: that file, or the side file of a run that could not load it; empty when
    /// neither could be read.
    pub journal: JobJournal,
    /// The side file read in place of the default one, if one was.
    pub side_file: Option<PathBuf>,
    /// Why the default file cannot be used (unreadable, newer, does not parse), if it cannot.
    pub unusable: Option<String>,
}

impl HeldReport {
    /// The recorded cutoff (unix seconds, 0 when not known) of each lock not past it at `now`: one
    /// per entry, and a 0 per entry kept as written (a lock this build cannot date).
    pub fn live(&self, now: u64) -> Vec<u64> {
        self.journal
            .iter()
            .filter(|e| e.lock_deadline == 0 || e.lock_deadline > now)
            .map(|e| e.lock_deadline)
            .chain(std::iter::repeat_n(0, self.journal.unparsed.len()))
            .collect()
    }

    /// What to say before any count when the default file cannot be used: why, and where the
    /// figures come from. A miner started on such a journal drives only the locks it finds on chain
    /// and in the retention store, claims nothing new, and writes its journal to a side file.
    pub fn caveat(&self) -> Option<String> {
        let why = self.unusable.as_ref()?;
        Some(match &self.side_file {
            Some(side) => format!(
                "The job journal {} cannot be used ({why}): the miner drives only the locks it \
                 holds and claims nothing new (held-locks-only), with its journal in the side file \
                 {}, which these figures are from.",
                self.path.display(),
                side.display()
            ),
            None => format!(
                "The job journal {} cannot be used ({why}), so the locks it records cannot be \
                 listed: locks may be held. A miner started on it drives only the locks it finds \
                 on chain and claims nothing new (held-locks-only); start it again soon, and read \
                 its log.",
                self.path.display()
            ),
        })
    }
}

/// `<path>.aside-<stamp>`: where a run that could not load `path` writes its journal.
fn aside_path(path: &Path, stamp: i64) -> PathBuf {
    let mut aside = path.as_os_str().to_owned();
    aside.push(format!(".aside-{stamp}"));
    PathBuf::from(aside)
}

/// Why a journal refused to load ([`JobJournal::load_checked`]).
#[derive(Debug)]
pub enum JournalLoadError {
    /// Written by a newer build (a later format): this build must not rewrite it.
    NewerFormat { path: PathBuf, found: u32 },
    /// The file exists but could not be read.
    Unreadable {
        path: PathBuf,
        error: std::io::Error,
    },
}

impl std::fmt::Display for JournalLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NewerFormat { path, found } => write!(
                f,
                "the job journal at {} is format {found}, newer than this build's \
                 {JOURNAL_FORMAT_VERSION}: a newer zkminer wrote it (perhaps holding witness locks this \
                 build cannot prove). Run that release, or move the file aside after settling its locks",
                path.display()
            ),
            Self::Unreadable { path, error } => {
                write!(f, "the job journal at {} cannot be read: {error}", path.display())
            }
        }
    }
}

impl std::error::Error for JournalLoadError {}

/// What a load found, besides the journal.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LoadReport {
    /// The file did not parse and was moved here (never overwritten).
    pub moved_aside: Option<PathBuf>,
    /// Keys of entries that did not parse (kept in [`JobJournal::unparsed`]).
    pub unparsed: Vec<String>,
}

/// Parses journal text. `Err` with the parse error when the text is not a journal at all; an entry
/// that does not parse lands in `unparsed`. A newer format is told by its version alone, read
/// before anything else (a later format may change the shape too): it comes back with nothing else
/// read, and the caller refuses it.
fn parse_journal(content: &str) -> std::result::Result<(JobJournal, Vec<String>), String> {
    let v: serde_json::Value = serde_json::from_str(content).map_err(|e| e.to_string())?;
    let obj = v.as_object().ok_or("not a JSON object")?;
    let format_version = match obj.get("format_version") {
        None => format_v1(),
        Some(f) => f
            .as_u64()
            .map(|f| u32::try_from(f).unwrap_or(u32::MAX))
            .ok_or("format_version is not a number")?,
    };
    let mut j = JobJournal {
        format_version,
        ..JobJournal::default()
    };
    if format_version > JOURNAL_FORMAT_VERSION {
        return Ok((j, Vec::new()));
    }
    match obj.get("entries") {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::Object(entries)) => {
            for (k, e) in entries {
                let parsed = k
                    .parse::<B256>()
                    .ok()
                    .zip(serde_json::from_value::<JournalEntry>(e.clone()).ok());
                match parsed {
                    Some((id, e)) => {
                        j.entries.insert(id, e);
                    }
                    None => {
                        j.unparsed.insert(k.clone(), e.clone());
                    }
                }
            }
        }
        Some(_) => return Err("entries is not an object".into()),
    }
    // Entries an earlier load could not parse stay with the file.
    if let Some(serde_json::Value::Object(u)) = obj.get("unparsed") {
        for (k, e) in u {
            j.unparsed.entry(k.clone()).or_insert_with(|| e.clone());
        }
    }
    // A mark that does not parse is dropped: it only holds claims back.
    if let Some(serde_json::Value::Object(marks)) = obj.get("crash_looped") {
        for (k, m) in marks {
            if let (Ok(id), Ok(m)) = (
                k.parse::<B256>(),
                serde_json::from_value::<CrashLoopMark>(m.clone()),
            ) {
                j.crash_looped.insert(id, m);
            }
        }
    }
    // An owner that does not parse is as none: the journal is stamped again at its next save.
    for (k, v) in obj {
        if ![
            "format_version",
            "entries",
            "unparsed",
            "crash_looped",
            "prover",
            "machine",
        ]
        .contains(&k.as_str())
        {
            j.extra.insert(k.clone(), v.clone());
        }
    }
    j.prover = obj
        .get("prover")
        .and_then(|p| serde_json::from_value::<Address>(p.clone()).ok());
    // A machine stamp that is not a string is another machine's (fail closed: no lock the journal
    // does not record is taken up on its word).
    j.machine = obj.get("machine").and_then(|m| match m {
        serde_json::Value::Null => None,
        serde_json::Value::String(s) => Some(s.clone()),
        other => Some(format!("unreadable:{other}")),
    });
    let unparsed = j.unparsed.keys().cloned().collect();
    Ok((j, unparsed))
}

impl JobJournal {
    /// Default path: `~/.zkminer/job_journal.json`.
    pub fn default_path() -> PathBuf {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".zkminer")
            .join("job_journal.json")
    }

    /// Load the journal from disk ([`Self::load_checked_from`] at the default path).
    pub fn load_checked() -> std::result::Result<Self, JournalLoadError> {
        Self::load_checked_from(&Self::default_path())
    }

    /// Load the journal from `path`. A missing file is an empty journal. A file that does not parse
    /// is moved aside (`<path>.corrupt-<unix seconds>`) and paged, and the journal starts empty: the
    /// chain scan still finds every lock this prover holds, and the retention store every witness
    /// lock. Entries that do not parse are kept and paged. A newer format, or a file that cannot be
    /// read, is an error: refuse to start rather than lose or rewrite it.
    pub fn load_checked_from(path: &Path) -> std::result::Result<Self, JournalLoadError> {
        let (j, report) = Self::load_reporting(path)?;
        if let Some(aside) = &report.moved_aside {
            tracing::error!(
                "PAGE: JOURNAL-CORRUPT: the job journal at {} did not parse; it was moved to {} and \
                 the miner starts with an empty journal (recovery still finds every lock on chain)",
                path.display(),
                aside.display()
            );
        }
        for k in &report.unparsed {
            tracing::error!(
                "PAGE: JOURNAL-ENTRY-UNREADABLE: entry {} of the job journal at {} did not parse; it is \
                 kept in the file as written (recovery still finds its lock on chain)",
                zkminer_chain::programs::sanitize_log(k),
                path.display()
            );
        }
        Ok(j)
    }

    /// The journal at the default path as it is (`zkminer stake`), saying why one that is there
    /// cannot be used: an empty journal must never be reported for one that could not be read, does
    /// not parse or is of a newer format. Never moved aside, which only a run that takes the journal
    /// over does ([`Self::load_checked`]).
    pub fn peek_checked() -> std::result::Result<Self, String> {
        Self::read_only(&Self::default_path())
    }

    /// [`Self::peek_checked`] at `path`: `Ok` empty only when there is no file ([`absent`]).
    fn read_only(path: &Path) -> std::result::Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(content) => match parse_journal(&content) {
                Ok((j, _)) if j.format_version > JOURNAL_FORMAT_VERSION => Err(format!(
                    "it is format {}, newer than this build's {JOURNAL_FORMAT_VERSION}: a newer \
                     zkminer wrote it",
                    j.format_version
                )),
                Ok((j, _)) => Ok(j),
                Err(e) => Err(format!("it does not parse ({e})")),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && absent(path) => {
                Ok(Self::default())
            }
            Err(e) => Err(out_of_reach(path, e).to_string()),
        }
    }

    /// What is held, for a report ([`HeldReport`]: `zkminer stop`, a forced exit, `doctor`,
    /// `status`): the side file this process writes, when it writes one ([`Self::write_aside`]), else
    /// the default file; when that cannot be used, the newest side file a held-locks-only run left
    /// beside it. Read only: nothing is moved or written.
    pub fn report() -> HeldReport {
        Self::report_at(
            &Self::default_path(),
            SAVE_PATH_OVERRIDE.get().map(PathBuf::as_path),
        )
    }

    /// [`Self::report`] for the journal at `path`, with this process's side file `own_side`.
    fn report_at(path: &Path, own_side: Option<&Path>) -> HeldReport {
        let unusable = match (Self::read_only(path), own_side) {
            (Ok(journal), None) => {
                return HeldReport {
                    path: path.to_path_buf(),
                    journal,
                    ..HeldReport::default()
                }
            }
            (Ok(_), Some(_)) => "it could not be loaded when this run started".to_string(),
            (Err(why), _) => why,
        };
        let side = own_side
            .map(Path::to_path_buf)
            .or_else(|| newest_side_file(path));
        match side.as_deref().map(Self::read_only) {
            Some(Ok(journal)) => HeldReport {
                path: path.to_path_buf(),
                journal,
                side_file: side,
                unusable: Some(unusable),
            },
            _ => HeldReport {
                path: path.to_path_buf(),
                unusable: Some(unusable),
                ..HeldReport::default()
            },
        }
    }

    /// [`Self::load_checked_from`] without the logging, for tests.
    pub fn load_reporting(
        path: &Path,
    ) -> std::result::Result<(Self, LoadReport), JournalLoadError> {
        let content = match std::fs::read_to_string(path) {
            Ok(c) => c,
            // Only a true "no file" is no locks: one behind a junction whose target is gone is
            // a journal out of reach, and the run holds what it finds on chain.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && absent(path) => {
                return Ok((Self::default(), LoadReport::default()))
            }
            Err(error) => {
                return Err(JournalLoadError::Unreadable {
                    path: path.to_path_buf(),
                    error: out_of_reach(path, error),
                })
            }
        };
        match parse_journal(&content) {
            Ok((j, _)) if j.format_version > JOURNAL_FORMAT_VERSION => {
                Err(JournalLoadError::NewerFormat {
                    path: path.to_path_buf(),
                    found: j.format_version,
                })
            }
            Ok((j, unparsed)) => Ok((
                j,
                LoadReport {
                    moved_aside: None,
                    unparsed,
                },
            )),
            Err(_) => {
                let stamp = chrono::Utc::now().timestamp();
                let mut aside = path.as_os_str().to_owned();
                aside.push(format!(".corrupt-{stamp}"));
                let aside = PathBuf::from(aside);
                std::fs::rename(path, &aside).map_err(|error| JournalLoadError::Unreadable {
                    path: path.to_path_buf(),
                    error,
                })?;
                Ok((
                    Self::default(),
                    LoadReport {
                        moved_aside: Some(aside),
                        unparsed: Vec::new(),
                    },
                ))
            }
        }
    }

    /// Write the journal atomically: write to a sibling tmp file then rename. To the default path,
    /// or where [`Self::write_aside`] sent this process's writes.
    pub fn save(&self) -> Result<()> {
        match SAVE_PATH_OVERRIDE.get() {
            Some(p) => self.save_to(p),
            None => self.save_to(&Self::default_path()),
        }
    }

    /// The journal at `path` could not be loaded (unreadable, or a newer format): from now on this
    /// process writes its journal to `<path>.aside-<unix seconds>` and never touches `path`, which
    /// keeps what an operator, or the build that wrote it, needs. Returns the aside path. Once per
    /// process (a later call returns the first path).
    pub fn write_aside(path: &Path) -> PathBuf {
        SAVE_PATH_OVERRIDE
            .get_or_init(|| aside_path(path, chrono::Utc::now().timestamp()))
            .clone()
    }

    /// Review 7 WR-1: why a miner signing as `signer` must not take this journal over: it holds
    /// entries (parsed or not), and they belong to another address. Its recovery would see each of
    /// those locks held by "another prover" and drop it, leaving it to be slashed. `None` for an
    /// empty journal, one of `signer`'s, or one written before the owner was recorded.
    pub fn key_changed_refusal(&self, signer: Address) -> Option<String> {
        let owner = self.prover.filter(|&p| p != signer)?;
        let held = self.entries.len() + self.unparsed.len();
        if held == 0 {
            return None;
        }
        Some(format!(
            "the job journal holds {held} job(s) claimed by {owner:?}, but this config signs as \
             {signer:?}: the key changed. Start with the key of {owner:?} to drive them (put its \
             key file back, or `zkminer init --import-env-key`), or, to give them up and accept \
             they will be slashed, `zkminer run --forget-foreign-locks`"
        ))
    }

    /// Job ids of the entries that did not parse but whose key is a job id: an authoritative read
    /// of each can show it terminal ([`Self::drop_unparsed`]).
    pub fn unparsed_job_ids(&self) -> Vec<B256> {
        self.unparsed
            .keys()
            .filter_map(|k| k.parse::<B256>().ok())
            .collect()
    }

    /// Drops the unparsed entries of `terminal` jobs (read Fulfilled, Cancelled, or Open at the
    /// reopen limit: whatever the entry said, no lock of that job is left). Returns how many.
    pub fn drop_unparsed(&mut self, terminal: &[B256]) -> usize {
        let before = self.unparsed.len();
        self.unparsed
            .retain(|k, _| !matches!(k.parse::<B256>(), Ok(id) if terminal.contains(&id)));
        before - self.unparsed.len()
    }

    /// This journal as it is written: in this build's format, owned by `owner` when known (else
    /// by whoever it was read as owned by).
    fn stamped(&self, owner: Option<Address>) -> Self {
        let mut out = self.clone();
        out.format_version = JOURNAL_FORMAT_VERSION;
        if owner.is_some() {
            out.prover = owner;
        }
        out.machine = stamp_machine(
            out.machine.take(),
            MACHINE.get().map(String::as_str),
            adopting(),
        );
        // Another deployment's entries, set aside for this run, go back as they were.
        for (id, e) in &self.other_deployment {
            out.entries.entry(*id).or_insert_with(|| e.clone());
        }
        // So do the entries of a copy of the home, kept for the miner they came from.
        for (id, e) in &self.held_for_copy {
            out.entries.entry(*id).or_insert_with(|| e.clone());
        }
        out
    }

    /// Take every entry out of `entries` into [`Self::held_for_copy`] (a journal written on another
    /// machine). Returns each one's job and recorded cutoff.
    pub fn set_aside_for_copy(&mut self) -> Vec<(B256, u64)> {
        let mut out: Vec<(B256, u64)> = self
            .entries
            .values()
            .map(|e| (e.job_id, e.lock_deadline))
            .collect();
        out.sort_by_key(|(_, d)| *d);
        self.held_for_copy.extend(self.entries.drain());
        out
    }

    /// Put the entries [`Self::set_aside_for_copy`] took out back into `entries` (one already there
    /// is kept). Returns how many.
    pub fn take_back_copy(&mut self) -> usize {
        let n = self.held_for_copy.len();
        for (id, e) in self.held_for_copy.drain() {
            self.entries.entry(id).or_insert(e);
        }
        n
    }

    /// When the live entries at `now` were claimed through more than one deployment (a home pointed
    /// at another one since): how many through each, for a report. A miner drives only those of
    /// its config's deployment (see [`Self::set_aside_other_deployments`]).
    pub fn deployments_note(&self, now: u64) -> Option<String> {
        let mut by: BTreeMap<Option<(u64, Address)>, usize> = BTreeMap::new();
        for e in self.iter().filter(|e| e.live_at(now)) {
            *by.entry(e.deployment()).or_default() += 1;
        }
        if by.len() < 2 {
            return None;
        }
        let parts: Vec<String> = by
            .iter()
            .map(|(d, n)| match d {
                Some((c, r)) => format!("{n} on chain {c} through router {r}"),
                None => format!("{n} that record no deployment"),
            })
            .collect();
        Some(format!(
            "These locks were claimed through more than one deployment ({}): a miner drives only \
             those of its config's deployment, and each of the others needs a miner with that \
             deployment's config before its cutoff",
            parts.join("; ")
        ))
    }

    /// The machine this journal was written on, when that is not `this` one (a copy of the home on
    /// another machine). `None` when it is this machine's, or either is not known.
    pub fn written_elsewhere(&self, this: Option<&str>) -> Option<&str> {
        match (self.machine.as_deref(), this) {
            (Some(m), Some(t)) if m != t => Some(m),
            _ => None,
        }
    }

    /// Take the entries recorded for another deployment than `chain_id` and `router` out of
    /// `entries` (into [`Self::other_deployment`]): this run cannot drive them, and must neither
    /// release nor drop them (its router does not know them), nor count them as locks it lost; a
    /// miner of their deployment, started with this home, still can. Returns the page that says
    /// so, naming each deployment and its first cutoff, when one of them is still live at `now`.
    /// An entry that records no deployment (written before they were) stays.
    pub fn set_aside_other_deployments(
        &mut self,
        chain_id: u64,
        router: Address,
        now: u64,
    ) -> Option<String> {
        let ids: Vec<B256> = self
            .entries
            .iter()
            .filter(|(_, e)| e.deployment().is_some_and(|d| d != (chain_id, router)))
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            if let Some(e) = self.entries.remove(&id) {
                self.other_deployment.insert(id, e);
            }
        }
        let mut live: BTreeMap<(u64, Address), (usize, u64)> = BTreeMap::new();
        for e in self.other_deployment.values().filter(|e| e.live_at(now)) {
            let Some(deployment) = e.deployment() else {
                continue;
            };
            let (n, first) = live.entry(deployment).or_insert((0, u64::MAX));
            *n += 1;
            if e.lock_deadline != 0 {
                *first = (*first).min(e.lock_deadline);
            }
        }
        if live.is_empty() {
            return None;
        }
        let what: Vec<String> = live
            .iter()
            .map(|((c, r), (n, first))| {
                let by = match *first {
                    u64::MAX => "its cutoff not read yet".to_string(),
                    d => format!("the first cutoff {}", zkminer_chain::exit::fmt_unix(d)),
                };
                format!("{n} on chain {c} through router {r} ({by})")
            })
            .collect();
        Some(format!(
            "PAGE: JOURNAL-OTHER-DEPLOYMENT — this home's job journal holds locks claimed through \
             another deployment than this config's (chain {chain_id}, router {router}): {}. This \
             miner neither drives nor drops them, and they are slashed there at their deadlines \
             unless a miner with that deployment's config drives them: start one (a home of its own \
             for each deployment) before those cutoffs. They stay in the journal for it",
            what.join("; ")
        ))
    }

    pub fn save_to(&self, path: &std::path::Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create journal dir {}", parent.display()))?;
        }
        let tmp = path.with_extension("json.tmp");
        let out = self.stamped(OWNER.get().copied());
        let content = serde_json::to_string_pretty(&out).context("Failed to serialize journal")?;
        // Flushed before the rename, and the rename after it: a power loss (a laptop's battery) or a
        // shutdown that ends the miner leaves the old file or the new one, never an empty one. On
        // Windows a scanner or indexer that holds either file for a moment is waited out
        // (`replace_file`); a hold that lasts fails the save, as before.
        zkminer_config::replace::replace_file(path, &tmp, |tmp| {
            // Windows, with Low-integrity workers: unreadable to them from its creation.
            #[cfg(windows)]
            {
                zkminer_prover::windows_sandbox::write_secret_file(tmp, content.as_bytes())
            }
            #[cfg(not(windows))]
            {
                std::fs::write(tmp, content.as_bytes())
            }
        })
        .map_err(|e| {
            e.context(
                || format!("Failed to write journal tmp {}", tmp.display()),
                || format!("Failed to rename journal tmp to {}", path.display()),
            )
        })
    }

    /// Record that a claim is about to be sent. An EXISTING entry is kept as is: it may track an
    /// earlier claim tx of ours that is still pending (or mined unseen), and its age is what decides
    /// when that intent is given up.
    pub fn record_claim_intent(
        &mut self,
        job_id: B256,
        lock_deadline: u64,
        submit_tx: Option<B256>,
    ) {
        note_claimed_here(job_id);
        let now = chrono::Utc::now().timestamp();
        let e = self.entries.entry(job_id).or_insert(JournalEntry {
            job_id,
            claimed_at: now,
            claim_tx: None,
            submit_tx,
            lock_deadline,
            state: JournalState::Claiming,
            lock_block: 0,
            lock_reopens: None,
            measured_po2s: Vec::new(),
            sys_rand_rule: None,
            measured_cycles: None,
            measured_execute_secs: None,
            witness: None,
            prove_starts: 0,
            chain_id: DEPLOYMENT.get().map(|d| d.0),
            router: DEPLOYMENT.get().map(|d| d.1),
            extra: Unknown::new(),
            proof: None,
        });
        // A new claim: whatever was seen of an earlier lock on this job says nothing about it (a
        // read showing the new claim pending, at a higher reopen count, would look like proof that
        // the earlier lock is gone).
        e.lock_block = 0;
        e.lock_reopens = None;
        // Nor its proof: a new lock starts with none on record.
        e.proof = None;
    }

    /// A claim whose outcome is unknown went out: an OPEN read is taken as "may still be pending" for
    /// as long after THIS send (a breadcrumb still `Claiming` ages from its latest claim).
    pub fn note_claim_unconfirmed(&mut self, job_id: B256) {
        if let Some(e) = self.entries.get_mut(&job_id) {
            if e.state == JournalState::Claiming {
                e.claimed_at = chrono::Utc::now().timestamp();
            }
        }
    }

    /// Record a block at which the job read Locked by us, if known, and its `reopenCount` there (see
    /// [`JournalEntry::lock_block`], [`JournalEntry::lock_reopens`]).
    pub fn note_lock_seen(&mut self, job_id: B256, block: Option<u64>, reopens: u8) {
        if let Some(e) = self.entries.get_mut(&job_id) {
            if let Some(b) = block {
                e.lock_block = e.lock_block.max(b);
            }
            e.lock_reopens = Some(e.lock_reopens.map_or(reopens, |r| r.max(reopens)));
            // Read locked by us through this deployment's router: an entry from before deployments
            // were recorded is this one's.
            stamp_deployment(e);
        }
    }

    pub fn mark_claimed(&mut self, job_id: B256, claim_tx: Option<B256>, lock_deadline: u64) {
        let e = self.entries.entry(job_id).or_insert(JournalEntry {
            job_id,
            claimed_at: chrono::Utc::now().timestamp(),
            claim_tx: None,
            submit_tx: None,
            lock_deadline,
            state: JournalState::Claimed,
            lock_block: 0,
            lock_reopens: None,
            measured_po2s: Vec::new(),
            sys_rand_rule: None,
            measured_cycles: None,
            measured_execute_secs: None,
            witness: None,
            prove_starts: 0,
            chain_id: DEPLOYMENT.get().map(|d| d.0),
            router: DEPLOYMENT.get().map(|d| d.1),
            extra: Unknown::new(),
            proof: None,
        });
        if claim_tx.is_some() {
            e.claim_tx = claim_tx;
        }
        e.lock_deadline = lock_deadline;
        e.state = JournalState::Claimed;
        stamp_deployment(e);
        // A lock of this run's own from here on, whoever the entry belonged to before.
        if let Some(t) = TAKEN_OVER
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_mut()
        {
            t.remove(&job_id);
        }
    }

    /// Record the sizes a claim about to be sent measured clean at. Added to any already recorded: an
    /// earlier claim of ours still pending measured clean at those, and the lock is the same job's
    /// whichever claim lands.
    pub fn note_measured_po2s(&mut self, job_id: B256, po2s: &[u8]) {
        if let Some(e) = self.entries.get_mut(&job_id) {
            for &p in po2s {
                if !e.measured_po2s.contains(&p) {
                    e.measured_po2s.push(p);
                }
            }
            e.measured_po2s.sort_unstable();
            if !po2s.is_empty() {
                e.sys_rand_rule =
                    Some(zkminer_prover_protocol::sys_rand::SYS_RAND_RULE.to_string());
            }
        }
    }

    /// The jobs held or being proved that were measured at risc0 sizes under a `sys_rand` rule other
    /// than `rule`, or before rules were recorded (see [`JournalEntry::sys_rand_rule`]). SP1 locks
    /// record no sizes and have no host seed, so never appear; nor does a claim that never landed.
    pub fn measured_under_another_sys_rand_rule(&self, rule: &str) -> Vec<B256> {
        let mut ids: Vec<B256> = self
            .entries
            .values()
            .filter(|e| {
                e.state != JournalState::Claiming
                    && !e.measured_po2s.is_empty()
                    && e.sys_rand_rule.as_deref() != Some(rule)
            })
            .map(|e| e.job_id)
            .collect();
        ids.sort_unstable();
        ids
    }

    /// The sizes recorded for a job (see [`JournalEntry::measured_po2s`]).
    /// Record the cycles a claim about to be sent measured at, and how long measuring took (see
    /// [`JournalEntry::measured_cycles`]). Kept when there is none to record.
    pub fn note_measured_cycles(
        &mut self,
        job_id: B256,
        cycles: Option<u64>,
        execute_secs: Option<u64>,
    ) {
        if let Some(e) = self.entries.get_mut(&job_id) {
            if cycles.is_some() {
                e.measured_cycles = cycles;
                e.measured_execute_secs = execute_secs;
            }
        }
    }

    pub fn measured_po2s(&self, job_id: B256) -> Vec<u8> {
        self.entries
            .get(&job_id)
            .map(|e| e.measured_po2s.clone())
            .unwrap_or_default()
    }

    pub fn mark_proving(&mut self, job_id: B256) {
        if let Some(e) = self.entries.get_mut(&job_id) {
            e.state = JournalState::Proving;
        }
    }

    /// A proof of `job_id` starts: one more unfinished start ([`JournalEntry::prove_starts`]).
    pub fn note_prove_start(&mut self, job_id: B256) {
        if let Some(e) = self.entries.get_mut(&job_id) {
            e.prove_starts = e.prove_starts.saturating_add(1);
        }
    }

    /// That proof ended in this run, however: its start no longer counts.
    pub fn note_prove_end(&mut self, job_id: B256) {
        if let Some(e) = self.entries.get_mut(&job_id) {
            e.prove_starts = e.prove_starts.saturating_sub(1);
        }
    }

    /// How many proofs of `job_id` started in runs that ended before they did.
    pub fn prove_starts(&self, job_id: B256) -> u8 {
        self.entries.get(&job_id).map_or(0, |e| e.prove_starts)
    }

    /// A proof of `job_id` completed: the runs that ended in the middle of its earlier proofs no
    /// longer count, so the limit counts runs in a row ([`JournalEntry::prove_starts`]).
    pub fn note_prove_completed(&mut self, job_id: B256) {
        if let Some(e) = self.entries.get_mut(&job_id) {
            e.prove_starts = 0;
        }
    }

    /// `job_id`, of `program_id` from `submitter`, is released as a crash loop at `now` (unix
    /// seconds): marked so it is not claimed again ([`Self::crash_loop_hold`]). Marks past their hold
    /// are dropped, and the oldest beyond [`CRASH_LOOP_MARKS_MAX`].
    pub fn mark_crash_looped(
        &mut self,
        job_id: B256,
        program_id: B256,
        submitter: Address,
        now: i64,
    ) {
        self.crash_looped.insert(
            job_id,
            CrashLoopMark {
                program_id,
                submitter,
                at: now,
                extra: Unknown::new(),
            },
        );
        self.crash_looped
            .retain(|_, m| now.saturating_sub(m.at) < CRASH_LOOP_JOB_HOLD_SECS);
        while self.crash_looped.len() > CRASH_LOOP_MARKS_MAX {
            let Some(oldest) = self
                .crash_looped
                .iter()
                .min_by_key(|(_, m)| m.at)
                .map(|(id, _)| *id)
            else {
                break;
            };
            self.crash_looped.remove(&oldest);
        }
    }

    /// Why `job_id` (of `program_id`, from `submitter`) is not claimed at `now`, if a crash-loop mark
    /// holds it: the job itself was released as one in the last [`CRASH_LOOP_JOB_HOLD_SECS`], or a job
    /// of the same program from the same submitter in the last [`CRASH_LOOP_PAIR_HOLD_SECS`]. With
    /// the seconds the hold has left.
    pub fn crash_loop_hold(
        &self,
        job_id: B256,
        submitter: Address,
        program_id: B256,
        now: i64,
    ) -> Option<(String, i64)> {
        if let Some(m) = self.crash_looped.get(&job_id) {
            let left =
                m.at.saturating_add(CRASH_LOOP_JOB_HOLD_SECS)
                    .saturating_sub(now);
            if left > 0 {
                return Some((
                    "it was released as a crash loop: the miner kept ending in the middle of its \
                     proof"
                        .to_string(),
                    left,
                ));
            }
        }
        self.crash_looped
            .values()
            .filter(|m| m.submitter == submitter && m.program_id == program_id)
            .map(|m| {
                m.at.saturating_add(CRASH_LOOP_PAIR_HOLD_SECS)
                    .saturating_sub(now)
            })
            .filter(|left| *left > 0)
            .max()
            .map(|left| {
                (
                    "another job of its program from its submitter was released as a crash loop"
                        .to_string(),
                    left,
                )
            })
    }

    pub fn mark_fulfilling(&mut self, job_id: B256) {
        if let Some(e) = self.entries.get_mut(&job_id) {
            e.state = JournalState::Fulfilling;
        }
    }

    /// Record `job_id`'s finished proof (see [`JournalEntry::proof`]). Only on an existing entry: the
    /// entry is the lock's, and goes with it.
    pub fn record_proof(&mut self, job_id: B256, journal: &[u8], seal: &[u8]) {
        if let Some(e) = self.entries.get_mut(&job_id) {
            e.proof = serde_json::to_value(RecordedProof {
                journal: alloy::hex::encode(journal),
                seal: alloy::hex::encode(seal),
            })
            .ok();
        }
    }

    /// `job_id`'s recorded proof, `(journal, seal)`, if one is recorded and reads.
    pub fn recorded_proof(&self, job_id: B256) -> Option<(Vec<u8>, Vec<u8>)> {
        let p: RecordedProof =
            serde_json::from_value(self.entries.get(&job_id)?.proof.clone()?).ok()?;
        Some((
            alloy::hex::decode(&p.journal).ok()?,
            alloy::hex::decode(&p.seal).ok()?,
        ))
    }

    /// Record the bundle a witness lock is (about to be) proven from. Only on an existing entry:
    /// written right after the claim intent, and again when a journal divergence re-versions it.
    #[cfg(any(target_os = "linux", windows, test))]
    pub fn record_witness_bundle(&mut self, job_id: B256, bundle: WitnessBundleRef) {
        if let Some(e) = self.entries.get_mut(&job_id) {
            e.witness = Some(bundle);
        }
    }

    /// The bundle a witness lock is proven from, if the entry records one.
    pub fn witness_bundle(&self, job_id: B256) -> Option<WitnessBundleRef> {
        self.entries.get(&job_id).and_then(|e| e.witness)
    }

    pub fn remove(&mut self, job_id: B256) {
        self.entries.remove(&job_id);
    }

    pub fn iter(&self) -> impl Iterator<Item = &JournalEntry> {
        self.entries.values()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A copy's entries are set aside (none left to drive or release), written back at every save,
    /// and taken back whole.
    #[test]
    fn a_copys_entries_are_set_aside_written_back_and_taken_back() {
        let mut j = JobJournal::default();
        for (n, d) in [(1u8, 900u64), (2, 300)] {
            j.entries.insert(
                B256::repeat_byte(n),
                JournalEntry {
                    job_id: B256::repeat_byte(n),
                    lock_deadline: d,
                    ..JournalEntry::default()
                },
            );
        }
        let aside = j.set_aside_for_copy();
        assert_eq!(
            aside,
            vec![(B256::repeat_byte(2), 300), (B256::repeat_byte(1), 900)]
        );
        assert!(j.entries.is_empty());
        assert_eq!(
            j.stamped(None).entries.len(),
            2,
            "written back as they were"
        );
        assert_eq!(j.take_back_copy(), 2);
        assert_eq!(j.entries.len(), 2);
        assert!(j.held_for_copy.is_empty());
    }

    /// The machine stamp is one key of its own: read once, written once, never also kept among the
    /// keys this build does not know (a stale copy there won on the next load, so `--adopt` never
    /// stuck).
    #[test]
    fn an_adopted_machine_stamp_persists() {
        let (mut j, _) = parse_journal(r#"{"entries":{},"machine":"smbios:b"}"#).unwrap();
        assert!(!j.extra.contains_key("machine"));
        j.machine = stamp_machine(j.machine.take(), Some("smbios:a"), true);
        let text = serde_json::to_string(&j).unwrap();
        assert_eq!(text.matches("\"machine\"").count(), 1, "{text}");
        let (again, _) = parse_journal(&text).unwrap();
        assert_eq!(again.machine.as_deref(), Some("smbios:a"));
        assert_eq!(again.written_elsewhere(Some("smbios:a")), None);
    }

    /// A journal keeps the stamp of the machine that first wrote it: a copy on another machine is
    /// told by it, until a start with `--adopt` makes it this machine's; an unreadable stamp is
    /// another machine's.
    #[test]
    fn a_journal_keeps_its_machine_stamp_and_a_copy_is_told_by_it() {
        assert_eq!(
            stamp_machine(None, Some("smbios:a"), false).as_deref(),
            Some("smbios:a")
        );
        assert_eq!(
            stamp_machine(Some("smbios:b".into()), Some("smbios:a"), false).as_deref(),
            Some("smbios:b"),
            "a copy keeps the stamp it came with"
        );
        assert_eq!(
            stamp_machine(Some("smbios:b".into()), Some("smbios:a"), true).as_deref(),
            Some("smbios:a")
        );
        assert_eq!(stamp_machine(None, None, false), None);
        let mut j = JobJournal::default();
        assert_eq!(
            j.written_elsewhere(Some("smbios:a")),
            None,
            "no stamp: not known"
        );
        j.machine = Some("smbios:a".into());
        assert_eq!(
            j.written_elsewhere(Some("smbios:a")),
            None,
            "a restore of this machine"
        );
        assert_eq!(
            j.written_elsewhere(Some("smbios:c")),
            Some("smbios:a"),
            "a clone"
        );
        assert_eq!(j.written_elsewhere(None), None);
        let (parsed, _) = parse_journal(r#"{"entries":{},"machine":"smbios:a"}"#).unwrap();
        assert_eq!(parsed.machine.as_deref(), Some("smbios:a"));
        let (parsed, _) = parse_journal(r#"{"entries":{},"machine":7}"#).unwrap();
        assert!(
            parsed.written_elsewhere(Some("smbios:a")).is_some(),
            "fail closed"
        );
        let (parsed, _) = parse_journal(r#"{"entries":{}}"#).unwrap();
        assert_eq!(parsed.machine, None);
        let id = B256::repeat_byte(0x5c);
        assert!(!claimed_here(id));
        JobJournal::default().record_claim_intent(id, 0, None);
        assert!(claimed_here(id));
    }

    fn tmp_path(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "zkminer_journal_test_{}_{}.json",
            name,
            std::process::id()
        ));
        p
    }

    /// A lock's finished proof is kept in its entry (and goes with it), survives a save and a
    /// load, and an entry written before it still loads.
    #[test]
    fn a_locks_proof_is_kept_with_its_entry() {
        let (job, other) = (B256::repeat_byte(1), B256::repeat_byte(2));
        let mut j = JobJournal::default();
        j.record_claim_intent(job, 1, None);
        // Nothing is recorded for a job with no entry.
        j.record_proof(other, b"journal", b"seal");
        assert!(!j.entries.contains_key(&other));
        j.record_proof(job, b"journal", b"seal");
        let json = serde_json::to_string(&j).unwrap();
        let back: JobJournal = serde_json::from_str(&json).unwrap();
        assert_eq!(
            back.recorded_proof(job),
            Some((b"journal".to_vec(), b"seal".to_vec()))
        );
        // An entry from before the field: none, and none written.
        let old = r#"{"job_id":"0x0101010101010101010101010101010101010101010101010101010101010101","claimed_at":0,"lock_deadline":0,"state":"Claimed"}"#;
        let e: JournalEntry = serde_json::from_str(old).unwrap();
        assert!(e.proof.is_none());
        assert!(!serde_json::to_string(&e).unwrap().contains("proof"));
        // A proof of another shape (a later build's) reads as none, and stays as it was.
        let mut later = j.entries[&job].clone();
        later.proof = Some(serde_json::json!({ "seal": "ab" }));
        j.entries.insert(job, later);
        assert_eq!(j.recorded_proof(job), None);
        assert_eq!(
            j.entries[&job].proof,
            Some(serde_json::json!({ "seal": "ab" }))
        );
        // A new claim of the job starts with none; the lock's end takes it with it.
        j.record_claim_intent(job, 1, None);
        assert_eq!(j.recorded_proof(job), None);
        j.record_proof(job, b"journal", b"seal");
        j.remove(job);
        assert_eq!(j.recorded_proof(job), None);
    }

    /// The last fulfil and release signed for a lock are kept in a file of their own: a re-bid
    /// replaces its kind's record, the same bytes again write nothing, and at start the records of
    /// a lock the journal no longer holds are removed rather than taken back.
    #[test]
    fn a_locks_signed_sends_are_kept_in_its_own_files() {
        let dir = std::env::temp_dir().join(format!("zkminer_lock_sends_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (job, ended) = (B256::repeat_byte(1), B256::repeat_byte(2));
        assert!(record_send(&dir, job, RecordedKind::Fulfil, 100, &[1, 2]).unwrap());
        assert!(record_send(&dir, job, RecordedKind::Fulfil, 100, &[3, 4]).unwrap());
        assert!(!record_send(&dir, job, RecordedKind::Fulfil, 100, &[3, 4]).unwrap());
        assert!(record_send(&dir, job, RecordedKind::Release, 101, &[5]).unwrap());
        assert!(record_send(&dir, ended, RecordedKind::Release, 90, &[6]).unwrap());
        // A lock set aside for a miner of another deployment: kept for it, not taken back here.
        let aside = B256::repeat_byte(4);
        assert!(record_send(&dir, aside, RecordedKind::Fulfil, 80, &[8]).unwrap());
        assert_eq!(
            recorded_sends(&dir, |j| j == job, |j| j == aside),
            vec![
                (job, RecordedKind::Fulfil, 100, vec![3, 4]),
                (job, RecordedKind::Release, 101, vec![5]),
            ]
        );
        assert!(!send_path(&dir, ended, RecordedKind::Release).exists());
        assert!(send_path(&dir, aside, RecordedKind::Fulfil).exists());
        // A refused send withdraws its record only at its own nonce.
        withdraw_send(&dir, job, RecordedKind::Release, 999);
        assert!(send_path(&dir, job, RecordedKind::Release).exists());
        withdraw_send(&dir, job, RecordedKind::Release, 101);
        assert!(!send_path(&dir, job, RecordedKind::Release).exists());
        // Another lock's send at a recorded nonce takes the nonce: the old record goes.
        let other = B256::repeat_byte(3);
        assert!(record_send(&dir, other, RecordedKind::Release, 100, &[7]).unwrap());
        assert_eq!(
            recorded_sends(&dir, |j| j == job || j == other, |_| false),
            vec![(other, RecordedKind::Release, 100, vec![7])]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A send recorded at a nonce clears another lock's record at that nonce on its own chain only:
    /// a lock set aside for a miner of another deployment counts its nonces on its own chain.
    #[test]
    fn a_record_clears_another_locks_record_at_its_nonce_on_its_own_chain_only() {
        use alloy::consensus::{SignableTransaction, TxEip1559, TxEnvelope};
        use alloy::eips::eip2718::Encodable2718;
        use alloy::network::TxSignerSync;
        let signer =
            alloy::signers::local::PrivateKeySigner::from_bytes(&B256::repeat_byte(0x22)).unwrap();
        let signed = |chain_id: u64| -> Vec<u8> {
            let mut tx = TxEip1559 {
                chain_id,
                nonce: 100,
                gas_limit: 21_000,
                max_fee_per_gas: 2,
                max_priority_fee_per_gas: 1,
                to: alloy::primitives::TxKind::Call(Address::repeat_byte(0xCC)),
                value: alloy::primitives::U256::ZERO,
                access_list: Default::default(),
                input: Default::default(),
            };
            let sig = signer.sign_transaction_sync(&mut tx).unwrap();
            TxEnvelope::from(tx.into_signed(sig)).encoded_2718()
        };
        let dir = std::env::temp_dir().join(format!("zkminer_lock_chains_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (aside, same, ours) = (
            B256::repeat_byte(1),
            B256::repeat_byte(2),
            B256::repeat_byte(3),
        );
        record_send(&dir, aside, RecordedKind::Fulfil, 100, &signed(2)).unwrap();
        record_send(&dir, same, RecordedKind::Fulfil, 100, &signed(1)).unwrap();
        record_send(&dir, ours, RecordedKind::Release, 100, &signed(1)).unwrap();
        assert!(
            send_path(&dir, aside, RecordedKind::Fulfil).exists(),
            "another chain's"
        );
        assert!(
            !send_path(&dir, same, RecordedKind::Fulfil).exists(),
            "this chain's"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_lock_measured_under_another_rule_is_named_and_an_sp1_one_never() {
        const RULE: &str = zkminer_prover_protocol::sys_rand::SYS_RAND_RULE;
        let (now, old, unsized_, sp1, unlanded) = (
            B256::repeat_byte(1),
            B256::repeat_byte(2),
            B256::repeat_byte(3),
            B256::repeat_byte(4),
            B256::repeat_byte(5),
        );
        let mut j = JobJournal::default();
        for id in [now, old, unsized_, sp1, unlanded] {
            j.record_claim_intent(id, 1, None);
        }
        for id in [now, old, unsized_, sp1] {
            j.mark_claimed(id, Some(B256::repeat_byte(9)), 1);
        }
        j.note_measured_po2s(now, &[20]);
        j.note_measured_po2s(old, &[20]);
        j.note_measured_po2s(sp1, &[]);
        j.note_measured_po2s(unlanded, &[20]);
        assert_eq!(
            j.measured_under_another_sys_rand_rule(RULE),
            Vec::<B256>::new()
        );
        assert_eq!(
            j.measured_under_another_sys_rand_rule("risc0-public-v4"),
            vec![now, old]
        );
        // A breadcrumb from a build before the rule was recorded: sizes, no rule.
        j.entries.get_mut(&old).unwrap().sys_rand_rule = None;
        assert_eq!(j.measured_under_another_sys_rand_rule(RULE), vec![old]);
        // And an old file still loads, the field absent.
        let path = tmp_path("rule");
        j.save_to(&path).unwrap();
        let text = std::fs::read_to_string(&path)
            .unwrap()
            .replace("\"sys_rand_rule\"", "\"ignored_field\"");
        std::fs::write(&path, text).unwrap();
        let loaded = JobJournal::load_checked_from(&path).unwrap();
        assert_eq!(loaded.entries.len(), 5);
        assert!(loaded.entries.values().all(|e| e.sys_rand_rule.is_none()));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn roundtrip_save_load() {
        let path = tmp_path("roundtrip");
        let _ = std::fs::remove_file(&path);
        let mut j = JobJournal::default();
        let jid = B256::repeat_byte(0xAB);
        j.record_claim_intent(jid, 12345, None);
        j.mark_claimed(jid, Some(B256::repeat_byte(0xCD)), 12345);
        j.save_to(&path).unwrap();

        let loaded = JobJournal::load_checked_from(&path).unwrap();
        assert_eq!(loaded.entries.len(), 1);
        let e = loaded.entries.get(&jid).unwrap();
        assert_eq!(e.state, JournalState::Claimed);
        assert_eq!(e.lock_deadline, 12345);
        assert_eq!(e.claim_tx, Some(B256::repeat_byte(0xCD)));
        std::fs::remove_file(&path).unwrap();
    }

    /// Windows: a scanner or indexer that holds the journal open for a moment without delete sharing
    /// refused its one rename, and the save failed (a proof start handed back, a false
    /// JOURNAL-UNWRITABLE page). The save now waits it out; the new entry is on disk.
    #[cfg(windows)]
    #[test]
    fn a_save_waits_out_a_reader_that_holds_the_journal() {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        let path = tmp_path("held");
        let _ = std::fs::remove_file(&path);
        let mut j = JobJournal::default();
        j.record_claim_intent(B256::repeat_byte(1), 1_900_000_000, None);
        j.save_to(&path).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let held = path.clone();
        let holder = std::thread::spawn(move || {
            let f = std::fs::OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ)
                .open(&held)
                .unwrap();
            tx.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(300));
            drop(f);
        });
        rx.recv().unwrap();
        j.record_claim_intent(B256::repeat_byte(2), 1_900_000_000, None);
        j.save_to(&path).unwrap();
        holder.join().unwrap();
        let loaded = JobJournal::load_checked_from(&path).unwrap();
        assert_eq!(loaded.entries.len(), 2);
        let _ = std::fs::remove_file(&path);
    }

    /// A shutdown, a sign-out or a restart of Windows ends the miner with no handler run: it loads
    /// gdi32 and user32, and for such a process Windows never calls the console handler at a
    /// shutdown or sign-out (SetConsoleCtrlHandler, Remarks). So all a start needs to take a lock
    /// up again is on disk before the action it describes: the claim intent before the claim is
    /// sent, the proof's start before the proof, the fulfil before it is sent (inline and witness),
    /// each save made at once and flushed before its rename.
    #[test]
    fn every_state_needed_to_resume_a_lock_is_on_disk_before_its_action() {
        let before = |text: &str, first: &str, then: &str| {
            let a = text.find(first).unwrap_or_else(|| panic!("{first} moved"));
            assert!(text[a..].contains(then), "`{first}` is not before `{then}`");
            assert!(!text[..a].contains(then), "`{then}` comes before `{first}`");
        };
        let run = include_str!("commands/run.rs");
        let job = &run[run.find("\nasync fn process_job_lifecycle(").unwrap()..];
        let job = &job[..job.find("\n}\n").unwrap()];
        before(
            job,
            "j.record_claim_intent(job_id",
            ".claim_job_idempotent(job_id",
        );
        before(
            job,
            "record_proving(journal, job_id, lock_deadline)?;",
            "pool.prove_min_vram(",
        );
        before(
            job,
            "journal_update(journal, |j| j.mark_fulfilling(job_id));",
            ".fulfill_job_hashed(",
        );
        let witness = include_str!("commands/run/witness/runtime.rs");
        before(
            witness,
            "j.record_claim_intent(jid",
            "claim_job_idempotent(jid",
        );
        before(witness, "j.mark_fulfilling(jid)", ".fulfill_job_hashed(");
        // Saved at once, under the journal's lock, not handed to a task.
        let update = &run[run.find("\nfn journal_update(").unwrap()..];
        assert!(update[..update.find("\n}\n").unwrap()].contains("save_journal_or_warn(&j);"));
        // Through the replace helper, whose flush comes before its rename.
        let journal = include_str!("journal.rs");
        let save = &journal[journal.find("pub fn save_to(").unwrap()..];
        assert!(save[..save.find("\n    }\n").unwrap()]
            .contains("zkminer_config::replace::replace_file("));
        let replace = include_str!("../../zkminer-config/src/replace.rs");
        let body = &replace[replace.find("pub fn replace_file(").unwrap()..];
        assert!(body.find(".sync_all()").unwrap() < body.find("rename_over(tmp, path)").unwrap());
    }

    #[test]
    fn corrupt_file_is_moved_aside_never_overwritten() {
        let path = tmp_path("corrupt");
        std::fs::write(&path, "not valid json {{{").unwrap();
        let (loaded, report) = JobJournal::load_reporting(&path).unwrap();
        assert!(loaded.entries.is_empty());
        let aside = report.moved_aside.expect("moved aside");
        assert!(
            !path.exists(),
            "the corrupt file is no longer where a save would overwrite it"
        );
        assert_eq!(
            std::fs::read_to_string(&aside).unwrap(),
            "not valid json {{{"
        );
        std::fs::remove_file(&aside).unwrap();
    }

    /// A format-1 journal (no `format_version`, no `witness`) loads unchanged and is written back as
    /// format 2 with every entry.
    #[test]
    fn a_format_1_journal_loads_and_is_rewritten_as_format_2() {
        let path = tmp_path("v1");
        let jid = B256::repeat_byte(0x11);
        let v1 = format!(
            r#"{{"entries":{{"{jid}":{{"job_id":"{jid}","claimed_at":5,"claim_tx":null,"submit_tx":null,"lock_deadline":77,"state":"Proving","lock_block":3,"lock_reopens":1,"measured_po2s":[20]}}}}}}"#
        );
        std::fs::write(&path, &v1).unwrap();
        let (j, report) = JobJournal::load_reporting(&path).unwrap();
        assert_eq!(report, LoadReport::default());
        assert_eq!(j.format_version, 1);
        let e = &j.entries[&jid];
        assert_eq!(
            (e.state, e.lock_deadline, e.lock_block, e.witness),
            (JournalState::Proving, 77, 3, None)
        );
        j.save_to(&path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"format_version\": 2"), "{text}");
        assert!(
            !text.contains("witness"),
            "an inline entry writes no witness field: {text}"
        );
        let back = JobJournal::load_checked_from(&path).unwrap();
        assert_eq!(back.format_version, JOURNAL_FORMAT_VERSION);
        assert_eq!(back.entries[&jid].measured_po2s, vec![20]);
        std::fs::remove_file(&path).unwrap();
    }

    /// An entry that does not parse (a state this build does not know) is kept and written back,
    /// never dropped; the rest load.
    #[test]
    fn an_unreadable_entry_is_kept_verbatim() {
        let path = tmp_path("unparsed");
        let (good, bad) = (B256::repeat_byte(0x21), B256::repeat_byte(0x22));
        let text = format!(
            r#"{{"format_version":2,"entries":{{"{good}":{{"job_id":"{good}","state":"Claimed"}},"{bad}":{{"job_id":"{bad}","state":"Teleporting"}},"not-a-job-id":{{"state":"Claimed"}}}}}}"#
        );
        std::fs::write(&path, &text).unwrap();
        let (j, report) = JobJournal::load_reporting(&path).unwrap();
        assert_eq!(j.entries.len(), 1);
        assert!(j.entries.contains_key(&good));
        let mut unparsed = report.unparsed.clone();
        unparsed.sort();
        assert_eq!(unparsed, vec![bad.to_string(), "not-a-job-id".to_string()]);
        j.save_to(&path).unwrap();
        let (again, report) = JobJournal::load_reporting(&path).unwrap();
        assert_eq!(again.unparsed.len(), 2, "written back");
        assert_eq!(again.unparsed[&bad.to_string()]["state"], "Teleporting");
        assert_eq!(report.unparsed.len(), 2);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_newer_format_refuses_to_load() {
        let path = tmp_path("newer");
        std::fs::write(&path, r#"{"format_version":3,"entries":{}}"#).unwrap();
        match JobJournal::load_checked_from(&path) {
            Err(JournalLoadError::NewerFormat { found: 3, .. }) => {}
            other => panic!("{other:?}"),
        }
        assert!(path.exists(), "left in place");
        std::fs::remove_file(&path).unwrap();
        // A missing file is an empty journal of the current format.
        let j = JobJournal::load_checked_from(&path).unwrap();
        assert!(j.entries.is_empty());
        assert_eq!(j.format_version, JOURNAL_FORMAT_VERSION);
    }

    /// W7-PS-I1: a newer format is refused by its version, whatever shape the rest has (read
    /// before anything else), and left in place; never taken as corrupt and moved aside.
    #[test]
    fn a_newer_format_of_another_shape_is_refused_not_moved_aside() {
        let path = tmp_path("newer-shape");
        for text in [
            r#"{"format_version":3,"entries":[]}"#,
            r#"{"format_version":3,"entries":{"0x01":7},"unparsed":5}"#,
            r#"{"format_version":99999999999,"entries":"x"}"#,
        ] {
            std::fs::write(&path, text).unwrap();
            match JobJournal::load_reporting(&path) {
                Err(JournalLoadError::NewerFormat { found, .. }) => assert!(found > 2),
                other => panic!("{text}: {other:?}"),
            }
            assert_eq!(
                std::fs::read_to_string(&path).unwrap(),
                text,
                "left in place"
            );
            let why = JobJournal::read_only(&path).unwrap_err();
            assert!(why.contains("newer"), "{why}");
        }
        std::fs::remove_file(&path).unwrap();
    }

    /// `cmd /c mklink /J` (Windows) or a symlink: `link` names the directory `target`.
    fn dir_link(link: &Path, target: &Path) {
        #[cfg(windows)]
        {
            let ok = std::process::Command::new("cmd")
                .arg("/c")
                .arg("mklink")
                .arg("/J")
                .arg(link)
                .arg(target)
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap()
                .success();
            assert!(ok, "mklink /J {}", link.display());
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).unwrap();
    }

    /// W1-CC-3 (junction): a journal read through a junction or link whose target is gone (a data
    /// folder moved to a volume that is not mounted yet) is out of reach, not missing: the run
    /// starts held-locks-only, and no report says "none". A file truly not there, in a folder
    /// that is there or not yet made, is no journal.
    #[test]
    fn a_journal_behind_a_dangling_junction_is_out_of_reach_not_missing() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("data");
        std::fs::create_dir(&target).unwrap();
        let home = dir.path().join("home");
        dir_link(&home, &target);
        let path = home.join("job_journal.json");
        assert!(absent(&path), "an empty folder behind a live junction");
        std::fs::remove_dir(&target).unwrap();
        assert!(!absent(&path));
        match JobJournal::load_reporting(&path) {
            Err(JournalLoadError::Unreadable { error, .. }) => {
                assert!(error.to_string().contains("out of reach"), "{error}")
            }
            other => panic!("{other:?}"),
        }
        let held = JobJournal::report_at(&path, None);
        assert!(held.unusable.is_some());
        assert!(held.caveat().unwrap().contains("locks may be held"));
        // Truly missing: in a folder that is there, or one not made yet.
        assert!(absent(&dir.path().join("job_journal.json")));
        assert!(absent(&dir.path().join("new").join("job_journal.json")));
        assert!(JobJournal::load_reporting(&dir.path().join("new").join("x.json")).is_ok());
    }

    /// W6-XS-3: the reports (`zkminer stop`, a forced exit, `doctor`, `status`) read the side file a
    /// held-locks-only run writes when the journal cannot be used, count the entries this build
    /// cannot read, and never say "none" for a journal that cannot be read.
    #[test]
    fn reports_read_the_side_file_and_never_say_none_for_an_unreadable_journal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("job_journal.json");
        let (a, b) = (B256::repeat_byte(0x61), B256::repeat_byte(0x62));
        // Not UTF-8: unreadable, not corrupt (a load leaves it in place and writes beside it).
        std::fs::write(&path, [0xff, 0xfe, b'{']).unwrap();
        assert!(matches!(
            JobJournal::load_reporting(&path),
            Err(JournalLoadError::Unreadable { .. })
        ));
        let none = JobJournal::report_at(&path, None);
        assert!(none.live(0).is_empty() && none.side_file.is_none());
        assert!(none.caveat().unwrap().contains("cannot be used"));
        // The run's side files: the newest is read.
        let mut j = JobJournal::default();
        j.record_claim_intent(a, 2_000, None);
        j.save_to(&aside_path(&path, 100)).unwrap();
        j.record_claim_intent(b, 3_000, None);
        j.save_to(&aside_path(&path, 200)).unwrap();
        let side = JobJournal::report_at(&path, None);
        assert_eq!(side.side_file, Some(aside_path(&path, 200)));
        assert_eq!(side.live(1_000).len(), 2);
        assert!(side.caveat().unwrap().contains("held-locks-only"));
        // In the run itself: its own side file, even before the default file is fixed.
        let own = aside_path(&path, 100);
        assert_eq!(
            JobJournal::report_at(&path, Some(&own)).side_file,
            Some(own.clone())
        );
        std::fs::write(&path, "{}").unwrap();
        assert!(JobJournal::report_at(&path, Some(&own)).caveat().is_some());
        assert!(JobJournal::report_at(&path, None).caveat().is_none());
        // Entries this build cannot read count, their cutoffs unknown.
        std::fs::write(
            &path,
            format!(r#"{{"format_version":2,"entries":{{"{a}":{{"state":"Teleported"}}}}}}"#),
        )
        .unwrap();
        assert_eq!(JobJournal::report_at(&path, None).live(0), vec![0]);
    }

    /// W10-CF-4: a field, a top-level key and a crash-mark field this build does not read survive
    /// a load and a save unchanged.
    #[test]
    fn fields_a_later_build_added_survive_a_save() {
        let path = tmp_path("extra");
        let jid = B256::repeat_byte(0x71);
        let text = format!(
            r#"{{"format_version":2,"future":{{"x":1}},"entries":{{"{jid}":{{"job_id":"{jid}","state":"Claimed","proof":{{"seal":"ab"}}}}}},"crash_looped":{{"{jid}":{{"program_id":"{jid}","submitter":"0x0000000000000000000000000000000000000001","at":5,"why":"w"}}}}}}"#
        );
        std::fs::write(&path, &text).unwrap();
        let j = JobJournal::load_checked_from(&path).unwrap();
        assert_eq!(j.entries.len(), 1, "the entry still parses");
        j.save_to(&path).unwrap();
        let back: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(back["future"]["x"], 1);
        assert_eq!(back["entries"][jid.to_string()]["proof"]["seal"], "ab");
        assert_eq!(back["crash_looped"][jid.to_string()]["why"], "w");
    }

    /// W5-OP-3: entries recorded for another deployment are taken out of the run's view (so not
    /// driven, released, dropped or counted as lost), paged with their deployment and first
    /// cutoff, and written back as they were at every save; this deployment's, and entries that
    /// record none, stay. An entry from before deployments were recorded takes this one's once a
    /// lock of ours on it is seen through it.
    #[test]
    fn another_deployments_entries_are_kept_for_it_and_paged() {
        let now = 1_900_000_000;
        let (r1, r2) = (Address::repeat_byte(0x01), Address::repeat_byte(0x02));
        let [ours, theirs, past, unrecorded] = [1u8, 2, 3, 4].map(B256::repeat_byte);
        let mut j = JobJournal::default();
        for id in [ours, theirs, past, unrecorded] {
            j.record_claim_intent(id, now + 3_600, None);
        }
        for (id, d) in [
            (ours, (743111, r1)),
            (theirs, (43111, r2)),
            (past, (43111, r2)),
        ] {
            let e = j.entries.get_mut(&id).unwrap();
            e.chain_id = Some(d.0);
            e.router = Some(d.1);
        }
        j.entries.get_mut(&past).unwrap().lock_deadline = now - 10;
        let page = j
            .set_aside_other_deployments(743111, r1, now)
            .expect("paged");
        assert!(
            page.starts_with("PAGE: JOURNAL-OTHER-DEPLOYMENT")
                && page.contains("1 on chain 43111")
                && page.contains(&r2.to_string()),
            "{page}"
        );
        let mut kept: Vec<B256> = j.entries.keys().copied().collect();
        kept.sort();
        assert_eq!(kept, vec![ours, unrecorded]);
        let path = tmp_path("other-deployment");
        j.save_to(&path).unwrap();
        let back = JobJournal::load_checked_from(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(back.entries.len(), 4, "written back as they were");
        assert_eq!(back.entries[&theirs].deployment(), Some((43111, r2)));
        // Only locks past their cutoff there: nothing to page.
        let mut only_past = back.clone();
        only_past.entries.retain(|id, _| *id == past);
        assert_eq!(only_past.set_aside_other_deployments(743111, r1, now), None);
        // Stamped once seen through this deployment; one recorded elsewhere is never restamped.
        let mut e = back.entries[&unrecorded].clone();
        assert_eq!(e.deployment(), None);
        stamp(&mut e, Some((743111, r1)));
        assert_eq!(e.deployment(), Some((743111, r1)));
        stamp(&mut e, Some((1, r2)));
        assert_eq!(e.deployment(), Some((743111, r1)));
        // An older build ignores the fields, and a missing one reads as none.
        let old: JournalEntry = serde_json::from_str(r#"{"job_id":"0x0505050505050505050505050505050505050505050505050505050505050505","claimed_at":1,"lock_deadline":9,"state":"Claimed"}"#).unwrap();
        assert_eq!(old.deployment(), None);
        assert!(!serde_json::to_string(&old).unwrap().contains("router"));
    }

    /// A journal this build cannot load is never written over: the run's journal goes beside it.
    #[test]
    fn an_unloadable_journal_is_written_beside_not_over() {
        let path = PathBuf::from("/home/x/.zkminer/job_journal.json");
        assert_eq!(
            aside_path(&path, 42),
            PathBuf::from("/home/x/.zkminer/job_journal.json.aside-42")
        );
    }

    /// Entries that do not parse are kept until an authoritative read shows their job terminal.
    #[test]
    fn unparsed_entries_go_once_their_job_is_terminal() {
        let path = tmp_path("unparsed-gc");
        let (a, b) = (B256::repeat_byte(0x41), B256::repeat_byte(0x42));
        std::fs::write(
            &path,
            format!(r#"{{"format_version":2,"entries":{{"{a}":{{"state":"Teleported"}},"{b}":7,"not-a-job":{{}}}}}}"#),
        )
        .unwrap();
        let mut j = JobJournal::load_checked_from(&path).unwrap();
        let mut ids = j.unparsed_job_ids();
        ids.sort();
        assert_eq!(ids, vec![a, b]);
        assert_eq!(j.drop_unparsed(&[a]), 1);
        assert!(j.unparsed.contains_key(&format!("{b}")) && j.unparsed.contains_key("not-a-job"));
        assert_eq!(j.drop_unparsed(&[]), 0);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn a_witness_bundle_reference_round_trips() {
        let path = tmp_path("witness");
        let mut j = JobJournal::default();
        let jid = B256::repeat_byte(0x31);
        let r = WitnessBundleRef {
            job_id: jid,
            descriptor_hash: B256::repeat_byte(0x32),
            prover: Address::repeat_byte(0x33),
            version: 4,
        };
        j.record_witness_bundle(jid, r);
        assert_eq!(j.witness_bundle(jid), None, "no entry, nothing recorded");
        j.record_claim_intent(jid, 0, None);
        j.record_witness_bundle(jid, r);
        j.save_to(&path).unwrap();
        let back = JobJournal::load_checked_from(&path).unwrap();
        assert_eq!(back.witness_bundle(jid), Some(r));
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn where_we_saw_our_lock_only_moves_forward() {
        let mut j = JobJournal::default();
        let jid = B256::repeat_byte(0x05);
        j.note_lock_seen(jid, Some(10), 1);
        assert!(!j.entries.contains_key(&jid), "no entry, nothing to note");
        j.record_claim_intent(jid, 100, None);
        assert_eq!(
            (j.entries[&jid].lock_block, j.entries[&jid].lock_reopens),
            (0, None)
        );
        j.note_lock_seen(jid, Some(10), 1);
        j.note_lock_seen(jid, None, 0);
        j.note_lock_seen(jid, Some(5), 0);
        assert_eq!(
            (j.entries[&jid].lock_block, j.entries[&jid].lock_reopens),
            (10, Some(1))
        );
        j.note_lock_seen(jid, Some(20), 2);
        assert_eq!(
            (j.entries[&jid].lock_block, j.entries[&jid].lock_reopens),
            (20, Some(2))
        );
        // An entry written before these fields existed loads with them unknown.
        let old: JournalEntry = serde_json::from_str(r#"{"job_id":"0x0505050505050505050505050505050505050505050505050505050505050505","claimed_at":1,"lock_deadline":9,"state":"Claimed"}"#).unwrap();
        assert_eq!((old.lock_block, old.lock_reopens), (0, None));
    }

    #[test]
    fn state_transitions() {
        let mut j = JobJournal::default();
        let jid = B256::repeat_byte(0x01);
        j.record_claim_intent(jid, 100, Some(B256::repeat_byte(0x02)));
        assert_eq!(j.entries[&jid].state, JournalState::Claiming);
        // A second claim intent never overwrites an existing entry's data or age (it may track an
        // unresolved earlier claim), but drops what was seen of an earlier lock.
        j.entries.get_mut(&jid).unwrap().claimed_at = 1;
        j.note_lock_seen(jid, Some(10), 1);
        j.record_claim_intent(jid, 999, None);
        assert_eq!(j.entries[&jid].claimed_at, 1);
        assert_eq!(
            (j.entries[&jid].lock_block, j.entries[&jid].lock_reopens),
            (0, None)
        );
        assert_eq!(j.entries[&jid].lock_deadline, 100);
        assert_eq!(j.entries[&jid].submit_tx, Some(B256::repeat_byte(0x02)));
        // A claim whose outcome is unknown restarts the age: an OPEN read is "may still be pending"
        // for as long after the LATEST such send.
        j.note_claim_unconfirmed(jid);
        assert!(j.entries[&jid].claimed_at > 1);
        j.mark_claimed(jid, None, 100);
        assert_eq!(j.entries[&jid].state, JournalState::Claimed);
        // Past Claiming, the age is the lock's and stays.
        j.entries.get_mut(&jid).unwrap().claimed_at = 1;
        j.note_claim_unconfirmed(jid);
        assert_eq!(j.entries[&jid].claimed_at, 1);
        j.mark_proving(jid);
        assert_eq!(j.entries[&jid].state, JournalState::Proving);
        j.mark_fulfilling(jid);
        assert_eq!(j.entries[&jid].state, JournalState::Fulfilling);
        j.remove(jid);
        assert!(!j.entries.contains_key(&jid));
    }

    /// A proof that ends in its run takes its start back; one whose run ended first (the miner
    /// killed mid-proof) stays counted across a save and a load, and an entry written before the
    /// count existed (or with none) loads at 0 and writes none.
    #[test]
    fn unfinished_proof_starts_survive_a_restart() {
        let path = tmp_path("prove-starts");
        let mut j = JobJournal::default();
        let jid = B256::repeat_byte(0x07);
        j.mark_claimed(jid, None, 100);
        j.note_prove_start(jid);
        j.note_prove_end(jid);
        assert_eq!(j.prove_starts(jid), 0);
        assert!(!serde_json::to_string(&j).unwrap().contains("prove_starts"));
        for _ in 0..2 {
            j.note_prove_start(jid);
            j.save_to(&path).unwrap();
            j = JobJournal::load_checked_from(&path).unwrap();
        }
        assert_eq!(j.prove_starts(jid), 2);
        j.note_prove_end(jid);
        j.note_prove_end(jid);
        j.note_prove_end(jid);
        assert_eq!(j.prove_starts(jid), 0, "never below 0");
        assert_eq!(j.prove_starts(B256::ZERO), 0);
        let _ = std::fs::remove_file(&path);
    }

    /// A completed proof resets the count (it counts runs in a row); a crash-loop mark survives a
    /// save and a load and the job's own removal, holds the job for its window and its submitter's
    /// jobs of the same program for a day, and is dropped after.
    #[test]
    fn crash_loop_marks_survive_a_restart_and_expire() {
        let path = tmp_path("crash-looped");
        let mut j = JobJournal::default();
        let (jid, other) = (B256::repeat_byte(0x51), B256::repeat_byte(0x52));
        let (program, submitter) = (B256::repeat_byte(0x61), Address::repeat_byte(0x71));
        j.mark_claimed(jid, None, 100);
        j.note_prove_start(jid);
        j.note_prove_start(jid);
        j.note_prove_completed(jid);
        assert_eq!(j.prove_starts(jid), 0);

        let now = 1_800_000_000;
        assert_eq!(j.crash_loop_hold(jid, submitter, program, now), None);
        j.mark_crash_looped(jid, program, submitter, now);
        j.remove(jid);
        j.save_to(&path).unwrap();
        let j = JobJournal::load_checked_from(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(j
            .crash_loop_hold(jid, submitter, program, now + 60)
            .is_some());
        // Its submitter's other job of the same program: a day.
        let (_, left) = j
            .crash_loop_hold(other, submitter, program, now + 60)
            .unwrap();
        assert_eq!(left, CRASH_LOOP_PAIR_HOLD_SECS - 60);
        assert_eq!(
            j.crash_loop_hold(other, submitter, program, now + CRASH_LOOP_PAIR_HOLD_SECS),
            None
        );
        // Another program, or another submitter: not held.
        assert_eq!(j.crash_loop_hold(other, submitter, B256::ZERO, now), None);
        assert_eq!(j.crash_loop_hold(other, Address::ZERO, program, now), None);
        // The job itself: its window, then free.
        assert!(j
            .crash_loop_hold(jid, submitter, program, now + CRASH_LOOP_PAIR_HOLD_SECS)
            .is_some());
        assert_eq!(
            j.crash_loop_hold(jid, submitter, program, now + CRASH_LOOP_JOB_HOLD_SECS),
            None
        );
        // Expired marks are dropped at the next mark.
        let mut j = j;
        j.mark_crash_looped(other, program, submitter, now + CRASH_LOOP_JOB_HOLD_SECS);
        assert_eq!(j.crash_looped.len(), 1);
    }

    #[test]
    fn a_claims_measured_sizes_are_kept_across_a_restart() {
        let path = tmp_path("po2s");
        let _ = std::fs::remove_file(&path);
        let mut j = JobJournal::default();
        let jid = B256::repeat_byte(0x07);
        j.note_measured_po2s(jid, &[20]);
        assert!(j.measured_po2s(jid).is_empty(), "no entry, nothing to note");
        j.record_claim_intent(jid, 100, None);
        j.note_measured_po2s(jid, &[20, 19]);
        // A later claim's sizes are added: either claim's lock measured clean at its own.
        j.record_claim_intent(jid, 100, None);
        j.note_measured_po2s(jid, &[21, 20]);
        assert_eq!(j.measured_po2s(jid), vec![19, 20, 21]);
        j.save_to(&path).unwrap();
        assert_eq!(
            JobJournal::load_checked_from(&path)
                .unwrap()
                .measured_po2s(jid),
            vec![19, 20, 21]
        );
        std::fs::remove_file(&path).unwrap();
        // A breadcrumb written before sizes were recorded loads with none.
        let old: JournalEntry = serde_json::from_str(r#"{"job_id":"0x0505050505050505050505050505050505050505050505050505050505050505","claimed_at":1,"lock_deadline":9,"state":"Claimed"}"#).unwrap();
        assert!(old.measured_po2s.is_empty());
    }

    #[test]
    fn a_claims_measured_cycles_are_kept_across_a_restart() {
        let path = tmp_path("cycles");
        let _ = std::fs::remove_file(&path);
        let mut j = JobJournal::default();
        let jid = B256::repeat_byte(0x08);
        j.record_claim_intent(jid, 100, None);
        j.note_measured_cycles(jid, Some(85_000_000), Some(4));
        // A later claim without a measurement keeps the one recorded.
        j.note_measured_cycles(jid, None, None);
        j.save_to(&path).unwrap();
        let e = JobJournal::load_checked_from(&path).unwrap().entries[&jid].clone();
        assert_eq!(
            (e.measured_cycles, e.measured_execute_secs),
            (Some(85_000_000), Some(4))
        );
        std::fs::remove_file(&path).unwrap();
        // A breadcrumb written before cycles were recorded loads with none.
        let old: JournalEntry = serde_json::from_str(r#"{"job_id":"0x0505050505050505050505050505050505050505050505050505050505050505","claimed_at":1,"lock_deadline":9,"state":"Claimed"}"#).unwrap();
        assert_eq!(old.measured_cycles, None);
    }

    /// Review 7 WR-1: the journal records whose locks it holds. A miner with another key refuses
    /// to take over one with entries; an empty one, its own, or one written before the owner was
    /// recorded (then stamped at its next save) is taken over.
    #[test]
    fn a_journal_of_another_address_is_not_taken_over() {
        let a: Address = "0x00000000000000000000000000000000000000aa"
            .parse()
            .unwrap();
        let b: Address = "0x00000000000000000000000000000000000000bb"
            .parse()
            .unwrap();
        let mut j = JobJournal::default();
        j.record_claim_intent(B256::repeat_byte(1), 1, None);
        // Written before the owner was recorded: accepted, and stamped with the new owner.
        assert_eq!(j.prover, None);
        assert_eq!(j.key_changed_refusal(b), None);
        assert_eq!(j.stamped(Some(b)).prover, Some(b));
        assert_eq!(j.stamped(None).prover, None);
        // Owned by `a`: round-trips through the file, and `b` is refused.
        j.prover = Some(a);
        let path = tmp_path("owner");
        j.save_to(&path).unwrap();
        let loaded = JobJournal::load_checked_from(&path).unwrap();
        assert_eq!(loaded.prover, Some(a));
        let why = loaded
            .key_changed_refusal(b)
            .expect("another key is refused");
        assert!(
            why.contains(&format!("{a:?}"))
                && why.contains(&format!("{b:?}"))
                && why.contains("--forget-foreign-locks"),
            "{why}"
        );
        assert_eq!(loaded.key_changed_refusal(a), None);
        // Empty: nothing to lose.
        let mut empty = loaded.clone();
        empty.entries.clear();
        assert_eq!(empty.key_changed_refusal(b), None);
        // An entry that did not parse counts.
        empty.unparsed.insert("x".into(), serde_json::Value::Null);
        assert!(empty.key_changed_refusal(b).is_some());
        // An old journal without the field, or an owner that does not parse, loads as unowned.
        let text = std::fs::read_to_string(&path).unwrap();
        let text = text.replace(&format!("{a:?}"), "not-an-address");
        std::fs::write(&path, text).unwrap();
        let loaded = JobJournal::load_checked_from(&path).unwrap();
        assert_eq!(loaded.prover, None);
        assert_eq!(loaded.entries.len(), 1);
        let _ = std::fs::remove_file(&path);
    }
}
