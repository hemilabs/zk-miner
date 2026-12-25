//! The inline path's tie between an SP1 program's ELF and its `programId`, made before a claim.
//!
//! An SP1 job's `programId` is the verifying-key hash of its guest ELF, and deriving that key is
//! SP1's `setup`: minutes of CPU, which the measuring `Execute` does not pay. The ProgramRegistry's
//! `elf_hash` holds the measured and the proven bytes to one ELF, but only on its registrant's word
//! that the ELF is the program's, and anyone may register any `programId` with any ELF. A job of
//! such a program measures clean and satisfies its own journal binding (its requester computed the
//! binding from that ELF's journal); claimed, it fails in the prove worker's `setup` and its lock
//! is released at the penalty, once for every program and address a requester cares to mint.
//!
//! So the miner derives each new SP1 ELF's key once, on an SP1 measure worker
//! (`WorkerPool::derive_program_id`, where a claimed proof that needs the memory preempts it),
//! before it measures a job of it, and claims only on bytes whose key is the job's `programId`:
//!
//! - the keys are kept by the ELF's keccak ([`Vkeys`]), and on disk across restarts
//!   ([`FILE_NAME`]), so a program is set up once per host and worker build;
//! - one derivation runs at a time, so the other measure worker keeps measuring; a submitter gets
//!   [`DERIVATIONS_PER_SUBMITTER`] of them per [`WINDOW`], and the submitters turned away while
//!   the slot was held are served in the order they first asked ([`Budget`]);
//! - an ELF whose derivation ran out of time or killed its worker [`FAILURES_BEFORE_VERDICT`]
//!   times, or that SP1 refuses, is not derived again for [`FAILURE_TTL`], and a submitter whose
//!   ELFs did that [`SUBMITTER_FAILURES`] times in the window gets no more derivations there;
//! - a derivation that cannot run now (the slot or every worker busy, no memory, preempted, the
//!   miner stopping) leaves the job waiting. Nothing is claimed without the answer.
//!
//! The witness path keeps the same rule for its own jobs (`witness::runtime`, `derive_sp1_vkey`).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use alloy::primitives::{Address, B256};
use zkminer_prover::dispatcher::WorkerPool;
use zkminer_prover_protocol::BACKEND_SP1;

/// Bound on one derivation (SP1's `setup` on a measure worker's CPU: minutes for a large guest).
/// The witness path's bound for the same work.
const DERIVE_TIMEOUT: Duration = Duration::from_secs(900);
/// How many SP1 ELFs this host has not set up before one submitter may have derived in [`WINDOW`]:
/// each costs minutes of an SP1 measure worker and its host-RAM charge.
pub(crate) const DERIVATIONS_PER_SUBMITTER: usize = 3;
/// The window [`DERIVATIONS_PER_SUBMITTER`] and [`SUBMITTER_FAILURES`] count over.
pub(crate) const WINDOW: Duration = Duration::from_secs(3600);
/// Derivations of one ELF that ended without an answer (the wall clock, or its worker died) before
/// that is the ELF's: the derivation is a function of the bytes alone, so a repeat is not bad luck.
pub(crate) const FAILURES_BEFORE_VERDICT: u8 = 2;
/// How long an ELF that failed, or that SP1 refused, is remembered.
pub(crate) const FAILURE_TTL: Duration = Duration::from_secs(24 * 3600);
/// Failed derivations of one submitter's ELFs, any of them, in [`WINDOW`] after which its new ELFs
/// are not derived: one that posts a fresh slow ELF each time would otherwise hold the one slot
/// for two full bounds per ELF.
pub(crate) const SUBMITTER_FAILURES: usize = 2;
/// How long a submitter turned away because the slot was held keeps its place in line without
/// asking again. Its job asks again every [`RETRY`] or so; one that stopped asking has gone.
const WAITER_STALE: Duration = Duration::from_secs(120);
/// How long a job whose derivation could not start now waits before it asks again.
const RETRY: Duration = Duration::from_secs(20);
/// The longest a job is set aside on an ELF's verdict before the verdict is read again.
const VERDICT_RECHECK: Duration = Duration::from_secs(3600);
/// Bound on the submitters and failed ELFs remembered.
const MAX_ENTRIES: usize = 4096;
/// The keys kept, in memory and in the file.
const VKEY_ENTRIES: usize = 4096;

/// The keys' file, in the miner's directory.
const FILE_NAME: &str = "sp1_vkeys.json";
const FILE_VERSION: u32 = 1;
/// More than a full file holds (about 150 bytes an entry).
const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Why an ELF's key is not derived now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// Nothing is known against the ELF: the job asks again after `wait`.
    Later { wait: Duration, why: &'static str },
    /// The ELF's own verdict, or its submitter's, without (another) derivation: the job is set
    /// aside for `wait`.
    Verdict { wait: Duration, why: &'static str },
}

/// How a derivation the budget admitted ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Derived {
    /// The ELF's verifying-key hash.
    Vkey(B256),
    /// SP1 refused the bytes: not an ELF it derives a key for.
    Refused,
    /// The wall clock ran out, or the worker died while deriving: counted against the ELF and its
    /// submitter.
    Failed,
    /// It never ran to an answer for a reason that is not the ELF's (preempted by a claimed proof,
    /// no worker free, no memory, the miner stopping): the submitter's budget gets it back.
    NotRun,
}

/// The pre-claim derivations of new SP1 ELFs' keys: who may start one, and what is remembered of
/// those that failed (see the module docs).
#[derive(Debug, Default)]
pub(crate) struct Budget {
    in_flight: Option<B256>,
    starts: HashMap<Address, Vec<Instant>>,
    failures: HashMap<B256, (u8, Instant)>,
    submitter_failures: HashMap<Address, Vec<Instant>>,
    /// Submitters turned away while the slot was held: when first, and when they last asked.
    waiting: HashMap<Address, (Instant, Instant)>,
}

impl Budget {
    /// Whether `submitter`'s ELF `elf` may be derived now. If so it is counted and in flight until
    /// [`Self::finish`].
    pub(crate) fn admit(
        &mut self,
        submitter: Address,
        elf: B256,
        now: Instant,
    ) -> Result<(), Refusal> {
        if let Some((n, at)) = self.failures.get(&elf) {
            let age = now.saturating_duration_since(*at);
            if age < FAILURE_TTL && *n >= FAILURES_BEFORE_VERDICT {
                return Err(Refusal::Verdict {
                    wait: (FAILURE_TTL - age).min(VERDICT_RECHECK),
                    why: "its SP1 program's ELF could not be set up (refused, out of time, or its \
                          worker died)",
                });
            }
        }
        let mut healed = false;
        if let Some(failed) = self.submitter_failures.get_mut(&submitter) {
            failed.retain(|t| now.saturating_duration_since(*t) < WINDOW);
            if let (true, Some(oldest)) = (failed.len() >= SUBMITTER_FAILURES, failed.first()) {
                return Err(Refusal::Verdict {
                    wait: WINDOW.saturating_sub(now.saturating_duration_since(*oldest)),
                    why: "its submitter's SP1 programs failed their set-up: no more of them are \
                          set up for now",
                });
            }
            healed = failed.is_empty();
        }
        if healed {
            self.submitter_failures.remove(&submitter);
        }
        self.waiting
            .retain(|_, (_, last)| now.saturating_duration_since(*last) < WAITER_STALE);
        let mine = self.waiting.get(&submitter).map(|(first, _)| *first);
        let ahead = self
            .waiting
            .iter()
            .any(|(s, (first, _))| *s != submitter && mine.is_none_or(|mine| *first < mine));
        if self.in_flight.is_some() || ahead {
            let e = self.waiting.entry(submitter).or_insert((now, now));
            e.1 = now;
            if self.waiting.len() > MAX_ENTRIES {
                let oldest = self
                    .waiting
                    .iter()
                    .filter(|(s, _)| **s != submitter)
                    .min_by_key(|(_, (_, last))| *last)
                    .map(|(s, _)| *s);
                if let Some(s) = oldest {
                    self.waiting.remove(&s);
                }
            }
            return Err(Refusal::Later {
                wait: RETRY,
                why: "waiting its turn for an SP1 program set-up",
            });
        }
        let starts = self.starts.entry(submitter).or_default();
        starts.retain(|t| now.saturating_duration_since(*t) < WINDOW);
        if let (true, Some(oldest)) = (starts.len() >= DERIVATIONS_PER_SUBMITTER, starts.first()) {
            // Out of its own budget: it gives up its place in line, which would hold the others
            // back for as long as it keeps asking.
            let wait = WINDOW.saturating_sub(now.saturating_duration_since(*oldest));
            self.waiting.remove(&submitter);
            return Err(Refusal::Later {
                wait: wait.max(RETRY),
                why: "its submitter had several new SP1 programs set up in the last hour",
            });
        }
        starts.push(now);
        self.in_flight = Some(elf);
        self.waiting.remove(&submitter);
        if self.starts.len() > MAX_ENTRIES {
            self.starts.retain(|s, at| {
                *s == submitter
                    || at
                        .iter()
                        .any(|t| now.saturating_duration_since(*t) < WINDOW)
            });
        }
        Ok(())
    }

    /// The derivation [`Self::admit`] let `submitter` start for `elf` ended as `end`.
    pub(crate) fn finish(&mut self, submitter: Address, elf: B256, end: Derived, now: Instant) {
        if self.in_flight == Some(elf) {
            self.in_flight = None;
        }
        match end {
            Derived::Vkey(_) => {
                self.failures.remove(&elf);
            }
            Derived::Refused => {
                self.make_room_for_failure(now);
                self.failures.insert(elf, (FAILURES_BEFORE_VERDICT, now));
            }
            Derived::Failed => {
                self.make_room_for_failure(now);
                let e = self.failures.entry(elf).or_insert((0, now));
                if now.saturating_duration_since(e.1) >= FAILURE_TTL {
                    *e = (0, now);
                }
                e.0 = e.0.saturating_add(1);
                e.1 = now;
                // And against the submitter, whichever of its ELFs it was.
                if self.submitter_failures.len() >= MAX_ENTRIES {
                    self.submitter_failures.retain(|s, f| {
                        *s == submitter
                            || f.iter().any(|t| now.saturating_duration_since(*t) < WINDOW)
                    });
                }
                self.submitter_failures
                    .entry(submitter)
                    .or_default()
                    .push(now);
            }
            Derived::NotRun => {
                if let Some(starts) = self.starts.get_mut(&submitter) {
                    starts.pop();
                }
            }
        }
    }

    /// `submitter`'s ELF needs no derivation after all (another's derivation answered it): it
    /// leaves the line.
    fn settled(&mut self, submitter: Address) {
        self.waiting.remove(&submitter);
    }

    fn make_room_for_failure(&mut self, now: Instant) {
        if self.failures.len() >= MAX_ENTRIES {
            self.failures
                .retain(|_, (_, at)| now.saturating_duration_since(*at) < FAILURE_TTL);
        }
        if self.failures.len() >= MAX_ENTRIES {
            // Every one still live: the one seen longest ago goes.
            if let Some(oldest) = self
                .failures
                .iter()
                .min_by_key(|(_, (_, at))| *at)
                .map(|(k, _)| *k)
            {
                self.failures.remove(&oldest);
            }
        }
    }
}

/// The keys derived so far, by the keccak of the ELF. A full set drops its least recently used
/// entry, never all at once, so a program in use stays.
#[derive(Debug)]
pub(crate) struct Vkeys {
    capacity: usize,
    tick: u64,
    map: HashMap<B256, (B256, u64)>,
}

impl Vkeys {
    pub(crate) fn new(capacity: usize) -> Self {
        Vkeys {
            capacity: capacity.max(1),
            tick: 0,
            map: HashMap::new(),
        }
    }

    /// The key of the ELF `elf`, if derived; marks it used.
    pub(crate) fn get(&mut self, elf: &B256) -> Option<B256> {
        self.tick += 1;
        let tick = self.tick;
        let e = self.map.get_mut(elf)?;
        e.1 = tick;
        Some(e.0)
    }

    pub(crate) fn insert(&mut self, elf: B256, vkey: B256) {
        self.tick += 1;
        let tick = self.tick;
        if self.map.len() >= self.capacity && !self.map.contains_key(&elf) {
            if let Some(oldest) = self
                .map
                .iter()
                .min_by_key(|(_, (_, t))| *t)
                .map(|(k, _)| *k)
            {
                self.map.remove(&oldest);
            }
        }
        self.map.insert(elf, (vkey, tick));
    }

    /// Every (ELF keccak, key), least recently used first.
    fn in_order(&self) -> Vec<(B256, B256)> {
        let mut v: Vec<_> = self.map.iter().map(|(k, (id, t))| (*t, *k, *id)).collect();
        v.sort_unstable_by_key(|e| e.0);
        v.into_iter().map(|(_, k, id)| (k, id)).collect()
    }
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct VkeyEntry {
    elf: String,
    vkey: String,
}

/// The keys' file: which SP1 workers derived them (a key is a function of the ELF and of the SDK's
/// circuit version), and the keys, least recently used first.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct VkeyFile {
    version: u32,
    build: String,
    vkeys: Vec<VkeyEntry>,
}

/// A 32-byte value as this file writes it: `0x` and 64 hex digits, nothing else.
fn parse_b256(s: &str) -> Option<B256> {
    let hex = s.strip_prefix("0x")?;
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| s.parse::<B256>().ok())
        .flatten()
}

/// The keys in `path`'s file as workers of `build` derived them: `Ok(empty)` when there is no
/// file, `Err` (why) when it is not a whole, well-formed record of that build. Nothing of such a
/// file is used: every key is then derived again.
fn read_file(path: &Path, build: &str) -> Result<Vec<(B256, B256)>, String> {
    let len = match std::fs::metadata(path) {
        Ok(m) => m.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.to_string()),
    };
    if len > MAX_FILE_BYTES {
        return Err(format!("{len} bytes, more than a record holds"));
    }
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let file: VkeyFile =
        serde_json::from_str(&text).map_err(|e| format!("not a record of keys ({e})"))?;
    if file.version != FILE_VERSION {
        return Err(format!(
            "format version {}, not {FILE_VERSION}",
            file.version
        ));
    }
    if file.build != build {
        return Err("derived by other SP1 workers than this miner runs".into());
    }
    if file.vkeys.len() > VKEY_ENTRIES {
        return Err(format!(
            "{} keys, more than a record holds",
            file.vkeys.len()
        ));
    }
    let mut seen = HashSet::new();
    let mut keys = Vec::with_capacity(file.vkeys.len());
    for e in &file.vkeys {
        let (Some(elf), Some(vkey)) = (parse_b256(&e.elf), parse_b256(&e.vkey)) else {
            return Err("an entry is not two 32-byte hashes".into());
        };
        if !seen.insert(elf) {
            return Err("an ELF is listed twice".into());
        }
        keys.push((elf, vkey));
    }
    Ok(keys)
}

/// Writes `keys` for `build` to `path`: a temporary file, then a rename, so a reader sees the old
/// file or the new one.
fn write_file(path: &Path, build: &str, keys: &[(B256, B256)]) -> std::io::Result<()> {
    let file = VkeyFile {
        version: FILE_VERSION,
        build: build.to_string(),
        vkeys: keys
            .iter()
            .map(|(elf, vkey)| VkeyEntry {
                elf: format!("{elf:#x}"),
                vkey: format!("{vkey:#x}"),
            })
            .collect(),
    };
    let text = serde_json::to_string(&file).map_err(std::io::Error::other)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{}.tmp", std::process::id()));
    let tmp = path.with_file_name(name);
    std::fs::write(&tmp, text)
        .and_then(|()| std::fs::rename(&tmp, path))
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })
}

/// Where the keys are kept on disk, and for which workers.
#[derive(Debug, Clone)]
struct Store {
    path: PathBuf,
    build: String,
    /// False for a watch-only run, which reads the miner's file and never writes it.
    writable: bool,
}

/// The keys to write to the store after a derivation: where, for which workers, and all of them.
#[derive(Debug)]
pub(crate) struct KeysToWrite {
    path: PathBuf,
    build: String,
    keys: Vec<(B256, B256)>,
}

impl KeysToWrite {
    fn write(&self) -> std::io::Result<()> {
        write_file(&self.path, &self.build, &self.keys)
    }
}

/// The keys and the derivation budget of one miner.
#[derive(Debug)]
pub(crate) struct Binder {
    vkeys: Vkeys,
    budget: Budget,
    store: Option<Store>,
}

impl Binder {
    pub(crate) fn new(capacity: usize) -> Self {
        Binder {
            vkeys: Vkeys::new(capacity),
            budget: Budget::default(),
            store: None,
        }
    }

    /// Keeps the keys in `path` from now on, as workers of `build` derive them, starting with the
    /// ones its file held (`loaded`, from [`read_file`]). A file that is not a valid record is said
    /// and left to be written over.
    fn attach(
        &mut self,
        path: PathBuf,
        build: String,
        writable: bool,
        loaded: Result<Vec<(B256, B256)>, String>,
    ) {
        match loaded {
            Ok(keys) => {
                if !keys.is_empty() {
                    tracing::info!(
                        "{} SP1 program set-up(s) read from {}: those programs are not set up again",
                        keys.len(),
                        path.display()
                    );
                }
                // Under the keys derived in this run, which are the newer.
                let derived = self.vkeys.in_order();
                for (elf, vkey) in keys.into_iter().chain(derived) {
                    self.vkeys.insert(elf, vkey);
                }
            }
            Err(why) => tracing::warn!(
                "{}: {why}; its SP1 program set-ups are not used, and each program is set up \
                 again before its first claim",
                path.display()
            ),
        }
        self.store = Some(Store {
            path,
            build,
            writable,
        });
    }

    /// The key of the ELF `elf`, if derived.
    pub(crate) fn vkey(&mut self, elf: &B256) -> Option<B256> {
        self.vkeys.get(elf)
    }

    /// Whether a derivation of `submitter`'s ELF `elf` may start now ([`Budget::admit`]).
    pub(crate) fn begin(
        &mut self,
        submitter: Address,
        elf: B256,
        now: Instant,
    ) -> Result<(), Refusal> {
        self.budget.admit(submitter, elf, now)
    }

    /// The derivation [`Self::begin`] admitted ended as `end`: a key is kept. Returns what to
    /// write to disk, if anything.
    pub(crate) fn end(
        &mut self,
        submitter: Address,
        elf: B256,
        end: Derived,
        now: Instant,
    ) -> Option<KeysToWrite> {
        self.budget.finish(submitter, elf, end, now);
        let Derived::Vkey(vkey) = end else {
            return None;
        };
        self.vkeys.insert(elf, vkey);
        let store = self.store.as_ref().filter(|s| s.writable)?;
        Some(KeysToWrite {
            path: store.path.clone(),
            build: store.build.clone(),
            keys: self.vkeys.in_order(),
        })
    }
}

static BINDER: LazyLock<Mutex<Binder>> = LazyLock::new(|| Mutex::new(Binder::new(VKEY_ENTRIES)));

fn binder() -> MutexGuard<'static, Binder> {
    BINDER.lock().unwrap_or_else(|e| e.into_inner())
}

/// The SP1 workers a key is derived and proven by here, as they named themselves at their
/// handshake (SDK circuit version and worker version of every SP1 proving slot; the measure
/// workers run the first one's binary). `None` while no slot has completed one.
fn worker_build(pool: &WorkerPool) -> Option<String> {
    let mut builds: Vec<String> = pool
        .worker_builds(BACKEND_SP1)
        .into_iter()
        .filter_map(|(_, build)| build)
        .map(|(sdk, worker)| format!("{sdk} / {worker}"))
        .collect();
    builds.sort();
    builds.dedup();
    (!builds.is_empty()).then(|| builds.join(", "))
}

/// Reads the keys' file once, as soon as the SP1 workers' build is known.
async fn attach_store() {
    if binder().store.is_some() {
        return;
    }
    let Some(build) = zkminer_prover::engine::worker_pool().and_then(worker_build) else {
        return;
    };
    let path = zkminer_config::ZkMinerConfig::default_dir().join(FILE_NAME);
    let writable = !super::watch_only();
    // The read is a file of up to 2 MiB: off the async runtime, and not under the lock.
    let _ = tokio::task::spawn_blocking(move || {
        let loaded = read_file(&path, &build);
        let mut b = binder();
        if b.store.is_none() {
            b.attach(path, build, writable, loaded);
        }
    })
    .await;
}

/// The verifying-key hash of the SP1 ELF whose keccak is `elf`, if this host derived it: from
/// memory or the file, never by a derivation.
pub(crate) async fn known(elf: B256) -> Option<B256> {
    attach_store().await;
    binder().vkey(&elf)
}

/// What is known of whether an SP1 ELF is a job's program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Binding {
    /// The ELF's verifying-key hash is the `programId`.
    Bound,
    /// It is this other hash: the ELF is not the job's program.
    Mismatch(B256),
    /// Not derived, and not derived now.
    Deferred(Refusal),
}

impl Binding {
    fn of(vkey: B256, program_id: B256) -> Self {
        if vkey == program_id {
            Binding::Bound
        } else {
            Binding::Mismatch(vkey)
        }
    }
}

/// One derivation on an SP1 measure worker. Nothing here waits for a worker: one that is busy,
/// has no memory or is preempted by a claimed proof is [`Derived::NotRun`], and the job asks again.
fn derive(pool: &WorkerPool, elf: &[u8]) -> Derived {
    use zkminer_prover_protocol::types as t;
    let stopping =
        || pool.is_closing() || super::SHUTTING_DOWN.load(std::sync::atomic::Ordering::SeqCst);
    if stopping() {
        return Derived::NotRun;
    }
    match pool.derive_program_id(BACKEND_SP1, elf, Some(DERIVE_TIMEOUT)) {
        Ok(d) => {
            tracing::info!(
                "SP1 program set-up: the ELF's verifying key was derived in {:.0}s",
                d.duration_secs
            );
            Derived::Vkey(B256::from(d.program_id))
        }
        Err(e) => {
            let why = zkminer_chain::programs::sanitize_log(&format!("{e:#}"));
            if e.downcast_ref::<t::ProgramIdRefused>().is_some() {
                tracing::warn!("SP1 program set-up: SP1 refused the ELF: {why}");
                return Derived::Refused;
            }
            // The derivation is a function of the bytes alone: the wall clock (over the whole
            // bound) or a death while deriving counts against the ELF. Not while the workers are
            // being stopped, which ends it the same way.
            let failed = e.downcast_ref::<t::MeasureWallClockTimeout>().is_some()
                || e.downcast_ref::<t::MeasureWorkerDied>().is_some();
            if failed && !stopping() {
                tracing::warn!("SP1 program set-up failed: {why}");
                return Derived::Failed;
            }
            tracing::debug!("SP1 program set-up did not run now: {why}");
            Derived::NotRun
        }
    }
}

/// Ends an admitted derivation however its thread ends, so a panic there cannot hold the one slot
/// for good.
struct Admitted {
    submitter: Address,
    elf: B256,
    end: Derived,
}

impl Drop for Admitted {
    fn drop(&mut self) {
        let save = binder().end(self.submitter, self.elf, self.end, Instant::now());
        if let Some(keys) = save {
            if let Err(e) = keys.write() {
                tracing::warn!(
                    "{}: could not be written ({e}); SP1 programs set up in this run are set up \
                     again after a restart",
                    keys.path.display()
                );
            }
        }
    }
}

/// Whether the SP1 ELF `elf` (keccak `elf_keccak`) is the program `program_id`, deriving its key
/// on a measure worker if this host has not yet and the budget admits `submitter`'s ELF now.
pub(crate) async fn bind(
    program_id: B256,
    submitter: Address,
    elf_keccak: B256,
    elf: Arc<Vec<u8>>,
) -> Binding {
    attach_store().await;
    if let Some(vkey) = {
        let mut b = binder();
        let vkey = b.vkey(&elf_keccak);
        if vkey.is_some() {
            b.budget.settled(submitter);
        }
        vkey
    } {
        return Binding::of(vkey, program_id);
    }
    // Only on a dedicated measure worker: derived on a prove worker, a timeout would kill that
    // worker and its GPU server.
    let Some(pool) = zkminer_prover::engine::worker_pool()
        .filter(|p| p.measure_worker_count(BACKEND_SP1).is_some_and(|n| n > 0))
    else {
        return Binding::Deferred(Refusal::Later {
            wait: Duration::from_secs(60),
            why: "no SP1 measure worker to set its program up on",
        });
    };
    if let Err(refusal) = binder().begin(submitter, elf_keccak, Instant::now()) {
        return Binding::Deferred(refusal);
    }
    tracing::info!(
        "SP1 program {}: setting it up once before its first job is measured or claimed (its \
         ELF's verifying key is derived on a measure worker; minutes for a large guest)",
        super::short_id(program_id)
    );
    // Everything after the admission runs on the blocking thread, its end recorded there: a caller
    // that drops this future leaves a derivation running, which keeps its place until it is over.
    let derived = tokio::task::spawn_blocking(move || {
        let mut admitted = Admitted {
            submitter,
            elf: elf_keccak,
            end: Derived::NotRun,
        };
        admitted.end = derive(pool, &elf);
        admitted.end
    })
    .await
    .unwrap_or(Derived::NotRun);
    match derived {
        Derived::Vkey(vkey) => Binding::of(vkey, program_id),
        Derived::Refused => Binding::Deferred(Refusal::Verdict {
            wait: VERDICT_RECHECK,
            why: "its SP1 program's ELF could not be set up (refused, out of time, or its worker \
                  died)",
        }),
        Derived::Failed => Binding::Deferred(Refusal::Later {
            wait: Duration::from_secs(60),
            why: "its SP1 program's set-up ran out of time or lost its worker",
        }),
        Derived::NotRun => Binding::Deferred(Refusal::Later {
            wait: RETRY,
            why: "its SP1 program's set-up could not run now (workers busy, or no memory)",
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn elf(n: u8) -> B256 {
        B256::repeat_byte(n)
    }

    fn attach(b: &mut Binder, path: &Path, build: &str, writable: bool) {
        b.attach(
            path.to_path_buf(),
            build.into(),
            writable,
            read_file(path, build),
        );
    }

    fn later(r: Result<(), Refusal>) -> bool {
        matches!(r, Err(Refusal::Later { .. }))
    }

    fn verdict(r: Result<(), Refusal>) -> bool {
        matches!(r, Err(Refusal::Verdict { .. }))
    }

    /// A key that is not the job's program id is a mismatch, whoever asks and however often, and
    /// is derived once: the second job of the ELF needs no derivation.
    #[test]
    fn a_derived_key_decides_every_job_of_its_elf_without_another_derivation() {
        let now = Instant::now();
        let (a, b) = (Address::repeat_byte(1), Address::repeat_byte(2));
        let (program, other) = (B256::repeat_byte(0xAA), B256::repeat_byte(0xBB));
        let mut binder = Binder::new(8);
        assert_eq!(binder.vkey(&elf(1)), None, "nothing is known before");
        binder.begin(a, elf(1), now).unwrap();
        assert!(binder.end(a, elf(1), Derived::Vkey(other), now).is_none());
        let vkey = binder.vkey(&elf(1)).expect("kept");
        assert_eq!(Binding::of(vkey, program), Binding::Mismatch(other));
        assert_eq!(Binding::of(vkey, other), Binding::Bound);
        // The slot is free again, and the answer did not cost the submitter a failure.
        binder.begin(b, elf(2), now).unwrap();
    }

    /// One derivation at a time, a few per submitter per window (a start that never ran is given
    /// back), and an ELF that failed twice is the ELF's verdict without a third try.
    #[test]
    fn derivations_are_bounded_per_submitter_and_failures_are_remembered() {
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let (a, b) = (Address::repeat_byte(1), Address::repeat_byte(2));
        let mut g = Budget::default();
        g.admit(a, elf(1), at(0)).unwrap();
        // One at a time, whoever asks.
        assert!(later(g.admit(b, elf(2), at(0))));
        g.finish(a, elf(1), Derived::Vkey(B256::ZERO), at(1));
        // B was turned away first, so A's next ELF waits behind it.
        assert!(later(g.admit(a, elf(3), at(1))));
        g.admit(b, elf(2), at(2)).unwrap();
        // Never ran (preempted, no worker): the budget gets it back, and A, in line since, is next.
        g.finish(b, elf(2), Derived::NotRun, at(3));
        assert!(later(g.admit(b, elf(2), at(3))));
        g.admit(a, elf(3), at(4)).unwrap();
        g.finish(a, elf(3), Derived::Vkey(B256::ZERO), at(5));
        for n in 0..DERIVATIONS_PER_SUBMITTER as u8 {
            g.admit(b, elf(10 + n), at(6)).unwrap();
            g.finish(b, elf(10 + n), Derived::Vkey(B256::ZERO), at(6));
        }
        // B's budget for the window is spent, and it does not hold the line meanwhile.
        assert!(later(g.admit(b, elf(20), at(7))));
        g.admit(a, elf(4), at(8)).unwrap();
        g.finish(a, elf(4), Derived::Vkey(B256::ZERO), at(8));
        // The window passes.
        let later_on = at(10) + WINDOW;
        g.admit(b, elf(20), later_on).unwrap();
        g.finish(b, elf(20), Derived::Failed, later_on);
        // One failure is tried again (by another submitter here); the second is the verdict.
        g.admit(a, elf(20), later_on).unwrap();
        g.finish(a, elf(20), Derived::Failed, later_on);
        assert!(verdict(g.admit(a, elf(20), later_on)));
        assert!(verdict(g.admit(Address::repeat_byte(9), elf(20), later_on)));
        // The verdict lapses.
        let healed = later_on + FAILURE_TTL + Duration::from_secs(1);
        g.admit(Address::repeat_byte(9), elf(20), healed).unwrap();
    }

    /// A submitter whose ELFs keep failing gets no more derivations in the window, and an ELF SP1
    /// refuses is not derived again.
    #[test]
    fn a_failing_submitter_and_a_refused_elf_are_not_derived_again() {
        let now = Instant::now();
        let (a, b) = (Address::repeat_byte(1), Address::repeat_byte(2));
        let mut g = Budget::default();
        for n in 0..SUBMITTER_FAILURES as u8 {
            g.admit(a, elf(n), now).unwrap();
            g.finish(a, elf(n), Derived::Failed, now);
        }
        assert!(verdict(g.admit(a, elf(50), now)), "a fresh ELF of A's");
        // Another submitter is not held to A's failures.
        g.admit(b, elf(50), now).unwrap();
        g.finish(b, elf(50), Derived::Refused, now);
        assert!(verdict(g.admit(b, elf(50), now)));
        assert!(
            g.submitter_failures.get(&b).is_none_or(|f| f.is_empty()),
            "a refusal is the ELF's, not held against its submitter's other ELFs"
        );
        // A's hold lapses with the window.
        g.admit(a, elf(51), now + WINDOW + Duration::from_secs(1))
            .unwrap();
    }

    /// A submitter that stopped asking loses its place, so it cannot hold the slot for good, and
    /// one whose ELF another derivation answered leaves the line at once.
    #[test]
    fn the_line_does_not_wait_for_a_submitter_that_left() {
        let now = Instant::now();
        let (a, b, c) = (
            Address::repeat_byte(1),
            Address::repeat_byte(2),
            Address::repeat_byte(3),
        );
        let mut g = Budget::default();
        g.admit(a, elf(1), now).unwrap();
        assert!(later(g.admit(b, elf(2), now)));
        assert!(later(g.admit(c, elf(3), now + Duration::from_secs(1))));
        g.finish(a, elf(1), Derived::Vkey(B256::ZERO), now);
        // B was turned away first: C waits for it while B may still ask.
        assert!(later(g.admit(c, elf(3), now + Duration::from_secs(2))));
        // B never asks again: once that makes it stale, C (which kept asking) is served.
        let stale = now + WAITER_STALE + Duration::from_secs(1);
        g.admit(c, elf(3), stale).unwrap();
        g.finish(c, elf(3), Derived::Vkey(B256::ZERO), stale);

        let mut g = Budget::default();
        g.admit(a, elf(1), now).unwrap();
        assert!(later(g.admit(b, elf(1), now)));
        g.finish(a, elf(1), Derived::Vkey(B256::ZERO), now);
        g.settled(b);
        g.admit(c, elf(3), now).unwrap();
    }

    /// The least recently used key goes first, and a key in use stays.
    #[test]
    fn a_full_key_set_drops_the_least_recently_used() {
        let mut v = Vkeys::new(2);
        v.insert(elf(1), elf(0xA1));
        v.insert(elf(2), elf(0xA2));
        assert_eq!(v.get(&elf(1)), Some(elf(0xA1)));
        v.insert(elf(3), elf(0xA3));
        assert_eq!(v.get(&elf(2)), None);
        assert_eq!(v.get(&elf(1)), Some(elf(0xA1)));
        assert_eq!(v.get(&elf(3)), Some(elf(0xA3)));
    }

    /// The keys survive a restart under the same worker build, and only then; a file that is not
    /// a whole record is not used at all.
    #[test]
    fn keys_are_kept_across_restarts_and_the_file_is_checked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        let now = Instant::now();
        let a = Address::repeat_byte(1);
        let build = "sp1-sdk v6 / 1.0";

        let mut first = Binder::new(8);
        attach(&mut first, &path, build, true);
        first.begin(a, elf(1), now).unwrap();
        first
            .end(a, elf(1), Derived::Vkey(elf(0xA1)), now)
            .expect("a key is written")
            .write()
            .unwrap();
        // A failure writes nothing.
        first.begin(a, elf(2), now).unwrap();
        assert!(first.end(a, elf(2), Derived::Failed, now).is_none());

        let mut second = Binder::new(8);
        attach(&mut second, &path, build, true);
        assert_eq!(second.vkey(&elf(1)), Some(elf(0xA1)));
        assert_eq!(second.vkey(&elf(2)), None);

        // Other workers (another SDK circuit version derives other keys): nothing is used.
        let mut other = Binder::new(8);
        attach(&mut other, &path, "sp1-sdk v7 / 1.0", true);
        assert_eq!(other.vkey(&elf(1)), None);

        // A watch-only run reads the file and never writes it.
        let mut watch = Binder::new(8);
        attach(&mut watch, &path, build, false);
        assert_eq!(watch.vkey(&elf(1)), Some(elf(0xA1)));
        watch.begin(a, elf(3), now).unwrap();
        assert!(watch
            .end(a, elf(3), Derived::Vkey(elf(0xA3)), now)
            .is_none());
        assert_eq!(watch.vkey(&elf(3)), Some(elf(0xA3)), "kept in memory");

        let entry = |elf: &str, vkey: &str| format!(r#"{{"elf":"{elf}","vkey":"{vkey}"}}"#);
        let file = |version: u32, entries: &[String]| {
            format!(
                r#"{{"version":{version},"build":"{build}","vkeys":[{}]}}"#,
                entries.join(",")
            )
        };
        let (h1, h2) = (format!("{:#x}", elf(1)), format!("{:#x}", elf(2)));
        let good = file(FILE_VERSION, &[entry(&h1, &h2)]);
        std::fs::write(&path, &good).unwrap();
        assert_eq!(read_file(&path, build), Ok(vec![(elf(1), elf(2))]));
        for bad in [
            "not json".to_string(),
            file(FILE_VERSION + 1, &[entry(&h1, &h2)]),
            // Not 32 bytes, not hex, no prefix.
            file(FILE_VERSION, &[entry("0x1234", &h2)]),
            file(FILE_VERSION, &[entry(&h1, &h2.replace("0x02", "0xzz"))]),
            file(FILE_VERSION, &[entry(&h1[2..], &h2)]),
            // The same ELF twice.
            file(FILE_VERSION, &[entry(&h1, &h2), entry(&h1, &h1)]),
            // A field this build does not know.
            good.replace(r#""version""#, r#""extra":1,"version""#),
            // Cut short.
            good[..good.len() - 4].to_string(),
        ] {
            std::fs::write(&path, &bad).unwrap();
            assert!(read_file(&path, build).is_err(), "{bad}");
            let mut b = Binder::new(8);
            attach(&mut b, &path, build, true);
            assert_eq!(b.vkey(&elf(1)), None, "{bad}");
        }
        // Too many entries, and too large a file.
        let many: Vec<String> = (0..=VKEY_ENTRIES as u64)
            .map(|n| {
                entry(
                    &format!("{:#x}", B256::from(alloy::primitives::U256::from(n))),
                    &h2,
                )
            })
            .collect();
        std::fs::write(&path, file(FILE_VERSION, &many)).unwrap();
        assert!(read_file(&path, build).is_err());
        std::fs::write(&path, vec![b' '; MAX_FILE_BYTES as usize + 1]).unwrap();
        assert!(read_file(&path, build).is_err());
        // No file is no keys, and not an error.
        std::fs::remove_file(&path).unwrap();
        assert_eq!(read_file(&path, build), Ok(Vec::new()));
    }
}
