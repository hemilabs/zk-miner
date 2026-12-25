//! Confinement of the processes that run requester guests outside the sandbox profiles: the miner's
//! inline measuring and proving workers (risc0, SP1, OpenVM) and, through [`crate::supervise`], the
//! `sp1-gpu-server` an SP1 worker starts.
//!
//! Workers that run requester guests are confined: before a worker runs any guest (or does any GPU
//! work, whose caches a later guest-free process would read), it calls [`confine_all_threads`] once,
//! and from then on the process, every thread it has and everything it starts can only:
//!
//! - **sockets**: what its [`Sockets`] policy leaves (see [`crate::netdeny`]): nothing at all for
//!   the risc0 and OpenVM workers and a measuring SP1 worker; for a proving SP1 worker, only the
//!   connection to its own server that it made before;
//! - **files** (Landlock): read the system's files ([`system_read_paths`]) and the paths the worker
//!   names with [`Rights::READ`], execute only what it names with [`Rights::EXEC`] (and the dynamic
//!   loader), write only below what it names with [`Rights::WRITE`] (its private temporary
//!   directory, GPU caches it needs, `/dev/shm` where needed), open only the device nodes it names
//!   with [`Rights::DEVICE`]. Of the directory its executable is in it reads only what a release
//!   ships beside a worker ([`Confinement::allow_own_dir`]), never the directory as a whole: a
//!   worker may be installed beside the miner, in the directory that holds the key. Anything else,
//!   the user's home first of all (dotfiles, `~/.config`, `~/.zkminer` with the key file, the
//!   config and the lock journal), is out of reach, for reading and writing alike, and so are
//!   the miner's files and the host's secrets in `/etc` ([`ETC_DENIED`]). What the system's paths
//!   hold (`/usr`, `/opt`) is readable whatever it is, so the miner starts no worker while a
//!   secret of its own lies there ([`refuse_guest_workers`]). TCP bind and connect are refused by
//!   Landlock too;
//! - **other processes**: no signal to, and no `ptrace`-class access (`/proc/<pid>/mem`, `environ`,
//!   `fd`) to, a process outside its Landlock domain (the miner, other workers); no abstract Unix
//!   socket of another domain. The miner can still signal it;
//! - **kernel surface**: no namespace and no mount, no `userfaultfd`, `perf_event_open` or file
//!   handles, no metadata writes (mode, owner, extended attributes, times), and nothing that
//!   controls the host (modules, `kexec`, `reboot`, the clock, swap, port I/O; see
//!   [`crate::netdeny`]);
//! - **capabilities**: none, on any thread. A worker drops them all first thing in `main`, while
//!   it has one thread ([`crate::drop_all_capabilities`]: a miner run as root would otherwise hand
//!   them to its guests); the confinement checks it and refuses otherwise.
//!
//! Since Landlock does not govern the path walk (a `stat` or a lookup reaches any directory), a
//! process confines itself only where no filesystem it can reach is a network or FUSE filesystem or
//! an automount map ([`crate::localfs`]): it refuses before applying anything, and checks again
//! after.
//!
//! Landlock is applied to every thread at once with `LANDLOCK_RESTRICT_SELF_TSYNC` (ABI 8). On an
//! older kernel the process must still be single-threaded, or confinement fails. Everything fails
//! closed: on any error the caller must not run the guest.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use landlock::{
    Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, PathBeneath, PathFd,
    RestrictSelfAttr, Ruleset, RulesetAttr, RulesetCreated, RulesetCreatedAttr, RulesetStatus,
    Scope, ABI,
};

pub use crate::netdeny::{OpenSocket, Sockets};
use crate::reach::{self, EntryKind, LibraryDir, Protected};
use crate::restrict::{landlock_abi, thread_count, MIN_LANDLOCK_ABI};
use crate::{localfs, netdeny, SandboxError};

/// The Landlock ABI with `LANDLOCK_RESTRICT_SELF_TSYNC`.
pub const TSYNC_LANDLOCK_ABI: i32 = 8;

/// Set once this process has applied any part of its confinement.
static INSTALLED: AtomicBool = AtomicBool::new(false);
/// Serialises [`confine_all_threads`], so two threads never stack two confinements.
static INSTALL: Mutex<()> = Mutex::new(());
/// What [`confine_all_threads`] applied, once it succeeded.
static REPORT: OnceLock<ConfinementReport> = OnceLock::new();
/// The socket policy and granted paths [`confine_all_threads`] applied, for [`recheck`].
static APPLIED: OnceLock<(Sockets, Vec<PathBuf>)> = OnceLock::new();

/// The exit code of a confined process whose mount watch found a filesystem within reach that is
/// not local ([`crate::localfs`]), mounted after it confined itself. 78 is `EX_CONFIG`.
pub const EXIT_NOT_LOCAL: i32 = 78;

/// What a confined process may do below one path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rights(u8);

impl Rights {
    /// Read files and list directories.
    pub const READ: Rights = Rights(1);
    /// Read and execute files (and list directories).
    pub const EXEC: Rights = Rights(2);
    /// Read, create, write, truncate, rename and remove regular files and directories. No devices,
    /// sockets, fifos or symlinks, and no execution unless [`Rights::EXEC`] is given too.
    pub const WRITE: Rights = Rights(4);
    /// Open device nodes for reading and writing, with their ioctls.
    pub const DEVICE: Rights = Rights(8);
    /// Create Unix sockets (`bind` to a path).
    pub const MAKE_SOCK: Rights = Rights(16);
    /// List a directory, nothing more.
    pub const LIST: Rights = Rights(32);

    fn has(self, other: Rights) -> bool {
        self.0 & other.0 != 0
    }

    /// The Landlock rights for a directory (`dir`) or a file.
    fn access(self, dir: bool) -> BitFlags<AccessFs> {
        let mut a = BitFlags::<AccessFs>::empty();
        if self.has(Rights::READ) {
            a |= AccessFs::ReadFile | AccessFs::ReadDir;
        }
        if self.has(Rights::EXEC) {
            a |= AccessFs::ReadFile | AccessFs::ReadDir | AccessFs::Execute;
        }
        if self.has(Rights::WRITE) {
            a |= AccessFs::ReadFile
                | AccessFs::ReadDir
                | AccessFs::WriteFile
                | AccessFs::Truncate
                | AccessFs::RemoveFile
                | AccessFs::RemoveDir
                | AccessFs::MakeReg
                | AccessFs::MakeDir
                | AccessFs::Refer;
        }
        if self.has(Rights::DEVICE) {
            a |= AccessFs::ReadFile | AccessFs::ReadDir | AccessFs::WriteFile | AccessFs::IoctlDev;
        }
        if self.has(Rights::MAKE_SOCK) {
            a |= AccessFs::MakeSock;
        }
        if self.has(Rights::LIST) {
            a |= AccessFs::ReadDir;
        }
        if dir {
            a
        } else {
            a & AccessFs::from_file(ABI::V9)
        }
    }
}

impl std::ops::BitOr for Rights {
    type Output = Rights;
    fn bitor(self, rhs: Rights) -> Rights {
        Rights(self.0 | rhs.0)
    }
}

/// What a confined process may still do: its socket policy and its filesystem rules.
#[derive(Debug, Clone)]
pub struct Confinement {
    sockets: Sockets,
    rules: Vec<(PathBuf, Rights)>,
    thread_affinity: bool,
}

impl Confinement {
    /// No filesystem access at all, and `sockets`.
    pub fn new(sockets: Sockets) -> Self {
        Self {
            sockets,
            rules: Vec::new(),
            thread_affinity: false,
        }
    }

    /// `sockets`, with the host's system files readable ([`system_read_paths`]: `/etc` without
    /// [`ETC_DENIED`], whose names stay listable) and the parts of `/proc` GPU runtimes read
    /// ([`proc_read_paths`]: this process's own entries, not other processes'), the dynamic loader
    /// executable ([`loader_paths`]), `/dev` listable and its harmless nodes (`null`, `zero`,
    /// `full`, `random`, `urandom`) usable.
    ///
    /// `/proc/self` is resolved when the rules are applied, to the process that applies them: a
    /// confinement built in one process for another ([`crate::supervise::run_supervised`]) must
    /// grant what that one reads itself.
    pub fn with_system(sockets: Sockets) -> Self {
        let mut c = Self::new(sockets);
        for p in system_read_paths().into_iter().chain(proc_read_paths()) {
            c.allow(p, Rights::READ);
        }
        for p in loader_paths() {
            c.allow(p, Rights::EXEC);
        }
        // Listable as when it was readable whole; its files are granted one by one
        // (`etc_read_paths`).
        c.allow("/etc", Rights::LIST);
        c.allow("/dev", Rights::LIST);
        for p in [
            "/dev/null",
            "/dev/zero",
            "/dev/full",
            "/dev/random",
            "/dev/urandom",
        ] {
            c.allow(p, Rights::DEVICE);
        }
        c
    }

    /// Adds `rights` below `path` (a missing path is skipped when the rules are applied: nothing
    /// can be reached through it then either).
    pub fn allow(&mut self, path: impl Into<PathBuf>, rights: Rights) -> &mut Self {
        self.rules.push((path.into(), rights));
        self
    }

    /// Reading what a release ships beside a program in `dir` ([`program_dir_read_paths`]), and
    /// nothing else of `dir`: not the directory as a whole, and not the list of its names.
    pub fn allow_program_dir(&mut self, dir: &Path) -> &mut Self {
        for path in program_dir_read_paths(dir) {
            self.allow(path, Rights::READ);
        }
        self
    }

    /// Reading this process's executable and what a release ships beside it
    /// ([`Confinement::allow_program_dir`] of the directory it is in). Never that directory as a
    /// whole: a worker installed beside the miner (`~/.zkminer/zkminer-prove-sp1`) would read the
    /// key file, the config and the lock journal with it.
    pub fn allow_own_dir(&mut self) -> &mut Self {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                self.allow_program_dir(dir);
            }
            self.allow(exe, Rights::READ);
        }
        self
    }

    /// Reading the directories of `LD_LIBRARY_PATH` ([`library_path_dirs`]), which a GPU runtime
    /// loads libraries from: each whole, but one that is this executable's directory or holds it,
    /// or is or holds the miner's state directory (`~/.zkminer`, so the home directory too), which
    /// is granted like the executable's own ([`reach::library_dir_rule`]). An SP1 worker puts its
    /// own directory there for its server's CUDA runtime.
    pub fn allow_library_dirs(&mut self) -> &mut Self {
        let real = |p: PathBuf| std::fs::canonicalize(p).ok();
        let own_dir = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(Path::to_path_buf))
            .and_then(real);
        let home = std::env::home_dir().and_then(real);
        for dir in library_path_dirs() {
            // With its links resolved, as the kernel sees what a rule on it reaches. One that does
            // not exist grants nothing.
            let Some(dir) = real(dir) else {
                continue;
            };
            match reach::library_dir_rule(&dir, own_dir.as_deref(), home.as_deref()) {
                LibraryDir::Whole => {
                    self.allow(dir, Rights::READ);
                }
                LibraryDir::Entries => {
                    self.allow_program_dir(&dir);
                }
            }
        }
        self
    }

    /// The GPU device nodes ([`gpu_device_paths`]), with their ioctls.
    pub fn allow_gpu_devices(&mut self) -> &mut Self {
        for p in gpu_device_paths() {
            self.allow(p, Rights::DEVICE);
        }
        self
    }

    /// `sched_setaffinity` of any thread, not only pid 0. ROCm's runtime starts its threads with a
    /// CPU set (`pthread_attr_setaffinity_np`): glibc applies it from the creating thread by the
    /// new thread's id, and `pthread_create` fails if that is refused. The seccomp filter cannot
    /// tell this process's threads from another process of the user, so a process confined with
    /// this can also pin another process of the user to some CPUs (scheduling only, nothing it can
    /// reach or read).
    pub fn allow_thread_affinity(&mut self) -> &mut Self {
        self.thread_affinity = true;
        self
    }

    /// The syscalls the seccomp filter leaves out for this confinement (`netdeny::filters`), the
    /// same whether the process confines itself or a supervisor confines it.
    pub(crate) fn filter_allowances(&self) -> &'static [i64] {
        if self.thread_affinity {
            &[libc::SYS_sched_setaffinity]
        } else {
            &[]
        }
    }

    pub fn sockets(&self) -> Sockets {
        self.sockets
    }

    pub fn rules(&self) -> &[(PathBuf, Rights)] {
        &self.rules
    }

    /// Every path a rule names, whatever its rights.
    pub fn granted_paths(&self) -> Vec<PathBuf> {
        self.rules.iter().map(|(p, _)| p.clone()).collect()
    }

    /// The Landlock ruleset: every filesystem right is handled (those of ABI 6 required, later ones
    /// where the kernel has them), and granted only by the rules; TCP bind and connect are handled
    /// and never granted; signals and abstract Unix sockets are scoped to the domain. With `tsync`,
    /// it is applied to every thread of the process.
    pub(crate) fn landlock_ruleset(&self, tsync: bool) -> Result<RulesetCreated, SandboxError> {
        let ll = |e: &dyn std::fmt::Display| SandboxError::Landlock(e.to_string());
        let mut created = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(ABI::V6))
            .map_err(|e| ll(&e))?
            .handle_access(AccessNet::BindTcp | AccessNet::ConnectTcp)
            .map_err(|e| ll(&e))?
            .scope(Scope::AbstractUnixSocket | Scope::Signal)
            .map_err(|e| ll(&e))?
            // Rights of later ABIs (ABI 9's ResolveUnix: connecting to a pathname socket) are
            // handled where the kernel has them, and granted by no rule.
            .set_compatibility(CompatLevel::BestEffort)
            .handle_access(AccessFs::from_all(ABI::V9))
            .map_err(|e| ll(&e))?
            .create()
            .map_err(|e| ll(&e))?
            .set_compatibility(CompatLevel::HardRequirement);
        for (path, rights) in &self.rules {
            let Ok(meta) = std::fs::metadata(path) else {
                continue;
            };
            let fd = match PathFd::new(path) {
                Ok(fd) => fd,
                // Gone between the two calls: as good as missing.
                Err(_) if !path.exists() => continue,
                Err(e) => return Err(ll(&format!("{}: {e}", path.display()))),
            };
            let access = rights.access(meta.is_dir());
            if access.is_empty() {
                continue;
            }
            created = created
                .add_rule(PathBeneath::new(fd, access))
                .map_err(|e| ll(&format!("{}: {e}", path.display())))?;
        }
        if tsync {
            created = created.all_threads(true).map_err(|e| ll(&e))?;
        }
        Ok(created)
    }
}

/// What [`confine_all_threads`] applied, each part checked after the fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfinementReport {
    /// The kernel's Landlock ABI.
    pub landlock_abi: i32,
    /// Whether Landlock was applied to every thread at once (`TSYNC`), rather than to a process that
    /// had one thread.
    pub tsync: bool,
    /// Whether every handled Landlock right is enforced (false where the kernel lacks a later one).
    pub landlock_fully_enforced: bool,
    pub sockets: Sockets,
    /// Threads the process had when the filters went on.
    pub threads: usize,
    /// Sockets left open that the policy lets the process keep.
    pub kept_sockets: Vec<String>,
    /// The probes that passed, by name.
    pub probes: Vec<&'static str>,
}

impl std::fmt::Display for ConfinementReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Landlock ABI {} ({}{}), seccomp: {}, {} thread{}",
            self.landlock_abi,
            if self.tsync {
                "all threads"
            } else {
                "single thread"
            },
            if self.landlock_fully_enforced {
                ""
            } else {
                ", partially enforced"
            },
            self.sockets,
            self.threads,
            if self.threads == 1 { "" } else { "s" },
        )?;
        if !self.kept_sockets.is_empty() {
            write!(f, ", kept {}", self.kept_sockets.join("; "))?;
        }
        write!(f, "; checked: {}", self.probes.join(", "))
    }
}

/// Confines this process, all of its threads and everything it starts from now on, for the rest of
/// its life: see the [module docs](self). Idempotent: a second call checks the open sockets again
/// and returns the first call's report.
///
/// First it refuses if a filesystem the process can reach is not local
/// ([`localfs::check_local_filesystems`]: a network or FUSE filesystem, or an automount map, anywhere
/// a path lookup gets to, or under a path `c` grants), before applying anything.
///
/// After applying it checks the result rather than the calls: `PR_GET_SECCOMP == 2`,
/// `PR_GET_NO_NEW_PRIVS == 1`, every thread in seccomp filter mode and holding no capability
/// (the caller drops them first: [`crate::drop_all_capabilities`]), sockets of every kind refused,
/// `unshare` refused and `clone3` unimplemented (no namespace), the root directory unreadable
/// (Landlock is on), the parent process unreachable by signal, and still no filesystem in reach
/// that is not local. Then it fails if a socket the policy does not let the process keep is still
/// open, which no filter can take back: the caller must not run a guest then.
///
/// Fails closed: on any error the caller must not run the guest. Once anything is applied it stays
/// applied, error or not ([`is_active`]).
pub fn confine_all_threads(c: &Confinement) -> Result<ConfinementReport, SandboxError> {
    if c.sockets == Sockets::Supervised {
        return Err(SandboxError::InvalidArgument(
            "a supervised confinement is applied by `supervise`".into(),
        ));
    }
    let _install = INSTALL.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(report) = REPORT.get() {
        check_open_sockets(c.sockets)?;
        localfs::check_local_filesystems(&c.granted_paths())?;
        return Ok(report.clone());
    }
    if INSTALLED.load(Ordering::Acquire) {
        return Err(SandboxError::Seccomp(
            "an earlier confinement of this process failed part-way".into(),
        ));
    }
    let abi = landlock_abi();
    if abi < MIN_LANDLOCK_ABI {
        return Err(SandboxError::LandlockUnavailable {
            need: MIN_LANDLOCK_ABI,
            have: abi,
        });
    }
    let tsync = abi >= TSYNC_LANDLOCK_ABI;
    if !tsync {
        let threads = thread_count()?;
        if threads != 1 {
            return Err(SandboxError::MultiThreaded { threads });
        }
    }
    // No network filesystem within reach: refused before anything is applied, so a later call
    // can try again once it is unmounted.
    localfs::check_local_filesystems(&c.granted_paths())?;
    // Everything that allocates or opens a path happens before anything is applied.
    let ruleset = c.landlock_ruleset(tsync)?;
    let filters = netdeny::filters(c.sockets, c.filter_allowances())?;

    // SAFETY: plain prctl with valid arguments.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    INSTALLED.store(true, Ordering::Release);
    let status = ruleset
        .restrict_self()
        .map_err(|e| SandboxError::Landlock(e.to_string()))?;
    if status.ruleset == RulesetStatus::NotEnforced || !status.no_new_privs {
        return Err(SandboxError::Landlock(format!(
            "ruleset not enforced: {status:?}"
        )));
    }
    for filter in &filters {
        seccompiler::apply_filter_all_threads(filter)
            .map_err(|e| SandboxError::Seccomp(e.to_string()))?;
    }

    let threads = thread_count()?;
    let probes = verify(c)?;
    let kept = check_open_sockets(c.sockets)?;
    let report = ConfinementReport {
        landlock_abi: abi,
        tsync,
        landlock_fully_enforced: status.ruleset == RulesetStatus::FullyEnforced,
        sockets: c.sockets,
        threads,
        kept_sockets: kept.iter().map(ToString::to_string).collect(),
        probes,
    };
    let _ = APPLIED.set((c.sockets, c.granted_paths()));
    watch_mounts(c.granted_paths())?;
    let _ = REPORT.set(report.clone());
    Ok(report)
}

/// Before each guest, in a process [`confine_all_threads`] confined: no socket open that the
/// policy does not allow, and no filesystem within reach that is not local, again: something may
/// have been mounted since. An error means the guest must not run.
pub fn recheck() -> Result<(), SandboxError> {
    let Some((sockets, granted)) = APPLIED.get() else {
        return Err(SandboxError::InvalidArgument(
            "this process has not confined itself".into(),
        ));
    };
    check_open_sockets(*sockets)?;
    localfs::check_local_filesystems(granted)?;
    Ok(())
}

/// Watches this process's mount table (`/proc/self/mountinfo` signals every change with
/// `POLLPRI`) from a thread of its own, and on each change checks the filesystems within reach
/// again ([`crate::localfs`]); the process exits with [`EXIT_NOT_LOCAL`] if one is no longer local,
/// whatever it is doing. A change that leaves everything local (a container started, a disk
/// mounted) changes nothing.
fn watch_mounts(granted: Vec<PathBuf>) -> Result<(), SandboxError> {
    use std::io::{Read, Seek};
    let mut table = std::fs::File::open("/proc/self/mountinfo")?;
    let mut sink = Vec::new();
    table.read_to_end(&mut sink)?;
    std::thread::Builder::new()
        .name("zkminer-mounts".into())
        .spawn(move || {
            use std::os::unix::io::AsRawFd;
            loop {
                let mut pfd = libc::pollfd {
                    fd: table.as_raw_fd(),
                    events: libc::POLLPRI,
                    revents: 0,
                };
                // SAFETY: one valid pollfd.
                let rc = unsafe { libc::poll(&mut pfd, 1, -1) };
                if rc < 0 && errno() == Some(libc::EINTR) {
                    continue;
                }
                // Reading the table again from the start acknowledges the change.
                sink.clear();
                let reread = table.rewind().and_then(|()| table.read_to_end(&mut sink));
                let verdict = match (rc, reread) {
                    (rc, _) if rc < 0 => Err(format!("poll: {}", std::io::Error::last_os_error())),
                    (_, Err(e)) => Err(format!("reading the mount table: {e}")),
                    _ => localfs::check_local_filesystems(&granted)
                        .map(|_| ())
                        .map_err(|e| e.to_string()),
                };
                if let Err(e) = verdict {
                    eprintln!(
                        "zkminer: the mount table changed under a confined process: {e}; exiting"
                    );
                    // SAFETY: _exit is always safe; nothing of this process may run on.
                    unsafe { libc::_exit(EXIT_NOT_LOCAL) };
                }
            }
        })?;
    Ok(())
}

/// Whether this process has applied (any part of) a confinement: it may no longer reach a network,
/// write outside its own directories, or start anything that can. One inherited from the parent does
/// not count: only one this process applied.
pub fn is_active() -> bool {
    INSTALLED.load(Ordering::Acquire)
}

/// The report of the confinement this process applied, if it succeeded.
pub fn report() -> Option<ConfinementReport> {
    REPORT.get().cloned()
}

/// The sockets still open that `sockets` lets the process keep, or an error naming the others.
fn check_open_sockets(sockets: Sockets) -> Result<Vec<OpenSocket>, SandboxError> {
    let open = netdeny::open_sockets()?;
    let bad = netdeny::sockets_not_allowed(sockets, &open);
    if !bad.is_empty() {
        return Err(SandboxError::Seccomp(format!(
            "the confinement is on, but {} socket{} opened before it {} still open ({}): a filter \
             stops new sockets, not these",
            bad.len(),
            if bad.len() == 1 { "" } else { "s" },
            if bad.len() == 1 { "is" } else { "are" },
            bad.join(", ")
        )));
    }
    Ok(open)
}

fn errno() -> Option<i32> {
    std::io::Error::last_os_error().raw_os_error()
}

/// Checks what [`confine_all_threads`] promises, not that its calls returned. The names of the
/// checks that passed.
fn verify(c: &Confinement) -> Result<Vec<&'static str>, SandboxError> {
    let fail = |what: String| Err(SandboxError::Seccomp(format!("confinement: {what}")));
    let mut passed = Vec::new();
    // SAFETY: getter prctls take no pointers.
    let (mode, nnp) = unsafe {
        (
            libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0),
            libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0),
        )
    };
    if mode != 2 || nnp != 1 {
        return fail(format!(
            "PR_GET_SECCOMP is {mode}, PR_GET_NO_NEW_PRIVS {nnp}"
        ));
    }
    passed.push("seccomp filter mode and no_new_privs");
    if let Some(tid) = netdeny::threads_not_in_filter_mode()?.first() {
        return fail(format!("thread {tid} is not in seccomp filter mode"));
    }
    passed.push("every thread filtered");
    if let Some(tid) = crate::caps::threads_holding_capabilities()?.first() {
        return fail(format!(
            "thread {tid} holds a capability: the worker must drop them all while it has one \
             thread (drop_all_capabilities)"
        ));
    }
    passed.push("no capabilities");
    for (name, domain, kind) in [
        ("AF_INET", libc::AF_INET, libc::SOCK_STREAM),
        ("AF_INET6", libc::AF_INET6, libc::SOCK_DGRAM),
        ("AF_UNIX", libc::AF_UNIX, libc::SOCK_STREAM),
        ("AF_NETLINK", libc::AF_NETLINK, libc::SOCK_RAW),
    ] {
        // SAFETY: socket takes no pointers; an fd it returns is closed below.
        let fd = unsafe { libc::socket(domain, kind | libc::SOCK_CLOEXEC, 0) };
        let e = errno();
        if fd >= 0 {
            // SAFETY: closing the fd just opened.
            unsafe { libc::close(fd) };
            return fail(format!("socket({name}) still succeeds"));
        }
        if e != Some(libc::EPERM) {
            return fail(format!("socket({name}) failed with {e:?}, not EPERM"));
        }
    }
    passed.push("socket() refused");
    let mut pair = [-1; 2];
    // SAFETY: `pair` has room for the two fds.
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            0,
            pair.as_mut_ptr(),
        )
    };
    if rc == 0 {
        // SAFETY: the two fds just opened.
        unsafe {
            libc::close(pair[0]);
            libc::close(pair[1]);
        }
        return fail("a datagram socketpair still succeeds".into());
    }
    passed.push("datagram socketpair refused");
    if let Err(what) = netdeny::namespaces_refused() {
        return fail(what);
    }
    passed.push("namespaces refused");
    if !c.rules.iter().any(|(p, _)| p == Path::new("/")) {
        // SAFETY: a NUL-terminated path; an fd it returns is closed below.
        let fd = unsafe {
            libc::open(
                c"/".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        let e = errno();
        if fd >= 0 {
            // SAFETY: closing the fd just opened.
            unsafe { libc::close(fd) };
            return fail("the root directory is still readable: Landlock is not in effect".into());
        }
        if e != Some(libc::EACCES) {
            return fail(format!("opening / failed with {e:?}, not EACCES"));
        }
        passed.push("filesystem restricted");
    }
    // SAFETY: getppid and kill with signal 0 send nothing.
    let parent = unsafe { libc::getppid() };
    if parent > 1 {
        let rc = unsafe { libc::kill(parent, 0) };
        let e = errno();
        if rc == 0 || e != Some(libc::EPERM) {
            return fail(format!(
                "the parent process {parent} can still be signalled ({rc}, {e:?})"
            ));
        }
        passed.push("parent unreachable by signal");
    }
    localfs::check_local_filesystems(&c.granted_paths())?;
    passed.push("no network filesystem in reach");
    Ok(passed)
}

/// The parts of `/proc` a confined process reads: its own entries (`/proc/self`, which a rule
/// resolves to this process's `/proc/<pid>`, its threads' included) and the host-wide files GPU
/// runtimes read (`cpuinfo`, `meminfo`, `stat`, `uptime`, `loadavg`, `version`, `devices`, the
/// drivers' `driver` directory, `sys/vm/mmap_min_addr`, `sys/vm/overcommit_memory`). Not other
/// processes' entries: their command lines and status would be a channel between confined
/// processes, and they show the host's command lines. Those that exist.
pub fn proc_read_paths() -> Vec<PathBuf> {
    [
        "/proc/self",
        "/proc/cpuinfo",
        "/proc/meminfo",
        "/proc/stat",
        "/proc/uptime",
        "/proc/loadavg",
        "/proc/version",
        "/proc/devices",
        "/proc/driver",
        "/proc/sys/vm/mmap_min_addr",
        "/proc/sys/vm/overcommit_memory",
    ]
    .iter()
    .map(PathBuf::from)
    .filter(|p| p.exists())
    .collect()
}

/// The host's system files, readable by every confined process: `/usr`, `/etc` but for
/// [`ETC_DENIED`] ([`etc_read_paths`]), `/opt`, the `lib` and `bin` directories, `/sys` and udev's
/// device database (`/proc` is [`proc_read_paths`]). Those that exist.
pub fn system_read_paths() -> Vec<PathBuf> {
    let mut paths = etc_read_paths(Path::new("/etc"));
    paths.extend(
        [
            "/usr",
            "/opt",
            "/lib",
            "/lib32",
            "/lib64",
            "/libx32",
            "/bin",
            "/sbin",
            "/sys",
            "/run/udev",
        ]
        .iter()
        .map(PathBuf::from)
        .filter(|p| p.exists()),
    );
    paths
}

/// What below `/etc` no confined process may read, as paths relative to it (a trailing `*` in the
/// last component matches any name it starts with): the miner's own files (the systemd unit's
/// `EnvironmentFile`, which may hold the key, wherever the distribution keeps such files; the
/// witness broker's key), systemd's credential stores, the password hashes, SSH host keys and
/// sudo's rules. Review r6 LS1: a guest that escaped its executor must not read the key there,
/// whatever the file's mode.
pub const ETC_DENIED: &[&str] = &[
    "zkminer*",
    "default/zkminer*",
    "sysconfig/zkminer*",
    "credstore",
    "credstore.encrypted",
    "shadow*",
    "gshadow*",
    "ssh",
    "sudoers*",
];

/// `etc` readable but for [`ETC_DENIED`]. Landlock only grants, and a grant reaches everything
/// below its path, so a directory with something denied below it is granted entry by entry instead,
/// without the denied ones; every other directory is granted whole. Symbolic links are not granted:
/// opening one reaches its target, which is readable only where a rule grants it, as with `/etc`
/// granted whole. A file put in such a directory (or put in place by a rename) after the rules are
/// applied cannot be read; the dynamic loader's `ld.so.cache` is mapped before then. `/etc` and the
/// directories below it stay listable ([`Confinement::with_system`]): names only, no contents.
pub fn etc_read_paths(etc: &Path) -> Vec<PathBuf> {
    let denied: Vec<Vec<&str>> = ETC_DENIED.iter().map(|d| d.split('/').collect()).collect();
    let mut out = Vec::new();
    read_paths_without(etc, &denied, &mut out);
    out
}

/// Whether the name `name` matches the pattern component `pat` (a trailing `*`: any name it starts
/// with).
fn name_matches(pat: &str, name: &str) -> bool {
    match pat.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => name == pat,
    }
}

/// Adds to `out` what [`etc_read_paths`] grants below `dir` with `denied` (each relative to `dir`,
/// split into components).
fn read_paths_without(dir: &Path, denied: &[Vec<&str>], out: &mut Vec<PathBuf>) {
    if !dir.exists() {
        return;
    }
    if denied.is_empty() {
        out.push(dir.to_path_buf());
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        // Not listable: nothing below it is granted, the denied paths included.
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if denied
            .iter()
            .any(|d| d.len() == 1 && name_matches(d[0], name))
        {
            continue;
        }
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_symlink() {
            continue;
        }
        let below: Vec<Vec<&str>> = denied
            .iter()
            .filter(|d| d.len() > 1 && name_matches(d[0], name))
            .map(|d| d[1..].to_vec())
            .collect();
        if kind.is_dir() {
            read_paths_without(&entry.path(), &below, out);
        } else {
            out.push(entry.path());
        }
    }
}

/// What a confined process may read of `dir`, the directory a program of a release is in: its
/// entries that a release ships beside a worker ([`reach::ships_beside_a_worker`]: the worker
/// binaries, `sp1-gpu-server*` and their `-lib` directories, `zkminer-rocm/`, `zkminer-intel/`,
/// `cuda12/`, shared libraries and their licence files), each a file or a directory of its own
/// (a directory with everything below it). Nothing else: no file of the miner's state, whatever
/// the directory is, and no symbolic link (what one points to is read where a rule grants that:
/// the release's `sp1-gpu-server-sycl-lib` points into `zkminer-intel/`, which is granted). As
/// with [`etc_read_paths`], an entry put there after the rules are applied cannot be read.
pub fn program_dir_read_paths(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        // Not listable: nothing of it is granted.
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .flatten()
        .filter(|entry| {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                return false;
            };
            // The entry itself, as `lstat` sees it: never what a link points to.
            let kind = match entry.file_type() {
                Ok(t) if t.is_symlink() => EntryKind::Symlink,
                Ok(t) if t.is_dir() => EntryKind::Dir,
                Ok(t) if t.is_file() => EntryKind::File,
                _ => EntryKind::Other,
            };
            reach::ships_beside_a_worker(name, kind)
        })
        .map(|entry| entry.path())
        .collect();
    out.sort();
    out
}

/// The places no worker may be given to write in, as this process finds them, for
/// [`reach::writable_dir_refusal`]: the miner's own directory (`~/.zkminer`, the first of the two),
/// and the home directory, `~/.sp1` and `~/.risc0`, the directory this program is in
/// ([`program_dir_places`]), the directories of `PATH` and `LD_LIBRARY_PATH`, the system's
/// directories and the shared temporary ones. Each as [`reach::resolved`] gives it. The miner adds what only it knows (every worker's
/// directory, the config's and the key file's, the retention store).
pub fn protected_places() -> (Option<PathBuf>, Vec<Protected>) {
    let mut places = Vec::new();
    let mut add = |path: PathBuf, inside: bool, what: &str| {
        places.push(Protected {
            path: reach::resolved(&path),
            inside,
            what: what.to_string(),
        });
    };
    let home = std::env::home_dir();
    if let Some(home) = &home {
        add(home.clone(), false, "the home directory");
        add(
            home.join(".sp1"),
            true,
            "SP1's directory, with the server it runs",
        );
        add(home.join(".risc0"), true, "risc0's directory");
    }
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path).filter(|d| d.is_absolute()) {
            add(dir, false, "a directory on PATH");
        }
    }
    for dir in library_path_dirs() {
        add(dir, true, "a directory on LD_LIBRARY_PATH");
    }
    for dir in [
        "/usr", "/etc", "/lib", "/lib32", "/lib64", "/libx32", "/bin", "/sbin",
    ] {
        add(PathBuf::from(dir), true, "a system directory");
    }
    for dir in ["/", "/opt", "/tmp", "/var/tmp", "/run/lock", "/dev/shm"] {
        add(
            PathBuf::from(dir),
            false,
            "a directory shared with other programs or users",
        );
    }
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
    {
        places.extend(program_dir_places(&dir, "the directory this program is in"));
    }
    let state = home.map(|home| reach::resolved(&home.join(".zkminer")));
    (state, places)
}

/// The places of a directory programs are run from (`dir`: this program's own, or a worker's;
/// `what` says which), for [`reach::writable_dir_refusal`]: the directory itself, which no worker
/// may be given to write in, nor a directory that holds it; and each runtime directory a release
/// ships in it ([`program_dir_read_paths`]: `zkminer-rocm/`, `zkminer-intel/`, a server's `-lib`),
/// nor anything inside one. Another directory below it (data kept beside an install, in a
/// directory of its own) is none of them: nothing is run or loaded from there.
pub fn program_dir_places(dir: &Path, what: &str) -> Vec<Protected> {
    let dir = reach::resolved(dir);
    let mut places: Vec<Protected> = program_dir_read_paths(&dir)
        .into_iter()
        .filter(|entry| entry.is_dir())
        .map(|path| Protected {
            path,
            inside: true,
            what: format!("a runtime shipped in {what}"),
        })
        .collect();
    places.push(Protected {
        path: dir,
        inside: false,
        what: what.to_string(),
    });
    places
}

/// Why this process must not be given `dir` to write in once it is confined, if it must not
/// ([`reach::writable_dir_refusal`] with [`protected_places`]): a write rule is for everything
/// below its path, and `dir` is, holds or lies in what the miner runs or reads. A worker asks
/// before it adds a write rule for a directory the operator can name, and runs no guest if the
/// answer is a reason.
pub fn writable_dir_refusal(dir: &Path) -> Option<String> {
    let (state, places) = protected_places();
    reach::writable_dir_refusal(&reach::resolved(dir), state.as_deref(), &places)
}

/// Why the miner starts no worker that runs guests, if it does not ([`refuse_guest_workers`]).
static GUEST_WORKERS_REFUSED: Mutex<Option<String>> = Mutex::new(None);

/// The miner's side: from now on this process starts no worker that runs guests, because of `why`
/// (a secret of the miner lies where a worker's rules let it read: see [`reach`]). The miner's
/// worker spawn asks [`guest_workers_refused`] first. `None` lifts it.
pub fn refuse_guest_workers(why: Option<String>) {
    *GUEST_WORKERS_REFUSED
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = why;
}

/// Why this process must start no worker that runs guests, if [`refuse_guest_workers`] said so.
pub fn guest_workers_refused() -> Option<String> {
    GUEST_WORKERS_REFUSED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// The dynamic loader, which the kernel opens for execution with every dynamically linked program.
pub fn loader_paths() -> Vec<PathBuf> {
    #[cfg(target_arch = "x86_64")]
    let candidates = [
        "/lib64/ld-linux-x86-64.so.2",
        "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
    ];
    #[cfg(target_arch = "aarch64")]
    let candidates = [
        "/lib/ld-linux-aarch64.so.1",
        "/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
    ];
    candidates
        .iter()
        .filter_map(|p| std::fs::canonicalize(p).ok())
        .collect()
}

/// The GPU device nodes of the host: NVIDIA's (`/dev/nvidia*`, `/dev/nvidia-caps`), AMD's
/// (`/dev/kfd`) and the DRM nodes (`/dev/dri`), those that exist.
pub fn gpu_device_paths() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir("/dev")
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("nvidia"))
        .map(|e| e.path())
        .collect();
    v.extend(
        ["/dev/kfd", "/dev/dri"]
            .iter()
            .map(PathBuf::from)
            .filter(|p| p.exists()),
    );
    v.sort();
    v
}

/// The absolute directories of `LD_LIBRARY_PATH`, which a GPU runtime loads libraries from.
pub fn library_path_dirs() -> Vec<PathBuf> {
    std::env::var_os("LD_LIBRARY_PATH")
        .map(|v| {
            std::env::split_paths(&v)
                .filter(|p| p.is_absolute())
                .collect()
        })
        .unwrap_or_default()
}

/// The prefix of the private temporary directories [`private_tmpdir`] creates.
const TMPDIR_PREFIX: &str = "zkminer-";

/// Creates a private temporary directory (mode 0700) for this process, under the system's temporary
/// directory: `zkminer-<tag>-<pid>-XXXXXX`. A confined process writes there instead of the shared
/// `/tmp`, so nothing it writes lands where another process, confined or not, would pick it up. The
/// caller points `TMPDIR` at it while it is still single-threaded.
///
/// First removes such directories of `tag` whose process is gone (a worker that was killed cannot
/// remove its own).
pub fn private_tmpdir(tag: &str) -> std::io::Result<PathBuf> {
    if tag.is_empty() || !tag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid temporary directory tag {tag:?}"),
        ));
    }
    let base = std::env::temp_dir();
    remove_stale_tmpdirs(&base, tag);
    let template = base.join(format!(
        "{TMPDIR_PREFIX}{tag}-{}-XXXXXX",
        std::process::id()
    ));
    let mut bytes = std::ffi::CString::new(template.into_os_string().into_encoded_bytes())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?
        .into_bytes_with_nul();
    // SAFETY: `bytes` is a writable, NUL-terminated template ending in XXXXXX.
    let rc = unsafe { libc::mkdtemp(bytes.as_mut_ptr().cast()) };
    if rc.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    bytes.pop();
    // SAFETY: mkdtemp wrote a path of the same length.
    Ok(PathBuf::from(unsafe {
        std::ffi::OsString::from_encoded_bytes_unchecked(bytes)
    }))
}

/// Removes `<base>/zkminer-<tag>-<pid>-*` directories of this uid whose `<pid>` is not running.
fn remove_stale_tmpdirs(base: &Path, tag: &str) {
    use std::os::unix::fs::MetadataExt;
    let prefix = format!("{TMPDIR_PREFIX}{tag}-");
    // SAFETY: geteuid has no arguments and cannot fail.
    let uid = unsafe { libc::geteuid() };
    for entry in std::fs::read_dir(base).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let Some(rest) = name.to_str().and_then(|n| n.strip_prefix(&prefix)) else {
            continue;
        };
        let Some(pid) = rest.split('-').next().and_then(|p| p.parse::<u32>().ok()) else {
            continue;
        };
        if Path::new(&format!("/proc/{pid}")).exists() {
            continue;
        }
        // Not following a symlink, and only our own directories.
        let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if meta.is_dir() && meta.uid() == uid {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn touch(p: &Path) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b"x").unwrap();
    }

    /// Review r6 LS1: nothing granted reaches the miner's environment file, the broker's key or the
    /// host's secrets, whatever their mode; everything else in `/etc` stays readable, and a
    /// directory with nothing denied below it is granted whole.
    #[test]
    fn etc_is_granted_without_the_denied_entries() {
        let etc = tempfile::tempdir().unwrap();
        let etc = etc.path();
        for f in [
            "zkminer/env",
            "zkminer.env",
            "zkminer-broker/base.key",
            "default/zkminer",
            "default/grub",
            "sysconfig/zkminer-env",
            "sysconfig/network",
            "credstore/zkminer-key",
            "credstore.encrypted/k",
            "shadow",
            "shadow-",
            "gshadow",
            "ssh/ssh_host_ed25519_key",
            "sudoers",
            "sudoers.d/x",
            "OpenCL/vendors/nvidia.icd",
            "nvidia/nvidia-application-profiles-rc",
            "ld.so.cache",
            "passwd",
        ] {
            touch(&etc.join(f));
        }
        // A link to a denied file is not granted (it reaches its target, which is not either).
        std::os::unix::fs::symlink(etc.join("zkminer/env"), etc.join("innocent")).unwrap();
        let mut got: Vec<String> = etc_read_paths(etc)
            .iter()
            .map(|p| p.strip_prefix(etc).unwrap().to_string_lossy().into_owned())
            .collect();
        got.sort();
        assert_eq!(
            got,
            [
                "OpenCL",
                "default/grub",
                "ld.so.cache",
                "nvidia",
                "passwd",
                "sysconfig/network"
            ]
        );
    }

    #[test]
    fn the_deny_list_names_the_miners_files() {
        for (pat, name, hit) in [
            ("zkminer*", "zkminer", true),
            ("zkminer*", "zkminer-broker", true),
            ("zkminer*", "zkminerd.conf", true),
            ("zkminer*", "zk", false),
            ("ssh", "ssh", true),
            ("ssh", "sshd", false),
            ("ssh", "ss", false),
        ] {
            assert_eq!(name_matches(pat, name), hit, "{pat} {name}");
        }
        // The unit's documented file and the broker's documented key are covered.
        let denied = |rel: &str| {
            let parts: Vec<&str> = rel.split('/').collect();
            ETC_DENIED.iter().any(|d| {
                let d: Vec<&str> = d.split('/').collect();
                d.len() <= parts.len() && d.iter().zip(&parts).all(|(p, n)| name_matches(p, n))
            })
        };
        for rel in ["zkminer/env", "zkminer-broker/base.key", "default/zkminer"] {
            assert!(denied(rel), "{rel}");
        }
        assert!(!denied("ld.so.cache"));
        assert!(!denied("OpenCL/vendors/nvidia.icd"));
    }

    /// A worker beside the miner in `~/.zkminer`: it reads what a release ships beside a worker
    /// and nothing of the miner's there, not the key, the config, `.env`, the journal or the logs,
    /// and not through a link either.
    #[test]
    fn a_program_directory_is_granted_without_the_miners_state() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join(".zkminer");
        for f in [
            "zkminer",
            "zkminer-prove-sp1",
            "zkminer-prove-risc0-cpu",
            "zkminer-witness-broker",
            "sp1-gpu-server",
            "libcudart.so.12",
            "libcudart.so.12.LICENSE.txt",
            "zkminer-intel/lib/libsycl.so.8",
            "zkminer-rocm/lib/libamdhip64.so.7",
            "sp1-gpu-server-hip-lib/libamdhip64.so.7",
            "key",
            "config.toml",
            ".env",
            "job_journal.json",
            "slash_latch.json",
            "miner.lock",
            "logs/zkminer.log",
            "pq-seals/1",
            "provers/zkminer-prove-risc0-cuda",
        ] {
            touch(&dir.join(f));
        }
        // The release's link into the Intel runtime, and links to the key under shipped names.
        std::os::unix::fs::symlink("zkminer-intel/lib", dir.join("sp1-gpu-server-sycl-lib"))
            .unwrap();
        std::os::unix::fs::symlink(dir.join("key"), dir.join("libkey.so")).unwrap();
        std::os::unix::fs::symlink(home.path(), dir.join("cuda12")).unwrap();
        let mut got: Vec<String> = program_dir_read_paths(&dir)
            .iter()
            .map(|p| p.strip_prefix(&dir).unwrap().to_string_lossy().into_owned())
            .collect();
        got.sort();
        assert_eq!(
            got,
            [
                "libcudart.so.12",
                "libcudart.so.12.LICENSE.txt",
                "sp1-gpu-server",
                "sp1-gpu-server-hip-lib",
                "zkminer-intel",
                "zkminer-prove-risc0-cpu",
                "zkminer-prove-sp1",
                "zkminer-rocm",
            ]
        );
        // A directory that cannot be listed, or is not there, grants nothing.
        assert!(program_dir_read_paths(&dir.join("absent")).is_empty());
        let mut c = Confinement::new(Sockets::None);
        c.allow_program_dir(&dir);
        assert!(c.rules().iter().all(|(p, r)| *r == Rights::READ
            && p != &dir
            && !reach::is_miner_state(&p.file_name().unwrap().to_string_lossy())));
        assert_eq!(c.rules().len(), 8);
    }

    /// This process's own directory is never a rule, only entries of it and the executable.
    #[test]
    fn the_executables_directory_is_not_granted_whole() {
        let exe = std::env::current_exe().unwrap();
        let dir = exe.parent().unwrap();
        let mut c = Confinement::new(Sockets::None);
        c.allow_own_dir();
        assert!(c
            .rules()
            .iter()
            .any(|(p, r)| p == &exe && *r == Rights::READ));
        for (path, _) in c.rules() {
            assert!(path != dir && !dir.starts_with(path), "{}", path.display());
            assert_eq!(path.parent(), Some(dir), "{}", path.display());
        }
    }

    /// This process's own surroundings are not given to a worker to write in; a private directory
    /// below the shared temporary one is.
    #[test]
    fn this_programs_directory_is_not_given_for_writing() {
        let exe = std::env::current_exe().unwrap();
        let why = writable_dir_refusal(exe.parent().unwrap()).expect("refused");
        assert!(why.contains("must not be able to write"), "{why}");
        for dir in ["/", "/tmp", "/usr/lib", "/etc/zkminer", "/dev/shm"] {
            assert!(writable_dir_refusal(Path::new(dir)).is_some(), "{dir}");
        }
        let own = tempfile::tempdir().unwrap();
        assert_eq!(writable_dir_refusal(own.path()), None);
        assert_eq!(writable_dir_refusal(&own.path().join("not-made-yet")), None);
    }

    #[test]
    fn the_miner_can_refuse_guest_workers() {
        assert_eq!(guest_workers_refused(), None);
        refuse_guest_workers(Some("a secret is within reach".into()));
        assert_eq!(
            guest_workers_refused().as_deref(),
            Some("a secret is within reach")
        );
        refuse_guest_workers(None);
        assert_eq!(guest_workers_refused(), None);
    }

    /// The rules of every inline worker: no grant on `/etc` itself or the miner's files there, only
    /// listing.
    #[test]
    fn a_system_confinement_reads_no_miner_file_in_etc() {
        let c = Confinement::with_system(Sockets::None);
        for (path, rights) in c.rules() {
            if path == Path::new("/etc") {
                assert_eq!(*rights, Rights::LIST);
            }
            if let Ok(rel) = path.strip_prefix("/etc") {
                let first = rel
                    .components()
                    .next()
                    .map(|c| c.as_os_str().to_string_lossy());
                assert!(
                    !first.is_some_and(|f| f.starts_with("zkminer")),
                    "{}",
                    path.display()
                );
            }
        }
    }
}
