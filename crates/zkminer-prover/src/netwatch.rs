//! Which workers hold network sockets: the symptom the chain watch's outage recycle keys on
//! (`commands/run/chain_watch.rs` in the CLI).
//!
//! On Windows a Low-integrity worker keeps the network, so one whose guest broke out of its
//! executor could cut the miner off its RPC without ending it: the host's ephemeral ports held
//! open, or the uplink flooded. Stopping every worker after an outage killed every honest proof
//! with it, and an outage anyone can cause (a flooded link, a dead provider) did so on demand. So
//! the watch stops only the workers that hold sockets. An honest worker holds none while it proves:
//! the only sockets a worker opens are its one-time setup's downloads (the risc0 Groth16 component,
//! `zkminer-prove-risc0/src/groth16_component.rs`, one connection; SP1's circuit artifacts and the
//! size probe beside it, `zkminer-prove-sp1/src/warmup.rs`, one or two), and SP1's worker reaches
//! its GPU server through a named pipe, which is not a socket. DNS goes through the system's DNS
//! client service. The limits ([`Limits::DEFAULT`]) leave several times that room, and a worker in
//! its first [`Limits::DEFAULT`]`.grace` is never flagged, which covers a setup's start.
//!
//! A worker's processes are every process in its job (`windows_job::new_worker_job`), so a child a
//! guest started is counted with it even after its parent is gone. The socket tables are the
//! system's (`GetExtendedTcpTable`, `GetExtendedUdpTable`, with each socket's owning pid), which
//! need no administrator. They do not list a TCP socket that is only bound, neither listening nor
//! connected, though it holds its port: a worker could hold every ephemeral port with none counted
//! (W10-n-resources-1). Those are counted from the table `netstat -q` and `Get-NetTCPConnection`
//! read as `Bound` (iphlpapi's `InternalGetBoundTcpEndpointTable` and its IPv6 twin: not
//! documented, rows as `MIB_TCPTABLE2`'s: measured), less the ports a connection of the same pid
//! has; where Windows has no such table, they are not counted.

use std::collections::HashMap;
use std::time::Duration;

/// The sockets a process (or a worker's processes together) holds.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Sockets {
    /// TCP connections established.
    pub tcp_established: u32,
    /// TCP sockets in any other state (connecting, listening, closing).
    pub tcp_other: u32,
    /// TCP sockets only bound: a port held, no connection and no listener.
    pub tcp_bound: u32,
    /// UDP sockets (IPv4 and IPv6).
    pub udp: u32,
}

impl Sockets {
    /// TCP sockets in every state.
    pub fn tcp(&self) -> u32 {
        self.tcp_established
            .saturating_add(self.tcp_other)
            .saturating_add(self.tcp_bound)
    }

    fn add(&mut self, other: Sockets) {
        self.tcp_established = self.tcp_established.saturating_add(other.tcp_established);
        self.tcp_other = self.tcp_other.saturating_add(other.tcp_other);
        self.tcp_bound = self.tcp_bound.saturating_add(other.tcp_bound);
        self.udp = self.udp.saturating_add(other.udp);
    }

    /// The sum over `pids` in `table`.
    pub fn of(pids: &[u32], table: &HashMap<u32, Sockets>) -> Sockets {
        let mut s = Sockets::default();
        for pid in pids {
            if let Some(t) = table.get(pid) {
                s.add(*t);
            }
        }
        s
    }
}

impl std::fmt::Display for Sockets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} TCP ({} established",
            self.tcp(),
            self.tcp_established
        )?;
        if self.tcp_bound > 0 {
            write!(f, ", {} only bound", self.tcp_bound)?;
        }
        write!(f, "), {} UDP", self.udp)
    }
}

/// How many sockets a worker may hold before it is suspected of holding the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The most TCP sockets (every state) an honest worker is taken to hold.
    pub tcp: u32,
    /// The most UDP sockets an honest worker is taken to hold.
    pub udp: u32,
    /// A worker younger than this is never suspected: its setup may be downloading.
    pub grace: Duration,
}

/// Overrides [`Limits::tcp`], for tuning in the field.
pub const TCP_MAX_ENV: &str = "ZKMINER_RECYCLE_TCP_MAX";
/// Overrides [`Limits::udp`].
pub const UDP_MAX_ENV: &str = "ZKMINER_RECYCLE_UDP_MAX";
/// Overrides [`Limits::grace`], in seconds.
pub const GRACE_SECS_ENV: &str = "ZKMINER_RECYCLE_GRACE_SECS";

impl Limits {
    /// More than 8 TCP or 4 UDP sockets, after a worker's first 2 minutes. An honest worker holds
    /// none while proving and one to three during its setup's download (see the module docs).
    pub const DEFAULT: Limits = Limits {
        tcp: 8,
        udp: 4,
        grace: Duration::from_secs(120),
    };

    /// [`Limits::DEFAULT`], each figure overridden by its variable when that holds a number.
    pub fn from_env() -> Limits {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Limits {
        let num = |name: &str| get(name).and_then(|v| v.trim().parse::<u32>().ok());
        let d = Self::DEFAULT;
        Limits {
            tcp: num(TCP_MAX_ENV).unwrap_or(d.tcp),
            udp: num(UDP_MAX_ENV).unwrap_or(d.udp),
            grace: num(GRACE_SECS_ENV).map_or(d.grace, |s| Duration::from_secs(s.into())),
        }
    }
}

/// One worker slot as the recycle sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotSockets {
    /// The slot's key (`risc0:cuda:0`, `sp1:measure:0`).
    pub slot: String,
    /// Its worker's processes: the worker and whatever is in its job.
    pub pids: Vec<u32>,
    /// How long its worker has run, when known.
    pub age: Option<Duration>,
    /// What they hold together.
    pub sockets: Sockets,
    /// Whether the slot is busy (proving or measuring).
    pub busy: bool,
}

/// Whether `s` holds more sockets than an honest worker would. A worker in its grace period is
/// not; one whose age is unknown is judged on its sockets.
pub fn is_suspect(s: &SlotSockets, limits: &Limits) -> bool {
    if s.age.is_some_and(|a| a < limits.grace) {
        return false;
    }
    s.sockets.tcp() > limits.tcp || s.sockets.udp > limits.udp
}

/// The slots of `slots` that [`is_suspect`].
pub fn suspects<'a>(slots: &'a [SlotSockets], limits: &Limits) -> Vec<&'a SlotSockets> {
    slots.iter().filter(|s| is_suspect(s, limits)).collect()
}

/// What a socket table's rows add to `out`, by owning pid. `table` is the table as the system
/// writes it, in 32-bit words: the row count, then `width` words per row, the owner at `pid_at` and,
/// for TCP, the state at `state_at` (established is 5). A row past the buffer's end is not read.
#[cfg_attr(not(windows), allow(dead_code))]
fn count_rows(
    table: &[u32],
    width: usize,
    pid_at: usize,
    state_at: Option<usize>,
    out: &mut HashMap<u32, Sockets>,
) {
    const ESTABLISHED: u32 = 5;
    let Some((&n, rows)) = table.split_first() else {
        return;
    };
    for row in rows.chunks_exact(width).take(n as usize) {
        let pid = row[pid_at];
        if pid == 0 {
            continue;
        }
        let s = out.entry(pid).or_default();
        match state_at {
            None => s.udp = s.udp.saturating_add(1),
            Some(i) if row[i] == ESTABLISHED => {
                s.tcp_established = s.tcp_established.saturating_add(1)
            }
            Some(_) => s.tcp_other = s.tcp_other.saturating_add(1),
        }
    }
}

/// The (pid, local port) of every row of a TCP table (as [`count_rows`] reads it; the port at
/// `port_at`, in the table's own encoding).
#[cfg_attr(not(windows), allow(dead_code))]
fn row_ports(
    table: &[u32],
    width: usize,
    pid_at: usize,
    port_at: usize,
    out: &mut std::collections::HashSet<(u32, u32)>,
) {
    let Some((&n, rows)) = table.split_first() else {
        return;
    };
    for row in rows.chunks_exact(width).take(n as usize) {
        out.insert((row[pid_at], row[port_at] & 0xFFFF));
    }
}

/// Whether the last socket table counted only-bound TCP sockets (both bound-endpoint tables read):
/// without them a look cannot tell whether a worker holds the host's ports.
static BOUND_COUNTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether the last [`socket_table`] counted only-bound TCP sockets (always `false` off Windows).
pub fn bound_sockets_counted() -> bool {
    BOUND_COUNTED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Whether a bound-endpoint table of `n` rows of `width` 32-bit words, after its 4-byte count, fits
/// a heap block of `size` bytes (`usize::MAX`: `HeapSize` failed).
#[cfg_attr(not(windows), allow(dead_code))]
fn bound_rows_fit(size: usize, n: usize, width: usize) -> bool {
    size != usize::MAX
        && size >= 4
        && n.checked_mul(width)
            .and_then(|w| w.checked_mul(4))
            .and_then(|b| b.checked_add(4))
            .is_some_and(|need| need <= size)
}

/// What a table of bound TCP endpoints adds to `out` as only-bound sockets: its rows whose
/// (pid, port) no row of the connection tables has (`connected`: a connection's implicit bind is
/// listed there too, measured). Layout as [`row_ports`].
#[cfg_attr(not(windows), allow(dead_code))]
fn count_bound(
    table: &[u32],
    width: usize,
    pid_at: usize,
    port_at: usize,
    connected: &std::collections::HashSet<(u32, u32)>,
    out: &mut HashMap<u32, Sockets>,
) {
    let Some((&n, rows)) = table.split_first() else {
        return;
    };
    for row in rows.chunks_exact(width).take(n as usize) {
        let (pid, port) = (row[pid_at], row[port_at] & 0xFFFF);
        if pid == 0 || connected.contains(&(pid, port)) {
            continue;
        }
        let s = out.entry(pid).or_default();
        s.tcp_bound = s.tcp_bound.saturating_add(1);
    }
}

#[cfg(windows)]
pub(crate) use sys::{
    filetime_now, job_of, job_pids_of, register_job, sockets_of_worker, terminate_job_of,
    worker_jobs,
};
#[cfg(windows)]
pub use sys::{job_pids, socket_table, worker_job_pids};

#[cfg(windows)]
mod sys {
    use super::{count_bound, count_rows, row_ports, Sockets};
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::io::{AsRawHandle, OwnedHandle};
    use std::sync::{Arc, Mutex, Weak};

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const TCP_TABLE_OWNER_PID_ALL: i32 = 5;
    const UDP_TABLE_OWNER_PID: i32 = 1;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const ERROR_MORE_DATA: u32 = 234;
    const JOB_OBJECT_BASIC_PROCESS_ID_LIST: i32 = 3;

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(
            table: *mut c_void,
            size: *mut u32,
            order: i32,
            family: u32,
            class: i32,
            reserved: u32,
        ) -> u32;
        fn GetExtendedUdpTable(
            table: *mut c_void,
            size: *mut u32,
            order: i32,
            family: u32,
            class: i32,
            reserved: u32,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn QueryInformationJobObject(
            job: *mut c_void,
            class: i32,
            info: *mut c_void,
            length: u32,
            returned: *mut u32,
        ) -> i32;
        fn TerminateJobObject(job: *mut c_void, code: u32) -> i32;
        fn GetLastError() -> u32;
        fn GetSystemTimeAsFileTime(time: *mut u64);
        // As `windows_telemetry` and `windows_crash` declare them.
        fn GetModuleHandleW(name: *const u16) -> isize;
        fn GetProcAddress(module: isize, name: *const u8) -> *mut c_void;
        fn GetProcessHeap() -> *mut c_void;
        fn HeapFree(heap: *mut c_void, flags: u32, memory: *mut c_void) -> i32;
        fn HeapSize(heap: *mut c_void, flags: u32, memory: *const c_void) -> usize;
    }

    /// `InternalGetBoundTcpEndpointTable` / `InternalGetBoundTcp6EndpointTable`: the table, on
    /// `heap`, for the caller to free.
    type BoundTable = unsafe extern "system" fn(*mut *mut c_void, *mut c_void, u32) -> u32;

    /// The table of bound TCP endpoints of `family` (`MIB_TCPTABLE2` / `MIB_TCP6TABLE2`, `width`
    /// words a row), in 32-bit words as [`table`] gives; `None` where Windows has none.
    fn bound_table(v6: bool, width: usize) -> Option<io::Result<Vec<u32>>> {
        let name: &[u8] = if v6 {
            b"InternalGetBoundTcp6EndpointTable\0"
        } else {
            b"InternalGetBoundTcpEndpointTable\0"
        };
        let module: Vec<u16> = "iphlpapi.dll".encode_utf16().chain([0]).collect();
        // SAFETY: iphlpapi is linked (GetExtendedTcpTable), so loaded; the name is NUL-terminated,
        // and the function found is called with the signature System Informer and this crate's
        // measurement use (scratch\w-jobs\bound_table.py); the table it returns is read within
        // its row count and freed on the heap it was asked to use.
        unsafe {
            let m = GetModuleHandleW(module.as_ptr());
            if m == 0 {
                return None;
            }
            let f = GetProcAddress(m, name.as_ptr());
            if f.is_null() {
                return None;
            }
            let f: BoundTable = std::mem::transmute(f);
            let heap = GetProcessHeap();
            let mut ptr: *mut c_void = std::ptr::null_mut();
            let rc = f(&mut ptr, heap, 0);
            if rc != 0 {
                return Some(Err(io::Error::from_raw_os_error(rc as i32)));
            }
            if ptr.is_null() {
                return Some(Ok(Vec::new()));
            }
            // Read only what the block holds: a row count, or rows narrower than this layout (a
            // later Windows), that the block does not fit is no table to read.
            let size = HeapSize(heap, 0, ptr);
            let n = if size >= 4 {
                *(ptr as *const u32) as usize
            } else {
                0
            };
            let fits = super::bound_rows_fit(size, n, width);
            let words =
                fits.then(|| std::slice::from_raw_parts(ptr as *const u32, 1 + n * width).to_vec());
            HeapFree(heap, 0, ptr);
            Some(words.ok_or_else(|| {
                io::Error::other(format!(
                    "its table does not fit its block ({n} rows of {width} words in {size} bytes)"
                ))
            }))
        }
    }

    /// One of the system's tables, in 32-bit words, by `get(buffer, size)`.
    fn table(get: impl Fn(*mut c_void, *mut u32) -> u32) -> io::Result<Vec<u32>> {
        let mut buf: Vec<u32> = Vec::new();
        let mut size = 0u32;
        // The table can grow between the size query and the read: ask again, a few times.
        for _ in 0..8 {
            let ptr = if buf.is_empty() {
                std::ptr::null_mut()
            } else {
                buf.as_mut_ptr().cast()
            };
            match get(ptr, &mut size) {
                0 => return Ok(buf),
                ERROR_INSUFFICIENT_BUFFER => {
                    // Room for some rows more than asked, in case it grows meanwhile.
                    buf = vec![0u32; (size as usize).div_ceil(4) + 256];
                    size = (buf.len() * 4) as u32;
                }
                e => return Err(io::Error::from_raw_os_error(e as i32)),
            }
        }
        Err(io::Error::other("the socket table kept growing"))
    }

    /// Every TCP (all states, only-bound ones included) and UDP socket on the host, IPv4 and
    /// IPv6, by owning pid.
    pub fn socket_table() -> io::Result<HashMap<u32, Sockets>> {
        let mut out = HashMap::new();
        let mut connected = std::collections::HashSet::new();
        for (family, width, pid_at, state_at, port_at) in
            [(AF_INET, 6, 5, 0, 2), (AF_INET6, 14, 13, 12, 5)]
        {
            // SAFETY: the buffer and size are this call's own; `table` sizes the buffer as asked.
            let t = table(|p, s| unsafe {
                GetExtendedTcpTable(p, s, 0, family, TCP_TABLE_OWNER_PID_ALL, 0)
            })?;
            count_rows(&t, width, pid_at, Some(state_at), &mut out);
            row_ports(&t, width, pid_at, port_at, &mut connected);
        }
        // MIB_TCPROW2: state, address, port, remote address and port, pid, offload state;
        // MIB_TCP6ROW2: address (4), scope, port, remote address (4), scope, port, state, pid,
        // offload state.
        // Failing open: a table that cannot be read leaves only-bound sockets uncounted (the port
        // probe still sees an exhaustion), never the whole look.
        let mut counted = true;
        for (v6, width, pid_at, port_at) in [(false, 7, 5, 2), (true, 15, 13, 5)] {
            let table = bound_table(v6, width);
            counted &= matches!(table, Some(Ok(_)));
            match table {
                Some(Ok(t)) => count_bound(&t, width, pid_at, port_at, &connected, &mut out),
                Some(Err(e)) => {
                    static WARNED: std::sync::atomic::AtomicBool =
                        std::sync::atomic::AtomicBool::new(false);
                    if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                        tracing::warn!(
                            "the table of only-bound TCP sockets could not be read ({e}): such \
                             sockets are not counted for the outage recycle"
                        );
                    }
                }
                None => {}
            }
        }
        super::BOUND_COUNTED.store(counted, std::sync::atomic::Ordering::Relaxed);
        for (family, width, pid_at) in [(AF_INET, 3, 2), (AF_INET6, 7, 6)] {
            // SAFETY: as above.
            let t = table(|p, s| unsafe {
                GetExtendedUdpTable(p, s, 0, family, UDP_TABLE_OWNER_PID, 0)
            })?;
            count_rows(&t, width, pid_at, None, &mut out);
        }
        Ok(out)
    }

    /// The pids of every process in `job`, its nested jobs' included.
    pub fn job_pids(job: &OwnedHandle) -> io::Result<Vec<u32>> {
        // JOBOBJECT_BASIC_PROCESS_ID_LIST: two u32 counts (one word), then the pids as words.
        let mut buf: Vec<usize> = vec![0; 64];
        for _ in 0..8 {
            let mut returned = 0u32;
            // SAFETY: a valid job handle; the buffer and its length are this call's own.
            let ok = unsafe {
                QueryInformationJobObject(
                    job.as_raw_handle(),
                    JOB_OBJECT_BASIC_PROCESS_ID_LIST,
                    buf.as_mut_ptr().cast(),
                    (buf.len() * std::mem::size_of::<usize>()) as u32,
                    &mut returned,
                )
            };
            // SAFETY: plain call.
            let more = ok == 0 && unsafe { GetLastError() } == ERROR_MORE_DATA;
            if ok == 0 && !more {
                return Err(io::Error::last_os_error());
            }
            let head = buf[0] as u64;
            let assigned = (head & 0xffff_ffff) as usize;
            let listed = (head >> 32) as usize;
            if !more && listed >= assigned {
                return Ok(buf[1..=listed.min(buf.len() - 1)]
                    .iter()
                    .map(|&p| p as u32)
                    .collect());
            }
            buf = vec![0; assigned.max(listed) * 2 + 64];
        }
        Err(io::Error::other("the job's process list kept growing"))
    }

    /// Each live worker's job, by the worker's pid. Weak: the worker's handle (`WorkerChild`) owns
    /// its job, whose closing ends what is in it, and this must not keep it open. A pid is not
    /// reused while the worker's process handle, held beside the job, is open.
    static JOBS: Mutex<Vec<(u32, Weak<OwnedHandle>)>> = Mutex::new(Vec::new());

    /// Record `job` as worker `pid`'s.
    pub(crate) fn register_job(pid: u32, job: &Arc<OwnedHandle>) {
        let mut jobs = JOBS.lock().unwrap_or_else(|p| p.into_inner());
        jobs.retain(|(p, j)| *p != pid && j.strong_count() > 0);
        jobs.push((pid, Arc::downgrade(job)));
    }

    /// Worker `pid`'s job, while the worker's handle holds it.
    pub(crate) fn job_of(pid: u32) -> Option<Arc<OwnedHandle>> {
        let jobs = JOBS.lock().unwrap_or_else(|p| p.into_inner());
        jobs.iter()
            .find(|(p, _)| *p == pid)
            .and_then(|(_, j)| j.upgrade())
    }

    /// The pids of every live worker and of every process in its job now: what the chain client
    /// never takes for the node it reads the chain from
    /// (`zkminer_chain::rpc_path::listener::set_worker_pids`). Read through the jobs the miner
    /// holds, so a worker that keeps others from opening its process is listed too.
    pub fn worker_job_pids() -> Vec<u32> {
        let jobs: Vec<(u32, Arc<OwnedHandle>)> = {
            let jobs = JOBS.lock().unwrap_or_else(|p| p.into_inner());
            jobs.iter()
                .filter_map(|(pid, j)| j.upgrade().map(|j| (*pid, j)))
                .collect()
        };
        let mut out = Vec::new();
        for (pid, job) in jobs {
            out.push(pid);
            out.extend(job_pids(&job).unwrap_or_default());
        }
        out
    }

    /// Every live worker's job (proving and measuring), by its worker's pid: what the miner's own
    /// processes are, whatever they started (`memory::ours_now`).
    pub(crate) fn worker_jobs() -> Vec<(u32, Arc<OwnedHandle>)> {
        let jobs = JOBS.lock().unwrap_or_else(|p| p.into_inner());
        jobs.iter()
            .filter_map(|(p, j)| Some((*p, j.upgrade()?)))
            .collect()
    }

    /// The pids of every process in worker `pid`'s job now (empty if it has none, or it cannot be
    /// read): everything the worker started as its own child and that still runs, whatever it lets
    /// others see of itself (the job refuses a process that asks to break away). Not a process it
    /// started naming another process as the parent, which is in that one's jobs instead.
    pub(crate) fn job_pids_of(pid: u32) -> Vec<u32> {
        job_of(pid)
            .and_then(|job| job_pids(&job).ok())
            .unwrap_or_default()
    }

    /// Worker `pid`'s processes (its job's; just `pid` if it has none) and what they hold in `table`.
    pub(crate) fn sockets_of_worker(
        pid: u32,
        table: &HashMap<u32, Sockets>,
    ) -> (Vec<u32>, Sockets) {
        let mut pids = job_of(pid)
            .and_then(|job| job_pids(&job).ok())
            .unwrap_or_default();
        if !pids.contains(&pid) {
            pids.insert(0, pid);
        }
        let s = Sockets::of(&pids, table);
        (pids, s)
    }

    /// The time now as a FILETIME (100 ns since 1601), as `memory::pid_starttime` reads a start.
    pub(crate) fn filetime_now() -> u64 {
        let mut t = 0u64;
        // SAFETY: writes a FILETIME, two little-endian words, low first: the u64 it is.
        unsafe { GetSystemTimeAsFileTime(&mut t) };
        t
    }

    /// End everything in worker `pid`'s job. False if it has none (or it could not be ended).
    pub(crate) fn terminate_job_of(pid: u32) -> bool {
        // SAFETY: a valid job handle, kept open by the upgrade for the call.
        job_of(pid).is_some_and(|job| unsafe { TerminateJobObject(job.as_raw_handle(), 1) } != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot(age: Option<u64>, tcp: u32, udp: u32) -> SlotSockets {
        SlotSockets {
            slot: "risc0:cuda:0".to_string(),
            pids: vec![10, 11],
            age: age.map(Duration::from_secs),
            sockets: Sockets {
                tcp_established: tcp / 2,
                tcp_other: tcp - tcp / 2,
                tcp_bound: 0,
                udp,
            },
            busy: true,
        }
    }

    #[test]
    fn a_worker_is_suspect_only_past_the_limits_and_its_grace() {
        let l = Limits::DEFAULT;
        // An honest prover holds nothing; a downloading setup a few.
        assert!(!is_suspect(&slot(Some(600), 0, 0), &l));
        assert!(!is_suspect(&slot(Some(600), 3, 1), &l));
        // The edges: at the limit is honest, one past it is not.
        assert!(!is_suspect(&slot(Some(600), 8, 4), &l));
        assert!(is_suspect(&slot(Some(600), 9, 0), &l));
        assert!(is_suspect(&slot(Some(600), 0, 5), &l));
        // Port exhaustion is thousands.
        assert!(is_suspect(&slot(Some(600), 5_000, 0), &l));
        // Inside the grace period never; at its end and with an unknown age, on its sockets.
        assert!(!is_suspect(&slot(Some(119), 5_000, 50), &l));
        assert!(is_suspect(&slot(Some(120), 5_000, 50), &l));
        assert!(is_suspect(&slot(None, 9, 0), &l));
        assert!(!is_suspect(&slot(None, 8, 4), &l));
        let all = [slot(Some(600), 0, 0), slot(Some(600), 20, 0)];
        let s = suspects(&all, &l);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].sockets.tcp(), 20);
    }

    #[test]
    fn the_limits_can_be_tuned_by_environment() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| v.to_string())
            }
        };
        assert_eq!(Limits::from_lookup(env(&[])), Limits::DEFAULT);
        let l = Limits::from_lookup(env(&[
            (TCP_MAX_ENV, "32"),
            (UDP_MAX_ENV, " 10 "),
            (GRACE_SECS_ENV, "300"),
        ]));
        assert_eq!(
            l,
            Limits {
                tcp: 32,
                udp: 10,
                grace: Duration::from_secs(300)
            }
        );
        // Not a number: the default stands.
        let l = Limits::from_lookup(env(&[(TCP_MAX_ENV, "lots"), (UDP_MAX_ENV, "-1")]));
        assert_eq!(l, Limits::DEFAULT);
    }

    #[test]
    fn socket_tables_are_counted_by_owner_and_state() {
        let mut out = HashMap::new();
        // Two IPv4 TCP rows (state, laddr, lport, raddr, rport, pid): one established, one listening;
        // one owned by pid 0 (a closing socket nobody owns) is skipped.
        let tcp = [3, 5, 0, 0, 0, 0, 7, 2, 0, 0, 0, 0, 7, 5, 0, 0, 0, 0, 0];
        count_rows(&tcp, 6, 5, Some(0), &mut out);
        // IPv6 UDP rows (addr x4, scope, port, pid), the count claiming more rows than are there.
        let udp = [9, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 8];
        count_rows(&udp, 7, 6, None, &mut out);
        count_rows(&[], 7, 6, None, &mut out);
        assert_eq!(
            out.get(&7),
            Some(&Sockets {
                tcp_established: 1,
                tcp_other: 1,
                tcp_bound: 0,
                udp: 1
            })
        );
        assert_eq!(out.get(&8).map(|s| s.udp), Some(1));
        assert!(!out.contains_key(&0));
        assert_eq!(Sockets::of(&[7, 8, 9], &out).udp, 2);
        assert_eq!(
            Sockets::of(&[7], &out).to_string(),
            "2 TCP (1 established), 1 UDP"
        );
    }

    /// A bound-endpoint table is read only when its rows fit the block it came in.
    #[test]
    fn a_bound_table_is_read_only_within_its_block() {
        assert!(bound_rows_fit(4 + 3 * 7 * 4, 3, 7));
        assert!(bound_rows_fit(4, 0, 7));
        assert!(!bound_rows_fit(4 + 3 * 7 * 4 - 1, 3, 7));
        // Narrower rows than this layout: the count no longer fits.
        assert!(!bound_rows_fit(4 + 3 * 6 * 4, 3, 7));
        assert!(!bound_rows_fit(usize::MAX, 0, 7));
        assert!(!bound_rows_fit(2, 0, 7));
        assert!(!bound_rows_fit(1 << 20, usize::MAX / 2, 7));
    }

    /// Bound endpoints count as only-bound sockets, except the port a connection of the same pid
    /// holds (whose implicit bind the bound table lists too), and they count toward the limit.
    #[test]
    fn only_bound_tcp_sockets_are_counted_apart_from_connections() {
        let mut out = HashMap::new();
        let mut connected = std::collections::HashSet::new();
        // One established connection of pid 7 on local port 0x1234.
        let tcp = [1, 5, 0, 0x1234, 0, 0, 7];
        count_rows(&tcp, 6, 5, Some(0), &mut out);
        row_ports(&tcp, 6, 5, 2, &mut connected);
        // Bound rows (state 100, address, port, remote, remote port, pid, offload): the
        // connection's own port, two only-bound ports of pid 7, one of pid 0 (skipped).
        let bound = [
            4, 100, 0, 0x1234, 0, 0, 7, 0, 100, 0, 0x2000, 0, 0, 7, 0, 100, 0, 0x2001, 0, 0, 7, 0,
            100, 0, 0x2002, 0, 0, 0, 0,
        ];
        count_bound(&bound, 7, 5, 2, &connected, &mut out);
        let s = out[&7];
        assert_eq!((s.tcp_established, s.tcp_bound, s.tcp()), (1, 2, 3));
        assert_eq!(s.to_string(), "3 TCP (1 established, 2 only bound), 0 UDP");
        let holding = SlotSockets {
            slot: "x:0".into(),
            pids: vec![7],
            age: Some(Duration::from_secs(600)),
            sockets: Sockets {
                tcp_bound: Limits::DEFAULT.tcp + 1,
                ..Sockets::default()
            },
            busy: true,
        };
        assert!(is_suspect(&holding, &Limits::DEFAULT));
    }

    /// A child in a worker's job holding TCP sockets that are only bound (none listening or
    /// connected: invisible to the connection tables) is counted and flagged.
    #[cfg(windows)]
    #[test]
    fn a_job_child_holding_only_bound_tcp_sockets_is_flagged() {
        use std::io::{BufRead, BufReader};
        use std::os::windows::io::AsRawHandle;
        use std::process::{Command, Stdio};
        use std::sync::Arc;

        // Bound to loopback, never listening: no firewall prompt, nothing leaves the host.
        let script = "$s = @(); for ($i = 0; $i -lt 20; $i++) { \
             $k = New-Object System.Net.Sockets.Socket ([System.Net.Sockets.AddressFamily]::InterNetwork, \
             [System.Net.Sockets.SocketType]::Stream, [System.Net.Sockets.ProtocolType]::Tcp); \
             $k.Bind((New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Loopback, 0))); \
             $s += $k }; \
             [Console]::Out.WriteLine('READY'); [Console]::Out.Flush(); Start-Sleep -Seconds 60";
        let mut child = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let job = Arc::new(crate::windows_job::new_worker_job().unwrap());
        crate::windows_job::assign(&job, child.as_raw_handle()).unwrap();
        let worker_pid = child.id();
        register_job(worker_pid, &job);
        let mut line = String::new();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let ready = out.read_line(&mut line).is_ok() && line.trim() == "READY";
        let result = (|| {
            if !ready {
                return Err(format!("the child did not get ready: {line:?}"));
            }
            let table = socket_table().map_err(|e| e.to_string())?;
            let (pids, sockets) = sockets_of_worker(worker_pid, &table);
            let s = SlotSockets {
                slot: "test:0".into(),
                pids,
                age: Some(Duration::from_secs(600)),
                sockets,
                busy: true,
            };
            if sockets.tcp_bound < 20 || !is_suspect(&s, &Limits::DEFAULT) {
                return Err(format!("not flagged: {sockets}"));
            }
            Ok(())
        })();
        assert!(terminate_job_of(worker_pid), "the job could not be ended");
        let _ = child.wait();
        drop(job);
        result.unwrap();
    }

    /// A child in a worker's job that opens UDP sockets is found by its job, counted, and flagged.
    #[cfg(windows)]
    #[test]
    fn a_job_child_holding_udp_sockets_is_flagged() {
        use std::io::{BufRead, BufReader};
        use std::os::windows::io::AsRawHandle;
        use std::process::{Command, Stdio};
        use std::sync::Arc;

        // Bound to loopback: no firewall prompt, and nothing leaves the host.
        let script = "$s = @(); for ($i = 0; $i -lt 20; $i++) { \
             $s += New-Object System.Net.Sockets.UdpClient (New-Object System.Net.IPEndPoint \
             ([System.Net.IPAddress]::Loopback, 0)) }; \
             [Console]::Out.WriteLine('READY'); [Console]::Out.Flush(); Start-Sleep -Seconds 60";
        let mut child = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let job = Arc::new(crate::windows_job::new_worker_job().unwrap());
        // Assigned after it started (a worker is assigned suspended): fine for a test, the sockets
        // are opened only after PowerShell has loaded.
        crate::windows_job::assign(&job, child.as_raw_handle()).unwrap();
        // Registered as a worker's job is at its spawn, and found through that registration.
        let worker_pid = child.id();
        register_job(worker_pid, &job);
        let mut line = String::new();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let ready = out.read_line(&mut line).is_ok() && line.trim() == "READY";
        let result = (|| {
            if !ready {
                return Err(format!("the child did not get ready: {line:?}"));
            }
            let table = socket_table().map_err(|e| e.to_string())?;
            let (pids, sockets) = sockets_of_worker(worker_pid, &table);
            if !pids.contains(&worker_pid) {
                return Err(format!(
                    "the job's pids {pids:?} miss the child {worker_pid}"
                ));
            }
            // What the chain client's listener check refuses lists it too.
            if !worker_job_pids().contains(&worker_pid) {
                return Err(format!("worker_job_pids misses the child {worker_pid}"));
            }
            let s = SlotSockets {
                slot: "test:0".into(),
                pids,
                age: Some(Duration::from_secs(600)),
                sockets,
                busy: true,
            };
            if sockets.udp < 20 || !is_suspect(&s, &Limits::DEFAULT) {
                return Err(format!("not flagged: {sockets}"));
            }
            Ok(())
        })();
        assert!(terminate_job_of(worker_pid), "the job could not be ended");
        let _ = child.wait();
        drop(job);
        result.unwrap();
    }
}
