//! Ending a worker from outside its handle, and the miner's side of a worker's pipes.
//!
//! A request holds its worker's slot, and with it the worker's handle, for as long as it waits for
//! the worker's answer. So whatever decides meanwhile that the worker must end (the request's
//! watchdog, a cancel, a claimed proof that needs a measurement's memory, the outage recycle, the
//! shutdown) has only the worker's pid to go by. A worker runs requesters' guests, and one that a
//! guest took over must not be able to talk its way out of that end. Asking the system about the
//! pid let it: a thread name that is not UTF-8 made `/proc/<pid>/stat` unreadable as text, and on
//! Windows an access list of its own on its process object refused the miner's `OpenProcess`; in
//! both cases the worker was taken for a stranger and left alone, and the request waited on it for
//! good. And a kill that does reach the worker does not end the wait while another process still
//! holds the other end of its pipe.
//!
//! So the miner goes by what it holds itself, none of which a worker can change:
//!
//! - **A registry of the live workers** ([`hold`], [`release`]), by pid, written when a worker is
//!   spawned (before it is sent anything) and taken back just before its handle reaps it. A pid
//!   found here, with the start time recorded for it, is that worker and no other process: the
//!   number cannot be given to another while the worker is unreaped (Unix) or its process handle
//!   is open (Windows).
//! - **What ends it and everything it started** ([`end`]): on Linux its cgroup
//!   (`containment::kill_cgroup`) and its process group, on macOS its process group, on Windows
//!   its job, else the process handle it was created with.
//! - **A [`StopIo`]**, which [`end`] sets first: every read of the worker's output then reports
//!   the end of the stream and every write to it fails, at once and from then on
//!   ([`PipeReader`], [`PipeWriter`]), whether or not the kill reached every holder of the pipes'
//!   other ends. The request that was waiting returns, and with it its slot, its card and its
//!   job's way to a release.
//!
//! A write also ends at a time the writer is given ([`PipeWriter::give_up_at`]): the few commands
//! sent outside any watchdog (`Shutdown`, `Cancel`) must not wait for ever on a worker that does
//! not read.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

/// How often a read or write that waits on a worker's pipe looks at its [`StopIo`] and its time
/// limit. Unix only: Windows waits on the stop's event.
#[cfg(unix)]
const TICK: std::time::Duration = std::time::Duration::from_millis(100);

/// Ends the miner's reads and writes on one worker's pipes, once set and for good (see the module
/// docs). Shared by the worker's handle, its [`PipeReader`] and [`PipeWriter`], and the registry.
pub(crate) struct StopIo {
    set: AtomicBool,
    /// Signalled with `set`: what a pending read or write waits on beside its own completion.
    #[cfg(windows)]
    event: std::os::windows::io::OwnedHandle,
}

impl StopIo {
    pub(crate) fn new() -> io::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            set: AtomicBool::new(false),
            #[cfg(windows)]
            event: sys::event()?,
        }))
    }

    pub(crate) fn set(&self) {
        self.set.store(true, Ordering::SeqCst);
        #[cfg(windows)]
        sys::signal(&self.event);
    }

    pub(crate) fn is_set(&self) -> bool {
        self.set.load(Ordering::SeqCst)
    }
}

fn stopped() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "the worker was stopped")
}

fn not_read() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "the worker did not read what it was sent",
    )
}

/// The miner's end of a worker's stdout. A read waits for the worker as a pipe's does, until its
/// [`StopIo`] is set: from then on every read reports the end of the stream, whatever the pipe
/// holds, as if the worker had closed it.
pub(crate) struct PipeReader {
    #[cfg(not(windows))]
    pipe: std::process::ChildStdout,
    #[cfg(windows)]
    pipe: sys::Overlapped,
    stop: Arc<StopIo>,
}

impl PipeReader {
    pub(crate) fn new(pipe: std::process::ChildStdout, stop: Arc<StopIo>) -> io::Result<Self> {
        #[cfg(unix)]
        sys::set_nonblocking(&pipe)?;
        #[cfg(windows)]
        let pipe = sys::Overlapped::new(pipe.into())?;
        Ok(Self { pipe, stop })
    }
}

impl Read for PipeReader {
    #[cfg(not(windows))]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.stop.is_set() {
                return Ok(0);
            }
            match self.pipe.read(buf) {
                // Nothing there yet (the descriptor does not block): wait a moment for more, then
                // look at the stop again.
                #[cfg(unix)]
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    sys::wait(&self.pipe, libc::POLLIN, TICK)?
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                done => return done,
            }
        }
    }

    #[cfg(windows)]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.stop.is_set() || buf.is_empty() {
            return Ok(0);
        }
        match self
            .pipe
            .transfer(&self.stop, buf.as_mut_ptr(), buf.len(), false, None)?
        {
            sys::Transfer::Done(n) => Ok(n),
            // The worker's end is closed, or the stop ended the wait: the end either way.
            sys::Transfer::Gone | sys::Transfer::Stopped | sys::Transfer::TimedOut => Ok(0),
        }
    }
}

/// The miner's end of a worker's stdin. A write waits for room in the pipe as a pipe's does, until
/// its [`StopIo`] is set (every write then fails with `BrokenPipe`) or the time it was told to
/// give up at passes (`TimedOut`; the stop is then set as well, as part of a frame may have gone
/// and nothing more can be sent that the worker would understand).
pub(crate) struct PipeWriter {
    #[cfg(not(windows))]
    pipe: std::process::ChildStdin,
    #[cfg(windows)]
    pipe: sys::Overlapped,
    stop: Arc<StopIo>,
    give_up_at: Option<Instant>,
}

impl PipeWriter {
    pub(crate) fn new(pipe: std::process::ChildStdin, stop: Arc<StopIo>) -> io::Result<Self> {
        #[cfg(unix)]
        sys::set_nonblocking(&pipe)?;
        #[cfg(windows)]
        let pipe = sys::Overlapped::new(pipe.into())?;
        Ok(Self {
            pipe,
            stop,
            give_up_at: None,
        })
    }

    /// When a write still waiting for room gives up, from now on (`None`: only the stop ends it,
    /// which is for a caller whose watchdog sets it).
    pub(crate) fn give_up_at(&mut self, at: Option<Instant>) {
        self.give_up_at = at;
    }

    /// Whether a write may start or go on waiting: not once stopped, nor past its time.
    fn may_wait(&self) -> io::Result<()> {
        if self.stop.is_set() {
            return Err(stopped());
        }
        if self.give_up_at.is_some_and(|at| Instant::now() >= at) {
            self.stop.set();
            return Err(not_read());
        }
        Ok(())
    }
}

impl Write for PipeWriter {
    #[cfg(not(windows))]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            self.may_wait()?;
            match self.pipe.write(buf) {
                // The pipe is full (the descriptor does not block): wait a moment for the worker
                // to read, then look at the stop and the time again.
                #[cfg(unix)]
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    sys::wait(&self.pipe, libc::POLLOUT, TICK)?
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                done => return done,
            }
        }
    }

    #[cfg(windows)]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.may_wait()?;
        if buf.is_empty() {
            return Ok(0);
        }
        // `WriteFile` does not write through the pointer.
        let ptr = buf.as_ptr() as *mut u8;
        match self
            .pipe
            .transfer(&self.stop, ptr, buf.len(), true, self.give_up_at)?
        {
            sys::Transfer::Done(n) if n > 0 => Ok(n),
            sys::Transfer::TimedOut => {
                self.stop.set();
                Err(not_read())
            }
            sys::Transfer::Stopped => Err(stopped()),
            sys::Transfer::Done(_) | sys::Transfer::Gone => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the worker's end of the pipe is closed",
            )),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// What the miner holds of one live worker.
struct Held {
    /// The worker's start time as the system gave it when it was spawned (`memory::pid_starttime`'s
    /// unit; on Windows read through the handle it was created with). `None` if it could not be
    /// read then.
    start: Option<u64>,
    stop: Arc<StopIo>,
    /// The handle the worker was created with, which its `WorkerChild` owns: while it can be
    /// upgraded the handle is open, so the pid is still the worker's.
    #[cfg(windows)]
    process: std::sync::Weak<std::os::windows::io::OwnedHandle>,
}

/// The live workers, by pid (see the module docs). On Unix a pid stays here until just before its
/// handle reaps it, so the number is pinned (a zombie at worst) for as long as [`end`], which
/// signals under this lock, may find it.
static HELD: Mutex<BTreeMap<u32, Held>> = Mutex::new(BTreeMap::new());

fn held() -> MutexGuard<'static, BTreeMap<u32, Held>> {
    HELD.lock().unwrap_or_else(|p| p.into_inner())
}

/// A worker was spawned: `pid`, started at `start`, whose pipes `stop` ends.
pub(crate) fn hold(
    pid: u32,
    start: Option<u64>,
    stop: Arc<StopIo>,
    #[cfg(windows)] process: std::sync::Weak<std::os::windows::io::OwnedHandle>,
) {
    held().insert(
        pid,
        Held {
            start,
            stop,
            #[cfg(windows)]
            process,
        },
    );
}

/// The worker `pid` is about to be reaped (or its handle dropped): from now on the number may be
/// anyone's, and [`end`] leaves it alone.
pub(crate) fn release(pid: u32) {
    held().remove(&pid);
}

impl Held {
    /// Whether this is the worker started at `start`, and (Windows) still has its handle.
    fn is(&self, start: Option<u64>) -> bool {
        #[cfg(windows)]
        if self.process.strong_count() == 0 {
            return false;
        }
        self.start == start
    }
}

/// The start time recorded for live worker `pid` when it was spawned.
pub(crate) fn start_of(pid: u32) -> Option<u64> {
    held().get(&pid).and_then(|h| h.start)
}

/// Whether `pid`, started at `start`, is a live worker of this process's: spawned by it and not
/// yet reaped. Answered from the registry alone.
#[cfg(any(windows, test))]
pub(crate) fn is_live(pid: u32, start: Option<u64>) -> bool {
    pid != 0 && held().get(&pid).is_some_and(|h| h.is(start))
}

/// Ends the live worker `pid` started at `start` (`key`: its slot, or its backend): its pipes
/// first ([`StopIo`]), so that whoever waits on it returns even if something of it survives, then
/// the worker and everything it started. `false`, and nothing is touched, when no such worker is
/// held: it has been reaped (or never was a worker), and the number may be another process's.
pub(crate) fn end(key: &str, pid: u32, start: Option<u64>) -> bool {
    if pid == 0 {
        return false;
    }
    // Held across the kill: `release` takes it before a reap, so the pid cannot be freed, and given
    // to another process, between the check and the signals.
    let held = held();
    let Some(h) = held.get(&pid).filter(|h| h.is(start)) else {
        return false;
    };
    #[cfg(windows)]
    {
        let _ = key;
        // Its handle, kept open over the kill (see `Held::process`).
        let Some(process) = h.process.upgrade() else {
            return false;
        };
        h.stop.set();
        // Its job, and with it whatever it started (SP1's server, a child a guest made); a worker
        // that could not be given a job is ended alone, through the handle it was created with,
        // which no access list it sets on itself afterwards takes back.
        if !crate::netwatch::terminate_job_of(pid) {
            sys::terminate(&process);
        }
    }
    #[cfg(unix)]
    {
        h.stop.set();
        crate::worker::unlink_group_sp1_shm(key, pid);
        // Its cgroup first, which reaches every process in it whatever its process group.
        #[cfg(target_os = "linux")]
        crate::containment::kill_cgroup(pid);
        // SAFETY: `pid` is not zero, and never this process's own group (`may_signal_group`), so
        // neither call can become `kill(0)` or `kill(-1)`; the pid is unreaped while it is held.
        unsafe {
            if crate::worker::may_signal_group(pid) {
                libc::kill(-(pid as i32), libc::SIGKILL);
            }
            libc::kill(pid as i32, libc::SIGKILL);
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = key;
        h.stop.set();
    }
    true
}

/// Asks the live worker `pid` started at `start` and what it started to exit (SIGTERM to its
/// process group), leaving its pipes alone: the shutdown's first step, before [`end`]. `false`
/// when no such worker is held.
#[cfg(unix)]
pub(crate) fn ask_to_exit(key: &str, pid: u32, start: Option<u64>) -> bool {
    if pid == 0 {
        return false;
    }
    let held = held();
    if !held.get(&pid).is_some_and(|h| h.is(start)) {
        return false;
    }
    // Linux: the SP1 worker has no SIGTERM handler, so its executor's cleanup is skipped by this as
    // by a SIGKILL.
    crate::worker::unlink_group_sp1_shm(key, pid);
    // SAFETY: as in `end`.
    unsafe {
        if crate::worker::may_signal_group(pid) {
            libc::kill(-(pid as i32), libc::SIGTERM);
        }
        libc::kill(pid as i32, libc::SIGTERM);
    }
    true
}

/// A process that is not a worker, held as one for a test of what ends workers: released when
/// dropped.
#[cfg(test)]
pub(crate) struct StandIn {
    pid: u32,
    pub(crate) start: Option<u64>,
    pub(crate) stop: Arc<StopIo>,
    #[cfg(windows)]
    _process: Arc<std::os::windows::io::OwnedHandle>,
}

#[cfg(test)]
impl StandIn {
    pub(crate) fn of(child: &std::process::Child) -> Self {
        let pid = child.id();
        let start = crate::memory::pid_starttime(pid);
        let stop = StopIo::new().unwrap();
        #[cfg(windows)]
        let process = {
            use std::os::windows::io::AsHandle;
            Arc::new(child.as_handle().try_clone_to_owned().unwrap())
        };
        #[cfg(windows)]
        hold(pid, start, stop.clone(), Arc::downgrade(&process));
        #[cfg(not(windows))]
        hold(pid, start, stop.clone());
        Self {
            pid,
            start,
            stop,
            #[cfg(windows)]
            _process: process,
        }
    }
}

#[cfg(test)]
impl Drop for StandIn {
    fn drop(&mut self) {
        release(self.pid);
    }
}

#[cfg(unix)]
mod sys {
    use std::io;
    use std::os::fd::AsRawFd;
    use std::time::Duration;

    /// Makes `pipe` (the miner's own end: its open file description is not the worker's) return
    /// `WouldBlock` where it would wait.
    pub(super) fn set_nonblocking(pipe: &impl AsRawFd) -> io::Result<()> {
        let fd = pipe.as_raw_fd();
        // SAFETY: plain `fcntl` calls on a descriptor this process owns.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    /// Waits up to `tick` for `pipe` to be ready for `events` (or closed at its other end, which
    /// the next read or write then reports).
    pub(super) fn wait(
        pipe: &impl AsRawFd,
        events: libc::c_short,
        tick: Duration,
    ) -> io::Result<()> {
        let mut fds = libc::pollfd {
            fd: pipe.as_raw_fd(),
            events,
            revents: 0,
        };
        // SAFETY: one valid `pollfd`.
        let rc = unsafe { libc::poll(&mut fds, 1, tick.as_millis() as libc::c_int) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
mod sys {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    use std::time::Instant;

    const ERROR_BROKEN_PIPE: i32 = 109;
    const ERROR_NO_DATA: i32 = 232;
    const ERROR_PIPE_NOT_CONNECTED: i32 = 233;
    const ERROR_OPERATION_ABORTED: i32 = 995;
    const ERROR_IO_PENDING: i32 = 997;
    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_TIMEOUT: u32 = 0x102;
    const INFINITE: u32 = u32::MAX;

    /// `OVERLAPPED`.
    #[repr(C)]
    struct OverlappedIo {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        event: RawHandle,
    }

    // `CreateEventW`, `SetEvent` and `WriteFile` as `windows_crash` declares them (one signature
    // per symbol in a crate).
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateEventW(
            attributes: *mut c_void,
            manual: i32,
            initial: i32,
            name: *const u16,
        ) -> isize;
        fn SetEvent(event: isize) -> i32;
        fn ResetEvent(event: RawHandle) -> i32;
        fn ReadFile(
            file: RawHandle,
            buffer: *mut u8,
            length: u32,
            read: *mut u32,
            overlapped: *mut OverlappedIo,
        ) -> i32;
        fn WriteFile(
            file: isize,
            buffer: *const u8,
            length: u32,
            written: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn WaitForMultipleObjects(
            count: u32,
            handles: *const RawHandle,
            wait_all: i32,
            milliseconds: u32,
        ) -> u32;
        fn CancelIoEx(file: RawHandle, overlapped: *mut OverlappedIo) -> i32;
        fn GetOverlappedResult(
            file: RawHandle,
            overlapped: *mut OverlappedIo,
            transferred: *mut u32,
            wait: i32,
        ) -> i32;
        fn TerminateProcess(process: RawHandle, exit_code: u32) -> i32;
    }

    /// A manual-reset event, not signalled.
    pub(super) fn event() -> io::Result<OwnedHandle> {
        // SAFETY: plain kernel32 call; the handle is owned at once.
        unsafe {
            let event = CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null());
            if event == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(OwnedHandle::from_raw_handle(event as RawHandle))
        }
    }

    pub(super) fn signal(event: &OwnedHandle) {
        // SAFETY: a valid event handle.
        unsafe { SetEvent(event.as_raw_handle() as isize) };
    }

    /// Ends `process` through a handle that may terminate it. Nothing to report: one that has
    /// exited refuses.
    pub(super) fn terminate(process: &OwnedHandle) {
        // SAFETY: a valid process handle.
        unsafe { TerminateProcess(process.as_raw_handle(), 1) };
    }

    /// How one read or write ended.
    pub(super) enum Transfer {
        /// This many bytes went through.
        Done(usize),
        /// The other end of the pipe is closed.
        Gone,
        /// The stop was set while it waited.
        Stopped,
        /// Its time passed while it waited.
        TimedOut,
    }

    /// One of the miner's pipe ends, opened for overlapped I/O (`windows_sandbox::pipe`, as std's
    /// own are), with the event its reads or writes complete on.
    pub(super) struct Overlapped {
        pipe: OwnedHandle,
        done: OwnedHandle,
    }

    impl Overlapped {
        pub(super) fn new(pipe: OwnedHandle) -> io::Result<Self> {
            Ok(Self {
                pipe,
                done: event()?,
            })
        }

        /// One read into, or write from, `len` bytes at `buffer`, waited for until it completes,
        /// `stop` is set or `give_up_at` passes; in the last two cases it is cancelled, and has
        /// ended before this returns.
        pub(super) fn transfer(
            &self,
            stop: &super::StopIo,
            buffer: *mut u8,
            len: usize,
            write: bool,
            give_up_at: Option<Instant>,
        ) -> io::Result<Transfer> {
            let pipe = self.pipe.as_raw_handle();
            let done = self.done.as_raw_handle();
            let len = len.min(u32::MAX as usize) as u32;
            let gone = |code: Option<i32>| {
                matches!(
                    code,
                    Some(ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED)
                )
            };
            // SAFETY: `io` and the buffer outlive the operation: once started it is waited for to
            // its end below (after a cancel too) before this returns. Every handle is valid.
            unsafe {
                ResetEvent(done);
                let mut io: OverlappedIo = std::mem::zeroed();
                io.event = done;
                let started = if write {
                    let io: *mut OverlappedIo = &mut io;
                    WriteFile(pipe as isize, buffer, len, std::ptr::null_mut(), io.cast())
                } else {
                    ReadFile(pipe, buffer, len, std::ptr::null_mut(), &mut io)
                };
                let mut ended = None;
                if started == 0 {
                    let e = io::Error::last_os_error();
                    match e.raw_os_error() {
                        Some(ERROR_IO_PENDING) => {}
                        code if gone(code) => return Ok(Transfer::Gone),
                        _ => return Err(e),
                    }
                    let waits = [done, stop.event.as_raw_handle()];
                    ended = loop {
                        let left = match give_up_at {
                            None => INFINITE,
                            Some(at) => at
                                .saturating_duration_since(Instant::now())
                                .as_millis()
                                .min(u128::from(INFINITE - 1))
                                as u32,
                        };
                        // The operation's own event comes first: done and stopped at once is done.
                        match WaitForMultipleObjects(2, waits.as_ptr(), 0, left) {
                            WAIT_OBJECT_0 => break None,
                            w if w == WAIT_OBJECT_0 + 1 => break Some(Transfer::Stopped),
                            WAIT_TIMEOUT if give_up_at.is_some_and(|at| Instant::now() >= at) => {
                                break Some(Transfer::TimedOut)
                            }
                            WAIT_TIMEOUT => {}
                            // The wait itself failed: nothing more is known, so it ends here.
                            _ => break Some(Transfer::Stopped),
                        }
                    };
                    if ended.is_some() {
                        CancelIoEx(pipe, &mut io);
                    }
                }
                let mut n = 0u32;
                if GetOverlappedResult(pipe, &mut io, &mut n, 1) == 0 {
                    let e = io::Error::last_os_error();
                    return match (e.raw_os_error(), ended) {
                        (Some(ERROR_OPERATION_ABORTED), Some(why)) => Ok(why),
                        (code, _) if gone(code) => Ok(Transfer::Gone),
                        (Some(ERROR_OPERATION_ABORTED), None) => Ok(Transfer::Stopped),
                        _ => Err(e),
                    };
                }
                Ok(Transfer::Done(n as usize))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// A reader on a fresh pipe, and the pipe's other end.
    #[cfg(windows)]
    fn reader(stop: &Arc<StopIo>) -> (PipeReader, std::fs::File) {
        let (theirs, ours) = crate::windows_sandbox::pipe(false).unwrap();
        let reader = PipeReader {
            pipe: sys::Overlapped::new(ours).unwrap(),
            stop: stop.clone(),
        };
        (reader, std::fs::File::from(theirs))
    }

    /// A writer on a fresh pipe, and the pipe's other end.
    #[cfg(windows)]
    fn writer(stop: &Arc<StopIo>) -> (PipeWriter, std::fs::File) {
        let (theirs, ours) = crate::windows_sandbox::pipe(true).unwrap();
        let writer = PipeWriter {
            pipe: sys::Overlapped::new(ours).unwrap(),
            stop: stop.clone(),
            give_up_at: None,
        };
        (writer, std::fs::File::from(theirs))
    }

    #[cfg(unix)]
    fn pipe() -> (std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
        use std::os::fd::FromRawFd;
        let mut fds = [0; 2];
        // SAFETY: `pipe` fills two descriptors, owned at once.
        unsafe {
            assert_eq!(libc::pipe(fds.as_mut_ptr()), 0);
            (
                std::os::fd::OwnedFd::from_raw_fd(fds[0]),
                std::os::fd::OwnedFd::from_raw_fd(fds[1]),
            )
        }
    }

    #[cfg(unix)]
    fn reader(stop: &Arc<StopIo>) -> (PipeReader, std::fs::File) {
        let (read, write) = pipe();
        let reader = PipeReader::new(read.into(), stop.clone()).unwrap();
        (reader, std::fs::File::from(write))
    }

    #[cfg(unix)]
    fn writer(stop: &Arc<StopIo>) -> (PipeWriter, std::fs::File) {
        let (read, write) = pipe();
        let writer = PipeWriter::new(write.into(), stop.clone()).unwrap();
        (writer, std::fs::File::from(read))
    }

    /// Sets `stop` after `after`, from another thread.
    fn stop_after(stop: &Arc<StopIo>, after: Duration) -> std::thread::JoinHandle<()> {
        let stop = stop.clone();
        std::thread::spawn(move || {
            std::thread::sleep(after);
            stop.set();
        })
    }

    /// What a worker wrote is read, across writes and to the end of the stream when it closes its
    /// end: a worker that only ever behaves sees a pipe.
    #[test]
    fn a_reader_reads_what_was_written_and_then_the_end() {
        let stop = StopIo::new().unwrap();
        let (mut r, mut w) = reader(&stop);
        let wrote = std::thread::spawn(move || {
            w.write_all(b"hello, ").unwrap();
            std::thread::sleep(Duration::from_millis(150));
            w.write_all(&vec![7u8; 300_000]).unwrap();
        });
        let mut got = Vec::new();
        r.read_to_end(&mut got).unwrap();
        wrote.join().unwrap();
        assert_eq!(&got[..7], b"hello, ");
        assert_eq!(got.len(), 7 + 300_000);
        assert!(got[7..].iter().all(|b| *b == 7));
    }

    /// The other end of the pipe stays open and says nothing, as a child of a killed worker that
    /// inherited it would hold it: the read waits, and the stop ends it as the end of the stream.
    /// So does every read after it, whatever arrives.
    #[test]
    fn a_stop_ends_a_read_that_waits_on_an_open_pipe() {
        let stop = StopIo::new().unwrap();
        let (mut r, mut w) = reader(&stop);
        let setter = stop_after(&stop, Duration::from_millis(300));
        let started = Instant::now();
        let mut buf = [0u8; 64];
        assert_eq!(r.read(&mut buf).unwrap(), 0, "the end of the stream");
        let waited = started.elapsed();
        assert!(waited >= Duration::from_millis(250), "{waited:?}");
        assert!(waited < Duration::from_secs(5), "{waited:?}");
        setter.join().unwrap();
        // Stopped is stopped: bytes that come later are not read.
        w.write_all(b"late").unwrap();
        assert_eq!(r.read(&mut buf).unwrap(), 0);
    }

    /// A worker that reads gets everything, however much more than the pipe holds.
    #[test]
    fn a_writer_delivers_more_than_the_pipe_holds() {
        let stop = StopIo::new().unwrap();
        let (mut w, mut r) = writer(&stop);
        let read = std::thread::spawn(move || {
            let mut got = Vec::new();
            r.read_to_end(&mut got).unwrap();
            got
        });
        let data: Vec<u8> = (0..4_000_000u32).map(|i| i as u8).collect();
        w.write_all(&data).unwrap();
        drop(w);
        assert_eq!(read.join().unwrap(), data);
    }

    /// A worker that never reads: the pipe fills, the write waits, and the stop ends it with an
    /// error. Every write after it fails at once.
    #[test]
    fn a_stop_ends_a_write_to_a_worker_that_does_not_read() {
        let stop = StopIo::new().unwrap();
        let (mut w, r) = writer(&stop);
        let setter = stop_after(&stop, Duration::from_millis(300));
        let started = Instant::now();
        let e = w.write_all(&vec![1u8; 4_000_000]).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe, "{e}");
        let waited = started.elapsed();
        assert!(waited >= Duration::from_millis(250), "{waited:?}");
        assert!(waited < Duration::from_secs(5), "{waited:?}");
        setter.join().unwrap();
        let again = Instant::now();
        assert!(w.write_all(b"x").is_err());
        assert!(again.elapsed() < Duration::from_secs(1));
        drop(r);
    }

    /// A write told when to give up does, on a worker that does not read, and leaves the pipes
    /// stopped: part of a frame may have gone. With room in the pipe the limit changes nothing.
    #[test]
    fn a_write_gives_up_at_its_time_and_stops_the_pipes() {
        let stop = StopIo::new().unwrap();
        let (mut w, r) = writer(&stop);
        w.give_up_at(Some(Instant::now() + Duration::from_secs(30)));
        w.write_all(b"fits").unwrap();
        assert!(!stop.is_set());
        w.give_up_at(Some(Instant::now() + Duration::from_millis(300)));
        let started = Instant::now();
        let e = w.write_all(&vec![1u8; 4_000_000]).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut, "{e}");
        let waited = started.elapsed();
        assert!(waited >= Duration::from_millis(250), "{waited:?}");
        assert!(waited < Duration::from_secs(5), "{waited:?}");
        assert!(
            stop.is_set(),
            "a write that gave up leaves the pipes stopped"
        );
        drop(r);
    }

    /// A worker whose end is closed: the read reports the end, the write an error, at once.
    #[test]
    fn a_closed_pipe_is_the_end_for_both() {
        let stop = StopIo::new().unwrap();
        let (mut r, w) = reader(&stop);
        drop(w);
        assert_eq!(r.read(&mut [0u8; 8]).unwrap(), 0);
        let (mut w, r) = writer(&stop);
        drop(r);
        assert!(w.write_all(b"x").is_err());
        assert!(!stop.is_set());
    }

    /// Only a pid the registry holds, with the start time recorded for it, is ended: an unknown
    /// pid, or a held one under another start time (the number given to a later process), is left
    /// alone. A held one is ended whatever the system would say of it, and its pipes are stopped.
    #[test]
    fn only_a_held_worker_is_ended() {
        #[cfg(unix)]
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        #[cfg(windows)]
        let mut child = std::process::Command::new("ping")
            .args(["-n", "60", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        assert!(!is_live(pid, None));
        assert!(!end("test", pid, crate::memory::pid_starttime(pid)));
        assert!(!end("test", 0, None));

        let stand_in = StandIn::of(&child);
        assert_eq!(start_of(pid), stand_in.start);
        assert!(is_live(pid, stand_in.start));
        let other = stand_in.start.map(|s| s.wrapping_add(1)).or(Some(1));
        assert!(!is_live(pid, other));
        assert!(!end("test", pid, other), "another start time");
        assert!(matches!(child.try_wait(), Ok(None)), "it was left alone");
        assert!(!stand_in.stop.is_set());

        assert!(end("test", pid, stand_in.start));
        assert!(stand_in.stop.is_set());
        let status = child.wait().unwrap();
        assert!(!status.success(), "{status:?}");

        drop(stand_in);
        assert!(!is_live(pid, None));
        assert_eq!(start_of(pid), None);
    }
}
