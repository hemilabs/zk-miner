//! What `zkminer run` writes to its terminal, written so that a terminal that stops taking output
//! never stops the miner.
//!
//! A classic console window (conhost) holds every write to it while a selection is open (one click
//! with QuickEdit on) or after the Pause key or Ctrl+S, until a key is pressed; a terminal stopped
//! with Ctrl+S, or a pipe nobody reads, does the same on any OS. The headless log was written to
//! stderr by whichever thread raised the event: one such write held each runtime thread in turn,
//! and then nothing was fulfilled or released, no page was written, and held locks ran to a slash.
//! So the headless log's console writer ([`stderr_writer`]) and the stop ladder's lines
//! ([`out_line`], [`err_line`]) go through one bounded queue that a thread of its own writes out
//! ([`ConsoleQueue`]): past its bound, lines are dropped and counted, and the count is written once
//! output flows again. The log file and `pages.log` are not written through it, and keep every
//! line. On Windows `zkminer run` also turns QuickEdit off for the run
//! ([`quick_edit_off_for_run`]). [`before_exit`] writes out what is queued (for a bounded time)
//! and puts the console's mode back.

use std::io::Write;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// The run's queue holds at most this many lines...
const MAX_LINES: usize = 4096;
/// ...and at most this many bytes of them (a log line is cut at 16,384 characters).
const MAX_BYTES: usize = 4 << 20;
/// How long [`before_exit`] waits for the queue to be written out.
const EXIT_FLUSH: Duration = Duration::from_secs(2);

/// Which of the process's two console streams a line is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    Out,
    Err,
}

struct Item {
    stream: Stream,
    bytes: Vec<u8>,
    /// Lines dropped since the line before this one got in: said just before this one.
    dropped_before: u64,
}

/// The two streams, written by the queue's thread (or in place, without one).
struct Sinks {
    out: Box<dyn Write + Send>,
    err: Box<dyn Write + Send>,
}

impl Sinks {
    fn write(&mut self, item: &Item) {
        let sink = match item.stream {
            Stream::Out => &mut self.out,
            Stream::Err => &mut self.err,
        };
        // A stream that fails (a terminal that is gone) is not the miner's concern.
        if item.dropped_before > 0 {
            let _ = sink.write_all(dropped_note(item.dropped_before).as_bytes());
        }
        let _ = sink.write_all(&item.bytes);
        let _ = sink.flush();
    }
}

/// The line written where `n` lines were dropped.
fn dropped_note(n: u64) -> String {
    format!(
        "zkminer: {n} line(s) of output were dropped while this console took none (the log file \
         keeps the log's lines)\n"
    )
}

struct Shared {
    max_bytes: usize,
    /// Bytes queued and not yet written.
    bytes: AtomicUsize,
    /// Lines dropped since the last one that got in.
    dropped: AtomicU64,
    /// Lines that got in, and lines written out: what [`ConsoleQueue::flush`] waits on. A line's
    /// count when it got in is its place in the queue ([`written_through`]).
    accepted: AtomicU64,
    written: Mutex<u64>,
    progress: Condvar,
    /// Held across a line's send and its count, so the two are in the same order.
    order: Mutex<()>,
}

/// Lines for the console, written out in order by a thread of their own. [`push`](Self::push)
/// never waits: a line that does not fit (more than `lines` lines or `bytes` bytes waiting) is
/// dropped and counted, and the count is written before the next line that fits.
pub struct ConsoleQueue {
    /// `None` when no thread could be started: lines are then written in place, as before.
    tx: Option<SyncSender<Item>>,
    shared: Arc<Shared>,
    sinks: Arc<Mutex<Sinks>>,
}

impl ConsoleQueue {
    /// A queue of at most `lines` lines and `bytes` bytes, written to `out` and `err`.
    pub fn new(
        lines: usize,
        bytes: usize,
        out: Box<dyn Write + Send>,
        err: Box<dyn Write + Send>,
    ) -> Self {
        let shared = Arc::new(Shared {
            max_bytes: bytes,
            bytes: AtomicUsize::new(0),
            dropped: AtomicU64::new(0),
            accepted: AtomicU64::new(0),
            written: Mutex::new(0),
            progress: Condvar::new(),
            order: Mutex::new(()),
        });
        let sinks = Arc::new(Mutex::new(Sinks { out, err }));
        let (tx, rx) = sync_channel::<Item>(lines.max(1));
        let writer = {
            let (shared, sinks) = (shared.clone(), sinks.clone());
            std::thread::Builder::new()
                .name("zkminer-console".into())
                .spawn(move || {
                    for item in rx {
                        sinks.lock().unwrap_or_else(|p| p.into_inner()).write(&item);
                        shared.bytes.fetch_sub(item.bytes.len(), Ordering::AcqRel);
                        *shared.written.lock().unwrap_or_else(|p| p.into_inner()) += 1;
                        shared.progress.notify_all();
                    }
                })
        };
        Self {
            tx: writer.is_ok().then_some(tx),
            shared,
            sinks,
        }
    }

    /// Queue `bytes` (one or more whole lines) for `stream`. Never waits (but for the moment
    /// another line's send takes). Its place in the queue when it got in, for [`Self::written`]
    /// (0: written already), and `None` when it was dropped.
    pub fn push(&self, stream: Stream, bytes: Vec<u8>) -> Option<u64> {
        let Some(tx) = &self.tx else {
            let item = Item {
                stream,
                bytes,
                dropped_before: 0,
            };
            self.sinks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .write(&item);
            return Some(0);
        };
        let shared = &self.shared;
        let len = bytes.len();
        if shared
            .bytes
            .fetch_add(len, Ordering::AcqRel)
            .saturating_add(len)
            > shared.max_bytes
        {
            shared.bytes.fetch_sub(len, Ordering::AcqRel);
            shared.dropped.fetch_add(1, Ordering::AcqRel);
            return None;
        }
        let item = Item {
            stream,
            bytes,
            dropped_before: shared.dropped.swap(0, Ordering::AcqRel),
        };
        let _order = shared.order.lock().unwrap_or_else(|p| p.into_inner());
        match tx.try_send(item) {
            Ok(()) => Some(shared.accepted.fetch_add(1, Ordering::AcqRel) + 1),
            Err(TrySendError::Full(item) | TrySendError::Disconnected(item)) => {
                shared.bytes.fetch_sub(len, Ordering::AcqRel);
                // This one (unless it was only to tell of a count), and those it was to tell of.
                shared.dropped.fetch_add(
                    item.dropped_before.saturating_add(u64::from(len > 0)),
                    Ordering::AcqRel,
                );
                None
            }
        }
    }

    /// Whether the line [`Self::push`] placed at `place` has been written out (for the Windows
    /// Ctrl+C ladder, which counts a message from when it was shown).
    #[cfg(windows)]
    pub fn written(&self, place: u64) -> bool {
        *self
            .shared
            .written
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            >= place
    }

    /// Wait until what was queued before this call is written out, for at most `timeout`; whether
    /// it was. A count of dropped lines no later line told of is written then too.
    pub fn flush(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        if !self.written_by(deadline) {
            return false;
        }
        // Once the queue has room again: an empty line, so only the count is written.
        if self.shared.dropped.load(Ordering::Acquire) > 0 {
            self.push(Stream::Err, Vec::new());
            return self.written_by(deadline);
        }
        true
    }

    /// Wait until every line that got in so far is written out, until `deadline`; whether it was.
    fn written_by(&self, deadline: Instant) -> bool {
        let target = self.shared.accepted.load(Ordering::Acquire);
        let mut written = self
            .shared
            .written
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        while *written < target {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            written = self
                .shared
                .progress
                .wait_timeout(written, left)
                .unwrap_or_else(|p| p.into_inner())
                .0;
        }
        true
    }
}

/// The run's queue, once anything was written through it.
static QUEUE: OnceLock<ConsoleQueue> = OnceLock::new();

/// The run's queue, on the process's stdout and stderr.
fn run_queue() -> &'static ConsoleQueue {
    QUEUE.get_or_init(|| {
        ConsoleQueue::new(
            MAX_LINES,
            MAX_BYTES,
            Box::new(std::io::stdout()),
            Box::new(std::io::stderr()),
        )
    })
}

/// `line` and a line break on stdout, through the run's queue.
pub fn out_line(line: &str) {
    out_line_placed(line);
}

/// [`out_line`], and the line's place in the queue when it got in (`None`: dropped), which
/// [`written_through`] tells when it has been written out.
pub fn out_line_placed(line: &str) -> Option<u64> {
    run_queue().push(Stream::Out, format!("{line}\n").into_bytes())
}

/// Whether the line [`out_line_placed`] placed at `place` has been written out.
#[cfg(windows)]
pub fn written_through(place: u64) -> bool {
    place == 0 || QUEUE.get().is_some_and(|q| q.written(place))
}

/// `line` and a line break on stderr, through the run's queue.
pub fn err_line(line: &str) {
    run_queue().push(Stream::Err, format!("{line}\n").into_bytes());
}

/// A log writer into a queue: each event the log layer writes becomes one queued line.
#[derive(Clone, Copy)]
pub struct QueueWriter {
    queue: &'static ConsoleQueue,
    stream: Stream,
}

/// The headless log's console writer: stderr, through the run's queue.
pub fn stderr_writer() -> QueueWriter {
    QueueWriter {
        queue: run_queue(),
        stream: Stream::Err,
    }
}

impl QueueWriter {
    /// One into `queue`, for a test.
    #[cfg(test)]
    pub fn for_queue(queue: &'static ConsoleQueue, stream: Stream) -> Self {
        Self { queue, stream }
    }
}

/// One event, gathered and queued whole when the log layer is done with it.
pub struct QueuedEvent {
    writer: QueueWriter,
    bytes: Vec<u8>,
}

impl Write for QueuedEvent {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for QueuedEvent {
    fn drop(&mut self) {
        if !self.bytes.is_empty() {
            self.writer
                .queue
                .push(self.writer.stream, std::mem::take(&mut self.bytes));
        }
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for QueueWriter {
    type Writer = QueuedEvent;

    fn make_writer(&'a self) -> Self::Writer {
        QueuedEvent {
            writer: *self,
            bytes: Vec::new(),
        }
    }
}

/// Before the process exits (a return from `main`, `std::process::exit`, a force exit): what the
/// run queued for the console is written out, for at most two seconds (a console that takes no
/// output is not waited for), and the console's mode is put back as the run found it.
pub fn before_exit() {
    if let Some(queue) = QUEUE.get() {
        queue.flush(EXIT_FLUSH);
    }
    crate::logging::flush_file_log();
    #[cfg(windows)]
    restore_console_mode();
}

/// [`before_exit`] when dropped: held by `main`, so a panic that unwinds out of the run puts the
/// console's mode back as well (a crash or a kill cannot).
pub struct BeforeExit;

impl Drop for BeforeExit {
    fn drop(&mut self) {
        before_exit();
    }
}

/// Windows: the console input `zkminer run` turned QuickEdit off on (null: none), and its mode
/// before.
#[cfg(windows)]
static RUN_CONSOLE: std::sync::atomic::AtomicPtr<std::ffi::c_void> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());
#[cfg(windows)]
static RUN_MODE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// The console input mode `mode` with QuickEdit off: `ENABLE_EXTENDED_FLAGS` set, without which
/// a change of QuickEdit is not applied, and every other flag as it was.
#[cfg(any(windows, test))]
fn quick_edit_off(mode: u32) -> u32 {
    const ENABLE_QUICK_EDIT_MODE: u32 = 0x0040;
    const ENABLE_EXTENDED_FLAGS: u32 = 0x0080;
    (mode | ENABLE_EXTENDED_FLAGS) & !ENABLE_QUICK_EDIT_MODE
}

/// Windows, `zkminer run` with stdin on a console: QuickEdit off until the miner exits, so that a
/// click in a classic console window opens no selection, which would hold every write to the
/// console (a headless miner's log, the dashboard's frames) until a key is pressed. The Pause key
/// and Ctrl+S still hold a headless miner's console; the queue keeps that from the miner. The
/// dashboard's raw mode changes only line input, echo and Ctrl+C processing, and it captures no
/// mouse, so neither undoes the other. The mode before is put back by [`before_exit`], and by a
/// console event that ends the process before the miner's own handlers are in place (they are
/// added later, and run first; one they take does not end the process). Windows Terminal ignores
/// QuickEdit: a selection there holds nothing.
#[cfg(windows)]
pub fn quick_edit_off_for_run() {
    use std::os::windows::io::AsRawHandle;
    use std::sync::atomic::Ordering;
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, SetConsoleCtrlHandler, SetConsoleMode,
    };
    let handle = std::io::stdin().as_raw_handle();
    let mut mode = 0u32;
    // SAFETY: the process's stdin handle and a valid pointer; this fails unless it is a console.
    if unsafe { GetConsoleMode(handle, &mut mode) } == 0 {
        return;
    }
    let off = quick_edit_off(mode);
    if off == mode || !RUN_CONSOLE.load(Ordering::Acquire).is_null() {
        return;
    }
    RUN_MODE.store(mode, Ordering::Release);
    RUN_CONSOLE.store(handle, Ordering::Release);
    // SAFETY: a handler that only puts the mode back and passes the event on.
    unsafe { SetConsoleCtrlHandler(Some(restore_on_console_event), 1) };
    // SAFETY: as GetConsoleMode.
    if unsafe { SetConsoleMode(handle, off) } == 0 {
        RUN_CONSOLE.store(std::ptr::null_mut(), Ordering::Release);
        tracing::warn!(
            "QuickEdit could not be turned off in this console ({}): a click in its window \
             pauses the miner's console output until a key is pressed (the miner runs on)",
            std::io::Error::last_os_error()
        );
    }
}

/// Whether `zkminer run` takes Ctrl+C back from an inherited ignore ([`take_ctrl_c_back`]): under a
/// service logon (nothing else shares that console, and the service wrapper stops the miner with
/// Ctrl+C), or when the console is the miner's alone (`attached`: the processes attached to it).
/// Not in a console it shares (`start /b` from a shell): Ctrl+C there is for the program in the
/// foreground, which is why the ignore was passed on.
#[cfg(any(windows, test))]
fn ctrl_c_back(service: bool, attached: u32) -> bool {
    service || attached == 1
}

/// Whether this process runs under a service logon, read once for the run: whether Ctrl+C is
/// taken back ([`take_ctrl_c_back`]), whether a person may be at the console, and whether an
/// interrupt is a service manager's drain request (`commands::signals_windows`) all go by the same
/// answer. A check that fails counts as a service: a service wrapper's one Ctrl+C must stay a
/// drain, and at a real console `zkminer stop --abandon` still releases.
#[cfg(windows)]
pub fn service_logon() -> bool {
    static SERVICE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SERVICE.get_or_init(|| {
        zkminer_prover::windows_account::is_service_logon().unwrap_or_else(|e| {
            tracing::warn!(
                "could not tell whether this is a service logon ({e}): taken as one, so every \
                 Ctrl+C is a drain request; `zkminer stop --abandon` releases the locks"
            );
            true
        })
    })
}

/// Windows, `zkminer run`: a process started with Ctrl+C ignored (`start /b`, a launcher's
/// `CREATE_NEW_PROCESS_GROUP`) inherits the ignore, even into a console of its own, and then its
/// handlers never see Ctrl+C: a service wrapper's stop never comes, and it kills the miner after
/// its timeout instead (no drain, no release). So normal Ctrl+C processing is turned back on where
/// [`ctrl_c_back`] says (on Unix tokio's handler replaces an inherited ignore anyway). The workers
/// have consoles of their own.
#[cfg(windows)]
pub fn take_ctrl_c_back() {
    use windows_sys::Win32::System::Console::{GetConsoleProcessList, SetConsoleCtrlHandler};
    let service = service_logon();
    let mut pids = [0u32; 2];
    // SAFETY: a buffer of two and its length; the count of processes attached is returned.
    let attached = unsafe { GetConsoleProcessList(pids.as_mut_ptr(), 2) };
    if ctrl_c_back(service, attached) {
        // SAFETY: no handler routine; FALSE restores normal processing of Ctrl+C.
        if unsafe { SetConsoleCtrlHandler(None, 0) } == 0 {
            tracing::warn!(
                "Ctrl+C processing could not be turned back on ({}): stop the miner with \
                 Ctrl+Break or `zkminer stop`",
                std::io::Error::last_os_error()
            );
        }
    }
}

/// Puts the console's mode back as [`quick_edit_off_for_run`] found it, once.
#[cfg(windows)]
fn restore_console_mode() {
    use std::sync::atomic::Ordering;
    let handle = RUN_CONSOLE.swap(std::ptr::null_mut(), Ordering::AcqRel);
    if !handle.is_null() {
        // SAFETY: the process's stdin handle, a console, which it keeps open until it exits.
        unsafe {
            windows_sys::Win32::System::Console::SetConsoleMode(
                handle,
                RUN_MODE.load(Ordering::Acquire),
            )
        };
    }
}

/// A console event that reaches this handler ends the process (the default handler is next):
/// the console's mode is put back first.
#[cfg(windows)]
unsafe extern "system" fn restore_on_console_event(
    _ctrl: u32,
) -> windows_sys::Win32::Foundation::BOOL {
    restore_console_mode();
    0
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::mpsc::{channel, Receiver, Sender};

    /// A stream whose first write waits until the test lets it go (a paused console), and which
    /// keeps what it is given.
    struct Paused {
        entered: Sender<()>,
        go: Arc<Mutex<Receiver<()>>>,
        waited: bool,
        got: Arc<Mutex<Vec<u8>>>,
    }

    impl Write for Paused {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if !self.waited {
                self.waited = true;
                let _ = self.entered.send(());
                let _ = self.go.lock().unwrap().recv();
            }
            self.got.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A queue whose stderr is paused at its first write: the queue, a receiver told when that
    /// write began, the sender that lets it go on, and what stdout and stderr got.
    #[allow(clippy::type_complexity)]
    pub(crate) fn paused_queue(
        lines: usize,
        bytes: usize,
    ) -> (
        &'static ConsoleQueue,
        Receiver<()>,
        Sender<()>,
        Arc<Mutex<Vec<u8>>>,
        Arc<Mutex<Vec<u8>>>,
    ) {
        let (entered_tx, entered) = channel();
        let (go, go_rx) = channel();
        let (out, err) = (Arc::default(), Arc::default());
        let paused = Paused {
            entered: entered_tx,
            go: Arc::new(Mutex::new(go_rx)),
            waited: false,
            got: Arc::clone(&err),
        };
        let shared_out = Arc::clone(&out);
        struct Kept(Arc<Mutex<Vec<u8>>>);
        impl Write for Kept {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let queue = Box::leak(Box::new(ConsoleQueue::new(
            lines,
            bytes,
            Box::new(Kept(shared_out)),
            Box::new(paused),
        )));
        (queue, entered, go, out, err)
    }

    pub(crate) fn text(got: &Arc<Mutex<Vec<u8>>>) -> String {
        String::from_utf8(got.lock().unwrap().clone()).unwrap()
    }

    /// A console that takes no output holds only the queue's thread: every push returns at once,
    /// what does not fit is dropped and counted, and once output flows the lines that fitted come
    /// out in order, then the count, before the next line that got in.
    #[test]
    fn a_full_queue_drops_and_counts_and_never_waits() {
        let (queue, entered, go, _, err) = paused_queue(4, 1 << 20);
        queue.push(Stream::Err, b"line 0\n".to_vec());
        // The writer has it and is held in the write.
        entered.recv_timeout(Duration::from_secs(30)).unwrap();
        let started = Instant::now();
        for n in 1..=9 {
            queue.push(Stream::Err, format!("line {n}\n").into_bytes());
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "a push waited for the console"
        );
        // Four more fitted; five did not.
        assert_eq!(queue.shared.dropped.load(Ordering::Acquire), 5);
        assert!(
            !queue.flush(Duration::from_millis(50)),
            "nothing is written yet"
        );
        go.send(()).unwrap();
        assert!(queue.flush(Duration::from_secs(30)));
        queue.push(Stream::Err, b"line 10\n".to_vec());
        assert!(queue.flush(Duration::from_secs(30)));
        assert_eq!(
            text(&err),
            format!(
                "line 0\nline 1\nline 2\nline 3\nline 4\n{}line 10\n",
                dropped_note(5)
            )
        );
        assert_eq!(queue.shared.dropped.load(Ordering::Acquire), 0);
        assert_eq!(queue.shared.bytes.load(Ordering::Acquire), 0);
    }

    /// The bound is on bytes too; a count no later line told of is written at the flush.
    #[test]
    fn the_queue_is_bounded_in_bytes_and_says_what_it_dropped_at_the_end() {
        let (queue, entered, go, out, err) = paused_queue(1000, 100);
        queue.push(Stream::Err, vec![b'a'; 10]);
        entered.recv_timeout(Duration::from_secs(30)).unwrap();
        // 10 bytes are being written; 90 more fit, then nothing.
        queue.push(Stream::Out, [vec![b'b'; 89], b"\n".to_vec()].concat());
        queue.push(Stream::Out, b"c\n".to_vec());
        queue.push(Stream::Err, b"d\n".to_vec());
        assert_eq!(queue.shared.dropped.load(Ordering::Acquire), 2);
        go.send(()).unwrap();
        assert!(queue.flush(Duration::from_secs(30)));
        assert_eq!(text(&out), format!("{}\n", "b".repeat(89)));
        assert_eq!(text(&err), format!("{}{}", "a".repeat(10), dropped_note(2)));
    }

    /// The same with an OS pipe nobody reads, as a service wrapper's stderr pipe is when it stalls
    /// (NSSM's on a full disk): once the pipe's buffer is full the queue's thread waits in its
    /// write, every push still returns at once, and when the pipe is read again every line is
    /// accounted for: written out, or counted in a note of dropped lines.
    #[test]
    fn a_pipe_nobody_reads_holds_no_producer() {
        use std::io::Read;
        const LINES: u64 = 20_000;
        let (mut reader, writer) = std::io::pipe().unwrap();
        let queue: &'static ConsoleQueue = Box::leak(Box::new(ConsoleQueue::new(
            64,
            1 << 20,
            Box::new(std::io::sink()),
            Box::new(writer),
        )));
        let x = "x".repeat(99);
        let started = Instant::now();
        // 2 MB: far more than any pipe buffers.
        for _ in 0..LINES {
            queue.push(Stream::Err, format!("{x}\n").into_bytes());
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "a push waited for the pipe"
        );
        assert!(queue.shared.dropped.load(Ordering::Acquire) > 0);
        assert!(!queue.flush(Duration::from_millis(100)), "the pipe is full");
        // Lines written out, and lines a note says were dropped, in `text`'s whole lines.
        let tally = move |text: &str| {
            let whole = &text[..text.rfind('\n').map_or(0, |i| i + 1)];
            whole.lines().fold((0u64, 0u64), |(shown, dropped), l| {
                let noted = l
                    .strip_prefix("zkminer: ")
                    .and_then(|rest| rest.split(' ').next())
                    .and_then(|n| n.parse::<u64>().ok());
                match noted {
                    Some(n) => (shown, dropped + n),
                    None => (shown + u64::from(l.len() == 99), dropped),
                }
            })
        };
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let mut got = Vec::new();
            let mut buf = [0u8; 65536];
            loop {
                let (shown, dropped) = tally(&String::from_utf8_lossy(&got));
                if shown + dropped >= LINES {
                    break;
                }
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                }
            }
            let _ = tx.send(got);
        });
        assert!(queue.flush(Duration::from_secs(30)));
        let got = String::from_utf8(rx.recv_timeout(Duration::from_secs(30)).unwrap()).unwrap();
        let (shown, dropped) = tally(&got);
        assert_eq!(shown + dropped, LINES, "every line written or counted");
        assert!(shown > 0 && dropped > 0, "{shown} {dropped}");
        assert!(got.lines().all(|l| l == x || l.starts_with("zkminer: ")));
    }

    /// Ctrl+C is taken back under a service logon and in a console of the miner's own, never in
    /// one it shares (`start /b`: Ctrl+C there is the foreground program's); with no console at all
    /// (0 attached) only a service takes it.
    #[test]
    fn ctrl_c_is_taken_back_only_where_it_is_the_miners() {
        assert!(ctrl_c_back(true, 3));
        assert!(ctrl_c_back(false, 1));
        assert!(!ctrl_c_back(false, 2));
        assert!(!ctrl_c_back(false, 0));
        assert!(ctrl_c_back(true, 0));
    }

    /// QuickEdit off: the extended flags set (a change of QuickEdit needs them), every other flag
    /// kept; a mode with it off already stays as it is.
    #[test]
    fn quick_edit_is_turned_off_and_nothing_else() {
        // The usual default: processed, line, echo, mouse, insert, QuickEdit, extended, auto.
        assert_eq!(quick_edit_off(0x1f7), 0x1b7);
        assert_eq!(quick_edit_off(0x1b7), 0x1b7);
        // Without the extended flag, QuickEdit's bit is not even reported: set it, QuickEdit off.
        assert_eq!(quick_edit_off(0x7), 0x87);
    }
}
