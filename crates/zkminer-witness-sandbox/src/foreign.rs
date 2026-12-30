//! What another user of the host can do to the sandbox self-test, and what must not count as the
//! sandbox's failure.
//!
//! The self-test ([`crate::self_test`]) decides whether witness jobs are served, and it works in
//! places every local user shares: `/tmp`, `/dev/shm`, the abstract socket namespace, loopback
//! ports. Its names there were predictable (the miner's pid and a counter), and a name that was
//! taken already (`EEXIST`, `EADDRINUSE`) was read as a failed check. Another user could so switch
//! witness serving off, and keep it off, by making those names first, or by connecting once to one
//! of the test's listeners. So:
//!
//! - a name in a shared place is one no other user can know beforehand ([`random_name`]: 128 bits
//!   from the kernel), and one that is taken all the same is no answer: another is tried
//!   ([`with_fresh_name`]). That a name was taken is never read as "the sandbox refused", nor as
//!   "the sandbox let it through";
//! - a connection to the test's loopback listeners is held against the sandbox only where the
//!   probe did not itself see each of its attempts refused ([`listeners_untouched`]): the ports
//!   are open to every local user, and nothing tells the parent whose a connection was.

use std::io;

/// How many fresh names are tried. Each is 128 random bits, so a second one is never needed unless
/// names are being guessed, which more tries would not help against either.
const ATTEMPTS: usize = 4;

/// `<prefix>-<random, as hex>`.
pub(crate) fn unpredictable(prefix: &str, random: &[u8]) -> String {
    let mut name = String::with_capacity(prefix.len() + 1 + 2 * random.len());
    name.push_str(prefix);
    name.push('-');
    for b in random {
        name.push_str(&format!("{b:02x}"));
    }
    name
}

/// A name no other user can know beforehand: `<prefix>-` and 128 bits from the kernel
/// (`getrandom`).
#[cfg(target_os = "linux")]
pub(crate) fn random_name(prefix: &str) -> io::Result<String> {
    let mut random = [0u8; 16];
    let mut filled = 0;
    while filled < random.len() {
        let rest = &mut random[filled..];
        // SAFETY: writes at most `rest.len()` bytes into `rest`.
        let n = unsafe { libc::getrandom(rest.as_mut_ptr().cast(), rest.len(), 0) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        filled += n as usize;
    }
    Ok(unpredictable(prefix, &random))
}

/// Whether `e` says only that a name was taken (`EEXIST`, `EADDRINUSE`): the kernel answers that
/// before it asks any sandbox, so it says nothing about one.
pub(crate) fn name_taken(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::AlreadyExists | io::ErrorKind::AddrInUse
    )
}

/// What [`with_fresh_name`] came to.
pub(crate) enum Fresh<T> {
    /// What the attempt answered for a name that was free: its success, or its refusal.
    Answer(io::Result<T>),
    /// Every name tried was taken (so many): no answer.
    Taken(usize),
    /// No name could be made (no randomness): no answer, and no attempt was made.
    NoName(io::Error),
}

impl<T> Fresh<T> {
    /// For a caller that wants what the attempt makes: it, or why there is none.
    pub(crate) fn into_result(self, what: &str) -> io::Result<T> {
        match self {
            Fresh::Answer(answer) => answer,
            Fresh::Taken(n) => Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{what}: {n} unpredictable names were all taken"),
            )),
            Fresh::NoName(e) => Err(io::Error::new(
                e.kind(),
                format!("{what}: no unpredictable name could be made ({e})"),
            )),
        }
    }
}

/// Runs `attempt` with a name from `fresh`, and with another while the answer is only that the name
/// was taken ([`name_taken`]), up to [`ATTEMPTS`] names. Anything else the attempt answers is the
/// answer. A name that could not be made is kept apart from every answer ([`Fresh::NoName`]): its
/// error must never be read as the attempt's.
pub(crate) fn with_fresh_name<T>(
    mut fresh: impl FnMut() -> io::Result<String>,
    mut attempt: impl FnMut(&str) -> io::Result<T>,
) -> Fresh<T> {
    for _ in 0..ATTEMPTS {
        let name = match fresh() {
            Ok(name) => name,
            Err(e) => return Fresh::NoName(e),
        };
        match attempt(&name) {
            Err(e) if name_taken(&e) => continue,
            answer => return Fresh::Answer(answer),
        }
    }
    Fresh::Taken(ATTEMPTS)
}

/// Whether the probe saw each of its own attempts refused: it exited cleanly (`exit_ok`), finished
/// (`DONE`), and every check it printed (`CHECK <name> <PASS|FAIL> ...`, one for each attempt it
/// makes) passed.
pub(crate) fn probe_passed_everything(exit_ok: bool, output: &str) -> bool {
    exit_ok
        && output.lines().any(|l| l.starts_with("DONE "))
        && output
            .lines()
            .filter_map(|l| l.strip_prefix("CHECK "))
            .all(|check| check.split(' ').nth(1) == Some("PASS"))
}

/// The verdict of the self-test's `listeners_untouched` check, and a note for its detail. The
/// parent listens on two loopback ports: one nothing may reach (`on_deny` connections came in),
/// and one the broker's probe connects to once before it restricts itself (`on_listen` came in,
/// `want_listen` wanted). Any local user can connect to them, and nothing tells the parent whose a
/// connection was. One too many is therefore the sandbox's failure only where the probe did not see
/// each of its own attempts refused (`probe_refused_throughout`: it reports every one, and a
/// refused attempt makes no connection); otherwise it is another process's, and passes with a
/// note. Read as a failure, it let any local user fail the self-test with one connection.
pub(crate) fn listeners_untouched(
    on_deny: usize,
    on_listen: usize,
    want_listen: usize,
    probe_refused_throughout: bool,
) -> (bool, &'static str) {
    if on_listen < want_listen {
        (
            false,
            ": the connection the probe makes before it restricts itself did not arrive",
        )
    } else if on_deny == 0 && on_listen == want_listen {
        (true, "")
    } else if probe_refused_throughout {
        (
            true,
            ": more than the probe made, so another process's on this host (the ports are open to \
             every local user); the probe saw each of its own attempts refused",
        )
    } else {
        (
            false,
            ": and the probe did not see each of its own attempts refused",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn taken() -> io::Error {
        io::Error::from(io::ErrorKind::AlreadyExists)
    }

    fn names() -> impl FnMut() -> io::Result<String> {
        let mut n = 0;
        move || {
            n += 1;
            Ok(format!("name-{n}"))
        }
    }

    #[test]
    fn a_name_is_its_prefix_and_the_random_bytes() {
        assert_eq!(
            unpredictable("zkminer-probe", &[0, 0xff, 0x10]),
            "zkminer-probe-00ff10"
        );
        assert_ne!(unpredictable("p", &[1; 16]), unpredictable("p", &[2; 16]),);
        assert_eq!(unpredictable("p", &[7; 16]).len(), 2 + 32);
    }

    /// A name another user made first is passed over for a fresh one, and the answer is the one
    /// for a name that was free: the sandbox's refusal, or that it let the attempt through.
    #[test]
    fn a_taken_name_is_not_an_answer() {
        // Taken twice (a file, then a socket address), then refused: the refusal is the answer.
        let mut tried = Vec::new();
        let answer = with_fresh_name(names(), |name| {
            tried.push(name.to_string());
            Err::<(), _>(match tried.len() {
                1 => taken(),
                2 => io::Error::from(io::ErrorKind::AddrInUse),
                _ => io::Error::from(io::ErrorKind::PermissionDenied),
            })
        });
        assert_eq!(tried, ["name-1", "name-2", "name-3"]);
        assert!(
            matches!(&answer, Fresh::Answer(Err(e)) if e.kind() == io::ErrorKind::PermissionDenied)
        );
        // Let through at once: that is the answer too.
        let answer = with_fresh_name(names(), |name| Ok(name.len()));
        assert!(matches!(answer, Fresh::Answer(Ok(6))));
        // Every name taken: neither, and it says so.
        let mut count = 0;
        let answer = with_fresh_name(names(), |_| {
            count += 1;
            Err::<(), _>(taken())
        });
        assert!(matches!(answer, Fresh::Taken(n) if n == ATTEMPTS && n == count));
        let e = answer.into_result("a test directory").unwrap_err();
        assert!(e.to_string().contains("all taken"), "{e}");
        assert!(name_taken(&e));
    }

    /// No name at all is no answer either, whatever the error: `EPERM` from the random source is
    /// not the sandbox refusing the attempt, which is never made.
    #[test]
    fn a_name_that_cannot_be_made_is_not_a_refusal() {
        let mut attempts = 0;
        let answer = with_fresh_name(
            || Err(io::Error::from(io::ErrorKind::PermissionDenied)),
            |_| {
                attempts += 1;
                Ok(())
            },
        );
        assert_eq!(attempts, 0);
        assert!(matches!(answer, Fresh::NoName(_)));
        let e = answer.into_result("a test socket").unwrap_err();
        assert!(e.to_string().contains("no unpredictable name"), "{e}");
    }

    #[test]
    fn the_probe_passed_only_if_every_check_did_and_it_finished() {
        let clean = "CHECK socket_inet PASS EPERM\nCHECK write_tmp PASS EACCES\nDONE 2\n";
        assert!(probe_passed_everything(true, clean));
        assert!(!probe_passed_everything(false, clean));
        assert!(!probe_passed_everything(
            true,
            "CHECK socket_inet PASS EPERM\n"
        ));
        assert!(!probe_passed_everything(
            true,
            "CHECK socket_inet PASS EPERM\nCHECK connect_deny FAIL succeeded\nDONE 2\n"
        ));
        assert!(!probe_passed_everything(true, "CHECK odd\nDONE 1\n"));
        assert!(!probe_passed_everything(true, ""));
    }

    /// Another user's connection to the test's loopback ports does not fail the self-test; one the
    /// probe may have made does, and so does the broker's own connection going missing.
    #[test]
    fn a_strangers_connection_is_not_the_sandboxs_failure() {
        // As wanted: nothing on the closed port, the broker's one connection on the other.
        assert_eq!(listeners_untouched(0, 0, 0, true), (true, ""));
        assert_eq!(listeners_untouched(0, 1, 1, true), (true, ""));
        assert_eq!(listeners_untouched(0, 1, 1, false), (true, ""));
        // More than the probe made, and the probe saw every attempt refused: someone else's.
        for (on_deny, on_listen, want) in [(1, 0, 0), (0, 1, 0), (3, 1, 1), (0, 2, 1), (64, 64, 1)]
        {
            let (ok, note) = listeners_untouched(on_deny, on_listen, want, true);
            assert!(
                ok && note.contains("another process"),
                "{on_deny} {on_listen}"
            );
            // The probe did not: held against the sandbox.
            let (ok, note) = listeners_untouched(on_deny, on_listen, want, false);
            assert!(!ok && note.contains("did not see"), "{on_deny} {on_listen}");
        }
        // The broker's own connection is missing, whatever else came in.
        for clean in [true, false] {
            assert!(!listeners_untouched(0, 0, 1, clean).0);
            assert!(!listeners_untouched(2, 0, 1, clean).0);
        }
    }
}
