//! The guest lints of plan §21.1 item 4: nothing the prover's host controls may reach the guest's
//! journal or a selection, so the guest may not use a default-seeded `HashMap`/`HashSet`
//! (`sys_rand`), `env::exit`, the environment or arguments, the cycle count, `sys_rand` itself, the
//! raw keccak permutation's status, another file descriptor than stdin, or any syscall but through
//! the platform's own wrappers.
//!
//! Two checks here, each shown to catch every violation of the lint control guest, which commits
//! all of them (including the ways around the names: the raw `syscall_*_nr` entry points, fd 3,
//! `FdReader`, a `static` atomic read by a function that captures nothing, a `OnceCell`):
//!
//! 1. **The built ELF** (`llvm-objdump`), which covers every crate the guest links:
//!    - an `ecall` only inside the platform's syscall wrappers (`sys_*`, `syscall_*`) and risc0's
//!      keccak batcher, and the raw `syscall_*` entry points called only by those wrappers;
//!    - no call to `sys_getenv`, `sys_argv`, `sys_argc`, `sys_cycle_count`, `env::exit`,
//!      `env::pause` or `env::cycle_count`; `sys_rand` called only by risc0's `env::init` (the
//!      memory-image entropy every risc0 guest draws, which never reaches the journal); `sys_keccak`
//!      only by the batcher, which keeps its status to itself;
//!    - `sys_halt` and `sys_pause` called only by risc0's `env::finalize`, and that only by
//!      `__start` (after `main` returned): any other caller ends the guest early, whichever crate
//!      it is in, and an `env::exit` the compiler inlined shows as its caller calling one of them;
//!    - the syscall name strings (`risc0_zkvm_platform::syscall::nr::SYS_*`, which every syscall
//!      passes) referenced only by their wrappers: `SYS_GETENV`, `SYS_ARGV`, `SYS_ARGC` and
//!      `SYS_CYCLE_COUNT` by nothing, `SYS_RANDOM` by `sys_rand` alone;
//!    - no standard hash-map seed linked.
//! 2. **The sources** of everything the guest links from this repository (the guest, the
//!    statement, the prelude): no banned name outside comments, strings and test modules, among
//!    them `syscall_*`, `SYS_*`, `asm!`, `send_recv`, `FdReader`, `sys_keccak`, a `sys_read` of any
//!    fd but `fileno::STDIN`, and `static`, `thread_local` and every interior-mutable type (`Cell`,
//!    `RefCell`, `UnsafeCell`, `OnceCell`, `OnceLock`, `LazyCell`, `LazyLock`, `Mutex`, `RwLock`,
//!    `Atomic*`): a function the guards accept as a derivation captures nothing, but could read one
//!    kept in a `static`, and the guard types refuse to hold one. This covers what the
//!    ELF cannot show: an early `env::exit(0)`, which halts like a return from `main` (banned as
//!    the bare names `exit` and `pause` too, which every import of them has to spell, and as the
//!    platform's `sys_halt` and `sys_pause`), and the fd a read names.
//!
//! The third, clippy with `guest/clippy.toml`, is `../check-guest-lints.sh` (it needs the risc0
//! toolchain's clippy and its own target dir).

use std::collections::{BTreeMap, BTreeSet};

use hemiprove_proxy_slots_methods::{LINT_CONTROL_ELF, PROXY_SLOTS_ELF};

// The checks themselves, shared with the other reference guests' tests.
#[path = "../../../guest-lints.rs"]
mod checks;
use checks::*;

#[test]
fn the_guest_elf_reaches_no_host_input() {
    let v = elf_violations(PROXY_SLOTS_ELF);
    assert!(v.is_empty(), "{v:#?}");
}

#[test]
fn the_elf_check_catches_every_violation_of_the_control() {
    let v = elf_violations(LINT_CONTROL_ELF);
    let text = v.iter().cloned().collect::<Vec<_>>().join("\n");
    for expected in [
        "calls sys_getenv",
        "calls sys_argv",
        "calls sys_argc",
        "calls sys_cycle_count",
        "main calls risc0_zkvm::guest::env::exit",
        "hashmap_random_keys calls sys_rand",
        "links ",
        // The raw entry points, past the wrappers' names: whether inlined (an ecall, the name
        // string) or not (a call to syscall_*), each is caught.
        "references SYS_RANDOM",
        "references SYS_CYCLE_COUNT",
        "references SYS_GETENV",
        "calls sys_keccak",
    ] {
        assert!(
            text.contains(expected),
            "{expected:?} not found in:\n{text}"
        );
    }
    assert!(
        v.iter()
            .any(|x| x.ends_with("holds an ecall") || x.contains("calls syscall_")),
        "a raw syscall outside the wrappers not reported:\n{text}"
    );
}

#[test]
fn the_guest_sources_use_no_banned_name() {
    let mut violations = BTreeMap::new();
    let dirs = [
        "proxy-slots/guest/src",
        "proxy-slots/statement/src",
        "eth-prelude/src",
    ];
    let mut files = 0;
    for d in dirs {
        for f in sources(&reference_dir().join(d)) {
            files += 1;
            let found = banned_names(&std::fs::read_to_string(&f).unwrap());
            if !found.is_empty() {
                violations.insert(f.display().to_string(), found);
            }
        }
    }
    assert!(files >= 12, "only {files} source files found");
    assert!(violations.is_empty(), "{violations:#?}");
}

#[test]
fn the_source_scan_catches_the_control_and_ignores_comments() {
    let control =
        std::fs::read_to_string(reference_dir().join("proxy-slots/lint-control/src/main.rs"))
            .unwrap();
    let found = banned_names(&control);
    for expected in [
        "HashMap",
        "cycle_count",
        "env::var",
        "env::args",
        "env::exit",
        "syscall_…",
        "SYS_…",
        "sys_read(fd)",
        "sys_keccak",
        "FdReader",
        "static",
        "Cell",
        "OnceCell",
        "Atomic…",
    ] {
        assert!(found.contains(expected), "{expected} not found: {found:?}");
    }
    let quiet = "// HashMap\n/* env::exit /* nested sys_rand */ */\nlet s = \"std::env\"; let r = r#\"cycle_count\"#;\n\
                 let c = '\"'; fn f<'a>(x: &'a u8) {}\nstruct MyHashMapLike; fn my_cycle_count_x() {}\n\
                 fn w() -> Witness<'static> {} struct OnceCellLike; fn my_syscall_x() {} fn MY_SYS_X() {}\n\
                 struct MyMutexLike; fn rw_lock_free() {} struct NotAtomic; fn lazy_lock_x() {}\n\
                 let n = unsafe { sys_read(fileno::STDIN, p, 4) };\n";
    assert_eq!(banned_names(quiet), BTreeSet::new());
    let one = |s: &str| banned_names(s).into_iter().collect::<Vec<_>>();
    assert_eq!(
        one("fn main() { risc0_zkvm::guest::env::exit(0) }"),
        ["env::exit", "exit"]
    );
    assert_eq!(
        one("x\n#[cfg(test)]\nmod tests { use std::collections::HashMap; }"),
        Vec::<String>::new()
    );
    // The ways around the names a reviewer found, and the guard escapes the types cannot stop.
    assert_eq!(
        one("unsafe { syscall_0_nr(11, nr::SYS_RANDOM, p, 8) }"),
        ["SYS_…", "syscall_…"]
    );
    assert_eq!(
        one("let n = unsafe { sys_read(3, p, 16) };"),
        ["sys_read(fd)"]
    );
    assert_eq!(one("unsafe { core::arch::asm!(\"ecall\") }"), ["asm"]);
    assert_eq!(
        one("static HINT: AtomicU64 = AtomicU64::new(0);"),
        ["Atomic…", "static"]
    );
    assert_eq!(
        one("thread_local! { static X: u8 = 0 }"),
        ["static", "thread_local"]
    );
    assert_eq!(one("let c = std::cell::RefCell::new(0);"), ["RefCell"]);
    assert_eq!(one("let r = env::FdReader::new(3);"), ["FdReader"]);
    assert_eq!(
        one("let a = hdr.derive(|_| SMUGGLED.load(Ordering::Relaxed)); static SMUGGLED: u8 = 0;"),
        ["static"]
    );
    // Every interior-mutable type, whichever the guard types would refuse to hold: a derivation
    // that captures nothing could still read one a guest keeps in a static.
    assert_eq!(
        one("let c = core::cell::OnceCell::<u64>::new();"),
        ["OnceCell"]
    );
    assert_eq!(
        one("let c: std::sync::OnceLock<u64> = OnceLock::new();"),
        ["OnceLock"]
    );
    assert_eq!(
        one("let c = core::cell::LazyCell::new(|| 0u64);"),
        ["LazyCell"]
    );
    assert_eq!(
        one("let c = std::sync::LazyLock::new(|| 0u64);"),
        ["LazyLock"]
    );
    assert_eq!(one("let m = std::sync::Mutex::new(0u64);"), ["Mutex"]);
    assert_eq!(one("let m = std::sync::RwLock::new(0u64);"), ["RwLock"]);
    assert_eq!(
        one("let a = core::sync::atomic::AtomicBool::new(false);"),
        ["Atomic…"]
    );
    assert_eq!(
        one("use std::sync::atomic::{AtomicUsize, Ordering};"),
        ["Atomic…"]
    );
}

/// The ELF check's rule for the calls that end a guest, on call sites as a disassembly gives them
/// (caller, target): risc0's runtime may make them, nothing else.
#[test]
fn only_the_runtime_may_end_the_guest() {
    let (exit, pause) = (
        "risc0_zkvm::guest::env::exit",
        "risc0_zkvm::guest::env::pause",
    );
    let platform_halt = "risc0_zkvm_platform::syscall::sys_halt";
    // The runtime's own, as every guest has them: `__start` calls `finalize`, which calls the
    // wrappers; `env::exit` and `env::pause` call `finalize` too (calling those is banned by name).
    for (function, target) in [
        ("__start", FINALIZE),
        (FINALIZE, "sys_halt"),
        (FINALIZE, "sys_pause"),
        (FINALIZE, platform_halt),
        (exit, FINALIZE),
        (pause, FINALIZE),
        // `finalize` inlined into its callers.
        ("__start", "sys_halt"),
        (exit, platform_halt),
        (pause, "sys_pause"),
        // Not this rule's: other calls, a function of another crate with the wrapper's name, a
        // jump inside the wrapper.
        ("main", "sys_read"),
        (FINALIZE, "sys_rand"),
        ("main", "my_crate::sys_halt"),
        ("sys_halt", "sys_halt"),
        (platform_halt, "sys_halt"),
    ] {
        assert_eq!(early_halt(function, target), None, "{function} -> {target}");
    }
    // Guest code that halts on its own: the guest, a library it links, or either through an
    // `env::exit` or `env::pause` the compiler inlined into it.
    for (function, target) in [
        ("main", "sys_halt"),
        ("main", "sys_pause"),
        ("hemiprove_proxy_slots::run", platform_halt),
        (
            "some_dependency::check",
            "risc0_zkvm_platform::syscall::sys_pause",
        ),
        ("main", FINALIZE),
        ("hemiprove_eth_prelude::scheme1::Reader::finish", FINALIZE),
        // Not the runtime's functions, whatever they are called.
        ("my_crate::__start", "sys_halt"),
        ("risc0_zkvm::guest::env::init", FINALIZE),
        ("sys_read", "sys_halt"),
    ] {
        assert_eq!(
            early_halt(function, target),
            Some(format!("{function} calls {target}")),
            "{function} -> {target}"
        );
    }
}

/// An early halt ends the guest like a return from `main`, with whatever it has committed so far
/// and none of the checks after it. The scan catches `env::exit` and `env::pause` however they are
/// imported and named, and the platform's wrappers they end in.
#[test]
fn the_source_scan_catches_an_early_halt_under_any_import() {
    let one = |s: &str| banned_names(s).into_iter().collect::<Vec<_>>();
    // A brace import, then the bare name: no `env::exit` anywhere.
    assert_eq!(
        one("use risc0_zkvm::guest::env::{self, exit};\nfn f() { exit(0) }"),
        ["exit"]
    );
    assert_eq!(
        one("use risc0_zkvm::{guest::env::{commit_slice, pause}};\nfn f() { pause(0) }"),
        ["pause"]
    );
    // An alias of the module, or of the crate.
    assert_eq!(
        one("use risc0_zkvm::guest::env as e;\nfn f() { e::exit(0) }"),
        ["exit"]
    );
    assert_eq!(
        one("extern crate risc0_zkvm as z;\nfn f() { z::guest::env::pause(0) }"),
        ["env::pause", "pause"]
    );
    // A glob.
    assert_eq!(
        one("use risc0_zkvm::guest::env::*;\nfn f() { exit(0) }"),
        ["exit"]
    );
    // Two steps: the module, then the name out of it (no `use` of the second kind names risc0).
    assert_eq!(
        one("use risc0_zkvm::guest::env;\nuse env::{exit};\nfn f() { exit(0) }"),
        ["exit"]
    );
    // The function under another name, and as a value.
    assert_eq!(
        one("use risc0_zkvm::guest::env::{exit as leave};\nfn f() { leave(0) }"),
        ["exit"]
    );
    assert_eq!(
        one("use risc0_zkvm::guest::env as e;\nfn f() { let leave: fn(u8) -> ! = e::exit; leave(0) }"),
        ["exit"]
    );
    // The standard library's, by import as well.
    assert_eq!(
        one("use std::process::{self, exit};\nfn f() { exit(0) }"),
        ["exit"]
    );
    assert_eq!(
        one("fn f() { std::process::exit(0) }"),
        ["exit", "process::exit"]
    );
    // The platform's wrappers, around `env`.
    assert_eq!(one("unsafe { sys_halt(0, &d) }"), ["sys_halt"]);
    assert_eq!(
        one("unsafe { risc0_zkvm_platform::syscall::sys_pause(0, &d) }"),
        ["sys_pause"]
    );
    assert_eq!(
        one("use risc0_zkvm_platform::syscall::{sys_halt as stop, sys_read};"),
        ["sys_halt"]
    );
    // Other identifiers, a loop label, comments and strings are none of these.
    assert_eq!(
        one(
            "// exit(0)\nlet exit_code = 0; let paused = \"pause\"; fn on_exit() {}\n\
             fn my_sys_halt() {} 'exit: loop { break 'exit; }"
        ),
        Vec::<String>::new()
    );
}
