//! The guest lint checks of plan §21.1 item 4, shared by the reference guests' `guest_lints`
//! tests (each includes this file with `#[path]`): what a built guest ELF may call and reference,
//! and the names its sources may use. What each check is, and the proof that it catches every
//! violation, are in `proxy-slots/methods/tests/guest_lints.rs` (against its lint control guest).
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Syscall wrappers and runtime functions no guest code may call.
pub const BANNED_CALLEES: &[&str] = &[
    "sys_getenv",
    "sys_argv",
    "sys_argc",
    "sys_cycle_count",
    "risc0_zkvm::guest::env::exit",
    "risc0_zkvm::guest::env::pause",
    "risc0_zkvm::guest::env::cycle_count",
];
/// `sys_rand`'s only allowed caller.
pub const SYS_RAND_CALLER: &str = "risc0_zkvm::guest::env::init";
/// risc0's keccak batcher: `sys_keccak`'s only callers (the permutation's status stays inside), and
/// the only code besides the wrappers that may hold its inlined `ecall`.
pub const KECCAK_BATCHER: &[&str] = &[
    "<risc0_zkvm::guest::env::batcher::KeccakBatcher>::update",
    "risc0_keccak_update",
];
/// risc0's guest runtime ends a guest in one place: `env::finalize` halts (`sys_halt`) or pauses
/// (`sys_pause`) with the journal's digest. `__start` calls it once `main` has returned; so do
/// `env::exit` and `env::pause`, which no guest code may call.
pub const FINALIZE: &str = "risc0_zkvm::guest::env::finalize";
/// [`FINALIZE`]'s only callers, and, where the compiler inlined it into them, the only other
/// functions that may call `sys_halt` or `sys_pause`.
pub const FINALIZE_CALLERS: &[&str] = &[
    "__start",
    "risc0_zkvm::guest::env::exit",
    "risc0_zkvm::guest::env::pause",
];
/// Symbols whose presence means a default-seeded hash map is linked.
pub const BANNED_SYMBOLS: &[&str] = &["hashmap_random_keys", "RandomState"];
/// The prefix of every syscall name string (`risc0_zkvm_platform::syscall::nr`).
pub const SYSCALL_NAME_PREFIX: &str = "risc0_zkvm_platform::syscall::nr::";
/// Syscall names nothing may reference, and those only some functions may.
pub const UNREFERENCED_NAMES: &[&str] = &["SYS_GETENV", "SYS_ARGV", "SYS_ARGC", "SYS_CYCLE_COUNT"];
pub const NAME_OWNERS: &[(&str, &[&str])] = &[
    ("SYS_RANDOM", &["sys_rand"]),
    (
        "SYS_KECCAK",
        &[
            "sys_keccak",
            "sys_prove_keccak",
            "<risc0_zkvm::guest::env::batcher::KeccakBatcher>::update",
            "risc0_keccak_update",
        ],
    ),
];

pub fn objdump() -> PathBuf {
    if let Some(p) = std::env::var_os("LLVM_OBJDUMP") {
        return PathBuf::from(p);
    }
    let risc0 = dirs_home().join(".risc0/toolchains");
    let bundled = std::fs::read_dir(&risc0)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| {
            e.path()
                .join("lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-objdump")
        });
    let system = [
        PathBuf::from("/usr/bin/llvm-objdump"),
        PathBuf::from(r"C:\Program Files\LLVM\bin\llvm-objdump.exe"),
    ];
    for candidate in bundled.chain(system) {
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!("no llvm-objdump: install LLVM, or the risc0 toolchain with rzup");
}

pub fn dirs_home() -> PathBuf {
    PathBuf::from(
        std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .expect("HOME"),
    )
}

/// The user ELF inside risc0's program binary (`*_ELF` is kernel + user).
pub fn user_elf(program: &[u8]) -> Vec<u8> {
    risc0_binfmt::ProgramBinary::decode(program)
        .expect("a risc0 program binary")
        .user_elf
        .to_vec()
}

/// A platform function's plain name (`sys_read`, `syscall_0_nr`), whether or not its symbol carries
/// the module path.
pub fn platform_name(f: &str) -> &str {
    f.strip_prefix("risc0_zkvm_platform::syscall::")
        .unwrap_or(f)
}

/// The platform's syscall wrappers and raw entry points: where an `ecall` belongs.
pub fn is_wrapper(f: &str) -> bool {
    let f = platform_name(f);
    f.starts_with("sys_") || f.starts_with("syscall_")
}

/// Why `function` may not call `target`, when that call ends the guest: `sys_halt` and `sys_pause`
/// are [`FINALIZE`]'s to call (or its callers', where it is inlined), and it is theirs alone. A
/// call from anywhere else halts before `main` returns, with whatever was committed until then: a
/// library that calls the wrappers, or an `env::exit` the compiler inlined into its caller (which
/// leaves no call to `env::exit` to see).
pub fn early_halt(function: &str, target: &str) -> Option<String> {
    let runtime = FINALIZE_CALLERS.contains(&function);
    let allowed = match platform_name(target) {
        // A jump inside the wrapper to its own start is no call.
        callee if callee == platform_name(function) => return None,
        "sys_halt" | "sys_pause" => runtime || function == FINALIZE,
        FINALIZE => runtime,
        _ => return None,
    };
    (!allowed).then(|| format!("{function} calls {target}"))
}

/// The `.rodata` addresses of the syscall name strings in `elf` (a 32-bit little-endian ELF):
/// `address → SYS_…`.
pub fn syscall_names(elf: &[u8]) -> BTreeMap<u32, String> {
    let u16_at = |o: usize| u16::from_le_bytes(elf[o..o + 2].try_into().unwrap()) as usize;
    let u32_at = |o: usize| u32::from_le_bytes(elf[o..o + 4].try_into().unwrap());
    let (shoff, shentsize, shnum, shstrndx) = (
        u32_at(0x20) as usize,
        u16_at(0x2e),
        u16_at(0x30),
        u16_at(0x32),
    );
    let section = |i: usize| {
        let h = shoff + i * shentsize;
        (
            u32_at(h) as usize,
            u32_at(h + 12),
            u32_at(h + 16) as usize,
            u32_at(h + 20) as usize,
        )
    };
    let strtab = section(shstrndx).2;
    let mut out = BTreeMap::new();
    for i in 0..shnum {
        let (name, addr, offset, size) = section(i);
        if !elf[strtab + name..].starts_with(b".rodata\0") {
            continue;
        }
        let data = &elf[offset..offset + size];
        let prefix = SYSCALL_NAME_PREFIX.as_bytes();
        let mut at = 0;
        while let Some(p) = data[at..].windows(prefix.len()).position(|w| w == prefix) {
            let start = at + p;
            let end = start
                + data[start..]
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(data.len() - start);
            let full = String::from_utf8_lossy(&data[start..end]).into_owned();
            out.insert(
                addr + start as u32,
                full[SYSCALL_NAME_PREFIX.len()..].to_string(),
            );
            at = end;
        }
    }
    out
}

/// What the ELF breaks: banned calls and callers (a halt outside risc0's runtime among them:
/// [`early_halt`]), `ecall`s and syscall name strings outside the wrappers, and banned symbols
/// present.
pub fn elf_violations(program: &[u8]) -> BTreeSet<String> {
    let user = user_elf(program);
    let names = syscall_names(&user);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("guest.elf");
    std::fs::write(&path, &user).unwrap();
    let out = Command::new(objdump())
        .args(["-d", "-C", "--no-show-raw-insn"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    let mut violations = BTreeSet::new();
    let mut function = String::new();
    let mut symbols = BTreeSet::new();
    // Registers holding an address `auipc`/`lui` (and `addi`) built: how code names a string.
    let mut regs: BTreeMap<String, u32> = BTreeMap::new();
    for line in text.lines() {
        // `0020b1a0 <risc0_zkvm::guest::env::init>:` starts a function.
        if let Some(name) = line
            .strip_suffix(">:")
            .and_then(|l| l.split_once(" <"))
            .map(|(_, n)| n)
        {
            function = name.to_string();
            symbols.insert(function.clone());
            regs.clear();
            continue;
        }
        // `  200950:      auipc   a0, 0x14` (target comments after `<` dropped).
        let Some((pc, insn)) = line.trim_start().split_once(':') else {
            continue;
        };
        let Ok(pc) = u32::from_str_radix(pc.trim(), 16) else {
            continue;
        };
        let insn = insn.split('<').next().unwrap_or("").trim();
        let (op, args) = insn
            .split_once(char::is_whitespace)
            .map_or((insn, ""), |(o, a)| (o, a.trim()));
        let args: Vec<&str> = args.split(',').map(str::trim).collect();
        let imm = |s: &str| -> Option<i64> {
            let (neg, s) = s.strip_prefix('-').map_or((false, s), |r| (true, r));
            let v = match s.strip_prefix("0x") {
                Some(h) => i64::from_str_radix(h, 16).ok()?,
                None => s.parse().ok()?,
            };
            Some(if neg { -v } else { v })
        };
        match op {
            "ecall" if !is_wrapper(&function) && !KECCAK_BATCHER.contains(&function.as_str()) => {
                violations.insert(format!("{function} holds an ecall"));
            }
            "auipc" if args.len() == 2 => {
                if let Some(i) = imm(args[1]) {
                    regs.insert(args[0].to_string(), pc.wrapping_add((i << 12) as u32));
                }
            }
            "lui" if args.len() == 2 => {
                if let Some(i) = imm(args[1]) {
                    regs.insert(args[0].to_string(), (i << 12) as u32);
                }
            }
            "addi" if args.len() == 3 && regs.contains_key(args[1]) => {
                let v = regs[args[1]].wrapping_add(imm(args[2]).unwrap_or(0) as u32);
                if let Some(name) = names.get(&v) {
                    let owners = NAME_OWNERS.iter().find(|(n, _)| n == name).map(|(_, o)| *o);
                    let allowed = if UNREFERENCED_NAMES.contains(&name.as_str()) {
                        false
                    } else if let Some(owners) = owners {
                        owners.contains(&platform_name(&function))
                    } else {
                        is_wrapper(&function)
                    };
                    if !allowed {
                        violations.insert(format!("{function} references {name}"));
                    }
                }
                regs.insert(args[0].to_string(), v);
            }
            _ => {
                // Anything else that writes its first operand ends what that register held.
                if let Some(rd) = args.first() {
                    regs.remove(*rd);
                }
            }
        }
        // An instruction whose target is a whole symbol: `jalr 0x3c0(ra) <sys_getenv>`.
        let Some(target) = line
            .trim_end()
            .strip_suffix('>')
            .and_then(|l| l.rsplit_once('<'))
            .map(|(_, t)| t)
        else {
            continue;
        };
        let callee = platform_name(target);
        if BANNED_CALLEES.contains(&callee) || BANNED_CALLEES.contains(&target) {
            violations.insert(format!("{function} calls {target}"));
        }
        if callee == "sys_rand" && function != SYS_RAND_CALLER {
            violations.insert(format!("{function} calls sys_rand"));
        }
        if callee == "sys_keccak" && !KECCAK_BATCHER.contains(&function.as_str()) {
            violations.insert(format!("{function} calls sys_keccak"));
        }
        if callee.starts_with("syscall_") && !is_wrapper(&function) {
            violations.insert(format!("{function} calls {target}"));
        }
        violations.extend(early_halt(&function, target));
    }
    for s in &symbols {
        if BANNED_SYMBOLS.iter().any(|b| s.contains(b)) {
            violations.insert(format!("links {s}"));
        }
    }
    assert!(
        symbols.contains(SYS_RAND_CALLER),
        "the disassembly has no symbols to check"
    );
    assert!(
        names.values().any(|n| n == "SYS_RANDOM"),
        "no syscall name strings found: {names:?}"
    );
    violations
}

// ---------------------------------------------------------------------------------------------
// Sources.

/// Names no guest source may use, outside comments, strings and test modules.
pub const BANNED_NAMES: &[&str] = &[
    "HashMap",
    "HashSet",
    "RandomState",
    "getrandom",
    "sys_rand",
    "thread_rng",
    "cycle_count",
    "env::exit",
    "env::pause",
    "process::exit",
    // The same exits by their bare names: a brace import (`env::{self, exit}`), a glob, an alias of
    // the module (`env as e`, then `e::exit(0)`) or a `use` from an imported module spells none of
    // the paths above, but each has to spell the name to call it.
    "exit",
    "pause",
    // The platform's wrappers `env::exit` and `env::pause` end in: an early halt as well.
    "sys_halt",
    "sys_pause",
    "env::var",
    "env::args",
    "std::env",
    "sys_getenv",
    "sys_argv",
    "sys_argc",
    "sys_keccak",
    "send_recv",
    "FdReader",
    "asm",
    "global_asm",
    "static",
    "thread_local",
    "Cell",
    "RefCell",
    "UnsafeCell",
    "OnceCell",
    "OnceLock",
    "LazyCell",
    "LazyLock",
    "Mutex",
    "RwLock",
];
/// Identifier prefixes no guest source may use: the raw syscall entry points, the syscall names and
/// the atomics (`AtomicU64`, `AtomicBool`, …), interior-mutable like the cells above.
pub const BANNED_PREFIXES: &[&str] = &["syscall_", "SYS_", "Atomic"];
/// A read of this fd only (`sys_read(fileno::STDIN, …)`): any other fd is a channel the prover's host
/// fills.
pub const STDIN: &str = "fileno::STDIN";

/// `src` without comments, string and char literals, and from the first `#[cfg(test)]` module on
/// (this repository keeps tests last in each file).
pub fn code_only(src: &str) -> String {
    let src = match src.find("#[cfg(test)]\nmod tests") {
        Some(i) => &src[..i],
        None => src,
    };
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < b.len() {
        match (b[i], b.get(i + 1)) {
            (b'/', Some(b'/')) => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            (b'/', Some(b'*')) => {
                let mut depth = 0;
                while i < b.len() {
                    if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
                        depth += 1;
                        i += 2;
                    } else if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
                        depth -= 1;
                        i += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
                out.push(' ');
            }
            (b'r', Some(b'"' | b'#'))
                if i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_') =>
            {
                // A raw string: r"…", r#"…"#, …
                let mut j = i + 1;
                let mut hashes = 0;
                while b.get(j) == Some(&b'#') {
                    hashes += 1;
                    j += 1;
                }
                if b.get(j) != Some(&b'"') {
                    out.push('r');
                    i += 1;
                    continue;
                }
                let close: Vec<u8> = std::iter::once(b'"')
                    .chain(std::iter::repeat_n(b'#', hashes))
                    .collect();
                j += 1;
                while j < b.len() && !b[j..].starts_with(&close) {
                    j += 1;
                }
                i = j + close.len();
                out.push_str("\"\"");
            }
            (b'"', _) => {
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
                out.push_str("\"\"");
            }
            (b'\'', _)
                if b.get(i + 2) == Some(&b'\'')
                    || (b.get(i + 1) == Some(&b'\\') && b.get(i + 3) == Some(&b'\'')) =>
            {
                // A char literal ('x', '\n'); a lifetime has no closing quote nearby.
                i += if b[i + 1] == b'\\' { 4 } else { 3 };
                out.push_str("' '");
            }
            (c, _) => {
                out.push(c as char);
                i += 1;
            }
        }
    }
    out
}

pub fn is_ident(c: Option<char>) -> bool {
    c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Names an SP1 guest's sources may not use, besides [`BANNED_NAMES`]: every read of the input
/// stream but `io::read_vec` (one stdin element, [`SP1_INPUT_READ`]), hints, unconstrained blocks
/// and deferred proof verification. SP1 runs hints and unconstrained code in its executor only,
/// unproven, and the miner's stdin carries no proofs.
pub const SP1_BANNED_NAMES: &[&str] = &[
    "io::read",
    "hint",
    "hint_slice",
    "read_vec_raw",
    "syscall_hint_len",
    "syscall_hint_read",
    "unconstrained",
    "syscall_enter_unconstrained",
    "syscall_exit_unconstrained",
    "verify_sp1_proof",
    "syscall_verify_sp1_proof",
    "write_proof",
];
/// The one read an SP1 guest makes: its one stdin element.
pub const SP1_INPUT_READ: &str = "read_vec";

/// How often `src` uses `name` as a whole identifier path, outside comments, strings and test
/// modules (`static` but not the lifetime `'static`).
pub fn name_uses(src: &str, name: &str) -> usize {
    let code = code_only(src);
    let before = |start: usize| code[..start].chars().next_back();
    let mut n = 0;
    let mut from = 0;
    while let Some(at) = code[from..].find(name) {
        let start = from + at;
        let end = start + name.len();
        if !is_ident(before(start))
            && before(start) != Some('\'')
            && !is_ident(code[end..].chars().next())
        {
            n += 1;
        }
        from = end;
    }
    n
}

/// The SP1 names `src` uses ([`SP1_BANNED_NAMES`]), and the imports from SP1's crates that would
/// hide one from a scan of names ([`sp1_import_violations`]).
pub fn sp1_banned_names(src: &str) -> BTreeSet<String> {
    let mut found: BTreeSet<String> = SP1_BANNED_NAMES
        .iter()
        .filter(|n| name_uses(src, n) > 0)
        .map(|n| n.to_string())
        .collect();
    found.extend(sp1_import_violations(src));
    found
}

/// The `use` statements of `src` naming `sp1_zkvm` or `sp1_lib` that a scan of names cannot see
/// through: a glob (`io::*`: a bare `read()` after it reads a second stdin element), an alias
/// (`io as i`, `read as r`), or a brace list that brings in `read` (`io::{read_vec, read}`).
/// Paths are spelled out instead (`sp1_zkvm::io::read_vec()`), which the names catch.
pub fn sp1_import_violations(src: &str) -> BTreeSet<String> {
    let code = code_only(src);
    let mut found = BTreeSet::new();
    let mut from = 0;
    while let Some(at) = code[from..].find("use") {
        let start = from + at;
        let end = start + "use".len();
        from = end;
        let before = code[..start].chars().next_back();
        if is_ident(before) || !code[end..].starts_with(|c: char| c.is_whitespace()) {
            continue;
        }
        let stmt = &code[end..code[end..].find(';').map_or(code.len(), |i| end + i)];
        if !(stmt.contains("sp1_zkvm") || stmt.contains("sp1_lib")) {
            continue;
        }
        let words: Vec<&str> = stmt
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '*'))
            .filter(|w| !w.is_empty())
            .collect();
        if stmt.contains('*') {
            found.insert("use sp1…::*".to_string());
        }
        if words.contains(&"as") {
            found.insert("use sp1… as".to_string());
        }
        if words.contains(&"read") {
            found.insert("io::read".to_string());
        }
    }
    found
}

/// The banned names `src` uses, each as a whole identifier path (`static` but not the lifetime
/// `'static`), the banned prefixes as `syscall_…`/`SYS_…`, and a `sys_read` of an fd other than
/// stdin as `sys_read(fd)`.
pub fn banned_names(src: &str) -> BTreeSet<String> {
    let code = code_only(src);
    let mut found = BTreeSet::new();
    let before = |start: usize| code[..start].chars().next_back();
    for name in BANNED_NAMES {
        let mut from = 0;
        while let Some(at) = code[from..].find(name) {
            let start = from + at;
            let end = start + name.len();
            if !is_ident(before(start))
                && before(start) != Some('\'')
                && !is_ident(code[end..].chars().next())
            {
                found.insert(name.to_string());
            }
            from = end;
        }
    }
    for prefix in BANNED_PREFIXES {
        let mut from = 0;
        while let Some(at) = code[from..].find(prefix) {
            let start = from + at;
            if !is_ident(before(start)) {
                found.insert(format!("{prefix}…"));
            }
            from = start + prefix.len();
        }
    }
    for read in ["sys_read(", "sys_read_words("] {
        let mut from = 0;
        while let Some(at) = code[from..].find(read) {
            let start = from + at;
            let end = start + read.len();
            let fd = code[end..].split(',').next().unwrap_or("").trim();
            if !is_ident(before(start)) && fd != STDIN && !fd.ends_with(&format!("::{STDIN}")) {
                found.insert("sys_read(fd)".to_string());
            }
            from = end;
        }
    }
    found
}

pub fn sources(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(sources(&p));
        } else if p.extension().is_some_and(|x| x == "rs")
            && p.file_name().is_some_and(|n| n != "tests.rs")
        {
            out.push(p);
        }
    }
    out.sort();
    out
}

pub fn reference_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}
