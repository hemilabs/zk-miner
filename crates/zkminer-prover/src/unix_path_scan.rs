//! A scan of the workspace's sources: no path under a Unix root (`/proc`, `/sys`, `/dev`, `/etc`,
//! `/run`, `/tmp`, `/var`, ...: [`UNIX_ROOTS`]) in code built for Windows.
//!
//! On Windows a path that starts with one `/` is not absolute: it is relative to the root of the
//! current drive (`/proc/x` opens `C:\proc\x`), where any local account may create folders. A
//! system file read there is a file another account wrote, taken for the system's: a claim brake
//! held shut, phantom or mis-targeted GPUs, a discarded benchmark, DNS servers asked first, a
//! prompt answered. Such reads are built only for Unix (`#[cfg(not(windows))]`, `#[cfg(unix)]`,
//! `#[cfg(target_os = "linux")]`, ...), and Windows gets the answer it has when the file is
//! absent, or "cannot tell" where the read is a second opinion after a tool. A literal that is
//! built for Windows but is no read there (dead code, a prefix compared, a path inside a Linux
//! container) is listed in [`NOT_READ_ON_WINDOWS`], by file and number.
//!
//! What is scanned: every `.rs` file the crates' roots reach (`mod` declarations followed, with
//! their `#[cfg]` and `#[path]`), each string literal judged by the `#[cfg(..)]` attributes of the
//! module declarations, items and statements around it, as in a Windows build without
//! `cfg(test)`. A feature counts as on, and a `cfg!(..)` branch is still built, so neither gates.
//! A literal is read as written, so `"\\proc"` counts as `/proc`; a path joined from pieces
//! (`Path::new("/").join("proc")`) is not seen. Files whose paths come from sysfs without a
//! literal (the dashboard's GPU tuning, which also writes them) are held to no file access at all
//! in a Windows build ([`NO_FILES_ON_WINDOWS`]).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Three-valued `all`: `Some(false)` if one is, else `None` if one is unknown.
fn all(gates: impl IntoIterator<Item = Option<bool>>) -> Option<bool> {
    let mut out = Some(true);
    for gate in gates {
        match gate {
            Some(false) => return Some(false),
            None => out = None,
            Some(true) => {}
        }
    }
    out
}

/// Three-valued `any`: `Some(true)` if one is, else `None` if one is unknown.
fn any(gates: impl IntoIterator<Item = Option<bool>>) -> Option<bool> {
    let mut out = Some(false);
    for gate in gates {
        match gate {
            Some(true) => return Some(true),
            None => out = None,
            Some(false) => {}
        }
    }
    out
}

/// Whether a `cfg` predicate holds in a Windows build without `cfg(test)`; `None` where that
/// depends on more than the OS (a feature, an architecture, `debug_assertions`).
fn on_windows(pred: &str) -> Option<bool> {
    let pred = pred.trim();
    for op in ["all", "any", "not"] {
        let args = pred
            .strip_prefix(op)
            .map(str::trim_start)
            .and_then(|rest| rest.strip_prefix('('))
            .and_then(|rest| rest.strip_suffix(')'));
        if let Some(args) = args {
            let gates = split_args(args).into_iter().map(on_windows);
            return match op {
                "all" => all(gates),
                "any" => any(gates),
                _ => all(gates).map(|holds| !holds),
            };
        }
    }
    if let Some((key, value)) = pred.split_once('=') {
        let value = value.trim().trim_matches('"');
        return match key.trim() {
            "target_os" | "target_family" => Some(value == "windows"),
            _ => None,
        };
    }
    match pred {
        "windows" => Some(true),
        "unix" | "test" | "doc" | "doctest" | "miri" => Some(false),
        _ => None,
    }
}

/// The arguments of `all(..)` / `any(..)`, split at their top-level commas.
fn split_args(args: &str) -> Vec<&str> {
    let (mut out, mut depth, mut start) = (Vec::new(), 0i32, 0);
    for (i, c) in args.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                out.push(&args[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if !args[start..].trim().is_empty() {
        out.push(&args[start..]);
    }
    out
}

fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// `src` with its comments blanked and the insides of its string and character literals masked
/// (so that brackets and quotes in them do not count), and its string literals: where each one's
/// opening quote is and what it holds.
fn lex(src: &str) -> (Vec<u8>, Vec<(usize, &str)>) {
    let b = src.as_bytes();
    let mut mask = b.to_vec();
    let mut strings = Vec::new();
    let blank = |mask: &mut [u8], from: usize, to: usize, with: u8| {
        for c in &mut mask[from..to.min(b.len())] {
            if *c != b'\n' {
                *c = with;
            }
        }
    };
    let mut i = 0;
    while i < b.len() {
        match (b[i], b.get(i + 1)) {
            (b'/', Some(b'/')) => {
                let end = b[i..]
                    .iter()
                    .position(|&c| c == b'\n')
                    .map_or(b.len(), |k| i + k);
                blank(&mut mask, i, end, b' ');
                i = end;
                continue;
            }
            (b'/', Some(b'*')) => {
                let (mut depth, mut k) = (0, i);
                while k < b.len() {
                    if b[k..].starts_with(b"/*") {
                        depth += 1;
                        k += 2;
                    } else if b[k..].starts_with(b"*/") {
                        depth -= 1;
                        k += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        k += 1;
                    }
                }
                blank(&mut mask, i, k, b' ');
                i = k;
                continue;
            }
            _ => {}
        }
        // A raw string: `r"..."`, `r#"..."#`, `br".."`, `cr".."`.
        let raw = match (b[i], b.get(i + 1)) {
            (b'r', _) => Some(i + 1),
            (b'b' | b'c', Some(b'r')) => Some(i + 2),
            _ => None,
        };
        if let Some(mut j) = raw.filter(|_| i == 0 || !is_ident(b[i - 1])) {
            let hashes = b[j..].iter().take_while(|&&c| c == b'#').count();
            j += hashes;
            if b.get(j) == Some(&b'"') {
                let mut k = j + 1;
                let close = loop {
                    match b.get(k) {
                        None => break b.len(),
                        Some(b'"')
                            if b[k + 1..].iter().take_while(|&&c| c == b'#').count() >= hashes =>
                        {
                            break k
                        }
                        _ => k += 1,
                    }
                };
                strings.push((j, src.get(j + 1..close).unwrap_or("")));
                blank(&mut mask, j + 1, close, b'S');
                i = (close + 1 + hashes).min(b.len());
                continue;
            }
        }
        match b[i] {
            b'"' => {
                let mut k = i + 1;
                while k < b.len() && b[k] != b'"' {
                    k += if b[k] == b'\\' { 2 } else { 1 };
                }
                let close = k.min(b.len());
                strings.push((i, src.get(i + 1..close).unwrap_or("")));
                blank(&mut mask, i + 1, close, b'S');
                i = close + 1;
            }
            // A character literal (masked: `'{'`, `'"'`), else a lifetime or a label.
            b'\'' => {
                let len = if b.get(i + 1) == Some(&b'\\') {
                    b.get(i + 3..)
                        .and_then(|rest| rest.iter().position(|&c| c == b'\''))
                        .map(|k| k + 2)
                } else {
                    src[i + 1..]
                        .chars()
                        .next()
                        .map(char::len_utf8)
                        .filter(|&l| b.get(i + 1 + l) == Some(&b'\''))
                };
                match len {
                    Some(len) => {
                        blank(&mut mask, i + 1, i + 1 + len, b'S');
                        i += len + 2;
                    }
                    None => i += 1,
                }
            }
            _ => i += src[i..].chars().next().map_or(1, char::len_utf8),
        }
    }
    (mask, strings)
}

fn skip_ws(mask: &[u8], mut i: usize) -> usize {
    while mask.get(i).is_some_and(u8::is_ascii_whitespace) {
        i += 1;
    }
    i
}

/// The index of the bracket closing the one at `open` (the last index if it is never closed).
fn matching(mask: &[u8], open: usize) -> usize {
    let close = match mask[open] {
        b'(' => b')',
        b'[' => b']',
        _ => b'}',
    };
    let mut depth = 0;
    for (k, &ch) in mask.iter().enumerate().skip(open) {
        if ch == mask[open] {
            depth += 1;
        } else if ch == close {
            depth -= 1;
            if depth == 0 {
                return k;
            }
        }
    }
    mask.len() - 1
}

fn word_at(mask: &[u8], i: usize) -> &[u8] {
    let rest = mask.get(i..).unwrap_or_default();
    &rest[..rest.iter().take_while(|&&c| is_ident(c)).count()]
}

/// How the item or statement starting at `i` ends: at its block (`fn`, `mod`, `impl`, ...), at
/// its `;` (`let`, `use`, `static`, ...), or, for an expression, a field or an arm, at a top-level
/// `;` or `,` or after its last block.
#[derive(PartialEq)]
enum Ends {
    Block,
    Semicolon,
    Expression,
}

fn ends(mask: &[u8], mut i: usize) -> Ends {
    loop {
        i = skip_ws(mask, i);
        let word = word_at(mask, i);
        let after = skip_ws(mask, i + word.len());
        match word {
            b"pub" => {
                i = after;
                if mask.get(i) == Some(&b'(') {
                    i = matching(mask, i) + 1;
                }
            }
            b"unsafe" | b"async" | b"default" if mask.get(after) != Some(&b'{') => i = after,
            b"extern" => {
                i = after;
                if mask.get(i) == Some(&b'"') {
                    i = mask[i + 1..]
                        .iter()
                        .position(|&c| c == b'"')
                        .map_or(mask.len(), |k| i + k + 2);
                }
                let next = skip_ws(mask, i);
                if word_at(mask, next) == b"crate" {
                    return Ends::Semicolon;
                }
                if mask.get(next) == Some(&b'{') {
                    return Ends::Block;
                }
            }
            b"const" => match word_at(mask, after) {
                b"fn" | b"unsafe" | b"async" | b"extern" => i = after,
                _ if mask.get(after) == Some(&b'{') => return Ends::Expression,
                _ => return Ends::Semicolon,
            },
            b"fn" | b"impl" | b"mod" | b"struct" | b"enum" | b"trait" | b"union"
            | b"macro_rules" => return Ends::Block,
            b"static" | b"type" | b"use" | b"let" => return Ends::Semicolon,
            _ => return Ends::Expression,
        }
    }
}

/// The last index of the item or statement starting at `start`.
fn item_end(mask: &[u8], start: usize) -> usize {
    let kind = ends(mask, start);
    let mut depth = 0usize;
    let mut i = start;
    while i < mask.len() {
        match mask[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                // The group around the item closes: the item ended just before.
                if depth == 0 {
                    return i.saturating_sub(1);
                }
                depth -= 1;
                if depth == 0 && mask[i] == b'}' {
                    match kind {
                        Ends::Block => return i,
                        Ends::Semicolon => {}
                        Ends::Expression => {
                            let next = skip_ws(mask, i + 1);
                            match mask.get(next) {
                                Some(b';' | b',') => return next,
                                Some(b'.' | b'?') => {}
                                _ if mask[next..].starts_with(b"else") => {}
                                _ => return i,
                            }
                        }
                    }
                }
            }
            b';' if depth == 0 => return i,
            b',' if depth == 0 && kind == Ends::Expression => return i,
            _ => {}
        }
        i += 1;
    }
    mask.len()
}

/// A file's `#[cfg(..)]` and `#![cfg(..)]` attributes, each as the span it covers and whether it
/// holds on Windows, and its `#[path = ".."]` attributes by the `mod` keyword they are on.
struct Attributes {
    cfg: Vec<(usize, usize, Option<bool>)>,
    paths: BTreeMap<usize, String>,
}

impl Attributes {
    fn of(src: &str, mask: &[u8]) -> Self {
        let mut attrs = Attributes {
            cfg: Vec::new(),
            paths: BTreeMap::new(),
        };
        let mut i = 0;
        while let Some(at) = mask[i..].iter().position(|&c| c == b'#').map(|k| i + k) {
            i = at + 1;
            let inner = mask.get(at + 1) == Some(&b'!');
            let open = skip_ws(mask, at + 1 + usize::from(inner));
            if mask.get(open) != Some(&b'[') {
                continue;
            }
            let close = matching(mask, open);
            i = close + 1;
            let body = src.get(open + 1..close).unwrap_or("").trim();
            let pred = body
                .strip_prefix("cfg")
                .map(str::trim_start)
                .and_then(|rest| rest.strip_prefix('('))
                .and_then(|rest| rest.strip_suffix(')'));
            let path = body
                .strip_prefix("path")
                .map(str::trim_start)
                .and_then(|rest| rest.strip_prefix('='))
                .map(|rest| rest.trim().trim_matches('"').to_string());
            if inner {
                // To the end of the enclosing block, or of the file.
                let mut depth = 0i32;
                let end = mask[close..]
                    .iter()
                    .position(|&c| {
                        depth += i32::from(c == b'{') - i32::from(c == b'}');
                        depth < 0
                    })
                    .map_or(mask.len(), |k| close + k);
                if let Some(pred) = pred {
                    attrs.cfg.push((at, end, on_windows(pred)));
                }
                continue;
            }
            // The item: past any further attributes.
            let mut start = skip_ws(mask, close + 1);
            while mask.get(start) == Some(&b'#') {
                let next = skip_ws(mask, start + 1);
                if mask.get(next) != Some(&b'[') {
                    break;
                }
                start = skip_ws(mask, matching(mask, next) + 1);
            }
            if let Some(pred) = pred {
                attrs
                    .cfg
                    .push((at, item_end(mask, start), on_windows(pred)));
            }
            if let (Some(path), Some(keyword)) = (path, mod_keyword(mask, start)) {
                attrs.paths.insert(keyword, path);
            }
        }
        attrs
    }

    /// Whether the code at `at` is built on Windows, by the attributes around it.
    fn gate(&self, at: usize) -> Option<bool> {
        all(self
            .cfg
            .iter()
            .filter(|(from, to, _)| (*from..=*to).contains(&at))
            .map(|(_, _, gate)| *gate))
    }
}

/// Where the `mod` keyword of an item starting at `start` is, if the item is a module.
fn mod_keyword(mask: &[u8], start: usize) -> Option<usize> {
    let mut i = skip_ws(mask, start);
    if word_at(mask, i) == b"pub" {
        i = skip_ws(mask, i + 3);
        if mask.get(i) == Some(&b'(') {
            i = skip_ws(mask, matching(mask, i) + 1);
        }
    }
    (word_at(mask, i) == b"mod").then_some(i)
}

/// Every `mod name;` of a file: its `mod` keyword, and the name.
fn mod_declarations(mask: &[u8]) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for k in 0..mask.len().saturating_sub(3) {
        if &mask[k..k + 3] != b"mod" || (k > 0 && is_ident(mask[k - 1])) {
            continue;
        }
        let name_at = skip_ws(mask, k + 3);
        let name = word_at(mask, name_at);
        if name_at == k + 3 || name.is_empty() {
            continue;
        }
        if mask.get(skip_ws(mask, name_at + name.len())) == Some(&b';') {
            out.push((k, String::from_utf8_lossy(name).into_owned()));
        }
    }
    out
}

/// The top-level directories of Linux and macOS a path literal may name. On Windows each is a
/// folder at the root of the current drive.
const UNIX_ROOTS: &[&str] = &[
    "/Applications",
    "/Library",
    "/System",
    "/Users",
    "/Volumes",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/home",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/media",
    "/mnt",
    "/nix",
    "/opt",
    "/private",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/snap",
    "/srv",
    "/sys",
    "/tmp",
    "/usr",
    "/var",
];

/// Literals under a Unix root that a Windows build holds and that are no read of a file there:
/// (file, literal as written, how many there are in its Windows-built code, why). A new one, or
/// one more of these, fails the scan; so does an entry that no longer matches.
const NOT_READ_ON_WINDOWS: &[(&str, &str, usize, &str)] = &[
    (
        "zkminer-prove-risc0/src/groth16_wrap.rs",
        "/mnt",
        1,
        "a path inside the Linux container the wrap runs in",
    ),
    (
        "zkminer-prove-risc0/src/groth16_wrap.rs",
        "/mnt/proof.json",
        1,
        "a path inside the Linux container the wrap runs in",
    ),
    (
        "zkminer-prove-sp1/src/main.rs",
        "/usr/local",
        1,
        "`cuda12_candidate_dirs`: its one caller returns first off Linux",
    ),
    (
        "zkminer-prove-sp1/src/main.rs",
        "/usr/lib/x86_64-linux-gnu",
        1,
        "`cuda12_candidate_dirs`: its one caller returns first off Linux",
    ),
    (
        "zkminer-prover-protocol/src/sp1_shm.rs",
        "/dev/shm/",
        1,
        "a prefix compared in a `maps` line it is given, not opened",
    ),
    (
        "zkminer-prover/src/discovery.rs",
        "/usr/share/libdrm/amdgpu.ids",
        1,
        "`read_amd_gpu_name`: its one caller, the sysfs AMD walk, is never called on Windows",
    ),
    (
        "zkminer-prover/src/discovery.rs",
        "/usr/local/share/libdrm/amdgpu.ids",
        1,
        "`read_amd_gpu_name`: its one caller, the sysfs AMD walk, is never called on Windows",
    ),
    (
        "zkminer-tui/src/hardware.rs",
        "/dev/dri/",
        1,
        "a prefix compared on a link target, in a scan Windows never runs (`PROC` is None)",
    ),
    (
        "zkminer-witness-host/src/broker_proc.rs",
        "/tmp",
        1,
        "a `cfg!(unix)` branch of a list of directories compared, not opened",
    ),
    (
        "zkminer-witness-host/src/broker_proc.rs",
        "/var/tmp",
        1,
        "a `cfg!(unix)` branch of a list of directories compared, not opened",
    ),
    (
        "zkminer-witness-host/src/broker_proc.rs",
        "/dev/shm",
        1,
        "a `cfg!(unix)` branch of a list of directories compared, not opened",
    ),
];

/// Whether a string literal, as written in the source, is a path under one of [`UNIX_ROOTS`]:
/// `\\proc\\x` and a raw `\proc\x` name the same folder on Windows as `/proc/x`.
fn names_a_unix_root(literal: &str) -> bool {
    let path = literal.replace("\\\\", "/").replace('\\', "/");
    UNIX_ROOTS.iter().any(|root| {
        path.strip_prefix(root)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

/// Each literal of `src` under a Unix root that its attributes build on Windows: its line, and the
/// literal as written.
fn unguarded(src: &str) -> Vec<(usize, String)> {
    let (mask, strings) = lex(src);
    let attrs = Attributes::of(src, &mask);
    strings
        .iter()
        .filter(|(_, s)| names_a_unix_root(s))
        .filter(|(at, _)| attrs.gate(*at) != Some(false))
        .map(|(at, s)| {
            let line = 1 + src.as_bytes()[..*at]
                .iter()
                .filter(|&&c| c == b'\n')
                .count();
            (line, s.to_string())
        })
        .collect()
}

/// Files that touch no file at all in a Windows build, with what would: the dashboard's GPU
/// tuning reads its AMD and Intel controls from sysfs paths built from a card's sysfs directory,
/// and Apply and Reset write them, so on Windows a planted tree would be offered and written to.
const NO_FILES_ON_WINDOWS: &[(&str, &[&str])] =
    &[("zkminer-tui/src/gpu_tuning.rs", &["fs::", "write_sysfs"])];

/// The lines of `src` whose code, built on Windows by its attributes, uses one of `tokens`.
fn uses_on_windows(src: &str, tokens: &[&str]) -> Vec<usize> {
    let (mask, _) = lex(src);
    let attrs = Attributes::of(src, &mask);
    let mut lines: Vec<usize> = (0..mask.len())
        .filter(|&at| at == 0 || !is_ident(mask[at - 1]))
        .filter(|&at| tokens.iter().any(|t| mask[at..].starts_with(t.as_bytes())))
        .filter(|&at| attrs.gate(at) != Some(false))
        .map(|at| 1 + mask[..at].iter().filter(|&&c| c == b'\n').count())
        .collect();
    lines.dedup();
    lines
}

/// Follows `file`'s `mod` declarations, noting each file reached with whether it is built on
/// Windows (the most a crate builds it: a file can be reached twice).
fn walk(
    file: &Path,
    gate: Option<bool>,
    mod_rs: bool,
    reached: &mut BTreeMap<PathBuf, Option<bool>>,
) {
    let rank = |gate: Option<bool>| match gate {
        Some(true) => 2,
        None => 1,
        Some(false) => 0,
    };
    let file = std::fs::canonicalize(file).unwrap();
    if reached
        .get(&file)
        .is_some_and(|old| rank(*old) >= rank(gate))
    {
        return;
    }
    reached.insert(file.clone(), gate);
    let src = std::fs::read_to_string(&file).unwrap();
    let (mask, _) = lex(&src);
    let attrs = Attributes::of(&src, &mask);
    let dir = file.parent().unwrap();
    let children = if mod_rs {
        dir.to_path_buf()
    } else {
        dir.join(file.file_stem().unwrap())
    };
    for (keyword, name) in mod_declarations(&mask) {
        let (child, child_mod_rs) = match attrs.paths.get(&keyword) {
            Some(path) => (dir.join(path), true),
            None if children.join(format!("{name}.rs")).is_file() => {
                (children.join(format!("{name}.rs")), false)
            }
            None => (children.join(&name).join("mod.rs"), true),
        };
        assert!(
            child.is_file(),
            "{}: `mod {name};` names no file this scan finds ({})",
            file.display(),
            child.display()
        );
        walk(
            &child,
            all([gate, attrs.gate(keyword)]),
            child_mod_rs,
            reached,
        );
    }
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(std::fs::canonicalize(&path).unwrap());
        }
    }
}

#[test]
fn no_unix_root_path_is_built_for_windows() {
    let crates = std::fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("..")).unwrap();
    let shown = |file: &Path| {
        file.strip_prefix(&crates)
            .unwrap_or(file)
            .display()
            .to_string()
    };
    let (mut reached, mut sources) = (BTreeMap::new(), Vec::new());
    for krate in std::fs::read_dir(&crates).unwrap().flatten() {
        let src = krate.path().join("src");
        if !src.is_dir() {
            continue;
        }
        rust_files(&src, &mut sources);
        let mut roots = vec![src.join("lib.rs"), src.join("main.rs")];
        for bin in std::fs::read_dir(src.join("bin"))
            .into_iter()
            .flatten()
            .flatten()
        {
            let path = bin.path();
            roots.push(if path.is_dir() {
                path.join("main.rs")
            } else {
                path
            });
        }
        for root in roots.iter().filter(|root| root.is_file()) {
            walk(root, Some(true), true, &mut reached);
        }
    }
    // Every source file is reached, so none is skipped for a module the scan did not follow.
    let missed: Vec<String> = sources
        .iter()
        .filter(|file| !reached.contains_key(*file))
        .map(|file| shown(file))
        .collect();
    assert!(missed.is_empty(), "reached from no crate root: {missed:#?}");
    assert!(reached.len() > 100, "{} files reached", reached.len());
    // Each Windows-built literal under a Unix root, less those listed as no read; an entry must
    // still match exactly as many as it says.
    let mut allowed: Vec<usize> = vec![0; NOT_READ_ON_WINDOWS.len()];
    let mut found = Vec::new();
    for (file, _) in reached.iter().filter(|(_, gate)| **gate != Some(false)) {
        let src = std::fs::read_to_string(file).unwrap();
        for (line, literal) in unguarded(&src) {
            let entry = NOT_READ_ON_WINDOWS
                .iter()
                .position(|(name, lit, _, _)| file.ends_with(name) && *lit == literal);
            match entry {
                Some(i) if allowed[i] < NOT_READ_ON_WINDOWS[i].2 => allowed[i] += 1,
                _ => found.push(format!("{}:{line}: {literal:?}", shown(file))),
            }
        }
    }
    assert!(
        found.is_empty(),
        "a path under a Unix root in code built for Windows, where it names a folder at the root \
         of the current drive that any local account may create: build the read for Unix only \
         (`#[cfg(not(windows))]` or narrower) and give Windows its answer for an absent file, or \
         \"cannot tell\" where the read is a second opinion (a literal that is no read on \
         Windows goes in NOT_READ_ON_WINDOWS, with why):\n{}",
        found.join("\n")
    );
    let stale: Vec<String> = NOT_READ_ON_WINDOWS
        .iter()
        .zip(&allowed)
        .filter(|((_, _, count, _), seen)| *seen != count)
        .map(|((name, literal, count, _), seen)| {
            format!("{name} {literal:?}: listed {count}, found {seen}")
        })
        .collect();
    assert!(
        stale.is_empty(),
        "NOT_READ_ON_WINDOWS no longer matches: {stale:#?}"
    );
    for (name, tokens) in NO_FILES_ON_WINDOWS {
        let (file, _) = reached
            .iter()
            .find(|(file, _)| file.ends_with(name))
            .unwrap_or_else(|| panic!("{name} is reached from no crate root"));
        let lines = uses_on_windows(&std::fs::read_to_string(file).unwrap(), tokens);
        assert!(
            lines.is_empty(),
            "{name} touches files in code built for Windows (lines {lines:?}): its paths come \
             from sysfs, which on Windows would be a tree at the current drive's root that any \
             local account may create, and be written to: build it for Unix only"
        );
    }
}

#[test]
fn the_scan_tells_a_gated_read_from_one_built_for_windows() {
    let src = r##"
fn a() { std::fs::read("/proc/a"); }
#[cfg(not(windows))]
fn b() -> Result<u8, u8> { std::fs::read("/proc/b").map_err(|_| 0)?; Ok(0) }
#[cfg(target_os = "linux")]
const C: &str = "/sys/c";
fn d() {
    #[cfg(unix)]
    let p = std::path::Path::new("/proc");
    if cfg!(unix) { let _ = "/sys/e"; }
    let _ = ('"', '{', "/sysroot", "/system/proc"); /* "/proc/x" { */ // "/proc/y"
}
#[cfg(any(not(windows), test))]
fn f() -> Option<String> { Some(format!("/proc/{}/stat", 1)) }
#[cfg(all(feature = "x", not(windows)))]
fn g() { let _ = r#"/proc/g"#; }
#[cfg(feature = "x")]
fn h() { let _ = br"/proc/h"; }
#[cfg(test)]
mod tests { fn t() { let _ = "/proc/t"; } }
#[cfg(windows)]
fn w() -> Option<u8> { None }
fn last() { let _ = "/sys"; }
"##;
    let lines = |src: &str| -> Vec<usize> { unguarded(src).into_iter().map(|(l, _)| l).collect() };
    assert_eq!(lines(src), [2, 10, 18, 23]);
    // A file built for Unix only by its own inner attribute.
    assert!(lines("#![cfg(unix)]\nfn x() { let _ = \"/proc/x\"; }\n").is_empty());
    assert_eq!(
        lines("#![cfg(windows)]\nfn x() { let _ = \"/proc/x\"; }\n"),
        [2]
    );
    // Every Unix root, not only the pseudo-file systems; a backslash spelling is the same folder;
    // a URL path, a lone `/`, a Windows path, a verbatim path and a pipe are none.
    let roots = r##"
fn tty() { std::fs::OpenOptions::new().read(true).open("/dev/tty"); }
fn dns() -> &'static str { "/etc/resolv.conf" }
#[cfg(not(windows))]
fn run() { let _ = "/run/systemd/resolve/resolv.conf"; }
fn escaped() { let _ = ("\\proc\\self\\stat", r"\sys\class"); }
fn none() { let _ = ("/dns-query", "/", "/Windows/x", "\\\\?\\C:\\x", "\\\\.\\pipe\\p"); }
"##;
    assert_eq!(lines(roots), [2, 3, 6, 6]);
    assert_eq!(unguarded(roots)[0].1, "/dev/tty");
}

#[test]
fn a_file_access_built_for_windows_is_found() {
    let src = "use std::fs;\n\
               #[cfg(not(windows))]\n\
               fn w() { std::fs::write(\"x\", \"1\").ok(); write_sysfs(); }\n\
               fn r() { let _ = fs::read_to_string(\"y\"); }\n\
               // fs::write in a comment\n\
               fn s() { let _ = \"fs::write\"; let _ = myfs::x; }\n";
    assert_eq!(uses_on_windows(src, &["fs::", "write_sysfs"]), [4]);
}

#[test]
fn a_cfg_holds_on_windows_by_the_os_alone() {
    assert_eq!(on_windows("windows"), Some(true));
    assert_eq!(on_windows("unix"), Some(false));
    assert_eq!(on_windows("test"), Some(false));
    assert_eq!(on_windows(r#"target_os = "linux""#), Some(false));
    assert_eq!(on_windows(r#"target_os = "windows""#), Some(true));
    assert_eq!(on_windows("not(windows)"), Some(false));
    assert_eq!(
        on_windows(r#"any(target_os = "linux", windows)"#),
        Some(true)
    );
    assert_eq!(on_windows(r#"all(feature = "cuda", windows)"#), None);
    assert_eq!(
        on_windows(r#"all(feature = "cuda", not(windows))"#),
        Some(false)
    );
    assert_eq!(on_windows(r#"any(not(windows), test)"#), Some(false));
    assert_eq!(on_windows(r#"target_arch = "x86_64""#), None);
}
