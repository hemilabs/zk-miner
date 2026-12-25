//! What a requester's ELF must be before a zkVM's decoder reads it: bounds on the work the decoders
//! do on parts of the file that no program id covers, so that the time a decode takes follows the
//! program and not padding around it. The miner checks every ELF it fetches ([`refusal`]) before any
//! worker is used for it; each worker checks again before its decoder runs ([`sp1_refusal`],
//! [`risc0_refusal`]).
//!
//! - **SP1's symbol lookup.** Before it decodes anything else, SP1's decoder (`Elf::decode` in
//!   sp1-core-executor, through the `elf` crate 0.7.4) looks one symbol up by name: for each entry
//!   of the first `SHT_SYMTAB` section, it reads the string table that section's `sh_link` names,
//!   from the entry's `st_name` to the next NUL. Nothing bounds the number of symbols or the size of
//!   the table, and neither is in the verifying key, so a small guest padded with N symbols that all
//!   name one S-byte string keeps its program id and costs N x S bytes read per decode: at the 3-4
//!   GB/s one core reads (measured with the library's own code), about 100 s for a 5.8 MB file and
//!   15 minutes for a 17 MB one. A proof decodes the ELF at least twice. A linker writes each name
//!   once, so an honest guest's lookup reads about its string table: 30-60 KB for the guests this
//!   repository builds.
//! - **Overlapping segments.** risc0's decoder (`Program::load_elf` in risc0-binfmt) maps every word
//!   of every `PT_LOAD` segment into the image and does not refuse segments that overlap: 256
//!   segments over one range cost 256 times one segment, for an image (and an image id) no larger
//!   than that one segment's. SP1's decoder refuses overlapping segments, after it has decoded the
//!   ones before. A linker's segments are disjoint. Both are refused here, for each ELF on its own
//!   (a risc0 program's user and kernel ELF each start with a segment at the same address).
//!
//! The parser is this module's own (no dependency), bounds-checked, and reads the fields as the
//! `elf` crate does. An ELF whose headers it cannot read the way the decoders read them is refused:
//! the decoders refuse it too.

/// The most bytes SP1's symbol lookup may read in one decode: 256 MiB, about a tenth of a second on
/// one core (under a second on a slow one). More than an ELF the miner downloads holds (at most
/// 248 MiB), so a linker's ELF, whose names are read once each, never reaches it; the guests this
/// repository builds read 30-60 KB.
pub const SP1_MAX_SYMBOL_LOOKUP_BYTES: u64 = 256 << 20;

/// The most program headers either decoder takes: both refuse an ELF with more.
const MAX_PROGRAM_HEADERS: u64 = 256;

const PT_LOAD: u64 = 1;
const SHT_SYMTAB: u64 = 2;
/// `e_phnum` when the count is in the first section header's `sh_info`.
const PN_XNUM: u64 = 0xFFFF;

/// Why no worker should be given `bytes`, as far as their format tells: a risc0 program binary
/// (`R0BF`) is held to [`risc0_refusal`], any other ELF to [`sp1_refusal`] (what an SP1 guest must
/// be; any ELF a linker wrote is). Other bytes are left to the worker, whose decoder refuses them.
/// For a caller that does not know which zkVM the bytes are for (the miner's fetch).
pub fn refusal(bytes: &[u8]) -> Option<String> {
    if bytes.starts_with(b"R0BF") {
        risc0_refusal(bytes)
    } else if bytes.starts_with(b"\x7fELF") {
        sp1_refusal(bytes)
    } else {
        None
    }
}

/// Why SP1's decoder should not be given `elf`, or `None`: segments that overlap, or a symbol lookup
/// that reads more than [`SP1_MAX_SYMBOL_LOOKUP_BYTES`]. Headers that cannot be read as the decoder
/// reads them are refused (the decoder refuses them too).
pub fn sp1_refusal(elf: &[u8]) -> Option<String> {
    if let Some(why) = overlap_refusal(elf, "its") {
        return Some(why);
    }
    match sp1_symbol_lookup_bytes(elf, SP1_MAX_SYMBOL_LOOKUP_BYTES) {
        None => Some("invalid ELF: its section headers or its symbol table cannot be read".into()),
        Some(read) if read > SP1_MAX_SYMBOL_LOOKUP_BYTES => Some(format!(
            "invalid ELF: looking up its symbols would read more than {SP1_MAX_SYMBOL_LOOKUP_BYTES} \
             bytes (its symbol and string tables are padded)"
        )),
        Some(_) => None,
    }
}

/// Why risc0's decoder should not be given `binary` (a program binary: `R0BF`, its user ELF and its
/// kernel ELF), or `None`: a container that cannot be read, or segments that overlap within either
/// ELF.
pub fn risc0_refusal(binary: &[u8]) -> Option<String> {
    let Some((user, kernel)) = risc0_elfs(binary) else {
        return Some(
            "invalid program binary: it cannot be read as a risc0 program binary (R0BF, format \
             version 1)"
                .into(),
        );
    };
    overlap_refusal(user, "its user ELF's").or_else(|| overlap_refusal(kernel, "its kernel ELF's"))
}

/// The bytes SP1's decoder reads in `elf` looking up its trap-context symbol, as the `elf` crate
/// 0.7.4 walks the tables: the first section of type `SHT_SYMTAB`, the string table its `sh_link`
/// names, and for each symbol, one more than the bytes from its `st_name` to the next NUL (or to the
/// end of the table). Counted until the total passes `limit` (the answer is then over `limit`), so
/// this reads at most about `limit` bytes itself. `None` when the section headers or the symbol
/// table cannot be read as the decoder reads them. 0 with no section headers or no symbol table.
pub fn sp1_symbol_lookup_bytes(elf: &[u8], limit: u64) -> Option<u64> {
    let h = Header::read(elf)?;
    if h.shoff == 0 {
        return Some(0);
    }
    let shentsize: u64 = if h.wide { 64 } else { 40 };
    // `e_shnum` 0: the count is the first section header's `sh_size`, read before the entry size
    // is checked.
    let shnum = if h.shnum == 0 {
        h.section_field(h.shoff, SectionField::Size)?
    } else {
        h.shnum
    };
    if h.shentsize != shentsize {
        return None;
    }
    let table_end = h.shoff.checked_add(shnum.checked_mul(shentsize)?)?;
    if table_end > elf.len() as u64 {
        return None;
    }
    let section = |i: u64| h.shoff + i * shentsize;
    let Some(symtab) = (0..shnum)
        .map(section)
        .find(|&at| h.u32_at(at + 4) == Some(SHT_SYMTAB))
    else {
        return Some(0);
    };
    let link = h.u32_at(symtab + if h.wide { 40 } else { 24 })?;
    if link >= shnum {
        return None;
    }
    let symbol_size: u64 = if h.wide { 24 } else { 16 };
    if h.section_field(symtab, SectionField::EntSize)? != symbol_size {
        return None;
    }
    let symbols = h.section_bytes(symtab)?;
    let strings = h.section_bytes(section(link))?;
    let mut read: u64 = 0;
    for symbol in symbols.chunks_exact(symbol_size as usize) {
        let name = usize::try_from(read_le(symbol, 0, 4)?).ok()?;
        read = read.saturating_add(1 + name_run(strings, name, limit - read));
        if read > limit {
            break;
        }
    }
    Some(read)
}

/// The bytes the decoder reads in `strings` from `start` before the NUL that ends the name there (or
/// before the end of the table), counted up to `cap + 1`. Nothing for a start past the end, which the
/// decoder refuses without reading.
fn name_run(strings: &[u8], start: usize, cap: u64) -> u64 {
    let Some(rest) = strings.get(start..) else {
        return 0;
    };
    let window = usize::try_from(cap.saturating_add(1)).unwrap_or(usize::MAX);
    let rest = &rest[..rest.len().min(window)];
    rest.iter().position(|&b| b == 0).unwrap_or(rest.len()) as u64
}

/// Why the `PT_LOAD` segments of `elf` should not be decoded, or `None`: two overlap, or the program
/// headers cannot be read as the decoders read them, or there are more than either decoder takes.
/// `whose` names the ELF in the answer ("its", "its user ELF's").
fn overlap_refusal(elf: &[u8], whose: &str) -> Option<String> {
    let mut segments = match load_segments(elf) {
        Ok(segments) => segments,
        Err(Unreadable::Headers) => {
            return Some(format!(
                "invalid ELF: {whose} program headers cannot be read"
            ))
        }
        Err(Unreadable::TooMany(n)) => {
            return Some(format!(
                "invalid ELF: {whose} {n} program headers are more than the \
                 {MAX_PROGRAM_HEADERS} a decoder takes"
            ))
        }
    };
    segments.sort_unstable();
    // Sorted by start, a segment overlaps an earlier one when it starts before the furthest end
    // so far.
    let mut furthest: Option<(u64, u64)> = None;
    for &(start, end) in &segments {
        if let Some((s, e)) = furthest {
            if start < e {
                return Some(format!(
                    "invalid ELF: two of {whose} loadable segments overlap ([{s:#x}, {e:#x}) and \
                     [{start:#x}, {end:#x}))"
                ));
            }
        }
        if furthest.is_none_or(|(_, e)| end > e) {
            furthest = Some((start, end));
        }
    }
    None
}

/// Why [`load_segments`] could not answer.
enum Unreadable {
    /// The program headers are not where the header says, or not of the size the decoders read.
    Headers,
    /// More program headers than either decoder takes.
    TooMany(u64),
}

/// The `[p_vaddr, p_vaddr + p_memsz)` of each `PT_LOAD` program header of `elf` that maps any
/// memory, read as the `elf` crate 0.7.4 reads the table (`e_phnum` of `PN_XNUM`: the count is the
/// first section header's `sh_info`). None without program headers (the decoders refuse that).
fn load_segments(elf: &[u8]) -> Result<Vec<(u64, u64)>, Unreadable> {
    let h = Header::read(elf).ok_or(Unreadable::Headers)?;
    if h.phoff == 0 {
        return Ok(Vec::new());
    }
    let phnum = if h.phnum == PN_XNUM {
        h.section_field(h.shoff, SectionField::Info)
            .ok_or(Unreadable::Headers)?
    } else {
        h.phnum
    };
    if phnum > MAX_PROGRAM_HEADERS {
        return Err(Unreadable::TooMany(phnum));
    }
    let phentsize: u64 = if h.wide { 56 } else { 32 };
    if h.phentsize != phentsize {
        return Err(Unreadable::Headers);
    }
    // The whole table must be in the file, as the decoders read it.
    let table_end = h.phoff.checked_add(phnum * phentsize);
    if table_end.is_none_or(|end| end > elf.len() as u64) {
        return Err(Unreadable::Headers);
    }
    let mut segments = Vec::new();
    for i in 0..phnum {
        let at = h
            .phoff
            .checked_add(i * phentsize)
            .ok_or(Unreadable::Headers)?;
        let field = |off: u64, wide_off: u64| {
            if h.wide {
                h.u64_at(at.checked_add(wide_off)?)
            } else {
                h.u32_at(at.checked_add(off)?)
            }
        };
        if h.u32_at(at).ok_or(Unreadable::Headers)? != PT_LOAD {
            continue;
        }
        let vaddr = field(8, 16).ok_or(Unreadable::Headers)?;
        let memsz = field(20, 40).ok_or(Unreadable::Headers)?;
        if memsz == 0 {
            continue;
        }
        // An end past 2^64 is refused by both decoders; refused here as unreadable.
        let end = vaddr.checked_add(memsz).ok_or(Unreadable::Headers)?;
        segments.push((vaddr, end));
    }
    Ok(segments)
}

/// The user and kernel ELFs of a risc0 program binary, read as risc0-binfmt's
/// `ProgramBinary::decode` reads them (`R0BF`, format version 1, the header's length and bytes, the
/// user ELF's length and bytes, then the kernel ELF to the end), or `None`.
fn risc0_elfs(binary: &[u8]) -> Option<(&[u8], &[u8])> {
    fn split_u32(b: &[u8]) -> Option<(usize, &[u8])> {
        let (n, rest) = b.split_first_chunk::<4>()?;
        Some((usize::try_from(u32::from_le_bytes(*n)).ok()?, rest))
    }
    let rest = binary.strip_prefix(b"R0BF")?;
    let (version, rest) = split_u32(rest)?;
    if version != 1 {
        return None;
    }
    let (header_len, rest) = split_u32(rest)?;
    let rest = rest.get(header_len..)?;
    let (user_len, rest) = split_u32(rest)?;
    let (user, kernel) = (rest.get(..user_len)?, rest.get(user_len..)?);
    (!user.is_empty() && !kernel.is_empty()).then_some((user, kernel))
}

/// The fields of a little-endian ELF32 or ELF64 file header the checks read, and the file.
struct Header<'a> {
    elf: &'a [u8],
    wide: bool,
    phoff: u64,
    shoff: u64,
    phentsize: u64,
    phnum: u64,
    shentsize: u64,
    shnum: u64,
}

/// A field of a section header read at an offset that depends on the class.
#[derive(Clone, Copy)]
enum SectionField {
    Offset,
    Size,
    Info,
    EntSize,
}

/// The little-endian integer of `len` bytes (at most 8) at `at` in `bytes`, or `None` past the end.
fn read_le(bytes: &[u8], at: u64, len: usize) -> Option<u64> {
    let at = usize::try_from(at).ok()?;
    let field = bytes.get(at..at.checked_add(len)?)?;
    Some(
        field
            .iter()
            .rev()
            .fold(0u64, |v, &b| (v << 8) | u64::from(b)),
    )
}

impl<'a> Header<'a> {
    /// The header of `elf`, or `None` if it is not a little-endian ELF32 or ELF64 whose whole file
    /// header (52 or 64 bytes) is there.
    fn read(elf: &'a [u8]) -> Option<Self> {
        if elf.get(0..4)? != b"\x7fELF" || *elf.get(5)? != 1 {
            return None;
        }
        let wide = match *elf.get(4)? {
            1 => false,
            2 => true,
            _ => return None,
        };
        if elf.len() < if wide { 64 } else { 52 } {
            return None;
        }
        let field = |at: u64, len: usize| read_le(elf, at, len);
        Some(if wide {
            Header {
                elf,
                wide,
                phoff: field(0x20, 8)?,
                shoff: field(0x28, 8)?,
                phentsize: field(0x36, 2)?,
                phnum: field(0x38, 2)?,
                shentsize: field(0x3A, 2)?,
                shnum: field(0x3C, 2)?,
            }
        } else {
            Header {
                elf,
                wide,
                phoff: field(0x1C, 4)?,
                shoff: field(0x20, 4)?,
                phentsize: field(0x2A, 2)?,
                phnum: field(0x2C, 2)?,
                shentsize: field(0x2E, 2)?,
                shnum: field(0x30, 2)?,
            }
        })
    }

    fn u32_at(&self, at: u64) -> Option<u64> {
        read_le(self.elf, at, 4)
    }

    fn u64_at(&self, at: u64) -> Option<u64> {
        read_le(self.elf, at, 8)
    }

    /// A field of the section header at `at`, which must lie whole in the file (the decoder parses
    /// the whole header before it uses one field).
    fn section_field(&self, at: u64, field: SectionField) -> Option<u64> {
        let size: u64 = if self.wide { 64 } else { 40 };
        if at.checked_add(size)? > self.elf.len() as u64 {
            return None;
        }
        let (off32, off64) = match field {
            SectionField::Offset => (16, 24),
            SectionField::Size => (20, 32),
            SectionField::Info => (28, 44),
            SectionField::EntSize => (36, 56),
        };
        if self.wide {
            // `sh_info` is 4 bytes in both classes; the others are 8 in ELF64.
            match field {
                SectionField::Info => self.u32_at(at + off64),
                _ => self.u64_at(at + off64),
            }
        } else {
            self.u32_at(at + off32)
        }
    }

    /// The bytes of the section whose header is at `at`, which must lie in the file.
    fn section_bytes(&self, at: u64) -> Option<&'a [u8]> {
        let offset = usize::try_from(self.section_field(at, SectionField::Offset)?).ok()?;
        let size = usize::try_from(self.section_field(at, SectionField::Size)?).ok()?;
        self.elf.get(offset..offset.checked_add(size)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a test ELF holds besides its header.
    #[derive(Clone)]
    struct Spec {
        wide: bool,
        /// `(p_type, p_vaddr, p_memsz)` of each program header.
        segments: Vec<(u32, u64, u64)>,
        /// A symbol table of this many entries, every `st_name` pointing at `name_at` of a string
        /// table of `strings`; none when `None`.
        symbols: Option<(u64, u32, Vec<u8>)>,
    }

    impl Spec {
        fn sp1(segments: Vec<(u32, u64, u64)>) -> Self {
            Spec {
                wide: true,
                segments,
                symbols: None,
            }
        }

        fn rv32(segments: Vec<(u32, u64, u64)>) -> Self {
            Spec {
                wide: false,
                segments,
                symbols: None,
            }
        }

        fn padded(mut self, count: u64, name_at: u32, strings: Vec<u8>) -> Self {
            self.symbols = Some((count, name_at, strings));
            self
        }

        /// The file: the header, the program headers, the symbols, the strings, then three
        /// section headers (null, `.symtab` linked to 2, `.strtab`), as `mkelf.py` lays them out.
        fn build(&self) -> Vec<u8> {
            let (ehsize, phentsize, shentsize, symsize) = if self.wide {
                (64u64, 56u64, 64u64, 24u64)
            } else {
                (52, 32, 40, 16)
            };
            let mut b = vec![0u8; ehsize as usize];
            b[0..4].copy_from_slice(b"\x7fELF");
            b[4] = if self.wide { 2 } else { 1 };
            b[5] = 1;
            b[6] = 1;
            let phoff = ehsize;
            for &(p_type, vaddr, memsz) in &self.segments {
                let mut p = vec![0u8; phentsize as usize];
                p[0..4].copy_from_slice(&p_type.to_le_bytes());
                if self.wide {
                    p[16..24].copy_from_slice(&vaddr.to_le_bytes());
                    p[40..48].copy_from_slice(&memsz.to_le_bytes());
                } else {
                    p[8..12].copy_from_slice(&(vaddr as u32).to_le_bytes());
                    p[20..24].copy_from_slice(&(memsz as u32).to_le_bytes());
                }
                b.extend_from_slice(&p);
            }
            let put = |b: &mut Vec<u8>, at: usize, v: u64, len: usize| {
                b[at..at + len].copy_from_slice(&v.to_le_bytes()[..len]);
            };
            let word = if self.wide { 8 } else { 4 };
            if self.wide {
                put(&mut b, 0x20, phoff, 8);
                put(&mut b, 0x36, phentsize, 2);
                put(&mut b, 0x38, self.segments.len() as u64, 2);
                put(&mut b, 0x3A, shentsize, 2);
            } else {
                put(&mut b, 0x1C, phoff, 4);
                put(&mut b, 0x2A, phentsize, 2);
                put(&mut b, 0x2C, self.segments.len() as u64, 2);
                put(&mut b, 0x2E, shentsize, 2);
            }
            if let Some((count, name_at, strings)) = &self.symbols {
                let symoff = b.len() as u64;
                for _ in 0..*count {
                    let mut s = vec![0u8; symsize as usize];
                    s[0..4].copy_from_slice(&name_at.to_le_bytes());
                    b.extend_from_slice(&s);
                }
                let stroff = b.len() as u64;
                b.extend_from_slice(strings);
                while !b.len().is_multiple_of(8) {
                    b.push(0);
                }
                let shoff = b.len() as u64;
                // [0] null, [1] .symtab (sh_link 2), [2] .strtab
                b.extend_from_slice(&vec![0u8; shentsize as usize]);
                let section = |kind: u32, offset: u64, size: u64, link: u32, entsize: u64| {
                    let mut s = vec![0u8; shentsize as usize];
                    s[4..8].copy_from_slice(&kind.to_le_bytes());
                    let (o, z, l, e) = if self.wide {
                        (24, 32, 40, 56)
                    } else {
                        (16, 20, 24, 36)
                    };
                    s[o..o + word].copy_from_slice(&offset.to_le_bytes()[..word]);
                    s[z..z + word].copy_from_slice(&size.to_le_bytes()[..word]);
                    s[l..l + 4].copy_from_slice(&link.to_le_bytes());
                    s[e..e + word].copy_from_slice(&entsize.to_le_bytes()[..word]);
                    s
                };
                b.extend_from_slice(&section(2, symoff, count * symsize, 2, symsize));
                b.extend_from_slice(&section(3, stroff, strings.len() as u64, 0, 0));
                if self.wide {
                    put(&mut b, 0x28, shoff, 8);
                    put(&mut b, 0x3C, 3, 2);
                } else {
                    put(&mut b, 0x20, shoff, 4);
                    put(&mut b, 0x30, 3, 2);
                }
            }
            b
        }
    }

    /// One read-execute segment above SP1's stack top, as a guest has.
    fn text() -> Vec<(u32, u64, u64)> {
        vec![(1, 0x7800_1000, 0x1000)]
    }

    /// `len` bytes with no NUL, then one: a single name every padded symbol points at.
    fn one_long_name(len: usize) -> Vec<u8> {
        let mut s = vec![b'A'; len];
        s.push(0);
        s
    }

    /// A risc0 program binary of `user` and `kernel`.
    fn r0bf(user: &[u8], kernel: &[u8]) -> Vec<u8> {
        let header = [1u8, 0, 0, 0, 2, 0, 0, 0, 0, 1];
        let mut b = b"R0BF".to_vec();
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&(header.len() as u32).to_le_bytes());
        b.extend_from_slice(&header);
        b.extend_from_slice(&(user.len() as u32).to_le_bytes());
        b.extend_from_slice(user);
        b.extend_from_slice(kernel);
        b
    }

    /// Symbols enough that, each naming one 1,000-byte string, their lookup reads just over the
    /// bound.
    const OVER: u64 = SP1_MAX_SYMBOL_LOOKUP_BYTES / 1_000 + 1_000;

    /// The report's padded ELF, scaled down: N symbols naming one S-byte string read N x (S + 1)
    /// bytes; over the bound it is refused, and the check itself stops reading at the bound.
    #[test]
    fn a_padded_symbol_table_is_refused_and_an_ordinary_one_is_not() {
        // 1,000 symbols x 1,000 bytes: about 1 MB read, under the bound.
        let small = Spec::sp1(text())
            .padded(1_000, 0, one_long_name(999))
            .build();
        assert_eq!(
            sp1_symbol_lookup_bytes(&small, u64::MAX),
            Some(1_000 * 1_000)
        );
        assert_eq!(sp1_refusal(&small), None);
        // About 270,000 symbols x 1,000 bytes: 270 MB read, from a 6.5 MB file.
        let padded = Spec::sp1(text())
            .padded(OVER, 0, one_long_name(999))
            .build();
        assert!(padded.len() < 7 << 20, "{}", padded.len());
        assert_eq!(
            sp1_symbol_lookup_bytes(&padded, u64::MAX),
            Some(OVER * 1_000)
        );
        let why = sp1_refusal(&padded).expect("refused");
        assert!(
            why.starts_with("invalid ELF: looking up its symbols"),
            "{why}"
        );
        // Counting stops just past the limit.
        let counted = sp1_symbol_lookup_bytes(&padded, 10_000).unwrap();
        assert!(counted > 10_000 && counted <= 11_000, "{counted}");
        // A name with no NUL after it: the rest of the table is read every time.
        let unterminated = Spec::sp1(text()).padded(OVER, 0, vec![b'A'; 1_000]).build();
        assert!(sp1_refusal(&unterminated).is_some());
        // Names that point past the table read nothing.
        let past = Spec::sp1(text())
            .padded(100_000, 5_000, one_long_name(999))
            .build();
        assert_eq!(sp1_symbol_lookup_bytes(&past, u64::MAX), Some(100_000));
        assert_eq!(sp1_refusal(&past), None);
    }

    /// One symbol per name, as a linker writes them: what is read is the string table, once.
    #[test]
    fn an_ordinary_symbol_table_reads_its_names_once() {
        let mut strings = vec![0u8];
        let mut names = Vec::new();
        for i in 0..2_000u32 {
            names.push(strings.len() as u32);
            strings.extend_from_slice(format!("_ZN5guest4func{i}17h0123456789abcdefE").as_bytes());
            strings.push(0);
        }
        let mut elf = Spec::sp1(text()).padded(2_000, 0, strings.clone()).build();
        // Point each symbol at its own name.
        let symoff = 64 + 56;
        for (i, at) in names.iter().enumerate() {
            elf[symoff + i * 24..symoff + i * 24 + 4].copy_from_slice(&at.to_le_bytes());
        }
        assert_eq!(
            sp1_symbol_lookup_bytes(&elf, u64::MAX),
            Some(strings.len() as u64 - 1)
        );
        assert_eq!(sp1_refusal(&elf), None);
    }

    /// The same walk for a 32-bit ELF (16-byte symbols, 40-byte section headers).
    #[test]
    fn a_32_bit_elf_is_read_the_same_way() {
        let small = Spec::rv32(vec![(1, 0x20_0000, 0x1000)])
            .padded(10, 0, one_long_name(99))
            .build();
        assert_eq!(sp1_symbol_lookup_bytes(&small, u64::MAX), Some(1_000));
        let padded = Spec::rv32(vec![(1, 0x20_0000, 0x1000)])
            .padded(OVER, 0, one_long_name(999))
            .build();
        assert!(sp1_refusal(&padded).is_some());
    }

    /// No section headers, or no symbol table: nothing is looked up.
    #[test]
    fn an_elf_without_symbols_reads_nothing() {
        let bare = Spec::sp1(text()).build();
        assert_eq!(sp1_symbol_lookup_bytes(&bare, u64::MAX), Some(0));
        assert_eq!(sp1_refusal(&bare), None);
        let mut no_symtab = Spec::sp1(text()).padded(10, 0, one_long_name(9)).build();
        // Make the .symtab a PROGBITS section.
        let shoff = u64::from_le_bytes(no_symtab[0x28..0x30].try_into().unwrap()) as usize;
        no_symtab[shoff + 64 + 4] = 1;
        assert_eq!(sp1_symbol_lookup_bytes(&no_symtab, u64::MAX), Some(0));
    }

    /// Tables the decoder cannot read are refused (the decoder refuses them too), and nothing
    /// panics on a truncated or crafted header.
    #[test]
    fn unreadable_section_headers_are_refused() {
        let good = Spec::sp1(text()).padded(10, 0, one_long_name(9)).build();
        let shoff = u64::from_le_bytes(good[0x28..0x30].try_into().unwrap()) as usize;
        let symtab = shoff + 64;
        let edit = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut e = good.clone();
            f(&mut e);
            e
        };
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("table past the end", edit(&|e| e.truncate(e.len() - 1))),
            (
                "e_shoff past the end",
                edit(&|e| e[0x28..0x30].copy_from_slice(&u64::MAX.to_le_bytes())),
            ),
            (
                "e_shentsize not 64",
                edit(&|e| e[0x3A..0x3C].copy_from_slice(&40u16.to_le_bytes())),
            ),
            (
                "sh_link past the table",
                edit(&|e| e[symtab + 40..symtab + 44].copy_from_slice(&3u32.to_le_bytes())),
            ),
            (
                "symbol size not 24",
                edit(&|e| e[symtab + 56..symtab + 64].copy_from_slice(&16u64.to_le_bytes())),
            ),
            (
                "symbols past the end",
                edit(&|e| e[symtab + 32..symtab + 40].copy_from_slice(&(1u64 << 40).to_le_bytes())),
            ),
            (
                "e_shnum 0 and no first header",
                edit(&|e| {
                    e[0x3C..0x3E].copy_from_slice(&0u16.to_le_bytes());
                    let end = e.len() as u64;
                    e[0x28..0x30].copy_from_slice(&(end - 8).to_le_bytes());
                }),
            ),
        ];
        for (what, elf) in cases {
            assert_eq!(sp1_symbol_lookup_bytes(&elf, u64::MAX), None, "{what}");
            let why = sp1_refusal(&elf).expect(what);
            assert!(why.starts_with("invalid ELF: "), "{what}: {why}");
        }
        for len in 0..good.len() {
            let _ = sp1_refusal(&good[..len]);
            let _ = risc0_refusal(&r0bf(&good[..len], &good));
        }
        assert!(sp1_refusal(b"").is_some());
        assert!(sp1_refusal(b"\x7fELF").is_some());
    }

    /// Segments that overlap are refused for either zkVM; segments that only touch, are out of
    /// order, or map nothing are not.
    #[test]
    fn overlapping_loadable_segments_are_refused() {
        let elf = |s: Vec<(u32, u64, u64)>| Spec::sp1(s).build();
        assert_eq!(sp1_refusal(&elf(text())), None);
        let touching = elf(vec![(1, 0x7800_0000, 0x1000), (1, 0x7800_1000, 0x1000)]);
        assert_eq!(sp1_refusal(&touching), None);
        let out_of_order = elf(vec![(1, 0x7800_2000, 0x1000), (1, 0x7800_0000, 0x1000)]);
        assert_eq!(sp1_refusal(&out_of_order), None);
        let empty_inside = elf(vec![(1, 0x7800_0000, 0x2000), (1, 0x7800_1000, 0)]);
        assert_eq!(sp1_refusal(&empty_inside), None);
        // Only PT_LOAD counts.
        let note = elf(vec![(1, 0x7800_0000, 0x2000), (4, 0x7800_1000, 0x10)]);
        assert_eq!(sp1_refusal(&note), None);
        let overlap = elf(vec![(1, 0x7800_0000, 0x2000), (1, 0x7800_1ffc, 0x10)]);
        let why = sp1_refusal(&overlap).expect("refused");
        assert!(why.contains("loadable segments overlap"), "{why}");
        // Inside one that ends before another that does not overlap it: still found.
        let nested = elf(vec![
            (1, 0x7800_0000, 0x10_0000),
            (1, 0x7800_1000, 0x10),
            (1, 0x7800_2000, 0x10),
        ]);
        assert!(sp1_refusal(&nested).is_some());
        // 256 segments over one range: the report's risc0 lever.
        let same = vec![(1u32, 0x20_0000u64, 0x400_0000u64); 256];
        let user = Spec::rv32(same).build();
        let kernel = Spec::rv32(vec![(1, 0xC000_0000, 0x1000)]).build();
        let why = risc0_refusal(&r0bf(&user, &kernel)).expect("refused");
        assert!(
            why.contains("its user ELF's loadable segments overlap"),
            "{why}"
        );
        let why = risc0_refusal(&r0bf(&kernel, &user)).expect("refused");
        assert!(why.contains("its kernel ELF's"), "{why}");
        // The 2^64 wrap is refused as unreadable.
        let wrap = elf(vec![(1, u64::MAX - 0x10, 0x100)]);
        assert!(sp1_refusal(&wrap).is_some());
    }

    /// A risc0 program's user and kernel ELF each map a segment at the same address: that is not
    /// an overlap (each is decoded on its own).
    #[test]
    fn a_risc0_program_binary_is_checked_one_elf_at_a_time() {
        let user = Spec::rv32(vec![(1, 0x1_0000, 0x114), (1, 0x20_0800, 0x9000)]).build();
        let kernel = Spec::rv32(vec![(1, 0x1_0000, 0x114), (1, 0xC000_0000, 0x2ce4)]).build();
        let program = r0bf(&user, &kernel);
        assert_eq!(risc0_refusal(&program), None);
        assert_eq!(refusal(&program), None);
        for bad in [
            b"R0BF".to_vec(),
            r0bf(&user, &[]),
            r0bf(&[], &kernel),
            program[..program.len() - kernel.len() - 1].to_vec(),
            {
                let mut v = program.clone();
                v[4] = 2; // format version 2
                v
            },
        ] {
            let why = risc0_refusal(&bad).expect("refused");
            assert!(why.starts_with("invalid program binary"), "{why}");
        }
    }

    /// More program headers than either decoder takes are refused before they are read;
    /// `PN_XNUM` takes the count from the first section header, as the decoders do.
    #[test]
    fn too_many_program_headers_are_refused() {
        let many = Spec::sp1(vec![(4, 0, 0); 257]).build();
        let why = sp1_refusal(&many).expect("refused");
        assert!(why.contains("257 program headers"), "{why}");
        assert_eq!(sp1_refusal(&Spec::sp1(vec![(4, 0, 0); 256]).build()), None);
        let mut xnum = Spec::sp1(text()).padded(1, 0, one_long_name(9)).build();
        xnum[0x38..0x3A].copy_from_slice(&0xFFFFu16.to_le_bytes());
        let shoff = u64::from_le_bytes(xnum[0x28..0x30].try_into().unwrap()) as usize;
        xnum[shoff + 44..shoff + 48].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(sp1_refusal(&xnum), None);
        xnum[shoff + 44..shoff + 48].copy_from_slice(&100_000u32.to_le_bytes());
        assert!(sp1_refusal(&xnum).is_some());
    }

    /// The miner's check goes by the format: `R0BF` to risc0's rules, an ELF to SP1's, anything else
    /// to the worker's decoder.
    #[test]
    fn the_miners_check_goes_by_the_format() {
        let padded = Spec::sp1(text())
            .padded(OVER, 0, one_long_name(999))
            .build();
        assert!(refusal(&padded).is_some());
        let overlapping = Spec::rv32(vec![(1, 0x20_0000, 0x100); 2]).build();
        let kernel = Spec::rv32(vec![(1, 0xC000_0000, 0x100)]).build();
        assert!(refusal(&r0bf(&overlapping, &kernel)).is_some());
        assert_eq!(refusal(b"\0asm\x01\0\0\0"), None);
        assert_eq!(refusal(b""), None);
    }

    /// The guests a build embeds, where the build kit names them (`ZKMINER_SP1_GUESTS_DIR`,
    /// `ZKMINER_RISC0_GUESTS_DIR`): each passes, its symbol lookup reading under a thousandth of the
    /// bound. The workers' own tests hold their embedded guests to the same.
    #[test]
    fn the_prebuilt_guests_pass_with_a_wide_margin() {
        for var in ["ZKMINER_SP1_GUESTS_DIR", "ZKMINER_RISC0_GUESTS_DIR"] {
            let Some(dir) = std::env::var_os(var) else {
                eprintln!("{var} is not set: no prebuilt guests to check");
                continue;
            };
            let mut checked = 0;
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                let bytes = std::fs::read(&path).unwrap();
                if !(bytes.starts_with(b"R0BF") || bytes.starts_with(b"\x7fELF")) {
                    continue;
                }
                assert_eq!(refusal(&bytes), None, "{}", path.display());
                if bytes.starts_with(b"\x7fELF") {
                    let read = sp1_symbol_lookup_bytes(&bytes, u64::MAX).unwrap();
                    assert!(
                        read < SP1_MAX_SYMBOL_LOOKUP_BYTES / 1_000,
                        "{}: {read}",
                        path.display()
                    );
                }
                checked += 1;
            }
            assert!(checked > 0, "{var}: no guests in {}", dir.to_string_lossy());
        }
    }
}
