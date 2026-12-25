//! Which machine this is, for the job journal (`journal::JobJournal::machine`).
//!
//! A journal copied to another machine (a cloned virtual machine or disk, a home copied to another
//! PC) holds the locks of the miner it came from, which may still be running: the copy must not
//! take up locks the journal does not record, for they are that miner's. A snapshot of this same
//! machine restored is not a copy: the locks claimed after the snapshot are this miner's own and
//! must be driven. The firmware's system UUID tells the two apart on Windows (a restore keeps it, a
//! clone gets another); `/etc/machine-id` on Linux. Elsewhere, or where it cannot be read, nothing is
//! known (`None`) and the journal carries no stamp.

/// This machine's identity: `smbios:<uuid>` on Windows, `machine-id:<id>` on Linux; `None` where it
/// cannot be read. Read once.
pub(crate) fn this_machine() -> Option<String> {
    static ID: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    ID.get_or_init(read).clone()
}

#[cfg(windows)]
fn read() -> Option<String> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemFirmwareTable(provider: u32, id: u32, buf: *mut u8, size: u32) -> u32;
    }
    // 'RSMB': the raw SMBIOS tables.
    const RSMB: u32 = u32::from_be_bytes(*b"RSMB");
    // SAFETY: a null buffer of size 0 asks for the size.
    let size = unsafe { GetSystemFirmwareTable(RSMB, 0, std::ptr::null_mut(), 0) };
    if size == 0 || size > 1 << 20 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    // SAFETY: `buf` holds `size` bytes, as passed.
    let got = unsafe { GetSystemFirmwareTable(RSMB, 0, buf.as_mut_ptr(), size) };
    if got == 0 || got > size {
        return None;
    }
    buf.truncate(got as usize);
    system_uuid(&buf).map(|u| format!("smbios:{u}"))
}

#[cfg(target_os = "linux")]
fn read() -> Option<String> {
    ["/etc/machine-id", "/var/lib/dbus/machine-id"]
        .iter()
        .find_map(|p| std::fs::read_to_string(p).ok().and_then(|t| machine_id(&t)))
        .map(|id| format!("machine-id:{id}"))
}

#[cfg(not(any(windows, target_os = "linux")))]
fn read() -> Option<String> {
    None
}

/// The contents of a `machine-id` file, if it holds one (32 hex digits).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn machine_id(text: &str) -> Option<String> {
    let t = text.trim();
    (t.len() == 32 && t.bytes().all(|b| b.is_ascii_hexdigit()) && t.bytes().any(|b| b != b'0'))
        .then(|| t.to_ascii_lowercase())
}

/// The system UUID (SMBIOS type 1) in `raw`, a `RawSMBIOSData` as `GetSystemFirmwareTable('RSMB')`
/// returns it (an 8-byte header, then the tables), as 32 hex digits in table order. `None` when
/// there is no type-1 table, or its UUID is unset (all zeros or all ones).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn system_uuid(raw: &[u8]) -> Option<String> {
    let len = u32::from_le_bytes(raw.get(4..8)?.try_into().ok()?) as usize;
    let tables = raw.get(8..8usize.checked_add(len)?)?;
    let mut at = 0usize;
    while at + 4 <= tables.len() {
        let kind = tables[at];
        let formatted = tables[at + 1] as usize;
        if formatted < 4 {
            return None;
        }
        if kind == 1 && formatted >= 0x18 {
            let uuid = tables.get(at + 8..at + 24)?;
            if uuid.iter().all(|b| *b == 0) || uuid.iter().all(|b| *b == 0xff) {
                return None;
            }
            return Some(uuid.iter().map(|b| format!("{b:02x}")).collect());
        }
        if kind == 127 {
            return None;
        }
        // The strings after the formatted part end with two zero bytes.
        let mut next = at.checked_add(formatted)?;
        loop {
            let pair = tables.get(next..next + 2)?;
            if pair == [0, 0] {
                next += 2;
                break;
            }
            next += 1;
        }
        at = next;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A table of type 0 (with strings), then type 1 with a UUID.
    fn raw(uuid: [u8; 16]) -> Vec<u8> {
        let mut t = vec![0u8, 4, 0, 0];
        t.extend_from_slice(b"vendor\0\0");
        let mut one = vec![1u8, 0x1b, 1, 0, 1, 2, 3, 0];
        one.extend_from_slice(&uuid);
        one.extend_from_slice(&[6, 0, 0]);
        t.extend_from_slice(&one);
        t.extend_from_slice(b"maker\0product\0\0");
        t.extend_from_slice(&[127, 4, 2, 0, 0, 0]);
        let mut r = vec![0u8, 3, 4, 0];
        r.extend_from_slice(&(t.len() as u32).to_le_bytes());
        r.extend_from_slice(&t);
        r
    }

    #[test]
    fn the_system_uuid_is_read_from_the_smbios_tables() {
        let u = [0x11u8; 16];
        assert_eq!(system_uuid(&raw(u)).as_deref(), Some(&"11".repeat(16)[..]));
        assert_eq!(system_uuid(&raw([0; 16])), None, "unset");
        assert_eq!(system_uuid(&raw([0xff; 16])), None, "unset");
        assert_eq!(
            system_uuid(&[0, 3, 4, 0, 200, 0, 0, 0, 1, 2]),
            None,
            "cut short"
        );
        assert_eq!(system_uuid(&[]), None);
        assert_ne!(
            system_uuid(&raw([0x22; 16])),
            system_uuid(&raw([0x11; 16])),
            "a clone gets another UUID"
        );
    }

    #[test]
    fn a_machine_id_file_holds_32_hex_digits() {
        assert_eq!(
            machine_id("0123456789ABCDEF0123456789abcdef\n").as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert_eq!(machine_id("uninitialized\n"), None);
        assert_eq!(machine_id(&"0".repeat(32)), None);
        assert_eq!(machine_id(""), None);
    }

    /// On this machine it reads something on Windows and Linux, and the same thing twice.
    #[test]
    fn this_machine_is_read_once_and_stays_the_same() {
        assert_eq!(this_machine(), this_machine());
        #[cfg(windows)]
        assert!(this_machine().is_some_and(|m| m.starts_with("smbios:")));
    }
}
