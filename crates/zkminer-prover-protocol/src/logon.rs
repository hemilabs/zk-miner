//! Windows: a group SID of the miner's that its Low workers hold deny-only, which tells the miner
//! from them where a label cannot.
//!
//! The miner and its GPU workers share a user SID, and a DACL cannot tell them apart; only the
//! label can, and an object created for a process that is Low from its first instruction (an
//! AppContainer process) cannot be given a Medium label at creation without a privilege the miner
//! does not hold. So the workers are started with one group of the miner's token made deny-only
//! ([`worker_token`]): it then matches no allow entry of theirs. A descriptor granting that
//! SID (and not the user) gives the miner, and processes it starts in an AppContainer, what it
//! grants, and a Low worker nothing ([`marker_sid`]).
//!
//! The group is one hardly any object grants anything to, so the workers lose nothing they use:
//! the first of [`MARKERS`] the token holds enabled. Not the session's logon SID: the window
//! station and desktop are granted to it, and a worker without it fails to start
//! (`STATUS_DLL_INIT_FAILED`, `user32` cannot attach to the desktop).
//!
//! Every local logon holds these groups, other users' included, so the marker is never granted on
//! its own: [`marker_ace`] grants it only to a token that is also this user's (a conditional entry,
//! `Member_of` this user's SID). Another account of the PC holds the marker but not the user, and
//! gets nothing.

use std::ffi::c_void;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

type Handle = *mut c_void;

const TOKEN_ASSIGN_PRIMARY: u32 = 0x0001;
const TOKEN_DUPLICATE: u32 = 0x0002;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_ADJUST_DEFAULT: u32 = 0x0080;
const TOKEN_ADJUST_SESSIONID: u32 = 0x0100;
const TOKEN_USER: u32 = 1;
const TOKEN_GROUPS: u32 = 2;
const TOKEN_OWNER: u32 = 4;
const TOKEN_DEFAULT_DACL: u32 = 6;
const TOKEN_APP_CONTAINER_SID: u32 = 31;
/// `SE_GROUP_ENABLED`, `SE_GROUP_USE_FOR_DENY_ONLY`.
const ENABLED: u32 = 0x0000_0004;
const DENY_ONLY: u32 = 0x0000_0010;

/// The groups a marker is taken from, in order: `This Organization`, the authentication package's
/// (`NTLM Authentication`, `Cloud Account Authentication`, ...: `S-1-5-64-*`), `LOCAL`, `Local
/// account`. Each is in the token of a local logon, and hardly ever named by an allow entry.
pub const MARKERS: &[&str] = &["S-1-5-15", "S-1-5-64-", "S-1-2-0", "S-1-5-113"];

/// The local groups UAC makes deny-only in an administrator's token that is not elevated ("How User
/// Account Control works"), and `Local account and member of Administrators group`, which that
/// token holds deny-only too.
const UAC_FILTERED: &[&str] = &[
    "S-1-5-32-544", // Administrators
    "S-1-5-32-547", // Power Users
    "S-1-5-32-548", // Account Operators
    "S-1-5-32-549", // Server Operators
    "S-1-5-32-550", // Print Operators
    "S-1-5-32-551", // Backup Operators
    "S-1-5-32-554", // Pre-Windows 2000 Compatible Access
    "S-1-5-32-556", // Network Configuration Operators
    "S-1-5-32-569", // Cryptographic Operators
    "S-1-5-114",    // Local account and member of Administrators group
];

/// The same for a domain's groups, by RID: Enterprise Read-only Domain Controllers, Domain Admins,
/// Domain Controllers, Cert Publishers, Schema Admins, Enterprise Admins, Group Policy Creator
/// Owners, Read-only Domain Controllers, RAS and IAS Servers.
const UAC_FILTERED_DOMAIN_RIDS: &[u32] = &[498, 512, 516, 517, 518, 519, 520, 521, 553];

/// Whether `sid` (a string SID) is a group UAC takes from an administrator's console that is not
/// elevated ([`UAC_FILTERED`], [`UAC_FILTERED_DOMAIN_RIDS`]): an elevated token, or an
/// administrator's service logon (which UAC never filters), holds them enabled.
pub fn is_uac_filtered(sid: &str) -> bool {
    UAC_FILTERED.contains(&sid)
        || sid.strip_prefix("S-1-5-21-").is_some_and(|rest| {
            // A domain's SID has three sub-authorities, then the RID.
            let parts: Vec<&str> = rest.split('-').collect();
            parts.len() == 4
                && parts[3]
                    .parse::<u32>()
                    .is_ok_and(|rid| UAC_FILTERED_DOMAIN_RIDS.contains(&rid))
        })
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SidAndAttributes {
    sid: *mut c_void,
    attributes: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> Handle;
    fn LocalFree(mem: *mut c_void) -> *mut c_void;
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
    fn GetTokenInformation(
        token: Handle,
        class: u32,
        info: *mut c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
    fn SetTokenInformation(token: Handle, class: u32, info: *const c_void, length: u32) -> i32;
    fn ConvertSidToStringSidW(sid: *mut c_void, string: *mut *mut u16) -> i32;
    fn CreateRestrictedToken(
        existing: Handle,
        flags: u32,
        disable_count: u32,
        disable: *const SidAndAttributes,
        delete_count: u32,
        delete: *const c_void,
        restrict_count: u32,
        restrict: *const SidAndAttributes,
        new: *mut Handle,
    ) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
    fn GetSecurityDescriptorDacl(
        descriptor: *mut c_void,
        present: *mut i32,
        dacl: *mut *mut c_void,
        defaulted: *mut i32,
    ) -> i32;
}

fn own_token(access: u32) -> io::Result<OwnedHandle> {
    let mut token = std::ptr::null_mut();
    // SAFETY: the current process's pseudo-handle; the token is owned at once.
    if unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just opened.
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

/// `class` of `token`, in a buffer of 8-byte words (aligned for the structures read from it).
fn token_information(token: &OwnedHandle, class: u32) -> io::Result<Vec<u64>> {
    let mut needed = 0u32;
    // SAFETY: a size query.
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            class,
            std::ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    let mut buf = vec![0u64; (needed as usize).div_ceil(8).max(1)];
    // SAFETY: a buffer of the size asked for.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            class,
            buf.as_mut_ptr().cast(),
            (buf.len() * 8) as u32,
            &mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(buf)
}

/// The entries of `groups` (a `TOKEN_GROUPS` buffer), pointing into it.
fn group_entries(groups: &[u64]) -> Vec<SidAndAttributes> {
    // SAFETY: TOKEN_GROUPS: a u32 count, then (aligned) that many SID_AND_ATTRIBUTES.
    unsafe {
        let base = groups.as_ptr().cast::<u8>();
        let count = *(base as *const u32) as usize;
        let entries = base.add(std::mem::size_of::<usize>()) as *const SidAndAttributes;
        (0..count).map(|i| *entries.add(i)).collect()
    }
}

/// Whether a group with `attributes` counts: enabled, and not for deny only.
fn is_enabled(attributes: u32) -> bool {
    attributes & ENABLED != 0 && attributes & DENY_ONLY == 0
}

/// The marker's entry in `groups` (a `TOKEN_GROUPS` buffer), pointing into it, and its string.
fn find_marker(groups: &[u64]) -> io::Result<(SidAndAttributes, String)> {
    let named: Vec<(SidAndAttributes, String)> = group_entries(groups)
        .into_iter()
        .filter(|g| is_enabled(g.attributes))
        .filter_map(|g| Some((g, sid_string(g.sid).ok()?)))
        .collect();
    MARKERS
        .iter()
        .find_map(|m| {
            named
                .iter()
                .find(|(_, s)| {
                    if m.ends_with('-') {
                        s.starts_with(m)
                    } else {
                        s == m
                    }
                })
                .map(|(g, s)| (*g, s.clone()))
        })
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "none of the marker groups is enabled in this process's token",
            )
        })
}

fn sid_string(sid: *mut c_void) -> io::Result<String> {
    let mut text: *mut u16 = std::ptr::null_mut();
    // SAFETY: a valid SID; the string is freed below.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a NUL-terminated string from the call above, freed once read.
    unsafe {
        let mut n = 0;
        while *text.add(n) != 0 {
            n += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(text, n));
        LocalFree(text.cast());
        Ok(s)
    }
}

/// The attributes `sid` (a string SID) has among the groups of `process`'s token (a handle with
/// `PROCESS_QUERY_LIMITED_INFORMATION`), `None` if it is not one: for checks and tests.
pub fn group_attributes(
    process: std::os::windows::io::BorrowedHandle<'_>,
    sid: &str,
) -> io::Result<Option<u32>> {
    let mut token = std::ptr::null_mut();
    // SAFETY: a live process handle; the token is owned at once.
    if unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just opened.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let groups = token_information(&token, TOKEN_GROUPS)?;
    // SAFETY: TOKEN_GROUPS: a u32 count, then (aligned) that many SID_AND_ATTRIBUTES.
    let entries: Vec<SidAndAttributes> = unsafe {
        let base = groups.as_ptr().cast::<u8>();
        let count = *(base as *const u32) as usize;
        let entries = base.add(std::mem::size_of::<usize>()) as *const SidAndAttributes;
        (0..count).map(|i| *entries.add(i)).collect()
    };
    Ok(entries
        .into_iter()
        .find(|g| sid_string(g.sid).is_ok_and(|s| s == sid))
        .map(|g| g.attributes))
}

/// The groups UAC filters ([`is_uac_filtered`]) that are enabled in `process`'s token (a handle
/// with `PROCESS_QUERY_LIMITED_INFORMATION`), as strings: none in a worker's.
pub fn enabled_uac_filtered(
    process: std::os::windows::io::BorrowedHandle<'_>,
) -> io::Result<Vec<String>> {
    let mut token = std::ptr::null_mut();
    // SAFETY: a live process handle; the token is owned at once.
    if unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just opened.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let groups = token_information(&token, TOKEN_GROUPS)?;
    Ok(group_entries(&groups)
        .into_iter()
        .filter(|g| is_enabled(g.attributes))
        .filter_map(|g| sid_string(g.sid).ok())
        .filter(|s| is_uac_filtered(s))
        .collect())
}

/// This process's AppContainer SID (`None` outside one) and its capability SIDs, as strings: for
/// the sandbox's self-test.
pub fn own_container() -> io::Result<(Option<String>, Vec<String>)> {
    const TOKEN_CAPABILITIES: u32 = 30;
    let token = own_token(TOKEN_QUERY)?;
    let package = token_information(&token, TOKEN_APP_CONTAINER_SID)?;
    // SAFETY: TOKEN_APPCONTAINER_INFORMATION: one PSID, null outside an AppContainer.
    let package_sid = unsafe { *(package.as_ptr() as *const *mut c_void) };
    let package = if package_sid.is_null() {
        None
    } else {
        Some(sid_string(package_sid)?)
    };
    let caps = token_information(&token, TOKEN_CAPABILITIES)?;
    // SAFETY: TOKEN_GROUPS layout: a u32 count, then (aligned) that many SID_AND_ATTRIBUTES.
    let entries: Vec<SidAndAttributes> = unsafe {
        let base = caps.as_ptr().cast::<u8>();
        let count = *(base as *const u32) as usize;
        let entries = base.add(std::mem::size_of::<usize>()) as *const SidAndAttributes;
        (0..count).map(|i| *entries.add(i)).collect()
    };
    let caps = entries
        .into_iter()
        .filter_map(|g| sid_string(g.sid).ok())
        .collect();
    Ok((package, caps))
}

/// This process's marker SID ([`MARKERS`]), as a string.
pub fn marker_sid() -> io::Result<String> {
    let token = own_token(TOKEN_QUERY)?;
    let groups = token_information(&token, TOKEN_GROUPS)?;
    Ok(find_marker(&groups)?.1)
}

/// The user SID of `token`, as a string.
fn user_sid_of(token: &OwnedHandle) -> io::Result<String> {
    let user = token_information(token, TOKEN_USER)?;
    // SAFETY: TOKEN_USER: one SID_AND_ATTRIBUTES, pointing into the buffer.
    let entry = unsafe { *(user.as_ptr() as *const SidAndAttributes) };
    sid_string(entry.sid)
}

/// This process's user SID, as a string.
pub fn own_user_sid() -> io::Result<String> {
    user_sid_of(&own_token(TOKEN_QUERY)?)
}

/// The SDDL entry granting `rights` to the marker: a conditional one, for a token that is also this
/// user's (`user`). The marker groups are in every local logon's token, so on its own the entry
/// would grant `rights` to every other account of the PC as well; a Low worker of this user holds
/// the marker deny-only, which no allow entry matches.
pub fn marker_ace(rights: &str, marker: &str, user: &str) -> String {
    format!("(XA;;{rights};;;{marker};(Member_of {{SID({user})}}))")
}

/// [`marker_ace`] for this process: its marker and its user.
pub fn own_marker_ace(rights: &str) -> io::Result<String> {
    let token = own_token(TOKEN_QUERY)?;
    let groups = token_information(&token, TOKEN_GROUPS)?;
    Ok(marker_ace(
        rights,
        &find_marker(&groups)?.1,
        &user_sid_of(&token)?,
    ))
}

/// A primary token for a GPU worker (for `CreateProcessAsUserW`, which takes a restricted copy of
/// the caller's own token without any privilege): this process's, with the marker SID deny-only (it
/// then matches no allow entry) unless `keep_marker`, and every group UAC takes from an
/// administrator's console that is not elevated deny-only as well ([`is_uac_filtered`]): a worker
/// of an elevated miner, or of an administrator's service logon, is no administrator. Such a token's
/// default owner and DACL name Administrators; they are made the user's (and SYSTEM's), as in a
/// console that is not elevated. Read back: a token that still holds one of those groups enabled is
/// an error, so no worker starts with it. `None` with `keep_marker` when none is enabled: this
/// process's own token serves.
pub fn worker_token(keep_marker: bool) -> io::Result<Option<OwnedHandle>> {
    let token = own_token(
        TOKEN_DUPLICATE
            | TOKEN_QUERY
            | TOKEN_ASSIGN_PRIMARY
            | TOKEN_ADJUST_DEFAULT
            | TOKEN_ADJUST_SESSIONID,
    )?;
    let groups = token_information(&token, TOKEN_GROUPS)?;
    let filtered: Vec<SidAndAttributes> = group_entries(&groups)
        .into_iter()
        .filter(|g| sid_string(g.sid).is_ok_and(|s| is_uac_filtered(&s)))
        .collect();
    let elevated = filtered.iter().any(|g| is_enabled(g.attributes));
    // Those it holds for deny only already, it keeps so (measured); disabling them changes nothing.
    let mut disable: Vec<SidAndAttributes> = filtered
        .iter()
        .map(|g| SidAndAttributes {
            sid: g.sid,
            attributes: 0,
        })
        .collect();
    if !keep_marker {
        let (marker, _) = find_marker(&groups)?;
        disable.push(SidAndAttributes {
            sid: marker.sid,
            attributes: 0,
        });
    } else if !elevated {
        return Ok(None);
    }
    let mut restricted = std::ptr::null_mut();
    // SAFETY: a token with TOKEN_DUPLICATE; `disable` points into `groups`, alive for the call.
    if unsafe {
        CreateRestrictedToken(
            token.as_raw_handle(),
            0,
            disable.len() as u32,
            disable.as_ptr(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
            &mut restricted,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just created, with the access of `token` (TOKEN_ADJUST_DEFAULT among it).
    let restricted = unsafe { OwnedHandle::from_raw_handle(restricted) };
    if elevated {
        owned_by_user(&restricted)?;
    }
    let left = token_information(&restricted, TOKEN_GROUPS)?;
    if let Some(still) = group_entries(&left)
        .into_iter()
        .filter(|g| is_enabled(g.attributes))
        .filter_map(|g| sid_string(g.sid).ok())
        .find(|s| is_uac_filtered(s))
    {
        return Err(io::Error::other(format!(
            "the group {still} is still enabled in a worker's token"
        )));
    }
    Ok(Some(restricted))
}

/// [`worker_token`] with the marker deny-only.
pub fn token_without_marker() -> io::Result<OwnedHandle> {
    worker_token(false)?.ok_or_else(|| io::Error::other("no worker token was made"))
}

/// `token`'s default owner made its user, and its default DACL its user's and SYSTEM's: what a
/// token of a console that is not elevated has, less Administrators (deny-only in a worker's).
fn owned_by_user(token: &OwnedHandle) -> io::Result<()> {
    let user = token_information(token, TOKEN_USER)?;
    // SAFETY: TOKEN_USER: one SID_AND_ATTRIBUTES, pointing into the buffer.
    let user_sid = unsafe { (*(user.as_ptr() as *const SidAndAttributes)).sid };
    // SAFETY: TOKEN_OWNER is one PSID, the user's (always assignable as an owner), alive for the
    // call.
    if unsafe {
        SetTokenInformation(
            token.as_raw_handle(),
            TOKEN_OWNER,
            (&user_sid as *const *mut c_void).cast(),
            std::mem::size_of::<*mut c_void>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    set_default_dacl(
        token,
        &format!("D:(A;;GA;;;{})(A;;GA;;;SY)", sid_string(user_sid)?),
    )
}

/// Make the DACL of `sddl` `token`'s default DACL.
fn set_default_dacl(token: &OwnedHandle, sddl: &str) -> io::Result<()> {
    let text: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
    let mut sd = std::ptr::null_mut();
    // SAFETY: a NUL-terminated string; the descriptor is freed below.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            1,
            &mut sd,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let (mut present, mut defaulted) = (0i32, 0i32);
    let mut dacl = std::ptr::null_mut();
    // SAFETY: a valid descriptor; the DACL points into it, alive until it is freed below.
    let ok = unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) } != 0
        && present != 0
        // SAFETY: TOKEN_DEFAULT_DACL is one pointer to the ACL.
        && unsafe {
            SetTokenInformation(token.as_raw_handle(), TOKEN_DEFAULT_DACL, (&dacl as *const *mut c_void).cast(), std::mem::size_of::<*mut c_void>() as u32)
        } != 0;
    let err = (!ok).then(io::Error::last_os_error);
    // SAFETY: from ConvertStringSecurityDescriptorToSecurityDescriptorW.
    unsafe { LocalFree(sd) };
    err.map_or(Ok(()), Err)
}

/// In a process of an AppContainer: every object it creates from now on (its threads, the loader's
/// workers among them, which never run the thread-attach hook) gets a DACL granting SYSTEM, the
/// marker SID and its package SID every right, and its owner (this user) only to wait: nothing to
/// a Low worker of the user (its marker is deny-only), from the object's creation on.
/// Outside an AppContainer it does nothing (`Ok(false)`).
pub fn narrow_default_dacl() -> io::Result<bool> {
    narrow_token(&own_token(TOKEN_QUERY | TOKEN_ADJUST_DEFAULT)?)
}

/// [`narrow_default_dacl`] for another process (a sandboxed one the miner just created, still
/// suspended, by the handle `CreateProcess` gave it): from before its first instruction, so the
/// threads its loader starts before its `main` are closed too.
pub fn narrow_default_dacl_of(
    process: std::os::windows::io::BorrowedHandle<'_>,
) -> io::Result<bool> {
    let mut token = std::ptr::null_mut();
    // SAFETY: a live process handle; the token is owned at once.
    if unsafe {
        OpenProcessToken(
            process.as_raw_handle(),
            TOKEN_QUERY | TOKEN_ADJUST_DEFAULT,
            &mut token,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just opened.
    narrow_token(&unsafe { OwnedHandle::from_raw_handle(token) })
}

fn narrow_token(token: &OwnedHandle) -> io::Result<bool> {
    let package = token_information(token, TOKEN_APP_CONTAINER_SID)?;
    // SAFETY: TOKEN_APPCONTAINER_INFORMATION: one PSID, null outside an AppContainer.
    let package_sid = unsafe { *(package.as_ptr() as *const *mut c_void) };
    if package_sid.is_null() {
        return Ok(false);
    }
    let groups = token_information(token, TOKEN_GROUPS)?;
    let sddl = format!(
        "D:(A;;GA;;;SY){}(A;;GA;;;{})(A;;0x100000;;;OW)",
        marker_ace("GA", &find_marker(&groups)?.1, &user_sid_of(token)?),
        sid_string(package_sid)?
    );
    set_default_dacl(token, &sddl).map(|()| true)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The groups UAC filters, local by SID and a domain's by RID; no other group.
    #[test]
    fn the_groups_uac_filters_are_known() {
        for sid in [
            "S-1-5-32-544",
            "S-1-5-32-551",
            "S-1-5-114",
            "S-1-5-21-1004336348-1177238915-682003330-512",
            "S-1-5-21-1-2-3-519",
            "S-1-5-21-1-2-3-498",
        ] {
            assert!(is_uac_filtered(sid), "{sid}");
        }
        for sid in [
            "S-1-5-32-545",
            "S-1-5-32-559",
            "S-1-5-113",
            "S-1-5-11",
            "S-1-5-21-1-2-3-1001",
            "S-1-5-21-1-2-3-513",
            "S-1-5-21-1-2-512",
            "S-1-5-21-1-2-3-4-512",
            "S-1-16-12288",
        ] {
            assert!(!is_uac_filtered(sid), "{sid}");
        }
    }

    /// A worker's token holds no group UAC filters enabled and the marker deny-only; with the marker
    /// kept and no such group enabled (as here, a console that is not elevated), this process's own
    /// token serves.
    #[test]
    fn a_worker_token_holds_no_administrators_group_enabled() {
        let token = worker_token(false).unwrap().expect("a worker token");
        let groups = token_information(&token, TOKEN_GROUPS).unwrap();
        let marker = marker_sid().unwrap();
        for g in group_entries(&groups) {
            let sid = sid_string(g.sid).unwrap();
            if is_uac_filtered(&sid) || sid == marker {
                assert!(!is_enabled(g.attributes), "{sid}: {:#x}", g.attributes);
            }
        }
        let own = token_information(&own_token(TOKEN_QUERY).unwrap(), TOKEN_GROUPS).unwrap();
        let elevated = group_entries(&own).into_iter().any(|g| {
            is_enabled(g.attributes) && sid_string(g.sid).is_ok_and(|s| is_uac_filtered(&s))
        });
        assert_eq!(worker_token(true).unwrap().is_none(), !elevated);
    }

    /// The owner and default DACL a worker of an elevated miner is given: its user, and its user and
    /// SYSTEM only (on a copy of this process's token).
    #[test]
    fn an_elevated_workers_token_is_owned_by_its_user() {
        const TOKEN_ALL: u32 =
            TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT;
        let token = own_token(TOKEN_ALL).unwrap();
        let mut copy = std::ptr::null_mut();
        // SAFETY: a token with TOKEN_DUPLICATE, restricted by nothing; owned at once.
        assert_ne!(
            unsafe {
                CreateRestrictedToken(
                    token.as_raw_handle(),
                    0,
                    0,
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    &mut copy,
                )
            },
            0
        );
        // SAFETY: just created.
        let copy = unsafe { OwnedHandle::from_raw_handle(copy) };
        owned_by_user(&copy).unwrap();
        let user = user_sid_of(&copy).unwrap();
        let owner = token_information(&copy, TOKEN_OWNER).unwrap();
        // SAFETY: TOKEN_OWNER: one PSID, pointing into the buffer.
        let owner = sid_string(unsafe { *(owner.as_ptr() as *const *mut c_void) }).unwrap();
        assert_eq!(owner, user);
        let dacl = default_dacl_sddl(&copy);
        assert_eq!(dacl, format!("D:(A;;GA;;;{user})(A;;GA;;;SY)"));
    }

    /// `token`'s default DACL, as SDDL.
    fn default_dacl_sddl(token: &OwnedHandle) -> String {
        #[link(name = "advapi32")]
        extern "system" {
            fn InitializeSecurityDescriptor(descriptor: *mut c_void, revision: u32) -> i32;
            fn SetSecurityDescriptorDacl(
                descriptor: *mut c_void,
                present: i32,
                dacl: *mut c_void,
                defaulted: i32,
            ) -> i32;
            fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor: *mut c_void,
                revision: u32,
                information: u32,
                sddl: *mut *mut u16,
                length: *mut u32,
            ) -> i32;
        }
        const DACL_SECURITY_INFORMATION: u32 = 4;
        let info = token_information(token, TOKEN_DEFAULT_DACL).unwrap();
        // SAFETY: TOKEN_DEFAULT_DACL: one PACL, pointing into the buffer; the descriptor is a local
        // buffer of the absolute size, the string freed once read.
        unsafe {
            let dacl = *(info.as_ptr() as *const *mut c_void);
            let mut sd = [0u64; 8];
            assert_ne!(InitializeSecurityDescriptor(sd.as_mut_ptr().cast(), 1), 0);
            assert_ne!(
                SetSecurityDescriptorDacl(sd.as_mut_ptr().cast(), 1, dacl, 0),
                0
            );
            let mut text = std::ptr::null_mut();
            assert_ne!(
                ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    sd.as_mut_ptr().cast(),
                    1,
                    DACL_SECURITY_INFORMATION,
                    &mut text,
                    std::ptr::null_mut(),
                ),
                0
            );
            let mut n = 0;
            while *text.add(n) != 0 {
                n += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(text, n));
            LocalFree(text.cast());
            s
        }
    }
}
