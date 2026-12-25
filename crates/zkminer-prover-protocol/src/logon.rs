//! Windows: a group SID of the miner's that its Low workers hold deny-only, which tells the miner
//! from them where a label cannot.
//!
//! The miner and its GPU workers share a user SID, and a DACL cannot tell them apart; only the
//! label can, and an object created for a process that is Low from its first instruction (an
//! AppContainer process) cannot be given a Medium label at creation without a privilege the miner
//! does not hold. So the workers are started with one group of the miner's token made deny-only
//! ([`token_without_marker`]): it then matches no allow entry of theirs. A descriptor granting that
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
const TOKEN_DEFAULT_DACL: u32 = 6;
const TOKEN_APP_CONTAINER_SID: u32 = 31;
/// `SE_GROUP_ENABLED`, `SE_GROUP_USE_FOR_DENY_ONLY`.
const ENABLED: u32 = 0x0000_0004;
const DENY_ONLY: u32 = 0x0000_0010;

/// The groups a marker is taken from, in order: `This Organization`, the authentication package's
/// (`NTLM Authentication`, `Cloud Account Authentication`, ...: `S-1-5-64-*`), `LOCAL`, `Local
/// account`. Each is in the token of a local logon, and hardly ever named by an allow entry.
pub const MARKERS: &[&str] = &["S-1-5-15", "S-1-5-64-", "S-1-2-0", "S-1-5-113"];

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

/// The marker's entry in `groups` (a `TOKEN_GROUPS` buffer), pointing into it, and its string.
fn find_marker(groups: &[u64]) -> io::Result<(SidAndAttributes, String)> {
    // SAFETY: TOKEN_GROUPS: a u32 count, then (aligned) that many SID_AND_ATTRIBUTES.
    let entries: Vec<SidAndAttributes> = unsafe {
        let base = groups.as_ptr().cast::<u8>();
        let count = *(base as *const u32) as usize;
        let entries = base.add(std::mem::size_of::<usize>()) as *const SidAndAttributes;
        (0..count).map(|i| *entries.add(i)).collect()
    };
    let named: Vec<(SidAndAttributes, String)> = entries
        .into_iter()
        .filter(|g| g.attributes & ENABLED != 0 && g.attributes & DENY_ONLY == 0)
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

/// A primary token for a GPU worker: this process's, with the marker SID deny-only (it then matches
/// no allow entry). For `CreateProcessAsUserW`, which takes a restricted copy of the caller's own
/// token without any privilege.
pub fn token_without_marker() -> io::Result<OwnedHandle> {
    let token = own_token(
        TOKEN_DUPLICATE
            | TOKEN_QUERY
            | TOKEN_ASSIGN_PRIMARY
            | TOKEN_ADJUST_DEFAULT
            | TOKEN_ADJUST_SESSIONID,
    )?;
    let groups = token_information(&token, TOKEN_GROUPS)?;
    let (marker, _) = find_marker(&groups)?;
    let disable = [SidAndAttributes {
        sid: marker.sid,
        attributes: 0,
    }];
    let mut restricted = std::ptr::null_mut();
    // SAFETY: a token with TOKEN_DUPLICATE; `disable` points into `groups`, alive for the call.
    if unsafe {
        CreateRestrictedToken(
            token.as_raw_handle(),
            0,
            1,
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
    // SAFETY: just created.
    Ok(unsafe { OwnedHandle::from_raw_handle(restricted) })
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
    let package = token_information(&token, TOKEN_APP_CONTAINER_SID)?;
    // SAFETY: TOKEN_APPCONTAINER_INFORMATION: one PSID, null outside an AppContainer.
    let package_sid = unsafe { *(package.as_ptr() as *const *mut c_void) };
    if package_sid.is_null() {
        return Ok(false);
    }
    let groups = token_information(&token, TOKEN_GROUPS)?;
    let sddl = format!(
        "D:(A;;GA;;;SY){}(A;;GA;;;{})(A;;0x100000;;;OW)",
        marker_ace("GA", &find_marker(&groups)?.1, &user_sid_of(token)?),
        sid_string(package_sid)?
    );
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
    err.map_or(Ok(true), Err)
}
