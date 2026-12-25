//! What the AMD (HIP) runtimes and the pinned risc0 fork reach on Windows by a fixed name that any
//! local account can take first, checked before an AMD process starts (the miner's
//! `--list-hip-devices` probe, a ROCm risc0 worker, an SP1 worker whose server is the HIP one).
//!
//! - **The AMD developer-driver pipes.** The HIP runtime shipped with the AMD workers
//!   (`amdhip64_7.dll`) connects at its start to `\\.\pipe\AMD-Developer-Service` (the Radeon
//!   Developer Service, with its port form) and uses `\\.\pipe\AmdUmUtilityDriver`, and checks
//!   nothing about who serves them. Pipe names are one namespace for the whole machine: the first
//!   to create a free name serves it, any account and a Low-integrity worker alike. Whoever serves
//!   it can, by AMD's public DevDriver code, halt the process at its start, pause it, lower the
//!   GPU's clocks and push driver settings: keep the AMD cards out of discovery, or slow a held
//!   proof past its deadline. So a pipe of those names that is served by anyone but SYSTEM, the
//!   Administrators, a service account or a service of its own ([`TRUSTED_PIPE_OWNERS`]) is paged
//!   (`AMD-DEVDRIVER-PIPE`) and every AMD process declined until it is gone ([`devdriver_refusal`]).
//!   One nobody serves is fine: the runtime then runs without a developer service. The miner does
//!   not take the names itself: that would keep the operator's own Radeon Developer Service and
//!   AMD's profiling tools from starting while it runs, and the operator's own service, a process
//!   of this account, is refused all the same (the miner cannot tell it from a Low worker's).
//! - **The KFD topology.** The pinned risc0 fork's HIP code walks `/sys/class/kfd/kfd/topology/nodes`
//!   on every OS, a Linux path that Windows reads as `<drive>:\sys\...` on the drive of the worker's
//!   current directory (its own directory). Any account may make a folder at the root of a system
//!   drive, so another account can plant that tree and stall every ROCm risc0 worker's first GPU
//!   use (a file it holds an oplock on makes each open wait), inside a claimed proof. So where that
//!   drive's `sys` exists and anyone but SYSTEM, the Administrators or TrustedInstaller owns it or
//!   may add to it, or to what of the tree is below it, the ROCm risc0 workers are declined and it
//!   is paged (`KFD-TREE-PLANTED`) until it is removed ([`kfd_tree_refusal`]). One that does not
//!   exist cannot be judged ahead: it may be made later, which only the fork's change closes.
//!
//! A decline costs no collateral: a held lock waits for its backend (`BACKEND-UNAVAILABLE`), and a
//! declined slot is tried again with a fresh worker after its back-off, which these checks then
//! answer again.

use std::ffi::{c_void, OsStr};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use zkminer_prover_protocol::trust::{principal_name, replacers_of, Place, TRUSTED_WRITERS};

/// The pipes the shipped HIP runtime connects to: the Radeon Developer Service's name, the same
/// with DevDriver's default port, and the user-mode utility driver's.
pub(crate) const DEVDRIVER_PIPES: [&str; 3] = [
    r"\\.\pipe\AMD-Developer-Service",
    r"\\.\pipe\AMD-Developer-Service-27300",
    r"\\.\pipe\AmdUmUtilityDriver",
];

/// Who may serve [`DEVDRIVER_PIPES`]: SYSTEM, the Administrators (the default owner of what
/// LocalSystem and an elevated administrator make), LocalService and NetworkService. A service
/// running as its own virtual account (`S-1-5-80-…`) too: only an administrator installs one.
const TRUSTED_PIPE_OWNERS: [&str; 4] = ["S-1-5-18", "S-1-5-32-544", "S-1-5-19", "S-1-5-20"];

/// The KFD topology path the pinned risc0 fork reads, below the root of its current drive.
const KFD_TREE: [&str; 6] = ["sys", "class", "kfd", "kfd", "topology", "nodes"];

/// Whether `program` with `env` is a worker that starts the HIP runtime: a ROCm worker that proves
/// (a risc0 measure worker never touches the GPU), or an SP1 worker whose server is the HIP one
/// (not a measure-only one, which starts no server).
pub(crate) fn starts_hip(program: &Path, env: &[(std::ffi::OsString, std::ffi::OsString)]) -> bool {
    let var = |name: &str| {
        env.iter()
            .rev()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.to_string_lossy().into_owned())
    };
    let set = |name: &str| var(name).is_some_and(|v| !v.is_empty() && v != "0");
    rocm_prove_worker(program, env)
        || (var("SP1_GPU_SERVER_NAME").is_some_and(|s| s.to_ascii_lowercase().contains("hip"))
            && !set(zkminer_prover_protocol::types::SP1_MEASURE_ONLY_ENV))
}

/// Whether `program` with `env` is a ROCm risc0 worker that proves on the GPU (the pinned fork's
/// HIP code runs in it): not a measure worker, which the miner starts with no witness directories.
pub(crate) fn rocm_prove_worker(
    program: &Path,
    env: &[(std::ffi::OsString, std::ffi::OsString)],
) -> bool {
    let stem = program
        .file_stem()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let measure = env.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case(crate::worker::NO_WITNESS_DIRS) && v.as_os_str() == OsStr::new("1")
    });
    stem.starts_with("zkminer-prove-risc0") && stem.ends_with("-rocm") && !measure
}

/// Why no AMD process may start now, if one may not: a developer-driver pipe served by someone
/// else ([`pipe_refusal`]). Paged, at most every ten minutes.
pub(crate) fn devdriver_refusal() -> Option<String> {
    let why = DEVDRIVER_PIPES
        .iter()
        .find_map(|name| pipe_refusal(name, &TRUSTED_PIPE_OWNERS))?;
    let text = format!(
        "{why}. The AMD HIP runtime connects to that pipe at its start and does what its server \
         says (halt or pause the process, lower the GPU's clocks, change driver settings), and it \
         does not check who that is: the miner starts no AMD worker or AMD GPU listing while it is \
         there, and a lock held for an AMD card waits, released at its release point unless the \
         pipe is gone before then. If it is your own Radeon Developer Service or an AMD profiling \
         tool, close it while the miner runs; otherwise another account or a worker that ran a \
         requester's guest made it: end that process (Task Manager, Details, by the pid above) \
         and look into how it got there. AMD workers are tried again every ten minutes or more; a \
         miner that listed no AMD GPU at its start for this reason needs a restart once it is \
         gone"
    );
    page_now(&DEVDRIVER_PAGED, || {
        tracing::error!("PAGE: AMD-DEVDRIVER-PIPE — {text}");
    });
    Some(text)
}

/// Why a ROCm risc0 worker started as `program` must not start now, if it must not: a KFD tree
/// that someone else could have planted on its drive ([`kfd_tree_refusal_in`]). Paged, at most
/// every ten minutes.
pub(crate) fn kfd_tree_refusal(program: &Path) -> Option<String> {
    let dir = std::path::absolute(program).ok()?.parent()?.to_path_buf();
    let root = dir.ancestors().last()?.to_path_buf();
    let why = kfd_tree_refusal_in(&root)?;
    let sys = root.join(KFD_TREE[0]);
    let text = format!(
        "{why}. The RISC Zero ROCm worker's GPU code reads the Linux path /sys/class/kfd as {}, \
         on the drive it runs from, and another account may have put files there that stall its \
         first proof: no RISC Zero ROCm worker is started while it is so, and a lock held for it \
         waits, released at its release point unless this is mended before then. No part of \
         Windows uses it: delete {} (as an administrator, `rmdir /s {}`). To keep anyone from \
         making it again, an administrator may make an empty one only SYSTEM and the \
         Administrators can write: `mkdir {}` then `icacls {} /inheritance:r /grant:r \
         *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F`. Tried again every ten minutes or more",
        root.join(KFD_TREE.iter().collect::<PathBuf>()).display(),
        sys.display(),
        sys.display(),
        sys.display(),
        sys.display(),
    );
    page_now(&KFD_PAGED, || {
        tracing::error!("PAGE: KFD-TREE-PLANTED — {text}");
    });
    Some(text)
}

/// When each of the two pages was last given.
static DEVDRIVER_PAGED: Mutex<Option<Instant>> = Mutex::new(None);
static KFD_PAGED: Mutex<Option<Instant>> = Mutex::new(None);

/// Runs `page` unless it ran in the last ten minutes: a refusal is asked again at every spawn of an
/// AMD worker, one per card at the start.
fn page_now(last: &Mutex<Option<Instant>>, page: impl FnOnce()) {
    let mut last = last.lock().unwrap_or_else(|p| p.into_inner());
    if last.is_none_or(|at| at.elapsed() >= Duration::from_secs(600)) {
        *last = Some(Instant::now());
        page();
    }
}

/// The KFD tree below the volume root `root`: why it may be someone else's, if it may. Each part
/// of it that exists, from `sys` down to `nodes`, must be owned by SYSTEM, the Administrators or
/// TrustedInstaller, be no link, and let no one else (this account included, as a Low worker is
/// this account) add to it or change it; the first part that is missing ends the check, as only
/// those who may add to the part above could make it.
fn kfd_tree_refusal_in(root: &Path) -> Option<String> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let mut path = root.to_path_buf();
    for part in KFD_TREE {
        path.push(part);
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
            Err(e) => return Some(format!("{} could not be looked at ({e})", path.display())),
            Ok(m) if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 => {
                return Some(format!("{} exists and is a link", path.display()));
            }
            Ok(_) => {}
        }
        // This account is not among those trusted here: SYSTEM is passed as "own".
        match replacers_of(&path, TRUSTED_WRITERS[0], Place::Target) {
            Ok(found) if found.is_empty() => {}
            Ok(found) => {
                return Some(format!(
                    "{} exists and {}",
                    path.display(),
                    found.describe().unwrap_or_default()
                ));
            }
            Err(e) => {
                return Some(format!(
                    "{} exists and who can write it could not be read ({e})",
                    path.display()
                ));
            }
        }
    }
    None
}

/// Why the pipe `name` must not be talked to by an AMD process, if it must not: it is served, and
/// by a process whose account is not one of `trusted` (read from the pipe's owner, which is its
/// creator's: no account can make another the owner of what it creates without a privilege a
/// standard account lacks), or every instance of it is busy so who serves it cannot be told, or it
/// could not be checked. `None` if nobody serves it, or this account may not open it (then neither
/// may an AMD process of the miner's, which runs as this account).
fn pipe_refusal(name: &str, trusted: &[&str]) -> Option<String> {
    match pipe_server(name) {
        Ok(Served::Nobody) | Ok(Served::Closed) => None,
        Ok(Served::By { owner, pid }) => {
            let trusted = trusted.contains(&owner.as_str()) || owner.starts_with("S-1-5-80-");
            (!trusted).then(|| {
                format!(
                    "the pipe {name} is served by {}, process {}",
                    principal_name(&owner),
                    pid.map_or("unknown".to_string(), |p| p.to_string())
                )
            })
        }
        Ok(Served::Busy) => Some(format!(
            "the pipe {name} is served, and every instance of it stays busy, so who serves it \
             cannot be told"
        )),
        Err(e) => Some(format!("the pipe {name} could not be checked ({e})")),
    }
}

/// Who serves a pipe ([`pipe_server`]).
#[derive(Debug, PartialEq, Eq)]
enum Served {
    /// No pipe of that name.
    Nobody,
    /// It exists but this account may not open it.
    Closed,
    /// Every instance stayed busy for a second.
    Busy,
    /// Served: the pipe's owner, as `S-1-…`, and the server's pid where it was told.
    By { owner: String, pid: Option<u32> },
}

/// Opens the pipe `name` as its client would (read and write), at identification level only (its
/// server can learn who connects but cannot act as this account), reads its owner and server pid,
/// and closes it again.
fn pipe_server(name: &str) -> io::Result<Served> {
    use std::os::windows::fs::OpenOptionsExt;
    const SECURITY_IDENTIFICATION: u32 = 1 << 16;
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_PATH_NOT_FOUND: i32 = 3;
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_PIPE_BUSY: i32 = 231;
    const OWNER_SECURITY_INFORMATION: u32 = 0x1;
    #[link(name = "kernel32")]
    extern "system" {
        fn WaitNamedPipeW(name: *const u16, timeout: u32) -> i32;
        fn GetNamedPipeServerProcessId(pipe: *mut c_void, pid: *mut u32) -> i32;
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn GetKernelObjectSecurity(
            handle: *mut c_void,
            information: u32,
            descriptor: *mut c_void,
            length: u32,
            needed: *mut u32,
        ) -> i32;
    }
    let wide: Vec<u16> = OsStr::new(name).encode_wide().chain([0]).collect();
    let mut waited = false;
    let pipe = loop {
        // Read and write, as the runtime opens it; `security_qos_flags` adds SQOS_PRESENT.
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(name)
        {
            Ok(file) => break OwnedHandle::from(file),
            Err(e) => match e.raw_os_error() {
                Some(ERROR_FILE_NOT_FOUND) | Some(ERROR_PATH_NOT_FOUND) => {
                    return Ok(Served::Nobody)
                }
                Some(ERROR_ACCESS_DENIED) => return Ok(Served::Closed),
                Some(ERROR_PIPE_BUSY) if !waited => {
                    waited = true;
                    // SAFETY: a NUL-terminated name.
                    unsafe { WaitNamedPipeW(wide.as_ptr(), 1000) };
                }
                Some(ERROR_PIPE_BUSY) => return Ok(Served::Busy),
                _ => return Err(e),
            },
        }
    };
    let mut pid = 0u32;
    // SAFETY: an open pipe handle and a u32 that outlives the call.
    let pid = (unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) } != 0)
        .then_some(pid);
    let mut needed = 0u32;
    // SAFETY: an open handle; a size query (no buffer).
    unsafe {
        GetKernelObjectSecurity(
            pipe.as_raw_handle(),
            OWNER_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: an open handle and a buffer of at least `needed` bytes that outlives the call.
    if unsafe {
        GetKernelObjectSecurity(
            pipe.as_raw_handle(),
            OWNER_SECURITY_INFORMATION,
            buf.as_mut_ptr().cast(),
            (buf.len() * 8) as u32,
            &mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let bytes: Vec<u8> = buf.iter().flat_map(|w| w.to_ne_bytes()).collect();
    let owner =
        zkminer_prover_protocol::trust::descriptor_owner(&bytes).map_err(io::Error::other)?;
    Ok(Served::By { owner, pid })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pipe of this account's, made here under a name nobody else uses: one instance, which the
    /// check's client takes; kept until dropped.
    fn own_pipe(name: &str, instances: u32) -> OwnedHandle {
        use std::os::windows::io::FromRawHandle;
        const PIPE_ACCESS_DUPLEX: u32 = 0x3;
        const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x8;
        // The miner's own declaration takes its SECURITY_ATTRIBUTES type; this one takes none.
        #[allow(clashing_extern_declarations)]
        #[link(name = "kernel32")]
        extern "system" {
            fn CreateNamedPipeW(
                name: *const u16,
                open_mode: u32,
                pipe_mode: u32,
                max_instances: u32,
                out_size: u32,
                in_size: u32,
                timeout: u32,
                attributes: *const c_void,
            ) -> *mut c_void;
        }
        let wide: Vec<u16> = OsStr::new(name).encode_wide().chain([0]).collect();
        // SAFETY: a NUL-terminated name, the default descriptor; the handle is owned at once.
        unsafe {
            let h = CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_REJECT_REMOTE_CLIENTS,
                instances,
                4096,
                4096,
                0,
                std::ptr::null(),
            );
            assert_ne!(h as isize, -1, "{}", io::Error::last_os_error());
            OwnedHandle::from_raw_handle(h)
        }
    }

    fn test_pipe_name() -> String {
        format!(
            r"\\.\pipe\zkminer-test-devdriver-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )
    }

    /// A pipe nobody serves is no reason to refuse; one this account serves (as a Low worker or
    /// another account's process would) is refused, named with its server's pid; one served by a
    /// trusted owner is not.
    #[test]
    fn a_squatted_developer_pipe_refuses_amd_processes() {
        let name = test_pipe_name();
        assert_eq!(pipe_refusal(&name, &TRUSTED_PIPE_OWNERS), None);
        // An instance for each check below: a check's client takes one, which this server never
        // disconnects.
        let _server: Vec<OwnedHandle> = (0..3).map(|_| own_pipe(&name, 3)).collect();
        let why = pipe_refusal(&name, &TRUSTED_PIPE_OWNERS).expect("a squatted pipe is refused");
        assert!(why.contains(&name), "{why}");
        assert!(
            why.contains(&format!("process {}", std::process::id())),
            "{why}"
        );
        let own = zkminer_prover_protocol::logon::own_user_sid().unwrap();
        assert_eq!(pipe_refusal(&name, &[own.as_str()]), None);
    }

    /// Every instance busy: who serves it cannot be told, so it is refused.
    #[test]
    fn a_pipe_whose_instances_stay_busy_is_refused() {
        let name = test_pipe_name();
        let _server = own_pipe(&name, 1);
        // Another client holds the one instance.
        let _held = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name)
            .unwrap();
        assert_eq!(pipe_server(&name).unwrap(), Served::Busy);
        let why = pipe_refusal(&name, &TRUSTED_PIPE_OWNERS).unwrap();
        assert!(why.contains("busy"), "{why}");
    }

    /// A KFD tree below a root: none is fine; one made by this account (a Low worker is this
    /// account, and another account's is no better) refuses, at its first part.
    #[test]
    fn a_kfd_tree_only_administrators_could_make_is_the_only_one_accepted() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(kfd_tree_refusal_in(root.path()), None);
        std::fs::create_dir_all(root.path().join(r"sys\class\kfd\kfd\topology\nodes\0")).unwrap();
        let why = kfd_tree_refusal_in(root.path()).expect("a tree this account made is refused");
        assert!(
            why.starts_with(&root.path().join("sys").display().to_string()),
            "{why}"
        );
    }

    #[test]
    fn only_proving_amd_workers_start_hip() {
        use std::ffi::OsString;
        let env = |pairs: &[(&str, &str)]| -> Vec<(OsString, OsString)> {
            pairs.iter().map(|(k, v)| (k.into(), v.into())).collect()
        };
        let rocm = Path::new(r"C:\w\zkminer-prove-risc0-rocm.exe");
        let cuda = Path::new(r"C:\w\zkminer-prove-risc0-cuda.exe");
        let sp1 = Path::new(r"C:\w\zkminer-prove-sp1.exe");
        assert!(starts_hip(rocm, &env(&[])));
        assert!(rocm_prove_worker(rocm, &env(&[])));
        assert!(!starts_hip(
            rocm,
            &env(&[(crate::worker::NO_WITNESS_DIRS, "1")])
        ));
        assert!(!starts_hip(cuda, &env(&[])));
        assert!(!rocm_prove_worker(sp1, &env(&[])));
        assert!(starts_hip(
            sp1,
            &env(&[("SP1_GPU_SERVER_NAME", "sp1-gpu-server-hip")])
        ));
        assert!(!starts_hip(
            sp1,
            &env(&[
                ("SP1_GPU_SERVER_NAME", "sp1-gpu-server-hip"),
                (zkminer_prover_protocol::types::SP1_MEASURE_ONLY_ENV, "1")
            ])
        ));
        assert!(!starts_hip(sp1, &env(&[])));
    }
}
