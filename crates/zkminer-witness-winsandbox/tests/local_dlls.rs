//! A sandboxed program may load no DLL from its own directory: its AppContainer is granted the
//! program file only (the DLLs there are the miner's GPU workers', which an AppContainer entry on
//! them stopped from loading). `imported_local_dlls` finds such imports, and `spawn` refuses them.
#![cfg(windows)]

use zkminer_witness_winsandbox::{imported_local_dlls, spawn, Limits, Role, SandboxError};

/// A directory removed when dropped.
struct TempDir(std::path::PathBuf);

impl TempDir {
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// This test binary links the C runtime dynamically (test builds do), so it imports the VC
/// runtime; a copy with a file of that name beside it imports a local DLL, one without does not.
#[test]
fn a_program_importing_a_dll_from_its_own_directory_is_found_and_refused() {
    let me = std::env::current_exe().unwrap();
    let dir = TempDir(std::env::temp_dir().join(format!(
        "zkminer-winsandbox-local-dlls-{}",
        std::process::id()
    )));
    std::fs::create_dir_all(dir.path()).unwrap();
    let copy = dir.path().join("program.exe");
    std::fs::copy(&me, &copy).unwrap();
    let imported = imported_local_dlls(&copy).unwrap();
    assert!(imported.is_empty(), "no DLL beside it yet: {imported:?}");

    // Which VC runtime DLL it imports, if any (a +crt-static build imports none: nothing to test).
    let Some(dll) = ["VCRUNTIME140.dll", "vcruntime140.dll", "MSVCP140.dll"]
        .into_iter()
        .find(|d| {
            std::fs::write(dir.path().join(d), b"stand-in").unwrap();
            let found = !imported_local_dlls(&copy).unwrap().is_empty();
            std::fs::remove_file(dir.path().join(d)).unwrap();
            found
        })
    else {
        eprintln!(
            "this test binary imports no VC runtime DLL (built +crt-static): nothing to check"
        );
        return;
    };
    std::fs::write(dir.path().join(dll), b"stand-in").unwrap();
    let imported = imported_local_dlls(&copy).unwrap();
    assert!(
        imported.iter().any(|d| d.eq_ignore_ascii_case(dll)),
        "{imported:?}"
    );

    // `spawn` refuses it before creating anything.
    let r = spawn(
        &copy,
        Role::BuilderRunner,
        Limits {
            memory_bytes: Some(64 << 20),
            active_processes: 1,
            cpu_weight: None,
        },
        &[],
        |_| Vec::new(),
    );
    match r {
        Err(SandboxError::Invalid(why)) => {
            assert!(why.contains("crt-static") && why.contains(dll), "{why}")
        }
        Err(e) => panic!("refused for another reason: {e}"),
        Ok(_) => panic!("a program importing {dll} from its own directory was started"),
    }
}
