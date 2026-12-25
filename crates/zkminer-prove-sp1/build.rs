/// The guests `main.rs` embeds, each as `SP1_ELF_<name>-sp1-guest`.
const EMBEDDED_GUESTS: [&str; 7] = [
    "fibonacci",
    "sha256-chain",
    "ecdsa-verify",
    "bigint-mul",
    "memory-merkle",
    "chacha-mix",
    "zkop-mix",
];

#[path = "src/executor_rev.rs"]
mod executor_rev;

// Windows: the manifest every zk-miner program embeds (UTF-8 as its ANSI code page, long paths).
#[path = "../zkminer-prover-protocol/src/windows_manifest.rs"]
mod windows_manifest;

fn main() {
    windows_manifest::embed_in_this_crates_binaries();

    // The hemilabs/sp1 commit of this build's executor, for its build id (`WORKER_VERSION`).
    let lock = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.lock");
    println!("cargo:rerun-if-changed={}", lock.display());
    let rev = std::fs::read_to_string(&lock)
        .map(|l| executor_rev::sp1_executor_rev(&l))
        .unwrap_or_else(|_| "unknown".to_string());
    println!("cargo:rustc-env=ZKMINER_SP1_EXECUTOR_REV={rev}");

    // Windows: shell32.dll and ole32.dll (only `SHGetKnownFolderPath` and the `CoTaskMemFree` of its
    // result, through `dirs`, for `~/.sp1`) are loaded on first use instead of at start. Both load
    // user32 or win32u, whose initialisation fails with win32k system calls disabled, which the
    // witness execute's sandbox does (`zkminer-witness-winsandbox`): imported normally, the worker
    // would die at start with STATUS_DLL_INIT_FAILED there, as the risc0 CPU worker did. The
    // `--witness-execute` mode never asks for a known folder, so it never loads them; the other
    // modes load them as before.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        println!("cargo:rustc-link-arg-bin=zkminer-prove-sp1=/DELAYLOAD:shell32.dll");
        println!("cargo:rustc-link-arg-bin=zkminer-prove-sp1=/DELAYLOAD:ole32.dll");
        println!("cargo:rustc-link-arg-bin=zkminer-prove-sp1=delayimp.lib");
    }

    println!("cargo:rerun-if-env-changed=ZKMINER_SP1_GUESTS_DIR");
    // Embed guests built elsewhere: Succinct's toolchain, which compiles them, has no Windows build.
    if let Some(dir) = std::env::var_os("ZKMINER_SP1_GUESTS_DIR") {
        import_prebuilt_guests(std::path::Path::new(&dir));
        return;
    }

    // Note: with SP1_SKIP_PROGRAM_BUILD, sp1_build::build_program only sets the SP1_ELF_* env vars
    // for include_elf!, to where the ELFs would be; it creates none, so they must already exist.
    let guest_dir =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../zkminer-prover/guests/sp1");

    // Build SP1 guest programs
    let fibonacci_dir = guest_dir.join("fibonacci");
    if fibonacci_dir.exists() {
        sp1_build::build_program(&fibonacci_dir.to_string_lossy());
    }

    let sha256_dir = guest_dir.join("sha256-chain");
    if sha256_dir.exists() {
        sp1_build::build_program(&sha256_dir.to_string_lossy());
    }

    let ecdsa_dir = guest_dir.join("ecdsa-verify");
    if ecdsa_dir.exists() {
        sp1_build::build_program(&ecdsa_dir.to_string_lossy());
    }

    let bigint_dir = guest_dir.join("bigint-mul");
    if bigint_dir.exists() {
        sp1_build::build_program(&bigint_dir.to_string_lossy());
    }

    let merkle_dir = guest_dir.join("memory-merkle");
    if merkle_dir.exists() {
        sp1_build::build_program(&merkle_dir.to_string_lossy());
    }

    let chacha_dir = guest_dir.join("chacha-mix");
    if chacha_dir.exists() {
        sp1_build::build_program(&chacha_dir.to_string_lossy());
    }

    let zkop_dir = guest_dir.join("zkop-mix");
    if zkop_dir.exists() {
        sp1_build::build_program(&zkop_dir.to_string_lossy());
    }

    let torture_dir = guest_dir.join("rv32im-torture");
    if torture_dir.exists() {
        sp1_build::build_program(&torture_dir.to_string_lossy());
    }

    let edge_arith_dir = guest_dir.join("edge-case-arith");
    if edge_arith_dir.exists() {
        sp1_build::build_program(&edge_arith_dir.to_string_lossy());
    }

    let mem_stress_dir = guest_dir.join("memory-stress");
    if mem_stress_dir.exists() {
        sp1_build::build_program(&mem_stress_dir.to_string_lossy());
    }

    let precompile_dir = guest_dir.join("precompile-interleave");
    if precompile_dir.exists() {
        sp1_build::build_program(&precompile_dir.to_string_lossy());
    }

    println!(
        "cargo:rerun-if-changed={}",
        guest_dir.join("fibonacci/src/main.rs").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        guest_dir.join("sha256-chain/src/main.rs").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        guest_dir.join("ecdsa-verify/src/main.rs").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        guest_dir.join("bigint-mul/src/main.rs").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        guest_dir.join("memory-merkle/src/main.rs").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        guest_dir.join("chacha-mix/src/main.rs").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        guest_dir.join("../common/zkop_mix.rs").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        guest_dir.join("zkop-mix/src/main.rs").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        guest_dir.join("rv32im-torture/src/main.rs").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        guest_dir.join("edge-case-arith/src/main.rs").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        guest_dir.join("memory-stress/src/main.rs").display()
    );
    let seg_boundary_dir = guest_dir.join("segment-boundary");
    if seg_boundary_dir.exists() {
        sp1_build::build_program(&seg_boundary_dir.to_string_lossy());
    }

    let minimal_dir = guest_dir.join("minimal-proof");
    if minimal_dir.exists() {
        sp1_build::build_program(&minimal_dir.to_string_lossy());
    }

    println!(
        "cargo:rerun-if-changed={}",
        guest_dir
            .join("precompile-interleave/src/main.rs")
            .display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        guest_dir.join("segment-boundary/src/main.rs").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        guest_dir.join("minimal-proof/src/main.rs").display()
    );
}

/// Points each embedded guest's `SP1_ELF_*` at `<dir>/<name>-sp1-guest`: the ELFs a build of this
/// crate with Succinct's toolchain produced, under the names sp1_build gives them.
fn import_prebuilt_guests(dir: &std::path::Path) {
    for guest in EMBEDDED_GUESTS {
        let name = format!("{guest}-sp1-guest");
        let elf = dir.join(&name);
        assert!(
            elf.is_file(),
            "ZKMINER_SP1_GUESTS_DIR: {} has no {name}",
            dir.display()
        );
        println!("cargo:rerun-if-changed={}", elf.display());
        println!("cargo:rustc-env=SP1_ELF_{name}={}", elf.display());
    }
}
