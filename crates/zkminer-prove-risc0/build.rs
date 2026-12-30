/// The GPU workers' Keccak query proof-of-work kernel (the Keccak STARK stage, `grind.rs`), over
/// the kernels in `grind/`, built for the worker's own GPU targets, on Linux and (CUDA and ROCm) on
/// Windows; a build with it sets `cfg(grind_kernel)`, and a worker without it refuses `Grind`, so
/// the host grinds on the CPU.
/// - CUDA: `grind_ffi.cu`, linked statically with the CUDA runtime as risc0's kernels are. nvcc reads
///   its GPU targets from NVCC_APPEND_FLAGS (the release sets every family there), else builds for
///   the cards present.
/// - ROCm: the same file through hipcc, with `grind/hip/cuda_runtime.h` first on the include path,
///   for `RISC0_HIP_ARCH`'s targets (risc0's own HIP kernels'), rotations as 32-bit funnel shifts
///   (about 10% faster on RDNA4).
/// - Intel: `grind_sycl.cpp` (bit-interleaved 32-bit lanes: Arc has no 64-bit integer ALU) as a
///   shared library, built and linked as risc0's Intel kernels are, for `RISC0_INTEL_SYCL_TARGETS`
///   (`scripts/stage-intel-worker-libs.sh` stages it with them). Linux only: not built or tested on
///   Windows yet, where the Intel worker grinds on the CPU.
fn build_grind_kernel() {
    println!("cargo::rustc-check-cfg=cfg(grind_kernel)");
    let feature = |f: &str| std::env::var_os(format!("CARGO_FEATURE_{f}")).is_some();
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let wanted = match os.as_str() {
        "linux" => feature("CUDA") || feature("ROCM") || feature("INTEL"),
        "windows" => feature("CUDA") || feature("ROCM"),
        _ => false,
    };
    if !wanted {
        return;
    }
    for f in [
        "grind_ffi.cu",
        "grind_core.cuh",
        "grind_sycl.cpp",
        "hip/cuda_runtime.h",
        "keccak_ref.h",
        "keccak_round.inc",
        "keccak_round32.inc",
    ] {
        println!("cargo:rerun-if-changed=grind/{f}");
    }
    if feature("CUDA") {
        println!("cargo:rerun-if-env-changed=NVCC_APPEND_FLAGS");
        let mut build = cc::Build::new();
        build
            .cuda(true)
            .cudart("static")
            .flag("-O3")
            .flag("-std=c++17")
            .include("grind")
            .file("grind/grind_ffi.cu");
        if std::env::var_os("NVCC_APPEND_FLAGS").is_none()
            && std::env::var_os("NVCC_PREPEND_FLAGS").is_none()
        {
            build.flag("-arch=native");
        }
        // MSVC's CRT: the launch log's fopen and the CLI's sscanf, not worth its _s variants.
        if os == "windows" {
            build.define("_CRT_SECURE_NO_WARNINGS", None);
        }
        build.compile("zkminer_grind");
    } else if feature("ROCM") {
        println!("cargo:rerun-if-env-changed=RISC0_HIP_ARCH");
        std::env::set_var("HIP_PLATFORM", "amd");
        let mut build = cc::Build::new();
        if os == "windows" {
            build.define("_CRT_SECURE_NO_WARNINGS", None);
        }
        build
            .compiler(risc0_build_kernel::find_hipcc())
            .cpp(true)
            .debug(false)
            .flag("-x")
            .flag("hip")
            .flag("-std=c++17")
            .flag("-O3")
            .flag("-DROT_FUNNEL")
            // The grinder's destructor ignores its cleanup calls' results.
            .flag("-Wno-unused-value")
            .flag(format!(
                "--offload-arch={}",
                risc0_build_kernel::hip_arches()
            ))
            .include("grind/hip")
            .include("grind")
            .file("grind/grind_ffi.cu")
            .flags(risc0_build_kernel::hip_host_flags())
            .compile("zkminer_grind");
        risc0_build_kernel::emit_rocm_lib_link();
    } else {
        let out_dir = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
        let grind = std::fs::canonicalize("grind").unwrap();
        let args: Vec<std::ffi::OsString> = vec![
            "-fsycl".into(),
            "-std=c++17".into(),
            "-O3".into(),
            risc0_build_kernel::intel_sycl_targets_arg().into(),
            format!("-I{}", grind.display()).into(),
        ];
        let output = risc0_build_kernel::intel_build_library(
            &risc0_build_kernel::find_icpx(),
            &args,
            &[grind.join("grind_sycl.cpp")],
            &out_dir,
            "zkminer_grind_sycl",
        );
        if !output.status.success() {
            panic!(
                "icpx failed for the SYCL proof-of-work kernel:\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        risc0_build_kernel::intel_link_library(&out_dir, "zkminer_grind_sycl");
    }
    println!("cargo:rustc-cfg=grind_kernel");
}

// Windows: the manifest every zk-miner program embeds (UTF-8 as its ANSI code page, long paths).
// The Groth16 provers and the Intel kernels of the risc0 fork open files through narrow calls, so
// a profile path with a letter outside ASCII needs it.
#[path = "../zkminer-prover-protocol/src/windows_manifest.rs"]
mod windows_manifest;

fn main() {
    windows_manifest::embed_in_this_crates_binaries();

    // The Intel worker loads its SYCL kernels from shared libraries the risc0 -sys crates build (and
    // oneAPI's SYCL runtime), none of which is on the system's search path and none of which the build
    // gives an rpath. Look for them in `zkminer-intel/lib/` next to the binary, where
    // `scripts/stage-intel-worker-libs.sh` puts them, so a staged worker runs without
    // LD_LIBRARY_PATH. DT_RPATH, not DT_RUNPATH: the kernel
    // libraries load libsycl themselves and have no search path of their own, and only an RPATH on the
    // executable applies to its libraries' dependencies too.
    // (A GNU-ld rpath: Windows finds a binary's DLLs beside it instead.)
    if std::env::var_os("CARGO_FEATURE_INTEL").is_some()
        && std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
    {
        println!(
            "cargo:rustc-link-arg-bin=zkminer-prove-risc0-intel=-Wl,--disable-new-dtags,-rpath,$ORIGIN/zkminer-intel/lib:$ORIGIN"
        );
    }
    // The ROCm worker's HIP runtime: the release ships the one it is compiled against (ROCm 7.1) in
    // `zkminer-rocm/lib/` next to the binary (Dockerfile.build, build-rocm), so a host needs only the
    // amdgpu kernel driver, and a distribution's own ROCm is never picked up instead.
    // DT_RPATH, which ld.so searches before LD_LIBRARY_PATH and the system directories; the runtime's
    // own libraries find each other through their $ORIGIN-relative RUNPATHs. Without that directory
    // (a development build) the system's HIP runtime is used, as before.
    if std::env::var_os("CARGO_FEATURE_ROCM").is_some() {
        println!(
            "cargo:rustc-link-arg-bin=zkminer-prove-risc0-rocm=-Wl,--disable-new-dtags,-rpath,$ORIGIN/zkminer-rocm/lib"
        );
    }

    // Windows, the CPU worker: shell32.dll and ole32.dll (only `SHGetKnownFolderPath` and the
    // `CoTaskMemFree` of its result, through `dirs`) are loaded on first use instead of at start.
    // Both load user32 or win32u, whose initialisation fails with win32k system calls disabled, which
    // the witness execute's sandbox does (`zkminer-witness-winsandbox`): imported normally, the
    // worker died at start with STATUS_DLL_INIT_FAILED. The execute mode never asks for a known
    // folder, so it never loads them; the other modes load them as before.
    if std::env::var_os("CARGO_FEATURE_CPU").is_some()
        && std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        println!("cargo:rustc-link-arg-bin=zkminer-prove-risc0-cpu=/DELAYLOAD:shell32.dll");
        println!("cargo:rustc-link-arg-bin=zkminer-prove-risc0-cpu=/DELAYLOAD:ole32.dll");
        println!("cargo:rustc-link-arg-bin=zkminer-prove-risc0-cpu=delayimp.lib");
    }

    build_grind_kernel();

    println!("cargo:rerun-if-env-changed=ZKMINER_RISC0_GUESTS_DIR");
    // Embed guests built elsewhere: rzup, which compiles them, does not run on Windows.
    if let Some(dir) = std::env::var_os("ZKMINER_RISC0_GUESTS_DIR") {
        import_prebuilt_guests(std::path::Path::new(&dir));
        return;
    }

    // Skip guest compilation when RISC0_SKIP_BUILD is set (for CI/fast dev builds).
    if std::env::var("RISC0_SKIP_BUILD").is_ok() {
        // Generate empty stubs so the binary still compiles.
        let out_dir = std::env::var("OUT_DIR").unwrap();
        let methods_path = std::path::Path::new(&out_dir).join("methods.rs");
        std::fs::write(
            &methods_path,
            r#"
pub const FIBONACCI_ELF: &[u8] = &[];
pub const FIBONACCI_ID: [u32; 8] = [0u32; 8];
pub const SHA256_CHAIN_ELF: &[u8] = &[];
pub const SHA256_CHAIN_ID: [u32; 8] = [0u32; 8];
pub const ECDSA_VERIFY_ELF: &[u8] = &[];
pub const ECDSA_VERIFY_ID: [u32; 8] = [0u32; 8];
pub const BIGINT_MUL_ELF: &[u8] = &[];
pub const BIGINT_MUL_ID: [u32; 8] = [0u32; 8];
pub const MEMORY_MERKLE_ELF: &[u8] = &[];
pub const MEMORY_MERKLE_ID: [u32; 8] = [0u32; 8];
pub const CHACHA_MIX_ELF: &[u8] = &[];
pub const CHACHA_MIX_ID: [u32; 8] = [0u32; 8];
pub const ZKOP_MIX_ELF: &[u8] = &[];
pub const ZKOP_MIX_ID: [u32; 8] = [0u32; 8];
pub const RV32IM_TORTURE_ELF: &[u8] = &[];
pub const RV32IM_TORTURE_ID: [u32; 8] = [0u32; 8];
pub const EDGE_CASE_ARITH_ELF: &[u8] = &[];
pub const EDGE_CASE_ARITH_ID: [u32; 8] = [0u32; 8];
pub const MEMORY_STRESS_ELF: &[u8] = &[];
pub const MEMORY_STRESS_ID: [u32; 8] = [0u32; 8];
pub const PRECOMPILE_INTERLEAVE_ELF: &[u8] = &[];
pub const PRECOMPILE_INTERLEAVE_ID: [u32; 8] = [0u32; 8];
pub const SEGMENT_BOUNDARY_ELF: &[u8] = &[];
pub const SEGMENT_BOUNDARY_ID: [u32; 8] = [0u32; 8];
pub const BABYBEAR_STRESS_ELF: &[u8] = &[];
pub const BABYBEAR_STRESS_ID: [u32; 8] = [0u32; 8];
pub const MINIMAL_PROOF_ELF: &[u8] = &[];
pub const MINIMAL_PROOF_ID: [u32; 8] = [0u32; 8];
pub const SYS_RAND_ECHO_ELF: &[u8] = &[];
pub const SYS_RAND_ECHO_ID: [u32; 8] = [0u32; 8];
pub const SEGMENT_SIZE_STEER_ELF: &[u8] = &[];
pub const SEGMENT_SIZE_STEER_ID: [u32; 8] = [0u32; 8];
"#,
        )
        .expect("failed to write method stubs");
        return;
    }

    let guest_dir =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../zkminer-prover/guests/risc0");

    let mut guests = std::collections::HashMap::new();
    let opts = risc0_build::GuestOptions::default();
    guests.insert("fibonacci", opts.clone());
    guests.insert("sha256-chain", opts.clone());
    guests.insert("ecdsa-verify", opts.clone());
    guests.insert("bigint-mul", opts.clone());
    guests.insert("memory-merkle", opts.clone());
    guests.insert("chacha-mix", opts.clone());
    guests.insert("zkop-mix", opts.clone());
    guests.insert("rv32im-torture", opts.clone());
    guests.insert("edge-case-arith", opts.clone());
    guests.insert("memory-stress", opts.clone());
    guests.insert("precompile-interleave", opts.clone());
    guests.insert("segment-boundary", opts.clone());
    guests.insert("babybear-stress", opts.clone());
    guests.insert("minimal-proof", opts.clone());
    guests.insert("sys-rand-echo", opts.clone());
    guests.insert("segment-size-steer", opts);
    risc0_build::embed_methods_with_options(guests);
    // Tell cargo to watch the guest source directories.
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
        guest_dir.join("babybear-stress/src/main.rs").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        guest_dir.join("minimal-proof/src/main.rs").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        guest_dir.join("sys-rand-echo/src/main.rs").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        guest_dir.join("segment-size-steer/src/main.rs").display()
    );
}

/// Embed guests from `dir`: the `methods.rs` a real build of this crate generated
/// (with `risc0_build`) and the guest binaries it names, all copied into `dir`.
///
/// `methods.rs` names each binary by an absolute path on the machine that built it;
/// those are repointed at the file of the same name in `dir`. The image IDs are kept
/// as generated, so they always match the binaries they were computed from.
fn import_prebuilt_guests(dir: &std::path::Path) {
    let methods_src = dir.join("methods.rs");
    println!("cargo:rerun-if-changed={}", methods_src.display());
    let methods = std::fs::read_to_string(&methods_src).unwrap_or_else(|e| {
        panic!(
            "ZKMINER_RISC0_GUESTS_DIR: reading {}: {e}",
            methods_src.display()
        )
    });

    let mut out = String::new();
    let mut guests = 0;
    for line in methods.lines() {
        // Generated lines are `pub const X_ELF: &[u8] = include_bytes!("<path>");` and
        // `pub const X_PATH: &str = "<path>";`, with the path as a Rust string literal.
        let is_elf = line.contains("include_bytes!(\"");
        let is_path = line.contains("_PATH: &str = \"");
        if !(is_elf || is_path) {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        let start = line.find('"').unwrap() + 1;
        let end = line.rfind('"').unwrap();
        // Unescape the literal's backslashes; a Windows build of it would double them.
        let original = line[start..end].replace("\\\\", "\\");
        let name = original
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_else(|| panic!("no file name in {original:?}"));
        let local = dir.join(name);
        assert!(
            local.is_file(),
            "ZKMINER_RISC0_GUESTS_DIR: {} is missing {name}, which methods.rs names",
            dir.display()
        );
        println!("cargo:rerun-if-changed={}", local.display());
        out.push_str(&line[..start - 1]);
        out.push_str(&format!("{:?}", local.display().to_string()));
        out.push_str(&line[end + 1..]);
        out.push('\n');
        if is_elf {
            guests += 1;
        }
    }
    assert!(
        guests > 0,
        "ZKMINER_RISC0_GUESTS_DIR: {} names no guest binaries",
        methods_src.display()
    );

    let out_dir = std::env::var("OUT_DIR").unwrap();
    std::fs::write(std::path::Path::new(&out_dir).join("methods.rs"), out)
        .expect("failed to write methods.rs");
}
