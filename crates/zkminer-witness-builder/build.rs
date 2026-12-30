// Windows: the manifest every zk-miner program embeds (UTF-8 as its ANSI code page, long paths).
#[path = "../zkminer-prover-protocol/src/windows_manifest.rs"]
mod windows_manifest;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    windows_manifest::embed_in_this_crates_binaries();
}
