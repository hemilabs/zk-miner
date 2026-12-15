//! The Keccak STARK stage's query proof of work on a card (risc0-full plan §3.4, App. B.5; protocol
//! 20 `Grind`), simplified: the CUDA, ROCm and Intel workers search with the kernels
//! (`grind/`: `grind_ffi.cu` for CUDA and, through hipcc, ROCm; `grind_sycl.cpp` for Intel) when the
//! host hands them a `Grind`, which the host does only while the card is idle (the plan's kernel
//! beside a running proof, on a grind pipe of its own, is not built). Other builds (the CPU and
//! Metal workers, the Intel worker on Windows, and any build outside Linux and Windows, `build.rs`)
//! have no kernel and refuse.
//!
//! Before its first search the kernel is checked against the CPU grinder on known answers at 12 and
//! 16 bits (from starts that cross a high word and that wrap past the last one), and every nonce it
//! returns is checked again here before it is sent; the host and the CPU unit check it again.

use anyhow::{bail, Result};

/// The most nonces one `Grind` searches before giving up: 2^36, ≈20 s on an RTX 5080 at its idle
/// 3.4 GH/s and ≈50 s on an RX 9070 XT or an Arc A770 (1.3-1.4 GH/s), inside the host's 90-s
/// watchdog; a 32-bit search misses within it with probability e^-16.
pub const MAX_NONCES: u64 = 1 << 36;

/// What a search found.
pub struct Grinded {
    pub nonce: Option<u64>,
    pub attempts: u64,
    pub secs: f64,
}

/// Whether this build has the kernel.
pub fn available() -> bool {
    cfg!(grind_kernel)
}

#[cfg(grind_kernel)]
extern "C" {
    fn zkminer_grind(
        state: *const u8,
        bits: i32,
        start: u64,
        max_nonces: u64,
        nonce_out: *mut u64,
        attempts_out: *mut u64,
        secs_out: *mut f64,
        err: *mut std::os::raw::c_char,
        err_len: usize,
    ) -> i32;
}

#[cfg(grind_kernel)]
fn kernel_search(state: &[u8; 32], bits: u32, start: u64, max_nonces: u64) -> Result<Grinded> {
    let (mut nonce, mut attempts, mut secs) = (0u64, 0u64, 0f64);
    let mut err = vec![0u8; 512];
    let rc = unsafe {
        zkminer_grind(
            state.as_ptr(),
            bits as i32,
            start,
            max_nonces,
            &mut nonce,
            &mut attempts,
            &mut secs,
            err.as_mut_ptr() as *mut std::os::raw::c_char,
            err.len(),
        )
    };
    match rc {
        0 => Ok(Grinded {
            nonce: Some(nonce),
            attempts,
            secs,
        }),
        1 => Ok(Grinded {
            nonce: None,
            attempts,
            secs,
        }),
        _ => {
            let end = err.iter().position(|b| *b == 0).unwrap_or(err.len());
            bail!(
                "the grind kernel failed: {}",
                String::from_utf8_lossy(&err[..end])
            )
        }
    }
}

#[cfg(not(grind_kernel))]
fn kernel_search(_state: &[u8; 32], _bits: u32, _start: u64, _max_nonces: u64) -> Result<Grinded> {
    bail!(NO_KERNEL)
}

const NO_KERNEL: &str =
    "this worker has no proof-of-work kernel (only the CUDA, ROCm and Intel workers on Linux do)";

/// The kernel's known-answer check against the CPU grinder, once per process.
fn self_test() -> Result<()> {
    static DONE: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
    DONE.get_or_init(|| {
        const P: u64 = 2_013_265_921;
        let cases: [(u32, u64); 4] = [
            (12, 0),
            (16, 7 << 32),
            // Crosses into the next high word.
            (16, (3 << 32) | (P - 3000)),
            // Wraps from the last high word to 0.
            (12, ((P - 1) << 32) | (P - 100)),
        ];
        for (i, (bits, start)) in cases.into_iter().enumerate() {
            let state: [u8; 32] = risc0_zkp::core::hash::keccak::keccak256(&[i as u8; 7]).into();
            let want = risc0_zkp::prove::pow::grind_cpu(&state, bits, start);
            let got = kernel_search(&state, bits, start, 1 << 24).map_err(|e| format!("{e:#}"))?;
            if got.nonce != Some(want) {
                return Err(format!(
                    "the grind kernel's self-test failed: case {i} ({bits} bits from {start:#x}) \
                     gave {:?}, the CPU grinder {want:#x}",
                    got.nonce
                ));
            }
        }
        tracing::info!("Keccak proof-of-work kernel: self-test passed (4 known answers)");
        Ok(())
    })
    .clone()
    .map_err(|e| anyhow::anyhow!(e))
}

/// Search `bits` bits of proof of work for `state` from `start` on the card (at most `max_nonces`).
/// A nonce is returned only after it is checked here.
pub fn grind(state: &[u8; 32], bits: u32, start: u64, max_nonces: u64) -> Result<Grinded> {
    if !available() {
        bail!(NO_KERNEL);
    }
    if !(1..=48).contains(&bits) {
        bail!("{bits} bits of proof of work is out of range");
    }
    self_test()?;
    let g = kernel_search(state, bits, start, max_nonces.clamp(1, MAX_NONCES))?;
    if let Some(n) = g.nonce {
        if !risc0_zkp::core::hash::keccak::pow_valid(state, bits, n) {
            bail!("the grind kernel returned nonce {n:#x}, which fails the check");
        }
    }
    Ok(g)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_build_without_the_kernel_refuses() {
        if available() {
            return;
        }
        assert!(grind(&[0; 32], 8, 0, 1000).is_err());
    }
}
