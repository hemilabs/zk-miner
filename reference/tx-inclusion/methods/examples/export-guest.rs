//! Writes the tx-inclusion guest's program binary to a file and prints its image id.
//!
//! ```text
//! cargo run -p hemiprove-tx-inclusion-methods --example export-guest -- out.bin
//! ```

use hemiprove_tx_inclusion_methods::{TX_INCLUSION_ELF, TX_INCLUSION_ID};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [out] = args.as_slice() else {
        eprintln!("usage: export-guest <file>");
        std::process::exit(2);
    };
    std::fs::write(out, TX_INCLUSION_ELF).unwrap_or_else(|e| panic!("writing {out}: {e}"));
    // The image id's bytes are its words, little-endian (risc0's `Digest`).
    let bytes: Vec<u8> = TX_INCLUSION_ID
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    println!("0x{}", hex::encode(bytes));
}
