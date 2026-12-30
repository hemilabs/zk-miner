//! The Level Zero devices this process sees, from the Level Zero loader itself (Intel builds).
//!
//! `--list-ze-devices` prints them for the host's GPU discovery: `ZE_AFFINITY_MASK`, which pins a
//! worker to its card, counts each driver's devices in the order Level Zero enumerates them
//! (PCI order under `ZE_ENABLE_PCI_ID_DEVICE_ORDER`), integrated GPUs included. The host finds its
//! discrete cards by PCI address, so without this an Intel integrated GPU, which sits at
//! `0000:00:02.0` before any card, shifted every index by one and put the first card's worker on
//! the integrated GPU.
//!
//! The enumeration is `zkminer_prover_protocol::gpu_devices::ze`, which the SP1 worker asks too.

pub use zkminer_prover_protocol::gpu_devices::ze::devices;

/// Print `ze|driver|index|pci_bus_id|integrated|device_id|name` per device on stdout (the format
/// the host's `parse_ze_device_list` reads; the PCI address is empty where the driver does not
/// report it); exit non-zero if Level Zero cannot enumerate.
pub fn print_devices() {
    match devices() {
        Ok(devices) => {
            for d in devices {
                println!(
                    "ze|{}|{}|{}|{}|{:#06x}|{}",
                    d.driver,
                    d.index,
                    d.pci_bus_id.as_deref().unwrap_or(""),
                    u8::from(d.integrated),
                    d.device_id,
                    d.name
                );
            }
        }
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}
