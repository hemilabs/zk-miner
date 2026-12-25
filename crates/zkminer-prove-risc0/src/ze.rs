//! The Level Zero devices this process sees, from the Level Zero loader itself (Intel builds).
//!
//! `--list-ze-devices` prints them for the host's GPU discovery: `ZE_AFFINITY_MASK`, which pins a
//! worker to its card, counts each driver's devices in the order Level Zero enumerates them
//! (PCI order under `ZE_ENABLE_PCI_ID_DEVICE_ORDER`), integrated GPUs included. The host finds its
//! discrete cards by PCI address, so without this an Intel integrated GPU, which sits at
//! `0000:00:02.0` before any card, shifted every index by one and put the first card's worker on
//! the integrated GPU.
//!
//! The loader is opened at run time (`ze_loader.dll` on Windows, installed with the driver in System32 and loaded from there only;
//! `libze_loader.so.1` elsewhere, found through this binary's rpath like the SYCL runtime finds it),
//! so the listing reads the same drivers the prover will.

use std::ffi::{c_char, c_void, CStr};

type Handle = *mut c_void;
type ZeResult = u32;

/// `ZE_STRUCTURE_TYPE_DEVICE_PROPERTIES` and `ZE_STRUCTURE_TYPE_PCI_EXT_PROPERTIES` (ze_api.h).
const STYPE_DEVICE_PROPERTIES: u32 = 0x3;
const STYPE_PCI_EXT_PROPERTIES: u32 = 0x10008;
/// `ZE_INIT_FLAG_GPU_ONLY`, `ZE_DEVICE_TYPE_GPU`, `ZE_DEVICE_PROPERTY_FLAG_INTEGRATED`.
const INIT_FLAG_GPU_ONLY: u32 = 1;
const DEVICE_TYPE_GPU: u32 = 1;
const DEVICE_PROPERTY_FLAG_INTEGRATED: u32 = 1;

/// `ze_device_properties_t`, field for field (ze_api.h, 1.x).
#[repr(C)]
struct DeviceProperties {
    stype: u32,
    _p_next: *mut c_void,
    device_type: u32,
    _vendor_id: u32,
    device_id: u32,
    flags: u32,
    _subdevice_id: u32,
    _core_clock_rate: u32,
    _max_mem_alloc_size: u64,
    _max_hardware_contexts: u32,
    _max_command_queue_priority: u32,
    _num_threads_per_eu: u32,
    _physical_eu_simd_width: u32,
    _num_eus_per_subslice: u32,
    _num_subslices_per_slice: u32,
    _num_slices: u32,
    _timer_resolution: u64,
    _timestamp_valid_bits: u32,
    _kernel_timestamp_valid_bits: u32,
    _uuid: [u8; 16],
    name: [c_char; 256],
}

/// `ze_pci_ext_properties_t` (`ze_pci_address_ext_t` then `ze_pci_speed_ext_t`).
#[repr(C)]
struct PciProperties {
    stype: u32,
    _p_next: *mut c_void,
    domain: u32,
    bus: u32,
    device: u32,
    function: u32,
    _gen_version: i32,
    _width: i32,
    _max_bandwidth: i64,
}

// The layouts ze_api.h gives them on 64-bit targets.
const _: () = assert!(std::mem::size_of::<DeviceProperties>() == 368);
const _: () = assert!(std::mem::size_of::<PciProperties>() == 48);

type ZeInit = unsafe extern "C" fn(u32) -> ZeResult;
type ZeDriverGet = unsafe extern "C" fn(*mut u32, *mut Handle) -> ZeResult;
type ZeDeviceGet = unsafe extern "C" fn(Handle, *mut u32, *mut Handle) -> ZeResult;
type ZeDeviceGetProperties = unsafe extern "C" fn(Handle, *mut DeviceProperties) -> ZeResult;
type ZeDevicePciGetPropertiesExt = unsafe extern "C" fn(Handle, *mut PciProperties) -> ZeResult;

pub struct ZeDevice {
    /// The driver this device belongs to, in the loader's order.
    pub driver: u32,
    /// The device's index within its driver: what `ZE_AFFINITY_MASK` selects it by.
    pub index: u32,
    /// "0000:03:00.0", lowercase; `None` where the driver does not report it.
    pub pci_bus_id: Option<String>,
    pub integrated: bool,
    pub device_id: u32,
    pub name: String,
}

#[cfg(windows)]
mod dl {
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    }

    /// `LOAD_LIBRARY_SEARCH_SYSTEM32`: the library and what it imports from System32 only.
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

    /// The loader the Intel graphics driver installs in System32, which the SYCL runtime's Level
    /// Zero adapter ends up with too (nothing ships another beside this binary). From System32
    /// only: by name alone it would also be looked for in the current directory and in every
    /// `PATH` directory, and the listing runs at the miner's own integrity. Never freed: the
    /// process exits after the listing.
    pub fn open() -> Option<*mut c_void> {
        let name: Vec<u16> = "ze_loader.dll\0".encode_utf16().collect();
        // SAFETY: a NUL-terminated wide string, no file handle, documented flags.
        let module = unsafe {
            LoadLibraryExW(
                name.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        (!module.is_null()).then_some(module)
    }

    /// # Safety
    /// `module` is a loaded module and `name` is NUL-terminated.
    pub unsafe fn symbol(module: *mut c_void, name: &[u8]) -> *mut c_void {
        GetProcAddress(module, name.as_ptr())
    }
}

#[cfg(not(windows))]
mod dl {
    use std::ffi::c_void;

    pub fn open() -> Option<*mut c_void> {
        // SAFETY: a NUL-terminated name; the handle is never closed (the process exits after).
        let module = unsafe {
            libc::dlopen(
                c"libze_loader.so.1".as_ptr(),
                libc::RTLD_NOW | libc::RTLD_LOCAL,
            )
        };
        (!module.is_null()).then_some(module)
    }

    /// # Safety
    /// `module` is a loaded module and `name` is NUL-terminated.
    pub unsafe fn symbol(module: *mut c_void, name: &[u8]) -> *mut c_void {
        libc::dlsym(module, name.as_ptr().cast())
    }
}

/// The GPU devices Level Zero enumerates, driver by driver, or what stopped the enumeration.
pub fn devices() -> Result<Vec<ZeDevice>, String> {
    let module = dl::open().ok_or("cannot open the Level Zero loader")?;
    // SAFETY: each symbol is cast to its ze_api.h signature; every call gets locals sized as it is
    // told, and the property structs carry their stype with no extension chain.
    unsafe {
        macro_rules! sym {
            ($name:literal, $ty:ty) => {{
                let p = dl::symbol(module, concat!($name, "\0").as_bytes());
                if p.is_null() {
                    None
                } else {
                    Some(std::mem::transmute::<*mut c_void, $ty>(p))
                }
            }};
        }
        let init = sym!("zeInit", ZeInit).ok_or("the Level Zero loader has no zeInit")?;
        let driver_get =
            sym!("zeDriverGet", ZeDriverGet).ok_or("the Level Zero loader has no zeDriverGet")?;
        let device_get =
            sym!("zeDeviceGet", ZeDeviceGet).ok_or("the Level Zero loader has no zeDeviceGet")?;
        let get_props = sym!("zeDeviceGetProperties", ZeDeviceGetProperties)
            .ok_or("the Level Zero loader has no zeDeviceGetProperties")?;
        let get_pci = sym!("zeDevicePciGetPropertiesExt", ZeDevicePciGetPropertiesExt);

        let err = init(INIT_FLAG_GPU_ONLY);
        if err != 0 {
            return Err(format!("zeInit failed: {err:#x}"));
        }
        let mut count = 0u32;
        let err = driver_get(&mut count, std::ptr::null_mut());
        if err != 0 {
            return Err(format!("zeDriverGet failed: {err:#x}"));
        }
        let mut drivers = vec![std::ptr::null_mut(); count as usize];
        let err = driver_get(&mut count, drivers.as_mut_ptr());
        if err != 0 {
            return Err(format!("zeDriverGet failed: {err:#x}"));
        }
        drivers.truncate(count as usize);

        let mut out = Vec::new();
        for (d, &driver) in drivers.iter().enumerate() {
            let mut n = 0u32;
            if device_get(driver, &mut n, std::ptr::null_mut()) != 0 {
                continue;
            }
            let mut handles = vec![std::ptr::null_mut(); n as usize];
            if device_get(driver, &mut n, handles.as_mut_ptr()) != 0 {
                continue;
            }
            handles.truncate(n as usize);
            for (i, &device) in handles.iter().enumerate() {
                let mut props: DeviceProperties = std::mem::zeroed();
                props.stype = STYPE_DEVICE_PROPERTIES;
                let err = get_props(device, &mut props);
                if err != 0 {
                    return Err(format!("zeDeviceGetProperties failed: {err:#x}"));
                }
                if props.device_type != DEVICE_TYPE_GPU {
                    continue;
                }
                let pci_bus_id = get_pci.and_then(|get_pci| {
                    let mut pci: PciProperties = std::mem::zeroed();
                    pci.stype = STYPE_PCI_EXT_PROPERTIES;
                    (get_pci(device, &mut pci) == 0).then(|| {
                        format!(
                            "{:04x}:{:02x}:{:02x}.{:x}",
                            pci.domain, pci.bus, pci.device, pci.function
                        )
                    })
                });
                let name = props.name.map(|c| c as u8);
                let name = CStr::from_bytes_until_nul(&name)
                    .map(|n| n.to_string_lossy().trim().to_string())
                    .unwrap_or_default();
                out.push(ZeDevice {
                    driver: d as u32,
                    index: i as u32,
                    pci_bus_id,
                    integrated: props.flags & DEVICE_PROPERTY_FLAG_INTEGRATED != 0,
                    device_id: props.device_id,
                    name,
                });
            }
        }
        Ok(out)
    }
}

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
