//! The GPUs this process's GPU runtimes show it, by PCI address: what a worker tells the miner
//! when asked (`WorkerCommand::Devices`, protocol 24), so the miner can check that the card its
//! pin selects is still its slot's card.
//!
//! A pin is a vendor index (`CUDA_VISIBLE_DEVICES`, `HIP_VISIBLE_DEVICES`, `ZE_AFFINITY_MASK`, the
//! SP1 device id), set once at discovery. A card that leaves the device list while the miner runs
//! (disabled in Device Manager, an eGPU unplugged, a laptop's GPU mode switched, a card its driver
//! stopped) renumbers the others, and a respawned worker landed on another slot's card.
//!
//! Each runtime is opened at run time, so no worker links a vendor's library for this, and each is
//! asked as the prover asks it, so the pin applies as it does there: the CUDA driver (`cuInit`
//! reads `CUDA_VISIBLE_DEVICES` and `CUDA_DEVICE_ORDER`), the HIP runtime (`HIP_VISIBLE_DEVICES`)
//! and the Level Zero loader (`ZE_AFFINITY_MASK`). On Windows each is loaded from System32 only,
//! where the vendors' drivers install them (as `trust::restrict_library_search` has every library
//! loaded by name come from beside the program or System32), so no library in a worker's current
//! directory or on `PATH` can stand in for them.
//!
//! Every address is the runtime's own spelling, lowercased (`0000:01:00.0`); the miner compares
//! them as its discovery spells them.

/// Why a query cannot be made on this platform.
#[cfg(not(any(windows, unix)))]
const NOT_HERE: &str = "no GPU runtime is loaded on this platform";

#[cfg(windows)]
mod dl {
    use std::ffi::c_void;

    /// `LOAD_LIBRARY_SEARCH_SYSTEM32` (libloaderapi.h).
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    }

    fn wide(name: &str) -> Vec<u16> {
        name.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// `name` from System32 only. Never freed: the process keeps it, as its prover would.
    pub fn open(name: &str) -> Option<*mut c_void> {
        let name = wide(name);
        // SAFETY: a NUL-terminated wide string; no file handle.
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

#[cfg(unix)]
mod dl {
    use std::ffi::{c_void, CString};

    /// `name` as the dynamic linker finds it. Never closed.
    pub fn open(name: &str) -> Option<*mut c_void> {
        let name = CString::new(name).ok()?;
        // SAFETY: a NUL-terminated name.
        let module = unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        (!module.is_null()).then_some(module)
    }

    /// # Safety
    /// `module` is a loaded module and `name` is NUL-terminated.
    pub unsafe fn symbol(module: *mut c_void, name: &[u8]) -> *mut c_void {
        libc::dlsym(module, name.as_ptr().cast())
    }
}

/// The first of `names` that loads (from System32 only on Windows), or why none did.
#[cfg(any(windows, unix))]
fn open_first(names: &[&str], what: &str) -> Result<*mut std::ffi::c_void, String> {
    names
        .iter()
        .find_map(|name| dl::open(name))
        .ok_or_else(|| format!("cannot load {what} ({})", names.join(", ")))
}

/// Symbol `$name` of `$module` as a function of type `$ty`, or why not. Unsafe: `$ty` must be the
/// function's true signature.
#[cfg(any(windows, unix))]
macro_rules! function {
    ($module:expr, $name:literal, $ty:ty) => {{
        let p = dl::symbol($module, concat!($name, "\0").as_bytes());
        if p.is_null() {
            Err(concat!("the runtime has no ", $name).to_string())
        } else {
            Ok(std::mem::transmute::<*mut std::ffi::c_void, $ty>(p))
        }
    }};
}

/// A PCI bus id a runtime wrote into `buf`, lowercased.
///
/// # Safety
/// `buf` holds a NUL-terminated string.
#[cfg(any(windows, unix))]
unsafe fn bus_id(buf: &[std::ffi::c_char]) -> String {
    std::ffi::CStr::from_ptr(buf.as_ptr())
        .to_string_lossy()
        .trim()
        .to_lowercase()
}

/// The CUDA driver's devices, as `CUDA_VISIBLE_DEVICES` and `CUDA_DEVICE_ORDER` leave them.
pub mod cuda {
    #[cfg(any(windows, unix))]
    use super::{bus_id, dl, open_first};
    #[cfg(any(windows, unix))]
    use std::ffi::{c_char, c_int};

    /// `CUDA_ERROR_NO_DEVICE` (cuda.h): none installed, or the pin names none.
    #[cfg(any(windows, unix))]
    const NO_DEVICE: c_int = 100;

    // `CUDAAPI` is `__stdcall` on Windows (the same as C on x86-64).
    #[cfg(any(windows, unix))]
    type Init = unsafe extern "system" fn(u32) -> c_int;
    #[cfg(any(windows, unix))]
    type DeviceGetCount = unsafe extern "system" fn(*mut c_int) -> c_int;
    #[cfg(any(windows, unix))]
    type DeviceGet = unsafe extern "system" fn(*mut c_int, c_int) -> c_int;
    #[cfg(any(windows, unix))]
    type DeviceGetPciBusId = unsafe extern "system" fn(*mut c_char, c_int, c_int) -> c_int;

    #[cfg(windows)]
    const LIBRARIES: &[&str] = &["nvcuda.dll"];
    #[cfg(target_os = "macos")]
    const LIBRARIES: &[&str] = &[];
    #[cfg(all(unix, not(target_os = "macos")))]
    const LIBRARIES: &[&str] = &["libcuda.so.1"];

    #[cfg(any(windows, unix))]
    struct Driver {
        count: DeviceGetCount,
        get: DeviceGet,
        pci: DeviceGetPciBusId,
    }

    #[cfg(any(windows, unix))]
    impl Driver {
        /// The driver, initialised; `None` when it shows this process no device.
        fn open() -> Result<Option<Driver>, String> {
            if LIBRARIES.is_empty() {
                return Err("there is no CUDA driver on this platform".to_string());
            }
            let module = open_first(LIBRARIES, "the CUDA driver")?;
            // SAFETY: each symbol is cast to its cuda.h signature.
            unsafe {
                let init: Init = function!(module, "cuInit", Init)?;
                let driver = Driver {
                    count: function!(module, "cuDeviceGetCount", DeviceGetCount)?,
                    get: function!(module, "cuDeviceGet", DeviceGet)?,
                    pci: function!(module, "cuDeviceGetPCIBusId", DeviceGetPciBusId)?,
                };
                match init(0) {
                    0 => Ok(Some(driver)),
                    NO_DEVICE => Ok(None),
                    err => Err(format!("cuInit failed: {err}")),
                }
            }
        }

        fn count(&self) -> Result<u32, String> {
            let mut n: c_int = 0;
            // SAFETY: a local the call writes.
            match unsafe { (self.count)(&mut n) } {
                0 => Ok(n.max(0) as u32),
                err => Err(format!("cuDeviceGetCount failed: {err}")),
            }
        }

        fn pci_bus_id(&self, ordinal: u32) -> Result<String, String> {
            let mut device: c_int = 0;
            let mut buf = [0 as c_char; 64];
            // SAFETY: locals sized as each call is told; `ordinal` is below the device count.
            unsafe {
                let err = (self.get)(&mut device, ordinal as c_int);
                if err != 0 {
                    return Err(format!("cuDeviceGet({ordinal}) failed: {err}"));
                }
                let err = (self.pci)(buf.as_mut_ptr(), buf.len() as c_int, device);
                if err != 0 {
                    return Err(format!("cuDeviceGetPCIBusId({ordinal}) failed: {err}"));
                }
                Ok(bus_id(&buf))
            }
        }
    }

    /// The PCI address of each CUDA device this process sees, in the driver's order: with
    /// `CUDA_VISIBLE_DEVICES` set to one index, that card alone, or none where the index names
    /// no card.
    pub fn pci_bus_ids() -> Result<Vec<String>, String> {
        #[cfg(any(windows, unix))]
        {
            let Some(driver) = Driver::open()? else {
                return Ok(Vec::new());
            };
            (0..driver.count()?).map(|i| driver.pci_bus_id(i)).collect()
        }
        #[cfg(not(any(windows, unix)))]
        Err(super::NOT_HERE.to_string())
    }

    /// The PCI address of CUDA device `ordinal` in the driver's order, `None` where this process
    /// sees no such device: the card an SP1 server is given when its SDK sets
    /// `CUDA_VISIBLE_DEVICES=<ordinal>` on it, under the same `CUDA_DEVICE_ORDER`.
    pub fn pci_bus_id(ordinal: u32) -> Result<Option<String>, String> {
        #[cfg(any(windows, unix))]
        {
            let Some(driver) = Driver::open()? else {
                return Ok(None);
            };
            if ordinal >= driver.count()? {
                return Ok(None);
            }
            driver.pci_bus_id(ordinal).map(Some)
        }
        #[cfg(not(any(windows, unix)))]
        {
            let _ = ordinal;
            Err(super::NOT_HERE.to_string())
        }
    }
}

/// The HIP runtime's devices, as `HIP_VISIBLE_DEVICES` leaves them.
pub mod hip {
    #[cfg(any(windows, unix))]
    use super::{bus_id, dl, open_first};
    #[cfg(any(windows, unix))]
    use std::ffi::{c_char, c_int};

    /// `hipErrorNoDevice` (hip_runtime_api.h).
    #[cfg(any(windows, unix))]
    const NO_DEVICE: c_int = 100;

    #[cfg(any(windows, unix))]
    type GetDeviceCount = unsafe extern "C" fn(*mut c_int) -> c_int;
    #[cfg(any(windows, unix))]
    type DeviceGetPciBusId = unsafe extern "C" fn(*mut c_char, c_int, c_int) -> c_int;

    /// HIP 7's, 6's and 5's runtime: AMD's Windows driver installs the one its HIP SDK pairs with.
    #[cfg(windows)]
    const LIBRARIES: &[&str] = &["amdhip64_7.dll", "amdhip64_6.dll", "amdhip64.dll"];
    #[cfg(target_os = "macos")]
    const LIBRARIES: &[&str] = &[];
    #[cfg(all(unix, not(target_os = "macos")))]
    const LIBRARIES: &[&str] = &["libamdhip64.so", "libamdhip64.so.7", "libamdhip64.so.6"];

    /// The PCI address of each HIP device this process sees, in the runtime's order: with
    /// `HIP_VISIBLE_DEVICES` set to one index, that card alone, or none where it names no card.
    pub fn pci_bus_ids() -> Result<Vec<String>, String> {
        #[cfg(any(windows, unix))]
        {
            if LIBRARIES.is_empty() {
                return Err("there is no HIP runtime on this platform".to_string());
            }
            let module = open_first(LIBRARIES, "the HIP runtime")?;
            // SAFETY: each symbol is cast to its hip_runtime_api.h signature, and each call gets
            // locals sized as it is told.
            unsafe {
                let count: GetDeviceCount = function!(module, "hipGetDeviceCount", GetDeviceCount)?;
                let pci: DeviceGetPciBusId =
                    function!(module, "hipDeviceGetPCIBusId", DeviceGetPciBusId)?;
                let mut n: c_int = 0;
                match count(&mut n) {
                    0 => {}
                    NO_DEVICE => return Ok(Vec::new()),
                    err => return Err(format!("hipGetDeviceCount failed: {err}")),
                }
                (0..n.max(0))
                    .map(|device| {
                        let mut buf = [0 as c_char; 64];
                        match pci(buf.as_mut_ptr(), buf.len() as c_int, device) {
                            0 => Ok(bus_id(&buf)),
                            err => Err(format!("hipDeviceGetPCIBusId({device}) failed: {err}")),
                        }
                    })
                    .collect()
            }
        }
        #[cfg(not(any(windows, unix)))]
        Err(super::NOT_HERE.to_string())
    }
}

/// The Level Zero loader's GPU devices, as `ZE_AFFINITY_MASK` leaves them.
pub mod ze {
    #[cfg(any(windows, unix))]
    use super::{dl, open_first};
    #[cfg(any(windows, unix))]
    use std::ffi::{c_char, c_void, CStr};

    #[cfg(any(windows, unix))]
    type Handle = *mut c_void;
    #[cfg(any(windows, unix))]
    type ZeResult = u32;

    /// `ZE_STRUCTURE_TYPE_DEVICE_PROPERTIES` and `ZE_STRUCTURE_TYPE_PCI_EXT_PROPERTIES` (ze_api.h).
    #[cfg(any(windows, unix))]
    const STYPE_DEVICE_PROPERTIES: u32 = 0x3;
    #[cfg(any(windows, unix))]
    const STYPE_PCI_EXT_PROPERTIES: u32 = 0x10008;
    /// `ZE_INIT_FLAG_GPU_ONLY`, `ZE_DEVICE_TYPE_GPU`, `ZE_DEVICE_PROPERTY_FLAG_INTEGRATED`.
    #[cfg(any(windows, unix))]
    const INIT_FLAG_GPU_ONLY: u32 = 1;
    #[cfg(any(windows, unix))]
    const DEVICE_TYPE_GPU: u32 = 1;
    #[cfg(any(windows, unix))]
    const DEVICE_PROPERTY_FLAG_INTEGRATED: u32 = 1;

    /// `ze_device_properties_t`, field for field (ze_api.h, 1.x).
    #[cfg(any(windows, unix))]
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
    #[cfg(any(windows, unix))]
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
    #[cfg(all(any(windows, unix), target_pointer_width = "64"))]
    const _: () = assert!(std::mem::size_of::<DeviceProperties>() == 368);
    #[cfg(all(any(windows, unix), target_pointer_width = "64"))]
    const _: () = assert!(std::mem::size_of::<PciProperties>() == 48);

    #[cfg(any(windows, unix))]
    type ZeInit = unsafe extern "C" fn(u32) -> ZeResult;
    #[cfg(any(windows, unix))]
    type ZeDriverGet = unsafe extern "C" fn(*mut u32, *mut Handle) -> ZeResult;
    #[cfg(any(windows, unix))]
    type ZeDeviceGet = unsafe extern "C" fn(Handle, *mut u32, *mut Handle) -> ZeResult;
    #[cfg(any(windows, unix))]
    type ZeDeviceGetProperties = unsafe extern "C" fn(Handle, *mut DeviceProperties) -> ZeResult;
    #[cfg(any(windows, unix))]
    type ZeDevicePciGetPropertiesExt = unsafe extern "C" fn(Handle, *mut PciProperties) -> ZeResult;

    #[cfg(windows)]
    const LOADER: &str = "ze_loader.dll";
    #[cfg(unix)]
    const LOADER: &str = "libze_loader.so.1";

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

    /// The GPU devices Level Zero enumerates, driver by driver, or what stopped the enumeration.
    pub fn devices() -> Result<Vec<ZeDevice>, String> {
        #[cfg(any(windows, unix))]
        {
            let module = open_first(&[LOADER], "the Level Zero loader")?;
            // SAFETY: each symbol is cast to its ze_api.h signature; every call gets locals sized
            // as it is told, and the property structs carry their stype with no extension chain.
            unsafe {
                let init: ZeInit = function!(module, "zeInit", ZeInit)?;
                let driver_get: ZeDriverGet = function!(module, "zeDriverGet", ZeDriverGet)?;
                let device_get: ZeDeviceGet = function!(module, "zeDeviceGet", ZeDeviceGet)?;
                let get_props: ZeDeviceGetProperties =
                    function!(module, "zeDeviceGetProperties", ZeDeviceGetProperties)?;
                let get_pci: Option<ZeDevicePciGetPropertiesExt> = function!(
                    module,
                    "zeDevicePciGetPropertiesExt",
                    ZeDevicePciGetPropertiesExt
                )
                .ok();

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
        #[cfg(not(any(windows, unix)))]
        Err(super::NOT_HERE.to_string())
    }

    /// The PCI address of each GPU device Level Zero shows this process, empty for one whose
    /// driver does not report it (which matches no card): with `ZE_AFFINITY_MASK` set to one
    /// index, that index on every driver.
    pub fn pci_bus_ids() -> Result<Vec<String>, String> {
        devices().map(|devices| {
            devices
                .into_iter()
                .map(|d| d.pci_bus_id.unwrap_or_default())
                .collect()
        })
    }
}

#[cfg(test)]
mod tests {
    /// Run in a child of this test binary: print what each runtime shows this process, one line per
    /// runtime, for `the_pin_is_honoured`. A no-op in an ordinary run.
    #[test]
    fn print_devices_for_a_parent() {
        if std::env::var_os("ZKMINER_TEST_PRINT_GPU_DEVICES").is_none() {
            return;
        }
        println!("cuda={:?}", super::cuda::pci_bus_ids());
        println!("cuda0={:?}", super::cuda::pci_bus_id(0));
    }

    /// The live check on a host with an NVIDIA card: the CUDA driver names the cards nvidia-smi
    /// lists, and a process pinned to an index sees that card alone, or none for an index no
    /// card has. Skipped where nvidia-smi lists no card.
    #[test]
    fn the_cuda_pin_is_honoured() {
        let smi = crate::trust::nvidia_smi()
            .args(["--query-gpu=pci.bus_id", "--format=csv,noheader"])
            .output();
        let listed: Vec<String> = match smi {
            Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(|l| l.trim().to_lowercase())
                .filter(|l| !l.is_empty())
                .collect(),
            _ => Vec::new(),
        };
        if listed.is_empty() {
            eprintln!("nvidia-smi lists no card: skipping");
            return;
        }
        // nvidia-smi spells the domain with 8 digits, the driver with 4.
        let short = |id: &str| {
            id.split_once(':').map_or(id.to_string(), |(d, rest)| {
                format!("{}:{rest}", &d[d.len().saturating_sub(4)..])
            })
        };
        let listed: Vec<String> = listed.iter().map(|l| short(l)).collect();
        let child = |pin: Option<&str>| {
            let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
            cmd.args([
                "--exact",
                "gpu_devices::tests::print_devices_for_a_parent",
                "--nocapture",
            ])
            .env("ZKMINER_TEST_PRINT_GPU_DEVICES", "1")
            .env("CUDA_DEVICE_ORDER", "PCI_BUS_ID");
            match pin {
                Some(pin) => cmd.env("CUDA_VISIBLE_DEVICES", pin),
                None => cmd.env_remove("CUDA_VISIBLE_DEVICES"),
            };
            String::from_utf8_lossy(&cmd.output().unwrap().stdout).to_string()
        };
        let all = child(None);
        assert!(all.contains(&format!("cuda=Ok({listed:?})")), "{all}");
        let first = child(Some("0"));
        assert!(
            first.contains(&format!("cuda=Ok([{:?}])", listed[0])),
            "{first}"
        );
        assert!(
            first.contains(&format!("cuda0=Ok(Some({:?}))", listed[0])),
            "{first}"
        );
        let none = child(Some("57"));
        assert!(none.contains("cuda=Ok([])"), "{none}");
        assert!(none.contains("cuda0=Ok(None)"), "{none}");
    }

    /// Where a Level Zero loader is installed, its listing is the risc0 Intel worker's (the same
    /// code, moved here), and an address it gives is spelled as discovery spells one.
    #[test]
    fn the_level_zero_listing_spells_addresses_as_discovery_does() {
        let Ok(devices) = super::ze::devices() else {
            eprintln!("no Level Zero loader: skipping");
            return;
        };
        for d in &devices {
            if let Some(pci) = &d.pci_bus_id {
                assert_eq!(pci.len(), "0000:00:00.0".len(), "{pci}");
                assert_eq!(pci, &pci.to_lowercase());
            }
            eprintln!(
                "ze: driver {} index {} {:?} {}",
                d.driver, d.index, d.pci_bus_id, d.name
            );
        }
    }

    /// A HIP runtime that is there answers (any card it shows is listed by address), and one that
    /// is not is an error, never an empty listing.
    #[test]
    fn the_hip_listing_answers_or_says_why() {
        match super::hip::pci_bus_ids() {
            Ok(ids) => {
                for id in &ids {
                    assert!(id.contains(':') && id.contains('.'), "{id}");
                }
                eprintln!("hip: {ids:?}");
            }
            Err(why) => {
                assert!(!why.is_empty());
                eprintln!("hip: {why}");
            }
        }
    }
}
