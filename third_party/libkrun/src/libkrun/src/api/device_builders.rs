use std::collections::HashMap;
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
use std::ffi::CString;
use std::io::IsTerminal;
use std::marker::PhantomData;
#[cfg(all(feature = "net", not(target_os = "windows")))]
use std::os::fd::OwnedFd;
#[cfg(target_os = "linux")]
use std::os::fd::RawFd;
#[cfg(not(target_os = "windows"))]
use std::os::fd::{AsRawFd, BorrowedFd};
#[cfg(all(feature = "net", target_os = "windows"))]
use std::os::windows::io::OwnedHandle;
#[cfg(target_os = "windows")]
use std::os::windows::io::{AsRawHandle, BorrowedHandle};
use std::path::PathBuf;
use std::sync::atomic::AtomicI32;
use std::sync::{Arc, Mutex};
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
use std::time::Duration;

use crate::vmm::Vmm;
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
use crate::vmm::builder::attach_pci_device;
use crate::vmm::builder::{attach_mmio_device, setup_terminal_raw_mode};
use crate::vmm::device_manager::shm::ShmManager;
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
use devices::display::PhysicalSize as PhysicalSizeEdid;
#[cfg(any(feature = "gpu", feature = "vhost-user"))]
use devices::display::{DisplayInfo, DisplayInfoEdid, PhysicalSize};
use devices::legacy::IrqChip;
#[cfg(feature = "blk")]
use devices::virtio::block::{DiskFormat, SyncMode};
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
use devices::virtio::fs::virtual_entry::{VirtualDirEntry, VirtualEntry, VirtualEntryContent};
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
pub use devices::virtio::passthrough::CachePolicy as FsCachePolicy;
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
use devices::virtio::passthrough::PermissionSemantics;
// Local patch, see VENDOR.md.
#[cfg(all(target_os = "linux", not(any(feature = "tee", feature = "aws-nitro"))))]
pub use devices::virtio::passthrough::held_inodes as fs_held_inodes;
// Local patch, see VENDOR.md.
#[cfg(all(target_os = "linux", not(any(feature = "tee", feature = "aws-nitro"))))]
pub use devices::virtio::fs::fd_pressure::{
    released as fs_released_inodes, wait as fs_wait_starved,
};
// Local patch, see VENDOR.md.
#[cfg(all(target_os = "linux", not(any(feature = "tee", feature = "aws-nitro"))))]
pub use devices::virtio::fs::nested_poll_window as fs_nested_poll_window;
use devices::virtio::{PortDescription, VirtioDevice, VirtioShmRegion, VmmExitObserver, port_io};
#[cfg(feature = "input")]
use krun_input;
use polly::event_manager::{EventManager, Subscriber};
use vm_memory::GuestMemoryMmap;
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
use vm_memory::{Address, GuestMemoryBackend};

use super::error::VmmError;
use super::export_bitflags;

/// Requirements a device declares before the VM's memory layout is fixed.
/// `#[non_exhaustive]` allows adding new fields in minor releases.
#[derive(Default)]
#[non_exhaustive]
pub struct DeviceRequirements {
    /// Size of shared memory (DAX) window needed, if any.
    pub shm_size: Option<usize>,
    // TODO: unify fs and gpu shm into a single SHM abstraction
    /// GPU shared memory size, if this is a GPU device.
    #[cfg(feature = "gpu")]
    pub gpu_shm: Option<usize>,
    /// Whether this device needs process-shareable memory (vhost-user).
    pub process_shareable_memory: bool,
}

/// Context provided to devices during attachment.
///
/// This struct wraps internal VMM state and exposes a stable set of capability
/// methods. Adding new methods is a non-breaking (semver-minor) change.
/// Devices call these methods in their [`AttachDevice::attach`] implementation
/// instead of interacting with VMM internals directly.
#[allow(clippy::type_complexity)]
pub struct AttachContext<'a> {
    vmm: &'a mut Vmm,
    event_manager: &'a mut EventManager,
    #[allow(dead_code)]
    shm_manager: &'a ShmManager,
    intc: IrqChip,
    device_index: usize,
    register_fn: Box<
        dyn Fn(&mut Vmm, String, IrqChip, Arc<Mutex<dyn VirtioDevice>>) -> Result<(), VmmError>
            + 'a,
    >,
    #[cfg(target_os = "macos")]
    map_sender: Option<crossbeam_channel::Sender<utils::worker_message::WorkerMessage>>,
}

impl<'a> AttachContext<'a> {
    /// Give the paravirtual BIOS a disk, when the VM boots through it (local patch).
    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "blk"))]
    pub(crate) fn add_bios_disk(
        &mut self,
        disk: impl FnOnce(
            Arc<std::sync::atomic::AtomicBool>,
        ) -> std::io::Result<Box<dyn devices::legacy::BiosDisk>>,
    ) -> Result<(), VmmError> {
        if let (Some(disks), Some(handover)) = (&mut self.vmm.bios_disks, &self.vmm.bios_handover) {
            let disk = disk(handover.clone())
                .map_err(|e| VmmError::Internal(format!("BIOS disk: {e}")))?;
            disks.push(disk);
        }
        Ok(())
    }

    pub(crate) fn new_mmio(
        vmm: &'a mut Vmm,
        event_manager: &'a mut EventManager,
        shm_manager: &'a ShmManager,
        intc: IrqChip,
        device_index: usize,
        #[cfg(target_os = "macos")] map_sender: Option<
            crossbeam_channel::Sender<utils::worker_message::WorkerMessage>,
        >,
    ) -> Self {
        Self {
            vmm,
            event_manager,
            shm_manager,
            intc,
            device_index,
            register_fn: Box::new(|vmm, id, intc, device| {
                attach_mmio_device(vmm, id, intc, device)
                    .map_err(|e| VmmError::Internal(format!("{e:?}")))?;
                Ok(())
            }),
            #[cfg(target_os = "macos")]
            map_sender,
        }
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    pub(crate) fn new_pci(
        vmm: &'a mut Vmm,
        event_manager: &'a mut EventManager,
        shm_manager: &'a ShmManager,
        intc: IrqChip,
        device_index: usize,
    ) -> Self {
        Self {
            vmm,
            event_manager,
            shm_manager,
            intc,
            device_index,
            register_fn: Box::new(|vmm, id, intc, device| {
                attach_pci_device(vmm, id, intc, device)
                    .map_err(|e| VmmError::Internal(format!("{e:?}")))?;
                Ok(())
            }),
            #[cfg(target_os = "macos")]
            map_sender: None,
        }
    }

    /// Register a virtio device on the transport bus.
    ///
    /// The actual transport (MMIO or PCI) is determined by which
    /// [`DeviceManager`] the device was added to.
    pub fn register(
        &mut self,
        id: &str,
        device: Arc<Mutex<dyn VirtioDevice>>,
    ) -> Result<(), VmmError> {
        (self.register_fn)(self.vmm, id.to_string(), self.intc.clone(), device)
    }

    /// The guest's RAM, `(start, len)`: its memory regions but the firmware image (on x86_64
    /// where it says, on aarch64 below RAM), the shared-memory windows above RAM, and on Unix
    /// the kernel bundle libkrun maps without owning it (local patch).
    pub(crate) fn ram_ranges(&self) -> Vec<(u64, u64)> {
        use vm_memory::{GuestMemoryBackend, GuestMemoryRegion};
        let info = &self.vmm.arch_memory_info;
        let regions = self.vmm.guest_memory.iter().map(|region| {
            #[cfg(unix)]
            let owned = region.owned();
            #[cfg(not(unix))]
            let owned = true;
            (region.start_addr().0, region.len(), owned)
        });
        let firmware = cfg!(target_arch = "x86_64").then_some(info.firmware_addr);
        #[cfg(target_arch = "aarch64")]
        let ram_start = info.ram_start_addr;
        #[cfg(not(target_arch = "aarch64"))]
        let ram_start = 0;
        ram_ranges(regions, ram_start, info.shm_start_addr, firmware)
    }

    /// Whether the vCPUs are frozen, kept up to date by the VMM (local patch).
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(crate) fn paused_flag(&self) -> Arc<std::sync::atomic::AtomicBool> {
        self.vmm.paused_flag.clone()
    }

    /// Subscribe a device to the event loop for epoll-based I/O.
    pub fn subscribe_events(
        &mut self,
        subscriber: Arc<Mutex<dyn Subscriber>>,
    ) -> Result<(), VmmError> {
        self.event_manager
            .add_subscriber(subscriber)
            .map_err(|e| VmmError::Internal(format!("{e:?}")))
    }

    /// Register a cleanup callback invoked on VM shutdown.
    pub fn push_exit_observer(&mut self, observer: Arc<Mutex<dyn VmmExitObserver>>) {
        self.vmm.exit_observers.push(observer);
    }

    /// The VM's exit code. Devices (e.g. virtiofs) can write to this
    /// to communicate an exit code to the host.
    pub fn exit_code(&self) -> &Arc<AtomicI32> {
        &self.vmm.exit_code
    }

    /// Put an xHCI controller carrying `devices` on the PCI bus (local patch, see
    /// VENDOR.md). Only a [`PciDeviceManager`]'s devices can.
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    pub fn register_usb_controller(
        &mut self,
        devices: Vec<Box<dyn devices::usb::UsbDevice>>,
    ) -> Result<(), VmmError> {
        let vm = self.vmm.vm.fd_shared();
        let guest_memory = self.vmm.guest_memory.clone();
        self.vmm
            .pci_device_manager
            .as_mut()
            .ok_or_else(|| VmmError::Internal("a USB controller needs the PCI bus".into()))?
            .register_xhci(vm, guest_memory, devices)
            .map_err(|e| VmmError::Internal(e.to_string()))
    }

    /// Attach a bochs-display device through [`PciDeviceManager`] (local patch, see VENDOR.md).
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    pub(crate) fn register_display(
        &mut self,
        framebuffer_size: u64,
        edid: &[u8],
    ) -> Result<AttachedDisplay, VmmError> {
        let vm = self.vmm.vm.fd_shared();
        let pci = self.vmm.pci_device_manager.as_mut().ok_or_else(|| {
            VmmError::Internal(
                "Cannot attach the display without PCI. Add the display through \
                     PciDeviceManager."
                    .into(),
            )
        })?;
        let slot = self
            .vmm
            .vm
            .take_mem_slot()
            .map_err(|e| VmmError::Internal(e.to_string()))?;
        let (framebuffer, registers) = pci
            .register_bochs_display(vm, slot, framebuffer_size, edid)
            .map_err(|e| VmmError::Internal(e.to_string()))?;
        Ok(AttachedDisplay {
            framebuffer,
            registers,
        })
    }

    /// The VM's guest memory map.
    pub fn guest_memory(&self) -> &GuestMemoryMmap {
        &self.vmm.guest_memory
    }

    /// The resolved SHM region for the current device index, if one was
    /// allocated based on [`DeviceRequirements::shm_size`].
    #[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
    pub fn resolved_shm_region(&self) -> Option<ResolvedShmRegion> {
        self.shm_manager.fs_region(self.device_index).map(|r| {
            let host_addr = self
                .vmm
                .guest_memory
                .get_host_address(r.guest_addr)
                .expect("shm region host address");
            ResolvedShmRegion {
                host_addr: host_addr as u64,
                guest_addr: r.guest_addr.raw_value(),
                size: r.size,
            }
        })
    }

    /// The resolved GPU SHM region, if GPU is enabled and a region was allocated.
    #[cfg(feature = "gpu")]
    pub fn resolved_gpu_shm_region(&self) -> Option<ResolvedShmRegion> {
        self.shm_manager.gpu_region().map(|r| {
            let host_addr = self
                .vmm
                .guest_memory
                .get_host_address(r.guest_addr)
                .expect("gpu shm region host address");
            ResolvedShmRegion {
                host_addr: host_addr as u64,
                guest_addr: r.guest_addr.raw_value(),
                size: r.size,
            }
        })
    }

    /// The index of the current device within its device manager.
    pub fn device_index(&self) -> usize {
        self.device_index
    }

    /// Register a SIGWINCH signal handler that writes to the given fd.
    /// Typically used by the console device.
    #[cfg(target_os = "linux")]
    pub fn register_sigwinch(&mut self, fd: RawFd) -> Result<(), VmmError> {
        crate::vmm::signal_handler::register_sigwinch_handler(fd)
            .map_err(|e| VmmError::Internal(format!("sigwinch: {e}")))
    }

    /// Set up terminal raw mode for the given fd, registering a cleanup
    /// observer to restore the terminal on VM shutdown.
    #[cfg(not(target_os = "windows"))]
    pub fn setup_terminal_raw_mode(&mut self, fd: BorrowedFd<'_>) {
        setup_terminal_raw_mode(self.vmm, Some(fd), false);
    }

    #[cfg(windows)]
    pub fn setup_terminal_raw_mode(&mut self, handle: BorrowedHandle<'_>) {
        setup_terminal_raw_mode(self.vmm, Some(handle), false);
    }

    /// Get the macOS memory mapping channel sender, if available.
    /// Used by GPU and Fs devices for DAX memory mapping on macOS.
    #[cfg(target_os = "macos")]
    pub fn map_sender(
        &self,
    ) -> Option<crossbeam_channel::Sender<utils::worker_message::WorkerMessage>> {
        self.map_sender.clone()
    }

    /// Append a string to the kernel command line.
    /// Used by devices that need to pass parameters to the guest kernel
    /// (e.g., vsock TSI flags).
    pub fn append_kernel_cmdline(&mut self, s: &str) {
        self.vmm
            .kernel_cmdline
            .insert_str(s)
            .unwrap_or_else(|e| log::error!("failed to append '{s}' to cmdline: {e}"));
    }
}

/// A resolved shared memory region with both host and guest addresses.
///
/// Returned by [`AttachContext::resolved_shm_region`] after guest memory has been
/// created and the SHM region mapped.
pub struct ResolvedShmRegion {
    /// Host virtual address of the start of the SHM region.
    pub host_addr: u64,
    /// Guest physical address of the start of the SHM region.
    pub guest_addr: u64,
    /// Size of the SHM region in bytes.
    pub size: usize,
}

impl From<ResolvedShmRegion> for VirtioShmRegion {
    fn from(r: ResolvedShmRegion) -> Self {
        VirtioShmRegion {
            host_addr: r.host_addr,
            guest_addr: r.guest_addr,
            size: r.size,
        }
    }
}

/// Trait implemented by devices that can be attached to a VM.
///
/// Built-in devices (`FsDevice`, `ConsoleDevice`, etc.) implement this.
/// Future users can implement this for custom virtio devices.
///
/// The [`attach`](AttachDevice::attach) method receives an [`AttachContext`]
/// with all VMM capabilities. Adding new methods to `AttachContext` is a
/// non-breaking change, so the trait signature never needs to change.
pub trait AttachDevice<'a>: Send + 'a {
    /// Declare requirements before guest memory is created.
    fn requirements(&self) -> DeviceRequirements {
        DeviceRequirements::default()
    }

    /// Attach this device to the VM.
    ///
    /// The device should:
    /// 1. Perform any device-specific setup using `ctx` methods
    /// 2. Call [`ctx.register()`](AttachContext::register) to register on the transport bus
    fn attach(self: Box<Self>, ctx: &mut AttachContext) -> Result<(), VmmError>;
}

mod sealed {
    use super::{DeviceRequirements, EventManager, IrqChip, ShmManager, Vmm, VmmError};

    pub trait Sealed {
        /// Collect requirements from all devices (called before guest memory creation).
        fn requirements(&self) -> Vec<DeviceRequirements>;

        /// Whether this manager registers devices on the PCI bus.
        fn uses_pci(&self) -> bool {
            false
        }

        /// Attach all devices using the given VMM context.
        fn attach_all(
            self: Box<Self>,
            vmm: &mut Vmm,
            event_manager: &mut EventManager,
            shm_manager: &ShmManager,
            intc: IrqChip,
            #[cfg(target_os = "macos")] map_sender: Option<
                crossbeam_channel::Sender<utils::worker_message::WorkerMessage>,
            >,
        ) -> Result<(), VmmError>;
    }
}

/// A device manager that owns a set of devices and knows how to attach them
/// to a VM using a specific transport (MMIO or PCI).
///
/// This trait is sealed — only libkrun-provided managers can implement it.
/// The seal may be lifted in a future major version.
#[cfg_attr(feature = "ffi", ffier::export(no_vtable))]
pub trait DeviceManager<'a>: sealed::Sealed + Send + 'a {
    /// Add a device to this manager, preserving the order devices are added.
    #[cfg_attr(feature = "ffi", ffier(index = 0))]
    fn add(&mut self, device: impl AttachDevice<'a>)
    where
        Self: Sized;
}

/// Device manager using the virtio-mmio transport.
///
/// Devices added to this manager will be registered on the MMIO bus
/// during VM construction.
#[derive(Default)]
pub struct MmioDeviceManager<'a> {
    devices: Vec<Box<dyn AttachDevice<'a> + 'a>>,
}

/// Device manager using the modern virtio-pci transport.
///
/// Available on x86_64 Linux hosts. The VM must enable ACPI with
/// [`VmmBuilder::acpi`](crate::api::vmm_builder::VmmBuilder::acpi).
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
#[derive(Default)]
pub struct PciDeviceManager<'a> {
    devices: Vec<Box<dyn AttachDevice<'a> + 'a>>,
}

#[cfg_attr(feature = "ffi", ffier::export)]
impl<'a> MmioDeviceManager<'a> {
    /// Create an empty device manager.
    pub fn new() -> Self {
        Self::default()
    }
}

impl<'a> MmioDeviceManager<'a> {
    /// Add a device to this manager.
    ///
    /// Devices are attached in the order they are added. The device must
    /// implement [`AttachDevice`] — all built-in device types
    /// (`FsDevice`, `ConsoleDevice`, etc.) implement this trait.
    pub fn add(&mut self, device: impl AttachDevice<'a>) -> &mut Self {
        self.devices.push(Box::new(device));
        self
    }
}

#[cfg_attr(feature = "ffi", ffier::export)]
impl<'a> DeviceManager<'a> for MmioDeviceManager<'a> {
    fn add(&mut self, device: impl AttachDevice<'a>) {
        self.add(device);
    }
}

impl sealed::Sealed for MmioDeviceManager<'_> {
    fn requirements(&self) -> Vec<DeviceRequirements> {
        self.devices.iter().map(|d| d.requirements()).collect()
    }

    fn attach_all(
        self: Box<Self>,
        vmm: &mut Vmm,
        event_manager: &mut EventManager,
        shm_manager: &ShmManager,
        intc: IrqChip,
        #[cfg(target_os = "macos")] map_sender: Option<
            crossbeam_channel::Sender<utils::worker_message::WorkerMessage>,
        >,
    ) -> Result<(), VmmError> {
        for (i, device) in self.devices.into_iter().enumerate() {
            let mut ctx = AttachContext::new_mmio(
                vmm,
                event_manager,
                shm_manager,
                intc.clone(),
                i,
                #[cfg(target_os = "macos")]
                map_sender.clone(),
            );
            device.attach(&mut ctx)?;
        }
        Ok(())
    }
}

#[cfg_attr(
    feature = "ffi",
    ffier::export(cfg = "all(target_arch = \"x86_64\", target_os = \"linux\")")
)]
#[cfg_attr(
    not(feature = "ffi"),
    cfg(all(target_arch = "x86_64", target_os = "linux"))
)]
impl<'a> PciDeviceManager<'a> {
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
impl<'a> PciDeviceManager<'a> {
    pub fn add(&mut self, device: impl AttachDevice<'a>) -> &mut Self {
        self.devices.push(Box::new(device));
        self
    }
}

#[cfg_attr(
    feature = "ffi",
    ffier::export(cfg = "all(target_arch = \"x86_64\", target_os = \"linux\")")
)]
#[cfg_attr(
    not(feature = "ffi"),
    cfg(all(target_arch = "x86_64", target_os = "linux"))
)]
impl<'a> DeviceManager<'a> for PciDeviceManager<'a> {
    fn add(&mut self, device: impl AttachDevice<'a>) {
        self.add(device);
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
impl sealed::Sealed for PciDeviceManager<'_> {
    fn requirements(&self) -> Vec<DeviceRequirements> {
        self.devices
            .iter()
            .map(|device| device.requirements())
            .collect()
    }

    fn uses_pci(&self) -> bool {
        true
    }

    fn attach_all(
        self: Box<Self>,
        vmm: &mut Vmm,
        event_manager: &mut EventManager,
        shm_manager: &ShmManager,
        intc: IrqChip,
        #[cfg(target_os = "macos")] _map_sender: Option<
            crossbeam_channel::Sender<utils::worker_message::WorkerMessage>,
        >,
    ) -> Result<(), VmmError> {
        for (index, device) in self.devices.into_iter().enumerate() {
            let mut ctx =
                AttachContext::new_pci(vmm, event_manager, shm_manager, intc.clone(), index);
            device.attach(&mut ctx)?;
        }
        Ok(())
    }
}

/// A set of virtual filesystem entries to overlay on a virtiofs device.
///
/// Entries are synthetic files/directories that exist only in memory,
/// overlaid on top of the real (or null) host filesystem. They are
/// visible to the guest but do not exist on the host.
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
#[derive(Default)]
pub struct FsOverlay<'a> {
    entries: Vec<VirtualDirEntry<'a>>,
}

#[cfg_attr(
    feature = "ffi",
    ffier::export(cfg = "not(any(feature = \"tee\", feature = \"aws-nitro\"))")
)]
#[cfg_attr(
    not(feature = "ffi"),
    cfg(not(any(feature = "tee", feature = "aws-nitro")))
)]
impl<'a> FsOverlay<'a> {
    /// Create a new empty overlay.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a virtual directory entry.
    ///
    /// `path` may contain `/` separators for nested entries (e.g. `"etc/nested"`).
    /// Intermediate directories must already exist in the overlay.
    pub fn add_dir(&mut self, path: &str, mode: u32) -> Result<(), VmmError> {
        let entry = VirtualEntry {
            mode,
            one_shot: false,
            content: VirtualEntryContent::Dir {
                children: Vec::new(),
            },
        };
        self.add_at_path(path, entry)
    }

    /// Add a virtual file entry.
    ///
    /// `path` may contain `/` separators for nested entries (e.g. `"etc/nested/file.txt"`).
    /// Intermediate directories must already exist in the overlay.
    pub fn add_file(
        &mut self,
        path: &str,
        data: &'a [u8],
        mode: u32,
        one_shot: bool,
    ) -> Result<(), VmmError> {
        let entry = VirtualEntry {
            mode,
            one_shot,
            content: VirtualEntryContent::File { data },
        };
        self.add_at_path(path, entry)
    }
}

#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
impl<'a> FsOverlay<'a> {
    /// Consume the overlay and return the raw virtual directory entries.
    pub fn into_entries(self) -> Vec<VirtualDirEntry<'a>> {
        self.entries
    }

    fn add_at_path(&mut self, path: &str, entry: VirtualEntry<'a>) -> Result<(), VmmError> {
        let path = path.strip_prefix('/').unwrap_or(path);
        let components: Vec<&str> = path.split('/').collect();
        let (leaf, parents) = components.split_last().ok_or_else(VmmError::InvalidParam)?;

        if leaf.is_empty() {
            return Err(VmmError::InvalidParam());
        }
        let leaf_name = CString::new(*leaf).map_err(|_| VmmError::InvalidParam())?;

        let target = resolve_parent_dirs(&mut self.entries, parents)?;
        target.push(VirtualDirEntry {
            name: leaf_name,
            entry,
        });
        Ok(())
    }
}

/// A virtio-fs (virtiofs) shared filesystem device.
///
/// Exposes a host directory to the guest as a shared filesystem.
/// The `tag` is used by the guest to mount the filesystem
/// (e.g. `mount -t virtiofs /dev/root /mnt`).
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
pub struct FsDevice<'a> {
    pub(crate) inner: Arc<Mutex<devices::virtio::Fs>>,
    #[allow(dead_code)]
    pub(crate) tag: String,
    pub(crate) shm_size: Option<usize>,
    pub(crate) overlay: Option<FsOverlay<'a>>,
    _lifetime: PhantomData<&'a ()>,
}

#[cfg_attr(
    feature = "ffi",
    ffier::export(cfg = "not(any(feature = \"tee\", feature = \"aws-nitro\"))")
)]
#[cfg_attr(
    not(feature = "ffi"),
    cfg(not(any(feature = "tee", feature = "aws-nitro")))
)]
impl<'a> FsDevice<'a> {
    /// Create a new virtiofs device sharing a host directory.
    ///
    /// # Arguments
    ///
    /// - `tag`: the filesystem tag visible to the guest (e.g. `"/dev/root"`).
    /// - `host_path`: the host directory to share.
    pub fn new(tag: &str, host_path: &str) -> Result<Self, VmmError> {
        Self::new_inner(tag, Some(host_path.to_string()), false)
    }

    /// Create a read-only virtiofs device sharing a host directory.
    pub fn new_read_only(tag: &str, host_path: &str) -> Result<Self, VmmError> {
        Self::new_inner(tag, Some(host_path.to_string()), true)
    }

    /// Create a virtiofs device with no host directory (NullFs).
    ///
    /// The guest sees an empty filesystem. Use [`FsOverlay`] to build
    /// virtual entries and [`set_overlay`](Self::set_overlay) to attach
    /// them.
    pub fn new_null(tag: &str) -> Result<Self, VmmError> {
        Self::new_inner(tag, None, false)
    }

    /// Set a pre-built [`FsOverlay`] on this device.
    ///
    /// The overlay entries are resolved (applied to the underlying
    /// virtiofs device) during [`attach`](AttachDevice::attach).
    pub fn set_overlay(&mut self, overlay: FsOverlay<'a>) {
        self.overlay = Some(overlay);
    }

    /// Set the size of the DAX (direct access) shared memory window.
    ///
    /// When set, the guest can memory-map files from the shared filesystem
    /// directly into its address space, avoiding data copies. If not set,
    /// no DAX window is allocated.
    pub fn set_dax_window_size(&mut self, bytes: u64) {
        self.shm_size = Some(bytes as usize);
    }
}

/// Share options beyond upstream's (local patch, see VENDOR.md). Each takes effect when the
/// device activates; the passthrough setters refuse a null share, which has no host tree.
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
impl<'a> FsDevice<'a> {
    /// Map the guest's UIDs and GIDs through virtiofsd-style `--uid-map`/`--gid-map` rules
    /// (`map:<guest>:<host>:<count>`, `squash-guest:…`, `forbid-guest:…`), one rule per
    /// element: an empty element is a bad rule, not a no-op. Empty maps, the default, serve
    /// ids unchanged. Rules are parsed at activation, so a bad one fails the device then.
    pub fn set_id_maps(&mut self, uid_map: Vec<String>, gid_map: Vec<String>) {
        self.inner.lock().unwrap().set_id_maps(uid_map, gid_map);
    }

    /// Hide the permission bits set in `bits`: the modes the guest reads from the host tree
    /// do not contain them. The guest kernel checks access against these modes, so hiding a
    /// bit also removes the access that the bit grants. Symlinks and [`FsOverlay`] entries
    /// keep their modes. A single-file share ignores this setting. Zero, the default, hides
    /// nothing.
    ///
    /// When the guest runs chmod, the share stores exactly the mode the guest sent. For
    /// example, `chmod u+x` starts from the mode the guest read, so it also clears the hidden
    /// bits on the host.
    pub fn set_hidden_mode(&mut self, bits: u32) {
        self.inner.lock().unwrap().set_hidden_mode(bits);
    }

    /// Hide entries of the share from the guest: `filter` gets the path of an entry relative to
    /// the shared directory and whether it is a directory, and returns false to hide it. A
    /// hidden entry is neither listed nor found by name, and neither is anything below it.
    /// [`FsOverlay`] entries are always shown. A device with a filter that is not a read-only
    /// share of a directory fails to activate.
    pub fn set_entry_filter(
        &mut self,
        filter: impl Fn(&std::path::Path, bool) -> bool + Send + Sync + 'static,
    ) {
        self.inner
            .lock()
            .unwrap()
            .set_entry_filter(Arc::new(filter));
    }

    /// How long the guest may cache data, entries, attributes and failed lookups.
    /// `negative_timeout` zero (the default) caches no miss; it applies on Linux hosts only
    /// and is ignored elsewhere.
    pub fn set_cache(
        &mut self,
        policy: FsCachePolicy,
        entry_timeout: Duration,
        attr_timeout: Duration,
        negative_timeout: Duration,
    ) -> Result<(), VmmError> {
        self.with_passthrough(|cfg| {
            cfg.cache_policy = policy;
            cfg.entry_timeout = entry_timeout;
            cfg.attr_timeout = attr_timeout;
            #[cfg(target_os = "linux")]
            {
                cfg.negative_timeout = negative_timeout;
            }
            #[cfg(not(target_os = "linux"))]
            let _ = negative_timeout;
        })
    }

    /// Whether the share serves extended attributes at all (default true). Off, every xattr
    /// request answers ENOSYS and the guest stops sending them for the mount.
    pub fn set_xattr(&mut self, enabled: bool) -> Result<(), VmmError> {
        self.with_passthrough(|cfg| cfg.xattr = enabled)
    }

    /// Offer the guest writeback caching (default false).
    pub fn set_writeback(&mut self, enabled: bool) -> Result<(), VmmError> {
        self.with_passthrough(|cfg| cfg.writeback = enabled)
    }

    /// Decline FLUSH, FSYNC and FSYNCDIR (default false), for a tree nothing needs durable.
    #[cfg(not(target_os = "windows"))]
    pub fn set_no_sync(&mut self, enabled: bool) -> Result<(), VmmError> {
        self.with_passthrough(|cfg| cfg.no_sync = enabled)
    }

    /// Per-inode DAX: mark regular files of at least `min` bytes for DAX, so a guest mounted
    /// `dax=inode` maps only those through the window; `Some(0)` marks every regular file.
    /// `None` (the default) marks none. Linux hosts only.
    #[cfg(target_os = "linux")]
    pub fn set_dax_inode_min(&mut self, min: Option<u64>) -> Result<(), VmmError> {
        self.with_passthrough(|cfg| cfg.dax_inode_min = min)
    }

    fn with_passthrough(
        &mut self,
        f: impl FnOnce(&mut devices::virtio::passthrough::Config),
    ) -> Result<(), VmmError> {
        let mut fs = self.inner.lock().unwrap();
        let cfg = fs
            .passthrough_config_mut()
            .ok_or_else(VmmError::InvalidParam)?;
        f(cfg);
        Ok(())
    }
}

#[cfg(all(
    test,
    target_os = "linux",
    not(any(feature = "tee", feature = "aws-nitro"))
))]
mod fs_option_tests {
    use super::*;

    #[test]
    fn a_null_share_refuses_the_passthrough_options() {
        let mut fs = FsDevice::new_null("t").unwrap();
        let d = Duration::from_secs(1);
        assert!(fs.set_cache(FsCachePolicy::Always, d, d, d).is_err());
        assert!(fs.set_xattr(false).is_err());
        assert!(fs.set_writeback(true).is_err());
        assert!(fs.set_no_sync(true).is_err());
        assert!(fs.set_dax_inode_min(Some(1)).is_err());
    }

    #[test]
    fn the_passthrough_options_reach_the_device_config() {
        let mut fs = FsDevice::new("t", "/").unwrap();
        let (e, a, n) = (
            Duration::from_secs(1),
            Duration::from_secs(2),
            Duration::from_secs(3),
        );
        fs.set_cache(FsCachePolicy::Always, e, a, n).unwrap();
        fs.set_xattr(false).unwrap();
        fs.set_writeback(true).unwrap();
        fs.set_no_sync(true).unwrap();
        fs.set_dax_inode_min(Some(7)).unwrap();
        let mut dev = fs.inner.lock().unwrap();
        let cfg = dev.passthrough_config_mut().unwrap();
        assert!(matches!(cfg.cache_policy, FsCachePolicy::Always));
        assert_eq!((cfg.entry_timeout, cfg.attr_timeout), (e, a));
        assert_eq!(cfg.negative_timeout, n);
        assert!(!cfg.xattr && cfg.writeback && cfg.no_sync);
        assert_eq!(cfg.dax_inode_min, Some(7));
    }
}

#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
impl<'a> FsDevice<'a> {
    fn new_inner(tag: &str, host_path: Option<String>, read_only: bool) -> Result<Self, VmmError> {
        let exit_code = Arc::new(AtomicI32::new(i32::MAX));
        let fs = devices::virtio::Fs::new(
            tag.to_string(),
            PermissionSemantics::LinuxComplete,
            host_path,
            exit_code.clone(),
            read_only,
            Vec::new(),
        )
        .map_err(|e| VmmError::Internal(format!("fs device: {e:?}")))?;

        Ok(Self {
            inner: Arc::new(Mutex::new(fs)),
            tag: tag.to_string(),
            shm_size: None,
            overlay: None,
            _lifetime: PhantomData,
        })
    }
}

#[cfg_attr(
    feature = "ffi",
    ffier::export(cfg = "not(any(feature = \"tee\", feature = \"aws-nitro\"))")
)]
#[cfg_attr(
    not(feature = "ffi"),
    cfg(not(any(feature = "tee", feature = "aws-nitro")))
)]
impl<'a> AttachDevice<'a> for FsDevice<'a> {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn requirements(&self) -> DeviceRequirements {
        DeviceRequirements {
            shm_size: self.shm_size,
            ..Default::default()
        }
    }

    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(self: Box<Self>, ctx: &mut AttachContext) -> Result<(), VmmError> {
        {
            let mut fs = self.inner.lock().unwrap();
            // Wire exit code from VMM into the fs device
            fs.set_exit_code(ctx.exit_code().clone());
            // Resolve overlay entries
            if let Some(overlay) = self.overlay {
                // FIXME: The VMM terminates the process on VM exit, so the
                // borrowed overlay data remains valid for the worker lifetime.
                let entries: Vec<VirtualDirEntry<'static>> =
                    unsafe { std::mem::transmute(overlay.into_entries()) };
                for entry in entries {
                    fs.add_virtual_entry(entry);
                }
            }
            // Set up SHM region if allocated
            #[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
            if let Some(region) = ctx.resolved_shm_region() {
                fs.set_shm_region(region.into());
            }
        }

        ctx.register(&format!("virtiofs{}", ctx.device_index()), self.inner)
    }
}

/// A virtio multiport console device.
///
/// The console provides one or more serial ports to the guest, each
/// backed by a host file descriptor (typically a TTY). The guest kernel
/// sees these as `/dev/hvcN` devices.
///
/// File descriptors passed to the builder are borrowed. They must remain open
/// and valid until the VMM exits.
///
/// Use [`ConsoleDevice::builder`] to configure ports, then
/// [`ConsoleBuilder::build`] to finalize.
#[cfg(not(target_os = "windows"))]
pub struct ConsoleDevice<'a> {
    pub(crate) ports: Vec<PortDescription>,
    pub(crate) tty_fds: Vec<BorrowedFd<'static>>,
    _lifetime: PhantomData<&'a ()>,
}

#[cfg(target_os = "windows")]
pub struct ConsoleDevice<'a> {
    pub(crate) ports: Vec<PortDescription>,
    pub(crate) tty_fds: Vec<BorrowedHandle<'static>>,
    _lifetime: PhantomData<&'a ()>,
}

/// Builder for configuring a [`ConsoleDevice`].
///
/// Add one or more ports with [`add_tty_port`](ConsoleBuilder::add_tty_port),
/// then call [`build`](ConsoleBuilder::build) to create the device.
#[cfg(not(target_os = "windows"))]
pub struct ConsoleBuilder<'a> {
    ports: Vec<PortDescription>,
    tty_fds: Vec<BorrowedFd<'static>>,
    _lifetime: PhantomData<&'a ()>,
}

#[cfg(target_os = "windows")]
pub struct ConsoleBuilder<'a> {
    ports: Vec<PortDescription>,
    tty_fds: Vec<BorrowedHandle<'static>>,
    _lifetime: PhantomData<&'a ()>,
}

#[cfg_attr(feature = "ffi", ffier::export)]
impl<'a> ConsoleDevice<'a> {
    /// Create a new console builder.
    pub fn builder() -> ConsoleBuilder<'a> {
        ConsoleBuilder {
            ports: Vec::new(),
            tty_fds: Vec::new(),
            _lifetime: PhantomData,
        }
    }
}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "not(target_os = \"windows\")"))]
#[cfg_attr(not(feature = "ffi"), cfg(not(target_os = "windows")))]
#[cfg(not(target_os = "windows"))]
impl<'a> ConsoleBuilder<'a> {
    /// Add a TTY-backed port to the console.
    ///
    /// If the fd refers to a real terminal, raw mode will be enabled on it
    /// when the VM starts, and restored on shutdown.
    ///
    /// # Arguments
    ///
    /// - `name`: the port name visible to the guest (e.g. `"tty0"`).
    /// - `tty_fd`: borrowed fd for the host TTY. It must remain open and valid
    ///   until the VMM exits.
    ///
    /// # Returns
    ///
    /// The zero-based port index.
    pub fn add_tty_port(&mut self, name: &str, tty_fd: BorrowedFd<'a>) -> Result<u32, VmmError> {
        let index = self.ports.len() as u32;
        self.add_tty_port_inner(name, tty_fd)?;
        Ok(index)
    }

    /// Add a port with separate borrowed input and output fds (no terminal
    /// properties). The caller retains responsibility for the descriptors.
    /// Pass `None` to disable that direction.
    pub fn add_inout_port(
        &mut self,
        name: &str,
        input_fd: Option<BorrowedFd<'a>>,
        output_fd: Option<BorrowedFd<'a>>,
    ) -> Result<u32, VmmError> {
        let index = self.ports.len() as u32;
        let input = input_fd
            .map(|fd| {
                port_io::input_to_raw_fd_dup(fd.as_raw_fd()).map_err(|e| {
                    log::error!("dup input fd: {e}");
                    VmmError::BadFd()
                })
            })
            .transpose()?;
        let output = output_fd
            .map(|fd| {
                port_io::output_to_raw_fd_dup(fd.as_raw_fd()).map_err(|e| {
                    log::error!("dup output fd: {e}");
                    VmmError::BadFd()
                })
            })
            .transpose()?;
        self.ports.push(PortDescription {
            name: name.to_string().into(),
            input,
            output,
            terminal: None,
        });
        Ok(index)
    }

    /// Build the console device. At least one port must have been added.
    pub fn build(self) -> Result<ConsoleDevice<'a>, VmmError> {
        if self.ports.is_empty() {
            return Err(VmmError::MissingConfig("no ports added to console".into()));
        }
        Ok(ConsoleDevice {
            ports: self.ports,
            tty_fds: self.tty_fds,
            _lifetime: PhantomData,
        })
    }

    /// Set up the default console: port 0 (hvc0) plus named redirect ports.
    ///
    /// Replicates the v1 `krun_add_virtio_console_default` behaviour:
    ///
    /// - If any fd is a terminal, port 0 becomes a full TTY console
    ///   (raw mode enabled), and that fd is NOT added as a redirect port.
    /// - Otherwise, port 0 gets log output and named redirect ports
    ///   (`krun-stdin`, `krun-stdout`, `krun-stderr`) are added.
    ///
    /// The stream descriptors are borrowed and must remain open and valid until
    /// the VMM exits.
    ///
    /// Pass `None` to skip a stream.
    pub fn add_default_console(
        &mut self,
        stdin: Option<BorrowedFd<'a>>,
        stdout: Option<BorrowedFd<'a>>,
        stderr: Option<BorrowedFd<'a>>,
    ) -> Result<(), VmmError> {
        let stdin_is_tty = stdin.as_ref().is_some_and(|fd| fd.is_terminal());
        let stdout_is_tty = stdout.as_ref().is_some_and(|fd| fd.is_terminal());
        let stderr_is_tty = stderr.as_ref().is_some_and(|fd| fd.is_terminal());

        let term_fd = if stdin_is_tty {
            stdin
        } else if stdout_is_tty {
            stdout
        } else if stderr_is_tty {
            stderr
        } else {
            None
        };

        let console_input = if stdin_is_tty {
            if let Some(ref fd) = stdin {
                let raw_fd = fd.as_raw_fd();
                Some(port_io::input_to_raw_fd_dup(raw_fd).map_err(|e| {
                    log::error!("dup input fd: {e}");
                    VmmError::BadFd()
                })?)
            } else {
                None
            }
        } else {
            None
        };

        let console_output = if stdout_is_tty {
            if let Some(ref fd) = stdout {
                let raw_fd = fd.as_raw_fd();
                Some(port_io::output_to_raw_fd_dup(raw_fd).map_err(|e| {
                    log::error!("dup output fd: {e}");
                    VmmError::BadFd()
                })?)
            } else {
                Some(port_io::output_to_log_as_err())
            }
        } else {
            Some(port_io::output_to_log_as_err())
        };

        let terminal: Option<Box<dyn devices::virtio::port_io::PortTerminalProperties>> =
            if let Some(tfd) = term_fd {
                let raw_fd = tfd.as_raw_fd();
                // SAFETY: The caller guarantees via `'a` that the borrowed file descriptor outlasts
                // the console device and VMM. Currently, the VMM runs until process termination via `_exit()`,
                // so the host file descriptor is valid for the remainder of the process.
                // TODO: remove this transmute once we get proper support for stopping the VMM instead of _exit().
                let static_fd =
                    unsafe { std::mem::transmute::<BorrowedFd<'a>, BorrowedFd<'static>>(tfd) };
                self.tty_fds.push(static_fd);
                Some(port_io::term_fd(raw_fd).map_err(|e| {
                    log::error!("term fd: {e}");
                    VmmError::BadFd()
                })?)
            } else {
                Some(port_io::term_fixed_size(0, 0))
            };

        // Port 0: default console (hvc0)
        self.ports.push(PortDescription {
            name: "".into(),
            input: console_input,
            output: console_output,
            terminal,
        });

        // Named redirect ports for non-terminal fds
        if stdin.is_some() && !stdin_is_tty {
            self.add_inout_port("krun-stdin", stdin, None)?;
        }
        if stdout.is_some() && !stdout_is_tty {
            self.add_inout_port("krun-stdout", None, stdout)?;
        }
        if stderr.is_some() && !stderr_is_tty {
            self.add_inout_port("krun-stderr", None, stderr)?;
        }

        Ok(())
    }
}

#[cfg(target_os = "windows")]
#[cfg_attr(feature = "ffi", ffier::export(cfg = "target_os = \"windows\""))]
#[cfg_attr(not(feature = "ffi"), cfg(target_os = "windows"))]
impl<'a> ConsoleBuilder<'a> {
    pub fn add_tty_port(
        &mut self,
        name: &str,
        tty_fd: BorrowedHandle<'a>,
    ) -> Result<u32, VmmError> {
        let index = self.ports.len() as u32;
        self.add_tty_port_inner(name, tty_fd)?;
        Ok(index)
    }

    pub fn add_inout_port(
        &mut self,
        name: &str,
        input_fd: Option<BorrowedHandle<'a>>,
        output_fd: Option<BorrowedHandle<'a>>,
    ) -> Result<u32, VmmError> {
        let index = self.ports.len() as u32;
        let input = input_fd
            .map(|fd| {
                port_io::input_to_handle_dup(fd.as_raw_handle()).map_err(|e| {
                    log::error!("dup input fd: {e}");
                    VmmError::BadFd()
                })
            })
            .transpose()?;
        let output = output_fd
            .map(|fd| {
                port_io::output_to_handle_dup(fd.as_raw_handle()).map_err(|e| {
                    log::error!("dup output fd: {e}");
                    VmmError::BadFd()
                })
            })
            .transpose()?;
        self.ports.push(PortDescription {
            name: name.to_string().into(),
            input,
            output,
            terminal: None,
        });
        Ok(index)
    }

    /// Build the console device. At least one port must have been added.
    pub fn build(self) -> Result<ConsoleDevice<'a>, VmmError> {
        if self.ports.is_empty() {
            return Err(VmmError::MissingConfig("no ports added to console".into()));
        }
        Ok(ConsoleDevice {
            ports: self.ports,
            tty_fds: self.tty_fds,
            _lifetime: PhantomData,
        })
    }

    pub fn add_default_console(
        &mut self,
        stdin: Option<BorrowedHandle<'a>>,
        stdout: Option<BorrowedHandle<'a>>,
        stderr: Option<BorrowedHandle<'a>>,
    ) -> Result<(), VmmError> {
        let stdin_is_tty = stdin.as_ref().is_some_and(|fd| fd.is_terminal());
        let stdout_is_tty = stdout.as_ref().is_some_and(|fd| fd.is_terminal());
        let stderr_is_tty = stderr.as_ref().is_some_and(|fd| fd.is_terminal());

        let term_handle = if stdin_is_tty {
            stdin
        } else if stdout_is_tty {
            stdout
        } else if stderr_is_tty {
            stderr
        } else {
            None
        };

        let console_input = if stdin_is_tty {
            if let Some(ref fd) = stdin {
                Some(
                    port_io::input_to_handle_dup(fd.as_raw_handle()).map_err(|e| {
                        log::error!("dup input fd: {e}");
                        VmmError::BadFd()
                    })?,
                )
            } else {
                None
            }
        } else {
            None
        };

        let console_output = if stdout_is_tty {
            if let Some(ref fd) = stdout {
                Some(
                    port_io::output_to_handle_dup(fd.as_raw_handle()).map_err(|e| {
                        log::error!("dup output fd: {e}");
                        VmmError::BadFd()
                    })?,
                )
            } else {
                Some(port_io::output_to_log_as_err())
            }
        } else {
            Some(port_io::output_to_log_as_err())
        };

        let terminal: Option<Box<dyn devices::virtio::port_io::PortTerminalProperties>> =
            if let Some(tfd) = term_handle {
                // SAFETY: The caller guarantees via `'a` that the borrowed file descriptor outlasts
                // the console device and VMM. Currently, the VMM runs until process termination via `_exit()`,
                // so the host file descriptor is valid for the remainder of the process.
                // TODO: remove this transmute once we get proper support for stopping the VMM instead of _exit().
                let static_fd = unsafe {
                    std::mem::transmute::<BorrowedHandle<'a>, BorrowedHandle<'static>>(tfd)
                };
                self.tty_fds.push(static_fd);
                Some(port_io::term_handle(tfd.as_raw_handle()).map_err(|e| {
                    log::error!("term fd: {e}");
                    VmmError::BadFd()
                })?)
            } else {
                Some(port_io::term_fixed_size(0, 0))
            };

        // Port 0: default console (hvc0)
        self.ports.push(PortDescription {
            name: "".into(),
            input: console_input,
            output: console_output,
            terminal,
        });

        // Named redirect ports for non-terminal fds
        if stdin.is_some() && !stdin_is_tty {
            self.add_inout_port("krun-stdin", stdin, None)?;
        }
        if stdout.is_some() && !stdout_is_tty {
            self.add_inout_port("krun-stdout", None, stdout)?;
        }
        if stderr.is_some() && !stderr_is_tty {
            self.add_inout_port("krun-stderr", None, stderr)?;
        }

        Ok(())
    }
}

#[allow(dead_code)]
impl<'a> ConsoleBuilder<'a> {
    /// Add an output-only port (no input, no terminal).
    pub(crate) fn add_output_port(
        &mut self,
        name: &str,
        output: Box<dyn devices::virtio::port_io::PortOutput + Send>,
    ) -> u32 {
        let index = self.ports.len() as u32;
        self.ports.push(PortDescription {
            name: name.to_string().into(),
            input: None,
            output: Some(output),
            terminal: None,
        });
        index
    }

    /// Add an output-only console port with fake terminal properties.
    pub fn add_console_port(
        &mut self,
        name: &str,
        output: Box<dyn devices::virtio::port_io::PortOutput + Send>,
    ) -> u32 {
        let index = self.ports.len() as u32;
        self.ports.push(PortDescription {
            name: name.to_string().into(),
            input: None,
            output: Some(output),
            terminal: Some(port_io::term_fixed_size(80, 24)),
        });
        index
    }

    #[cfg(not(target_os = "windows"))]
    fn add_tty_port_inner(&mut self, name: &str, tty_fd: BorrowedFd<'a>) -> Result<(), VmmError> {
        let raw_fd = tty_fd.as_raw_fd();

        let input = Some(port_io::input_to_raw_fd_dup(raw_fd).map_err(|e| {
            log::error!("dup input fd: {e}");
            VmmError::BadFd()
        })?);
        let output = Some(port_io::output_to_raw_fd_dup(raw_fd).map_err(|e| {
            log::error!("dup output fd: {e}");
            VmmError::BadFd()
        })?);

        let is_term = tty_fd.is_terminal();
        let terminal: Option<Box<dyn devices::virtio::port_io::PortTerminalProperties>> = if is_term
        {
            Some(port_io::term_fd(raw_fd).map_err(|e| {
                log::error!("term fd: {e}");
                VmmError::BadFd()
            })?)
        } else {
            None
        };

        if is_term {
            // SAFETY: The caller guarantees via `'a` that the borrowed file descriptor outlasts
            // the console device and VMM. Currently, the VMM runs until process termination via `_exit()`,
            // so the host file descriptor is valid for the remainder of the process.
            // TODO: remove this transmute once we get proper support for stopping the VMM instead of _exit().
            let static_fd =
                unsafe { std::mem::transmute::<BorrowedFd<'a>, BorrowedFd<'static>>(tty_fd) };
            self.tty_fds.push(static_fd);
        }

        self.ports.push(PortDescription {
            name: name.to_string().into(),
            input,
            output,
            terminal,
        });
        Ok(())
    }

    #[cfg(target_os = "windows")]
    fn add_tty_port_inner(
        &mut self,
        name: &str,
        tty_fd: BorrowedHandle<'a>,
    ) -> Result<(), VmmError> {
        let handle = tty_fd.as_raw_handle();

        let input = Some(port_io::input_to_handle_dup(handle).map_err(|e| {
            log::error!("dup input fd: {e}");
            VmmError::BadFd()
        })?);
        let output = Some(port_io::output_to_handle_dup(handle).map_err(|e| {
            log::error!("dup output fd: {e}");
            VmmError::BadFd()
        })?);

        let is_term = tty_fd.is_terminal();
        let terminal: Option<Box<dyn devices::virtio::port_io::PortTerminalProperties>> = if is_term
        {
            Some(port_io::term_handle(handle).map_err(|e| {
                log::error!("term fd: {e}");
                VmmError::BadFd()
            })?)
        } else {
            None
        };

        if is_term {
            // SAFETY: The caller guarantees via `'a` that the borrowed handle outlasts
            // the console device and VMM. Currently, the VMM runs until process termination via `_exit()`,
            // so the host file descriptor is valid for the remainder of the process.
            // TODO: remove this transmute once we get proper support for stopping the VMM instead of _exit().
            let static_fd = unsafe {
                std::mem::transmute::<BorrowedHandle<'a>, BorrowedHandle<'static>>(tty_fd)
            };
            self.tty_fds.push(static_fd);
        }

        self.ports.push(PortDescription {
            name: name.to_string().into(),
            input,
            output,
            terminal,
        });
        Ok(())
    }
}

#[cfg_attr(feature = "ffi", ffier::export)]
impl<'a> AttachDevice<'a> for ConsoleDevice<'a> {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(self: Box<Self>, ctx: &mut AttachContext) -> Result<(), VmmError> {
        let console_dev = Arc::new(Mutex::new(
            devices::virtio::Console::new(self.ports)
                .map_err(|e| VmmError::Internal(format!("console: {e:?}")))?,
        ));

        ctx.push_exit_observer(console_dev.clone());
        ctx.subscribe_events(console_dev.clone())?;

        #[cfg(target_os = "linux")]
        ctx.register_sigwinch(console_dev.lock().unwrap().get_sigwinch_fd())?;

        ctx.register(&format!("hvc{}", ctx.device_index()), console_dev)?;

        for fd in self.tty_fds {
            ctx.setup_terminal_raw_mode(fd);
        }
        Ok(())
    }
}

/// Of the guest's memory regions, `(start, len, owned)`, the RAM ones: not below `ram_start`,
/// not at or above `shm_start` (0 when there are no shared-memory windows), not the firmware
/// image at `firmware` (0 when there is none), and not a mapping libkrun does not own.
fn ram_ranges(
    regions: impl Iterator<Item = (u64, u64, bool)>,
    ram_start: u64,
    shm_start: u64,
    firmware: Option<u64>,
) -> Vec<(u64, u64)> {
    regions
        .filter(|&(start, _, owned)| {
            owned
                && start >= ram_start
                && (shm_start == 0 || start < shm_start)
                && firmware.is_none_or(|addr| addr == 0 || start != addr)
        })
        .map(|(start, len, _)| (start, len))
        .collect()
}

/// A virtio balloon device for dynamic memory management.
#[cfg(not(feature = "tee"))]
pub struct BalloonDevice {
    pub(crate) inner: Arc<Mutex<devices::virtio::Balloon>>,
}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "not(feature = \"tee\")"))]
#[cfg_attr(not(feature = "ffi"), cfg(not(feature = "tee")))]
impl BalloonDevice {
    pub fn new() -> Result<Self, VmmError> {
        let balloon = devices::virtio::Balloon::new()
            .map_err(|e| VmmError::Internal(format!("balloon: {e:?}")))?;
        Ok(Self {
            inner: Arc::new(Mutex::new(balloon)),
        })
    }
}

#[cfg(not(feature = "tee"))]
impl BalloonDevice {
    /// Size the balloon from the guest's memory statistics when its driver does not report its
    /// free pages, as virtio-win's does not: the guest gives back the memory it does not use,
    /// down to a reserve (local patch).
    ///
    /// # Errors
    ///
    /// Linux only: fails on other hosts, or when the sampling timer cannot be created.
    pub fn size_from_guest_stats(self) -> Result<Self, VmmError> {
        self.inner
            .lock()
            .unwrap()
            .enable_sizing()
            .map_err(|e| VmmError::Internal(format!("balloon: {e:?}")))?;
        Ok(self)
    }
}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "not(feature = \"tee\")"))]
#[cfg_attr(not(feature = "ffi"), cfg(not(feature = "tee")))]
impl<'a> AttachDevice<'a> for BalloonDevice {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(self: Box<Self>, ctx: &mut AttachContext) -> Result<(), VmmError> {
        {
            let mut balloon = self.inner.lock().unwrap();
            balloon.set_ram(ctx.ram_ranges());
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            balloon.watch_pause(ctx.paused_flag());
        }
        ctx.subscribe_events(self.inner.clone())?;
        ctx.register("balloon", self.inner)
    }
}

/// An xHCI controller for host USB devices and emulated input devices. Host devices use Linux
/// usbfs. See VENDOR.md for this local patch.
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
#[derive(Default)]
pub struct UsbController {
    devices: Vec<Box<dyn devices::usb::UsbDevice>>,
}

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
impl UsbController {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pass the host device at the usbfs node `path` (`/dev/bus/usb/BBB/DDD`) to the
    /// guest. Its interfaces are taken from the host's drivers now.
    pub fn add_host_device(&mut self, path: &std::path::Path) -> std::io::Result<()> {
        let device = devices::usb::usbfs::UsbfsDevice::open(path)?;
        self.devices.push(Box::new(device));
        Ok(())
    }

    /// Attach an emulated USB boot keyboard and tablet. Use the returned handles to send
    /// keystrokes and absolute pointer positions to the guest. See VENDOR.md for this local
    /// patch.
    pub fn add_input(&mut self) -> UsbInput {
        let (keyboard_device, keyboard) = devices::usb::hid::HidDevice::keyboard();
        let (tablet_device, tablet) = devices::usb::hid::HidDevice::tablet();
        self.devices.push(Box::new(keyboard_device));
        self.devices.push(Box::new(tablet_device));
        UsbInput { keyboard, tablet }
    }
}

/// Handles for the keyboard and tablet attached by [`UsbController::add_input`].
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
#[derive(Clone)]
pub struct UsbInput {
    pub keyboard: devices::usb::hid::Keyboard,
    pub tablet: devices::usb::hid::Tablet,
}

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
impl<'a> AttachDevice<'a> for UsbController {
    fn attach(self: Box<Self>, ctx: &mut AttachContext) -> Result<(), VmmError> {
        ctx.register_usb_controller(self.devices)
    }
}

/// The video memory and registers of an attached display.
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
pub(crate) struct AttachedDisplay {
    framebuffer: Arc<crate::vmm::device_manager::kvm::framebuffer::Framebuffer>,
    registers: Arc<Mutex<devices::bochs_display::Registers>>,
}

/// This PCI device emulates QEMU's bochs-display (local patch, see VENDOR.md). The guest draws
/// directly into video memory. The EDID advertises the resolution passed to
/// [`DisplayDevice::new`]. Use [`DisplayDevice::handle`] to obtain a handle for reading the
/// screen.
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
pub struct DisplayDevice {
    framebuffer_size: u64,
    edid: Box<[u8]>,
    handle: DisplayHandle,
}

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
impl DisplayDevice {
    /// The minimum framebuffer size is QEMU's default for bochs-display.
    pub const MIN_FRAMEBUFFER_SIZE: u64 = 16 << 20;
    /// EDID encodes each dimension in 12 bits.
    pub const MAX_DIMENSION: u32 = 0xfff;

    /// Create a display with a preferred resolution of `width` x `height`. When the display is
    /// attached, the VMM allocates enough video memory for 32 bits per pixel. The VMM rounds the
    /// size up to a power of two, with a minimum of [`Self::MIN_FRAMEBUFFER_SIZE`].
    pub fn new(width: u32, height: u32) -> Result<Self, VmmError> {
        let framebuffer_size = Self::framebuffer_size(width, height).ok_or_else(|| {
            VmmError::Internal(format!(
                "Unsupported display resolution {width}x{height}. Use a width of 640-{0} pixels \
                 and a height of 480-{0} pixels.",
                Self::MAX_DIMENSION
            ))
        })?;
        let params = devices::display::EdidParams {
            physical_size: PhysicalSizeEdid::Dpi(96),
            display_name: "virtkit".to_string(),
            ..Default::default()
        };
        let edid = devices::display::EdidInfo::new(width, height, &params).bytes();
        Ok(Self {
            framebuffer_size,
            edid,
            handle: DisplayHandle::default(),
        })
    }

    /// Return the required framebuffer size in bytes, or `None` for unsupported dimensions.
    pub fn framebuffer_size(width: u32, height: u32) -> Option<u64> {
        if width < 640
            || height < 480
            || width > Self::MAX_DIMENSION
            || height > Self::MAX_DIMENSION
        {
            return None;
        }
        (u64::from(width) * u64::from(height) * 4)
            .max(Self::MIN_FRAMEBUFFER_SIZE)
            .checked_next_power_of_two()
    }

    /// Return a handle that any thread can use to read the display after attachment.
    pub fn handle(&self) -> DisplayHandle {
        self.handle.clone()
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
impl<'a> AttachDevice<'a> for DisplayDevice {
    fn attach(self: Box<Self>, ctx: &mut AttachContext) -> Result<(), VmmError> {
        let attached = ctx.register_display(self.framebuffer_size, &self.edid)?;
        self.handle
            .0
            .set(attached)
            .map_err(|_| VmmError::Internal("Cannot attach the same display twice.".into()))
    }
}

/// The display mode selected by the guest.
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
pub use devices::bochs_display::Mode as DisplayMode;

/// Reads a [`DisplayDevice`]'s screen.
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
#[derive(Clone, Default)]
pub struct DisplayHandle(Arc<std::sync::OnceLock<AttachedDisplay>>);

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
impl DisplayHandle {
    /// Return the current display mode. Return `None` before attachment, while the display is
    /// disabled or when the guest selects an invalid mode.
    pub fn mode(&self) -> Option<DisplayMode> {
        self.0.get()?.registers.lock().unwrap().mode()
    }

    /// Copy video memory starting at `offset` into `out`. Return the number of bytes copied, or
    /// zero before attachment.
    pub fn read(&self, offset: usize, out: &mut [u8]) -> usize {
        self.0
            .get()
            .map_or(0, |display| display.framebuffer.read(offset, out))
    }

    /// Report which 4 KiB framebuffer pages the guest wrote since the previous call. Page `n`
    /// corresponds to bit `n % 64` of `pages[n / 64]`. Reading the log resets it.
    ///
    /// If this method returns `true`, the bitmap is reliable and each clear bit means the
    /// corresponding page did not change. If it returns `false`, ignore the bitmap and treat
    /// every page as potentially changed.
    ///
    /// All clones of this handle share the same dirty log. Use a single reader to collect
    /// updates.
    pub fn written(&self, pages: &mut Vec<u64>) -> bool {
        match self.0.get() {
            Some(display) => display.framebuffer.written(pages),
            None => {
                pages.clear();
                false
            }
        }
    }
}

/// A virtio entropy source (RNG) device.
#[cfg(not(feature = "tee"))]
pub struct RngDevice {
    pub(crate) inner: Arc<Mutex<devices::virtio::Rng>>,
}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "not(feature = \"tee\")"))]
#[cfg_attr(not(feature = "ffi"), cfg(not(feature = "tee")))]
impl RngDevice {
    pub fn new() -> Result<Self, VmmError> {
        let rng =
            devices::virtio::Rng::new().map_err(|e| VmmError::Internal(format!("rng: {e:?}")))?;
        Ok(Self {
            inner: Arc::new(Mutex::new(rng)),
        })
    }
}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "not(feature = \"tee\")"))]
#[cfg_attr(not(feature = "ffi"), cfg(not(feature = "tee")))]
impl<'a> AttachDevice<'a> for RngDevice {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(self: Box<Self>, ctx: &mut AttachContext) -> Result<(), VmmError> {
        ctx.subscribe_events(self.inner.clone())?;
        ctx.register("rng", self.inner)
    }
}

export_bitflags! {
    bitflags::bitflags! {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct TsiFlags: u32 {
            const HIJACK_INET = 1;
            const HIJACK_UNIX = 2;
        }
    }
}

/// A virtio vsock device for host-guest communication.
pub struct VsockDevice {
    cid: u64,
    tsi_flags: devices::virtio::TsiFlags,
    host_port_map: HashMap<u16, u16>,
    unix_ipc_port_map: HashMap<u32, (PathBuf, bool)>,
}

#[cfg_attr(feature = "ffi", ffier::export)]
impl VsockDevice {
    /// Create a new vsock device.
    ///
    /// `tsi_features` is a bitmask of TSI flags ([`TsiFlags::empty`] to disable).
    pub fn new(cid: u64, tsi_features: TsiFlags) -> Result<Self, VmmError> {
        let tsi_flags = devices::virtio::TsiFlags::from_bits_truncate(tsi_features.bits());
        Ok(Self {
            cid,
            tsi_flags,
            host_port_map: HashMap::new(),
            unix_ipc_port_map: HashMap::new(),
        })
    }

    /// Add a host port forwarding: `"guest_port:host_port"`.
    // TODO: accept proper typed params once ffier supports something like
    // an array of by-value FFI-transparent structs (or tuples?)
    pub fn add_port_forward(&mut self, mapping: &str) -> Result<(), VmmError> {
        let (guest, host) = mapping.split_once(':').ok_or(VmmError::InvalidParam())?;
        let g = guest.parse::<u16>().map_err(|_| VmmError::InvalidParam())?;
        let h = host.parse::<u16>().map_err(|_| VmmError::InvalidParam())?;
        self.host_port_map.insert(g, h);
        Ok(())
    }

    /// Add a Unix socket port mapping.
    pub fn add_unix_port(&mut self, port: u32, path: &str, listen: bool) {
        self.unix_ipc_port_map
            .insert(port, (PathBuf::from(path), listen));
    }
}

#[cfg_attr(feature = "ffi", ffier::export)]
impl<'a> AttachDevice<'a> for VsockDevice {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(self: Box<Self>, ctx: &mut AttachContext) -> Result<(), VmmError> {
        let host_port_map = (!self.host_port_map.is_empty()).then_some(self.host_port_map);
        let unix_ipc_port_map =
            (!self.unix_ipc_port_map.is_empty()).then_some(self.unix_ipc_port_map);

        let vsock =
            devices::virtio::Vsock::new(self.cid, host_port_map, unix_ipc_port_map, self.tsi_flags)
                .map_err(|e| VmmError::Internal(format!("vsock: {e:?}")))?;

        let inner = Arc::new(Mutex::new(vsock));
        ctx.subscribe_events(inner.clone())?;

        let id = inner.lock().unwrap().id().to_string();
        ctx.register(&id, inner)?;

        if self
            .tsi_flags
            .contains(devices::virtio::TsiFlags::HIJACK_INET)
        {
            ctx.append_kernel_cmdline("tsi_hijack");
        }
        if self
            .tsi_flags
            .contains(devices::virtio::TsiFlags::HIJACK_UNIX)
        {
            ctx.append_kernel_cmdline("tsi_hijack_unix");
        }

        Ok(())
    }
}

/// A virtio block device backed by a disk image.
#[cfg(feature = "blk")]
pub struct BlockDevice {
    id: String,
    disk_image_path: String,
    format: DiskFormat,
    is_read_only: bool,
    direct_io: bool,
    sync_mode: SyncMode,
    dirty_control_socket: Option<String>,
    chunk_dirs: devices::virtio::ChunkDirs,
}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "feature = \"blk\""))]
#[cfg_attr(not(feature = "ffi"), cfg(feature = "blk"))]
impl BlockDevice {
    /// Create a new block device.
    ///
    /// Defaults to read-write (`read_only = false`), cached I/O (`direct_io = false`),
    /// and [`SyncMode::Relaxed`].
    pub fn new(id: &str, disk_image_path: &str, format: DiskFormat) -> Result<Self, VmmError> {
        Ok(Self {
            id: id.to_string(),
            disk_image_path: disk_image_path.to_string(),
            format,
            is_read_only: false,
            direct_io: false,
            sync_mode: SyncMode::default(),
            dirty_control_socket: None,
            chunk_dirs: Default::default(),
        })
    }

    /// Set whether the block device is read-only.
    pub fn set_read_only(&mut self, read_only: bool) {
        self.is_read_only = read_only;
    }

    /// Set whether to bypass the host caches.
    pub fn set_direct_io(&mut self, direct_io: bool) {
        self.direct_io = direct_io;
    }

    /// Set whether to enable VIRTIO_BLK_F_FLUSH.
    ///
    /// On macOS, an additional relaxed sync mode is available, which is enabled by default,
    /// and will not ask the drive to flush its buffered data.
    pub fn set_sync_mode(&mut self, sync_mode: SyncMode) {
        self.sync_mode = sync_mode;
    }
}

/// Local patch, see VENDOR.md.
#[cfg(feature = "blk")]
impl BlockDevice {
    /// Track the clusters the guest writes and serve them on a host control socket at `path`
    /// (`D` drains the written and discarded ranges since the previous drain, `F` flushes the
    /// write-back cache to the image), so a checkpoint reads only its delta.
    pub fn set_dirty_control_socket(&mut self, path: &str) {
        self.dirty_control_socket = Some(path.to_string());
    }

    /// Read the chunks of a `.vk_ro_img` in the disk's chain from the directory `dirs` holds
    /// for it, rather than from the path its manifest gives.
    pub fn set_chunk_dirs(&mut self, dirs: devices::virtio::ChunkDirs) {
        self.chunk_dirs = dirs;
    }

    /// What [`Self::set_chunk_dirs`] gave.
    pub fn chunk_dirs(&self) -> &devices::virtio::ChunkDirs {
        &self.chunk_dirs
    }

    /// The device, its disk opened, as attaching it makes it.
    pub fn open(self) -> Result<devices::virtio::Block, VmmError> {
        devices::virtio::Block::new(
            self.id,
            None,
            devices::virtio::CacheType::auto(&self.disk_image_path),
            self.disk_image_path,
            self.format,
            self.is_read_only,
            self.direct_io,
            self.sync_mode,
            self.dirty_control_socket,
            self.chunk_dirs,
        )
        .map_err(|e| VmmError::Internal(format!("block: {e}")))
    }
}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "feature = \"blk\""))]
#[cfg_attr(not(feature = "ffi"), cfg(feature = "blk"))]
impl<'a> AttachDevice<'a> for BlockDevice {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(self: Box<Self>, ctx: &mut AttachContext) -> Result<(), VmmError> {
        let block = self.open()?;
        // The paravirtual BIOS serves the disk too, on x86_64 Linux.
        #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
        let block = {
            let mut block = block;
            ctx.add_bios_disk(|handover| block.bios_disk(handover))?;
            block
        };

        let inner = Arc::new(Mutex::new(block));
        // Flush the write-back cache on a clean power-off: the VMM `_exit`s, so nothing else
        // would (local patch, see `VmmExitObserver for Block`).
        ctx.push_exit_observer(inner.clone());
        let id = inner.lock().unwrap().id().to_string();
        ctx.register(&id, inner)
    }
}

export_bitflags! {
    #[cfg(feature = "net")]
    bitflags::bitflags! {
        /// Flags for virtio-net device constructors.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct NetFlags: u32 {
            /// Send the vfkit magic handshake on a unixgram socket.
            const VFKIT = 1;
        }
    }
}

/// A virtio network device.
#[cfg(feature = "net")]
pub struct NetDevice {
    pub(crate) inner: Arc<Mutex<devices::virtio::Net>>,
}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "feature = \"net\""))]
#[cfg_attr(not(feature = "ffi"), cfg(feature = "net"))]
#[cfg(not(target_os = "windows"))]
impl NetDevice {
    /// Create a net device backed by a Unix datagram socket path.
    pub fn new_unixgram_path(
        id: &str,
        path: &str,
        mac: &[u8],
        features: u32,
        flags: NetFlags,
    ) -> Result<Self, VmmError> {
        use devices::virtio::net::device::VirtioNetBackend;
        Self::new_inner(
            id,
            VirtioNetBackend::UnixgramPath(PathBuf::from(path), flags.contains(NetFlags::VFKIT)),
            mac,
            features,
        )
    }

    /// Create a net device backed by a Unix datagram socket fd.
    ///
    /// Takes ownership of `fd`; the caller must not close it after this call.
    pub fn new_unixgram_fd(
        id: &str,
        fd: OwnedFd,
        mac: &[u8],
        features: u32,
        flags: NetFlags,
    ) -> Result<Self, VmmError> {
        use devices::virtio::net::device::VirtioNetBackend;
        let _ = flags;
        Self::new_inner(
            id,
            VirtioNetBackend::UnixgramFd(std::os::fd::IntoRawFd::into_raw_fd(fd)),
            mac,
            features,
        )
    }

    /// Create a net device backed by a Unix stream socket path.
    pub fn new_unixstream_path(
        id: &str,
        path: &str,
        mac: &[u8],
        features: u32,
        flags: NetFlags,
    ) -> Result<Self, VmmError> {
        use devices::virtio::net::device::VirtioNetBackend;
        let _ = flags;
        Self::new_inner(
            id,
            VirtioNetBackend::UnixstreamPath(PathBuf::from(path)),
            mac,
            features,
        )
    }

    /// Create a net device backed by a Unix stream socket fd.
    ///
    /// Takes ownership of `fd`; the caller must not close it after this call.
    pub fn new_unixstream_fd(
        id: &str,
        fd: OwnedFd,
        mac: &[u8],
        features: u32,
        flags: NetFlags,
    ) -> Result<Self, VmmError> {
        use devices::virtio::net::device::VirtioNetBackend;
        let _ = flags;
        Self::new_inner(
            id,
            VirtioNetBackend::UnixstreamFd(std::os::fd::IntoRawFd::into_raw_fd(fd)),
            mac,
            features,
        )
    }

    // FIXME: use #[cfg(target_os = "linux")] on the method once ffier supports
    // per-method cfg inside #[cfg_attr(feature = "ffi", ffier::export)] impl blocks.
    pub fn new_tap(id: &str, tap_name: &str, mac: &[u8], features: u32) -> Result<Self, VmmError> {
        #[cfg(target_os = "linux")]
        {
            use devices::virtio::net::device::VirtioNetBackend;
            Self::new_inner(
                id,
                VirtioNetBackend::Tap(tap_name.to_string()),
                mac,
                features,
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (id, tap_name, mac, features);
            Err(VmmError::FeatureDisabled())
        }
    }
}

#[cfg(all(target_os = "linux", feature = "net"))]
impl NetDevice {
    /// Create a NIC from an attached tap, taking ownership of its descriptor. The caller
    /// can validate and claim the device before starting the guest instead of deferring
    /// the open until the guest activates virtio-net.
    pub fn new_tap_fd(id: &str, fd: OwnedFd, mac: &[u8], features: u32) -> Result<Self, VmmError> {
        Self::new_inner(
            id,
            devices::virtio::net::device::VirtioNetBackend::TapFd(std::sync::Arc::new(fd)),
            mac,
            features,
        )
    }
}

#[cfg(target_os = "windows")]
#[cfg_attr(feature = "ffi", ffier::export(cfg = "feature = \"net\""))]
#[cfg_attr(not(feature = "ffi"), cfg(feature = "net"))]
impl NetDevice {
    /// Create a net device backed by a Unix stream socket path.
    pub fn new_unixstream_path(
        id: &str,
        path: &str,
        mac: &[u8],
        features: u32,
        flags: NetFlags,
    ) -> Result<Self, VmmError> {
        use devices::virtio::net::device::VirtioNetBackend;
        let _ = flags;
        Self::new_inner(
            id,
            VirtioNetBackend::UnixstreamPath(PathBuf::from(path)),
            mac,
            features,
        )
    }

    pub fn new_unixstream_handle(
        id: &str,
        handle: OwnedHandle,
        mac: &[u8],
        features: u32,
        flags: NetFlags,
    ) -> Result<Self, VmmError> {
        use devices::virtio::net::device::VirtioNetBackend;
        use std::os::windows::io::RawSocket;
        let _ = flags;
        Self::new_inner(
            id,
            VirtioNetBackend::UnixstreamFd(handle.as_raw_handle() as RawSocket),
            mac,
            features,
        )
    }
}

#[cfg(feature = "net")]
impl NetDevice {
    fn new_inner(
        id: &str,
        backend: devices::virtio::net::device::VirtioNetBackend,
        mac: &[u8],
        features: u32,
    ) -> Result<Self, VmmError> {
        let mac: [u8; 6] = mac.try_into().map_err(|_| VmmError::InvalidParam())?;
        let net = devices::virtio::Net::new(id.to_string(), backend, mac, features, None)
            .map_err(|e| VmmError::Internal(format!("net: {e:?}")))?;
        Ok(Self {
            inner: Arc::new(Mutex::new(net)),
        })
    }
}

/// Local patch, see VENDOR.md.
#[cfg(feature = "net")]
impl NetDevice {
    /// Advertise a link MTU over `VIRTIO_NET_F_MTU` (with mergeable receive buffers), so the
    /// guest link comes up at it and posts buffers for frames that size. `MIN_MTU..=MAX_MTU`
    /// (68..=65535); without it the device advertises none, as upstream's.
    pub fn set_mtu(&mut self, mtu: u16) -> Result<(), VmmError> {
        use devices::virtio::net::{MAX_MTU, MIN_MTU};
        if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
            return Err(VmmError::OutOfRange());
        }
        self.inner.lock().unwrap().set_mtu(Some(mtu));
        Ok(())
    }
}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "feature = \"net\""))]
#[cfg_attr(not(feature = "ffi"), cfg(feature = "net"))]
impl<'a> AttachDevice<'a> for NetDevice {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(self: Box<Self>, ctx: &mut AttachContext) -> Result<(), VmmError> {
        let id = self.inner.lock().unwrap().id().to_string();
        ctx.register(&id, self.inner)
    }
}

/// Builder for display configuration.
#[cfg(any(feature = "gpu", feature = "vhost-user"))]
pub struct DisplayInfoBuilder {
    pub(crate) inner: DisplayInfo,
}

#[cfg_attr(
    feature = "ffi",
    ffier::export(cfg = "any(feature = \"gpu\", feature = \"vhost-user\")")
)]
#[cfg_attr(
    not(feature = "ffi"),
    cfg(any(feature = "gpu", feature = "vhost-user"))
)]
impl DisplayInfoBuilder {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            inner: DisplayInfo::new(width, height),
        }
    }

    pub fn edid(mut self, edid: &[u8]) -> Self {
        self.inner.edid = DisplayInfoEdid::Provided(edid.to_vec().into_boxed_slice());
        self
    }

    pub fn dpi(mut self, dpi: u32) -> Self {
        match &mut self.inner.edid {
            DisplayInfoEdid::Generated(params) => {
                params.physical_size = PhysicalSize::Dpi(dpi);
            }
            DisplayInfoEdid::Provided(_) => {}
        }
        self
    }

    pub fn physical_size(mut self, width_mm: u16, height_mm: u16) -> Self {
        match &mut self.inner.edid {
            DisplayInfoEdid::Generated(params) => {
                params.physical_size = PhysicalSize::DimensionsMillimeters(width_mm, height_mm);
            }
            DisplayInfoEdid::Provided(_) => {}
        }
        self
    }

    pub fn refresh_rate(mut self, rate: u32) -> Self {
        match &mut self.inner.edid {
            DisplayInfoEdid::Generated(params) => {
                params.refresh_rate = rate;
            }
            DisplayInfoEdid::Provided(_) => {}
        }
        self
    }
}

/// Wraps the pre-ffier display backend and owns the list of displays.
#[cfg(any(feature = "gpu", feature = "vhost-user"))]
#[allow(dead_code)]
pub struct DisplayBackend {
    pub(crate) inner: krun_display::DisplayBackend<'static>,
    pub(crate) displays: Vec<DisplayInfo>,
}

#[cfg_attr(
    feature = "ffi",
    ffier::export(cfg = "any(feature = \"gpu\", feature = \"vhost-user\")")
)]
#[cfg_attr(
    not(feature = "ffi"),
    cfg(any(feature = "gpu", feature = "vhost-user"))
)]
impl DisplayBackend {
    /// Create from the opaque pre-ffier `krun_display_backend` vtable pointer.
    ///
    /// # Safety
    ///
    /// `vtable` must point to a valid `krun_display_backend` struct of at least
    /// `vtable_size` bytes. The struct is copied — the caller retains ownership
    /// of the original.
    pub unsafe fn new(
        vtable: *const std::ffi::c_void,
        vtable_size: usize,
    ) -> Result<Self, VmmError> {
        if vtable_size < std::mem::size_of::<krun_display::DisplayBackend>() {
            return Err(VmmError::InvalidParam());
        }
        let backend: krun_display::DisplayBackend =
            unsafe { std::ptr::read_unaligned(vtable as *const krun_display::DisplayBackend) };
        if !backend.verify() {
            return Err(VmmError::InvalidParam());
        }
        Ok(Self {
            inner: backend,
            displays: Vec::new(),
        })
    }

    pub fn add_display(&mut self, display: DisplayInfoBuilder) {
        self.displays.push(display.inner);
    }
}

export_bitflags! {
    #[cfg(feature = "gpu")]
    bitflags::bitflags! {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct VirglRendererFlags: u32 {
            const USE_EGL            = 0x001;
            const THREAD_SYNC        = 0x002;
            const VENUS              = 0x040;
            const USE_ASYNC_FENCE_CB = 0x100;
            const RENDER_SERVER      = 0x200;
        }
    }
}

/// A virtio GPU device with virgl 3D acceleration.
#[cfg(feature = "gpu")]
pub struct GpuDevice {
    virgl_flags: u32,
    backend: DisplayBackend,
    shm_size: usize,
}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "feature = \"gpu\""))]
#[cfg_attr(not(feature = "ffi"), cfg(feature = "gpu"))]
impl GpuDevice {
    const DEFAULT_SHM_SIZE: usize = 1 << 33;

    pub fn new(virgl_flags: VirglRendererFlags, backend: DisplayBackend) -> Self {
        Self {
            virgl_flags: virgl_flags.bits(),
            backend,
            shm_size: Self::DEFAULT_SHM_SIZE,
        }
    }

    pub fn shm_size(mut self, size: usize) -> Self {
        self.shm_size = size;
        self
    }
}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "feature = \"gpu\""))]
#[cfg_attr(not(feature = "ffi"), cfg(feature = "gpu"))]
impl<'a> AttachDevice<'a> for GpuDevice {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn requirements(&self) -> DeviceRequirements {
        DeviceRequirements {
            gpu_shm: Some(self.shm_size),
            ..Default::default()
        }
    }

    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(self: Box<Self>, ctx: &mut AttachContext) -> Result<(), VmmError> {
        let displays: Box<[DisplayInfo]> = self.backend.displays.into_boxed_slice();

        let gpu = devices::virtio::Gpu::new(
            self.virgl_flags,
            displays,
            self.backend.inner,
            #[cfg(target_os = "macos")]
            ctx.map_sender().expect("macOS requires map_sender for GPU"),
        )
        .map_err(|e| VmmError::Internal(format!("gpu: {e:?}")))?;

        let inner = Arc::new(Mutex::new(gpu));

        if let Some(region) = ctx.resolved_gpu_shm_region() {
            inner.lock().unwrap().set_shm_region(region.into());
        }

        let id = inner.lock().unwrap().id().to_string();
        ctx.register(&id, inner)
    }
}

/// A vhost-user device that connects to an external backend via a Unix socket.
///
/// The backend process handles device I/O on behalf of the guest. Because the
/// backend must access guest memory directly, this device requires
/// process-shareable (file-backed) guest memory — the requirement is declared
/// via [`AttachDevice::requirements`] and flows into
/// `create_guest_memory`'s `use_vhost_user` argument automatically.
#[cfg(all(feature = "vhost-user", target_os = "linux"))]
pub struct VhostUserDevice {
    device_type: u32,
    socket_path: String,
    name: String,
    num_queues: u16,
    queue_sizes: Vec<u16>,
    backend: Option<DisplayBackend>,
}

#[cfg_attr(
    feature = "ffi",
    ffier::export(cfg = "all(feature = \"vhost-user\", target_os = \"linux\")")
)]
#[cfg_attr(
    not(feature = "ffi"),
    cfg(all(feature = "vhost-user", target_os = "linux"))
)]
impl VhostUserDevice {
    /// Create a new vhost-user device.
    ///
    /// # Arguments
    ///
    /// - `device_type`: virtio device type ID (e.g. 4 for RNG, 32 for Sound).
    /// - `socket_path`: path to the vhost-user Unix domain socket.
    /// - `name`: human-readable name for logging. If empty, defaults to
    ///   `"vhost-user-{device_type}"`.
    /// - `num_queues`: number of queues (0 = query backend via MQ protocol).
    /// - `queue_sizes`: size for each queue (empty slice = use default of 256).
    pub fn new(
        device_type: u32,
        socket_path: &str,
        name: &str,
        num_queues: u16,
        queue_sizes: &[u16],
    ) -> Result<Self, VmmError> {
        let name = if name.is_empty() {
            format!("vhost-user-{device_type}")
        } else {
            name.to_string()
        };
        Ok(Self {
            device_type,
            socket_path: socket_path.to_string(),
            name,
            num_queues,
            queue_sizes: queue_sizes.to_vec(),
            backend: None,
        })
    }

    /// Set the display backend for this device (for vhost-user GPU devices).
    pub fn set_display_backend(&mut self, backend: DisplayBackend) {
        self.backend = Some(backend);
    }
}

#[cfg_attr(
    feature = "ffi",
    ffier::export(cfg = "all(feature = \"vhost-user\", target_os = \"linux\")")
)]
#[cfg_attr(
    not(feature = "ffi"),
    cfg(all(feature = "vhost-user", target_os = "linux"))
)]
impl<'a> AttachDevice<'a> for VhostUserDevice {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn requirements(&self) -> DeviceRequirements {
        DeviceRequirements {
            process_shareable_memory: true,
            ..Default::default()
        }
    }

    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(self: Box<Self>, ctx: &mut AttachContext) -> Result<(), VmmError> {
        let (gpu_display, display_backend) = match self.backend {
            Some(b) => (b.displays.first().cloned(), Some(b.inner)),
            None => (None, None),
        };
        let device = devices::virtio::VhostUserDevice::new(
            &self.socket_path,
            self.device_type,
            self.name.clone(),
            self.num_queues,
            &self.queue_sizes,
            gpu_display,
            display_backend,
        )
        .map_err(|e| VmmError::Internal(format!("vhost-user: {e}")))?;
        let inner = Arc::new(Mutex::new(device));
        ctx.subscribe_events(inner.clone())?;
        ctx.register(&self.name, inner)
    }
}

/// A virtio input device forwarding host input events to the guest.
#[cfg(feature = "input")]
pub struct InputDevice<'a> {
    config_backend: krun_input::InputConfigBackend<'a>,
    events_backend: krun_input::InputEventProviderBackend<'a>,
    _lifetime: PhantomData<&'a ()>,
}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "feature = \"input\""))]
#[cfg_attr(not(feature = "ffi"), cfg(feature = "input"))]
impl<'a> InputDevice<'a> {
    /// Create from opaque config/events backend vtables.
    ///
    /// # Safety
    ///
    /// `config_backend` must point to a valid `InputConfigBackend` struct of at
    /// least `config_backend_size` bytes, and `event_provider_backend` must
    /// point to a valid `InputEventProviderBackend` struct of at least
    /// `event_provider_backend_size` bytes. Both structs are copied — the
    /// caller retains ownership of the originals.
    pub unsafe fn new(
        config_backend: *const std::ffi::c_void,
        config_backend_size: usize,
        event_provider_backend: *const std::ffi::c_void,
        event_provider_backend_size: usize,
    ) -> Result<Self, VmmError> {
        if config_backend_size < std::mem::size_of::<krun_input::InputConfigBackend<'_>>() {
            return Err(VmmError::InvalidParam());
        }
        if event_provider_backend_size
            < std::mem::size_of::<krun_input::InputEventProviderBackend<'_>>()
        {
            return Err(VmmError::InvalidParam());
        }
        let config_backend: krun_input::InputConfigBackend<'a> =
            unsafe { std::ptr::read_unaligned(config_backend as *const _) };
        if !config_backend.verify() {
            return Err(VmmError::InvalidParam());
        }
        let events_backend: krun_input::InputEventProviderBackend<'a> =
            unsafe { std::ptr::read_unaligned(event_provider_backend as *const _) };
        if !events_backend.verify() {
            return Err(VmmError::InvalidParam());
        }
        Ok(Self {
            config_backend,
            events_backend,
            _lifetime: PhantomData,
        })
    }

    /// Create a passthrough input device from an evdev fd.
    ///
    /// The fd must refer to a Linux `/dev/input/eventN` device and remain open
    /// for the lifetime of the returned device. The caller retains ownership.
    #[cfg(target_os = "linux")]
    pub fn new_from_fd(input_fd: BorrowedFd<'a>) -> Result<Self, VmmError> {
        use devices::virtio::input::passthrough::PassthroughInputBackend;
        use krun_input::{IntoInputConfig, IntoInputEvents};

        // The backend ABI stores userdata as a raw pointer. This leaks only the
        // borrowed wrapper, not the descriptor; the caller-owned descriptor is
        // kept alive by `'a`.
        // FIXME: Remove this wrapper leak when the manual vtable/userdata ABI is
        // replaced with an ffier-exported input backend type.
        let userdata: &'a BorrowedFd<'a> = Box::leak(Box::new(input_fd));

        let config_backend = PassthroughInputBackend::into_input_config(Some(userdata));
        let events_backend = PassthroughInputBackend::into_input_events(Some(userdata));

        Ok(Self {
            config_backend,
            events_backend,
            _lifetime: PhantomData,
        })
    }
}

#[cfg_attr(feature = "ffi", ffier::export(cfg = "feature = \"input\""))]
#[cfg_attr(not(feature = "ffi"), cfg(feature = "input"))]
impl<'a> AttachDevice<'a> for InputDevice<'a> {
    #[cfg_attr(feature = "ffi", ffier(skip))]
    fn attach(self: Box<Self>, ctx: &mut AttachContext) -> Result<(), VmmError> {
        use devices::virtio::input::Input;
        // FIXME: Input spawns a worker thread that requires `'static` backends.
        // Keep the API lifetime above, but extend it internally until the worker
        // architecture can carry the actual lifetime.
        let config_backend = unsafe {
            std::mem::transmute::<
                krun_input::InputConfigBackend<'a>,
                krun_input::InputConfigBackend<'static>,
            >(self.config_backend)
        };
        let events_backend = unsafe {
            std::mem::transmute::<
                krun_input::InputEventProviderBackend<'a>,
                krun_input::InputEventProviderBackend<'static>,
            >(self.events_backend)
        };
        let input = Input::new(config_backend, events_backend)
            .map_err(|e| VmmError::Internal(format!("input: {e:?}")))?;
        let inner = Arc::new(Mutex::new(input));
        let id = inner.lock().unwrap().id().to_string();
        ctx.register(&id, inner)
    }
}

/// Walk parent directory components in a virtual entry tree, returning the
/// children vec of the deepest parent.
#[cfg(not(any(feature = "tee", feature = "aws-nitro")))]
fn resolve_parent_dirs<'a, 'b>(
    entries: &'b mut Vec<VirtualDirEntry<'a>>,
    parents: &[&str],
) -> Result<&'b mut Vec<VirtualDirEntry<'a>>, VmmError> {
    let mut current = entries;
    for component in parents {
        if component.is_empty() {
            return Err(VmmError::InvalidParam());
        }
        let dir = current
            .iter_mut()
            .find(|e| e.name.as_c_str().to_bytes() == component.as_bytes())
            .ok_or_else(VmmError::InvalidParam)?;
        match &mut dir.entry.content {
            VirtualEntryContent::Dir { children } => current = children,
            _ => return Err(VmmError::InvalidParam()),
        }
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::ram_ranges;

    #[test]
    fn ram_is_the_owned_regions_below_shared_memory_but_the_firmware() {
        let regions = [
            (0, 0x10_0000, true),
            // The kernel bundle, mapped over memory libkrun does not own.
            (0x10_0000, 0x80_0000, false),
            (0x90_0000, 0xbf70_0000, true),
            (0xffe0_0000, 0x20_0000, true),
            (0x1_0000_0000, 0x4000_0000, true),
            (0x2_0000_0000, 0x1000_0000, true),
        ];
        assert_eq!(
            ram_ranges(regions.into_iter(), 0, 0x2_0000_0000, Some(0xffe0_0000)),
            vec![
                (0, 0x10_0000),
                (0x90_0000, 0xbf70_0000),
                (0x1_0000_0000, 0x4000_0000)
            ]
        );
        // No shared-memory windows nor firmware: every owned region.
        assert_eq!(
            ram_ranges(regions.into_iter(), 0, 0, Some(0)).len(),
            regions.len() - 1
        );
        assert_eq!(
            ram_ranges(regions.into_iter(), 0, 0, None).len(),
            regions.len() - 1
        ); // aarch64: the firmware sits below RAM.
        assert_eq!(
            ram_ranges(regions.into_iter(), 0x90_0000, 0x2_0000_0000, Some(0)),
            vec![
                (0x90_0000, 0xbf70_0000),
                (0xffe0_0000, 0x20_0000),
                (0x1_0000_0000, 0x4000_0000)
            ]
        );
    }
}
