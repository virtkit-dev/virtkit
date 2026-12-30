// Copyright 2026 The libkrun Authors.
// SPDX-License-Identifier: Apache-2.0

//! PCI root and virtio-pci registration for the x86_64 KVM backend.

use std::fmt::{Display, Formatter};
use std::sync::{Arc, Mutex};

use devices::Bus;
use devices::bochs_display::{BochsDisplay, Registers};
use devices::legacy::GsiRoutes;
use devices::pci::{
    BarWindow, ConfigMechanism1, Ecam, PciAddress, PciFunction, PciIntxLine, PciRootError,
};
use devices::usb::UsbDevice;
use devices::usb::xhci_pci::{XHCI_BAR_SIZE, XhciPci};
use devices::virtio::{
    CreatePciTransportError, VIRTIO_PCI_BAR0_SIZE, VirtioDevice, VirtioPciTransport,
};
use kvm_ioctls::{IoEventAddress, NoDatamatch, VmFd};
use vm_memory::GuestMemoryMmap;

use super::framebuffer::{Framebuffer, Window};

const PCI_BUS0: u8 = 0;
/// The most GSI routes KVM accepts (`KVM_MAX_IRQ_ROUTES` on x86).
const KVM_MAX_IRQ_ROUTES: u32 = 4096;
/// The routing table's default entries besides the IOAPIC pins' own: the PIC aliases of
/// pins 0-15, which `GsiRoutes` commits alongside the MSI routes.
const PIC_ALIAS_ROUTES: u32 = 16;
/// GSIs below this are the IOAPIC's pins (and their PIC aliases).
const IOAPIC_NUM_PINS: u32 = arch::x86_64::layout::IRQ_MAX + 1;

#[derive(Debug)]
pub enum Error {
    Bus(devices::BusError),
    CreateTransport(CreatePciTransportError),
    /// No device slot or BAR0 space left on bus 0.
    BusFull,
    /// More MSI-X vectors than KVM can route.
    MsiGsisExhausted,
    PciRoot(PciRootError),
    RegisterIoEvent(kvm_ioctls::Error),
    RegisterIrqFd(kvm_ioctls::Error),
    /// A USB device found no free root port on the controller.
    UsbAttach(String),
    /// The host memory for the display's framebuffer could not be allocated.
    Framebuffer(std::io::Error),
}

// The xHCI and virtio PCI functions use the same BAR0 size.
const _: () = assert!(XHCI_BAR_SIZE == VIRTIO_PCI_BAR0_SIZE);

impl Display for Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bus(err) => write!(f, "failed to register PCI bus device: {err}"),
            Self::CreateTransport(err) => write!(f, "failed to create virtio-pci transport: {err}"),
            Self::BusFull => write!(f, "no PCI device slot or BAR space is left on bus 0"),
            Self::MsiGsisExhausted => write!(f, "no more KVM GSIs are available for MSI-X"),
            Self::PciRoot(err) => write!(f, "failed to register PCI function: {err}"),
            Self::RegisterIoEvent(err) => write!(f, "failed to register queue ioeventfd: {err}"),
            Self::RegisterIrqFd(err) => write!(f, "failed to register MSI-X irqfd: {err}"),
            Self::UsbAttach(err) => write!(f, "failed to attach a USB device: {err}"),
            Self::Framebuffer(err) => {
                write!(f, "failed to allocate the display's video memory: {err}")
            }
        }
    }
}

type Result<T> = std::result::Result<T, Error>;

/// The legacy IDE controller occupies this device, the last on PCI bus 0 (local patch).
pub const LEGACY_IDE_DEVICE: u8 = 31;

/// Owns the bus-0 PCI functions and their guest address windows.
pub struct PciHostManager {
    root: devices::pci::SharedPciRoot,
    next_device: u8,
    /// Exclusive end of the space left for framebuffer BARs, which are placed from the top of
    /// the BAR window down.
    framebuffer_bar_end: u64,
    irq: u32,
    functions: Vec<arch::x86_64::PciFunctionInfo>,
    /// The next KVM GSI for an MSI-X vector: above the IOAPIC's pins, which keep their
    /// default routes (local patch, see VENDOR.md).
    next_msi_gsi: u32,
    /// The VM's GSI routing table, shared by every transport's MSI-X state. Created with the
    /// first device, when the VM fd is known.
    msi_routes: Option<Arc<Mutex<GsiRoutes>>>,
    /// Every virtio-pci transport, in registration order: what a snapshot saves and a
    /// restore of the same device list puts back (local patch).
    transports: Vec<Arc<Mutex<VirtioPciTransport>>>,
    #[cfg(feature = "snapshot")]
    has_usb: bool,
    #[cfg(feature = "snapshot")]
    has_ide: bool,
    #[cfg(feature = "snapshot")]
    has_display: bool,
    /// INTx lines skip the IDE channels' IRQs.
    legacy_ide: bool,
}

struct KvmPciIntxLine {
    vm: Arc<VmFd>,
    /// `None` for a device past the INTx GSIs, which interrupts over MSI-X only.
    gsi: Option<u32>,
}

impl PciIntxLine for KvmPciIntxLine {
    fn set_level(&self, asserted: bool) -> std::io::Result<()> {
        let Some(gsi) = self.gsi else {
            return Ok(());
        };
        self.vm
            .set_irq_line(gsi, asserted)
            .map_err(|err| std::io::Error::from_raw_os_error(err.errno()))
    }
}

impl PciHostManager {
    pub fn new() -> Self {
        let root = devices::pci::PciRoot::shared();
        root.lock()
            .expect("Poisoned PCI root lock")
            .insert(
                PciAddress::new(PCI_BUS0, 0, 0),
                Arc::new(Mutex::new(devices::pci::PciHostBridge::new())),
            )
            .expect("an empty PCI root has a free 00:00.0");
        Self {
            root,
            next_device: 1,
            framebuffer_bar_end: arch::x86_64::layout::PCI_BAR_END,
            irq: arch::x86_64::layout::IRQ_BASE,
            functions: Vec::new(),
            next_msi_gsi: IOAPIC_NUM_PINS,
            msi_routes: None,
            transports: Vec::new(),
            #[cfg(feature = "snapshot")]
            has_usb: false,
            #[cfg(feature = "snapshot")]
            has_ide: false,
            #[cfg(feature = "snapshot")]
            has_display: false,
            legacy_ide: false,
        }
    }

    pub fn register_config_io(&self, bus: &mut Bus) -> Result<()> {
        bus.insert(
            Arc::new(Mutex::new(ConfigMechanism1::new(self.root.clone()))),
            devices::pci::CONFIG_MECHANISM_1_ADDRESS,
            devices::pci::CONFIG_MECHANISM_1_SIZE,
        )
        .map_err(Error::Bus)
    }

    pub fn register_mmio(&self, bus: &mut Bus) -> Result<()> {
        bus.insert(
            Arc::new(Mutex::new(Ecam::new(self.root.clone()))),
            arch::x86_64::layout::PCI_ECAM_START,
            arch::x86_64::layout::PCI_ECAM_SIZE,
        )
        .map_err(Error::Bus)?;
        bus.insert(
            Arc::new(Mutex::new(BarWindow::new(
                self.root.clone(),
                arch::x86_64::layout::PCI_BAR_START,
            ))),
            arch::x86_64::layout::PCI_BAR_START,
            arch::x86_64::layout::PCI_BAR_END - arch::x86_64::layout::PCI_BAR_START,
        )
        .map_err(Error::Bus)?;
        // UEFI firmware reassigns BARs from the bottom of the 32-bit hole (local patch).
        bus.insert(
            Arc::new(Mutex::new(BarWindow::new(
                self.root.clone(),
                arch::x86_64::layout::PCI_MMIO32_LOW_START,
            ))),
            arch::x86_64::layout::PCI_MMIO32_LOW_START,
            arch::x86_64::layout::PCI_MMIO32_LOW_END - arch::x86_64::layout::PCI_MMIO32_LOW_START,
        )
        .map_err(Error::Bus)
    }

    pub fn register_virtio_device(
        &mut self,
        vm: Arc<VmFd>,
        guest_memory: GuestMemoryMmap,
        device: Arc<Mutex<dyn VirtioDevice>>,
    ) -> Result<Option<arch::x86_64::PciFunctionInfo>> {
        // Bus 0 has 31 device slots. The IOAPIC's GSIs run out sooner, so a device past them
        // gets no INTx and interrupts over MSI-X alone, which every virtio-pci driver uses
        // when offered (local patch, see VENDOR.md).
        if self.next_device > self.last_device() {
            return Err(Error::BusFull);
        }

        let intx_gsi = (self.irq <= arch::x86_64::layout::IRQ_MAX).then_some(self.irq);
        let address = PciAddress::new(PCI_BUS0, self.next_device, 0);
        let bar_base = arch::x86_64::layout::PCI_BAR_START
            + u64::from(self.next_device - 1) * VIRTIO_PCI_BAR0_SIZE;
        if bar_base + VIRTIO_PCI_BAR0_SIZE > arch::x86_64::layout::PCI_BAR_END {
            return Err(Error::BusFull);
        }
        let intx_line = Arc::new(KvmPciIntxLine {
            vm: vm.clone(),
            gsi: intx_gsi,
        });
        let mut transport = VirtioPciTransport::new(
            guest_memory,
            device,
            intx_gsi.map(|gsi| gsi as u8),
            intx_line,
            bar_base as u32,
        )
        .map_err(Error::CreateTransport)?;

        // MSI-X: one MSI GSI per vector, raised by its irqfd; the transport programs the
        // GSI's route when the driver writes the vector's message. Queue notifications go
        // straight to the device's queue eventfds through ioeventfds instead of trapping.
        let routes = self
            .msi_routes
            .get_or_insert_with(|| Arc::new(Mutex::new(GsiRoutes::new(vm.clone()))))
            .clone();
        let mut gsis = Vec::new();
        for irqfd in transport.msix_irqfds() {
            let gsi = self.next_msi_gsi;
            // The table holds the IOAPIC pins, their PIC aliases and one route per MSI GSI.
            if gsi + PIC_ALIAS_ROUTES >= KVM_MAX_IRQ_ROUTES {
                return Err(Error::MsiGsisExhausted);
            }
            vm.register_irqfd(&irqfd, gsi)
                .map_err(Error::RegisterIrqFd)?;
            gsis.push(gsi);
            self.next_msi_gsi += 1;
        }
        transport.set_msix_gsis(&gsis, routes);
        // Registered at BAR0's current base, and moved with it when the guest relocates
        // BAR0, so a stale one never swallows writes to whatever lands at the old address.
        let ioevents = transport.queue_notify_ioevents();
        let base = u64::from(transport.bar0_base());
        if base != 0 {
            for (offset, event) in &ioevents {
                vm.register_ioevent(event, &IoEventAddress::Mmio(base + offset), NoDatamatch)
                    .map_err(Error::RegisterIoEvent)?;
            }
        }
        let moved_vm = vm.clone();
        transport.on_bar0_moved(Box::new(move |old, new| {
            for (offset, event) in &ioevents {
                if old != 0
                    && let Err(e) = moved_vm.unregister_ioevent(
                        event,
                        &IoEventAddress::Mmio(u64::from(old) + offset),
                        NoDatamatch,
                    )
                {
                    log::warn!("virtio-pci: moving a queue ioeventfd off 0x{old:x}: {e}");
                }
                if new != 0
                    && let Err(e) = moved_vm.register_ioevent(
                        event,
                        &IoEventAddress::Mmio(u64::from(new) + offset),
                        NoDatamatch,
                    )
                {
                    log::warn!("virtio-pci: moving a queue ioeventfd to 0x{new:x}: {e}");
                }
            }
        }));

        let transport = Arc::new(Mutex::new(transport));
        self.transports.push(transport.clone());
        let function: Arc<Mutex<dyn PciFunction>> = transport;
        self.root
            .lock()
            .expect("Poisoned PCI root lock")
            .insert(address, function)
            .map_err(Error::PciRoot)?;

        self.next_device += 1;
        // Only a device with INTx has a routing entry (the DSDT's _PRT) and uses up a GSI.
        let Some(gsi) = intx_gsi else {
            return Ok(None);
        };
        let info = arch::x86_64::PciFunctionInfo {
            device: address.device,
            function: address.function,
            gsi,
        };
        self.functions.push(info);
        // GSIs 8 and 9 carry the RTC and the ACPI SCI (local patch, see VENDOR.md).
        self.irq = arch::x86_64::layout::next_virtio_gsi(self.irq, self.legacy_ide);
        Ok(Some(info))
    }

    /// Put an xHCI controller carrying `usb_devices` on the bus (local patch, see VENDOR.md).
    /// It takes a device slot, BAR window slot, INTx GSI and MSI GSIs as a virtio function
    /// does.
    pub fn register_xhci(
        &mut self,
        vm: Arc<VmFd>,
        guest_memory: GuestMemoryMmap,
        usb_devices: Vec<Box<dyn UsbDevice>>,
    ) -> Result<()> {
        if self.next_device > self.last_device() {
            return Err(Error::BusFull);
        }
        let intx_gsi = (self.irq <= arch::x86_64::layout::IRQ_MAX).then_some(self.irq);
        let address = PciAddress::new(PCI_BUS0, self.next_device, 0);
        let bar_base =
            arch::x86_64::layout::PCI_BAR_START + u64::from(self.next_device - 1) * XHCI_BAR_SIZE;
        if bar_base + XHCI_BAR_SIZE > arch::x86_64::layout::PCI_BAR_END {
            return Err(Error::BusFull);
        }
        let intx_line = Arc::new(KvmPciIntxLine {
            vm: vm.clone(),
            gsi: intx_gsi,
        });
        let xhci = XhciPci::new(
            guest_memory,
            intx_gsi.map(|gsi| gsi as u8),
            intx_line,
            bar_base as u32,
        );
        let routes = self
            .msi_routes
            .get_or_insert_with(|| Arc::new(Mutex::new(GsiRoutes::new(vm.clone()))))
            .clone();
        let mut gsis = Vec::new();
        for irqfd in xhci.msix_irqfds() {
            let gsi = self.next_msi_gsi;
            if gsi + PIC_ALIAS_ROUTES >= KVM_MAX_IRQ_ROUTES {
                return Err(Error::MsiGsisExhausted);
            }
            vm.register_irqfd(&irqfd, gsi)
                .map_err(Error::RegisterIrqFd)?;
            gsis.push(gsi);
            self.next_msi_gsi += 1;
        }
        xhci.set_msix_gsis(&gsis, routes);

        let xhci = Arc::new(Mutex::new(xhci));
        for device in usb_devices {
            XhciPci::attach(&xhci, device).map_err(Error::UsbAttach)?;
        }
        let function: Arc<Mutex<dyn PciFunction>> = xhci;
        self.root
            .lock()
            .expect("Poisoned PCI root lock")
            .insert(address, function)
            .map_err(Error::PciRoot)?;
        #[cfg(feature = "snapshot")]
        {
            self.has_usb = true;
        }

        self.next_device += 1;
        if let Some(gsi) = intx_gsi {
            self.functions.push(arch::x86_64::PciFunctionInfo {
                device: address.device,
                function: address.function,
                gsi,
            });
            self.irq = arch::x86_64::layout::next_virtio_gsi(self.irq, self.legacy_ide);
        }
        Ok(())
    }

    /// Reserve a BAR aligned to its size in bytes. `size` must be a power of two.
    /// Place the BAR below earlier framebuffer BARs and above the device slots' BAR windows.
    fn take_framebuffer_bar(&mut self, size: u64) -> Result<u64> {
        let lowest = arch::x86_64::layout::PCI_BAR_START + 32 * VIRTIO_PCI_BAR0_SIZE;
        let bar = self
            .framebuffer_bar_end
            .checked_sub(size)
            .map(|bar| bar & !(size - 1))
            .filter(|bar| *bar >= lowest)
            .ok_or(Error::BusFull)?;
        self.framebuffer_bar_end = bar;
        Ok(bar)
    }

    /// Register a bochs-display device with `framebuffer_size` bytes of video memory and the
    /// supplied EDID (local patch, see VENDOR.md). BAR2 holds the registers in the device's PCI
    /// slot. BAR0 initially points near the top of the PCI BAR window. KVM memory slot `slot`
    /// follows changes to BAR0. The display has no interrupt.
    pub fn register_bochs_display(
        &mut self,
        vm: Arc<VmFd>,
        slot: u32,
        framebuffer_size: u64,
        edid: &[u8],
    ) -> Result<(Arc<Framebuffer>, Arc<Mutex<Registers>>)> {
        if self.next_device > self.last_device() {
            return Err(Error::BusFull);
        }
        let address = PciAddress::new(PCI_BUS0, self.next_device, 0);
        let mmio_bar = arch::x86_64::layout::PCI_BAR_START
            + u64::from(self.next_device - 1) * VIRTIO_PCI_BAR0_SIZE;
        let framebuffer_bar = self.take_framebuffer_bar(framebuffer_size)?;
        let framebuffer =
            Framebuffer::new(vm, slot, framebuffer_size as usize).map_err(Error::Framebuffer)?;
        let display = BochsDisplay::new(
            framebuffer_size,
            framebuffer_bar as u32,
            mmio_bar as u32,
            edid,
            Box::new(Window(framebuffer.clone())),
        );
        let registers = display.registers();
        let function: Arc<Mutex<dyn PciFunction>> = Arc::new(Mutex::new(display));
        self.root
            .lock()
            .expect("Poisoned PCI root lock")
            .insert(address, function)
            .map_err(Error::PciRoot)?;
        #[cfg(feature = "snapshot")]
        {
            self.has_display = true;
        }
        self.next_device += 1;
        Ok((framebuffer, registers))
    }

    /// Keep the IDE channels' IRQs from the INTx lines handed out from now on (local patch):
    /// a VM with the legacy IDE controller, before its devices are attached.
    pub fn reserve_legacy_ide(&mut self) {
        self.legacy_ide = true;
    }

    /// The last device number that the other functions may take. [`LEGACY_IDE_DEVICE`] is
    /// reserved for the IDE controller when the VM has CD drives.
    fn last_device(&self) -> u8 {
        if self.legacy_ide {
            LEGACY_IDE_DEVICE - 1
        } else {
            LEGACY_IDE_DEVICE
        }
    }

    /// Register the legacy IDE controller at [`LEGACY_IDE_DEVICE`] (local patch). The fixed PCI
    /// address keeps firmware boot entries valid when other devices change. The function has
    /// only a configuration space: the channels use fixed I/O ports and ISA IRQs.
    pub fn register_legacy_ide(&mut self) -> Result<()> {
        let address = PciAddress::new(PCI_BUS0, LEGACY_IDE_DEVICE, 0);
        let function: Arc<Mutex<dyn PciFunction>> =
            Arc::new(Mutex::new(devices::ide::PiixIde::default()));
        self.root
            .lock()
            .expect("Poisoned PCI root lock")
            .insert(address, function)
            .map_err(Error::PciRoot)?;
        #[cfg(feature = "snapshot")]
        {
            self.has_ide = true;
        }
        Ok(())
    }

    /// Check before saving or restoring. Snapshots contain only virtio PCI state.
    #[cfg(feature = "snapshot")]
    pub fn check_snapshot_support(&self) -> std::result::Result<(), String> {
        if self.has_usb {
            return Err("a snapshot does not keep a USB controller".into());
        }
        if self.has_ide {
            return Err("a snapshot does not keep a CD drive".into());
        }
        if self.has_display {
            return Err(
                "Cannot save or restore a snapshot of a VM with a display. Remove the display \
                 from the VM configuration."
                    .into(),
            );
        }
        Ok(())
    }

    /// The virtio-pci transports, in registration order.
    #[cfg(feature = "snapshot")]
    pub fn transports(&self) -> &[Arc<Mutex<VirtioPciTransport>>] {
        &self.transports
    }

    /// The host bridge as the ACPI tables describe it; `shm_window` declares the
    /// shared-memory span as one of its windows, `legacy_isa` the COM ports under it.
    pub fn acpi_info(&self, shm_window: bool, legacy_isa: bool) -> arch::x86_64::PciHostInfo {
        arch::x86_64::PciHostInfo {
            ecam_base: arch::x86_64::layout::PCI_ECAM_START,
            bar_start: arch::x86_64::layout::PCI_BAR_START,
            bar_size: arch::x86_64::layout::PCI_BAR_END - arch::x86_64::layout::PCI_BAR_START,
            functions: self.functions.clone(),
            shm_window,
            legacy_ide: self.legacy_ide,
            legacy_isa,
        }
    }
}

#[cfg(all(test, feature = "snapshot"))]
#[test]
fn a_usb_controller_precludes_snapshots() {
    let mut pci = PciHostManager::new();
    assert!(pci.check_snapshot_support().is_ok());
    pci.has_usb = true;
    assert!(pci.check_snapshot_support().is_err());
}

#[cfg(all(test, feature = "snapshot"))]
#[test]
fn a_display_precludes_snapshots() {
    let mut pci = PciHostManager::new();
    pci.has_display = true;
    assert!(pci.check_snapshot_support().is_err());
}

#[cfg(test)]
#[test]
fn framebuffer_bars_do_not_overlap() {
    const MIB: u64 = 1 << 20;
    let mut pci = PciHostManager::new();
    assert_eq!(pci.take_framebuffer_bar(16 * MIB).unwrap(), 0xfd00_0000);
    assert_eq!(pci.take_framebuffer_bar(16 * MIB).unwrap(), 0xfc00_0000);
    assert_eq!(pci.take_framebuffer_bar(128 * MIB).unwrap(), 0xf000_0000);
    // A 256 MiB framebuffer would reach the BAR windows of the device slots.
    assert!(matches!(
        pci.take_framebuffer_bar(256 * MIB),
        Err(Error::BusFull)
    ));
    assert_eq!(pci.take_framebuffer_bar(64 * MIB).unwrap(), 0xec00_0000);
}
