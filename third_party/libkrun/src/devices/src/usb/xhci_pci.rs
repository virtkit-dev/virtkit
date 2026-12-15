// Copyright 2026 The virtkit Authors.
// SPDX-License-Identifier: Apache-2.0

//! The xHCI controller as a PCI function: class 0c/03/30 with QEMU's `qemu-xhci` IDs, one
//! 32-bit memory BAR holding the registers and the MSI-X table, and an MSI-X capability.
//! Interrupter 0 signals MSI-X vector 0, or INTx while the driver leaves MSI-X off.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use utils::eventfd::EventFd;
use vm_memory::GuestMemoryMmap;

use super::UsbDevice;
use super::xhci::{XHCI_MMIO_SIZE, Xhci, XhciInterrupt};
use crate::legacy::GsiRoutes;
use crate::pci::{
    PCI_CONVENTIONAL_CONFIG_SPACE_SIZE, PCI_UNIMPLEMENTED_READ_BYTE, PciBarAccess, PciFunction,
    PciIntxLine,
};
use crate::virtio::msix::{MSIX_TABLE_ENTRY_SIZE, MsixConfig, NUM_VECTORS};

/// BAR0's size: the registers, then the MSI-X table and its pending bits.
pub const XHCI_BAR_SIZE: u64 = 0x8000;
const MSIX_TABLE_OFFSET: u64 = XHCI_MMIO_SIZE;
const MSIX_TABLE_LEN: u64 = MSIX_TABLE_ENTRY_SIZE * NUM_VECTORS as u64;
const MSIX_PBA_OFFSET: u64 = 0x3800;
const MSIX_PBA_LEN: u64 = 8;

const VENDOR_ID: u16 = 0x1b36;
const DEVICE_ID: u16 = 0x000d;
/// QEMU's subsystem IDs, as the virtio functions carry.
const SUBSYSTEM_VENDOR_ID: u16 = 0x1af4;
const SUBSYSTEM_DEVICE_ID: u16 = 0x1100;

const COMMAND: usize = 0x04;
const STATUS: usize = 0x06;
const BAR0: usize = 0x10;
const MSIX_CAP: usize = 0x90;
const MSIX_CTL: usize = MSIX_CAP + 2;
const COMMAND_MEMORY: u16 = 1 << 1;
const COMMAND_BUS_MASTER: u16 = 1 << 2;
const COMMAND_INTX_DISABLE: u16 = 1 << 10;
const COMMAND_WRITABLE: u16 = 0x0547;
const STATUS_CAPABILITIES: u16 = 1 << 4;
const MSIX_CTL_WRITABLE: u16 = 0xc000;
const BAR_ADDRESS_MASK: u32 = !(XHCI_BAR_SIZE as u32 - 1);

/// The MSI-X table and its pending bits take naturally aligned 4- and 8-byte accesses.
fn msix_access(offset: u64, len: usize) -> bool {
    matches!(len, 4 | 8) && offset.is_multiple_of(len as u64)
}

/// Interrupter 0's way out: MSI-X vector 0 once the driver enables MSI-X, else INTx.
#[derive(Clone)]
struct PciIrq {
    msix: Arc<Mutex<MsixConfig>>,
    line: Arc<dyn PciIntxLine>,
    intx_disabled: Arc<AtomicBool>,
    asserted: Arc<AtomicBool>,
}

impl XhciInterrupt for PciIrq {
    fn raise(&mut self) -> bool {
        if self.msix.lock().unwrap().signal(0) {
            return true;
        }
        if !self.intx_disabled.load(Ordering::Acquire) {
            if let Err(e) = self.line.set_level(true) {
                warn!("xhci: asserting INTx: {e}");
            }
            self.asserted.store(true, Ordering::Release);
        }
        false
    }

    fn lower(&mut self) {
        if self.asserted.swap(false, Ordering::AcqRel)
            && let Err(e) = self.line.set_level(false)
        {
            warn!("xhci: deasserting INTx: {e}");
        }
    }
}

pub struct XhciPci {
    config: [u8; PCI_CONVENTIONAL_CONFIG_SPACE_SIZE],
    bar_base: u32,
    bar_probe: bool,
    msix: Arc<Mutex<MsixConfig>>,
    irq: PciIrq,
    xhci: Xhci,
}

impl XhciPci {
    /// A controller with BAR0 at `bar_base` and INTx on `interrupt_line` (`None`: MSI-X
    /// only, the function then has no interrupt pin).
    pub fn new(
        mem: GuestMemoryMmap,
        interrupt_line: Option<u8>,
        line: Arc<dyn PciIntxLine>,
        bar_base: u32,
    ) -> Self {
        let mut config = [0u8; PCI_CONVENTIONAL_CONFIG_SPACE_SIZE];
        config[0x00..0x02].copy_from_slice(&VENDOR_ID.to_le_bytes());
        config[0x02..0x04].copy_from_slice(&DEVICE_ID.to_le_bytes());
        config[STATUS..STATUS + 2].copy_from_slice(&STATUS_CAPABILITIES.to_le_bytes());
        config[0x08] = 1;
        // Class: serial bus (0x0c), USB (0x03), xHCI (0x30).
        config[0x09] = 0x30;
        config[0x0a] = 0x03;
        config[0x0b] = 0x0c;
        config[0x2c..0x2e].copy_from_slice(&SUBSYSTEM_VENDOR_ID.to_le_bytes());
        config[0x2e..0x30].copy_from_slice(&SUBSYSTEM_DEVICE_ID.to_le_bytes());
        config[0x34] = MSIX_CAP as u8;
        config[0x3c] = interrupt_line.unwrap_or(0xff);
        config[0x3d] = u8::from(interrupt_line.is_some());
        // SBRN: USB 3.0. FLADJ: the default frame length.
        config[0x60] = 0x30;
        config[0x61] = 0x20;
        config[MSIX_CAP] = 0x11;
        config[MSIX_CTL..MSIX_CTL + 2].copy_from_slice(&(NUM_VECTORS - 1).to_le_bytes());
        config[MSIX_CAP + 4..MSIX_CAP + 8]
            .copy_from_slice(&(MSIX_TABLE_OFFSET as u32).to_le_bytes());
        config[MSIX_CAP + 8..MSIX_CAP + 12]
            .copy_from_slice(&(MSIX_PBA_OFFSET as u32).to_le_bytes());

        let msix = Arc::new(Mutex::new(MsixConfig::new()));
        let irq = PciIrq {
            msix: msix.clone(),
            line,
            intx_disabled: Arc::new(AtomicBool::new(false)),
            asserted: Arc::new(AtomicBool::new(false)),
        };
        Self {
            config,
            bar_base: bar_base & BAR_ADDRESS_MASK,
            bar_probe: false,
            msix,
            irq: irq.clone(),
            xhci: Xhci::new(mem, Box::new(irq)),
        }
    }

    /// The MSI-X vectors' eventfds, for the VMM to register as irqfds.
    pub fn msix_irqfds(&self) -> Vec<Arc<EventFd>> {
        self.msix.lock().unwrap().vector_irqfds()
    }

    /// The KVM GSI of each MSI-X vector and the VM's routing table.
    pub fn set_msix_gsis(&self, gsis: &[u32], routes: Arc<Mutex<GsiRoutes>>) {
        let mut msix = self.msix.lock().unwrap();
        for (index, gsi) in gsis.iter().enumerate() {
            msix.set_gsi(index, *gsi);
        }
        msix.set_routes(routes);
    }

    /// Plug `device` into a free root port of `this`. Its events reach the controller
    /// through `this`'s lock, from the device's own thread; on detach the device is dropped
    /// there, after the lock is released.
    pub fn attach(this: &Arc<Mutex<Self>>, mut device: Box<dyn UsbDevice>) -> Result<(), String> {
        let mut function = this.lock().unwrap();
        let port = function
            .xhci
            .free_port(device.speed())
            .ok_or("every root port of that speed is taken")?;
        let weak: Weak<Mutex<Self>> = Arc::downgrade(this);
        device
            .start(Arc::new(move |event| {
                let gone = match weak.upgrade() {
                    Some(function) => function.lock().unwrap().xhci.device_event(port, event),
                    None => None,
                };
                drop(gone);
            }))
            .map_err(|e| format!("starting the USB device: {e}"))?;
        function.xhci.attach(device);
        Ok(())
    }

    #[cfg(test)]
    fn xhci_memory(&self) -> GuestMemoryMmap {
        self.xhci.memory().clone()
    }

    fn command(&self) -> u16 {
        u16::from_le_bytes([self.config[COMMAND], self.config[COMMAND + 1]])
    }

    fn bar_offset(&self, address: u64, len: usize) -> Option<u64> {
        if self.command() & COMMAND_MEMORY == 0 || self.bar_base == 0 {
            return None;
        }
        let offset = address.checked_sub(u64::from(self.bar_base))?;
        (offset.checked_add(len as u64)? <= XHCI_BAR_SIZE).then_some(offset)
    }
}

impl PciFunction for XhciPci {
    fn read_config(&mut self, offset: u16, data: &mut [u8]) {
        let start = usize::from(offset);
        for (i, byte) in data.iter_mut().enumerate() {
            let at = start + i;
            *byte = match at {
                BAR0..=0x13 => {
                    let bar = if self.bar_probe {
                        BAR_ADDRESS_MASK
                    } else {
                        self.bar_base
                    };
                    bar.to_le_bytes()[at - BAR0]
                }
                _ => self
                    .config
                    .get(at)
                    .copied()
                    .unwrap_or(PCI_UNIMPLEMENTED_READ_BYTE),
            };
        }
    }

    fn write_config(&mut self, offset: u16, data: &[u8]) {
        let start = usize::from(offset);
        if start == BAR0 && data == u32::MAX.to_le_bytes() {
            self.bar_probe = true;
            return;
        }
        let msix_ctl_before = self.config[MSIX_CTL + 1];
        let intx_disabled_before = self.command() & COMMAND_INTX_DISABLE != 0;
        for (i, value) in data.iter().copied().enumerate() {
            let at = start + i;
            match at {
                COMMAND | 0x05 => {
                    let mask = COMMAND_WRITABLE.to_le_bytes()[at - COMMAND];
                    self.config[at] = value & mask;
                }
                BAR0..=0x13 => {
                    self.bar_probe = false;
                    let mut bytes = self.bar_base.to_le_bytes();
                    bytes[at - BAR0] = value;
                    self.bar_base = u32::from_le_bytes(bytes) & BAR_ADDRESS_MASK;
                }
                // Interrupt line: the firmware's note to the OS.
                0x3c => self.config[at] = value,
                _ if at == MSIX_CTL + 1 => {
                    let mask = MSIX_CTL_WRITABLE.to_le_bytes()[1];
                    self.config[at] = value & mask;
                }
                _ => {}
            }
        }
        let intx_disabled = self.command() & COMMAND_INTX_DISABLE != 0;
        self.irq
            .intx_disabled
            .store(intx_disabled, Ordering::Release);
        let mut rerouted = intx_disabled != intx_disabled_before;
        if self.config[MSIX_CTL + 1] != msix_ctl_before {
            let ctl = u16::from_le_bytes([self.config[MSIX_CTL], self.config[MSIX_CTL + 1]]);
            let mut msix = self.msix.lock().unwrap();
            let was_enabled = msix.enabled();
            msix.set_msg_ctl(ctl);
            rerouted |= msix.enabled() != was_enabled;
        }
        // INTx is inactive while disabled or MSI-X is on; a pending interrupt follows the
        // change.
        if rerouted {
            self.xhci.interrupt_rerouted();
        }
        self.xhci
            .set_bus_master(self.command() & COMMAND_BUS_MASTER != 0);
    }

    fn read_bar(&mut self, address: u64, data: &mut [u8]) -> PciBarAccess {
        let Some(offset) = self.bar_offset(address, data.len()) else {
            return PciBarAccess::Unhandled;
        };
        if offset < XHCI_MMIO_SIZE {
            self.xhci.read(offset, data);
        } else if !msix_access(offset, data.len()) {
            data.fill(PCI_UNIMPLEMENTED_READ_BYTE);
        } else if (MSIX_TABLE_OFFSET..MSIX_TABLE_OFFSET + MSIX_TABLE_LEN).contains(&offset) {
            self.msix
                .lock()
                .unwrap()
                .read_table(offset - MSIX_TABLE_OFFSET, data);
        } else if (MSIX_PBA_OFFSET..MSIX_PBA_OFFSET + MSIX_PBA_LEN).contains(&offset) {
            self.msix
                .lock()
                .unwrap()
                .read_pba(offset - MSIX_PBA_OFFSET, data);
        } else {
            data.fill(0);
        }
        PciBarAccess::Handled
    }

    fn write_bar(&mut self, address: u64, data: &[u8]) -> PciBarAccess {
        let Some(offset) = self.bar_offset(address, data.len()) else {
            return PciBarAccess::Unhandled;
        };
        if offset < XHCI_MMIO_SIZE {
            self.xhci.write(offset, data);
        } else if msix_access(offset, data.len())
            && (MSIX_TABLE_OFFSET..MSIX_TABLE_OFFSET + MSIX_TABLE_LEN).contains(&offset)
        {
            self.msix
                .lock()
                .unwrap()
                .write_table(offset - MSIX_TABLE_OFFSET, data);
        }
        PciBarAccess::Handled
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use vm_memory::{Bytes, GuestAddress};

    use super::*;

    const BAR_BASE: u32 = 0xe000_8000;
    /// USBCMD, and interrupter 0's IMAN, in BAR0.
    const USBCMD: u64 = 0x40;
    const IMAN: u64 = 0x1020;

    #[derive(Default)]
    struct Line(AtomicBool);

    impl PciIntxLine for Line {
        fn set_level(&self, asserted: bool) -> io::Result<()> {
            self.0.store(asserted, Ordering::SeqCst);
            Ok(())
        }
    }

    fn controller(interrupt_line: Option<u8>) -> (XhciPci, Arc<Line>) {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let line = Arc::new(Line::default());
        let mut function = XhciPci::new(mem, interrupt_line, line.clone(), BAR_BASE);
        function.write_config(
            COMMAND as u16,
            &(COMMAND_MEMORY | COMMAND_BUS_MASTER).to_le_bytes(),
        );
        (function, line)
    }

    fn config32(function: &mut XhciPci, offset: u16) -> u32 {
        let mut raw = [0; 4];
        function.read_config(offset, &mut raw);
        u32::from_le_bytes(raw)
    }

    fn bar32(function: &mut XhciPci, offset: u64) -> u32 {
        let mut raw = [0; 4];
        assert_eq!(
            function.read_bar(u64::from(BAR_BASE) + offset, &mut raw),
            PciBarAccess::Handled
        );
        u32::from_le_bytes(raw)
    }

    fn write_bar32(function: &mut XhciPci, offset: u64, value: u32) {
        function.write_bar(u64::from(BAR_BASE) + offset, &value.to_le_bytes());
    }

    /// Start the controller and run one no-op command, which raises interrupter 0.
    fn raise_interrupt(function: &mut XhciPci) {
        let mem = function.xhci_memory();
        // An event ring of 16 TRBs at 0x2000 (segment table at 0x1000), commands at 0x3000.
        mem.write_obj(0x2000u64, GuestAddress(0x1000)).unwrap();
        mem.write_obj(16u32, GuestAddress(0x1008)).unwrap();
        mem.write_obj((23u32 << 10) | 1, GuestAddress(0x300c))
            .unwrap();
        write_bar32(function, 0x1028, 1);
        write_bar32(function, 0x1038, 0x2000);
        write_bar32(function, 0x1030, 0x1000);
        write_bar32(function, 0x40 + 0x18, 0x3000 | 1);
        write_bar32(function, IMAN, 2);
        write_bar32(function, USBCMD, 1 | 4);
        write_bar32(function, 0x2000, 0);
    }

    #[test]
    fn the_function_is_an_xhci_controller_with_msix() {
        let (mut function, _) = controller(Some(11));
        assert_eq!(config32(&mut function, 0), 0x000d_1b36);
        assert_eq!(
            config32(&mut function, 8) >> 8,
            0x0c_0330,
            "serial bus, USB, xHCI"
        );
        assert_eq!(
            config32(&mut function, 0x3c) & 0xffff,
            0x010b,
            "INTA on line 11"
        );
        let mut release = [0];
        function.read_config(0x60, &mut release);
        assert_eq!(release, [0x30]);
        // The capability list is the MSI-X capability alone, its table and pending bits in BAR0.
        assert_ne!(
            config32(&mut function, 4) >> 16 & u32::from(STATUS_CAPABILITIES),
            0
        );
        let capability = config32(&mut function, 0x34) as u16 & 0xff;
        let header = config32(&mut function, capability);
        assert_eq!(header & 0xffff, 0x0011, "MSI-X, the last capability");
        assert_eq!(header >> 16, u32::from(NUM_VECTORS) - 1);
        assert_eq!(
            config32(&mut function, capability + 4),
            MSIX_TABLE_OFFSET as u32
        );
        assert_eq!(
            config32(&mut function, capability + 8),
            MSIX_PBA_OFFSET as u32
        );

        let (mut msix_only, _) = controller(None);
        assert_eq!(
            config32(&mut msix_only, 0x3c) & 0xffff,
            0x00ff,
            "no interrupt pin"
        );
    }

    #[test]
    fn bar0_is_probed_relocated_and_gated_by_memory_decoding() {
        let (mut function, _) = controller(Some(11));
        assert_eq!(config32(&mut function, BAR0 as u16), BAR_BASE);
        assert_eq!(bar32(&mut function, 0), 0x0100_0040);
        // The MSI-X table's entries start masked.
        assert_eq!(bar32(&mut function, MSIX_TABLE_OFFSET + 12), 1);

        function.write_config(BAR0 as u16, &u32::MAX.to_le_bytes());
        assert_eq!(
            config32(&mut function, BAR0 as u16),
            !(XHCI_BAR_SIZE as u32 - 1)
        );
        function.write_config(BAR0 as u16, &0xc100_0000u32.to_le_bytes());
        assert_eq!(config32(&mut function, BAR0 as u16), 0xc100_0000);
        let mut raw = [0; 4];
        assert_eq!(
            function.read_bar(u64::from(BAR_BASE), &mut raw),
            PciBarAccess::Unhandled
        );
        assert_eq!(
            function.read_bar(0xc100_0000, &mut raw),
            PciBarAccess::Handled
        );
        assert_eq!(
            function.read_bar(0xc100_0000 + XHCI_BAR_SIZE, &mut raw),
            PciBarAccess::Unhandled
        );

        function.write_config(COMMAND as u16, &0u16.to_le_bytes());
        assert_eq!(
            function.read_bar(0xc100_0000, &mut raw),
            PciBarAccess::Unhandled
        );
    }

    #[test]
    fn the_interrupt_is_intx_until_the_driver_enables_msix() {
        let (mut function, line) = controller(Some(11));
        raise_interrupt(&mut function);
        assert!(line.0.load(Ordering::SeqCst));
        // Acknowledged in IMAN, as the driver does without MSI.
        write_bar32(&mut function, IMAN, 3);
        assert!(!line.0.load(Ordering::SeqCst));
    }

    #[test]
    fn enabling_msix_takes_the_interrupt_off_intx() {
        let (mut function, line) = controller(Some(11));
        raise_interrupt(&mut function);
        assert!(line.0.load(Ordering::SeqCst));
        function.write_config(MSIX_CTL as u16, &0x8000u16.to_le_bytes());
        assert!(
            !line.0.load(Ordering::SeqCst),
            "enabling MSI-X deasserts INTx"
        );

        // The next event goes to vector 0, masked: it waits in the pending bits.
        function
            .xhci_memory()
            .write_obj((23u32 << 10) | 1, GuestAddress(0x301c))
            .unwrap();
        write_bar32(&mut function, 0x1038, 0x2010 | 8);
        write_bar32(&mut function, 0x2000, 0);
        assert!(!line.0.load(Ordering::SeqCst));
        assert_eq!(bar32(&mut function, MSIX_PBA_OFFSET), 1);
        assert_eq!(bar32(&mut function, IMAN), 2, "a message leaves IP clear");
    }

    #[test]
    fn intx_disable_keeps_the_line_low() {
        let (mut function, line) = controller(Some(11));
        let command = COMMAND_MEMORY | COMMAND_BUS_MASTER;
        function.write_config(
            COMMAND as u16,
            &(command | COMMAND_INTX_DISABLE).to_le_bytes(),
        );
        raise_interrupt(&mut function);
        assert!(!line.0.load(Ordering::SeqCst));
        // The interrupt is still pending: re-enabling INTx asserts it.
        function.write_config(COMMAND as u16, &command.to_le_bytes());
        assert!(line.0.load(Ordering::SeqCst));
    }

    #[test]
    fn disabling_intx_while_asserted_lowers_the_line_until_it_is_enabled_again() {
        let (mut function, line) = controller(Some(11));
        raise_interrupt(&mut function);
        assert!(line.0.load(Ordering::SeqCst));
        let command = COMMAND_MEMORY | COMMAND_BUS_MASTER;
        function.write_config(
            COMMAND as u16,
            &(command | COMMAND_INTX_DISABLE).to_le_bytes(),
        );
        assert!(!line.0.load(Ordering::SeqCst));
        function.write_config(COMMAND as u16, &command.to_le_bytes());
        assert!(
            line.0.load(Ordering::SeqCst),
            "the interrupt is still pending"
        );
        // Acknowledged, it stays down across the next change.
        write_bar32(&mut function, IMAN, 3);
        function.write_config(
            COMMAND as u16,
            &(command | COMMAND_INTX_DISABLE).to_le_bytes(),
        );
        function.write_config(COMMAND as u16, &command.to_le_bytes());
        assert!(!line.0.load(Ordering::SeqCst));
    }

    #[test]
    fn turning_msix_off_moves_a_pending_interrupt_back_to_intx() {
        let (mut function, line) = controller(Some(11));
        // MSI-X on with its function masked: the interrupt is pending, unsent, then INTx
        // takes it once MSI-X is off.
        function.write_config(MSIX_CTL as u16, &0xc000u16.to_le_bytes());
        raise_interrupt(&mut function);
        assert!(!line.0.load(Ordering::SeqCst));
        assert_eq!(bar32(&mut function, IMAN), 2, "a message leaves IP clear");
        // A level pending while MSI-X comes on goes out as a message.
        function.write_config(MSIX_CTL as u16, &0u16.to_le_bytes());
        write_bar32(&mut function, USBCMD, 1 | 4);
        assert!(!line.0.load(Ordering::SeqCst));
    }

    #[test]
    fn without_bus_mastering_the_controller_leaves_guest_memory_alone() {
        let (mut function, line) = controller(Some(11));
        function.write_config(COMMAND as u16, &COMMAND_MEMORY.to_le_bytes());
        raise_interrupt(&mut function);
        // The doorbell is ignored: no command ran, no event was written.
        let mem = function.xhci_memory();
        assert_eq!(mem.read_obj::<u32>(GuestAddress(0x200c)).unwrap(), 0);
        assert!(!line.0.load(Ordering::SeqCst));
        // Granted, the doorbell runs the command.
        function.write_config(
            COMMAND as u16,
            &(COMMAND_MEMORY | COMMAND_BUS_MASTER).to_le_bytes(),
        );
        write_bar32(&mut function, 0x2000, 0);
        assert_ne!(mem.read_obj::<u32>(GuestAddress(0x200c)).unwrap(), 0);
        assert!(line.0.load(Ordering::SeqCst));
    }
}
