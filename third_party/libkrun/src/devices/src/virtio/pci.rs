// SPDX-License-Identifier: Apache-2.0

//! Modern virtio-pci transport.

use std::fmt::{Display, Formatter};
use std::io;
use std::mem::size_of;
use std::num::Wrapping;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::pci::{
    PCI_CONVENTIONAL_CONFIG_SPACE_SIZE, PCI_UNIMPLEMENTED_READ_BYTE, PciBarAccess, PciFunction,
    PciIntxLine,
};
use virtio_bindings::virtio_config::VIRTIO_F_VERSION_1;
use vm_memory::{Address, GuestAddress, GuestMemoryMmap};

use super::device::{InterruptHandler, InterruptType, VirtioTransportState};
use super::msix::{MSIX_TABLE_ENTRY_SIZE, MsixConfig, NUM_VECTORS};
use super::{InterruptTransport, VirtioDevice, device_status};
use crate::legacy::GsiRoutes;
use utils::eventfd::EventFd;

const PCI_VENDOR_ID_VIRTIO: u16 = 0x1af4;
const PCI_DEVICE_ID_VIRTIO_MODERN: u16 = 0x1040;
const PCI_CAPABILITY_ID_VENDOR_SPECIFIC: u8 = 0x09;
const PCI_CAPABILITY_ID_MSIX: u8 = 0x11;
const PCI_CAPABILITY_LIST_STATUS: u16 = 1 << 4;
const PCI_STATUS_INTERRUPT: u16 = 1 << 3;
const PCI_COMMAND_MEMORY: u16 = 1 << 1;
const PCI_COMMAND_MASTER: u16 = 1 << 2;
const PCI_COMMAND_INTX_DISABLE: u16 = 1 << 10;
const PCI_INTERRUPT_PIN_INTA: u8 = 1;
const PCI_REVISION_MODERN: u8 = 1;
const PCI_HEADER_TYPE_ENDPOINT: u8 = 0;
const PCI_BAR0_INDEX: u8 = 0;
/// The subsystem device ID of every virtio function: QEMU's, which the virtio-win INFs name in
/// their hardware IDs (`SUBSYS_11001AF4`). Windows Setup only installs onto a disk whose
/// controller matches one of those exactly (local patch).
const PCI_SUBSYSTEM_DEVICE_ID: u16 = 0x1100;
const VIRTIO_PCI_CAPABILITY_LENGTH: u8 = 16;
const VIRTIO_PCI_NOTIFY_CAPABILITY_LENGTH: u8 = 20;
const PCI_CFG_DATA_SIZE: usize = size_of::<u32>();
const BYTE_SIZE: usize = size_of::<u8>();
const WORD_SIZE: usize = size_of::<u16>();
const DWORD_SIZE: usize = size_of::<u32>();
const QWORD_SIZE: usize = size_of::<u64>();
const VIRTIO_QUEUE_READY: u16 = 1;
const QUEUE_ADDRESS_HALF_MASK: u64 = u32::MAX as u64;
const QUEUE_EVENT_SIGNAL: u64 = 1;

const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;
const VIRTIO_PCI_CAP_PCI_CFG: u8 = 5;
const VIRTIO_PCI_CAP_SHARED_MEMORY_CFG: u8 = 8;
/// `struct virtio_pci_cap64`: the 16-byte capability plus the high halves of offset and length.
const VIRTIO_PCI_CAP64_LENGTH: u8 = 24;
/// The 64-bit memory BAR (BAR2 + BAR3) a shared-memory region is exposed through, and the
/// region's id: virtio-fs's DAX cache window (`VIRTIO_FS_SHMCAP_ID_CACHE`). Local patch.
const PCI_SHM_BAR_INDEX: u8 = 2;
const VIRTIO_SHM_REGION_ID: u8 = 0;
const PCI_BAR2_OFFSET: usize = 0x18;
const PCI_BAR3_END: usize = 0x1f;
/// A 64-bit, prefetchable memory BAR: the window is RAM-backed host memory, mapped cacheable.
const PCI_BAR_MEMORY_64: u32 = 0b1100;

const PCI_CONFIG_SIZE: usize = PCI_CONVENTIONAL_CONFIG_SPACE_SIZE;
const PCI_BAR0_OFFSET: usize = pci_config::BAR0;
const PCI_BAR0_SIZE: usize = size_of::<u32>();
const PCI_BAR0_END: usize = PCI_BAR0_OFFSET + PCI_BAR0_SIZE - 1;
const PCI_STATUS_LAST_BYTE: usize = pci_config::STATUS + WORD_SIZE - 1;
const PCI_COMMAND_LAST_BYTE: usize = pci_config::COMMAND + WORD_SIZE - 1;
pub const VIRTIO_PCI_BAR0_SIZE: u64 = 0x8000;
const VIRTIO_PCI_BAR0_ADDRESS_MASK: u32 = !(VIRTIO_PCI_BAR0_SIZE as u32 - 1);
const PCI_BAR_ATTRIBUTE_MASK: u32 = 0x0f;
const PCI_BAR_ADDRESS_MASK: u32 = !PCI_BAR_ATTRIBUTE_MASK;
const PCI_BAR_PROBE_VALUE: u32 = u32::MAX;

const COMMON_CFG_OFFSET: u64 = 0x0000;
const NOTIFY_CFG_OFFSET: u64 = 0x1000;
const NOTIFY_CFG_LEN: u32 = 0x1000;
const NOTIFY_OFF_MULTIPLIER: u32 = 4;
const ISR_CFG_OFFSET: u64 = 0x2000;
const DEVICE_CFG_OFFSET: u64 = 0x3000;
const COMMON_CFG_LEN: u32 = (common_cfg::QUEUE_RESET_OFFSET + size_of::<u16>() as u64) as u32;
const COMMON_CFG_DWORD_SIZE: u64 = size_of::<u32>() as u64;

const VIRTIO_ISR_QUEUE: u8 = 1;
const VIRTIO_ISR_CONFIG: u8 = 2;
const VIRTIO_MSI_NO_VECTOR: u16 = 0xffff;

// MSI-X (local patch, see VENDOR.md): the table and PBA live in BAR0 after the device
// config, which they bound to 0x1000 bytes.
const MSIX_CAPABILITY_LENGTH: u8 = 12;
const MSIX_TABLE_OFFSET: u64 = 0x4000;
const MSIX_PBA_OFFSET: u64 = 0x5000;
const MSIX_PBA_LEN: u64 = 8;
const MSIX_TABLE_LEN: u64 = MSIX_TABLE_ENTRY_SIZE * NUM_VECTORS as u64;
const MSIX_MSG_CTL_ENABLE: u16 = 1 << 15;
const MSIX_MSG_CTL_FUNCTION_MASK: u16 = 1 << 14;
const MSIX_MSG_CTL_OFFSET: usize = 2;
const MSIX_TABLE_OFFSET_FIELD: usize = 4;
const MSIX_PBA_OFFSET_FIELD: usize = 8;

mod pci_config {
    pub const VENDOR_ID: usize = 0x00;
    pub const DEVICE_ID: usize = 0x02;
    pub const COMMAND: usize = 0x04;
    pub const STATUS: usize = 0x06;
    pub const REVISION_ID: usize = 0x08;
    pub const HEADER_TYPE: usize = 0x0e;
    pub const BAR0: usize = 0x10;
    pub const SUBSYSTEM_VENDOR_ID: usize = 0x2c;
    pub const SUBSYSTEM_DEVICE_ID: usize = 0x2e;
    pub const CAPABILITY_POINTER: usize = 0x34;
    pub const INTERRUPT_LINE: usize = 0x3c;
    pub const INTERRUPT_PIN: usize = 0x3d;
    pub const CAPABILITIES_START: usize = 0x40;
}

mod vendor_cap {
    pub const VENDOR_SPECIFIC_CAPABILITY_ID: usize = 0x00;
    pub const NEXT: usize = 0x01;
    pub const LENGTH: usize = 0x02;
    pub const CONFIG_TYPE: usize = 0x03;
    pub const BAR: usize = 0x04;
    pub const REGION_ID: usize = 0x05;
    pub const REGION_OFFSET: usize = 0x08;
    pub const REGION_LENGTH: usize = 0x0c;
    pub const NOTIFY_MULTIPLIER: usize = 0x10;
    pub const PCI_CONFIG_DATA: usize = 0x10;
}

mod common_cfg {
    pub const DEVICE_FEATURE_SELECT: u64 = 0x00;
    pub const DEVICE_FEATURE: u64 = 0x04;
    pub const DRIVER_FEATURE_SELECT: u64 = 0x08;
    pub const DRIVER_FEATURE: u64 = 0x0c;
    pub const MSIX_CONFIG: u64 = 0x10;
    pub const NUMBER_OF_QUEUES: u64 = 0x12;
    pub const DEVICE_STATUS: u64 = 0x14;
    pub const CONFIG_GENERATION: u64 = 0x15;
    pub const QUEUE_SELECT: u64 = 0x16;
    pub const QUEUE_SIZE: u64 = 0x18;
    pub const QUEUE_MSIX_VECTOR: u64 = 0x1a;
    pub const QUEUE_ENABLE: u64 = 0x1c;
    pub const QUEUE_NOTIFY_OFFSET: u64 = 0x1e;
    pub const QUEUE_DESCRIPTOR: u64 = 0x20;
    pub const QUEUE_DESCRIPTOR_HIGH: u64 = QUEUE_DESCRIPTOR + super::COMMON_CFG_DWORD_SIZE;
    pub const QUEUE_DRIVER: u64 = 0x28;
    pub const QUEUE_DRIVER_HIGH: u64 = QUEUE_DRIVER + super::COMMON_CFG_DWORD_SIZE;
    pub const QUEUE_DEVICE: u64 = 0x30;
    pub const QUEUE_DEVICE_HIGH: u64 = QUEUE_DEVICE + super::COMMON_CFG_DWORD_SIZE;
    pub const QUEUE_NOTIFY_DATA: u64 = 0x38;
    pub const QUEUE_RESET_OFFSET: u64 = 0x3a;
}

#[derive(Debug)]
pub enum CreatePciTransportError {
    EventFd(io::Error),
    DeviceConfigTooLarge(u32),
    InvalidBarBase(u32),
    MissingVersion1,
    UnknownDeviceConfigLength,
    /// A shared-memory region a BAR cannot describe: its size is not a power of two or its
    /// base is not aligned to it.
    UnalignedSharedMemory(u64, u64),
    /// A shared-memory region on a device other than virtio-fs, whose region id the
    /// capability would misreport.
    UnsupportedSharedMemory(u32),
}

impl Display for CreatePciTransportError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EventFd(err) => write!(f, "failed to create queue eventfd: {err}"),
            Self::DeviceConfigTooLarge(size) => {
                write!(
                    f,
                    "virtio device configuration is too large for BAR0: {size}"
                )
            }
            Self::InvalidBarBase(base) => write!(f, "invalid BAR0 base address: 0x{base:x}"),
            Self::MissingVersion1 => {
                write!(
                    f,
                    "modern virtio-pci device does not offer VIRTIO_F_VERSION_1"
                )
            }
            Self::UnknownDeviceConfigLength => {
                write!(
                    f,
                    "virtio device did not report its configuration space length"
                )
            }
            Self::UnalignedSharedMemory(base, size) => write!(
                f,
                "shared-memory region 0x{base:x}+0x{size:x} is not a naturally aligned power of two"
            ),
            Self::UnsupportedSharedMemory(device_type) => write!(
                f,
                "virtio device type {device_type} has a shared-memory region; only virtio-fs's is supported"
            ),
        }
    }
}

impl std::error::Error for CreatePciTransportError {}

struct PciInterruptInner {
    state: Mutex<PciInterruptState>,
    line: Arc<dyn PciIntxLine>,
    log_target: String,
    /// MSI-X delivery, used instead of INTx once the driver enables it.
    msix: Arc<Mutex<MsixConfig>>,
    /// The vectors the driver chose for configuration changes and for the queues. Lock order:
    /// `msix`, then `vectors`, then `state`.
    vectors: Mutex<MsixVectors>,
}

/// The MSI-X vectors the driver programmed. The device signals "used queue" without naming
/// the queue, so a queue event goes to every distinct vector the driver mapped a queue to
/// (`queues`, one bit per table entry): a handler that finds nothing used on its own queue
/// just returns, while a vector left out would lose the interrupt.
// `MsixVectors::queues` holds one bit per table entry.
const _: () = assert!(NUM_VECTORS as u32 <= u32::BITS);

#[derive(Clone, Copy)]
struct MsixVectors {
    config: u16,
    queues: u32,
}

impl Default for MsixVectors {
    fn default() -> Self {
        Self {
            config: VIRTIO_MSI_NO_VECTOR,
            queues: 0,
        }
    }
}

/// Whether a BAR access to the MSI-X table or PBA is one the PCI spec defines: naturally
/// aligned and 4 or 8 bytes wide. Anything else reads as all ones and writes are dropped,
/// without the per-access warning the guest could otherwise flood the log with.
fn msix_access(offset: u64, len: usize) -> bool {
    matches!(len, 4 | 8) && offset.is_multiple_of(len as u64)
}

struct PciInterruptState {
    isr: u8,
    intx_disabled: bool,
}

#[derive(Clone)]
struct PciInterrupt(Arc<PciInterruptInner>);

impl PciInterrupt {
    fn new(line: Arc<dyn PciIntxLine>, log_target: String, msix: Arc<Mutex<MsixConfig>>) -> Self {
        Self(Arc::new(PciInterruptInner {
            state: Mutex::new(PciInterruptState {
                isr: 0,
                intx_disabled: false,
            }),
            line,
            log_target,
            msix,
            vectors: Mutex::new(MsixVectors::default()),
        }))
    }

    fn set_vectors(&self, vectors: MsixVectors) {
        *self.0.vectors.lock().unwrap() = vectors;
    }

    fn read_isr(&self) -> u8 {
        let mut state = self.0.state.lock().unwrap();
        let isr = state.isr;
        state.isr = 0;
        if isr != 0
            && !state.intx_disabled
            && let Err(err) = self.0.line.set_level(false)
        {
            warn!("failed to deassert virtio-pci INTx: {err}");
        }
        isr
    }

    fn is_pending(&self) -> bool {
        self.0.state.lock().unwrap().isr != 0
    }

    fn reset(&self) {
        let mut state = self.0.state.lock().unwrap();
        if state.isr != 0
            && !state.intx_disabled
            && let Err(err) = self.0.line.set_level(false)
        {
            warn!("failed to deassert virtio-pci INTx during reset: {err}");
        }
        state.isr = 0;
    }

    fn set_intx_disabled(&self, disabled: bool) {
        let mut state = self.0.state.lock().unwrap();
        if state.intx_disabled == disabled {
            return;
        }
        state.intx_disabled = disabled;
        if state.isr != 0
            && let Err(err) = self.0.line.set_level(!disabled)
        {
            warn!("failed to update virtio-pci INTx disable state: {err}");
        }
    }

    fn signal(&self, bit: u8) -> Result<(), crate::Error> {
        // Held through the INTx path too, so MSI-X cannot be enabled (which deasserts INTx)
        // between this check and the assertion below. Lock order: msix, vectors, state.
        let mut msix = self.0.msix.lock().unwrap();
        {
            if msix.enabled() {
                let vectors = *self.0.vectors.lock().unwrap();
                // With MSI-X on, an event the driver mapped to no vector is not delivered at
                // all (virtio 1.2 § 4.1.4.3), never over INTx.
                if bit == VIRTIO_ISR_QUEUE {
                    for vector in 0..usize::from(NUM_VECTORS) {
                        if vectors.queues & (1 << vector) != 0 {
                            msix.signal(vector);
                        }
                    }
                } else if vectors.config != VIRTIO_MSI_NO_VECTOR {
                    msix.signal(usize::from(vectors.config));
                }
                return Ok(());
            }
        }
        let mut state = self.0.state.lock().unwrap();
        let was_pending = state.isr != 0;
        state.isr |= bit;
        if state.intx_disabled || was_pending {
            return Ok(());
        }
        let asserted = self
            .0
            .line
            .set_level(true)
            .map_err(crate::Error::FailedSignalingUsedQueue);
        drop(state);
        drop(msix);
        asserted
    }
}

impl InterruptHandler for PciInterrupt {
    fn try_signal(&self, interrupt: InterruptType) -> Result<(), crate::Error> {
        let (bit, description) = match interrupt {
            InterruptType::UsedQueue => (VIRTIO_ISR_QUEUE, "used queue"),
            InterruptType::ConfigChange => (VIRTIO_ISR_CONFIG, "configuration change"),
        };
        debug!(target: &self.0.log_target, "interrupt: {description}");
        self.signal(bit)
    }

    fn describe(&self) -> String {
        // Lock order: msix (then routes, inside its describe), vectors, state.
        let msix = self.0.msix.lock().unwrap();
        let vectors = *self.0.vectors.lock().unwrap();
        let state = self.0.state.lock().unwrap();
        format!(
            "{}; config vector {}, queue vectors {:#x}; intx isr {:#x}{}",
            msix.describe(),
            vectors.config,
            vectors.queues,
            state.isr,
            if state.intx_disabled {
                " (disabled)"
            } else {
                ""
            },
        )
    }
}

#[derive(Clone, Copy)]
struct Capability {
    offset: u8,
    len: u8,
    cfg_type: u8,
    bar_offset: u32,
    bar_len: u32,
}

#[derive(Clone, Copy)]
struct PciQueueRegisters {
    size: u16,
    enabled: bool,
    notification_pending: bool,
    msix_vector: u16,
}

impl PciQueueRegisters {
    fn new(max_size: u16) -> Self {
        Self {
            size: max_size,
            enabled: false,
            notification_pending: false,
            msix_vector: VIRTIO_MSI_NO_VECTOR,
        }
    }
}

struct PciConfigSpace([u8; PCI_CONFIG_SIZE]);

impl Default for PciConfigSpace {
    fn default() -> Self {
        Self([0; PCI_CONFIG_SIZE])
    }
}

impl PciConfigSpace {
    fn read_bytes(&self, offset: usize, length: usize) -> Option<&[u8]> {
        self.0.get(offset..offset.checked_add(length)?)
    }

    fn write_bytes(&mut self, offset: usize, data: &[u8]) {
        let end = offset
            .checked_add(data.len())
            .expect("PCI config-space write range overflowed");
        self.0
            .get_mut(offset..end)
            .expect("PCI config-space write is within bounds")
            .copy_from_slice(data);
    }

    fn read_u8(&self, offset: usize) -> Option<u8> {
        self.read_bytes(offset, size_of::<u8>())?.first().copied()
    }

    fn read_u16(&self, offset: usize) -> Option<u16> {
        let bytes = self.read_bytes(offset, size_of::<u16>())?.try_into().ok()?;
        Some(u16::from_le_bytes(bytes))
    }

    fn read_u32(&self, offset: usize) -> Option<u32> {
        let bytes = self.read_bytes(offset, size_of::<u32>())?.try_into().ok()?;
        Some(u32::from_le_bytes(bytes))
    }

    fn write_u8(&mut self, offset: usize, value: u8) {
        self.write_bytes(offset, &[value]);
    }

    fn write_u16(&mut self, offset: usize, value: u16) {
        self.write_bytes(offset, &value.to_le_bytes());
    }

    fn write_u32(&mut self, offset: usize, value: u32) {
        self.write_bytes(offset, &value.to_le_bytes());
    }
}

/// What a snapshot keeps of a virtio-pci function: what its driver wrote, which
/// [`VirtioPciTransport::restore_state`] writes again in a fresh transport, plus the device's
/// own state (local patch).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "snapshot", derive(serde::Serialize, serde::Deserialize))]
pub struct PciTransportState {
    /// The virtio device type, which a restore checks against the fresh transport's.
    pub device_type: u32,
    pub bar0: u32,
    pub command: u16,
    pub msix_control: u16,
    /// Each MSI-X table entry's four dwords (address low and high, data, control).
    pub msix_table: Vec<[u32; 4]>,
    pub device_status: u32,
    pub acked_features: u64,
    pub msix_config_vector: u16,
    /// Every queue of the device, in order: as many as the fresh transport must have.
    pub queues: Vec<PciQueueState>,
    /// [`VirtioDevice::save_state`].
    pub device: Vec<u32>,
}

/// A queue as its driver set it up.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(feature = "snapshot", derive(serde::Serialize, serde::Deserialize))]
pub struct PciQueueState {
    pub size: u16,
    pub ready: bool,
    pub msix_vector: u16,
    pub desc_table: u64,
    pub avail_ring: u64,
    pub used_ring: u64,
}

pub struct VirtioPciTransport {
    state: VirtioTransportState,
    config: PciConfigSpace,
    bar_base: u32,
    bar_probe: bool,
    interrupt: PciInterrupt,
    device_interrupt: InterruptTransport,
    capabilities: Vec<Capability>,
    pci_cfg_cap_offset: Option<usize>,
    device_config_len: u32,
    queue_registers: Vec<PciQueueRegisters>,
    bus_master_enabled: Arc<AtomicBool>,
    msix: Arc<Mutex<MsixConfig>>,
    msix_cap_offset: usize,
    msix_config_vector: u16,
    /// The shared-memory region (guest base, size) BAR2 is pinned to, and whether each of
    /// its two dwords is being size-probed.
    shm: Option<(u64, u64)>,
    shm_bar_probe: [bool; 2],
    /// The driver asked for a reset the device cannot perform (see `write_common_config`).
    reset_unsupported: bool,
    /// Told `(old, new)` BAR0 bases when the guest moves BAR0, so the VMM can move the
    /// queue-notify ioeventfds with it (local patch).
    bar0_moved: Option<Box<dyn FnMut(u32, u32) + Send>>,
}

impl VirtioPciTransport {
    pub fn new(
        mem: GuestMemoryMmap,
        device: Arc<Mutex<dyn VirtioDevice>>,
        interrupt_line: Option<u8>,
        intx_line: Arc<dyn PciIntxLine>,
        bar_base: u32,
    ) -> Result<Self, CreatePciTransportError> {
        let (device_type, device_name, avail_features, device_config_len, shm) = {
            let locked = device.try_lock().expect(
                "Mutex of VirtioDevice should not be locked when creating virtio-pci transport",
            );
            (
                locked.device_type(),
                locked.device_name().to_string(),
                locked.avail_features(),
                locked.config_len(),
                locked
                    .shm_region()
                    .map(|region| (region.guest_addr, region.size as u64)),
            )
        };

        if avail_features & (1u64 << VIRTIO_F_VERSION_1) == 0 {
            return Err(CreatePciTransportError::MissingVersion1);
        }
        if shm.is_some() && device_type != super::fs::TYPE_FS {
            return Err(CreatePciTransportError::UnsupportedSharedMemory(
                device_type,
            ));
        }
        if let Some((base, size)) = shm
            && (!size.is_power_of_two() || base % size != 0)
        {
            return Err(CreatePciTransportError::UnalignedSharedMemory(base, size));
        }
        let device_config_len =
            device_config_len.ok_or(CreatePciTransportError::UnknownDeviceConfigLength)?;
        if u64::from(device_config_len) > MSIX_TABLE_OFFSET - DEVICE_CFG_OFFSET {
            return Err(CreatePciTransportError::DeviceConfigTooLarge(
                device_config_len,
            ));
        }
        if u64::from(bar_base) % VIRTIO_PCI_BAR0_SIZE != 0
            || u64::from(bar_base) + VIRTIO_PCI_BAR0_SIZE > (1u64 << 32)
        {
            return Err(CreatePciTransportError::InvalidBarBase(bar_base));
        }

        let mut state =
            VirtioTransportState::new(mem, device).map_err(CreatePciTransportError::EventFd)?;
        let bus_master_enabled = Arc::new(AtomicBool::new(false));
        state.set_bus_master_gate(bus_master_enabled.clone());
        let queue_registers = state
            .queue_config
            .iter()
            .map(|queue| PciQueueRegisters::new(queue.size))
            .collect();
        let msix = Arc::new(Mutex::new(MsixConfig::new()));
        let interrupt = PciInterrupt::new(
            intx_line,
            format!("{}[{device_name}]", module_path!()),
            msix.clone(),
        );
        let device_interrupt = InterruptTransport::from_handler(Arc::new(interrupt.clone()));
        let (config, capabilities, pci_cfg_cap_offset, msix_cap_offset) =
            Self::build_config(device_type, device_config_len, interrupt_line, shm);

        Ok(Self {
            state,
            config,
            bar_base,
            bar_probe: false,
            interrupt,
            device_interrupt,
            capabilities,
            pci_cfg_cap_offset,
            device_config_len,
            queue_registers,
            bus_master_enabled,
            msix,
            msix_cap_offset,
            msix_config_vector: VIRTIO_MSI_NO_VECTOR,
            shm,
            shm_bar_probe: [false; 2],
            reset_unsupported: false,
            bar0_moved: None,
        })
    }

    pub fn device(&self) -> Arc<Mutex<dyn VirtioDevice>> {
        self.state.device()
    }

    /// The per-vector MSI-X eventfds, in vector order, for the VMM to register as irqfds
    /// against the MSI GSIs it then passes to [`Self::set_msix_gsis`] (local patch).
    pub fn msix_irqfds(&self) -> Vec<Arc<EventFd>> {
        self.msix.lock().unwrap().vector_irqfds()
    }

    /// The KVM MSI GSIs of the MSI-X vectors, in vector order, and the routing table they
    /// are programmed through when the driver writes a vector's message (local patch).
    pub fn set_msix_gsis(&self, gsis: &[u32], routes: Arc<Mutex<GsiRoutes>>) {
        let mut msix = self.msix.lock().unwrap();
        for (index, &gsi) in gsis.iter().enumerate() {
            msix.set_gsi(index, gsi);
        }
        msix.set_routes(routes);
    }

    /// The offset in BAR0 of each queue's notification register and the eventfd a write
    /// there kicks, so the VMM can serve notifications with ioeventfds instead of trapping
    /// them (local patch). The VMM registers them at `bar0_base() + offset`, and moves them
    /// when [`Self::on_bar0_moved`] says the guest relocated BAR0.
    pub fn queue_notify_ioevents(&self) -> Vec<(u64, Arc<EventFd>)> {
        self.state
            .queue_evts()
            .iter()
            .enumerate()
            .map(|(index, event)| {
                (
                    NOTIFY_CFG_OFFSET + index as u64 * u64::from(NOTIFY_OFF_MULTIPLIER),
                    event.clone(),
                )
            })
            .collect()
    }

    /// BAR0's current guest-physical base (0 while unassigned).
    pub fn bar0_base(&self) -> u32 {
        self.bar_base
    }

    /// Call `hook(old, new)` whenever the guest moves BAR0 (local patch).
    pub fn on_bar0_moved(&mut self, hook: Box<dyn FnMut(u32, u32) + Send>) {
        self.bar0_moved = Some(hook);
    }

    /// Push the driver's vector choices to the interrupt path.
    fn sync_msix_vectors(&self) {
        let queues = self
            .queue_registers
            .iter()
            .map(|registers| registers.msix_vector)
            .filter(|&vector| vector != VIRTIO_MSI_NO_VECTOR)
            .fold(0u32, |mask, vector| mask | 1 << vector);
        self.interrupt.set_vectors(MsixVectors {
            config: self.msix_config_vector,
            queues,
        });
    }

    /// A vector the driver may select: one of the table's, or none.
    fn valid_vector(vector: u16) -> u16 {
        if vector < NUM_VECTORS {
            vector
        } else {
            VIRTIO_MSI_NO_VECTOR
        }
    }

    fn build_config(
        device_type: u32,
        device_config_len: u32,
        interrupt_line: Option<u8>,
        shm: Option<(u64, u64)>,
    ) -> (PciConfigSpace, Vec<Capability>, Option<usize>, usize) {
        let mut config = PciConfigSpace::default();
        let mut capabilities = vec![
            Capability {
                offset: 0,
                len: VIRTIO_PCI_CAPABILITY_LENGTH,
                cfg_type: VIRTIO_PCI_CAP_COMMON_CFG,
                bar_offset: COMMON_CFG_OFFSET as u32,
                bar_len: COMMON_CFG_LEN,
            },
            Capability {
                offset: 0,
                len: VIRTIO_PCI_NOTIFY_CAPABILITY_LENGTH,
                cfg_type: VIRTIO_PCI_CAP_NOTIFY_CFG,
                bar_offset: NOTIFY_CFG_OFFSET as u32,
                bar_len: NOTIFY_CFG_LEN,
            },
            Capability {
                offset: 0,
                len: VIRTIO_PCI_CAPABILITY_LENGTH,
                cfg_type: VIRTIO_PCI_CAP_ISR_CFG,
                bar_offset: ISR_CFG_OFFSET as u32,
                bar_len: 1,
            },
        ];
        if device_config_len != 0 {
            capabilities.push(Capability {
                offset: 0,
                len: VIRTIO_PCI_CAPABILITY_LENGTH,
                cfg_type: VIRTIO_PCI_CAP_DEVICE_CFG,
                bar_offset: DEVICE_CFG_OFFSET as u32,
                bar_len: device_config_len,
            });
        }
        capabilities.push(Capability {
            offset: 0,
            len: VIRTIO_PCI_NOTIFY_CAPABILITY_LENGTH,
            cfg_type: VIRTIO_PCI_CAP_PCI_CFG,
            bar_offset: 0,
            bar_len: 0,
        });

        let mut next_offset = pci_config::CAPABILITIES_START;
        for capability in &mut capabilities {
            capability.offset = next_offset as u8;
            next_offset += usize::from(capability.len);
        }

        let device_id = PCI_DEVICE_ID_VIRTIO_MODERN.wrapping_add(device_type as u16);
        config.write_u16(pci_config::VENDOR_ID, PCI_VENDOR_ID_VIRTIO);
        config.write_u16(pci_config::DEVICE_ID, device_id);
        config.write_u16(pci_config::COMMAND, PCI_COMMAND_MEMORY);
        config.write_u16(pci_config::STATUS, PCI_CAPABILITY_LIST_STATUS);
        config.write_u8(pci_config::REVISION_ID, PCI_REVISION_MODERN);
        config.write_u8(pci_config::HEADER_TYPE, PCI_HEADER_TYPE_ENDPOINT);
        config.write_u16(pci_config::SUBSYSTEM_VENDOR_ID, PCI_VENDOR_ID_VIRTIO);
        config.write_u16(pci_config::SUBSYSTEM_DEVICE_ID, PCI_SUBSYSTEM_DEVICE_ID);
        config.write_u8(
            pci_config::CAPABILITY_POINTER,
            capabilities
                .first()
                .map_or(0, |capability| capability.offset),
        );
        // No INTx (the VMM ran out of GSIs): interrupt pin 0, line 0xff ("unknown"), and the
        // driver uses MSI-X (local patch, see VENDOR.md).
        match interrupt_line {
            Some(line) => {
                config.write_u8(pci_config::INTERRUPT_LINE, line);
                config.write_u8(pci_config::INTERRUPT_PIN, PCI_INTERRUPT_PIN_INTA);
            }
            None => config.write_u8(pci_config::INTERRUPT_LINE, 0xff),
        }

        let mut pci_cfg_cap_offset = None;
        for (index, capability) in capabilities.iter().enumerate() {
            let offset = usize::from(capability.offset);
            let next = capabilities
                .get(index + 1)
                .map_or(0, |next_capability| next_capability.offset);
            config.write_u8(
                offset + vendor_cap::VENDOR_SPECIFIC_CAPABILITY_ID,
                PCI_CAPABILITY_ID_VENDOR_SPECIFIC,
            );
            config.write_u8(offset + vendor_cap::NEXT, next);
            config.write_u8(offset + vendor_cap::LENGTH, capability.len);
            config.write_u8(offset + vendor_cap::CONFIG_TYPE, capability.cfg_type);
            config.write_u8(offset + vendor_cap::BAR, PCI_BAR0_INDEX);
            config.write_u8(offset + vendor_cap::REGION_ID, 0);
            config.write_u32(offset + vendor_cap::REGION_OFFSET, capability.bar_offset);
            config.write_u32(offset + vendor_cap::REGION_LENGTH, capability.bar_len);

            if capability.cfg_type == VIRTIO_PCI_CAP_NOTIFY_CFG {
                config.write_u32(
                    offset + vendor_cap::NOTIFY_MULTIPLIER,
                    NOTIFY_OFF_MULTIPLIER,
                );
            }
            if capability.cfg_type == VIRTIO_PCI_CAP_PCI_CFG {
                config.write_u32(offset + vendor_cap::REGION_LENGTH, PCI_CFG_DATA_SIZE as u32);
                pci_cfg_cap_offset = Some(offset);
            }
        }

        // The MSI-X capability closes the list: table and PBA in BAR0, disabled and unmasked,
        // the table size encoded as N-1 (local patch, see VENDOR.md).
        let msix_cap_offset = next_offset;
        if let Some(last) = capabilities.last() {
            config.write_u8(
                usize::from(last.offset) + vendor_cap::NEXT,
                msix_cap_offset as u8,
            );
        }
        config.write_u8(msix_cap_offset, PCI_CAPABILITY_ID_MSIX);
        config.write_u8(msix_cap_offset + 1, 0);
        config.write_u16(msix_cap_offset + MSIX_MSG_CTL_OFFSET, NUM_VECTORS - 1);
        config.write_u32(
            msix_cap_offset + MSIX_TABLE_OFFSET_FIELD,
            MSIX_TABLE_OFFSET as u32 | u32::from(PCI_BAR0_INDEX),
        );
        config.write_u32(
            msix_cap_offset + MSIX_PBA_OFFSET_FIELD,
            MSIX_PBA_OFFSET as u32 | u32::from(PCI_BAR0_INDEX),
        );
        debug_assert!(msix_cap_offset + usize::from(MSIX_CAPABILITY_LENGTH) <= PCI_CONFIG_SIZE);

        // A shared-memory region: a `virtio_pci_cap64` naming BAR2, which covers it exactly.
        if let Some((_, size)) = shm {
            let offset = msix_cap_offset + usize::from(MSIX_CAPABILITY_LENGTH);
            config.write_u8(msix_cap_offset + 1, offset as u8);
            config.write_u8(
                offset + vendor_cap::VENDOR_SPECIFIC_CAPABILITY_ID,
                PCI_CAPABILITY_ID_VENDOR_SPECIFIC,
            );
            config.write_u8(offset + vendor_cap::NEXT, 0);
            config.write_u8(offset + vendor_cap::LENGTH, VIRTIO_PCI_CAP64_LENGTH);
            config.write_u8(
                offset + vendor_cap::CONFIG_TYPE,
                VIRTIO_PCI_CAP_SHARED_MEMORY_CFG,
            );
            config.write_u8(offset + vendor_cap::BAR, PCI_SHM_BAR_INDEX);
            config.write_u8(offset + vendor_cap::REGION_ID, VIRTIO_SHM_REGION_ID);
            config.write_u32(offset + vendor_cap::REGION_OFFSET, 0);
            config.write_u32(offset + vendor_cap::REGION_LENGTH, size as u32);
            config.write_u32(offset + 0x10, 0);
            config.write_u32(offset + 0x14, (size >> 32) as u32);
            debug_assert!(offset + usize::from(VIRTIO_PCI_CAP64_LENGTH) <= PCI_CONFIG_SIZE);
        }

        (config, capabilities, pci_cfg_cap_offset, msix_cap_offset)
    }

    fn config_status(&self) -> u16 {
        let mut status = self
            .config
            .read_u16(pci_config::STATUS)
            .expect("PCI status register fits in configuration space")
            & !PCI_STATUS_INTERRUPT;
        if self.interrupt.is_pending() {
            status |= PCI_STATUS_INTERRUPT;
        }
        status
    }

    fn bar0_value(&self) -> u32 {
        if self.bar_probe {
            (!(VIRTIO_PCI_BAR0_SIZE as u32 - 1)) & PCI_BAR_ADDRESS_MASK
        } else {
            self.bar_base
        }
    }

    /// BAR2 (low) or BAR3 (high) of the shared-memory BAR: the pinned region's address, or
    /// its size mask while the driver probes it; 0 for a device without one.
    fn shm_bar_dword(&self, high: bool) -> u32 {
        let Some((base, size)) = self.shm else {
            return 0;
        };
        let (value, probing) = if high {
            ((base >> 32) as u32, self.shm_bar_probe[1])
        } else {
            (base as u32 | PCI_BAR_MEMORY_64, self.shm_bar_probe[0])
        };
        if !probing {
            return value;
        }
        let mask = !(size - 1);
        if high {
            (mask >> 32) as u32
        } else {
            (mask as u32 & PCI_BAR_ADDRESS_MASK) | PCI_BAR_MEMORY_64
        }
    }

    fn config_byte(&self, offset: usize) -> u8 {
        match offset {
            PCI_BAR2_OFFSET..=PCI_BAR3_END => {
                let high = offset >= PCI_BAR2_OFFSET + DWORD_SIZE;
                self.shm_bar_dword(high).to_le_bytes()[(offset - PCI_BAR2_OFFSET) % DWORD_SIZE]
            }
            pci_config::STATUS..=PCI_STATUS_LAST_BYTE => self
                .config_status()
                .to_le_bytes()
                .get(offset - pci_config::STATUS)
                .copied()
                .unwrap_or(PCI_UNIMPLEMENTED_READ_BYTE),
            PCI_BAR0_OFFSET..=PCI_BAR0_END => self
                .bar0_value()
                .to_le_bytes()
                .get(offset - PCI_BAR0_OFFSET)
                .copied()
                .unwrap_or(PCI_UNIMPLEMENTED_READ_BYTE),
            _ => self
                .config
                .read_u8(offset)
                .unwrap_or(PCI_UNIMPLEMENTED_READ_BYTE),
        }
    }

    fn pci_cfg_selection(&self) -> Option<(u8, u32, usize)> {
        let offset = self.pci_cfg_cap_offset?;
        let bar = self.config.read_u8(offset + vendor_cap::BAR)?;
        let bar_offset = self.config.read_u32(offset + vendor_cap::REGION_OFFSET)?;
        let length = self.config.read_u32(offset + vendor_cap::REGION_LENGTH)? as usize;
        if bar != PCI_BAR0_INDEX
            || !matches!(length, BYTE_SIZE | WORD_SIZE | DWORD_SIZE)
            || !(bar_offset as usize).is_multiple_of(length)
        {
            return None;
        }
        let end = bar_offset.checked_add(length as u32)?;
        if !self.capabilities.iter().any(|capability| {
            capability.cfg_type != VIRTIO_PCI_CAP_PCI_CFG
                && bar_offset >= capability.bar_offset
                && capability
                    .bar_offset
                    .checked_add(capability.bar_len)
                    .is_some_and(|capability_end| end <= capability_end)
        }) {
            return None;
        }
        Some((bar, bar_offset, length))
    }

    fn read_bar_region(&mut self, offset: u64, data: &mut [u8]) -> PciBarAccess {
        if offset + data.len() as u64 <= u64::from(COMMON_CFG_LEN) {
            self.read_common_config(offset, data);
            return PciBarAccess::Handled;
        }
        if offset >= NOTIFY_CFG_OFFSET
            && offset + data.len() as u64 <= NOTIFY_CFG_OFFSET + u64::from(NOTIFY_CFG_LEN)
        {
            data.fill(0);
            return PciBarAccess::Handled;
        }
        if offset == ISR_CFG_OFFSET && data.len() == BYTE_SIZE {
            data.copy_from_slice(&[self.interrupt.read_isr()]);
            return PciBarAccess::Handled;
        }
        if offset >= DEVICE_CFG_OFFSET
            && offset + data.len() as u64 <= DEVICE_CFG_OFFSET + u64::from(self.device_config_len)
        {
            if data.is_empty() {
                return PciBarAccess::Handled;
            }
            self.state
                .locked_device()
                .read_config(offset - DEVICE_CFG_OFFSET, data);
            return PciBarAccess::Handled;
        }
        if offset >= MSIX_TABLE_OFFSET
            && offset + data.len() as u64 <= MSIX_TABLE_OFFSET + MSIX_TABLE_LEN
        {
            if msix_access(offset, data.len()) {
                self.msix
                    .lock()
                    .unwrap()
                    .read_table(offset - MSIX_TABLE_OFFSET, data);
            } else {
                data.fill(PCI_UNIMPLEMENTED_READ_BYTE);
            }
            return PciBarAccess::Handled;
        }
        if offset >= MSIX_PBA_OFFSET && offset + data.len() as u64 <= MSIX_PBA_OFFSET + MSIX_PBA_LEN
        {
            if msix_access(offset, data.len()) {
                self.msix
                    .lock()
                    .unwrap()
                    .read_pba(offset - MSIX_PBA_OFFSET, data);
            } else {
                data.fill(PCI_UNIMPLEMENTED_READ_BYTE);
            }
            return PciBarAccess::Handled;
        }
        data.fill(PCI_UNIMPLEMENTED_READ_BYTE);
        PciBarAccess::Unhandled
    }

    fn write_bar_region(&mut self, offset: u64, data: &[u8]) -> PciBarAccess {
        if offset + data.len() as u64 <= u64::from(COMMON_CFG_LEN) {
            self.write_common_config(offset, data);
            return PciBarAccess::Handled;
        }
        if offset >= NOTIFY_CFG_OFFSET && offset < NOTIFY_CFG_OFFSET + u64::from(NOTIFY_CFG_LEN) {
            self.notify_queue(offset, data);
            return PciBarAccess::Handled;
        }
        if offset >= DEVICE_CFG_OFFSET
            && offset + data.len() as u64 <= DEVICE_CFG_OFFSET + u64::from(self.device_config_len)
        {
            if self.state.device_status & (device_status::DRIVER | device_status::FAILED)
                == device_status::DRIVER
            {
                self.state
                    .locked_device()
                    .write_config(offset - DEVICE_CFG_OFFSET, data);
            }
            return PciBarAccess::Handled;
        }
        if offset >= MSIX_TABLE_OFFSET
            && offset + data.len() as u64 <= MSIX_TABLE_OFFSET + MSIX_TABLE_LEN
        {
            if msix_access(offset, data.len()) {
                self.msix
                    .lock()
                    .unwrap()
                    .write_table(offset - MSIX_TABLE_OFFSET, data);
            }
            return PciBarAccess::Handled;
        }
        if offset >= MSIX_PBA_OFFSET && offset + data.len() as u64 <= MSIX_PBA_OFFSET + MSIX_PBA_LEN
        {
            // The PBA is read-only: a driver write is ignored.
            return PciBarAccess::Handled;
        }
        PciBarAccess::Unhandled
    }

    fn read_common_config(&mut self, offset: u64, data: &mut [u8]) {
        let queue_select = self.state.queue_select;
        match (offset, data.len()) {
            (common_cfg::DEVICE_FEATURE_SELECT, DWORD_SIZE) => {
                data.copy_from_slice(&self.state.features_select.to_le_bytes());
            }
            (common_cfg::DEVICE_FEATURE, DWORD_SIZE) => {
                let value = self
                    .state
                    .locked_device()
                    .avail_features_by_page(self.state.features_select);
                data.copy_from_slice(&value.to_le_bytes());
            }
            (common_cfg::DRIVER_FEATURE_SELECT, DWORD_SIZE) => {
                data.copy_from_slice(&self.state.acked_features_select.to_le_bytes());
            }
            (common_cfg::DRIVER_FEATURE, DWORD_SIZE) => {
                let page = self.state.acked_features_select;
                let feature_words = u64::BITS / u32::BITS;
                let features = if page < feature_words {
                    (self.state.locked_device().acked_features() >> (page * u32::BITS)) as u32
                } else {
                    0
                };
                data.copy_from_slice(&features.to_le_bytes());
            }
            (common_cfg::MSIX_CONFIG, WORD_SIZE) => {
                data.copy_from_slice(&self.msix_config_vector.to_le_bytes());
            }
            (common_cfg::NUMBER_OF_QUEUES, WORD_SIZE) => {
                data.copy_from_slice(&(self.state.queue_config.len() as u16).to_le_bytes());
            }
            (common_cfg::DEVICE_STATUS, BYTE_SIZE) => {
                let status = if self.reset_unsupported {
                    0
                } else {
                    self.state.device_status as u8
                };
                data.copy_from_slice(&[status]);
            }
            (common_cfg::CONFIG_GENERATION, BYTE_SIZE) => {
                data.copy_from_slice(&[self.state.config_generation as u8]);
            }
            (common_cfg::QUEUE_SELECT, WORD_SIZE) => {
                data.copy_from_slice(&(queue_select as u16).to_le_bytes());
            }
            (common_cfg::QUEUE_SIZE, WORD_SIZE) => {
                let size = self
                    .queue_registers
                    .get(queue_select as usize)
                    .map_or(0, |registers| registers.size);
                data.copy_from_slice(&size.to_le_bytes());
            }
            (common_cfg::QUEUE_MSIX_VECTOR, WORD_SIZE) => {
                let vector = self
                    .queue_registers
                    .get(queue_select as usize)
                    .map_or(VIRTIO_MSI_NO_VECTOR, |registers| registers.msix_vector);
                data.copy_from_slice(&vector.to_le_bytes());
            }
            (common_cfg::QUEUE_ENABLE, WORD_SIZE) => {
                let enabled = self
                    .queue_registers
                    .get(queue_select as usize)
                    .is_some_and(|registers| registers.enabled);
                let value = if enabled { VIRTIO_QUEUE_READY } else { 0 };
                data.copy_from_slice(&value.to_le_bytes());
            }
            (common_cfg::QUEUE_NOTIFY_OFFSET, WORD_SIZE) => {
                let notify_offset = if self.state.queue_max_size(queue_select) == 0 {
                    0
                } else {
                    queue_select as u16
                };
                data.copy_from_slice(&notify_offset.to_le_bytes());
            }
            (
                common_cfg::QUEUE_DESCRIPTOR
                | common_cfg::QUEUE_DESCRIPTOR_HIGH
                | common_cfg::QUEUE_DRIVER
                | common_cfg::QUEUE_DRIVER_HIGH
                | common_cfg::QUEUE_DEVICE
                | common_cfg::QUEUE_DEVICE_HIGH,
                DWORD_SIZE,
            ) => {
                let (base, address) = self.queue_address(offset, queue_select);
                let word = address
                    .map(|address| address.wrapping_shr(((offset - base) as u32) * u8::BITS) as u32)
                    .unwrap_or(0);
                data.copy_from_slice(&word.to_le_bytes());
            }
            (
                common_cfg::QUEUE_DESCRIPTOR | common_cfg::QUEUE_DRIVER | common_cfg::QUEUE_DEVICE,
                QWORD_SIZE,
            ) => {
                let (_, address) = self.queue_address(offset, queue_select);
                data.copy_from_slice(&address.unwrap_or(0).to_le_bytes());
            }
            (common_cfg::QUEUE_NOTIFY_DATA | common_cfg::QUEUE_RESET_OFFSET, WORD_SIZE) => {
                data.copy_from_slice(&0u16.to_le_bytes());
            }
            _ => data.fill(PCI_UNIMPLEMENTED_READ_BYTE),
        }
    }

    fn reset_queue_registers(&mut self) {
        for (registers, queue_config) in self
            .queue_registers
            .iter_mut()
            .zip(&self.state.queue_config)
        {
            *registers = PciQueueRegisters::new(queue_config.size);
        }
    }

    fn queue_address(&self, offset: u64, queue_select: u32) -> (u64, Option<u64>) {
        let base = match offset {
            common_cfg::QUEUE_DESCRIPTOR | common_cfg::QUEUE_DESCRIPTOR_HIGH => {
                common_cfg::QUEUE_DESCRIPTOR
            }
            common_cfg::QUEUE_DRIVER | common_cfg::QUEUE_DRIVER_HIGH => common_cfg::QUEUE_DRIVER,
            common_cfg::QUEUE_DEVICE | common_cfg::QUEUE_DEVICE_HIGH => common_cfg::QUEUE_DEVICE,
            _ => offset,
        };
        let address = self.state.with_queue(queue_select, None, |queue| {
            Some(match base {
                common_cfg::QUEUE_DESCRIPTOR => queue.desc_table.raw_value(),
                common_cfg::QUEUE_DRIVER => queue.avail_ring.raw_value(),
                common_cfg::QUEUE_DEVICE => queue.used_ring.raw_value(),
                _ => 0,
            })
        });
        (base, address)
    }

    fn write_common_config(&mut self, offset: u64, data: &[u8]) {
        if offset == common_cfg::DEVICE_STATUS && data.len() == BYTE_SIZE {
            let status = u32::from(u8::from_le_bytes(data.try_into().unwrap()));
            let was_activated = self.state.locked_device().is_activated();
            if self.state.set_device_status(
                status,
                self.device_interrupt.clone(),
                self.bus_master_enabled.load(Ordering::Acquire),
            ) {
                self.interrupt.reset();
                self.reset_queue_registers();
                self.msix_config_vector = VIRTIO_MSI_NO_VECTOR;
                self.sync_msix_vectors();
                // A pending bit from before the reset must not fire on the next unmask.
                self.msix.lock().unwrap().clear_pending();
            } else if status == 0 {
                // The device refused the reset (vsock cannot, nor net on a Windows host). A
                // virtio-pci driver polls the status until it reads 0 (Linux does when it
                // resets a device at reboot or power-off, in `vp_modern_set_status`), so it would
                // wait forever: report the reset done, and drop the transport's own state as a
                // reset does. The device stays failed underneath, its workers still running: a
                // later re-initialization reads status 0 and gives up (Linux at FEATURES_OK)
                // instead of activating it twice, but a driver that re-inits in the same process
                // must not reuse the rings the device may still write. The status reads 0 from then
                // on, hiding FAILED (local patch).
                warn!("virtio-pci: the device cannot reset; reporting it reset anyway");
                self.interrupt.reset();
                self.reset_queue_registers();
                self.msix_config_vector = VIRTIO_MSI_NO_VECTOR;
                self.sync_msix_vectors();
                self.msix.lock().unwrap().clear_pending();
                self.reset_unsupported = true;
            } else if !was_activated && self.state.locked_device().is_activated() {
                self.replay_pending_queue_notifications();
            }
            return;
        }

        let queue_select = self.state.queue_select;
        match (offset, data.len()) {
            (common_cfg::DEVICE_FEATURE_SELECT, DWORD_SIZE) => {
                self.state.features_select = u32::from_le_bytes(data.try_into().unwrap())
            }
            (common_cfg::DRIVER_FEATURE_SELECT, DWORD_SIZE) => {
                self.state.acked_features_select = u32::from_le_bytes(data.try_into().unwrap())
            }
            (common_cfg::DRIVER_FEATURE, DWORD_SIZE)
                if self.state.device_status
                    & (device_status::DRIVER
                        | device_status::FEATURES_OK
                        | device_status::FAILED)
                    == device_status::DRIVER =>
            {
                self.state.locked_device().ack_features_by_page(
                    self.state.acked_features_select,
                    u32::from_le_bytes(data.try_into().unwrap()),
                );
            }
            (common_cfg::QUEUE_SELECT, WORD_SIZE) => {
                self.state.queue_select = u16::from_le_bytes(data.try_into().unwrap()) as u32
            }
            // A vector the table does not have reads back as NO_VECTOR, which is how a
            // driver learns the mapping failed (virtio 1.2 § 4.1.5.1.2).
            (common_cfg::MSIX_CONFIG, WORD_SIZE) => {
                self.msix_config_vector =
                    Self::valid_vector(u16::from_le_bytes(data.try_into().unwrap()));
                self.sync_msix_vectors();
            }
            (common_cfg::QUEUE_MSIX_VECTOR, WORD_SIZE) => {
                let vector = Self::valid_vector(u16::from_le_bytes(data.try_into().unwrap()));
                if let Some(registers) = self.queue_registers.get_mut(queue_select as usize) {
                    registers.msix_vector = vector;
                }
                self.sync_msix_vectors();
            }
            (common_cfg::QUEUE_SIZE, WORD_SIZE) if self.can_configure_queue(queue_select) => {
                let size = u16::from_le_bytes(data.try_into().unwrap());
                if self
                    .state
                    .with_queue_mut(queue_select, |queue| queue.size = size)
                    && let Some(registers) = self.queue_registers.get_mut(queue_select as usize)
                {
                    registers.size = size;
                }
            }
            (common_cfg::QUEUE_ENABLE, WORD_SIZE)
                if u16::from_le_bytes(data.try_into().unwrap()) == VIRTIO_QUEUE_READY
                    && self.can_configure_queue(queue_select) =>
            {
                // queue_size resets to the maximum and a driver may enable the queue without
                // writing it (edk2 does), so the queue takes whatever size the register shows.
                let size = self
                    .queue_registers
                    .get(queue_select as usize)
                    .map(|registers| registers.size);
                if self.state.with_queue_mut(queue_select, |queue| {
                    if let Some(size) = size {
                        queue.size = size;
                    }
                    queue.ready = true;
                }) && let Some(registers) = self.queue_registers.get_mut(queue_select as usize)
                {
                    registers.enabled = true;
                }
            }
            (
                common_cfg::QUEUE_DESCRIPTOR
                | common_cfg::QUEUE_DESCRIPTOR_HIGH
                | common_cfg::QUEUE_DRIVER
                | common_cfg::QUEUE_DRIVER_HIGH
                | common_cfg::QUEUE_DEVICE
                | common_cfg::QUEUE_DEVICE_HIGH,
                DWORD_SIZE,
            ) => {
                let value = u32::from_le_bytes(data.try_into().unwrap());
                self.write_queue_address(offset, queue_select, value);
            }
            (
                common_cfg::QUEUE_DESCRIPTOR | common_cfg::QUEUE_DRIVER | common_cfg::QUEUE_DEVICE,
                QWORD_SIZE,
            ) => {
                let value = u64::from_le_bytes(data.try_into().unwrap());
                self.write_queue_address_full(offset, queue_select, value);
            }
            _ => {}
        }
    }

    fn can_configure_queue(&self, queue_select: u32) -> bool {
        self.state.device_status & (device_status::FEATURES_OK | device_status::FAILED)
            == device_status::FEATURES_OK
            && !self
                .state
                .with_queue(queue_select, false, |queue| queue.ready)
    }

    fn write_queue_address(&mut self, offset: u64, queue_select: u32, value: u32) {
        let base = match offset {
            common_cfg::QUEUE_DESCRIPTOR | common_cfg::QUEUE_DESCRIPTOR_HIGH => {
                common_cfg::QUEUE_DESCRIPTOR
            }
            common_cfg::QUEUE_DRIVER | common_cfg::QUEUE_DRIVER_HIGH => common_cfg::QUEUE_DRIVER,
            common_cfg::QUEUE_DEVICE | common_cfg::QUEUE_DEVICE_HIGH => common_cfg::QUEUE_DEVICE,
            _ => return,
        };
        let shift = ((offset - base) as u32) * u8::BITS;
        if self.can_configure_queue(queue_select) {
            self.state.with_queue_mut(queue_select, |queue| {
                let address = match base {
                    common_cfg::QUEUE_DESCRIPTOR => &mut queue.desc_table,
                    common_cfg::QUEUE_DRIVER => &mut queue.avail_ring,
                    _ => &mut queue.used_ring,
                };
                address.0 =
                    (address.0 & !(QUEUE_ADDRESS_HALF_MASK << shift)) | (u64::from(value) << shift);
            });
        }
    }

    fn write_queue_address_full(&mut self, offset: u64, queue_select: u32, value: u64) {
        if !self.can_configure_queue(queue_select) {
            return;
        }
        self.state
            .with_queue_mut(queue_select, |queue| match offset {
                common_cfg::QUEUE_DESCRIPTOR => queue.desc_table = GuestAddress(value),
                common_cfg::QUEUE_DRIVER => queue.avail_ring = GuestAddress(value),
                common_cfg::QUEUE_DEVICE => queue.used_ring = GuestAddress(value),
                _ => {}
            });
    }

    fn notify_queue(&mut self, offset: u64, data: &[u8]) {
        let relative = offset - NOTIFY_CFG_OFFSET;
        if data.len() != WORD_SIZE || !relative.is_multiple_of(u64::from(NOTIFY_OFF_MULTIPLIER)) {
            warn!("invalid virtio-pci queue notification at 0x{offset:x}");
            return;
        }
        let queue_index = (relative / u64::from(NOTIFY_OFF_MULTIPLIER)) as usize;
        let Some(registers) = self.queue_registers.get_mut(queue_index) else {
            return;
        };
        if !self.bus_master_enabled.load(Ordering::Acquire) {
            registers.notification_pending = true;
            return;
        }
        if let Some(event) = self.state.queue_evts().get(queue_index)
            && let Err(err) = event.write(QUEUE_EVENT_SIGNAL)
        {
            warn!("failed to notify virtio-pci queue {queue_index}: {err}");
        }
    }

    /// Bus mastering came on: activate a device the driver finished setting up while it was
    /// off and replay the notifications held meanwhile, or wake every ready queue of a live one.
    /// A device that refused its reset is left alone: the driver that reset it no longer uses its
    /// rings, and no later one can bring it up again.
    fn on_bus_master_enable(&mut self) {
        debug_assert!(self.bus_master_enabled.load(Ordering::Acquire));
        if self.reset_unsupported {
            for registers in &mut self.queue_registers {
                registers.notification_pending = false;
            }
            return;
        }
        if self.state.device_status & device_status::DRIVER_OK == 0 {
            return;
        }
        let activated = self.state.locked_device().is_activated();
        if activated {
            self.wake_ready_queues();
        } else {
            self.state.activate(self.device_interrupt.clone());
            self.replay_pending_queue_notifications();
        }
    }

    fn replay_pending_queue_notifications(&mut self) {
        if !self.bus_master_enabled.load(Ordering::Acquire) {
            return;
        }
        for (queue_index, (registers, event)) in self
            .queue_registers
            .iter_mut()
            .zip(self.state.queue_evts())
            .enumerate()
        {
            if registers.notification_pending {
                registers.notification_pending = false;
                if let Err(err) = event.write(QUEUE_EVENT_SIGNAL) {
                    warn!("failed to notify virtio-pci queue {queue_index}: {err}");
                }
            }
        }
    }

    /// Bus mastering came back on a live device: wake every ready queue, not only those whose
    /// notification this transport held. A notification can bypass it — KVM's ioeventfd writes
    /// the queue's eventfd directly — and a worker that read that eventfd while the gate was
    /// closed popped nothing and armed nothing, so the chains the driver queued meanwhile would
    /// wait for a kick that already happened. A wake with nothing queued costs an empty drain.
    fn wake_ready_queues(&mut self) {
        for (queue_index, ((registers, setup), event)) in self
            .queue_registers
            .iter_mut()
            .zip(self.state.queue_setups())
            .zip(self.state.queue_evts())
            .enumerate()
        {
            registers.notification_pending = false;
            if setup.ready
                && let Err(err) = event.write(QUEUE_EVENT_SIGNAL)
            {
                warn!("failed to notify virtio-pci queue {queue_index}: {err}");
            }
        }
    }

    /// What the driver set up, for [`Self::restore_state`]. Taken on a paused VM, whose
    /// devices have no request in flight.
    pub fn save_state(&self) -> PciTransportState {
        let msix = self.msix.lock().unwrap();
        let msix_table = (0..u64::from(NUM_VECTORS))
            .map(|vector| {
                let mut entry = [0u32; 4];
                for (dword, value) in entry.iter_mut().enumerate() {
                    let mut bytes = [0u8; DWORD_SIZE];
                    msix.read_table(
                        vector * MSIX_TABLE_ENTRY_SIZE + dword as u64 * 4,
                        &mut bytes,
                    );
                    *value = u32::from_le_bytes(bytes);
                }
                entry
            })
            .collect();
        drop(msix);
        let queues = self
            .state
            .queue_setups()
            .iter()
            .zip(&self.queue_registers)
            .map(|(setup, registers)| PciQueueState {
                size: setup.size,
                ready: setup.ready,
                msix_vector: registers.msix_vector,
                desc_table: setup.desc_table.raw_value(),
                avail_ring: setup.avail_ring.raw_value(),
                used_ring: setup.used_ring.raw_value(),
            })
            .collect();
        let device = self.state.locked_device();
        PciTransportState {
            device_type: device.device_type(),
            bar0: self.bar_base,
            command: self.config.read_u16(pci_config::COMMAND).unwrap_or(0),
            msix_control: self
                .config
                .read_u16(self.msix_cap_offset + MSIX_MSG_CTL_OFFSET)
                .unwrap_or(0),
            msix_table,
            device_status: self.state.device_status,
            acked_features: device.acked_features(),
            msix_config_vector: self.msix_config_vector,
            queues,
            device: device.save_state(),
        }
    }

    /// Bring this fresh transport (and its device) to `state`, with the guest's memory already
    /// restored: write what the driver wrote, through the same registers, in a driver's order
    /// (BAR and MSI-X before memory decoding and bus mastering, then the status handshake as
    /// far as the driver took it, the features and each queue before DRIVER_OK activates the
    /// device). Each queue resumes where its used ring stands; a request the device had taken
    /// but not finished when the snapshot was taken is taken again. [`Self::kick_restored`]
    /// then wakes both sides. Fails on a transport of another device, or one the replay does
    /// not bring to `state`.
    pub fn restore_state(&mut self, state: &PciTransportState) -> Result<(), String> {
        let device_type = self.state.locked_device().device_type();
        if state.device_type != device_type {
            return Err(format!(
                "a virtio device of type {} in the snapshot, of type {device_type} in the VM",
                state.device_type
            ));
        }
        if state.queues.len() != self.queue_registers.len() {
            return Err(format!(
                "virtio device type {device_type}: {} queues in the snapshot, {} in the VM",
                state.queues.len(),
                self.queue_registers.len()
            ));
        }
        self.write_driver_state(state);
        if self.save_state() != *state {
            return Err(format!(
                "virtio device type {device_type} did not take its snapshot state"
            ));
        }
        Ok(())
    }

    /// The driver's writes [`Self::restore_state`] makes again.
    fn write_driver_state(&mut self, state: &PciTransportState) {
        use device_status::{ACKNOWLEDGE, DRIVER, DRIVER_OK, FEATURES_OK};

        self.write_config(pci_config::BAR0 as u16, &state.bar0.to_le_bytes());
        {
            let mut msix = self.msix.lock().unwrap();
            for (vector, entry) in state.msix_table.iter().enumerate() {
                for (dword, value) in entry.iter().enumerate() {
                    msix.write_table(
                        vector as u64 * MSIX_TABLE_ENTRY_SIZE + dword as u64 * 4,
                        &value.to_le_bytes(),
                    );
                }
            }
        }
        self.write_config(
            (self.msix_cap_offset + MSIX_MSG_CTL_OFFSET) as u16,
            &state.msix_control.to_le_bytes(),
        );
        self.write_config(pci_config::COMMAND as u16, &state.command.to_le_bytes());

        let mut status = 0;
        for step in [ACKNOWLEDGE, DRIVER, FEATURES_OK] {
            if state.device_status & step == 0 {
                return;
            }
            if step == FEATURES_OK {
                for page in 0..2u32 {
                    self.write_common_config(
                        common_cfg::DRIVER_FEATURE_SELECT,
                        &page.to_le_bytes(),
                    );
                    let features = (state.acked_features >> (32 * page)) as u32;
                    self.write_common_config(common_cfg::DRIVER_FEATURE, &features.to_le_bytes());
                }
            }
            status |= step;
            self.write_common_config(common_cfg::DEVICE_STATUS, &[status as u8]);
        }

        for (index, queue) in state.queues.iter().enumerate() {
            self.write_common_config(common_cfg::QUEUE_SELECT, &(index as u16).to_le_bytes());
            self.write_common_config(
                common_cfg::QUEUE_MSIX_VECTOR,
                &queue.msix_vector.to_le_bytes(),
            );
            if !queue.ready {
                continue;
            }
            self.write_common_config(common_cfg::QUEUE_SIZE, &queue.size.to_le_bytes());
            for (offset, address) in [
                (common_cfg::QUEUE_DESCRIPTOR, queue.desc_table),
                (common_cfg::QUEUE_DRIVER, queue.avail_ring),
                (common_cfg::QUEUE_DEVICE, queue.used_ring),
            ] {
                self.write_common_config(offset, &address.to_le_bytes());
            }
            if let Some(used) = self.state.used_index(GuestAddress(queue.used_ring)) {
                self.state.with_queue_mut(index as u32, |q| {
                    q.next_avail = Wrapping(used);
                    q.next_used = Wrapping(used);
                });
            }
            self.write_common_config(common_cfg::QUEUE_ENABLE, &VIRTIO_QUEUE_READY.to_le_bytes());
        }
        self.write_common_config(
            common_cfg::MSIX_CONFIG,
            &state.msix_config_vector.to_le_bytes(),
        );

        if state.device_status & DRIVER_OK == 0 {
            return;
        }
        status |= DRIVER_OK;
        self.write_common_config(common_cfg::DEVICE_STATUS, &[status as u8]);
        self.state.locked_device().restore_state(&state.device);
    }

    /// Once the vCPUs are restored too: kick every ready queue and interrupt the guest, so
    /// neither the device nor the driver waits on a notification the snapshot lost. An
    /// interrupt raised before the interrupt controllers are restored would be lost itself.
    pub fn kick_restored(&self) {
        if self.state.device_status & device_status::DRIVER_OK == 0 {
            return;
        }
        for (setup, event) in self
            .state
            .queue_setups()
            .iter()
            .zip(self.state.queue_evts())
        {
            if setup.ready
                && let Err(err) = event.write(QUEUE_EVENT_SIGNAL)
            {
                warn!("failed to kick a restored virtio-pci queue: {err}");
            }
        }
        self.device_interrupt.signal_used_queue();
    }

    fn read_pci_cfg_region(&mut self, data: &mut [u8]) {
        if let Some((PCI_BAR0_INDEX, selected_offset, len)) = self.pci_cfg_selection()
            && data.len() == len
        {
            self.read_bar_region(u64::from(selected_offset), data);
        } else {
            data.fill(PCI_UNIMPLEMENTED_READ_BYTE);
        }
    }

    fn write_pci_cfg_region(&mut self, data: &[u8]) {
        if let Some((PCI_BAR0_INDEX, selected_offset, len)) = self.pci_cfg_selection()
            && data.len() == len
        {
            self.write_bar_region(u64::from(selected_offset), data);
        }
    }
}

impl PciFunction for VirtioPciTransport {
    fn read_config(&mut self, offset: u16, data: &mut [u8]) {
        let start = usize::from(offset);
        let Some(end) = start.checked_add(data.len()) else {
            data.fill(PCI_UNIMPLEMENTED_READ_BYTE);
            return;
        };
        if end > PCI_CONFIG_SIZE {
            data.fill(PCI_UNIMPLEMENTED_READ_BYTE);
            return;
        }

        if let Some(cap_offset) = self.pci_cfg_cap_offset {
            let data_start = cap_offset + vendor_cap::PCI_CONFIG_DATA;
            if start >= data_start && end <= data_start + PCI_CFG_DATA_SIZE {
                if start == data_start {
                    self.read_pci_cfg_region(data);
                } else {
                    data.fill(PCI_UNIMPLEMENTED_READ_BYTE);
                }
                return;
            }
        }

        for (index, byte) in data.iter_mut().enumerate() {
            *byte = self.config_byte(start + index);
        }
    }

    fn write_config(&mut self, offset: u16, data: &[u8]) {
        let start = usize::from(offset);
        let Some(end) = start.checked_add(data.len()) else {
            return;
        };
        if end > PCI_CONFIG_SIZE {
            return;
        }

        if let Some(pci_cfg_cap_offset) = self.pci_cfg_cap_offset {
            let data_start = pci_cfg_cap_offset + vendor_cap::PCI_CONFIG_DATA;
            if start >= data_start && end <= data_start + PCI_CFG_DATA_SIZE {
                if start == data_start {
                    self.write_pci_cfg_region(data);
                }
                return;
            }
        }

        // The shared-memory BAR is pinned to the region, which is guest memory already: an
        // all-ones write starts a size probe of that dword, anything else ends it.
        if (PCI_BAR2_OFFSET..=PCI_BAR3_END).contains(&start) {
            if self.shm.is_some() && data.len() == DWORD_SIZE {
                let dword = (start - PCI_BAR2_OFFSET) / DWORD_SIZE;
                self.shm_bar_probe[dword] =
                    u32::from_le_bytes(data.try_into().unwrap()) == PCI_BAR_PROBE_VALUE;
            }
            return;
        }

        if start == pci_config::BAR0 && data.len() == PCI_BAR0_SIZE {
            let value = u32::from_le_bytes(data.try_into().unwrap());
            if value == PCI_BAR_PROBE_VALUE {
                self.bar_probe = true;
                return;
            }
        }

        let bar0_before = self.bar_base;
        let command_end = pci_config::COMMAND + WORD_SIZE;
        let command_register_touched = start < command_end && end > pci_config::COMMAND;
        let bus_master_was_enabled = self.bus_master_enabled.load(Ordering::Acquire);
        for (index, value) in data.iter().copied().enumerate() {
            let register = start + index;
            match register {
                pci_config::COMMAND..=PCI_COMMAND_LAST_BYTE => {
                    self.config.write_u8(register, value)
                }
                pci_config::BAR0..=PCI_BAR0_END => {
                    self.bar_probe = false;
                    let mut bytes = self.bar_base.to_le_bytes();
                    let byte_offset = register - pci_config::BAR0;
                    if let Some(byte) = bytes.get_mut(byte_offset) {
                        *byte = value;
                    }
                    self.bar_base = u32::from_le_bytes(bytes) & VIRTIO_PCI_BAR0_ADDRESS_MASK;
                }
                // MSI-X message control: only the enable and function-mask bits are
                // writable; the table size is fixed.
                register
                    if (self.msix_cap_offset + MSIX_MSG_CTL_OFFSET
                        ..self.msix_cap_offset + MSIX_MSG_CTL_OFFSET + WORD_SIZE)
                        .contains(&register) =>
                {
                    let ctl_offset = self.msix_cap_offset + MSIX_MSG_CTL_OFFSET;
                    let mut bytes = self
                        .config
                        .read_u16(ctl_offset)
                        .expect("MSI-X message control fits in configuration space")
                        .to_le_bytes();
                    bytes[register - ctl_offset] = value;
                    let writable = MSIX_MSG_CTL_ENABLE | MSIX_MSG_CTL_FUNCTION_MASK;
                    let ctl = (u16::from_le_bytes(bytes) & writable) | (NUM_VECTORS - 1);
                    self.config.write_u16(ctl_offset, ctl);
                    let enabling = {
                        let mut msix = self.msix.lock().unwrap();
                        let was_enabled = msix.enabled();
                        msix.set_msg_ctl(ctl);
                        !was_enabled && msix.enabled()
                    };
                    // INTx must be inactive while MSI-X is enabled, and nothing reads the ISR
                    // to drop a level left asserted before: deassert it now.
                    if enabling {
                        self.interrupt.reset();
                    }
                }
                _ => {
                    if let Some(cap_offset) = self.pci_cfg_cap_offset {
                        let cap_field = register.checked_sub(cap_offset);
                        if cap_field.is_some_and(|field| {
                            field == vendor_cap::BAR
                                || (vendor_cap::REGION_OFFSET
                                    ..vendor_cap::REGION_OFFSET + DWORD_SIZE)
                                    .contains(&field)
                                || (vendor_cap::REGION_LENGTH
                                    ..vendor_cap::REGION_LENGTH + DWORD_SIZE)
                                    .contains(&field)
                        }) {
                            self.config.write_u8(register, value);
                        }
                    }
                }
            }
        }

        if command_register_touched {
            let command = self
                .config
                .read_u16(pci_config::COMMAND)
                .expect("PCI command register fits in configuration space");
            let bus_master_enabled = command & PCI_COMMAND_MASTER != 0;
            self.bus_master_enabled
                .store(bus_master_enabled, Ordering::Release);
            self.interrupt
                .set_intx_disabled(command & PCI_COMMAND_INTX_DISABLE != 0);
            if !bus_master_was_enabled && bus_master_enabled {
                self.on_bus_master_enable();
            }
        }

        if self.bar_base != bar0_before
            && let Some(hook) = self.bar0_moved.as_mut()
        {
            hook(bar0_before, self.bar_base);
        }
    }

    fn read_bar(&mut self, address: u64, data: &mut [u8]) -> PciBarAccess {
        let command = self
            .config
            .read_u16(pci_config::COMMAND)
            .expect("PCI command register fits in configuration space");
        if command & PCI_COMMAND_MEMORY == 0 || self.bar_base == 0 {
            return PciBarAccess::Unhandled;
        }
        let base = u64::from(self.bar_base);
        let Some(offset) = address.checked_sub(base) else {
            return PciBarAccess::Unhandled;
        };
        if offset
            .checked_add(data.len() as u64)
            .is_none_or(|end| end > VIRTIO_PCI_BAR0_SIZE)
        {
            return PciBarAccess::Unhandled;
        }
        self.read_bar_region(offset, data)
    }

    fn write_bar(&mut self, address: u64, data: &[u8]) -> PciBarAccess {
        let command = self
            .config
            .read_u16(pci_config::COMMAND)
            .expect("PCI command register fits in configuration space");
        if command & PCI_COMMAND_MEMORY == 0 || self.bar_base == 0 {
            return PciBarAccess::Unhandled;
        }
        let base = u64::from(self.bar_base);
        let Some(offset) = address.checked_sub(base) else {
            return PciBarAccess::Unhandled;
        };
        if offset
            .checked_add(data.len() as u64)
            .is_none_or(|end| end > VIRTIO_PCI_BAR0_SIZE)
        {
            return PciBarAccess::Unhandled;
        }
        self.write_bar_region(offset, data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BusDevice;
    use crate::virtio::{ActivateResult, DeviceQueue, QueueConfig};
    use std::sync::atomic::{AtomicBool, Ordering};
    use vm_memory::{Bytes, GuestAddress};

    const TEST_DEVICE_TYPE: u32 = 1;
    const TEST_QUEUE_SIZE: u16 = 8;
    const TEST_SELECTED_QUEUE_SIZE: u16 = 4;
    const TEST_BAR_BASE: u32 = 0xe100_0000;
    const TEST_RELOCATED_BAR_BASE: u32 = TEST_BAR_BASE + VIRTIO_PCI_BAR0_SIZE as u32;
    const TEST_GUEST_MEMORY_SIZE: usize = 0x10000;
    const TEST_DESCRIPTOR_ADDRESS: u32 = 0x1000;
    const TEST_DRIVER_ADDRESS: u32 = 0x2000;
    const TEST_DEVICE_ADDRESS: u32 = 0x3000;

    static QUEUE_CONFIG: [QueueConfig; 1] = [QueueConfig::new(TEST_QUEUE_SIZE)];
    static MULTI_QUEUE_CONFIG: [QueueConfig; 2] = [
        QueueConfig::new(TEST_QUEUE_SIZE),
        QueueConfig::new(TEST_QUEUE_SIZE),
    ];
    const DEVICE_CONFIG: [u8; DWORD_SIZE] = [0x12, 0x34, 0x56, 0x78];
    const TEST_PCI_ADDRESS: crate::pci::PciAddress = crate::pci::PciAddress {
        bus: 0,
        device: 1,
        function: 0,
    };

    #[derive(Default)]
    struct DummyIntxLine(AtomicBool);

    impl PciIntxLine for DummyIntxLine {
        fn set_level(&self, asserted: bool) -> io::Result<()> {
            self.0.store(asserted, Ordering::SeqCst);
            Ok(())
        }
    }

    struct DummyDevice {
        acked_features: u64,
        activated: bool,
        /// Where the first queue stood when the device was activated.
        first_queue_at: Option<(u16, u16)>,
        queues: Vec<DeviceQueue>,
        queue_config: &'static [QueueConfig],
        shm: Option<crate::virtio::VirtioShmRegion>,
        resettable: bool,
    }

    impl VirtioDevice for DummyDevice {
        fn avail_features(&self) -> u64 {
            1u64 << VIRTIO_F_VERSION_1
        }

        fn acked_features(&self) -> u64 {
            self.acked_features
        }

        fn set_acked_features(&mut self, features: u64) {
            self.acked_features = features;
        }

        fn device_type(&self) -> u32 {
            // A shared-memory region is only accepted on virtio-fs.
            if self.shm.is_some() {
                crate::virtio::fs::TYPE_FS
            } else {
                TEST_DEVICE_TYPE
            }
        }

        fn device_name(&self) -> &str {
            "pci-test"
        }

        fn queue_config(&self) -> &[QueueConfig] {
            self.queue_config
        }

        fn config_len(&self) -> Option<u32> {
            Some(DEVICE_CONFIG.len() as u32)
        }

        fn read_config(&self, offset: u64, data: &mut [u8]) {
            let start = offset as usize;
            let end = start + data.len();
            let config = DEVICE_CONFIG
                .get(start..end)
                .expect("test device configuration read is in bounds");
            data.copy_from_slice(config);
        }

        fn write_config(&mut self, _offset: u64, _data: &[u8]) {}

        fn activate(
            &mut self,
            _mem: GuestMemoryMmap,
            _interrupt: InterruptTransport,
            queues: Vec<DeviceQueue>,
        ) -> ActivateResult {
            self.activated = true;
            self.first_queue_at = queues
                .first()
                .map(|q| (q.queue.next_avail.0, q.queue.next_used.0));
            self.queues = queues;
            Ok(())
        }

        fn is_activated(&self) -> bool {
            self.activated
        }

        fn shm_region(&self) -> Option<&crate::virtio::VirtioShmRegion> {
            self.shm.as_ref()
        }

        fn reset(&mut self) -> bool {
            if self.resettable {
                self.activated = false;
            }
            self.resettable
        }
    }

    fn transport_with_queue_config(
        queue_config: &'static [QueueConfig],
    ) -> (VirtioPciTransport, Arc<DummyIntxLine>) {
        let mem =
            GuestMemoryMmap::from_ranges(&[(GuestAddress(0), TEST_GUEST_MEMORY_SIZE)]).unwrap();
        let intx_line = Arc::new(DummyIntxLine::default());
        let transport = VirtioPciTransport::new(
            mem,
            Arc::new(Mutex::new(DummyDevice {
                acked_features: 0,
                activated: false,
                first_queue_at: None,
                queues: Vec::new(),
                queue_config,
                shm: None,
                resettable: true,
            })),
            Some(5),
            intx_line.clone(),
            0,
        )
        .unwrap();
        (transport, intx_line)
    }

    fn transport_with_line() -> (VirtioPciTransport, Arc<DummyIntxLine>) {
        transport_with_queue_config(&QUEUE_CONFIG)
    }

    fn transport() -> VirtioPciTransport {
        transport_with_line().0
    }

    fn read_config(transport: &mut VirtioPciTransport, offset: u16, data: &mut [u8]) {
        PciFunction::read_config(transport, offset, data);
    }

    fn write_config(transport: &mut VirtioPciTransport, offset: u16, data: &[u8]) {
        PciFunction::write_config(transport, offset, data);
    }

    fn enable_memory_bar(transport: &mut VirtioPciTransport) -> u64 {
        let bar = TEST_BAR_BASE;
        write_config(
            transport,
            pci_config::COMMAND as u16,
            &(PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER).to_le_bytes(),
        );
        write_config(transport, pci_config::BAR0 as u16, &bar.to_le_bytes());
        u64::from(bar)
    }

    fn write_bar(transport: &mut VirtioPciTransport, base: u64, offset: u64, data: &[u8]) {
        assert_eq!(
            PciFunction::write_bar(transport, base + offset, data),
            PciBarAccess::Handled
        );
    }

    fn read_bar(transport: &mut VirtioPciTransport, address: u64, data: &mut [u8]) {
        assert_eq!(
            PciFunction::read_bar(transport, address, data),
            PciBarAccess::Handled
        );
    }

    /// Set up queue `index` as a driver does between FEATURES_OK and DRIVER_OK, its rings
    /// apart from every other queue's.
    fn enable_queue(transport: &mut VirtioPciTransport, bar: u64, index: u16) {
        write_bar(
            transport,
            bar,
            common_cfg::QUEUE_SELECT,
            &index.to_le_bytes(),
        );
        write_bar(
            transport,
            bar,
            common_cfg::QUEUE_SIZE,
            &TEST_SELECTED_QUEUE_SIZE.to_le_bytes(),
        );
        let apart = 0x100 * u32::from(index);
        for (offset, address) in [
            (common_cfg::QUEUE_DESCRIPTOR, TEST_DESCRIPTOR_ADDRESS),
            (common_cfg::QUEUE_DRIVER, TEST_DRIVER_ADDRESS),
            (common_cfg::QUEUE_DEVICE, TEST_DEVICE_ADDRESS),
        ] {
            write_bar(transport, bar, offset, &(address + apart).to_le_bytes());
        }
        write_bar(
            transport,
            bar,
            common_cfg::QUEUE_ENABLE,
            &VIRTIO_QUEUE_READY.to_le_bytes(),
        );
    }

    fn enable_msix(transport: &mut VirtioPciTransport) {
        let ctl = transport.msix_cap_offset + MSIX_MSG_CTL_OFFSET;
        write_config(transport, ctl as u16, &MSIX_MSG_CTL_ENABLE.to_le_bytes());
    }

    /// Unmask table entry `vector` with an arbitrary message.
    fn program_vector(transport: &mut VirtioPciTransport, base: u64, vector: u16) {
        let entry = MSIX_TABLE_OFFSET + u64::from(vector) * MSIX_TABLE_ENTRY_SIZE;
        write_bar(transport, base, entry, &0xfee0_0000u32.to_le_bytes());
        write_bar(transport, base, entry + 8, &0x4021u32.to_le_bytes());
        write_bar(transport, base, entry + 12, &0u32.to_le_bytes());
    }

    #[test]
    fn msix_capability_points_at_the_table_and_pba_in_bar0() {
        let transport = transport();
        let cap = transport.msix_cap_offset;
        assert_eq!(transport.config.read_u8(cap), Some(PCI_CAPABILITY_ID_MSIX));
        assert_eq!(
            transport.config.read_u16(cap + MSIX_MSG_CTL_OFFSET),
            Some(NUM_VECTORS - 1),
            "table size N-1, disabled"
        );
        assert_eq!(
            transport.config.read_u32(cap + MSIX_TABLE_OFFSET_FIELD),
            Some(MSIX_TABLE_OFFSET as u32)
        );
        assert_eq!(
            transport.config.read_u32(cap + MSIX_PBA_OFFSET_FIELD),
            Some(MSIX_PBA_OFFSET as u32)
        );
        assert!(cap + usize::from(MSIX_CAPABILITY_LENGTH) <= PCI_CONFIG_SIZE);
    }

    #[test]
    fn msix_vectors_read_back_and_unknown_ones_read_no_vector() {
        let mut transport = transport();
        let base = enable_memory_bar(&mut transport);
        write_bar(
            &mut transport,
            base,
            common_cfg::MSIX_CONFIG,
            &0u16.to_le_bytes(),
        );
        let mut value = [0; WORD_SIZE];
        read_bar(&mut transport, base + common_cfg::MSIX_CONFIG, &mut value);
        assert_eq!(u16::from_le_bytes(value), 0);

        write_bar(
            &mut transport,
            base,
            common_cfg::QUEUE_MSIX_VECTOR,
            &7u16.to_le_bytes(),
        );
        read_bar(
            &mut transport,
            base + common_cfg::QUEUE_MSIX_VECTOR,
            &mut value,
        );
        assert_eq!(u16::from_le_bytes(value), VIRTIO_MSI_NO_VECTOR);

        write_bar(
            &mut transport,
            base,
            common_cfg::QUEUE_MSIX_VECTOR,
            &1u16.to_le_bytes(),
        );
        read_bar(
            &mut transport,
            base + common_cfg::QUEUE_MSIX_VECTOR,
            &mut value,
        );
        assert_eq!(u16::from_le_bytes(value), 1);
    }

    #[test]
    fn with_msix_enabled_a_used_queue_interrupt_goes_to_its_vector_not_intx() {
        let (mut transport, line) = transport_with_line();
        let base = enable_memory_bar(&mut transport);
        enable_msix(&mut transport);
        program_vector(&mut transport, base, 1);
        write_bar(
            &mut transport,
            base,
            common_cfg::QUEUE_MSIX_VECTOR,
            &1u16.to_le_bytes(),
        );

        transport
            .interrupt
            .try_signal(InterruptType::UsedQueue)
            .unwrap();
        assert_eq!(transport.msix_irqfds()[1].read().unwrap(), 1);
        assert!(!line.0.load(Ordering::SeqCst), "INTx stays deasserted");

        // A config change the driver mapped to no vector is not delivered at all.
        transport
            .interrupt
            .try_signal(InterruptType::ConfigChange)
            .unwrap();
        assert!(!line.0.load(Ordering::SeqCst));
    }

    #[test]
    fn a_used_queue_interrupt_reaches_every_queue_vector() {
        let (mut transport, _) = transport_with_queue_config(&MULTI_QUEUE_CONFIG);
        let base = enable_memory_bar(&mut transport);
        enable_msix(&mut transport);
        for vector in 0..2u16 {
            program_vector(&mut transport, base, vector);
            write_bar(
                &mut transport,
                base,
                common_cfg::QUEUE_SELECT,
                &vector.to_le_bytes(),
            );
            write_bar(
                &mut transport,
                base,
                common_cfg::QUEUE_MSIX_VECTOR,
                &vector.to_le_bytes(),
            );
        }

        transport
            .interrupt
            .try_signal(InterruptType::UsedQueue)
            .unwrap();
        let irqfds = transport.msix_irqfds();
        assert_eq!(irqfds[0].read().unwrap(), 1, "queue 0's vector");
        assert_eq!(irqfds[1].read().unwrap(), 1, "queue 1's vector");
    }

    #[test]
    fn enabling_msix_deasserts_a_pending_intx() {
        let (mut transport, line) = transport_with_line();
        enable_memory_bar(&mut transport);
        transport
            .interrupt
            .try_signal(InterruptType::UsedQueue)
            .unwrap();
        assert!(line.0.load(Ordering::SeqCst));
        enable_msix(&mut transport);
        assert!(
            !line.0.load(Ordering::SeqCst),
            "INTx is inactive under MSI-X"
        );
    }

    #[test]
    fn a_device_reset_drops_pending_msix_vectors() {
        let (mut transport, _) = transport_with_line();
        let base = enable_memory_bar(&mut transport);
        enable_msix(&mut transport);
        // Vector 1 stays masked (its table entry is never programmed), so the signal is
        // only recorded in the PBA.
        write_bar(
            &mut transport,
            base,
            common_cfg::QUEUE_MSIX_VECTOR,
            &1u16.to_le_bytes(),
        );
        transport
            .interrupt
            .try_signal(InterruptType::UsedQueue)
            .unwrap();
        let mut pba = [0; 8];
        read_bar(&mut transport, base + MSIX_PBA_OFFSET, &mut pba);
        assert_ne!(u64::from_le_bytes(pba), 0, "pending while masked");

        write_bar(&mut transport, base, common_cfg::DEVICE_STATUS, &[0]);
        read_bar(&mut transport, base + MSIX_PBA_OFFSET, &mut pba);
        assert_eq!(u64::from_le_bytes(pba), 0, "nothing left to fire on unmask");
    }

    #[test]
    fn an_odd_sized_msix_table_access_reads_all_ones() {
        let mut transport = transport();
        let base = enable_memory_bar(&mut transport);
        let mut byte = [0];
        read_bar(&mut transport, base + MSIX_TABLE_OFFSET, &mut byte);
        assert_eq!(byte, [PCI_UNIMPLEMENTED_READ_BYTE]);
        // A misaligned 8-byte write is dropped: the entry keeps its address.
        program_vector(&mut transport, base, 0);
        write_bar(&mut transport, base, MSIX_TABLE_OFFSET + 4, &[0xaa; 8]);
        let mut addr = [0; 4];
        read_bar(&mut transport, base + MSIX_TABLE_OFFSET, &mut addr);
        assert_eq!(u32::from_le_bytes(addr), 0xfee0_0000);
    }

    #[test]
    fn without_msix_the_interrupt_falls_back_to_intx() {
        let (mut transport, line) = transport_with_line();
        enable_memory_bar(&mut transport);
        transport
            .interrupt
            .try_signal(InterruptType::UsedQueue)
            .unwrap();
        assert!(line.0.load(Ordering::SeqCst));
    }

    #[test]
    fn queue_notify_ioevents_follow_the_notify_layout() {
        let (transport, _) = transport_with_queue_config(&MULTI_QUEUE_CONFIG);
        let ioevents = transport.queue_notify_ioevents();
        assert_eq!(ioevents.len(), 2);
        assert_eq!(
            ioevents[1].0,
            NOTIFY_CFG_OFFSET + u64::from(NOTIFY_OFF_MULTIPLIER)
        );
    }

    #[test]
    fn moving_bar0_tells_the_vmm_but_a_size_probe_does_not() {
        let mut transport = transport();
        let moves = Arc::new(Mutex::new(Vec::new()));
        let seen = moves.clone();
        transport.on_bar0_moved(Box::new(move |old, new| {
            seen.lock().unwrap().push((old, new))
        }));
        let bar = enable_memory_bar(&mut transport) as u32;
        // A size probe and its restore leave BAR0 where it was.
        write_config(
            &mut transport,
            pci_config::BAR0 as u16,
            &u32::MAX.to_le_bytes(),
        );
        write_config(&mut transport, pci_config::BAR0 as u16, &bar.to_le_bytes());
        let moved = bar + 0x10_0000;
        write_config(
            &mut transport,
            pci_config::BAR0 as u16,
            &moved.to_le_bytes(),
        );
        assert_eq!(*moves.lock().unwrap(), vec![(0, bar), (bar, moved)]);
    }

    fn transport_with_shm(
        guest_addr: u64,
        size: usize,
    ) -> Result<VirtioPciTransport, CreatePciTransportError> {
        let mem =
            GuestMemoryMmap::from_ranges(&[(GuestAddress(0), TEST_GUEST_MEMORY_SIZE)]).unwrap();
        VirtioPciTransport::new(
            mem,
            Arc::new(Mutex::new(DummyDevice {
                acked_features: 0,
                activated: false,
                first_queue_at: None,
                queues: Vec::new(),
                queue_config: &QUEUE_CONFIG,
                shm: Some(crate::virtio::VirtioShmRegion {
                    host_addr: 0,
                    guest_addr,
                    size,
                }),
                resettable: true,
            })),
            Some(5),
            Arc::new(DummyIntxLine::default()),
            0,
        )
    }

    #[test]
    fn a_shared_memory_region_is_a_pinned_64_bit_bar2_with_its_capability() {
        let base = 64u64 << 30;
        let size = 8usize << 30;
        let mut transport = transport_with_shm(base, size).unwrap();

        let mut bar = [0; DWORD_SIZE];
        read_config(&mut transport, PCI_BAR2_OFFSET as u16, &mut bar);
        assert_eq!(u32::from_le_bytes(bar), base as u32 | PCI_BAR_MEMORY_64);
        read_config(&mut transport, PCI_BAR2_OFFSET as u16 + 4, &mut bar);
        assert_eq!(u32::from_le_bytes(bar), (base >> 32) as u32);

        // A size probe of both dwords reads the size mask, then the BAR stays where it was.
        let ones = u32::MAX.to_le_bytes();
        write_config(&mut transport, PCI_BAR2_OFFSET as u16, &ones);
        write_config(&mut transport, PCI_BAR2_OFFSET as u16 + 4, &ones);
        read_config(&mut transport, PCI_BAR2_OFFSET as u16, &mut bar);
        let lo = u32::from_le_bytes(bar);
        read_config(&mut transport, PCI_BAR2_OFFSET as u16 + 4, &mut bar);
        let hi = u32::from_le_bytes(bar);
        let mask = (u64::from(hi) << 32) | u64::from(lo & PCI_BAR_ADDRESS_MASK);
        assert_eq!(!mask + 1, size as u64);
        write_config(
            &mut transport,
            PCI_BAR2_OFFSET as u16,
            &(base as u32).to_le_bytes(),
        );
        write_config(
            &mut transport,
            PCI_BAR2_OFFSET as u16 + 4,
            &((base >> 32) as u32).to_le_bytes(),
        );
        read_config(&mut transport, PCI_BAR2_OFFSET as u16 + 4, &mut bar);
        assert_eq!(u32::from_le_bytes(bar), (base >> 32) as u32);

        let cap = usize::from(
            transport
                .config
                .read_u8(transport.msix_cap_offset + 1)
                .unwrap(),
        );
        assert_ne!(cap, 0, "the shared-memory capability follows MSI-X");
        assert_eq!(
            transport.config.read_u8(cap + vendor_cap::CONFIG_TYPE),
            Some(VIRTIO_PCI_CAP_SHARED_MEMORY_CFG)
        );
        assert_eq!(
            transport.config.read_u8(cap + vendor_cap::BAR),
            Some(PCI_SHM_BAR_INDEX)
        );
        assert_eq!(
            transport.config.read_u32(cap + vendor_cap::REGION_LENGTH),
            Some(0)
        );
        assert_eq!(
            transport.config.read_u32(cap + 0x14),
            Some((size >> 32) as u32)
        );
    }

    /// Take `transport` through a driver's setup of queue 0, with MSI-X: vector 0 for the
    /// configuration, vector 1 for the queue.
    fn drive_to_driver_ok(transport: &mut VirtioPciTransport) -> u64 {
        let bar = enable_memory_bar(transport);
        program_vector(transport, bar, 0);
        program_vector(transport, bar, 1);
        enable_msix(transport);
        let status = |transport: &mut VirtioPciTransport, value: u32| {
            write_bar(transport, bar, common_cfg::DEVICE_STATUS, &[value as u8])
        };
        use device_status::{ACKNOWLEDGE, DRIVER, DRIVER_OK, FEATURES_OK};
        status(transport, ACKNOWLEDGE);
        status(transport, ACKNOWLEDGE | DRIVER);
        write_bar(
            transport,
            bar,
            common_cfg::DRIVER_FEATURE_SELECT,
            &1u32.to_le_bytes(),
        );
        write_bar(
            transport,
            bar,
            common_cfg::DRIVER_FEATURE,
            &1u32.to_le_bytes(),
        );
        status(transport, ACKNOWLEDGE | DRIVER | FEATURES_OK);
        write_bar(
            transport,
            bar,
            common_cfg::QUEUE_SELECT,
            &0u16.to_le_bytes(),
        );
        write_bar(
            transport,
            bar,
            common_cfg::QUEUE_SIZE,
            &TEST_SELECTED_QUEUE_SIZE.to_le_bytes(),
        );
        write_bar(
            transport,
            bar,
            common_cfg::QUEUE_MSIX_VECTOR,
            &1u16.to_le_bytes(),
        );
        for (offset, address) in [
            (common_cfg::QUEUE_DESCRIPTOR, TEST_DESCRIPTOR_ADDRESS),
            (common_cfg::QUEUE_DRIVER, TEST_DRIVER_ADDRESS),
            (common_cfg::QUEUE_DEVICE, TEST_DEVICE_ADDRESS),
        ] {
            write_bar(transport, bar, offset, &address.to_le_bytes());
        }
        write_bar(
            transport,
            bar,
            common_cfg::QUEUE_ENABLE,
            &VIRTIO_QUEUE_READY.to_le_bytes(),
        );
        write_bar(transport, bar, common_cfg::MSIX_CONFIG, &0u16.to_le_bytes());
        status(transport, ACKNOWLEDGE | DRIVER | FEATURES_OK | DRIVER_OK);
        bar
    }

    #[test]
    fn a_restored_transport_is_as_its_driver_left_it_and_resumes_at_the_used_ring() {
        let (mut live, _) = transport_with_line();
        drive_to_driver_ok(&mut live);
        let saved = live.save_state();
        assert_eq!(
            saved.queues[0],
            PciQueueState {
                size: TEST_SELECTED_QUEUE_SIZE,
                ready: true,
                msix_vector: 1,
                desc_table: u64::from(TEST_DESCRIPTOR_ADDRESS),
                avail_ring: u64::from(TEST_DRIVER_ADDRESS),
                used_ring: u64::from(TEST_DEVICE_ADDRESS),
            }
        );
        assert_eq!(saved.acked_features, 1u64 << VIRTIO_F_VERSION_1);
        assert_eq!(
            saved.device_status & device_status::DRIVER_OK,
            device_status::DRIVER_OK
        );

        // A fresh transport over the restored memory, where the device had used 7 entries.
        let (mut fresh, _) = transport_with_line();
        fresh
            .state
            .mem
            .write_obj(7u16, GuestAddress(u64::from(TEST_DEVICE_ADDRESS) + 2))
            .unwrap();
        fresh.restore_state(&saved).unwrap();
        fresh.kick_restored();
        assert_eq!(fresh.save_state(), saved);
        assert!(fresh.msix.lock().unwrap().enabled());
        let device = fresh.state.device();
        let device = device.lock().unwrap();
        let dummy = device.as_any().downcast_ref::<DummyDevice>().unwrap();
        assert_eq!(dummy.first_queue_at, Some((7, 7)));
        drop(device);
        // Kicked once, in case the snapshot took a notification with it.
        assert_eq!(
            fresh.state.queue_evts()[0].read().unwrap(),
            QUEUE_EVENT_SIGNAL
        );
    }

    #[test]
    fn a_transport_snapshotted_after_a_reset_restores() {
        let (mut live, _) = transport_with_line();
        let bar = drive_to_driver_ok(&mut live);
        // The firmware's driver resets the device at ExitBootServices; the OS's has yet to
        // set it up again.
        write_bar(&mut live, bar, common_cfg::DEVICE_STATUS, &[0]);
        let saved = live.save_state();
        assert_eq!(saved.device_status, device_status::INIT);
        assert_eq!(
            saved.acked_features, 0,
            "a reset drops the negotiated features"
        );

        let (mut fresh, _) = transport_with_line();
        fresh.restore_state(&saved).unwrap();
    }

    #[test]
    fn a_restore_refuses_another_device_its_queue_count_or_a_state_it_cannot_reach() {
        let (mut live, _) = transport_with_line();
        drive_to_driver_ok(&mut live);
        let saved = live.save_state();
        let refused = |state: PciTransportState| {
            let (mut fresh, _) = transport_with_line();
            fresh.restore_state(&state).unwrap_err()
        };

        let mut other = saved.clone();
        other.device_type += 1;
        assert!(refused(other).contains("type"), "device type");
        let mut fewer = saved.clone();
        fewer.queues.pop();
        assert!(refused(fewer).contains("queues"), "queue count");
        // FAILED is not a step of the handshake a restore replays.
        let mut failed = saved;
        failed.device_status |= device_status::FAILED;
        assert!(
            refused(failed).contains("did not take"),
            "unreachable state"
        );
    }

    #[test]
    fn a_reset_the_device_cannot_do_still_reads_back_as_done() {
        let mem =
            GuestMemoryMmap::from_ranges(&[(GuestAddress(0), TEST_GUEST_MEMORY_SIZE)]).unwrap();
        let mut transport = VirtioPciTransport::new(
            mem,
            Arc::new(Mutex::new(DummyDevice {
                acked_features: 1 << 32,
                activated: true,
                first_queue_at: None,
                queues: Vec::new(),
                queue_config: &QUEUE_CONFIG,
                shm: None,
                resettable: false,
            })),
            Some(5),
            Arc::new(DummyIntxLine::default()),
            0,
        )
        .unwrap();
        let base = enable_memory_bar(&mut transport);
        write_bar(&mut transport, base, common_cfg::DEVICE_STATUS, &[0]);
        // Its workers run on with what was negotiated: the features stay.
        assert_eq!(transport.save_state().acked_features, 1 << 32);
        let mut status = [0xff];
        read_bar(
            &mut transport,
            base + common_cfg::DEVICE_STATUS,
            &mut status,
        );
        assert_eq!(
            status,
            [0],
            "a driver polling for the reset must see it done"
        );
        // The device is still failed underneath: a new initialization cannot get it going.
        write_bar(
            &mut transport,
            base,
            common_cfg::DEVICE_STATUS,
            &[device_status::ACKNOWLEDGE as u8],
        );
        assert_ne!(transport.state.device_status & device_status::FAILED, 0);
        read_bar(
            &mut transport,
            base + common_cfg::DEVICE_STATUS,
            &mut status,
        );
        assert_eq!(status, [0], "re-initialization sees no progress");
    }

    #[test]
    fn a_driver_written_failed_is_cleared_by_a_reset() {
        let (mut transport, _) = transport_with_line();
        let base = enable_memory_bar(&mut transport);
        let ack = device_status::ACKNOWLEDGE as u8;
        write_bar(&mut transport, base, common_cfg::DEVICE_STATUS, &[ack]);
        // A probe error: the driver marks the device failed, then resets it.
        let failed = ack | device_status::FAILED as u8;
        write_bar(&mut transport, base, common_cfg::DEVICE_STATUS, &[failed]);
        write_bar(&mut transport, base, common_cfg::DEVICE_STATUS, &[0]);
        assert!(!transport.reset_unsupported);
        write_bar(&mut transport, base, common_cfg::DEVICE_STATUS, &[ack]);
        let mut status = [0];
        read_bar(
            &mut transport,
            base + common_cfg::DEVICE_STATUS,
            &mut status,
        );
        assert_eq!(status, [ack], "the device initializes again");
    }

    #[test]
    fn a_device_without_intx_has_no_interrupt_pin() {
        let mem =
            GuestMemoryMmap::from_ranges(&[(GuestAddress(0), TEST_GUEST_MEMORY_SIZE)]).unwrap();
        let transport = VirtioPciTransport::new(
            mem,
            Arc::new(Mutex::new(DummyDevice {
                acked_features: 0,
                activated: false,
                first_queue_at: None,
                queues: Vec::new(),
                queue_config: &QUEUE_CONFIG,
                shm: None,
                resettable: true,
            })),
            None,
            Arc::new(DummyIntxLine::default()),
            0,
        )
        .unwrap();
        assert_eq!(transport.config.read_u8(pci_config::INTERRUPT_PIN), Some(0));
        assert_eq!(
            transport.config.read_u8(pci_config::INTERRUPT_LINE),
            Some(0xff)
        );
    }

    #[test]
    fn a_shared_memory_region_a_bar_cannot_describe_is_refused() {
        assert!(matches!(
            transport_with_shm(64 << 30, 3 << 20),
            Err(CreatePciTransportError::UnalignedSharedMemory(..))
        ));
        assert!(matches!(
            transport_with_shm((64 << 30) + (1 << 20), 2 << 20),
            Err(CreatePciTransportError::UnalignedSharedMemory(..))
        ));
    }

    #[test]
    fn advertises_modern_virtio_identity_and_capabilities() {
        let mut transport = transport();
        let mut vendor_id = [0; WORD_SIZE];
        read_config(&mut transport, pci_config::VENDOR_ID as u16, &mut vendor_id);
        assert_eq!(u16::from_le_bytes(vendor_id), PCI_VENDOR_ID_VIRTIO);
        let mut device_id = [0; WORD_SIZE];
        read_config(&mut transport, pci_config::DEVICE_ID as u16, &mut device_id);
        assert_eq!(
            u16::from_le_bytes(device_id),
            PCI_DEVICE_ID_VIRTIO_MODERN.wrapping_add(TEST_DEVICE_TYPE as u16)
        );
        // virtio-win's INFs match `SUBSYS_11001AF4`, QEMU's subsystem IDs.
        let mut subsystem = [0; 2 * WORD_SIZE];
        read_config(
            &mut transport,
            pci_config::SUBSYSTEM_VENDOR_ID as u16,
            &mut subsystem,
        );
        assert_eq!(subsystem, [0xf4, 0x1a, 0x00, 0x11]);

        let mut pointer = transport
            .config
            .read_u8(pci_config::CAPABILITY_POINTER)
            .unwrap();
        let mut cfg_types = Vec::new();
        let mut last_id = 0;
        while pointer != 0 {
            let offset = usize::from(pointer);
            last_id = transport.config.read_u8(offset).unwrap();
            if last_id == PCI_CAPABILITY_ID_VENDOR_SPECIFIC {
                cfg_types.push(
                    transport
                        .config
                        .read_u8(offset + vendor_cap::CONFIG_TYPE)
                        .unwrap(),
                );
            }
            pointer = transport.config.read_u8(offset + vendor_cap::NEXT).unwrap();
        }
        assert_eq!(last_id, PCI_CAPABILITY_ID_MSIX, "MSI-X closes the list");
        assert_eq!(
            cfg_types,
            [
                VIRTIO_PCI_CAP_COMMON_CFG,
                VIRTIO_PCI_CAP_NOTIFY_CFG,
                VIRTIO_PCI_CAP_ISR_CFG,
                VIRTIO_PCI_CAP_DEVICE_CFG,
                VIRTIO_PCI_CAP_PCI_CFG,
            ]
        );
    }

    #[test]
    fn bar_probe_and_device_configuration_are_routed() {
        let mut transport = transport();
        write_config(
            &mut transport,
            pci_config::BAR0 as u16,
            &PCI_BAR_PROBE_VALUE.to_le_bytes(),
        );
        let mut bar = [0; DWORD_SIZE];
        read_config(&mut transport, pci_config::BAR0 as u16, &mut bar);
        let expected_probe = (!(VIRTIO_PCI_BAR0_SIZE as u32 - 1)) & PCI_BAR_ADDRESS_MASK;
        assert_eq!(u32::from_le_bytes(bar), expected_probe);

        let bar_base = enable_memory_bar(&mut transport);
        let mut config = [0; 4];
        read_bar(&mut transport, bar_base + DEVICE_CFG_OFFSET, &mut config);
        assert_eq!(config, DEVICE_CONFIG);
    }

    #[test]
    fn bar_router_follows_config_space_relocation() {
        let function: Arc<Mutex<dyn PciFunction>> = Arc::new(Mutex::new(transport()));
        let root = crate::pci::PciRoot::shared();
        root.lock()
            .unwrap()
            .insert(TEST_PCI_ADDRESS, function)
            .unwrap();
        let mut config = crate::pci::ConfigMechanism1::new(root.clone());
        let mut bars = crate::pci::BarWindow::new(root, u64::from(TEST_BAR_BASE));
        let first_bar = TEST_BAR_BASE;
        let second_bar = TEST_RELOCATED_BAR_BASE;
        let selector = TEST_PCI_ADDRESS.config_mechanism_1_selector(pci_config::BAR0 as u16);
        config.write(
            0,
            crate::pci::CONFIG_MECHANISM_1_ADDRESS_PORT_OFFSET,
            &selector.to_le_bytes(),
        );
        config.write(
            0,
            crate::pci::CONFIG_MECHANISM_1_DATA_PORT_OFFSET,
            &first_bar.to_le_bytes(),
        );

        let mut value = [0; 4];
        bars.read(0, DEVICE_CFG_OFFSET, &mut value);
        assert_eq!(value, DEVICE_CONFIG);

        config.write(
            0,
            crate::pci::CONFIG_MECHANISM_1_DATA_PORT_OFFSET,
            &second_bar.to_le_bytes(),
        );
        bars.read(0, DEVICE_CFG_OFFSET, &mut value);
        assert_eq!(value, [PCI_UNIMPLEMENTED_READ_BYTE; DWORD_SIZE]);
        bars.read(
            0,
            u64::from(second_bar - first_bar) + DEVICE_CFG_OFFSET,
            &mut value,
        );
        assert_eq!(value, DEVICE_CONFIG);
    }

    #[test]
    fn pci_cfg_capability_proxies_bar_accesses() {
        let mut transport = transport();
        let pci_cfg = transport
            .capabilities
            .iter()
            .find(|capability| capability.cfg_type == VIRTIO_PCI_CAP_PCI_CFG)
            .unwrap()
            .offset;
        write_config(
            &mut transport,
            u16::from(pci_cfg) + vendor_cap::REGION_OFFSET as u16,
            &(DEVICE_CFG_OFFSET as u32).to_le_bytes(),
        );
        write_config(
            &mut transport,
            u16::from(pci_cfg) + vendor_cap::REGION_LENGTH as u16,
            &(PCI_CFG_DATA_SIZE as u32).to_le_bytes(),
        );

        let mut config = [0; PCI_CFG_DATA_SIZE];
        read_config(
            &mut transport,
            u16::from(pci_cfg) + vendor_cap::PCI_CONFIG_DATA as u16,
            &mut config,
        );
        assert_eq!(config, DEVICE_CONFIG);
    }

    #[test]
    fn queue_notifications_and_isr_follow_pci_bar_accesses() {
        let (mut transport, intx_line) = transport_with_line();
        let bar_base = enable_memory_bar(&mut transport);
        let queue_event = transport.state.queue_evts().first().unwrap().clone();

        assert_eq!(
            PciFunction::write_bar(&mut transport, bar_base + NOTIFY_CFG_OFFSET, &[0, 0]),
            PciBarAccess::Handled
        );
        assert_eq!(queue_event.read().unwrap(), QUEUE_EVENT_SIGNAL);

        transport.device_interrupt.try_signal_used_queue().unwrap();
        transport
            .device_interrupt
            .try_signal_config_change()
            .unwrap();
        assert!(intx_line.0.load(Ordering::SeqCst));
        let mut pci_status = [0; WORD_SIZE];
        read_config(&mut transport, pci_config::STATUS as u16, &mut pci_status);
        assert_ne!(u16::from_le_bytes(pci_status) & PCI_STATUS_INTERRUPT, 0);

        let mut isr = [0; BYTE_SIZE];
        read_bar(&mut transport, bar_base + ISR_CFG_OFFSET, &mut isr);
        assert_eq!(isr, [VIRTIO_ISR_QUEUE | VIRTIO_ISR_CONFIG]);
        assert!(!intx_line.0.load(Ordering::SeqCst));

        pci_status = [0; 2];
        read_config(&mut transport, pci_config::STATUS as u16, &mut pci_status);
        assert_eq!(u16::from_le_bytes(pci_status) & PCI_STATUS_INTERRUPT, 0);
    }

    #[test]
    fn intx_disable_masks_and_replays_pending_interrupts() {
        let (mut transport, intx_line) = transport_with_line();
        let command = PCI_COMMAND_MEMORY | PCI_COMMAND_INTX_DISABLE;
        write_config(&mut transport, 4, &command.to_le_bytes());
        transport.device_interrupt.try_signal_used_queue().unwrap();
        assert!(!intx_line.0.load(Ordering::SeqCst));

        write_config(&mut transport, 4, &PCI_COMMAND_MEMORY.to_le_bytes());
        assert!(intx_line.0.load(Ordering::SeqCst));

        let bar_base = u64::from(TEST_BAR_BASE);
        write_config(
            &mut transport,
            pci_config::BAR0 as u16,
            &(bar_base as u32).to_le_bytes(),
        );
        let mut isr = [0; BYTE_SIZE];
        read_bar(&mut transport, bar_base + ISR_CFG_OFFSET, &mut isr);
        assert_eq!(isr, [VIRTIO_ISR_QUEUE]);
        assert!(!intx_line.0.load(Ordering::SeqCst));
    }

    #[test]
    fn queue_common_configuration_uses_virtio_register_widths() {
        let mut transport = transport();
        let bar_base = enable_memory_bar(&mut transport);
        let mut value = [0; WORD_SIZE];
        read_bar(
            &mut transport,
            bar_base + common_cfg::NUMBER_OF_QUEUES,
            &mut value,
        );
        assert_eq!(u16::from_le_bytes(value), 1);

        let mut wrong_width = [0; DWORD_SIZE];
        read_bar(
            &mut transport,
            bar_base + common_cfg::NUMBER_OF_QUEUES,
            &mut wrong_width,
        );
        assert_eq!(wrong_width, [PCI_UNIMPLEMENTED_READ_BYTE; DWORD_SIZE]);
    }

    #[test]
    fn queue_setup_activation_and_device_reset_use_shared_state() {
        let mut transport = transport();
        let bar_base = enable_memory_bar(&mut transport);
        let queue_event = transport.state.queue_evts().first().unwrap().clone();
        let mut queue_size = [0; WORD_SIZE];
        read_bar(
            &mut transport,
            bar_base + common_cfg::QUEUE_SIZE,
            &mut queue_size,
        );
        assert_eq!(u16::from_le_bytes(queue_size), TEST_QUEUE_SIZE);

        write_bar(
            &mut transport,
            bar_base,
            common_cfg::DEVICE_STATUS,
            &[device_status::ACKNOWLEDGE as u8],
        );
        write_bar(
            &mut transport,
            bar_base,
            common_cfg::DEVICE_STATUS,
            &[(device_status::ACKNOWLEDGE | device_status::DRIVER) as u8],
        );
        write_bar(
            &mut transport,
            bar_base,
            common_cfg::DEVICE_STATUS,
            &[
                (device_status::ACKNOWLEDGE | device_status::DRIVER | device_status::FEATURES_OK)
                    as u8,
            ],
        );
        write_bar(
            &mut transport,
            bar_base,
            common_cfg::QUEUE_SELECT,
            &0u16.to_le_bytes(),
        );
        write_bar(
            &mut transport,
            bar_base,
            common_cfg::QUEUE_SIZE,
            &TEST_SELECTED_QUEUE_SIZE.to_le_bytes(),
        );
        read_bar(
            &mut transport,
            bar_base + common_cfg::QUEUE_SIZE,
            &mut queue_size,
        );
        assert_eq!(u16::from_le_bytes(queue_size), TEST_SELECTED_QUEUE_SIZE);
        write_bar(
            &mut transport,
            bar_base,
            common_cfg::QUEUE_DESCRIPTOR,
            &TEST_DESCRIPTOR_ADDRESS.to_le_bytes(),
        );
        write_bar(
            &mut transport,
            bar_base,
            common_cfg::QUEUE_DRIVER,
            &TEST_DRIVER_ADDRESS.to_le_bytes(),
        );
        write_bar(
            &mut transport,
            bar_base,
            common_cfg::QUEUE_DEVICE,
            &TEST_DEVICE_ADDRESS.to_le_bytes(),
        );
        write_bar(
            &mut transport,
            bar_base,
            common_cfg::QUEUE_ENABLE,
            &VIRTIO_QUEUE_READY.to_le_bytes(),
        );
        write_bar(
            &mut transport,
            bar_base,
            common_cfg::DEVICE_STATUS,
            &[(device_status::ACKNOWLEDGE
                | device_status::DRIVER
                | device_status::FEATURES_OK
                | device_status::DRIVER_OK) as u8],
        );

        assert!(transport.state.locked_device().is_activated());
        assert!(queue_event.read().is_err());
        read_bar(
            &mut transport,
            bar_base + common_cfg::QUEUE_SIZE,
            &mut queue_size,
        );
        assert_eq!(u16::from_le_bytes(queue_size), TEST_SELECTED_QUEUE_SIZE);
        let mut queue_enable = [0; WORD_SIZE];
        read_bar(
            &mut transport,
            bar_base + common_cfg::QUEUE_ENABLE,
            &mut queue_enable,
        );
        assert_eq!(u16::from_le_bytes(queue_enable), VIRTIO_QUEUE_READY);

        write_bar(
            &mut transport,
            bar_base,
            common_cfg::DEVICE_STATUS,
            &[device_status::INIT as u8],
        );
        assert_eq!(transport.state.device_status, device_status::INIT);
        assert!(!transport.state.locked_device().is_activated());
        assert!(transport.state.queues.is_some());
        read_bar(
            &mut transport,
            bar_base + common_cfg::QUEUE_SIZE,
            &mut queue_size,
        );
        assert_eq!(u16::from_le_bytes(queue_size), TEST_QUEUE_SIZE);
        read_bar(
            &mut transport,
            bar_base + common_cfg::QUEUE_ENABLE,
            &mut queue_enable,
        );
        assert_eq!(u16::from_le_bytes(queue_enable), 0);
    }

    #[test]
    fn a_device_with_a_ring_outside_guest_memory_is_not_activated() {
        use device_status::{ACKNOWLEDGE, DRIVER, DRIVER_OK, FAILED, FEATURES_OK};

        let mut transport = transport();
        let bar = enable_memory_bar(&mut transport);
        let set_up = |transport: &mut VirtioPciTransport, avail_ring: Option<u64>| {
            let mut status = 0;
            for step in [ACKNOWLEDGE, DRIVER, FEATURES_OK, DRIVER_OK] {
                if step == DRIVER_OK {
                    enable_queue(transport, bar, 0);
                    if let Some(address) = avail_ring {
                        transport.state.with_queue_mut(0, |queue| {
                            queue.avail_ring = GuestAddress(address);
                        });
                    }
                }
                status |= step;
                write_bar(transport, bar, common_cfg::DEVICE_STATUS, &[status as u8]);
            }
        };

        set_up(&mut transport, Some(TEST_GUEST_MEMORY_SIZE as u64));
        assert!(!transport.state.locked_device().is_activated());
        assert_ne!(transport.state.device_status & FAILED, 0);

        // The driver can reset it and start over.
        write_bar(&mut transport, bar, common_cfg::DEVICE_STATUS, &[0]);
        assert_eq!(transport.state.device_status, device_status::INIT);
        set_up(&mut transport, None);
        assert!(transport.state.locked_device().is_activated());
        assert_eq!(transport.state.device_status & FAILED, 0);
    }

    #[test]
    fn a_queue_left_disabled_is_empty_wherever_its_rings_are() {
        use device_status::{ACKNOWLEDGE, DRIVER, DRIVER_OK, FEATURES_OK};

        let mut transport = transport_with_queue_config(&MULTI_QUEUE_CONFIG).0;
        let bar = enable_memory_bar(&mut transport);
        let mut status = 0;
        for step in [ACKNOWLEDGE, DRIVER, FEATURES_OK, DRIVER_OK] {
            if step == DRIVER_OK {
                enable_queue(&mut transport, bar, 0);
                transport.state.with_queue_mut(1, |queue| {
                    queue.size = TEST_SELECTED_QUEUE_SIZE;
                    queue.avail_ring = GuestAddress(TEST_GUEST_MEMORY_SIZE as u64);
                });
            }
            status |= step;
            write_bar(
                &mut transport,
                bar,
                common_cfg::DEVICE_STATUS,
                &[status as u8],
            );
        }
        let device = transport.state.device();
        let mut device = device.lock().unwrap();
        assert!(device.is_activated());
        let device = (*device)
            .as_mut_any()
            .downcast_mut::<DummyDevice>()
            .unwrap();
        let mem = transport.state.mem.clone();
        let [enabled, disabled] = &mut device.queues[..] else {
            panic!("two queues");
        };
        enabled.queue.add_used(&mem, 0, 0).unwrap();
        assert!(disabled.queue.is_empty(&mem));
        assert!(disabled.queue.pop(&mem).is_none());
        assert!(disabled.queue.add_used(&mem, 0, 0).is_err());
        assert!(!disabled.queue.enable_notification(&mem).unwrap());
    }

    #[test]
    fn a_queue_enabled_without_a_size_write_keeps_the_maximum_size() {
        let mut transport = transport();
        let bar_base = enable_memory_bar(&mut transport);
        for status in [
            device_status::ACKNOWLEDGE,
            device_status::ACKNOWLEDGE | device_status::DRIVER,
            device_status::ACKNOWLEDGE | device_status::DRIVER | device_status::FEATURES_OK,
        ] {
            write_bar(
                &mut transport,
                bar_base,
                common_cfg::DEVICE_STATUS,
                &[status as u8],
            );
        }
        write_bar(
            &mut transport,
            bar_base,
            common_cfg::QUEUE_ENABLE,
            &VIRTIO_QUEUE_READY.to_le_bytes(),
        );

        assert_eq!(
            transport
                .state
                .with_queue(0, 0, |queue| queue.actual_size()),
            TEST_QUEUE_SIZE
        );
    }

    #[test]
    fn bus_master_enable_gates_pci_queue_activation_and_notifications() {
        let (mut transport, _) = transport_with_queue_config(&MULTI_QUEUE_CONFIG);
        let bar_base = u64::from(TEST_BAR_BASE);
        write_config(
            &mut transport,
            pci_config::COMMAND as u16,
            &PCI_COMMAND_MEMORY.to_le_bytes(),
        );
        write_config(
            &mut transport,
            pci_config::BAR0 as u16,
            &(bar_base as u32).to_le_bytes(),
        );
        let queue_events = transport.state.queue_evts().to_vec();

        write_bar(
            &mut transport,
            bar_base,
            common_cfg::DEVICE_STATUS,
            &[device_status::ACKNOWLEDGE as u8],
        );
        write_bar(
            &mut transport,
            bar_base,
            common_cfg::DEVICE_STATUS,
            &[(device_status::ACKNOWLEDGE | device_status::DRIVER) as u8],
        );
        write_bar(
            &mut transport,
            bar_base,
            common_cfg::DEVICE_STATUS,
            &[
                (device_status::ACKNOWLEDGE | device_status::DRIVER | device_status::FEATURES_OK)
                    as u8,
            ],
        );
        enable_queue(&mut transport, bar_base, 0);
        enable_queue(&mut transport, bar_base, 1);
        write_bar(
            &mut transport,
            bar_base,
            common_cfg::DEVICE_STATUS,
            &[(device_status::ACKNOWLEDGE
                | device_status::DRIVER
                | device_status::FEATURES_OK
                | device_status::DRIVER_OK) as u8],
        );
        assert!(!transport.state.locked_device().is_activated());

        write_bar(
            &mut transport,
            bar_base,
            NOTIFY_CFG_OFFSET + u64::from(NOTIFY_OFF_MULTIPLIER),
            &0u16.to_le_bytes(),
        );
        assert!(queue_events[0].read().is_err());
        assert!(queue_events[1].read().is_err());

        write_config(
            &mut transport,
            pci_config::COMMAND as u16,
            &(PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER).to_le_bytes(),
        );
        assert!(transport.state.locked_device().is_activated());
        assert!(queue_events[0].read().is_err());
        assert_eq!(queue_events[1].read().unwrap(), QUEUE_EVENT_SIGNAL);

        write_config(
            &mut transport,
            pci_config::COMMAND as u16,
            &PCI_COMMAND_MEMORY.to_le_bytes(),
        );

        write_bar(
            &mut transport,
            bar_base,
            NOTIFY_CFG_OFFSET,
            &0u16.to_le_bytes(),
        );
        assert!(queue_events[0].read().is_err());
        assert!(queue_events[1].read().is_err());

        write_config(
            &mut transport,
            pci_config::COMMAND as u16,
            &(PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER).to_le_bytes(),
        );
        // The device is live: every ready queue is woken once, queue 0's held notification
        // among them.
        assert_eq!(queue_events[0].read().unwrap(), QUEUE_EVENT_SIGNAL);
        assert_eq!(queue_events[1].read().unwrap(), QUEUE_EVENT_SIGNAL);
    }

    /// A kick that reached a queue's eventfd through KVM's ioeventfd while bus mastering was
    /// off — the transport never saw it, so held nothing — is still served once mastering is
    /// back: the worker that read it then popped nothing, so the queue must be woken again.
    #[test]
    fn bus_master_reenable_wakes_queues_whose_kick_bypassed_the_transport() {
        let (mut transport, _) = transport_with_queue_config(&MULTI_QUEUE_CONFIG);
        let bar_base = enable_memory_bar(&mut transport);
        let queue_events = transport.state.queue_evts().to_vec();
        for status in [
            device_status::ACKNOWLEDGE,
            device_status::ACKNOWLEDGE | device_status::DRIVER,
            device_status::ACKNOWLEDGE | device_status::DRIVER | device_status::FEATURES_OK,
        ] {
            write_bar(
                &mut transport,
                bar_base,
                common_cfg::DEVICE_STATUS,
                &[status as u8],
            );
        }
        // Queue 1 only: queue 0 stays as the driver left it, never enabled.
        enable_queue(&mut transport, bar_base, 1);
        write_bar(
            &mut transport,
            bar_base,
            common_cfg::DEVICE_STATUS,
            &[(device_status::ACKNOWLEDGE
                | device_status::DRIVER
                | device_status::FEATURES_OK
                | device_status::DRIVER_OK) as u8],
        );
        assert!(transport.state.locked_device().is_activated());

        write_config(
            &mut transport,
            pci_config::COMMAND as u16,
            &PCI_COMMAND_MEMORY.to_le_bytes(),
        );
        // The ioeventfd path: the eventfd is written behind the transport's back, and the
        // worker consumes it while its queue's gate is closed.
        queue_events[1].write(QUEUE_EVENT_SIGNAL).unwrap();
        assert_eq!(queue_events[1].read().unwrap(), QUEUE_EVENT_SIGNAL);
        // A notification the transport holds for the queue that was never enabled is dropped.
        write_bar(
            &mut transport,
            bar_base,
            NOTIFY_CFG_OFFSET,
            &0u16.to_le_bytes(),
        );

        write_config(
            &mut transport,
            pci_config::COMMAND as u16,
            &(PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER).to_le_bytes(),
        );
        assert_eq!(queue_events[1].read().unwrap(), QUEUE_EVENT_SIGNAL);
        // A queue the driver never enabled has no rings to pop from.
        assert!(queue_events[0].read().is_err());
    }

    /// A device that refused its reset keeps the old driver's rings: bus mastering coming back
    /// (the next kernel after a kexec) must not wake its workers on them.
    #[test]
    fn bus_master_reenable_leaves_a_device_that_refused_its_reset_alone() {
        let mem =
            GuestMemoryMmap::from_ranges(&[(GuestAddress(0), TEST_GUEST_MEMORY_SIZE)]).unwrap();
        let mut transport = VirtioPciTransport::new(
            mem,
            Arc::new(Mutex::new(DummyDevice {
                acked_features: 0,
                activated: false,
                first_queue_at: None,
                queues: Vec::new(),
                queue_config: &MULTI_QUEUE_CONFIG,
                shm: None,
                resettable: false,
            })),
            Some(5),
            Arc::new(DummyIntxLine::default()),
            0,
        )
        .unwrap();
        let bar_base = enable_memory_bar(&mut transport);
        let queue_events = transport.state.queue_evts().to_vec();
        for status in [
            device_status::ACKNOWLEDGE,
            device_status::ACKNOWLEDGE | device_status::DRIVER,
            device_status::ACKNOWLEDGE | device_status::DRIVER | device_status::FEATURES_OK,
        ] {
            write_bar(
                &mut transport,
                bar_base,
                common_cfg::DEVICE_STATUS,
                &[status as u8],
            );
        }
        enable_queue(&mut transport, bar_base, 0);
        enable_queue(&mut transport, bar_base, 1);
        write_bar(
            &mut transport,
            bar_base,
            common_cfg::DEVICE_STATUS,
            &[(device_status::ACKNOWLEDGE
                | device_status::DRIVER
                | device_status::FEATURES_OK
                | device_status::DRIVER_OK) as u8],
        );
        assert!(transport.state.locked_device().is_activated());
        write_bar(&mut transport, bar_base, common_cfg::DEVICE_STATUS, &[0]);
        assert!(transport.reset_unsupported);
        // Drain what the activation signalled.
        for event in &queue_events {
            let _ = event.read();
        }

        write_config(
            &mut transport,
            pci_config::COMMAND as u16,
            &PCI_COMMAND_MEMORY.to_le_bytes(),
        );
        write_config(
            &mut transport,
            pci_config::COMMAND as u16,
            &(PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER).to_le_bytes(),
        );
        for event in &queue_events {
            assert!(event.read().is_err());
        }
    }
}
