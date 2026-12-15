// Copyright 2026 The virtkit Authors.
// SPDX-License-Identifier: Apache-2.0

//! The xHCI host controller (xHCI 1.0 register and data-structure layout): one interrupter,
//! a single-segment event ring, 32-byte contexts, and [`USB2_PORTS`] USB 2 root ports followed
//! by [`USB3_PORTS`] USB 3 ones, each carrying at most one [`UsbDevice`].
//!
//! Transfers are asynchronous: a doorbell write walks the endpoint's transfer ring and hands
//! each transfer descriptor (TD) to the device; its completion, delivered later through
//! [`Xhci::device_event`], copies the data into guest memory and posts the transfer events.
//! Several TDs of a bulk or interrupt endpoint are in flight at once, and complete in ring
//! order.

use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend, GuestMemoryMmap};

use super::{Completion, DeviceEvent, Speed, Transfer, TransferKind, TransferStatus, UsbDevice};

pub const USB2_PORTS: usize = 4;
pub const USB3_PORTS: usize = 4;
const PORTS: usize = USB2_PORTS + USB3_PORTS;
/// One slot per root port: there are no hubs to put more devices behind.
const MAX_SLOTS: usize = PORTS;

/// The registers' span in the function's BAR.
pub const XHCI_MMIO_SIZE: u64 = 0x3000;
const CAP_LENGTH: u64 = 0x40;
const EXT_CAPS: u64 = 0x20;
const OP_BASE: u64 = CAP_LENGTH;
const PORT_BASE: u64 = OP_BASE + 0x400;
const PORT_REG_SIZE: u64 = 0x10;
const RT_BASE: u64 = 0x1000;
const DB_BASE: u64 = 0x2000;

const USBCMD_RS: u32 = 1 << 0;
const USBCMD_HCRST: u32 = 1 << 1;
const USBCMD_INTE: u32 = 1 << 2;
const USBCMD_HSEE: u32 = 1 << 3;
const USBCMD_WRITABLE: u32 = USBCMD_RS | USBCMD_INTE | USBCMD_HSEE | (1 << 10);
const USBSTS_HCH: u32 = 1 << 0;
const USBSTS_HSE: u32 = 1 << 2;
const USBSTS_EINT: u32 = 1 << 3;
const USBSTS_PCD: u32 = 1 << 4;
const USBSTS_W1C: u32 = USBSTS_HSE | USBSTS_EINT | USBSTS_PCD | (1 << 10);
const CRCR_RCS: u32 = 1 << 0;
const CRCR_CS: u32 = 1 << 1;
const CRCR_CA: u32 = 1 << 2;
const CRCR_CRR: u32 = 1 << 3;
const IMAN_IP: u32 = 1 << 0;
const IMAN_IE: u32 = 1 << 1;
const ERDP_EHB: u64 = 1 << 3;

const PORTSC_CCS: u32 = 1 << 0;
const PORTSC_PED: u32 = 1 << 1;
const PORTSC_PR: u32 = 1 << 4;
const PORTSC_PLS_SHIFT: u32 = 5;
const PORTSC_PLS_MASK: u32 = 0xf << PORTSC_PLS_SHIFT;
const PORTSC_PP: u32 = 1 << 9;
const PORTSC_SPEED_SHIFT: u32 = 10;
const PORTSC_PIC: u32 = 3 << 14;
const PORTSC_LWS: u32 = 1 << 16;
const PORTSC_CSC: u32 = 1 << 17;
const PORTSC_PEC: u32 = 1 << 18;
const PORTSC_WRC: u32 = 1 << 19;
const PORTSC_PRC: u32 = 1 << 21;
const PORTSC_PLC: u32 = 1 << 22;
const PORTSC_CHANGES: u32 = 0x7f << 17;
const PORTSC_WAKE: u32 = 7 << 25;
const PORTSC_WPR: u32 = 1 << 31;
const PLS_U0: u32 = 0;
const PLS_U3: u32 = 3;
const PLS_DISABLED: u32 = 4;
const PLS_RX_DETECT: u32 = 5;
const PLS_POLLING: u32 = 7;

const TRB_CYCLE: u32 = 1 << 0;
const TRB_TOGGLE_CYCLE: u32 = 1 << 1;
const TRB_ISP: u32 = 1 << 2;
const TRB_CHAIN: u32 = 1 << 4;
const TRB_IOC: u32 = 1 << 5;
const TRB_IDT: u32 = 1 << 6;
const TRB_EVENT_DATA: u32 = 1 << 2;
const TRB_BSR: u32 = 1 << 9;
const TRB_DECONFIGURE: u32 = 1 << 9;
const TRB_SIZE: u64 = 16;

const TR_NORMAL: u32 = 1;
const TR_SETUP: u32 = 2;
const TR_DATA: u32 = 3;
const TR_STATUS: u32 = 4;
const TR_ISOCH: u32 = 5;
const TR_LINK: u32 = 6;
const TR_EVENT_DATA: u32 = 7;
const TR_NOOP: u32 = 8;
const CR_ENABLE_SLOT: u32 = 9;
const CR_DISABLE_SLOT: u32 = 10;
const CR_ADDRESS_DEVICE: u32 = 11;
const CR_CONFIGURE_ENDPOINT: u32 = 12;
const CR_EVALUATE_CONTEXT: u32 = 13;
const CR_RESET_ENDPOINT: u32 = 14;
const CR_STOP_ENDPOINT: u32 = 15;
const CR_SET_TR_DEQUEUE: u32 = 16;
const CR_RESET_DEVICE: u32 = 17;
const CR_NOOP: u32 = 23;
const ER_TRANSFER: u32 = 32;
const ER_COMMAND_COMPLETE: u32 = 33;
const ER_PORT_STATUS_CHANGE: u32 = 34;

const CC_SUCCESS: u32 = 1;
const CC_BABBLE: u32 = 3;
const CC_USB_TRANSACTION_ERROR: u32 = 4;
const CC_TRB_ERROR: u32 = 5;
const CC_STALL: u32 = 6;
const CC_NO_SLOTS: u32 = 9;
const CC_SLOT_NOT_ENABLED: u32 = 11;
const CC_EP_NOT_ENABLED: u32 = 12;
const CC_SHORT_PACKET: u32 = 13;
const CC_PARAMETER_ERROR: u32 = 17;
const CC_CONTEXT_STATE_ERROR: u32 = 19;
const CC_COMMAND_RING_STOPPED: u32 = 24;
const CC_COMMAND_ABORTED: u32 = 25;

const CTX_SIZE: u64 = 32;
/// A device context: the slot context and 31 endpoint contexts.
const DEVICE_CTX_SIZE: u64 = 32 * CTX_SIZE;
const SLOT_STATE_SHIFT: u32 = 27;
const SLOT_ENABLED: u32 = 0;
const SLOT_DEFAULT: u32 = 1;
const SLOT_ADDRESSED: u32 = 2;
const SLOT_CONFIGURED: u32 = 3;
const EP_STATE_MASK: u32 = 7;
const EP_TYPE_SHIFT: u32 = 3;
const EP_TYPE_MASK: u32 = 7 << EP_TYPE_SHIFT;
const EP_TYPE_CONTROL: u32 = 4;

/// Bounds on what one TD may ask of the VMM: its TRBs, the links followed to reach the
/// next TRB, and its bytes.
const MAX_TD_TRBS: usize = 512;
const MAX_LINK_HOPS: usize = 16;
const MAX_TD_BYTES: usize = 8 << 20;
/// TDs of one bulk or interrupt endpoint in flight at once. Control transfers run one at a
/// time.
///
/// TDs complete on the host in any order but are reported in ring order. When the head TD
/// halts the endpoint, or a Stop Endpoint cancels it before it moved anything, the ring
/// rewinds to it: the TDs behind it that had already completed on the host are discarded
/// and run again on restart. Their IN data is lost and their OUT data sent twice. A halted
/// host endpoint fails what follows the failed transfer, so in practice only a stop meets
/// this.
const PIPELINE_DEPTH: usize = 8;
/// Bytes the devices may hold for transfers at once, all endpoints together. Past it TDs
/// wait on their ring for completions to free some.
const MAX_INFLIGHT_BYTES: usize = 64 << 20;
/// TDs, and commands, one doorbell or completion may take off a ring. A ring that links
/// back on itself is walked this far, then left until the next doorbell or completion.
const RING_BUDGET: usize = 256;
/// Held events past which no new TD or command is taken, as hardware stops on a full
/// event ring; reading the ring resumes the work.
const EVENT_HIGH_WATER: usize = 1024;
/// Events held while the guest's event ring is full or the controller is stopped. Only the
/// completions of TDs already in flight go past [`EVENT_HIGH_WATER`]; one more than this
/// is a host system error, which halts the controller.
const MAX_PENDING_EVENTS: usize = 4096;

/// Interrupter 0's line to the guest.
pub trait XhciInterrupt: Send {
    /// Deliver the interrupt. True when it went out as a message (MSI-X), which leaves
    /// nothing asserted; false for a level the controller must [`lower`](Self::lower).
    fn raise(&mut self) -> bool;
    fn lower(&mut self);
}

#[derive(Clone, Copy, Debug, Default)]
struct Trb {
    param: u64,
    status: u32,
    control: u32,
}

impl Trb {
    fn kind(&self) -> u32 {
        (self.control >> 10) & 0x3f
    }

    fn cycle(&self) -> bool {
        self.control & TRB_CYCLE != 0
    }

    fn len(&self) -> usize {
        (self.status & 0x1_ffff) as usize
    }

    fn carries_data(&self) -> bool {
        matches!(self.kind(), TR_NORMAL | TR_DATA | TR_ISOCH)
    }
}

/// A position on a command or transfer ring, and the cycle bit a TRB there must have to
/// belong to the controller.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Cursor {
    addr: u64,
    cycle: bool,
}

enum Fetched {
    Trb(u64, Trb),
    /// The ring holds nothing more for the controller yet.
    Empty,
    /// The ring leads outside guest memory or through too many links.
    Bad,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EpKind {
    Control,
    Bulk,
    Interrupt,
    Isoch,
}

impl EpKind {
    /// The kind of endpoint `dci` an endpoint context's type asks for. Endpoint 0 is the
    /// default control endpoint whatever it says; no other may be a control endpoint.
    fn of(dci: u8, ctx: &[u32; 5]) -> Option<Self> {
        if dci == 1 {
            return Some(Self::Control);
        }
        match (ctx[1] & EP_TYPE_MASK) >> EP_TYPE_SHIFT {
            1 | 5 => Some(Self::Isoch),
            2 | 6 => Some(Self::Bulk),
            3 | 7 => Some(Self::Interrupt),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EpState {
    Running = 1,
    Halted = 2,
    Stopped = 3,
    Error = 4,
}

/// A transfer descriptor taken off a ring, in flight or finished but behind one that is not.
struct Td {
    /// The device's name for it; 0 for a TD that never reached the device.
    id: u64,
    start: Cursor,
    end: Cursor,
    trbs: Vec<(u64, Trb)>,
    /// What its data TRBs ask to move.
    bytes: usize,
    result: Option<(TransferStatus, usize, Vec<u8>)>,
    /// The TRB that makes it unrunnable: misplaced, or with a buffer outside guest memory.
    /// It ends in a TRB error once the TDs before it are done.
    error_at: Option<u64>,
}

struct Endpoint {
    kind: EpKind,
    address: u8,
    state: EpState,
    /// Where the next TD is read. With TDs in flight the endpoint's dequeue pointer, as the
    /// guest understands it, is the first one's start.
    ring: Cursor,
    queue: VecDeque<Td>,
    /// A Stop Endpoint command waits for the TDs in flight to come back.
    stopping: bool,
}

impl Endpoint {
    fn depth(&self) -> usize {
        match self.kind {
            EpKind::Control => 1,
            _ => PIPELINE_DEPTH,
        }
    }
}

struct Slot {
    /// Index into `ports`, set by Address Device.
    port: Option<usize>,
    /// The output device context.
    ctx: u64,
    /// The slot state, as the slot context shows it.
    state: u32,
    /// By device context index; 0 is unused.
    eps: [Option<Endpoint>; 32],
}

#[derive(Clone, Copy, PartialEq)]
enum PortReset {
    Idle,
    Pending,
    // HCRST cleared PR. Wait for the old completion before issuing a new reset.
    Draining,
}

struct Port {
    usb3: bool,
    portsc: u32,
    device: Option<Box<dyn UsbDevice>>,
    reset: PortReset,
    /// The reset under way is a warm one (WPR).
    warm: bool,
}

/// The command completion a Stop Endpoint owes once its endpoint has drained.
struct StopWait {
    slot: u8,
    dci: u8,
    command: u64,
}

/// A transfer a device owes a completion for.
struct InFlight {
    port: usize,
    bytes: usize,
    /// Its slot and endpoint. `None` once forgotten: its completion only frees its bytes.
    owner: Option<(u8, u8)>,
}

pub struct Xhci {
    mem: GuestMemoryMmap,
    irq: Box<dyn XhciInterrupt>,
    started: Instant,
    /// The function may master the bus: without it guest memory is not touched.
    bus_master: bool,

    usbcmd: u32,
    usbsts: u32,
    dnctrl: u32,
    dcbaap: u64,
    config: u32,
    cmd_ring: Cursor,
    cmd_running: bool,
    cmd_wait: Option<StopWait>,

    iman: u32,
    imod: u32,
    erstsz: u32,
    erstba: u64,
    erdp: u64,
    er_base: u64,
    er_size: u64,
    er_index: u64,
    er_cycle: bool,
    pending_events: VecDeque<Trb>,

    ports: Vec<Port>,
    slots: Vec<Option<Slot>>,
    transfers: HashMap<u64, InFlight>,
    next_transfer: u64,
    /// The bytes of `transfers`, against `max_inflight`.
    inflight_bytes: usize,
    max_inflight: usize,
    /// Work waits for in-flight bytes or event ring room.
    starved: bool,
}

impl Xhci {
    /// A controller that may not master the bus until [`set_bus_master`](Self::set_bus_master)
    /// allows it.
    pub fn new(mem: GuestMemoryMmap, irq: Box<dyn XhciInterrupt>) -> Self {
        let ports = (0..PORTS)
            .map(|i| Port {
                usb3: i >= USB2_PORTS,
                portsc: PORTSC_PP | (PLS_RX_DETECT << PORTSC_PLS_SHIFT),
                device: None,
                reset: PortReset::Idle,
                warm: false,
            })
            .collect();
        Self {
            mem,
            irq,
            started: Instant::now(),
            bus_master: false,
            usbcmd: 0,
            usbsts: USBSTS_HCH,
            dnctrl: 0,
            dcbaap: 0,
            config: 0,
            cmd_ring: Cursor::default(),
            cmd_running: false,
            cmd_wait: None,
            iman: 0,
            imod: 0,
            erstsz: 0,
            erstba: 0,
            erdp: 0,
            er_base: 0,
            er_size: 0,
            er_index: 0,
            er_cycle: true,
            pending_events: VecDeque::new(),
            ports,
            slots: (0..MAX_SLOTS).map(|_| None).collect(),
            transfers: HashMap::new(),
            next_transfer: 1,
            inflight_bytes: 0,
            max_inflight: MAX_INFLIGHT_BYTES,
            starved: false,
        }
    }

    /// Plug `device` into a free root port of its speed and return the port's index, which
    /// names the device in [`device_event`](Self::device_event). `None`: no port is free.
    /// The device must have been started.
    pub fn attach(&mut self, device: Box<dyn UsbDevice>) -> Option<usize> {
        let index = self.free_port(device.speed())?;
        self.ports.get_mut(index)?.device = Some(device);
        let portsc = self.connected_portsc(index);
        self.ports[index].portsc = portsc;
        if self.running() {
            self.port_event(index);
        }
        Some(index)
    }

    #[cfg(test)]
    pub(super) fn memory(&self) -> &GuestMemoryMmap {
        &self.mem
    }

    /// The root port [`attach`](Self::attach) would give a device of `speed`.
    pub fn free_port(&self, speed: Speed) -> Option<usize> {
        let usb3 = speed == Speed::Super;
        self.ports
            .iter()
            .position(|p| p.usb3 == usb3 && p.device.is_none())
    }

    /// PORTSC of a port as its device's connection leaves it: a USB 2 port waits for a
    /// reset to enable it, a USB 3 port trains to U0 by itself.
    fn connected_portsc(&self, index: usize) -> u32 {
        let port = &self.ports[index];
        let Some(device) = &port.device else {
            return PORTSC_PP | (PLS_RX_DETECT << PORTSC_PLS_SHIFT);
        };
        let speed = match device.speed() {
            Speed::Full => 1,
            Speed::Low => 2,
            Speed::High => 3,
            Speed::Super => 4,
        };
        let state = if port.usb3 {
            PORTSC_PED | (PLS_U0 << PORTSC_PLS_SHIFT)
        } else {
            PLS_POLLING << PORTSC_PLS_SHIFT
        };
        PORTSC_PP | PORTSC_CCS | PORTSC_CSC | (speed << PORTSC_SPEED_SHIFT) | state
    }

    // ---- guest memory -------------------------------------------------------------------

    /// Bus Master Enable in the function's command register.
    pub fn set_bus_master(&mut self, enabled: bool) {
        if self.bus_master == enabled {
            return;
        }
        self.bus_master = enabled;
        if enabled {
            // ERSTBA may have been programmed while DMA was disabled.
            if self.er_size == 0 && self.erstsz != 0 {
                self.reset_event_ring();
            }
            self.flush_events();
            self.resume();
        }
    }

    /// Guest memory, while the controller may master the bus.
    fn dma(&self) -> Option<&GuestMemoryMmap> {
        self.bus_master.then_some(&self.mem)
    }

    fn read_trb(&self, addr: u64) -> Option<Trb> {
        let mut raw = [0u8; TRB_SIZE as usize];
        self.dma()?.read_slice(&mut raw, GuestAddress(addr)).ok()?;
        let (param, rest) = raw.split_first_chunk::<8>()?;
        let (status, rest) = rest.split_first_chunk::<4>()?;
        let (control, _) = rest.split_first_chunk::<4>()?;
        Some(Trb {
            param: u64::from_le_bytes(*param),
            status: u32::from_le_bytes(*status),
            control: u32::from_le_bytes(*control),
        })
    }

    fn read_words<const N: usize>(&self, addr: u64) -> Option<[u32; N]> {
        let mem = self.dma()?;
        let mut words = [0u32; N];
        for (i, word) in words.iter_mut().enumerate() {
            let at = addr.checked_add(4 * i as u64)?;
            *word = mem.read_obj(GuestAddress(at)).ok()?;
        }
        Some(words)
    }

    fn write_words(&self, addr: u64, words: &[u32]) {
        for (i, word) in words.iter().enumerate() {
            let written = self
                .dma()
                .zip(addr.checked_add(4 * i as u64))
                .and_then(|(mem, at)| mem.write_obj(*word, GuestAddress(at)).ok());
            if written.is_none() {
                warn!("xhci: context at {addr:#x} is outside guest memory");
                return;
            }
        }
    }

    /// Whether the `len` bytes at `addr` are guest memory the controller may reach.
    fn reachable(&self, addr: u64, len: usize) -> bool {
        self.dma()
            .is_some_and(|mem| GuestMemoryBackend::check_range(mem, GuestAddress(addr), len))
    }

    /// The TRB at `cursor` if it is the controller's, following links; `cursor` moves past
    /// what was read.
    fn next_trb(&self, cursor: &mut Cursor) -> Fetched {
        for _ in 0..MAX_LINK_HOPS {
            let Some(trb) = self.read_trb(cursor.addr) else {
                return Fetched::Bad;
            };
            if trb.cycle() != cursor.cycle {
                return Fetched::Empty;
            }
            if trb.kind() != TR_LINK {
                let addr = cursor.addr;
                // The TRB was read, so the next one's address is at most the end of memory.
                cursor.addr = cursor.addr.wrapping_add(TRB_SIZE);
                return Fetched::Trb(addr, trb);
            }
            cursor.addr = trb.param & !0xf;
            if trb.control & TRB_TOGGLE_CYCLE != 0 {
                cursor.cycle = !cursor.cycle;
            }
        }
        Fetched::Bad
    }

    // ---- events and the interrupter -----------------------------------------------------

    fn event(&mut self, kind: u32, param: u64, status: u32, control: u32) {
        if self.pending_events.len() >= MAX_PENDING_EVENTS {
            self.system_error();
            return;
        }
        self.pending_events.push_back(Trb {
            param,
            status,
            control: control | (kind << 10),
        });
        self.flush_events();
    }

    /// An event would be lost: the guest has not read its event ring for too long. HSE, and
    /// the controller halts, as it does on a failed bus access.
    fn system_error(&mut self) {
        warn!("xhci: the guest does not read its event ring: halting the controller");
        self.pending_events.clear();
        self.usbsts |= USBSTS_HSE | USBSTS_HCH;
        self.usbcmd &= !USBCMD_RS;
        self.cmd_running = false;
        if self.usbcmd & USBCMD_HSEE != 0 {
            self.iman |= IMAN_IP;
            self.deliver();
        }
    }

    fn running(&self) -> bool {
        self.usbcmd & USBCMD_RS != 0
    }

    /// The index of the guest's dequeue pointer in the event ring segment, if it is in it.
    fn er_dequeue_index(&self) -> Option<u64> {
        let offset = (self.erdp & !0xf).checked_sub(self.er_base)?;
        let index = offset / TRB_SIZE;
        (index < self.er_size).then_some(index)
    }

    /// Move held events into the event ring while it has room: one entry stays free, so a
    /// full ring is never mistaken for an empty one. With the dequeue pointer outside the
    /// segment, as between the writes of its two halves, the room is unknown: events wait.
    fn flush_events(&mut self) {
        if !self.running() || self.dma().is_none() || self.er_size == 0 {
            return;
        }
        let Some(dequeue) = self.er_dequeue_index() else {
            return;
        };
        while let Some(event) = self.pending_events.front() {
            let next = (self.er_index + 1) % self.er_size;
            if next == dequeue {
                break;
            }
            let mut raw = [0u8; TRB_SIZE as usize];
            raw[0..8].copy_from_slice(&event.param.to_le_bytes());
            raw[8..12].copy_from_slice(&event.status.to_le_bytes());
            let control = (event.control & !TRB_CYCLE) | u32::from(self.er_cycle);
            raw[12..16].copy_from_slice(&control.to_le_bytes());
            let addr = self.er_base.checked_add(self.er_index * TRB_SIZE);
            let written = self
                .dma()
                .zip(addr)
                .and_then(|(mem, at)| mem.write_slice(&raw, GuestAddress(at)).ok());
            if written.is_none() {
                warn!(
                    "xhci: event ring at {:#x} is outside guest memory",
                    self.er_base
                );
                self.pending_events.clear();
                return;
            }
            self.pending_events.pop_front();
            self.er_index = next;
            if next == 0 {
                self.er_cycle = !self.er_cycle;
            }
        }
        self.interrupt();
    }

    /// Assert the interrupter for unread events, unless the guest's handler is still busy
    /// with earlier ones (EHB): it is asked again when it moves the dequeue pointer.
    fn interrupt(&mut self) {
        let unread = self
            .er_dequeue_index()
            .is_some_and(|dequeue| dequeue != self.er_index);
        if !unread || self.erdp & ERDP_EHB != 0 {
            return;
        }
        self.erdp |= ERDP_EHB;
        self.iman |= IMAN_IP;
        self.usbsts |= USBSTS_EINT;
        self.deliver();
    }

    fn deliver(&mut self) {
        if self.iman & IMAN_IP != 0
            && self.iman & IMAN_IE != 0
            && self.usbcmd & USBCMD_INTE != 0
            && self.irq.raise()
        {
            self.iman &= !IMAN_IP;
        }
    }

    /// The way the interrupter signals changed (INTx disabled or enabled, MSI-X turned on or
    /// off): the line comes down, and an interrupt still pending goes out the new way.
    pub fn interrupt_rerouted(&mut self) {
        self.irq.lower();
        self.deliver();
    }

    fn reset_event_ring(&mut self) {
        let entry: Option<[u32; 4]> = self.read_words(self.erstba);
        let (base, size) = match entry {
            Some([lo, hi, size, _]) if self.erstsz != 0 => {
                (u64::from(lo) | (u64::from(hi) << 32), u64::from(size))
            }
            _ => (0, 0),
        };
        self.er_base = base & !0x3f;
        self.er_size = size & 0xffff;
        self.er_index = 0;
        self.er_cycle = true;
    }

    // ---- registers ----------------------------------------------------------------------

    pub fn read(&mut self, offset: u64, data: &mut [u8]) {
        for (i, byte) in data.iter_mut().enumerate() {
            let at = offset.wrapping_add(i as u64);
            *byte = (self.read32(at & !3) >> (8 * (at & 3))) as u8;
        }
    }

    /// Registers are written a dword at a time, or two for a 64-bit one.
    pub fn write(&mut self, offset: u64, data: &[u8]) {
        if offset & 3 != 0 {
            return;
        }
        match *data {
            [a, b, c, d] => self.write32(offset, u32::from_le_bytes([a, b, c, d])),
            [a, b, c, d, e, f, g, h] => {
                self.write32(offset, u32::from_le_bytes([a, b, c, d]));
                self.write32(offset.wrapping_add(4), u32::from_le_bytes([e, f, g, h]));
            }
            _ => {}
        }
    }

    fn read32(&self, offset: u64) -> u32 {
        match offset {
            // CAPLENGTH and HCIVERSION 1.0.
            0x00 => 0x0100_0000 | CAP_LENGTH as u32,
            // HCSPARAMS1: slots, one interrupter, ports.
            0x04 => MAX_SLOTS as u32 | (1 << 8) | ((PORTS as u32) << 24),
            // HCSPARAMS2: a one-segment event ring segment table.
            0x08 => 0,
            0x0c => 0,
            // HCCPARAMS1: 64-bit addresses, and where the extended capabilities are.
            0x10 => 1 | ((EXT_CAPS as u32 / 4) << 16),
            0x14 => DB_BASE as u32,
            0x18 => RT_BASE as u32,
            // Supported Protocol capabilities: USB 2.0 on the first ports, 3.0 on the rest.
            0x20 => 0x0200_0402,
            0x24 | 0x34 => u32::from_le_bytes(*b"USB "),
            0x28 => 1 | ((USB2_PORTS as u32) << 8),
            0x30 => 0x0300_0002,
            0x38 => (USB2_PORTS as u32 + 1) | ((USB3_PORTS as u32) << 8),
            _ if (OP_BASE..PORT_BASE).contains(&offset) => match offset - OP_BASE {
                0x00 => self.usbcmd,
                0x04 => self.usbsts,
                // PAGESIZE: 4 KiB.
                0x08 => 1,
                0x14 => self.dnctrl,
                0x18 if self.cmd_running => CRCR_CRR,
                0x30 => self.dcbaap as u32,
                0x34 => (self.dcbaap >> 32) as u32,
                0x38 => self.config,
                _ => 0,
            },
            _ if (PORT_BASE..PORT_BASE + PORT_REG_SIZE * PORTS as u64).contains(&offset) => {
                let port = ((offset - PORT_BASE) / PORT_REG_SIZE) as usize;
                match (offset - PORT_BASE) % PORT_REG_SIZE {
                    0 => self.ports[port].portsc,
                    _ => 0,
                }
            }
            _ if (RT_BASE..DB_BASE).contains(&offset) => match offset - RT_BASE {
                // MFINDEX: 125 µs microframes.
                0x00 => (self.started.elapsed().as_micros() / 125) as u32 & 0x3fff,
                0x20 => self.iman,
                0x24 => self.imod,
                0x28 => self.erstsz,
                0x30 => self.erstba as u32,
                0x34 => (self.erstba >> 32) as u32,
                0x38 => self.erdp as u32,
                0x3c => (self.erdp >> 32) as u32,
                _ => 0,
            },
            _ => 0,
        }
    }

    fn write32(&mut self, offset: u64, value: u32) {
        match offset {
            _ if (OP_BASE..PORT_BASE).contains(&offset) => self.write_operational(offset, value),
            _ if (PORT_BASE..PORT_BASE + PORT_REG_SIZE * PORTS as u64).contains(&offset) => {
                if (offset - PORT_BASE).is_multiple_of(PORT_REG_SIZE) {
                    self.write_portsc(((offset - PORT_BASE) / PORT_REG_SIZE) as usize, value);
                }
            }
            _ if (RT_BASE..DB_BASE).contains(&offset) => self.write_runtime(offset, value),
            _ if (DB_BASE..XHCI_MMIO_SIZE).contains(&offset) => {
                let slot = (offset - DB_BASE) / 4;
                if !self.running() || !self.bus_master {
                    return;
                }
                if slot == 0 {
                    self.cmd_running = true;
                    self.run_commands();
                } else if slot <= MAX_SLOTS as u64 {
                    self.ring_doorbell(slot as u8, (value & 0xff) as u8);
                }
            }
            _ => {}
        }
    }

    fn write_operational(&mut self, offset: u64, value: u32) {
        match offset - OP_BASE {
            0x00 => {
                if value & USBCMD_HCRST != 0 {
                    self.reset();
                    return;
                }
                let was_running = self.running();
                self.usbcmd = value & USBCMD_WRITABLE;
                if self.running() && !was_running {
                    self.usbsts &= !USBSTS_HCH;
                    // The guest learns of what is plugged in from these.
                    for port in 0..PORTS {
                        if self.ports[port].portsc & PORTSC_CHANGES != 0 {
                            self.port_event(port);
                        }
                    }
                    self.flush_events();
                } else if !self.running() && was_running {
                    self.usbsts |= USBSTS_HCH;
                    self.cmd_running = false;
                }
                self.deliver();
            }
            0x04 => self.usbsts &= !(value & USBSTS_W1C),
            0x14 => self.dnctrl = value & 0xffff,
            0x18 => {
                if self.cmd_running {
                    if value & (CRCR_CS | CRCR_CA) != 0 {
                        self.abort_stop();
                        self.cmd_running = false;
                        self.event(
                            ER_COMMAND_COMPLETE,
                            self.cmd_ring.addr,
                            CC_COMMAND_RING_STOPPED << 24,
                            0,
                        );
                    }
                } else {
                    self.cmd_ring.addr =
                        (self.cmd_ring.addr & !0xffff_ffff) | u64::from(value & !0x3f);
                    self.cmd_ring.cycle = value & CRCR_RCS != 0;
                }
            }
            0x1c if !self.cmd_running => {
                self.cmd_ring.addr = (self.cmd_ring.addr & 0xffff_ffff) | (u64::from(value) << 32);
            }
            0x30 => self.dcbaap = (self.dcbaap & !0xffff_ffff) | u64::from(value & !0x3f),
            0x34 => self.dcbaap = (self.dcbaap & 0xffff_ffff) | (u64::from(value) << 32),
            0x38 => self.config = value & 0x3ff,
            _ => {}
        }
    }

    fn write_runtime(&mut self, offset: u64, value: u32) {
        match offset - RT_BASE {
            0x20 => {
                if value & IMAN_IP != 0 {
                    self.iman &= !IMAN_IP;
                    self.irq.lower();
                }
                self.iman = (self.iman & !IMAN_IE) | (value & IMAN_IE);
                self.deliver();
            }
            0x24 => self.imod = value,
            0x28 => self.erstsz = value & 0xffff,
            0x30 => {
                self.erstba = (self.erstba & !0xffff_ffff) | u64::from(value & !0x3f);
                self.reset_event_ring();
            }
            0x34 => {
                self.erstba = (self.erstba & 0xffff_ffff) | (u64::from(value) << 32);
                self.reset_event_ring();
            }
            // Events flush once the pointer is back in the segment: a 64-bit pointer written
            // as two halves is only whole after the second.
            0x38 => {
                let busy = self.erdp & ERDP_EHB & !u64::from(value);
                self.erdp = (self.erdp & !0xffff_ffff) | u64::from(value & !0x8) | busy;
                self.flush_events();
                self.interrupt();
                self.resume();
            }
            0x3c => {
                self.erdp = (self.erdp & 0xffff_ffff) | (u64::from(value) << 32);
                self.flush_events();
                self.interrupt();
                self.resume();
            }
            _ => {}
        }
    }

    /// HCRST: everything but the devices plugged into the ports goes back to power-on. A
    /// device reset still under way ends unnoticed.
    fn reset(&mut self) {
        // The guest's contexts are not written: after a reboot they are no longer where
        // the slots remember them. The transfers' completions still free their bytes.
        let owed: Vec<(u64, usize)> = self
            .transfers
            .iter_mut()
            .filter_map(|(id, t)| t.owner.take().map(|_| (*id, t.port)))
            .collect();
        for (id, port) in owed {
            if let Some(device) = self.ports.get_mut(port).and_then(|p| p.device.as_mut()) {
                device.cancel(id);
            }
        }
        self.slots.iter_mut().for_each(|slot| *slot = None);
        for port in &mut self.ports {
            if port.reset == PortReset::Pending {
                port.reset = PortReset::Draining;
            }
            port.warm = false;
        }
        self.irq.lower();
        self.usbcmd = 0;
        self.usbsts = USBSTS_HCH;
        self.dnctrl = 0;
        self.dcbaap = 0;
        self.config = 0;
        self.cmd_ring = Cursor::default();
        self.cmd_running = false;
        self.cmd_wait = None;
        self.iman = 0;
        self.imod = 0;
        self.erstsz = 0;
        self.erstba = 0;
        self.erdp = 0;
        self.er_base = 0;
        self.er_size = 0;
        self.er_index = 0;
        self.er_cycle = true;
        self.pending_events.clear();
        self.starved = false;
        for port in 0..PORTS {
            self.ports[port].portsc = self.connected_portsc(port);
        }
    }

    // ---- ports --------------------------------------------------------------------------

    fn port_event(&mut self, port: usize) {
        self.usbsts |= USBSTS_PCD;
        self.event(
            ER_PORT_STATUS_CHANGE,
            (port as u64 + 1) << 24,
            CC_SUCCESS << 24,
            0,
        );
    }

    fn write_portsc(&mut self, index: usize, value: u32) {
        let port = &mut self.ports[index];
        port.portsc &= !(value & PORTSC_CHANGES);
        // Writing 1 to PED disables the port.
        if value & PORTSC_PED != 0 {
            port.portsc &= !PORTSC_PED;
        }
        let plain = PORTSC_PIC | PORTSC_WAKE;
        port.portsc = (port.portsc & !plain) | (value & plain);
        if value & PORTSC_LWS != 0 {
            let old = (port.portsc & PORTSC_PLS_MASK) >> PORTSC_PLS_SHIFT;
            let new = (value & PORTSC_PLS_MASK) >> PORTSC_PLS_SHIFT;
            match new {
                PLS_U0 if old != PLS_U0 && old <= PLS_U3 => {
                    // A resume: the device was never suspended on the host, so it is over at
                    // once.
                    port.portsc = (port.portsc & !PORTSC_PLS_MASK) | PORTSC_PLC;
                    self.port_event(index);
                }
                PLS_U3 if old < PLS_U3 => {
                    port.portsc = (port.portsc & !PORTSC_PLS_MASK) | (PLS_U3 << PORTSC_PLS_SHIFT);
                }
                // A USB 3 port's link is turned off, and back on to find its device again.
                PLS_DISABLED if port.usb3 => {
                    port.portsc = (port.portsc & !(PORTSC_PLS_MASK | PORTSC_PED | PORTSC_CCS))
                        | (PLS_DISABLED << PORTSC_PLS_SHIFT);
                }
                PLS_RX_DETECT if port.usb3 && old == PLS_DISABLED => {
                    let kept = port.portsc & (plain | PORTSC_CHANGES);
                    let connected = port.device.is_some();
                    let portsc = kept | self.connected_portsc(index);
                    self.ports[index].portsc = portsc;
                    if connected {
                        self.port_event(index);
                    }
                }
                _ => {}
            }
        }
        let usb3 = self.ports[index].usb3;
        if value & PORTSC_WPR != 0 && usb3 {
            self.reset_port(index, true);
        } else if value & PORTSC_PR != 0 {
            self.reset_port(index, false);
        }
    }

    /// A port reset resets the device on its host bus; PORTSC shows PR until that is done.
    /// A warm one (USB 3 only) ends with WRC as well as PRC.
    fn reset_port(&mut self, index: usize, warm: bool) {
        if self.ports[index].portsc & PORTSC_PR != 0 || self.ports[index].device.is_none() {
            return;
        }
        if let Some(slot) = self.slot_on_port(index) {
            for dci in 1..32 {
                self.flush_endpoint(slot, dci);
            }
        }
        let port = &mut self.ports[index];
        port.warm = warm;
        port.portsc |= PORTSC_PR;
        if port.reset == PortReset::Idle
            && let Some(device) = port.device.as_mut()
        {
            port.reset = PortReset::Pending;
            device.reset();
        }
    }

    fn slot_on_port(&self, port: usize) -> Option<u8> {
        self.slots
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|s| s.port == Some(port)))
            .map(|index| index as u8 + 1)
    }

    /// What the device on root port `port` (as [`attach`](Self::attach) numbered it) reports.
    /// On [`DeviceEvent::Detached`] the device is handed back, for the caller to drop once it
    /// no longer holds the controller.
    pub fn device_event(&mut self, port: usize, event: DeviceEvent) -> Option<Box<dyn UsbDevice>> {
        if self.ports.get(port).is_none_or(|p| p.device.is_none()) {
            return None;
        }
        let mut gone = None;
        match event {
            DeviceEvent::Transfer(completion) => self.complete(completion),
            DeviceEvent::ResetDone => {
                let p = &mut self.ports[port];
                match std::mem::replace(&mut p.reset, PortReset::Idle) {
                    PortReset::Idle => return None,
                    PortReset::Draining => {
                        if p.portsc & PORTSC_PR != 0
                            && let Some(device) = p.device.as_mut()
                        {
                            p.reset = PortReset::Pending;
                            device.reset();
                        }
                        return None;
                    }
                    PortReset::Pending => {}
                }
                p.portsc &= !(PORTSC_PR | PORTSC_PLS_MASK);
                p.portsc |= PORTSC_PED | PORTSC_PRC;
                if std::mem::take(&mut p.warm) {
                    p.portsc |= PORTSC_WRC;
                }
                self.port_event(port);
            }
            DeviceEvent::Detached => {
                let slot = self.slot_on_port(port);
                gone = self.ports[port].device.take();
                self.ports[port].reset = PortReset::Idle;
                self.ports[port].warm = false;
                // Nothing in flight comes back: fail it here, in ring order.
                self.transfers.retain(|_, t| t.port != port);
                self.inflight_bytes = self.transfers.values().map(|t| t.bytes).sum();
                if let Some(slot) = slot {
                    for dci in 1..32 {
                        let Some(ep) = self.endpoint_mut(slot, dci) else {
                            continue;
                        };
                        for td in ep.queue.iter_mut().filter(|td| td.result.is_none()) {
                            td.result = Some((TransferStatus::NoDevice, 0, Vec::new()));
                        }
                        self.reap(slot, dci);
                    }
                }
                self.ports[port].portsc = self.connected_portsc(port) | PORTSC_CSC | PORTSC_PEC;
                self.port_event(port);
                self.resume();
            }
        }
        self.run_commands();
        gone
    }

    // ---- commands -----------------------------------------------------------------------

    fn run_commands(&mut self) {
        for _ in 0..RING_BUDGET {
            if !self.cmd_running || !self.running() || self.cmd_wait.is_some() {
                return;
            }
            if self.pending_events.len() >= EVENT_HIGH_WATER {
                self.starved = true;
                return;
            }
            let mut cursor = self.cmd_ring;
            match self.next_trb(&mut cursor) {
                Fetched::Trb(addr, trb) => {
                    self.cmd_ring = cursor;
                    let slot = (trb.control >> 24) as u8;
                    if let Some((code, slot)) = self.command(addr, trb, slot) {
                        self.command_done(addr, code, slot);
                    }
                }
                Fetched::Empty => return,
                Fetched::Bad => {
                    warn!("xhci: the command ring leaves guest memory");
                    self.cmd_running = false;
                }
            }
        }
    }

    fn command_done(&mut self, command: u64, code: u32, slot: u8) {
        self.event(
            ER_COMMAND_COMPLETE,
            command,
            code << 24,
            u32::from(slot) << 24,
        );
    }

    /// CS or CA while a Stop Endpoint waits: the command ends aborted, and its endpoint
    /// stops at once, the TDs it called back forgotten. Their completions are dropped.
    fn abort_stop(&mut self) {
        let Some(wait) = self.cmd_wait.take() else {
            return;
        };
        if let Some(ep) = self.endpoint_mut(wait.slot, wait.dci) {
            ep.stopping = false;
            if ep.state == EpState::Running {
                ep.state = EpState::Stopped;
            }
        }
        // Already cancelled by the stop.
        self.forget_queue(wait.slot, wait.dci);
        self.write_endpoint_state(wait.slot, wait.dci);
        self.command_done(wait.command, CC_COMMAND_ABORTED, wait.slot);
    }

    /// Run one command. `None`: its completion comes later (a Stop Endpoint that waits).
    fn command(&mut self, addr: u64, trb: Trb, slot: u8) -> Option<(u32, u8)> {
        let dci = ((trb.control >> 16) & 0x1f) as u8;
        let code = match trb.kind() {
            CR_NOOP => CC_SUCCESS,
            CR_ENABLE_SLOT => {
                // CONFIG.MaxSlotsEn: the slots the driver set up contexts for.
                let enabled = (self.config & 0xff) as usize;
                let Some(free) = self.slots.iter().take(enabled).position(Option::is_none) else {
                    return Some((CC_NO_SLOTS, 0));
                };
                self.slots[free] = Some(Slot {
                    port: None,
                    ctx: 0,
                    state: SLOT_ENABLED,
                    eps: std::array::from_fn(|_| None),
                });
                return Some((CC_SUCCESS, free as u8 + 1));
            }
            CR_DISABLE_SLOT..=CR_RESET_DEVICE if self.slot(slot).is_none() => CC_SLOT_NOT_ENABLED,
            CR_DISABLE_SLOT => {
                self.disable_slot(slot);
                CC_SUCCESS
            }
            CR_ADDRESS_DEVICE => {
                self.address_device(slot, trb.param & !0xf, trb.control & TRB_BSR != 0)
            }
            CR_CONFIGURE_ENDPOINT => {
                self.configure_endpoint(slot, trb.param & !0xf, trb.control & TRB_DECONFIGURE != 0)
            }
            CR_EVALUATE_CONTEXT => self.evaluate_context(slot, trb.param & !0xf),
            CR_RESET_DEVICE => self.reset_device(slot),
            CR_RESET_ENDPOINT => {
                let Some(ep) = self.endpoint_mut(slot, dci) else {
                    return Some((CC_EP_NOT_ENABLED, slot));
                };
                if ep.state != EpState::Halted {
                    CC_CONTEXT_STATE_ERROR
                } else {
                    ep.state = EpState::Stopped;
                    self.write_endpoint_state(slot, dci);
                    CC_SUCCESS
                }
            }
            CR_STOP_ENDPOINT => {
                let Some(ep) = self.endpoint_mut(slot, dci) else {
                    return Some((CC_EP_NOT_ENABLED, slot));
                };
                if ep.state != EpState::Running {
                    CC_CONTEXT_STATE_ERROR
                } else {
                    // Newest first: cancelling an older transfer first would let the next
                    // one take the data meant for it.
                    ep.stopping = true;
                    let ids: Vec<u64> = ep
                        .queue
                        .iter()
                        .rev()
                        .filter(|td| td.result.is_none() && td.id != 0)
                        .map(|td| td.id)
                        .collect();
                    if let Some(device) = self.device_of(slot) {
                        for id in ids {
                            device.cancel(id);
                        }
                    }
                    self.cmd_wait = Some(StopWait {
                        slot,
                        dci,
                        command: addr,
                    });
                    self.reap(slot, dci);
                    return None;
                }
            }
            CR_SET_TR_DEQUEUE => {
                let Some(ep) = self.endpoint_mut(slot, dci) else {
                    return Some((CC_EP_NOT_ENABLED, slot));
                };
                if !matches!(ep.state, EpState::Stopped | EpState::Error) {
                    CC_CONTEXT_STATE_ERROR
                } else {
                    ep.ring = Cursor {
                        addr: trb.param & !0xf,
                        cycle: trb.param & 1 != 0,
                    };
                    ep.state = EpState::Stopped;
                    self.write_endpoint_state(slot, dci);
                    CC_SUCCESS
                }
            }
            _ => CC_TRB_ERROR,
        };
        Some((code, slot))
    }

    fn slot(&self, slot: u8) -> Option<&Slot> {
        self.slots.get(usize::from(slot).checked_sub(1)?)?.as_ref()
    }

    fn slot_mut(&mut self, slot: u8) -> Option<&mut Slot> {
        self.slots
            .get_mut(usize::from(slot).checked_sub(1)?)?
            .as_mut()
    }

    fn endpoint_mut(&mut self, slot: u8, dci: u8) -> Option<&mut Endpoint> {
        self.slot_mut(slot)?.eps.get_mut(usize::from(dci))?.as_mut()
    }

    fn device_of(&mut self, slot: u8) -> Option<&mut Box<dyn UsbDevice>> {
        let port = self.slot(slot)?.port?;
        self.ports.get_mut(port)?.device.as_mut()
    }

    fn disable_slot(&mut self, slot: u8) {
        for dci in 1..32 {
            self.disable_endpoint(slot, dci);
        }
        if let Some(index) = usize::from(slot).checked_sub(1)
            && let Some(entry) = self.slots.get_mut(index)
        {
            *entry = None;
        }
    }

    /// Context `index` of the device or input context at `base`.
    fn ctx_at(base: u64, index: u8) -> Option<u64> {
        base.checked_add(CTX_SIZE * u64::from(index))
    }

    /// Move the slot to `state`, in the controller and in the slot context. The guest's
    /// address for the device is the slot's.
    fn set_slot_state(&mut self, slot: u8, state: u32) {
        let Some(entry) = self.slot_mut(slot) else {
            return;
        };
        entry.state = state;
        let ctx = entry.ctx;
        let address = if state >= SLOT_ADDRESSED {
            u32::from(slot)
        } else {
            0
        };
        if let Some(mut words) = self.read_words::<4>(ctx) {
            words[3] = (state << SLOT_STATE_SHIFT) | address;
            self.write_words(ctx, &words);
        }
    }

    fn address_device(&mut self, slot: u8, input: u64, block_set_address: bool) -> u32 {
        let Some(state) = self.slot(slot).map(|s| s.state) else {
            return CC_SLOT_NOT_ENABLED;
        };
        // BSR=1 only from Enabled; BSR=0 from Enabled or Default.
        if state > SLOT_DEFAULT || (state == SLOT_DEFAULT && block_set_address) {
            return CC_CONTEXT_STATE_ERROR;
        }
        let (Some(slot_at), Some(ep0_at), Some(entry)) = (
            Self::ctx_at(input, 1),
            Self::ctx_at(input, 2),
            self.dcbaap.checked_add(8 * u64::from(slot)),
        ) else {
            return CC_PARAMETER_ERROR;
        };
        let (Some(control), Some(mut slot_ctx), Some(ep0), Some([lo, hi])) = (
            self.read_words::<2>(input),
            self.read_words::<4>(slot_at),
            self.read_words::<5>(ep0_at),
            self.read_words::<2>(entry),
        ) else {
            return CC_PARAMETER_ERROR;
        };
        // Add the slot and the default control endpoint, drop nothing.
        if control != [0, 3] {
            return CC_PARAMETER_ERROR;
        }
        let output = (u64::from(lo) | (u64::from(hi) << 32)) & !0x3f;
        if output.checked_add(DEVICE_CTX_SIZE).is_none() {
            return CC_PARAMETER_ERROR;
        }
        let route = slot_ctx[0] & 0xf_ffff;
        let port = ((slot_ctx[1] >> 16) & 0xff) as usize;
        let Some(index) = port.checked_sub(1).filter(|&index| {
            route == 0 && self.ports.get(index).is_some_and(|p| p.device.is_some())
        }) else {
            return CC_USB_TRANSACTION_ERROR;
        };
        // One slot per device.
        if self.slot_on_port(index).is_some_and(|other| other != slot) {
            return CC_TRB_ERROR;
        }
        for dci in 1..32 {
            self.disable_endpoint(slot, dci);
        }
        let Some(entry) = self.slot_mut(slot) else {
            return CC_SLOT_NOT_ENABLED;
        };
        entry.port = Some(index);
        entry.ctx = output;
        entry.state = if block_set_address {
            SLOT_DEFAULT
        } else {
            SLOT_ADDRESSED
        };
        // The device keeps the address its host gave it; the guest's is the slot's.
        slot_ctx[3] = if block_set_address {
            SLOT_DEFAULT << SLOT_STATE_SHIFT
        } else {
            (SLOT_ADDRESSED << SLOT_STATE_SHIFT) | u32::from(slot)
        };
        self.write_words(output, &slot_ctx);
        self.enable_endpoint(slot, 1, EpKind::Control, ep0);
        CC_SUCCESS
    }

    fn configure_endpoint(&mut self, slot: u8, input: u64, deconfigure: bool) -> u32 {
        let Some(state) = self.slot(slot).map(|s| s.state) else {
            return CC_SLOT_NOT_ENABLED;
        };
        if state < SLOT_ADDRESSED {
            return CC_CONTEXT_STATE_ERROR;
        }
        if deconfigure {
            for dci in 2..32 {
                self.disable_endpoint(slot, dci);
            }
            self.set_slot_state(slot, SLOT_ADDRESSED);
            return CC_SUCCESS;
        }
        let (Some([drop, add]), Some(input_slot)) = (
            self.read_words::<2>(input),
            Self::ctx_at(input, 1).and_then(|at| self.read_words::<4>(at)),
        ) else {
            return CC_PARAMETER_ERROR;
        };
        // The slot and the default control endpoint are not dropped.
        if drop & 3 != 0 {
            return CC_PARAMETER_ERROR;
        }
        // Every endpoint added is checked before anything changes.
        let mut added = Vec::new();
        for dci in 2..32u8 {
            if add & (1 << dci) == 0 {
                continue;
            }
            let Some(ctx) = Self::ctx_at(input, dci + 1).and_then(|at| self.read_words::<5>(at))
            else {
                return CC_PARAMETER_ERROR;
            };
            let Some(kind) = EpKind::of(dci, &ctx) else {
                return CC_PARAMETER_ERROR;
            };
            added.push((dci, kind, ctx));
        }
        for dci in 2..32u8 {
            if drop & (1 << dci) != 0 {
                self.disable_endpoint(slot, dci);
            }
        }
        for (dci, kind, ctx) in added {
            self.disable_endpoint(slot, dci);
            self.enable_endpoint(slot, dci, kind, ctx);
        }
        // Context entries follow the input context.
        let Some(entry) = self.slot_mut(slot) else {
            return CC_SLOT_NOT_ENABLED;
        };
        entry.state = SLOT_CONFIGURED;
        let ctx = entry.ctx;
        if let Some(mut words) = self.read_words::<4>(ctx) {
            words[0] = (words[0] & !(0x1f << 27)) | (input_slot[0] & (0x1f << 27));
            words[3] = (SLOT_CONFIGURED << SLOT_STATE_SHIFT) | u32::from(slot);
            self.write_words(ctx, &words);
        }
        CC_SUCCESS
    }

    fn evaluate_context(&mut self, slot: u8, input: u64) -> u32 {
        let Some((state, ctx)) = self.slot(slot).map(|s| (s.state, s.ctx)) else {
            return CC_SLOT_NOT_ENABLED;
        };
        if state == SLOT_ENABLED {
            return CC_CONTEXT_STATE_ERROR;
        }
        let (Some([_, add]), Some(input_slot), Some(input_ep0)) = (
            self.read_words::<2>(input),
            Self::ctx_at(input, 1).and_then(|at| self.read_words::<4>(at)),
            Self::ctx_at(input, 2).and_then(|at| self.read_words::<5>(at)),
        ) else {
            return CC_PARAMETER_ERROR;
        };
        if add & 1 != 0
            && let Some(mut words) = self.read_words::<4>(ctx)
        {
            // Max exit latency and interrupter target.
            words[1] = (words[1] & !0xffff) | (input_slot[1] & 0xffff);
            words[2] = (words[2] & 0x003f_ffff) | (input_slot[2] & !0x003f_ffff);
            self.write_words(ctx, &words);
        }
        if add & 2 != 0
            && let Some(ep0) = Self::ctx_at(ctx, 1)
            && let Some(mut words) = self.read_words::<5>(ep0)
        {
            // The default control endpoint's max packet size.
            words[1] = (words[1] & 0xffff) | (input_ep0[1] & !0xffff);
            self.write_words(ep0, &words);
        }
        CC_SUCCESS
    }

    fn reset_device(&mut self, slot: u8) -> u32 {
        if self.slot(slot).is_none_or(|s| s.state < SLOT_ADDRESSED) {
            return CC_CONTEXT_STATE_ERROR;
        }
        for dci in 1..32 {
            self.flush_endpoint(slot, dci);
        }
        for dci in 2..32 {
            self.disable_endpoint(slot, dci);
        }
        self.set_slot_state(slot, SLOT_DEFAULT);
        CC_SUCCESS
    }

    /// Start endpoint `dci` of `kind` as the input endpoint context `ctx` describes it, and
    /// show it Running in the output context.
    fn enable_endpoint(&mut self, slot: u8, dci: u8, kind: EpKind, mut ctx: [u32; 5]) {
        let address = match kind {
            EpKind::Control => 0,
            _ => (dci >> 1) | ((dci & 1) << 7),
        };
        if kind == EpKind::Control {
            ctx[1] = (ctx[1] & !EP_TYPE_MASK) | (EP_TYPE_CONTROL << EP_TYPE_SHIFT);
        }
        ctx[0] = (ctx[0] & !EP_STATE_MASK) | EpState::Running as u32;
        let Some(state) = self.slot_mut(slot) else {
            return;
        };
        let Some(entry) = state.eps.get_mut(usize::from(dci)) else {
            return;
        };
        *entry = Some(Endpoint {
            kind,
            address,
            state: EpState::Running,
            ring: Cursor {
                addr: (u64::from(ctx[2]) | (u64::from(ctx[3]) << 32)) & !0xf,
                cycle: ctx[2] & 1 != 0,
            },
            queue: VecDeque::new(),
            stopping: false,
        });
        if let Some(output) = Self::ctx_at(state.ctx, dci) {
            self.write_words(output, &ctx);
        }
    }

    fn disable_endpoint(&mut self, slot: u8, dci: u8) {
        if self.endpoint_mut(slot, dci).is_none() {
            return;
        }
        self.flush_endpoint(slot, dci);
        let Some(state) = self.slot_mut(slot) else {
            return;
        };
        if let Some(entry) = state.eps.get_mut(usize::from(dci)) {
            *entry = None;
        }
        let Some(output) = Self::ctx_at(state.ctx, dci) else {
            return;
        };
        if let Some([word]) = self.read_words::<1>(output) {
            self.write_words(output, &[word & !EP_STATE_MASK]);
        }
    }

    /// Show the endpoint's state and dequeue pointer in its output context.
    fn write_endpoint_state(&mut self, slot: u8, dci: u8) {
        let Some(output) = self.slot(slot).and_then(|s| Self::ctx_at(s.ctx, dci)) else {
            return;
        };
        let Some(ep) = self.endpoint_mut(slot, dci) else {
            return;
        };
        let (state, ring) = (ep.state as u32, ep.ring);
        if let Some(mut words) = self.read_words::<4>(output) {
            words[0] = (words[0] & !EP_STATE_MASK) | state;
            words[2] = ring.addr as u32 | u32::from(ring.cycle);
            words[3] = (ring.addr >> 32) as u32;
            self.write_words(output, &words);
        }
    }

    /// Take the endpoint's TDs off its queue and put its ring back at the first of them.
    /// Returns the transfers the device still owes, now forgotten.
    fn forget_queue(&mut self, slot: u8, dci: u8) -> Vec<u64> {
        let Some(ep) = self.endpoint_mut(slot, dci) else {
            return Vec::new();
        };
        if let Some(first) = ep.queue.front() {
            ep.ring = first.start;
        }
        let queued: Vec<u64> = ep.queue.drain(..).rev().map(|td| td.id).collect();
        queued
            .into_iter()
            .filter(|id| {
                self.transfers
                    .get_mut(id)
                    .is_some_and(|t| t.owner.take().is_some())
            })
            .collect()
    }

    /// Forget the endpoint's TDs in flight and put its ring back at the first of them.
    fn flush_endpoint(&mut self, slot: u8, dci: u8) {
        let Some(stopping) = self.endpoint_mut(slot, dci).map(|ep| ep.stopping) else {
            return;
        };
        let ids = self.forget_queue(slot, dci);
        if let Some(device) = self.device_of(slot) {
            for id in ids {
                device.cancel(id);
            }
        }
        if stopping {
            self.finish_stop(slot, dci);
        }
    }

    /// The endpoint a Stop Endpoint waited for has nothing in flight any more.
    fn finish_stop(&mut self, slot: u8, dci: u8) {
        let Some(ep) = self.endpoint_mut(slot, dci) else {
            return;
        };
        ep.stopping = false;
        if ep.state == EpState::Running {
            ep.state = EpState::Stopped;
        }
        self.write_endpoint_state(slot, dci);
        if let Some(wait) = self
            .cmd_wait
            .take_if(|wait| wait.slot == slot && wait.dci == dci)
        {
            self.command_done(wait.command, CC_SUCCESS, slot);
        }
    }

    // ---- transfers ----------------------------------------------------------------------

    fn ring_doorbell(&mut self, slot: u8, dci: u8) {
        let Some(ep) = self.endpoint_mut(slot, dci) else {
            return;
        };
        if ep.state == EpState::Stopped && !ep.stopping {
            ep.state = EpState::Running;
            self.write_endpoint_state(slot, dci);
        }
        self.kick(slot, dci);
    }

    /// Kick every endpoint, and the command ring, once work waited for in-flight bytes or
    /// event ring room.
    fn resume(&mut self) {
        if !std::mem::take(&mut self.starved) {
            return;
        }
        for slot in 1..=MAX_SLOTS as u8 {
            for dci in 1..32 {
                if self.endpoint_mut(slot, dci).is_some() {
                    self.kick(slot, dci);
                }
            }
        }
        self.run_commands();
    }

    /// Hand the device the TDs the endpoint's ring holds, up to its pipeline depth, the
    /// in-flight byte budget and the ring budget.
    fn kick(&mut self, slot: u8, dci: u8) {
        for _ in 0..RING_BUDGET {
            let Some(ep) = self.endpoint_mut(slot, dci) else {
                return;
            };
            // Nothing is taken past a TD that cannot run.
            if ep.state != EpState::Running
                || ep.stopping
                || ep.queue.len() >= ep.depth()
                || ep.queue.back().is_some_and(|td| td.error_at.is_some())
            {
                return;
            }
            let (kind, address, start) = (ep.kind, ep.address, ep.ring);
            if self.pending_events.len() >= EVENT_HIGH_WATER {
                self.starved = true;
                return;
            }
            let mut td = match self.fetch_td(start, kind == EpKind::Control) {
                Ok(Some(td)) => td,
                Ok(None) => return,
                Err(at) => Td {
                    id: 0,
                    start,
                    end: start,
                    trbs: Vec::new(),
                    bytes: 0,
                    result: None,
                    error_at: Some(at),
                },
            };
            if td.error_at.is_none() {
                if self.inflight_bytes > 0
                    && self.inflight_bytes.saturating_add(td.bytes) > self.max_inflight
                {
                    self.starved = true;
                    return;
                }
                self.start_td(slot, dci, &mut td, kind, address);
            }
            let Some(ep) = self.endpoint_mut(slot, dci) else {
                return;
            };
            ep.ring = td.end;
            ep.queue.push_back(td);
            self.reap(slot, dci);
        }
    }

    /// Hand `td` to the device, or settle it at once.
    fn start_td(&mut self, slot: u8, dci: u8, td: &mut Td, kind: EpKind, address: u8) {
        match self.transfer_for(td, kind, address) {
            Err(at) => td.error_at = Some(at),
            // Nothing for the device: the TD is done as it stands.
            Ok(None) => td.result = Some((TransferStatus::Completed, 0, Vec::new())),
            Ok(Some(_)) if kind == EpKind::Isoch => {
                td.result = Some((TransferStatus::Error, 0, Vec::new()));
            }
            Ok(Some(mut transfer)) => {
                let id = self.next_transfer;
                let port = self.slot(slot).and_then(|s| s.port);
                match port.and_then(|p| Some((p, self.ports.get_mut(p)?.device.as_mut()?))) {
                    Some((port, device)) => {
                        transfer.id = id;
                        td.id = id;
                        device.submit(transfer);
                        self.next_transfer = self.next_transfer.wrapping_add(1).max(1);
                        self.transfers.insert(
                            id,
                            InFlight {
                                port,
                                bytes: td.bytes,
                                owner: Some((slot, dci)),
                            },
                        );
                        self.inflight_bytes = self.inflight_bytes.saturating_add(td.bytes);
                    }
                    None => td.result = Some((TransferStatus::NoDevice, 0, Vec::new())),
                }
            }
        }
    }

    /// The TD at `start`, if the guest has finished writing it. `Err` names a TRB that does
    /// not belong where it is.
    fn fetch_td(&self, start: Cursor, control: bool) -> Result<Option<Td>, u64> {
        let mut cursor = start;
        let mut trbs: Vec<(u64, Trb)> = Vec::new();
        let mut first = start;
        let mut status_seen = false;
        loop {
            let before = cursor;
            let (addr, trb) = match self.next_trb(&mut cursor) {
                Fetched::Trb(addr, trb) => (addr, trb),
                Fetched::Empty => return Ok(None),
                Fetched::Bad => return Err(before.addr),
            };
            if trbs.is_empty() {
                // Past any link, so that a rewind to the TD lands on its first TRB.
                first = Cursor {
                    addr,
                    cycle: cursor.cycle,
                };
            }
            let setup_first = trbs.first().is_some_and(|(_, t)| t.kind() == TR_SETUP);
            let allowed = match trb.kind() {
                TR_SETUP => control && trbs.is_empty() && trb.control & TRB_IDT != 0,
                TR_DATA | TR_STATUS => control && setup_first,
                TR_NORMAL | TR_EVENT_DATA => !control || setup_first,
                TR_ISOCH => !control,
                TR_NOOP => true,
                _ => false,
            };
            if !allowed || trbs.len() >= MAX_TD_TRBS {
                return Err(addr);
            }
            status_seen |= trb.kind() == TR_STATUS;
            trbs.push((addr, trb));
            // A control TD runs through its status stage, whose TRBs are not chained to
            // the setup and data stages'.
            let in_control = (setup_first || trb.kind() == TR_SETUP) && !status_seen;
            if trb.control & TRB_CHAIN == 0 && !in_control {
                break;
            }
        }
        let bytes: usize = trbs
            .iter()
            .filter(|(_, t)| t.carries_data())
            .map(|(_, t)| t.len())
            .sum();
        if bytes > MAX_TD_BYTES {
            return Err(first.addr);
        }
        Ok(Some(Td {
            id: 0,
            start: first,
            end: cursor,
            trbs,
            bytes,
            result: None,
            error_at: None,
        }))
    }

    /// What `td` asks of the device; `None` for a TD of no-ops. `Err` names a data TRB whose
    /// buffer is not guest memory.
    fn transfer_for(&self, td: &Td, kind: EpKind, address: u8) -> Result<Option<Transfer>, u64> {
        let Some(&(_, first)) = td.trbs.first() else {
            return Ok(None);
        };
        if td.trbs.iter().all(|(_, t)| t.kind() == TR_NOOP) {
            return Ok(None);
        }
        let mut transfer = Transfer {
            id: 0,
            endpoint: address,
            kind: match kind {
                EpKind::Control => TransferKind::Control,
                EpKind::Interrupt => TransferKind::Interrupt,
                EpKind::Bulk | EpKind::Isoch => TransferKind::Bulk,
            },
            setup: [0; 8],
            data: Vec::new(),
            length: 0,
        };
        if first.kind() == TR_SETUP {
            transfer.setup = first.param.to_le_bytes();
        }
        let is_in = transfer.is_in();
        for (addr, trb) in td.trbs.iter().filter(|(_, t)| t.carries_data()) {
            let len = trb.len();
            transfer.length += len;
            let immediate = trb.control & TRB_IDT != 0;
            if is_in {
                // Checked now, so that the data the device returns has somewhere to go.
                if immediate || !self.reachable(trb.param, len) {
                    return Err(*addr);
                }
                continue;
            }
            let at = transfer.data.len();
            transfer.data.resize(at + len, 0);
            if immediate {
                let immediate = trb.param.to_le_bytes();
                let n = len.min(immediate.len());
                transfer.data[at..at + n].copy_from_slice(&immediate[..n]);
            } else if self
                .dma()
                .and_then(|mem| {
                    mem.read_slice(&mut transfer.data[at..], GuestAddress(trb.param))
                        .ok()
                })
                .is_none()
            {
                warn!(
                    "xhci: a transfer buffer at {:#x} is outside guest memory",
                    trb.param
                );
                return Err(*addr);
            }
        }
        Ok(Some(transfer))
    }

    fn complete(&mut self, completion: Completion) {
        let Some(inflight) = self.transfers.remove(&completion.id) else {
            return;
        };
        self.inflight_bytes = self.inflight_bytes.saturating_sub(inflight.bytes);
        if let Some((slot, dci)) = inflight.owner
            && let Some(ep) = self.endpoint_mut(slot, dci)
            && let Some(td) = ep.queue.iter_mut().find(|td| td.id == completion.id)
        {
            td.result = Some((completion.status, completion.actual, completion.data));
            self.reap(slot, dci);
            self.kick(slot, dci);
        }
        self.resume();
    }

    /// Finish the TDs at the head of the endpoint's queue whose transfers are back.
    fn reap(&mut self, slot: u8, dci: u8) {
        loop {
            let Some(ep) = self.endpoint_mut(slot, dci) else {
                return;
            };
            if ep
                .queue
                .front()
                .is_none_or(|td| td.result.is_none() && td.error_at.is_none())
            {
                break;
            }
            let Some(mut td) = ep.queue.pop_front() else {
                break;
            };
            let (kind, stopping) = (ep.kind, ep.stopping);
            if let Some(at) = td.error_at {
                self.td_error(slot, dci, td, at);
                return;
            }
            let Some((status, actual, data)) = td.result.take() else {
                break;
            };
            let failure = match status {
                // Cancelled before it moved anything: the TD is still the guest's to run.
                TransferStatus::Cancelled if actual == 0 && stopping => {
                    if let Some(ep) = self.endpoint_mut(slot, dci) {
                        ep.queue.push_front(td);
                    }
                    self.flush_endpoint(slot, dci);
                    return;
                }
                TransferStatus::Completed => None,
                TransferStatus::Cancelled if actual > 0 => None,
                TransferStatus::Stalled => Some(CC_STALL),
                TransferStatus::Babble => Some(CC_BABBLE),
                _ => Some(CC_USB_TRANSACTION_ERROR),
            };
            if let Err(at) = self.write_in_data(&td, &data) {
                self.td_error(slot, dci, td, at);
                return;
            }
            self.report(slot, dci, &td, failure, actual.max(data.len()));
            // An isochronous endpoint does not halt.
            if failure.is_some() && kind != EpKind::Isoch {
                let Some(ep) = self.endpoint_mut(slot, dci) else {
                    return;
                };
                ep.queue.push_front(td);
                ep.state = EpState::Halted;
                self.flush_endpoint(slot, dci);
                self.write_endpoint_state(slot, dci);
                return;
            }
        }
        if self
            .endpoint_mut(slot, dci)
            .is_some_and(|ep| ep.stopping && ep.queue.is_empty())
        {
            self.finish_stop(slot, dci);
        }
    }

    /// `td`, at the head of the queue, cannot run or deliver its data: a TRB error at `at`,
    /// and the endpoint in Error with its dequeue pointer on the TD.
    fn td_error(&mut self, slot: u8, dci: u8, td: Td, at: u64) {
        self.transfer_event(slot, dci, at, CC_TRB_ERROR, 0, false);
        let Some(ep) = self.endpoint_mut(slot, dci) else {
            return;
        };
        ep.queue.push_front(td);
        ep.state = EpState::Error;
        self.flush_endpoint(slot, dci);
        self.write_endpoint_state(slot, dci);
    }

    /// Copy what an IN TD received into its buffers. `Err` names the TRB whose buffer could
    /// not be written.
    fn write_in_data(&self, td: &Td, data: &[u8]) -> Result<(), u64> {
        let mut rest = data;
        for (addr, trb) in td.trbs.iter().filter(|(_, t)| t.carries_data()) {
            let n = trb.len().min(rest.len());
            if n == 0 {
                break;
            }
            let (chunk, tail) = rest.split_at(n);
            if self
                .dma()
                .and_then(|mem| mem.write_slice(chunk, GuestAddress(trb.param)).ok())
                .is_none()
            {
                warn!(
                    "xhci: a transfer buffer at {:#x} is outside guest memory",
                    trb.param
                );
                return Err(*addr);
            }
            rest = tail;
        }
        Ok(())
    }

    fn transfer_event(&mut self, slot: u8, dci: u8, ptr: u64, code: u32, len: u32, data: bool) {
        self.event(
            ER_TRANSFER,
            ptr,
            (code << 24) | (len & 0xff_ffff),
            (u32::from(slot) << 24)
                | (u32::from(dci) << 16)
                | if data { TRB_EVENT_DATA } else { 0 },
        );
    }

    /// Post the transfer events of a finished TD that moved `actual` bytes: one for each
    /// TRB asking for it (IOC, or ISP where the transfer fell short), and on a failure one
    /// for the TRB it stopped in, whatever that TRB asks.
    fn report(&mut self, slot: u8, dci: u8, td: &Td, failure: Option<u32>, actual: usize) {
        let stopped_in = failure.map(|_| {
            let mut covered = 0;
            td.trbs
                .iter()
                .position(|(_, t)| {
                    covered += if t.carries_data() { t.len() } else { 0 };
                    t.carries_data() && covered > actual
                })
                .unwrap_or(td.trbs.len().saturating_sub(1))
        });
        let mut left = actual;
        let mut since_event_data = 0;
        let mut reported = false;
        let mut short = false;
        for (index, (addr, trb)) in td.trbs.iter().enumerate() {
            let mut residue = 0;
            if trb.carries_data() {
                let moved = trb.len().min(left);
                residue = trb.len() - moved;
                short |= residue > 0 && failure.is_none();
                left -= moved;
                since_event_data += moved;
            }
            // The status stage reports for itself, whatever the data stage did.
            if trb.kind() == TR_STATUS {
                reported = false;
                short = false;
            }
            let asked = trb.control & TRB_IOC != 0 || (short && trb.control & TRB_ISP != 0);
            if let Some(code) = failure
                && stopped_in == Some(index)
            {
                self.transfer_event(slot, dci, *addr, code, residue as u32, false);
                return;
            }
            if reported || !asked || failure.is_some() {
                continue;
            }
            let code = if short { CC_SHORT_PACKET } else { CC_SUCCESS };
            if trb.kind() == TR_EVENT_DATA {
                self.transfer_event(slot, dci, trb.param, code, since_event_data as u32, true);
                since_event_data = 0;
            } else {
                self.transfer_event(slot, dci, *addr, code, residue as u32, false);
            }
            reported = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use super::super::EventSink;
    use super::*;

    const DCBAA: u64 = 0x1000;
    const CMD_RING: u64 = 0x2000;
    const ERST: u64 = 0x3000;
    const EVENT_RING: u64 = 0x4000;
    const EVENT_RING_SIZE: u64 = 16;
    const INPUT_CTX: u64 = 0x5000;
    const OUTPUT_CTX: u64 = 0x6000;
    const EP0_RING: u64 = 0x7000;
    const BULK_IN_RING: u64 = 0x8000;
    const BULK_OUT_RING: u64 = 0x9000;
    const BUFFERS: u64 = 0x10000;
    /// Device context indices of the test device's endpoints 1 IN and 2 OUT.
    const BULK_IN: u8 = 3;
    const BULK_OUT: u8 = 4;

    #[derive(Default)]
    struct Line {
        raised: AtomicUsize,
        asserted: AtomicBool,
        message: AtomicBool,
    }

    struct TestIrq(Arc<Line>);

    impl XhciInterrupt for TestIrq {
        fn raise(&mut self) -> bool {
            self.0.raised.fetch_add(1, Ordering::SeqCst);
            let message = self.0.message.load(Ordering::SeqCst);
            self.0.asserted.store(!message, Ordering::SeqCst);
            message
        }

        fn lower(&mut self) {
            self.0.asserted.store(false, Ordering::SeqCst);
        }
    }

    #[derive(Default)]
    struct DeviceLog {
        submitted: Vec<Transfer>,
        cancelled: Vec<u64>,
        resets: usize,
    }

    struct TestDevice(Speed, Arc<Mutex<DeviceLog>>);

    impl UsbDevice for TestDevice {
        fn speed(&self) -> Speed {
            self.0
        }

        fn start(&mut self, _sink: EventSink) -> std::io::Result<()> {
            Ok(())
        }

        fn submit(&mut self, transfer: Transfer) {
            self.1.lock().unwrap().submitted.push(transfer);
        }

        fn cancel(&mut self, id: u64) {
            self.1.lock().unwrap().cancelled.push(id);
        }

        fn reset(&mut self) {
            self.1.lock().unwrap().resets += 1;
        }
    }

    /// A guest driver: it owns the rings and reads the event ring as a driver would.
    struct Guest {
        xhci: Xhci,
        mem: GuestMemoryMmap,
        line: Arc<Line>,
        device: Arc<Mutex<DeviceLog>>,
        command_enqueue: u64,
        event_dequeue: u64,
        event_cycle: bool,
        enqueue: HashMap<u8, u64>,
    }

    impl Guest {
        fn new() -> Self {
            let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x20000)]).unwrap();
            let line = Arc::new(Line::default());
            let mut xhci = Xhci::new(mem.clone(), Box::new(TestIrq(line.clone())));
            xhci.set_bus_master(true);
            Self {
                xhci,
                mem,
                line,
                device: Arc::default(),
                command_enqueue: CMD_RING,
                event_dequeue: 0,
                event_cycle: true,
                enqueue: HashMap::new(),
            }
        }

        fn with_device(speed: Speed) -> Self {
            let mut guest = Self::new();
            let device = TestDevice(speed, guest.device.clone());
            guest.xhci.attach(Box::new(device)).unwrap();
            guest
        }

        fn read32(&mut self, offset: u64) -> u32 {
            let mut raw = [0; 4];
            self.xhci.read(offset, &mut raw);
            u32::from_le_bytes(raw)
        }

        fn write32(&mut self, offset: u64, value: u32) {
            self.xhci.write(offset, &value.to_le_bytes());
        }

        fn portsc(&mut self, port: u64) -> u32 {
            self.read32(PORT_BASE + PORT_REG_SIZE * port)
        }

        fn put_trb(&self, addr: u64, param: u64, status: u32, control: u32) {
            self.mem.write_obj(param, GuestAddress(addr)).unwrap();
            self.mem.write_obj(status, GuestAddress(addr + 8)).unwrap();
            self.mem
                .write_obj(control, GuestAddress(addr + 12))
                .unwrap();
        }

        fn word(&self, addr: u64) -> u32 {
            self.mem.read_obj(GuestAddress(addr)).unwrap()
        }

        /// Program the rings and set Run/Stop with interrupts enabled.
        fn start(&mut self) {
            self.write32(OP_BASE + 0x30, DCBAA as u32);
            self.write32(OP_BASE + 0x38, MAX_SLOTS as u32);
            self.write32(OP_BASE + 0x18, CMD_RING as u32 | CRCR_RCS);
            self.mem.write_obj(EVENT_RING, GuestAddress(ERST)).unwrap();
            self.mem
                .write_obj(EVENT_RING_SIZE as u32, GuestAddress(ERST + 8))
                .unwrap();
            self.write32(RT_BASE + 0x28, 1);
            self.write32(RT_BASE + 0x38, EVENT_RING as u32);
            self.write32(RT_BASE + 0x30, ERST as u32);
            self.write32(RT_BASE + 0x20, IMAN_IE);
            self.event_dequeue = EVENT_RING;
            self.write32(OP_BASE, USBCMD_RS | USBCMD_INTE);
        }

        /// The next unread event, acknowledged to the controller.
        fn event(&mut self) -> Option<Trb> {
            let trb = self.xhci.read_trb(self.event_dequeue).unwrap();
            if trb.cycle() != self.event_cycle {
                return None;
            }
            self.event_dequeue += TRB_SIZE;
            if self.event_dequeue == EVENT_RING + EVENT_RING_SIZE * TRB_SIZE {
                self.event_dequeue = EVENT_RING;
                self.event_cycle = !self.event_cycle;
            }
            self.write32(RT_BASE + 0x38, self.event_dequeue as u32 | ERDP_EHB as u32);
            Some(trb)
        }

        fn events(&mut self) -> Vec<Trb> {
            std::iter::from_fn(|| self.event()).collect()
        }

        fn queue_command(&mut self, param: u64, control: u32) -> u64 {
            let addr = self.command_enqueue;
            self.put_trb(addr, param, 0, control | TRB_CYCLE);
            self.command_enqueue += TRB_SIZE;
            addr
        }

        /// Run one command and return its completion code and slot.
        fn command(&mut self, kind: u32, param: u64, control: u32) -> (u32, u8) {
            let addr = self.queue_command(param, control | (kind << 10));
            self.write32(DB_BASE, 0);
            let event = self
                .events()
                .into_iter()
                .find(|e| e.kind() == ER_COMMAND_COMPLETE)
                .expect("a command completion event");
            assert_eq!(event.param, addr);
            (event.status >> 24, (event.control >> 24) as u8)
        }

        fn endpoint_context(kind: u32, ring: u64) -> [u32; 5] {
            [0, (kind << 3) | (64 << 16), ring as u32 | 1, 0, 0]
        }

        /// Reset port 1 and prepare the input and output contexts for a new slot.
        fn prepare_slot(&mut self) -> u8 {
            self.start();
            self.write32(PORT_BASE, PORTSC_PP | PORTSC_PR);
            self.xhci.device_event(0, DeviceEvent::ResetDone);
            self.events();
            let (code, slot) = self.command(CR_ENABLE_SLOT, 0, 0);
            assert_eq!(code, CC_SUCCESS);
            self.mem
                .write_obj(OUTPUT_CTX, GuestAddress(DCBAA + 8 * u64::from(slot)))
                .unwrap();
            self.xhci.write_words(INPUT_CTX, &[0, 3]);
            self.xhci
                .write_words(INPUT_CTX + CTX_SIZE, &[1 << 27, 1 << 16, 0, 0]);
            self.xhci.write_words(
                INPUT_CTX + 2 * CTX_SIZE,
                &Self::endpoint_context(4, EP0_RING),
            );
            slot
        }

        fn enumerate(&mut self) -> u8 {
            let slot = self.prepare_slot();
            let (code, _) = self.command(CR_ADDRESS_DEVICE, INPUT_CTX, u32::from(slot) << 24);
            assert_eq!(code, CC_SUCCESS);
            self.enqueue.insert(1, EP0_RING);
            slot
        }

        /// Add a bulk IN and a bulk OUT endpoint to the addressed device.
        fn configure(&mut self, slot: u8) {
            self.xhci
                .write_words(INPUT_CTX, &[0, 1 | (1 << BULK_IN) | (1 << BULK_OUT)]);
            self.xhci
                .write_words(INPUT_CTX + CTX_SIZE, &[4 << 27, 1 << 16, 0, 0]);
            for (dci, kind, ring) in [(BULK_IN, 6, BULK_IN_RING), (BULK_OUT, 2, BULK_OUT_RING)] {
                self.xhci.write_words(
                    INPUT_CTX + CTX_SIZE * (u64::from(dci) + 1),
                    &Self::endpoint_context(kind, ring),
                );
                self.enqueue.insert(dci, ring);
            }
            let (code, _) = self.command(CR_CONFIGURE_ENDPOINT, INPUT_CTX, u32::from(slot) << 24);
            assert_eq!(code, CC_SUCCESS);
        }

        /// Append a TRB to an endpoint's ring and return its address.
        fn queue(&mut self, dci: u8, param: u64, status: u32, control: u32) -> u64 {
            let addr = self.enqueue[&dci];
            self.put_trb(addr, param, status, control | TRB_CYCLE);
            self.enqueue.insert(dci, addr + TRB_SIZE);
            addr
        }

        fn doorbell(&mut self, slot: u8, dci: u8) {
            self.write32(DB_BASE + 4 * u64::from(slot), dci.into());
        }

        /// Queue a one-TRB bulk TD of `len` bytes at `buffer` and ring the doorbell.
        fn bulk(&mut self, slot: u8, dci: u8, buffer: u64, len: u32) -> u64 {
            let addr = self.queue(dci, buffer, len, (TR_NORMAL << 10) | TRB_IOC | TRB_ISP);
            self.doorbell(slot, dci);
            addr
        }

        fn submitted(&self) -> Vec<u64> {
            self.device
                .lock()
                .unwrap()
                .submitted
                .iter()
                .map(|t| t.id)
                .collect()
        }

        fn complete(&mut self, id: u64, status: TransferStatus, data: &[u8]) {
            self.xhci.device_event(
                0,
                DeviceEvent::Transfer(Completion {
                    id,
                    status,
                    actual: data.len(),
                    data: data.to_vec(),
                }),
            );
        }

        fn endpoint_state(&self, dci: u8) -> u32 {
            self.word(OUTPUT_CTX + CTX_SIZE * u64::from(dci)) & EP_STATE_MASK
        }
    }

    fn code(event: &Trb) -> u32 {
        event.status >> 24
    }

    fn residue(event: &Trb) -> u32 {
        event.status & 0xff_ffff
    }

    #[test]
    fn capabilities_describe_the_ports_and_register_blocks() {
        let mut guest = Guest::new();
        assert_eq!(
            guest.read32(0x00),
            0x0100_0040,
            "xHCI 1.0, 0x40 bytes of capabilities"
        );
        let params = guest.read32(0x04);
        assert_eq!(params & 0xff, MAX_SLOTS as u32);
        assert_eq!(params >> 24, PORTS as u32);
        assert_eq!(guest.read32(0x14), DB_BASE as u32);
        assert_eq!(guest.read32(0x18), RT_BASE as u32);
        // The extended capabilities: USB 2.0 on ports 1-4, USB 3.0 on 5-8, then no more.
        let at = u64::from(guest.read32(0x10) >> 16) * 4;
        assert_eq!(guest.read32(at), 0x0200_0402);
        assert_eq!(guest.read32(at + 8), 1 | (4 << 8));
        assert_eq!(guest.read32(at + 0x10), 0x0300_0002);
        assert_eq!(guest.read32(at + 0x18), 5 | (4 << 8));
        // A byte read of CAPLENGTH, as firmware does it.
        let mut byte = [0];
        guest.xhci.read(0, &mut byte);
        assert_eq!(byte, [0x40]);
        assert_eq!(guest.read32(OP_BASE + 4), USBSTS_HCH);
    }

    #[test]
    fn a_device_shows_on_a_port_of_its_speed() {
        let mut guest = Guest::with_device(Speed::Full);
        let portsc = guest.portsc(0);
        assert_ne!(portsc & PORTSC_CCS, 0);
        assert_eq!(
            portsc & PORTSC_PED,
            0,
            "a USB 2 port is enabled by its reset"
        );
        assert_eq!((portsc >> PORTSC_SPEED_SHIFT) & 0xf, 1);
        assert_eq!(guest.portsc(1) & PORTSC_CCS, 0);

        let mut guest = Guest::with_device(Speed::Super);
        let portsc = guest.portsc(USB2_PORTS as u64);
        assert_ne!(portsc & PORTSC_CCS, 0);
        assert_ne!(portsc & PORTSC_PED, 0, "a USB 3 port trains by itself");
        assert_eq!((portsc >> PORTSC_SPEED_SHIFT) & 0xf, 4);
    }

    #[test]
    fn starting_the_controller_reports_the_connected_port() {
        let mut guest = Guest::with_device(Speed::High);
        guest.start();
        let events = guest.events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind(), ER_PORT_STATUS_CHANGE);
        assert_eq!(events[0].param >> 24, 1, "port 1");
        assert_ne!(guest.read32(OP_BASE + 4) & USBSTS_PCD, 0);
        // Change bits are cleared by writing them.
        guest.write32(PORT_BASE, PORTSC_PP | PORTSC_CSC);
        assert_eq!(guest.portsc(0) & PORTSC_CSC, 0);
        assert_ne!(guest.portsc(0) & PORTSC_CCS, 0);
    }

    #[test]
    fn a_port_reset_lasts_until_the_device_is_reset() {
        let mut guest = Guest::with_device(Speed::Full);
        guest.start();
        guest.events();
        guest.write32(PORT_BASE, PORTSC_PP | PORTSC_PR);
        assert_eq!(guest.device.lock().unwrap().resets, 1);
        assert_ne!(guest.portsc(0) & PORTSC_PR, 0);
        assert!(guest.events().is_empty());

        guest.xhci.device_event(0, DeviceEvent::ResetDone);
        let portsc = guest.portsc(0);
        assert_eq!(portsc & PORTSC_PR, 0);
        assert_ne!(portsc & PORTSC_PED, 0);
        assert_ne!(portsc & PORTSC_PRC, 0);
        assert_eq!(portsc & PORTSC_PLS_MASK, PLS_U0 << PORTSC_PLS_SHIFT);
        assert_eq!(guest.events()[0].kind(), ER_PORT_STATUS_CHANGE);

        // An empty port has nothing to reset.
        guest.write32(PORT_BASE + PORT_REG_SIZE, PORTSC_PP | PORTSC_PR);
        assert_eq!(guest.portsc(1) & PORTSC_PR, 0);
    }

    #[test]
    fn addressing_a_device_starts_its_control_endpoint() {
        let mut guest = Guest::with_device(Speed::Full);
        let slot = guest.enumerate();
        assert_eq!(slot, 1);
        let state = guest.word(OUTPUT_CTX + 12);
        assert_eq!(state >> SLOT_STATE_SHIFT, SLOT_ADDRESSED);
        assert_eq!(state & 0xff, 1, "the guest's address is the slot's");
        assert_eq!(guest.endpoint_state(1), EpState::Running as u32);

        // A second slot, for a port with nothing on it.
        let (_, other) = guest.command(CR_ENABLE_SLOT, 0, 0);
        assert_eq!(other, 2);
        guest
            .mem
            .write_obj(OUTPUT_CTX + 0x800, GuestAddress(DCBAA + 16))
            .unwrap();
        guest
            .xhci
            .write_words(INPUT_CTX + CTX_SIZE, &[1 << 27, 2 << 16, 0, 0]);
        let (code, _) = guest.command(CR_ADDRESS_DEVICE, INPUT_CTX, 2 << 24);
        assert_eq!(code, CC_USB_TRANSACTION_ERROR);
        // And a command for a slot that was never enabled.
        let (code, _) = guest.command(CR_ADDRESS_DEVICE, INPUT_CTX, 5 << 24);
        assert_eq!(code, CC_SLOT_NOT_ENABLED);
        let (code, _) = guest.command(CR_DISABLE_SLOT, 0, 2 << 24);
        assert_eq!(code, CC_SUCCESS);
        assert_eq!(
            guest.command(CR_ENABLE_SLOT, 0, 0).1,
            2,
            "the slot is free again"
        );
    }

    #[test]
    fn blocking_set_address_leaves_the_slot_in_default_state() {
        let mut guest = Guest::with_device(Speed::Full);
        let slot = guest.prepare_slot();
        let (code, _) = guest.command(
            CR_ADDRESS_DEVICE,
            INPUT_CTX,
            (u32::from(slot) << 24) | TRB_BSR,
        );
        assert_eq!(code, CC_SUCCESS);
        assert_eq!(
            guest.word(OUTPUT_CTX + 12),
            SLOT_DEFAULT << SLOT_STATE_SHIFT
        );
    }

    #[test]
    fn controller_reset_drains_an_outstanding_port_reset() {
        let mut guest = Guest::with_device(Speed::High);
        guest.write32(PORT_BASE, PORTSC_PP | PORTSC_PR);
        guest.write32(OP_BASE, USBCMD_HCRST);
        guest.write32(PORT_BASE, PORTSC_PP | PORTSC_PR);
        assert_eq!(guest.device.lock().unwrap().resets, 1);
        guest.xhci.device_event(0, DeviceEvent::ResetDone);
        assert_ne!(guest.portsc(0) & PORTSC_PR, 0);
        assert_eq!(guest.device.lock().unwrap().resets, 2);
        guest.xhci.device_event(0, DeviceEvent::ResetDone);
        assert_eq!(guest.portsc(0) & PORTSC_PR, 0);
    }

    #[test]
    fn a_failed_read_keeps_the_bytes_transferred() {
        let mut guest = Guest::with_device(Speed::High);
        let slot = guest.enumerate();
        guest.configure(slot);
        guest.bulk(slot, BULK_IN, BUFFERS, 8);
        guest.complete(guest.submitted()[0], TransferStatus::Error, &[1, 2, 3]);
        let events = guest.events();
        assert_eq!(code(&events[0]), CC_USB_TRANSACTION_ERROR);
        assert_eq!(residue(&events[0]), 5);
        assert_eq!(guest.word(BUFFERS), 0x030201);
    }

    #[test]
    fn attaching_to_a_running_controller_reports_the_port() {
        let mut guest = Guest::new();
        guest.start();
        let device = TestDevice(Speed::High, guest.device.clone());
        assert_eq!(guest.xhci.attach(Box::new(device)), Some(0));
        let events = guest.events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].param, 1 << 24);
    }

    #[test]
    fn only_one_slot_can_address_a_port() {
        let mut guest = Guest::with_device(Speed::High);
        let first = guest.enumerate();
        let (_, second) = guest.command(CR_ENABLE_SLOT, 0, 0);
        let address = |slot: u8| u32::from(slot) << 24;
        assert_eq!(
            guest
                .command(CR_ADDRESS_DEVICE, INPUT_CTX, address(second))
                .0,
            CC_TRB_ERROR
        );
        assert_eq!(
            guest
                .command(CR_ADDRESS_DEVICE, INPUT_CTX, address(first))
                .0,
            CC_CONTEXT_STATE_ERROR
        );
        assert_eq!(guest.xhci.slot_on_port(0), Some(first));
    }

    #[test]
    fn invalid_endpoint_type_leaves_the_device_addressed() {
        let mut guest = Guest::with_device(Speed::High);
        let slot = guest.enumerate();
        guest.xhci.write_words(INPUT_CTX, &[0, 1 | (1 << BULK_IN)]);
        assert_eq!(
            guest
                .command(CR_CONFIGURE_ENDPOINT, INPUT_CTX, u32::from(slot) << 24)
                .0,
            CC_PARAMETER_ERROR
        );
        assert_eq!(
            guest.word(OUTPUT_CTX + 12) >> SLOT_STATE_SHIFT,
            SLOT_ADDRESSED
        );
    }

    #[test]
    fn completions_free_space_for_waiting_transfers() {
        let mut guest = Guest::with_device(Speed::High);
        let slot = guest.enumerate();
        guest.configure(slot);
        guest.xhci.max_inflight = 64;
        guest.bulk(slot, BULK_IN, BUFFERS, 64);
        guest.bulk(slot, BULK_OUT, BUFFERS + 64, 64);
        let ids = guest.submitted();
        assert_eq!(ids.len(), 1);
        guest.complete(ids[0], TransferStatus::Completed, &[1; 64]);
        assert_eq!(guest.submitted().len(), 2);
    }

    #[test]
    fn aborting_a_pending_stop_allows_the_next_command_to_run() {
        let mut guest = Guest::with_device(Speed::High);
        let slot = guest.enumerate();
        guest.configure(slot);
        guest.bulk(slot, BULK_IN, BUFFERS, 64);
        let id = guest.submitted()[0];
        let ep = (u32::from(slot) << 24) | (u32::from(BULK_IN) << 16);
        let stop = guest.queue_command(0, ep | (CR_STOP_ENDPOINT << 10));
        let noop = guest.queue_command(0, CR_NOOP << 10);
        guest.write32(DB_BASE, 0);
        guest.write32(OP_BASE + 0x18, CRCR_CA);
        let events = guest.events();
        assert_eq!(
            (events[0].param, code(&events[0])),
            (stop, CC_COMMAND_ABORTED)
        );
        assert_eq!(
            (events[1].param, code(&events[1])),
            (noop, CC_COMMAND_RING_STOPPED)
        );
        guest.write32(DB_BASE, 0);
        guest.complete(id, TransferStatus::Cancelled, &[]);
        let events = guest.events();
        assert_eq!(events.len(), 1);
        assert_eq!((events[0].param, code(&events[0])), (noop, CC_SUCCESS));
    }

    #[test]
    fn a_control_read_fills_the_buffer_and_reports_each_stage() {
        let mut guest = Guest::with_device(Speed::Full);
        let slot = guest.enumerate();
        // GET_DESCRIPTOR(device), 18 bytes asked, as Linux lays it out.
        let setup = u64::from_le_bytes([0x80, 6, 0, 1, 0, 0, 18, 0]);
        guest.queue(1, setup, 8, (TR_SETUP << 10) | TRB_IDT | (3 << 16));
        let data = guest.queue(1, BUFFERS, 18, (TR_DATA << 10) | TRB_ISP | (1 << 16));
        let status = guest.queue(1, 0, 0, (TR_STATUS << 10) | TRB_IOC);
        guest.doorbell(slot, 1);

        {
            let log = guest.device.lock().unwrap();
            let transfer = &log.submitted[0];
            assert_eq!(transfer.kind, TransferKind::Control);
            assert_eq!(transfer.setup, setup.to_le_bytes());
            assert_eq!(transfer.length, 18);
            assert!(transfer.is_in());
        }
        assert!(guest.events().is_empty());

        // The device answers with 8 bytes only.
        let id = guest.submitted()[0];
        guest.complete(id, TransferStatus::Completed, &[7; 8]);
        let mut buffer = [0; 9];
        guest
            .mem
            .read_slice(&mut buffer, GuestAddress(BUFFERS))
            .unwrap();
        assert_eq!(buffer, [7, 7, 7, 7, 7, 7, 7, 7, 0]);
        let events = guest.events();
        assert_eq!(events.len(), 2);
        assert_eq!((events[0].param, code(&events[0])), (data, CC_SHORT_PACKET));
        assert_eq!(residue(&events[0]), 10);
        assert_eq!((events[1].param, code(&events[1])), (status, CC_SUCCESS));
        assert_eq!(events[1].control >> 16, (u32::from(slot) << 8) | 1);
    }

    #[test]
    fn a_control_write_carries_its_data_stage() {
        let mut guest = Guest::with_device(Speed::Full);
        let slot = guest.enumerate();
        guest
            .mem
            .write_slice(&[1, 2, 3], GuestAddress(BUFFERS))
            .unwrap();
        let setup = u64::from_le_bytes([0x21, 0x20, 0, 0, 0, 0, 3, 0]);
        guest.queue(1, setup, 8, (TR_SETUP << 10) | TRB_IDT | (2 << 16));
        guest.queue(1, BUFFERS, 3, TR_DATA << 10);
        let status = guest.queue(1, 0, 0, (TR_STATUS << 10) | TRB_IOC | (1 << 16));
        guest.doorbell(slot, 1);
        assert_eq!(guest.device.lock().unwrap().submitted[0].data, [1, 2, 3]);

        // One control transfer at a time: a second waits for the first.
        guest.queue(
            1,
            setup & !0xff_0000_0000_0000,
            8,
            (TR_SETUP << 10) | TRB_IDT,
        );
        guest.queue(1, 0, 0, (TR_STATUS << 10) | TRB_IOC | (1 << 16));
        guest.doorbell(slot, 1);
        assert_eq!(guest.submitted().len(), 1);

        guest.xhci.device_event(
            0,
            DeviceEvent::Transfer(Completion {
                id: guest.submitted()[0],
                status: TransferStatus::Completed,
                actual: 3,
                data: Vec::new(),
            }),
        );
        let events = guest.events();
        assert_eq!(events.len(), 1);
        assert_eq!((events[0].param, code(&events[0])), (status, CC_SUCCESS));
        assert_eq!(guest.submitted().len(), 2, "the second transfer follows");
    }

    #[test]
    fn bulk_transfers_are_pipelined_and_complete_in_ring_order() {
        let mut guest = Guest::with_device(Speed::High);
        let slot = guest.enumerate();
        guest.configure(slot);
        assert_eq!(
            guest.word(OUTPUT_CTX + 12) >> SLOT_STATE_SHIFT,
            SLOT_CONFIGURED
        );
        assert_eq!(guest.endpoint_state(BULK_IN), EpState::Running as u32);

        let first = guest.bulk(slot, BULK_IN, BUFFERS, 64);
        let second = guest.bulk(slot, BULK_IN, BUFFERS + 0x100, 64);
        let ids = guest.submitted();
        assert_eq!(ids.len(), 2);
        {
            let log = guest.device.lock().unwrap();
            assert_eq!(log.submitted[0].endpoint, 0x81);
            assert_eq!(log.submitted[0].kind, TransferKind::Bulk);
            assert_eq!(log.submitted[0].length, 64);
        }

        // The second one's completion waits for the first one's.
        guest.complete(ids[1], TransferStatus::Completed, &[2; 64]);
        assert!(guest.events().is_empty());
        guest.complete(ids[0], TransferStatus::Completed, &[1; 4]);
        let events = guest.events();
        assert_eq!(events.len(), 2);
        assert_eq!(
            (events[0].param, code(&events[0])),
            (first, CC_SHORT_PACKET)
        );
        assert_eq!(residue(&events[0]), 60);
        assert_eq!((events[1].param, code(&events[1])), (second, CC_SUCCESS));
        assert_eq!(residue(&events[1]), 0);
        assert_eq!(guest.word(BUFFERS), 0x0101_0101);
        assert_eq!(guest.word(BUFFERS + 0x100), 0x0202_0202);
    }

    #[test]
    fn a_bulk_write_gathers_chained_and_immediate_trbs() {
        let mut guest = Guest::with_device(Speed::High);
        let slot = guest.enumerate();
        guest.configure(slot);
        guest
            .mem
            .write_slice(b"abc", GuestAddress(BUFFERS))
            .unwrap();
        guest.queue(BULK_OUT, BUFFERS, 3, (TR_NORMAL << 10) | TRB_CHAIN);
        let immediate = u64::from_le_bytes(*b"de\0\0\0\0\0\0");
        let last = guest.queue(
            BULK_OUT,
            immediate,
            2,
            (TR_NORMAL << 10) | TRB_IDT | TRB_IOC,
        );
        guest.doorbell(slot, BULK_OUT);
        {
            let log = guest.device.lock().unwrap();
            assert_eq!(log.submitted[0].endpoint, 0x02);
            assert_eq!(log.submitted[0].data, b"abcde");
        }
        guest.xhci.device_event(
            0,
            DeviceEvent::Transfer(Completion {
                id: guest.submitted()[0],
                status: TransferStatus::Completed,
                actual: 5,
                data: Vec::new(),
            }),
        );
        let events = guest.events();
        assert_eq!(events.len(), 1);
        assert_eq!(
            (events[0].param, code(&events[0]), residue(&events[0])),
            (last, CC_SUCCESS, 0)
        );
    }

    #[test]
    fn a_td_the_guest_is_still_writing_is_left_alone() {
        let mut guest = Guest::with_device(Speed::High);
        let slot = guest.enumerate();
        guest.configure(slot);
        // The first TRB is chained to one that is not the controller's yet.
        guest.queue(BULK_OUT, BUFFERS, 4, (TR_NORMAL << 10) | TRB_CHAIN);
        guest.doorbell(slot, BULK_OUT);
        assert!(guest.submitted().is_empty());
        guest.queue(BULK_OUT, BUFFERS, 4, (TR_NORMAL << 10) | TRB_IOC);
        guest.doorbell(slot, BULK_OUT);
        assert_eq!(guest.device.lock().unwrap().submitted[0].data.len(), 8);
    }

    #[test]
    fn an_event_data_trb_reports_the_bytes_of_its_td() {
        let mut guest = Guest::with_device(Speed::High);
        let slot = guest.enumerate();
        guest.configure(slot);
        guest.queue(BULK_IN, BUFFERS, 32, (TR_NORMAL << 10) | TRB_CHAIN);
        guest.queue(BULK_IN, BUFFERS + 32, 32, (TR_NORMAL << 10) | TRB_CHAIN);
        guest.queue(BULK_IN, 0xfeed_0000, 0, (TR_EVENT_DATA << 10) | TRB_IOC);
        guest.doorbell(slot, BULK_IN);
        let id = guest.submitted()[0];
        guest.complete(id, TransferStatus::Completed, &[9; 40]);
        let events = guest.events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].param, 0xfeed_0000);
        assert_ne!(events[0].control & TRB_EVENT_DATA, 0);
        assert_eq!(
            (code(&events[0]), residue(&events[0])),
            (CC_SHORT_PACKET, 40)
        );
    }

    #[test]
    fn a_stall_halts_the_endpoint_until_it_is_reset_and_moved_on() {
        let mut guest = Guest::with_device(Speed::High);
        let slot = guest.enumerate();
        guest.configure(slot);
        let stalled = guest.bulk(slot, BULK_IN, BUFFERS, 64);
        let after = guest.bulk(slot, BULK_IN, BUFFERS, 64);
        let ids = guest.submitted();
        guest.complete(ids[0], TransferStatus::Stalled, &[]);

        let events = guest.events();
        assert_eq!(events.len(), 1);
        assert_eq!((events[0].param, code(&events[0])), (stalled, CC_STALL));
        assert_eq!(residue(&events[0]), 64);
        assert_eq!(guest.endpoint_state(BULK_IN), EpState::Halted as u32);
        // The dequeue pointer stays on the failed TD, and what followed it is called back.
        assert_eq!(
            guest.word(OUTPUT_CTX + CTX_SIZE * 3 + 8),
            stalled as u32 | 1
        );
        assert_eq!(guest.device.lock().unwrap().cancelled, [ids[1]]);
        guest.complete(ids[1], TransferStatus::Cancelled, &[]);
        assert!(guest.events().is_empty());
        // A halted endpoint ignores its doorbell.
        guest.doorbell(slot, BULK_IN);
        assert_eq!(guest.submitted().len(), 2);

        let ep = (u32::from(slot) << 24) | (u32::from(BULK_IN) << 16);
        assert_eq!(
            guest.command(CR_STOP_ENDPOINT, 0, ep).0,
            CC_CONTEXT_STATE_ERROR
        );
        assert_eq!(guest.command(CR_RESET_ENDPOINT, 0, ep).0, CC_SUCCESS);
        assert_eq!(guest.endpoint_state(BULK_IN), EpState::Stopped as u32);
        assert_eq!(
            guest.command(CR_SET_TR_DEQUEUE, after | 1, ep).0,
            CC_SUCCESS
        );
        guest.doorbell(slot, BULK_IN);
        assert_eq!(guest.endpoint_state(BULK_IN), EpState::Running as u32);
        let ids = guest.submitted();
        assert_eq!(ids.len(), 3);
        guest.complete(ids[2], TransferStatus::Completed, &[5; 64]);
        assert_eq!(guest.events()[0].param, after);
    }

    #[test]
    fn stopping_an_endpoint_waits_for_its_transfers_and_keeps_their_data() {
        let mut guest = Guest::with_device(Speed::High);
        let slot = guest.enumerate();
        guest.configure(slot);
        let first = guest.bulk(slot, BULK_IN, BUFFERS, 64);
        let second = guest.bulk(slot, BULK_IN, BUFFERS + 0x100, 64);
        guest.bulk(slot, BULK_IN, BUFFERS + 0x200, 64);
        let ids = guest.submitted();

        let ep = (u32::from(slot) << 24) | (u32::from(BULK_IN) << 16);
        let stop = guest.queue_command(0, ep | (CR_STOP_ENDPOINT << 10));
        let noop = guest.queue_command(0, CR_NOOP << 10);
        guest.write32(DB_BASE, 0);
        // Newest first, and no command completes before the transfers are back.
        assert_eq!(
            guest.device.lock().unwrap().cancelled,
            [ids[2], ids[1], ids[0]]
        );
        assert!(guest.events().is_empty());
        guest.doorbell(slot, BULK_IN);

        guest.complete(ids[2], TransferStatus::Cancelled, &[]);
        guest.complete(ids[1], TransferStatus::Cancelled, &[]);
        assert!(guest.events().is_empty());
        // The first one had finished on the host before its cancellation.
        guest.complete(ids[0], TransferStatus::Completed, &[3; 64]);
        let events = guest.events();
        assert_eq!(events.len(), 3);
        assert_eq!((events[0].kind(), events[0].param), (ER_TRANSFER, first));
        assert_eq!((events[1].param, code(&events[1])), (stop, CC_SUCCESS));
        assert_eq!((events[2].param, code(&events[2])), (noop, CC_SUCCESS));
        assert_eq!(guest.endpoint_state(BULK_IN), EpState::Stopped as u32);
        assert_eq!(guest.word(OUTPUT_CTX + CTX_SIZE * 3 + 8), second as u32 | 1);

        // The doorbell restarts the endpoint from the TDs that did not run.
        guest.doorbell(slot, BULK_IN);
        let ids = guest.submitted();
        assert_eq!(ids.len(), 5);
        guest.complete(ids[3], TransferStatus::Completed, &[4; 64]);
        assert_eq!(guest.events()[0].param, second);
    }

    #[test]
    fn stopping_an_idle_endpoint_completes_at_once() {
        let mut guest = Guest::with_device(Speed::High);
        let slot = guest.enumerate();
        guest.configure(slot);
        let ep = (u32::from(slot) << 24) | (u32::from(BULK_OUT) << 16);
        assert_eq!(guest.command(CR_STOP_ENDPOINT, 0, ep).0, CC_SUCCESS);
        assert_eq!(guest.endpoint_state(BULK_OUT), EpState::Stopped as u32);
        assert_eq!(
            guest.command(CR_RESET_ENDPOINT, 0, ep).0,
            CC_CONTEXT_STATE_ERROR
        );
        let unknown = (u32::from(slot) << 24) | (9 << 16);
        assert_eq!(
            guest.command(CR_STOP_ENDPOINT, 0, unknown).0,
            CC_EP_NOT_ENABLED
        );
    }

    #[test]
    fn a_transfer_cancelled_after_moving_data_completes_short() {
        let mut guest = Guest::with_device(Speed::High);
        let slot = guest.enumerate();
        guest.configure(slot);
        let td = guest.bulk(slot, BULK_IN, BUFFERS, 64);
        let ids = guest.submitted();
        let ep = (u32::from(slot) << 24) | (u32::from(BULK_IN) << 16);
        guest.queue_command(0, ep | (CR_STOP_ENDPOINT << 10));
        guest.write32(DB_BASE, 0);
        guest.complete(ids[0], TransferStatus::Cancelled, &[8; 16]);
        let events = guest.events();
        assert_eq!((events[0].param, code(&events[0])), (td, CC_SHORT_PACKET));
        assert_eq!(residue(&events[0]), 48);
        assert_eq!(events[1].kind(), ER_COMMAND_COMPLETE);
        assert_eq!(guest.word(BUFFERS), 0x0808_0808);
    }

    #[test]
    fn events_wait_for_room_in_the_event_ring() {
        let mut guest = Guest::new();
        guest.start();
        // One entry of the ring always stays free.
        let commands = EVENT_RING_SIZE as usize + 4;
        for _ in 0..commands {
            guest.queue_command(0, CR_NOOP << 10);
        }
        guest.write32(DB_BASE, 0);
        let unread = |guest: &Guest| {
            (0..EVENT_RING_SIZE)
                .filter(|i| guest.word(EVENT_RING + i * TRB_SIZE + 12) & TRB_CYCLE != 0)
                .count()
        };
        assert_eq!(unread(&guest), EVENT_RING_SIZE as usize - 1);
        // Reading them makes room for the rest, across the ring's wrap.
        let events = guest.events();
        assert_eq!(events.len(), commands);
        for (i, event) in events.iter().enumerate() {
            assert_eq!(event.param, CMD_RING + i as u64 * TRB_SIZE);
        }
    }

    #[test]
    fn the_command_ring_follows_links_and_stops_when_told() {
        let mut guest = Guest::new();
        guest.start();
        guest.queue_command(0, CR_NOOP << 10);
        // A link to the ring's start, toggling the cycle.
        guest.put_trb(
            guest.command_enqueue,
            CMD_RING,
            0,
            (TR_LINK << 10) | TRB_TOGGLE_CYCLE | TRB_CYCLE,
        );
        guest.write32(DB_BASE, 0);
        assert_eq!(guest.events().len(), 1);
        assert_ne!(guest.read32(OP_BASE + 0x18) & CRCR_CRR, 0);
        // The next lap's TRBs have the cycle bit clear.
        guest.put_trb(CMD_RING, 0, 0, CR_NOOP << 10);
        guest.write32(DB_BASE, 0);
        let events = guest.events();
        assert_eq!((events[0].param, code(&events[0])), (CMD_RING, CC_SUCCESS));

        guest.write32(OP_BASE + 0x18, CRCR_CA);
        assert_eq!(code(&guest.events()[0]), CC_COMMAND_RING_STOPPED);
        assert_eq!(guest.read32(OP_BASE + 0x18) & CRCR_CRR, 0);
        // An unknown command is refused.
        guest.command_enqueue = CMD_RING + TRB_SIZE;
        guest.put_trb(CMD_RING + TRB_SIZE, 0, 0, 60 << 10);
        guest.write32(DB_BASE, 0);
        assert_eq!(code(&guest.events()[0]), CC_TRB_ERROR);
    }

    #[test]
    fn the_interrupt_is_a_level_until_acknowledged_or_a_message() {
        let mut guest = Guest::new();
        guest.start();
        guest.queue_command(0, CR_NOOP << 10);
        guest.queue_command(0, CR_NOOP << 10);
        guest.write32(DB_BASE, 0);
        // One assertion for both events: the handler has not moved the dequeue pointer.
        assert_eq!(guest.line.raised.load(Ordering::SeqCst), 1);
        assert!(guest.line.asserted.load(Ordering::SeqCst));
        assert_ne!(guest.read32(OP_BASE + 4) & USBSTS_EINT, 0);
        assert_ne!(guest.read32(RT_BASE + 0x20) & IMAN_IP, 0);
        guest.write32(RT_BASE + 0x20, IMAN_IE | IMAN_IP);
        assert!(!guest.line.asserted.load(Ordering::SeqCst));
        assert_eq!(guest.read32(RT_BASE + 0x20), IMAN_IE);
        // Acknowledging one event of two asks for the handler again.
        guest.event().unwrap();
        assert_eq!(guest.line.raised.load(Ordering::SeqCst), 2);
        guest.write32(RT_BASE + 0x20, IMAN_IE | IMAN_IP);
        guest.event().unwrap();
        assert_eq!(guest.line.raised.load(Ordering::SeqCst), 2);

        // A message leaves nothing pending.
        guest.line.message.store(true, Ordering::SeqCst);
        guest.queue_command(0, CR_NOOP << 10);
        guest.write32(DB_BASE, 0);
        assert_eq!(guest.line.raised.load(Ordering::SeqCst), 3);
        assert_eq!(guest.read32(RT_BASE + 0x20), IMAN_IE);

        // With interrupts off the event is only flagged.
        guest.events();
        guest.write32(OP_BASE, USBCMD_RS);
        guest.queue_command(0, CR_NOOP << 10);
        guest.write32(DB_BASE, 0);
        assert_eq!(guest.line.raised.load(Ordering::SeqCst), 3);
        assert_ne!(guest.read32(RT_BASE + 0x20) & IMAN_IP, 0);
    }

    #[test]
    fn an_unplugged_device_fails_its_transfers_and_leaves_its_port() {
        let mut guest = Guest::with_device(Speed::High);
        let slot = guest.enumerate();
        guest.configure(slot);
        let td = guest.bulk(slot, BULK_IN, BUFFERS, 64);
        let ids = guest.submitted();
        guest.xhci.device_event(0, DeviceEvent::Detached);

        let events = guest.events();
        assert_eq!(events.len(), 2);
        assert_eq!(
            (events[0].param, code(&events[0])),
            (td, CC_USB_TRANSACTION_ERROR)
        );
        assert_eq!(events[1].kind(), ER_PORT_STATUS_CHANGE);
        let portsc = guest.portsc(0);
        assert_eq!(portsc & (PORTSC_CCS | PORTSC_PED), 0);
        assert_ne!(portsc & PORTSC_CSC, 0);
        // A late completion and a new transfer find no device.
        guest.complete(ids[0], TransferStatus::Completed, &[1; 64]);
        assert!(guest.events().is_empty());
        let out = guest.bulk(slot, BULK_OUT, BUFFERS, 8);
        let events = guest.events();
        assert_eq!(
            (events[0].param, code(&events[0])),
            (out, CC_USB_TRANSACTION_ERROR)
        );
        assert_eq!(guest.submitted().len(), 1);
        // The driver can still tear the slot down.
        assert_eq!(
            guest.command(CR_DISABLE_SLOT, 0, u32::from(slot) << 24).0,
            CC_SUCCESS
        );
    }

    #[test]
    fn isochronous_transfers_fail_without_halting_and_no_ops_succeed() {
        let mut guest = Guest::with_device(Speed::High);
        let slot = guest.enumerate();
        // An isochronous IN endpoint 3 beside a no-op on the control endpoint.
        let (dci, ring) = (7u8, 0xa000u64);
        guest.xhci.write_words(INPUT_CTX, &[0, 1 | (1 << dci)]);
        guest.xhci.write_words(
            INPUT_CTX + CTX_SIZE * (u64::from(dci) + 1),
            &Guest::endpoint_context(5, ring),
        );
        guest.enqueue.insert(dci, ring);
        let configured = guest.command(CR_CONFIGURE_ENDPOINT, INPUT_CTX, u32::from(slot) << 24);
        assert_eq!(configured.0, CC_SUCCESS);

        let first = guest.queue(dci, BUFFERS, 64, (TR_ISOCH << 10) | TRB_IOC);
        let second = guest.queue(dci, BUFFERS, 64, (TR_ISOCH << 10) | TRB_IOC);
        guest.doorbell(slot, dci);
        let events = guest.events();
        assert_eq!(events.len(), 2);
        assert_eq!(
            (events[0].param, code(&events[0])),
            (first, CC_USB_TRANSACTION_ERROR)
        );
        assert_eq!(events[1].param, second);
        assert_eq!(guest.endpoint_state(dci), EpState::Running as u32);
        assert!(guest.submitted().is_empty());

        let noop = guest.queue(1, 0, 0, (TR_NOOP << 10) | TRB_IOC);
        guest.doorbell(slot, 1);
        let events = guest.events();
        assert_eq!((events[0].param, code(&events[0])), (noop, CC_SUCCESS));
    }

    #[test]
    fn a_misplaced_trb_puts_the_endpoint_in_error() {
        let mut guest = Guest::with_device(Speed::Full);
        let slot = guest.enumerate();
        // A data stage with no setup stage before it.
        let data = guest.queue(1, BUFFERS, 8, (TR_DATA << 10) | TRB_IOC);
        guest.doorbell(slot, 1);
        let events = guest.events();
        assert_eq!((events[0].param, code(&events[0])), (data, CC_TRB_ERROR));
        assert_eq!(guest.endpoint_state(1), EpState::Error as u32);
        // Moving the dequeue pointer past it revives the endpoint.
        let ep = (u32::from(slot) << 24) | (1 << 16);
        let next = guest.enqueue[&1];
        assert_eq!(guest.command(CR_SET_TR_DEQUEUE, next | 1, ep).0, CC_SUCCESS);
        let noop = guest.queue(1, 0, 0, (TR_NOOP << 10) | TRB_IOC);
        guest.doorbell(slot, 1);
        assert_eq!(guest.events()[0].param, noop);
    }

    #[test]
    fn resetting_the_device_or_the_controller_calls_back_what_is_in_flight() {
        let mut guest = Guest::with_device(Speed::High);
        let slot = guest.enumerate();
        guest.configure(slot);
        guest.bulk(slot, BULK_IN, BUFFERS, 64);
        let ids = guest.submitted();
        let reset = guest.command(CR_RESET_DEVICE, 0, u32::from(slot) << 24);
        assert_eq!(reset.0, CC_SUCCESS);
        assert_eq!(guest.device.lock().unwrap().cancelled, [ids[0]]);
        assert_eq!(
            guest.word(OUTPUT_CTX + 12),
            SLOT_DEFAULT << SLOT_STATE_SHIFT
        );
        assert_eq!(guest.endpoint_state(BULK_IN), 0, "disabled");
        assert_eq!(guest.endpoint_state(1), EpState::Running as u32);
        // Its completion is for nobody.
        guest.complete(ids[0], TransferStatus::Cancelled, &[]);
        assert!(guest.events().is_empty());

        // A controller reset forgets the slots without touching the guest's contexts.
        let setup = u64::from_le_bytes([0x80, 6, 0, 1, 0, 0, 18, 0]);
        guest.queue(1, setup, 8, (TR_SETUP << 10) | TRB_IDT | (3 << 16));
        guest.queue(1, BUFFERS, 18, (TR_DATA << 10) | (1 << 16));
        guest.queue(1, 0, 0, (TR_STATUS << 10) | TRB_IOC);
        guest.doorbell(slot, 1);
        let id = *guest.submitted().last().unwrap();
        let context = guest.word(OUTPUT_CTX + CTX_SIZE);
        guest.write32(OP_BASE, USBCMD_HCRST);
        assert_eq!(guest.device.lock().unwrap().cancelled.last(), Some(&id));
        assert_eq!(guest.read32(OP_BASE), 0);
        assert_eq!(guest.read32(OP_BASE + 4), USBSTS_HCH);
        assert_eq!(guest.word(OUTPUT_CTX + CTX_SIZE), context);
        let portsc = guest.portsc(0);
        assert_ne!(portsc & PORTSC_CSC, 0, "the device is found again");
        assert_eq!(portsc & PORTSC_PED, 0);
    }

    #[test]
    fn evaluate_context_updates_the_control_endpoint_packet_size() {
        let mut guest = Guest::with_device(Speed::Full);
        let slot = guest.enumerate();
        guest.xhci.write_words(INPUT_CTX, &[0, 2]);
        guest.xhci.write_words(
            INPUT_CTX + 2 * CTX_SIZE,
            &[0, (4 << 3) | (8 << 16), 0, 0, 0],
        );
        let evaluated = guest.command(CR_EVALUATE_CONTEXT, INPUT_CTX, u32::from(slot) << 24);
        assert_eq!(evaluated.0, CC_SUCCESS);
        assert_eq!(guest.word(OUTPUT_CTX + CTX_SIZE + 4) >> 16, 8);
        // The ring is where it was.
        assert_eq!(guest.word(OUTPUT_CTX + CTX_SIZE + 8), EP0_RING as u32 | 1);
    }
}
