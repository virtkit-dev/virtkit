// Copyright 2026 The virtkit Authors.
// SPDX-License-Identifier: Apache-2.0

//! The xHCI controller ([`xhci`]) connects USB devices to the guest through PCI ([`xhci_pci`]).
//! The [`usbfs`] module passes host USB devices through to the guest. The [`hid`] module emulates
//! a keyboard and tablet for display input. See VENDOR.md for these local patches.
//!
//! Control, bulk and interrupt transfers are relayed. Isochronous endpoints can be
//! configured but every transfer on them fails; streams and hubs behind a root port are
//! not offered.

use std::sync::Arc;

pub mod hid;
#[cfg(target_os = "linux")]
pub mod usbfs;
pub mod xhci;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod xhci_pci;

/// The speed a device runs at, which picks its root port: USB 2 ports for the first three,
/// USB 3 ports for `Super`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Speed {
    Low,
    Full,
    High,
    Super,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferKind {
    Control,
    Bulk,
    Interrupt,
}

/// One transfer for a device: a whole control transfer (setup, data, status) or one
/// bulk/interrupt transfer.
#[derive(Debug)]
pub struct Transfer {
    /// Names the transfer in its [`Completion`] and in [`UsbDevice::cancel`].
    pub id: u64,
    /// `bEndpointAddress`: the endpoint number, with bit 7 set for IN. 0 for control.
    pub endpoint: u8,
    pub kind: TransferKind,
    /// The setup packet of a control transfer, whose bit 7 of byte 0 gives the direction
    /// of the data stage.
    pub setup: [u8; 8],
    /// The bytes to send, for an OUT transfer.
    pub data: Vec<u8>,
    /// How many bytes the guest's buffers take, for an IN transfer.
    pub length: usize,
}

impl Transfer {
    /// Whether data flows from the device to the guest.
    pub fn is_in(&self) -> bool {
        match self.kind {
            TransferKind::Control => self.setup[0] & 0x80 != 0,
            _ => self.endpoint & 0x80 != 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferStatus {
    /// Done, possibly with fewer bytes than asked for.
    Completed,
    Stalled,
    Babble,
    /// A transaction error: CRC, timeout, protocol.
    Error,
    NoDevice,
    /// Ended by [`UsbDevice::cancel`]; the bytes moved before it took effect still count.
    Cancelled,
}

#[derive(Debug)]
pub struct Completion {
    pub id: u64,
    pub status: TransferStatus,
    /// The bytes received (IN), or how many were sent (OUT, `data` empty).
    pub actual: usize,
    pub data: Vec<u8>,
}

/// What a device tells the controller, from any thread.
#[derive(Debug)]
pub enum DeviceEvent {
    Transfer(Completion),
    /// The bus reset [`UsbDevice::reset`] asked for is over.
    ResetDone,
    /// The device is gone from the host. Its unfinished transfers get no completion.
    Detached,
}

pub type EventSink = Arc<dyn Fn(DeviceEvent) + Send + Sync>;

/// A device on a root port. The controller calls it with its own lock held, so no method
/// may block on I/O or call the sink before returning: answers come later, from another
/// thread. A host backend handles configuration, interface selection and clearing an
/// endpoint halt through the corresponding USB control requests.
pub trait UsbDevice: Send {
    fn speed(&self) -> Speed;
    /// Called once, before any other request.
    fn start(&mut self, sink: EventSink) -> std::io::Result<()>;
    /// Every transfer submitted gets one [`Completion`], unless the device detaches first.
    /// Transfers on each endpoint complete in submission order. A cancelled transfer may
    /// complete before earlier transfers on the same endpoint.
    fn submit(&mut self, transfer: Transfer);
    /// End a submitted transfer early. It still completes, as `Cancelled` unless it was
    /// already done.
    fn cancel(&mut self, id: u64);
    /// Reset the device on its bus; answered by [`DeviceEvent::ResetDone`].
    fn reset(&mut self);
}
