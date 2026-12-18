// Copyright 2026 The virtkit Authors.
// SPDX-License-Identifier: Apache-2.0

//! Emulated USB HID devices for a display's input (local patch, see VENDOR.md): a boot
//! keyboard and an absolute pointer (a tablet), full-speed devices every guest has a class
//! driver for. A [`Keyboard`] or [`Tablet`] handle feeds them from any thread; each device
//! answers the controller from a thread of its own, one report per interrupt IN transfer.

use std::collections::VecDeque;
use std::sync::mpsc::{Receiver, Sender, channel};

use super::{
    Completion, DeviceEvent, EventSink, Speed, Transfer, TransferKind, TransferStatus, UsbDevice,
};

/// The interrupt IN endpoint both devices report on.
const ENDPOINT_IN: u8 = 0x81;
/// Reports a guest has not read yet, beyond which the newest replaces the last queued one.
const MAX_QUEUED_REPORTS: usize = 256;
/// The largest coordinate of the tablet's axes, the top and right edges.
pub const TABLET_MAX: u16 = 0x7fff;

/// The HID boot keyboard report descriptor (HID 1.11 appendix B.1), with every usage up to
/// 0xff: modifiers, a reserved byte, six key slots; five LEDs out.
const KEYBOARD_REPORT_DESCRIPTOR: &[u8] = &[
    0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, // Generic Desktop, Keyboard, Application
    0x05, 0x07, 0x19, 0xe0, 0x29, 0xe7, 0x15, 0x00, 0x25, 0x01, // modifiers E0-E7
    0x75, 0x01, 0x95, 0x08, 0x81, 0x02, // 8 bits, input
    0x95, 0x01, 0x75, 0x08, 0x81, 0x01, // reserved byte
    0x95, 0x05, 0x75, 0x01, 0x05, 0x08, 0x19, 0x01, 0x29, 0x05, 0x91, 0x02, // 5 LEDs
    0x95, 0x01, 0x75, 0x03, 0x91, 0x01, // LED padding
    0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x26, 0xff, 0x00, // six keys, 0-255
    0x05, 0x07, 0x19, 0x00, 0x29, 0xff, 0x81, 0x00, // key usages, array input
    0xc0,
];

/// An absolute pointer: three buttons, X and Y in 0..=[`TABLET_MAX`], a relative wheel.
const TABLET_REPORT_DESCRIPTOR: &[u8] = &[
    0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, // Generic Desktop, Mouse, Application
    0x09, 0x01, 0xa1, 0x00, // Pointer, Physical
    0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01, // buttons 1-3
    0x95, 0x03, 0x75, 0x01, 0x81, 0x02, // 3 bits, input
    0x95, 0x01, 0x75, 0x05, 0x81, 0x01, // padding
    0x05, 0x01, 0x09, 0x30, 0x09, 0x31, // X, Y
    0x15, 0x00, 0x26, 0xff, 0x7f, 0x35, 0x00, 0x46, 0xff, 0x7f, // 0-0x7fff
    0x75, 0x10, 0x95, 0x02, 0x81, 0x02, // 2 x 16 bits, absolute
    0x09, 0x38, 0x15, 0x81, 0x25, 0x7f, 0x35, 0x00, 0x45, 0x00, // wheel, -127..127
    0x75, 0x08, 0x95, 0x01, 0x81, 0x06, // 8 bits, relative
    0xc0, 0xc0,
];

const VENDOR_ID: u16 = 0x0627;
const PRODUCT_ID: u16 = 0x0001;

const GET_STATUS: u8 = 0;
const CLEAR_FEATURE: u8 = 1;
const SET_FEATURE: u8 = 3;
const SET_ADDRESS: u8 = 5;
const GET_DESCRIPTOR: u8 = 6;
const GET_CONFIGURATION: u8 = 8;
const SET_CONFIGURATION: u8 = 9;
const GET_INTERFACE: u8 = 10;
const SET_INTERFACE: u8 = 11;
const HID_GET_REPORT: u8 = 1;
const HID_GET_IDLE: u8 = 2;
const HID_GET_PROTOCOL: u8 = 3;
const HID_SET_REPORT: u8 = 9;
const HID_SET_IDLE: u8 = 10;
const HID_SET_PROTOCOL: u8 = 11;

const DESCRIPTOR_DEVICE: u8 = 1;
const DESCRIPTOR_CONFIGURATION: u8 = 2;
const DESCRIPTOR_STRING: u8 = 3;
const DESCRIPTOR_HID: u8 = 0x21;
const DESCRIPTOR_REPORT: u8 = 0x22;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Keyboard,
    Tablet,
}

impl Kind {
    fn report_descriptor(self) -> &'static [u8] {
        match self {
            Kind::Keyboard => KEYBOARD_REPORT_DESCRIPTOR,
            Kind::Tablet => TABLET_REPORT_DESCRIPTOR,
        }
    }

    fn product(self) -> &'static str {
        match self {
            Kind::Keyboard => "virtkit USB Keyboard",
            Kind::Tablet => "virtkit USB Tablet",
        }
    }

    fn report_len(self) -> u16 {
        match self {
            Kind::Keyboard => 8,
            Kind::Tablet => 6,
        }
    }

    fn device_descriptor(self) -> Vec<u8> {
        let mut d = vec![18, DESCRIPTOR_DEVICE, 0x00, 0x02, 0, 0, 0, 64];
        d.extend_from_slice(&VENDOR_ID.to_le_bytes());
        d.extend_from_slice(&PRODUCT_ID.to_le_bytes());
        // bcdDevice, then the manufacturer, product and serial strings, one configuration.
        d.extend_from_slice(&[0x00, 0x01, 1, 2, 3, 1]);
        d
    }

    fn configuration_descriptor(self) -> Vec<u8> {
        let (subclass, protocol) = match self {
            Kind::Keyboard => (1, 1), // boot interface, keyboard
            Kind::Tablet => (0, 0),
        };
        let report = self.report_descriptor().len() as u16;
        let total: u16 = 9 + 9 + 9 + 7;
        let mut d = vec![9, DESCRIPTOR_CONFIGURATION];
        d.extend_from_slice(&total.to_le_bytes());
        // One interface, configuration 1, no string, bus-powered, 100 mA.
        d.extend_from_slice(&[1, 1, 0, 0x80, 50]);
        // Interface 0: HID, one endpoint.
        d.extend_from_slice(&[9, 4, 0, 0, 1, 3, subclass, protocol, 0]);
        // HID 1.11, no country, one report descriptor.
        d.extend_from_slice(&[9, DESCRIPTOR_HID, 0x11, 0x01, 0, 1, DESCRIPTOR_REPORT]);
        d.extend_from_slice(&report.to_le_bytes());
        // Endpoint 1 IN, interrupt, a report a packet, polled every 10 ms.
        d.extend_from_slice(&[7, 5, ENDPOINT_IN, 3]);
        d.extend_from_slice(&self.report_len().to_le_bytes());
        d.push(10);
        d
    }

    fn hid_descriptor(self) -> Vec<u8> {
        let configuration = self.configuration_descriptor();
        configuration[18..27].to_vec()
    }
}

fn string_descriptor(index: u8, kind: Kind) -> Option<Vec<u8>> {
    let text = match index {
        // The languages: US English.
        0 => return Some(vec![4, DESCRIPTOR_STRING, 0x09, 0x04]),
        1 => "virtkit",
        2 => kind.product(),
        3 => "1",
        _ => return None,
    };
    let mut d = vec![0, DESCRIPTOR_STRING];
    for unit in text.encode_utf16() {
        d.extend_from_slice(&unit.to_le_bytes());
    }
    d[0] = d.len() as u8;
    Some(d)
}

enum Message {
    Submit(Transfer),
    Cancel(u64),
    Reset,
    Key {
        usage: u8,
        down: bool,
    },
    Pointer {
        x: u16,
        y: u16,
        buttons: u8,
        wheel: i8,
    },
}

/// Feeds a USB keyboard ([`HidDevice::keyboard`]) from any thread.
#[derive(Clone)]
pub struct Keyboard(Sender<Message>);

impl Keyboard {
    /// Press or release the key of HID usage `usage` (page 7): 0xe0-0xe7 are the modifiers.
    pub fn key(&self, usage: u8, down: bool) {
        // A send fails only once the VM is gone.
        let _ = self.0.send(Message::Key { usage, down });
    }
}

/// Feeds a USB tablet ([`HidDevice::tablet`]) from any thread.
#[derive(Clone)]
pub struct Tablet(Sender<Message>);

impl Tablet {
    /// Move the pointer to `x`, `y` (0..=[`TABLET_MAX`] across the screen) with `buttons`
    /// held (bit 0 left, 1 right, 2 middle), turning the wheel `wheel` notches (up positive).
    pub fn pointer(&self, x: u16, y: u16, buttons: u8, wheel: i8) {
        // A send fails only once the VM is gone.
        let _ = self.0.send(Message::Pointer {
            x: x.min(TABLET_MAX),
            y: y.min(TABLET_MAX),
            buttons: buttons & 7,
            wheel,
        });
    }
}

pub struct HidDevice {
    kind: Kind,
    tx: Sender<Message>,
    rx: Option<Receiver<Message>>,
}

impl HidDevice {
    pub fn keyboard() -> (Self, Keyboard) {
        let device = Self::new(Kind::Keyboard);
        let handle = Keyboard(device.tx.clone());
        (device, handle)
    }

    pub fn tablet() -> (Self, Tablet) {
        let device = Self::new(Kind::Tablet);
        let handle = Tablet(device.tx.clone());
        (device, handle)
    }

    fn new(kind: Kind) -> Self {
        let (tx, rx) = channel();
        Self {
            kind,
            tx,
            rx: Some(rx),
        }
    }

    fn send(&self, message: Message) {
        // The worker ends only with the VM.
        let _ = self.tx.send(message);
    }
}

impl UsbDevice for HidDevice {
    fn speed(&self) -> Speed {
        Speed::Full
    }

    fn start(&mut self, sink: EventSink) -> std::io::Result<()> {
        let rx = self
            .rx
            .take()
            .ok_or_else(|| std::io::Error::other("the HID device is started already"))?;
        let mut state = State::new(self.kind);
        std::thread::Builder::new()
            .name(match self.kind {
                Kind::Keyboard => "usb-keyboard".into(),
                Kind::Tablet => "usb-tablet".into(),
            })
            .spawn(move || {
                while let Ok(message) = rx.recv() {
                    for event in state.handle(message) {
                        sink(event);
                    }
                }
            })?;
        Ok(())
    }

    fn submit(&mut self, transfer: Transfer) {
        self.send(Message::Submit(transfer));
    }

    fn cancel(&mut self, id: u64) {
        self.send(Message::Cancel(id));
    }

    fn reset(&mut self) {
        self.send(Message::Reset);
    }
}

/// A device's state, on its own thread: what it answers and reports.
struct State {
    kind: Kind,
    configuration: u8,
    protocol: u8,
    idle: u8,
    /// Interrupt IN transfers waiting for a report: their ids and lengths.
    waiting: VecDeque<(u64, usize)>,
    /// Reports the guest has yet to read, each marked when it only moves the pointer.
    reports: VecDeque<(Vec<u8>, bool)>,
    modifiers: u8,
    /// Keys held, in the order pressed.
    keys: Vec<u8>,
    pointer: (u16, u16, u8),
}

impl State {
    fn new(kind: Kind) -> Self {
        Self {
            kind,
            configuration: 0,
            protocol: 1,
            idle: 0,
            waiting: VecDeque::new(),
            reports: VecDeque::new(),
            modifiers: 0,
            keys: Vec::new(),
            pointer: (0, 0, 0),
        }
    }

    fn handle(&mut self, message: Message) -> Vec<DeviceEvent> {
        match message {
            Message::Submit(transfer) => match transfer.kind {
                TransferKind::Control => vec![self.control(&transfer)],
                _ if transfer.endpoint == ENDPOINT_IN => {
                    self.waiting.push_back((transfer.id, transfer.length));
                    self.deliver()
                }
                _ => vec![done(transfer.id, TransferStatus::Stalled, Vec::new())],
            },
            Message::Cancel(id) => {
                let before = self.waiting.len();
                self.waiting.retain(|(waiting, _)| *waiting != id);
                if self.waiting.len() == before {
                    return Vec::new();
                }
                vec![done(id, TransferStatus::Cancelled, Vec::new())]
            }
            Message::Reset => {
                self.configuration = 0;
                self.protocol = 1;
                self.idle = 0;
                self.reports.clear();
                vec![DeviceEvent::ResetDone]
            }
            Message::Key { usage, down } => {
                if !self.key(usage, down) {
                    return Vec::new();
                }
                let report = self.keyboard_report();
                self.queue(report, false);
                self.deliver()
            }
            Message::Pointer {
                x,
                y,
                buttons,
                wheel,
            } => {
                let moved_only = wheel == 0 && buttons == self.pointer.2;
                self.pointer = (x, y, buttons);
                let report = self.tablet_report(wheel);
                self.queue(report, moved_only);
                self.deliver()
            }
        }
    }

    /// Note a key change; false if it changes nothing.
    fn key(&mut self, usage: u8, down: bool) -> bool {
        if (0xe0..=0xe7).contains(&usage) {
            let bit = 1 << (usage - 0xe0);
            let before = self.modifiers;
            if down {
                self.modifiers |= bit;
            } else {
                self.modifiers &= !bit;
            }
            return self.modifiers != before;
        }
        if usage == 0 {
            return false;
        }
        let held = self.keys.iter().position(|k| *k == usage);
        match (held, down) {
            (None, true) => self.keys.push(usage),
            (Some(i), false) => {
                self.keys.remove(i);
            }
            _ => return false,
        }
        true
    }

    fn keyboard_report(&self) -> Vec<u8> {
        let mut report = vec![self.modifiers, 0, 0, 0, 0, 0, 0, 0];
        if self.keys.len() > 6 {
            // Too many keys at once: every slot reads ErrorRollOver.
            report[2..].fill(0x01);
        } else {
            report[2..2 + self.keys.len()].copy_from_slice(&self.keys);
        }
        report
    }

    fn tablet_report(&self, wheel: i8) -> Vec<u8> {
        let (x, y, buttons) = self.pointer;
        let mut report = vec![buttons];
        report.extend_from_slice(&x.to_le_bytes());
        report.extend_from_slice(&y.to_le_bytes());
        report.push(wheel as u8);
        report
    }

    /// Queue `report` for the guest, which reads nothing before it configures the device.
    /// A pointer move (`coalesce`) replaces a queued move.
    fn queue(&mut self, report: Vec<u8>, coalesce: bool) {
        if self.configuration == 0 {
            return;
        }
        let full = self.reports.len() >= MAX_QUEUED_REPORTS;
        if let Some(last) = self.reports.back_mut()
            && ((coalesce && last.1) || full)
        {
            *last = (report, coalesce);
            return;
        }
        self.reports.push_back((report, coalesce));
    }

    fn deliver(&mut self) -> Vec<DeviceEvent> {
        let mut events = Vec::new();
        while !self.reports.is_empty()
            && let Some((id, length)) = self.waiting.pop_front()
        {
            let (mut report, _) = self.reports.pop_front().unwrap_or_default();
            report.truncate(length);
            events.push(done(id, TransferStatus::Completed, report));
        }
        events
    }

    fn control(&mut self, transfer: &Transfer) -> DeviceEvent {
        let setup = transfer.setup;
        let request_type = setup[0];
        let request = setup[1];
        let value = u16::from_le_bytes([setup[2], setup[3]]);
        let length = usize::from(u16::from_le_bytes([setup[6], setup[7]])).min(transfer.length);
        let [value_low, value_high] = value.to_le_bytes();
        let reply = match (request_type, request) {
            (0x80, GET_DESCRIPTOR) => match value_high {
                DESCRIPTOR_DEVICE => Some(self.kind.device_descriptor()),
                DESCRIPTOR_CONFIGURATION => Some(self.kind.configuration_descriptor()),
                DESCRIPTOR_STRING => string_descriptor(value_low, self.kind),
                _ => None,
            },
            (0x81, GET_DESCRIPTOR) => match value_high {
                DESCRIPTOR_REPORT => Some(self.kind.report_descriptor().to_vec()),
                DESCRIPTOR_HID => Some(self.kind.hid_descriptor()),
                _ => None,
            },
            (0x80..=0x82, GET_STATUS) => Some(vec![0, 0]),
            (0x80, GET_CONFIGURATION) => Some(vec![self.configuration]),
            (0x81, GET_INTERFACE) => Some(vec![0]),
            (0x00, SET_ADDRESS) => Some(Vec::new()),
            (0x00, SET_CONFIGURATION) if value <= 1 => {
                self.configuration = value_low;
                if value == 0 {
                    self.reports.clear();
                }
                Some(Vec::new())
            }
            (0x01, SET_INTERFACE) if value == 0 => Some(Vec::new()),
            (0x00..=0x02, CLEAR_FEATURE | SET_FEATURE) => Some(Vec::new()),
            (0xa1, HID_GET_REPORT) => Some(match self.kind {
                Kind::Keyboard => self.keyboard_report(),
                Kind::Tablet => self.tablet_report(0),
            }),
            (0xa1, HID_GET_IDLE) => Some(vec![self.idle]),
            (0xa1, HID_GET_PROTOCOL) => Some(vec![self.protocol]),
            // The keyboard's LEDs: nothing shows them.
            (0x21, HID_SET_REPORT) => Some(Vec::new()),
            (0x21, HID_SET_IDLE) => {
                self.idle = value_high;
                Some(Vec::new())
            }
            (0x21, HID_SET_PROTOCOL) if value <= 1 => {
                self.protocol = value_low;
                Some(Vec::new())
            }
            _ => None,
        };
        match reply {
            Some(mut data) => {
                if !transfer.is_in() {
                    return done(transfer.id, TransferStatus::Completed, Vec::new());
                }
                data.truncate(length);
                done(transfer.id, TransferStatus::Completed, data)
            }
            None => {
                debug!("usb-hid: stalling request {request_type:#04x}/{request:#04x}/{value:#06x}");
                done(transfer.id, TransferStatus::Stalled, Vec::new())
            }
        }
    }
}

fn done(id: u64, status: TransferStatus, data: Vec<u8>) -> DeviceEvent {
    DeviceEvent::Transfer(Completion {
        id,
        status,
        actual: data.len(),
        data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn control(id: u64, setup: [u8; 8]) -> Message {
        Message::Submit(Transfer {
            id,
            endpoint: 0,
            kind: TransferKind::Control,
            setup,
            data: Vec::new(),
            length: usize::from(u16::from_le_bytes([setup[6], setup[7]])),
        })
    }

    fn interrupt_in(id: u64) -> Message {
        Message::Submit(Transfer {
            id,
            endpoint: ENDPOINT_IN,
            kind: TransferKind::Interrupt,
            setup: [0; 8],
            data: Vec::new(),
            length: 8,
        })
    }

    fn completions(events: Vec<DeviceEvent>) -> Vec<(u64, TransferStatus, Vec<u8>)> {
        events
            .into_iter()
            .map(|event| match event {
                DeviceEvent::Transfer(c) => (c.id, c.status, c.data),
                other => panic!("not a transfer: {other:?}"),
            })
            .collect()
    }

    fn configured(kind: Kind) -> State {
        let mut state = State::new(kind);
        let reply = completions(state.handle(control(1, [0, SET_CONFIGURATION, 1, 0, 0, 0, 0, 0])));
        assert_eq!(reply, [(1, TransferStatus::Completed, Vec::new())]);
        state
    }

    #[test]
    fn descriptors_describe_a_boot_keyboard() {
        let mut state = State::new(Kind::Keyboard);
        let device = completions(state.handle(control(1, [0x80, 6, 0, 1, 0, 0, 18, 0])));
        let (_, status, device) = &device[0];
        assert_eq!(*status, TransferStatus::Completed);
        assert_eq!(device.len(), 18);
        assert_eq!(&device[8..12], &[0x27, 0x06, 0x01, 0x00]);
        // A short read of the configuration gives its header, which tells the total.
        let header = completions(state.handle(control(2, [0x80, 6, 0, 2, 0, 0, 9, 0])));
        assert_eq!(header[0].2.len(), 9);
        let total = u16::from_le_bytes([header[0].2[2], header[0].2[3]]);
        let config = completions(state.handle(control(3, [0x80, 6, 0, 2, 0, 0, 0xff, 0])));
        let config = &config[0].2;
        assert_eq!(config.len(), usize::from(total));
        assert_eq!(
            &config[9..18],
            &[9, 4, 0, 0, 1, 3, 1, 1, 0],
            "HID boot keyboard"
        );
        let report_len = u16::from_le_bytes([config[25], config[26]]);
        assert_eq!(usize::from(report_len), KEYBOARD_REPORT_DESCRIPTOR.len());
        assert_eq!(&config[27..], &[7, 5, 0x81, 3, 8, 0, 10]);
        let report = completions(state.handle(control(4, [0x81, 6, 0, 0x22, 0, 0, 0xff, 0])));
        assert_eq!(report[0].2, KEYBOARD_REPORT_DESCRIPTOR);
        let product = completions(state.handle(control(5, [0x80, 6, 2, 3, 9, 4, 0xff, 0])));
        let product = &product[0].2;
        assert_eq!(usize::from(product[0]), product.len());
        assert_eq!(product[2], b'v');
    }

    #[test]
    fn unknown_requests_stall() {
        let mut state = State::new(Kind::Tablet);
        // A device qualifier: a full-speed-only device has none.
        let reply = completions(state.handle(control(1, [0x80, 6, 0, 6, 0, 0, 10, 0])));
        assert_eq!(reply[0].1, TransferStatus::Stalled);
        let reply = completions(state.handle(control(2, [0x40, 0x99, 0, 0, 0, 0, 0, 0])));
        assert_eq!(reply[0].1, TransferStatus::Stalled);
    }

    #[test]
    fn key_reports_follow_presses_in_order() {
        let mut state = configured(Kind::Keyboard);
        // Shift, then A, then release both, with the guest polling only afterwards.
        for (usage, down) in [(0xe1, true), (0x04, true), (0x04, false), (0xe1, false)] {
            assert!(state.handle(Message::Key { usage, down }).is_empty());
        }
        // A repeat of a held key changes nothing.
        let mut reports = Vec::new();
        for id in 10..14 {
            reports.extend(completions(state.handle(interrupt_in(id))));
        }
        let reports: Vec<_> = reports.into_iter().map(|(_, _, data)| data).collect();
        assert_eq!(
            reports,
            [
                vec![0x02, 0, 0, 0, 0, 0, 0, 0],
                vec![0x02, 0, 0x04, 0, 0, 0, 0, 0],
                vec![0x02, 0, 0, 0, 0, 0, 0, 0],
                vec![0, 0, 0, 0, 0, 0, 0, 0],
            ]
        );
        // With nothing to report, the next poll waits for a key.
        assert!(state.handle(interrupt_in(20)).is_empty());
        let report = completions(state.handle(Message::Key {
            usage: 0x2c,
            down: true,
        }));
        assert_eq!(
            report,
            [(
                20,
                TransferStatus::Completed,
                vec![0, 0, 0x2c, 0, 0, 0, 0, 0]
            )]
        );
    }

    #[test]
    fn seven_keys_roll_over() {
        let mut state = configured(Kind::Keyboard);
        for usage in 4..11 {
            state.handle(Message::Key { usage, down: true });
        }
        assert_eq!(state.keyboard_report(), [0, 0, 1, 1, 1, 1, 1, 1]);
    }

    #[test]
    fn pointer_moves_coalesce_but_never_into_a_click() {
        let mut state = configured(Kind::Tablet);
        let pointer = |x, buttons| Message::Pointer {
            x,
            y: 0x100,
            buttons,
            wheel: 0,
        };
        state.handle(pointer(1, 0));
        state.handle(pointer(2, 0));
        state.handle(pointer(2, 1));
        state.handle(pointer(3, 1));
        state.handle(pointer(3, 0));
        let mut reports = Vec::new();
        for id in 1..10 {
            reports.extend(completions(state.handle(interrupt_in(id))));
        }
        let reports: Vec<_> = reports.into_iter().map(|(_, _, data)| data).collect();
        assert_eq!(
            reports,
            [
                vec![0, 2, 0, 0, 1, 0],
                vec![1, 2, 0, 0, 1, 0],
                vec![1, 3, 0, 0, 1, 0],
                vec![0, 3, 0, 0, 1, 0],
            ]
        );
    }

    #[test]
    fn nothing_is_queued_before_configuration_and_a_wait_can_be_cancelled() {
        let mut state = State::new(Kind::Tablet);
        state.handle(Message::Pointer {
            x: 5,
            y: 5,
            buttons: 0,
            wheel: 0,
        });
        assert!(state.handle(interrupt_in(1)).is_empty());
        let cancelled = completions(state.handle(Message::Cancel(1)));
        assert_eq!(cancelled, [(1, TransferStatus::Cancelled, Vec::new())]);
        assert!(state.handle(Message::Cancel(1)).is_empty());
    }

    #[test]
    fn a_reset_forgets_the_configuration() {
        let mut state = configured(Kind::Keyboard);
        state.handle(Message::Key {
            usage: 4,
            down: true,
        });
        assert!(matches!(
            state.handle(Message::Reset).as_slice(),
            [DeviceEvent::ResetDone]
        ));
        assert!(state.handle(interrupt_in(1)).is_empty());
    }
}
