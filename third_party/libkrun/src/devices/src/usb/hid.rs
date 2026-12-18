// Copyright 2026 The virtkit Authors.
// SPDX-License-Identifier: Apache-2.0

//! This module emulates two full-speed USB HID devices for display input (local patch, see
//! VENDOR.md). The boot keyboard reports keystrokes. The tablet reports absolute pointer
//! positions. Any thread can send input through [`Keyboard`] or [`Tablet`]. Each device uses a
//! separate worker thread to complete USB transfers.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use super::{
    Completion, DeviceEvent, EventSink, Speed, Transfer, TransferKind, TransferStatus, UsbDevice,
};

/// Both devices send reports through this interrupt IN endpoint.
const ENDPOINT_IN: u8 = 0x81;
/// Maximum number of queued reports per device. When the queue is full, the newest report
/// replaces the last queued report.
const MAX_QUEUED_REPORTS: usize = 256;
/// Maximum X and Y coordinate, reached at the right and bottom edges respectively.
pub const TABLET_MAX: u16 = 0x7fff;

/// The boot keyboard descriptor follows HID 1.11, Appendix B.1, and extends the key usage range
/// through 0xff. Each input report contains modifier bits, a reserved byte and six key slots.
/// The output report controls five LEDs.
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

/// The tablet reports three buttons, absolute X and Y coordinates from zero through
/// [`TABLET_MAX`], and a relative wheel.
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

const FEATURE_ENDPOINT_HALT: u16 = 0;
/// The report types of `GET_REPORT` and `SET_REPORT`.
const REPORT_INPUT: u8 = 1;
const REPORT_OUTPUT: u8 = 2;
/// How often the guest polls for a report, in milliseconds.
const POLL_INTERVAL: u8 = 10;
/// The unit of the duration in `SET_IDLE`.
const IDLE_UNIT: Duration = Duration::from_millis(4);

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
        // The device revision is followed by the manufacturer, product and serial string
        // indices, then the configuration count. Both devices share the same vendor and
        // product IDs and have no serial number. Guests distinguish the devices by port.
        d.extend_from_slice(&[0x00, 0x01, 1, 2, 0, 1]);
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
        // The guest polls interrupt endpoint 1 IN. Each packet carries one report.
        d.extend_from_slice(&[7, 5, ENDPOINT_IN, 3]);
        d.extend_from_slice(&self.report_len().to_le_bytes());
        d.push(POLL_INTERVAL);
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
        _ => return None,
    };
    let mut d = vec![0, DESCRIPTOR_STRING];
    for unit in text.encode_utf16() {
        d.extend_from_slice(&unit.to_le_bytes());
    }
    d[0] = d.len() as u8;
    Some(d)
}

/// What the controller asks of a device.
enum Request {
    Submit(Transfer),
    Cancel(u64),
    Reset,
}

/// The controller, input handle and worker thread share the device state. Only the worker
/// calls the controller. The worker releases the state lock before each call.
struct Shared {
    state: Mutex<State>,
    /// Wakes the worker after a change to the state.
    changed: Condvar,
}

impl Shared {
    fn update(&self, change: impl FnOnce(&mut State)) {
        change(&mut self.state.lock().unwrap());
        self.changed.notify_one();
    }

    /// Complete transfers until the controller drops the device.
    fn run(&self, sink: EventSink) {
        let mut state = self.state.lock().unwrap();
        while !state.closed {
            let now = Instant::now();
            let events = state.work(now);
            if events.is_empty() {
                state = match state.repeat_deadline() {
                    Some(at) => {
                        let timeout = at.saturating_duration_since(now);
                        self.changed.wait_timeout(state, timeout).unwrap().0
                    }
                    None => self.changed.wait(state).unwrap(),
                };
                continue;
            }
            drop(state);
            for event in events {
                sink(event);
            }
            state = self.state.lock().unwrap();
        }
    }
}

/// Sends input to a USB keyboard ([`HidDevice::keyboard`]) from any thread.
#[derive(Clone)]
pub struct Keyboard(Arc<Shared>);

impl Keyboard {
    /// Press or release the key identified by `usage` on HID usage page 7. Usages 0xe0 through
    /// 0xe7 identify modifier keys.
    pub fn key(&self, usage: u8, down: bool) {
        self.0.update(|state| state.key(usage, down));
    }
}

/// Sends input to a USB tablet ([`HidDevice::tablet`]) from any thread.
#[derive(Clone)]
pub struct Tablet(Arc<Shared>);

impl Tablet {
    /// Move the pointer to (`x`, `y`). Each coordinate ranges from zero through
    /// [`TABLET_MAX`]. Bits 0, 1 and 2 of `buttons` indicate the left, right and middle buttons.
    /// Positive `wheel` values scroll up.
    pub fn pointer(&self, x: u16, y: u16, buttons: u8, wheel: i8) {
        self.0.update(|state| state.pointer(x, y, buttons, wheel));
    }
}

pub struct HidDevice {
    shared: Arc<Shared>,
    started: bool,
}

impl HidDevice {
    pub fn keyboard() -> (Self, Keyboard) {
        let device = Self::new(Kind::Keyboard);
        let handle = Keyboard(device.shared.clone());
        (device, handle)
    }

    pub fn tablet() -> (Self, Tablet) {
        let device = Self::new(Kind::Tablet);
        let handle = Tablet(device.shared.clone());
        (device, handle)
    }

    fn new(kind: Kind) -> Self {
        Self {
            shared: Arc::new(Shared {
                state: Mutex::new(State::new(kind)),
                changed: Condvar::new(),
            }),
            started: false,
        }
    }

    fn request(&self, request: Request) {
        self.shared
            .update(|state| state.requests.push_back(request));
    }
}

impl Drop for HidDevice {
    fn drop(&mut self) {
        // End the worker and free the guest's data even if input handles remain.
        self.shared.update(|state| {
            state.closed = true;
            state.requests.clear();
        });
    }
}

impl UsbDevice for HidDevice {
    fn speed(&self) -> Speed {
        Speed::Full
    }

    fn start(&mut self, sink: EventSink) -> std::io::Result<()> {
        if self.started {
            return Err(std::io::Error::other("Cannot start the HID device twice."));
        }
        let name = match self.shared.state.lock().unwrap().kind {
            Kind::Keyboard => "usb-keyboard",
            Kind::Tablet => "usb-tablet",
        };
        let shared = self.shared.clone();
        std::thread::Builder::new()
            .name(name.into())
            .spawn(move || shared.run(sink))?;
        self.started = true;
        Ok(())
    }

    fn submit(&mut self, transfer: Transfer) {
        self.request(Request::Submit(transfer));
    }

    fn cancel(&mut self, id: u64) {
        self.request(Request::Cancel(id));
    }

    fn reset(&mut self) {
        self.request(Request::Reset);
    }
}

struct State {
    kind: Kind,
    /// The controller dropped the device.
    closed: bool,
    /// Controller requests that the worker has not handled yet.
    requests: VecDeque<Request>,
    configuration: u8,
    protocol: u8,
    /// The guest halted the interrupt IN endpoint.
    halted: bool,
    /// Delay before repeating an unchanged report, in multiples of [`IDLE_UNIT`].
    /// Zero disables repetition.
    idle: u8,
    /// The idle period starts when the device sends a report. Before the first report,
    /// the first `SET_IDLE` starts the idle period.
    idle_since: Option<Instant>,
    /// IDs and buffer lengths of interrupt IN transfers waiting for a report.
    waiting: VecDeque<(u64, usize)>,
    /// Unread reports. Only `pointer` sets the flag, and only when the buttons stay
    /// unchanged and the wheel does not move.
    reports: VecDeque<(Vec<u8>, bool)>,
    /// The keyboard LEDs that the guest set last.
    leds: u8,
    modifiers: u8,
    /// Keys held, in the order pressed.
    keys: Vec<u8>,
    /// X, Y and the buttons held.
    position: (u16, u16, u8),
}

impl State {
    fn new(kind: Kind) -> Self {
        Self {
            kind,
            closed: false,
            requests: VecDeque::new(),
            configuration: 0,
            protocol: 1,
            halted: false,
            idle: 0,
            idle_since: None,
            waiting: VecDeque::new(),
            reports: VecDeque::new(),
            leds: 0,
            modifiers: 0,
            keys: Vec::new(),
            position: (0, 0, 0),
        }
    }

    /// Handle the controller's requests before delivering reports due at `now`.
    fn work(&mut self, now: Instant) -> Vec<DeviceEvent> {
        let mut events = Vec::new();
        while let Some(request) = self.requests.pop_front() {
            self.handle(request, now, &mut events);
        }
        self.deliver(now, &mut events);
        events
    }

    fn handle(&mut self, request: Request, now: Instant, events: &mut Vec<DeviceEvent>) {
        match request {
            Request::Submit(transfer) => match transfer.kind {
                TransferKind::Control => {
                    events.push(self.control(&transfer, now));
                    // Halting the endpoint ends the transfers that wait on it.
                    if self.halted {
                        for (id, _) in self.waiting.drain(..) {
                            events.push(done(id, TransferStatus::Stalled, Vec::new()));
                        }
                    }
                }
                TransferKind::Interrupt if transfer.endpoint == ENDPOINT_IN && !self.halted => {
                    self.waiting.push_back((transfer.id, transfer.length));
                }
                _ => events.push(done(transfer.id, TransferStatus::Stalled, Vec::new())),
            },
            Request::Cancel(id) => {
                if let Some(at) = self.waiting.iter().position(|(waiting, _)| *waiting == id) {
                    self.waiting.remove(at);
                    events.push(done(id, TransferStatus::Cancelled, Vec::new()));
                }
            }
            Request::Reset => {
                self.configuration = 0;
                self.protocol = 1;
                self.halted = false;
                self.idle = 0;
                self.idle_since = None;
                self.leds = 0;
                self.reports.clear();
                events.push(DeviceEvent::ResetDone);
            }
        }
    }

    fn key(&mut self, usage: u8, down: bool) {
        if self.update_keys(usage, down) {
            self.queue(self.keyboard_report(), false);
        }
    }

    fn pointer(&mut self, x: u16, y: u16, buttons: u8, wheel: i8) {
        let buttons = buttons & 7;
        let moved_only = wheel == 0 && buttons == self.position.2;
        self.position = (x.min(TABLET_MAX), y.min(TABLET_MAX), buttons);
        // The report descriptor limits the wheel to -127 through 127.
        self.queue(self.tablet_report(wheel.max(-i8::MAX)), moved_only);
    }

    /// Update the keyboard state. Return false if the state did not change.
    fn update_keys(&mut self, usage: u8, down: bool) -> bool {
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

    /// The input report for the current state.
    fn input_report(&self) -> Vec<u8> {
        match self.kind {
            Kind::Keyboard => self.keyboard_report(),
            Kind::Tablet => self.tablet_report(0),
        }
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
        let (x, y, buttons) = self.position;
        let mut report = vec![buttons];
        report.extend_from_slice(&x.to_le_bytes());
        report.extend_from_slice(&y.to_le_bytes());
        report.push(wheel as u8);
        report
    }

    /// Discard reports until the guest configures the device. Merge consecutive pointer moves
    /// by keeping the latest position.
    fn queue(&mut self, report: Vec<u8>, moved_only: bool) {
        if self.configuration == 0 {
            return;
        }
        let full = self.reports.len() >= MAX_QUEUED_REPORTS;
        if let Some(last) = self.reports.back_mut()
            && ((moved_only && last.1) || full)
        {
            *last = (report, moved_only);
            return;
        }
        self.reports.push_back((report, moved_only));
    }

    /// When to send the unchanged report again, if a transfer waits for it.
    fn repeat_deadline(&self) -> Option<Instant> {
        if self.idle == 0
            || self.configuration == 0
            || self.waiting.is_empty()
            || !self.reports.is_empty()
        {
            return None;
        }
        // The guest does not poll faster than the interval in the endpoint descriptor.
        let period =
            (IDLE_UNIT * u32::from(self.idle)).max(Duration::from_millis(POLL_INTERVAL.into()));
        self.idle_since.map(|since| since + period)
    }

    /// Complete the waiting interrupt IN transfers for which there is a report.
    fn deliver(&mut self, now: Instant, events: &mut Vec<DeviceEvent>) {
        if self.repeat_deadline().is_some_and(|at| at <= now) {
            self.queue(self.input_report(), false);
        }
        while !self.waiting.is_empty()
            && let Some((report, moved_only)) = self.reports.pop_front()
            && let Some((id, length)) = self.waiting.pop_front()
        {
            if report.len() > length {
                // The controller now halts the endpoint and cancels the other transfers. Keep
                // the report for the transfers that the guest submits next.
                self.reports.push_front((report, moved_only));
                events.push(done(id, TransferStatus::Babble, Vec::new()));
                return;
            }
            events.push(done(id, TransferStatus::Completed, report));
            self.idle_since = Some(now);
        }
    }

    /// Select configuration 0 or 1. When the guest switches from 0 to 1, it assumes all keys
    /// and buttons are up. Report held keys, pressed buttons or a pointer away from (0, 0).
    fn configure(&mut self, value: u8) {
        self.halted = false;
        if self.configuration == value {
            return;
        }
        self.configuration = value;
        self.reports.clear();
        let report = self.input_report();
        if report.iter().any(|byte| *byte != 0) {
            self.queue(report, false);
        }
    }

    /// Whether the endpoint at address `index` is halted, or `None` if there is no such
    /// endpoint.
    fn endpoint_halted(&self, index: u16) -> Option<bool> {
        match index {
            // The control endpoint never halts.
            0x00 | 0x80 => Some(false),
            _ if self.is_report_endpoint(index) => Some(self.halted),
            _ => None,
        }
    }

    fn is_report_endpoint(&self, index: u16) -> bool {
        self.configuration != 0 && index == u16::from(ENDPOINT_IN)
    }

    fn control(&mut self, transfer: &Transfer, now: Instant) -> DeviceEvent {
        let setup = transfer.setup;
        let request_type = setup[0];
        let request = setup[1];
        let value = u16::from_le_bytes([setup[2], setup[3]]);
        let index = u16::from_le_bytes([setup[4], setup[5]]);
        let length = usize::from(u16::from_le_bytes([setup[6], setup[7]]));
        let [value_low, value_high] = value.to_le_bytes();
        let keyboard = self.kind == Kind::Keyboard;
        let configured = self.configuration != 0;
        // `SET_REPORT` is the only supported request that sends data to the device.
        let sends_report = (request_type, request) == (0x21, HID_SET_REPORT);
        let well_formed =
            transfer.is_in() || (transfer.data.len() == length && (length == 0 || sends_report));
        // String requests use `index` for the language ID. Endpoint requests use `index`
        // for the endpoint address. Other requests use zero for the device or interface 0.
        let reply = match (request_type, request) {
            _ if !well_formed => None,
            (0x80, GET_DESCRIPTOR) if value_high == DESCRIPTOR_STRING => {
                string_descriptor(value_low, self.kind)
            }
            (0x80, GET_DESCRIPTOR) if value_low == 0 && index == 0 => match value_high {
                DESCRIPTOR_DEVICE => Some(self.kind.device_descriptor()),
                DESCRIPTOR_CONFIGURATION => Some(self.kind.configuration_descriptor()),
                _ => None,
            },
            (0x81, GET_DESCRIPTOR) if value_low == 0 && index == 0 => match value_high {
                DESCRIPTOR_REPORT => Some(self.kind.report_descriptor().to_vec()),
                DESCRIPTOR_HID => Some(self.kind.hid_descriptor()),
                _ => None,
            },
            (0x80, GET_STATUS) if index == 0 => Some(vec![0, 0]),
            (0x81, GET_STATUS) if configured && index == 0 => Some(vec![0, 0]),
            (0x82, GET_STATUS) => self
                .endpoint_halted(index)
                .map(|halted| vec![halted.into(), 0]),
            (0x80, GET_CONFIGURATION) => Some(vec![self.configuration]),
            (0x81, GET_INTERFACE) if configured && index == 0 => Some(vec![0]),
            (0x00, SET_ADDRESS) => Some(Vec::new()),
            (0x00, SET_CONFIGURATION) if value <= 1 && index == 0 => {
                self.configure(value_low);
                Some(Vec::new())
            }
            (0x01, SET_INTERFACE) if configured && value == 0 && index == 0 => {
                self.halted = false;
                Some(Vec::new())
            }
            (0x02, CLEAR_FEATURE | SET_FEATURE)
                if value == FEATURE_ENDPOINT_HALT && self.is_report_endpoint(index) =>
            {
                self.halted = request == SET_FEATURE;
                Some(Vec::new())
            }
            // The devices have no report IDs, so the ID in `value_low` is zero.
            (0xa1, HID_GET_REPORT) if value_low == 0 && index == 0 => match value_high {
                REPORT_INPUT => Some(self.input_report()),
                REPORT_OUTPUT if keyboard => Some(vec![self.leds]),
                _ => None,
            },
            (0xa1, HID_GET_IDLE) if value == 0 && index == 0 => Some(vec![self.idle]),
            (0xa1, HID_GET_PROTOCOL) if keyboard && index == 0 => Some(vec![self.protocol]),
            // The emulated keyboard has no visible LEDs. It only stores their state.
            (0x21, HID_SET_REPORT)
                if keyboard
                    && value_high == REPORT_OUTPUT
                    && value_low == 0
                    && index == 0
                    && length == 1 =>
            {
                self.leds = transfer.data[0];
                Some(Vec::new())
            }
            (0x21, HID_SET_IDLE) if value_low == 0 && index == 0 => {
                self.idle = value_high;
                self.idle_since.get_or_insert(now);
                Some(Vec::new())
            }
            (0x21, HID_SET_PROTOCOL) if keyboard && value <= 1 && index == 0 => {
                self.protocol = value_low;
                Some(Vec::new())
            }
            _ => None,
        };
        match reply {
            Some(mut data) if transfer.is_in() => {
                data.truncate(length.min(transfer.length));
                done(transfer.id, TransferStatus::Completed, data)
            }
            Some(_) => DeviceEvent::Transfer(Completion {
                id: transfer.id,
                status: TransferStatus::Completed,
                actual: transfer.data.len(),
                data: Vec::new(),
            }),
            None => done(transfer.id, TransferStatus::Stalled, Vec::new()),
        }
    }
}

/// The completion of a transfer that returned `data` to the guest.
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
    use std::sync::mpsc::{self, RecvTimeoutError};

    use super::*;

    /// Only fails a stalled test.
    const STALLED: Duration = Duration::from_secs(60);

    fn control_out(id: u64, setup: [u8; 8], data: &[u8]) -> Transfer {
        Transfer {
            id,
            endpoint: 0,
            kind: TransferKind::Control,
            setup,
            data: data.to_vec(),
            length: usize::from(u16::from_le_bytes([setup[6], setup[7]])),
        }
    }

    fn control(id: u64, setup: [u8; 8]) -> Request {
        Request::Submit(control_out(id, setup, &[]))
    }

    fn interrupt_in(id: u64) -> Request {
        Request::Submit(Transfer {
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

    /// A device and the clock its worker would read.
    struct Device {
        state: State,
        now: Instant,
    }

    impl Device {
        fn new(kind: Kind) -> Self {
            Self {
                state: State::new(kind),
                now: Instant::now(),
            }
        }

        fn configured(kind: Kind) -> Self {
            let mut device = Self::new(kind);
            device.configure(1);
            device
        }

        fn configure(&mut self, value: u8) {
            assert_eq!(
                self.request(control(1, [0, SET_CONFIGURATION, value, 0, 0, 0, 0, 0])),
                [(1, TransferStatus::Completed, Vec::new())]
            );
        }

        fn work(&mut self) -> Vec<(u64, TransferStatus, Vec<u8>)> {
            completions(self.state.work(self.now))
        }

        fn request(&mut self, request: Request) -> Vec<(u64, TransferStatus, Vec<u8>)> {
            self.state.requests.push_back(request);
            self.work()
        }

        fn handle(&mut self, request: Request) -> Vec<DeviceEvent> {
            let mut events = Vec::new();
            self.state.handle(request, self.now, &mut events);
            events
        }

        fn reset(&mut self) {
            let events = self.handle(Request::Reset);
            assert!(matches!(events.as_slice(), [DeviceEvent::ResetDone]));
        }

        /// The status and data of one control request.
        fn ask(&mut self, setup: [u8; 8]) -> (TransferStatus, Vec<u8>) {
            let mut reply = self.request(control(1, setup));
            assert_eq!(reply.len(), 1);
            let (_, status, data) = reply.remove(0);
            (status, data)
        }

        fn stalls(&mut self, setup: [u8; 8]) {
            let reply = self.ask(setup);
            assert_eq!(reply, (TransferStatus::Stalled, Vec::new()), "{setup:02x?}");
        }

        /// The data of the queued reports.
        fn read_reports(&mut self) -> Vec<Vec<u8>> {
            let mut reports = Vec::new();
            while !self.state.reports.is_empty() {
                let mut read = self.request(interrupt_in(1));
                assert_eq!(read.len(), 1);
                reports.push(read.remove(0).2);
            }
            reports
        }
    }

    #[test]
    fn descriptors_describe_a_boot_keyboard() {
        let mut keyboard = Device::new(Kind::Keyboard);
        let (status, device) = keyboard.ask([0x80, 6, 0, 1, 0, 0, 18, 0]);
        assert_eq!(status, TransferStatus::Completed);
        assert_eq!(device.len(), 18);
        assert_eq!(&device[8..12], &[0x27, 0x06, 0x01, 0x00]);
        // Read the nine-byte configuration header to obtain the full descriptor length.
        let (_, header) = keyboard.ask([0x80, 6, 0, 2, 0, 0, 9, 0]);
        assert_eq!(header.len(), 9);
        let total = u16::from_le_bytes([header[2], header[3]]);
        let (_, config) = keyboard.ask([0x80, 6, 0, 2, 0, 0, 0xff, 0]);
        assert_eq!(config.len(), usize::from(total));
        assert_eq!(
            &config[9..18],
            &[9, 4, 0, 0, 1, 3, 1, 1, 0],
            "HID boot keyboard"
        );
        let report_len = u16::from_le_bytes([config[25], config[26]]);
        assert_eq!(usize::from(report_len), KEYBOARD_REPORT_DESCRIPTOR.len());
        assert_eq!(&config[27..], &[7, 5, 0x81, 3, 8, 0, 10]);
        let (_, report) = keyboard.ask([0x81, 6, 0, 0x22, 0, 0, 0xff, 0]);
        assert_eq!(report, KEYBOARD_REPORT_DESCRIPTOR);
        let (_, product) = keyboard.ask([0x80, 6, 2, 3, 9, 4, 0xff, 0]);
        assert_eq!(usize::from(product[0]), product.len());
        assert_eq!(product[2], b'v');
    }

    #[test]
    fn the_devices_claim_no_unique_serial_number() {
        let product = |kind| {
            let mut device = Device::new(kind);
            let (_, descriptor) = device.ask([0x80, 6, 0, 1, 0, 0, 18, 0]);
            assert_eq!(descriptor[16], 0, "serial number string");
            device.stalls([0x80, 6, 3, 3, 9, 4, 0xff, 0]);
            device.ask([0x80, 6, descriptor[15], 3, 9, 4, 0xff, 0])
        };
        assert_ne!(product(Kind::Keyboard), product(Kind::Tablet));
    }

    #[test]
    fn unsupported_requests_stall() {
        for kind in [Kind::Keyboard, Kind::Tablet] {
            let mut device = Device::configured(kind);
            // A device that supports only full speed has no device qualifier.
            device.stalls([0x80, 6, 0, 6, 0, 0, 10, 0]);
            device.stalls([0x40, 0x99, 0, 0, 0, 0, 0, 0]);
            // The second configuration and the report descriptor for interface 1.
            device.stalls([0x80, 6, 1, 2, 0, 0, 9, 0]);
            device.stalls([0x81, 6, 0, 0x22, 1, 0, 0xff, 0]);
            // The status of interface 1 and of endpoint 2 IN.
            device.stalls([0x81, GET_STATUS, 0, 0, 1, 0, 2, 0]);
            device.stalls([0x82, GET_STATUS, 0, 0, 0x82, 0, 2, 0]);
            // Remote wakeup, a feature of an interface, and halting endpoint 2 IN.
            device.stalls([0x00, SET_FEATURE, 1, 0, 0, 0, 0, 0]);
            device.stalls([0x01, SET_FEATURE, 0, 0, 0, 0, 0, 0]);
            device.stalls([0x02, SET_FEATURE, 0, 0, 0x82, 0, 0, 0]);
            // Report ID 1, a feature report, and the idle rate of report ID 1.
            device.stalls([0xa1, HID_GET_REPORT, 1, REPORT_INPUT, 0, 0, 8, 0]);
            device.stalls([0xa1, HID_GET_REPORT, 0, 3, 0, 0, 8, 0]);
            device.stalls([0x21, HID_SET_IDLE, 1, 0, 0, 0, 0, 0]);
            // `SET_IDLE` takes no data. `SET_CONFIGURATION` requires `wIndex` to be zero.
            let data = control_out(1, [0x21, HID_SET_IDLE, 0, 9, 0, 0, 1, 0], &[0]);
            assert_eq!(
                device.request(Request::Submit(data)),
                [(1, TransferStatus::Stalled, Vec::new())]
            );
            assert_eq!(device.state.idle, 0);
            device.stalls([0x00, SET_CONFIGURATION, 0, 0, 1, 0, 0, 0]);
            assert_eq!(device.state.configuration, 1);
            // An unconfigured device has no interface.
            device.configure(0);
            device.stalls([0x81, GET_STATUS, 0, 0, 0, 0, 2, 0]);
            device.stalls([0x81, GET_INTERFACE, 0, 0, 0, 0, 1, 0]);
            device.stalls([0x01, SET_INTERFACE, 0, 0, 0, 0, 0, 0]);
        }
        // The tablet has neither LEDs nor a boot protocol.
        let mut tablet = Device::configured(Kind::Tablet);
        tablet.stalls([0xa1, HID_GET_REPORT, 0, REPORT_OUTPUT, 0, 0, 1, 0]);
        tablet.stalls([0xa1, HID_GET_PROTOCOL, 0, 0, 0, 0, 1, 0]);
        tablet.stalls([0x21, HID_SET_PROTOCOL, 0, 0, 0, 0, 0, 0]);
        let leds = control_out(
            1,
            [0x21, HID_SET_REPORT, 0, REPORT_OUTPUT, 0, 0, 1, 0],
            &[1],
        );
        assert_eq!(
            tablet.request(Request::Submit(leds)),
            [(1, TransferStatus::Stalled, Vec::new())]
        );
    }

    #[test]
    fn the_keyboard_keeps_its_leds() {
        let mut keyboard = Device::configured(Kind::Keyboard);
        let set = [0x21, HID_SET_REPORT, 0, REPORT_OUTPUT, 0, 0, 1, 0];
        let events = keyboard.handle(Request::Submit(control_out(7, set, &[0x02])));
        let [DeviceEvent::Transfer(completion)] = events.as_slice() else {
            panic!("not a transfer: {events:?}");
        };
        assert_eq!(completion.status, TransferStatus::Completed);
        assert_eq!(completion.actual, 1);
        assert!(completion.data.is_empty());
        let get = [0xa1, HID_GET_REPORT, 0, REPORT_OUTPUT, 0, 0, 1, 0];
        assert_eq!(keyboard.ask(get), (TransferStatus::Completed, vec![0x02]));
        // A keyboard LED report contains exactly one byte.
        let long = control_out(
            8,
            [0x21, HID_SET_REPORT, 0, REPORT_OUTPUT, 0, 0, 2, 0],
            &[1; 2],
        );
        assert_eq!(
            keyboard.request(Request::Submit(long)),
            [(8, TransferStatus::Stalled, Vec::new())]
        );
    }

    #[test]
    fn a_halted_endpoint_stalls_until_cleared() {
        let mut keyboard = Device::configured(Kind::Keyboard);
        let status = [0x82, GET_STATUS, 0, 0, ENDPOINT_IN, 0, 2, 0];
        assert_eq!(
            keyboard.ask(status),
            (TransferStatus::Completed, vec![0, 0])
        );
        assert!(keyboard.request(interrupt_in(5)).is_empty());
        assert_eq!(
            keyboard.request(control(6, [0x02, SET_FEATURE, 0, 0, ENDPOINT_IN, 0, 0, 0])),
            [
                (6, TransferStatus::Completed, Vec::new()),
                (5, TransferStatus::Stalled, Vec::new())
            ]
        );
        assert_eq!(
            keyboard.ask(status),
            (TransferStatus::Completed, vec![1, 0])
        );
        assert_eq!(
            keyboard.request(interrupt_in(7)),
            [(7, TransferStatus::Stalled, Vec::new())]
        );
        // The read must stall even if the worker processes `CLEAR_FEATURE` in the same batch.
        let clear = [0x02, CLEAR_FEATURE, 0, 0, ENDPOINT_IN, 0, 0, 0];
        keyboard.state.requests.push_back(interrupt_in(9));
        assert_eq!(
            keyboard.request(control(10, clear)),
            [
                (9, TransferStatus::Stalled, Vec::new()),
                (10, TransferStatus::Completed, Vec::new())
            ]
        );
        assert_eq!(
            keyboard.ask(status),
            (TransferStatus::Completed, vec![0, 0])
        );
        assert!(keyboard.request(interrupt_in(8)).is_empty());
    }

    #[test]
    fn a_bulk_transfer_stalls_and_takes_no_report() {
        let mut keyboard = Device::configured(Kind::Keyboard);
        keyboard.state.key(4, true);
        let Request::Submit(mut transfer) = interrupt_in(1) else {
            unreachable!()
        };
        transfer.kind = TransferKind::Bulk;
        assert_eq!(
            keyboard.request(Request::Submit(transfer)),
            [(1, TransferStatus::Stalled, Vec::new())]
        );
        assert_eq!(keyboard.read_reports(), [[0, 0, 4, 0, 0, 0, 0, 0]]);
    }

    #[test]
    fn a_short_buffer_loses_no_report() {
        let mut keyboard = Device::configured(Kind::Keyboard);
        for (id, length) in [(1, 0), (2, 7), (3, 8)] {
            let Request::Submit(mut transfer) = interrupt_in(id) else {
                unreachable!()
            };
            transfer.length = length;
            keyboard.handle(Request::Submit(transfer));
        }
        keyboard.state.key(4, true);
        assert_eq!(
            keyboard.work(),
            [(1, TransferStatus::Babble, Vec::new())],
            "the later transfers wait for the controller to cancel them"
        );
        for id in [2, 3] {
            keyboard.handle(Request::Cancel(id));
        }
        assert_eq!(keyboard.read_reports(), [[0, 0, 4, 0, 0, 0, 0, 0]]);
    }

    #[test]
    fn key_reports_follow_presses_in_order() {
        let mut keyboard = Device::configured(Kind::Keyboard);
        // Press Shift, press A twice and release both keys before the guest polls.
        // The second press of A changes nothing.
        for (usage, down) in [
            (0xe1, true),
            (0x04, true),
            (0x04, true),
            (0x04, false),
            (0xe1, false),
        ] {
            keyboard.state.key(usage, down);
        }
        assert_eq!(
            keyboard.read_reports(),
            [
                [0x02, 0, 0, 0, 0, 0, 0, 0],
                [0x02, 0, 0x04, 0, 0, 0, 0, 0],
                [0x02, 0, 0, 0, 0, 0, 0, 0],
                [0, 0, 0, 0, 0, 0, 0, 0],
            ]
        );
        // With nothing to report, the next poll waits for a key.
        assert!(keyboard.request(interrupt_in(20)).is_empty());
        keyboard.state.key(0x2c, true);
        assert_eq!(
            keyboard.work(),
            [(
                20,
                TransferStatus::Completed,
                vec![0, 0, 0x2c, 0, 0, 0, 0, 0]
            )]
        );
    }

    #[test]
    fn seven_keys_roll_over() {
        let mut keyboard = Device::configured(Kind::Keyboard);
        for usage in 4..11 {
            keyboard.state.key(usage, true);
        }
        assert_eq!(keyboard.state.keyboard_report(), [0, 0, 1, 1, 1, 1, 1, 1]);
    }

    #[test]
    fn an_idle_rate_repeats_the_unchanged_report() {
        let mut keyboard = Device::configured(Kind::Keyboard);
        let start = keyboard.now;
        // 25 units of 4 ms.
        keyboard.ask([0x21, HID_SET_IDLE, 0, 25, 0, 0, 0, 0]);
        assert_eq!(
            keyboard.ask([0xa1, HID_GET_IDLE, 0, 0, 0, 0, 1, 0]),
            (TransferStatus::Completed, vec![25])
        );
        assert_eq!(keyboard.state.repeat_deadline(), None, "nothing waits");
        assert!(keyboard.request(interrupt_in(2)).is_empty());
        let due = start + Duration::from_millis(100);
        assert_eq!(keyboard.state.repeat_deadline(), Some(due));
        // A key press ends the idle period early and starts the next one.
        keyboard.now = start + Duration::from_millis(60);
        keyboard.state.key(4, true);
        assert_eq!(keyboard.work().len(), 1);
        assert!(keyboard.request(interrupt_in(3)).is_empty());
        keyboard.now = due;
        assert!(keyboard.work().is_empty());
        keyboard.now = start + Duration::from_millis(160);
        assert_eq!(
            keyboard.work(),
            [(3, TransferStatus::Completed, vec![0, 0, 4, 0, 0, 0, 0, 0])]
        );
        // A new duration counts from the last report. It cannot be shorter than the polling
        // interval.
        keyboard.now += Duration::from_millis(5);
        keyboard.ask([0x21, HID_SET_IDLE, 0, 1, 0, 0, 0, 0]);
        assert!(keyboard.request(interrupt_in(5)).is_empty());
        assert_eq!(
            keyboard.state.repeat_deadline(),
            Some(start + Duration::from_millis(170))
        );
        assert_eq!(
            keyboard.request(Request::Cancel(5)),
            [(5, TransferStatus::Cancelled, Vec::new())]
        );
        // A duration of zero stops the repetition.
        keyboard.ask([0x21, HID_SET_IDLE, 0, 0, 0, 0, 0, 0]);
        assert!(keyboard.request(interrupt_in(4)).is_empty());
        assert_eq!(keyboard.state.repeat_deadline(), None);
    }

    #[test]
    fn consecutive_pointer_moves_coalesce_between_button_changes() {
        let mut tablet = Device::configured(Kind::Tablet);
        for (x, buttons) in [(1, 0), (2, 0), (2, 1), (3, 1), (3, 0)] {
            tablet.state.pointer(x, 0x100, buttons, 0);
        }
        assert_eq!(
            tablet.read_reports(),
            [
                [0, 2, 0, 0, 1, 0],
                [1, 2, 0, 0, 1, 0],
                [1, 3, 0, 0, 1, 0],
                [0, 3, 0, 0, 1, 0],
            ]
        );
    }

    #[test]
    fn the_wheel_stays_within_its_range() {
        let mut tablet = Device::configured(Kind::Tablet);
        tablet.state.pointer(0, 0, 0, i8::MIN);
        tablet.state.pointer(0, 0, 0, i8::MAX);
        let wheel: Vec<_> = tablet.read_reports().iter().map(|r| r[5] as i8).collect();
        assert_eq!(wheel, [-127, 127]);
    }

    #[test]
    fn a_full_queue_keeps_the_latest_state() {
        let mut tablet = Device::configured(Kind::Tablet);
        for i in 0..MAX_QUEUED_REPORTS as u16 + 10 {
            tablet.state.pointer(i, 0, (i % 2) as u8, 0);
        }
        // The queue is full when the loop ends with a button press. The next move must
        // still report the button as pressed.
        tablet.state.pointer(0x100, 0, 1, 0);
        assert_eq!(tablet.state.reports.len(), MAX_QUEUED_REPORTS);
        let reports = tablet.read_reports();
        assert_eq!(reports[0], [0, 0, 0, 0, 0, 0]);
        assert_eq!(reports[MAX_QUEUED_REPORTS - 1], [1, 0, 1, 0, 0, 0]);
    }

    #[test]
    fn configuring_reports_held_keys_but_no_earlier_keystroke() {
        let mut keyboard = Device::new(Kind::Keyboard);
        keyboard.state.key(4, true);
        keyboard.state.key(4, false);
        keyboard.configure(1);
        assert!(keyboard.state.reports.is_empty());
        keyboard.reset();
        keyboard.state.key(0xe1, true);
        assert!(keyboard.state.reports.is_empty());
        for _ in 0..2 {
            keyboard.configure(1);
            assert_eq!(keyboard.read_reports(), [[2, 0, 0, 0, 0, 0, 0, 0]]);
            // The key is still held after the reset.
            keyboard.reset();
        }
    }

    #[test]
    fn selecting_the_active_configuration_keeps_the_reports() {
        let mut keyboard = Device::configured(Kind::Keyboard);
        keyboard.state.key(4, true);
        assert_eq!(keyboard.read_reports(), [[0, 0, 4, 0, 0, 0, 0, 0]]);
        keyboard.state.key(4, false);
        keyboard.configure(1);
        assert_eq!(keyboard.read_reports(), [[0; 8]]);
    }

    #[test]
    fn waiting_transfers_can_be_cancelled_newest_first() {
        let mut tablet = Device::new(Kind::Tablet);
        tablet.state.pointer(5, 5, 0, 0);
        assert!(tablet.request(interrupt_in(1)).is_empty());
        assert!(tablet.request(interrupt_in(2)).is_empty());
        for id in [2, 1] {
            assert_eq!(
                tablet.request(Request::Cancel(id)),
                [(id, TransferStatus::Cancelled, Vec::new())]
            );
        }
        assert!(tablet.request(Request::Cancel(1)).is_empty());
    }

    #[test]
    fn a_reset_forgets_the_configuration() {
        let mut keyboard = Device::configured(Kind::Keyboard);
        keyboard.state.key(4, true);
        keyboard.reset();
        assert_eq!(
            keyboard.ask([0x80, GET_CONFIGURATION, 0, 0, 0, 0, 1, 0]),
            (TransferStatus::Completed, vec![0])
        );
        assert!(keyboard.request(interrupt_in(1)).is_empty());
    }

    #[test]
    fn input_stays_bounded_while_the_controller_blocks() {
        let (mut device, tablet) = HidDevice::tablet();
        let (entered_tx, entered) = mpsc::channel();
        let (release, release_rx) = mpsc::channel::<()>();
        let release_rx = Mutex::new(release_rx);
        device
            .start(Arc::new(move |_| {
                entered_tx.send(()).unwrap();
                // Wait until the test drops the sender.
                release_rx.lock().unwrap().recv().unwrap_err();
            }))
            .unwrap();
        let configure = [0, SET_CONFIGURATION, 1, 0, 0, 0, 0, 0];
        device.submit(control_out(1, configure, &[]));
        // The worker now waits inside the sink.
        entered.recv_timeout(STALLED).unwrap();
        for i in 0..10_000u16 {
            tablet.pointer(i, 0, (i % 2) as u8, 0);
        }
        {
            let state = device.shared.state.lock().unwrap();
            assert_eq!(state.reports.len(), MAX_QUEUED_REPORTS);
            let last = &state.reports.back().unwrap().0;
            assert_eq!(*last, [1, 0x0f, 0x27, 0, 0, 0], "9999 with the button held");
        }
        drop(release);
    }

    #[test]
    fn dropping_the_device_ends_the_worker() {
        let (mut device, keyboard) = HidDevice::keyboard();
        let (alive, ended) = mpsc::channel::<()>();
        device
            .start(Arc::new(move |_| {
                // The worker owns the sink, which owns this sender.
                let _ = &alive;
            }))
            .unwrap();
        assert!(device.start(Arc::new(|_| {})).is_err());
        drop(device);
        assert_eq!(
            ended.recv_timeout(STALLED),
            Err(RecvTimeoutError::Disconnected)
        );
        keyboard.key(4, true);
    }
}
