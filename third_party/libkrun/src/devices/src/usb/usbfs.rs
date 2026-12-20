// Copyright 2026 The virtkit Authors.
// SPDX-License-Identifier: Apache-2.0

//! A host USB device driven through Linux usbfs (`/dev/bus/usb/BBB/DDD`), with no host
//! driver: its interfaces are taken from whatever driver holds them and claimed, and every
//! transfer the guest makes is submitted as a URB.
//!
//! All usbfs I/O happens on one worker thread per device, which the controller feeds
//! through a channel: it submits URBs (`USBDEVFS_SUBMITURB` does not wait), reaps them
//! when the descriptor polls writable, and runs the few requests the host kernel must see
//! as ioctls rather than control transfers (SET_CONFIGURATION, SET_INTERFACE, clearing an
//! endpoint halt, the bus reset).
//!
//! Only ioctls Linux 4.4 has are used; speed and configuration are read from sysfs.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::thread;

use utils::eventfd::{EFD_NONBLOCK, EventFd};

use super::{
    Completion, DeviceEvent, EventSink, Speed, Transfer, TransferKind, TransferStatus, UsbDevice,
};

const fn ioc(dir: libc::c_ulong, nr: libc::c_ulong, size: usize) -> libc::c_ulong {
    (dir << 30) | ((size as libc::c_ulong) << 16) | ((b'U' as libc::c_ulong) << 8) | nr
}
const IOC_NONE: libc::c_ulong = 0;
const IOC_WRITE: libc::c_ulong = 1;
const IOC_READ: libc::c_ulong = 2;

const USBDEVFS_SETINTERFACE: libc::c_ulong = ioc(IOC_READ, 4, size_of::<SetInterface>());
const USBDEVFS_SETCONFIGURATION: libc::c_ulong = ioc(IOC_READ, 5, size_of::<libc::c_uint>());
const USBDEVFS_SUBMITURB: libc::c_ulong = ioc(IOC_READ, 10, size_of::<Urb>());
const USBDEVFS_DISCARDURB: libc::c_ulong = ioc(IOC_NONE, 11, 0);
const USBDEVFS_REAPURBNDELAY: libc::c_ulong = ioc(IOC_WRITE, 13, size_of::<*mut Urb>());
const USBDEVFS_CLAIMINTERFACE: libc::c_ulong = ioc(IOC_READ, 15, size_of::<libc::c_uint>());
const USBDEVFS_RELEASEINTERFACE: libc::c_ulong = ioc(IOC_READ, 16, size_of::<libc::c_uint>());
const USBDEVFS_IOCTL: libc::c_ulong = ioc(IOC_READ | IOC_WRITE, 18, size_of::<DriverIoctl>());
const USBDEVFS_RESET: libc::c_ulong = ioc(IOC_NONE, 20, 0);
const USBDEVFS_CLEAR_HALT: libc::c_ulong = ioc(IOC_READ, 21, size_of::<libc::c_uint>());
const USBDEVFS_DISCONNECT: libc::c_ulong = ioc(IOC_NONE, 22, 0);

const URB_TYPE_INTERRUPT: u8 = 1;
const URB_TYPE_CONTROL: u8 = 2;
const URB_TYPE_BULK: u8 = 3;
/// A URB queued behind others on a bulk endpoint: the kernel cancels it, in the completion
/// of an earlier one that failed, so that it cannot move data past the failure.
const URB_BULK_CONTINUATION: libc::c_uint = 0x04;

const SETUP_LEN: usize = 8;
const REQUEST_TYPE_MASK: u8 = 0x60;
const RECIPIENT_MASK: u8 = 0x1f;
const RECIPIENT_DEVICE: u8 = 0;
const RECIPIENT_INTERFACE: u8 = 1;
const RECIPIENT_ENDPOINT: u8 = 2;
const REQUEST_CLEAR_FEATURE: u8 = 1;
const REQUEST_SET_ADDRESS: u8 = 5;
const REQUEST_SET_CONFIGURATION: u8 = 9;
const REQUEST_SET_INTERFACE: u8 = 11;
const FEATURE_ENDPOINT_HALT: u16 = 0;

const DESCRIPTOR_DEVICE_LEN: usize = 18;
const DESCRIPTOR_CONFIG: u8 = 2;
const DESCRIPTOR_INTERFACE: u8 = 4;
const CLASS_HUB: u8 = 9;

/// `struct usbdevfs_urb`, without the isochronous packet array.
#[repr(C)]
struct Urb {
    kind: u8,
    endpoint: u8,
    status: libc::c_int,
    flags: libc::c_uint,
    buffer: *mut libc::c_void,
    buffer_length: libc::c_int,
    actual_length: libc::c_int,
    start_frame: libc::c_int,
    number_of_packets: libc::c_int,
    error_count: libc::c_int,
    signr: libc::c_uint,
    usercontext: *mut libc::c_void,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Urb>() == 56);

/// `struct usbdevfs_setinterface`.
#[repr(C)]
struct SetInterface {
    interface: libc::c_uint,
    altsetting: libc::c_uint,
}

/// `struct usbdevfs_ioctl`: an ioctl for the driver bound to an interface.
#[repr(C)]
struct DriverIoctl {
    interface: libc::c_int,
    code: libc::c_int,
    data: *mut libc::c_void,
}

fn ioctl<T>(file: &File, request: libc::c_ulong, arg: *mut T) -> io::Result<()> {
    // SAFETY: `arg` is null or points to the structure `request` takes, alive for the call
    // (a URB and its buffer are alive until reaped, see `Worker::urbs`).
    match unsafe { libc::ioctl(file.as_raw_fd(), request as _, arg) } {
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

/// The interface numbers of configuration `value` in `descriptors` (the device descriptor
/// followed by each configuration's, as usbfs serves them).
fn interfaces_of(descriptors: &[u8], value: u8) -> Vec<u8> {
    let mut interfaces = Vec::new();
    let mut rest = descriptors.get(DESCRIPTOR_DEVICE_LEN..).unwrap_or_default();
    let mut selected = false;
    while let [len, kind, ..] = *rest {
        let len = usize::from(len);
        if len < 2 || len > rest.len() {
            break;
        }
        match kind {
            DESCRIPTOR_CONFIG if len >= 6 => selected = rest[5] == value,
            DESCRIPTOR_INTERFACE if len >= 3 && selected && !interfaces.contains(&rest[2]) => {
                interfaces.push(rest[2]);
            }
            _ => {}
        }
        rest = &rest[len..];
    }
    interfaces
}

fn speed_from_sysfs(text: &str) -> Option<Speed> {
    Some(match text.trim() {
        "1.5" => Speed::Low,
        "12" => Speed::Full,
        "480" => Speed::High,
        "5000" | "10000" | "20000" => Speed::Super,
        _ => return None,
    })
}

fn status_of(errno: i32) -> TransferStatus {
    match errno {
        0 => TransferStatus::Completed,
        libc::EPIPE => TransferStatus::Stalled,
        libc::EOVERFLOW => TransferStatus::Babble,
        libc::ENODEV | libc::ESHUTDOWN => TransferStatus::NoDevice,
        // A bulk continuation refused after an earlier URB failed is as good as cancelled.
        libc::ECONNRESET | libc::ENOENT | libc::EREMOTEIO => TransferStatus::Cancelled,
        _ => TransferStatus::Error,
    }
}

/// Take every interface of configuration `value` from the host driver bound to it.
fn claim_interfaces(file: &File, descriptors: &[u8], value: u8) -> io::Result<Vec<u8>> {
    let mut claimed = Vec::new();
    for interface in interfaces_of(descriptors, value) {
        let mut detach = DriverIoctl {
            interface: interface.into(),
            code: USBDEVFS_DISCONNECT as libc::c_int,
            data: std::ptr::null_mut(),
        };
        // ENODATA: no driver was bound.
        let _ = ioctl(file, USBDEVFS_IOCTL, &mut detach);
        let mut number = libc::c_uint::from(interface);
        if let Err(error) = ioctl(file, USBDEVFS_CLAIMINTERFACE, &mut number) {
            release_interfaces(file, &mut claimed);
            return Err(error);
        }
        claimed.push(interface);
    }
    Ok(claimed)
}

fn release_interfaces(file: &File, claimed: &mut Vec<u8>) {
    for interface in claimed.drain(..) {
        let mut number = libc::c_uint::from(interface);
        let _ = ioctl(file, USBDEVFS_RELEASEINTERFACE, &mut number);
    }
}

enum Request {
    Submit(Transfer),
    Cancel(u64),
    Reset,
    /// The controller dropped the device.
    Close,
}

struct InFlight {
    urb: Box<Urb>,
    /// What `urb.buffer` points into.
    buffer: Vec<u8>,
    is_in: bool,
    /// Where the data starts in `buffer`: after a control transfer's setup packet.
    data_at: usize,
    length: usize,
}

struct Worker {
    file: File,
    descriptors: Vec<u8>,
    configuration: u8,
    claimed: Vec<u8>,
    requests: Receiver<Request>,
    wake: EventFd,
    sink: EventSink,
    urbs: HashMap<u64, InFlight>,
    /// URBs in flight per bulk endpoint address.
    bulk_queued: HashMap<u8, usize>,
}

// SAFETY: the raw pointers in `urbs` point into boxes and vectors the worker itself owns.
unsafe impl Send for Worker {}

impl Worker {
    fn claim_interfaces(&mut self) -> io::Result<()> {
        self.claimed = claim_interfaces(&self.file, &self.descriptors, self.configuration)?;
        Ok(())
    }

    /// The host kernel must know the configuration to route URBs, so it is set through its
    /// ioctl, around which no interface may be claimed. Setting the active one again is
    /// skipped: it would hand the interfaces back to the host's drivers for a moment.
    fn set_configuration(&mut self, value: u8) -> io::Result<()> {
        if value == self.configuration && !self.claimed.is_empty() {
            return Ok(());
        }
        release_interfaces(&self.file, &mut self.claimed);
        let mut number = libc::c_uint::from(value);
        let set = ioctl(&self.file, USBDEVFS_SETCONFIGURATION, &mut number);
        if set.is_ok() {
            self.configuration = value;
        }
        self.claim_interfaces()?;
        set
    }

    /// The standard requests answered here instead of being sent as control transfers.
    fn intercept(&mut self, setup: &[u8; SETUP_LEN]) -> Option<io::Result<()>> {
        if setup[0] & (REQUEST_TYPE_MASK | 0x80) != 0 {
            return None;
        }
        let value = u16::from_le_bytes([setup[2], setup[3]]);
        let index = u16::from_le_bytes([setup[4], setup[5]]);
        Some(match (setup[0] & RECIPIENT_MASK, setup[1]) {
            // The device keeps its host address.
            (RECIPIENT_DEVICE, REQUEST_SET_ADDRESS) => Ok(()),
            (RECIPIENT_DEVICE, REQUEST_SET_CONFIGURATION) => self.set_configuration(value as u8),
            (RECIPIENT_INTERFACE, REQUEST_SET_INTERFACE) => {
                let mut arg = SetInterface {
                    interface: index.into(),
                    altsetting: value.into(),
                };
                ioctl(&self.file, USBDEVFS_SETINTERFACE, &mut arg)
            }
            (RECIPIENT_ENDPOINT, REQUEST_CLEAR_FEATURE) if value == FEATURE_ENDPOINT_HALT => {
                let mut endpoint = libc::c_uint::from(index);
                ioctl(&self.file, USBDEVFS_CLEAR_HALT, &mut endpoint)
            }
            _ => return None,
        })
    }

    fn done(&self, id: u64, status: TransferStatus, actual: usize, data: Vec<u8>) {
        (self.sink)(DeviceEvent::Transfer(Completion {
            id,
            status,
            actual,
            data,
        }));
    }

    fn submit(&mut self, transfer: Transfer) {
        let id = transfer.id;
        let is_in = transfer.is_in();
        let (kind, mut buffer, data_at) = match transfer.kind {
            TransferKind::Control => {
                if let Some(result) = self.intercept(&transfer.setup) {
                    let status = match result {
                        Ok(()) => TransferStatus::Completed,
                        Err(e) if e.raw_os_error() == Some(libc::ENODEV) => {
                            TransferStatus::NoDevice
                        }
                        Err(e) => {
                            warn!("usbfs: request {:02x?} refused: {e}", transfer.setup);
                            TransferStatus::Stalled
                        }
                    };
                    return self.done(id, status, 0, Vec::new());
                }
                // usbfs wants the setup packet followed by room for wLength bytes.
                let length =
                    usize::from(u16::from_le_bytes([transfer.setup[6], transfer.setup[7]]));
                let mut buffer = transfer.setup.to_vec();
                buffer.resize(SETUP_LEN + length, 0);
                if !is_in {
                    let n = transfer.data.len().min(length);
                    buffer[SETUP_LEN..SETUP_LEN + n].copy_from_slice(&transfer.data[..n]);
                }
                (URB_TYPE_CONTROL, buffer, SETUP_LEN)
            }
            TransferKind::Bulk | TransferKind::Interrupt => {
                let kind = match transfer.kind {
                    TransferKind::Bulk => URB_TYPE_BULK,
                    _ => URB_TYPE_INTERRUPT,
                };
                let buffer = if is_in {
                    vec![0; transfer.length]
                } else {
                    transfer.data
                };
                (kind, buffer, 0)
            }
        };
        let queued = self
            .bulk_queued
            .get(&transfer.endpoint)
            .copied()
            .unwrap_or(0);
        let mut flight = InFlight {
            urb: Box::new(Urb {
                kind,
                endpoint: transfer.endpoint,
                status: 0,
                flags: if kind == URB_TYPE_BULK && queued > 0 {
                    URB_BULK_CONTINUATION
                } else {
                    0
                },
                buffer: buffer.as_mut_ptr().cast(),
                buffer_length: buffer.len() as libc::c_int,
                actual_length: 0,
                start_frame: 0,
                number_of_packets: 0,
                error_count: 0,
                signr: 0,
                usercontext: id as *mut libc::c_void,
            }),
            buffer,
            is_in,
            data_at,
            length: transfer.length,
        };
        if let Err(e) = ioctl(&self.file, USBDEVFS_SUBMITURB, &raw mut *flight.urb) {
            let status = status_of(e.raw_os_error().unwrap_or(libc::EIO));
            if status == TransferStatus::Error {
                warn!(
                    "usbfs: submitting to endpoint {:#04x}: {e}",
                    transfer.endpoint
                );
            }
            return self.done(id, status, 0, Vec::new());
        }
        if kind == URB_TYPE_BULK {
            *self.bulk_queued.entry(transfer.endpoint).or_default() += 1;
        }
        self.urbs.insert(id, flight);
    }

    /// Collect finished URBs. `false`: the device is gone.
    fn reap(&mut self) -> bool {
        loop {
            let mut urb: *mut Urb = std::ptr::null_mut();
            match ioctl(&self.file, USBDEVFS_REAPURBNDELAY, &raw mut urb) {
                Ok(()) => {}
                Err(e) if e.raw_os_error() == Some(libc::EAGAIN) => return true,
                Err(e) if e.raw_os_error() == Some(libc::EINTR) => continue,
                Err(_) => return false,
            }
            // SAFETY: the kernel returns the address of a URB submitted above, which stays
            // boxed in `urbs` until removed here.
            let id = unsafe { (*urb).usercontext } as u64;
            let Some(mut flight) = self.urbs.remove(&id) else {
                continue;
            };
            if flight.urb.kind == URB_TYPE_BULK
                && let Some(queued) = self.bulk_queued.get_mut(&flight.urb.endpoint)
            {
                *queued = queued.saturating_sub(1);
            }
            let status = status_of(-flight.urb.status);
            let actual = usize::try_from(flight.urb.actual_length).unwrap_or(0);
            let data = if flight.is_in {
                let end = (flight.data_at + actual.min(flight.length)).min(flight.buffer.len());
                flight.buffer.truncate(end);
                flight.buffer.split_off(flight.data_at.min(end))
            } else {
                Vec::new()
            };
            self.done(id, status, actual, data);
        }
    }

    fn handle(&mut self, request: Request) {
        match request {
            Request::Submit(transfer) => self.submit(transfer),
            Request::Cancel(id) => {
                if let Some(flight) = self.urbs.get_mut(&id) {
                    // Fails once the URB is done, which the reap then reports.
                    let _ = ioctl(&self.file, USBDEVFS_DISCARDURB, &raw mut *flight.urb);
                }
            }
            Request::Close => {}
            Request::Reset => {
                // The kernel restores the configuration after the reset but unbinds usbfs
                // from the interfaces, so the claims are given up and taken again.
                release_interfaces(&self.file, &mut self.claimed);
                if let Err(e) = ioctl::<()>(&self.file, USBDEVFS_RESET, std::ptr::null_mut()) {
                    warn!("usbfs: resetting the device: {e}");
                }
                if let Err(e) = self.claim_interfaces() {
                    warn!("usbfs: claiming the interfaces after a reset: {e}");
                }
                (self.sink)(DeviceEvent::ResetDone);
            }
        }
    }

    fn run(mut self) {
        loop {
            let mut fds = [
                libc::pollfd {
                    fd: self.file.as_raw_fd(),
                    events: libc::POLLOUT,
                    revents: 0,
                },
                libc::pollfd {
                    fd: self.wake.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            // SAFETY: `fds` is an array of two pollfd.
            if unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if fds[1].revents != 0 {
                let _ = self.wake.read();
                loop {
                    match self.requests.try_recv() {
                        Ok(Request::Close) | Err(TryRecvError::Disconnected) => return,
                        Ok(request) => self.handle(request),
                        Err(TryRecvError::Empty) => break,
                    }
                }
            }
            // usbfs reports a disconnected device as an error on the descriptor; what had
            // finished before is still reaped.
            if !self.reap() || fds[0].revents & (libc::POLLERR | libc::POLLHUP) != 0 {
                break;
            }
        }
        (self.sink)(DeviceEvent::Detached);
    }
}

/// A device opened and claimed, and the requests its worker will serve.
struct Opened {
    file: File,
    descriptors: Vec<u8>,
    configuration: u8,
    claimed: Vec<u8>,
    requests: Receiver<Request>,
}

/// A host USB device opened for passthrough.
pub struct UsbfsDevice {
    speed: Speed,
    requests: Sender<Request>,
    wake: EventFd,
    /// The opened device until [`UsbDevice::start`] hands it to the worker.
    opened: Option<Opened>,
}

impl UsbfsDevice {
    /// Open the usbfs node `path` and take the device's interfaces from the host's drivers.
    pub fn open(path: &Path) -> io::Result<Self> {
        let mut file = OpenOptions::new().read(true).write(true).open(path)?;
        let rdev = file.metadata()?.rdev();
        let sysfs = format!("/sys/dev/char/{}:{}", libc::major(rdev), libc::minor(rdev));
        let attribute = |name: &str| std::fs::read_to_string(format!("{sysfs}/{name}"));
        let speed = speed_from_sysfs(&attribute("speed")?)
            .ok_or_else(|| io::Error::other("unknown USB speed"))?;
        // Empty for an unconfigured device.
        let configuration = attribute("bConfigurationValue")?
            .trim()
            .parse()
            .unwrap_or(0);
        let mut descriptors = Vec::new();
        file.read_to_end(&mut descriptors)?;
        if descriptors.get(4) == Some(&CLASS_HUB) {
            return Err(io::Error::other("the device is a hub"));
        }
        let claimed = claim_interfaces(&file, &descriptors, configuration)?;
        let (sender, requests) = channel();
        Ok(Self {
            speed,
            requests: sender,
            wake: EventFd::new(EFD_NONBLOCK)?,
            opened: Some(Opened {
                file,
                descriptors,
                configuration,
                claimed,
                requests,
            }),
        })
    }

    fn send(&self, request: Request) {
        if self.requests.send(request).is_ok() {
            let _ = self.wake.write(1);
        }
    }
}

impl Drop for UsbfsDevice {
    fn drop(&mut self) {
        // The worker closes the device, which releases its interfaces.
        self.send(Request::Close);
    }
}

impl UsbDevice for UsbfsDevice {
    fn speed(&self) -> Speed {
        self.speed
    }

    fn start(&mut self, sink: EventSink) -> io::Result<()> {
        let opened = self
            .opened
            .take()
            .ok_or_else(|| io::Error::other("USB device already started"))?;
        let wake = self.wake.try_clone()?;
        let worker = Worker {
            file: opened.file,
            descriptors: opened.descriptors,
            configuration: opened.configuration,
            claimed: opened.claimed,
            requests: opened.requests,
            wake,
            sink,
            urbs: HashMap::new(),
            bulk_queued: HashMap::new(),
        };
        thread::Builder::new()
            .name("usbfs".into())
            .spawn(move || worker.run())?;
        Ok(())
    }

    fn submit(&mut self, transfer: Transfer) {
        self.send(Request::Submit(transfer));
    }

    fn cancel(&mut self, id: u64) {
        self.send(Request::Cancel(id));
    }

    fn reset(&mut self) {
        self.send(Request::Reset);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starting_twice_fails_and_a_worker_without_a_usb_device_detaches() {
        let (requests, receiver) = channel();
        let mut device = UsbfsDevice {
            speed: Speed::High,
            requests,
            wake: EventFd::new(EFD_NONBLOCK).unwrap(),
            opened: Some(Opened {
                file: File::open("/dev/null").unwrap(),
                descriptors: Vec::new(),
                configuration: 0,
                claimed: Vec::new(),
                requests: receiver,
            }),
        };
        let (tx, rx) = channel();
        device
            .start(std::sync::Arc::new(move |event| tx.send(event).unwrap()))
            .unwrap();
        assert!(device.start(std::sync::Arc::new(|_| {})).is_err());
        assert!(matches!(
            rx.recv_timeout(std::time::Duration::from_secs(60)),
            Ok(DeviceEvent::Detached)
        ));
    }

    #[test]
    fn ioctl_numbers_match_the_kernel_header() {
        // Values of <linux/usbdevice_fs.h> on a 64-bit kernel.
        assert_eq!(USBDEVFS_SETINTERFACE, 0x8008_5504);
        assert_eq!(USBDEVFS_SETCONFIGURATION, 0x8004_5505);
        assert_eq!(USBDEVFS_SUBMITURB, 0x8038_550a);
        assert_eq!(USBDEVFS_DISCARDURB, 0x550b);
        assert_eq!(USBDEVFS_REAPURBNDELAY, 0x4008_550d);
        assert_eq!(USBDEVFS_CLAIMINTERFACE, 0x8004_550f);
        assert_eq!(USBDEVFS_RELEASEINTERFACE, 0x8004_5510);
        assert_eq!(USBDEVFS_IOCTL, 0xc010_5512);
        assert_eq!(USBDEVFS_RESET, 0x5514);
        assert_eq!(USBDEVFS_CLEAR_HALT, 0x8004_5515);
        assert_eq!(USBDEVFS_DISCONNECT, 0x5516);
    }

    #[test]
    fn interfaces_are_those_of_the_selected_configuration() {
        let mut descriptors = vec![0u8; DESCRIPTOR_DEVICE_LEN];
        descriptors[0] = DESCRIPTOR_DEVICE_LEN as u8;
        descriptors[1] = 1;
        let config = |value: u8| [9, DESCRIPTOR_CONFIG, 0, 0, 0, value, 0, 0, 0];
        let interface = |number: u8, alt: u8| [9, DESCRIPTOR_INTERFACE, number, alt, 0, 0, 0, 0, 0];
        descriptors.extend(config(1));
        descriptors.extend(interface(0, 0));
        descriptors.extend([7, 5, 0x81, 2, 64, 0, 0]);
        descriptors.extend(interface(1, 0));
        descriptors.extend(interface(1, 1));
        descriptors.extend(config(2));
        descriptors.extend(interface(3, 0));

        assert_eq!(interfaces_of(&descriptors, 1), [0, 1]);
        assert_eq!(interfaces_of(&descriptors, 2), [3]);
        assert_eq!(interfaces_of(&descriptors, 0), [] as [u8; 0]);
        // A descriptor running past the end stops the walk.
        descriptors.extend([9, DESCRIPTOR_INTERFACE, 7]);
        assert_eq!(interfaces_of(&descriptors, 2), [3]);
    }

    #[test]
    fn sysfs_speeds_map_to_port_speeds() {
        assert_eq!(speed_from_sysfs("1.5\n"), Some(Speed::Low));
        assert_eq!(speed_from_sysfs("12\n"), Some(Speed::Full));
        assert_eq!(speed_from_sysfs("480\n"), Some(Speed::High));
        assert_eq!(speed_from_sysfs("5000\n"), Some(Speed::Super));
        assert_eq!(speed_from_sysfs("unknown\n"), None);
    }

    #[test]
    fn urb_statuses_map_to_transfer_statuses() {
        assert_eq!(status_of(0), TransferStatus::Completed);
        assert_eq!(status_of(libc::EPIPE), TransferStatus::Stalled);
        assert_eq!(status_of(libc::EOVERFLOW), TransferStatus::Babble);
        assert_eq!(status_of(libc::ENODEV), TransferStatus::NoDevice);
        assert_eq!(status_of(libc::ENOENT), TransferStatus::Cancelled);
        assert_eq!(status_of(libc::EPROTO), TransferStatus::Error);
    }
}
