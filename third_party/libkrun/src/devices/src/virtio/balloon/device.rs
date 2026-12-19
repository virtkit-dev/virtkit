use std::cmp;
use std::io::{self, Write};
use std::mem::size_of;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use utils::eventfd::EventFd;
use vm_memory::{
    ByteValued, Bytes, GuestAddress, GuestMemoryBackend, GuestMemoryMmap, GuestMemoryRegion,
    MemoryRegionAddress,
};

use super::super::{
    ActivateError, ActivateResult, BalloonError, DeviceQueue, DeviceState, QueueConfig,
    VirtioDevice,
};
use super::policy::{self, Policy};
use super::ticker::Ticker;
use super::{defs, defs::uapi, pages};
use crate::virtio::InterruptTransport;
#[cfg(target_os = "windows")]
use windows_sys::Win32::System::Memory::DiscardVirtualMemory;

// Inflate queue.
pub(crate) const IFQ_INDEX: usize = 0;
// Deflate queue.
pub(crate) const DFQ_INDEX: usize = 1;
// Stats queue.
pub(crate) const STQ_INDEX: usize = 2;
// Page-hinting queue.
pub(crate) const PHQ_INDEX: usize = 3;
// Free page reporting queue.
pub(crate) const FRQ_INDEX: usize = 4;

// Supported features.
pub(crate) const AVAIL_FEATURES: u64 = (1 << uapi::VIRTIO_F_VERSION_1 as u64)
    | (1 << uapi::VIRTIO_BALLOON_F_STATS_VQ as u64)
    | (1 << uapi::VIRTIO_BALLOON_F_FREE_PAGE_HINT as u64)
    | (1 << uapi::VIRTIO_BALLOON_F_REPORTING as u64);

/// The most read of an inflate or statistics buffer, 1 MiB: 256 Ki PFNs, 1 GiB of guest pages;
/// the rest is ignored. virtio-win's inflate buffers are 4 KiB, Linux's 1 KiB.
const MAX_BUFFER: usize = 1 << 20;

#[derive(Copy, Clone, Debug, Default)]
#[repr(C, packed)]
pub struct VirtioBalloonConfig {
    /* Number of pages host wants Guest to give up. */
    num_pages: u32,
    /* Number of pages we've actually got in balloon. */
    actual: u32,
    /* Free page report command id, readonly by guest */
    free_page_report_cmd_id: u32,
    /* Stores PAGE_POISON if page poisoning is in use */
    poison_val: u32,
}

// Safe because it only has data and has no implicit padding.
unsafe impl ByteValued for VirtioBalloonConfig {}

/// Where `actual`, the one field the driver writes, sits in the configuration space.
const ACTUAL_OFFSET: u64 = 4;

/// Ticks between two reminders to a guest that has not reached its target, at most.
const MAX_REMINDER_TICKS: u32 = 64;

pub struct Balloon {
    pub(crate) queues: Option<Vec<DeviceQueue>>,
    /// The queues' notification eventfds: the transport keeps them across resets, and they
    /// stay registered on the event loop from the first activation on.
    pub(crate) queue_evts: Vec<Arc<EventFd>>,
    pub(crate) avail_features: u64,
    pub(crate) acked_features: u64,
    pub(crate) activate_evt: EventFd,
    pub(crate) device_state: DeviceState,
    config: VirtioBalloonConfig,
    /// The guest's RAM, `(start, len)`, which the device builder sets when attaching: the only
    /// memory the balloon discards.
    ram: Vec<(u64, u64)>,
    /// Whether the guest's vCPUs are frozen, when the VMM says: a frozen guest cannot answer.
    paused: Option<Arc<AtomicBool>>,
    /// What asks the guest for its statistics, when the balloon is sized from them
    /// ([`Self::enable_sizing`]).
    pub(crate) ticker: Option<Ticker>,
    /// Sizing this activation's guest: one whose driver reports statistics and not its free
    /// pages.
    policy: Option<Policy>,
    /// The statistics buffer the guest left, returned to ask for the next sample.
    stats_head: Option<u16>,
    /// Whether the guest sent a statistics buffer since activation. The first is ignored:
    /// virtio-win fills it with nothing, and after a snapshot it is the one already read.
    stats_seen: bool,
    /// Ticks since the target last changed, while the guest has not reached it.
    waiting_ticks: u32,
}

impl Balloon {
    pub fn new() -> super::Result<Balloon> {
        Ok(Balloon {
            queues: None,
            queue_evts: Vec::new(),
            avail_features: AVAIL_FEATURES,
            acked_features: 0,
            activate_evt: EventFd::new(utils::eventfd::EFD_NONBLOCK)
                .map_err(BalloonError::EventFd)?,
            device_state: DeviceState::Inactive,
            config: VirtioBalloonConfig::default(),
            ram: Vec::new(),
            paused: None,
            ticker: None,
            policy: None,
            stats_head: None,
            stats_seen: false,
            waiting_ticks: 0,
        })
    }

    pub fn id(&self) -> &str {
        defs::BALLOON_DEV_ID
    }

    /// The guest's RAM regions, `(start, len)`, which discards are confined to.
    pub fn set_ram(&mut self, ram: Vec<(u64, u64)>) {
        self.ram = ram;
    }

    /// Watch whether the guest's vCPUs are frozen: a frozen guest's silence is not taken for
    /// a guest that stopped reporting.
    pub fn watch_pause(&mut self, paused: Arc<AtomicBool>) {
        self.paused = Some(paused);
    }

    /// Size the balloon so that a guest whose driver does not report its free pages, but
    /// reports its memory statistics (virtio-win's), gives back the memory it does not use
    /// (see [`policy`]). A driver that reports its free pages gives them back itself and is left
    /// alone. Call before the device is subscribed to the event loop.
    pub fn enable_sizing(&mut self) -> super::Result<()> {
        self.ticker = Some(Ticker::new().map_err(BalloonError::Timer)?);
        Ok(())
    }

    fn has_feature(&self, feature: u32) -> bool {
        self.acked_features & (1 << feature) != 0
    }

    fn mem(&self) -> &GuestMemoryMmap {
        let DeviceState::Activated(ref mem, _) = self.device_state else {
            // Validated in the event handler.
            unreachable!()
        };
        mem
    }

    /// The guest's memory and queue `queue`, borrowed together.
    fn queue(&mut self, queue: usize) -> (&GuestMemoryMmap, &mut DeviceQueue) {
        let DeviceState::Activated(ref mem, _) = self.device_state else {
            // Validated in the event handler.
            unreachable!()
        };
        let queues = self
            .queues
            .as_mut()
            .expect("queues should exist when activated");
        (mem, &mut queues[queue])
    }

    /// Discard the free pages the guest reports, then return its buffers.
    pub fn process_frq(&mut self) -> bool {
        debug!("balloon: process_frq()");
        let host_page = host_page_size();
        let mut used = false;
        while let Some((head, ranges)) = self.pop_ranges(FRQ_INDEX) {
            for (addr, len) in ranges {
                debug!("balloon: releasing reported guest_addr={addr:#x} len={len}");
                self.discard_guest(addr, addr.saturating_add(len), host_page);
            }
            used |= self.give_back(FRQ_INDEX, head);
        }
        used
    }

    /// The next buffer the guest made available on queue `queue`: its head, which the caller
    /// returns, and the guest memory, `(addr, len)`, its descriptors point at.
    fn pop_ranges(&mut self, queue: usize) -> Option<(u16, Vec<(u64, u64)>)> {
        let (mem, queue) = self.queue(queue);
        let head = queue.queue.pop(mem)?;
        let index = head.index;
        let ranges = head
            .into_iter()
            .map(|desc| (desc.addr.0, u64::from(desc.len)))
            .collect();
        Some((index, ranges))
    }

    /// The next buffer the guest made available on queue `queue`: its head, which the caller
    /// returns, and with `read` the bytes of its device-readable part (at most [`MAX_BUFFER`]).
    fn pop_buffer(&mut self, queue: usize, read: bool) -> Option<(u16, Vec<u8>)> {
        let (mem, queue) = self.queue(queue);
        let head = queue.queue.pop(mem)?;
        let index = head.index;
        let mut bytes = Vec::new();
        if read {
            for desc in head.into_iter().readable() {
                let at = bytes.len();
                if at == MAX_BUFFER {
                    warn!(
                        "balloon: buffer over {} KiB, the rest is ignored",
                        MAX_BUFFER >> 10
                    );
                    break;
                }
                let len = (desc.len as usize).min(MAX_BUFFER - at);
                bytes.resize(at + len, 0);
                if let Err(e) = mem.read_slice(&mut bytes[at..], desc.addr) {
                    warn!("balloon: unreadable buffer: {e:?}");
                    bytes.truncate(at);
                    break;
                }
            }
        }
        Some((index, bytes))
    }

    /// Return a buffer taken from queue `queue` to the guest. Returns whether it was.
    fn give_back(&mut self, queue: usize, head: u16) -> bool {
        let (mem, queue) = self.queue(queue);
        match queue.queue.add_used(mem, head, 0) {
            Ok(()) => true,
            Err(e) => {
                error!("balloon: failed to return a buffer: {e:?}");
                false
            }
        }
    }

    /// Whether the guest has buffers waiting on queue `queue`.
    fn pending(&mut self, queue: usize) -> bool {
        let (mem, queue) = self.queue(queue);
        !queue.queue.is_empty(mem)
    }

    /// Discard the pages the guest put in its balloon, then return its buffers.
    ///
    /// virtio-win gives up on a buffer not returned within a second. It then goes on to its next
    /// inflation or deflation, which overwrites the PFNs of the buffer still queued; a deflation
    /// frees the pages they name before the device hears of it, and discarding those would
    /// destroy memory in use. Between two such steps the driver writes `actual`, a VM exit that
    /// takes the device's lock, which the caller holds here. [`Self::write_config`] serves the
    /// queue on that write, so a buffer found here is one whose step is not over, and the driver
    /// cannot free its pages until this returns.
    ///
    /// Should that write not have served the queue (bus mastering off, or a snapshot from a
    /// build that did not), a driver with another buffer waiting has still moved on from this
    /// one: its pages are left alone, which only leaves the host with less memory reclaimed.
    pub(crate) fn process_ifq(&mut self) -> bool {
        let host_page = host_page_size();
        let mut used = false;
        while let Some((head, bytes)) = self.pop_buffer(IFQ_INDEX, true) {
            if self.pending(DFQ_INDEX) || self.pending(IFQ_INDEX) {
                debug!("balloon: the guest moved on from an inflation, not discarded");
            } else {
                let mut released = 0u64;
                for (start, end) in pages::runs(pages::pfns(&bytes)) {
                    released += self.discard_guest(start, end, host_page);
                }
                debug!("balloon: inflated, {} KiB released", released >> 10);
            }
            used |= self.give_back(IFQ_INDEX, head);
        }
        used
    }

    /// The guest took pages back out of its balloon: they fault back in as it touches them.
    pub(crate) fn process_dfq(&mut self) -> bool {
        // An inflation still waiting is returned first: once the deflation is, nothing would
        // tell that its pages may be among those taken back.
        let mut used = self.process_ifq();
        while let Some((head, _)) = self.pop_buffer(DFQ_INDEX, false) {
            used |= self.give_back(DFQ_INDEX, head);
        }
        used
    }

    /// Discard the whole host pages of guest RAM in `[start, end)`. Returns the bytes discarded.
    fn discard_guest(&self, start: u64, end: u64, host_page: u64) -> u64 {
        let mem = self.mem();
        let mut discarded = 0;
        for (lo, hi) in pages::clip(start, end, self.ram.iter().copied()) {
            let Some((lo, hi)) = pages::host_aligned(lo, hi, host_page) else {
                continue;
            };
            match discard(mem, lo, hi - lo) {
                Ok(()) => discarded += hi - lo,
                Err(e) => warn!("balloon: cannot discard guest memory {lo:#x}..{hi:#x}: {e}"),
            }
        }
        discarded
    }

    /// Take the statistics buffer the guest left, and act on what it says.
    pub(crate) fn process_stq(&mut self) -> bool {
        if self.policy.is_none() {
            // Nothing asks for statistics: the guest's buffer stays where it is.
            return false;
        }
        let mut used = false;
        while let Some((head, bytes)) = self.pop_buffer(STQ_INDEX, true) {
            // A driver keeps one buffer in flight; give back any earlier one.
            if let Some(earlier) = self.stats_head.replace(head) {
                used |= self.give_back(STQ_INDEX, earlier);
            }
            if !std::mem::replace(&mut self.stats_seen, true) {
                continue;
            }
            let Some(available) = policy::available(&bytes) else {
                debug!("balloon: the guest's statistics say nothing of its free memory");
                continue;
            };
            let actual = self.config.actual;
            let target = self
                .policy
                .as_mut()
                .and_then(|policy| policy.sampled(Instant::now(), actual, available));
            if let Some(target) = target {
                self.set_target(target, Some(available));
            }
        }
        used
    }

    /// The timer fired: ask the guest for its statistics, by returning the buffer it left.
    pub(crate) fn sample(&mut self) {
        if let Some(ticker) = &self.ticker {
            ticker.consume();
        }
        if !self.is_activated() {
            return;
        }
        let Some(policy) = self.policy.as_mut() else {
            return;
        };
        if self
            .paused
            .as_ref()
            .is_some_and(|paused| paused.load(Ordering::Relaxed))
        {
            // A frozen guest cannot answer: its silence does not count against it.
            policy.paused();
            return;
        }
        if let Some(target) = policy.requested(Instant::now()) {
            warn!("balloon: the guest stopped reporting its memory, it gets all of it back");
            self.set_target(target, None);
        } else if self.config.num_pages == self.config.actual {
            self.waiting_ticks = 0;
        } else {
            // Remind a guest that has not reached its target, less and less often: a
            // notification a snapshot lost, or one sent to no MSI-X vector, leaves it waiting
            // otherwise.
            self.waiting_ticks = self.waiting_ticks.saturating_add(1);
            if self.waiting_ticks.is_power_of_two()
                || self.waiting_ticks.is_multiple_of(MAX_REMINDER_TICKS)
            {
                self.signal_config_change();
            }
        }
        if let Some(head) = self.stats_head.take() {
            if self.give_back(STQ_INDEX, head) {
                self.device_state.signal_used_queue();
            } else {
                // Asked again at the next tick (bus mastering off, say).
                self.stats_head = Some(head);
            }
        }
    }

    /// Ask for an empty balloon when a snapshot left it a target and nothing sizes it any more:
    /// the guest would never get that memory back. Not done by `restore_state`, whose caller
    /// checks that the device took the snapshot's state, and restores the interrupt controllers
    /// after it.
    pub(crate) fn release_unsized(&mut self) {
        if self.is_activated() && self.policy.is_none() && self.config.num_pages != 0 {
            info!("balloon: no longer sized, the guest gets all its memory back");
            self.set_target(0, None);
        }
    }

    /// Ask the guest to hold `target` pages in its balloon.
    fn set_target(&mut self, target: u32, available: Option<u64>) {
        let before = self.config.num_pages;
        self.config.num_pages = target;
        self.waiting_ticks = 0;
        let mib = |pages: u32| u64::from(pages) >> (20 - pages::PFN_SHIFT);
        let available = available.map_or_else(String::new, |bytes| {
            format!(" (guest has {} MiB available)", bytes >> 20)
        });
        if target < before {
            info!(
                "balloon: target {} MiB, down from {} MiB{available}",
                mib(target),
                mib(before)
            );
        } else {
            debug!("balloon: target {} MiB{available}", mib(target));
        }
        self.signal_config_change();
    }

    fn signal_config_change(&self) {
        if let DeviceState::Activated(_, ref interrupt) = self.device_state {
            interrupt.signal_config_change();
        }
    }
}

/// Give the host pages behind guest memory `[addr, addr + len)`, which lies in one region,
/// back to the host.
fn discard(mem: &GuestMemoryMmap, addr: u64, len: u64) -> io::Result<()> {
    let region = mem
        .find_region(GuestAddress(addr))
        .ok_or(io::ErrorKind::InvalidInput)?;
    let offset = addr - region.start_addr().0;
    if offset.checked_add(len).is_none_or(|end| end > region.len()) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let host = region
        .get_host_address(MemoryRegionAddress(offset))
        .map_err(io::Error::other)?;
    discard_host(host, len as usize, region.file_offset().is_some())
}

/// Give the host pages behind `len` bytes at `host_addr`, in one guest memory mapping, back to
/// the host. A file-backed mapping (libkrun's are shared memfds, for vhost-user) frees its
/// pages only when they are punched out of the file.
fn discard_host(host_addr: *mut u8, len: usize, file_backed: bool) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: the range lies in one guest memory mapping, which outlives the call; the
        // guest gave its pages up, so dropping their contents is what it asked for.
        if file_backed {
            if unsafe { libc::madvise(host_addr.cast(), len, libc::MADV_REMOVE) } != 0 {
                return Err(io::Error::last_os_error());
            }
            return Ok(());
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = file_backed;
    #[cfg(target_os = "linux")]
    let advice = libc::MADV_DONTNEED;
    #[cfg(target_os = "macos")]
    let advice = libc::MADV_FREE;
    #[cfg(unix)]
    {
        // SAFETY: as above.
        if unsafe { libc::madvise(host_addr.cast(), len, advice) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(target_os = "windows")]
    {
        // SAFETY: as above.
        let status = unsafe { DiscardVirtualMemory(host_addr.cast(), len) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
    }
    Ok(())
}

fn host_page_size() -> u64 {
    #[cfg(unix)]
    {
        // SAFETY: sysconf has no preconditions.
        let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if size > 0 {
            return size as u64;
        }
    }
    1 << pages::PFN_SHIFT
}

impl VirtioDevice for Balloon {
    fn avail_features(&self) -> u64 {
        self.avail_features
    }

    fn acked_features(&self) -> u64 {
        self.acked_features
    }

    fn set_acked_features(&mut self, acked_features: u64) {
        self.acked_features = acked_features
    }

    fn device_type(&self) -> u32 {
        uapi::VIRTIO_ID_BALLOON
    }

    fn device_name(&self) -> &str {
        "balloon"
    }

    fn queue_config(&self) -> &[QueueConfig] {
        &defs::QUEUE_CONFIG
    }

    fn config_len(&self) -> Option<u32> {
        Some(size_of::<VirtioBalloonConfig>() as u32)
    }

    fn read_config(&self, offset: u64, mut data: &mut [u8]) {
        let config_slice = self.config.as_slice();
        let config_len = config_slice.len() as u64;
        if offset >= config_len {
            error!("Failed to read config space");
            return;
        }
        if let Some(end) = offset.checked_add(data.len() as u64) {
            // This write can't fail, offset and end are checked against config_len.
            data.write_all(&config_slice[offset as usize..cmp::min(end, config_len) as usize])
                .unwrap();
        }
    }

    fn write_config(&mut self, offset: u64, data: &[u8]) {
        let field = ACTUAL_OFFSET..ACTUAL_OFFSET + size_of::<u32>() as u64;
        let end = offset.checked_add(data.len() as u64);
        if !field.contains(&offset) || end.is_none_or(|end| end > field.end) {
            warn!(
                "balloon: guest driver attempted to write device config (offset={:x}, len={:x})",
                offset,
                data.len()
            );
            return;
        }
        let at = (offset - ACTUAL_OFFSET) as usize;
        let mut actual = self.config.actual.to_le_bytes();
        actual[at..at + data.len()].copy_from_slice(data);
        self.config.actual = u32::from_le_bytes(actual);
        // The driver is done with the inflation it last sent, answered or not: its pages can
        // only be discarded while this write holds it back (see `process_ifq`).
        if self.is_activated() && self.process_ifq() {
            self.device_state.signal_used_queue();
        }
    }

    fn activate(
        &mut self,
        mem: GuestMemoryMmap,
        interrupt: InterruptTransport,
        queues: Vec<DeviceQueue>,
    ) -> ActivateResult {
        if queues.len() != defs::NUM_QUEUES {
            error!(
                "Cannot perform activate. Expected {} queue(s), got {}",
                defs::NUM_QUEUES,
                queues.len()
            );
            return Err(ActivateError::BadActivate);
        }

        // The event loop registers the queues' eventfds on the first activation only: a reset
        // keeps them.
        if self.queue_evts.is_empty() {
            if self.activate_evt.write(1).is_err() {
                error!("Cannot write to activate_evt",);
                return Err(ActivateError::BadActivate);
            }
            self.queue_evts = queues.iter().map(|queue| queue.event.clone()).collect();
        }

        self.policy = None;
        self.stats_head = None;
        self.stats_seen = false;
        self.waiting_ticks = 0;
        if let Some(ticker) = &self.ticker
            && self.has_feature(uapi::VIRTIO_BALLOON_F_STATS_VQ)
            && !self.has_feature(uapi::VIRTIO_BALLOON_F_REPORTING)
        {
            let ram: u64 = self.ram.iter().map(|(_, len)| len).sum();
            match ticker.set(policy::SAMPLE_PERIOD) {
                Ok(()) => {
                    info!(
                        "balloon: the guest's driver does not report free pages, sizing its \
                         balloon from its memory statistics ({} MiB of RAM)",
                        ram >> 20
                    );
                    // A snapshot's target comes after, with its state.
                    self.policy = Some(Policy::new(ram));
                }
                Err(e) => error!("balloon: cannot start the statistics timer: {e}"),
            }
        }

        self.queues = Some(queues);
        self.device_state = DeviceState::Activated(mem, interrupt);

        Ok(())
    }

    fn is_activated(&self) -> bool {
        self.device_state.is_activated()
    }

    fn reset(&mut self) -> bool {
        if let Some(ticker) = &self.ticker
            && let Err(e) = ticker.set(Duration::ZERO)
        {
            warn!("balloon: cannot stop the statistics timer: {e}");
        }
        self.queues = None;
        self.device_state = DeviceState::Inactive;
        self.config = VirtioBalloonConfig::default();
        self.policy = None;
        self.stats_head = None;
        self.waiting_ticks = 0;
        true
    }

    fn save_state(&self) -> Vec<u32> {
        let (num_pages, actual) = (self.config.num_pages, self.config.actual);
        // A balloon never inflated saves nothing, as before it had any state to save.
        if num_pages == 0 && actual == 0 {
            return Vec::new();
        }
        vec![num_pages, actual]
    }

    fn restore_state(&mut self, state: &[u32]) {
        let &[num_pages, actual] = state else {
            if !state.is_empty() {
                warn!(
                    "balloon: unexpected snapshot state of {} words",
                    state.len()
                );
            }
            return;
        };
        self.config.num_pages = num_pages;
        self.config.actual = actual;
        if let Some(policy) = self.policy.as_mut() {
            policy.resume(num_pages);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::AtomicU32;

    use polly::event_manager::EventManager;

    use super::*;
    use crate::virtio::Queue;
    use crate::virtio::device::{InterruptHandler, InterruptType};
    use crate::virtio::queue::tests::VirtQueue;

    /// Counts the interrupts.
    #[derive(Default)]
    struct Irqs {
        config: AtomicU32,
        used: AtomicU32,
    }

    impl InterruptHandler for Irqs {
        fn try_signal(&self, interrupt: InterruptType) -> Result<(), crate::Error> {
            let count = match interrupt {
                InterruptType::ConfigChange => &self.config,
                InterruptType::UsedQueue => &self.used,
            };
            count.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    const P: u64 = 4096;
    /// The guest's memory: rings below `DATA`, buffers at `DATA`, and RAM pages from `RAM`.
    const MEM: u64 = 0x10_0000;
    const DATA: u64 = 0x1_0000;
    const RAM: u64 = 0x8_0000;
    /// Where each test queue's rings sit.
    const RINGS: [u64; 3] = [0, 0x2000, 0x4000];

    fn memory() -> GuestMemoryMmap {
        GuestMemoryMmap::from_ranges(&[(GuestAddress(0), MEM as usize)]).unwrap()
    }

    /// A balloon whose RAM is `[RAM, MEM)`, activated with `features` on `mem`, the inflate,
    /// deflate and statistics queues being `vqs`.
    fn activated(
        mem: &GuestMemoryMmap,
        vqs: &[VirtQueue],
        features: u64,
        sizing: bool,
    ) -> (Balloon, Arc<Irqs>) {
        let mut balloon = Balloon::new().unwrap();
        balloon.set_ram(vec![(RAM, MEM - RAM)]);
        if sizing {
            balloon.enable_sizing().unwrap();
        }
        balloon.set_acked_features(features);
        let irqs = Arc::new(Irqs::default());
        let queues = (0..defs::NUM_QUEUES)
            .map(|index| {
                let queue = vqs
                    .get(index)
                    .map_or_else(|| Queue::new(defs::QUEUE_SIZE), |vq| vq.create_queue());
                DeviceQueue::new(queue, Arc::new(EventFd::new(0).unwrap()))
            })
            .collect();
        balloon
            .activate(
                mem.clone(),
                InterruptTransport::from_handler(irqs.clone()),
                queues,
            )
            .unwrap();
        (balloon, irqs)
    }

    fn vqs(mem: &GuestMemoryMmap) -> Vec<VirtQueue<'_>> {
        RINGS
            .iter()
            .map(|&at| VirtQueue::new(GuestAddress(at), mem, 16))
            .collect()
    }

    /// Have the guest put `bytes` on `vq`, in one device-readable buffer at `addr`.
    fn send(mem: &GuestMemoryMmap, vq: &VirtQueue, addr: u64, bytes: &[u8]) {
        mem.write_slice(bytes, GuestAddress(addr)).unwrap();
        let slot = vq.avail.idx.get();
        let desc = slot % vq.size();
        vq.dtable[desc as usize].set(addr, bytes.len() as u32, 0, 0);
        vq.avail.ring[desc as usize].set(desc);
        vq.avail.idx.set(slot.wrapping_add(1));
    }

    fn pfns(pfns: &[u64]) -> Vec<u8> {
        pfns.iter()
            .flat_map(|addr| ((addr / P) as u32).to_le_bytes())
            .collect()
    }

    fn stats(free: u64) -> Vec<u8> {
        let mut entry = 4u16.to_le_bytes().to_vec();
        entry.extend_from_slice(&free.to_le_bytes());
        entry
    }

    fn filled(mem: &GuestMemoryMmap, addr: u64) -> bool {
        mem.read_obj::<u8>(GuestAddress(addr)).unwrap() == 0xaa
    }

    const SIZING: u64 = 1 << uapi::VIRTIO_BALLOON_F_STATS_VQ;

    #[test]
    fn an_inflation_discards_only_the_guests_ram() {
        let mem = memory();
        let vqs = vqs(&mem);
        let (mut balloon, _) = activated(&mem, &vqs, 0, false);
        mem.write_slice(&vec![0xaa; (MEM - RAM + P) as usize], GuestAddress(RAM - P))
            .unwrap();
        // Two RAM pages, a page outside RAM, and one past the guest's memory.
        send(
            &mem,
            &vqs[IFQ_INDEX],
            DATA,
            &pfns(&[RAM, RAM + 2 * P, RAM - P, MEM]),
        );
        assert!(balloon.process_ifq());
        assert_eq!(vqs[IFQ_INDEX].used.idx.get(), 1);
        // On a host with pages larger than 4 KiB, none is wholly in the balloon.
        let discarded = host_page_size() == P;
        assert_eq!(filled(&mem, RAM), !discarded);
        assert_eq!(filled(&mem, RAM + 2 * P), !discarded);
        assert!(filled(&mem, RAM + P));
        assert!(filled(&mem, RAM - P));
    }

    /// Fill the host pages of RAM at `addrs`.
    fn fill(mem: &GuestMemoryMmap, addrs: &[u64]) {
        for &addr in addrs {
            mem.write_slice(&vec![0xaa; host_page_size() as usize], GuestAddress(addr))
                .unwrap();
        }
    }

    /// The PFNs of the whole host page at `addr`.
    fn host_page_pfns(addr: u64) -> Vec<u8> {
        let pages: Vec<u64> = (addr..addr + host_page_size())
            .step_by(P as usize)
            .collect();
        pfns(&pages)
    }

    #[test]
    fn a_deflation_waiting_keeps_the_inflation_before_it_from_discarding() {
        for deflate_first in [false, true] {
            let mem = memory();
            let vqs = vqs(&mem);
            let (mut balloon, _) = activated(&mem, &vqs, 0, false);
            fill(&mem, &[RAM]);
            send(&mem, &vqs[IFQ_INDEX], DATA, &host_page_pfns(RAM));
            // The driver gave up on the inflation and freed the page.
            send(&mem, &vqs[DFQ_INDEX], DATA, &host_page_pfns(RAM));
            // Whichever queue's notification is served first.
            if deflate_first {
                assert!(balloon.process_dfq());
                assert!(!balloon.process_ifq());
            } else {
                assert!(balloon.process_ifq());
                assert!(balloon.process_dfq());
            }
            assert_eq!(vqs[IFQ_INDEX].used.idx.get(), 1);
            assert_eq!(vqs[DFQ_INDEX].used.idx.get(), 1);
            assert!(filled(&mem, RAM));
        }
    }

    #[test]
    fn a_write_of_actual_with_a_deflation_waiting_discards_nothing() {
        let mem = memory();
        let vqs = vqs(&mem);
        let (mut balloon, irqs) = activated(&mem, &vqs, 0, false);
        fill(&mem, &[RAM]);
        send(&mem, &vqs[IFQ_INDEX], DATA, &host_page_pfns(RAM));
        send(&mem, &vqs[DFQ_INDEX], DATA, &host_page_pfns(RAM));
        balloon.write_config(ACTUAL_OFFSET, &0u32.to_le_bytes());
        assert_eq!(vqs[IFQ_INDEX].used.idx.get(), 1);
        assert_eq!(irqs.used.load(Ordering::Relaxed), 1);
        assert!(filled(&mem, RAM));
    }

    #[test]
    fn only_the_last_of_several_inflations_waiting_is_discarded() {
        let mem = memory();
        let vqs = vqs(&mem);
        let (mut balloon, _) = activated(&mem, &vqs, 0, false);
        let next = RAM + host_page_size();
        fill(&mem, &[RAM, next]);
        send(&mem, &vqs[IFQ_INDEX], DATA, &host_page_pfns(RAM));
        send(&mem, &vqs[IFQ_INDEX], DATA + 0x1000, &host_page_pfns(next));
        assert!(balloon.process_ifq());
        assert_eq!(vqs[IFQ_INDEX].used.idx.get(), 2);
        assert!(filled(&mem, RAM));
        assert!(!filled(&mem, next));
    }

    #[test]
    fn an_inflation_is_over_once_the_driver_writes_actual() {
        let mem = memory();
        let vqs = vqs(&mem);
        let (mut balloon, irqs) = activated(&mem, &vqs, 0, false);
        fill(&mem, &[RAM]);
        // The event loop is late: the driver gives up waiting for the buffer.
        send(&mem, &vqs[IFQ_INDEX], DATA, &host_page_pfns(RAM));
        balloon.write_config(ACTUAL_OFFSET, &1u32.to_le_bytes());
        assert_eq!(vqs[IFQ_INDEX].used.idx.get(), 1);
        assert_eq!(irqs.used.load(Ordering::Relaxed), 1);
        assert!(!filled(&mem, RAM));
        // It takes the page back and uses it, and has not told the device yet when the event
        // loop gets to the inflation.
        fill(&mem, &[RAM]);
        assert!(!balloon.process_ifq());
        assert!(filled(&mem, RAM));
        // With nothing waiting, a write of `actual` interrupts nobody.
        balloon.write_config(ACTUAL_OFFSET, &0u32.to_le_bytes());
        assert_eq!(irqs.used.load(Ordering::Relaxed), 1);
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "no sizing timer")]
    fn only_a_driver_with_statistics_and_without_reporting_is_sized() {
        let mem = memory();
        let vqs = vqs(&mem);
        let reporting = SIZING | 1 << uapi::VIRTIO_BALLOON_F_REPORTING;
        assert!(activated(&mem, &vqs, SIZING, true).0.policy.is_some());
        assert!(activated(&mem, &vqs, reporting, true).0.policy.is_none());
        assert!(activated(&mem, &vqs, 0, true).0.policy.is_none());
        assert!(activated(&mem, &vqs, SIZING, false).0.policy.is_none());
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "no sizing timer")]
    fn statistics_are_asked_for_on_each_tick_and_set_the_target() {
        let mem = memory();
        let vqs = vqs(&mem);
        let stq = &vqs[STQ_INDEX];
        let (mut balloon, irqs) = activated(&mem, &vqs, SIZING, true);
        // A guest of 4 GiB, as far as the sizing goes.
        balloon.policy = Some(Policy::new(4 << 30));

        // The first buffer is held, unread; a second one sends the first back.
        send(&mem, stq, DATA, &stats(3 << 30));
        assert!(!balloon.process_stq());
        send(&mem, stq, DATA + P, &stats(3 << 30));
        assert!(balloon.process_stq());
        assert_eq!(stq.used.idx.get(), 1);
        // A tick returns the held one, to ask for the next sample.
        balloon.sample();
        assert_eq!(stq.used.idx.get(), 2);
        assert!(balloon.stats_head.is_none());

        // A guest with memory to spare for a few samples is asked to inflate.
        let before = irqs.config.load(Ordering::Relaxed);
        for _ in 0..5 {
            send(&mem, stq, DATA, &stats(3 << 30));
            balloon.process_stq();
            balloon.sample();
        }
        assert!(balloon.config.num_pages > 0);
        assert!(irqs.config.load(Ordering::Relaxed) > before);
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "no sizing timer")]
    fn a_paused_guest_is_not_taken_for_a_silent_one() {
        let mem = memory();
        let vqs = vqs(&mem);
        let (mut balloon, _) = activated(&mem, &vqs, SIZING, true);
        let paused = Arc::new(AtomicBool::new(true));
        balloon.watch_pause(paused.clone());
        balloon.restore_state(&[1024, 1024]);
        for _ in 0..20 {
            balloon.sample();
        }
        assert_eq!({ balloon.config.num_pages }, 1024);
        paused.store(false, Ordering::Relaxed);
        for _ in 0..20 {
            balloon.sample();
        }
        assert_eq!({ balloon.config.num_pages }, 0);
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "no sizing timer")]
    fn a_guest_short_of_its_target_is_reminded_less_and_less() {
        let mem = memory();
        let vqs = vqs(&mem);
        let (mut balloon, irqs) = activated(&mem, &vqs, SIZING, true);
        balloon.config.num_pages = 1024;
        let start = irqs.config.load(Ordering::Relaxed);
        for _ in 0..128 {
            // Answered every time, so the guest is never taken for a silent one.
            balloon.policy.as_mut().unwrap().paused();
            balloon.sample();
        }
        // Ticks 1, 2, 4, 8, 16, 32, 64 and 128.
        assert_eq!(irqs.config.load(Ordering::Relaxed) - start, 8);
        // A guest that reached its target and drifted off it is reminded soon again.
        balloon.config.actual = 1024;
        balloon.sample();
        balloon.config.actual = 0;
        let start = irqs.config.load(Ordering::Relaxed);
        balloon.policy.as_mut().unwrap().paused();
        balloon.sample();
        assert_eq!(irqs.config.load(Ordering::Relaxed) - start, 1);
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "no sizing timer")]
    fn a_reset_stops_sizing() {
        let mem = memory();
        let vqs = vqs(&mem);
        let (mut balloon, _) = activated(&mem, &vqs, SIZING, true);
        send(&mem, &vqs[STQ_INDEX], DATA, &stats(0));
        balloon.process_stq();
        balloon.restore_state(&[1024, 1000]);
        assert!(balloon.reset());
        assert!(!balloon.is_activated());
        assert!(balloon.policy.is_none() && balloon.stats_head.is_none());
        assert_eq!((balloon.config.num_pages, balloon.config.actual), (0, 0));
        // A tick after the reset does nothing.
        balloon.sample();
        assert_eq!(vqs[STQ_INDEX].used.idx.get(), 0);
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "no sizing timer")]
    fn a_restore_after_activation_carries_on_from_the_snapshots_target() {
        let mem = memory();
        let vqs = vqs(&mem);
        let (mut balloon, _) = activated(&mem, &vqs, SIZING, true);
        balloon.restore_state(&[1024, 1024]);
        assert_eq!(balloon.save_state(), vec![1024, 1024]);
        // The guest runs short: the target drops from the snapshot's, not from nothing.
        let stq = &vqs[STQ_INDEX];
        send(&mem, stq, DATA, &stats(0));
        balloon.process_stq();
        balloon.sample();
        send(&mem, stq, DATA, &stats(0));
        balloon.process_stq();
        assert_eq!({ balloon.config.num_pages }, 0);
    }

    #[test]
    fn a_balloon_restored_inflated_but_not_sized_is_released() {
        let mem = memory();
        let vqs = vqs(&mem);
        let (mut balloon, irqs) = activated(&mem, &vqs, SIZING, false);
        balloon.release_unsized();
        assert_eq!(irqs.config.load(Ordering::Relaxed), 0);
        balloon.restore_state(&[1024, 1000]);
        let balloon = Arc::new(Mutex::new(balloon));
        let mut events = EventManager::new().unwrap();
        events.add_subscriber(balloon.clone()).unwrap();
        // The activation event, the first the loop handles.
        events.run_with_timeout(0).unwrap();
        assert_eq!(balloon.lock().unwrap().save_state(), vec![0, 1000]);
        assert_eq!(irqs.config.load(Ordering::Relaxed), 1);
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "no sizing timer")]
    fn a_sized_balloon_keeps_the_snapshots_target() {
        let mem = memory();
        let vqs = vqs(&mem);
        let (mut balloon, _) = activated(&mem, &vqs, SIZING, true);
        balloon.restore_state(&[1024, 1000]);
        balloon.release_unsized();
        assert_eq!(balloon.save_state(), vec![1024, 1000]);
    }

    #[test]
    fn a_reset_clears_the_balloon() {
        let mem = memory();
        let vqs = vqs(&mem);
        let (mut balloon, _) = activated(&mem, &vqs, 0, false);
        balloon.restore_state(&[1024, 1000]);
        assert_eq!(balloon.save_state(), vec![1024, 1000]);
        assert!(balloon.reset());
        assert!(!balloon.is_activated());
        assert!(balloon.save_state().is_empty());
    }

    fn written(balloon: &mut Balloon, offset: u64, data: &[u8]) -> (u32, u32) {
        balloon.write_config(offset, data);
        (balloon.config.num_pages, balloon.config.actual)
    }

    #[test]
    fn the_driver_writes_actual_and_nothing_else() {
        let mut balloon = Balloon::new().unwrap();
        balloon.config.num_pages = 7;
        assert_eq!(
            written(&mut balloon, 4, &0x1234_5678u32.to_le_bytes()),
            (7, 0x1234_5678)
        );
        assert_eq!(written(&mut balloon, 5, &[0xab]), (7, 0x1234_ab78));
        assert_eq!(written(&mut balloon, 6, &[1, 2]), (7, 0x0201_ab78));
        // num_pages, the bytes past actual, or a write straddling its end, are refused.
        assert_eq!(written(&mut balloon, 0, &[0; 4]), (7, 0x0201_ab78));
        assert_eq!(written(&mut balloon, 6, &[0; 4]), (7, 0x0201_ab78));
        assert_eq!(written(&mut balloon, 8, &[0; 4]), (7, 0x0201_ab78));
        assert_eq!(written(&mut balloon, u64::MAX, &[0; 2]), (7, 0x0201_ab78));
    }

    #[test]
    fn only_an_inflated_balloon_has_state_to_save() {
        let mut balloon = Balloon::new().unwrap();
        assert!(balloon.save_state().is_empty());
        balloon.restore_state(&[]);
        assert!(balloon.save_state().is_empty());
        balloon.restore_state(&[1024, 1000]);
        assert_eq!(balloon.save_state(), vec![1024, 1000]);
    }
}
