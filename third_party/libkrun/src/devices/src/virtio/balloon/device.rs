use std::cmp;
use std::io::{self, Write};
use std::mem::size_of;
use std::sync::Arc;

use utils::eventfd::EventFd;
use vm_memory::{
    ByteValued, Bytes, GuestAddress, GuestMemoryBackend, GuestMemoryMmap, GuestMemoryRegion,
    MemoryRegionAddress,
};

use super::super::{
    ActivateError, ActivateResult, BalloonError, DeviceQueue, DeviceState, QueueConfig,
    VirtioDevice,
};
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

/// The most read of an inflate buffer: 256 Ki PFNs, 1 GiB of guest pages; the rest is ignored.
/// virtio-win sends 4 KiB, Linux 1 KiB.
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
    /// The guest's RAM, `(start, len)`, which the device builder sets when attaching: the
    /// only
    /// memory the balloon discards.
    ram: Vec<(u64, u64)>,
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
        })
    }

    pub fn id(&self) -> &str {
        defs::BALLOON_DEV_ID
    }

    /// The guest's RAM regions, `(start, len)`, which discards are confined to.
    pub fn set_ram(&mut self, ram: Vec<(u64, u64)>) {
        self.ram = ram;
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

    /// Discard the pages the guest put in its balloon, then return its buffers.
    pub(crate) fn process_ifq(&mut self) -> bool {
        let host_page = host_page_size();
        let mut used = false;
        while let Some((head, bytes)) = self.pop_buffer(IFQ_INDEX, true) {
            let mut released = 0u64;
            for (start, end) in pages::runs(pages::pfns(&bytes)) {
                released += self.discard_guest(start, end, host_page);
            }
            debug!("balloon: inflated, {} KiB released", released >> 10);
            used |= self.give_back(IFQ_INDEX, head);
        }
        used
    }

    /// The guest took pages back out of its balloon: they fault back in as it touches them.
    pub(crate) fn process_dfq(&mut self) -> bool {
        // An inflation the guest sent first is discarded first, whatever order the event loop
        // saw the notifications in: its pages may be among those now taken back.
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

        self.queues = Some(queues);
        self.device_state = DeviceState::Activated(mem, interrupt);

        Ok(())
    }

    fn is_activated(&self) -> bool {
        self.device_state.is_activated()
    }

    fn reset(&mut self) -> bool {
        self.queues = None;
        self.device_state = DeviceState::Inactive;
        self.config = VirtioBalloonConfig::default();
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio::Queue;
    use crate::virtio::device::{InterruptHandler, InterruptType};
    use crate::virtio::queue::tests::VirtQueue;

    struct NoIrq;

    impl InterruptHandler for NoIrq {
        fn try_signal(&self, _interrupt: InterruptType) -> Result<(), crate::Error> {
            Ok(())
        }
    }

    const P: u64 = 4096;
    /// The guest's memory: rings below `DATA`, buffers at `DATA`, and RAM pages from `RAM`.
    const MEM: u64 = 0x10_0000;
    const DATA: u64 = 0x1_0000;
    const RAM: u64 = 0x8_0000;
    /// Where each test queue's rings sit.
    const RINGS: [u64; 2] = [0, 0x2000];

    fn memory() -> GuestMemoryMmap {
        GuestMemoryMmap::from_ranges(&[(GuestAddress(0), MEM as usize)]).unwrap()
    }

    /// A balloon whose RAM is `[RAM, MEM)`, activated on `mem`, the inflate and deflate
    /// queues being `vqs`.
    fn activated(mem: &GuestMemoryMmap, vqs: &[VirtQueue]) -> Balloon {
        let mut balloon = Balloon::new().unwrap();
        balloon.set_ram(vec![(RAM, MEM - RAM)]);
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
                InterruptTransport::from_handler(Arc::new(NoIrq)),
                queues,
            )
            .unwrap();
        balloon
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

    fn filled(mem: &GuestMemoryMmap, addr: u64) -> bool {
        mem.read_obj::<u8>(GuestAddress(addr)).unwrap() == 0xaa
    }

    #[test]
    fn an_inflation_discards_only_the_guests_ram() {
        let mem = memory();
        let vqs = vqs(&mem);
        let mut balloon = activated(&mem, &vqs);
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

    #[test]
    fn a_deflation_discards_the_inflation_before_it_first() {
        let mem = memory();
        let vqs = vqs(&mem);
        let mut balloon = activated(&mem, &vqs);
        mem.write_slice(&[0xaa; P as usize], GuestAddress(RAM))
            .unwrap();
        send(&mem, &vqs[IFQ_INDEX], DATA, &pfns(&[RAM]));
        send(&mem, &vqs[DFQ_INDEX], DATA + P, &pfns(&[RAM]));
        assert!(balloon.process_dfq());
        assert_eq!(vqs[IFQ_INDEX].used.idx.get(), 1);
        assert_eq!(vqs[DFQ_INDEX].used.idx.get(), 1);
        assert_eq!(filled(&mem, RAM), host_page_size() != P);
    }

    #[test]
    fn a_reset_clears_the_balloon() {
        let mem = memory();
        let vqs = vqs(&mem);
        let mut balloon = activated(&mem, &vqs);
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
