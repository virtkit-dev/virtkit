// Copyright 2026 The virtkit Authors.
// SPDX-License-Identifier: Apache-2.0

//! A display's video memory (local patch, see VENDOR.md). The VMM allocates host memory for the
//! framebuffer and maps it into the guest through a KVM memory slot. The guest draws directly
//! into that memory. The host reads the pixels to display the screen.

use std::io;
use std::sync::{Arc, Mutex};

use devices::bochs_display::FramebufferWindow;
use kvm_bindings::{KVM_MEM_LOG_DIRTY_PAGES, kvm_userspace_memory_region};
use kvm_ioctls::VmFd;

/// This interface maps the framebuffer into guest memory. Tests use a fake memory slot to
/// simulate KVM errors.
trait MemorySlot: Send + Sync {
    /// Map `size` bytes of host memory at `host` to guest physical address `guest`. A `size` of
    /// zero removes the mapping.
    ///
    /// # Safety
    ///
    /// The host memory must stay valid until the mapping is removed.
    unsafe fn set(&self, guest: u64, host: *mut u8, size: usize) -> io::Result<()>;

    /// Read and reset the log of the pages the guest wrote in a slot of `size` bytes.
    fn dirty_log(&self, size: usize) -> io::Result<Vec<u64>>;
}

struct KvmSlot {
    vm: Arc<VmFd>,
    slot: u32,
}

impl MemorySlot for KvmSlot {
    unsafe fn set(&self, guest: u64, host: *mut u8, size: usize) -> io::Result<()> {
        let region = kvm_userspace_memory_region {
            slot: self.slot,
            // Enable KVM dirty logging so written() can identify pages the guest modified.
            flags: if size == 0 {
                0
            } else {
                KVM_MEM_LOG_DIRTY_PAGES
            },
            guest_phys_addr: guest,
            memory_size: size as u64,
            userspace_addr: host as u64,
        };
        // SAFETY: the caller keeps the host memory valid until the mapping is removed. KVM
        // refuses a guest address range that overlaps another slot.
        unsafe { self.vm.set_user_memory_region(region) }
            .map_err(|e| io::Error::from_raw_os_error(e.errno()))
    }

    fn dirty_log(&self, size: usize) -> io::Result<Vec<u64>> {
        self.vm
            .get_dirty_log(self.slot, size)
            .map_err(|e| io::Error::from_raw_os_error(e.errno()))
    }
}

/// Tracks the framebuffer mapping and whether the next poll can rely on the dirty log.
#[derive(Default)]
struct Placement {
    /// The framebuffer's guest physical address, if mapped.
    at: Option<u64>,
    /// Whether the next poll can report only changed pages.
    tracked: bool,
    /// The last read of the dirty log failed. Later failures in a row are not logged.
    log_failed: bool,
}

pub struct Framebuffer {
    slot: Box<dyn MemorySlot>,
    host: *mut u8,
    size: usize,
    placement: Mutex<Placement>,
}

// SAFETY: `Framebuffer` owns the host mapping until it is dropped. Host threads only copy pixels
// from the mapping. The guest writes pixels through KVM.
unsafe impl Send for Framebuffer {}
unsafe impl Sync for Framebuffer {}

impl Framebuffer {
    /// Allocate `size` bytes of zeroed video memory. `place` uses KVM memory slot `slot` to map
    /// the allocation into the guest.
    pub fn new(vm: Arc<VmFd>, slot: u32, size: usize) -> io::Result<Arc<Self>> {
        Self::with_slot(Box::new(KvmSlot { vm, slot }), size)
    }

    fn with_slot(slot: Box<dyn MemorySlot>, size: usize) -> io::Result<Arc<Self>> {
        // SAFETY: this creates a new anonymous mapping, which the returned value owns.
        let host = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        if host == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Arc::new(Self {
            slot,
            host: host.cast(),
            size,
            placement: Mutex::default(),
        }))
    }

    /// Map the framebuffer at guest address `at`. Pass `None` to remove the mapping. If KVM
    /// fails, `placement` keeps the actual state and the next call tries again.
    pub fn place(&self, at: Option<u64>) {
        let mut placement = self.placement.lock().unwrap();
        if placement.at == at {
            return;
        }
        // Remove the old KVM slot before registering the new address.
        if let Some(old) = placement.at {
            // SAFETY: a size of zero removes the mapping.
            if let Err(e) = unsafe { self.slot.set(old, self.host, 0) } {
                error!("Failed to unmap the framebuffer from guest address 0x{old:x}: {e}");
                return;
            }
            // Removing the slot discards the log of guest writes since the last poll.
            // Request one full refresh.
            placement.at = None;
            placement.tracked = false;
        }
        if let Some(new) = at {
            // SAFETY: the host mapping is `size` bytes long. `drop` releases it only after KVM
            // removes the memory slot.
            match unsafe { self.slot.set(new, self.host, self.size) } {
                Ok(()) => {
                    placement.at = Some(new);
                    placement.tracked = false;
                }
                Err(e) => {
                    error!("Failed to map the framebuffer at guest address 0x{new:x}: {e}")
                }
            }
        }
    }

    /// Remove the mapping. Return whether KVM no longer references the host memory.
    fn unmap(&self) -> bool {
        self.place(None);
        self.placement.lock().unwrap().at.is_none()
    }

    /// Report which 4 KiB framebuffer pages the guest wrote since the previous call. Page `n`
    /// corresponds to bit `n % 64` of `pages[n / 64]`. Reading the log resets it.
    ///
    /// If this method returns `true`, the bitmap is reliable and each clear bit means the
    /// corresponding page did not change. If it returns `false`, ignore the bitmap and treat
    /// every page as potentially changed.
    pub fn written(&self, pages: &mut Vec<u64>) -> bool {
        let mut placement = self.placement.lock().unwrap();
        pages.clear();
        if placement.at.is_some() {
            match self.slot.dirty_log(self.size) {
                Ok(log) => *pages = log,
                Err(e) => {
                    if !std::mem::replace(&mut placement.log_failed, true) {
                        error!("framebuffer: failed to read KVM's dirty log: {e}");
                    }
                    return false;
                }
            }
            placement.log_failed = false;
        }
        // The guest writes nothing while the framebuffer is not mapped.
        std::mem::replace(&mut placement.tracked, true)
    }

    /// Copy bytes from `offset` into `out` until the buffer is full or video memory ends.
    pub fn read(&self, offset: usize, out: &mut [u8]) -> usize {
        let len = out.len().min(self.size.saturating_sub(offset));
        if len == 0 {
            return 0;
        }
        // SAFETY: the source range lies within the mapping. Concurrent guest writes can make the
        // copied image contain pixels from different frames.
        unsafe { std::ptr::copy_nonoverlapping(self.host.add(offset), out.as_mut_ptr(), len) };
        len
    }
}

impl Drop for Framebuffer {
    fn drop(&mut self) {
        if !self.unmap() {
            // The guest can still reach the memory, so it must stay allocated.
            return;
        }
        // SAFETY: KVM no longer references this mapping.
        unsafe { libc::munmap(self.host.cast(), self.size) };
    }
}

/// This adapter lets the PCI display update the framebuffer mapping.
pub struct Window(pub Arc<Framebuffer>);

impl FramebufferWindow for Window {
    fn place(&mut self, at: Option<u64>) {
        self.0.place(at);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZE: usize = 1 << 16;

    /// Records the requests to KVM and refuses them while `fail` is set.
    #[derive(Default)]
    struct FakeKvm {
        calls: Vec<(u64, usize)>,
        dirty: Vec<u64>,
        fail: bool,
    }

    struct FakeSlot(Arc<Mutex<FakeKvm>>);

    impl MemorySlot for FakeSlot {
        unsafe fn set(&self, guest: u64, _host: *mut u8, size: usize) -> io::Result<()> {
            let mut kvm = self.0.lock().unwrap();
            kvm.calls.push((guest, size));
            if kvm.fail {
                return Err(io::Error::from_raw_os_error(libc::ENOMEM));
            }
            Ok(())
        }

        fn dirty_log(&self, _size: usize) -> io::Result<Vec<u64>> {
            let mut kvm = self.0.lock().unwrap();
            if kvm.fail {
                return Err(io::Error::from_raw_os_error(libc::ENOMEM));
            }
            Ok(std::mem::take(&mut kvm.dirty))
        }
    }

    fn framebuffer() -> (Arc<Framebuffer>, Arc<Mutex<FakeKvm>>) {
        let kvm = Arc::new(Mutex::new(FakeKvm::default()));
        let framebuffer = Framebuffer::with_slot(Box::new(FakeSlot(kvm.clone())), SIZE).unwrap();
        (framebuffer, kvm)
    }

    fn calls(kvm: &Mutex<FakeKvm>) -> Vec<(u64, usize)> {
        std::mem::take(&mut kvm.lock().unwrap().calls)
    }

    #[test]
    fn a_move_removes_the_old_mapping_first() {
        let (framebuffer, kvm) = framebuffer();
        framebuffer.place(Some(0x1000_0000));
        framebuffer.place(Some(0x1000_0000));
        framebuffer.place(Some(0x2000_0000));
        drop(framebuffer);
        assert_eq!(
            calls(&kvm),
            [
                (0x1000_0000, SIZE),
                (0x1000_0000, 0),
                (0x2000_0000, SIZE),
                (0x2000_0000, 0)
            ]
        );
    }

    #[test]
    fn a_failed_mapping_is_tried_again() {
        let (framebuffer, kvm) = framebuffer();
        kvm.lock().unwrap().fail = true;
        framebuffer.place(Some(0x1000_0000));
        kvm.lock().unwrap().fail = false;
        framebuffer.place(Some(0x1000_0000));
        framebuffer.place(Some(0x1000_0000));
        assert_eq!(calls(&kvm), [(0x1000_0000, SIZE), (0x1000_0000, SIZE)]);
    }

    #[test]
    fn a_failed_removal_keeps_the_old_mapping() {
        let (framebuffer, kvm) = framebuffer();
        framebuffer.place(Some(0x1000_0000));
        kvm.lock().unwrap().fail = true;
        framebuffer.place(Some(0x2000_0000));
        assert_eq!(calls(&kvm), [(0x1000_0000, SIZE), (0x1000_0000, 0)]);
        kvm.lock().unwrap().fail = false;
        framebuffer.place(Some(0x2000_0000));
        assert_eq!(calls(&kvm), [(0x1000_0000, 0), (0x2000_0000, SIZE)]);
    }

    #[test]
    fn unmap_tells_whether_kvm_still_maps_the_memory() {
        let (framebuffer, kvm) = framebuffer();
        assert!(framebuffer.unmap());
        framebuffer.place(Some(0x1000_0000));
        kvm.lock().unwrap().fail = true;
        assert!(!framebuffer.unmap());
        kvm.lock().unwrap().fail = false;
        assert!(framebuffer.unmap());
    }

    /// The result of a poll after the guest wrote the pages in `dirty`.
    fn poll(framebuffer: &Framebuffer, kvm: &Mutex<FakeKvm>, dirty: &[u64]) -> (bool, Vec<u64>) {
        kvm.lock().unwrap().dirty = dirty.to_vec();
        let mut pages = vec![u64::MAX];
        let reliable = framebuffer.written(&mut pages);
        (reliable, pages)
    }

    #[test]
    fn polls_report_written_pages_after_a_full_refresh() {
        let (framebuffer, kvm) = framebuffer();
        framebuffer.place(Some(0x1000_0000));
        assert_eq!(poll(&framebuffer, &kvm, &[1]), (false, vec![1]));
        assert_eq!(poll(&framebuffer, &kvm, &[2]), (true, vec![2]));
        // Removing the slot discards the dirty log. The guest may have written pages since the
        // last poll.
        framebuffer.place(None);
        assert_eq!(poll(&framebuffer, &kvm, &[]), (false, vec![]));
        assert_eq!(poll(&framebuffer, &kvm, &[]), (true, vec![]));
        assert_eq!(poll(&framebuffer, &kvm, &[]), (true, vec![]));
        framebuffer.place(Some(0x2000_0000));
        assert_eq!(poll(&framebuffer, &kvm, &[4]), (false, vec![4]));
        assert_eq!(poll(&framebuffer, &kvm, &[8]), (true, vec![8]));
        // A move between two polls also needs a full refresh.
        framebuffer.place(Some(0x3000_0000));
        assert_eq!(poll(&framebuffer, &kvm, &[1]), (false, vec![1]));
    }

    #[test]
    fn a_failed_removal_keeps_the_dirty_log() {
        let (framebuffer, kvm) = framebuffer();
        framebuffer.place(Some(0x1000_0000));
        poll(&framebuffer, &kvm, &[]);
        kvm.lock().unwrap().fail = true;
        framebuffer.place(None);
        kvm.lock().unwrap().fail = false;
        assert_eq!(poll(&framebuffer, &kvm, &[2]), (true, vec![2]));
    }

    #[test]
    fn a_dirty_log_failure_requests_a_full_refresh() {
        let (framebuffer, kvm) = framebuffer();
        framebuffer.place(Some(0x1000_0000));
        poll(&framebuffer, &kvm, &[]);
        kvm.lock().unwrap().fail = true;
        for _ in 0..2 {
            assert_eq!(poll(&framebuffer, &kvm, &[2]), (false, vec![]));
            assert!(framebuffer.placement.lock().unwrap().log_failed);
        }
        kvm.lock().unwrap().fail = false;
        assert_eq!(poll(&framebuffer, &kvm, &[2]), (true, vec![2]));
        assert!(!framebuffer.placement.lock().unwrap().log_failed);
    }

    #[test]
    fn kvm_logs_and_moves_the_framebuffer() {
        let vm = Arc::new(kvm_ioctls::Kvm::new().unwrap().create_vm().unwrap());
        let framebuffer = Framebuffer::new(vm, 0, SIZE).unwrap();
        let mut pages = Vec::new();
        for at in [0x1000_0000, 0x2000_0000] {
            framebuffer.place(Some(at));
            assert!(!framebuffer.written(&mut pages));
            assert!(framebuffer.written(&mut pages));
            assert_eq!(pages, [0], "one word for the 16 pages");
        }
        assert!(framebuffer.unmap());
    }

    #[test]
    fn reads_stop_at_the_end_of_video_memory() {
        let (framebuffer, _kvm) = framebuffer();
        let mut out = [0xff; 8];
        assert_eq!(framebuffer.read(SIZE - 4, &mut out), 4);
        assert_eq!(out, [0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
        for offset in [SIZE, SIZE + 1, usize::MAX] {
            assert_eq!(framebuffer.read(offset, &mut out), 0, "offset {offset}");
        }
    }
}
