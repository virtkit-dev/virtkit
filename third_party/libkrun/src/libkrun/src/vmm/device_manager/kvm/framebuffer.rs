// Copyright 2026 The virtkit Authors.
// SPDX-License-Identifier: Apache-2.0

//! A display's video memory (local patch, see VENDOR.md). The VMM allocates host memory for the
//! framebuffer and maps it into the guest through a KVM memory slot. The guest draws directly
//! into that memory. The host reads the pixels to display the screen.

use std::io;
use std::sync::{Arc, Mutex};

use devices::bochs_display::FramebufferWindow;
use kvm_bindings::kvm_userspace_memory_region;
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
}

struct KvmSlot {
    vm: Arc<VmFd>,
    slot: u32,
}

impl MemorySlot for KvmSlot {
    unsafe fn set(&self, guest: u64, host: *mut u8, size: usize) -> io::Result<()> {
        let region = kvm_userspace_memory_region {
            slot: self.slot,
            flags: 0,
            guest_phys_addr: guest,
            memory_size: size as u64,
            userspace_addr: host as u64,
        };
        // SAFETY: the caller keeps the host memory valid until the mapping is removed. KVM
        // refuses a guest address range that overlaps another slot.
        unsafe { self.vm.set_user_memory_region(region) }
            .map_err(|e| io::Error::from_raw_os_error(e.errno()))
    }
}

pub struct Framebuffer {
    slot: Box<dyn MemorySlot>,
    host: *mut u8,
    size: usize,
    /// The guest physical address where the slot maps the framebuffer, if mapped.
    placed: Mutex<Option<u64>>,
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
            placed: Mutex::new(None),
        }))
    }

    /// Map the framebuffer at guest address `at`. Pass `None` to remove the mapping. If KVM
    /// fails, `placed` keeps the actual state and the next call tries again.
    pub fn place(&self, at: Option<u64>) {
        let mut placed = self.placed.lock().unwrap();
        if *placed == at {
            return;
        }
        // Remove the old KVM slot before registering the new address.
        if let Some(old) = *placed {
            // SAFETY: a size of zero removes the mapping.
            if let Err(e) = unsafe { self.slot.set(old, self.host, 0) } {
                error!("Failed to unmap the framebuffer from guest address 0x{old:x}: {e}");
                return;
            }
            *placed = None;
        }
        if let Some(new) = at {
            // SAFETY: the host mapping is `size` bytes long. `drop` releases it only after KVM
            // removes the memory slot.
            match unsafe { self.slot.set(new, self.host, self.size) } {
                Ok(()) => *placed = Some(new),
                Err(e) => {
                    error!("Failed to map the framebuffer at guest address 0x{new:x}: {e}")
                }
            }
        }
    }

    /// Remove the mapping. Return whether KVM no longer references the host memory.
    fn unmap(&self) -> bool {
        self.place(None);
        self.placed.lock().unwrap().is_none()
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
