// Copyright 2026 The virtkit Authors.
// SPDX-License-Identifier: Apache-2.0

//! A display's video memory (local patch, see VENDOR.md): host memory the guest reaches as a
//! KVM memory slot wherever it places the display's framebuffer BAR, so its drawing never
//! traps, and that the VMM reads to show the screen.

use std::io;
use std::sync::{Arc, Mutex};

use devices::bochs_display::FramebufferWindow;
use kvm_bindings::kvm_userspace_memory_region;
use kvm_ioctls::VmFd;

pub struct Framebuffer {
    vm: Arc<VmFd>,
    slot: u32,
    host: *mut u8,
    size: usize,
    /// The guest address the slot maps the memory at, if any, and whether the slot's dirty
    /// log has been read since it was made (a new slot's log misses the old one's writes).
    placed: Mutex<(Option<u64>, bool)>,
}

// SAFETY: `host` is a private mapping this struct owns for its whole life; it is only read
// through `read`, which copies out of it, and the guest writes it through KVM.
unsafe impl Send for Framebuffer {}
unsafe impl Sync for Framebuffer {}

impl Framebuffer {
    /// `size` bytes of zeroed video memory, mapped into the guest through memory slot `slot`
    /// once placed.
    pub fn new(vm: Arc<VmFd>, slot: u32, size: usize) -> io::Result<Arc<Self>> {
        // SAFETY: a new anonymous mapping, owned by the returned value and unmapped on drop.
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
            vm,
            slot,
            host: host.cast(),
            size,
            placed: Mutex::new((None, false)),
        }))
    }

    fn set_region(&self, guest_phys_addr: u64, memory_size: u64) -> io::Result<()> {
        let region = kvm_userspace_memory_region {
            slot: self.slot,
            // KVM logs the pages the guest writes, for `written`.
            flags: if memory_size == 0 {
                0
            } else {
                kvm_bindings::KVM_MEM_LOG_DIRTY_PAGES
            },
            guest_phys_addr,
            memory_size,
            userspace_addr: self.host as u64,
        };
        // SAFETY: the region is this struct's own mapping, alive as long as the slot is: the
        // slot is deleted before the mapping is unmapped (drop).
        unsafe { self.vm.set_user_memory_region(region) }
            .map_err(|e| io::Error::from_raw_os_error(e.errno()))
    }

    /// Map the memory at guest address `at`, or take it out of the guest.
    pub fn place(&self, at: Option<u64>) {
        let mut placed = self.placed.lock().unwrap();
        if placed.0 == at {
            return;
        }
        // KVM moves a slot only by deleting it and creating it anew.
        if let Some(old) = placed.0.take()
            && let Err(e) = self.set_region(old, 0)
        {
            error!("framebuffer: unmapping it from 0x{old:x}: {e}");
            return;
        }
        if let Some(new) = at {
            match self.set_region(new, self.size as u64) {
                Ok(()) => *placed = (Some(new), false),
                Err(e) => error!("framebuffer: mapping it at 0x{new:x}: {e}"),
            }
        }
    }

    /// The 4 KiB pages the guest wrote since the last call (bit `n % 64` of `pages[n / 64]`),
    /// from KVM's dirty log, which this resets. False when it cannot tell, the first time
    /// after the memory moved or if KVM fails: every page may have changed.
    pub fn written(&self, pages: &mut Vec<u64>) -> bool {
        let mut placed = self.placed.lock().unwrap();
        pages.clear();
        if placed.0.is_none() {
            // Out of the guest's reach: nothing written since the last log was read.
            return placed.1;
        }
        match self.vm.get_dirty_log(self.slot, self.size) {
            Ok(log) => {
                *pages = log;
                std::mem::replace(&mut placed.1, true)
            }
            Err(e) => {
                error!("framebuffer: reading the dirty log: {e}");
                false
            }
        }
    }

    /// Copy the video memory from `offset` into `out`, as far as it reaches.
    pub fn read(&self, offset: usize, out: &mut [u8]) -> usize {
        let len = out.len().min(self.size.saturating_sub(offset));
        // SAFETY: `offset..offset + len` lies within the mapping. The guest may be writing the
        // same bytes: what is copied is then a mix of old and new pixels, which the next
        // update corrects.
        unsafe { std::ptr::copy_nonoverlapping(self.host.add(offset), out.as_mut_ptr(), len) };
        len
    }
}

impl Drop for Framebuffer {
    fn drop(&mut self) {
        self.place(None);
        // SAFETY: the mapping `new` made, no longer in any memory slot.
        unsafe { libc::munmap(self.host.cast(), self.size) };
    }
}

/// The display's way to place [`Framebuffer`] in the guest.
pub struct Window(pub Arc<Framebuffer>);

impl FramebufferWindow for Window {
    fn place(&mut self, at: Option<u64>) {
        self.0.place(at);
    }
}
