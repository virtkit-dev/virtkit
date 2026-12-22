// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

use std::cmp::min;
use std::fmt::{self, Debug, Display};
use std::num::Wrapping;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering, fence};
use virtio_bindings::virtio_ring::VRING_USED_F_NO_NOTIFY;
use vm_memory::{
    Address, ByteValued, Bytes, GuestAddress, GuestMemoryBackend, GuestMemoryError,
    GuestMemoryMmap, VolatileMemoryError,
};

/// Size of used ring header: flags (u16) + idx (u16)
pub(crate) const VIRTQ_USED_RING_HEADER_SIZE: u64 = 4;

/// Size of one element in the used ring, id (le32) + len (le32).
pub(crate) const VIRTQ_USED_ELEMENT_SIZE: u64 = 8;

/// Size of available ring header: flags(u16) + idx(u16)
pub(crate) const VIRTQ_AVAIL_RING_HEADER_SIZE: u64 = 4;

/// Size of one element in the available ring (le16).
pub(crate) const VIRTQ_AVAIL_ELEMENT_SIZE: u64 = 2;

pub(super) const VIRTQ_DESC_F_NEXT: u16 = 0x1;
pub(super) const VIRTQ_DESC_F_WRITE: u16 = 0x2;
pub(super) const VIRTQ_DESC_F_INDIRECT: u16 = 0x4;

/// Size of one descriptor table entry.
const VIRTQ_DESC_SIZE: u32 = 16;

/// Virtio Queue related errors.
#[allow(clippy::enum_variant_names)]
#[derive(Debug)]
pub enum Error {
    /// Address overflow.
    AddressOverflow,
    /// Failed to access guest memory.
    GuestMemory(GuestMemoryError),
    /// Invalid indirect descriptor.
    InvalidIndirectDescriptor,
    /// Invalid indirect descriptor table.
    InvalidIndirectDescriptorTable,
    /// Invalid descriptor chain.
    InvalidChain,
    /// Invalid descriptor index.
    InvalidDescriptorIndex,
    /// Invalid max_size.
    InvalidMaxSize,
    /// Invalid Queue Size.
    InvalidSize,
    /// Invalid alignment of descriptor table address.
    InvalidDescTableAlign,
    /// Invalid alignment of available ring address.
    InvalidAvailRingAlign,
    /// Invalid alignment of used ring address.
    InvalidUsedRingAlign,
    /// Invalid available ring index.
    InvalidAvailRingIndex,
    /// The queue is not ready for operation.
    QueueNotReady,
    /// Volatile memory error.
    VolatileMemoryError(VolatileMemoryError),
    /// The combined length of all the buffers in a `DescriptorChain` would overflow.
    DescriptorChainOverflow,
    /// No memory region for this address range.
    FindMemoryRegion,
    /// Descriptor guest memory error.
    GuestMemoryError(GuestMemoryError),
    /// DescriptorChain split is out of bounds.
    SplitOutOfBounds(usize),
    /// PCI bus mastering is disabled.
    BusMasterDisabled,
}

impl Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        use self::Error::*;

        match self {
            AddressOverflow => write!(f, "address overflow"),
            GuestMemory(_) => write!(f, "error accessing guest memory"),
            InvalidChain => write!(f, "invalid descriptor chain"),
            InvalidIndirectDescriptor => write!(f, "invalid indirect descriptor"),
            InvalidIndirectDescriptorTable => write!(f, "invalid indirect descriptor table"),
            InvalidDescriptorIndex => write!(f, "invalid descriptor index"),
            InvalidMaxSize => write!(f, "invalid queue maximum size"),
            InvalidSize => write!(f, "invalid queue size"),
            InvalidDescTableAlign => write!(
                f,
                "virtio queue descriptor table breaks alignment constraints"
            ),
            InvalidAvailRingAlign => write!(
                f,
                "virtio queue available ring breaks alignment constraints"
            ),
            InvalidUsedRingAlign => {
                write!(f, "virtio queue used ring breaks alignment constraints")
            }
            InvalidAvailRingIndex => write!(
                f,
                "invalid available ring index (more descriptors to process than queue size)"
            ),
            QueueNotReady => write!(f, "trying to process requests on a queue that's not ready"),
            VolatileMemoryError(e) => write!(f, "volatile memory error: {e}"),
            DescriptorChainOverflow => write!(
                f,
                "the combined length of all the buffers in a `DescriptorChain` would overflow"
            ),
            FindMemoryRegion => write!(f, "no memory region for this address range"),
            GuestMemoryError(e) => write!(f, "descriptor guest memory error: {e}"),
            SplitOutOfBounds(off) => write!(f, "`DescriptorChain` split is out of bounds: {off}"),
            BusMasterDisabled => write!(f, "PCI bus mastering is disabled"),
        }
    }
}

impl std::error::Error for Error {}

/// Represents the contents of an element from the used virtqueue ring.
// Note that the `ByteValued` implementation of this structure expects the `VirtqUsedElem` to store
// only plain old data types.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct VirtqUsedElem {
    id: u32,
    len: u32,
}

impl VirtqUsedElem {
    /// Create a new `VirtqUsedElem` instance.
    ///
    /// # Arguments
    /// * `id` - the index of the used descriptor chain.
    /// * `len` - the total length of the descriptor chain which was used (written to).
    pub(crate) fn new(id: u32, len: u32) -> Self {
        VirtqUsedElem { id, len }
    }
}

// SAFETY: This is safe because `VirtqUsedElem` contains only wrappers over POD types
// and all accesses through safe `vm-memory` API will validate any garbage that could be
// included in there.
unsafe impl ByteValued for VirtqUsedElem {}

// GuestMemoryMmap::read_obj_from_addr() will be used to fetch the descriptor,
// which has an explicit constraint that the entire descriptor doesn't
// cross the page boundary. Otherwise the descriptor may be splitted into
// two mmap regions which causes failure of GuestMemoryMmap::read_obj_from_addr().
//
// The Virtio Spec 1.0 defines the alignment of VirtIO descriptor is 16 bytes,
// which fulfills the explicit constraint of GuestMemoryMmap::read_obj_from_addr().

/// An iterator over a single descriptor chain.  Not to be confused with AvailIter,
/// which iterates over the descriptor chain heads in a queue.
pub struct DescIter<'a> {
    next: Option<DescriptorChain<'a>>,
}

impl<'a> DescIter<'a> {
    /// Returns an iterator that only yields the readable descriptors in the chain.
    pub fn readable(self) -> impl Iterator<Item = DescriptorChain<'a>> {
        self.take_while(DescriptorChain::is_read_only)
    }

    /// Returns an iterator that only yields the writable descriptors in the chain.
    pub fn writable(self) -> impl Iterator<Item = DescriptorChain<'a>> {
        self.skip_while(DescriptorChain::is_read_only)
    }
}

impl<'a> Iterator for DescIter<'a> {
    type Item = DescriptorChain<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(current) = self.next.take() {
            self.next = current.next_descriptor();
            Some(current)
        } else {
            None
        }
    }
}

/// A virtio descriptor constraints with C representive.
#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct Descriptor {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

unsafe impl ByteValued for Descriptor {}

/// A virtio descriptor chain.
#[derive(Clone)]
pub struct DescriptorChain<'a> {
    desc_table: GuestAddress,
    queue_size: u16,
    ttl: u16, // used to prevent infinite chain cycles
    /// Whether `desc_table` is an indirect table rather than the queue's own.
    indirect: bool,

    /// Reference to guest memory
    pub mem: &'a GuestMemoryMmap,

    /// Index into the descriptor table. The head of a chain keeps its index in the queue's
    /// table, also when the chain walks an indirect one.
    pub index: u16,

    /// Guest physical address of device specific data
    pub addr: GuestAddress,

    /// Length of device specific data
    pub len: u32,

    /// Includes next, write, and indirect bits
    pub flags: u16,

    /// Index into the descriptor table of the next descriptor if flags has
    /// the next bit set
    pub next: u16,
}

impl<'a> DescriptorChain<'a> {
    /// The chain whose head is entry `index` of `desc_table`. A descriptor that points to an
    /// indirect table continues the chain in that table, and a head that does so yields the
    /// table's first entry under the head's own index. The device never offers
    /// VIRTIO_RING_F_INDIRECT_DESC, but Windows' viosock driver uses indirect tables regardless.
    pub fn checked_new(
        mem: &GuestMemoryMmap,
        desc_table: GuestAddress,
        queue_size: u16,
        index: u16,
    ) -> Option<DescriptorChain<'_>> {
        let head = Self::read_entry(mem, desc_table, queue_size, index)?;
        if head.flags & VIRTQ_DESC_F_INDIRECT == 0 {
            return Some(head);
        }
        let mut chain = head.indirect_table()?;
        chain.index = index;
        Some(chain)
    }

    /// The first entry of the indirect table this descriptor points to. The descriptor must be
    /// the last of its chain and lie in the queue's own table, the table must hold whole
    /// entries, `u16::MAX` of them at most, and its first entry must not point to yet another
    /// table. A refusal is logged as a warning once, then at debug level: a table refused at a
    /// chain's head keeps that chain at the front of the queue, where every later pop meets it.
    fn indirect_table(&self) -> Option<DescriptorChain<'a>> {
        let first = self
            .indirect_table_entries()
            .and_then(|entries| Self::read_entry(self.mem, self.addr, entries, 0))
            .filter(|first| first.flags & VIRTQ_DESC_F_INDIRECT == 0)
            .map(|mut first| {
                first.indirect = true;
                first
            });
        if first.is_none() {
            static WARNED: AtomicBool = AtomicBool::new(false);
            let level = if WARNED.swap(true, Ordering::Relaxed) {
                log::Level::Debug
            } else {
                log::Level::Warn
            };
            log!(
                level,
                "refusing the indirect descriptor table at {:#x} ({} bytes, flags {:#x})",
                self.addr.raw_value(),
                self.len,
                self.flags
            );
        }
        first
    }

    /// How many entries the indirect table this descriptor points to holds, if it may point
    /// to one.
    fn indirect_table_entries(&self) -> Option<u16> {
        if self.indirect
            || self.flags & VIRTQ_DESC_F_NEXT != 0
            || self.len == 0
            || !self.len.is_multiple_of(VIRTQ_DESC_SIZE)
        {
            return None;
        }
        u16::try_from(self.len / VIRTQ_DESC_SIZE).ok()
    }

    /// Entry `index` of `desc_table`, without following an indirect table.
    fn read_entry(
        mem: &GuestMemoryMmap,
        desc_table: GuestAddress,
        queue_size: u16,
        index: u16,
    ) -> Option<DescriptorChain<'_>> {
        if index >= queue_size {
            return None;
        }

        let desc_head = mem.checked_offset(desc_table, (index as usize) * 16)?;
        mem.checked_offset(desc_head, 16)?;

        // These reads can't fail unless Guest memory is hopelessly broken.
        let desc = match mem.read_obj::<Descriptor>(desc_head) {
            Ok(ret) => ret,
            Err(_) => {
                // TODO log address
                error!("Failed to read from memory");
                return None;
            }
        };
        let chain = DescriptorChain {
            mem,
            desc_table,
            queue_size,
            ttl: queue_size,
            indirect: false,
            index,
            addr: GuestAddress(desc.addr),
            len: desc.len,
            flags: desc.flags,
            next: desc.next,
        };

        if chain.is_valid() { Some(chain) } else { None }
    }

    fn is_valid(&self) -> bool {
        !self.has_next() || self.next < self.queue_size
    }

    /// Gets if this descriptor chain has another descriptor chain linked after it.
    pub fn has_next(&self) -> bool {
        self.flags & VIRTQ_DESC_F_NEXT != 0 && self.ttl > 1
    }

    /// If the driver designated this as a write only descriptor.
    ///
    /// If this is false, this descriptor is read only.
    /// Write only means the the emulated device can write and the driver can read.
    pub fn is_write_only(&self) -> bool {
        self.flags & VIRTQ_DESC_F_WRITE != 0
    }

    /// If the driver designated this as a read only descriptor.
    ///
    /// If this is false, this descriptor is write only.
    /// Read only means the emulated device can read and the driver can write.
    pub fn is_read_only(&self) -> bool {
        self.flags & VIRTQ_DESC_F_WRITE == 0
    }

    /// Gets the next descriptor in this descriptor chain, if there is one.
    ///
    /// Note that this is distinct from the next descriptor chain returned by `AvailIter`, which is
    /// the head of the next _available_ descriptor chain.
    pub fn next_descriptor(&self) -> Option<DescriptorChain<'a>> {
        if !self.has_next() {
            return None;
        }
        let mut next =
            DescriptorChain::read_entry(self.mem, self.desc_table, self.queue_size, self.next)?;
        next.indirect = self.indirect;
        if next.flags & VIRTQ_DESC_F_INDIRECT != 0 {
            // The table bounds the rest of the chain with its own length.
            return next.indirect_table();
        }
        next.ttl = self.ttl - 1;
        Some(next)
    }

    /// Produces an iterator over all the descriptors in this chain.
    #[allow(clippy::should_implement_trait)]
    pub fn into_iter(self) -> DescIter<'a> {
        DescIter { next: Some(self) }
    }

    pub fn descriptor(&self) -> Descriptor {
        Descriptor {
            addr: self.addr.raw_value(),
            len: self.len,
            flags: self.flags,
            next: self.next,
        }
    }

    /// This chain without its borrow of guest memory, for a thread that holds its own handle
    /// on the same memory.
    pub fn detach(&self) -> DetachedChain {
        DetachedChain {
            desc_table: self.desc_table,
            queue_size: self.queue_size,
            ttl: self.ttl,
            indirect: self.indirect,
            index: self.index,
            addr: self.addr,
            len: self.len,
            flags: self.flags,
            next: self.next,
        }
    }
}

/// A [`DescriptorChain`] apart from the guest memory it walks. Attached to a handle on other
/// memory, it walks that memory instead: still bounds-checked, but meaningless.
#[derive(Clone, Copy)]
pub struct DetachedChain {
    desc_table: GuestAddress,
    queue_size: u16,
    ttl: u16,
    indirect: bool,
    index: u16,
    addr: GuestAddress,
    len: u32,
    flags: u16,
    next: u16,
}

impl DetachedChain {
    /// The chain again, walking `mem`.
    pub fn attach(self, mem: &GuestMemoryMmap) -> DescriptorChain<'_> {
        DescriptorChain {
            desc_table: self.desc_table,
            queue_size: self.queue_size,
            ttl: self.ttl,
            indirect: self.indirect,
            mem,
            index: self.index,
            addr: self.addr,
            len: self.len,
            flags: self.flags,
            next: self.next,
        }
    }
}

#[derive(Debug)]
/// A virtio queue's parameters.
pub struct Queue {
    /// The maximal size in elements offered by the device
    pub(crate) max_size: u16,

    /// The queue size in elements the driver selected
    pub size: u16,

    /// Indicates if the queue is finished with configuration
    pub ready: bool,

    /// Guest physical address of the descriptor table
    pub desc_table: GuestAddress,

    /// Guest physical address of the available ring
    pub avail_ring: GuestAddress,

    /// Guest physical address of the used ring
    pub used_ring: GuestAddress,

    pub(crate) next_avail: Wrapping<u16>,
    pub(crate) next_used: Wrapping<u16>,

    /// VIRTIO_F_RING_EVENT_IDX negotiated.
    event_idx_enabled: bool,

    /// Guest memory accesses are allowed while this is set: a PCI function's Command register's
    /// master bit, or never for a queue the driver did not enable.
    bus_master_gate: Option<Arc<AtomicBool>>,

    /// The number of descriptor chains placed in the used ring via `add_used`
    /// since the last time `needs_notification` was called on the associated queue.
    num_added: Wrapping<u16>,
}

/// Where the device stands in the avail ring against the driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AvailPosition {
    /// The `idx` the driver last published in the avail ring.
    pub(crate) avail_idx: Wrapping<u16>,
    /// The index of the next available entry the device will pop.
    pub(crate) next_avail: Wrapping<u16>,
}

impl AvailPosition {
    /// How many chains the driver made available that the device has not popped.
    pub(crate) fn pending(&self) -> u16 {
        (self.avail_idx - self.next_avail).0
    }
}

/// Where the used ring stands against the driver's `EVENT_IDX` threshold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UsedPosition {
    /// The `used_event` the driver last wrote.
    pub(crate) used_event: Wrapping<u16>,
    /// The index of the next used entry the device will publish.
    pub(crate) next_used: Wrapping<u16>,
}

impl UsedPosition {
    /// How many published used entries lie at or past `used_event`. A driver re-arming its
    /// interrupt writes its last consumed index there, so entries past it, still there once the
    /// device has been idle a while, are completions whose interrupt never reached it.
    ///
    /// Zero in two cases where the driver is not waiting for them. A `used_event` ahead of
    /// `next_used`, as `virtqueue_enable_cb_delayed` sets it, asks for an entry not yet
    /// published; a lag past half the index space reads as such. A `used_event` of 0 is what
    /// Linux (since 5.13) writes when it disables callbacks, so it cannot be told from a
    /// threshold; [`Self::callbacks_off`] reads it instead.
    pub(crate) fn unconsumed(&self) -> u16 {
        if self.used_event.0 == 0 {
            return 0;
        }
        let ahead = (self.next_used - self.used_event).0;
        if ahead < 0x8000 { ahead } else { 0 }
    }

    /// A `used_event` of 0 with `next_used` past 0: the driver turned its callbacks
    /// off, or re-armed at an index that wrapped to 0 and has completions since. Linux writes
    /// 0 only in `virtqueue_disable_cb_split` and its last consumed index whenever it turns
    /// callbacks back on, and virtio-fs keeps them off only while it drains the ring. Still
    /// there once the ring has been idle a while, the driver may hold completions it will not
    /// be signalled for; how many, the device cannot tell. A `next_used` wrapped to
    /// exactly 0 reads as a fresh ring instead, so callbacks left off right there, once per
    /// 65536 completions, go undetected.
    pub(crate) fn callbacks_off(&self) -> bool {
        self.used_event.0 == 0 && self.next_used.0 != 0
    }
}

impl PartialEq for Queue {
    fn eq(&self, other: &Self) -> bool {
        self.max_size == other.max_size
            && self.size == other.size
            && self.ready == other.ready
            && self.desc_table == other.desc_table
            && self.avail_ring == other.avail_ring
            && self.used_ring == other.used_ring
            && self.next_avail == other.next_avail
            && self.next_used == other.next_used
            && self.event_idx_enabled == other.event_idx_enabled
            && self.num_added == other.num_added
            && match (&self.bus_master_gate, &other.bus_master_gate) {
                (None, None) => true,
                (Some(gate), Some(other_gate)) => Arc::ptr_eq(gate, other_gate),
                _ => false,
            }
    }
}

impl Eq for Queue {}

impl Queue {
    /// Constructs an empty virtio queue with the given `max_size`.
    pub fn new(max_size: u16) -> Queue {
        Queue {
            max_size,
            size: 0,
            ready: false,
            desc_table: GuestAddress(0),
            avail_ring: GuestAddress(0),
            used_ring: GuestAddress(0),
            next_avail: Wrapping(0),
            next_used: Wrapping(0),
            event_idx_enabled: false,
            bus_master_gate: None,
            num_added: Wrapping(0),
        }
    }

    pub(crate) fn set_bus_master_gate(&mut self, gate: Arc<AtomicBool>) {
        self.bus_master_gate = Some(gate);
    }

    fn bus_master_enabled(&self) -> bool {
        self.bus_master_gate
            .as_ref()
            .is_none_or(|gate| gate.load(Ordering::Acquire))
    }

    pub fn get_max_size(&self) -> u16 {
        self.max_size
    }

    /// Return the actual size of the queue, as the driver may not set up a
    /// queue as big as the device allows.
    pub fn actual_size(&self) -> u16 {
        min(self.size, self.max_size)
    }

    /// Whether the driver set the queue up as the device can use it: rings wholly in guest memory
    /// and aligned, their size a power of two within the device's. The transport activates a device
    /// only when each of its ready queues is.
    pub fn is_valid(&self, mem: &GuestMemoryMmap) -> bool {
        let queue_size = u64::from(self.actual_size());
        let desc_table = self.desc_table;
        let desc_table_size = 16 * queue_size;
        let avail_ring = self.avail_ring;
        let avail_ring_size = 6 + 2 * queue_size;
        let used_ring = self.used_ring;
        let used_ring_size = 6 + 8 * queue_size;
        if !self.ready {
            error!("attempt to use virtio queue that is not marked ready");
            false
        } else if self.size > self.max_size || self.size == 0 || (self.size & (self.size - 1)) != 0
        {
            error!("virtio queue with invalid size: {}", self.size);
            false
        } else if !mem.check_range(desc_table, desc_table_size as usize) {
            error!(
                "virtio queue descriptor table goes out of bounds: start:0x{:08x} size:0x{:08x}",
                desc_table.raw_value(),
                desc_table_size
            );
            false
        } else if !mem.check_range(avail_ring, avail_ring_size as usize) {
            error!(
                "virtio queue available ring goes out of bounds: start:0x{:08x} size:0x{:08x}",
                avail_ring.raw_value(),
                avail_ring_size
            );
            false
        } else if !mem.check_range(used_ring, used_ring_size as usize) {
            error!(
                "virtio queue used ring goes out of bounds: start:0x{:08x} size:0x{:08x}",
                used_ring.raw_value(),
                used_ring_size
            );
            false
        } else if desc_table.raw_value() & 0xf != 0 {
            error!("virtio queue descriptor table breaks alignment contraints");
            false
        } else if avail_ring.raw_value() & 0x1 != 0 {
            error!("virtio queue available ring breaks alignment contraints");
            false
        } else if used_ring.raw_value() & 0x3 != 0 {
            error!("virtio queue used ring breaks alignment contraints");
            false
        } else {
            true
        }
    }

    /// Returns the number of yet-to-be-popped descriptor chains in the avail ring.
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self, mem: &GuestMemoryMmap) -> u16 {
        if !self.bus_master_enabled() {
            return 0;
        }
        (self.avail_idx(mem, Ordering::Acquire).unwrap() - self.next_avail).0
    }

    /// Checks if the driver has made any descriptor chains available in the avail ring.
    pub fn is_empty(&self, mem: &GuestMemoryMmap) -> bool {
        self.len(mem) == 0
    }

    /// The driver's `avail_idx` and the device's `next_avail`: chains between them were made
    /// available and not popped. For a device that has been idle a while, that means a kick
    /// it never saw. `None` while bus mastering is off, where `pop` serves nothing either.
    pub(crate) fn avail_position(
        &self,
        mem: &GuestMemoryMmap,
    ) -> Result<Option<AvailPosition>, Error> {
        if !self.bus_master_enabled() {
            return Ok(None);
        }
        Ok(Some(AvailPosition {
            avail_idx: self.avail_idx(mem, Ordering::Acquire)?,
            next_avail: self.next_avail,
        }))
    }

    /// With `VIRTIO_F_EVENT_IDX`, the `used_event` the driver last wrote and the device's
    /// `next_used`. `None` without `EVENT_IDX`, where the device cannot tell what the driver
    /// consumed, and while bus mastering is off.
    pub(crate) fn unconsumed_used(
        &self,
        mem: &GuestMemoryMmap,
    ) -> Result<Option<UsedPosition>, Error> {
        if !self.event_idx_enabled || !self.bus_master_enabled() {
            return Ok(None);
        }
        fence(Ordering::SeqCst);
        Ok(Some(UsedPosition {
            used_event: self.used_event(mem, Ordering::Relaxed)?,
            next_used: self.next_used,
        }))
    }

    /// Pop the first available descriptor chain from the avail ring.
    pub fn pop<'b>(&mut self, mem: &'b GuestMemoryMmap) -> Option<DescriptorChain<'b>> {
        if !self.bus_master_enabled() {
            return None;
        }
        if self.len(mem) == 0 || self.actual_size() == 0 {
            return None;
        }

        // We'll need to find the first available descriptor, that we haven't yet popped.
        // In a naive notation, that would be:
        // `descriptor_table[avail_ring[next_avail]]`.
        //
        // First, we compute the byte-offset (into `self.avail_ring`) of the index of the next available
        // descriptor. `self.avail_ring` stores the address of a `struct virtq_avail`, as defined by
        // the VirtIO spec:
        //
        // ```C
        // struct virtq_avail {
        //   le16 flags;
        //   le16 idx;
        //   le16 ring[QUEUE_SIZE];
        //   le16 used_event
        // }
        // ```
        //
        // We use `self.next_avail` to store the position, in `ring`, of the next available
        // descriptor index, with a twist: we always only increment `self.next_avail`, so the
        // actual position will be `self.next_avail % self.actual_size()`.
        // We are now looking for the offset of `ring[self.next_avail % self.actual_size()]`.
        // `ring` starts after `flags` and `idx` (4 bytes into `struct virtq_avail`), and holds
        // 2-byte items, so the offset will be:
        let index_offset = 4 + 2 * (self.next_avail.0 % self.actual_size());

        // Make sure we catch all updates on the queue
        fence(Ordering::Acquire);

        // `self.is_valid()` already performed all the bound checks on the descriptor table
        // and virtq rings, so it's safe to unwrap guest memory reads and to use unchecked
        // offsets.
        let desc_index: u16 = mem
            .read_obj(self.avail_ring.unchecked_add(u64::from(index_offset)))
            .unwrap();

        DescriptorChain::checked_new(mem, self.desc_table, self.actual_size(), desc_index)
            .inspect(|_| self.next_avail += Wrapping(1))
    }

    /// Undo the effects of the last `self.pop()` call.
    /// The caller can use this, if it was unable to consume the last popped descriptor chain.
    pub fn undo_pop(&mut self) {
        self.next_avail -= Wrapping(1);
    }

    /// Record a used descriptor chain without publishing it. The driver sees nothing until
    /// [`Self::publish_used`], which is what lets a device hand several chains over as one
    /// step — a virtio-net frame merged across receive buffers has to become visible whole,
    /// or a driver polling the ring reads the first chain and finds the rest missing.
    pub fn write_used(
        &mut self,
        mem: &GuestMemoryMmap,
        head_index: u16,
        len: u32,
    ) -> Result<(), Error> {
        if !self.bus_master_enabled() {
            return Err(Error::BusMasterDisabled);
        }
        if head_index >= self.size {
            error!("attempted to add out of bounds descriptor to used ring: {head_index}");
            return Err(Error::InvalidDescriptorIndex);
        }

        let next_used_index = u64::from(self.next_used.0 % self.size);
        // This can not overflow an u64 since it is working with relatively small numbers compared
        // to u64::MAX.
        let offset = VIRTQ_USED_RING_HEADER_SIZE + next_used_index * VIRTQ_USED_ELEMENT_SIZE;
        let addr = self
            .used_ring
            .checked_add(offset)
            .ok_or(Error::AddressOverflow)?;
        mem.write_obj(VirtqUsedElem::new(head_index.into(), len), addr)
            .map_err(Error::GuestMemory)?;

        self.next_used += Wrapping(1);
        self.num_added += Wrapping(1);

        Ok(())
    }

    /// Make every chain recorded since the last publish visible to the driver. The release
    /// store is what orders the used elements ahead of the index that names them.
    pub fn publish_used(&mut self, mem: &GuestMemoryMmap) -> Result<(), Error> {
        mem.store(
            self.next_used.0,
            self.used_ring
                .checked_add(2)
                .ok_or(Error::AddressOverflow)?,
            Ordering::Release,
        )
        .map_err(Error::GuestMemory)
    }

    pub fn add_used(
        &mut self,
        mem: &GuestMemoryMmap,
        head_index: u16,
        len: u32,
    ) -> Result<(), Error> {
        self.write_used(mem, head_index, len)?;
        self.publish_used(mem)
    }

    // Return the value present in the used_event field of the avail ring.
    //
    // If the VIRTIO_F_EVENT_IDX feature bit is not negotiated, the flags field in the available
    // ring offers a crude mechanism for the driver to inform the device that it doesn’t want
    // interrupts when buffers are used. Otherwise virtq_avail.used_event is a more performant
    // alternative where the driver specifies how far the device can progress before interrupting.
    //
    // Neither of these interrupt suppression methods are reliable, as they are not synchronized
    // with the device, but they serve as useful optimizations. So we only ensure access to the
    // virtq_avail.used_event is atomic, but do not need to synchronize with other memory accesses.
    fn used_event(&self, mem: &GuestMemoryMmap, order: Ordering) -> Result<Wrapping<u16>, Error> {
        // This can not overflow an u64 since it is working with relatively small numbers compared
        // to u64::MAX.
        let used_event_offset =
            VIRTQ_AVAIL_RING_HEADER_SIZE + u64::from(self.size) * VIRTQ_AVAIL_ELEMENT_SIZE;
        let used_event_addr = self
            .avail_ring
            .checked_add(used_event_offset)
            .ok_or(Error::AddressOverflow)?;

        mem.load(used_event_addr, order)
            .map(Wrapping)
            .map_err(Error::GuestMemory)
    }

    // Helper method that writes `val` to the `avail_event` field of the used ring, using
    // the provided ordering.
    fn set_avail_event(
        &self,
        mem: &GuestMemoryMmap,
        val: u16,
        order: Ordering,
    ) -> Result<(), Error> {
        // This can not overflow an u64 since it is working with relatively small numbers compared
        // to u64::MAX.
        let avail_event_offset =
            VIRTQ_USED_RING_HEADER_SIZE + VIRTQ_USED_ELEMENT_SIZE * u64::from(self.size);
        let addr = self
            .used_ring
            .checked_add(avail_event_offset)
            .ok_or(Error::AddressOverflow)?;

        mem.store(val, addr, order).map_err(Error::GuestMemory)
    }

    pub fn set_event_idx(&mut self, enabled: bool) {
        self.event_idx_enabled = enabled;
    }

    // Set the value of the `flags` field of the used ring, applying the specified ordering.
    fn set_used_flags(
        &mut self,
        mem: &GuestMemoryMmap,
        val: u16,
        order: Ordering,
    ) -> Result<(), Error> {
        mem.store(val, self.used_ring, order)
            .map_err(Error::GuestMemory)
    }

    // Write the values that disable notifications from the driver (enabling goes through
    // `enable_notification_at`).
    //
    // Every access in this method uses `Relaxed` ordering because a fence is added by the caller
    // when appropriate.
    fn disable_notification_flags(&mut self, mem: &GuestMemoryMmap) -> Result<(), Error> {
        if !self.bus_master_enabled() {
            return Ok(());
        }
        if !self.event_idx_enabled {
            self.set_used_flags(mem, VRING_USED_F_NO_NOTIFY as u16, Ordering::Relaxed)
        } else {
            // Notifications are effectively disabled by default after triggering once when
            // `VIRTIO_F_EVENT_IDX` is negotiated, so we don't do anything in that case.
            Ok(())
        }
    }

    // TODO: Turn this into a doc comment/example.
    // With the current implementation, a common way of consuming entries from the available ring
    // while also leveraging notification suppression is to use a loop, for example:
    //
    // loop {
    //     // We have to explicitly disable notifications if `VIRTIO_F_EVENT_IDX` has not been
    //     // negotiated.
    //     self.disable_notification()?;
    //
    //     for chain in self.iter()? {
    //         // Do something with each chain ...
    //         // Let's assume we process all available chains here.
    //     }
    //
    //     // If `enable_notification` returns `true`, the driver has added more entries to the
    //     // available ring.
    //     if !self.enable_notification()? {
    //         break;
    //     }
    // }
    pub fn enable_notification(&mut self, mem: &GuestMemoryMmap) -> Result<bool, Error> {
        self.enable_notification_at(mem, self.next_avail)
    }

    /// Request a kick when the driver adds entries beyond an observed available index.
    /// A device retaining insufficient buffers can wait for a refill without consuming
    /// them. Return true if the driver raced the arm, so the caller retries immediately.
    pub(crate) fn enable_notification_at(
        &mut self,
        mem: &GuestMemoryMmap,
        observed: Wrapping<u16>,
    ) -> Result<bool, Error> {
        if !self.bus_master_enabled() {
            return Ok(false);
        }
        if self.event_idx_enabled {
            self.set_avail_event(mem, observed.0, Ordering::Relaxed)?;
        } else {
            self.set_used_flags(mem, 0, Ordering::Relaxed)?;
        }
        // Ensures the following read is not reordered before any previous write operation.
        fence(Ordering::SeqCst);

        // We double check here to avoid the situation where the available ring has been updated
        // just before we re-enabled notifications, and it's possible to miss one. We compare the
        // current `avail_idx` value to the observed index. Entries left available for an
        // incomplete frame do not count as a refill; only newly posted entries do.
        self.avail_idx(mem, Ordering::Relaxed)
            .map(|idx| idx != observed)
    }

    pub fn disable_notification(&mut self, mem: &GuestMemoryMmap) -> Result<(), Error> {
        if !self.bus_master_enabled() {
            return Ok(());
        }
        self.disable_notification_flags(mem)
    }

    pub fn needs_notification(&mut self, mem: &GuestMemoryMmap) -> Result<bool, Error> {
        if !self.bus_master_enabled() {
            return Ok(false);
        }
        let used_idx = self.next_used;

        // Complete all the writes in add_used() before reading the event.
        fence(Ordering::SeqCst);

        // The VRING_AVAIL_F_NO_INTERRUPT flag isn't supported yet.

        // When the `EVENT_IDX` feature is negotiated, the driver writes into `used_event`
        // a value that's used by the device to determine whether a notification must
        // be submitted after adding a descriptor chain to the used ring. According to the
        // standard, the notification must be sent when `next_used == used_event + 1`, but
        // various device model implementations rely on an inequality instead, most likely
        // to also support use cases where a bunch of descriptor chains are added to the used
        // ring first, and only afterwards the `needs_notification` logic is called. For example,
        // the approach based on `num_added` below is taken from the Linux Kernel implementation
        // (i.e. https://elixir.bootlin.com/linux/v5.15.35/source/drivers/virtio/virtio_ring.c#L661)

        // The `old` variable below is used to determine the value of `next_used` from when
        // `needs_notification` was called last (each `needs_notification` call resets `num_added`
        // to zero, while each `add_used` called increments it by one). Then, the logic below
        // uses wrapped arithmetic to see whether `used_event` can be found between `old` and
        // `next_used` in the circular sequence space of the used ring.
        if self.event_idx_enabled {
            let used_event = self.used_event(mem, Ordering::Relaxed)?;
            let old = used_idx - self.num_added;
            self.num_added = Wrapping(0);
            return Ok(used_idx - used_event - Wrapping(1) < used_idx - old);
        }

        Ok(true)
    }

    /// Goes back one position in the available descriptor chain offered by the driver.
    /// Rust does not support bidirectional iterators. This is the only way to revert the effect
    /// of an iterator increment on the queue.
    pub fn go_to_previous_position(&mut self) {
        self.next_avail -= Wrapping(1);
    }

    /// Fetch the available ring index (`virtq_avail->idx`) from guest memory.
    /// This is written by the driver, to indicate the next slot that will be filled in the avail
    /// ring.
    pub(crate) fn avail_idx(
        &self,
        mem: &GuestMemoryMmap,
        order: Ordering,
    ) -> Result<Wrapping<u16>, Error> {
        let addr = self
            .avail_ring
            .checked_add(2)
            .ok_or(Error::AddressOverflow)?;

        mem.load(addr, order)
            .map(Wrapping)
            .map_err(Error::GuestMemory)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::marker::PhantomData;
    use std::mem;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    pub use super::*;
    use vm_memory::{GuestAddress, GuestMemoryMmap};

    #[test]
    fn bus_master_gate_blocks_queue_guest_memory_accesses() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 1)]).unwrap();
        let mut queue = Queue::new(8);
        queue.set_bus_master_gate(Arc::new(AtomicBool::new(false)));

        assert_eq!(queue.len(&mem), 0);
        assert!(queue.pop(&mem).is_none());
        assert!(matches!(
            queue.add_used(&mem, 0, 0),
            Err(Error::BusMasterDisabled)
        ));
        assert!(!queue.enable_notification(&mem).unwrap());
        assert!(queue.disable_notification(&mem).is_ok());
        assert!(!queue.needs_notification(&mem).unwrap());
    }

    // Represents a location in GuestMemoryMmap which holds a given type.
    pub struct SomeplaceInMemory<'a, T> {
        pub location: GuestAddress,
        mem: &'a GuestMemoryMmap,
        phantom: PhantomData<*const T>,
    }

    // The ByteValued trait is required to use mem.read_obj_from_addr and write_obj_at_addr.
    impl<'a, T> SomeplaceInMemory<'a, T>
    where
        T: vm_memory::ByteValued,
    {
        fn new(location: GuestAddress, mem: &'a GuestMemoryMmap) -> Self {
            SomeplaceInMemory {
                location,
                mem,
                phantom: PhantomData,
            }
        }

        // Reads from the actual memory location.
        pub fn get(&self) -> T {
            self.mem.read_obj(self.location).unwrap()
        }

        // Writes to the actual memory location.
        pub fn set(&self, val: T) {
            self.mem.write_obj(val, self.location).unwrap()
        }

        // This function returns a place in memory which holds a value of type U, and starts
        // offset bytes after the current location.
        fn map_offset<U>(&self, offset: usize) -> SomeplaceInMemory<'a, U> {
            SomeplaceInMemory {
                location: self.location.checked_add(offset as u64).unwrap(),
                mem: self.mem,
                phantom: PhantomData,
            }
        }

        // This function returns a place in memory which holds a value of type U, and starts
        // immediately after the end of self (which is location + sizeof(T)).
        fn next_place<U>(&self) -> SomeplaceInMemory<'a, U> {
            self.map_offset::<U>(mem::size_of::<T>())
        }

        fn end(&self) -> GuestAddress {
            self.location
                .checked_add(mem::size_of::<T>() as u64)
                .unwrap()
        }
    }

    // Represents a virtio descriptor in guest memory.
    pub struct VirtqDesc<'a> {
        pub addr: SomeplaceInMemory<'a, u64>,
        pub len: SomeplaceInMemory<'a, u32>,
        pub flags: SomeplaceInMemory<'a, u16>,
        pub next: SomeplaceInMemory<'a, u16>,
    }

    impl<'a> VirtqDesc<'a> {
        fn new(start: GuestAddress, mem: &'a GuestMemoryMmap) -> Self {
            assert_eq!(start.0 & 0xf, 0);

            let addr = SomeplaceInMemory::new(start, mem);
            let len = addr.next_place();
            let flags = len.next_place();
            let next = flags.next_place();

            VirtqDesc {
                addr,
                len,
                flags,
                next,
            }
        }

        fn start(&self) -> GuestAddress {
            self.addr.location
        }

        fn end(&self) -> GuestAddress {
            self.next.end()
        }

        pub fn set(&self, addr: u64, len: u32, flags: u16, next: u16) {
            self.addr.set(addr);
            self.len.set(len);
            self.flags.set(flags);
            self.next.set(next);
        }
    }

    // Represents a virtio queue ring. The only difference between the used and available rings,
    // is the ring element type.
    pub struct VirtqRing<'a, T> {
        pub flags: SomeplaceInMemory<'a, u16>,
        pub idx: SomeplaceInMemory<'a, u16>,
        pub ring: Vec<SomeplaceInMemory<'a, T>>,
        pub event: SomeplaceInMemory<'a, u16>,
    }

    impl<'a, T> VirtqRing<'a, T>
    where
        T: vm_memory::ByteValued,
    {
        fn new(
            start: GuestAddress,
            mem: &'a GuestMemoryMmap,
            qsize: u16,
            alignment: usize,
        ) -> Self {
            assert_eq!(start.0 & (alignment as u64 - 1), 0);

            let flags = SomeplaceInMemory::new(start, mem);
            let idx = flags.next_place();

            let mut ring = Vec::with_capacity(qsize as usize);

            ring.push(idx.next_place());

            for _ in 1..qsize as usize {
                let x = ring.last().unwrap().next_place();
                ring.push(x)
            }

            let event = ring.last().unwrap().next_place();

            flags.set(0);
            idx.set(0);
            event.set(0);

            VirtqRing {
                flags,
                idx,
                ring,
                event,
            }
        }

        pub fn end(&self) -> GuestAddress {
            self.event.end()
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct VirtqUsedElem {
        pub id: u32,
        pub len: u32,
    }

    unsafe impl vm_memory::ByteValued for VirtqUsedElem {}

    pub type VirtqAvail<'a> = VirtqRing<'a, u16>;
    pub type VirtqUsed<'a> = VirtqRing<'a, VirtqUsedElem>;

    pub struct VirtQueue<'a> {
        pub dtable: Vec<VirtqDesc<'a>>,
        pub avail: VirtqAvail<'a>,
        pub used: VirtqUsed<'a>,
    }

    impl<'a> VirtQueue<'a> {
        // We try to make sure things are aligned properly :-s
        pub fn new(start: GuestAddress, mem: &'a GuestMemoryMmap, qsize: u16) -> Self {
            // power of 2?
            assert!(qsize > 0 && qsize & (qsize - 1) == 0);

            let mut dtable = Vec::with_capacity(qsize as usize);

            let mut end = start;

            for _ in 0..qsize {
                let d = VirtqDesc::new(end, mem);
                end = d.end();
                dtable.push(d);
            }

            const AVAIL_ALIGN: usize = 2;

            let avail = VirtqAvail::new(end, mem, qsize, AVAIL_ALIGN);

            const USED_ALIGN: u64 = 4;

            let mut x = avail.end().0;
            x = (x + USED_ALIGN - 1) & !(USED_ALIGN - 1);

            let used = VirtqUsed::new(GuestAddress(x), mem, qsize, USED_ALIGN as usize);

            VirtQueue {
                dtable,
                avail,
                used,
            }
        }

        pub fn size(&self) -> u16 {
            self.dtable.len() as u16
        }

        fn dtable_start(&self) -> GuestAddress {
            self.dtable.first().unwrap().start()
        }

        fn avail_start(&self) -> GuestAddress {
            self.avail.flags.location
        }

        fn used_start(&self) -> GuestAddress {
            self.used.flags.location
        }

        // Creates a new Queue, using the underlying memory regions represented by the VirtQueue.
        pub fn create_queue(&self) -> Queue {
            let mut q = Queue::new(self.size());

            q.size = self.size();
            q.ready = true;
            q.desc_table = self.dtable_start();
            q.avail_ring = self.avail_start();
            q.used_ring = self.used_start();

            q
        }

        pub fn end(&self) -> GuestAddress {
            self.used.end()
        }
    }

    #[test]
    fn test_checked_new_descriptor_chain() {
        let m = &GuestMemoryMmap::from_ranges(&[
            (GuestAddress(0), 0x10000),
            (GuestAddress(0x20000), 0x2000),
        ])
        .unwrap();
        let vq = VirtQueue::new(GuestAddress(0), m, 16);

        assert!(vq.end().0 < 0x1000);

        // index >= queue_size
        assert!(DescriptorChain::checked_new(m, vq.dtable_start(), 16, 16).is_none());

        // desc_table address is way off
        assert!(DescriptorChain::checked_new(m, GuestAddress(0x00ff_ffff_ffff), 16, 0).is_none());

        // Let's create an invalid chain.
        {
            // The first desc has a normal len, and the next_descriptor flag is set.
            vq.dtable[0].addr.set(0x1000);
            vq.dtable[0].len.set(0x1000);
            vq.dtable[0].flags.set(VIRTQ_DESC_F_NEXT);
            // .. but the the index of the next descriptor is too large
            vq.dtable[0].next.set(16);

            assert!(DescriptorChain::checked_new(m, vq.dtable_start(), 16, 0).is_none());
        }

        // Finally, let's test an ok chain.
        {
            vq.dtable[0].next.set(1);
            vq.dtable[1].set(0x2000, 0x1000, 0, 0);

            let c = DescriptorChain::checked_new(m, vq.dtable_start(), 16, 0).unwrap();

            assert_eq!(c.mem as *const GuestMemoryMmap, m as *const GuestMemoryMmap);
            assert_eq!(c.desc_table, vq.dtable_start());
            assert_eq!(c.queue_size, 16);
            assert_eq!(c.ttl, c.queue_size);
            assert_eq!(c.index, 0);
            assert_eq!(c.addr, GuestAddress(0x1000));
            assert_eq!(c.len, 0x1000);
            assert_eq!(c.flags, VIRTQ_DESC_F_NEXT);
            assert_eq!(c.next, 1);

            assert!(c.next_descriptor().unwrap().next_descriptor().is_none());
        }
    }

    /// Writes `descs` as the indirect table at `table`.
    fn write_indirect_table(m: &GuestMemoryMmap, table: GuestAddress, descs: &[Descriptor]) {
        for (i, d) in descs.iter().enumerate() {
            m.write_obj(*d, table.unchecked_add(i as u64 * 16)).unwrap();
        }
    }

    fn desc(addr: u64, len: u32, flags: u16, next: u16) -> Descriptor {
        Descriptor {
            addr,
            len,
            flags,
            next,
        }
    }

    #[test]
    fn test_indirect_descriptor_chain() {
        let m = &GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let vq = VirtQueue::new(GuestAddress(0), m, 16);
        let table = GuestAddress(0x4000);
        let two_buffers = [
            desc(0x5000, 44, VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT, 1),
            desc(0x6000, 0x1000, VIRTQ_DESC_F_WRITE, 0),
        ];
        write_indirect_table(m, table, &two_buffers);
        vq.dtable[3].set(table.0, 32, VIRTQ_DESC_F_INDIRECT, 0);
        let new = || DescriptorChain::checked_new(m, vq.dtable_start(), 16, 3);

        let c = new().unwrap();
        assert_eq!(c.index, 3);
        assert_eq!((c.addr, c.len), (GuestAddress(0x5000), 44));
        assert!(c.is_write_only());
        let d = c.next_descriptor().unwrap();
        assert_eq!((d.addr, d.len), (GuestAddress(0x6000), 0x1000));
        assert!(d.next_descriptor().is_none());

        // A chain keeps walking its table on another handle on the same memory.
        let d = c.detach().attach(m).next_descriptor().unwrap();
        assert_eq!((d.addr, d.len), (GuestAddress(0x6000), 0x1000));

        // A table as long as the queue's own is walked to its end.
        let long: Vec<_> = (0..16)
            .map(|i| {
                let flags = if i < 15 { VIRTQ_DESC_F_NEXT } else { 0 };
                desc(0x5000 + i * 0x100, 0x100, flags, i as u16 + 1)
            })
            .collect();
        write_indirect_table(m, table, &long);
        vq.dtable[3].set(table.0, 16 * 16, VIRTQ_DESC_F_INDIRECT, 0);
        assert_eq!(new().unwrap().into_iter().count(), 16);

        // A cycle ends once the chain is as long as its table.
        let cycle = [
            desc(0x5000, 0x100, VIRTQ_DESC_F_NEXT, 1),
            desc(0x5100, 0x100, VIRTQ_DESC_F_NEXT, 0),
        ];
        write_indirect_table(m, table, &cycle);
        vq.dtable[3].set(table.0, 32, VIRTQ_DESC_F_INDIRECT, 0);
        assert_eq!(new().unwrap().into_iter().count(), 2);
        vq.dtable[4].set(0x7000, 16, VIRTQ_DESC_F_NEXT, 3);
        let after_direct = DescriptorChain::checked_new(m, vq.dtable_start(), 16, 4).unwrap();
        assert_eq!(after_direct.into_iter().count(), 3);

        // An entry whose next lies outside the table ends the chain.
        write_indirect_table(
            m,
            table,
            &[two_buffers[0], desc(0x6000, 0x1000, VIRTQ_DESC_F_NEXT, 2)],
        );
        vq.dtable[3].set(table.0, 32, VIRTQ_DESC_F_INDIRECT, 0);
        assert!(new().unwrap().next_descriptor().is_none());

        // So does one that nests another table, and a table that starts with one is refused.
        write_indirect_table(
            m,
            table,
            &[two_buffers[0], desc(table.0, 32, VIRTQ_DESC_F_INDIRECT, 0)],
        );
        assert!(new().unwrap().next_descriptor().is_none());
        write_indirect_table(m, table, &[desc(table.0, 32, VIRTQ_DESC_F_INDIRECT, 0)]);
        assert!(new().is_none());

        // A head that chains on past its table, a table without whole entries, an empty one,
        // one outside guest memory and one of more than `u16::MAX` entries are refused.
        write_indirect_table(m, table, &two_buffers);
        assert!(new().is_some());
        vq.dtable[3].set(table.0, 32, VIRTQ_DESC_F_INDIRECT | VIRTQ_DESC_F_NEXT, 4);
        assert!(new().is_none());
        vq.dtable[3].set(table.0, 30, VIRTQ_DESC_F_INDIRECT, 0);
        assert!(new().is_none());
        vq.dtable[3].set(table.0, 0, VIRTQ_DESC_F_INDIRECT, 0);
        assert!(new().is_none());
        vq.dtable[3].set(0x20000, 32, VIRTQ_DESC_F_INDIRECT, 0);
        assert!(new().is_none());
        vq.dtable[3].set(table.0, 0x10_0000, VIRTQ_DESC_F_INDIRECT, 0);
        assert!(new().is_none());
        // A table that leaves guest memory part-way ends the chain before it does: an entry
        // that ends where guest memory does is not read either.
        let leaving = [
            desc(0x5000, 0x100, VIRTQ_DESC_F_NEXT, 1),
            desc(0x5100, 0x100, VIRTQ_DESC_F_NEXT, 2),
            desc(0x5200, 0x100, VIRTQ_DESC_F_NEXT, 3),
        ];
        write_indirect_table(m, GuestAddress(0xffd0), &leaving);
        vq.dtable[3].set(0xffd0, 64, VIRTQ_DESC_F_INDIRECT, 0);
        assert_eq!(new().unwrap().into_iter().count(), 2);
    }

    #[test]
    fn test_indirect_table_after_direct_descriptors() {
        let m = &GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let vq = VirtQueue::new(GuestAddress(0), m, 16);
        let table = GuestAddress(0x4000);
        write_indirect_table(
            m,
            table,
            &[
                desc(0x5000, 0x100, VIRTQ_DESC_F_NEXT, 1),
                desc(0x6000, 0x1000, VIRTQ_DESC_F_WRITE, 0),
            ],
        );
        vq.dtable[2].set(0x7000, 16, VIRTQ_DESC_F_NEXT, 5);
        vq.dtable[5].set(table.0, 32, VIRTQ_DESC_F_INDIRECT, 0);

        let c = DescriptorChain::checked_new(m, vq.dtable_start(), 16, 2).unwrap();
        assert_eq!(c.index, 2);
        let bufs: Vec<_> = c.into_iter().map(|d| (d.addr.0, d.len)).collect();
        assert_eq!(bufs, [(0x7000, 16), (0x5000, 0x100), (0x6000, 0x1000)]);

        // A refused table ends the chain at the descriptors before it: one without whole
        // entries, and one whose descriptor chains on.
        vq.dtable[5].set(table.0, 30, VIRTQ_DESC_F_INDIRECT, 0);
        let c = DescriptorChain::checked_new(m, vq.dtable_start(), 16, 2).unwrap();
        assert!(c.next_descriptor().is_none());
        vq.dtable[5].set(table.0, 32, VIRTQ_DESC_F_INDIRECT | VIRTQ_DESC_F_NEXT, 6);
        let c = DescriptorChain::checked_new(m, vq.dtable_start(), 16, 2).unwrap();
        assert!(c.next_descriptor().is_none());
    }

    #[test]
    fn test_indirect_chain_is_popped_and_used_under_its_head_index() {
        let m = &GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let vq = VirtQueue::new(GuestAddress(0), m, 16);
        let mut q = vq.create_queue();
        let table = GuestAddress(0x4000);
        write_indirect_table(m, table, &[desc(0x5000, 0x100, VIRTQ_DESC_F_WRITE, 0)]);
        vq.dtable[3].set(table.0, 16, VIRTQ_DESC_F_INDIRECT, 0);
        vq.avail.ring[0].set(3);
        vq.avail.idx.set(1);

        let c = q.pop(m).unwrap();
        assert_eq!((c.index, c.addr, c.len), (3, GuestAddress(0x5000), 0x100));
        assert!(c.next_descriptor().is_none());
        q.add_used(m, c.index, 0x100).unwrap();
        assert_eq!(vq.used.idx.get(), 1);
        let used = vq.used.ring[0].get();
        assert_eq!((used.id, used.len), (3, 0x100));
    }

    #[test]
    #[allow(unused)]
    fn test_queue_validation() {
        let m = &GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let vq = VirtQueue::new(GuestAddress(0), m, 16);

        let mut q = vq.create_queue();

        // q is currently valid
        assert!(q.is_valid(m));

        // shouldn't be valid when not marked as ready
        q.ready = false;
        assert!(!q.is_valid(m));
        q.ready = true;

        // or when size > max_size
        q.size = q.max_size << 1;
        assert!(!q.is_valid(m));
        q.size = q.max_size;

        // or when size is 0
        q.size = 0;
        assert!(!q.is_valid(m));
        q.size = q.max_size;

        // or when size is not a power of 2
        q.size = 11;
        assert!(!q.is_valid(m));
        q.size = q.max_size;

        // or if the various addresses are off

        q.desc_table = GuestAddress(0xffff_ffff);
        assert!(!q.is_valid(m));
        q.desc_table = GuestAddress(0x1001);
        assert!(!q.is_valid(m));
        q.desc_table = vq.dtable_start();

        q.avail_ring = GuestAddress(0xffff_ffff);
        assert!(!q.is_valid(m));
        q.avail_ring = GuestAddress(0x1001);
        assert!(!q.is_valid(m));
        q.avail_ring = vq.avail_start();

        q.used_ring = GuestAddress(0xffff_ffff);
        assert!(!q.is_valid(m));
        q.used_ring = GuestAddress(0x1001);
        assert!(!q.is_valid(m));
        q.used_ring = vq.used_start();
        assert!(q.is_valid(m));

        // A ring may end where guest memory does, and not a byte later.
        let avail_ring_size = 6 + 2 * u64::from(q.size);
        let end = m.last_addr().0 + 1;
        q.avail_ring = GuestAddress(end - avail_ring_size);
        assert!(q.is_valid(m));
        q.avail_ring = GuestAddress(end - avail_ring_size + 2);
        assert!(!q.is_valid(m));

        // Nor may it span a hole.
        let holed = GuestMemoryMmap::from_ranges(&[
            (GuestAddress(0), end as usize),
            (GuestAddress(end + 2), end as usize),
        ])
        .unwrap();
        q.avail_ring = GuestAddress(end - 8);
        assert!(!q.is_valid(&holed));
    }

    #[test]
    fn test_queue_processing() {
        let m = &GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let vq = VirtQueue::new(GuestAddress(0), m, 16);
        let mut q = vq.create_queue();

        q.ready = true;

        // Let's create two simple descriptor chains.

        for (j, desc) in vq.dtable.iter().enumerate().take(5) {
            desc.set(
                0x1000 * (j + 1) as u64,
                0x1000,
                VIRTQ_DESC_F_NEXT,
                (j + 1) as u16,
            );
        }

        // the chains are (0, 1) and (2, 3, 4)
        vq.dtable[1].flags.set(0);
        vq.dtable[4].flags.set(0);
        vq.avail.ring[0].set(0);
        vq.avail.ring[1].set(2);
        vq.avail.idx.set(2);

        // We've just set up two chains.
        assert_eq!(q.len(m), 2);

        // The first chain should hold exactly two descriptors.
        let d = q.pop(m).unwrap().next_descriptor().unwrap();
        assert!(!d.has_next());
        assert!(d.next_descriptor().is_none());

        // We popped one chain, so there should be only one left.
        assert_eq!(q.len(m), 1);

        // The next chain holds three descriptors.
        let d = q
            .pop(m)
            .unwrap()
            .next_descriptor()
            .unwrap()
            .next_descriptor()
            .unwrap();
        assert!(!d.has_next());
        assert!(d.next_descriptor().is_none());

        // We've popped both chains, so the queue should be empty.
        assert!(q.is_empty(m));
        assert!(q.pop(m).is_none());

        // Undoing the last pop should let us walk the last chain again.
        q.undo_pop();
        assert_eq!(q.len(m), 1);

        // Walk the last chain again (three descriptors).
        let d = q
            .pop(m)
            .unwrap()
            .next_descriptor()
            .unwrap()
            .next_descriptor()
            .unwrap();
        assert!(!d.has_next());
        assert!(d.next_descriptor().is_none());
    }

    #[test]
    fn test_add_used() {
        let m = &GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let vq = VirtQueue::new(GuestAddress(0), m, 16);

        let mut q = vq.create_queue();
        assert_eq!(vq.used.idx.get(), 0);

        //index too large
        let _ = q.add_used(m, 16, 0x1000);
        assert_eq!(vq.used.idx.get(), 0);

        //should be ok
        let _ = q.add_used(m, 1, 0x1000);
        assert_eq!(vq.used.idx.get(), 1);
        let x = vq.used.ring[0].get();
        assert_eq!(x.id, 1);
        assert_eq!(x.len, 0x1000);
    }

    /// The stall check sees chains made available and never popped, and with `EVENT_IDX` the
    /// completions published past the `used_event` the driver last wrote.
    #[test]
    fn stall_check_reads_unpopped_chains_and_unconsumed_completions() {
        let m = &GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let vq = VirtQueue::new(GuestAddress(0), m, 16);
        let mut q = vq.create_queue();

        vq.dtable[0].set(0x1000, 0x1000, 0, 0);
        vq.avail.ring[0].set(0);
        vq.avail.idx.set(3);
        let position = |q: &Queue| {
            let avail = q.avail_position(m).unwrap().unwrap();
            (avail.avail_idx.0, avail.next_avail.0, avail.pending())
        };
        assert_eq!(position(&q), (3, 0, 3));
        q.pop(m).unwrap();
        assert_eq!(position(&q), (3, 1, 2));

        // Without EVENT_IDX the device cannot tell what the driver consumed.
        assert!(q.unconsumed_used(m).unwrap().is_none());

        q.set_event_idx(true);
        for i in 0..3 {
            q.add_used(m, i, 1).unwrap();
        }
        let count = |q: &Queue| q.unconsumed_used(m).unwrap().unwrap().unconsumed();
        // Re-armed at 1, with entries 0 to 2 published: two completions it never consumed.
        vq.avail.event.set(1);
        assert_eq!(count(&q), 2);
        // Caught up.
        vq.avail.event.set(3);
        assert_eq!(count(&q), 0);
        // Waiting for an entry not yet published is not a stall.
        vq.avail.event.set(4);
        assert_eq!(count(&q), 0);
    }

    /// Linux writes a `used_event` of 0 when it disables callbacks: completions published since
    /// do not read as unconsumed, but as callbacks off, past any number of them.
    #[test]
    fn a_used_event_of_zero_reads_as_callbacks_off() {
        let m = &GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let vq = VirtQueue::new(GuestAddress(0), m, 16);
        let mut q = vq.create_queue();
        q.set_event_idx(true);
        // A fresh ring: nothing published, the driver's `used_event` still at its initial 0.
        let used = q.unconsumed_used(m).unwrap().unwrap();
        assert!(!used.callbacks_off());

        for i in 0..100 {
            q.add_used(m, i % 16, 1).unwrap();
        }
        vq.avail.event.set(0);

        let used = q.unconsumed_used(m).unwrap().unwrap();
        assert_eq!((used.used_event.0, used.next_used.0), (0, 100));
        assert_eq!(used.unconsumed(), 0);
        assert!(used.callbacks_off());

        // Past half the index space, where a lag reads as nothing unconsumed.
        for i in 100..0x9000u32 {
            q.add_used(m, (i % 16) as u16, 1).unwrap();
        }
        assert!(q.unconsumed_used(m).unwrap().unwrap().callbacks_off());

        // Back on, re-armed at its last consumed index.
        vq.avail.event.set(0x9000);
        let used = q.unconsumed_used(m).unwrap().unwrap();
        assert!(!used.callbacks_off());
        assert_eq!(used.unconsumed(), 0);
    }

    /// With bus mastering off the device may not read the rings: the stall check sees neither
    /// available chains nor used entries, as `pop` serves nothing.
    #[test]
    fn stall_check_reads_nothing_with_bus_mastering_off() {
        let m = &GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let vq = VirtQueue::new(GuestAddress(0), m, 16);
        let mut q = vq.create_queue();
        q.set_event_idx(true);
        q.add_used(m, 0, 1).unwrap();
        vq.avail.event.set(1);
        vq.avail.idx.set(3);
        let gate = Arc::new(AtomicBool::new(true));
        q.set_bus_master_gate(gate.clone());
        assert!(q.avail_position(m).unwrap().is_some());
        assert!(q.unconsumed_used(m).unwrap().is_some());

        gate.store(false, Ordering::Release);
        assert!(q.avail_position(m).unwrap().is_none());
        assert!(q.unconsumed_used(m).unwrap().is_none());
    }

    /// Under EVENT_IDX, losing the interrupt for one completion means the next one asks for
    /// none either — the driver's `used_event` stays behind, so later completions never cross
    /// it again — which is why a lost interrupt needs the stall check, and why that check sees
    /// both completions as unconsumed.
    #[test]
    fn after_a_lost_interrupt_later_completions_ask_for_none() {
        let m = &GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let vq = VirtQueue::new(GuestAddress(0), m, 16);
        let mut q = vq.create_queue();
        q.set_event_idx(true);
        q.add_used(m, 0, 1).unwrap();
        // The driver consumed entry 0 and re-armed: interrupt me after entry 1.
        vq.avail.event.set(1);

        q.add_used(m, 1, 1).unwrap();
        assert!(
            q.needs_notification(m).unwrap(),
            "entry 1 crosses used_event"
        );
        // ... and that interrupt is lost. The driver never runs, so used_event stays at 1.
        q.add_used(m, 2, 1).unwrap();
        assert!(
            !q.needs_notification(m).unwrap(),
            "entry 2 does not cross it again"
        );

        assert_eq!(q.unconsumed_used(m).unwrap().unwrap().unconsumed(), 2);
    }

    /// A device handing over several chains as one step records them all before the index
    /// that names them moves, so a driver never sees part of the group.
    #[test]
    fn write_used_publishes_nothing_until_publish_used() {
        let m = &GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let vq = VirtQueue::new(GuestAddress(0), m, 16);

        let mut q = vq.create_queue();
        q.write_used(m, 0, 16).unwrap();
        q.write_used(m, 1, 32).unwrap();
        assert_eq!(vq.used.ring[0].get().len, 16);
        assert_eq!(vq.used.ring[1].get().len, 32);
        assert_eq!(vq.used.idx.get(), 0);

        q.publish_used(m).unwrap();
        assert_eq!(vq.used.idx.get(), 2);
    }

    #[test]
    fn a_refill_racing_notification_arming_is_reported() {
        let mem = &GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let vq = VirtQueue::new(GuestAddress(0), mem, 16);
        for event_idx in [false, true] {
            let mut queue = vq.create_queue();
            queue.set_event_idx(event_idx);
            vq.avail.idx.set(2);
            let observed = queue.avail_idx(mem, Ordering::Acquire).unwrap();
            assert!(!queue.enable_notification_at(mem, observed).unwrap());
            vq.avail.idx.set(4);
            assert!(queue.enable_notification_at(mem, observed).unwrap());
        }
    }
}
