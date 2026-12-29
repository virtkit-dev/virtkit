// Copyright 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

use std::any::Any;
use std::cmp;
use std::convert::From;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::mem::size_of;
use std::ops::{Deref, DerefMut};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::os::linux::fs::MetadataExt;
#[cfg(target_os = "macos")]
use std::os::macos::fs::MetadataExt;
use std::path::PathBuf;
use std::result;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::thread::JoinHandle;

use imago::{
    DynStorage, FormatAccess, FormatDriverBuilder, Storage, StorageOpenOptions,
    file::File as ImagoFile, qcow2::Qcow2, raw::Raw, vmdk::Vmdk,
};
use log::{error, info, warn};
use utils::eventfd::{EFD_NONBLOCK, EventFd};
use virtio_bindings::{
    virtio_blk::*, virtio_config::VIRTIO_F_VERSION_1, virtio_ring::VIRTIO_RING_F_EVENT_IDX,
};
use vm_memory::{ByteValued, GuestMemoryMmap};

#[cfg(target_os = "windows")]
use std::mem::MaybeUninit;
#[cfg(target_os = "windows")]
use std::os::windows::io::AsRawHandle;
#[cfg(target_os = "windows")]
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
};

use super::lazy_chunk_storage::{LazyAwareOpenGate, LazyChunkStorage};
use super::worker::BlockWorker;
use super::{
    super::{ActivateResult, DeviceQueue, DeviceState, QueueConfig, TYPE_BLOCK, VirtioDevice},
    Error, NUM_QUEUES, QUEUE_CONFIG, SECTOR_SHIFT, SECTOR_SIZE,
};
use vk_ro_img::ChunkDirs;

use crate::virtio::{
    ActivateError, InterruptTransport, VmmExitObserver,
    block::{DiskFormat, SyncMode},
};

/// Configuration options for disk caching.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CacheType {
    /// Flushing mechanic will be advertised to the guest driver, but
    /// the operation will be a noop.
    #[default]
    Unsafe,
    /// Flushing mechanic will be advertised to the guest driver and
    /// flush requests coming from the guest will be performed using
    /// `fsync`.
    Writeback,
}

impl CacheType {
    /// Picks the appropriate cache type based on disk image or device path.
    /// Special files like `/dev/rdisk*` on macOS do not support flush/sync.
    pub fn auto(_path: &str) -> CacheType {
        #[cfg(target_os = "macos")]
        if _path.starts_with("/dev/rdisk") {
            return CacheType::Unsafe;
        }
        CacheType::Writeback
    }
}

/// A read-only `mmap` of a raw disk image. Guest reads are served by copying straight from
/// the host page cache through this mapping instead of a `pread` per request. Created only
/// for read-only raw images (a stage's `COPY --from` source or a read-only root), where the
/// guest block offset is the file offset; qcow2 needs format translation and `direct_io`
/// asks to bypass the page cache, so both keep the imago read path.
#[cfg(unix)]
pub(crate) struct DiskMmap {
    ptr: *mut libc::c_void,
    /// length handed to `mmap`/`munmap` (the file size; the tail of the final page reads as
    /// zero but is never exposed — the guest capacity is floored to whole sectors).
    len: usize,
}

/// Never constructed off Unix: there every disk keeps the imago read path.
#[cfg(not(unix))]
pub(crate) struct DiskMmap;

#[cfg(not(unix))]
impl DiskMmap {
    pub(crate) fn as_slice(&self) -> &[u8] {
        &[]
    }
}

// SAFETY: the mapping is `PROT_READ` and the image is immutable for the mapping's lifetime,
// so the raw pointer is sound to read from any thread.
#[cfg(unix)]
unsafe impl Send for DiskMmap {}
#[cfg(unix)]
unsafe impl Sync for DiskMmap {}

#[cfg(unix)]
impl DiskMmap {
    fn open(path: &str) -> io::Result<Self> {
        let file = File::open(path)?;
        let len = file.metadata()?.len() as usize;
        if len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty disk image",
            ));
        }
        // SAFETY: `fd` is valid for the duration of the call; a read-only shared mapping of
        // `len` bytes. The mapping outlives `file` (mmap keeps its own reference).
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { ptr, len })
    }

    /// The mapped image as a byte slice; indices in `[0, len)` are valid.
    pub(crate) fn as_slice(&self) -> &[u8] {
        // SAFETY: `ptr` maps `len` readable bytes for the lifetime of `self`.
        unsafe { std::slice::from_raw_parts(self.ptr as *const u8, self.len) }
    }
}

#[cfg(unix)]
impl Drop for DiskMmap {
    fn drop(&mut self) {
        // SAFETY: `ptr`/`len` are exactly what `open` passed to `mmap`.
        unsafe { libc::munmap(self.ptr, self.len) };
    }
}

/// Cluster granularity (bytes) at which guest writes are recorded for the dirty tracker.
/// Matches the qcow2 cluster size the host-side reader/pusher works in, so a drained range
/// aligns to whole clusters.
const DIRTY_CLUSTER: u64 = 64 * 1024;

/// How long the dirty-control listener waits on a connection's command byte or its reply.
#[cfg(unix)]
const DIRTY_CONTROL_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Guest-logical clusters mutated since the last drain, split so the virtkit build backend can
/// capture only a checkpoint's delta instead of the whole cumulative overlay. `written` holds
/// clusters any write, or the partial edge of a write-zeroes, touched (to read and push as
/// data); `discarded` holds clusters a discard or write-zeroes fully covered. A write wins over
/// a discard at the 64 KiB cluster granularity: a cluster freed and then written, or written
/// and then freed, must be read whole (the overlay reflects its true content) rather than holed
/// — [`Self::take`] subtracts the written set out of the discarded one. A host-side control connection (see
/// [`Block::spawn_dirty_control`]) drains both at each checkpoint.
///
/// `lost_write` records that the device failed a write, write-zeroes or flush the guest asked
/// for (the guest got an I/O error, which a writing process sees only if a later fsync or
/// write reports it), or that a DRAIN or FLUSH control command failed to flush the guest's
/// cached writes. The image may then lack what the guest wrote, so every later drain refuses
/// to hand out a delta. It is never cleared: a checkpoint taken after the loss would still
/// miss the data.
// Off Unix nothing constructs one: no control socket, so no tracking.
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Default)]
pub(crate) struct DirtyRanges {
    written: std::collections::BTreeSet<u64>,
    discarded: std::collections::BTreeSet<u64>,
    lost_write: bool,
}

#[cfg_attr(not(unix), allow(dead_code))]
impl DirtyRanges {
    /// Record that `[offset, offset+len)` was written, at cluster granularity.
    fn record_write(&mut self, offset: u64, len: u64) {
        for c in cluster_range(offset, len) {
            self.written.insert(c);
        }
    }

    /// Record that `[offset, offset+len)` was freed (discard, or the middle of a write-zeroes;
    /// see [`Self::record_zeroes`]). Only whole clusters *fully* inside the range become holes —
    /// a partial cluster at either end may still hold live data (an ext4 block freed next to live
    /// ones in the same 64 KiB cluster), so rounding a hole outward would zero that data. Writes round outward instead
    /// (see [`cluster_range`]): touching any part of a cluster keeps it read whole.
    fn record_discard(&mut self, offset: u64, len: u64) {
        if len == 0 {
            return;
        }
        let first = offset.div_ceil(DIRTY_CLUSTER); // first cluster fully at/after offset
        let end_cluster = (offset + len) / DIRTY_CLUSTER; // one past the last fully-covered one
        for c in first..end_cluster {
            self.discarded.insert(c);
        }
    }

    /// Record that `[offset, offset+len)` now reads as zeroes (write-zeroes). Whole clusters
    /// inside the range become holes as for a discard; a partial cluster at either end keeps
    /// live data beside the zeroed bytes, so it is recorded written — read whole — rather than
    /// left out of both sets, where the checkpoint would keep its old contents.
    fn record_zeroes(&mut self, offset: u64, len: u64) {
        if len == 0 {
            return;
        }
        let end = offset + len;
        let first = offset.div_ceil(DIRTY_CLUSTER) * DIRTY_CLUSTER;
        let last = end / DIRTY_CLUSTER * DIRTY_CLUSTER;
        if first >= last {
            self.record_write(offset, len);
            return;
        }
        if offset < first {
            self.record_write(offset, first - offset);
        }
        if last < end {
            self.record_write(last, end - last);
        }
        self.record_discard(first, last - first);
    }

    /// Take the written clusters and the purely-discarded ones (discarded minus written) as
    /// coalesced byte ranges (clamped to `size`), clearing both sets.
    #[cfg(any(unix, test))]
    fn take(&mut self, size: u64) -> (ByteRanges, ByteRanges) {
        let written = std::mem::take(&mut self.written);
        let discarded = &std::mem::take(&mut self.discarded) - &written;
        (
            clusters_to_ranges(written, size),
            clusters_to_ranges(discarded, size),
        )
    }
}

/// `(offset, len)` byte ranges, coalesced and in offset order.
#[cfg(any(unix, test))]
type ByteRanges = Vec<(u64, u64)>;

/// The whole clusters `[offset, offset+len)` spans, as a half-open cluster range, rounded
/// outward — the mirror of [`DirtyRanges::record_discard`]'s inward rounding. The zero-length
/// case needs the explicit guard: `div_ceil` alone would round an unaligned `offset` up to the
/// next cluster and hand back a range spanning one, where a request touching no byte must span
/// nothing. Expressing that empty is why this is not a `RangeInclusive`, whose only empty form
/// is a reversed one.
fn cluster_range(offset: u64, len: u64) -> std::ops::Range<u64> {
    if len == 0 {
        return 0..0;
    }
    (offset / DIRTY_CLUSTER)..(offset + len).div_ceil(DIRTY_CLUSTER)
}

/// Coalesce a cluster set into byte ranges clamped to `size`; adjacent clusters merge so the
/// caller reads/pushes contiguously.
#[cfg(any(unix, test))]
fn clusters_to_ranges(clusters: std::collections::BTreeSet<u64>, size: u64) -> Vec<(u64, u64)> {
    let mut out: Vec<(u64, u64)> = Vec::new();
    for c in clusters {
        let off = c * DIRTY_CLUSTER;
        if off >= size {
            continue;
        }
        let len = DIRTY_CLUSTER.min(size - off);
        match out.last_mut() {
            Some(last) if last.0 + last.1 == off => last.1 += len,
            _ => out.push((off, len)),
        }
    }
    out
}

/// Encode a drain reply on the dirty-control wire: `u32 count` then `count × (u64 offset,
/// u64 len)`, all little-endian. The host side (virtkit's `VmSession::drain_dirty`) decodes
/// this exact layout; keep the two in lockstep — `encode_decode_round_trips` pins the format.
#[cfg(any(unix, test))]
fn encode_dirty_reply(ranges: &[(u64, u64)]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + ranges.len() * 16);
    buf.extend_from_slice(&(ranges.len() as u32).to_le_bytes());
    for (off, len) in ranges {
        buf.extend_from_slice(&off.to_le_bytes());
        buf.extend_from_slice(&len.to_le_bytes());
    }
    buf
}

/// The drain reply that replaces both range blocks once the image has lost a guest write (see
/// [`DirtyRanges`]) or the disk has failed: a count no real reply can carry. virtkit's
/// `VmSession::drain_dirty` turns it into an error that fails the build step.
#[cfg(any(unix, test))]
const LOST_WRITE_REPLY: u32 = u32::MAX;

/// Make the write-back cache durable on the host image file (flush, then sync). The one place
/// that persists libkrun's cached writes to disk — shared by the DRAIN and FLUSH control commands
/// and the on-VMM-exit observer, so the exact flush semantics can't drift between them.
fn flush_sync(df: &FormatAccess<Box<dyn DynStorage>>) -> io::Result<()> {
    df.flush().and_then(|()| df.sync())
}

#[cfg(test)]
mod dirty_tests {
    use super::{DIRTY_CLUSTER, DirtyRanges, encode_dirty_reply};

    #[test]
    fn coalesces_adjacent_and_gaps() {
        let mut d = DirtyRanges::default();
        d.record_write(0, 100); // cluster 0 (sub-cluster write rounds up)
        d.record_write(DIRTY_CLUSTER, 10); // cluster 1 — adjacent to 0, coalesces
        d.record_write(3 * DIRTY_CLUSTER, 1); // cluster 3 — gap, separate range
        let big = 100 * DIRTY_CLUSTER;
        let (written, discarded) = d.take(big);
        assert_eq!(
            written,
            vec![(0, 2 * DIRTY_CLUSTER), (3 * DIRTY_CLUSTER, DIRTY_CLUSTER)]
        );
        assert!(discarded.is_empty());
        // take drains: a second drain sees nothing new.
        assert_eq!(d.take(big), (vec![], vec![]));
    }

    #[test]
    fn rewriting_a_cluster_stays_one_range() {
        // An in-place rewrite of an already-dirtied cluster must still appear exactly once —
        // this is the property that makes the tracker correct where allocation-diff was not.
        let mut d = DirtyRanges::default();
        d.record_write(1000, 8);
        d.record_write(2000, 8); // same cluster 0, different bytes
        assert_eq!(d.take(10 * DIRTY_CLUSTER).0, vec![(0, DIRTY_CLUSTER)]);
    }

    #[test]
    fn a_written_cluster_is_never_holed() {
        // A write wins over a discard on the same cluster, either order: the cluster was only
        // partly freed and must be read whole, not holed. Only purely-discarded clusters hole.
        let mut d = DirtyRanges::default();
        d.record_write(0, 8); // cluster 0 written...
        d.record_discard(0, DIRTY_CLUSTER); // ...then a full-cluster discard — stays written
        d.record_discard(DIRTY_CLUSTER, DIRTY_CLUSTER); // cluster 1 discarded...
        d.record_write(DIRTY_CLUSTER, 8); // ...then written — stays written
        d.record_discard(2 * DIRTY_CLUSTER, DIRTY_CLUSTER); // cluster 2 purely discarded
        let (written, discarded) = d.take(10 * DIRTY_CLUSTER);
        assert_eq!(written, vec![(0, 2 * DIRTY_CLUSTER)]);
        assert_eq!(discarded, vec![(2 * DIRTY_CLUSTER, DIRTY_CLUSTER)]);
    }

    #[test]
    fn a_partial_cluster_discard_is_not_a_hole() {
        // A discard that frees only part of a cluster (an ext4 block freed next to live ones)
        // must not hole the whole cluster. Only the fully-covered middle cluster is a hole.
        let mut d = DirtyRanges::default();
        // Free [half of cluster 0 .. half of cluster 3): clusters 1 and 2 are fully inside.
        d.record_discard(DIRTY_CLUSTER / 2, 3 * DIRTY_CLUSTER);
        let (written, discarded) = d.take(10 * DIRTY_CLUSTER);
        assert!(written.is_empty());
        assert_eq!(discarded, vec![(DIRTY_CLUSTER, 2 * DIRTY_CLUSTER)]);
    }

    #[test]
    fn a_partial_cluster_write_zeroes_reads_its_edges_whole() {
        // Zeroing [half of cluster 0 .. half of cluster 3): clusters 1 and 2 are holes, and
        // the zeroed halves of 0 and 3 must reach the checkpoint, so those are written.
        let mut d = DirtyRanges::default();
        d.record_zeroes(DIRTY_CLUSTER / 2, 3 * DIRTY_CLUSTER);
        let (written, discarded) = d.take(10 * DIRTY_CLUSTER);
        assert_eq!(
            written,
            vec![(0, DIRTY_CLUSTER), (3 * DIRTY_CLUSTER, DIRTY_CLUSTER)]
        );
        assert_eq!(discarded, vec![(DIRTY_CLUSTER, 2 * DIRTY_CLUSTER)]);
        // Inside one cluster: no hole, the cluster is written.
        d.record_zeroes(4096, 4096);
        assert_eq!(
            d.take(10 * DIRTY_CLUSTER),
            (vec![(0, DIRTY_CLUSTER)], vec![])
        );
        // Two partial clusters with no whole one between: both written, no hole.
        d.record_zeroes(48 * 1024, 32 * 1024);
        assert_eq!(
            d.take(10 * DIRTY_CLUSTER),
            (vec![(0, 2 * DIRTY_CLUSTER)], vec![])
        );
        // Cluster-aligned: holes only.
        d.record_zeroes(DIRTY_CLUSTER, DIRTY_CLUSTER);
        assert_eq!(
            d.take(10 * DIRTY_CLUSTER),
            (vec![], vec![(DIRTY_CLUSTER, DIRTY_CLUSTER)])
        );
    }

    #[test]
    fn a_zero_length_request_dirties_nothing() {
        // The empty case `cluster_range` exists to express: a request touching no byte must
        // dirty no cluster — not the one holding `offset`, which rounding an unaligned offset
        // outward would hand back. `record_discard` rounds inward, so it lands there of its
        // own accord; the discards below pin that it stays so.
        let mut d = DirtyRanges::default();
        d.record_write(0, 0);
        d.record_write(5 * DIRTY_CLUSTER, 0);
        d.record_write(DIRTY_CLUSTER / 2, 0);
        d.record_discard(0, 0);
        d.record_discard(DIRTY_CLUSTER / 2, 0);
        assert_eq!(d.take(10 * DIRTY_CLUSTER), (vec![], vec![]));
    }

    #[test]
    fn a_write_is_rounded_out_to_whole_clusters() {
        // The other end of the same range: a write is rounded *outward*, so the last byte's
        // cluster is included and one past it is not.
        let mut d = DirtyRanges::default();
        d.record_write(DIRTY_CLUSTER - 1, 2); // last byte of cluster 0, first of cluster 1
        assert_eq!(
            d.take(10 * DIRTY_CLUSTER),
            (vec![(0, 2 * DIRTY_CLUSTER)], vec![])
        );

        let mut d = DirtyRanges::default();
        d.record_write(0, DIRTY_CLUSTER); // exactly cluster 0 — cluster 1 stays clean
        assert_eq!(
            d.take(10 * DIRTY_CLUSTER),
            (vec![(0, DIRTY_CLUSTER)], vec![])
        );
    }

    #[test]
    fn clamps_tail_to_image_size() {
        let mut d = DirtyRanges::default();
        d.record_write(0, 1);
        let size = DIRTY_CLUSTER / 2;
        assert_eq!(d.take(size).0, vec![(0, size)]);
        // A cluster wholly past the image size is dropped.
        let mut d = DirtyRanges::default();
        d.record_discard(5 * DIRTY_CLUSTER, 1);
        assert_eq!(d.take(DIRTY_CLUSTER), (vec![], vec![]));
    }

    #[test]
    fn encode_decode_round_trips() {
        // Decode exactly the way virtkit's `VmSession::drain_dirty` does. If either side's
        // byte layout drifts, this fails — the guard the two crates otherwise lack.
        let ranges = vec![
            (0u64, DIRTY_CLUSTER),
            (7 * DIRTY_CLUSTER, 2 * DIRTY_CLUSTER),
        ];
        let buf = encode_dirty_reply(&ranges);

        let count = u32::from_le_bytes(buf[..4].try_into().unwrap()) as usize;
        assert_eq!(count, ranges.len());
        let mut decoded = Vec::with_capacity(count);
        let (chunks, rest) = buf[4..].as_chunks::<16>();
        assert!(rest.is_empty());
        for c in chunks {
            let off = u64::from_le_bytes(c[..8].try_into().unwrap());
            let len = u64::from_le_bytes(c[8..16].try_into().unwrap());
            decoded.push((off, len));
        }
        assert_eq!(decoded, ranges);

        // An empty delta encodes to just the count header.
        assert_eq!(encode_dirty_reply(&[]), 0u32.to_le_bytes());
    }
}

/// Helper object for setting up all `Block` fields derived from its backing file.
pub(crate) struct DiskProperties {
    cache_type: CacheType,
    pub(crate) file: Arc<RwLock<FormatAccess<Box<dyn DynStorage>>>>,
    /// Set for read-only raw images; when present, reads are served from it instead of `file`.
    pub(crate) mmap: Option<Arc<DiskMmap>>,
    nsectors: u64,
    image_id: Vec<u8>,
    /// Clusters written since the last drain; shared with the dirty-control listener. `None`
    /// unless the disk has a control socket to drain it (`spawn_dirty_control`): nothing else
    /// empties the sets.
    dirty: Option<Arc<Mutex<DirtyRanges>>>,
    /// Set once a request panicked on the disk; shared with its `Block`. See [`image_failed`].
    failed: Arc<AtomicBool>,
}

type Image = FormatAccess<Box<dyn DynStorage>>;

/// Whether `image` is failed: a request panicked on it (`failed`), or a writer panicked holding
/// its lock. Either may have left its metadata or cache inconsistent, so it is neither served
/// nor flushed again. Activation reuses the open image, so a failed disk stays failed until
/// the VMM exits.
pub(crate) fn image_failed(failed: &AtomicBool, image: &RwLock<Image>) -> bool {
    // A request that panics holding the image lock sets the flag before releasing it (see
    // `ImageGuard`), so whoever takes the lock next sees it.
    failed.load(Ordering::Relaxed) || image.is_poisoned()
}

fn poisoned<T>(_: PoisonError<T>) -> io::Error {
    io::Error::other("disk image lock poisoned")
}

/// The image under its lock, as a request holds it. A panic while it is held fails the disk
/// before the lock is released, so no flush can take the lock in between and write out what
/// the panic left behind.
pub(crate) struct ImageGuard<'a, G> {
    guard: G,
    failed: &'a AtomicBool,
}

impl<G: Deref<Target = Image>> Deref for ImageGuard<'_, G> {
    type Target = Image;

    fn deref(&self) -> &Image {
        &self.guard
    }
}

impl<G: DerefMut<Target = Image>> DerefMut for ImageGuard<'_, G> {
    fn deref_mut(&mut self) -> &mut Image {
        &mut self.guard
    }
}

impl<G> Drop for ImageGuard<'_, G> {
    // Runs before `guard` is dropped, which releases the lock.
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.failed.store(true, Ordering::Relaxed);
        }
    }
}

/// The panic message in `payload`, if it holds one.
fn panic_message(payload: &(dyn Any + Send)) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("no message")
}

impl DiskProperties {
    pub fn new(
        disk_image: Arc<RwLock<FormatAccess<Box<dyn DynStorage>>>>,
        disk_image_id: Vec<u8>,
        cache_type: CacheType,
        mmap: Option<Arc<DiskMmap>>,
        dirty: Option<Arc<Mutex<DirtyRanges>>>,
        failed: Arc<AtomicBool>,
    ) -> io::Result<Self> {
        // Re-activating a failed disk still reads its size, which a panic cannot leave torn.
        let disk_size = disk_image
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .size();

        // We only support disk size, which uses the first two words of the configuration space.
        // If the image is not a multiple of the sector size, the tail bits are not exposed.
        if !disk_size.is_multiple_of(SECTOR_SIZE) {
            warn!(
                "Disk size {disk_size} is not a multiple of sector size {SECTOR_SIZE}; \
                 the remainder will not be visible to the guest."
            );
        }

        Ok(Self {
            cache_type,
            nsectors: disk_size >> SECTOR_SHIFT,
            image_id: disk_image_id,
            file: disk_image,
            mmap,
            dirty,
            failed,
        })
    }

    /// See [`image_failed`].
    pub(crate) fn has_failed(&self) -> bool {
        image_failed(&self.failed, &self.file)
    }

    /// Fails the disk after a request panicked with `payload`: see [`image_failed`].
    pub(crate) fn fail(&self, payload: &(dyn Any + Send)) {
        self.failed.store(true, Ordering::Relaxed);
        let id = self.image_id.split(|&b| b == 0).next().unwrap_or_default();
        error!(
            "virtio-blk {}: a request panicked ({}); failing the disk with I/O errors",
            id.escape_ascii(),
            panic_message(payload)
        );
    }

    /// An error once the disk has failed: a request that passed the worker's check while
    /// another one panicked stops here.
    fn check_failed(&self) -> io::Result<()> {
        if self.failed.load(Ordering::Relaxed) {
            return Err(io::Error::other("disk failed"));
        }
        Ok(())
    }

    /// The image, shared with the rest of the batch; an error if the disk has failed.
    pub(crate) fn image(&self) -> io::Result<ImageGuard<'_, RwLockReadGuard<'_, Image>>> {
        self.check_failed()?;
        let guard = self.file.read().map_err(poisoned)?;
        Ok(ImageGuard {
            guard,
            failed: &self.failed,
        })
    }

    /// The image, excluding the rest of the batch; an error if the disk has failed.
    pub(crate) fn image_mut(&self) -> io::Result<ImageGuard<'_, RwLockWriteGuard<'_, Image>>> {
        self.check_failed()?;
        let guard = self.file.write().map_err(poisoned)?;
        Ok(ImageGuard {
            guard,
            failed: &self.failed,
        })
    }

    pub fn nsectors(&self) -> u64 {
        self.nsectors
    }

    /// Record a guest write for the dirty tracker (no-op unless tracking was enabled).
    /// Called by the block worker after each data-writing request.
    pub(crate) fn record_write(&self, offset: u64, len: u64) {
        if let Some(dirty) = &self.dirty {
            dirty.lock().unwrap().record_write(offset, len);
        }
    }

    /// Record a guest discard for the dirty tracker (no-op unless tracking was enabled).
    /// Called by the block worker after each request that frees clusters, so the checkpoint
    /// represents them as holes rather than reading or reusing stale data.
    pub(crate) fn record_discard(&self, offset: u64, len: u64) {
        if let Some(dirty) = &self.dirty {
            dirty.lock().unwrap().record_discard(offset, len);
        }
    }

    /// Record that a write, write-zeroes or flush the guest asked for failed (no-op unless
    /// tracking was enabled): see [`DirtyRanges`]. Marked through a poisoned lock: harmless,
    /// since a poisoned set fails every drain anyway.
    pub(crate) fn record_lost_write(&self) {
        if let Some(dirty) = &self.dirty {
            dirty
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .lost_write = true;
        }
    }

    /// See [`DirtyRanges::record_zeroes`] (no-op unless tracking was enabled).
    pub(crate) fn record_zeroes(&self, offset: u64, len: u64) {
        if let Some(dirty) = &self.dirty {
            dirty.lock().unwrap().record_zeroes(offset, len);
        }
    }

    pub fn image_id(&self) -> &[u8] {
        &self.image_id
    }

    fn build_device_id(disk_file: &File) -> result::Result<String, Error> {
        // This is how kvmtool does it.
        #[cfg(unix)]
        let device_id = {
            let blk_metadata = disk_file.metadata().map_err(Error::GetFileMetadata)?;
            format!(
                "{}{}{}",
                blk_metadata.st_dev(),
                blk_metadata.st_rdev(),
                blk_metadata.st_ino()
            )
        };
        #[cfg(target_os = "windows")]
        let device_id = {
            let mut info = MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
            let ret =
                unsafe { GetFileInformationByHandle(disk_file.as_raw_handle(), info.as_mut_ptr()) };
            if ret != 0 {
                let info = unsafe { info.assume_init() };
                format!(
                    "{}{}{}",
                    info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow
                )
            } else {
                return Err(Error::GetFileMetadata(io::Error::last_os_error()));
            }
        };
        Ok(device_id)
    }

    fn build_disk_image_id(disk_file: &File, block_id: &str) -> Vec<u8> {
        let mut default_id = vec![0; VIRTIO_BLK_ID_BYTES as usize];

        // The public libkrun disk API accepts a caller-provided block_id. Make
        // that the virtio-blk GET_ID value so Linux can expose it as
        // /sys/block/<dev>/serial. Fall back to the historical backing-file
        // derived id only for callers that pass an empty block_id.
        let disk_id = if block_id.is_empty() {
            match Self::build_device_id(disk_file) {
                Err(_) => {
                    warn!("Could not generate device id. We'll use a default.");
                    return default_id;
                }
                Ok(m) => m,
            }
        } else {
            block_id.to_string()
        };

        // The kernel only knows to read a maximum of VIRTIO_BLK_ID_BYTES.
        // This will also zero out any leftover bytes.
        let disk_id = disk_id.as_bytes();
        let bytes_to_copy = cmp::min(disk_id.len(), VIRTIO_BLK_ID_BYTES as usize);
        default_id[..bytes_to_copy].clone_from_slice(&disk_id[..bytes_to_copy]);
        default_id
    }

    pub fn cache_type(&self) -> CacheType {
        self.cache_type
    }
}

/// Local patch: the paravirtual BIOS's int 13h, through the same image as the virtqueue,
/// failing as a virtio request does: a failed disk answers I/O errors, and a request that
/// panics fails the disk ([`DiskProperties::fail`]).
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
struct BiosBlock {
    disk: DiskProperties,
    read_only: bool,
}

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
impl BiosBlock {
    fn guarded(&self, request: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        if self.disk.has_failed() {
            return Err(io::Error::other("the disk has failed"));
        }
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(request)).unwrap_or_else(|payload| {
            self.disk.fail(&*payload);
            Err(io::Error::other("the request panicked"))
        })
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
impl crate::legacy::BiosDisk for BiosBlock {
    fn sectors(&self) -> u64 {
        self.disk.nsectors
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        use crate::virtio::file_traits::FileReadWriteAtVolatile;
        self.guarded(|| {
            self.disk
                .read_exact_at_volatile(vm_memory::VolatileSlice::from(buf), offset)
        })
    }

    fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<()> {
        use crate::virtio::file_traits::FileReadWriteAtVolatile;
        if self.read_only {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        self.guarded(|| {
            let mut data = buf.to_vec();
            let result = self
                .disk
                .write_all_at_volatile(vm_memory::VolatileSlice::from(&mut data[..]), offset);
            match &result {
                Ok(()) => self.disk.record_write(offset, buf.len() as u64),
                Err(_) => self.disk.record_lost_write(),
            }
            result
        })
    }
}

impl Drop for DiskProperties {
    fn drop(&mut self) {
        if self.has_failed() {
            // imago flushes an image when the last reference to it is dropped: this one is
            // kept for the life of the process instead.
            std::mem::forget(Arc::clone(&self.file));
            if self.cache_type == CacheType::Writeback {
                error!("Not flushing block data on drop: the disk failed.");
            }
            return;
        }
        match self.cache_type {
            CacheType::Writeback => {
                let Ok(file) = self.image() else {
                    error!("Not flushing block data on drop: the disk failed.");
                    return;
                };
                // flush() first to force any cached data out.
                if file.flush().is_err() {
                    error!("Failed to flush block data on drop.");
                }
                // Sync data out to physical media on host.
                if file.sync().is_err() {
                    error!("Failed to sync block data on drop.")
                }
            }
            CacheType::Unsafe => {
                // This is a noop.
            }
        };
    }
}

#[derive(Copy, Clone, Debug, Default)]
#[repr(C, packed)]
struct VirtioBlkGeometry {
    cylinders: u16,
    heads: u8,
    sectors: u8,
}

#[derive(Copy, Clone, Debug, Default)]
#[repr(C, packed)]
struct VirtioBlkTopology {
    physical_block_exp: u8,
    alignment_offset: u8,
    min_io_size: u16,
    opt_io_size: u32,
}

#[derive(Copy, Clone, Debug, Default)]
#[repr(C, packed)]
struct VirtioBlkConfig {
    capacity: u64,
    size_max: u32,
    seg_max: u32,
    geometry: VirtioBlkGeometry,
    blk_size: u32,
    topology: VirtioBlkTopology,
    writeback: u8,
    unused0: u8,
    num_queues: u16,
    max_discard_sectors: u32,
    max_discard_seg: u32,
    discard_sector_alignment: u32,
    max_write_zeroes_sectors: u32,
    max_write_zeroes_seg: u32,
    write_zeroes_may_unmap: u8,
}

// Safe because it only has data and has no implicit padding.
unsafe impl ByteValued for VirtioBlkConfig {}

/// A qcow2 image and its backing chain, both opened over boxed dynamic storage.
type BoxedQcow2 = Qcow2<Box<dyn DynStorage>, Arc<FormatAccess<Box<dyn DynStorage>>>>;

/// An opened image shared across threads, as the worker pool holds it.
#[cfg(test)]
type SharedImage = Arc<RwLock<FormatAccess<Box<dyn DynStorage>>>>;

/// Open `metadata` as a qcow2, resolving its backing chain through [`LazyAwareOpenGate`].
///
/// The gate is what makes a `.vk_ro_img` backing file (a lazy, chunk-decompressing view of a
/// cached build-stage image, see `lazy_chunk_storage`) readable: it is not a format imago can
/// open on its own, so left to imago the manifest would be opened as a plain raw file and the
/// guest would read the manifest's own bytes instead of the image. Going through the gate
/// rather than resolving the top image's backing file by hand covers a manifest at any depth
/// of the chain — a stage forked from a restored one is a qcow2 over a qcow2 over the
/// manifest.
/// `dirs` holds the chunk directories of the manifests in it that were handed over.
fn open_qcow2_chain(
    metadata: Box<dyn DynStorage>,
    writable: bool,
    dirs: ChunkDirs,
) -> io::Result<BoxedQcow2> {
    let mut qcow2 = BoxedQcow2::open_image(metadata, writable)?;
    qcow2.open_implicit_dependencies_gated(LazyAwareOpenGate { dirs })?;
    Ok(qcow2)
}

/// Virtio device for exposing block level read/write operations on a host file.
pub struct Block {
    // Host file and properties.
    disk: Option<DiskProperties>,
    cache_type: CacheType,
    disk_image: Arc<RwLock<FormatAccess<Box<dyn DynStorage>>>>,
    disk_image_id: Vec<u8>,
    mmap: Option<Arc<DiskMmap>>,
    worker_thread: Option<JoinHandle<()>>,
    worker_stopfd: EventFd,
    /// Dirty-cluster tracker, shared with the block worker and the host-side control listener;
    /// `None` unless a control socket was configured.
    dirty: Option<Arc<Mutex<DirtyRanges>>>,
    /// Set once a request panicked on the disk: see [`image_failed`].
    failed: Arc<AtomicBool>,
    /// The paravirtual BIOS's switch, when it serves this disk: activating the device (the
    /// guest's own driver taking the disk) turns the BIOS off for good (local patch).
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    bios_handover: Option<Arc<AtomicBool>>,

    // Virtio fields.
    pub(crate) avail_features: u64,
    pub(crate) acked_features: u64,
    config: VirtioBlkConfig,

    // Transport related fields.
    pub(crate) device_state: DeviceState,

    // Implementation specific fields.
    pub(crate) id: String,
    pub(crate) partuuid: Option<String>,
}

impl Block {
    /// Create a new virtio block device that operates on the given file.
    ///
    /// The given file must be seekable and sizable. A `.vk_ro_img` in its chain reads its
    /// chunks from the directory `chunk_dirs` holds for it, if any.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        partuuid: Option<String>,
        cache_type: CacheType,
        disk_image_path: String,
        disk_image_format: DiskFormat,
        is_disk_read_only: bool,
        direct_io: bool,
        sync_mode: SyncMode,
        dirty_control_socket: Option<String>,
        chunk_dirs: ChunkDirs,
    ) -> io::Result<Block> {
        // A chunk view has no writable form: open it read-only and say so to the guest,
        // rather than offer a disk whose every write fails.
        let is_disk_read_only =
            is_disk_read_only || matches!(disk_image_format, DiskFormat::VkLazyChunks);
        let disk_image = OpenOptions::new()
            .read(true)
            .write(!is_disk_read_only)
            .open(PathBuf::from(&disk_image_path))?;

        let disk_image_id = DiskProperties::build_disk_image_id(&disk_image, &id);

        // Read-only raw images are served from an mmap (see [`DiskMmap`]) on Unix hosts; a
        // failed map falls back to the buffered imago read path rather than aborting the boot.
        #[cfg(not(unix))]
        let mmap: Option<Arc<DiskMmap>> = None;
        #[cfg(unix)]
        let mmap =
            if is_disk_read_only && !direct_io && matches!(&disk_image_format, DiskFormat::Raw) {
                match DiskMmap::open(&disk_image_path) {
                    Ok(m) => Some(Arc::new(m)),
                    Err(e) => {
                        warn!("virtio-blk: mmap of {disk_image_path} failed ({e}); buffered reads");
                        None
                    }
                }
            } else {
                None
            };

        let file_opts = StorageOpenOptions::new()
            .write(!is_disk_read_only)
            .filename(&disk_image_path)
            .direct(direct_io);

        #[cfg(target_os = "macos")]
        let file_opts = file_opts.relaxed_sync(sync_mode == SyncMode::Relaxed);

        let (disk_image, discard_alignment) = match disk_image_format {
            DiskFormat::Qcow2 => {
                let file = ImagoFile::open(file_opts)?;
                let discard_alignment = file.discard_align();
                let qcow2 = open_qcow2_chain(Box::new(file), !is_disk_read_only, chunk_dirs)?;
                (FormatAccess::new(qcow2), discard_alignment)
            }
            DiskFormat::Raw => {
                let file = ImagoFile::open(file_opts)?;
                let discard_alignment = file.discard_align();
                let raw =
                    Raw::<Box<dyn DynStorage>>::open_image(Box::new(file), !is_disk_read_only)?;
                (FormatAccess::new(raw), discard_alignment)
            }
            DiskFormat::Vmdk => {
                let file = ImagoFile::open(file_opts)?;
                let discard_alignment = file.discard_align();
                let vmdk = Vmdk::<Box<dyn DynStorage>, Arc<imago::FormatAccess<_>>>::builder(
                    Box::new(file),
                )
                .open(LazyAwareOpenGate { dirs: chunk_dirs })?;
                (FormatAccess::new(vmdk), discard_alignment)
            }
            DiskFormat::VkLazyChunks => {
                // Always read-only (`is_disk_read_only` is forced above, and the storage is
                // read-only regardless), so discard/write-zeroes granularity is moot; the
                // storage's own default (1) is fine, and there is no real host file to probe an
                // alignment from anyway.
                let lazy = LazyChunkStorage::open_view(disk_image_path.into(), &chunk_dirs)?;
                let raw = Raw::<Box<dyn DynStorage>>::open_image(Box::new(lazy), false)?;
                (FormatAccess::new(raw), 1usize)
            }
        };

        let disk_image = Arc::new(RwLock::new(disk_image));

        // Tracked only once a control socket is bound to drain it; otherwise it would only grow.
        #[cfg(unix)]
        let dirty_listener = dirty_control_socket
            .as_deref()
            .and_then(Self::bind_dirty_control);
        #[cfg(unix)]
        let dirty = dirty_listener
            .as_ref()
            .map(|_| Arc::new(Mutex::new(DirtyRanges::default())));
        #[cfg(not(unix))]
        let dirty = None;

        let failed = Arc::new(AtomicBool::new(false));
        let disk_properties = DiskProperties::new(
            disk_image.clone(),
            disk_image_id.clone(),
            cache_type,
            mmap.clone(),
            dirty.clone(),
            failed.clone(),
        )?;

        // Host-side dirty-drain control (virtkit build backend): serve a DRAIN protocol on the
        // configured socket so a checkpoint captures only the delta. Spawned once here — the
        // worker (re)constructs its own `DiskProperties` from the shared `dirty` Arc on activate.
        #[cfg(unix)]
        if let (Some(listener), Some(dirty)) = (dirty_listener, &dirty) {
            Self::spawn_dirty_control(listener, disk_image.clone(), dirty.clone(), failed.clone());
        }
        #[cfg(not(unix))]
        if dirty_control_socket.is_some() {
            warn!("virtio-blk: dirty-control socket ignored: needs a Unix host");
        }

        let mut avail_features = (1u64 << VIRTIO_F_VERSION_1)
            | (1u64 << VIRTIO_BLK_F_SEG_MAX)
            | (1u64 << VIRTIO_BLK_F_DISCARD)
            | (1u64 << VIRTIO_BLK_F_WRITE_ZEROES)
            | (1u64 << VIRTIO_RING_F_EVENT_IDX);

        if sync_mode != SyncMode::None {
            avail_features |= 1u64 << VIRTIO_BLK_F_FLUSH;
        }

        if is_disk_read_only {
            avail_features |= 1u64 << VIRTIO_BLK_F_RO;
        };

        let config = VirtioBlkConfig {
            capacity: disk_properties.nsectors(),
            size_max: 0,
            // QUEUE_SIZE - 2
            seg_max: 254,
            max_discard_sectors: u32::MAX,
            max_discard_seg: 1,
            discard_sector_alignment: discard_alignment as u32 / 512,
            max_write_zeroes_sectors: u32::MAX,
            max_write_zeroes_seg: 1,
            write_zeroes_may_unmap: 1,
            ..Default::default()
        };

        Ok(Block {
            id,
            partuuid,
            config,
            disk: Some(disk_properties),
            cache_type,
            disk_image,
            disk_image_id,
            mmap,
            avail_features,
            acked_features: 0u64,
            device_state: DeviceState::Inactive,
            worker_thread: None,
            worker_stopfd: EventFd::new(EFD_NONBLOCK)?,
            dirty,
            failed,
            #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
            bios_handover: None,
        })
    }

    /// Bind the dirty-control socket at `socket_path`, replacing a stale one, owner-only
    /// (0600): a client can drain the disk's dirty set and force its flushes. The mode is set
    /// after the bind, so the caller still has to put the socket in a private directory (vk
    /// uses its 0700 session dir). `None` (logged) when it cannot be bound, so the disk then
    /// tracks nothing.
    #[cfg(unix)]
    fn bind_dirty_control(socket_path: &str) -> Option<std::os::unix::net::UnixListener> {
        use std::os::unix::fs::PermissionsExt;

        let _ = std::fs::remove_file(socket_path);
        std::os::unix::net::UnixListener::bind(socket_path)
            .and_then(|l| {
                std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
                    .inspect_err(|_| {
                        let _ = std::fs::remove_file(socket_path);
                    })?;
                Ok(l)
            })
            .inspect_err(|e| error!("virtio-blk: dirty-control bind {socket_path} failed: {e}"))
            .ok()
    }

    /// Serve the host-side dirty-drain control protocol on `listener`. On each connection it
    /// reads a one-byte command:
    /// - `b'D'` (DRAIN) flushes the disk image to its backing file and replies with the clusters
    ///   mutated since the previous drain as two back-to-back blocks — written clusters, then
    ///   discarded ones — each encoded as `u32 count` then `count × (u64 offset, u64 len)`
    ///   little-endian. The caller freezes the guest fs first — that is what makes the delta a
    ///   consistent point-in-time one; the image's write lock taken here backstops it, keeping
    ///   a guest write from landing between the flush and the take. Once the image has lost a
    ///   guest write (see [`DirtyRanges`]), or the disk has failed, the reply is
    ///   [`LOST_WRITE_REPLY`] alone.
    /// - `b'F'` (FLUSH) makes the write-back cache durable on the host image (flush + sync)
    ///   without draining, and replies one byte (0 ok / 1 error). The caller flushes before it
    ///   kills the VMM, so a later host read sees a complete image without a graceful power-off
    ///   — and this takes the write lock too, so the kill cannot land on a write left in flight
    ///   beside the flush.
    ///
    /// Errors are logged and the listener keeps serving; a dead socket just means no checkpoints
    /// (the build falls back correctly on the virtkit side). A failed disk (see
    /// [`image_failed`]) is never flushed: a drain replies [`LOST_WRITE_REPLY`], and a flush
    /// replies 1.
    #[cfg(unix)]
    fn spawn_dirty_control(
        listener: std::os::unix::net::UnixListener,
        disk_image: Arc<RwLock<FormatAccess<Box<dyn DynStorage>>>>,
        dirty: Arc<Mutex<DirtyRanges>>,
        failed: Arc<AtomicBool>,
    ) {
        use std::io::Read;

        std::thread::Builder::new()
            .name("blk dirty-control".into())
            .spawn(move || {
                for conn in listener.incoming() {
                    let mut conn = match conn {
                        Ok(c) => c,
                        Err(e) => {
                            error!("virtio-blk: dirty-control accept failed: {e}");
                            continue;
                        }
                    };
                    // Connections are served one at a time: a client that sends nothing, or
                    // reads no reply, must not hold off every later drain. A drain whose reply
                    // is lost this way loses its delta, so that caller's checkpoint fails.
                    if let Err(e) = conn
                        .set_read_timeout(Some(DIRTY_CONTROL_IO_TIMEOUT))
                        .and_then(|()| conn.set_write_timeout(Some(DIRTY_CONTROL_IO_TIMEOUT)))
                    {
                        error!("virtio-blk: dirty-control timeout setup failed: {e}");
                        continue;
                    }
                    let mut cmd = [0u8; 1];
                    if conn.read_exact(&mut cmd).is_err() {
                        continue;
                    }
                    match cmd[0] {
                        // DRAIN: persist all writes to the backing file, then take the delta,
                        // both under the image's write lock. The caller freezes the guest, and
                        // the lock backstops that here: a write landing in imago's cache after
                        // the flush but recorded before the take would be reported as a delta
                        // the image on disk does not hold. Only a backstop — `record_write`
                        // runs after the image lock is released, so the freeze is still what
                        // makes the delta complete.
                        b'D' => {
                            let ranges = match disk_image.write() {
                                Ok(df) if !image_failed(&failed, &disk_image) => {
                                    let size = df.size();
                                    let flushed = flush_sync(&df).inspect_err(|e| {
                                        error!("virtio-blk: dirty-control flush failed: {e}")
                                    });
                                    match dirty.lock() {
                                        Ok(mut dirty) => {
                                            if flushed.is_err() {
                                                dirty.lost_write = true;
                                            }
                                            if dirty.lost_write {
                                                error!(
                                                    "virtio-blk: dirty-control: the image lost \
                                                     a guest write"
                                                );
                                                None
                                            } else {
                                                Some(dirty.take(size))
                                            }
                                        }
                                        // Poisoned by a request that panicked recording a write,
                                        // which the set then misses.
                                        Err(_) => {
                                            error!("virtio-blk: dirty-control: the disk failed");
                                            None
                                        }
                                    }
                                }
                                // A failed disk has failed every request since, writes included.
                                _ => {
                                    error!("virtio-blk: dirty-control: the disk failed");
                                    None
                                }
                            };
                            let buf = match ranges {
                                // Two range blocks back to back: written first, then discarded.
                                Some((written, discarded)) => {
                                    let mut buf = encode_dirty_reply(&written);
                                    buf.extend_from_slice(&encode_dirty_reply(&discarded));
                                    buf
                                }
                                None => LOST_WRITE_REPLY.to_le_bytes().to_vec(),
                            };
                            if let Err(e) = conn.write_all(&buf) {
                                error!("virtio-blk: dirty-control reply failed: {e}");
                            }
                        }
                        // FLUSH: make the write-back cache durable on the host image without
                        // draining the dirty set — the caller flushes before killing the VMM, so a
                        // later host read sees a complete image (replaces a graceful power-off).
                        // Reply one byte: 0 ok, 1 error.
                        b'F' => {
                            // Write lock: a write in flight beside the flush is one the kill
                            // that follows would lose. The caller has normally quiesced the
                            // guest by then, so this waits on nothing.
                            let reply = match disk_image.write() {
                                Ok(df) if !image_failed(&failed, &disk_image) => {
                                    match flush_sync(&df) {
                                        Ok(()) => 0u8,
                                        // The cache held guest writes the image may now lack.
                                        Err(e) => {
                                            error!("virtio-blk: dirty-control flush failed: {e}");
                                            dirty
                                                .lock()
                                                .unwrap_or_else(PoisonError::into_inner)
                                                .lost_write = true;
                                            1u8
                                        }
                                    }
                                }
                                _ => {
                                    error!("virtio-blk: dirty-control: the disk failed");
                                    1u8
                                }
                            };
                            let _ = conn.write_all(&[reply]);
                        }
                        _ => continue,
                    }
                }
            })
            .expect("spawn blk dirty-control thread");
    }

    /// Provides the ID of this block device.
    pub fn id(&self) -> &String {
        &self.id
    }

    /// The disk as the paravirtual BIOS reads and writes it (local patch): the device's own
    /// image, cache and dirty tracker, so the guest's BIOS and virtio writes land in one place.
    /// `handover` is the BIOS's switch, which the device's activation sets.
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    pub fn bios_disk(
        &mut self,
        handover: Arc<AtomicBool>,
    ) -> io::Result<Box<dyn crate::legacy::BiosDisk>> {
        self.bios_handover = Some(handover);
        let disk = DiskProperties::new(
            self.disk_image.clone(),
            self.disk_image_id.clone(),
            self.cache_type,
            self.mmap.clone(),
            self.dirty.clone(),
            self.failed.clone(),
        )?;
        Ok(Box::new(BiosBlock {
            disk,
            read_only: self.is_read_only(),
        }))
    }

    /// Provides the PARTUUID of this block device.
    pub fn partuuid(&self) -> Option<&String> {
        self.partuuid.as_ref()
    }

    /// Specifies if this block device is read only.
    pub fn is_read_only(&self) -> bool {
        self.avail_features & (1u64 << VIRTIO_BLK_F_RO) != 0
    }
}

/// Zero `length` bytes at `offset` in `image`, which the caller holds under its **write** lock
/// (the `&mut`).
///
/// `FormatAccess::write_zeroes()` only needs `&self`, so this could share the lock with the rest
/// of a batch (see `worker::IO_PARALLELISM`) — but it must not. Zeroing part of a cluster whose
/// surrounding bytes read as zero is done by mapping the whole cluster to zero, and that decision
/// is taken from the L2 table, which does not show a write that is concurrently allocating that
/// same cluster (its claim is mapped in only once its data has landed). The two race, and the
/// write can be the one that loses: the guest is told its bytes are on disk, and the cluster
/// reads back as a hole. Excluding writes for the duration is what makes both land.
///
/// The whole range is zeroed under one hold, so a large `WRITE_ZEROES` stalls the rest of the
/// batch for as long as it takes. Accepted as-is because such requests are rare; should it ever
/// matter, the range can be split on cluster boundaries and zeroed under repeated short holds
/// without reopening the race, since each cluster's decision falls entirely inside one chunk.
pub(crate) fn write_zeroes_exclusive(
    image: &mut Image,
    offset: u64,
    length: u64,
) -> io::Result<()> {
    image.write_zeroes(offset, length)
}

impl VmmExitObserver for Block {
    /// Flush the write-back cache to the host image before the VMM terminates on a clean
    /// guest power-off. The VMM stops with `libc::_exit`, which skips `DiskProperties`'
    /// `Drop`, and the block device has no other clean-shutdown flush — so without this a
    /// power-off can leave imago's cached metadata/data unwritten and truncate the image (an
    /// L2 entry left pointing past EOF, which a later native read then rejects). A no-op for
    /// `Unsafe` caching, where guest flushes are advisory.
    ///
    /// Takes the write lock, like the dirty-control FLUSH it mirrors: this is the last flush
    /// before the process exits, so a write still in flight beside it is one nothing will write
    /// again. A power-off means the guest has stopped issuing I/O, so it waits on nothing. A
    /// failed disk (see [`image_failed`]) is left alone: not flushed, and its poisoned lock not
    /// unwrapped, as a panic here would skip the other devices' exit flushes and the exit itself.
    ///
    /// The guest is past learning that its last writes were lost: the VMM's exit code says it.
    fn on_vmm_exit(&mut self) -> bool {
        // A read-only disk has nothing to flush, and some filesystems refuse an fsync of it.
        if self.cache_type != CacheType::Writeback || self.is_read_only() {
            return true;
        }
        let disk = match self.disk_image.write() {
            Ok(disk) if !image_failed(&self.failed, &self.disk_image) => disk,
            _ => {
                error!("block: not flushing image on VMM exit: the disk failed");
                return false;
            }
        };
        flush_sync(&disk)
            .inspect_err(|e| error!("block: failed to flush image on VMM exit: {e}"))
            .is_ok()
    }
}

impl VirtioDevice for Block {
    fn device_type(&self) -> u32 {
        TYPE_BLOCK
    }

    fn device_name(&self) -> &str {
        "block"
    }

    fn queue_config(&self) -> &[QueueConfig] {
        &QUEUE_CONFIG
    }

    fn config_len(&self) -> Option<u32> {
        Some(size_of::<VirtioBlkConfig>() as u32)
    }

    fn avail_features(&self) -> u64 {
        self.avail_features
    }

    fn acked_features(&self) -> u64 {
        self.acked_features
    }

    fn set_acked_features(&mut self, acked_features: u64) {
        self.acked_features = acked_features;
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

    fn write_config(&mut self, _offset: u64, _data: &[u8]) {
        error!("Guest attempted to write config");
    }

    fn is_activated(&self) -> bool {
        self.device_state.is_activated()
    }

    fn activate(
        &mut self,
        mem: GuestMemoryMmap,
        interrupt: InterruptTransport,
        queues: Vec<DeviceQueue>,
    ) -> ActivateResult {
        if self.worker_thread.is_some() {
            panic!("virtio_blk: worker thread already exists");
        }

        let [blk_q]: [_; NUM_QUEUES] = queues.try_into().map_err(|_| {
            error!("Cannot perform activate. Expected {} queue(s)", NUM_QUEUES);
            ActivateError::BadActivate
        })?;

        let disk = match self.disk.take() {
            Some(d) => d,
            None => DiskProperties::new(
                Arc::clone(&self.disk_image),
                self.disk_image_id.clone(),
                self.cache_type,
                self.mmap.clone(),
                self.dirty.clone(),
                self.failed.clone(),
            )
            .map_err(|_| ActivateError::BadActivate)?,
        };

        let worker = BlockWorker::new(
            blk_q,
            interrupt.clone(),
            mem.clone(),
            disk,
            self.worker_stopfd.try_clone().unwrap(),
        );
        // Off before the worker takes the guest's first request.
        #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
        if let Some(handover) = &self.bios_handover
            && !handover.swap(true, Ordering::AcqRel)
        {
            info!(
                "virtio_blk {}: the guest's driver took the disk, paravirtual BIOS off",
                self.id
            );
        }

        self.worker_thread = Some(worker.run());

        self.device_state = DeviceState::Activated(mem, interrupt);
        Ok(())
    }

    fn reset(&mut self) -> bool {
        if let Some(worker) = self.worker_thread.take() {
            let _ = self.worker_stopfd.write(1);
            if let Err(e) = worker.join() {
                error!("error waiting for worker thread: {e:?}");
            }
        }
        self.device_state = DeviceState::Inactive;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio::descriptor_utils::{DescriptorType, Writer, create_descriptor_chain};
    use crate::virtio::file_traits::FileReadWriteAtVolatile;
    use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend};

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("blk-mmap-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A temp dir removed when dropped, so that a failed assertion leaves nothing behind.
    struct TempDir(PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A writable qcow2 disk of `size` bytes under its own temp dir, over a raw image holding
    /// `backing` if given: `(dir, image)`, the dir removed when dropped. The race tests below
    /// each drive their own concurrent workload through one of these; `size` is the bytes that
    /// workload addresses.
    fn race_image(tag: &str, size: u64, backing: Option<&[u8]>) -> (TempDir, SharedImage) {
        use imago::FormatCreateBuilder;

        let dir = TempDir(temp_dir(tag));
        let path = dir.0.join("img.qcow2");
        let open_file =
            || ImagoFile::open(StorageOpenOptions::new().write(true).filename(&path)).unwrap();
        std::fs::File::create(&path).unwrap();
        let mut builder = BoxedQcow2::create_builder(Box::new(open_file())).size(size);
        if let Some(bytes) = backing {
            std::fs::write(dir.0.join("base.raw"), bytes).unwrap();
            builder = builder.backing("base.raw".into(), "raw".into());
        }
        builder.create().unwrap();
        let image = Arc::new(RwLock::new(FormatAccess::new(
            open_qcow2_chain(Box::new(open_file()), true, ChunkDirs::default()).unwrap(),
        )));
        (dir, image)
    }

    /// A read-only raw [`DiskProperties`] backed by `path`, with the mmap read path enabled —
    /// the same wiring `Block::new` produces for a read-only raw image.
    #[cfg(unix)]
    fn mmap_disk(path: &std::path::Path) -> DiskProperties {
        let p = path.to_str().unwrap().to_string();
        let ifile = ImagoFile::open(StorageOpenOptions::new().filename(p.clone())).unwrap();
        let raw = Raw::<Box<dyn DynStorage>>::open_image(Box::new(ifile), false).unwrap();
        let fa = FormatAccess::new(raw);
        DiskProperties::new(
            Arc::new(RwLock::new(fa)),
            vec![0u8; VIRTIO_BLK_ID_BYTES as usize],
            CacheType::Unsafe,
            Some(Arc::new(DiskMmap::open(&p).unwrap())),
            None,
            Default::default(),
        )
        .unwrap()
    }

    /// `DiskMmap::as_slice` exposes exactly the file's bytes.
    #[cfg(unix)]
    #[test]
    fn diskmmap_maps_file_contents() {
        let dir = temp_dir("unit");
        let path = dir.join("disk");
        let bytes: Vec<u8> = (0..512u32).map(|i| i as u8).collect();
        std::fs::write(&path, &bytes).unwrap();

        let m = DiskMmap::open(path.to_str().unwrap()).unwrap();
        assert_eq!(m.as_slice(), &bytes[..]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Serving a guest read from the mmap must fill exactly `count` bytes with the disk's
    /// contents and leave the rest of the descriptor untouched — the same contract the
    /// buffered `pread` path honors (see `write_from_at_must_not_overread_past_count`).
    #[cfg(unix)]
    #[test]
    fn mmap_read_serves_disk_bytes_and_respects_count() {
        use DescriptorType::*;

        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let buf_addr = GuestAddress(0x1000);
        let chain =
            create_descriptor_chain(&mem, GuestAddress(0), buf_addr, vec![(Writable, 100)], 0)
                .unwrap();
        // 0xAA marks bytes past the requested count that must stay untouched.
        mem.write_slice(&[0xAAu8; 100], buf_addr).unwrap();

        let dir = temp_dir("read");
        let path = dir.join("disk");
        std::fs::write(&path, vec![0xBBu8; 512]).unwrap();
        let disk = mmap_disk(&path);
        assert!(disk.mmap.is_some(), "mmap read path must be enabled");

        let mut writer = Writer::new(&mem, chain).unwrap();
        let n = writer
            .write_from_at(&disk, 50, 0)
            .expect("write_from_at failed");

        let mut got = [0u8; 100];
        mem.read_slice(&mut got, buf_addr).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(n, 50, "must report exactly count=50 bytes read");
        assert!(
            got[..50].iter().all(|&b| b == 0xBB),
            "first 50 bytes must come from the mmap'd disk"
        );
        assert!(
            got[50..].iter().all(|&b| b == 0xAA),
            "bytes past count=50 must be untouched: {:?}",
            &got[50..]
        );
    }

    /// A request that would read past the end of the mapping is rejected rather than
    /// faulting on out-of-bounds memory.
    #[cfg(unix)]
    #[test]
    fn mmap_read_past_end_errors() {
        let dir = temp_dir("eof");
        let path = dir.join("disk");
        std::fs::write(&path, vec![0xBBu8; 512]).unwrap();
        let disk = mmap_disk(&path);

        let mem: GuestMemoryMmap =
            GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let slice = mem.get_slice(GuestAddress(0x1000), 512).unwrap();
        // Offset 256 + 512 bytes runs 256 past the 512-byte image.
        let err = disk.read_vectored_at_volatile(&[slice], 256).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A read spanning several descriptors must copy sequential file bytes into each in
    /// order — exercises the per-slice `off` advance in the mmap branch.
    #[cfg(unix)]
    #[test]
    fn mmap_read_spans_multiple_descriptors() {
        use DescriptorType::*;

        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let buf_addr = GuestAddress(0x1000);
        // Three contiguous writable descriptors (no gaps), total 128 bytes.
        let chain = create_descriptor_chain(
            &mem,
            GuestAddress(0),
            buf_addr,
            vec![(Writable, 16), (Writable, 32), (Writable, 80)],
            0,
        )
        .unwrap();

        let dir = temp_dir("multi");
        let path = dir.join("disk");
        // A distinct byte per offset so any misordering or gap between slices is caught.
        let bytes: Vec<u8> = (0..512u32).map(|i| i as u8).collect();
        std::fs::write(&path, &bytes).unwrap();
        let disk = mmap_disk(&path);

        let want = 16 + 32 + 80;
        let mut writer = Writer::new(&mem, chain).unwrap();
        // Start at a non-zero, non-aligned file offset.
        let n = writer.write_from_at(&disk, want, 4).unwrap();

        let mut got = vec![0u8; want];
        mem.read_slice(&mut got, buf_addr).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(n, want);
        assert_eq!(got.as_slice(), &bytes[4..4 + want]);
    }

    /// The block worker's whole parallelization scheme (see `worker::IO_PARALLELISM`) rests on
    /// `readv`/`writev` needing only a shared `RwLock` read lock — concurrent requests against
    /// the same image must neither deadlock nor step on each other's data. Drives real
    /// concurrent I/O against a real file-backed image (bypassing the virtio ring entirely) and
    /// checks every thread reads back exactly what it wrote, at a distinct, non-overlapping
    /// offset.
    #[test]
    fn concurrent_readv_writev_do_not_corrupt_or_deadlock() {
        use imago::io_buffers::{IoVector, IoVectorMut};
        use std::io::{IoSlice, IoSliceMut};

        const THREADS: u64 = 8;
        const SLICE: u64 = 4096;

        let dir = temp_dir("concurrent");
        let path = dir.join("disk");
        std::fs::write(&path, vec![0u8; (THREADS * SLICE) as usize]).unwrap();

        let p = path.to_str().unwrap().to_string();
        let ifile =
            ImagoFile::open(StorageOpenOptions::new().write(true).filename(p.clone())).unwrap();
        let raw = Raw::<Box<dyn DynStorage>>::open_image(Box::new(ifile), true).unwrap();
        let fa = Arc::new(RwLock::new(FormatAccess::new(raw)));

        std::thread::scope(|scope| {
            for t in 0..THREADS {
                let fa = Arc::clone(&fa);
                scope.spawn(move || {
                    let offset = t * SLICE;
                    let pattern = t as u8 + 1;
                    let write_buf = vec![pattern; SLICE as usize];
                    fa.read()
                        .unwrap()
                        .writev(IoVector::from(vec![IoSlice::new(&write_buf)]), offset)
                        .unwrap();

                    let mut read_buf = vec![0u8; SLICE as usize];
                    fa.read()
                        .unwrap()
                        .readv(
                            IoVectorMut::from(vec![IoSliceMut::new(&mut read_buf)]),
                            offset,
                        )
                        .unwrap();
                    assert_eq!(
                        read_buf, write_buf,
                        "thread {t} must read back exactly what it wrote at offset {offset}"
                    );
                });
            }
        });

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An empty qcow2 overlay of `size` bytes over `backing`, its format recorded as `fmt` —
    /// the same header shape vk-driver's `qcow2::create_overlay` writes for a build stage.
    fn make_overlay(path: &std::path::Path, size: u64, backing: &std::path::Path, fmt: &str) {
        use imago::FormatCreateBuilder;

        std::fs::File::create(path).unwrap();
        let file = ImagoFile::open(StorageOpenOptions::new().write(true).filename(path)).unwrap();
        BoxedQcow2::create_builder(Box::new(file))
            .size(size)
            .backing(backing.to_str().unwrap().to_string(), fmt.to_string())
            .create()
            .unwrap();
    }

    /// Read `len` bytes at offset 0 of `image`, resolving its backing chain the way `Block::new`
    /// does. `writable` is passed straight through so a read-only chain can be asserted to need
    /// no write access, which is what production does for a `COPY --from` source.
    fn read_chain(image: &std::path::Path, len: usize, writable: bool) -> Vec<u8> {
        let file =
            ImagoFile::open(StorageOpenOptions::new().write(writable).filename(image)).unwrap();
        let chain = open_qcow2_chain(Box::new(file), writable, ChunkDirs::default()).unwrap();
        read_image(&FormatAccess::new(chain), len)
    }

    /// Read `len` bytes at offset 0 of `fa`.
    fn read_image(fa: &FormatAccess<Box<dyn DynStorage>>, len: usize) -> Vec<u8> {
        use imago::io_buffers::IoVectorMut;
        use std::io::IoSliceMut;

        let mut got = vec![0u8; len];
        fa.readv(IoVectorMut::from(vec![IoSliceMut::new(&mut got)]), 0)
            .unwrap();
        got
    }

    /// A 64 KiB cluster of repeated text, compressed as raw deflate by zlib.
    const DEFLATED: &[u8] =
        b"\xed\xc9\xc1\x0d\x80\x20\x10\x00\xb0\x55\x98\xc0\x9d\x0c\x5e\x0c\x89\x04\xc3\xc9\
          \xfe\x7e\xdc\xc2\xf6\xdb\xd6\xf7\x73\x94\x3a\xfa\x3d\x23\x33\x8e\x52\xaf\x95\x4f\
          \xcc\xed\xd3\xbc\xf7\xde\x7b\xef\xbd\xf7\xde\x7b\xef\xbd\xf7\xde\x7b\xef\xbd\xf7\
          \xde\x7b\xef\xbd\xf7\xde\x7b\xef\xbd\xf7\xde\x7b\xef\xbd\xf7\xde\x7b\xef\xbd\xf7\
          \xde\x7b\xef\xbd\xf7\xde\x7b\xef\xbd\xf7\xde\x7b\xef\xbd\xf7\xde\x7b\xef\xbd\xf7\
          \xde\x7b\xef\xbd\xf7\xde\x7b\xef\xbd\xf7\xde\x7b\xef\xbd\xf7\xde\x7b\xef\xbd\xf7\
          \xde\x7b\xef\xbd\xf7\xde\x7b\xef\xbd\xf7\xde\x7b\xef\xbd\xf7\xde\x7b\xef\xbd\xf7\
          \xde\x7b\xef\xbd\xf7\xde\x7b\xef\xbd\xf7\xde\x7b\xef\xbd\xf7\xde\x7b\xef\xbd\xf7\
          \xde\x7b\xef\xbd\xf7\xde\x7b\xef\xbd\xf7\xde\x7b\xef\xbd\xf7\xde\x7b\xef\xbd\xf7\
          \xde\x7b\xef\xbd\xf7\xde\x7b\xef\xbd\xf7\xde\x7b\xef\xbd\xf7\xde\x7b\xef\xbd\xf7\
          \xde\xff\xe2\x5f";

    /// A qcow2 image of one 64 KiB guest cluster, stored as `deflated` in one sector whose other
    /// bytes are 0xaa. The L2 entry covers the whole sector.
    fn compressed_qcow2(deflated: &[u8]) -> Vec<u8> {
        const CLUSTER: usize = 64 * 1024;
        assert!(deflated.len() < 512);
        let mut image = vec![0u8; 4 * CLUSTER + 512];
        let entry = |flag: u32, at: usize| ((1u64 << flag) | at as u64).to_be_bytes();
        let mut put = |at: usize, bytes: &[u8]| image[at..at + bytes.len()].copy_from_slice(bytes);
        put(0, b"QFI\xfb");
        put(4, &3u32.to_be_bytes()); // version
        put(20, &16u32.to_be_bytes()); // cluster_bits
        put(24, &(CLUSTER as u64).to_be_bytes()); // virtual size
        put(36, &1u32.to_be_bytes()); // l1_size
        put(40, &(2 * CLUSTER as u64).to_be_bytes()); // l1_table_offset
        put(48, &(CLUSTER as u64).to_be_bytes()); // refcount_table_offset, a table left empty
        put(56, &1u32.to_be_bytes()); // refcount_table_clusters
        put(96, &4u32.to_be_bytes()); // refcount_order
        put(100, &104u32.to_be_bytes()); // header_length
        put(2 * CLUSTER, &entry(63, 3 * CLUSTER)); // L1: the L2 table is allocated
        put(3 * CLUSTER, &entry(62, 4 * CLUSTER)); // L2: one compressed sector
        put(4 * CLUSTER, &[0xaa; 512]);
        put(4 * CLUSTER, deflated);
        image
    }

    /// A compressed cluster reads back whole despite the bytes after the compressed data. The read
    /// fails when only the first ten compressed bytes are left.
    #[test]
    fn a_compressed_cluster_is_read_or_refused() {
        use imago::io_buffers::IoVectorMut;
        use std::io::IoSliceMut;

        let dir = vk_testtmp::Scratch::dir("compressed");
        let image = dir.join("image.qcow2");
        std::fs::write(&image, compressed_qcow2(DEFLATED)).unwrap();
        let want = b"imago compressed cluster........".repeat(2048);
        assert!(read_chain(&image, want.len(), false) == want);

        let mut cut = DEFLATED[..10].to_vec();
        cut.resize(DEFLATED.len(), 0);
        std::fs::write(&image, compressed_qcow2(&cut)).unwrap();
        let file = ImagoFile::open(StorageOpenOptions::new().filename(&image)).unwrap();
        let chain = open_qcow2_chain(Box::new(file), false, ChunkDirs::default()).unwrap();
        let mut got = vec![0u8; want.len()];
        FormatAccess::new(chain)
            .readv(IoVectorMut::from(vec![IoSliceMut::new(&mut got)]), 0)
            .unwrap_err();
    }

    /// A cached build-stage image restored as a `.vk_ro_img` manifest sits at the BOTTOM of a
    /// backing chain — a stage that forks it is a qcow2 over the restored stage's own qcow2 over
    /// the manifest — so resolving the manifest only when it is the top image's direct backing
    /// file leaves every deeper level to imago, which opens it as a plain raw file: the guest
    /// then reads the manifest's own bytes (and zeroes past them) instead of the image, which
    /// looks like wholesale corruption rather than an error. Every depth must read back the
    /// chunks' actual bytes, including the zero gap between two non-contiguous chunks.
    #[test]
    fn a_vk_ro_img_backing_resolves_at_every_depth_of_the_chain() {
        use super::super::lazy_chunk_storage::test_support::{
            CODEC_RAW, CODEC_ZSTD, Fixture, LAYOUT_FLAT, blob_name, fake_digest, write_manifest,
        };

        const CHUNK: usize = 64 * 1024;
        let fx = Fixture::new("backing-chain");

        // Two chunks at offsets 0 and 128 KiB of a 192 KiB image, stored the way a
        // remote-registry restore lays its cache out (flat layout, digest-hex filenames): one
        // zstd-compressed, one raw. The 64 KiB hole between them must read as zero.
        let chunk_a: Vec<u8> = (0..CHUNK).map(|i| (i % 251) as u8).collect();
        let chunk_c: Vec<u8> = (0..CHUNK).map(|i| ((i * 7 + 3) % 251) as u8).collect();
        let (digest_a, digest_c) = (fake_digest(1), fake_digest(2));
        std::fs::write(
            fx.dir.join(blob_name(&digest_a)),
            zstd::encode_all(&chunk_a[..], 3).unwrap(),
        )
        .unwrap();
        std::fs::write(fx.dir.join(blob_name(&digest_c)), &chunk_c).unwrap();

        let mut want = chunk_a.clone();
        want.extend_from_slice(&vec![0u8; CHUNK]);
        want.extend_from_slice(&chunk_c);
        let size = want.len() as u64;

        let manifest = fx.dir.join("cached.vk_ro_img");
        write_manifest(
            &manifest,
            size,
            LAYOUT_FLAT,
            &fx.dir,
            &[
                (0, CHUNK as u32, CODEC_ZSTD, digest_a),
                (2 * CHUNK as u64, CHUNK as u32, CODEC_RAW, digest_c),
            ],
        );

        // `restored` is the cached stage as vk-driver attaches it; each further overlay is a
        // stage forked from the one below, so the manifest sinks one level deeper each time.
        let restored = fx.dir.join("restored.qcow2");
        let forked = fx.dir.join("forked.qcow2");
        let deep = fx.dir.join("deep.qcow2");
        make_overlay(&restored, size, &manifest, "raw");
        make_overlay(&forked, size, &restored, "qcow2");
        make_overlay(&deep, size, &forked, "qcow2");

        for (depth, image) in [(1, &restored), (2, &forked), (3, &deep)] {
            assert_eq!(
                read_chain(image, want.len(), false),
                want,
                "a .vk_ro_img {depth} level(s) down the backing chain must read as its chunks"
            );
        }
    }

    /// Disks on views of two cache directories, each directory since replaced by one
    /// holding other bytes of the same length under the same names: with the directories the
    /// views were made over handed over, each device reads its own, at any depth.
    #[test]
    fn a_chain_reads_the_chunk_directories_handed_over() {
        use super::super::lazy_chunk_storage::test_support::{
            CODEC_RAW, Fixture, LAYOUT_STORE_ROOT, blob_name, fake_digest, write_manifest,
        };

        const CHUNK: usize = 64 * 1024;
        let fx = Fixture::new("handed-over");
        let digest = fake_digest(1);
        let fill = |cache: &std::path::Path, byte: u8| {
            let pool = cache.join("blobs/sha256");
            std::fs::create_dir_all(&pool).unwrap();
            std::fs::write(pool.join(blob_name(&digest)), vec![byte; CHUNK]).unwrap();
        };
        let mut dirs = ChunkDirs::default();
        let mut images = Vec::new();
        for byte in [1u8, 2] {
            let cache = fx.dir.join(format!("cache-{byte}"));
            fill(&cache, byte);
            let view = fx.dir.join(format!("view-{byte}.vk_ro_img"));
            let chunk = (0, CHUNK as u32, CODEC_RAW, digest);
            write_manifest(&view, CHUNK as u64, LAYOUT_STORE_ROOT, &cache, &[chunk]);
            dirs.insert(&view, Arc::new(vk_fs::Dir::open(&cache).unwrap()));
            let lower = fx.dir.join(format!("lower-{byte}.qcow2"));
            let upper = fx.dir.join(format!("upper-{byte}.qcow2"));
            make_overlay(&lower, CHUNK as u64, &view, "raw");
            make_overlay(&upper, CHUNK as u64, &lower, "qcow2");
            std::fs::rename(&cache, fx.dir.join(format!("away-{byte}"))).unwrap();
            fill(&cache, 9);
            images.push((upper, DiskFormat::Qcow2, byte));
            images.push((view, DiskFormat::VkLazyChunks, byte));
        }
        for (image, format, byte) in &images {
            let read = |dirs: &ChunkDirs| {
                let block = Block::new(
                    "handed-over".into(),
                    None,
                    CacheType::Writeback,
                    image.to_str().unwrap().into(),
                    *format,
                    true,
                    false,
                    SyncMode::None,
                    None,
                    dirs.clone(),
                )
                .unwrap();
                read_image(&block.disk_image.read().unwrap(), CHUNK)
            };
            assert!(read(&dirs) == vec![*byte; CHUNK]);
            assert!(read(&ChunkDirs::default()) == vec![9; CHUNK]);
        }
    }

    /// A cluster the guest writes into an overlay must win over the manifest underneath it —
    /// the gate must not shadow the qcow2 layer it sits below. Written over a chunk and over
    /// the manifest's zero gap, since those take different paths through the reader.
    #[test]
    fn an_overlay_write_takes_precedence_over_the_manifest_beneath_it() {
        use super::super::lazy_chunk_storage::test_support::{
            CODEC_RAW, Fixture, LAYOUT_FLAT, blob_name, fake_digest, write_manifest,
        };
        use imago::io_buffers::IoVector;
        use std::io::IoSlice;

        const CHUNK: usize = 64 * 1024;
        let fx = Fixture::new("overlay-precedence");

        let chunk_a: Vec<u8> = (0..CHUNK).map(|i| (i % 251) as u8).collect();
        let digest_a = fake_digest(1);
        std::fs::write(fx.dir.join(blob_name(&digest_a)), &chunk_a).unwrap();

        // 128 KiB: one raw chunk at 0, a zero gap at 64 KiB.
        let size = 2 * CHUNK as u64;
        let manifest = fx.dir.join("cached.vk_ro_img");
        write_manifest(
            &manifest,
            size,
            LAYOUT_FLAT,
            &fx.dir,
            &[(0, CHUNK as u32, CODEC_RAW, digest_a)],
        );
        let overlay = fx.dir.join("stage.qcow2");
        make_overlay(&overlay, size, &manifest, "raw");

        let written = vec![0x5au8; CHUNK];
        {
            let file =
                ImagoFile::open(StorageOpenOptions::new().write(true).filename(&overlay)).unwrap();
            let fa = FormatAccess::new(
                open_qcow2_chain(Box::new(file), true, ChunkDirs::default()).unwrap(),
            );
            // Over the chunk, then over the gap.
            fa.writev(IoVector::from(vec![IoSlice::new(&written)]), 0)
                .unwrap();
            fa.writev(IoVector::from(vec![IoSlice::new(&written)]), CHUNK as u64)
                .unwrap();
            fa.flush().unwrap();
        }

        let mut want = written.clone();
        want.extend_from_slice(&written);
        assert_eq!(
            read_chain(&overlay, want.len(), false),
            want,
            "the overlay's own clusters must shadow both a manifest chunk and its zero gap"
        );
    }

    /// The gate also handles every *ordinary* qcow2 disk in the product — a stage overlay over a
    /// raw `.ext4` base, a `COPY --from` source, `vk run --disk` — since it replaced the
    /// backing-resolution path for all of them. A backing file without the `.vk_ro_img`
    /// extension must still be read as a plain raw file, and must NOT be promoted to a
    /// manifest even when its bytes are a valid one: the extension (host-chosen, never
    /// guest-written) is the only thing that selects the lazy reader, which is what keeps a
    /// guest-writable image from naming an arbitrary host directory as its chunk cache.
    #[test]
    fn a_backing_file_without_the_extension_is_read_as_a_plain_raw_file() {
        use super::super::lazy_chunk_storage::test_support::{
            CODEC_RAW, Fixture, LAYOUT_FLAT, blob_name, fake_digest, write_manifest,
        };

        const CHUNK: usize = 64 * 1024;
        let fx = Fixture::new("plain-backing");

        // A plain raw base, the common case: read back through the gate unchanged.
        let base_bytes: Vec<u8> = (0..CHUNK).map(|i| ((i * 11 + 5) % 251) as u8).collect();
        let base = fx.dir.join("base.ext4");
        std::fs::write(&base, &base_bytes).unwrap();
        let plain = fx.dir.join("plain.qcow2");
        make_overlay(&plain, CHUNK as u64, &base, "raw");
        assert_eq!(
            read_chain(&plain, base_bytes.len(), false),
            base_bytes,
            "a raw backing file must read as its own bytes through the gate"
        );

        // The negative case: identical manifest bytes under a name lacking the extension must
        // be served verbatim, not decoded into the chunks they describe.
        let chunk = vec![0x77u8; CHUNK];
        let digest = fake_digest(1);
        std::fs::write(fx.dir.join(blob_name(&digest)), &chunk).unwrap();
        let disguised = fx.dir.join("disguised.img");
        write_manifest(
            &disguised,
            CHUNK as u64,
            LAYOUT_FLAT,
            &fx.dir,
            &[(0, CHUNK as u32, CODEC_RAW, digest)],
        );
        let raw_bytes = std::fs::read(&disguised).unwrap();
        let over_disguised = fx.dir.join("over-disguised.qcow2");
        make_overlay(&over_disguised, raw_bytes.len() as u64, &disguised, "raw");
        assert_eq!(
            read_chain(&over_disguised, raw_bytes.len(), false),
            raw_bytes,
            "manifest bytes under a non-.vk_ro_img name must not be promoted to a lazy manifest"
        );
    }

    /// Guest writes that fall in the same 64 KiB qcow2 cluster can be dispatched to different
    /// worker threads (see `worker::IO_PARALLELISM`), which makes them allocate that cluster
    /// concurrently. A freshly allocated cluster is mapped into the L2 table only once the
    /// write into it has succeeded, so neither writer sees the other's allocation: both
    /// allocate a host cluster of their own, and whichever commits last wins — the loser's
    /// bytes are dropped, leaving a hole inside a region the guest wrote whole. Every byte
    /// written must read back.
    #[test]
    fn concurrent_writes_into_one_qcow2_cluster_all_land() {
        use imago::io_buffers::{IoVector, IoVectorMut};
        use std::io::{IoSlice, IoSliceMut};

        const CLUSTER: u64 = 64 * 1024;
        const SLICE: u64 = 4096;
        const THREADS: u64 = CLUSTER / SLICE;
        // Several clusters, each written by a fresh concurrent burst: one round can get lucky.
        const CLUSTERS: u64 = 8;

        let (_dir, fa) = race_image("qcow2-cluster-race", CLUSTER * CLUSTERS, None);
        let pattern = |c: u64, t: u64| ((c * THREADS + t) % 251 + 1) as u8;

        for c in 0..CLUSTERS {
            std::thread::scope(|scope| {
                for t in 0..THREADS {
                    let fa = Arc::clone(&fa);
                    scope.spawn(move || {
                        let buf = vec![pattern(c, t); SLICE as usize];
                        fa.read()
                            .unwrap()
                            .writev(
                                IoVector::from(vec![IoSlice::new(&buf)]),
                                c * CLUSTER + t * SLICE,
                            )
                            .unwrap();
                    });
                }
            });
        }
        fa.read().unwrap().flush().unwrap();

        for c in 0..CLUSTERS {
            for t in 0..THREADS {
                let mut got = vec![0u8; SLICE as usize];
                fa.read()
                    .unwrap()
                    .readv(
                        IoVectorMut::from(vec![IoSliceMut::new(&mut got)]),
                        c * CLUSTER + t * SLICE,
                    )
                    .unwrap();
                assert_eq!(
                    got,
                    vec![pattern(c, t); SLICE as usize],
                    "cluster {c}, slice {t} did not survive its concurrent neighbours"
                );
            }
        }
    }

    /// The same race over an overlay whose backing image holds data, as a bundle's disk is: each
    /// first write into a cluster copies the backing's other bytes in (copy-on-write). BitLocker
    /// encrypting a volume rewrites every used sector in place this way, many to a cluster at
    /// once. Every slice written must read back, and every slice left unwritten must keep the
    /// backing's bytes.
    #[test]
    fn concurrent_writes_into_one_backed_qcow2_cluster_all_land() {
        use imago::io_buffers::{IoVector, IoVectorMut};
        use std::io::{IoSlice, IoSliceMut};

        const CLUSTER: u64 = 64 * 1024;
        const SLICE: u64 = 4096;
        const THREADS: u64 = CLUSTER / SLICE;
        const CLUSTERS: u64 = 32;
        const BACKING: u8 = 0xee;

        let backing = vec![BACKING; (CLUSTER * CLUSTERS) as usize];
        let (_dir, fa) = race_image(
            "qcow2-backed-cluster-race",
            CLUSTER * CLUSTERS,
            Some(&backing),
        );
        let pattern = |c: u64, t: u64| ((c * THREADS + t) % 251 + 1) as u8;

        // Every other slice, so the copy-on-write has backing bytes to carry between them.
        for c in 0..CLUSTERS {
            std::thread::scope(|scope| {
                for t in (0..THREADS).step_by(2) {
                    let fa = Arc::clone(&fa);
                    scope.spawn(move || {
                        let buf = vec![pattern(c, t); SLICE as usize];
                        fa.read()
                            .unwrap()
                            .writev(
                                IoVector::from(vec![IoSlice::new(&buf)]),
                                c * CLUSTER + t * SLICE,
                            )
                            .unwrap();
                    });
                }
            });
        }
        fa.read().unwrap().flush().unwrap();

        for c in 0..CLUSTERS {
            for t in 0..THREADS {
                let mut got = vec![0u8; SLICE as usize];
                fa.read()
                    .unwrap()
                    .readv(
                        IoVectorMut::from(vec![IoSliceMut::new(&mut got)]),
                        c * CLUSTER + t * SLICE,
                    )
                    .unwrap();
                let want = if t % 2 == 0 { pattern(c, t) } else { BACKING };
                assert_eq!(
                    got,
                    vec![want; SLICE as usize],
                    "cluster {c}, slice {t} did not survive its concurrent neighbours"
                );
            }
        }
    }

    /// Write-zeroes and a write can land in the same 64 KiB cluster in one batch (see
    /// `worker::IO_PARALLELISM`), and zeroing part of a cluster whose surroundings read as zero
    /// is done by mapping the whole cluster to zero — which erases a write that allocated that
    /// cluster concurrently. Driving both the way the worker does (`write_zeroes_exclusive` for
    /// the zeroes, a shared lock for the write) must leave both standing.
    #[test]
    fn write_zeroes_beside_a_concurrent_write_in_one_cluster() {
        use imago::io_buffers::{IoVector, IoVectorMut};
        use std::io::{IoSlice, IoSliceMut};

        const CLUSTER: u64 = 64 * 1024;
        const ZEROED: u64 = 4096;
        // Many clusters, each raced separately: a single round loses the race only sometimes, and
        // at 64 rounds a regression still slips through about half the time.
        const CLUSTERS: u64 = 1024;

        let (_dir, fa) = race_image("qcow2-zero-race", CLUSTER * CLUSTERS, None);

        for c in 0..CLUSTERS {
            std::thread::scope(|scope| {
                // The write: the cluster's second half, under a shared lock, as `writev` runs.
                let writer = Arc::clone(&fa);
                scope.spawn(move || {
                    let buf = vec![0xC5u8; (CLUSTER / 2) as usize];
                    writer
                        .read()
                        .unwrap()
                        .writev(
                            IoVector::from(vec![IoSlice::new(&buf)]),
                            c * CLUSTER + CLUSTER / 2,
                        )
                        .unwrap();
                });
                // The zeroes: the cluster's first slice, through the worker's own entry point.
                let zeroer = Arc::clone(&fa);
                scope.spawn(move || {
                    write_zeroes_exclusive(&mut zeroer.write().unwrap(), c * CLUSTER, ZEROED)
                        .unwrap();
                });
            });
        }
        fa.read().unwrap().flush().unwrap();

        for c in 0..CLUSTERS {
            let mut got = vec![0u8; CLUSTER as usize];
            fa.read()
                .unwrap()
                .readv(
                    IoVectorMut::from(vec![IoSliceMut::new(&mut got)]),
                    c * CLUSTER,
                )
                .unwrap();
            assert_eq!(
                &got[(CLUSTER / 2) as usize..],
                vec![0xC5u8; (CLUSTER / 2) as usize],
                "cluster {c}: the write did not survive the write-zeroes beside it"
            );
            // Wider than `ZEROED` on purpose: the rest of the half was never written, so it
            // must read back zero too — and a lost claim would show up there as well.
            assert_eq!(
                &got[..(CLUSTER / 2) as usize],
                vec![0u8; (CLUSTER / 2) as usize],
                "cluster {c}: the write-zeroes did not survive the write beside it"
            );
        }
    }

    /// The same race one cluster over: a multi-cluster write extends its host allocation as a
    /// contiguous run, so for every cluster after the first it demands one specific host cluster.
    /// A claim already in flight for that guest cluster necessarily sits elsewhere, and the run
    /// must break there rather than claim a second cluster for it — claiming one would supersede
    /// the claim in flight, which is exactly the loss the registry exists to prevent. The two
    /// writes here are byte-disjoint but cluster-overlapping, so both must survive.
    #[test]
    fn a_write_extending_its_run_never_supersedes_a_claim_in_flight() {
        use imago::io_buffers::{IoVector, IoVectorMut};
        use std::io::{IoSlice, IoSliceMut};

        const CLUSTER: u64 = 64 * 1024;
        const TAIL: u64 = 4096;
        // Several rounds, each on its own pair of clusters: one round can get lucky.
        const ROUNDS: u64 = 64;

        let (_dir, fa) = race_image("qcow2-run-vs-claim", CLUSTER * 2 * ROUNDS, None);

        for round in 0..ROUNDS {
            // `head` is written in full plus the leading bytes of `tail`'s cluster (so its
            // allocation runs across the boundary); the other write takes `tail`'s last bytes.
            let head = round * 2 * CLUSTER;
            let tail = head + 2 * CLUSTER - TAIL;
            let (head_byte, tail_byte) = ((round % 251 + 1) as u8, (round % 241 + 5) as u8);

            std::thread::scope(|scope| {
                for (offset, len, byte) in [
                    (head, 2 * CLUSTER - TAIL, head_byte),
                    (tail, TAIL, tail_byte),
                ] {
                    let fa = Arc::clone(&fa);
                    scope.spawn(move || {
                        let buf = vec![byte; len as usize];
                        fa.read()
                            .unwrap()
                            .writev(IoVector::from(vec![IoSlice::new(&buf)]), offset)
                            .unwrap();
                    });
                }
            });

            let mut got = vec![0u8; TAIL as usize];
            fa.read()
                .unwrap()
                .readv(IoVectorMut::from(vec![IoSliceMut::new(&mut got)]), tail)
                .unwrap();
            assert_eq!(
                got,
                vec![tail_byte; TAIL as usize],
                "round {round}: the tail write was superseded by its neighbour's run"
            );

            let mut got = vec![0u8; TAIL as usize];
            let head_end = head + 2 * CLUSTER - 2 * TAIL;
            fa.read()
                .unwrap()
                .readv(IoVectorMut::from(vec![IoSliceMut::new(&mut got)]), head_end)
                .unwrap();
            assert_eq!(
                got,
                vec![head_byte; TAIL as usize],
                "round {round}: the head write lost its last cluster"
            );
        }
    }

    /// The other half of the same locking scheme: `discard`, both forms of write-zeroes, the
    /// dirty-control DRAIN/FLUSH and the VMM-exit flush take the image's write lock (see
    /// `worker::IO_PARALLELISM`) precisely so they exclude a concurrent `writev`/`readv` (read
    /// lock) to the same region, rather than just avoiding a deadlock.
    /// Proves that exclusion directly and deterministically — no data race, no timing tolerance
    /// — by holding a write guard and checking `try_read()` is refused for as long as it's held,
    /// then immediately granted once it's dropped.
    #[test]
    fn write_lock_excludes_a_concurrent_read_lock() {
        let dir = temp_dir("lock-exclusion");
        let path = dir.join("disk");
        std::fs::write(&path, vec![0u8; 4096]).unwrap();

        let p = path.to_str().unwrap().to_string();
        let ifile = ImagoFile::open(StorageOpenOptions::new().write(true).filename(p)).unwrap();
        let raw = Raw::<Box<dyn DynStorage>>::open_image(Box::new(ifile), true).unwrap();
        let fa = RwLock::new(FormatAccess::new(raw));

        let write_guard = fa.write().unwrap();
        assert!(
            fa.try_read().is_err(),
            "a held write guard must refuse a concurrent read lock attempt"
        );
        drop(write_guard);
        assert!(
            fa.try_read().is_ok(),
            "a read lock must be grantable once the write guard is dropped"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    use utils::tempfile::TempFile;

    #[test]
    fn disk_image_id_prefers_supplied_block_id() {
        let backing = TempFile::new().expect("create backing file");
        backing
            .as_file()
            .set_len(SECTOR_SIZE)
            .expect("size backing file");

        let image_id = DiskProperties::build_disk_image_id(backing.as_file(), "workload-rootfs");

        assert_eq!(image_id.len(), VIRTIO_BLK_ID_BYTES as usize);
        assert_eq!(&image_id[..b"workload-rootfs".len()], b"workload-rootfs");
        assert!(
            image_id[b"workload-rootfs".len()..]
                .iter()
                .all(|byte| *byte == 0)
        );
    }

    #[test]
    fn disk_image_id_truncates_supplied_block_id_to_virtio_limit() {
        let backing = TempFile::new().expect("create backing file");
        backing
            .as_file()
            .set_len(SECTOR_SIZE)
            .expect("size backing file");
        let long_id = "volume-name-that-is-longer-than-virtio-limit";

        let image_id = DiskProperties::build_disk_image_id(backing.as_file(), long_id);

        assert_eq!(image_id.len(), VIRTIO_BLK_ID_BYTES as usize);
        assert_eq!(
            &image_id,
            &long_id.as_bytes()[..VIRTIO_BLK_ID_BYTES as usize]
        );
    }

    #[test]
    fn disk_image_id_accepts_empty_block_id() {
        let backing = TempFile::new().expect("create backing file");
        backing
            .as_file()
            .set_len(SECTOR_SIZE)
            .expect("size backing file");

        let image_id = DiskProperties::build_disk_image_id(backing.as_file(), "");

        assert_eq!(image_id.len(), VIRTIO_BLK_ID_BYTES as usize);
    }

    /// A request that panics holding the image fails the disk before the lock is released, a
    /// read lock included, which the panic does not poison.
    #[test]
    fn a_panic_holding_the_image_fails_the_disk() {
        let (_dir, image) = race_image("panic-guard", 1 << 16, None);
        let disk = DiskProperties::new(
            image,
            vec![0; VIRTIO_BLK_ID_BYTES as usize],
            CacheType::Unsafe,
            None,
            None,
            Default::default(),
        )
        .unwrap();
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _image = disk.image().unwrap();
            panic!("a request panicking");
        }))
        .unwrap_err();
        assert!(!disk.file.is_poisoned());
        assert!(disk.has_failed());
        assert!(disk.image().is_err() && disk.image_mut().is_err());
    }

    /// A disk failed by a panicking request stays failed across a guest reset, without
    /// panicking on re-activation, a poisoned image lock included: activation reuses the image
    /// the disk was opened with. The dirty-control listener refuses it, and neither the exit
    /// flush nor dropping the device flushes it.
    #[test]
    fn a_failed_disk_stays_failed_across_a_reset() {
        use super::super::worker::tests::{
            IOERR, PANIC_SECTOR, QUEUE_SIZE, probe_image, queue_request, setup, status, used,
            wait_used,
        };
        use crate::virtio::queue::tests::VirtQueue;
        use std::io::Read;
        use vm_memory::GuestAddress;

        let s = setup();
        let dir = TempDir(temp_dir("failed"));
        let socket = dir.0.join("dirty.sock");
        let mut block = Block::new(
            "failed".into(),
            None,
            CacheType::Writeback,
            s.path.to_str().unwrap().into(),
            DiskFormat::Raw,
            false,
            false,
            SyncMode::Full,
            Some(socket.to_str().unwrap().into()),
            ChunkDirs::default(),
        )
        .unwrap();
        let (image, probe) = probe_image(&s.path);
        block.disk = None;
        block.disk_image = image.clone();
        let vq = VirtQueue::new(GuestAddress(0), &s.mem, QUEUE_SIZE);
        let kick = Arc::new(EventFd::new(0).unwrap());
        let activate = |block: &mut Block| {
            vq.avail.idx.set(0);
            vq.used.idx.set(0);
            block
                .activate(
                    s.mem.clone(),
                    InterruptTransport::from_handler(s.irqs.clone()),
                    vec![DeviceQueue::new(vq.create_queue(), kick.clone())],
                )
                .unwrap();
        };

        activate(&mut block);
        queue_request(&s.mem, &vq, 0, VIRTIO_BLK_T_IN, PANIC_SECTOR, 512, 16);
        kick.write(1).unwrap();
        wait_used(&vq, 1);
        assert_eq!((used(&vq), status(&s.mem, 0)), (vec![(0, 1)], IOERR));
        let calls = probe.calls.load(std::sync::atomic::Ordering::SeqCst);

        // A flush answers an error, a drain the lost-write reply.
        let mut conn = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        conn.write_all(b"F").unwrap();
        let mut reply = Vec::new();
        conn.read_to_end(&mut reply).unwrap();
        assert_eq!(reply, [1]);
        let mut conn = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        conn.write_all(b"D").unwrap();
        reply.clear();
        conn.read_to_end(&mut reply).unwrap();
        assert_eq!(reply, LOST_WRITE_REPLY.to_le_bytes());

        // Reset, then re-activate twice: as failed, then with the image lock poisoned too.
        assert!(block.reset());
        activate(&mut block);
        assert!(block.reset());
        std::thread::spawn(move || {
            let _held = image.write().unwrap();
            panic!("poisoning the image lock");
        })
        .join()
        .unwrap_err();
        activate(&mut block);
        queue_request(&s.mem, &vq, 1, VIRTIO_BLK_T_IN, 0, 512, 16);
        kick.write(1).unwrap();
        wait_used(&vq, 1);
        assert_eq!((used(&vq), status(&s.mem, 1)), (vec![(3, 1)], IOERR));
        assert!(block.reset());
        assert_eq!(probe.calls.load(std::sync::atomic::Ordering::SeqCst), calls);

        assert!(!block.on_vmm_exit());
        drop(block);
        assert_eq!(probe.flushes.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// Runs `test` on an activated writeback disk over a [`probe_image`] (see
    /// [`super::super::worker::tests::ProbeStorage`]) with a dirty-control socket.
    /// `control(cmd)` sends that command over the socket and returns the whole reply.
    fn on_probed_dirty_disk(
        name: &str,
        test: impl FnOnce(
            &super::super::worker::tests::Setup,
            &crate::virtio::queue::tests::VirtQueue,
            &EventFd,
            &super::super::worker::tests::Probe,
            &dyn Fn(u8) -> Vec<u8>,
        ),
    ) {
        use super::super::worker::tests::{QUEUE_SIZE, probe_image, setup};
        use crate::virtio::queue::tests::VirtQueue;
        use std::io::Read;
        use vm_memory::GuestAddress;

        let s = setup();
        let dir = TempDir(temp_dir(name));
        let mut block = Block::new(
            name.into(),
            None,
            CacheType::Writeback,
            s.path.to_str().unwrap().into(),
            DiskFormat::Raw,
            false,
            false,
            SyncMode::Full,
            Some(dir.0.join("unprobed.sock").to_str().unwrap().into()),
            ChunkDirs::default(),
        )
        .unwrap();
        let (image, probe) = probe_image(&s.path);
        block.disk = None;
        block.disk_image = image.clone();
        // `Block::new`'s control thread flushes the image it opened; this one the probe's.
        let socket = dir.0.join("dirty.sock");
        Block::spawn_dirty_control(
            Block::bind_dirty_control(socket.to_str().unwrap()).unwrap(),
            image,
            block.dirty.clone().unwrap(),
            block.failed.clone(),
        );
        let vq = VirtQueue::new(GuestAddress(0), &s.mem, QUEUE_SIZE);
        let kick = Arc::new(EventFd::new(0).unwrap());
        block
            .activate(
                s.mem.clone(),
                InterruptTransport::from_handler(s.irqs.clone()),
                vec![DeviceQueue::new(vq.create_queue(), kick.clone())],
            )
            .unwrap();
        let control = |cmd: u8| {
            let mut conn = std::os::unix::net::UnixStream::connect(&socket).unwrap();
            conn.write_all(&[cmd]).unwrap();
            let mut reply = Vec::new();
            conn.read_to_end(&mut reply).unwrap();
            reply
        };
        test(&s, &vq, &kick, &probe, &control);
    }

    /// A drain reply carrying `written` and no discarded ranges.
    fn delta_of(written: &[(u64, u64)]) -> Vec<u8> {
        let mut delta = encode_dirty_reply(written);
        delta.extend_from_slice(&encode_dirty_reply(&[]));
        delta
    }

    /// A guest write the image fails (a full host filesystem) answers the guest an I/O error,
    /// and from then on every drain answers `LOST_WRITE_REPLY` instead of a delta that would
    /// leave the data out: the writes before it included.
    #[test]
    fn a_failed_write_fails_every_later_drain() {
        use super::super::worker::tests::{ENOSPC_SECTOR, IOERR, queue_request, status, wait_used};

        on_probed_dirty_disk("lost-write", |s, vq, kick, _, control| {
            queue_request(&s.mem, vq, 0, VIRTIO_BLK_T_OUT, 0, 512, 16);
            kick.write(1).unwrap();
            wait_used(vq, 1);
            assert_eq!(control(b'D'), delta_of(&[(0, DIRTY_CLUSTER)]));

            queue_request(&s.mem, vq, 1, VIRTIO_BLK_T_OUT, 8, 512, 16);
            queue_request(&s.mem, vq, 2, VIRTIO_BLK_T_OUT, ENOSPC_SECTOR, 512, 16);
            kick.write(1).unwrap();
            wait_used(vq, 3);
            assert_eq!((status(&s.mem, 1), status(&s.mem, 2)), (0, IOERR));
            for _ in 0..2 {
                assert_eq!(control(b'D'), LOST_WRITE_REPLY.to_le_bytes());
            }
        });
    }

    /// A write-zeroes, with or without unmap, or a flush the guest asked for that fails, and
    /// a DRAIN or FLUSH control command whose flush fails, each fail every later drain. A
    /// failed discard does not: the guest has freed those blocks.
    #[test]
    fn a_lost_write_is_marked_by_each_failing_request() {
        use super::super::worker::tests::{
            ENOSPC_SECTOR, IOERR, queue_range_request, queue_request, status, wait_used,
        };
        use std::sync::atomic::Ordering::SeqCst;

        for (what, unmap) in [
            ("write-zeroes", 0),
            ("unmap", VIRTIO_BLK_WRITE_ZEROES_FLAG_UNMAP),
        ] {
            on_probed_dirty_disk(what, |s, vq, kick, _, control| {
                queue_range_request(
                    &s.mem,
                    vq,
                    0,
                    VIRTIO_BLK_T_WRITE_ZEROES,
                    ENOSPC_SECTOR,
                    1,
                    unmap,
                );
                kick.write(1).unwrap();
                wait_used(vq, 1);
                assert_eq!(status(&s.mem, 0), IOERR, "{what}");
                assert_eq!(control(b'D'), LOST_WRITE_REPLY.to_le_bytes(), "{what}");
            });
        }

        on_probed_dirty_disk("guest-flush", |s, vq, kick, probe, control| {
            probe.fail_flushes.store(true, SeqCst);
            queue_request(&s.mem, vq, 0, VIRTIO_BLK_T_FLUSH, 0, 0, 16);
            kick.write(1).unwrap();
            wait_used(vq, 1);
            assert_eq!(status(&s.mem, 0), IOERR);
            probe.fail_flushes.store(false, SeqCst);
            assert_eq!(control(b'D'), LOST_WRITE_REPLY.to_le_bytes());
        });

        for &cmd in b"DF" {
            on_probed_dirty_disk("control-flush", |_, _, _, probe, control| {
                probe.fail_flushes.store(true, SeqCst);
                let failed = control(cmd);
                probe.fail_flushes.store(false, SeqCst);
                if cmd == b'F' {
                    assert_eq!(failed, [1]);
                } else {
                    assert_eq!(failed, LOST_WRITE_REPLY.to_le_bytes());
                }
                assert_eq!(
                    control(b'D'),
                    LOST_WRITE_REPLY.to_le_bytes(),
                    "{}",
                    cmd as char
                );
            });
        }

        on_probed_dirty_disk("discard", |s, vq, kick, _, control| {
            queue_range_request(&s.mem, vq, 0, VIRTIO_BLK_T_DISCARD, 120, 8, 0);
            kick.write(1).unwrap();
            wait_used(vq, 1);
            assert_eq!(status(&s.mem, 0), IOERR);
            assert_eq!(control(b'D'), delta_of(&[]));
        });
    }

    /// The VMM's exit tells whether the last flush stored the guest's writes.
    #[test]
    fn a_failed_exit_flush_is_reported() {
        use super::super::worker::tests::{probe_image, setup};
        use std::sync::atomic::Ordering::SeqCst;

        let s = setup();
        for read_only in [false, true] {
            let mut block = Block::new(
                "exit-flush".into(),
                None,
                CacheType::Writeback,
                s.path.to_str().unwrap().into(),
                DiskFormat::Raw,
                read_only,
                false,
                SyncMode::Full,
                None,
                ChunkDirs::default(),
            )
            .unwrap();
            let (image, probe) = probe_image(&s.path);
            block.disk = None;
            block.disk_image = image;
            assert!(block.on_vmm_exit());
            probe.fail_flushes.store(true, SeqCst);
            // Nothing was written to a read-only disk, so there is nothing to lose.
            assert_eq!(block.on_vmm_exit(), read_only);
            probe.fail_flushes.store(false, SeqCst);
        }
    }

    /// The BIOS's view of a read-only disk reads it and refuses writes without touching the
    /// image or marking a write lost; a failed disk answers errors.
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    #[test]
    fn the_bios_view_of_a_read_only_disk_refuses_writes() {
        let dir = TempDir(temp_dir("bios-ro"));
        let path = dir.0.join("disk.raw");
        std::fs::write(&path, [7u8; 4096]).unwrap();
        let mut block = Block::new(
            "bios-ro".into(),
            None,
            CacheType::Writeback,
            path.to_str().unwrap().into(),
            DiskFormat::Raw,
            true,
            false,
            SyncMode::Full,
            None,
            ChunkDirs::default(),
        )
        .unwrap();
        let disk = block.bios_disk(Arc::new(AtomicBool::new(false))).unwrap();
        assert!(disk.read_only());
        assert_eq!(disk.sectors(), 8);
        let mut buf = [0u8; 512];
        disk.read_at(&mut buf, 512).unwrap();
        assert_eq!(buf, [7u8; 512]);
        let e = disk.write_at(&[1u8; 512], 0).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(std::fs::read(&path).unwrap(), [7u8; 4096]);

        block.failed.store(true, Ordering::Relaxed);
        assert!(disk.read_at(&mut buf, 0).is_err());
    }

    /// Once a writer has panicked holding the image lock, the dirty-control flush answers an
    /// error and keeps serving, and the exit flush and dropping the disk skip the image rather
    /// than panic again: a second panic while the first unwinds would abort the process.
    #[test]
    fn a_poisoned_image_is_skipped_without_panicking() {
        let dir = TempDir(temp_dir("poisoned"));
        let path = dir.0.join("disk.raw");
        std::fs::write(&path, vec![0u8; 4096]).unwrap();
        let mut block = Block::new(
            "poisoned".into(),
            None,
            CacheType::Writeback,
            path.to_str().unwrap().into(),
            DiskFormat::Raw,
            false,
            false,
            SyncMode::Full,
            Some(dir.0.join("dirty.sock").to_str().unwrap().into()),
            ChunkDirs::default(),
        )
        .unwrap();
        let image = block.disk_image.clone();
        std::thread::spawn(move || {
            let _held = image.write().unwrap();
            panic!("poisoning the image lock");
        })
        .join()
        .unwrap_err();

        for _ in 0..2 {
            let mut conn =
                std::os::unix::net::UnixStream::connect(dir.0.join("dirty.sock")).unwrap();
            conn.write_all(b"F").unwrap();
            let mut reply = [0u8; 1];
            std::io::Read::read_exact(&mut conn, &mut reply).unwrap();
            assert_eq!(reply, [1]);
        }
        assert!(!block.on_vmm_exit());
        drop(block);
    }
}
