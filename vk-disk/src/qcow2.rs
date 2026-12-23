//! A minimal read-only qcow2 reader — enough to read a stage's snapshot overlay (and its
//! backing chain) directly, so the cache-push path never has to `qemu-img convert` the whole
//! image to a flat raw just to read the few clusters an instruction changed. That convert
//! wrote a full image per instruction (the dominant disk IO of cache-on); reading the qcow2
//! natively eliminates it.
//!
//! Scope: the qcow2 images this tool itself produces (the rw overlays it creates natively)
//! — version 2/3, 64 KiB clusters, no compression, no encryption, no extended L2, standard
//! refcounts. Anything outside that is rejected rather than mis-read. Overlay creation is
//! native (`create_overlay`), as are stable snapshots for cache pushes (`snapshot`). Neither
//! needs `qemu-img` at runtime. Snapshots use a reflink, sparse copy or full copy.

use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use anyhow::{Context, Result, bail};
use vk_fs::Dir;
pub use vk_ro_img::ChunkDirs;
use vk_ro_img::Chunks;

const MAGIC: u32 = 0x5146_49fb; // "QFI\xfb"
// Cluster-offset mask (bits 9..55): both L1 and standard-L2 entries store the host offset
// here; the high bits are the COPIED flag (L1/L2) and the L2 COMPRESSED flag.
const OFFSET_MASK: u64 = 0x00ff_ffff_ffff_fe00;
const L2_COMPRESSED: u64 = 1 << 62;
const L2_ZERO: u64 = 1; // QCOW_OFLAG_ZERO (v3): the cluster reads as zeros
const INCOMPAT_EXTENDED_L2: u64 = 1 << 4;

/// Where a logical cluster's bytes come from.
enum Cluster {
    /// present in this layer at the given host byte offset
    Data(u64),
    /// this layer marks the cluster all-zero
    Zero,
    /// not in this layer — defer to the backing image (or zero if none)
    Unallocated,
}

enum Backing {
    None,
    /// a raw image: logical offset == file offset (reads past EOF are zero)
    Raw(File),
    Qcow2(Box<Qcow2>),
    /// a `.vk_ro_img` lazy chunk view (see `VkRoImg`) — a cached base or instruction
    /// snapshot restored without decompressing it, for a stage that never boots (or, once
    /// it does, whose writes land in this layer instead — the lazy backing stays read-only).
    Lazy(Box<VkRoImg>),
}

/// A layer's own extents, split into stored-byte and logical-zero ranges.
/// See [`Qcow2::own_extents`].
type OwnExtents = (Vec<(u64, u64)>, Vec<(u64, u64)>);

/// A read-only qcow2 image plus its backing chain.
pub struct Qcow2 {
    file: File,
    cluster_bits: u32,
    cluster_size: u64,
    /// L2 entries per L2 table (cluster_size / 8)
    l2_entries: u64,
    virtual_size: u64,
    l1: Vec<u64>,
    /// cached L2 tables, keyed by their host offset
    l2_cache: HashMap<u64, Vec<u64>>,
    backing: Backing,
    /// the resolved path of the immediate backing image, if any (for the export fast path)
    backing_path: Option<PathBuf>,
}

impl Qcow2 {
    /// Open `path` (and recursively its backing image, resolved relative to `path`'s dir). A
    /// lazy view under it reads the chunk cache now at the path it names: a caller that holds
    /// that cache uses [`Qcow2::open_held`].
    pub fn open(path: &Path) -> Result<Qcow2> {
        Self::open_held(path, &ChunkDirs::default())
    }

    /// [`Qcow2::open`], each lazy view under `path` read from the directory `dirs` holds for
    /// it, if any.
    pub fn open_held(path: &Path, dirs: &ChunkDirs) -> Result<Qcow2> {
        let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        Self::open_file(file, path, dirs)
    }

    /// Like [`Qcow2::open_held`], using an already-open file. `path` identifies the image in
    /// errors, and its parent directory anchors relative backing names.
    pub fn open_file(file: File, path: &Path, dirs: &ChunkDirs) -> Result<Qcow2> {
        let Layer {
            header: h,
            cluster_bits,
            virtual_size,
            l1,
        } = read_layer(&file, path)?;
        let cluster_size = 1u64 << cluster_bits;

        let backing_path = read_backing_name(&file, &h, path)?;
        let backing = match &backing_path {
            Some(bpath) => open_backing(bpath, dirs).with_context(|| {
                format!("opening backing {} of {}", bpath.display(), path.display())
            })?,
            None => Backing::None,
        };

        Ok(Qcow2 {
            file,
            cluster_bits,
            cluster_size,
            l2_entries: cluster_size / 8,
            virtual_size,
            l1,
            l2_cache: HashMap::new(),
            backing,
            backing_path,
        })
    }

    /// The resolved path of the immediate backing image, if any.
    pub fn backing_path(&self) -> Option<&Path> {
        self.backing_path.as_deref()
    }

    pub fn virtual_size(&self) -> u64 {
        self.virtual_size
    }

    /// If this overlay holds no data of its own and sits directly on a raw backing, return
    /// that backing's path: the overlay's logical content IS the backing file, so an export
    /// can move the raw out instead of flattening a full copy. This is the warm-rebuild fast
    /// path — a restored snapshot is wrapped in an empty overlay and never written to.
    pub fn empty_raw_backing(&mut self) -> Result<Option<PathBuf>> {
        if !matches!(self.backing, Backing::Raw(_)) || !self.data_extents()?.is_empty() {
            return Ok(None);
        }
        Ok(self.backing_path.clone())
    }

    /// The lazy counterpart of [`Self::empty_raw_backing`]: the path of the `.vk_ro_img` view
    /// this overlay sits on when it holds no data of its own, so an export can reassemble the
    /// view's chunks in parallel (see [`materialize_lazy_parallel`]) instead of reading the
    /// chain one cluster at a time.
    pub fn empty_lazy_backing(&mut self) -> Result<Option<PathBuf>> {
        if !matches!(self.backing, Backing::Lazy(_)) || !self.data_extents()?.is_empty() {
            return Ok(None);
        }
        Ok(self.backing_path.clone())
    }

    /// Read `buf.len()` logical bytes starting at `off`, following the backing chain for
    /// clusters this layer does not hold; bytes past the end of an image read as zero.
    pub fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let l_off = off + done as u64;
            let in_cluster = l_off & (self.cluster_size - 1);
            let n = ((self.cluster_size - in_cluster) as usize).min(buf.len() - done);
            let dst = &mut buf[done..done + n];
            match self.locate(l_off >> self.cluster_bits)? {
                // imago materializes only the bytes the guest actually wrote; the unwritten
                // remainder of an allocated cluster is simply absent from the file. imago's own
                // storage reader fills the region past EOF with zeros (its `readv` contract), so
                // match that here — read what the file holds and zero-fill the rest — rather than
                // failing a strict read on a partially-written tail cluster.
                Cluster::Data(host) => read_at_or_zero(&self.file, host + in_cluster, dst)
                    .context("reading qcow2 data cluster")?,
                Cluster::Zero => dst.fill(0),
                Cluster::Unallocated => match &self.backing {
                    Backing::None => dst.fill(0),
                    Backing::Raw(f) => {
                        read_at_or_zero(f, l_off, dst).context("reading raw backing")?
                    }
                    // SAFETY of borrow: take the backing out to read it (no aliasing of self).
                    Backing::Qcow2(_) => self.read_backing_qcow2(l_off, dst)?,
                    Backing::Lazy(_) => self.read_backing_lazy(l_off, dst)?,
                },
            }
            done += n;
        }
        Ok(())
    }

    fn read_backing_qcow2(&mut self, off: u64, dst: &mut [u8]) -> Result<()> {
        let Backing::Qcow2(b) = &mut self.backing else {
            unreachable!()
        };
        b.read_at(off, dst)
    }

    fn read_backing_lazy(&mut self, off: u64, dst: &mut [u8]) -> Result<()> {
        let Backing::Lazy(b) = &mut self.backing else {
            unreachable!()
        };
        b.read_at(off, dst)
    }

    /// The logical `(offset, length)` byte ranges this layer holds itself (data or
    /// explicit-zero clusters) — the qcow2-native equivalent of `qemu-img map` at depth 0,
    /// i.e. exactly what the overlay's guest wrote since the stage booted.
    pub fn data_extents(&mut self) -> Result<Vec<(u64, u64)>> {
        let (mut data, zero) = self.own_extents()?;
        data.extend(zero);
        Ok(merge_extents(data))
    }

    /// [`Self::data_extents`] split into `(data, zero)`: ranges this layer stores and ranges it
    /// marks as logical zero. A discard or `fstrim` over a backing leaves the latter behind.
    /// Callers that read the extents need the split because a trim can mark the guest
    /// filesystem's entire free space as zero, with no data there to read.
    pub fn own_extents(&mut self) -> Result<OwnExtents> {
        let clusters = self.virtual_size.div_ceil(self.cluster_size);
        let (mut data, mut zero) = (Vec::new(), Vec::new());
        for c in 0..clusters {
            let out: &mut Vec<(u64, u64)> = match self.locate(c)? {
                Cluster::Data(_) => &mut data,
                Cluster::Zero => &mut zero,
                Cluster::Unallocated => continue,
            };
            let start = c << self.cluster_bits;
            // clamp the last cluster to the virtual size
            let len = self.cluster_size.min(self.virtual_size - start);
            match out.last_mut() {
                Some(last) if last.0 + last.1 == start => last.1 += len,
                _ => out.push((start, len)),
            }
        }
        Ok((data, zero))
    }

    /// The logical data regions of the *whole chain*: this layer's own data clusters merged
    /// with everything its backing image contributes (recursively; a raw backing's data is
    /// found via `SEEK_DATA`/`SEEK_HOLE`). The set of regions that may hold non-zero bytes
    /// — what a flatten needs to read; everything else is a hole top to bottom.
    ///
    /// This excludes the layer's explicit-zero clusters because they hold no bytes to read. A
    /// backing data region remains in the set but is masked during reads by the zero cluster.
    /// Excluding zero clusters prevents a trimmed filesystem from making the walk cover the
    /// disk's full virtual size.
    pub fn chain_data_extents(&mut self) -> Result<Vec<(u64, u64)>> {
        let mut all = self.own_extents()?.0;
        match &mut self.backing {
            Backing::None => {}
            Backing::Qcow2(b) => all.extend(b.chain_data_extents()?),
            Backing::Raw(f) => all.extend(raw_data_extents(f)?),
            // A `.vk_ro_img` manifest records each chunk's range, while `read_at` serves gaps
            // as zero. Treat those ranges as data without reading the chunks. Keep all-zero
            // chunks because detecting them requires decompression; push paths drop their zero
            // buffers anyway.
            Backing::Lazy(b) => all.extend(b.manifest.chunk_extents()),
        }
        Ok(merge_extents(all))
    }

    /// Map a logical cluster to where its bytes live in this layer.
    fn locate(&mut self, cluster: u64) -> Result<Cluster> {
        let l1_idx = (cluster / self.l2_entries) as usize;
        let l2_off = match self.l1.get(l1_idx) {
            Some(&e) if e & OFFSET_MASK != 0 => e & OFFSET_MASK,
            _ => return Ok(Cluster::Unallocated),
        };
        let l2_idx = (cluster % self.l2_entries) as usize;
        let entry = self.l2_entry(l2_off, l2_idx)?;
        if entry == 0 {
            Ok(Cluster::Unallocated)
        } else if entry & L2_ZERO != 0 {
            Ok(Cluster::Zero)
        } else if entry & L2_COMPRESSED != 0 {
            bail!("compressed qcow2 clusters unsupported")
        } else {
            Ok(Cluster::Data(entry & OFFSET_MASK))
        }
    }

    fn l2_entry(&mut self, l2_off: u64, idx: usize) -> Result<u64> {
        if !self.l2_cache.contains_key(&l2_off) {
            let mut raw = vec![0u8; self.cluster_size as usize];
            self.file
                .read_exact_at(&mut raw, l2_off)
                .context("reading qcow2 L2 table")?;
            let (entries, _) = raw.as_chunks::<8>();
            let table: Vec<u64> = entries.iter().map(|c| be64(c, 0)).collect();
            self.l2_cache.insert(l2_off, table);
        }
        Ok(self.l2_cache[&l2_off][idx])
    }
}

/// Create an empty qcow2 v3 overlay at `path` backed by `backing` — the native replacement
/// for `qemu-img create -f qcow2 -F <fmt> -b <backing>`. No data clusters are allocated
/// (the VMM writes those at boot); just a valid header + backing reference +
/// refcount metadata + a zeroed L1 table, laid out exactly like qemu-img's so libkrun and
/// qemu-img both accept and grow it. The overlay's virtual size matches the backing's.
pub fn create_overlay(path: &Path, backing: &Path) -> Result<()> {
    write_overlay(path, backing, File::create)
}

/// [`create_overlay`] of a `path` that must not exist, a symlink included: nothing there is
/// overwritten.
pub fn create_new_overlay(path: &Path, backing: &Path) -> Result<()> {
    write_overlay(path, backing, File::create_new)
}

fn write_overlay(
    path: &Path,
    backing: &Path,
    create: impl FnOnce(PathBuf) -> std::io::Result<File>,
) -> Result<()> {
    const CB: u32 = 16;
    const CS: u64 = 1 << CB; // 64 KiB cluster
    const L2_ENTRIES: u64 = CS / 8; // 8192 entries per L2 table

    // backing format + the overlay's virtual size (= the backing's). Neither reader uses the
    // `backing_format` string written below to tell a `.vk_ro_img` apart from a raw image:
    // `open_backing` here sniffs the file's magic, and libkrun's `LazyAwareOpenGate` keys on
    // the `.vk_ro_img` extension of the backing name (host-chosen, never guest-written, so a
    // guest can't dress its own image up as a manifest).
    //
    // `bfmt` is load-bearing all the same, and not merely a fallback: the gate supplies only
    // the storage, and libkrun's imago then wraps the format layer this string names around it
    // ("qcow2" → qcow2, "raw"/"file" → raw, anything else → a hard error). A manifest must
    // therefore be recorded as `raw`, or the decompressed image gets parsed as a qcow2 and the
    // guest's disk fails to open. Two more invariants for a manifest backing: the *name* must
    // keep its `.vk_ro_img` extension — the only thing that selects the lazy reader, asserted
    // below — and the *size* must be the manifest's `total_size`, or the overlay would
    // describe a virtual disk the size of the tiny manifest file.
    let (bfmt, size) = {
        let f = File::open(backing).with_context(|| format!("opening {}", backing.display()))?;
        match sniff_kind(&f) {
            ImageKind::Lazy => {
                // Caught here rather than as garbage guest reads: libkrun resolves a manifest by
                // extension only, so an overlay naming one under any other name would boot with
                // the manifest's own bytes served as the disk.
                let ext = crate::vk_ro_img::VK_RO_IMG_EXT;
                if backing.extension() != Some(OsStr::new(ext)) {
                    bail!(
                        "{} is a .{ext} manifest but is not named `*.{ext}`; libkrun resolves a \
                         manifest backing by extension and would read it as a raw image",
                        backing.display()
                    );
                }
                ("raw", ViewManifest::read(backing)?.total_size)
            }
            ImageKind::Qcow2 => ("qcow2", virtual_size(backing)?),
            ImageKind::Raw => ("raw", f.metadata()?.len()),
        }
    };
    // Store an absolute backing name: qcow2 readers resolve relative names against the
    // overlay's directory, not the caller's cwd.
    let backing =
        std::path::absolute(backing).with_context(|| format!("resolving {}", backing.display()))?;
    let backing_name = backing
        .to_str()
        .context("backing path not utf-8")?
        .as_bytes();

    // layout: cluster 0 header, 1 refcount table, 2 refcount block, 3.. L1 table.
    let l1_size = size.div_ceil(CS * L2_ENTRIES).max(1);
    let l1_clusters = (l1_size * 8).div_ceil(CS);
    let meta_clusters = 3 + l1_clusters; // header + rct + rcb + L1
    anyhow::ensure!(
        meta_clusters * 2 <= CS,
        "{} is too large to overlay",
        backing.display()
    );
    let rct_off = CS; // cluster 1
    let rcb_off = 2 * CS; // cluster 2
    let l1_off = 3 * CS; // cluster 3

    // cluster 0: header + a backing-file-format extension + end extension + backing name.
    let mut buf = vec![0u8; CS as usize];
    buf[0..4].copy_from_slice(&MAGIC.to_be_bytes());
    wbe32(&mut buf, 4, 3); // version 3
    wbe32(&mut buf, 0x14, CB); // cluster_bits
    wbe64(&mut buf, 0x18, size); // virtual size
    wbe32(&mut buf, 0x24, l1_size as u32);
    wbe64(&mut buf, 0x28, l1_off);
    wbe64(&mut buf, 0x30, rct_off);
    wbe32(&mut buf, 0x38, 1); // refcount_table_clusters
    wbe32(&mut buf, 0x60, 4); // refcount_order (16-bit refcounts)
    wbe32(&mut buf, 0x64, 112); // header_length (v3)
    // header extension: backing file format (magic 0xE2792ACA), then the end extension.
    let mut p = 112usize;
    wbe32(&mut buf, p, 0xE279_2ACA);
    wbe32(&mut buf, p + 4, bfmt.len() as u32);
    buf[p + 8..p + 8 + bfmt.len()].copy_from_slice(bfmt.as_bytes());
    p += 8 + bfmt.len().next_multiple_of(8);
    // end-of-extensions marker (magic 0, len 0) already zero at p; advance past it.
    p += 8;
    // backing file name string, 8-aligned.
    let name_off = p.next_multiple_of(8);
    buf[name_off..name_off + backing_name.len()].copy_from_slice(backing_name);
    wbe64(&mut buf, 0x08, name_off as u64); // backing_file_offset
    wbe32(&mut buf, 0x10, backing_name.len() as u32); // backing_file_size

    let mut out = create(path.into()).with_context(|| format!("creating {}", path.display()))?;
    use std::io::Write;
    let mut write = |bytes: &[u8]| {
        out.write_all(bytes)
            .with_context(|| format!("writing {}", path.display()))
    };
    write(&buf)?;

    // Refcount table, then the block counting the metadata clusters.
    buf.fill(0);
    wbe64(&mut buf, 0, rcb_off);
    write(&buf)?;
    buf[..8].fill(0);
    for entry in buf[..meta_clusters as usize * 2].as_chunks_mut::<2>().0 {
        entry.copy_from_slice(&1u16.to_be_bytes());
    }
    write(&buf)?;
    // The empty L1 table occupies the zero-filled tail.
    out.set_len(meta_clusters * CS)
        .with_context(|| format!("sizing {}", path.display()))
}

/// Flatten the full logical content of a qcow2 (resolving its whole backing chain) into a
/// raw image at `out` — the native replacement for `qemu-img convert -O raw`. Only the
/// chain's data regions are read and written; runs of zero are left as holes, so the output
/// is sparse and byte-identical to what `qemu-img convert` produces. A lazy view under `src` is
/// read from the directory `dirs` holds for it, if any, as by [`Qcow2::open_held`].
pub fn flatten_to_raw(src: &Path, out: &Path, dirs: &ChunkDirs) -> Result<()> {
    let mut q = Qcow2::open_held(src, dirs)?;
    let size = q.virtual_size();
    let outf = std::fs::File::create(out).with_context(|| format!("creating {}", out.display()))?;
    outf.set_len(size)?;
    let regions = q.chain_data_extents()?;
    let mut buf = vec![0u8; 1 << 20];
    for (off, len) in regions {
        let mut pos = off;
        let end = (off + len).min(size);
        while pos < end {
            let n = ((end - pos) as usize).min(buf.len());
            q.read_at(pos, &mut buf[..n])?;
            // keep holes sparse: skip all-zero blocks (they read back as zero anyway).
            if buf[..n].iter().any(|&b| b != 0) {
                outf.write_all_at(&buf[..n], pos)?;
            }
            pos += n as u64;
        }
    }
    Ok(())
}

/// Write into the raw image `raw` what the overlay `overlay` holds itself, at the same offsets,
/// then sync it: its data clusters are written and its zero clusters, like any all-zero block
/// of its data, become holes. `raw` then reads as the overlay did, when it held what the
/// overlay's backing held (the backing itself, or a copy of it): the native `qemu-img commit`.
/// `dirs` as for [`flatten_to_raw`].
pub fn commit_to_raw(overlay: &Path, raw: &File, dirs: &ChunkDirs) -> Result<()> {
    const BLOCK: usize = 64 << 10;
    let mut q = Qcow2::open_held(overlay, dirs)?;
    let size = q.virtual_size();
    let len = raw.metadata().context("stat the raw image")?.len();
    if len != size {
        bail!(
            "{} is a disk of {size} bytes, its raw base {len}",
            overlay.display()
        );
    }
    let (data, zero) = q.own_extents()?;
    for (off, len) in zero {
        punch_hole(raw, off, len)?;
    }
    let mut buf = vec![0u8; 1 << 20];
    for (off, len) in data {
        let mut pos = off;
        let end = off + len;
        while pos < end {
            let n = ((end - pos) as usize).min(buf.len());
            q.read_at(pos, &mut buf[..n])?;
            for (i, block) in buf[..n].chunks(BLOCK).enumerate() {
                let at = pos + (i * BLOCK) as u64;
                if block.iter().all(|&b| b == 0) {
                    punch_hole(raw, at, block.len() as u64)?;
                } else {
                    raw.write_all_at(block, at)
                        .context("writing into the raw image")?;
                }
            }
            pos += n as u64;
        }
    }
    raw.sync_all().context("syncing the raw image")
}

/// Make `[off, off + len)` of `f` read as zeros, as a hole where the filesystem can punch one.
fn punch_hole(f: &File, off: u64, len: u64) -> Result<()> {
    use std::os::fd::AsRawFd;
    let (Ok(o), Ok(l)) = (libc::off_t::try_from(off), libc::off_t::try_from(len)) else {
        bail!("a range of {len} bytes at {off} is out of range");
    };
    // SAFETY: fallocate takes the descriptor and integers only.
    let rc = unsafe {
        libc::fallocate(
            f.as_raw_fd(),
            libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
            o,
            l,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error() != Some(libc::EOPNOTSUPP) {
        return Err(e).context("punching a hole in the raw image");
    }
    let zeros = vec![0u8; 1 << 20];
    let mut pos = off;
    while pos < off + len {
        let n = ((off + len - pos) as usize).min(zeros.len());
        f.write_all_at(&zeros[..n], pos)
            .context("zeroing the raw image")?;
        pos += n as u64;
    }
    Ok(())
}

/// A qcow2 layer's header, geometry and L1 table, read without its backing chain.
struct Layer {
    header: [u8; 104],
    cluster_bits: u32,
    virtual_size: u64,
    l1: Vec<u64>,
}

/// Validate and read the qcow2 header and L1 table. Use `path` in errors.
fn read_layer(file: &File, path: &Path) -> Result<Layer> {
    let mut h = [0u8; 104];
    file.read_exact_at(&mut h, 0)
        .with_context(|| format!("reading qcow2 header of {}", path.display()))?;
    if be32(&h, 0) != MAGIC {
        bail!("{}: not a qcow2 image", path.display());
    }
    let version = be32(&h, 4);
    if version != 2 && version != 3 {
        bail!("{}: unsupported qcow2 version {version}", path.display());
    }
    if be32(&h, 32) != 0 {
        bail!("{}: encrypted qcow2 unsupported", path.display());
    }
    if version >= 3 && be64(&h, 72) & INCOMPAT_EXTENDED_L2 != 0 {
        bail!("{}: extended-L2 qcow2 unsupported", path.display());
    }
    let cluster_bits = be32(&h, 20);
    if !(9..=21).contains(&cluster_bits) {
        bail!(
            "{}: implausible cluster_bits {cluster_bits}",
            path.display()
        );
    }
    let cluster_size = 1u64 << cluster_bits;
    let virtual_size = be64(&h, 24);
    let l1_size = be32(&h, 36) as usize;
    let l1_offset = be64(&h, 40);

    // Bound the L1 table against the image's virtual size before allocating: a corrupt
    // `l1_size` (an untrusted u32, up to ~4e9) must be rejected, not turned into a
    // multi-GiB allocation (which would also overflow `l1_size * 8` on a 32-bit usize).
    let l2_span = cluster_size * (cluster_size / 8); // guest bytes one L2 table maps
    let max_l1 = virtual_size.div_ceil(l2_span).max(1) * 2;
    if l1_size as u64 > max_l1 {
        bail!("{}: implausible L1 table size {l1_size}", path.display());
    }
    let mut l1_raw = vec![0u8; l1_size * 8];
    file.read_exact_at(&mut l1_raw, l1_offset)
        .with_context(|| format!("reading L1 table of {}", path.display()))?;
    let (l1_entries, _) = l1_raw.as_chunks::<8>();
    let l1: Vec<u64> = l1_entries.iter().map(|c| be64(c, 0)).collect();
    Ok(Layer {
        header: h,
        cluster_bits,
        virtual_size,
        l1,
    })
}

/// Read the virtual size from the qcow2 header without opening the backing chain.
pub fn virtual_size(path: &Path) -> Result<u64> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    Ok(read_layer(&file, path)?.virtual_size)
}

/// How [`snapshot`] made its copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotCopy {
    /// A reflink shares the whole image's extents without copying file data.
    Reflink,
    /// A sparse copy keeps metadata and data clusters for the requested guest ranges.
    /// Holes in the host file read as zeros.
    Sparse,
    /// A full byte copy.
    Full,
}

/// Copy `src` to a new qcow2 file `dst` with mode `0600`. Another push may still be reading
/// an existing `dst`, so creation fails if it exists. On failure, cleanup is best effort
/// and checks that `dst` still names the new file.
///
/// Try a reflink (`FICLONE`) first. If unavailable, use `keep` to make a sparse copy at the
/// original offsets. Copy the header, L1 and L2 tables, refcount table and blocks, and the
/// data clusters covering the requested guest ranges. Without `keep`, copy the whole file.
/// Also copy it whole for unsupported layouts or damaged metadata, including internal
/// snapshots, external data files, compressed clusters, unsupported header extensions,
/// encryption, extended L2 and truncated L2 tables.
///
/// Reads within `keep` match `src` if both images resolve the same backing file for
/// unallocated clusters. [`create_overlay`] writes an absolute backing path. For relative
/// paths, put `dst` in the same directory as `src`.
///
/// Keep `src` stable throughout the call. A write between reading metadata and copying
/// clusters can leave `dst` pointing to data the snapshot missed.
pub fn snapshot(src: &Path, dst: &Path, keep: Option<&[(u64, u64)]>) -> Result<SnapshotCopy> {
    snapshot_with(src, dst, keep, reflink)
}

/// Skip the reflink in [`snapshot`] so tests exercise the sparse or full copy even on filesystems
/// that support reflinks.
#[cfg(any(test, feature = "test-util"))]
pub fn copy_sparse(src: &Path, dst: &Path, keep: &[(u64, u64)]) -> Result<SnapshotCopy> {
    snapshot_with(src, dst, Some(keep), no_reflink)
}

/// A `FICLONE` stand-in that fails as a filesystem without reflinks does.
#[cfg(any(test, feature = "test-util"))]
fn no_reflink(_: &File, _: &File) -> io::Result<()> {
    Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP))
}

fn snapshot_with(
    src: &Path,
    dst: &Path,
    keep: Option<&[(u64, u64)]>,
    clone: fn(&File, &File) -> io::Result<()>,
) -> Result<SnapshotCopy> {
    let from = File::open(src).with_context(|| format!("opening {}", src.display()))?;
    let to = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dst)
        .with_context(|| format!("creating {}", dst.display()))?;
    let made = (|| -> Result<SnapshotCopy> {
        match clone(&from, &to) {
            Ok(()) => return Ok(SnapshotCopy::Reflink),
            Err(e) if reflink_unsupported(&e) => {}
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("reflinking {} to {}", src.display(), dst.display()));
            }
        }
        if let Some(keep) = keep
            && let Some(ranges) = sparse_ranges(&from, src, keep)?
        {
            copy_ranges(&from, &to, &ranges)
                .with_context(|| format!("copying {} -> {}", src.display(), dst.display()))?;
            return Ok(SnapshotCopy::Sparse);
        }
        // Through the open descriptors, so neither name is resolved again; std copies a file
        // to a file with copy_file_range where the kernel offers it.
        io::copy(&mut &from, &mut &to)
            .with_context(|| format!("copying {} -> {}", src.display(), dst.display()))?;
        Ok(SnapshotCopy::Full)
    })();
    if made.is_err() {
        remove_if_same(dst, &to);
    }
    made
}

/// Check the file identity before unlinking. Another file may have replaced the one
/// `create_new` opened. A failed check or unlink can leave an unused scratch file,
/// which the owner removes with the directory.
fn remove_if_same(path: &Path, file: &File) {
    use std::os::unix::fs::MetadataExt;
    let (Ok(named), Ok(open)) = (std::fs::symlink_metadata(path), file.metadata()) else {
        return;
    };
    if (named.dev(), named.ino()) == (open.dev(), open.ino()) {
        let _ = std::fs::remove_file(path);
    }
}

/// Make `dst` share `src`'s extents (`FICLONE`).
fn reflink(src: &File, dst: &File) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: both descriptors stay open across the call; FICLONE takes the source descriptor
    // as its argument and touches no memory of ours.
    let r = unsafe { libc::ioctl(dst.as_raw_fd(), libc::FICLONE, src.as_raw_fd()) };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Whether a `FICLONE` failure only means this filesystem, or this pair of files, cannot share
/// extents: no reflink support (ext4, tmpfs), different filesystems, or no such ioctl.
fn reflink_unsupported(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EOPNOTSUPP | libc::EXDEV | libc::EINVAL | libc::ENOTTY | libc::ENOSYS)
    )
}

/// Header extensions that reference nothing outside the header cluster: backing file format,
/// feature name table.
const EXT_BACKING_FORMAT: u32 = 0xE279_2ACA;
const EXT_FEATURE_NAMES: u32 = 0x6803_f857;
/// Incompatible features a sparse copy may carry: dirty (bit 0), compression type (bit 3).
const INCOMPAT_SPARSE_OK: u64 = 1 | (1 << 3);

/// Return the host ranges needed to serve guest ranges `keep`, sorted, coalesced and
/// clamped to the file length. Return `None` if the layout prevents a reliable sparse copy.
fn sparse_ranges(file: &File, path: &Path, keep: &[(u64, u64)]) -> Result<Option<Vec<(u64, u64)>>> {
    let file_len = file
        .metadata()
        .with_context(|| format!("stat {}", path.display()))?
        .len();
    // This layer's own metadata only: the backing chain holds nothing this copy needs. A
    // header the reader refuses (encryption, extended L2, damage) is left to the full copy.
    let Ok(layer) = read_layer(file, path) else {
        return Ok(None);
    };
    let (cb, cs) = (layer.cluster_bits, 1u64 << layer.cluster_bits);
    let l2_entries = cs / 8;
    let mut h = vec![0u8; cs as usize];
    read_at_or_zero(file, 0, &mut h).with_context(|| format!("reading {}", path.display()))?;
    let version = be32(&h, 4);
    if be32(&h, 60) != 0 {
        return Ok(None); // internal snapshots: their tables reference clusters of their own
    }
    let ext_start = if version >= 3 {
        if be64(&h, 72) & !INCOMPAT_SPARSE_OK != 0 || be64(&h, 88) != 0 {
            return Ok(None); // external data file, bitmaps, a corrupt mark, unknown features
        }
        be32(&h, 100) as usize
    } else {
        72
    };
    // Header extensions must all fit in the first cluster; anything that points elsewhere
    // (bitmaps, encryption, an external data file) is a layout this cannot account for.
    let mut p = ext_start.next_multiple_of(8);
    loop {
        if p + 8 > h.len() {
            return Ok(None);
        }
        let (kind, len) = (be32(&h, p), be32(&h, p + 4) as usize);
        if kind == 0 {
            break;
        }
        if kind != EXT_BACKING_FORMAT && kind != EXT_FEATURE_NAMES {
            return Ok(None);
        }
        p += 8 + len.next_multiple_of(8);
    }
    // Header-derived ranges that overflow are damage, left to the full copy like any other
    // layout this cannot account for.
    let Some(backing_end) = be64(&h, 8).checked_add(u64::from(be32(&h, 16))) else {
        return Ok(None);
    };
    let mut out = vec![(0, cs.max(backing_end))];

    let l1_offset = be64(&h, 40);
    let l1_len = layer.l1.len() as u64 * 8;
    let rt_offset = be64(&h, 48);
    let rt_len = u64::from(be32(&h, 56)) << cb;
    if rt_len > file_len
        || l1_offset.checked_add(l1_len).is_none()
        || rt_offset.checked_add(rt_len).is_none()
    {
        return Ok(None); // a corrupt size; do not allocate it
    }
    out.push((l1_offset, l1_len));
    out.push((rt_offset, rt_len));
    let mut rt = vec![0u8; rt_len as usize];
    read_at_or_zero(file, rt_offset, &mut rt)
        .with_context(|| format!("reading the refcount table of {}", path.display()))?;
    for entry in rt.as_chunks::<8>().0 {
        let block = be64(entry, 0) & !0x1ff;
        if block.checked_add(cs).is_none() {
            return Ok(None);
        }
        if block != 0 {
            out.push((block, cs));
        }
    }

    let keep = merge_extents(keep.to_vec());
    // Whether guest bytes `[start, start + len)` meet `keep` (sorted, disjoint).
    let wanted = |start: u64, len: u64| {
        let i = keep.partition_point(|&(o, l)| o + l <= start);
        keep.get(i).is_some_and(|&(o, _)| o < start + len)
    };
    let mut l2 = vec![0u8; cs as usize];
    for (l1_idx, &l1_entry) in layer.l1.iter().enumerate() {
        let l2_off = l1_entry & OFFSET_MASK;
        if l2_off == 0 {
            continue;
        }
        out.push((l2_off, cs));
        // An L2 table cut short by the end of the file: the reader would fail on it too.
        if file.read_exact_at(&mut l2, l2_off).is_err() {
            return Ok(None);
        }
        for (l2_idx, raw) in l2.as_chunks::<8>().0.iter().enumerate() {
            let entry = be64(raw, 0);
            if entry & L2_COMPRESSED != 0 {
                return Ok(None);
            }
            // A zero cluster reads as zeros whatever it points at; only data clusters are read.
            let host = entry & OFFSET_MASK;
            if host == 0 || entry & L2_ZERO != 0 {
                continue;
            }
            let guest = (l1_idx as u64 * l2_entries + l2_idx as u64) << cb;
            if wanted(guest, cs) {
                out.push((host, cs));
            }
        }
    }
    let out = merge_extents(out)
        .into_iter()
        .filter(|&(o, _)| o < file_len)
        .map(|(o, l)| (o, l.min(file_len - o)))
        .collect();
    Ok(Some(out))
}

/// Preserve the source length and offsets, leaving holes between sorted, disjoint ranges
/// within the file. Read every requested byte directly because `SEEK_DATA` can miss data
/// still in the page cache.
fn copy_ranges(from: &File, to: &File, ranges: &[(u64, u64)]) -> Result<()> {
    let len = from.metadata()?.len();
    to.set_len(len)?;
    let mut buf = vec![0u8; 1 << 20];
    for &(start, n) in ranges {
        let end = start.saturating_add(n).min(len);
        let mut pos = start;
        while pos < end {
            let n = ((end - pos) as usize).min(buf.len());
            from.read_exact_at(&mut buf[..n], pos)?;
            to.write_all_at(&buf[..n], pos)?;
            pos += n as u64;
        }
    }
    Ok(())
}

const OFLAG_COPIED: u64 = 1 << 63;

/// A qcow2 image written from scratch — the compact form an exported root image or a disk
/// volume takes, so a mostly empty 32 GiB filesystem is a file of the size of its data
/// rather than a sparse one whose apparent size every copy and backup tool trips over.
///
/// Guest clusters (64 KiB, like [`create_overlay`]'s) are appended to the file as they are
/// first written; [`Qcow2Writer::read_at`] and [`Qcow2Writer::write_at`] serve any offset
/// meanwhile, an unallocated cluster reading as zeros, so the ext4 fix-ups an export runs
/// (superblock normalization, the UUID stamp, the journal) work on the image in place.
/// [`Qcow2Writer::finish`] then lays the metadata (L2 tables, refcounts, L1, header) after
/// the data and writes the header last, so an image cut short is never a valid qcow2.
pub struct Qcow2Writer {
    file: File,
    path: PathBuf,
    virtual_size: u64,
    l1_size: u64,
    /// Host offset of every guest cluster an L2 table maps (0 = unallocated), by L1 index;
    /// a table exists once one of its clusters is written.
    l2: std::collections::BTreeMap<u64, Vec<u64>>,
    /// Where the next cluster is appended.
    next: u64,
}

impl Qcow2Writer {
    const CB: u32 = 16;
    const CS: u64 = 1 << Self::CB;
    const L2_ENTRIES: u64 = Self::CS / 8;
    /// 16-bit refcounts (refcount_order 4): entries per refcount block.
    const RC_PER_BLOCK: u64 = Self::CS / 2;

    /// Create `path` as an image of `virtual_size` bytes with nothing allocated yet, its
    /// permission bits `mode` (masked by umask, as any creation is). The path must not already
    /// exist (`create_new`): callers clear a leftover export tmp first, so a surviving one — or
    /// a symlink planted at the path — is an error, not a target to follow. Creating with the
    /// mode rather than a later chmod leaves no window in which a disk volume is world-readable.
    pub fn create(path: &Path, virtual_size: u64, mode: u32) -> Result<Self> {
        let l1_size = virtual_size.div_ceil(Self::CS * Self::L2_ENTRIES).max(1);
        let l1_clusters = (l1_size * 8).div_ceil(Self::CS);
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(path)
            .with_context(|| format!("creating {}", path.display()))?;
        // Cluster 0 is the header, 1 the refcount table, then the L1 table; data follows.
        let next = (2 + l1_clusters) * Self::CS;
        file.set_len(next)
            .with_context(|| format!("sizing {}", path.display()))?;
        Ok(Qcow2Writer {
            file,
            path: path.to_path_buf(),
            virtual_size,
            l1_size,
            l2: std::collections::BTreeMap::new(),
            next,
        })
    }

    fn host_offset(&self, cluster: u64) -> Option<u64> {
        let table = self.l2.get(&(cluster / Self::L2_ENTRIES))?;
        let host = table[(cluster % Self::L2_ENTRIES) as usize];
        (host != 0).then_some(host)
    }

    /// Allocate guest `cluster` at the end of the file. The file is extended over it first,
    /// so the part of the cluster a caller does not write reads back as zeros.
    fn allocate(&mut self, cluster: u64) -> Result<u64> {
        let table = self
            .l2
            .entry(cluster / Self::L2_ENTRIES)
            .or_insert_with(|| vec![0u64; Self::L2_ENTRIES as usize]);
        let host = self.next;
        self.next += Self::CS;
        table[(cluster % Self::L2_ENTRIES) as usize] = host;
        self.file
            .set_len(self.next)
            .with_context(|| format!("extending {}", self.path.display()))?;
        Ok(host)
    }

    /// Read `buf.len()` bytes at guest offset `off`; unallocated clusters and anything past
    /// the virtual size read as zeros.
    pub fn read_at(&self, off: u64, buf: &mut [u8]) -> Result<()> {
        let mut done = 0usize;
        while done < buf.len() {
            let pos = off + done as u64;
            let in_cluster = pos % Self::CS;
            let n = ((Self::CS - in_cluster) as usize).min(buf.len() - done);
            let dst = &mut buf[done..done + n];
            match (pos < self.virtual_size).then(|| self.host_offset(pos / Self::CS)) {
                Some(Some(host)) => self
                    .file
                    .read_exact_at(dst, host + in_cluster)
                    .with_context(|| format!("reading {}", self.path.display()))?,
                _ => dst.fill(0),
            }
            done += n;
        }
        Ok(())
    }

    /// Write `data` at guest offset `off`, allocating the clusters it touches. A write past
    /// the virtual size is an error.
    pub fn write_at(&mut self, off: u64, data: &[u8]) -> Result<()> {
        let end = off
            .checked_add(data.len() as u64)
            .filter(|&e| e <= self.virtual_size)
            .with_context(|| {
                format!(
                    "{}: write of {} bytes at {off} exceeds the image size {}",
                    self.path.display(),
                    data.len(),
                    self.virtual_size
                )
            })?;
        let mut pos = off;
        while pos < end {
            let in_cluster = pos % Self::CS;
            let n = ((Self::CS - in_cluster) as usize).min((end - pos) as usize);
            let cluster = pos / Self::CS;
            let host = match self.host_offset(cluster) {
                Some(h) => h,
                None => self.allocate(cluster)?,
            };
            let src = &data[(pos - off) as usize..(pos - off) as usize + n];
            self.file
                .write_all_at(src, host + in_cluster)
                .with_context(|| format!("writing {}", self.path.display()))?;
            pos += n as u64;
        }
        Ok(())
    }

    /// Copy the data extents of the raw image at `raw` in, 64 KiB block by block, leaving
    /// all-zero blocks unallocated. The raw image must not be larger than this one.
    pub fn import_raw(&mut self, raw: &Path) -> Result<()> {
        let f = File::open(raw).with_context(|| format!("opening {}", raw.display()))?;
        let raw_len = f
            .metadata()
            .with_context(|| format!("stat {}", raw.display()))?
            .len();
        if raw_len > self.virtual_size {
            bail!(
                "{}: raw image is {raw_len} bytes, larger than the {} byte qcow2 target",
                raw.display(),
                self.virtual_size
            );
        }
        let mut buf = vec![0u8; 1 << 20];
        for (off, len) in raw_data_extents(&f)? {
            // Whole blocks, so a data run's zero tail stays a hole and a run straddling a
            // block boundary is written once.
            let start = off - off % Self::CS;
            let end = (off + len)
                .next_multiple_of(Self::CS)
                .min(self.virtual_size);
            let mut pos = start;
            while pos < end {
                let n = ((end - pos) as usize).min(buf.len());
                read_at_or_zero(&f, pos, &mut buf[..n])
                    .with_context(|| format!("reading {}", raw.display()))?;
                for (i, block) in buf[..n].chunks(Self::CS as usize).enumerate() {
                    if block.iter().any(|&b| b != 0) {
                        self.write_at(pos + (i * Self::CS as usize) as u64, block)?;
                    }
                }
                pos += n as u64;
            }
        }
        Ok(())
    }

    /// Write the metadata and close the image. Every cluster the file holds ends up with
    /// refcount 1 and the COPIED flag, the shape qemu-img expects of an image without
    /// snapshots.
    pub fn finish(self) -> Result<()> {
        let cs = Self::CS as usize;
        let mut next = self.next;
        // L2 tables, after the data.
        let mut l1 = vec![0u8; (self.l1_size * 8) as usize];
        let mut buf = vec![0u8; cs];
        for (idx, table) in self.l2 {
            for (i, &host) in table.iter().enumerate() {
                wbe64(
                    &mut buf,
                    i * 8,
                    if host == 0 { 0 } else { host | OFLAG_COPIED },
                );
            }
            self.file
                .write_all_at(&buf, next)
                .with_context(|| format!("writing an L2 table of {}", self.path.display()))?;
            wbe64(&mut l1, (idx as usize) * 8, next | OFLAG_COPIED);
            next += Self::CS;
        }
        // Refcount blocks, after the L2 tables. They count themselves too, so grow the
        // block count until it covers every cluster including the blocks.
        let clusters = next / Self::CS;
        let mut blocks = 1u64;
        loop {
            let need = (clusters + blocks).div_ceil(Self::RC_PER_BLOCK);
            if need <= blocks {
                break;
            }
            blocks = need;
        }
        if blocks > Self::L2_ENTRIES {
            bail!(
                "{}: image too large for a one-cluster refcount table",
                self.path.display()
            );
        }
        let total = clusters + blocks;
        let mut rct = vec![0u8; cs];
        for b in 0..blocks {
            let off = next + b * Self::CS;
            wbe64(&mut rct, (b * 8) as usize, off);
            buf.fill(0);
            let first = b * Self::RC_PER_BLOCK;
            let last = ((b + 1) * Self::RC_PER_BLOCK).min(total);
            for c in first..last {
                let i = ((c - first) * 2) as usize;
                buf[i..i + 2].copy_from_slice(&1u16.to_be_bytes());
            }
            self.file
                .write_all_at(&buf, off)
                .with_context(|| format!("writing a refcount block of {}", self.path.display()))?;
        }
        self.file
            .write_all_at(&rct, Self::CS)
            .with_context(|| format!("writing the refcount table of {}", self.path.display()))?;
        self.file
            .write_all_at(&l1, 2 * Self::CS)
            .with_context(|| format!("writing the L1 table of {}", self.path.display()))?;
        // The header last: until now the file has no magic and opens as nothing.
        let mut c0 = buf;
        c0.fill(0);
        c0[0..4].copy_from_slice(&MAGIC.to_be_bytes());
        wbe32(&mut c0, 4, 3); // version 3
        wbe32(&mut c0, 0x14, Self::CB); // cluster_bits
        wbe64(&mut c0, 0x18, self.virtual_size);
        wbe32(&mut c0, 0x24, self.l1_size as u32);
        wbe64(&mut c0, 0x28, 2 * Self::CS); // l1_table_offset
        wbe64(&mut c0, 0x30, Self::CS); // refcount_table_offset
        wbe32(&mut c0, 0x38, 1); // refcount_table_clusters
        wbe32(&mut c0, 0x60, 4); // refcount_order (16-bit refcounts)
        wbe32(&mut c0, 0x64, 112); // header_length (v3); no extensions, the end marker is zero
        self.file
            .write_all_at(&c0, 0)
            .with_context(|| format!("writing the header of {}", self.path.display()))?;
        Ok(())
    }
}

/// Write the image a `.vk_ro_img` `view` stands for into a sparse raw file at `out`, decoding
/// its chunks with a capped worker pool. For an export whose overlay holds nothing of its
/// own (see [`Qcow2::empty_lazy_backing`]), where the view is the whole content.
/// `dirs` as for [`flatten_to_raw`].
pub fn materialize_lazy_parallel(view: &Path, out: &Path, dirs: &ChunkDirs) -> Result<()> {
    let outf = File::create(out).with_context(|| format!("creating {}", out.display()))?;
    let img = VkRoImg::open(view, dirs)?;
    outf.set_len(img.manifest.total_size)
        .with_context(|| format!("sizing {}", out.display()))?;
    img.materialize_parallel(&mut |off, data| {
        outf.write_all_at(data, off)
            .with_context(|| format!("writing a chunk into {}", out.display()))
    })
}

/// Materialize a lazy image into an open qcow2 writer. `dirs` as for [`flatten_to_raw`].
pub fn materialize_lazy_into(view: &Path, w: &mut Qcow2Writer, dirs: &ChunkDirs) -> Result<()> {
    VkRoImg::open(view, dirs)?.materialize_parallel(&mut |off, data| w.write_at(off, data))
}

/// Flatten a chain into an open qcow2 writer in 64 KiB blocks, leaving zeros unallocated.
/// `dirs` as for [`flatten_to_raw`].
pub fn flatten_into(src: &Path, w: &mut Qcow2Writer, dirs: &ChunkDirs) -> Result<()> {
    const BLOCK: usize = 64 << 10;
    let mut q = Qcow2::open_held(src, dirs)?;
    let size = q.virtual_size();
    let regions = q.chain_data_extents()?;
    let mut buf = vec![0u8; 1 << 20];
    for (off, len) in regions {
        // Whole blocks, so a data run's zero tail stays a hole.
        let mut pos = off - off % BLOCK as u64;
        let end = (off + len).next_multiple_of(BLOCK as u64).min(size);
        while pos < end {
            let n = ((end - pos) as usize).min(buf.len());
            q.read_at(pos, &mut buf[..n])?;
            for (i, block) in buf[..n].chunks(BLOCK).enumerate() {
                if block.iter().any(|&b| b != 0) {
                    w.write_at(pos + (i * BLOCK) as u64, block)?;
                }
            }
            pos += n as u64;
        }
    }
    Ok(())
}

/// Write the image `view` stands for into a **standalone** sparse qcow2 at `out` — no backing
/// chain, so the result outlives whatever `view` was — created with `mode` (must not exist), and
/// hand back the still-open writer: the caller applies any fix-ups (an exported image gets its
/// journal this way) and then finishes it. A `.vk_ro_img` manifest is wrapped in an empty
/// overlay and flattened, a qcow2 chain is flattened, a raw image is imported; zero blocks stay
/// unallocated in every case. For a persistent root disk, which must not reference a tier
/// entry or per-run base that can go away.
///
/// As with [`materialize_to_raw`], a manifest's `out` must be a sibling of `view` unless `view`
/// is absolute: the scratch overlay is written beside `out`. `dirs` as for [`flatten_to_raw`].
pub fn materialize_standalone_open(
    view: &Path,
    out: &Path,
    mode: u32,
    dirs: &ChunkDirs,
) -> Result<Qcow2Writer> {
    let f = File::open(view).with_context(|| format!("opening {}", view.display()))?;
    // A manifest has no shape a reader takes directly; it is wrapped in an empty overlay and that
    // is flattened. The wrap path is fixed here but created inside the closure below (like
    // `materialize_to_raw`) so the cleanup runs even when `create_overlay` half-writes it.
    let wrap = matches!(sniff_kind(&f), ImageKind::Lazy).then(|| out.with_extension("wrap.qcow2"));
    let result = (|| -> Result<Qcow2Writer> {
        let src = match &wrap {
            Some(wrap) => {
                create_overlay(wrap, view)?;
                wrap.as_path()
            }
            None => view,
        };
        let sf = File::open(src).with_context(|| format!("opening {}", src.display()))?;
        match sniff_kind(&sf) {
            ImageKind::Raw => {
                let size = sf
                    .metadata()
                    .with_context(|| format!("sizing {}", src.display()))?
                    .len();
                let mut w = Qcow2Writer::create(out, size, mode)?;
                w.import_raw(src)?;
                Ok(w)
            }
            // A qcow2, or the overlay wrapped around a manifest: the chain reader flattens it.
            ImageKind::Qcow2 | ImageKind::Lazy => {
                let size = virtual_size(src)?;
                let mut w = Qcow2Writer::create(out, size, mode)?;
                flatten_into(src, &mut w, dirs)?;
                Ok(w)
            }
        }
    })();
    // The wrap is scratch either way, including after a half-written `create_overlay`.
    if let Some(wrap) = wrap {
        let _ = std::fs::remove_file(wrap);
    }
    result
}

/// Write the image `view` stands for into a raw file at `out`: a `.vk_ro_img` manifest (a lazy
/// chunk view of a cached stage) is wrapped in an empty overlay and flattened through the same
/// reader an export uses, a qcow2 is flattened directly, and a raw image is copied. For a caller
/// that needs a real filesystem where the build only has a view of one — `--debug`'s `e2fsck`
/// check, which is otherwise blind to everything the lazy restore path produces. `dirs` as for
/// [`flatten_to_raw`].
pub fn materialize_to_raw(view: &Path, out: &Path, dirs: &ChunkDirs) -> Result<()> {
    let mut f = File::open(view).with_context(|| format!("opening {}", view.display()))?;
    match sniff_kind(&f) {
        ImageKind::Lazy => {
            // No reader takes a bare manifest as an image; an empty overlay over it is the
            // shape a stage boots, so flatten that. Through the host reader (`VkRoImg`), not
            // the guest's `LazyChunkStorage` — what this checks is the manifest and the chunks
            // it names, not libkrun's own reader.
            let wrap = out.with_extension("wrap.qcow2");
            let created = create_overlay(&wrap, view);
            let flattened = created.and_then(|()| flatten_to_raw(&wrap, out, dirs));
            // The wrap is scratch either way, including after a half-written `create_overlay`.
            let _ = std::fs::remove_file(&wrap);
            flattened
        }
        ImageKind::Qcow2 => flatten_to_raw(view, out, dirs),
        ImageKind::Raw => {
            // Straight from the open fd, so the path is not resolved a second time.
            let mut o = File::create(out).with_context(|| format!("creating {}", out.display()))?;
            std::io::copy(&mut f, &mut o)
                .with_context(|| format!("copying {} to {}", view.display(), out.display()))?;
            Ok(())
        }
    }
}

/// Debug check (VIRTKIT_QCOW2_VERIFY): flatten `path` with `qemu-img convert` and compare
/// the native reader against it, reporting the first mismatching offset. Used to validate
/// the reader against real (VMM-written) captures during a build.
pub fn verify_against_convert(path: &Path) -> Result<()> {
    use std::io::Read;
    let flat = path.with_extension("verify.raw");
    let st = std::process::Command::new("qemu-img")
        .args(["convert", "-O", "raw"])
        .arg(path)
        .arg(&flat)
        .status()?;
    if !st.success() {
        bail!("verify: qemu-img convert failed");
    }
    // stream-compare in blocks (the image is many GiB — never load it all).
    let mut want_f = File::open(&flat)?;
    let mut q = Qcow2::open(path)?;
    const BLK: usize = 4 * 1024 * 1024;
    let mut wbuf = vec![0u8; BLK];
    let mut gbuf = vec![0u8; BLK];
    let mut off = 0u64;
    let size = q.virtual_size();
    let mut ok = true;
    while off < size {
        let n = (BLK as u64).min(size - off) as usize;
        want_f.read_exact(&mut wbuf[..n])?;
        q.read_at(off, &mut gbuf[..n])?;
        if wbuf[..n] != gbuf[..n] {
            let i = (0..n).find(|&i| wbuf[i] != gbuf[i]).unwrap();
            eprintln!(
                "qcow2-verify MISMATCH {} at offset {} (cluster {}): native={:#04x} convert={:#04x}",
                path.display(),
                off + i as u64,
                (off + i as u64) >> q.cluster_bits,
                gbuf[i],
                wbuf[i]
            );
            ok = false;
            break;
        }
        off += n as u64;
    }
    let _ = std::fs::remove_file(&flat);
    if ok {
        eprintln!("qcow2-verify OK {} ({} bytes)", path.display(), size);
    }
    Ok(())
}

/// A sequential [`std::io::Read`] over a `[start, start+len)` logical range of a qcow2 —
/// for streaming a region into a content-defined chunker without flattening to a raw.
pub struct RegionReader {
    q: Qcow2,
    pos: u64,
    end: u64,
}

impl RegionReader {
    pub fn new(q: Qcow2, start: u64, len: u64) -> Self {
        RegionReader {
            q,
            pos: start,
            end: start + len,
        }
    }
}

impl std::io::Read for RegionReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.end {
            return Ok(0);
        }
        let n = (buf.len() as u64).min(self.end - self.pos) as usize;
        self.q
            .read_at(self.pos, &mut buf[..n])
            .map_err(std::io::Error::other)?;
        self.pos += n as u64;
        Ok(n)
    }
}

/// The data extents (non-hole byte ranges) of a raw file, via `SEEK_DATA`/`SEEK_HOLE`.
fn raw_data_extents(f: &File) -> Result<Vec<(u64, u64)>> {
    use std::os::unix::io::AsRawFd;
    const SEEK_DATA: libc::c_int = 3;
    const SEEK_HOLE: libc::c_int = 4;
    let fd = f.as_raw_fd();
    let size = f.metadata()?.len();
    let mut out = Vec::new();
    let mut pos = 0i64;
    while (pos as u64) < size {
        let data = unsafe { libc::lseek(fd, pos, SEEK_DATA) };
        if data < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENXIO) {
                break; // no more data
            }
            // Treating any other error as a hole could discard the remaining data.
            return Err(err).context("finding the data extents of a raw image");
        }
        let hole = unsafe { libc::lseek(fd, data, SEEK_HOLE) };
        let end = if hole < 0 { size as i64 } else { hole };
        out.push((data as u64, (end - data) as u64));
        pos = end;
    }
    Ok(out)
}

/// Sort and coalesce overlapping/adjacent extents into a minimal non-overlapping set.
fn merge_extents(mut ext: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ext.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(ext.len());
    for (start, len) in ext {
        let end = start + len;
        match out.last_mut() {
            Some(last) if start <= last.0 + last.1 => {
                last.1 = (last.0 + last.1).max(end) - last.0;
            }
            _ => out.push((start, len)),
        }
    }
    out
}

/// What an image file's first bytes say it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageKind {
    /// A `.vk_ro_img` manifest — a lazy chunk view of a cached stage, not an image itself.
    Lazy,
    /// A qcow2, to be read through its format layer.
    Qcow2,
    /// Anything else: the bytes are the image.
    Raw,
}

/// Sniff `f`'s first eight bytes. A file shorter than that can be neither qcow2 nor a
/// `.vk_ro_img`, so it reads as raw. The longer `.vk_ro_img` magic is checked first — a qcow2
/// magic never collides with it (a `VkRoImg::open` on real qcow2 bytes would just fail its own
/// magic check anyway).
pub fn sniff_kind(f: &File) -> ImageKind {
    read_kind(f).unwrap_or(ImageKind::Raw)
}

/// [`sniff_kind`], but an error reading the magic is one. A file too short for one is raw.
fn read_kind(f: &File) -> std::io::Result<ImageKind> {
    let mut magic8 = [0u8; 8];
    match f.read_exact_at(&mut magic8, 0) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(ImageKind::Raw),
        Err(e) => return Err(e),
    }
    Ok(if &magic8 == crate::vk_ro_img::VK_RO_IMG_MAGIC {
        ImageKind::Lazy
    } else if be32(&magic8, 0) == MAGIC {
        ImageKind::Qcow2
    } else {
        ImageKind::Raw
    })
}

fn open_backing(path: &Path, dirs: &ChunkDirs) -> Result<Backing> {
    let f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    match sniff_kind(&f) {
        ImageKind::Lazy => Ok(Backing::Lazy(Box::new(VkRoImg::open(path, dirs)?))),
        ImageKind::Qcow2 => Ok(Backing::Qcow2(Box::new(Qcow2::open_file(f, path, dirs)?))),
        ImageKind::Raw => Ok(Backing::Raw(f)),
    }
}

/// A parsed `.vk_ro_img` manifest (see [`crate::vk_ro_img::write_vk_ro_img`] for the exact
/// byte layout), which opened nothing of the cache it names: enough for the Windows cache
/// sweep, which asks only what chunks a view reads ([`Self::digests`]).
pub struct ViewManifest {
    total_size: u64,
    layout: u8,
    cache_dir: PathBuf,
    chunks: Vec<VkRoChunk>,
}

/// A `.vk_ro_img` view attached to the directory its chunks are in. It is the second of two
/// readers: the guest's virtio-blk uses `third_party/libkrun`'s `LazyChunkStorage`. This one exists so a stage that never boots (or a
/// diff-push instruction snapshot) can be exported/diffed straight from the host, without
/// booting a guest just to decompress a chunk cache this process can read directly.
pub struct VkRoImg {
    manifest: ViewManifest,
    /// In the directory opened when the view was, whatever its path names since.
    chunks: Chunks,
    /// Index into the manifest's chunks of the one `last_data` holds — `read_at` is driven by
    /// `Qcow2::read_at`'s cluster-at-a-time loop, so consecutive calls usually land in the
    /// same or the next chunk; without this, a single 16 MiB chunk would be re-decompressed
    /// once per 64 KiB cluster. `None` while `last_data` holds nothing valid.
    last: Option<usize>,
    /// Buffer reused across sequential cache misses.
    last_data: Vec<u8>,
}

struct VkRoChunk {
    offset: u64,
    length: u32,
    codec: u8,
    digest: [u8; 32],
}

/// What one chunk takes in a manifest: its offset, length, codec and digest.
const CHUNK_ENTRY_SIZE: usize = 8 + 4 + 1 + 32;

impl ViewManifest {
    /// The manifest at `path`.
    pub fn read(path: &Path) -> Result<ViewManifest> {
        let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&bytes, path)
    }

    /// The manifest `bytes`, named `path` in errors.
    pub fn parse(bytes: &[u8], path: &Path) -> Result<ViewManifest> {
        let mut p = 0usize;
        let mut take = |n: usize| -> Result<&[u8]> {
            let end = p
                .checked_add(n)
                .filter(|&e| e <= bytes.len())
                .with_context(|| format!("{}: truncated .vk_ro_img", path.display()))?;
            let s = &bytes[p..end];
            p = end;
            Ok(s)
        };
        if take(8)? != crate::vk_ro_img::VK_RO_IMG_MAGIC.as_slice() {
            bail!("{}: not a .vk_ro_img manifest", path.display());
        }
        let total_size = u64::from_le_bytes(take(8)?.try_into().unwrap());
        let layout = take(1)?[0];
        // Reading an unknown layout as another would name chunks it does not hold.
        if !matches!(
            layout,
            crate::vk_ro_img::VK_RO_IMG_LAYOUT_FLAT | crate::vk_ro_img::VK_RO_IMG_LAYOUT_STORE_ROOT
        ) {
            bail!("{}: unknown chunk layout {layout}", path.display());
        }
        let cache_dir_len = u32::from_le_bytes(take(4)?.try_into().unwrap()) as usize;
        let cache_dir = PathBuf::from(
            std::str::from_utf8(take(cache_dir_len)?)
                .with_context(|| format!("{}: cache dir not utf-8", path.display()))?,
        );
        let chunk_count = u64::from_le_bytes(take(8)?.try_into().unwrap());
        // Checked before room is made for them: the count is read from the file.
        let table = 8 + 8 + 1 + 4 + cache_dir_len + 8;
        let chunk_count = usize::try_from(chunk_count)
            .ok()
            .filter(|n| n.saturating_mul(CHUNK_ENTRY_SIZE) <= bytes.len() - table)
            .with_context(|| {
                format!(
                    "{}: truncated .vk_ro_img, {chunk_count} chunks",
                    path.display()
                )
            })?;
        let mut chunks = Vec::with_capacity(chunk_count);
        let mut expect_offset = 0u64;
        for _ in 0..chunk_count {
            let offset = u64::from_le_bytes(take(8)?.try_into().unwrap());
            let length = u32::from_le_bytes(take(4)?.try_into().unwrap());
            let codec = take(1)?[0];
            // Treating an unknown codec as raw could expose compressed bytes as image data.
            if !matches!(
                codec,
                crate::vk_ro_img::VK_RO_IMG_CODEC_ZSTD | crate::vk_ro_img::VK_RO_IMG_CODEC_RAW
            ) {
                bail!("{}: unknown chunk codec {codec}", path.display());
            }
            let digest: [u8; 32] = take(32)?.try_into().unwrap();
            // Chunks are offset-sorted and non-overlapping, but NOT necessarily contiguous: a
            // diff push can drop a region that went fully back to zero since its parent
            // instead of re-chunking it (`push_ext4_diff`) — a gap here reads as zero, exactly
            // like the eager reassembly path leaves it an untouched hole.
            if offset < expect_offset {
                bail!("{}: overlapping chunk at offset {offset}", path.display());
            }
            // `chunk_extents` promises non-empty ranges, so reject empty chunks at load time.
            if length == 0 {
                bail!("{}: empty chunk at offset {offset}", path.display());
            }
            expect_offset = offset
                .checked_add(length as u64)
                .with_context(|| format!("{}: chunk offset overflow", path.display()))?;
            chunks.push(VkRoChunk {
                offset,
                length,
                codec,
                digest,
            });
        }
        if expect_offset > total_size {
            bail!(
                "{}: chunks cover {expect_offset} bytes, expected at most {total_size}",
                path.display()
            );
        }
        Ok(ViewManifest {
            total_size,
            layout,
            cache_dir,
            chunks,
        })
    }

    /// The path of the cache directory the view was made over.
    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    /// The digests of the chunks this view reads, in offset order.
    pub fn digests(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.chunks.iter().map(|c| &c.digest)
    }

    /// Returns the sorted, non-overlapping, non-empty ranges this backing contributes to
    /// [`Qcow2::chain_data_extents`]. `open` validates these invariants, and `read_at` serves
    /// gaps as zero.
    fn chunk_extents(&self) -> Vec<(u64, u64)> {
        self.chunks
            .iter()
            .map(|c| (c.offset, u64::from(c.length)))
            .collect()
    }
}

impl VkRoImg {
    /// The view at `path`, attached to the directory `dirs` holds for it, else to the one its
    /// manifest names, opened now.
    pub fn open(path: &Path, dirs: &ChunkDirs) -> Result<VkRoImg> {
        let manifest = ViewManifest::read(path)?;
        let dir = dirs
            .open(path, &manifest.cache_dir)
            .with_context(|| format!("attaching {}", path.display()))?;
        Ok(Self::attach(manifest, dir))
    }

    /// The view `manifest` describes, its chunks read from `dir`.
    fn attach(manifest: ViewManifest, dir: Arc<Dir>) -> VkRoImg {
        VkRoImg {
            chunks: Chunks::new(dir, manifest.layout),
            manifest,
            last: None,
            last_data: Vec::new(),
        }
    }

    /// Read chunk `idx` from the cache directory into `buf` and check its length.
    /// Decode zstd and read raw chunks as stored. Concurrent callers supply their
    /// own buffers, which are reused when large enough.
    fn load_chunk(&self, idx: usize, buf: &mut Vec<u8>) -> Result<()> {
        let chunk = &self.manifest.chunks[idx];
        let (path, file) = self.chunks.open(chunk.codec, &chunk.digest);
        let reading = || format!("reading chunk {}", path.display());
        let file = file.with_context(reading)?;
        let zstd = chunk.codec == crate::vk_ro_img::VK_RO_IMG_CODEC_ZSTD;
        // Read at most the claimed length plus one byte to reject oversized chunks without
        // buffering them whole.
        let limit = chunk.length as usize + 1;
        let size = chunk_buffer_size(chunk.length);
        if buf.capacity() < size {
            // Replacing the allocation avoids copying the old chunk.
            *buf = Vec::with_capacity(size);
        }
        let read_failed = Cell::new(false);
        let loaded = if zstd {
            let source = ChunkFile {
                file: &file,
                failed: &read_failed,
            };
            vk_registry::zstd_reader(source).and_then(|d| fill(d, buf, size, limit))
        } else {
            // File reads can fill spare capacity without zeroing it first.
            buf.clear();
            (&file).take(limit as u64).read_to_end(buf).map(drop)
        };
        if let Err(e) = loaded {
            return if zstd && !read_failed.get() {
                Err(e).with_context(|| format!("zstd-decompressing chunk {}", path.display()))
            } else {
                Err(e).with_context(reading)
            };
        }
        if buf.len() != chunk.length as usize {
            // Report the file size for oversized raw chunks, or the bytes read if metadata fails.
            let got = match file.metadata() {
                Ok(meta) if !zstd && buf.len() == limit => meta.len(),
                _ => buf.len() as u64,
            };
            bail!(
                "chunk {}: decompressed to {got} bytes, expected {}",
                path.display(),
                chunk.length
            );
        }
        Ok(())
    }

    fn decode_chunk(&mut self, idx: usize) -> Result<&[u8]> {
        if self.last != Some(idx) {
            // A failed load can leave a partial chunk in the buffer.
            self.last = None;
            let mut data = std::mem::take(&mut self.last_data);
            let loaded = self.load_chunk(idx, &mut data);
            self.last_data = data;
            loaded?;
            self.last = Some(idx);
        }
        Ok(&self.last_data)
    }

    /// Decode chunks with a capped worker pool and feed 64 KiB nonzero blocks to `sink`
    /// on one thread.
    /// Parallelism targets per-chunk zstd work; positioned writes to one inode serialize.
    /// Chunks span many blocks, so skipping gaps and zeros preserves raw holes and
    /// unallocated qcow2 clusters without writing whole chunks.
    fn materialize_parallel(&self, sink: &mut dyn FnMut(u64, &[u8]) -> Result<()>) -> Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        const BLOCK: usize = 64 << 10;
        let next = AtomicUsize::new(0);
        let decode_err: std::sync::Mutex<Option<anyhow::Error>> = std::sync::Mutex::new(None);
        let workers = crate::vk_ro_img::chunk_workers(self.manifest.chunks.len());
        // Bounded: at most the channel's `workers` queued plus one blocked mid-`send` in
        // each decoder, so roughly twice that many buffers are in flight. The writer returns
        // buffers for reuse, with at most `ChunkBuffers::MAX_IDLE_BYTES` idle.
        let (tx, rx) = std::sync::mpsc::sync_channel::<(u64, Vec<u8>)>(workers);
        let buffers = ChunkBuffers::new(workers);
        std::thread::scope(|s| {
            for _ in 0..workers {
                let tx = tx.clone();
                let next = &next;
                let decode_err = &decode_err;
                let buffers = &buffers;
                s.spawn(move || {
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        if i >= self.manifest.chunks.len() {
                            break;
                        }
                        let mut data =
                            buffers.take(chunk_buffer_size(self.manifest.chunks[i].length));
                        match self.load_chunk(i, &mut data) {
                            // A closed channel means the writer gave up: stop too.
                            Ok(()) => {
                                if tx.send((self.manifest.chunks[i].offset, data)).is_err() {
                                    break;
                                }
                            }
                            Err(e) => {
                                let mut slot = decode_err.lock().unwrap();
                                if slot.is_none() {
                                    *slot = Some(e);
                                }
                                // stop the other decoders from starting new chunks.
                                next.store(self.manifest.chunks.len(), Ordering::Relaxed);
                                break;
                            }
                        }
                    }
                });
            }
            drop(tx);
            // The writer: runs of non-zero blocks go out as one write each, zero blocks are
            // skipped. Dropping `rx` on an error unblocks every decoder's next `send`.
            let mut write_err = None;
            for (base, data) in &rx {
                let mut run: Option<usize> = None; // start of the current non-zero run
                let mut flush = |start: usize, end: usize| -> Result<()> {
                    sink(base + start as u64, &data[start..end])
                };
                let mut result = Ok(());
                for (n, block) in data.chunks(BLOCK).enumerate() {
                    let start = n * BLOCK;
                    if block.iter().any(|&b| b != 0) {
                        run.get_or_insert(start);
                    } else if let Some(s) = run.take() {
                        result = flush(s, start);
                        if result.is_err() {
                            break;
                        }
                    }
                }
                if result.is_ok()
                    && let Some(s) = run
                {
                    result = flush(s, data.len());
                }
                if let Err(e) = result {
                    write_err = Some(e);
                    break;
                }
                buffers.put(data);
            }
            drop(rx);
            write_err
        })
        .map_or(Ok(()), Err)?;
        match decode_err.into_inner().unwrap() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Index of the first chunk that could contain or come after byte `pos` — either the
    /// chunk covering `pos`, or (if `pos` falls in a gap) the next chunk after the gap, or
    /// `chunks.len()` if `pos` is at or past the last chunk's end (a trailing gap to EOF).
    fn chunk_at(&self, pos: u64) -> usize {
        self.manifest
            .chunks
            .partition_point(|c| c.offset + c.length as u64 <= pos)
    }

    fn read_at(&mut self, offset: u64, dst: &mut [u8]) -> Result<()> {
        let end = offset
            .checked_add(dst.len() as u64)
            .context("read offset overflow")?;
        let mut pos = offset;
        while pos < end {
            if pos >= self.manifest.total_size {
                dst[(pos - offset) as usize..].fill(0);
                break;
            }
            let idx = self.chunk_at(pos);
            let in_gap =
                idx >= self.manifest.chunks.len() || self.manifest.chunks[idx].offset > pos;
            let copy_end = if in_gap {
                // A gap (dropped by a diff push because it went back to zero) reads as
                // zero, up to wherever the next chunk starts (or EOF).
                let gap_end = self
                    .manifest
                    .chunks
                    .get(idx)
                    .map(|c| c.offset)
                    .unwrap_or(self.manifest.total_size)
                    .min(end);
                dst[(pos - offset) as usize..(gap_end - offset) as usize].fill(0);
                gap_end
            } else {
                let (chunk_offset, chunk_length) = {
                    let c = &self.manifest.chunks[idx];
                    (c.offset, c.length as u64)
                };
                let chunk_end = chunk_offset + chunk_length;
                let copy_end = chunk_end.min(end);
                let data = self.decode_chunk(idx)?;
                let src = &data[(pos - chunk_offset) as usize..(copy_end - chunk_offset) as usize];
                let dst_start = (pos - offset) as usize;
                dst[dst_start..dst_start + src.len()].copy_from_slice(src);
                copy_end
            };
            pos = copy_end;
        }
        Ok(())
    }
}

/// Initial capacity covers the smaller of the claimed length and the largest chunk vk
/// writes, plus one byte to detect overruns. Larger chunks grow the buffer as needed.
fn chunk_buffer_size(length: u32) -> usize {
    (length as usize).min(crate::vk_ro_img::CDC_MAX) + 1
}

/// Overwrite `buf` with up to `limit` bytes from `src`, starting with `size` bytes of room.
/// The decoder needs initialized memory, so only newly exposed bytes need zeroing.
fn fill(mut src: impl Read, buf: &mut Vec<u8>, size: usize, limit: usize) -> io::Result<()> {
    debug_assert!(size <= limit);
    buf.resize(size, 0);
    let mut n = 0;
    let result = loop {
        if n == buf.len() {
            if n >= limit {
                break Ok(());
            }
            buf.resize(limit.min(n.saturating_mul(2)), 0);
        }
        match src.read(&mut buf[n..]) {
            Ok(0) => break Ok(()),
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => break Err(e),
        }
    };
    buf.truncate(n);
    result
}

/// Track file read errors through the zstd decoder so callers can identify their source.
struct ChunkFile<'a> {
    file: &'a File,
    failed: &'a Cell<bool>,
}

impl Read for ChunkFile<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut file = self.file;
        let result = file.read(buf);
        if result
            .as_ref()
            .is_err_and(|e| e.kind() != io::ErrorKind::Interrupted)
        {
            self.failed.set(true);
        }
        result
    }
}

/// Decoders reuse buffers the writer returns during one parallel materialization.
/// The pool keeps at most `max_idle` buffers with a combined capacity of at most
/// [`ChunkBuffers::MAX_IDLE_BYTES`]. It drops the oldest first and rejects buffers
/// larger than the largest chunk vk writes plus its overrun byte.
struct ChunkBuffers {
    /// Oldest first.
    idle: Mutex<VecDeque<Vec<u8>>>,
    max_idle: usize,
}

impl ChunkBuffers {
    const MAX_IDLE_BYTES: usize = 64 << 20;

    fn new(max_idle: usize) -> Self {
        ChunkBuffers {
            idle: Mutex::new(VecDeque::new()),
            max_idle,
        }
    }

    /// Each push or pop is complete or has made no change, so a poisoned lock is recovered.
    fn lock(&self) -> MutexGuard<'_, VecDeque<Vec<u8>>> {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take the smallest idle buffer that fits `size`, or an empty buffer if none fits.
    /// The guest cache retains decoded chunks across reads. Here even an oversized fit
    /// is released by the end of materialization.
    fn take(&self, size: usize) -> Vec<u8> {
        let mut idle = self.lock();
        let fit = idle
            .iter()
            .enumerate()
            .filter(|(_, b)| b.capacity() >= size)
            .min_by_key(|(_, b)| b.capacity())
            .map(|(i, _)| i);
        fit.and_then(|i| idle.remove(i)).unwrap_or_default()
    }

    /// Keep `buf` for a later chunk, dropping the oldest buffers to stay within the limits.
    fn put(&self, buf: Vec<u8>) {
        if buf.capacity() > crate::vk_ro_img::CDC_MAX + 1 {
            return;
        }
        let mut freed = Vec::new();
        {
            let mut idle = self.lock();
            let mut held: usize = idle.iter().map(Vec::capacity).sum();
            while idle.len() >= self.max_idle || held + buf.capacity() > Self::MAX_IDLE_BYTES {
                let Some(old) = idle.pop_front() else { break };
                held -= old.capacity();
                freed.push(old);
            }
            idle.push_back(buf);
        }
        // Freed outside the lock.
        drop(freed);
    }
}

/// The backing file the qcow2 header `h` of `file` (opened from `path`) names, resolved
/// relative to `path`: a path string at backing_file_offset.
fn read_backing_name(file: &File, h: &[u8], path: &Path) -> Result<Option<PathBuf>> {
    let backing_off = be64(h, 8);
    let backing_len = be32(h, 16) as usize;
    if backing_len > 4096 {
        bail!(
            "{}: implausible backing file name length {backing_len}",
            path.display()
        );
    }
    if backing_off == 0 || backing_len == 0 {
        return Ok(None);
    }
    let mut name = vec![0u8; backing_len];
    file.read_exact_at(&mut name, backing_off)
        .context("reading backing file name")?;
    let name = String::from_utf8(name).context("backing file name not utf-8")?;
    Ok(Some(resolve_backing(path, &name)))
}

/// The image `path` is an overlay over, from its header alone: `None` for one that stands on
/// nothing (a raw image, a `.vk_ro_img`, or a qcow2 without a backing file). Unlike
/// [`Qcow2::open`] it opens nothing down the chain, so a caller walks it one link at a time.
pub fn backing_name(path: &Path) -> Result<Option<PathBuf>> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let kind = read_kind(&file).with_context(|| format!("reading {}", path.display()))?;
    if kind != ImageKind::Qcow2 {
        return Ok(None);
    }
    // Up to the backing file name's length: magic, version, its offset, its length.
    let mut h = [0u8; 20];
    file.read_exact_at(&mut h, 0)
        .with_context(|| format!("reading qcow2 header of {}", path.display()))?;
    read_backing_name(&file, &h, path)
}

/// The last image of the backing chain of `disk`: `disk` itself when it has no backing.
pub fn chain_end(disk: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let mut visited = std::collections::HashSet::new();
    let mut disk = disk.to_path_buf();
    while let Some(backing) = backing_name(&disk)? {
        let meta = std::fs::metadata(&disk).with_context(|| format!("stat {}", disk.display()))?;
        if !visited.insert((meta.dev(), meta.ino())) {
            bail!("{}: its backing chain loops", disk.display());
        }
        disk = backing;
    }
    Ok(disk)
}

/// Resolve a backing-file name (often absolute, as this tool writes it) relative to the
/// referencing image's directory when it is relative.
fn resolve_backing(image: &Path, name: &str) -> std::path::PathBuf {
    let p = Path::new(name);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        image.parent().unwrap_or(Path::new(".")).join(p)
    }
}

/// Read from a raw backing at `off`, zero-filling any part past EOF.
/// Read `dst.len()` bytes at `off` from `f`, zero-filling anything past the file's end. Matches
/// imago's storage reader, which materializes only written bytes and returns zeros beyond EOF —
/// so a raw backing's holes and a qcow2 data cluster's unwritten tail both read as zeros.
fn read_at_or_zero(f: &File, off: u64, dst: &mut [u8]) -> Result<()> {
    let len = f.metadata().context("stat qcow2 image file")?.len();
    if off >= len {
        dst.fill(0);
        return Ok(());
    }
    let avail = ((len - off) as usize).min(dst.len());
    f.read_exact_at(&mut dst[..avail], off)?;
    dst[avail..].fill(0);
    Ok(())
}

fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes(b[o..o + 4].try_into().unwrap())
}
fn be64(b: &[u8], o: usize) -> u64 {
    u64::from_be_bytes(b[o..o + 8].try_into().unwrap())
}
fn wbe32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_be_bytes());
}
fn wbe64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    /// A view at `dir/<name>.vk_ro_img` of raw `chunks`, 64 KiB each one after the other, under
    /// the store root `cache`, each chunk in its shard or not as `sharded` says; and the
    /// digests, the first two hex digits of each `ab`.
    fn store_view(
        dir: &Path,
        name: &str,
        cache: &Path,
        chunks: &[&[u8]],
        sharded: bool,
    ) -> (PathBuf, Vec<[u8; 32]>) {
        let pool = cache.join("blobs/sha256");
        let mut entries = Vec::new();
        for (i, chunk) in chunks.iter().enumerate() {
            let mut digest = fake_digest(i as u8);
            digest[0] = 0xab;
            let at = match sharded {
                true => pool.join("ab"),
                false => pool.clone(),
            };
            std::fs::create_dir_all(&at).unwrap();
            std::fs::write(at.join(digest_hex(&digest)), chunk).unwrap();
            entries.push(crate::vk_ro_img::LazyChunk {
                offset: (i << 16) as u64,
                length: chunk.len() as u32,
                codec: crate::vk_ro_img::VK_RO_IMG_CODEC_RAW,
                digest,
            });
        }
        let view = dir.join(format!("{name}.vk_ro_img"));
        crate::vk_ro_img::write_vk_ro_img(
            &view,
            (chunks.len() << 16) as u64,
            crate::vk_ro_img::VK_RO_IMG_LAYOUT_STORE_ROOT,
            cache,
            &entries,
        )
        .unwrap();
        (view, entries.iter().map(|e| e.digest).collect())
    }

    /// The view at `path`, attached to the directory it names, which runs `hooks`.
    fn open_hooked(path: &Path, hooks: vk_fs::Hooks) -> VkRoImg {
        let manifest = ViewManifest::read(path).unwrap();
        let dir = Dir::open(&manifest.cache_dir).unwrap().with_hooks(hooks);
        VkRoImg::attach(manifest, Arc::new(dir))
    }

    /// A chunk moved into its shard while a read looks for it, as sharding the store does,
    /// after the look in the shard and before the look at its unsharded name, is found by
    /// the look in the shard after that: whether the chunk is moved, or its whole codec
    /// directory exchanged for a sharded one, as `migrate-layout` does.
    #[test]
    fn a_chunk_sharded_between_two_looks_is_found() {
        for exchanged in [false, true] {
            let dir = crate::testtmp::Scratch::dir(format!("vk-ro-img-sharded-{exchanged}"));
            let chunk: Vec<u8> = (0..1200u32).map(|i| (i % 241) as u8).collect();
            let (view, digests) = store_view(&dir, "moved", &dir, &[&chunk], false);
            let hex = digest_hex(&digests[0]);
            let blobs = Dir::open(&dir.join("blobs")).unwrap();
            let hooks = vk_fs::Hooks::new();
            hooks.once(::vk_ro_img::hook::MISSED, move || {
                let (from, to) = (blobs.at("sha256").join(&hex), Path::new("ab").join(&hex));
                if !exchanged {
                    blobs.dir_or_create("sha256/ab".as_ref(), 0o777)?;
                    return from.rename(&blobs.at("sha256").join(to));
                }
                blobs.dir_or_create("sharded/ab".as_ref(), 0o777)?;
                from.rename(&blobs.at("sharded").join(to))?;
                blobs.at("sharded").exchange(&blobs.at("sha256"))
            });
            let mut got = Vec::new();
            let view = open_hooked(&view, hooks);
            view.load_chunk(0, &mut got).unwrap();
            assert!(got == chunk);
            assert!(
                !dir.join("blobs/sha256")
                    .join(digest_hex(&digests[0]))
                    .exists()
            );
        }
    }

    /// An image whose first bytes cannot be read may have a backing; one too short for a magic
    /// has none.
    #[test]
    fn an_unreadable_image_is_not_the_end_of_a_chain() {
        let dir = crate::testtmp::Scratch::dir("vk-qcow2-unreadable");
        // A directory opens as a file does, and fails each read.
        assert!(backing_name(&dir).is_err());
        let short = dir.join("short.img");
        std::fs::write(&short, b"QFI").unwrap();
        assert_eq!(backing_name(&short).unwrap(), None);
    }

    /// Neither reader checks a chunk's digest, so the bytes a chain reads have to come from the
    /// cache directory it was opened over: one put in its place under the same path, holding
    /// other bytes of the same length under the same names, is never read.
    #[test]
    fn a_chain_reads_the_cache_directory_it_was_opened_over() {
        let dir = crate::testtmp::Scratch::dir("vk-ro-img-replaced");
        let cache = dir.join("cache");
        let (one, two) = (vec![1u8; 1 << 16], vec![2u8; 1 << 16]);
        let (view, digests) = store_view(&dir, "base", &cache, &[&one, &two], true);
        let (lower, upper) = (dir.join("lower.qcow2"), dir.join("upper.qcow2"));
        create_overlay(&lower, &view).unwrap();
        create_overlay(&upper, &lower).unwrap();
        let mut chain = Qcow2::open(&upper).unwrap();
        let mut got = vec![0u8; 1 << 16];
        chain.read_at(0, &mut got).unwrap();
        assert!(got == one);

        std::fs::rename(&cache, dir.join("away")).unwrap();
        let shard = cache.join("blobs/sha256/ab");
        std::fs::create_dir_all(&shard).unwrap();
        for digest in &digests {
            std::fs::write(shard.join(digest_hex(digest)), vec![9u8; 1 << 16]).unwrap();
        }
        // The second chunk was not loaded yet.
        chain.read_at(1 << 16, &mut got).unwrap();
        assert!(got == two);
        chain.read_at(0, &mut got).unwrap();
        assert!(got == one);
    }

    /// The chunk at its unsharded name is not read in place of one behind a symlink.
    #[test]
    fn a_shard_that_is_a_symlink_is_no_miss() {
        let dir = crate::testtmp::Scratch::dir("vk-ro-img-linked");
        let (view, digests) = store_view(&dir, "linked", &dir, &[&[7u8; 100]], false);
        let outside = dir.join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join(digest_hex(&digests[0])), [8u8; 100]).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("blobs/sha256/ab")).unwrap();
        let view = VkRoImg::open(&view, &ChunkDirs::default()).unwrap();
        let err = view.load_chunk(0, &mut Vec::new()).unwrap_err();
        let io = err.downcast_ref::<std::io::Error>().expect("an I/O error");
        assert!(vk_fs::is_refused_link(io), "{err:#}");
    }

    #[test]
    fn a_view_over_a_missing_cache_is_refused_when_opened() {
        let dir = crate::testtmp::Scratch::dir("vk-ro-img-gone");
        let (view, _) = store_view(&dir, "gone", &dir.join("cache"), &[&[7u8; 100]], false);
        std::fs::remove_dir_all(dir.join("cache")).unwrap();
        let Err(err) = VkRoImg::open(&view, &ChunkDirs::default()) else {
            panic!("a view over no cache opened");
        };
        assert!(
            format!("{err:#}").contains("opening the chunk cache"),
            "{err:#}"
        );
        // What only reads the manifest needs no cache.
        assert_eq!(ViewManifest::read(&view).unwrap().digests().count(), 1);
        create_overlay(&dir.join("over.qcow2"), &view).unwrap();
    }

    /// A look that fails other than by finding nothing fails the read: the chunk at its
    /// unsharded name is not read in its place.
    #[test]
    fn a_shard_that_cannot_be_read_is_no_miss() {
        let dir = crate::testtmp::Scratch::dir(format!("vk-ro-img-notdir-{}", std::process::id()));
        let chunk = vec![7u8; 100];
        let mut digest = fake_digest(6);
        digest[0] = 0xf3;
        let pool = dir.join("blobs/sha256");
        std::fs::create_dir_all(&pool).unwrap();
        std::fs::write(pool.join(digest_hex(&digest)), &chunk).unwrap();
        std::fs::write(pool.join("f3"), b"not a directory").unwrap();
        let manifest = dir.join("notdir.vk_ro_img");
        crate::vk_ro_img::write_vk_ro_img(
            &manifest,
            chunk.len() as u64,
            crate::vk_ro_img::VK_RO_IMG_LAYOUT_STORE_ROOT,
            &dir,
            &[crate::vk_ro_img::LazyChunk {
                offset: 0,
                length: chunk.len() as u32,
                codec: crate::vk_ro_img::VK_RO_IMG_CODEC_RAW,
                digest,
            }],
        )
        .unwrap();
        let view = VkRoImg::open(&manifest, &ChunkDirs::default()).unwrap();
        let err = view.load_chunk(0, &mut Vec::new()).unwrap_err();
        let io = err.downcast_ref::<std::io::Error>().expect("an I/O error");
        assert_eq!(io.kind(), std::io::ErrorKind::NotADirectory, "{err:#}");
    }

    #[test]
    fn a_view_naming_an_unknown_layout_is_refused() {
        let dir = crate::testtmp::Scratch::dir(format!("vk-ro-img-layout-{}", std::process::id()));
        let manifest = dir.join("odd.vk_ro_img");
        crate::vk_ro_img::write_vk_ro_img(&manifest, 0, 2, &dir, &[]).unwrap();
        let Err(err) = VkRoImg::open(&manifest, &ChunkDirs::default()) else {
            panic!("a view naming layout 2 opened");
        };
        assert!(
            format!("{err:#}").contains("unknown chunk layout 2"),
            "{err:#}"
        );
    }

    fn have(tool: &str) -> bool {
        Command::new(tool)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    /// A lazy-restored base's flatten must reassemble byte-exactly even when its chunks
    /// aren't cluster-aligned (content-defined chunking never aligns to the qcow2 cluster
    /// size, unlike a hand-built test fixture that might accidentally do so): wrap a
    /// `.vk_ro_img` (two chunks with a gap between them, like a real base image after
    /// hole-skipping push) in an empty overlay exactly like `wrap_base` does for a lazy
    /// cache restore, then flatten it exactly like the final `vk build --out` export does,
    /// and check the bytes round-trip.
    #[test]
    fn flatten_matches_expected_over_lazy_backing() {
        let dir =
            crate::testtmp::root().join(format!("vk-qcow2-lazy-flatten-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cache_dir = dir.join("chunks");
        std::fs::create_dir_all(&cache_dir).unwrap();

        fn hex(d: &[u8; 32]) -> String {
            d.iter().map(|b| format!("{b:02x}")).collect()
        }

        // chunk_a spans several 64 KiB clusters and is NOT cluster-aligned in length;
        // chunk_b likewise, at an offset that isn't cluster-aligned either — content-defined
        // chunking (FastCDC) never aligns to the qcow2 cluster size.
        let chunk_a: Vec<u8> = (0..70_003u32).map(|i| (i % 251) as u8).collect();
        let chunk_b: Vec<u8> = (0..70_111u32).map(|i| ((i * 7) % 251) as u8).collect();
        let digest_a = {
            let mut d = [0u8; 32];
            d[31] = 1;
            d
        };
        let digest_b = {
            let mut d = [0u8; 32];
            d[31] = 2;
            d
        };
        std::fs::write(cache_dir.join(hex(&digest_a)), &chunk_a).unwrap();
        std::fs::write(cache_dir.join(hex(&digest_b)), &chunk_b).unwrap();

        let chunk_b_offset: u64 = 150_007; // deliberately not cluster-aligned
        let total_size: u64 = 300_000;
        let chunks = vec![
            crate::vk_ro_img::LazyChunk {
                offset: 0,
                length: chunk_a.len() as u32,
                codec: crate::vk_ro_img::VK_RO_IMG_CODEC_RAW,
                digest: digest_a,
            },
            crate::vk_ro_img::LazyChunk {
                offset: chunk_b_offset,
                length: chunk_b.len() as u32,
                codec: crate::vk_ro_img::VK_RO_IMG_CODEC_RAW,
                digest: digest_b,
            },
        ];
        let manifest = dir.join("base.vk_ro_img");
        crate::vk_ro_img::write_vk_ro_img(
            &manifest,
            total_size,
            crate::vk_ro_img::VK_RO_IMG_LAYOUT_FLAT,
            &cache_dir,
            &chunks,
        )
        .unwrap();

        // wrap in an empty overlay, exactly like `wrap_base` does for a lazy cache restore.
        let overlay = dir.join("ovl.qcow2");
        create_overlay(&overlay, &manifest).unwrap();

        let out = dir.join("flat.raw");
        flatten_to_raw(&overlay, &out, &ChunkDirs::default()).unwrap();

        let mut want = vec![0u8; total_size as usize];
        want[0..chunk_a.len()].copy_from_slice(&chunk_a);
        want[chunk_b_offset as usize..chunk_b_offset as usize + chunk_b.len()]
            .copy_from_slice(&chunk_b);

        let got = std::fs::read(&out).unwrap();
        assert_eq!(got.len(), want.len(), "flattened image has the wrong size");
        for (i, (g, w)) in got.iter().zip(want.iter()).enumerate() {
            assert_eq!(g, w, "mismatch at byte offset {i}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    // Build a raw backing + a qcow2 overlay that overwrites one cluster, then check the
    // native reader matches `qemu-img convert` byte-for-byte and reports the right extents.
    #[test]
    fn reads_overlay_over_raw_backing() {
        if !have("qemu-img") || !have("qemu-io") {
            eprintln!("skipping: qemu-img/qemu-io not available");
            return;
        }
        let dir = crate::testtmp::root().join(format!("vk-qcow2-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let base = dir.join("base.raw");
        let overlay = dir.join("ovl.qcow2");
        let flat = dir.join("flat.raw");
        // 256 KiB raw backing filled with 0xAA.
        std::fs::write(&base, vec![0xAAu8; 256 * 1024]).unwrap();
        assert!(
            Command::new("qemu-img")
                .args(["create", "-q", "-f", "qcow2", "-F", "raw", "-b"])
                .arg(&base)
                .arg(&overlay)
                .status()
                .unwrap()
                .success()
        );
        // overwrite the 2nd 64 KiB cluster with 0xBB.
        assert!(
            Command::new("qemu-io")
                .args(["-c", "write -P 0xBB 65536 65536"])
                .arg(&overlay)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("qemu-img")
                .args(["convert", "-O", "raw"])
                .arg(&overlay)
                .arg(&flat)
                .status()
                .unwrap()
                .success()
        );
        let want = std::fs::read(&flat).unwrap();
        let mut q = Qcow2::open(&overlay).unwrap();
        assert_eq!(q.virtual_size(), 256 * 1024);
        let mut got = vec![0u8; want.len()];
        q.read_at(0, &mut got).unwrap();
        assert_eq!(got, want, "native read must match qemu-img convert");
        // the overlay owns exactly the overwritten cluster.
        assert_eq!(q.data_extents().unwrap(), vec![(65536, 65536)]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Build the shape left by `fstrim`: a six-cluster chain with a qcow2 base holding 0xAA in
    /// clusters 0-2 and holes after them. Its overlay writes clusters 1 and 5 and zeroes cluster
    /// 2 over base data and cluster 4 over a base hole. Return `None` when qemu is unavailable.
    fn trimmed_overlay(dir: &Path) -> Option<PathBuf> {
        if !have("qemu-img") || !have("qemu-io") {
            eprintln!("skipping: qemu-img/qemu-io not available");
            return None;
        }
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).unwrap();
        let base = dir.join("base.qcow2");
        let overlay = dir.join("ovl.qcow2");
        assert!(
            Command::new("qemu-img")
                .args(["create", "-q", "-f", "qcow2"])
                .arg(&base)
                .arg("384k")
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("qemu-io")
                .args(["-c", "write -P 0xAA 0 196608"])
                .arg(&base)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("qemu-img")
                .args(["create", "-q", "-f", "qcow2", "-F", "qcow2", "-b"])
                .arg(&base)
                .arg(&overlay)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("qemu-io")
                .args([
                    "-c",
                    "write -P 0xBB 65536 65536",
                    "-c",
                    "write -z 131072 65536",
                    "-c",
                    "write -z 262144 65536",
                    "-c",
                    "write -P 0xCC 327680 65536",
                ])
                .arg(&overlay)
                .status()
                .unwrap()
                .success()
        );
        Some(overlay)
    }

    // A trim over a backing leaves explicit-zero clusters. `own_extents` keeps them separate
    // from stored data so the static cache push does not read ranges that are zero by definition.
    // `data_extents` still reports the union, while the chain walk drops zero clusters over
    // backing holes.
    #[test]
    fn own_extents_separates_zero_clusters_from_data() {
        let dir = crate::testtmp::root().join(format!("vk-qcow2-own-{}", std::process::id()));
        let Some(overlay) = trimmed_overlay(&dir) else {
            return;
        };

        let mut q = Qcow2::open(&overlay).unwrap();
        // Neither list coalesces across the other's clusters: cluster 5's data must not be
        // absorbed by the zero extent that ends where it begins (cluster 4), and vice versa.
        assert_eq!(
            q.own_extents().unwrap(),
            (
                vec![(65536, 65536), (327680, 65536)],
                vec![(131072, 65536), (262144, 65536)]
            ),
            "the written clusters are data, the zeroed ones holes"
        );
        assert_eq!(
            q.data_extents().unwrap(),
            vec![(65536, 131072), (262144, 131072)],
            "data_extents must still report both kinds, coalesced"
        );
        // Cluster 2's zero masks base data, so the backing keeps that range in the chain set;
        // cluster 4's has nothing under it and drops out — the saving this commit is about.
        assert_eq!(
            q.chain_data_extents().unwrap(),
            vec![(0, 196608), (327680, 65536)],
            "a zero cluster over a hole leaves the chain set, one over data does not"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    // The chain walk omits an overlay's zero clusters. Verify that flattening still masks the
    // backing bytes beneath them, using qemu's conversion as the reference.
    #[test]
    fn flatten_masks_a_backing_under_a_zero_cluster() {
        let dir = crate::testtmp::root().join(format!("vk-qcow2-mask-{}", std::process::id()));
        let Some(overlay) = trimmed_overlay(&dir) else {
            return;
        };

        let flat = dir.join("flat.raw");
        let want = dir.join("want.raw");
        flatten_to_raw(&overlay, &flat, &ChunkDirs::default()).unwrap();
        assert!(
            Command::new("qemu-img")
                .args(["convert", "-O", "raw"])
                .arg(&overlay)
                .arg(&want)
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(
            std::fs::read(&flat).unwrap(),
            std::fs::read(&want).unwrap(),
            "a flattened trimmed overlay must match qemu-img convert"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    // A commit into a copy of the raw base reads as the overlay: written clusters carry the
    // overlay's bytes, zeroed ones and all-zero data become holes, the rest stays the base's.
    #[test]
    fn a_commit_into_the_raw_base_reads_as_the_overlay() {
        if !have("qemu-img") || !have("qemu-io") {
            eprintln!("skipping: qemu-img/qemu-io not available");
            return;
        }
        let dir = crate::testtmp::root().join(format!("vk-qcow2-commit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let base = dir.join("base.raw");
        let mut bytes = vec![0xAAu8; 3 * 65536];
        bytes.resize(6 * 65536, 0);
        std::fs::write(&base, &bytes).unwrap();
        let overlay = dir.join("ovl.qcow2");
        create_overlay(&overlay, &base).unwrap();
        assert!(
            Command::new("qemu-io")
                .args([
                    "-c",
                    "write -P 0xBB 65536 65536",
                    "-c",
                    "write -z 131072 65536",
                    "-c",
                    "write -P 0 196608 65536",
                    "-c",
                    "write -P 0xCC 327680 4096",
                ])
                .arg(&overlay)
                .status()
                .unwrap()
                .success()
        );
        let want = dir.join("want.raw");
        assert!(
            Command::new("qemu-img")
                .args(["convert", "-O", "raw"])
                .arg(&overlay)
                .arg(&want)
                .status()
                .unwrap()
                .success()
        );

        let copy = dir.join("copy.raw");
        std::fs::copy(&base, &copy).unwrap();
        let raw = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&copy)
            .unwrap();
        commit_to_raw(&overlay, &raw, &ChunkDirs::default()).unwrap();
        assert_eq!(
            std::fs::read(&copy).unwrap(),
            std::fs::read(&want).unwrap(),
            "the committed base must read as the overlay"
        );
        let data = raw_data_extents(&raw).unwrap();
        assert!(
            data.iter().all(|&(o, l)| o + l <= 131072 || o >= 262144),
            "the zeroed cluster and the all-zero one are holes: {data:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    // imago writes only the bytes the guest sent, so an allocated tail cluster can be physically
    // short in the file (its unwritten remainder never materialized). A read of that cluster must
    // return the written prefix then zeros — matching imago's own reader — not fail a strict read.
    #[test]
    fn short_tail_data_cluster_reads_as_prefix_then_zeros() {
        if !have("qemu-img") || !have("qemu-io") {
            eprintln!("skipping: qemu-img/qemu-io not available");
            return;
        }
        let dir = crate::testtmp::root().join(format!("vk-qcow2-short-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let overlay = dir.join("ovl.qcow2");
        // A 256 KiB qcow2 with no backing; write one full 64 KiB data cluster at offset 0.
        assert!(
            Command::new("qemu-img")
                .args(["create", "-q", "-f", "qcow2"])
                .arg(&overlay)
                .arg("256K")
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("qemu-io")
                .args(["-c", "write -P 0xBB 0 65536"])
                .arg(&overlay)
                .status()
                .unwrap()
                .success()
        );
        // Truncate the tail (the data cluster sits at the end of the file) so only 32 KiB of the
        // cluster remains materialized — the state imago leaves after a partial write.
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(&overlay)
            .unwrap();
        let len = f.metadata().unwrap().len();
        f.set_len(len - 32 * 1024).unwrap();
        drop(f);

        let mut q = Qcow2::open(&overlay).unwrap();
        let mut got = vec![0x11u8; 65536];
        // Must not error on the short cluster.
        q.read_at(0, &mut got).unwrap();
        assert!(
            got[..32 * 1024].iter().all(|&b| b == 0xBB),
            "the materialized prefix must read back as written"
        );
        assert!(
            got[32 * 1024..].iter().all(|&b| b == 0),
            "the unwritten remainder past EOF must read back as zeros"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // flatten_to_raw must byte-match `qemu-img convert -O raw` over a chain.
    #[test]
    fn flatten_matches_qemu_convert() {
        if !have("qemu-img") || !have("qemu-io") {
            eprintln!("skipping: qemu-img/qemu-io not available");
            return;
        }
        let dir = crate::testtmp::root().join(format!("vk-qcow2-flat-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let base = dir.join("base.raw");
        let mid = dir.join("mid.qcow2");
        let top = dir.join("top.qcow2");
        let want = dir.join("want.raw");
        let got = dir.join("got.raw");
        std::fs::write(&base, vec![0xAAu8; 4 * 1024 * 1024]).unwrap();
        let create = |img: &Path, backing: &Path, bfmt: &str| {
            assert!(
                Command::new("qemu-img")
                    .args(["create", "-q", "-f", "qcow2", "-F", bfmt, "-b"])
                    .arg(backing)
                    .arg(img)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        create(&mid, &base, "raw");
        assert!(
            Command::new("qemu-io")
                .args(["-c", "write -P 0xBB 1048576 65536"])
                .arg(&mid)
                .status()
                .unwrap()
                .success()
        );
        create(&top, &mid, "qcow2");
        assert!(
            Command::new("qemu-io")
                .args(["-c", "write -P 0xCC 3145728 65536"])
                .arg(&top)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("qemu-img")
                .args(["convert", "-O", "raw"])
                .arg(&top)
                .arg(&want)
                .status()
                .unwrap()
                .success()
        );
        flatten_to_raw(&top, &got, &ChunkDirs::default()).unwrap();
        assert_eq!(
            std::fs::read(&got).unwrap(),
            std::fs::read(&want).unwrap(),
            "flatten_to_raw must match qemu-img convert"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // A deep chain with an EMPTY intermediate overlay (capture -> empty -> mid -> raw),
    // exactly the forked-stage shape: the boot-overlay copy backs a freshly-forked (still
    // empty) stage qcow2 that backs the committed parent. Base data must resolve through the
    // empty level, not read as zero.
    #[test]
    fn reads_through_empty_intermediate() {
        if !have("qemu-img") || !have("qemu-io") {
            eprintln!("skipping: qemu-img/qemu-io not available");
            return;
        }
        let dir = crate::testtmp::root().join(format!("vk-qcow2-test3-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let base = dir.join("base.raw");
        let mid = dir.join("mid.qcow2");
        let empty = dir.join("empty.qcow2");
        let top = dir.join("top.qcow2");
        let flat = dir.join("flat.raw");
        // base: 0xAA at 0, 2 MiB, 6 MiB across an 8 MiB image; holes elsewhere.
        {
            let f = std::fs::File::create(&base).unwrap();
            f.set_len(8 * 1024 * 1024).unwrap();
            for off in [0u64, 2 << 20, 6 << 20] {
                f.write_all_at(&[0xAA; 65536], off).unwrap();
            }
        }
        let create = |img: &Path, backing: &Path, bfmt: &str| {
            assert!(
                Command::new("qemu-img")
                    .args(["create", "-q", "-f", "qcow2", "-F", bfmt, "-b"])
                    .arg(backing)
                    .arg(img)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        create(&mid, &base, "raw");
        // mid overwrites the 4 MiB cluster with 0xBB.
        assert!(
            Command::new("qemu-io")
                .args(["-c", "write -P 0xBB 4194304 65536"])
                .arg(&mid)
                .status()
                .unwrap()
                .success()
        );
        create(&empty, &mid, "qcow2"); // intentionally left empty
        create(&top, &empty, "qcow2");
        // top overwrites the 1 MiB cluster with 0xCC.
        assert!(
            Command::new("qemu-io")
                .args(["-c", "write -P 0xCC 1048576 65536"])
                .arg(&top)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("qemu-img")
                .args(["convert", "-O", "raw"])
                .arg(&top)
                .arg(&flat)
                .status()
                .unwrap()
                .success()
        );
        let want = std::fs::read(&flat).unwrap();
        let mut q = Qcow2::open(&top).unwrap();
        let mut got = vec![0u8; want.len()];
        q.read_at(0, &mut got).unwrap();
        assert_eq!(
            got, want,
            "must resolve base data through the empty intermediate"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // A 2-level qcow2 chain (top -> mid -> raw) larger than one L2 table (>512 MiB so the
    // L1 has multiple entries), with writes at high offsets in each layer — exercises
    // backing-chain recursion and L1 indexing, which the forked-stage build hits.
    #[test]
    fn reads_two_level_chain_multi_l2() {
        if !have("qemu-img") || !have("qemu-io") {
            eprintln!("skipping: qemu-img/qemu-io not available");
            return;
        }
        let dir = crate::testtmp::root().join(format!("vk-qcow2-test2-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let base = dir.join("base.raw");
        let mid = dir.join("mid.qcow2");
        let top = dir.join("top.qcow2");
        let flat = dir.join("flat.raw");
        let sz = 768 * 1024 * 1024u64; // > 512 MiB => >1 L1 entry at 64K clusters
        // base: 0xAA at offset 0 and near 600 MiB (second L1 region), holes elsewhere.
        {
            let f = std::fs::File::create(&base).unwrap();
            f.set_len(sz).unwrap();
            f.write_all_at(&[0xAA; 65536], 0).unwrap();
            f.write_all_at(&[0xAA; 65536], 600 * 1024 * 1024).unwrap();
        }
        let create = |img: &Path, backing: &Path, bfmt: &str| {
            assert!(
                Command::new("qemu-img")
                    .args(["create", "-q", "-f", "qcow2", "-F", bfmt, "-b"])
                    .arg(backing)
                    .arg(img)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        create(&mid, &base, "raw");
        // mid overwrites a cluster in the second L1 region (~601 MiB) with 0xBB.
        assert!(
            Command::new("qemu-io")
                .args(["-c", &format!("write -P 0xBB {} 65536", 601 * 1024 * 1024)])
                .arg(&mid)
                .status()
                .unwrap()
                .success()
        );
        create(&top, &mid, "qcow2");
        // top overwrites a cluster at 128 KiB (first L1 region) with 0xCC.
        assert!(
            Command::new("qemu-io")
                .args(["-c", "write -P 0xCC 131072 65536"])
                .arg(&top)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("qemu-img")
                .args(["convert", "-O", "raw"])
                .arg(&top)
                .arg(&flat)
                .status()
                .unwrap()
                .success()
        );
        let want = std::fs::read(&flat).unwrap();
        let mut q = Qcow2::open(&top).unwrap();
        // read in odd-sized chunks crossing cluster + L1 boundaries.
        let mut got = vec![0u8; want.len()];
        let mut pos = 0usize;
        while pos < got.len() {
            let n = (100_003).min(got.len() - pos);
            q.read_at(pos as u64, &mut got[pos..pos + n]).unwrap();
            pos += n;
        }
        assert_eq!(
            got, want,
            "native read of a 2-level chain must match qemu-img"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // create_overlay must produce an overlay qemu accepts (qemu-img check clean) and that is
    // writable+readable: write through qemu-io, then both qemu-img convert and the native
    // reader must agree. Covers both a raw backing and a qcow2 backing.
    #[test]
    fn create_overlay_is_qemu_compatible() {
        if !have("qemu-img") || !have("qemu-io") {
            eprintln!("skipping: qemu-img/qemu-io not available");
            return;
        }
        let dir = crate::testtmp::root().join(format!("vk-qcow2-mk-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let check = |img: &Path| {
            assert!(
                Command::new("qemu-img")
                    .arg("check")
                    .arg(img)
                    .status()
                    .unwrap()
                    .success(),
                "qemu-img check must pass on {}",
                img.display()
            );
        };
        let roundtrip = |dir: &Path, backing: &Path, vsize: u64, tag: &str| {
            let overlay = dir.join(format!("ovl-{tag}.qcow2"));
            let flat = dir.join(format!("flat-{tag}.raw"));
            create_overlay(&overlay, backing).unwrap();
            check(&overlay);
            // a fresh overlay reads back exactly as its backing.
            assert_eq!(Qcow2::open(&overlay).unwrap().virtual_size(), vsize);
            // write a cluster near the end (forces an L2 alloc + refcount growth).
            let woff = vsize - 65536;
            assert!(
                Command::new("qemu-io")
                    .args(["-c", &format!("write -P 0xCC {woff} 65536")])
                    .arg(&overlay)
                    .status()
                    .unwrap()
                    .success()
            );
            check(&overlay);
            assert!(
                Command::new("qemu-img")
                    .args(["convert", "-O", "raw"])
                    .arg(&overlay)
                    .arg(&flat)
                    .status()
                    .unwrap()
                    .success()
            );
            let want = std::fs::read(&flat).unwrap();
            let mut q = Qcow2::open(&overlay).unwrap();
            let mut got = vec![0u8; want.len()];
            q.read_at(0, &mut got).unwrap();
            assert_eq!(
                got, want,
                "native read of created overlay ({tag}) must match qemu"
            );
        };
        // raw backing: 4 MiB of 0xAA.
        let raw = dir.join("base.raw");
        std::fs::write(&raw, vec![0xAAu8; 4 * 1024 * 1024]).unwrap();
        roundtrip(&dir, &raw, 4 * 1024 * 1024, "raw");
        // qcow2 backing: a >512 MiB image so the overlay needs a multi-cluster L1.
        let qbase = dir.join("qbase.qcow2");
        assert!(
            Command::new("qemu-img")
                .args(["create", "-q", "-f", "qcow2"])
                .arg(&qbase)
                .arg("768M")
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("qemu-io")
                .args(["-c", "write -P 0xDD 0 65536"])
                .arg(&qbase)
                .status()
                .unwrap()
                .success()
        );
        roundtrip(&dir, &qbase, 768 * 1024 * 1024, "qcow2");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A digest of its own for each `n`, in a shard of its own: some with letters in its name.
    fn fake_digest(n: u8) -> [u8; 32] {
        let mut d = [0u8; 32];
        d[0] = n.wrapping_mul(0x9d);
        d[31] = n;
        d
    }

    fn digest_hex(digest: &[u8; 32]) -> String {
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The point of materializing a view is that `e2fsck` can then check it, so check that end
    /// to end: a real ext4, chunked into a manifest the way a cache restore writes one, must come
    /// back through `materialize_to_raw` as a filesystem `e2fsck` accepts. Byte equality (the
    /// test below) does not prove the manifest describes something mountable.
    #[test]
    fn a_materialized_view_is_a_filesystem_fsck_accepts() {
        let dir = crate::testtmp::Scratch::dir(format!("vk-materialize-fs-{}", std::process::id()));

        let fs = dir.join("stage.ext4");
        crate::ext4::build_empty(&fs, 1024).unwrap();
        let image = std::fs::read(&fs).unwrap();

        // Two chunks, one per codec, splitting the image on a block boundary.
        let split = image.len() / 2 / 4096 * 4096;
        let (head, tail) = image.split_at(split);
        let (digest_head, digest_tail) = (fake_digest(21), fake_digest(22));
        std::fs::write(
            dir.join(digest_hex(&digest_head)),
            zstd::encode_all(head, 3).unwrap(),
        )
        .unwrap();
        std::fs::write(dir.join(digest_hex(&digest_tail)), tail).unwrap();

        let manifest = dir.join("stage.vk_ro_img");
        crate::vk_ro_img::write_vk_ro_img(
            &manifest,
            image.len() as u64,
            crate::vk_ro_img::VK_RO_IMG_LAYOUT_FLAT,
            &dir,
            &[
                crate::vk_ro_img::LazyChunk {
                    offset: 0,
                    length: head.len() as u32,
                    codec: crate::vk_ro_img::VK_RO_IMG_CODEC_ZSTD,
                    digest: digest_head,
                },
                crate::vk_ro_img::LazyChunk {
                    offset: split as u64,
                    length: tail.len() as u32,
                    codec: crate::vk_ro_img::VK_RO_IMG_CODEC_RAW,
                    digest: digest_tail,
                },
            ],
        )
        .unwrap();

        let out = dir.join("materialized.ext4");
        materialize_to_raw(&manifest, &out, &ChunkDirs::default()).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), image);
        // `Skipped` is a pass in production too (no `e2fsck` on the host); only corruption fails.
        match crate::ext4::fsck(&out) {
            crate::ext4::FsckResult::Clean | crate::ext4::FsckResult::Skipped(_) => (),
            crate::ext4::FsckResult::Corrupt(report) => {
                panic!("a materialized view must be a clean ext4:\n{report}")
            }
        }
    }

    /// `materialize_to_raw` must turn a `.vk_ro_img` into exactly the image it stands for —
    /// that is what lets `--debug`'s `e2fsck` check a lazily restored stage instead of the
    /// eager reassembly it used to substitute in. Covers the manifest path (via an overlay,
    /// as a stage boots it) and the plain-raw passthrough.
    #[test]
    fn materialize_to_raw_reproduces_a_lazy_view() {
        let dir = crate::testtmp::root().join(format!("vk-materialize-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Two chunks with a gap between them, as a diff push leaves one.
        let chunk_a: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
        let chunk_b: Vec<u8> = (0..30_000u32).map(|i| ((i * 13 + 5) % 251) as u8).collect();
        let digest_a = fake_digest(7);
        let digest_b = fake_digest(8);
        std::fs::write(
            dir.join(digest_hex(&digest_a)),
            zstd::encode_all(&chunk_a[..], 3).unwrap(),
        )
        .unwrap();
        std::fs::write(dir.join(digest_hex(&digest_b)), &chunk_b).unwrap();

        let gap = 20_000u64;
        let b_off = chunk_a.len() as u64 + gap;
        let total_size = b_off + chunk_b.len() as u64 + 4096;
        let manifest = dir.join("stage.vk_ro_img");
        crate::vk_ro_img::write_vk_ro_img(
            &manifest,
            total_size,
            crate::vk_ro_img::VK_RO_IMG_LAYOUT_FLAT,
            &dir,
            &[
                crate::vk_ro_img::LazyChunk {
                    offset: 0,
                    length: chunk_a.len() as u32,
                    codec: crate::vk_ro_img::VK_RO_IMG_CODEC_ZSTD,
                    digest: digest_a,
                },
                crate::vk_ro_img::LazyChunk {
                    offset: b_off,
                    length: chunk_b.len() as u32,
                    codec: crate::vk_ro_img::VK_RO_IMG_CODEC_RAW,
                    digest: digest_b,
                },
            ],
        )
        .unwrap();

        let mut want = vec![0u8; total_size as usize];
        want[..chunk_a.len()].copy_from_slice(&chunk_a);
        want[b_off as usize..b_off as usize + chunk_b.len()].copy_from_slice(&chunk_b);

        let out = dir.join("materialized.raw");
        materialize_to_raw(&manifest, &out, &ChunkDirs::default()).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), want, "manifest -> raw");
        assert!(
            !out.with_extension("wrap.qcow2").exists(),
            "the overlay used to read the manifest must not be left behind"
        );

        // A raw image is passed through unchanged.
        let raw_in = dir.join("plain.raw");
        std::fs::write(&raw_in, &want).unwrap();
        let raw_out = dir.join("plain-copy.raw");
        materialize_to_raw(&raw_in, &raw_out, &ChunkDirs::default()).unwrap();
        assert_eq!(std::fs::read(&raw_out).unwrap(), want, "raw -> raw");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Exercise out-of-order, partial, cross-cluster, replacement, and sparse-import writes.
    /// Verify native reads and, when installed, `qemu-img` checks and conversion.
    #[test]
    fn qcow2_writer_images_read_back_and_satisfy_qemu() {
        let dir = crate::testtmp::root().join(format!("vk-qcow2-writer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let vsize = 3u64 << 20;
        let img = dir.join("w.qcow2");
        let mut w = Qcow2Writer::create(&img, vsize, 0o600).unwrap();
        let mut want = vec![0u8; vsize as usize];
        let mut put = |w: &mut Qcow2Writer, off: usize, data: &[u8]| {
            w.write_at(off as u64, data).unwrap();
            want[off..off + data.len()].copy_from_slice(data);
        };
        put(&mut w, 2 << 20, &[0xAA; 65536]);
        put(&mut w, 100, &[0xBB; 3000]);
        put(&mut w, 65536 * 5 - 10, &[0xCC; 20]);
        put(&mut w, 100, &[0xDD; 10]);
        let mut got = vec![0xFFu8; vsize as usize];
        w.read_at(0, &mut got).unwrap();
        assert_eq!(got, want, "reads through the open writer");
        let mut tail = [7u8; 16];
        w.read_at(vsize - 8, &mut tail).unwrap();
        assert_eq!(
            tail, [0u8; 16],
            "unallocated and past-the-end bytes read as zero"
        );
        assert!(
            w.write_at(vsize - 8, &[0u8; 16]).is_err(),
            "no writes past the end"
        );
        assert_eq!(
            std::fs::metadata(&img).unwrap().len(),
            (3 + 4) * 65536,
            "header, refcount table, L1 and the four clusters written, nothing else"
        );
        w.finish().unwrap();

        let mut q = Qcow2::open(&img).unwrap();
        assert_eq!(q.virtual_size(), vsize);
        let mut got = vec![0xFFu8; vsize as usize];
        q.read_at(0, &mut got).unwrap();
        assert_eq!(
            got, want,
            "the finished image reads back through the native reader"
        );

        let raw = dir.join("in.raw");
        let f = File::create(&raw).unwrap();
        f.set_len(vsize).unwrap();
        f.write_all_at(&[0x11; 4096], 65536 * 3 + 100).unwrap();
        f.write_all_at(&[0x22; 70000], 65536 * 10).unwrap();
        drop(f);
        let img2 = dir.join("i.qcow2");
        let mut w = Qcow2Writer::create(&img2, vsize, 0o600).unwrap();
        w.import_raw(&raw).unwrap();
        assert_eq!(
            std::fs::metadata(&img2).unwrap().len(),
            (3 + 3) * 65536,
            "three data clusters: the partial one and the two the 70000-byte run spans"
        );
        w.finish().unwrap();
        let mut got = vec![0xFFu8; vsize as usize];
        Qcow2::open(&img2).unwrap().read_at(0, &mut got).unwrap();
        assert_eq!(
            got,
            std::fs::read(&raw).unwrap(),
            "an imported raw reads back exactly"
        );

        if have("qemu-img") {
            for (image, expect) in [(&img, &want), (&img2, &std::fs::read(&raw).unwrap())] {
                assert!(
                    Command::new("qemu-img")
                        .arg("check")
                        .arg(image)
                        .status()
                        .unwrap()
                        .success(),
                    "qemu-img check must pass on {}",
                    image.display()
                );
                let flat = image.with_extension("raw");
                assert!(
                    Command::new("qemu-img")
                        .args(["convert", "-O", "raw"])
                        .arg(image)
                        .arg(&flat)
                        .status()
                        .unwrap()
                        .success()
                );
                assert_eq!(
                    &std::fs::read(&flat).unwrap(),
                    expect,
                    "qemu reads the same bytes"
                );
            }
        } else {
            eprintln!("skipping the qemu-img cross-check: not installed");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `VkRoImg` (the host-side, non-guest reader of a `.vk_ro_img` manifest) must reassemble
    /// the same bytes `LazyChunkStorage` would in the guest: two chunks with a gap between them
    /// (reads as zero) and a trailing gap to EOF, one zstd- and one raw-encoded.
    #[test]
    fn vk_ro_img_reassembles_chunks_with_gaps() {
        let dir = crate::testtmp::root().join(format!("vk-ro-img-gaps-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let chunk_a: Vec<u8> = (0..4000u32).map(|i| (i % 251) as u8).collect();
        let chunk_b: Vec<u8> = (0..2000u32).map(|i| ((i * 7) % 251) as u8).collect();
        let digest_a = fake_digest(1);
        let digest_b = fake_digest(2);
        let compressed_a = zstd::encode_all(&chunk_a[..], 3).unwrap();
        std::fs::write(dir.join(digest_hex(&digest_a)), &compressed_a).unwrap();
        std::fs::write(dir.join(digest_hex(&digest_b)), &chunk_b).unwrap();

        // total_size leaves a 1000-byte gap between the chunks and a 1000-byte gap after b.
        let total_size = chunk_a.len() as u64 + 1000 + chunk_b.len() as u64 + 1000;
        let manifest = dir.join("test.vk_ro_img");
        crate::vk_ro_img::write_vk_ro_img(
            &manifest,
            total_size,
            crate::vk_ro_img::VK_RO_IMG_LAYOUT_FLAT,
            &dir,
            &[
                crate::vk_ro_img::LazyChunk {
                    offset: 0,
                    length: chunk_a.len() as u32,
                    codec: crate::vk_ro_img::VK_RO_IMG_CODEC_ZSTD,
                    digest: digest_a,
                },
                crate::vk_ro_img::LazyChunk {
                    offset: chunk_a.len() as u64 + 1000,
                    length: chunk_b.len() as u32,
                    codec: crate::vk_ro_img::VK_RO_IMG_CODEC_RAW,
                    digest: digest_b,
                },
            ],
        )
        .unwrap();

        let mut img = VkRoImg::open(&manifest, &ChunkDirs::default()).unwrap();
        assert_eq!(img.manifest.total_size, total_size);
        let mut got = vec![0xFFu8; total_size as usize];
        img.read_at(0, &mut got).unwrap();

        let mut want = vec![0u8; total_size as usize];
        want[0..chunk_a.len()].copy_from_slice(&chunk_a);
        let b_off = chunk_a.len() + 1000;
        want[b_off..b_off + chunk_b.len()].copy_from_slice(&chunk_b);
        assert_eq!(
            got, want,
            "gaps must read as zero, chunks reassembled exactly"
        );

        // The parallel export writes the same bytes, over a stale file of the wrong size, and
        // an empty overlay over the view exposes it as its lazy backing.
        let raw = dir.join("parallel.raw");
        std::fs::write(&raw, vec![0xEEu8; 16]).unwrap();
        materialize_lazy_parallel(&manifest, &raw, &ChunkDirs::default()).unwrap();
        assert_eq!(std::fs::read(&raw).unwrap(), want, "parallel export");
        let overlay = dir.join("empty.qcow2");
        create_overlay(&overlay, &manifest).unwrap();
        let mut q = Qcow2::open(&overlay).unwrap();
        assert_eq!(q.empty_raw_backing().unwrap(), None);
        assert_eq!(
            q.empty_lazy_backing().unwrap().as_deref(),
            Some(manifest.as_path())
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Reject zstd chunks that decode shorter or longer than their manifest length.
    #[test]
    fn vk_ro_img_refuses_a_chunk_of_the_wrong_length() {
        let dir = crate::testtmp::root().join(format!("vk-ro-img-length-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let chunk = vec![3u8; 100];
        let digest = fake_digest(1);
        std::fs::write(
            dir.join(digest_hex(&digest)),
            zstd::encode_all(&chunk[..], 3).unwrap(),
        )
        .unwrap();
        let manifest = dir.join("length.vk_ro_img");
        for claimed in [50u32, 100, 200] {
            crate::vk_ro_img::write_vk_ro_img(
                &manifest,
                u64::from(claimed),
                crate::vk_ro_img::VK_RO_IMG_LAYOUT_FLAT,
                &dir,
                &[crate::vk_ro_img::LazyChunk {
                    offset: 0,
                    length: claimed,
                    codec: crate::vk_ro_img::VK_RO_IMG_CODEC_ZSTD,
                    digest,
                }],
            )
            .unwrap();
            let mut got = Vec::new();
            let loaded = VkRoImg::open(&manifest, &ChunkDirs::default())
                .unwrap()
                .load_chunk(0, &mut got);
            if claimed == 100 {
                loaded.unwrap();
                assert_eq!(got, chunk);
            } else {
                let err = format!("{:#}", loaded.unwrap_err());
                assert!(err.contains("decompressed to"), "{claimed}: {err}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `materialize_parallel` over a chunk larger than one 64 KiB block, with an interior
    /// all-zero block: the two non-zero blocks before it must merge into one write, the zero
    /// block must be punched to a hole (so the raw file stays sparse), and the trailing
    /// partial block after it must flush on its own.
    #[test]
    fn materialize_parallel_punches_interior_zero_blocks() {
        use std::os::unix::fs::MetadataExt;
        let dir = crate::testtmp::root().join(format!("vk-ro-img-holes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        const BLOCK: usize = 64 << 10;
        // Two non-zero blocks (a run to merge), one all-zero block (a hole), then a non-zero
        // partial block (flushed at end of chunk).
        let mut chunk = vec![0u8; 3 * BLOCK + 5000];
        for (i, b) in chunk.iter_mut().enumerate() {
            let block = i / BLOCK;
            if block != 2 {
                *b = ((i * 7 + 1) % 251 + 1) as u8; // never zero
            }
        }
        let digest = fake_digest(1);
        std::fs::write(dir.join(digest_hex(&digest)), &chunk).unwrap();

        let total_size = chunk.len() as u64;
        let manifest = dir.join("holes.vk_ro_img");
        crate::vk_ro_img::write_vk_ro_img(
            &manifest,
            total_size,
            crate::vk_ro_img::VK_RO_IMG_LAYOUT_FLAT,
            &dir,
            &[crate::vk_ro_img::LazyChunk {
                offset: 0,
                length: chunk.len() as u32,
                codec: crate::vk_ro_img::VK_RO_IMG_CODEC_RAW,
                digest,
            }],
        )
        .unwrap();

        let raw = dir.join("holes.raw");
        materialize_lazy_parallel(&manifest, &raw, &ChunkDirs::default()).unwrap();
        assert_eq!(
            std::fs::read(&raw).unwrap(),
            chunk,
            "bytes reassembled exactly"
        );
        // The zero block was never written, so the file holds fewer bytes than its size.
        let meta = std::fs::metadata(&raw).unwrap();
        assert!(
            meta.blocks() * 512 < total_size,
            "interior zero block must stay a hole: {} allocated bytes, size {total_size}",
            meta.blocks() * 512
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Write chunks in `layout`, compressing only those marked zstd. Leave `gap` bytes
    /// before each chunk and after the last. Return the manifest path and expected image.
    fn write_chunked_view(
        dir: &Path,
        layout: u8,
        chunks: &[(Vec<u8>, u8)],
        gap: usize,
    ) -> (PathBuf, Vec<u8>) {
        let mut want = Vec::new();
        let mut entries = Vec::new();
        for (n, (data, codec)) in chunks.iter().enumerate() {
            let digest = fake_digest(n as u8 + 1);
            let zstd = *codec == crate::vk_ro_img::VK_RO_IMG_CODEC_ZSTD;
            let blob = if zstd {
                zstd::encode_all(&data[..], 3).unwrap()
            } else {
                data.clone()
            };
            let blob_dir = match layout {
                crate::vk_ro_img::VK_RO_IMG_LAYOUT_STORE_ROOT if zstd => dir.join("blobs/zstd"),
                crate::vk_ro_img::VK_RO_IMG_LAYOUT_STORE_ROOT => dir.join("blobs/sha256"),
                _ => dir.to_path_buf(),
            };
            let hex = digest_hex(&digest);
            // Under a store root, every other chunk in its shard and the rest directly in
            // its codec directory, as in a store from before shards: both are read.
            let blob_dir = match layout {
                crate::vk_ro_img::VK_RO_IMG_LAYOUT_STORE_ROOT if n % 2 == 0 => {
                    blob_dir.join(&hex[..2])
                }
                _ => blob_dir,
            };
            std::fs::create_dir_all(&blob_dir).unwrap();
            std::fs::write(blob_dir.join(&hex), blob).unwrap();
            want.resize(want.len() + gap, 0);
            entries.push(crate::vk_ro_img::LazyChunk {
                offset: want.len() as u64,
                length: data.len() as u32,
                codec: *codec,
                digest,
            });
            want.extend_from_slice(data);
        }
        want.resize(want.len() + gap, 0);
        let manifest = dir.join("view.vk_ro_img");
        crate::vk_ro_img::write_vk_ro_img(&manifest, want.len() as u64, layout, dir, &entries)
            .unwrap();
        (manifest, want)
    }

    #[test]
    fn a_view_naming_an_unknown_codec_is_refused() {
        use crate::vk_ro_img::VK_RO_IMG_LAYOUT_FLAT;
        let dir = crate::testtmp::Scratch::dir(format!("vk-ro-img-codecs-{}", std::process::id()));
        let data = vec![7u8; 4096];
        let (manifest, _) = write_chunked_view(&dir, VK_RO_IMG_LAYOUT_FLAT, &[(data, 3)], 0);
        let Err(err) = VkRoImg::open(&manifest, &ChunkDirs::default()) else {
            panic!("a view naming codec 3 opened");
        };
        assert!(
            format!("{err:#}").contains("unknown chunk codec 3"),
            "{err:#}"
        );
    }

    /// Check parallel raw and qcow2 output and sequential raw output against the expected
    /// image in both layouts. Mix chunk sizes and codecs, and include a zero block in every
    /// chunk.
    #[test]
    fn materializing_mixed_chunks_is_byte_exact_on_every_path() {
        const BLOCK: usize = 64 << 10;
        let dir = crate::testtmp::Scratch::dir(format!("vk-ro-img-reuse-{}", std::process::id()));
        let chunks: Vec<(Vec<u8>, u8)> = (0..24u32)
            .map(|n| {
                let len = if n % 3 == 0 {
                    5 * BLOCK + 123
                } else {
                    BLOCK + 7 + n as usize
                };
                let mut data: Vec<u8> = (0..len as u32)
                    .map(|i| ((i.wrapping_mul(n + 3) + n) % 251 + 1) as u8)
                    .collect();
                let zeros = if len >= 2 * BLOCK {
                    BLOCK..2 * BLOCK
                } else {
                    0..BLOCK
                };
                data[zeros].fill(0);
                let codec = match n % 4 {
                    0 | 1 => crate::vk_ro_img::VK_RO_IMG_CODEC_ZSTD,
                    _ => crate::vk_ro_img::VK_RO_IMG_CODEC_RAW,
                };
                (data, codec)
            })
            .collect();
        for layout in [
            crate::vk_ro_img::VK_RO_IMG_LAYOUT_FLAT,
            crate::vk_ro_img::VK_RO_IMG_LAYOUT_STORE_ROOT,
        ] {
            let sub = dir.join(format!("layout-{layout}"));
            std::fs::create_dir(&sub).unwrap();
            let (manifest, want) = write_chunked_view(&sub, layout, &chunks, 4096);

            let raw = sub.join("parallel.raw");
            materialize_lazy_parallel(&manifest, &raw, &ChunkDirs::default()).unwrap();
            assert_eq!(
                std::fs::read(&raw).unwrap(),
                want,
                "layout {layout}: parallel"
            );

            let qcow2 = sub.join("parallel.qcow2");
            let mut w = Qcow2Writer::create(&qcow2, want.len() as u64, 0o600).unwrap();
            materialize_lazy_into(&manifest, &mut w, &ChunkDirs::default()).unwrap();
            w.finish().unwrap();
            let mut got = vec![0xAAu8; want.len()];
            Qcow2::open(&qcow2).unwrap().read_at(0, &mut got).unwrap();
            assert_eq!(got, want, "layout {layout}: qcow2 output");

            let seq = sub.join("seq.raw");
            materialize_to_raw(&manifest, &seq, &ChunkDirs::default()).unwrap();
            assert_eq!(
                std::fs::read(&seq).unwrap(),
                want,
                "layout {layout}: sequential"
            );
        }
    }

    #[test]
    fn sequential_reads_reuse_one_buffer_and_forget_a_failed_chunk() {
        let dir = crate::testtmp::Scratch::dir(format!("vk-ro-img-seq-{}", std::process::id()));
        let big: Vec<u8> = (0..200_000u32).map(|i| (i % 249 + 1) as u8).collect();
        let small: Vec<u8> = (0..50_000u32).map(|i| (i % 241 + 2) as u8).collect();
        let chunks = [
            (big.clone(), crate::vk_ro_img::VK_RO_IMG_CODEC_ZSTD),
            (small.clone(), crate::vk_ro_img::VK_RO_IMG_CODEC_RAW),
            (small.clone(), crate::vk_ro_img::VK_RO_IMG_CODEC_ZSTD),
        ];
        let (manifest, want) =
            write_chunked_view(&dir, crate::vk_ro_img::VK_RO_IMG_LAYOUT_FLAT, &chunks, 0);
        let mut img = VkRoImg::open(&manifest, &ChunkDirs::default()).unwrap();
        let read = |img: &mut VkRoImg, idx: usize| {
            let c = &img.manifest.chunks[idx];
            let (off, len) = (c.offset as usize, c.length as usize);
            let mut got = vec![0xEEu8; len];
            img.read_at(off as u64, &mut got)
                .map(|()| got == want[off..off + len])
        };
        assert!(read(&mut img, 0).unwrap());
        let buffer = img.last_data.as_ptr();
        assert!(read(&mut img, 1).unwrap());
        assert!(read(&mut img, 2).unwrap());
        assert_eq!(
            img.last_data.as_ptr(),
            buffer,
            "loaded into the same buffer"
        );

        // Shorten raw chunk 1 while chunk 2 is cached.
        std::fs::write(dir.join(digest_hex(&fake_digest(2))), &small[1..]).unwrap();
        let err = format!("{:#}", read(&mut img, 1).unwrap_err());
        assert!(err.contains("decompressed to 49999 bytes"), "{err}");
        assert_eq!(img.last, None);
        assert!(read(&mut img, 2).unwrap(), "reloaded after the failure");
        std::fs::write(dir.join(digest_hex(&fake_digest(2))), &small).unwrap();
        assert!(
            read(&mut img, 1).unwrap(),
            "loads once its blob is whole again"
        );
    }

    /// Concatenated zstd frames form one chunk. Truncation and trailing junk produce
    /// decoder errors. Raw length errors report the size, and file errors keep their
    /// read context even through the decoder.
    #[test]
    fn chunk_blobs_must_hold_exactly_the_claimed_bytes() {
        let dir = crate::testtmp::Scratch::dir(format!("vk-ro-img-blobs-{}", std::process::id()));
        let a: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let b = vec![0x42u8; 3000];
        let (frame_a, frame_b) = (
            zstd::encode_all(&a[..], 3).unwrap(),
            zstd::encode_all(&b[..], 3).unwrap(),
        );
        let both = [a, b].concat();
        let zstd = crate::vk_ro_img::VK_RO_IMG_CODEC_ZSTD;
        let raw = crate::vk_ro_img::VK_RO_IMG_CODEC_RAW;
        let cases = [
            (
                "concatenated",
                Some([&frame_a[..], &frame_b[..]].concat()),
                zstd,
                None,
            ),
            (
                "truncated",
                Some([&frame_a[..], &frame_b[..frame_b.len() - 3]].concat()),
                zstd,
                Some("zstd-decompressing chunk"),
            ),
            (
                "trailing",
                Some([&frame_a[..], &frame_b[..], b"junk"].concat()),
                zstd,
                Some("zstd-decompressing chunk"),
            ),
            ("raw", Some(both.clone()), raw, None),
            (
                "raw-short",
                Some(both[1..].to_vec()),
                raw,
                Some("decompressed to 7999 bytes"),
            ),
            (
                "raw-long",
                Some([&both[..], &[0; 100]].concat()),
                raw,
                Some("decompressed to 8100 bytes, expected 8000"),
            ),
            ("missing", None, raw, Some("reading chunk")),
            // Opens, then fails to read (EISDIR) inside the decoder.
            ("unreadable", None, zstd, Some("reading chunk")),
        ];
        for (name, blob, codec, fails) in cases {
            let sub = dir.join(name);
            std::fs::create_dir(&sub).unwrap();
            let digest = fake_digest(1);
            if let Some(blob) = blob {
                std::fs::write(sub.join(digest_hex(&digest)), blob).unwrap();
            } else if name == "unreadable" {
                std::fs::create_dir(sub.join(digest_hex(&digest))).unwrap();
            }
            let manifest = sub.join("blob.vk_ro_img");
            crate::vk_ro_img::write_vk_ro_img(
                &manifest,
                both.len() as u64,
                crate::vk_ro_img::VK_RO_IMG_LAYOUT_FLAT,
                &sub,
                &[crate::vk_ro_img::LazyChunk {
                    offset: 0,
                    length: both.len() as u32,
                    codec,
                    digest,
                }],
            )
            .unwrap();
            let mut got = vec![7u8; 3];
            let loaded = VkRoImg::open(&manifest, &ChunkDirs::default())
                .unwrap()
                .load_chunk(0, &mut got);
            match fails {
                None => {
                    loaded.unwrap();
                    assert_eq!(got, both, "{name}");
                }
                Some(want) => {
                    let err = format!("{:#}", loaded.unwrap_err());
                    assert!(err.contains(want), "{name}: {err}");
                }
            }
        }
    }

    /// Sink and chunk read errors must stop parallel materialization.
    #[test]
    fn materialize_parallel_stops_on_sink_and_load_errors() {
        let dir = crate::testtmp::Scratch::dir(format!("vk-ro-img-stop-{}", std::process::id()));
        let chunks: Vec<(Vec<u8>, u8)> = (0..64u32)
            .map(|n| {
                (
                    vec![n as u8 + 1; 70_000],
                    crate::vk_ro_img::VK_RO_IMG_CODEC_ZSTD,
                )
            })
            .collect();
        let (manifest, _) =
            write_chunked_view(&dir, crate::vk_ro_img::VK_RO_IMG_LAYOUT_FLAT, &chunks, 0);
        let img = VkRoImg::open(&manifest, &ChunkDirs::default()).unwrap();
        let mut calls = 0;
        let err = img
            .materialize_parallel(&mut |_, _| {
                calls += 1;
                // Let the decoders fill the channel before failing.
                std::thread::sleep(std::time::Duration::from_millis(50));
                bail!("sink refused")
            })
            .unwrap_err();
        assert_eq!(format!("{err}"), "sink refused");
        assert_eq!(calls, 1);

        std::fs::remove_file(dir.join(digest_hex(&fake_digest(40)))).unwrap();
        let err = img.materialize_parallel(&mut |_, _| Ok(())).unwrap_err();
        assert!(format!("{err:#}").contains("reading chunk"), "{err:#}");
    }

    /// Evict the oldest buffers first when the pool reaches a limit.
    #[test]
    fn chunk_buffers_take_the_best_fit_within_their_limits() {
        let pool = ChunkBuffers::new(4);
        for cap in [300, 100, 200, 150] {
            pool.put(Vec::with_capacity(cap));
        }
        assert_eq!(pool.take(120).capacity(), 150);
        assert_eq!(pool.take(120).capacity(), 200);
        assert_eq!(pool.take(400).capacity(), 0, "none fits: a new buffer");
        assert_eq!(pool.lock().len(), 2);

        let pool = ChunkBuffers::new(3);
        for cap in 1..=5 {
            pool.put(Vec::with_capacity(cap));
        }
        let caps: Vec<usize> = pool.lock().iter().map(Vec::capacity).collect();
        assert_eq!(caps, [3, 4, 5], "oldest dropped");

        let pool = ChunkBuffers::new(16);
        pool.put(Vec::with_capacity(crate::vk_ro_img::CDC_MAX + 2));
        assert!(pool.lock().is_empty(), "more room than any chunk vk writes");
        for _ in 0..16 {
            pool.put(Vec::with_capacity(crate::vk_ro_img::CDC_MAX + 1));
        }
        let held: usize = pool.lock().iter().map(Vec::capacity).sum();
        assert_eq!(
            pool.lock().len(),
            ChunkBuffers::MAX_IDLE_BYTES / (crate::vk_ro_img::CDC_MAX + 1)
        );
        assert!(held <= ChunkBuffers::MAX_IDLE_BYTES);
    }

    /// `open_backing` must sniff a `.vk_ro_img` manifest (by magic, not extension) and hand
    /// back a `Backing::Lazy`, not misread it as raw or fail as a bad qcow2 image.
    #[test]
    fn open_backing_detects_vk_ro_img_manifest() {
        let dir = crate::testtmp::root().join(format!("vk-ro-img-sniff-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let manifest = dir.join("test.vk_ro_img");
        crate::vk_ro_img::write_vk_ro_img(
            &manifest,
            100,
            crate::vk_ro_img::VK_RO_IMG_LAYOUT_FLAT,
            &dir,
            &[],
        )
        .unwrap();
        match open_backing(&manifest, &ChunkDirs::default()).unwrap() {
            Backing::Lazy(img) => assert_eq!(img.manifest.total_size, 100),
            _ => panic!("expected Backing::Lazy for a .vk_ro_img manifest"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An overlay produced for a lazily restored stage must read through its `.vk_ro_img`
    /// backing exactly as the flattened image would and report the manifest chunk from
    /// `chain_data_extents`.
    #[test]
    fn qcow2_overlay_over_vk_ro_img_backing_reads_through() {
        let dir = crate::testtmp::root().join(format!("vk-ro-img-overlay-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let chunk: Vec<u8> = (0..65536u32).map(|i| (i % 251) as u8).collect();
        let digest = fake_digest(9);
        std::fs::write(dir.join(digest_hex(&digest)), &chunk).unwrap();
        let manifest = dir.join("base.vk_ro_img");
        crate::vk_ro_img::write_vk_ro_img(
            &manifest,
            chunk.len() as u64,
            crate::vk_ro_img::VK_RO_IMG_LAYOUT_FLAT,
            &dir,
            &[crate::vk_ro_img::LazyChunk {
                offset: 0,
                length: chunk.len() as u32,
                codec: crate::vk_ro_img::VK_RO_IMG_CODEC_RAW,
                digest,
            }],
        )
        .unwrap();

        let overlay = dir.join("ovl.qcow2");
        create_overlay(&overlay, &manifest).unwrap();

        let mut q = Qcow2::open(&overlay).unwrap();
        assert_eq!(q.virtual_size(), chunk.len() as u64);
        let mut got = vec![0u8; chunk.len()];
        q.read_at(0, &mut got).unwrap();
        assert_eq!(
            got, chunk,
            "overlay over a lazy backing must read the backing's bytes"
        );
        assert_eq!(
            q.chain_data_extents().unwrap(),
            vec![(0, chunk.len() as u64)],
            "the chain's data extents must include the lazy backing's chunk"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `materialize_standalone_open` on a qcow2-with-backing flattens the whole chain into a
    /// standalone qcow2 that keeps reading after its entire source chain is deleted — the property
    /// a persistent root relies on. (The Raw branch is exercised by compose's `ensure_persist_root`
    /// test; this covers the Qcow2 branch.)
    #[test]
    fn materialize_standalone_open_qcow2_is_independent_of_its_source() {
        let dir = crate::testtmp::root().join(format!("vk-mso-qcow2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // A raw ext4 backing under a qcow2 overlay — the same shape a throwaway CoW root has.
        let raw = dir.join("base.ext4");
        crate::ext4::build_empty(&raw, 8192).unwrap();
        let overlay = dir.join("ovl.qcow2");
        create_overlay(&overlay, &raw).unwrap();

        let want = {
            let mut q = Qcow2::open(&overlay).unwrap();
            let mut b = vec![0u8; 8192];
            q.read_at(0, &mut b).unwrap();
            b
        };

        let out = dir.join("root.qcow2");
        materialize_standalone_open(&overlay, &out, 0o600, &ChunkDirs::default())
            .unwrap()
            .finish()
            .unwrap();
        assert_eq!(
            Qcow2::open(&out).unwrap().virtual_size(),
            Qcow2::open(&overlay).unwrap().virtual_size()
        );

        // Delete the whole source chain: a standalone image must not depend on any of it.
        std::fs::remove_file(&overlay).unwrap();
        std::fs::remove_file(&raw).unwrap();
        let mut q = Qcow2::open(&out).unwrap();
        let mut got = vec![0u8; 8192];
        q.read_at(0, &mut got).unwrap();
        assert_eq!(
            got, want,
            "the standalone image must carry the chain's bytes"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The Lazy branch: a `.vk_ro_img` manifest is wrapped and flattened into a standalone qcow2,
    /// leaving no scratch `*.wrap.qcow2` behind (the wrap cleanup runs on the success path).
    #[test]
    fn materialize_standalone_open_manifest_flattens_and_leaves_no_wrap() {
        let dir = crate::testtmp::root().join(format!("vk-mso-lazy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let chunk: Vec<u8> = (0..65536u32).map(|i| (i % 251) as u8).collect();
        let digest = fake_digest(7);
        std::fs::write(dir.join(digest_hex(&digest)), &chunk).unwrap();
        let manifest = dir.join("base.vk_ro_img");
        crate::vk_ro_img::write_vk_ro_img(
            &manifest,
            chunk.len() as u64,
            crate::vk_ro_img::VK_RO_IMG_LAYOUT_FLAT,
            &dir,
            &[crate::vk_ro_img::LazyChunk {
                offset: 0,
                length: chunk.len() as u32,
                codec: crate::vk_ro_img::VK_RO_IMG_CODEC_RAW,
                digest,
            }],
        )
        .unwrap();

        let out = dir.join("root.qcow2");
        materialize_standalone_open(&manifest, &out, 0o600, &ChunkDirs::default())
            .unwrap()
            .finish()
            .unwrap();
        // No leftover scratch overlay beside the output.
        assert!(!out.with_extension("wrap.qcow2").exists());

        // Standalone: reads the manifest's bytes even after the manifest and its chunk are gone.
        std::fs::remove_file(&manifest).unwrap();
        std::fs::remove_file(dir.join(digest_hex(&fake_digest(7)))).unwrap();
        let mut q = Qcow2::open(&out).unwrap();
        let mut got = vec![0u8; chunk.len()];
        q.read_at(0, &mut got).unwrap();
        assert_eq!(got, chunk);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A lazily restored stage can back a `FROM <stage>` fork whose cache push needs a full
    /// re-chunk because it has no parent to diff against. Use the manifest's chunks as chain
    /// extents instead of processing tens of gigabytes of holes to publish a few megabytes.
    #[test]
    fn qcow2_chain_data_extents_maps_a_lazy_backings_chunks() {
        let dir = crate::testtmp::root().join(format!("vk-ro-img-extents-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Two 64 KiB chunks at the front of a 1 MiB image, one cluster of hole between them.
        let cs = 65536usize;
        let chunk_a = vec![1u8; cs];
        let chunk_b = vec![2u8; cs];
        let (digest_a, digest_b) = (fake_digest(11), fake_digest(12));
        std::fs::write(dir.join(digest_hex(&digest_a)), &chunk_a).unwrap();
        std::fs::write(dir.join(digest_hex(&digest_b)), &chunk_b).unwrap();
        let total_size = 1 << 20;
        let manifest = dir.join("base.vk_ro_img");
        crate::vk_ro_img::write_vk_ro_img(
            &manifest,
            total_size,
            crate::vk_ro_img::VK_RO_IMG_LAYOUT_FLAT,
            &dir,
            &[
                crate::vk_ro_img::LazyChunk {
                    offset: 0,
                    length: cs as u32,
                    codec: crate::vk_ro_img::VK_RO_IMG_CODEC_RAW,
                    digest: digest_a,
                },
                crate::vk_ro_img::LazyChunk {
                    offset: (cs * 2) as u64,
                    length: cs as u32,
                    codec: crate::vk_ro_img::VK_RO_IMG_CODEC_RAW,
                    digest: digest_b,
                },
            ],
        )
        .unwrap();

        let overlay = dir.join("ovl.qcow2");
        create_overlay(&overlay, &manifest).unwrap();

        let mut q = Qcow2::open(&overlay).unwrap();
        assert_eq!(q.virtual_size(), total_size);
        assert_eq!(
            q.chain_data_extents().unwrap(),
            vec![(0, cs as u64), ((cs * 2) as u64, cs as u64)],
            "the chunks the manifest names, and neither the gap nor the tail"
        );
        // What the extents claim must hold: the chunks read back as their own bytes, and
        // everything outside them reads as zero.
        let mut got = vec![0xFFu8; cs];
        q.read_at(0, &mut got).unwrap();
        assert_eq!(got, chunk_a, "the first chunk reads back");
        q.read_at((cs * 2) as u64, &mut got).unwrap();
        assert_eq!(got, chunk_b, "the second chunk reads back");
        q.read_at(cs as u64, &mut got).unwrap();
        assert_eq!(got, vec![0u8; cs], "the gap between chunks reads as zero");
        q.read_at((cs * 3) as u64, &mut got).unwrap();
        assert_eq!(got, vec![0u8; cs], "the tail past the chunks reads as zero");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A chunkless manifest is all holes: it contributes no chain data extents and reads as
    /// zero.
    #[test]
    fn qcow2_chain_data_extents_of_a_chunkless_lazy_backing_is_empty() {
        let dir = crate::testtmp::root().join(format!("vk-ro-img-empty-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let total_size = 1 << 20;
        let manifest = dir.join("base.vk_ro_img");
        crate::vk_ro_img::write_vk_ro_img(
            &manifest,
            total_size,
            crate::vk_ro_img::VK_RO_IMG_LAYOUT_FLAT,
            &dir,
            &[],
        )
        .unwrap();
        let overlay = dir.join("ovl.qcow2");
        create_overlay(&overlay, &manifest).unwrap();

        let mut q = Qcow2::open(&overlay).unwrap();
        assert_eq!(q.virtual_size(), total_size);
        assert!(
            q.chain_data_extents().unwrap().is_empty(),
            "a chunkless manifest contributes no data extents"
        );
        let mut got = vec![0xFFu8; 4096];
        q.read_at(0, &mut got).unwrap();
        assert_eq!(got, vec![0u8; 4096], "a chunkless manifest reads as zero");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `chunk_extents` returns manifest chunks verbatim, so `VkRoImg::open` must enforce its
    /// sorted, non-overlapping, non-empty and in-image invariants.
    #[test]
    fn vk_ro_img_open_rejects_a_manifest_that_breaks_the_extent_invariants() {
        let dir = crate::testtmp::root().join(format!("vk-ro-img-invalid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let chunk = |offset, length| crate::vk_ro_img::LazyChunk {
            offset,
            length,
            codec: crate::vk_ro_img::VK_RO_IMG_CODEC_RAW,
            digest: fake_digest(13),
        };
        let manifest = dir.join("base.vk_ro_img");
        let write = |chunks: &[crate::vk_ro_img::LazyChunk]| {
            crate::vk_ro_img::write_vk_ro_img(
                &manifest,
                1 << 20,
                crate::vk_ro_img::VK_RO_IMG_LAYOUT_FLAT,
                &dir,
                chunks,
            )
            .unwrap();
        };

        // Match each error to ensure the intended check rejects it. Unsorted chunks fail the
        // overlap check because a chunk starts before the previous chunk's end.
        for (name, chunks, want) in [
            (
                "overlapping",
                vec![chunk(0, 65536), chunk(32768, 65536)],
                "overlapping chunk at offset 32768",
            ),
            (
                "unsorted",
                vec![chunk(65536, 65536), chunk(0, 65536)],
                "overlapping chunk at offset 0",
            ),
            ("empty", vec![chunk(0, 0)], "empty chunk at offset 0"),
            (
                "overflowing",
                vec![chunk(u64::MAX, 65536)],
                "chunk offset overflow",
            ),
            (
                "out-of-image",
                vec![chunk(1 << 20, 65536)],
                "chunks cover 1114112 bytes, expected at most 1048576",
            ),
        ] {
            write(&chunks);
            let err = match VkRoImg::open(&manifest, &ChunkDirs::default()) {
                Ok(_) => panic!("a manifest with an {name} chunk must not parse"),
                Err(e) => e.to_string(),
            };
            assert!(err.contains(want), "{name}: expected {want:?}, got {err:?}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A manifest that counts more chunks than it has bytes for is refused, whatever memory
    /// the count would ask for.
    #[test]
    fn a_chunk_count_past_the_manifests_end_is_refused() {
        let layout = crate::vk_ro_img::VK_RO_IMG_LAYOUT_FLAT;
        let chunk = crate::vk_ro_img::LazyChunk {
            offset: 0,
            length: 1,
            codec: crate::vk_ro_img::VK_RO_IMG_CODEC_RAW,
            digest: fake_digest(13),
        };
        // Longer than the entry of a chunk, which it is not to be counted as.
        let cache = PathBuf::from(format!("/{}", "c".repeat(CHUNK_ENTRY_SIZE)));
        let good = crate::vk_ro_img::vk_ro_img(1 << 20, layout, &cache, &[chunk]).unwrap();
        let count = good.len() - CHUNK_ENTRY_SIZE - 8;
        for (n, whole) in [(1, true), (2, false), (1 << 40, false), (u64::MAX, false)] {
            let mut bytes = good.clone();
            bytes[count..count + 8].copy_from_slice(&u64::to_le_bytes(n));
            let parsed = ViewManifest::parse(&bytes, Path::new("view"));
            assert_eq!(parsed.is_ok(), whole, "{n}");
            if let Err(e) = parsed {
                assert!(format!("{e:#}").contains(&format!("{n} chunks")), "{e:#}");
            }
        }
    }

    /// `vk run --state-dir ./rel` hands the overlay a cwd-relative backing, which a reader
    /// would resolve against the overlay's own directory instead.
    #[test]
    fn create_overlay_stores_a_relative_backing_as_absolute() {
        let dir = crate::testtmp::root().join(format!("vk-relbacking-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("ovl")).unwrap();
        let backing = dir.join("base.raw");
        std::fs::write(&backing, vec![0u8; 1 << 20]).unwrap();
        // The same file, named relative to the cwd.
        let cwd = std::env::current_dir().unwrap();
        let up = PathBuf::from_iter(cwd.components().skip(1).map(|_| ".."));
        let relative = up.join(backing.strip_prefix("/").unwrap());

        let overlay = dir.join("ovl/disk.qcow2");
        create_overlay(&overlay, &relative).unwrap();
        let img = Qcow2::open(&overlay).unwrap();
        let stored = img.backing_path().unwrap();
        assert!(stored.is_absolute(), "{}", stored.display());
        assert_eq!(stored.canonicalize().unwrap(), backing);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// libkrun resolves a manifest backing by its `.vk_ro_img` extension alone, so an overlay
    /// naming one under any other extension boots with the manifest's own bytes served as the
    /// guest's disk — silent corruption, not an error. `create_overlay` has already sniffed the
    /// magic by then, so it must refuse instead of writing that header.
    #[test]
    fn create_overlay_refuses_a_manifest_backing_without_the_vk_ro_img_extension() {
        let dir = crate::testtmp::root().join(format!("vk-ro-img-badext-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let chunk = vec![7u8; 4096];
        let digest = fake_digest(3);
        std::fs::write(dir.join(digest_hex(&digest)), &chunk).unwrap();
        let chunks = [crate::vk_ro_img::LazyChunk {
            offset: 0,
            length: chunk.len() as u32,
            codec: crate::vk_ro_img::VK_RO_IMG_CODEC_RAW,
            digest,
        }];

        // Byte-identical manifests, one correctly named and one not.
        let good = dir.join("base.vk_ro_img");
        let bad = dir.join("base.img");
        for dest in [&good, &bad] {
            crate::vk_ro_img::write_vk_ro_img(
                dest,
                chunk.len() as u64,
                crate::vk_ro_img::VK_RO_IMG_LAYOUT_FLAT,
                &dir,
                &chunks,
            )
            .unwrap();
        }

        create_overlay(&dir.join("ok.qcow2"), &good)
            .expect("a correctly named manifest backing is accepted");

        let err = create_overlay(&dir.join("bad.qcow2"), &bad)
            .expect_err("a manifest backing without the extension must be refused");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("vk_ro_img") && msg.contains("base.img"),
            "the error must name the offending file and the required extension: {msg}"
        );
        assert!(
            !dir.join("bad.qcow2").exists() || Qcow2::open(&dir.join("bad.qcow2")).is_err(),
            "no usable overlay may be left behind for a rejected backing"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    const SNAP_CS: u64 = 1 << 16;

    /// Write each `(guest cluster, fill byte)` into the empty overlay at `path` the way imago
    /// grows one: data clusters appended in write order, an L2 table appended after the first
    /// data cluster it maps. Refcounts are left alone; no reader here consults them.
    fn write_overlay_clusters(path: &Path, clusters: &[(u64, u8)]) {
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        let mut h = [0u8; 104];
        f.read_exact_at(&mut h, 0).unwrap();
        let l1_off = be64(&h, 40);
        let entries = SNAP_CS / 8;
        let mut next = f.metadata().unwrap().len().next_multiple_of(SNAP_CS);
        let mut l2s: HashMap<u64, u64> = HashMap::new();
        for &(cluster, byte) in clusters {
            let host = next;
            next += SNAP_CS;
            f.write_all_at(&vec![byte; SNAP_CS as usize], host).unwrap();
            let l1_idx = cluster / entries;
            let l2 = *l2s.entry(l1_idx).or_insert_with(|| {
                let at = next;
                next += SNAP_CS;
                f.write_all_at(&vec![0u8; SNAP_CS as usize], at).unwrap();
                f.write_all_at(&(at | OFLAG_COPIED).to_be_bytes(), l1_off + l1_idx * 8)
                    .unwrap();
                at
            });
            f.write_all_at(
                &(host | OFLAG_COPIED).to_be_bytes(),
                l2 + (cluster % entries) * 8,
            )
            .unwrap();
        }
    }

    /// An overlay over a sparse 1.5 GiB raw backing (three L2 tables' worth) holding 40
    /// written clusters spread over two L2 tables, each filled with its own byte.
    fn snapshot_fixture(dir: &Path) -> (PathBuf, Vec<u64>) {
        let backing = dir.join("base.raw");
        let f = File::create(&backing).unwrap();
        f.set_len(3 << 29).unwrap();
        f.write_all_at(&[0xAA; 3 * 65536], 200 * SNAP_CS).unwrap();
        drop(f);
        let overlay = dir.join("ovl.qcow2");
        create_overlay(&overlay, &backing).unwrap();
        let mut clusters: Vec<u64> = (0..30).map(|i| i * 7 + 3).collect();
        clusters.extend((0..10).map(|i| 8192 + 40 + i * 3));
        let writes: Vec<(u64, u8)> = clusters
            .iter()
            .enumerate()
            .map(|(i, &c)| (c, i as u8 + 1))
            .collect();
        write_overlay_clusters(&overlay, &writes);
        (overlay, clusters)
    }

    fn read_ranges(path: &Path, ranges: &[(u64, u64)]) -> Vec<Vec<u8>> {
        let mut q = Qcow2::open(path).unwrap();
        ranges
            .iter()
            .map(|&(o, l)| {
                let mut buf = vec![0x55u8; l as usize];
                q.read_at(o, &mut buf).unwrap();
                buf
            })
            .collect()
    }

    /// Allocated bytes and reported block size for `path`.
    fn allocated(path: &Path) -> (u64, u64) {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(path).unwrap();
        (m.blocks() * 512, m.blksize())
    }

    /// An overlay made where nothing is to be overwritten leaves what is there as it is, be it
    /// through a link.
    #[test]
    fn a_new_overlay_overwrites_nothing() {
        let dir = crate::testtmp::Scratch::dir("qcow2-new-overlay");
        let (base, there, link) = (dir.join("base"), dir.join("there"), dir.join("link"));
        std::fs::write(&base, vec![0; 1 << 16]).unwrap();
        std::fs::write(&there, b"theirs").unwrap();
        std::os::unix::fs::symlink(&there, &link).unwrap();
        for taken in [&there, &link] {
            assert!(create_new_overlay(taken, &base).is_err());
        }
        assert_eq!(std::fs::read(&there).unwrap(), b"theirs");
        let new = dir.join("new");
        create_new_overlay(&new, &base).unwrap();
        assert_eq!(Qcow2::open(&new).unwrap().virtual_size(), 1 << 16);
    }

    /// Check that a sparse snapshot preserves offsets, unaligned reads and backing data.
    /// An omitted data cluster reads as zeros. Only metadata and kept clusters need space.
    #[test]
    fn sparse_snapshot_serves_kept_ranges_and_allocates_only_them() {
        let dir = crate::testtmp::Scratch::dir("qcow2-sparse-snapshot");
        let (src, clusters) = snapshot_fixture(&dir);
        let at = |c: u64| c * SNAP_CS;
        let keep = vec![
            // written clusters 3 and 10 and the unwritten ones between, entered and left
            // mid-cluster
            (at(3) + 100, at(10) - at(3) + 5),
            // a written cluster in the second L2 table
            (at(8192 + 43), SNAP_CS),
            // unwritten: the backing's bytes show through
            (at(200) + 7, 2 * SNAP_CS),
        ];
        let snap = dir.join("snap.qcow2");
        assert_eq!(
            snapshot_with(&src, &snap, Some(&keep), no_reflink).unwrap(),
            SnapshotCopy::Sparse
        );
        assert_eq!(read_ranges(&snap, &keep), read_ranges(&src, &keep));
        assert_eq!(
            std::fs::metadata(&snap).unwrap().len(),
            std::fs::metadata(&src).unwrap().len(),
            "laid out at the source's offsets"
        );
        // A written cluster nobody asked for is a hole now.
        let dropped = [(at(clusters[5]), SNAP_CS)];
        assert_eq!(read_ranges(&src, &dropped)[0], vec![6u8; SNAP_CS as usize]);
        assert_eq!(read_ranges(&snap, &dropped)[0], vec![0u8; SNAP_CS as usize]);

        // Header, refcount table, refcount block, L1, two L2 tables, and clusters 3, 10 and
        // 8192+43, each rounded up to the reported block size, plus one block of slack. The
        // source also holds the other 37 data clusters.
        let (got, unit) = allocated(&snap);
        let want = 9 * SNAP_CS.next_multiple_of(unit.max(1)) + unit;
        assert!(
            got <= want,
            "sparse snapshot allocates {got} bytes, at most {want} expected"
        );
        let (whole, _) = allocated(&src);
        assert!(got < whole, "{got} of the source's {whole} bytes");
    }

    /// Unsupported reflinks fall back to a sparse copy with `keep` or a full copy without it.
    /// Check cleanup on I/O error, refusal to overwrite and readback after a real clone
    /// attempt, whether it succeeds or falls back.
    #[test]
    fn snapshot_falls_back_only_when_reflink_is_unsupported() {
        let dir = crate::testtmp::Scratch::dir("qcow2-snapshot-fallback");
        let (src, _) = snapshot_fixture(&dir);
        let all = [(0, Qcow2::open(&src).unwrap().virtual_size())];

        for errno in [
            libc::EOPNOTSUPP,
            libc::EXDEV,
            libc::EINVAL,
            libc::ENOTTY,
            libc::ENOSYS,
        ] {
            assert!(reflink_unsupported(&io::Error::from_raw_os_error(errno)));
        }
        assert!(!reflink_unsupported(&io::Error::from_raw_os_error(
            libc::EIO
        )));
        let full = dir.join("full.qcow2");
        assert_eq!(
            snapshot_with(&src, &full, None, no_reflink).unwrap(),
            SnapshotCopy::Full
        );
        assert_eq!(std::fs::read(&full).unwrap(), std::fs::read(&src).unwrap());
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&full).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "{mode:o}");
        }
        assert!(
            snapshot_with(&src, &full, None, no_reflink).is_err(),
            "an existing destination is refused"
        );
        assert_eq!(std::fs::read(&full).unwrap(), std::fs::read(&src).unwrap());

        fn eio(_: &File, _: &File) -> io::Result<()> {
            Err(io::Error::from_raw_os_error(libc::EIO))
        }
        let failed = dir.join("failed.qcow2");
        assert!(snapshot_with(&src, &failed, Some(&all), eio).is_err());
        assert!(!failed.exists(), "a failed snapshot leaves nothing behind");

        let real = dir.join("real.qcow2");
        let kind = snapshot(&src, &real, Some(&all)).unwrap();
        assert!(
            matches!(kind, SnapshotCopy::Reflink | SnapshotCopy::Sparse),
            "{kind:?}"
        );
        assert_eq!(read_ranges(&real, &all), read_ranges(&src, &all));
    }

    /// Patch `src` at each `(offset, bytes)`.
    fn patch(src: &Path, edits: &[(u64, &[u8])]) {
        let f = std::fs::OpenOptions::new().write(true).open(src).unwrap();
        for &(at, bytes) in edits {
            f.write_all_at(bytes, at).unwrap();
        }
    }

    /// A layout the sparse copy cannot fully account for is copied whole: an internal
    /// snapshot, whose tables reference clusters the active L1 does not; an autoclear feature
    /// such as bitmaps; a header extension other than the backing format and feature names.
    #[test]
    fn sparse_snapshot_copies_an_unaccounted_layout_whole() {
        let dir = crate::testtmp::Scratch::dir("qcow2-snapshot-unaccounted");
        let bitmaps_ext = 0x2385_2875u32.to_be_bytes();
        let cases: [(&str, (u64, &[u8])); 3] = [
            ("snapshots", (60, &1u32.to_be_bytes())),
            ("autoclear", (88, &1u64.to_be_bytes())),
            // `create_overlay` puts the backing-format extension first, at the v3 header's end.
            ("extension", (112, &bitmaps_ext)),
        ];
        for (name, edit) in cases {
            let sub = dir.join(name);
            std::fs::create_dir(&sub).unwrap();
            let (src, _) = snapshot_fixture(&sub);
            patch(&src, &[edit]);
            let snap = sub.join("snap.qcow2");
            assert_eq!(
                snapshot_with(&src, &snap, Some(&[(0, SNAP_CS)]), no_reflink).unwrap(),
                SnapshotCopy::Full,
                "{name}"
            );
            assert_eq!(std::fs::read(&snap).unwrap(), std::fs::read(&src).unwrap());
        }
    }

    /// Set the raw L2 entry of guest `cluster` in the overlay at `path`; its L2 table must
    /// exist.
    fn set_l2_entry(path: &Path, cluster: u64, entry: u64) {
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        let mut h = [0u8; 104];
        f.read_exact_at(&mut h, 0).unwrap();
        let entries = SNAP_CS / 8;
        let mut l1 = [0u8; 8];
        f.read_exact_at(&mut l1, be64(&h, 40) + cluster / entries * 8)
            .unwrap();
        let l2 = u64::from_be_bytes(l1) & OFFSET_MASK;
        assert_ne!(l2, 0);
        f.write_all_at(&entry.to_be_bytes(), l2 + cluster % entries * 8)
            .unwrap();
    }

    /// Kept ranges read the same from the sparse copy whatever backs them: a data cluster cut
    /// short by the end of the file (imago leaves an unwritten tail unmaterialized), zero
    /// clusters with and without a host cluster, and a v2 header, whose extensions start
    /// earlier. A zero cluster's host cluster is never read, so it is not copied.
    #[test]
    fn sparse_snapshot_handles_tails_zero_clusters_and_v2() {
        let dir = crate::testtmp::Scratch::dir("qcow2-snapshot-edges");
        let at = |c: u64| c * SNAP_CS;
        for v2 in [false, true] {
            let sub = dir.join(if v2 { "v2" } else { "v3" });
            std::fs::create_dir(&sub).unwrap();
            let (src, clusters) = snapshot_fixture(&sub);
            // The last cluster written is the file's last cluster: cut half of it off.
            let last = *clusters.last().unwrap();
            let len = std::fs::metadata(&src).unwrap().len();
            File::options()
                .write(true)
                .open(&src)
                .unwrap()
                .set_len(len - SNAP_CS / 2)
                .unwrap();
            // Cluster 10 becomes a zero cluster that keeps its host cluster; the unwritten
            // cluster 11 a zero cluster without one, masking nothing here but still read as
            // zero.
            let zeroed_host = {
                let mut q = Qcow2::open(&src).unwrap();
                match q.locate(10).unwrap() {
                    Cluster::Data(host) => host,
                    _ => panic!("cluster 10 is written"),
                }
            };
            set_l2_entry(&src, 10, zeroed_host | OFLAG_COPIED | L2_ZERO);
            set_l2_entry(&src, 11, L2_ZERO);
            if v2 {
                patch(&src, &[(4, &2u32.to_be_bytes())]);
            }
            let keep = [(at(last), SNAP_CS), (at(10), 2 * SNAP_CS), (at(3), SNAP_CS)];
            let snap = sub.join("snap.qcow2");
            assert_eq!(
                copy_sparse(&src, &snap, &keep).unwrap(),
                SnapshotCopy::Sparse
            );
            let got = read_ranges(&snap, &keep);
            assert_eq!(got, read_ranges(&src, &keep));
            let half = (SNAP_CS / 2) as usize;
            assert!(got[0][..half].iter().all(|&b| b == clusters.len() as u8));
            assert!(got[0][half..].iter().all(|&b| b == 0));
            assert!(got[1].iter().all(|&b| b == 0));
            assert_eq!(std::fs::metadata(&snap).unwrap().len(), len - SNAP_CS / 2);
            let mut host = vec![0u8; SNAP_CS as usize];
            File::open(&snap)
                .unwrap()
                .read_exact_at(&mut host, zeroed_host)
                .unwrap();
            assert!(
                host.iter().all(|&b| b == 0),
                "a zero cluster's host cluster is not copied"
            );
        }
    }

    /// Layouts and damage the sparse copy cannot account for get a full copy rather than an
    /// error or a guess: a compressed cluster, an unknown incompatible feature, an external
    /// data file, an encrypted header, an L2 table cut short by the end of the file, and
    /// header-derived ranges that overflow.
    #[test]
    fn sparse_snapshot_copies_damage_and_unknown_features_whole() {
        let dir = crate::testtmp::Scratch::dir("qcow2-snapshot-damage");
        let compressed = |src: &Path| set_l2_entry(src, 10, L2_COMPRESSED | (SNAP_CS * 9));
        let past_eof = |src: &Path| {
            // The third L1 entry, unused by the fixture, names an L2 table past the end.
            let mut h = [0u8; 104];
            File::open(src).unwrap().read_exact_at(&mut h, 0).unwrap();
            let len = std::fs::metadata(src).unwrap().len();
            patch(src, &[(be64(&h, 40) + 16, &(len + SNAP_CS).to_be_bytes())]);
        };
        let header = |at: u64, bytes: Vec<u8>| move |src: &Path| patch(src, &[(at, &bytes)]);
        type Damage = Box<dyn Fn(&Path)>;
        let cases: Vec<(&str, Damage)> = vec![
            ("compressed", Box::new(compressed)),
            (
                "unknown-incompat",
                Box::new(header(72, (1u64 << 5).to_be_bytes().to_vec())),
            ),
            (
                "external-data",
                Box::new(header(72, (1u64 << 2).to_be_bytes().to_vec())),
            ),
            (
                "encrypted",
                Box::new(header(32, 1u32.to_be_bytes().to_vec())),
            ),
            ("l2-past-eof", Box::new(past_eof)),
            (
                "backing-overflow",
                Box::new(header(8, u64::MAX.to_be_bytes().to_vec())),
            ),
            (
                "refcount-overflow",
                Box::new(header(48, (!0x1ffu64).to_be_bytes().to_vec())),
            ),
        ];
        for (name, damage) in cases {
            let sub = dir.join(name);
            std::fs::create_dir(&sub).unwrap();
            let (src, _) = snapshot_fixture(&sub);
            damage(&src);
            let snap = sub.join("snap.qcow2");
            assert_eq!(
                copy_sparse(&src, &snap, &[(0, SNAP_CS)]).unwrap(),
                SnapshotCopy::Full,
                "{name}"
            );
            assert_eq!(std::fs::read(&snap).unwrap(), std::fs::read(&src).unwrap());
        }
    }

    /// A v2 header's extensions start right after its 72 bytes: a backing-format extension
    /// there is parsed and accepted, an unknown one there forces a full copy.
    #[test]
    fn sparse_snapshot_parses_v2_header_extensions() {
        let dir = crate::testtmp::Scratch::dir("qcow2-snapshot-v2-ext");
        for (name, kind, want) in [
            ("backing-format", EXT_BACKING_FORMAT, SnapshotCopy::Sparse),
            ("bitmaps", 0x2385_2875, SnapshotCopy::Full),
        ] {
            let sub = dir.join(name);
            std::fs::create_dir(&sub).unwrap();
            let (src, _) = snapshot_fixture(&sub);
            // Version 2; at 72 the extension ("raw", padded to 8), then the end marker. The v3
            // fields it overwrites mean nothing to a v2 reader.
            let mut ext = Vec::new();
            ext.extend(kind.to_be_bytes());
            ext.extend(3u32.to_be_bytes());
            ext.extend(b"raw\0\0\0\0\0");
            ext.extend([0u8; 8]);
            patch(&src, &[(4, &2u32.to_be_bytes()), (72, &ext)]);
            let keep = [(3 * SNAP_CS, SNAP_CS)];
            let snap = sub.join("snap.qcow2");
            assert_eq!(copy_sparse(&src, &snap, &keep).unwrap(), want, "{name}");
            assert_eq!(read_ranges(&snap, &keep), read_ranges(&src, &keep));
        }
    }

    /// The overlay still reports its virtual size after its backing file is removed.
    #[test]
    fn virtual_size_reads_the_header_without_the_backing() {
        let dir = crate::testtmp::Scratch::dir("qcow2-virtual-size");
        let backing = dir.join("base.raw");
        File::create(&backing).unwrap().set_len(5 << 20).unwrap();
        let overlay = dir.join("ovl.qcow2");
        create_overlay(&overlay, &backing).unwrap();
        std::fs::remove_file(&backing).unwrap();
        assert!(
            Qcow2::open(&overlay).is_err(),
            "a full open needs the backing"
        );
        assert_eq!(virtual_size(&overlay).unwrap(), 5 << 20);
    }
}
