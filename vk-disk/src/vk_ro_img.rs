//! The `.vk_ro_img` lazy image view: the manifest the registry writes over a chunk cache and
//! `qcow2` reads back, the content-defined chunk sizes it is cut into, and the size of the
//! worker pools that decode those chunks.

use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use anyhow::{Context, Result};

// CDC parameters for runner.ext4 (FastCDC v2020): min 1 MiB, avg 4 MiB, max 16 MiB.
pub const CDC_MIN: usize = 1 << 20;
pub const CDC_AVG: usize = 4 << 20;
pub const CDC_MAX: usize = 16 << 20;

// `.vk_ro_img` writer: a lazy, chunk-decompressing view of a cached image, restored instead
// of a fully reassembled ext4 when the executor's backend supports it (libkrun, via
// `LazyChunkStorage` in `third_party/libkrun`'s virtio-blk device — see its module doc for
// the exact byte layout, which this mirrors independently; there is no crate shared between
// the two workspaces, so a format change here must be mirrored there and vice versa).
// The registry writes these manifests; `qcow2` reads them when a `.vk_ro_img` shows up as a
// backing file during export/diff-push.
pub const VK_RO_IMG_MAGIC: &[u8; 8] = b"VKROIMG1";
/// The file extension a manifest must carry, without the leading dot. Part of the same
/// cross-workspace contract as the byte layout above, and just as load-bearing: libkrun's
/// `LazyAwareOpenGate` resolves a manifest backing file by this extension alone (never by
/// sniffing its magic, so a guest-writable image can't be promoted into one).
pub const VK_RO_IMG_EXT: &str = "vk_ro_img";
pub const VK_RO_IMG_CODEC_ZSTD: u8 = 0;
pub const VK_RO_IMG_CODEC_RAW: u8 = 1;
/// Legacy flat layout. New lazy views use the store-root layout.
pub const VK_RO_IMG_LAYOUT_FLAT: u8 = 0;
/// Chunks under a store root, in `blobs/zstd/` or `blobs/sha256/` by codec: in the shard
/// directory named by the digest's first two hex digits (`<hh>/<hex>`), or directly in the
/// codec directory in a store from before shards. A reader looks in the shard, then at the
/// unsharded name, then in the shard again, for a store sharded while it reads. Readers up
/// to virtkit 0.141.x know only the unsharded name: the manifest is the same, but they find
/// no chunk of a sharded store.
pub const VK_RO_IMG_LAYOUT_STORE_ROOT: u8 = 1;

/// One chunk's placement + where to find it, as written into a `.vk_ro_img` manifest.
pub struct LazyChunk {
    pub offset: u64,
    pub length: u32,
    pub codec: u8,
    /// Descriptor SHA-256 in binary. Its hex form names the cache entry, even when the
    /// digest covers decoded bytes and the entry holds a zstd frame.
    pub digest: [u8; 32],
}

/// Write a `.vk_ro_img` manifest at `dest` (tmp-sibling + rename, so a failure never leaves
/// a partial file a caller could boot): a lazy view over `chunks`, decompressed on demand
/// from `cache_dir` (interpreted per `layout`) instead of eagerly reassembled.
pub fn write_vk_ro_img(
    dest: &Path,
    total_size: u64,
    layout: u8,
    cache_dir: &Path,
    chunks: &[LazyChunk],
) -> Result<()> {
    let buf = vk_ro_img(total_size, layout, cache_dir, chunks)?;
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let tmp = dest.with_extension(format!("{VK_RO_IMG_EXT}.tmp"));
    std::fs::write(&tmp, &buf).with_context(|| format!("writing {}", tmp.display()))?;
    let _ = std::fs::remove_file(dest);
    std::fs::rename(&tmp, dest)
        .with_context(|| format!("placing {} at {}", tmp.display(), dest.display()))?;
    Ok(())
}

/// The bytes of the manifest [`write_vk_ro_img`] writes.
pub fn vk_ro_img(
    total_size: u64,
    layout: u8,
    cache_dir: &Path,
    chunks: &[LazyChunk],
) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(64 + chunks.len() * 45);
    buf.extend_from_slice(VK_RO_IMG_MAGIC);
    buf.extend_from_slice(&total_size.to_le_bytes());
    buf.push(layout);
    // `.vk_ro_img` readers (`LazyChunkStorage::parse` on the libkrun side) require this field
    // to be valid UTF-8 — reject a non-UTF-8 `cache_dir` outright rather than mangling it via
    // `to_string_lossy`, which would silently record a path that doesn't exist.
    let cache_dir_bytes = cache_dir.as_os_str().as_bytes();
    std::str::from_utf8(cache_dir_bytes)
        .with_context(|| format!("cache dir {} is not valid UTF-8", cache_dir.display()))?;
    buf.extend_from_slice(&(cache_dir_bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(cache_dir_bytes);
    buf.extend_from_slice(&(chunks.len() as u64).to_le_bytes());
    for c in chunks {
        buf.extend_from_slice(&c.offset.to_le_bytes());
        buf.extend_from_slice(&c.length.to_le_bytes());
        buf.push(c.codec);
        buf.extend_from_slice(&c.digest);
    }
    Ok(buf)
}

/// Cap each host-side chunk decode or encode pool to limit CPU contention with other
/// jobs and memory held in chunk buffers on many-core hosts.
pub const MAX_CHUNK_WORKERS: usize = 16;

/// Size a chunk or region pool by available parallelism, capped at [`MAX_CHUNK_WORKERS`]
/// and the item count. Return one for no items or if parallelism cannot be determined.
pub fn chunk_workers(items: usize) -> usize {
    std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(MAX_CHUNK_WORKERS)
        .min(items.max(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Empty and single-item passes use one worker; large passes respect the cap.
    #[test]
    fn chunk_workers_are_capped() {
        assert_eq!(chunk_workers(0), 1);
        assert_eq!(chunk_workers(1), 1);
        assert!(chunk_workers(usize::MAX) <= MAX_CHUNK_WORKERS);
    }
}
