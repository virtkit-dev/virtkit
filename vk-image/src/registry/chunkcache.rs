//! The pulled-chunk cache, worked through the directory it is in.
//!
//! [`ChunkCache`] holds the registry tier's directory open, and not `chunks/` in it alone: what
//! says which chunks are live, the `chunks.list` of the bundles, and the sidecars of the
//! Windows cache's chunk store are beside `chunks/`, and have to be those of the same tier.
//! `chunks/` is opened once as well, so that a view reads the very directory its chunks were
//! found and published in. Whatever either path names later, chunks are found, published and
//! swept in the directories opened, and never through a symlink below the tier.

use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use anyhow::{Context, Result, bail};
use oci_client::manifest::OciDescriptor;
use vk_fs::{At, Chain, Dir, Held, Kind, Open, Stat};
use vk_registry::layout::LAYOUT_FILE;

use super::{VK_RO_IMG_CODEC_RAW, VK_RO_IMG_CODEC_ZSTD, received_codec};
use crate::image;

/// The cache, in its tier.
const CHUNKS: &str = "chunks";
/// The directory of the cache whose [`LAYOUT_FILE`] says it holds shards, which a `vk` up to
/// 0.141.x does not read. The file is beside the codec directories, where no sweep, of this
/// release or one before, looks.
const BLOBS: &str = "blobs";

/// The codec directory of `codec`, from the cache.
fn codec_dir(codec: u8) -> &'static str {
    if codec == VK_RO_IMG_CODEC_ZSTD {
        "blobs/zstd"
    } else {
        "blobs/sha256"
    }
}

/// Content-addressed local chunk cache: `<state_dir>/registry/chunks/`. Shared across images
/// so two bundles that share a chunk download it once. Opened once for a pull, a sweep or a
/// gc; clones are the same handle.
///
/// Lazy views read this `.vk_ro_img` store root directly. The descriptor digest names each
/// chunk under `blobs/zstd/` or `blobs/sha256/` according to its stored codec, in the shard
/// named by the digest's first two hex digits. `vk` up to 0.141.x kept chunks directly in
/// the codec directory, and older still as received at the root. Pulls reuse those entries
/// and sweeps reclaim them ([`Self::for_each_file`]).
#[derive(Clone, Debug)]
pub struct ChunkCache(Arc<Inner>);

#[derive(Debug)]
struct Inner {
    tier: Arc<Dir>,
    /// The tier's device and inode, its own for as long as `tier` is open.
    id: (u64, u64),
    /// The cache's directory, once it was looked for and found, or made.
    chunks: OnceLock<Arc<Dir>>,
    /// The directory of the codecs this handle recorded as holding shards
    /// ([`ChunkCache::mark`]).
    marked: Mutex<Option<Arc<Dir>>>,
}

impl ChunkCache {
    /// The cache of the registry tier `tier`.
    pub fn new_in(tier: Arc<Dir>) -> io::Result<ChunkCache> {
        let st = tier.stat()?;
        Ok(ChunkCache(Arc::new(Inner {
            tier,
            id: (st.dev, st.ino),
            chunks: OnceLock::new(),
            marked: Mutex::new(None),
        })))
    }

    /// The cache of the registry tier at `tier`, made if missing.
    pub fn create(tier: &Path) -> Result<ChunkCache> {
        Dir::create_all(tier, 0o777)
            .and_then(|dir| Self::new_in(Arc::new(dir)))
            .with_context(|| format!("opening {}", tier.display()))
    }

    /// The cache of the registry tier at `tier`, `None` if there is no such directory.
    pub fn open_if_any(tier: &Path) -> Result<Option<ChunkCache>> {
        match Dir::open(tier).and_then(|dir| Self::new_in(Arc::new(dir))) {
            Ok(cache) => Ok(Some(cache)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("opening {}", tier.display())),
        }
    }

    /// The registry tier the cache is in.
    pub fn tier(&self) -> &Arc<Dir> {
        &self.0.tier
    }

    /// What tells the cache from any other, by whatever path either was opened, while this is
    /// held.
    pub(super) fn id(&self) -> (u64, u64) {
        self.0.id
    }

    /// The cache's own directory, made if missing: what a lazy view's reader resolves its
    /// chunks from. The same for the life of the handle.
    pub fn dir(&self) -> io::Result<Arc<Dir>> {
        self.open(|| (self.tier().dir_or_create(CHUNKS.as_ref(), 0o777)).map(Chain::into_dir))
    }

    /// [`Self::dir`], `None` if missing.
    pub fn dir_if_any(&self) -> io::Result<Option<Arc<Dir>>> {
        match self.open(|| self.tier().dir(CHUNKS.as_ref())) {
            Ok(dir) => Ok(Some(dir)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The directory held, else the one `open` opens, held from then on.
    fn open(&self, open: impl FnOnce() -> io::Result<Dir>) -> io::Result<Arc<Dir>> {
        if let Some(dir) = self.0.chunks.get() {
            return Ok(Arc::clone(dir));
        }
        let dir = Arc::new(open()?);
        Ok(Arc::clone(self.0.chunks.get_or_init(|| dir)))
    }

    /// The path of [`Self::dir`], for a `.vk_ro_img` to name it and for messages.
    pub fn path(&self) -> PathBuf {
        self.tier().shown().join(CHUNKS)
    }

    /// Make the shard the chunk `hex` goes in, first recording that the cache holds shards, as
    /// before anything goes into one, even one there already. The chunk's name in it. The
    /// shard is made in the very directory recorded; when another is in its place by then,
    /// that one is recorded and used instead.
    fn shard(&self, codec: u8, hex: &str) -> io::Result<Held> {
        let dir = Path::new(codec_dir(codec));
        let rel = vk_registry::shard_path(dir.strip_prefix(BLOBS).unwrap_or(dir), hex);
        let shard = rel.parent().unwrap_or(dir);
        let mut tries = 0;
        loop {
            let blobs = self.mark()?;
            let made = blobs.dir_or_create(shard, 0o777);
            #[cfg(test)]
            fire(self.tier(), hook::SHARD_MADE)?;
            if self.is_blobs(&blobs)? {
                let name = rel.file_name().unwrap_or(OsStr::new(hex));
                return Ok(Arc::new(made?.into_dir()).hold(name));
            }
            tries += 1;
            if tries == 3 {
                let at = self.dir()?.at(BLOBS).to_string();
                return Err(io::Error::other(format!("{at} keeps being replaced")));
            }
        }
    }

    /// Whether `blobs` is the directory of the codecs now.
    fn is_blobs(&self, blobs: &Dir) -> io::Result<bool> {
        match self.dir()?.dir(BLOBS.as_ref()) {
            Ok(now) => now.same(blobs),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Record that the cache holds shards, durably before any shard is used: a shard a power
    /// cut leaves is never unmarked. A layout file found, which another writer may have made
    /// and not synced yet, is synced too. Returns the directory recorded: once per handle for
    /// as long as it is there with its layout file. The others wait for the first to sync.
    fn mark(&self) -> io::Result<Arc<Dir>> {
        let mut marked = self.0.marked.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(blobs) = &*marked
            && self.is_blobs(blobs)?
            && blobs.at(LAYOUT_FILE).is_file()?
        {
            return Ok(Arc::clone(blobs));
        }
        *marked = None;
        let blobs = self.dir()?.dir_or_create(BLOBS.as_ref(), 0o777)?;
        let blobs = Arc::new(blobs.into_dir());
        let file = blobs
            .at(LAYOUT_FILE)
            .open_with(Open::new().append().create(0o666))?;
        file.sync_all()?;
        blobs.sync()?;
        *marked = Some(Arc::clone(&blobs));
        #[cfg(test)]
        fire(self.tier(), hook::MARKED)?;
        Ok(blobs)
    }

    /// The regular file at `rel` below `chunks`, in the parent it was found in; only a missing
    /// one is none. Anything else there, or an error looking, a file where a shard goes, is no
    /// miss: a lazy view would not read past it.
    fn chunk_at(chunks: &Dir, rel: impl Into<PathBuf>) -> Result<Option<Held>> {
        let at = chunks.at(rel);
        let looked = at.pin_parent().and_then(|held| Ok((held.stat()?, held)));
        match looked {
            Ok((st, held)) if st.is_file() => Ok(Some(held)),
            Ok(_) => bail!("looking for chunk {at}: not a file"),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("looking for chunk {at}")),
        }
    }

    /// The stored codec and the name of the chunk `hex`, without reading it: in its shard,
    /// else directly in the codec directory, where `vk` up to 0.141.x put it and a lazy view
    /// finds it as well. Hard-link a legacy entry into the shard named by the media type of
    /// `layer`. If linking fails, the caller fetches the chunk unless another pull already
    /// published the file there.
    ///
    /// Hits need no timestamp refresh. Windows callers hold `wincache::hold_chunks` through
    /// view publication, excluding `wincache::sweep_chunks`. Linux pulls list live chunks in
    /// `chunks.list` before fetching them.
    pub(super) fn find(&self, hex: &str, layer: &OciDescriptor) -> Result<Option<(u8, Held)>> {
        let chunks = self
            .dir()
            .with_context(|| format!("opening {}", self.path().display()))?;
        for codec in [VK_RO_IMG_CODEC_ZSTD, VK_RO_IMG_CODEC_RAW] {
            let dir = Path::new(codec_dir(codec));
            if let Some(chunk) = Self::chunk_at(&chunks, vk_registry::shard_path(dir, hex))? {
                // A view reading a shard needs the cache marked, whoever made the shard.
                self.mark()
                    .with_context(|| format!("marking {} sharded", self.path().display()))?;
                return Ok(Some((codec, chunk)));
            }
            if let Some(chunk) = Self::chunk_at(&chunks, dir.join(hex))? {
                return Ok(Some((codec, chunk)));
            }
        }
        // Any trouble with a legacy entry costs a download.
        let Ok(Some(legacy)) = Self::chunk_at(&chunks, hex) else {
            return Ok(None);
        };
        let codec = received_codec(layer);
        let Ok(chunk) = self.shard(codec, hex) else {
            return Ok(None);
        };
        Ok(match legacy.link(&chunk) {
            Ok(()) => Some((codec, chunk)),
            // Another pull published or linked it first.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                chunk.is_file().unwrap_or(false).then_some((codec, chunk))
            }
            Err(_) => None,
        })
    }

    /// Publish verified bytes in the codec directory by renaming a private staging file, both
    /// in the one shard directory opened. Readers trust the digest filename, so a partial
    /// write must never appear there. Each writer needs its own staging name (see
    /// [`image::staging_chunk_name`]). A failed rename costs only the cache entry because the
    /// caller already holds the bytes: one that needs it looks whether the name returned is a
    /// file.
    pub(super) fn publish(&self, hex: &str, codec: u8, wire: &[u8]) -> Result<Held> {
        let chunk = self
            .shard(codec, hex)
            .with_context(|| format!("creating the shard of {hex} in {}", self.path().display()))?;
        // A name of its own, never through what is there already: a name taken, by a writer of
        // a pid since reused, is left to it, and another tried.
        let mut tries = 0;
        let (tmp, mut file) = loop {
            let tmp = chunk.dir().hold(image::staging_chunk_name(hex).as_ref());
            match tmp.create_new(0o666) {
                Ok(f) => break (tmp, f),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && tries < 8 => tries += 1,
                Err(e) => return Err(e).with_context(|| format!("creating {tmp}")),
            }
        };
        #[cfg(test)]
        fire(self.tier(), hook::STAGED)?;
        if let Err(e) = io::Write::write_all(&mut file, wire) {
            let _ = tmp.unlink();
            return Err(e).with_context(|| format!("writing {tmp}"));
        }
        // No other writer reuses this name. A sweep can reclaim it only after exit.
        if tmp.rename(&chunk).is_err() {
            let _ = tmp.unlink();
        }
        Ok(chunk)
    }

    /// Call `f` on every file of the cache, of any generation: in a shard of a codec
    /// directory, directly in one, or at the root. Each is handed out while the directory it
    /// was listed in is open. Streaming: a cache may hold millions. A directory other than a
    /// shard, a name not UTF-8, and the layout file are skipped. What cannot be listed is
    /// skipped as well, which leaves its chunks in place, and is the error once the rest is
    /// done; so is a symlink where a directory of the cache goes, which is no chunk.
    pub fn for_each_file(&self, mut f: impl FnMut(&ChunkFile<'_>)) -> Result<()> {
        let opened = self.dir_if_any();
        let opened = opened.with_context(|| format!("listing {}", self.path().display()))?;
        let Some(chunks) = opened else {
            return Ok(());
        };
        let mut failed = None;
        // Every file of the directory `rel`, and the names there `is_dir` accepts, if directories.
        let mut visit = |place, rel: Option<&Path>, is_dir: fn(&str) -> bool| -> Vec<String> {
            let (mut found, mut linked) = (Vec::new(), None);
            let path = rel.map_or_else(|| self.path(), |rel| self.path().join(rel));
            let opened = rel.map_or_else(|| chunks.try_clone(), |rel| chunks.dir(rel));
            let listed = opened.and_then(|dir| {
                for e in dir.entries()? {
                    let e = e?;
                    let Some(name) = e.name().to_str().filter(|n| *n != LAYOUT_FILE) else {
                        continue;
                    };
                    match e.kind() {
                        Kind::Dir if is_dir(name) => found.push(name.to_string()),
                        Kind::Dir => {}
                        Kind::Symlink if is_dir(name) => {
                            linked.get_or_insert_with(|| path.join(name));
                        }
                        _ => f(&ChunkFile {
                            dir: &dir,
                            name,
                            place,
                        }),
                    }
                }
                Ok(())
            });
            if let Some(at) = linked {
                failed.get_or_insert_with(|| {
                    anyhow::anyhow!(
                        "{} is a symbolic link, which is not followed here",
                        at.display()
                    )
                });
            }
            match listed {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    let e = anyhow::Error::new(e);
                    failed.get_or_insert(e.context(format!("listing {}", path.display())));
                }
            }
            found
        };
        for codec in [VK_RO_IMG_CODEC_ZSTD, VK_RO_IMG_CODEC_RAW] {
            let dir = Path::new(codec_dir(codec));
            for shard in visit(Place::Codec(codec), Some(dir), is_shard) {
                let mut at = [0; 2];
                at.copy_from_slice(shard.as_bytes());
                visit(Place::Shard(codec, at), Some(&dir.join(shard)), |_| false);
            }
        }
        visit(Place::Root, None, |name| name == BLOBS);
        failed.map_or(Ok(()), Err)
    }

    /// Whether the cache of the registry tier at `tier` may need a reader of
    /// [`vk_registry::layout::SHARDED_SINCE`] or later: it is marked as holding shards, or
    /// cannot be looked at.
    pub fn needs_sharded_reader(tier: &Path) -> bool {
        let looked =
            Dir::open(tier).and_then(|dir| dir.at(CHUNKS).join(BLOBS).join(LAYOUT_FILE).exists());
        looked.unwrap_or_else(|e| e.kind() != io::ErrorKind::NotFound)
    }
}

/// Whether a codec directory's subdirectory `name` is a shard.
fn is_shard(name: &str) -> bool {
    name.len() == 2 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A file [`ChunkCache::for_each_file`] listed, in the directory it was listed in.
pub struct ChunkFile<'a> {
    dir: &'a Dir,
    name: &'a str,
    place: Place,
}

/// Which directory of a cache a file is in: its own, that of a codec, or a shard of one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    Root,
    Codec(u8),
    Shard(u8, [u8; 2]),
}

impl ChunkFile<'_> {
    pub fn name(&self) -> &str {
        self.name
    }

    pub fn place(&self) -> Place {
        self.place
    }

    /// The file's name in the directory it was listed in.
    pub fn at(&self) -> At<'_> {
        self.dir.at(self.name)
    }

    pub fn stat(&self) -> io::Result<Stat> {
        self.at().stat()
    }

    pub fn unlink(&self) -> io::Result<()> {
        self.at().unlink()
    }
}

#[cfg(test)]
fn fire(tier: &Dir, point: &str) -> io::Result<()> {
    tier.hooks().fire(point).map(drop)
}

/// The points at which a cache runs the hooks its tier carries, besides those of
/// [`vk_fs::dir::hook`].
#[cfg(test)]
pub(crate) mod hook {
    /// The cache is recorded as holding shards, durably; no shard is made yet.
    pub(crate) const MARKED: &str = "vk-image.chunks-marked";
    /// A chunk's shard is made, or found, and open.
    pub(crate) const SHARD_MADE: &str = "vk-image.chunk-shard-made";
    /// A chunk's staging file is made, empty yet.
    pub(crate) const STAGED: &str = "vk-image.chunk-staged";
}
