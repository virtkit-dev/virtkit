//! Folds in the store ([`objects::fold`]). A fold is a second form of a file, published beside the
//! file object. A [`FoldChange`] removes a fold only once the file's own chunks are stored again. A
//! gc removes the fold of a file that nothing names. While a gc runs, nobody else changes a fold.

use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};

use super::dirs::{CURRENT, child_dirs};
use super::durable::SyncRun;
use super::files::MAX_CHUNK;
use super::import::sums::MAX_SUMS;
use super::objects::fold::{self, Fold, Span};
use super::objects::{self, Chunk, FileBody, FileInfo, MAX_OBJECT, ObjectRef};
use super::rebuild::{
    self,
    worker::{Limits, Until},
};
use super::{Artifacts, NoSpare, Reservation, WriteRefused, durable};
use crate::{GC_LOCK, Hex, Lease, LockGuard, STORE_LOCK, Store, Wait, digest_hex};

/// How long to wait for a lock before asking the caller whether to keep waiting.
const LOCK_LOOK: Duration = Duration::from_millis(50);

/// Why a change of a file's fold was refused. The fold's tag did not change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FoldRefused {
    /// The caller gave up. The change was still checking or syncing blobs, or waiting for a gc to
    /// end or for the store lock.
    Busy,
    /// The store is at its cap.
    Full,
    /// The change is background work, and would take room that is kept for others.
    NoSpare(NoSpare),
    /// The registry is handing over to an update. The same change can be made again after that.
    HandingOver,
    /// The file is revoked.
    Revoked,
    /// The file is at most [`MAX_SUMS`] bytes. It may be a checksum file, whose chunks imports read
    /// directly, so it gets no fold.
    Small,
    /// The file already has a fold. A fold is never replaced.
    Folded,
    /// The blob with this digest is not stored, or has another length, or is a damaged file
    /// object.
    Missing(String),
}

/// The error of an unfolding that finds the stored chunk `digest` damaged: the bytes of the chunk
/// do not match this digest.
pub(super) fn damaged_chunk(digest: &str) -> anyhow::Error {
    anyhow!(
        "the stored chunk {digest} of the file is damaged, so the file's fold was not removed. Run \
         a gc: once the chunk is older than the gc's grace period, the gc removes it, unless \
         another file needs it. Then unfold the file again"
    )
}

/// The error for the stored chunk `digest`, which could not be read because of `e`. If the system
/// read the blob without an error, the blob does not decompress, so it is damaged.
pub(super) fn unread_chunk(e: anyhow::Error, digest: &str) -> anyhow::Error {
    let of_system = |e: &std::io::Error| e.raw_os_error().is_some();
    match e.chain().any(|c| c.downcast_ref().is_some_and(of_system)) {
        true => e,
        false => damaged_chunk(digest),
    }
}

/// An error with `NotDurable` in its chain means that the change was made but may not survive a
/// power cut. Making the same change again makes it durable.
#[derive(Debug)]
pub struct NotDurable;

impl std::fmt::Display for NotDurable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "the change was made, but a power cut may undo it: make the same change again to make \
             it durable",
        )
    }
}

impl std::error::Error for NotDurable {}

impl From<WriteRefused> for FoldRefused {
    fn from(r: WriteRefused) -> Self {
        match r {
            WriteRefused::Full => FoldRefused::Full,
            WriteRefused::HandingOver => FoldRefused::HandingOver,
        }
    }
}

/// `Err` says which object is missing or damaged. If a read fails, the function returns an error
/// instead.
type Held<T> = std::result::Result<T, String>;

/// A file object as stored.
pub(crate) struct StoredFile {
    pub(crate) info: FileInfo,
    pub(crate) chunks: Vec<Chunk>,
    /// The hex of the file object, of its parts and of their configs: everything stored for the
    /// file except its chunks.
    pub(crate) objects: Vec<String>,
}

/// A fold as stored.
pub(crate) struct StoredFold {
    pub(crate) fold: Fold,
    /// The hex of the fold object, of its parts and of their configs.
    pub(crate) objects: Vec<String>,
}

/// A fold that can stand in for the chunks of its file, and this file, as read by
/// [`Store::read_stand_in`].
pub(crate) struct StandIn {
    pub(crate) fold: StoredFold,
    pub(crate) file: StoredFile,
}

impl StandIn {
    /// The hex of everything that the file needs when its fold replaces the chunks: the file's
    /// objects, the fold's objects and the fold's blobs.
    pub(crate) fn needs(&self) -> impl Iterator<Item = &str> {
        let objects = self.file.objects.iter().chain(&self.fold.objects);
        objects
            .map(String::as_str)
            .chain(hexes(self.fold.fold.blobs()))
    }

    /// The hex of the file's own chunks, which the fold can replace.
    pub(crate) fn chunks(&self) -> impl Iterator<Item = &str> {
        hexes(&self.file.chunks)
    }
}

impl Store {
    /// Read the artifact object `hex` and check it against its digest. Also returns the hex of the
    /// config that the object names.
    fn whole_object(&self, hex: &str) -> Result<Held<(Vec<u8>, Option<String>)>> {
        let Some(bytes) = self.read_blob_capped(hex, MAX_OBJECT)? else {
            return Ok(Err(format!(
                "sha256:{hex} is missing, or too large for an object"
            )));
        };
        if crate::sha256_hex_raw(&bytes) != hex {
            return Ok(Err(format!("sha256:{hex} is damaged")));
        }
        let config = serde_json::from_slice::<serde_json::Value>(&bytes)
            .ok()
            .and_then(|v| digest_hex(v.pointer("/config/digest")?.as_str()?).map(str::to_string));
        Ok(Ok((bytes, config)))
    }

    /// Read the objects `hexes`, in order. The hex of each object and of its config is added to
    /// `objects`.
    fn whole_objects<'h>(
        &self,
        hexes: impl IntoIterator<Item = &'h str>,
        objects: &mut Vec<String>,
    ) -> Result<Held<Vec<Vec<u8>>>> {
        let mut all = Vec::new();
        for hex in hexes {
            let (bytes, config) = match self.whole_object(hex)? {
                Ok(read) => read,
                Err(why) => return Ok(Err(why)),
            };
            objects.push(hex.to_string());
            objects.extend(config);
            all.push(bytes);
        }
        Ok(Ok(all))
    }

    /// Read the file object `hex` and its parts.
    pub(crate) fn stored_file(&self, hex: &str) -> Result<Held<StoredFile>> {
        let mut objects = Vec::new();
        let root = match self.whole_objects([hex], &mut objects)? {
            Ok(read) => read.concat(),
            Err(why) => return Ok(Err(why)),
        };
        let said = |e: anyhow::Error| format!("sha256:{hex}: {e:#}");
        let (info, body) = match objects::parse_file(&root) {
            Ok(file) => file,
            Err(e) => return Ok(Err(said(e))),
        };
        let chunks = match body {
            FileBody::Chunks(chunks) => chunks,
            FileBody::Parts(parts) => {
                let parts = parts.iter().filter_map(|(p, _)| digest_hex(&p.digest));
                let parts = match self.whole_objects(parts, &mut objects)? {
                    Ok(parts) => parts,
                    Err(why) => return Ok(Err(why)),
                };
                let chunks: Result<Vec<_>> = parts.iter().map(|p| objects::parse_part(p)).collect();
                match chunks {
                    Ok(chunks) => chunks.concat(),
                    Err(e) => return Ok(Err(said(e))),
                }
            }
        };
        Ok(Ok(StoredFile {
            info,
            chunks,
            objects,
        }))
    }

    /// Read the fold object `hex` and its parts.
    pub(crate) fn stored_fold(&self, hex: &str) -> Result<Held<StoredFold>> {
        let mut objects = Vec::new();
        let root = match self.whole_objects([hex], &mut objects)? {
            Ok(read) => read.concat(),
            Err(why) => return Ok(Err(why)),
        };
        let said = |e: anyhow::Error| format!("sha256:{hex}: {e:#}");
        let root = match fold::parse(&root) {
            Ok(root) => root,
            Err(e) => return Ok(Err(said(e))),
        };
        let parts = root.parts().iter().filter_map(|p| digest_hex(&p.digest));
        let parts = match self.whole_objects(parts, &mut objects)? {
            Ok(parts) => parts,
            Err(why) => return Ok(Err(why)),
        };
        Ok(match root.with_parts(&parts) {
            Ok(fold) => Ok(StoredFold { fold, objects }),
            Err(e) => Err(said(e)),
        })
    }

    /// Sync the tag at `tag`, which names a fold. A crash may have left the tag unsynced. A power
    /// cut could then take the tag away after gc has freed the chunks that the fold replaces.
    pub(crate) fn sync_fold_tag(&self, tag: &Path) -> Result<()> {
        durable::sync_existing(&durable::place(&self.root.at(tag))?)
    }

    /// Read the fold object `named` and the file object `file`, and check that the fold can stand
    /// in for the chunks of the file: both match their digests, and the fold is a fold of this
    /// file, for an engine that this release has. The blobs of the fold are not looked up.
    pub(crate) fn read_stand_in(&self, file: &str, named: &str) -> Result<Held<StandIn>> {
        let fold = match self.stored_fold(named)? {
            Ok(fold) => fold,
            Err(why) => return Ok(Err(why)),
        };
        if digest_hex(&fold.fold.file) != Some(file) {
            return Ok(Err(format!(
                "the fold is the fold of another file, {}",
                fold.fold.file
            )));
        }
        if let Some(engine) = fold.fold.unknown_engine() {
            return Ok(Err(format!(
                "the fold needs {engine}, which this release does not have"
            )));
        }
        let stored = match self.stored_file(file)? {
            Ok(stored) => stored,
            Err(why) => return Ok(Err(why)),
        };
        if let Err(e) = fold.fold.check_against(&stored.info, &stored.chunks) {
            return Ok(Err(format!("{e:#}")));
        }
        Ok(Ok(StandIn { fold, file: stored }))
    }

    /// Like [`Store::read_stand_in`], and also check that every blob of the fold is stored. The
    /// content of the blobs is not checked: see [`Store::check_fold_blobs`]. Whoever published the
    /// fold checked that the blobs rebuild the file.
    pub(crate) fn check_fold(&self, file: &str, named: &str) -> Result<Held<Fold>> {
        let stands_in = match self.read_stand_in(file, named)? {
            Ok(stands_in) => stands_in,
            Err(why) => return Ok(Err(why)),
        };
        // A fold may name a blob many times.
        let needed: HashSet<&str> = stands_in.needs().collect();
        if let Some(hex) = self.first_missing(needed)? {
            return Ok(Err(not_stored(hex)));
        }
        Ok(Ok(stands_in.fold.fold))
    }

    /// Read every blob of `fold`, check its size and digest, and sync it and the fold's objects.
    /// Call this before the chunks are freed. A blob stored again after the fold was published may
    /// not be on disk yet.
    pub(crate) fn check_fold_blobs(&self, fold: &StoredFold) -> Result<Held<()>> {
        let mut blobs: Vec<(&str, Option<u64>)> = hexes(fold.fold.blobs())
            .zip(fold.fold.blobs().map(|b| Some(b.size)))
            .chain(fold.objects.iter().map(|hex| (hex.as_str(), None)))
            .collect();
        // In the order of their digests, so that `SyncRun` syncs each directory once.
        blobs.sort_unstable();
        blobs.dedup();
        let mut runs = [SyncRun::default(), SyncRun::default()];
        for (hex, size) in blobs {
            let damaged = || Ok(Err(format!("the blob sha256:{hex} of the fold is damaged")));
            let Some((blob, zstd)) = self.locate_blob(hex)? else {
                return Ok(Err(not_stored(hex)));
            };
            // The objects of the fold were checked when they were read.
            if let Some(size) = size {
                // Check the length first, so that a blob that is too large is never read into
                // memory.
                if !zstd && blob.metadata().map(|m| m.len()).ok() != Some(size) {
                    return damaged();
                }
                let stored = blob.read().with_context(|| format!("reading {blob}"))?;
                // A blob that does not decompress is damaged. Only a failed read ends the pass.
                let raw = if zstd {
                    crate::zctx::decode_all(&stored).unwrap_or_default()
                } else {
                    stored
                };
                if raw.len() as u64 != size || crate::sha256_hex_raw(&raw) != hex {
                    return damaged();
                }
            }
            runs[usize::from(zstd)].file(blob)?;
        }
        for run in runs {
            run.end()?;
        }
        Ok(Ok(()))
    }

    /// The first blob of `hexes` that is stored in neither form, compressed or uncompressed.
    pub(crate) fn first_missing<'h>(
        &self,
        hexes: impl IntoIterator<Item = &'h str>,
    ) -> Result<Option<&'h str>> {
        for hex in hexes {
            if self.locate_blob(hex)?.is_none() {
                return Ok(Some(hex));
            }
        }
        Ok(None)
    }
}

fn hexes<'c>(chunks: impl IntoIterator<Item = &'c Chunk>) -> impl Iterator<Item = &'c str> {
    chunks.into_iter().filter_map(|c| digest_hex(&c.digest))
}

/// A change of a file's fold. The caller first stores the blobs that the change needs
/// ([`FoldChange::put`]), then publishes or removes the fold. Until this value is dropped, a lease
/// protects these from every gc: the file, the fold that the file had at the start, and every blob
/// stored for the change.
pub struct FoldChange<'a> {
    artifacts: &'a Artifacts,
    /// The file object's digest.
    file: String,
    info: FileInfo,
    chunks: Vec<Chunk>,
    lease: Lease,
    /// The blobs that the lease names. Each is named once, because a gc refuses a lease over
    /// [`crate::MAX_LEASE_BYTES`].
    leased: HashSet<Hex>,
    /// The size of the lease file, in bytes.
    lease_bytes: u64,
    /// The space reserved by [`FoldChange::reserve`] for everything that this change stores.
    held: Option<Reservation<'a>>,
    /// Whether the change is background work, which nobody waits for. Such a change leaves others
    /// more room.
    pub(super) background: bool,
}

impl Artifacts {
    /// The fold of the file object `file`, or `None` if the file has no fold. `Err` says why the
    /// fold cannot replace the file's chunks ([`Store::check_fold`]).
    ///
    /// The caller must hold the store lock shared from before it looks for the chunks, so that no
    /// gc frees a chunk or a blob of the fold meanwhile. The file can still be unfolded meanwhile.
    /// Unfolding stores the chunks before it removes the fold. So a caller that gets no usable fold
    /// must look for the chunks again.
    pub(crate) fn fold_of(&self, file: &ObjectRef) -> Result<Held<Option<Fold>>> {
        #[cfg(test)]
        if let Some(meanwhile) = tests::BEFORE_FOLD.take() {
            meanwhile();
        }
        let tag = self
            .store
            .tag_path(&fold::repository(&file.digest)?, CURRENT);
        let Some(tag) = tag_at(&tag)? else {
            return Ok(Ok(None));
        };
        let Some(named) = fold_named(&tag) else {
            return Ok(Err("the tag of the fold does not hold a digest".into()));
        };
        let file = digest_hex(&file.digest).context("a file's digest")?;
        Ok(self.store.check_fold(file, named)?.map(Some))
    }

    /// Whether a fold is tagged for the file object `file`. Unlike [`Artifacts::fold_of`], this
    /// does not check that the fold can replace the file's chunks.
    pub(crate) fn has_fold(&self, file: &ObjectRef) -> Result<bool> {
        #[cfg(test)]
        if let Some(meanwhile) = tests::BEFORE_TAG.take() {
            meanwhile();
        }
        let repository = fold::repository(&file.digest)?;
        Ok(tag_at(&self.store.tag_path(&repository, CURRENT))?.is_some())
    }

    /// Start changing the fold of the file object `file`. Returns `None` if the file object or one
    /// of its parts is missing or damaged. The chunks of the file may be missing.
    pub fn change_fold(&self, file: &str) -> Result<Option<FoldChange<'_>>> {
        let hex = digest_hex(file).with_context(|| format!("{file:?} is not a sha256 digest"))?;
        let shared = self.store.lock_shared()?;
        let Ok(stored) = self.store.stored_file(hex)? else {
            return Ok(None);
        };
        let mut change = FoldChange {
            artifacts: self,
            file: file.to_string(),
            info: stored.info,
            chunks: stored.chunks,
            lease: self.store.lease(&shared)?,
            leased: HashSet::new(),
            lease_bytes: 0,
            held: None,
            background: false,
        };
        let chunks: Vec<String> = hexes(&change.chunks).map(str::to_string).collect();
        change.hold(&shared, stored.objects.iter().chain(&chunks))?;
        // The file's current fold: another change may remove it while this one still needs its
        // blobs. If the tag names no fold, or a damaged one, there is nothing to protect.
        let tag = self.store.tag_path(&fold::repository(file)?, CURRENT);
        if let Some(named) = tag_at(&tag)?
            && let Some(fold) = fold_named(&named)
            && let Ok(old) = self.store.stored_fold(fold)?
        {
            let blobs = hexes(old.fold.blobs()).map(str::to_string);
            let blobs: Vec<String> = blobs.chain(old.objects).collect();
            change.hold(&shared, &blobs)?;
        }
        Ok(Some(change))
    }
}

impl<'a> FoldChange<'a> {
    /// The file's size and sha256.
    pub(super) fn info(&self) -> &FileInfo {
        &self.info
    }

    /// The file's own chunks, stored or not.
    pub fn chunks(&self) -> &[Chunk] {
        &self.chunks
    }

    /// Lease the blobs `hexes`. `shared` is the store lock under which the caller found these
    /// blobs, or is about to write them.
    pub(super) fn hold<'h>(
        &mut self,
        shared: &LockGuard,
        hexes: impl IntoIterator<Item = &'h String>,
    ) -> Result<()> {
        let hexes: HashSet<&str> = hexes
            .into_iter()
            .map(String::as_str)
            .filter(|h| !self.leased.contains(&Hex::of(h)))
            .collect();
        // `Lease::add` writes a line break, then one line for each name.
        let more = hexes.iter().map(|h| h.len() as u64 + 1).sum::<u64>() + 1;
        ensure!(
            self.lease_bytes + more <= crate::MAX_LEASE_BYTES,
            "the chunks and the fold of the file {} have too many blobs for one lease, whose limit \
             is {} bytes",
            self.file,
            crate::MAX_LEASE_BYTES
        );
        self.lease_bytes += more;
        self.lease.add(shared, hexes.iter().copied())?;
        self.leased.extend(hexes.into_iter().map(Hex::of));
        Ok(())
    }

    /// Reserve `bytes` under the cap for everything stored from here on, so that a full store
    /// refuses the change before anything is stored. Without this call, space is reserved for each
    /// blob as it is stored.
    pub fn reserve(&mut self, bytes: u64) -> Result<std::result::Result<(), FoldRefused>> {
        self.held = None;
        let a = self.artifacts;
        let held = match self.background {
            true => a.reserve_spare(bytes)?.map_err(FoldRefused::NoSpare),
            false => a.reserve(bytes, true).map_err(FoldRefused::from),
        };
        Ok(held.map(|held| self.held = Some(held)))
    }

    /// The space for blobs that take `need` bytes, or `None` if [`FoldChange::reserve`] has
    /// reserved the space already. If all the blobs are stored already, `need` is 0, and a store
    /// over its cap does not refuse them.
    fn own_space(&self, need: u64) -> std::result::Result<Option<Reservation<'a>>, FoldRefused> {
        Ok(match (&self.held, need) {
            (Some(_), _) => None,
            (None, 0) => Some(self.artifacts.no_space()),
            (None, need) => Some(self.artifacts.reserve(need, true)?),
        })
    }

    /// Store the blob `raw` durably: a recipe, a leaf, or a chunk of the file put back.
    pub fn put(&mut self, raw: &[u8]) -> Result<std::result::Result<Chunk, FoldRefused>> {
        let a = self.artifacts;
        let hex = crate::sha256_hex_raw(raw);
        let _writing = match a.writing() {
            Ok(w) => w,
            Err(r) => return Ok(Err(r.into())),
        };
        let (path, bytes, need) = a.stored_form(&hex, raw)?;
        let mut own = match self.own_space(need) {
            Ok(own) => own,
            Err(r) => return Ok(Err(r)),
        };
        let shared = a.store.lock_shared()?;
        self.hold(&shared, [&hex])?;
        let held = self.held.as_mut().or(own.as_mut());
        let held = held.context("nothing is reserved")?;
        if let Err(e) = a.put_blob(&hex, &path, &bytes, held) {
            return match WriteRefused::of(&e) {
                Some(r) => Ok(Err(r.into())),
                None => Err(e),
            };
        }
        Ok(Ok(Chunk {
            digest: format!("sha256:{hex}"),
            size: raw.len() as u64,
        }))
    }

    /// Build the fold of `spans` for the file. Returns the fold and its objects, the root last. The
    /// spans must cover the file exactly, and this release must have the engine of each folded
    /// span.
    pub(super) fn fold_of_spans(&self, spans: Vec<Span>) -> Result<(Fold, Vec<objects::Object>)> {
        let fold = Fold {
            file: self.file.clone(),
            info: self.info.clone(),
            spans,
        };
        let mut objects = vec![objects::empty_config()];
        objects.extend(fold.build()?);
        fold.check_against(&self.info, &self.chunks)?;
        if let Some(engine) = fold.unknown_engine() {
            bail!("the fold needs {engine}, which this release does not have");
        }
        Ok((fold, objects))
    }

    /// Check that `spans` rebuild the file: read their blobs from the store, rebuild the file as a
    /// reader would, and compare its size and sha256. The rebuild has lower limits than the rebuild
    /// for a reader ([`Limits::CHECK`]), and waits for its turn. The check fails if `until` ends
    /// before the rebuild does, or if there is no room for the rebuilt file. It may take minutes,
    /// and holds no store lock.
    pub fn check_rebuild(&self, spans: &[Span], until: &Until<'_>) -> Result<()> {
        let (fold, _) = self.fold_of_spans(spans.to_vec())?;
        let store = &self.artifacts.store;
        let turn = self.artifacts.copies.turn(until)?;
        let _room = turn.room(fold.info.size, store.root.as_ref(), self.background)?;
        let to = rebuild::private_file(store)?;
        let limits = Limits::CHECK;
        turn.bounded(&limits, until, |until| {
            rebuild::rebuild(store, &fold, &to, turn.program(), &limits, until)
        })
    }

    /// Publish the fold of `spans` for the file, and return the digest of the fold. The file must
    /// have no fold yet. The caller must first check that these spans rebuild the file
    /// ([`FoldChange::check_rebuild`]). `publish` checks only that the blobs have the right lengths
    /// and fit together.
    ///
    /// The blobs are durable before the tag names the fold. The tag is durable before `publish`
    /// returns; if the tag was changed but could not be made durable, the error says
    /// [`NotDurable`].
    ///
    /// No gc runs while the tag changes, not even the gc of another release. A gc may take minutes.
    /// `publish` calls `patient` before it syncs each blob, and regularly while it waits for a gc
    /// to end. If `patient` returns false, `publish` gives up.
    pub fn publish(
        &mut self,
        spans: Vec<Span>,
        patient: &dyn Fn() -> bool,
    ) -> Result<std::result::Result<String, FoldRefused>> {
        let a = self.artifacts;
        if self.info.size <= smallest() {
            return Ok(Err(FoldRefused::Small));
        }
        let (fold, objects) = self.fold_of_spans(spans)?;
        let digest = objects.last().context("a fold has a root")?.digest.clone();
        let mut seen = HashSet::new();
        let mut blobs: Vec<&Chunk> = fold.blobs().filter(|b| seen.insert(*b)).collect();
        // In the order of their digests, the blobs of a directory follow each other, so that
        // `SyncRun` syncs each directory once.
        blobs.sort_unstable_by(|a, b| a.digest.cmp(&b.digest));
        // Lease the blobs under the same store lock as the check that they are stored. No gc can
        // then free them before `.gc.lock` is taken below.
        {
            let shared = a.store.lock_shared()?;
            let named = hexes(blobs.iter().copied()).chain(hexes_of(&objects));
            let named: Vec<String> = named.map(str::to_string).collect();
            self.hold(&shared, &named)?;
            for b in &blobs {
                let hex = digest_hex(&b.digest).context("a blob's digest")?;
                if a.store.blob_len(hex)? != Some(b.size) {
                    return Ok(Err(FoldRefused::Missing(b.digest.clone())));
                }
            }
        }
        let mut runs = [SyncRun::default(), SyncRun::default()];
        for hex in hexes(blobs.iter().copied()) {
            if let Err(r) = self.go_on(patient) {
                return Ok(Err(r));
            }
            let Some((blob, zstd)) = a.store.locate_blob(hex)? else {
                return Ok(Err(FoldRefused::Missing(format!("sha256:{hex}"))));
            };
            runs[usize::from(zstd)].file(blob)?;
        }
        for run in runs {
            run.end()?;
        }
        for (i, span) in fold.spans.iter().enumerate() {
            if let Span::Folded { recipe, leaves, .. } = span {
                let hex = digest_hex(&recipe.digest).context("a recipe's digest")?;
                let Some(blob) = a.store.get_blob(hex)? else {
                    return Ok(Err(FoldRefused::Missing(recipe.digest.clone())));
                };
                fold::parse_recipe(&blob, leaves).with_context(|| format!("span {i}"))?;
            }
        }
        // Reserve before taking the locks: when the store looks full, reserving counts its blobs
        // again, which is slow and needs the store lock exclusive.
        let mut own = match self.own_space(a.needed(&objects)) {
            Ok(own) => own,
            Err(r) => return Ok(Err(r)),
        };
        let locks = match self.lock(patient)? {
            Ok(locks) => locks,
            Err(r) => return Ok(Err(r)),
        };
        if a.revocations()?.revoked(&self.info.sha256) {
            return Ok(Err(FoldRefused::Revoked));
        }
        let tag = a.store.tag_path(&fold::repository(&self.file)?, CURRENT);
        if let Some(named) = tag_at(&tag)? {
            ensure!(
                fold_named(&named).is_some(),
                "{tag} does not hold the digest of a fold: remove the fold of the file {}, then \
                 publish it again",
                self.file
            );
            // A crash or a failed sync may have left the tag of an earlier change unsynced.
            durable::place(&tag)
                .and_then(|at| durable::sync_existing(&at))
                .context(NotDurable)?;
            return Ok(Err(FoldRefused::Folded));
        }
        // The wait for a gc may have been long: a blob may have been deleted by hand since.
        if let Some(hex) = a.store.first_missing(hexes(blobs))? {
            return Ok(Err(FoldRefused::Missing(format!("sha256:{hex}"))));
        }
        let held = self.held.as_mut().or(own.as_mut());
        let held = held.context("nothing is reserved")?;
        if let Err(e) = a.put_objects(&objects, held) {
            return match WriteRefused::of(&e) {
                Some(r) => Ok(Err(r.into())),
                None => Err(e),
            };
        }
        // `put_objects` keeps an object that is already stored, even a damaged one. Read the fold
        // back to check it.
        let hex = digest_hex(&digest).context("a fold's digest")?;
        match a.store.stored_fold(hex)? {
            Ok(stored) if stored.fold == fold => {}
            Ok(_) => bail!("the fold stored as {digest} differs from the fold to publish"),
            Err(why) => bail!("the fold {digest} was stored but cannot be read back: {why}"),
        }
        let dest = durable::place(&tag)?;
        if let Err(e) = durable::replace(&dest, digest.as_bytes(), &a.store.uploads()?) {
            // There was no tag before. If the tag cannot be read now, it may be the new one.
            let absent = tag_at(&tag).is_ok_and(|t| t.is_none());
            return Err(if absent { e } else { e.context(NotDurable) });
        }
        drop(locks);
        Ok(Ok(digest))
    }

    /// Remove the file's fold, once every chunk of the file is stored again. Each chunk is read,
    /// checked against its digest and made durable before the tag is removed. Returns whether the
    /// file had a fold. In both cases, the file durably has no fold when this returns, or the error
    /// says [`NotDurable`]. `remove` calls `patient` before it checks each chunk, and regularly
    /// while it waits for a gc to end, as [`FoldChange::publish`] does.
    pub fn remove(
        &mut self,
        patient: &dyn Fn() -> bool,
    ) -> Result<std::result::Result<bool, FoldRefused>> {
        let a = self.artifacts;
        let mut seen = HashSet::new();
        let mut chunks: Vec<&Chunk> = self.chunks.iter().filter(|c| seen.insert(*c)).collect();
        // In the order of their digests, as in `publish`.
        chunks.sort_unstable_by(|a, b| a.digest.cmp(&b.digest));
        let mut runs = [SyncRun::default(), SyncRun::default()];
        for c in chunks {
            if let Err(r) = self.go_on(patient) {
                return Ok(Err(r));
            }
            let hex = digest_hex(&c.digest).context("a chunk's digest")?;
            let missing = || Ok(Err(FoldRefused::Missing(c.digest.clone())));
            // Check the length first, so that a blob larger than a chunk is never read into
            // memory.
            let unread = |e| unread_chunk(e, &c.digest);
            if c.size > MAX_CHUNK as u64 || a.store.blob_len(hex).map_err(unread)? != Some(c.size) {
                return missing();
            }
            let Some(raw) = a.store.get_blob(hex).map_err(unread)? else {
                return missing();
            };
            if crate::sha256_hex_raw(&raw) != hex {
                return Err(damaged_chunk(&c.digest));
            }
            let Some((blob, zstd)) = a.store.locate_blob(hex)? else {
                return missing();
            };
            runs[usize::from(zstd)].file(blob)?;
        }
        for run in runs {
            run.end()?;
        }
        let locks = match self.lock(patient)? {
            Ok(locks) => locks,
            Err(r) => return Ok(Err(r)),
        };
        if let Some(hex) = a.store.first_missing(hexes(&self.chunks))? {
            return Ok(Err(FoldRefused::Missing(format!("sha256:{hex}"))));
        }
        let tag = a.store.tag_path(&fold::repository(&self.file)?, CURRENT);
        let (dir, name) = match tag.parent() {
            Ok(found) => found,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                sync_absence(&tag)?;
                return Ok(Ok(false));
            }
            Err(e) => return Err(e).with_context(|| format!("opening the directory of {tag}")),
        };
        let removed = match dir.at(&name).unlink() {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e).with_context(|| format!("removing {tag}")),
        };
        if removed {
            let gone = durable::log::Event::Removed(dir.shown().join(&name));
            durable::log::event(gone).context(NotDurable)?;
        }
        // Sync the directory even if there was no tag: an earlier removal may have crashed before
        // its sync.
        durable::sync_dir(&dir).context(NotDurable)?;
        drop(locks);
        Ok(Ok(removed))
    }

    /// Refuse to go on with a change if the registry is handing over, or if `patient` returns
    /// false.
    fn go_on(&self, patient: &dyn Fn() -> bool) -> std::result::Result<(), FoldRefused> {
        if self.artifacts.handing_over() {
            return Err(FoldRefused::HandingOver);
        }
        if !patient() {
            return Err(FoldRefused::Busy);
        }
        Ok(())
    }

    /// Take the locks needed to change a fold's tag. `.gc.lock` comes first, so that no gc has
    /// planned its work from the old tag. Then check again that the file object is stored.
    fn lock(
        &self,
        patient: &dyn Fn() -> bool,
    ) -> Result<std::result::Result<Locks<'a>, FoldRefused>> {
        let a = self.artifacts;
        let wait = |name, how| -> Result<std::result::Result<LockGuard, FoldRefused>> {
            loop {
                if let Some(lock) = a.store.lock_for(name, how, Wait::Within(LOCK_LOOK))? {
                    return Ok(Ok(lock));
                }
                if let Err(r) = self.go_on(patient) {
                    return Ok(Err(r));
                }
            }
        };
        let gc = match wait(GC_LOCK, libc::LOCK_EX)? {
            Ok(gc) => gc,
            Err(r) => return Ok(Err(r)),
        };
        let writing = match a.writing() {
            Ok(w) => w,
            Err(r) => return Ok(Err(r.into())),
        };
        let shared = match wait(STORE_LOCK, libc::LOCK_SH)? {
            Ok(shared) => shared,
            Err(r) => return Ok(Err(r)),
        };
        let hex = digest_hex(&self.file).context("a file's digest")?;
        if a.store.stored_file(hex)?.is_err() {
            return Ok(Err(FoldRefused::Missing(self.file.clone())));
        }
        Ok(Ok(Locks {
            _shared: shared,
            _writing: writing,
            _gc: gc,
        }))
    }
}

/// A file of at most this many bytes gets no fold.
pub(super) fn smallest() -> u64 {
    #[cfg(test)]
    if tests::FOLD_SMALL.get() {
        return 0;
    }
    MAX_SUMS
}

/// What [`FoldChange::lock`] holds. Fields are dropped in this order, so the locks are released in
/// the reverse of the order in which they were taken.
struct Locks<'a> {
    _shared: LockGuard,
    _writing: super::Writing<'a>,
    _gc: LockGuard,
}

fn not_stored(hex: &str) -> String {
    format!("sha256:{hex}, which the fold needs, is not stored")
}

/// What the tag at `tag` holds, or `None` if there is no tag there. A tag that is there but cannot
/// be read is an error.
pub(super) fn tag_at(tag: &vk_fs::At<'_>) -> Result<Option<Vec<u8>>> {
    match tag.read() {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {tag}")),
    }
}

/// The first release that reads folds. An older release cannot read a folded file once a gc has
/// freed the file's chunks.
pub(crate) const FOLDS_SINCE: &str = "0.144.0";

/// Whether the artifact store in `root` may have a folded file. Also true if the folds cannot be
/// listed, or if a tag [`CURRENT`] among them names something that is not a fold.
pub(crate) fn may_have_folds(root: &vk_fs::Dir) -> bool {
    let any = || -> Result<bool> {
        let at = root.at("repos").join(fold::REPOSITORIES);
        let folds = match root.dir(at.rel()) {
            Ok(folds) => folds,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e).with_context(|| format!("opening {at}")),
        };
        for file in child_dirs(&folds)? {
            if tag_at(&folds.at(&file).join("tags").join(CURRENT))?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    };
    any().unwrap_or(true)
}

/// Make it durable that there is no tag at `tag`, whose directory is gone too: a gc removes empty
/// directories and does not sync that. Syncs the nearest directory above the tag that still exists.
pub(super) fn sync_absence(tag: &vk_fs::At<'_>) -> Result<()> {
    for dir in tag.rel().ancestors().skip(1) {
        let dir = match dir.as_os_str().is_empty() {
            true => tag.base().try_clone(),
            false => tag.base().dir(dir),
        };
        match dir {
            Ok(dir) => return durable::sync_dir(&dir).context(NotDurable),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("looking for {tag}")),
        }
    }
    Ok(())
}

/// The hex of the fold that a tag names. `named` is the content of the tag. Returns `None` if this
/// content is not a digest.
pub(super) fn fold_named(named: &[u8]) -> Option<&str> {
    crate::tag_hex(std::str::from_utf8(named).ok()?)
}

fn hexes_of(objects: &[objects::Object]) -> impl Iterator<Item = &str> {
    objects.iter().filter_map(|o| digest_hex(&o.digest))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    use super::super::dirs::tests::{
        Durability, age, entry, file, open, open_at, publish, released_binary, set, store_file,
    };
    use super::super::dirs::{Directory, MissingObject};
    use super::super::durable::log::{self, Event};
    use super::super::objects::fold::Engine;
    use super::super::objects::{Entry, ObjectRef, Retention};
    use super::*;
    use crate::{GcOutcome, GcPolicy, GcReport, Hex, Phase};

    pub(crate) const DAY: Duration = Duration::from_secs(86_400);

    std::thread_local! {
        /// Whether files of up to [`MAX_SUMS`] may be folded, as most of these tests do.
        pub(crate) static FOLD_SMALL: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
        /// Hooks that run once on this thread, before the tag of a fold is read: `BEFORE_TAG` in
        /// `Artifacts::has_fold`, `BEFORE_FOLD` in `Artifacts::fold_of`.
        pub(crate) static BEFORE_TAG: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::RefCell::new(None) };
        pub(crate) static BEFORE_FOLD: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::RefCell::new(None) };
    }

    /// The recipe of these tests. It means: drop the first byte of each leaf.
    const RECIPE: &[u8] = b"drop the heads";

    /// Store through `change` the blobs of one folded span that makes `bytes`, and return the span.
    /// Each leaf makes up to 32 bytes. The leaves are joined, then cut into blobs of 17 bytes.
    fn try_span_of(change: &mut FoldChange<'_>, bytes: &[u8]) -> Result<Span> {
        let leaves: Vec<Vec<u8>> = bytes.chunks(32).map(|b| [b"|", b].concat()).collect();
        let lengths: Vec<u64> = leaves.iter().map(|l| l.len() as u64).collect();
        let recipe = change
            .put(&fold::recipe_blob(&lengths, RECIPE)?)?
            .expect("room");
        let mut blobs = Vec::new();
        for b in leaves.concat().chunks(17) {
            blobs.push(change.put(b)?.expect("room"));
        }
        Ok(Span::Folded {
            recipe,
            engine: Engine::current(),
            leaves: blobs,
            output: FileInfo {
                size: bytes.len() as u64,
                sha256: crate::sha256_hex_raw(bytes),
            },
        })
    }

    fn span_of(change: &mut FoldChange<'_>, bytes: &[u8]) -> Span {
        try_span_of(change, bytes).unwrap()
    }

    /// Publish a fold of the file object `file`, whose content is `bytes`, and return the digest of
    /// the fold.
    pub(crate) fn fold(a: &Artifacts, file: &str, bytes: &[u8]) -> String {
        let mut change = a.change_fold(file).unwrap().unwrap();
        let span = span_of(&mut change, bytes);
        change.publish(vec![span], &|| true).unwrap().unwrap()
    }

    pub(crate) fn has(a: &Artifacts, digest: &str) -> bool {
        a.store.find_blob(digest_hex(digest).unwrap()).is_some()
    }

    fn blob(a: &Artifacts, digest: &str) -> Option<Vec<u8>> {
        a.store.get_blob(digest_hex(digest).unwrap()).unwrap()
    }

    pub(crate) fn tag(a: &Artifacts, file: &str) -> PathBuf {
        let repository = fold::repository(file).unwrap();
        crate::path_of(a.store.tag_path(&repository, CURRENT))
    }

    /// The digests of the blobs that the fold `fold` names.
    fn blobs_of(a: &Artifacts, fold: &str) -> Vec<String> {
        let stored = a.store.stored_fold(digest_hex(fold).unwrap()).unwrap();
        let fold = stored.unwrap().fold;
        fold.blobs().map(|b| b.digest.clone()).collect()
    }

    /// Store a file of `bytes` in chunks of `cut` bytes. No tag names the file.
    pub(crate) fn store_cut(
        a: &Artifacts,
        bytes: &[u8],
        cut: usize,
    ) -> (FileInfo, objects::ObjectRef) {
        let put = |c: &[u8]| Chunk {
            digest: a.store.put_blob(c).unwrap(),
            size: c.len() as u64,
        };
        let chunks: Vec<Chunk> = bytes.chunks(cut).map(put).collect();
        let info = FileInfo {
            size: bytes.len() as u64,
            sha256: crate::sha256_hex_raw(bytes),
        };
        let mut built = vec![objects::empty_config()];
        built.extend(objects::file(&chunks, &info).unwrap());
        let _shared = a.store.lock_shared().unwrap();
        let mut held = a.reserve(a.needed(&built), false).unwrap();
        a.put_objects(&built, &mut held).unwrap();
        (info, objects::file_ref(&built).unwrap())
    }

    /// Whether the store holds all the chunks of the file object `file`, and whether it holds a
    /// complete fold of it. Checks that each form gives the file's exact bytes.
    fn forms(a: &Artifacts, file: &str) -> (bool, bool) {
        let stored = a.store.stored_file(digest_hex(file).unwrap()).unwrap();
        let Ok(stored) = stored else {
            return (false, false);
        };
        let same = |bytes: Option<Vec<u8>>| {
            if let Some(b) = &bytes {
                assert_eq!(crate::sha256_hex_raw(b), stored.info.sha256, "wrong bytes");
            }
            bytes.is_some()
        };
        let joined = |chunks: &[Chunk]| -> Option<Vec<u8>> {
            let all: Option<Vec<_>> = chunks.iter().map(|c| blob(a, &c.digest)).collect();
            Some(all?.concat())
        };
        let refolded = || -> Option<Vec<u8>> {
            let named = std::fs::read_to_string(tag(a, file)).ok()?;
            let old = a.store.stored_fold(digest_hex(&named)?).unwrap().ok()?;
            // A fold of another file, or of other chunks, does not count.
            if old.fold.file != file
                || (old.fold.check_against(&stored.info, &stored.chunks)).is_err()
            {
                return None;
            }
            let mut out = Vec::new();
            for s in &old.fold.spans {
                match s {
                    Span::Raw { chunks, skip, len } => {
                        let held = joined(chunks)?;
                        out.extend(&held[*skip as usize..(skip + len) as usize]);
                    }
                    Span::Folded { recipe, leaves, .. } => {
                        let recipe = blob(a, &recipe.digest)?;
                        let (lengths, recipe) = fold::parse_recipe(&recipe, leaves).unwrap();
                        assert_eq!(recipe, RECIPE);
                        let held = joined(leaves)?;
                        let mut held = &held[..];
                        for l in lengths {
                            let (leaf, rest) = held.split_at_checked(l as usize)?;
                            out.extend(&leaf[1..]);
                            held = rest;
                        }
                    }
                }
            }
            Some(out)
        };
        (same(joined(&stored.chunks)), same(refolded()))
    }

    const BYTES: &[u8] = b"a file of a few chunks, four bytes each, folded whole";

    in_both_layouts! {
    /// Every blob and object of a fold is synced before the fold's tag is written. Every chunk of
    /// the file is synced before the tag is removed. Each change of the tag is synced before the
    /// call returns.
    fn a_fold_changes_durably() {
        let a = open("fold-durable");
        let (_, file) = store_file(&a, BYTES).unwrap();
        let mut change = a.change_fold(&file).unwrap().unwrap();
        log::start();
        let span = span_of(&mut change, BYTES);
        let digest = change.publish(vec![span], &|| true).unwrap().unwrap();
        let events = log::take();
        assert_eq!(forms(&a, &file), (true, true));
        let at = |e: &Event| events.iter().position(|x| x == e);
        let tag = tag(&a, &file);
        let named = at(&Event::Renamed(tag.clone())).unwrap();
        let stored = a.store.stored_fold(digest_hex(&digest).unwrap()).unwrap();
        let stored = stored.ok().unwrap();
        let blobs = hexes(stored.fold.blobs()).map(str::to_string);
        for hex in blobs.chain(stored.objects) {
            let path = durable::shown(&a.store.find_blob(&hex).unwrap().0);
            let synced = at(&Event::Synced(path.clone())).unwrap();
            let dir = path.parent().unwrap().to_path_buf();
            let entry = events[synced..named].contains(&Event::SyncedDir(dir));
            assert!(synced < named && entry, "{path:?}");
        }
        assert_eq!((Durability { events }).lost(), Vec::<PathBuf>::new());

        log::start();
        assert_eq!(change.remove(&|| true).unwrap(), Ok(true));
        let events = log::take();
        assert_eq!(forms(&a, &file), (true, false));
        let at = |e: &Event| events.iter().position(|x| x == e);
        let gone = at(&Event::Removed(tag.clone())).unwrap();
        for hex in hexes(change.chunks()) {
            let path = durable::shown(&a.store.find_blob(hex).unwrap().0);
            assert!(at(&Event::Synced(path)).unwrap() < gone);
        }
        let dir = Event::SyncedDir(tag.parent().unwrap().to_path_buf());
        assert_eq!(events[gone + 1..], [dir]);
    }
    }

    /// A change that is refused leaves the current fold in place.
    #[test]
    fn a_refused_change_leaves_the_fold_as_it_was() {
        let a = open("fold-refused");
        let (_, file) = store_file(&a, BYTES).unwrap();
        let absent = format!("sha256:{}", "0".repeat(64));
        assert!(a.change_fold(&absent).unwrap().is_none());
        let old = fold(&a, &file, BYTES);
        let current = || std::fs::read_to_string(tag(&a, &file)).unwrap();

        let mut change = a.change_fold(&file).unwrap().unwrap();
        let half = BYTES.len() / 8 * 4;
        let chunks = change.chunks()[..half / 4].to_vec();
        let raw = Span::Raw {
            chunks,
            skip: 0,
            len: half as u64,
        };
        let rest = span_of(&mut change, &BYTES[half..]);
        let spans = || vec![raw.clone(), rest.clone()];

        let gc = a.store.flock_at(GC_LOCK, libc::LOCK_EX).unwrap();
        assert_eq!(
            change.publish(spans(), &|| false).unwrap(),
            Err(FoldRefused::Busy)
        );
        assert_eq!(change.remove(&|| false).unwrap(), Err(FoldRefused::Busy));
        drop(gc);
        assert!(a.stop_writes(Duration::from_secs(1)));
        let handing_over = Err(FoldRefused::HandingOver);
        assert_eq!(change.publish(spans(), &|| true).unwrap(), handing_over);
        assert_eq!(
            change.remove(&|| true).unwrap(),
            Err(FoldRefused::HandingOver)
        );
        assert_eq!(change.put(b"more").unwrap(), Err(FoldRefused::HandingOver));
        a.resume_writes();

        // Spans short of the file, for another engine, or with a blob that is missing or of
        // another length.
        assert!(change.publish(vec![rest.clone()], &|| true).is_err());
        let Span::Folded { output, recipe, .. } = rest.clone() else {
            unreachable!()
        };
        let other = |engine: Engine, leaves: Vec<Chunk>| {
            let (recipe, output) = (recipe.clone(), output.clone());
            let folded = Span::Folded {
                recipe,
                engine,
                leaves,
                output,
            };
            vec![raw.clone(), folded]
        };
        let newer = Engine {
            version: u32::MAX,
            ..Engine::current()
        };
        assert!(change.publish(other(newer, vec![]), &|| true).is_err());
        let leaf = Chunk {
            digest: absent.clone(),
            size: 1,
        };
        let refused = change.publish(other(Engine::current(), vec![leaf]), &|| true);
        assert_eq!(refused.unwrap(), Err(FoldRefused::Missing(absent)));
        let short = Chunk {
            size: recipe.size - 1,
            ..recipe.clone()
        };
        let refused = change.publish(other(Engine::current(), vec![short]), &|| true);
        assert_eq!(
            refused.unwrap(),
            Err(FoldRefused::Missing(recipe.digest.clone()))
        );
        // A recipe blob whose leaf lengths do not match the span's leaves, then a blob that is not
        // a recipe blob.
        let Span::Folded { leaves, .. } = rest.clone() else {
            unreachable!()
        };
        let fewer = other(Engine::current(), leaves[1..].to_vec());
        assert!(change.publish(fewer, &|| true).is_err());
        let none = Span::Folded {
            recipe: change.put(RECIPE).unwrap().unwrap(),
            engine: Engine::current(),
            leaves,
            output: output.clone(),
        };
        let none = vec![raw.clone(), none];
        assert!(change.publish(none, &|| true).is_err());
        assert_eq!(current(), old);

        // Another valid fold of the file does not replace the current fold either. The current tag
        // is synced again.
        log::start();
        assert_eq!(
            change.publish(spans(), &|| true).unwrap(),
            Err(FoldRefused::Folded)
        );
        let tag = tag(&a, &file);
        let synced = [
            Event::Synced(tag.clone()),
            Event::SyncedDir(tag.parent().unwrap().to_path_buf()),
        ];
        assert!(log::take().ends_with(&synced));
        assert_eq!(current(), old);
        assert_eq!(change.remove(&|| true).unwrap(), Ok(true));
        let new = change.publish(spans(), &|| true).unwrap().unwrap();
        assert_ne!(new, old);
        assert_eq!(current(), new);
        assert_eq!(forms(&a, &file), (true, true));

        assert_eq!(change.remove(&|| true).unwrap(), Ok(true));
        a.revoke(&crate::sha256_hex_raw(BYTES), "test")
            .unwrap()
            .unwrap();
        assert_eq!(
            change.publish(spans(), &|| true).unwrap(),
            Err(FoldRefused::Revoked)
        );
        assert!(!tag.exists());
    }

    /// A tag that holds no digest is not mistaken for a missing tag, and `publish` does not
    /// overwrite it. If the tag's file cannot be read, no change starts.
    #[test]
    fn a_tag_that_cannot_be_read_is_not_replaced() {
        let a = open("fold-unread-tag");
        let (_, file) = store_file(&a, BYTES).unwrap();
        let mut change = a.change_fold(&file).unwrap().unwrap();
        let span = span_of(&mut change, BYTES);
        let tag = tag(&a, &file);
        std::fs::create_dir_all(tag.parent().unwrap()).unwrap();
        std::fs::write(&tag, [0xff]).unwrap();
        assert!(change.publish(vec![span.clone()], &|| true).is_err());
        assert_eq!(std::fs::read(&tag).unwrap(), [0xff]);

        // The fold can be removed, then published again.
        let mut change = a.change_fold(&file).unwrap().unwrap();
        assert_eq!(change.remove(&|| true).unwrap(), Ok(true));
        assert!(change.publish(vec![span], &|| true).unwrap().is_ok());

        // If the tag cannot be read at all, no change starts: the fold it names could not be
        // protected.
        std::fs::remove_file(&tag).unwrap();
        std::fs::create_dir(&tag).unwrap();
        assert!(a.change_fold(&file).is_err());
    }

    /// While others hold the locks, a change keeps what it has prepared and waits, for as long as
    /// its caller agrees to. A hand-over ends the wait.
    #[test]
    fn a_change_waits_for_the_locks() {
        let a = open("fold-waits");
        let (_, file) = store_file(&a, BYTES).unwrap();
        let mut change = a.change_fold(&file).unwrap().unwrap();
        let span = span_of(&mut change, BYTES);
        let gc = || a.store.flock_at(GC_LOCK, libc::LOCK_EX).unwrap();
        let taken = std::cell::Cell::new(None);
        let asked = std::cell::Cell::new(0);
        let enough = std::cell::Cell::new(3);
        let patient = || {
            asked.set(asked.get() + 1);
            if asked.get() == enough.get() {
                drop(taken.take());
            }
            true
        };
        taken.set(Some(gc()));
        // `publish` and `remove` ask `patient` once for each blob before they wait for the locks.
        let blobs: HashSet<&Chunk> = span.blobs().collect();
        enough.set(blobs.len() + 3);
        let made = change.publish(vec![span.clone()], &patient).unwrap();
        assert!(made.is_ok());
        assert_eq!(asked.replace(0), enough.get());
        taken.set(Some(gc()));
        let chunks: HashSet<&Chunk> = change.chunks().iter().collect();
        enough.set(chunks.len() + 3);
        assert_eq!(change.remove(&patient).unwrap(), Ok(true));
        assert_eq!(asked.get(), enough.get());

        let gc = gc();
        let patient = || {
            asked.set(asked.get() + 1);
            if asked.get() > blobs.len() {
                assert!(a.stop_writes(Duration::ZERO));
            }
            true
        };
        asked.set(0);
        let refused = change.publish(vec![span.clone()], &patient).unwrap();
        assert_eq!(refused, Err(FoldRefused::HandingOver));
        assert_eq!(asked.get(), blobs.len() + 1);
        drop(gc);
    }

    /// Space reserved for a whole change is not available to others. What the change did not use is
    /// given back when the change is dropped. If the store has no room for the whole change, the
    /// reservation is refused and nothing is stored.
    #[test]
    fn a_change_reserves_all_it_stores() {
        let a = open("fold-reserves");
        let (_, file) = store_file(&a, BYTES).unwrap();
        let mut change = a.change_fold(&file).unwrap().unwrap();
        let usage = || {
            let u = a.usage();
            (u.used, u.reserved)
        };
        let used = usage().0;
        assert_eq!(change.reserve(a.cap).unwrap(), Err(FoldRefused::Full));
        assert_eq!(usage(), (used, 0));
        change.reserve(a.cap - used).unwrap().unwrap();
        assert!(a.reserve(1, false).is_err());
        let span = span_of(&mut change, BYTES);
        assert!(change.publish(vec![span], &|| true).unwrap().is_ok());
        let (after, reserved) = usage();
        assert!(after > used);
        assert_eq!(after + reserved, a.cap);
        drop(change);
        assert_eq!(usage(), (after, 0));
    }

    /// A file of [`MAX_SUMS`] bytes may be a checksum file, so it gets no fold. A file that is one
    /// byte larger can get a fold.
    #[test]
    fn a_small_file_keeps_its_chunks() {
        FOLD_SMALL.set(false);
        let a = open("fold-small");
        for (size, folds) in [(MAX_SUMS, false), (MAX_SUMS + 1, true)] {
            let (_, file) = store_cut(&a, &vec![7; size as usize], size as usize);
            let file = file.digest;
            let mut change = a.change_fold(&file).unwrap().unwrap();
            let raw = Span::Raw {
                chunks: change.chunks().to_vec(),
                skip: 0,
                len: size,
            };
            let made = change.publish(vec![raw], &|| true).unwrap();
            assert_eq!(made.is_ok(), folds);
            assert!(folds || made == Err(FoldRefused::Small));
            assert_eq!(tag(&a, &file).exists(), folds);
        }
    }

    /// The fold is removed only once every chunk of the file is stored again and undamaged.
    #[test]
    fn a_fold_goes_only_once_the_chunks_are_back() {
        let a = open("fold-remove");
        let (_, file) = store_file(&a, BYTES).unwrap();
        fold(&a, &file, BYTES);
        let mut change = a.change_fold(&file).unwrap().unwrap();
        let chunk = change.chunks()[2].clone();
        let path = crate::path_of(
            a.store
                .find_blob(digest_hex(&chunk.digest).unwrap())
                .unwrap()
                .0,
        );
        let bytes = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            change.remove(&|| true).unwrap(),
            Err(FoldRefused::Missing(chunk.digest.clone()))
        );
        std::fs::write(&path, b"else").unwrap();
        assert!(change.remove(&|| true).is_err());
        assert!(tag(&a, &file).exists());
        std::fs::remove_file(&path).unwrap();
        assert_eq!(change.put(&bytes).unwrap().unwrap(), chunk);
        assert_eq!(change.remove(&|| true).unwrap(), Ok(true));
        assert!(!tag(&a, &file).exists());
        assert_eq!(forms(&a, &file), (true, false));
        assert_eq!(change.remove(&|| true).unwrap(), Ok(false));
    }

    /// A change protects the fold that the file had when the change started, even if another change
    /// removes it. Once the first change is dropped, a gc frees that fold.
    #[test]
    fn a_change_keeps_the_fold_it_started_with() {
        let a = open("fold-leased-old");
        let (_, file) = store_file(&a, BYTES).unwrap();
        let fold = fold(&a, &file, BYTES);
        let blobs = blobs_of(&a, &fold);
        let kept = || blobs.iter().filter(|b| has(&a, b)).count();
        let gc = || {
            age(a.root(), 60 * DAY);
            a.gc(7 * DAY, Duration::ZERO, false).unwrap();
        };
        let first = a.change_fold(&file).unwrap().unwrap();
        let mut second = a.change_fold(&file).unwrap().unwrap();
        assert_eq!(second.remove(&|| true).unwrap(), Ok(true));
        drop(second);
        gc();
        assert_eq!(kept(), blobs.len());
        drop(first);
        gc();
        assert_eq!(kept(), 0);
    }

    /// In a store over its cap, a change is refused if it has a blob to store. A change that was
    /// already made can still be made again, which makes it durable.
    #[test]
    fn a_full_store_takes_a_repeated_change() {
        let mut a = open("fold-full");
        let (_, file) = store_file(&a, BYTES).unwrap();
        fold(&a, &file, BYTES);
        a.cap = 1;
        let mut change = a.change_fold(&file).unwrap().unwrap();
        let span = span_of(&mut change, BYTES);
        assert_eq!(change.put(b"another").unwrap(), Err(FoldRefused::Full));
        let again = change.publish(vec![span.clone()], &|| true).unwrap();
        assert_eq!(again, Err(FoldRefused::Folded));
        assert_eq!(change.remove(&|| true).unwrap(), Ok(true));
        assert!(change.publish(vec![span], &|| true).unwrap().is_ok());
    }

    /// What `publish` reserves for itself is given back when it returns.
    #[test]
    fn a_refused_publish_gives_its_space_back() {
        let a = open("fold-refused-space");
        let (_, file) = store_file(&a, BYTES).unwrap();
        let mut change = a.change_fold(&file).unwrap().unwrap();
        let span = span_of(&mut change, BYTES);
        let blobs = span.blobs().collect::<HashSet<_>>().len();
        let gc = a.store.flock_at(GC_LOCK, libc::LOCK_EX).unwrap();
        let asked = std::cell::Cell::new(0);
        let patient = || {
            asked.set(asked.get() + 1);
            asked.get() <= blobs
        };
        let refused = change.publish(vec![span.clone()], &patient).unwrap();
        assert_eq!(refused, Err(FoldRefused::Busy));
        drop(gc);
        assert_eq!(a.usage().reserved, 0);
        assert!(change.held.is_none());
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Change {
        Fold,
        Unfold,
    }

    #[test]
    fn a_crash_while_folding_leaves_the_file_whole() {
        crash_everywhere(Change::Fold);
    }

    #[test]
    fn a_crash_while_unfolding_leaves_the_file_whole() {
        crash_everywhere(Change::Unfold);
    }

    /// Make `change` on the file object `file`, whose content is [`BYTES`].
    fn make(change: Change, a: &Artifacts, file: &str) -> Result<()> {
        let mut c = a.change_fold(file)?.context("the file is not stored")?;
        if change == Change::Unfold {
            for chunk in BYTES.chunks(4) {
                c.put(chunk)?.expect("room");
            }
            c.remove(&|| true)?.expect("removed");
            return Ok(());
        }
        let span = try_span_of(&mut c, BYTES)?;
        match c.publish(vec![span], &|| true)? {
            Ok(_) | Err(FoldRefused::Folded) => Ok(()),
            Err(r) => bail!("{r:?}"),
        }
    }

    /// Stop a change after each of its writes and syncs. The file stays whole in at least one
    /// form, and the error says [`NotDurable`] exactly if the tag changed. Making the change again
    /// succeeds and syncs the tag, or the removal of the tag.
    fn crash_everywhere(change: Change) {
        let base = crate::testtmp::root().join(format!("artifact-folds-crash-{change:?}"));
        // Each run has a store of its own.
        let fresh = |run: &str| {
            let d = base.join(run);
            let _ = std::fs::remove_dir_all(&d);
            Store::new(d.join("image")).unwrap();
            let a = open_at(&d);
            let (_, file) = store_file(&a, BYTES).unwrap();
            if change == Change::Unfold {
                fold(&a, &file, BYTES);
                drop_chunks(&a, &file);
            }
            (a, file)
        };
        let (a, file) = fresh("count");
        log::start();
        make(change, &a, &file).unwrap();
        let points = log::take().len();
        assert!(points > 10, "{points}");
        drop(a);
        for n in 1..=points {
            let case = format!("{change:?} {n}/{points}");
            let (a, file) = fresh(&n.to_string());
            let tag = tag(&a, &file);
            let before = tag.exists();
            log::start();
            log::crash_after(n);
            let e = make(change, &a, &file).unwrap_err();
            assert!(format!("{e:#}").contains(log::CRASHED), "{case}: {e:#}");
            let changed = tag.exists() != before;
            assert_eq!(e.is::<NotDurable>(), changed, "{case}: {e:#}");
            log::take();
            let (chunks, folded) = forms(&a, &file);
            assert!(chunks || folded, "{case}");

            log::start();
            make(change, &a, &file).unwrap();
            let events = log::take();
            let folds = change == Change::Fold;
            assert_eq!(tag.exists(), folds, "{case}");
            assert_eq!(forms(&a, &file), (true, folds), "{case}");
            let dir = Event::SyncedDir(tag.parent().unwrap().to_path_buf());
            let last = |e: &Event| events.iter().rposition(|x| x == e);
            let changed = [Event::Renamed(tag.clone()), Event::Removed(tag.clone())];
            assert!(last(&dir) > changed.iter().filter_map(last).max(), "{case}");
            assert!(
                !folds || events.contains(&Event::Synced(tag.clone())),
                "{case}"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A gc removes the empty directories that a removed tag leaves. Making the removal again then
    /// syncs the directory above them, so that a power cut does not bring the tag back.
    #[test]
    fn a_repeated_removal_is_durable_without_the_tag_s_directory() {
        let a = open("fold-removed-twice");
        let (_, file) = store_file(&a, BYTES).unwrap();
        fold(&a, &file, BYTES);
        let mut change = a.change_fold(&file).unwrap().unwrap();
        assert_eq!(change.remove(&|| true).unwrap(), Ok(true));
        let tag = tag(&a, &file);
        let tags = tag.parent().unwrap();
        let repository = tags.parent().unwrap();
        std::fs::remove_dir(tags).unwrap();
        std::fs::remove_dir(repository).unwrap();
        log::start();
        assert_eq!(change.remove(&|| true).unwrap(), Ok(false));
        let folds = repository.parent().unwrap().to_path_buf();
        assert_eq!(log::take().last(), Some(&Event::SyncedDir(folds)));
    }

    in_both_layouts! {
    /// While a change is under way, a gc with no grace period keeps the file and every blob stored
    /// for the change. Once the change is dropped, the gc keeps only what a tag names.
    fn a_gc_keeps_what_a_change_under_way_stored() {
        let a = open("fold-leased");
        let (_, file) = store_file(&a, BYTES).unwrap();
        let mut change = a.change_fold(&file).unwrap().unwrap();
        let span = span_of(&mut change, BYTES);
        let gc = || {
            age(a.root(), 60 * DAY);
            a.gc(7 * DAY, Duration::ZERO, false).unwrap()
        };
        assert_eq!(gc().blobs_dropped, 0);
        let fold = change.publish(vec![span.clone()], &|| true).unwrap().unwrap();
        assert_eq!(gc().blobs_dropped, 0);
        assert!(forms(&a, &file).0 && has(&a, &fold));
        assert!(span.blobs().all(|b| has(&a, &b.digest)));
        drop(change);
        gc();
        assert!(!has(&a, &file), "nothing names the file");
        assert!(!tag(&a, &file).exists());

        let (_, file) = store_file(&a, BYTES).unwrap();
        let mut change = a.change_fold(&file).unwrap().unwrap();
        let recipe = change.put(b"never published").unwrap().unwrap();
        drop(change);
        gc();
        assert!(!has(&a, &recipe.digest) && !has(&a, &file));
    }
    }

    /// Replace the content of the directory `top` with `entries`, and keep no history. `entries`
    /// gets the set that holds the provenance of the entry `f`.
    pub(crate) fn name(a: &Artifacts, top: &str, entries: impl FnOnce(&ObjectRef) -> Vec<Entry>) {
        let dir = publish(top);
        let txn = a.begin(&dir).unwrap();
        let set = set(&txn, &["f"]);
        drop(txn);
        let entries = entries(&set);
        let txn = a.begin(&dir).unwrap();
        let tree = txn.put_tree(&objects::tree(entries).unwrap()).unwrap();
        txn.commit(&tree, Retention::Keep, None, false, vk_peer::now_secs())
            .unwrap();
    }

    /// Publish a file of `bytes` as the only entry of the directory `top`. Returns the digest of
    /// the file object.
    fn published(a: &Artifacts, top: &str, bytes: &[u8]) -> String {
        published_as(a, top, bytes, 4)
    }

    /// Like [`published`], with the file stored in chunks of `cut` bytes.
    pub(crate) fn published_as(a: &Artifacts, top: &str, bytes: &[u8], cut: usize) -> String {
        let (info, file) = store_cut(a, bytes, cut);
        name(a, top, |set| vec![entry("f", info, &file.digest, set)]);
        file.digest
    }

    /// Every blob that the fold tagged for `file` needs, including the fold's own objects.
    pub(crate) fn blobs_of_fold(a: &Artifacts, file: &str) -> Vec<String> {
        let named = std::fs::read_to_string(tag(a, file)).unwrap();
        let stored = a.store.stored_fold(digest_hex(&named).unwrap()).unwrap();
        let objects = stored.unwrap().objects;
        let objects = objects.iter().map(|h| format!("sha256:{h}"));
        blobs_of(a, &named).into_iter().chain(objects).collect()
    }

    /// The digests of the chunks of the file object `file`, in order.
    pub(crate) fn chunks_of(a: &Artifacts, file: &str) -> Vec<String> {
        let stored = a.store.stored_file(digest_hex(file).unwrap()).unwrap();
        stored
            .ok()
            .unwrap()
            .chunks
            .into_iter()
            .map(|c| c.digest)
            .collect()
    }

    /// Delete the chunks of the file object `file`, except those that its fold needs. The file must
    /// have a fold, which is then its only complete form.
    pub(crate) fn drop_chunks(a: &Artifacts, file: &str) {
        let needed = blobs_of_fold(a, file);
        for chunk in chunks_of(a, file) {
            if !needed.contains(&chunk)
                && let Some((blob, _)) = a.store.find_blob(digest_hex(&chunk).unwrap())
            {
                std::fs::remove_file(crate::path_of(blob)).unwrap();
            }
        }
    }

    in_both_layouts! {
    /// A file whose chunks are not stored can be published, as long as its fold is complete.
    /// Otherwise the commit is refused, and the error names the first missing chunk so that the
    /// caller can store that chunk again.
    fn a_commit_takes_a_folded_file() {
        let a = Arc::new(open("fold-commit"));
        let (info, file) = store_file(&a, BYTES).unwrap();
        let good = fold(&a, &file, BYTES);
        let commit = |top: &str| {
            let txn = a.begin(&publish(top)).unwrap();
            let entry = entry("f", info.clone(), &file, &set(&txn, &["f"]));
            let tree = txn.put_tree(&objects::tree(vec![entry]).unwrap()).unwrap();
            txn.commit(&tree, Retention::Keep, None, false, vk_peer::now_secs())
        };
        let refused = || MissingObject::of(&commit("refused").unwrap_err()).map(|m| m.0.clone());
        let chunks = chunks_of(&a, &file);
        drop_chunks(&a, &file);
        assert_eq!(forms(&a, &file), (false, true));
        commit("folded").unwrap();
        // This commit is the only one that names the file. A gc then keeps the fold.
        gc(&a);
        assert_eq!(forms(&a, &file), (false, true));

        // Each of these tags names something that cannot replace the chunks.
        let stored = a.store.stored_fold(digest_hex(&good).unwrap()).unwrap();
        let changed = |change: &dyn Fn(&mut Fold)| {
            let mut fold = stored.as_ref().unwrap().fold.clone();
            change(&mut fold);
            let built = fold.build().unwrap();
            for o in &built {
                a.store.put_blob(&o.bytes).unwrap();
            }
            built.last().unwrap().digest.clone()
        };
        let (_, other) = store_file(&a, b"another file, folded as well").unwrap();
        let other = fold(&a, &other, b"another file, folded as well");
        let unusable = [
            ("another file's fold", other),
            ("the fold is missing", format!("sha256:{}", "0".repeat(64))),
            ("no digest", "none".to_string()),
            (
                "another engine",
                changed(&|fold| {
                    let Span::Folded { engine, .. } = &mut fold.spans[0] else {
                        unreachable!()
                    };
                    engine.version += 1;
                }),
            ),
            (
                "another file size",
                changed(&|fold| {
                    let Span::Folded { output, .. } = &mut fold.spans[0] else {
                        unreachable!()
                    };
                    fold.info.size += 1;
                    output.size += 1;
                }),
            ),
        ];
        // The first chunk is stored, so the first missing chunk is the second one.
        a.store.put_blob(&BYTES[..4]).unwrap();
        let tag = tag(&a, &file);
        for (why, named) in unusable {
            std::fs::write(&tag, named).unwrap();
            assert_eq!(refused().as_ref(), Some(&chunks[1]), "{why}");
        }
        std::fs::write(&tag, &good).unwrap();
        for (why, blob) in [("a leaf", &blobs_of(&a, &good)[2]), ("the fold", &good)] {
            let path = a.store.find_blob(digest_hex(blob).unwrap()).unwrap().0;
            let path = crate::path_of(path);
            let bytes = std::fs::read(&path).unwrap();
            std::fs::remove_file(&path).unwrap();
            assert_eq!(refused().as_ref(), Some(&chunks[1]), "{why} missing");
            if blob == &good {
                std::fs::write(&path, &bytes[1..]).unwrap();
                assert_eq!(refused().as_ref(), Some(&chunks[1]), "{why} damaged");
            }
            std::fs::write(&path, bytes).unwrap();
        }
        std::fs::remove_file(&tag).unwrap();
        assert_eq!(refused().as_ref(), Some(&chunks[1]));

        // The file is unfolded after the commit finds a chunk missing, but before the commit looks
        // for the fold. The chunks are stored again by then, so the commit succeeds.
        std::fs::write(&tag, &good).unwrap();
        let unfolded = Arc::clone(&a);
        BEFORE_FOLD.set(Some(Box::new(move || {
            for c in BYTES.chunks(4) {
                unfolded.store.put_blob(c).unwrap();
            }
            std::fs::remove_file(tag).unwrap();
        })));
        commit("meanwhile").unwrap();
        assert_eq!(forms(&a, &file), (true, false));
    }
    }

    /// Like [`published`], with the file stored in one chunk.
    fn published_whole(a: &Artifacts, top: &str, bytes: &[u8]) -> String {
        published_as(a, top, bytes, bytes.len())
    }

    fn unpublish(a: &Artifacts, top: &str) {
        let Directory::Publish { root, .. } = publish(top) else {
            unreachable!()
        };
        std::fs::remove_dir_all(a.root().join("repos/publish").join(root).join(top)).unwrap();
    }

    /// Run a gc with no grace period, after making everything in the store 60 days old. The gc
    /// calls `between` before each of its exclusive spells.
    fn pass(a: &Artifacts, dry_run: bool, between: &dyn Fn(Phase)) -> GcReport {
        age(a.root(), 60 * DAY);
        let policy = GcPolicy::new(7 * DAY, Duration::ZERO, dry_run);
        match a.store.gc_between(&policy, between).unwrap() {
            GcOutcome::Done(report) => report,
            GcOutcome::Busy => panic!("the lock was free"),
        }
    }

    pub(crate) fn gc(a: &Artifacts) -> GcReport {
        pass(a, false, &|_| {})
    }

    /// Whether every chunk of `file` is stored and undamaged.
    fn chunks_whole(a: &Artifacts, file: &str) -> bool {
        let chunks = chunks_of(a, file);
        chunks
            .iter()
            .all(|c| blob(a, c).is_some_and(|b| digest(&b) == *c))
    }

    in_both_layouts! {
    /// A gc frees the chunks of a file that has a fold, and the next gcs keep the fold. Once
    /// nothing names the file, one gc removes the tag of the fold, and the next gc frees the blobs
    /// of the fold.
    fn a_gc_frees_the_chunks_a_fold_stands_in_for() {
        let a = open("fold-gc");
        let folded = published(&a, "folded", BYTES);
        let other = published(&a, "other", b"another file, left as it is");
        gc(&a);
        fold(&a, &folded, BYTES);
        let chunks = chunks_of(&a, &folded);
        let report = gc(&a);
        assert_eq!((report.blobs_dropped, report.folds_dropped), (chunks.len(), 0));
        assert!(!chunks.iter().any(|c| has(&a, c)));
        for _ in 0..2 {
            assert_eq!(forms(&a, &folded), (false, true));
            assert_eq!(forms(&a, &other), (true, false));
            assert_eq!(gc(&a).blobs_dropped, 0);
        }

        // Once the file is unfolded, a gc keeps its chunks and frees the blobs of the fold.
        let mut change = a.change_fold(&folded).unwrap().unwrap();
        for c in BYTES.chunks(4) {
            change.put(c).unwrap().unwrap();
        }
        assert_eq!(change.remove(&|| true).unwrap(), Ok(true));
        drop(change);
        gc(&a);
        assert_eq!(forms(&a, &folded), (true, false));
        assert_eq!(gc(&a).blobs_dropped, 0);

        fold(&a, &folded, BYTES);
        gc(&a);
        let blobs = blobs_of_fold(&a, &folded);
        unpublish(&a, "folded");
        let tag_path = tag(&a, &folded);
        log::start();
        let report = gc(&a);
        assert_eq!((report.tags_dropped, report.folds_dropped), (0, 1));
        let events = log::take();
        let gone = events.iter().position(|e| *e == Event::Removed(tag_path.clone()));
        let tags = Event::SyncedDir(tag_path.parent().unwrap().to_path_buf());
        assert!(events[gone.unwrap()..].contains(&tags), "the removal of the tag is not synced");
        assert!(!tag(&a, &folded).exists() && !has(&a, &folded));
        assert!(blobs.iter().all(|b| has(&a, b)), "this gc must keep the blobs");
        assert!(gc(&a).blobs_dropped > 0);
        let config = objects::empty_config().digest;
        assert!(!blobs.iter().any(|b| *b != config && has(&a, b)));
        assert_eq!(forms(&a, &other), (true, false));
    }
    }

    in_both_layouts! {
    /// A gc frees a chunk of a folded file only if nothing else needs this chunk. It keeps the
    /// chunks that a file without a fold also has, in a shared part or elsewhere, and the chunks
    /// that a raw span of a fold names.
    fn a_gc_keeps_the_chunks_a_folded_file_shares() {
        let a = open("fold-shared");
        // Each file has too many chunks for one object, so its chunks are listed in parts. Both
        // files have the same first part. The chunks repeat, but the first chunk is in no other
        // part.
        let bytes: Vec<u8> = (0u16..9000)
            .flat_map(|i| (i % 50 + i / 1000 * 50).to_le_bytes())
            .collect();
        let longer = [&bytes[..], b"longer"].concat();
        let store = |bytes: &[u8]| {
            let put = |c: &[u8]| Chunk {
                digest: a.store.put_blob(c).unwrap(),
                size: c.len() as u64,
            };
            let chunks: Vec<Chunk> = bytes.chunks(2).map(put).collect();
            let info = FileInfo {
                size: bytes.len() as u64,
                sha256: crate::sha256_hex_raw(bytes),
            };
            let built = objects::file(&chunks, &info).unwrap();
            assert!(built.len() > 2, "the file must have several parts");
            let _shared = a.store.lock_shared().unwrap();
            let mut held = a.reserve(a.needed(&built), false).unwrap();
            a.put_objects(&built, &mut held).unwrap();
            (info, built)
        };
        let ((info, folded), (longer_info, whole)) = (store(&bytes), store(&longer));
        assert_eq!(folded[0].digest, whole[0].digest, "the files must have the same first part");
        let parts = [&whole[0], &whole[1]].map(|p| objects::parse_part(&p.bytes).unwrap());
        assert!(!parts[1].contains(&parts[0][0]), "the first chunk is in no other part");
        let digest = |built: &[objects::Object]| built.last().unwrap().digest.clone();
        let (folded, whole) = (digest(&folded), digest(&whole));
        let small = b"\0\0\x01\0"; // one chunk of four bytes, which no other file has
        let mut raw = String::new();
        name(&a, "both", |set| {
            let small = file(&a, "small", small, set);
            raw = small.object.digest.clone();
            vec![entry("a", info, &folded, set), entry("b", longer_info, &whole, set), small]
        });
        gc(&a);
        fold(&a, &folded, &bytes);
        gc(&a);
        assert_eq!((forms(&a, &folded), forms(&a, &whole)), ((true, true), (true, false)));

        // Fold the other file too, with its first chunks in a raw span. A gc keeps these chunks and
        // frees the others.
        let mut change = a.change_fold(&whole).unwrap().unwrap();
        let kept = change.chunks()[..100].to_vec();
        let first = Span::Raw {
            chunks: kept.clone(),
            skip: 0,
            len: 199,
        };
        let rest = span_of(&mut change, &longer[199..]);
        change.publish(vec![first, rest], &|| true).unwrap().unwrap();
        drop(change);
        gc(&a);
        assert_eq!((forms(&a, &folded), forms(&a, &whole)), ((false, true), (false, true)));
        for c in chunks_of(&a, &whole) {
            assert_eq!(has(&a, &c), kept.iter().any(|k| k.digest == c));
        }
        assert_eq!(forms(&a, &raw), (true, false));
    }
    }

    in_both_layouts! {
    /// If a check of a fold fails, for whatever reason, gc keeps all the chunks of the file. If a
    /// blob of the fold is missing or damaged, gc also keeps the other blobs of the fold.
    fn a_fold_in_doubt_frees_no_chunk() {
        let a = open("fold-doubt");
        let whole = published(&a, "whole", BYTES);
        let other = published(&a, "other", b"another file, folded as well");
        fold(&a, &other, b"another file, folded as well");
        let good = fold(&a, &whole, BYTES);
        let blobs = blobs_of_fold(&a, &whole);
        let old = a.store.stored_fold(digest_hex(&good).unwrap()).unwrap();
        let old = old.ok().unwrap().fold;
        // Store the objects of `fold` without the checks that `publish` makes.
        let named = |fold: Fold| {
            let built = fold.build().unwrap();
            for o in &built {
                a.store.put_blob(&o.bytes).unwrap();
            }
            built.last().unwrap().digest.clone()
        };
        let engine = {
            let mut fold = old.clone();
            let Span::Folded { engine, .. } = &mut fold.spans[0] else {
                unreachable!()
            };
            engine.version += 1;
            named(fold)
        };
        let raw_from_elsewhere = {
            let plain = published(&a, "plain", b"never folded, this one");
            let chunks = a.change_fold(&plain).unwrap().unwrap().chunks()[..1].to_vec();
            let mut fold = old.clone();
            let Span::Folded { output, .. } = &mut fold.spans[0] else {
                unreachable!()
            };
            output.size -= 4;
            let raw = Span::Raw { chunks, skip: 0, len: 4 };
            fold.spans.insert(0, raw);
            named(fold)
        };
        let of_another = std::fs::read_to_string(tag(&a, &other)).unwrap();
        // Lease the blobs `digests`, so that a gc keeps them even if no tag names them.
        let hold = |digests: &[String]| {
            let shared = a.store.lock_shared().unwrap();
            let mut lease = a.store.lease(&shared).unwrap();
            lease.add(&shared, digests.iter().filter_map(|b| digest_hex(b))).unwrap();
            lease
        };
        let _made = hold(&[good.clone(), raw_from_elsewhere.clone()]);
        let changed = [&b"other bytes, as many"[..17], b"|", b""];
        assert_eq!(blob(&a, &blobs[2]).unwrap().len(), 17);
        let cases = [
            ("another engine", Some(engine), None),
            ("another file's chunks", Some(raw_from_elsewhere), None),
            ("another file's fold", Some(of_another), None),
            ("no fold object", Some(whole.clone()), None),
            ("nothing", Some(format!("sha256:{}", "0".repeat(64))), None),
            ("no digest", Some("none".into()), None),
            ("a recipe missing", None, Some((&blobs[0], None))),
            ("a leaf missing", None, Some((&blobs[2], None))),
            ("a leaf damaged", None, Some((&blobs[2], Some(changed[0])))),
            ("a leaf cut short", None, Some((&blobs[2], Some(changed[1])))),
            ("a leaf emptied", None, Some((&blobs[2], Some(changed[2])))),
        ];
        for (why, tagged, hurt) in cases {
            std::fs::write(tag(&a, &whole), tagged.as_ref().unwrap_or(&good)).unwrap();
            let aside = hurt.map(|(d, with)| {
                let path = a.store.find_blob(digest_hex(d).unwrap()).unwrap().0;
                let path = crate::path_of(path);
                let bytes = std::fs::read(&path).unwrap();
                match with {
                    Some(with) => std::fs::write(&path, with).unwrap(),
                    None => std::fs::remove_file(&path).unwrap(),
                }
                (path, bytes)
            });
            // If the tag does not name the good fold, a gc could free the blobs of this fold, so
            // lease them. The fold for another engine names the same blobs, so they need no lease.
            let unnamed = tagged.is_some() && why != "another engine";
            let _named = unnamed.then(|| hold(&blobs));
            // If the tag names a manifest that is not a fold, the tag is an ordinary tag, and gc
            // removes it because it is old.
            let ordinary = why == "no fold object";
            gc(&a);
            assert!(chunks_whole(&a, &whole), "{why}");
            assert_eq!(tag(&a, &whole).exists(), !ordinary, "{why}");
            if ordinary {
                std::fs::create_dir_all(tag(&a, &whole).parent().unwrap()).unwrap();
            }
            let gone = hurt.map(|(d, _)| d);
            assert!(blobs.iter().all(|b| has(&a, b) || Some(b) == gone), "{why}");
            if let Some((path, bytes)) = aside {
                std::fs::write(path, bytes).unwrap();
            }
        }
        // The fold's object is damaged. The gc keeps the chunks, and does not fail.
        std::fs::write(tag(&a, &whole), &good).unwrap();
        let path = crate::path_of(a.store.find_blob(digest_hex(&good).unwrap()).unwrap().0);
        let bytes = std::fs::read(&path).unwrap();
        std::fs::write(&path, &bytes[1..]).unwrap();
        gc(&a);
        assert!(chunks_whole(&a, &whole));
        // Replace the digest of a leaf with that of another leaf. The object still parses as a
        // fold, but does not match its own digest, so gc does not use the fold.
        let leaf = digest_hex(&blobs[1]).unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        let swapped = text.replacen(leaf, digest_hex(&blobs[2]).unwrap(), 1);
        std::fs::write(&path, swapped).unwrap();
        gc(&a);
        assert!(forms(&a, &whole).0);

        std::fs::write(&path, &bytes).unwrap();
        let mut change = a.change_fold(&whole).unwrap().unwrap();
        assert_eq!(change.remove(&|| true).unwrap(), Ok(true));
        drop(change);
        fold(&a, &whole, BYTES);
        gc(&a);
        assert_eq!(forms(&a, &whole), (false, true));
    }
    }

    in_both_layouts! {
    /// Files are published, uploaded or removed between the spells of a gc. Every file that
    /// something still names stays whole. Nobody can publish or remove a fold before the gc ends.
    fn a_pass_honours_what_changes_between_its_spells() {
        // A folded file that nothing names when the gc plans is published again, just before the
        // first spell of each phase in turn.
        for at in [Phase::Folds, Phase::Sweep, Phase::Last] {
            let a = open("fold-republished");
            let (_, file) = store_file(&a, BYTES).unwrap();
            fold(&a, &file, BYTES);
            // Upload a chunk that nothing names. The gc removes the chunk, then its marker, so
            // every phase has a spell.
            a.put_chunk(&staging(), &digest(b"stray"), b"stray").unwrap().unwrap();
            let done = std::cell::Cell::new(false);
            let again = std::cell::RefCell::new(String::new());
            let report = pass(&a, false, &|phase| {
                if phase == at && !done.replace(true) {
                    *again.borrow_mut() = published(&a, "again", BYTES);
                    // Make the blobs old again, so that gc does not keep them for being recent.
                    age(&a.root().join("blobs"), 60 * DAY);
                }
            });
            assert!(done.get(), "{at:?}");
            assert_eq!(*again.borrow(), file);
            let kept = at == Phase::Folds;
            assert_eq!(report.folds_dropped, usize::from(!kept), "{at:?}");
            assert_eq!(forms(&a, &file), (true, kept), "{at:?}");
            // This gc kept the chunks of the file. The next gc frees them if the file still has its
            // fold.
            gc(&a);
            assert_eq!(forms(&a, &file), (!kept, kept), "{at:?}");
        }

        // A directory names a folded file when the gc plans, and stops naming it while the gc runs.
        // This gc keeps the fold, and the next gc removes it. While the gc runs, the fold cannot be
        // changed, but a chunk of the file can be uploaded again.
        let a = open("fold-superseded");
        let file = published(&a, "dir", BYTES);
        fold(&a, &file, BYTES);
        let first = std::cell::Cell::new(true);
        let report = pass(&a, false, &|phase| {
            assert_ne!(phase, Phase::Folds, "this gc must remove no fold");
            let mut change = a.change_fold(&file).unwrap().unwrap();
            let span = span_of(&mut change, BYTES);
            // The returned closure is a `patient` that gives up once every blob is synced. The
            // change is then waiting for the gc to end.
            let after = |blobs: HashSet<&Chunk>| {
                let left = std::cell::Cell::new(blobs.len());
                move || left.replace(left.get().saturating_sub(1)) > 0
            };
            let patient = after(span.blobs().collect());
            let outcome = change.publish(vec![span.clone()], &patient);
            assert_eq!(outcome.unwrap(), Err(FoldRefused::Busy));
            if forms(&a, &file).0 {
                let patient = after(change.chunks().iter().collect());
                assert_eq!(change.remove(&patient).unwrap(), Err(FoldRefused::Busy));
            }
            drop(change);
            if first.replace(false) {
                published(&a, "dir", b"something else");
            }
            let chunk = &BYTES[..4];
            a.put_chunk(&staging(), &digest(chunk), chunk).unwrap().unwrap();
        });
        assert_eq!(report.folds_dropped, 0);
        assert_eq!(forms(&a, &file), (false, true));
        assert!(has(&a, &digest(&BYTES[..4])), "the chunk uploaded during the gc must stay");
        assert_eq!(gc(&a).folds_dropped, 1);
    }
    }

    fn staging() -> super::super::files::Staging {
        super::super::files::Staging {
            gitlab: "ab".repeat(16),
            project_id: 7,
            pipeline: 100,
        }
    }

    fn digest(raw: &[u8]) -> String {
        format!("sha256:{}", crate::sha256_hex_raw(raw))
    }

    /// When a file is unfolded, then folded in another way, gc frees only those blobs of the old
    /// fold that the new fold does not need.
    #[test]
    fn a_gc_frees_what_a_removed_fold_held() {
        let a = open("fold-removed");
        let file = published(&a, "dir", BYTES);
        fold(&a, &file, BYTES);
        gc(&a);
        let old = blobs_of_fold(&a, &file);
        let mut change = a.change_fold(&file).unwrap().unwrap();
        for chunk in BYTES.chunks(4) {
            change.put(chunk).unwrap().unwrap();
        }
        assert_eq!(change.remove(&|| true).unwrap(), Ok(true));
        let mut spans = vec![span_of(&mut change, &BYTES[..16])];
        spans.push(span_of(&mut change, &BYTES[16..]));
        let two = spans.clone();
        assert!(change.publish(spans, &|| true).unwrap().is_ok());
        assert_eq!(gc(&a).blobs_dropped, 0, "the change still leases them");
        drop(change);
        gc(&a);
        assert_eq!(forms(&a, &file), (false, true));
        let new = blobs_of_fold(&a, &file);
        for b in &old {
            assert_eq!(has(&a, b), new.contains(b));
        }
        assert!(two.iter().flat_map(Span::blobs).all(|b| has(&a, &b.digest)));
    }

    in_both_layouts! {
    /// The lease of a reader keeps the chunks of a folded file, and the blobs of a fold whose tag
    /// was removed. The first gc after the lease ends frees them.
    fn a_gc_keeps_what_readers_lease_of_either_form() {
        let a = open("fold-leases");
        let file = published(&a, "dir", BYTES);
        fold(&a, &file, BYTES);
        let (chunks, blobs) = (chunks_of(&a, &file), blobs_of_fold(&a, &file));
        let lease = |digests: &[String]| {
            let shared = a.store.lock_shared().unwrap();
            let mut lease = a.store.lease(&shared).unwrap();
            lease.add(&shared, digests.iter().filter_map(|d| digest_hex(d))).unwrap();
            lease
        };
        let reader = lease(&chunks);
        assert_eq!(gc(&a).blobs_leased, chunks.len());
        assert_eq!(forms(&a, &file), (true, true));
        // A reader that was killed leaves its lease file behind, but no longer holds a lock on it.
        let dead = a.root().join("leases/1-0-0");
        std::fs::write(&dead, chunks.iter().map(|c| format!("{}\n", &c[7..])).collect::<String>())
            .unwrap();
        drop(reader);
        gc(&a);
        assert_eq!(forms(&a, &file), (false, true));
        assert!(!dead.exists());

        let reader = lease(&blobs);
        unpublish(&a, "dir");
        assert_eq!(gc(&a).folds_dropped, 1);
        gc(&a);
        assert!(blobs.iter().all(|b| has(&a, b)));
        drop(reader);
        gc(&a);
        assert!(!has(&a, &blobs[0]));
    }
    }

    in_both_layouts! {
    /// A dry run reports what a real gc then does with a sound fold, with a fold whose file nothing
    /// names, and with a fold that lacks a blob.
    fn a_dry_run_tells_what_a_pass_does_to_folds() {
        let a = open("fold-dry");
        let folded = published(&a, "folded", BYTES);
        fold(&a, &folded, BYTES);
        let bytes = b"a file whose directory is gone";
        let orphan = published(&a, "orphan", bytes);
        fold(&a, &orphan, bytes);
        unpublish(&a, "orphan");
        let doubtful = published(&a, "doubtful", b"a file whose fold lacks a leaf");
        fold(&a, &doubtful, b"a file whose fold lacks a leaf");
        let leaf = &blobs_of_fold(&a, &doubtful)[1];
        let leaf = a.store.find_blob(digest_hex(leaf).unwrap()).unwrap().0;
        std::fs::remove_file(crate::path_of(leaf)).unwrap();
        let state = || {
            [&folded, &orphan, &doubtful].map(|f| (forms(&a, f), tag(&a, f).exists()))
        };
        let before = state();
        for expected in [1, 0] {
            let dry = pass(&a, true, &|_| {});
            let at = state();
            let real = gc(&a);
            assert_eq!(dry.folds_dropped, expected);
            let told = |r: &GcReport| {
                (r.tags_dropped, r.folds_dropped, r.blobs_dropped, r.bytes_freed)
            };
            assert_eq!(told(&dry), told(&real));
            if expected == 1 {
                assert_eq!(at, before, "a dry run changes nothing");
                assert!(dry.dropped(true).ends_with(", 1 fold(s)"));
            }
        }
        assert_eq!(
            state(),
            [((false, true), true), ((false, false), false), ((true, false), true)]
        );
    }
    }

    in_both_layouts! {
    /// A gc may stop before any of its spells. Each file that something names then still has all
    /// its chunks or a complete fold, and the next gcs finish the work.
    fn a_pass_cut_short_leaves_every_file_whole() {
        for cut in 0.. {
            let a = open("fold-cut");
            let folded = published(&a, "folded", BYTES);
            fold(&a, &folded, BYTES);
            let (_, orphan) = store_file(&a, b"named by nothing").unwrap();
            fold(&a, &orphan, b"named by nothing");
            age(a.root(), 60 * DAY);
            let spells = std::cell::Cell::new(0);
            let held = std::cell::RefCell::new(None);
            let policy = GcPolicy {
                wait: Wait::Try,
                ..GcPolicy::new(7 * DAY, Duration::ZERO, false)
            };
            let outcome = a.store.gc_between(&policy, &|_| {
                if spells.replace(spells.get() + 1) == cut {
                    *held.borrow_mut() = Some(a.store.lock_shared().unwrap());
                }
            });
            let whole = match outcome.unwrap() {
                GcOutcome::Busy => false,
                GcOutcome::Done(r) => !r.incomplete,
            };
            drop(held);
            assert!(forms(&a, &folded).1, "{cut}");
            assert!(!tag(&a, &orphan).exists() || forms(&a, &orphan).1, "{cut}");
            if whole {
                assert!(cut > BYTES.len() / 4, "{cut}");
                break;
            }
            gc(&a);
            gc(&a);
            assert_eq!(forms(&a, &folded), (false, true), "{cut}");
            assert!(!has(&a, &orphan) && !tag(&a, &orphan).exists(), "{cut}");
        }
    }
    }

    /// The hub's gc, `vk-registry gc --config` and `vk-registry gc --root` free the same blobs of
    /// an artifact store. If the store does not have the directory `dirlocks/`, which only an
    /// artifact store has, gc keeps both the chunks and the folds.
    #[test]
    fn every_gc_of_an_artifact_store_knows_folds() {
        type Gc = fn(&Artifacts);
        let ways: [(&str, Gc); 3] = [
            ("hub", |a| {
                a.gc(7 * DAY, Duration::ZERO, false).unwrap();
            }),
            ("config", |a| {
                let store = Store::open(a.root()).unwrap();
                let policy = (7 * DAY, Duration::ZERO, false);
                super::super::gc_store(&mut Vec::new(), "vk-registry", a.root(), store, policy)
                    .unwrap();
            }),
            ("root", |a| {
                let root = a.root().to_path_buf();
                crate::gc("vk-registry", root, 7 * DAY, Duration::ZERO, false).unwrap();
            }),
        ];
        for (way, gc) in ways {
            for marked in [false, true] {
                let a = open("fold-ways");
                let file = published(&a, "dir", BYTES);
                fold(&a, &file, BYTES);
                let (_, orphan) = store_file(&a, b"named by nothing").unwrap();
                fold(&a, &orphan, b"named by nothing");
                let locks = a.root().join(super::super::dirs::DIR_LOCKS);
                let aside = a.root().join("aside");
                if !marked {
                    std::fs::rename(&locks, &aside).unwrap();
                }
                age(a.root(), 60 * DAY);
                // The gc of the hub and `gc --config` first compact the directories, which creates
                // `dirlocks/` again. So only `Store::gc` can be tested without `dirlocks/`.
                if marked {
                    gc(&a);
                } else {
                    a.store.gc(7 * DAY, Duration::ZERO, false).unwrap();
                }
                assert_eq!(forms(&a, &file), (!marked, true), "{way}");
                assert_eq!(tag(&a, &orphan).exists(), !marked, "{way}");
            }
        }
    }

    /// A gc with a size limit refuses a store with folded files.
    #[test]
    fn a_size_limit_is_refused_with_folds() {
        let a = open("fold-cap");
        let file = published(&a, "dir", BYTES);
        let limited = || {
            let policy = GcPolicy {
                max_bytes: Some(0),
                ..GcPolicy::new(DAY, Duration::ZERO, false)
            };
            a.store.gc_with(&policy).map(drop)
        };
        limited().unwrap();
        fold(&a, &file, BYTES);
        let e = limited().unwrap_err();
        assert!(format!("{e:#}").contains("size limit"), "{e:#}");
        assert_eq!(forms(&a, &file), (true, true));
    }

    /// A pass reads the blobs of a fold only if the file still has a chunk to free, and then once.
    #[test]
    fn a_pass_reads_a_fold_once() {
        let a = open("fold-read-once");
        let file = published(&a, "dir", BYTES);
        fold(&a, &file, BYTES);
        let leaf = blobs_of_fold(&a, &file)[1].clone();
        let leaf = a.store.find_blob(digest_hex(&leaf).unwrap()).unwrap().0;
        let leaf = Event::Synced(crate::path_of(leaf));
        for reads in [1, 0] {
            age(a.root(), 60 * DAY);
            log::start();
            let policy = GcPolicy::new(DAY, Duration::ZERO, false);
            a.store.gc_plan(&policy, &mut GcReport::default()).unwrap();
            let read = log::take().iter().filter(|e| **e == leaf).count();
            assert_eq!(read, reads);
            gc(&a);
        }
    }

    /// A gc removes no fold that its policy leaves out, either because the gc is limited to another
    /// repository or because the policy protects the tag `current`.
    #[test]
    fn a_pass_drops_no_fold_out_of_its_scope() {
        let a = open("fold-scope");
        let (_, file) = store_file(&a, BYTES).unwrap();
        fold(&a, &file, BYTES);
        age(a.root(), 60 * DAY);
        let policy = GcPolicy {
            repository: Some("plain/idle".into()),
            ..GcPolicy::new(DAY, Duration::ZERO, false)
        };
        a.store.gc_with(&policy).unwrap();
        assert!(tag(&a, &file).exists());
        let policy = GcPolicy {
            repository: None,
            keep_prefixes: vec!["cur".into()],
            ..policy
        };
        a.store.gc_with(&policy).unwrap();
        assert!(tag(&a, &file).exists());
        a.store.gc(DAY, Duration::ZERO, false).unwrap();
        assert!(!tag(&a, &file).exists());
    }

    /// The pass fails if it cannot tell whether a blob of a fold is stored.
    #[test]
    fn a_gc_ends_on_a_fold_it_cannot_check() {
        let a = open("fold-unreadable");
        let file = published(&a, "dir", BYTES);
        let good = fold(&a, &file, BYTES);
        let path = tag(&a, &file);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), good);
        let hex = digest_hex(&file).unwrap();
        let check = || a.store.check_fold(hex, digest_hex(&good).unwrap());
        assert!(check().unwrap().is_ok());
        for blob in &blobs_of_fold(&a, &file) {
            // Replace the directory of the blob with a symlink to itself, so that looking for the
            // blob fails.
            let blob = a.store.find_blob(digest_hex(blob).unwrap()).unwrap().0;
            let shard = crate::path_of(blob).parent().unwrap().to_path_buf();
            let aside = shard.with_extension("aside");
            std::fs::rename(&shard, &aside).unwrap();
            std::os::unix::fs::symlink(&shard, &shard).unwrap();
            assert!(check().is_err(), "{}", shard.display());
            assert!(a.gc(DAY, Duration::ZERO, false).is_err());
            std::fs::remove_file(&shard).unwrap();
            std::fs::rename(&aside, &shard).unwrap();
        }
        assert!(check().unwrap().is_ok());
        assert!(forms(&a, &file).0);
    }

    /// Before gc frees the chunks of a file, it marks and syncs everything that the file's fold
    /// needs. This includes what the walk of the folds missed, for example a part that was uploaded
    /// again after the walk.
    #[test]
    fn a_gc_keeps_and_syncs_the_fold_it_checked() {
        let a = open("fold-restored");
        let file = published(&a, "dir", BYTES);
        fold(&a, &file, BYTES);
        let policy = GcPolicy::new(DAY, Duration::ZERO, false);
        let mut plan = a.store.gc_plan(&policy, &mut GcReport::default()).unwrap();
        let (record, _) = a.current(&publish("dir")).unwrap().unwrap();
        let roots = HashSet::from([digest_hex(&record).unwrap().to_string()]);
        let named = plan.folds.values().filter_map(crate::GcFold::names);
        plan.walked = named.map(|h| Hex::of(&h)).collect();
        plan.marked = Default::default();
        log::start();
        let folded = a.store.mark_planned(&roots, &mut plan).unwrap();
        a.store.mark_folded(folded, &mut plan).unwrap();
        let events = log::take();
        for b in blobs_of_fold(&a, &file) {
            assert!(plan.marked.contains(&Hex::of(&b[7..])), "{b}");
        }
        for b in blobs_of_fold(&a, &file) {
            let path = crate::path_of(a.store.find_blob(&b[7..]).unwrap().0);
            let shard = path.parent().unwrap().to_path_buf();
            let at = events
                .iter()
                .position(|e| *e == Event::Synced(path.clone()));
            assert!(events[at.unwrap()..].contains(&Event::SyncedDir(shard)));
        }
        assert!(
            chunks_of(&a, &file)
                .iter()
                .all(|c| !plan.marked.contains(&Hex::of(&c[7..])))
        );
    }

    /// Neither form of a file is whole, and an object of its fold is missing or damaged. A gc then
    /// frees no blob, so that the file is whole again once the object is restored.
    #[test]
    fn a_gc_frees_nothing_while_the_only_form_of_a_file_cannot_be_read() {
        for hurt in [
            "a part missing",
            "the fold missing",
            "the fold cut",
            "another leaf",
        ] {
            let a = open("fold-only-form");
            let file = published_whole(&a, "dir", &large());
            let named = fold(&a, &file, &large());
            gc(&a);
            assert_eq!(forms(&a, &file), (false, true));
            let object = match hurt {
                "a part missing" => parts_of_fold(&a, &file)[0].clone(),
                _ => named,
            };
            let path = a.store.find_blob(digest_hex(&object).unwrap()).unwrap().0;
            let path = crate::path_of(path);
            let stored = std::fs::read(&path).unwrap();
            let held = take_out(&a, &object);
            match hurt {
                "the fold cut" => std::fs::write(&path, &held[1..]).unwrap(),
                "another leaf" => {
                    let parts = parts_of(&held);
                    let text = String::from_utf8(held).unwrap();
                    std::fs::write(&path, text.replacen(&parts[0], &parts[1], 1)).unwrap();
                }
                _ => {}
            }
            let stray = a.store.put_blob(b"stray").unwrap();
            // A gc reads the tags of a directory again if the directory may have changed since. A
            // date in the future makes sure that the gc does so.
            let tags = std::fs::File::open(tag(&a, &file).parent().unwrap()).unwrap();
            tags.set_modified(std::time::SystemTime::now() + DAY)
                .unwrap();
            assert_eq!(gc(&a).blobs_dropped, 0, "{hurt}");
            std::fs::write(&path, stored).unwrap();
            assert_eq!(forms(&a, &file), (false, true), "{hurt}");
            gc(&a);
            assert_eq!(forms(&a, &file), (false, true), "{hurt}");
            assert!(!has(&a, &stray), "{hurt}");
        }
    }

    /// A file object that is not valid does not make a gc fail, even while a manifest is missing.
    #[test]
    fn a_damaged_file_does_not_stop_a_gc() {
        let a = open("fold-damaged-file");
        let file = published(&a, "dir", BYTES);
        fold(&a, &file, BYTES);
        published(&a, "other", b"another file");
        let (record, _) = a.current(&publish("other")).unwrap().unwrap();
        let record: serde_json::Value =
            serde_json::from_slice(&blob(&a, &record).unwrap()).unwrap();
        take_out(&a, record["manifests"][0]["digest"].as_str().unwrap());
        let path = a.store.find_blob(digest_hex(&file).unwrap()).unwrap().0;
        std::fs::write(crate::path_of(path), "damaged").unwrap();
        gc(&a);
        assert!(blobs_of_fold(&a, &file).iter().all(|b| has(&a, b)));
    }

    /// If the object of a file or of a tree is damaged, gc cannot tell what it names. A file with a
    /// fold must be whole once this object is restored, whether its chunks or its fold are the good
    /// form.
    #[test]
    fn a_gc_keeps_what_a_damaged_object_may_name() {
        type Damage = dyn Fn(&[u8]) -> Vec<u8>;
        let half = |was: &[u8]| was[..was.len() / 2].to_vec();
        // Still a manifest, but the entries that it lists are under another name.
        let renamed = |was: &[u8]| {
            let was = std::str::from_utf8(was).unwrap();
            assert!(was.contains(r#""layers""#) || was.contains(r#""manifests""#));
            let now = was.replace(r#""layers""#, r#""lbyers""#);
            now.replace(r#""manifests""#, r#""mbnifests""#).into_bytes()
        };
        let damage = |a: &Artifacts, digest: &str, how: &Damage| {
            let held = blob(a, digest).unwrap();
            let path = a.store.find_blob(digest_hex(digest).unwrap()).unwrap().0;
            let path = crate::path_of(path);
            let was = std::fs::read(&path).unwrap();
            assert_eq!(was, held, "the object is not compressed");
            std::fs::write(&path, how(&was)).unwrap();
            (path, was)
        };
        let ways: [(&str, &Damage); 2] = [("half", &half), ("renamed", &renamed)];
        for (way, how) in ways {
            // The fold lacks a leaf, so only the chunks are good. The file object is damaged.
            let a = open(&format!("fold-damaged-object-{way}"));
            let file = published(&a, "dir", BYTES);
            let named = fold(&a, &file, BYTES);
            take_out(&a, blobs_of(&a, &named).last().unwrap());
            let (path, was) = damage(&a, &file, how);
            gc(&a);
            gc(&a);
            std::fs::write(path, was).unwrap();
            assert_eq!(forms(&a, &file), (true, false));

            // Only the fold is left. The tree that names the file is damaged.
            let a = open(&format!("fold-damaged-tree-{way}"));
            let file = published(&a, "dir", BYTES);
            fold(&a, &file, BYTES);
            gc(&a);
            assert_eq!(forms(&a, &file), (false, true));
            let (record, _) = a.current(&publish("dir")).unwrap().unwrap();
            let record: serde_json::Value =
                serde_json::from_slice(&blob(&a, &record).unwrap()).unwrap();
            let tree = record["manifests"][0]["digest"].as_str().unwrap();
            let (path, was) = damage(&a, tree, how);
            assert_eq!(gc(&a).folds_dropped, 0, "{way}");
            gc(&a);
            std::fs::write(path, was).unwrap();
            assert_eq!(forms(&a, &file), (false, true));
        }
    }

    /// An object that is uploaded while a gc looks for it is never taken for an object that names
    /// nothing: the gc has not seen what this object names.
    #[test]
    fn a_gc_sees_an_object_uploaded_while_it_looks() {
        let a = open("fold-looked");
        let file = published(&a, "dir", BYTES);
        fold(&a, &file, BYTES);
        let (record, _) = a.current(&publish("dir")).unwrap().unwrap();
        let record: serde_json::Value =
            serde_json::from_slice(&blob(&a, &record).unwrap()).unwrap();
        let tree = record["manifests"][0]["digest"].as_str().unwrap();
        let held = take_out(&a, tree);
        let policy = GcPolicy::new(DAY, Duration::ZERO, false);
        let mut plan = a.store.gc_plan(&policy, &mut GcReport::default()).unwrap();
        plan.broken = None;
        plan.absent.clear();
        let root = a.root().to_path_buf();
        let hooks = vk_fs::Hooks::new();
        hooks.once(crate::layout::hook::LOOKED, move || {
            let store = Store::open(&root).map_err(std::io::Error::other)?;
            let store = store.expect("a store");
            store.put_blob(&held).map_err(std::io::Error::other)?;
            Ok(())
        });
        let root = vk_fs::Dir::open(a.root()).unwrap().with_hooks(hooks);
        let store = Store::open_in(root).unwrap().unwrap();
        store
            .note_missing(vec![tree[7..].into()], &mut plan)
            .unwrap();
        assert!(
            has(&a, tree),
            "the tree was uploaded while the gc looked for it"
        );
        assert!(plan.absent.contains(&tree[7..]) && plan.broken.is_some());
    }

    /// While an object that a directory needs is missing, gc removes no fold and frees no chunk of
    /// a folded file. The missing object may name the file, and may be stored again while gc runs.
    #[test]
    fn a_pass_over_a_broken_directory_touches_no_fold() {
        let a = open("fold-broken");
        let file = published(&a, "dir", BYTES);
        let other = published(&a, "other", b"a file of another directory");
        fold(&a, &file, BYTES);
        gc(&a);
        assert_eq!(forms(&a, &file), (false, true));
        fold(&a, &other, b"a file of another directory");
        let (record, _) = a.current(&publish("dir")).unwrap().unwrap();
        let record: serde_json::Value =
            serde_json::from_slice(&blob(&a, &record).unwrap()).unwrap();
        let tree = record["manifests"][0]["digest"]
            .as_str()
            .unwrap()
            .to_string();
        let held = blob(&a, &tree).unwrap();
        let path = a.store.find_blob(digest_hex(&tree).unwrap()).unwrap().0;
        std::fs::remove_file(crate::path_of(path)).unwrap();
        let done = std::cell::Cell::new(false);
        // Upload a chunk that nothing names, so that the gc has a spell in which it frees the
        // chunk.
        a.put_chunk(&staging(), &digest(b"stray"), b"stray")
            .unwrap()
            .unwrap();
        let report = pass(&a, false, &|phase| {
            assert_ne!(phase, Phase::Folds);
            if !done.replace(true) {
                a.put_chunk(&staging(), &tree, &held).unwrap().unwrap();
            }
        });
        assert!(done.get());
        assert_eq!(report.folds_dropped, 0);
        assert_eq!(forms(&a, &file), (false, true));
        assert_eq!(forms(&a, &other), (true, true));

        // The tree is missing during the walk, and is stored again before the gc looks up the
        // objects that the walk did not find.
        let path = a.store.find_blob(digest_hex(&tree).unwrap()).unwrap().0;
        std::fs::remove_file(crate::path_of(path)).unwrap();
        let policy = GcPolicy::new(DAY, Duration::ZERO, false);
        let mut plan = a.store.gc_plan(&policy, &mut GcReport::default()).unwrap();
        assert_eq!(plan.broken.as_deref(), digest_hex(&tree));
        let hidden = plan.marked.contains(&Hex::of(digest_hex(&file).unwrap()));
        assert!(hidden, "the file object must be marked");
        plan.broken = None;
        plan.absent.clear();
        a.store.put_blob(b"no manifest").unwrap();
        a.store.put_blob(&held).unwrap();
        a.store
            .note_missing(vec![digest(b"no manifest")[7..].into()], &mut plan)
            .unwrap();
        assert!(
            plan.broken.is_none() && plan.absent.is_empty(),
            "an object that is not a manifest names nothing"
        );
        a.store
            .note_missing(vec![tree[7..].into()], &mut plan)
            .unwrap();
        assert!(
            plan.broken.is_some(),
            "the walk has not seen what the tree names"
        );
        assert!(
            plan.absent.contains(&tree[7..]),
            "the next spell must walk the tree"
        );
    }

    /// Delete the blob `digest` from the store, and return its bytes.
    fn take_out(a: &Artifacts, digest: &str) -> Vec<u8> {
        let held = blob(a, digest).unwrap();
        let path = a.store.find_blob(digest_hex(digest).unwrap()).unwrap().0;
        std::fs::remove_file(crate::path_of(path)).unwrap();
        held
    }

    /// Run a gc while the blob `digest` is missing, then store its content `held` again.
    fn gc_without(a: &Artifacts, digest: &str, held: &[u8]) {
        gc(a);
        a.put_chunk(&staging(), digest, held).unwrap().unwrap();
        gc(a);
    }

    /// The content of a file whose fold has too many leaves for one object. The fold is therefore
    /// stored in parts.
    fn large() -> Vec<u8> {
        (0u32..30_000)
            .flat_map(|i| (i % 1088).to_le_bytes())
            .collect()
    }

    /// The digests of the parts of the fold of `file`.
    fn parts_of_fold(a: &Artifacts, file: &str) -> Vec<String> {
        let named = std::fs::read_to_string(tag(a, file)).unwrap();
        parts_of(&blob(a, &named).unwrap())
    }

    /// The digests of the parts that the fold object `root` names. Panics if there are fewer than
    /// two.
    fn parts_of(root: &[u8]) -> Vec<String> {
        let root = fold::parse(root).unwrap();
        assert!(root.parts().len() > 1);
        root.parts().iter().map(|p| p.digest.clone()).collect()
    }

    /// While the record that the tag of a directory names is missing, gc removes no fold: a fold
    /// may be the only form of a file that this record names. The record may be stored again before
    /// the gc ends.
    #[test]
    fn a_pass_over_a_missing_record_touches_no_fold() {
        let a = open("fold-record");
        let file = published(&a, "dir", BYTES);
        fold(&a, &file, BYTES);
        gc(&a);
        assert_eq!(forms(&a, &file), (false, true));
        let (record, _) = a.current(&publish("dir")).unwrap().unwrap();
        let held = take_out(&a, &record);
        // While the record is missing, gc cannot read in it that the tag must be kept. It then
        // keeps the tag only because its age, 60 days, is below the retention of the policy, 90
        // days.
        age(a.root(), 60 * DAY);
        a.put_chunk(&staging(), &digest(b"stray"), b"stray")
            .unwrap()
            .unwrap();
        age(&a.root().join("blobs"), 60 * DAY);
        let done = std::cell::Cell::new(false);
        let policy = GcPolicy::new(90 * DAY, Duration::ZERO, false);
        let outcome = a.store.gc_between(&policy, &|phase| {
            assert_ne!(phase, Phase::Folds);
            if phase == Phase::Sweep && !done.replace(true) {
                a.put_chunk(&staging(), &record, &held).unwrap().unwrap();
            }
        });
        let GcOutcome::Done(report) = outcome.unwrap() else {
            panic!("the lock was free")
        };
        assert!(done.get());
        assert_eq!((report.tags_dropped, report.folds_dropped), (0, 0));
        assert_eq!(forms(&a, &file), (false, true));
        gc(&a);
        assert_eq!(forms(&a, &file), (false, true));
    }

    /// A part of a fold and an object of another directory are both missing. A gc keeps the blobs
    /// that the missing part names, so the file is whole once this part is stored again.
    #[test]
    fn a_broken_directory_hides_no_part_that_comes_back() {
        let a = open("fold-broken-part");
        let file = published_whole(&a, "dir", &large());
        fold(&a, &file, &large());
        published(&a, "other", BYTES);
        gc(&a);
        assert_eq!(forms(&a, &file), (false, true));
        let (record, _) = a.current(&publish("other")).unwrap().unwrap();
        let record: serde_json::Value =
            serde_json::from_slice(&blob(&a, &record).unwrap()).unwrap();
        take_out(&a, record["manifests"][0]["digest"].as_str().unwrap());
        let part = parts_of_fold(&a, &file)[0].clone();
        let held = take_out(&a, &part);
        gc_without(&a, &part, &held);
        assert_eq!(forms(&a, &file), (false, true));
    }

    /// While a part of the file is missing and its fold is not usable, a gc keeps the chunks that
    /// this part names.
    #[test]
    fn a_pass_keeps_the_chunks_of_a_file_part_that_comes_back() {
        let a = open("fold-file-part");
        let bytes: Vec<u8> = (0u16..9000).flat_map(|i| (i / 8).to_le_bytes()).collect();
        let file = published_as(&a, "dir", &bytes, 2);
        fold(&a, &file, &bytes);
        // The fold cannot stand in for the chunks, so the chunks are the only form of the file.
        take_out(&a, &blobs_of_fold(&a, &file)[1]);
        let root = blob(&a, &file).unwrap();
        let FileBody::Parts(parts) = objects::parse_file(&root).unwrap().1 else {
            panic!("parts")
        };
        let part = parts[1].0.digest.clone();
        let held = take_out(&a, &part);
        gc_without(&a, &part, &held);
        assert_eq!(forms(&a, &file), (true, false));
    }

    /// An object missing from the fold of an unreached file does not affect other files: the pass
    /// removes that fold, and frees the chunks of the other folded files.
    #[test]
    fn an_orphan_fold_that_lacks_a_part_breaks_no_pass() {
        for gone in ["a part", "the fold"] {
            let a = open("fold-orphan-part");
            let file = published(&a, "dir", BYTES);
            fold(&a, &file, BYTES);
            let orphan = published_whole(&a, "orphan", &large());
            let named = fold(&a, &orphan, &large());
            unpublish(&a, "orphan");
            let (_, other) = store_file(&a, b"named by nothing").unwrap();
            fold(&a, &other, b"named by nothing");
            match gone {
                "a part" => take_out(&a, &parts_of_fold(&a, &orphan)[0]),
                _ => take_out(&a, &named),
            };
            let report = gc(&a);
            assert_eq!(report.folds_dropped, 2, "{gone}");
            assert_eq!(forms(&a, &file), (false, true), "{gone}");
        }
    }

    /// Before gc frees the chunks of a file, it syncs the tag of the file's fold. This includes a
    /// file that nothing reaches, if the policy keeps its fold.
    #[test]
    fn a_pass_syncs_the_tag_of_a_fold_it_relies_on() {
        let a = open("fold-tags");
        let file = published(&a, "dir", BYTES);
        fold(&a, &file, BYTES);
        let (_, orphan) = store_file(&a, b"named by nothing").unwrap();
        fold(&a, &orphan, b"named by nothing");
        let policy = GcPolicy {
            repository: Some("plain/idle".into()),
            ..GcPolicy::new(DAY, Duration::ZERO, false)
        };
        log::start();
        a.store.gc_plan(&policy, &mut GcReport::default()).unwrap();
        let events = log::take();
        for file in [&file, &orphan] {
            let tag = tag(&a, file);
            let at = events.iter().position(|e| *e == Event::Synced(tag.clone()));
            let tags = Event::SyncedDir(tag.parent().unwrap().to_path_buf());
            assert!(events[at.unwrap()..].contains(&tags));
        }
    }

    /// If the fold of a file is damaged, gc keeps the chunks of the file, even those uploaded while
    /// gc plans, after it has marked what the tags reach.
    #[test]
    fn a_chunk_uploaded_as_a_pass_plans_outlives_a_damaged_fold() {
        let a = open("fold-chunk-back");
        let bytes = b"a file of one chunk";
        let file = published_whole(&a, "dir", bytes);
        fold(&a, &file, bytes);
        gc(&a);
        assert_eq!(forms(&a, &file), (false, true));
        let leaf = a
            .store
            .find_blob(&blobs_of_fold(&a, &file)[1][7..])
            .unwrap()
            .0;
        let leaf = crate::path_of(leaf);
        let damaged = vec![0; std::fs::metadata(&leaf).unwrap().len() as usize];
        std::fs::write(&leaf, damaged).unwrap();
        let root = a.root().to_path_buf();
        let hooks = vk_fs::Hooks::new();
        hooks.once(crate::layout::hook::MARKED, move || {
            let store = Store::open(&root).map_err(std::io::Error::other)?;
            let store = store.expect("a store");
            store.put_blob(bytes).map_err(std::io::Error::other)?;
            age(&root.join("blobs"), 60 * DAY);
            Ok(())
        });
        age(a.root(), 60 * DAY);
        let root = vk_fs::Dir::open(a.root()).unwrap().with_hooks(hooks);
        let store = Store::open_in(root).unwrap().unwrap();
        let report = store.gc(7 * DAY, Duration::ZERO, false).unwrap();
        assert_eq!(report.blobs_dropped, 0);
        assert!(chunks_whole(&a, &file));
    }

    /// The report counts the content of a folded file once, in the repository that names the file,
    /// whether its chunks are stored or not. It shows all the folds as one repository.
    #[test]
    fn statistics_count_a_folded_file_once() {
        let a = open("fold-stats");
        let (one, two) = (
            published(&a, "one", BYTES),
            published(&a, "two", b"another file"),
        );
        let before = a.store.stats().unwrap();
        fold(&a, &one, BYTES);
        fold(&a, &two, b"another file");
        for chunks in [true, false] {
            let s = a.store.stats().unwrap();
            assert_eq!(s.logical_naive, before.logical_naive);
            assert_eq!(s.total_tags, before.total_tags + 2);
            assert_eq!(s.repos.len(), before.repos.len() + 1);
            let folds = s.repos.iter().find(|r| r.name == "folds").unwrap();
            assert_eq!((folds.tags, folds.logical_bytes), (2, 0));
            assert_eq!(
                s.referenced_ondisk,
                s.identity_bytes + s.zstd_bytes,
                "some stored blobs are not referenced"
            );
            if chunks {
                drop_chunks(&a, &one);
                drop_chunks(&a, &two);
            }
        }

        // The empty repository of a fold that was removed is not shown.
        std::fs::remove_file(tag(&a, &one)).unwrap();
        std::fs::remove_file(tag(&a, &two)).unwrap();
        let s = a.store.stats().unwrap();
        assert!(s.repos.iter().all(|r| !r.name.starts_with("folds")));
    }

    /// In a store that is not an artifact store, a repository named like that of a fold is shown
    /// under its own name, even if it holds a fold.
    #[test]
    fn an_image_store_has_no_folds() {
        let a = open("fold-elsewhere");
        let (_, file) = store_file(&a, BYTES).unwrap();
        fold(&a, &file, BYTES);
        std::fs::remove_dir_all(a.root().join(super::super::dirs::DIR_LOCKS)).unwrap();
        let s = a.store.stats().unwrap();
        let name = fold::repository(&file).unwrap();
        assert!(s.repos.iter().any(|r| r.name == name));
    }

    /// If the fold's object is already stored but damaged, publishing fails and the file gets no
    /// fold.
    #[test]
    fn a_fold_that_does_not_read_back_is_not_tagged() {
        let a = open("fold-read-back");
        let (_, file) = store_file(&a, BYTES).unwrap();
        let mut change = a.change_fold(&file).unwrap().unwrap();
        let spans = vec![
            span_of(&mut change, &BYTES[..16]),
            span_of(&mut change, &BYTES[16..]),
        ];
        let digest = change.publish(spans.clone(), &|| true).unwrap().unwrap();
        assert_eq!(change.remove(&|| true).unwrap(), Ok(true));
        let path = a.store.find_blob(digest_hex(&digest).unwrap()).unwrap().0;
        std::fs::write(crate::path_of(path), "damaged").unwrap();
        assert!(change.publish(spans, &|| true).is_err());
        assert!(!tag(&a, &file).exists());
        assert_eq!(forms(&a, &file), (true, false));
    }

    /// A lease names each blob once, even if the file or its fold names the blob many times, so
    /// that a file of many repeated chunks does not pass the lease's limit.
    #[test]
    fn a_change_leases_each_blob_once() {
        let a = open("fold-repeats");
        let bytes = [7; 4000];
        let (_, file) = store_file(&a, &bytes).unwrap();
        fold(&a, &file, &bytes);
        let mut change = a.change_fold(&file).unwrap().unwrap();
        assert_eq!(change.chunks().len(), 1000);
        for _ in 0..2 {
            assert_eq!(change.remove(&|| true).unwrap(), Ok(true));
            let span = span_of(&mut change, &bytes);
            change.publish(vec![span], &|| true).unwrap().unwrap();
        }
        let leases = std::fs::read_dir(a.root().join("leases")).unwrap();
        let named: String = leases
            .map(|l| std::fs::read_to_string(l.unwrap().path()).unwrap())
            .collect();
        let named: Vec<&str> = named.split_whitespace().collect();
        let once: HashSet<&&str> = named.iter().collect();
        assert_eq!(named.len(), once.len());
    }

    /// An image whose repository is named like that of a fold is reported like any other image.
    #[test]
    fn an_image_is_not_reported_as_a_fold() {
        let a = open("fold-image");
        let layer = a.store.put_blob(b"layer").unwrap();
        let image = serde_json::json!({
            "schemaVersion": 2,
            "layers": [{"mediaType": "x", "digest": layer, "size": 5}],
        });
        let name = format!("folds/{}", "ab".repeat(32));
        let ctype = crate::DEFAULT_MANIFEST_TYPE;
        a.store
            .put_manifest(&name, CURRENT, ctype, image.to_string().as_bytes())
            .unwrap();
        let stats = a.store.stats().unwrap();
        let shown = stats.repos.iter().find(|r| r.name == name).unwrap();
        assert!(shown.logical_bytes >= 5);
        let large = a.store.put_blob(&vec![b' '; crate::MAX_MANIFEST_BYTES + 1]);
        let large = large.unwrap();
        assert!(!a.store.is_fold(digest_hex(&large).unwrap()).unwrap());
    }

    /// If the repository of an image is named like that of a fold, gc still treats the image like
    /// any other image.
    #[test]
    fn a_gc_drops_only_folds_as_folds() {
        let a = open("fold-like-image");
        let layer = a.store.put_blob(b"layer").unwrap();
        let image = serde_json::json!({
            "schemaVersion": 2,
            "layers": [{"mediaType": "x", "digest": layer, "size": 5}],
            "annotations": {"org.virtkit.retention": "keep"},
        });
        let name = format!("folds/{}", "ab".repeat(32));
        let ctype = crate::DEFAULT_MANIFEST_TYPE;
        a.store
            .put_manifest(&name, CURRENT, ctype, image.to_string().as_bytes())
            .unwrap();
        for _ in 0..2 {
            let report = gc(&a);
            assert_eq!((report.tags_dropped, report.folds_dropped), (0, 0));
            assert!(has(&a, &layer));
        }
    }

    /// Nothing reaches the file of a fold, but the tag of the fold changed after gc read it. This
    /// gc then keeps the fold.
    #[test]
    fn a_pass_leaves_an_orphan_whose_tag_changed() {
        let a = open("fold-orphan-changed");
        let (_, file) = store_file(&a, BYTES).unwrap();
        let named = fold(&a, &file, BYTES);
        let report = pass(&a, false, &|phase| {
            if phase == Phase::Folds {
                let read = std::fs::metadata(tag(&a, &file)).unwrap().modified();
                std::fs::write(tag(&a, &file), format!("{named}\n")).unwrap();
                let tag = std::fs::File::options().write(true).open(tag(&a, &file));
                tag.unwrap().set_modified(read.unwrap()).unwrap();
            }
        });
        assert_eq!(report.folds_dropped, 0);
        assert!(tag(&a, &file).exists());
        assert_eq!(gc(&a).folds_dropped, 1);
    }

    /// To tell whether something reaches a file, gc compares whole digests. If two hashes of the
    /// mark collide, the only effect is that gc keeps a blob that it could have freed.
    #[test]
    fn a_colliding_mark_keeps_a_blob_and_decides_nothing() {
        let a = open("fold-marks");
        let file = published(&a, "dir", BYTES);
        fold(&a, &file, BYTES);
        let (_, orphan) = store_file(&a, b"named by nothing").unwrap();
        fold(&a, &orphan, b"named by nothing");
        let policy = GcPolicy::new(DAY, Duration::ZERO, false);
        let mut plan = a.store.gc_plan(&policy, &mut GcReport::default()).unwrap();
        let root = {
            let (record, _) = a.current(&publish("dir")).unwrap().unwrap();
            digest_hex(&record).unwrap().to_string()
        };
        // Mark again, as if the hashes of the orphan file and of one chunk were equal to those of
        // marked blobs.
        let chunk = Hex::of(&chunks_of(&a, &file)[0][7..]);
        let other = Hex::of(&chunks_of(&a, &file)[1][7..]);
        assert!(!plan.marked.contains(&chunk));
        for f in plan.folds.values_mut() {
            f.reached = false;
        }
        plan.walked.clear();
        plan.marked.insert(&orphan[7..]);
        plan.marked.insert(&chunk.to_string());
        a.store
            .mark_planned(&HashSet::from([root]), &mut plan)
            .unwrap();
        assert!(plan.folds[&Hex::of(&file[7..])].reached);
        assert!(!plan.folds[&Hex::of(&orphan[7..])].reached);
        assert!(plan.marked.contains(&chunk) && !plan.marked.contains(&other));
    }

    /// Simulate a power cut. Remove the files and directories whose names were not synced,
    /// according to `events`. `old` is what the tag `tag` held before. If the replacement or the
    /// removal of the tag was not synced, write `old` back to the tag.
    fn cut_power(events: Vec<Event>, tag: &Path, old: Option<&str>) {
        let gone = events
            .iter()
            .rposition(|e| *e == Event::Removed(tag.to_path_buf()));
        let dir = Event::SyncedDir(tag.parent().unwrap().to_path_buf());
        let resurrected = gone.is_some_and(|i| !events[i..].contains(&dir));
        for p in (Durability { events }).lost() {
            match old {
                Some(old) if p == tag => std::fs::write(&p, old).unwrap(),
                _ if p.is_dir() => std::fs::remove_dir_all(&p).unwrap(),
                _ => {
                    let _ = std::fs::remove_file(&p);
                }
            }
        }
        if let Some(old) = old.filter(|_| resurrected) {
            std::fs::create_dir_all(tag.parent().unwrap()).unwrap();
            std::fs::write(tag, old).unwrap();
        }
    }

    #[test]
    fn a_gc_after_a_crash_while_folding_keeps_the_file_whole() {
        crash_then_collect(Change::Fold, false);
    }

    #[test]
    fn a_gc_after_a_power_cut_while_folding_keeps_the_file_whole() {
        crash_then_collect(Change::Fold, true);
    }

    #[test]
    fn a_gc_after_a_crash_while_unfolding_keeps_the_file_whole() {
        crash_then_collect(Change::Unfold, false);
    }

    #[test]
    fn a_gc_after_a_power_cut_while_unfolding_keeps_the_file_whole() {
        crash_then_collect(Change::Unfold, true);
    }

    /// Stop `change` after each of its writes and syncs, with a power cut there or without. The
    /// file stays whole in at least one form through the gcs with no grace period that follow, and
    /// through a power cut after the first of these gcs.
    fn crash_then_collect(change: Change, power_cut: bool) {
        let base = format!("artifact-folds-collect-{change:?}-{power_cut}");
        let base = crate::testtmp::root().join(base);
        // Each run has a store of its own.
        let fresh = |run: &str| {
            let d = base.join(run);
            let _ = std::fs::remove_dir_all(&d);
            Store::new(d.join("image")).unwrap();
            let a = open_at(&d);
            let file = published(&a, "dir", BYTES);
            let old = (change != Change::Fold).then(|| {
                let old = fold(&a, &file, BYTES);
                gc(&a);
                assert_eq!(forms(&a, &file), (false, true));
                old
            });
            (d, a, file, old)
        };
        let (_, a, file, _) = fresh("count");
        log::start();
        make(change, &a, &file).unwrap();
        let points = log::take().len();
        assert!(points > 10, "{points}");
        drop(a);
        for n in 1..=points {
            let case = format!("{change:?} {n}/{points} {power_cut}");
            let (d, a, file, old) = fresh(&n.to_string());
            let (old, tag) = (old.as_deref(), tag(&a, &file));
            log::start();
            log::crash_after(n);
            if let Err(e) = make(change, &a, &file) {
                assert!(format!("{e:#}").contains(log::CRASHED), "{case}: {e:#}");
                let named = std::fs::read_to_string(&tag).ok();
                let made = named.as_deref() != old;
                assert_eq!(e.is::<NotDurable>(), made, "{case}: {e:#}");
            }
            let mut events = log::take();
            drop(a);
            if power_cut {
                cut_power(std::mem::take(&mut events), &tag, old);
            }
            let a = open_at(&d);
            let whole = |when: &str| {
                let (chunks, folded) = forms(&a, &file);
                assert!(chunks || folded, "{case}, {when}");
            };
            whole("after the restart");
            // Plan a pass on this thread, so that the log sees what a pass syncs while it plans.
            // The gc that follows then frees what this plan would free.
            age(a.root(), 60 * DAY);
            log::start();
            let policy = GcPolicy::new(7 * DAY, Duration::ZERO, false);
            a.store.gc_plan(&policy, &mut GcReport::default()).unwrap();
            events.extend(log::take());
            gc(&a);
            whole("after the first gc");
            cut_power(events, &tag, old);
            whole("after a power cut that follows the first gc");
            gc(&a);
            gc(&a);
            whole("after the last gc");
            // If an unfold stops before its last sync, a power cut may bring back the tag of a fold
            // that a gc has freed. The chunks are then stored, and stay.
            if change != Change::Unfold {
                assert_eq!(forms(&a, &file).1, tag.exists(), "{case}");
            }
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The last release without folds, and the sha256 of its `vk-registry` binary, which the GitHub
    /// release page gives.
    pub(crate) const BEFORE_FOLDS: (&str, &str) = (
        "0.143.0",
        "c5cb49f513f47b53d62b9cccd65508a8d27ca8b14a358671d1a6ec6aa88e69e7",
    );

    in_both_layouts! {
    /// The gc of the last release without folds, run with `--root` and with `--config`, frees
    /// neither the chunks nor the fold of a file that something names. It keeps the parts of the
    /// fold too. It also keeps the fold of a file that nothing names, and the gc of this release
    /// then removes that fold. `VK_REGISTRY_BEFORE_FOLDS` can give the path of the binary
    /// ([`released_binary`]).
    #[ignore = "needs vk-registry 0.143.0"]
    fn the_release_before_folds_collects_around_them() {
        let (release, sha256) = BEFORE_FOLDS;
        let binary = released_binary(release, sha256, "VK_REGISTRY_BEFORE_FOLDS");
        let a = open("fold-downgrade");
        let config = a.root().with_file_name("registry.toml");
        let text = format!(
            "root = {:?}\n[artifacts]\nroot = {:?}\ncap = \"1T\"\n",
            a.root().with_file_name("image"),
            a.root()
        );
        std::fs::write(&config, text).unwrap();
        let previous = |select: [&std::ffi::OsStr; 2]| {
            age(a.root(), 60 * DAY);
            let out = std::process::Command::new(&binary)
                .args(["gc", "--retention-days", "7", "--grace-days", "0"])
                .args(select)
                .output()
                .unwrap();
            let said = [out.stdout, out.stderr].map(|b| String::from_utf8_lossy(&b).into_owned());
            assert!(out.status.success(), "{said:?}");
            eprintln!("{release}: {said:?}");
        };
        let previous = || {
            previous(["--root".as_ref(), a.root().as_os_str()]);
            previous(["--config".as_ref(), config.as_os_str()]);
        };

        let whole = published(&a, "whole", b"a file never folded");
        let folded = published(&a, "folded", BYTES);
        // The fold of this file has too many leaves for one object, so it has parts.
        let bytes = large();
        let large = published_whole(&a, "large", &bytes);
        fold(&a, &folded, BYTES);
        fold(&a, &large, &bytes);
        parts_of_fold(&a, &large);
        gc(&a);
        let mixed = published(&a, "mixed", b"a file folded, its chunks still there");
        fold(&a, &mixed, b"a file folded, its chunks still there");
        let state = || [&whole, &folded, &large, &mixed].map(|f| forms(&a, f));
        let before = [(true, false), (false, true), (false, true), (true, true)];
        assert_eq!(state(), before);
        previous();
        assert_eq!(state(), before);

        let blobs = blobs_of_fold(&a, &folded);
        unpublish(&a, "folded");
        previous();
        assert!(!has(&a, &folded));
        assert!(tag(&a, &folded).exists() && blobs.iter().all(|b| has(&a, b)));

        // Run the gc of this release.
        assert_eq!(gc(&a).folds_dropped, 1);
        gc(&a);
        assert!(!has(&a, &blobs[1]), "the first leaf of the fold is still stored");
        assert_eq!(
            state(),
            [(true, false), (false, false), (false, true), (false, true)]
        );
    }
    }
}
