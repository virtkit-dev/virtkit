//! Folds in the store ([`objects::fold`]). A fold is a second form of a file, published beside the
//! file object. It is removed only once the file's own chunks are stored again. No fold changes
//! while a gc runs.

use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};

use super::dirs::CURRENT;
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

/// Why a fold was left as it was.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FoldRefused {
    /// The caller gave up waiting for a gc to end, for the store lock, or for the file's chunks to
    /// be checked.
    Busy,
    /// The store is at its cap.
    Full,
    /// The change is background work, and would take room that is kept for others.
    NoSpare(NoSpare),
    /// The registry is handing over: retry.
    HandingOver,
    /// The file is revoked.
    Revoked,
    /// The file is small enough to be read as a checksum file, and keeps its chunks for that.
    Small,
    /// The file has a fold already, which is never replaced.
    Folded,
    /// The store does not hold this digest, or holds a blob of another length under it.
    Missing(String),
}

/// In the chain of an error, this says that the change was made but may not survive a power cut.
/// Folding or unfolding the file again makes the change durable.
#[derive(Debug)]
pub struct NotDurable;

impl std::fmt::Display for NotDurable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the change was made, but whether it would survive a power cut is not known")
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

/// `Err` says what is missing or damaged in the store. A failed read is an error of the call
/// instead.
type Held<T> = std::result::Result<T, String>;

/// A file object as stored.
pub(crate) struct StoredFile {
    pub(crate) info: FileInfo,
    pub(crate) chunks: Vec<Chunk>,
    /// The hex of the object, its parts and their configs: all the file takes but its chunks.
    pub(crate) objects: Vec<String>,
}

/// A fold as stored.
pub(crate) struct StoredFold {
    pub(crate) fold: Fold,
    /// The hex of the object, its parts and their configs.
    pub(crate) objects: Vec<String>,
}

/// A fold that can stand in for the chunks of its file, as [`Store::check_fold`] read both.
pub(crate) struct StandIn {
    pub(crate) fold: StoredFold,
    pub(crate) file: StoredFile,
}

impl StandIn {
    /// The hex of all the file takes in this form: its objects, and the fold with its blobs.
    pub(crate) fn needs(&self) -> impl Iterator<Item = &str> {
        let objects = self.file.objects.iter().chain(&self.fold.objects);
        objects
            .map(String::as_str)
            .chain(hexes(self.fold.fold.blobs()))
    }

    /// The hex of the file's own chunks.
    pub(crate) fn spares(&self) -> impl Iterator<Item = &str> {
        hexes(&self.file.chunks)
    }
}

impl Store {
    /// The artifact object `hex`, checked against its digest, and the hex of the config it names.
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

    /// The objects `hexes`, in order, each hex and config added to `objects`.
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

    /// The file object `hex`, its parts read.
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

    /// The fold object `hex`, its parts read.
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

    /// Make durable the tag at `tag`, which names a fold, sound or not. A crash may have left it
    /// unsynced, and a power cut would then bring back the tag before it, whose blobs a gc frees.
    pub(crate) fn sync_fold_tag(&self, tag: &Path) -> Result<()> {
        durable::sync_existing(&durable::place(&self.root.at(tag))?)
    }

    /// Whether the fold object `named` can stand in for the chunks of the file object `file`:
    /// both match their digests, the fold is of that file and for an engine this release has, and
    /// every blob it takes is stored. What those blobs hold is for [`Store::check_fold_blobs`];
    /// that they rebuild the file was checked before the fold was published.
    pub(crate) fn check_fold(&self, file: &str, named: &str) -> Result<Held<StandIn>> {
        let fold = match self.stored_fold(named)? {
            Ok(fold) => fold,
            Err(why) => return Ok(Err(why)),
        };
        if digest_hex(&fold.fold.file) != Some(file) {
            return Ok(Err(format!("its fold is for the file {}", fold.fold.file)));
        }
        if let Some(engine) = fold.fold.unknown_engine() {
            return Ok(Err(format!(
                "its fold is for {engine}, unknown to this release"
            )));
        }
        let stored = match self.stored_file(file)? {
            Ok(stored) => stored,
            Err(why) => return Ok(Err(why)),
        };
        if let Err(e) = fold.fold.check_against(&stored.info, &stored.chunks) {
            return Ok(Err(format!("{e:#}")));
        }
        let objects = fold.objects.iter().chain(&stored.objects);
        let needed = objects.map(String::as_str).chain(hexes(fold.fold.blobs()));
        if let Some(hex) = self.first_missing(needed)? {
            return Ok(Err(format!("its fold lacks sha256:{hex}")));
        }
        Ok(Ok(StandIn { fold, file: stored }))
    }

    /// Read every blob of `fold` against its size and digest, and make it durable with the fold's
    /// objects, before the chunks go: one stored again since the fold was published may have been
    /// left unsynced by a crash.
    pub(crate) fn check_fold_blobs(&self, fold: &StoredFold) -> Result<Held<()>> {
        for hex in &fold.objects {
            let Some((object, _)) = self.locate_blob(hex)? else {
                return Ok(Err(format!("its fold lacks sha256:{hex}")));
            };
            durable::sync_existing(&object)?;
        }
        let mut seen = HashSet::new();
        for b in fold.fold.blobs().filter(|b| seen.insert(*b)) {
            let hex = digest_hex(&b.digest).context("a blob's digest")?;
            let Some((blob, zstd)) = self.locate_blob(hex)? else {
                return Ok(Err(format!("its fold lacks {}", b.digest)));
            };
            let stored = blob.read().with_context(|| format!("reading {blob}"))?;
            // What does not decode is damaged: only a failed read ends the pass.
            let raw = if zstd {
                crate::zctx::decode_all(&stored).unwrap_or_default()
            } else {
                stored
            };
            if raw.len() as u64 != b.size || crate::sha256_hex_raw(&raw) != hex {
                return Ok(Err(format!("the blob {} of its fold is damaged", b.digest)));
            }
            durable::sync_existing(&blob)?;
        }
        Ok(Ok(()))
    }

    /// The first of the blobs `hexes` the store holds in neither form.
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

/// A change of a file's fold, under way: the blobs it needs are stored first
/// ([`FoldChange::put`]), then the fold's tag is changed. Until this is dropped, a lease keeps
/// from every gc the file, the fold it had and all that was stored.
pub struct FoldChange<'a> {
    artifacts: &'a Artifacts,
    /// The file object's digest.
    file: String,
    info: FileInfo,
    chunks: Vec<Chunk>,
    lease: Lease,
    /// What the lease names, each once: a gc refuses one past [`crate::MAX_LEASE_BYTES`].
    leased: HashSet<Hex>,
    /// Its bytes.
    lease_bytes: u64,
    /// The space [`FoldChange::reserve`] reserved for everything this change stores.
    held: Option<Reservation<'a>>,
    /// Whether the change is background work, which nobody waits for. Such a change leaves others
    /// more room.
    pub(super) background: bool,
}

impl Artifacts {
    /// The fold tagged for the file object `file`, if this fold can stand in for the file's chunks
    /// ([`Store::check_fold`]). Otherwise, the reason why there is no such fold.
    ///
    /// The caller holds the store lock shared since it looked for the chunks, so no gc has freed
    /// any since. The file may have been unfolded since, though. Whoever removes a fold stores the
    /// chunks first, so a caller that finds no fold has to look for the chunks again.
    pub(crate) fn fold_of(&self, file: &ObjectRef) -> Result<Held<Fold>> {
        #[cfg(test)]
        if let Some(meanwhile) = tests::BEFORE_FOLD.take() {
            meanwhile();
        }
        let repository = fold::repository(&file.digest)?;
        let Some((named, _)) = self.store.tag_target(&repository, CURRENT) else {
            return Ok(Err("it has no fold".into()));
        };
        let file = digest_hex(&file.digest).context("a file's digest")?;
        Ok(self.store.check_fold(file, &named)?.map(|s| s.fold.fold))
    }

    /// Whether a fold is tagged for the file object `file`. Unlike [`Artifacts::fold_of`], this
    /// does not check that the fold can stand in for the file's chunks.
    pub(crate) fn has_fold(&self, file: &ObjectRef) -> Result<bool> {
        #[cfg(test)]
        if let Some(meanwhile) = tests::BEFORE_TAG.take() {
            meanwhile();
        }
        let repository = fold::repository(&file.digest)?;
        Ok(self.store.tag_target(&repository, CURRENT).is_some())
    }

    /// Start changing the fold of the file object `file`; `None` if that object or a part of it
    /// is missing or damaged. Its chunks may be.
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
        // The fold it has, which a rebuild of the chunks reads.
        if let Some((fold, _)) = self.store.tag_target(&fold::repository(file)?, CURRENT)
            && let Ok(old) = self.store.stored_fold(&fold)?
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
    pub fn info(&self) -> &FileInfo {
        &self.info
    }

    /// The file's own chunks, stored or not.
    pub fn chunks(&self) -> &[Chunk] {
        &self.chunks
    }

    /// Lease `hexes`, under the store lock `shared` they were found or are written under.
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
        // A line each, after the line break an addition starts with.
        let more = hexes.iter().map(|h| h.len() as u64 + 1).sum::<u64>() + 1;
        ensure!(
            self.lease_bytes + more <= crate::MAX_LEASE_BYTES,
            "the forms of the file {} take more blobs than a lease may name",
            self.file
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

    /// Store the blob `raw` durably: a recipe, a leaf, or a chunk of the file put back.
    pub fn put(&mut self, raw: &[u8]) -> Result<std::result::Result<Chunk, FoldRefused>> {
        let a = self.artifacts;
        let hex = crate::sha256_hex_raw(raw);
        let _writing = match a.writing() {
            Ok(w) => w,
            Err(r) => return Ok(Err(r.into())),
        };
        let (path, bytes, need) = a.stored_form(&hex, raw)?;
        let mut own = match &self.held {
            Some(_) => None,
            None => match a.reserve(need, true) {
                Ok(r) => Some(r),
                Err(r) => return Ok(Err(r.into())),
            },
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

    /// Build the fold of `spans`, and its objects. Fails unless the spans cover the file exactly
    /// and this release has the engine of every folded span.
    pub(super) fn fold_of_spans(&self, spans: Vec<Span>) -> Result<(Fold, Vec<objects::Object>)> {
        let fold = Fold {
            file: self.file.clone(),
            info: self.info.clone(),
            spans,
        };
        let built = fold.build()?;
        fold.check_against(&self.info, &self.chunks)?;
        if let Some(engine) = fold.unknown_engine() {
            bail!("a fold for {engine}, unknown to this release");
        }
        Ok((fold, built))
    }

    /// Rebuild the file from `spans` as a read of it would, from the store but within tighter
    /// limits ([`Limits::PROOF`]), and check that the result is the file. This waits for a turn and
    /// takes a while, and gives up when `until` says so. It holds no lock.
    pub fn try_rebuild(&self, spans: &[Span], until: &Until<'_>) -> Result<()> {
        let (fold, _) = self.fold_of_spans(spans.to_vec())?;
        let store = &self.artifacts.store;
        let turn = self.artifacts.copies.turn(until)?;
        let _room = turn.room(fold.info.size, store.root.as_ref(), self.background)?;
        let to = rebuild::private_file(store)?;
        let limits = Limits::PROOF;
        turn.bounded(&limits, until, |until| {
            rebuild::rebuild(store, &fold, &to, turn.program(), &limits, until)
        })
    }

    /// Publish the fold of `spans` for the file, and return the digest of the fold. The file must
    /// have no fold yet. The caller must first have seen these very spans rebuild the file
    /// ([`FoldChange::try_rebuild`]): `publish` checks the blobs' lengths and how they fit
    /// together, not what they rebuild.
    ///
    /// The blobs are durable before the tag names the fold. The tag is durable before `publish`
    /// returns; if the tag was changed but could not be made durable, the error says
    /// [`NotDurable`].
    ///
    /// No gc, whichever release runs it, runs while the tag changes. A gc may take minutes, so
    /// `patient` is asked now and then whether to keep waiting for the gc to end.
    pub fn publish(
        &mut self,
        spans: Vec<Span>,
        patient: &dyn Fn() -> bool,
    ) -> Result<std::result::Result<String, FoldRefused>> {
        let a = self.artifacts;
        if self.info.size <= smallest() {
            return Ok(Err(FoldRefused::Small));
        }
        let (fold, built) = self.fold_of_spans(spans)?;
        let mut objects = vec![objects::empty_config()];
        objects.extend(built);
        let digest = objects.last().context("a fold has a root")?.digest.clone();
        let mut seen = HashSet::new();
        let blobs: Vec<&Chunk> = fold.blobs().filter(|b| seen.insert(*b)).collect();
        // Leased under the lock they are found under, so they are still there once the gc's
        // lock is taken below.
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
        for hex in hexes(blobs.iter().copied()) {
            let Some((blob, _)) = a.store.locate_blob(hex)? else {
                return Ok(Err(FoldRefused::Missing(format!("sha256:{hex}"))));
            };
            durable::sync_existing(&blob)?;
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
        // Before the locks: a refusal may count the store again, which takes long.
        if self.held.is_none()
            && let Err(r) = self.reserve(a.needed(&objects))?
        {
            return Ok(Err(r));
        }
        let locks = match self.lock(patient)? {
            Ok(locks) => locks,
            Err(r) => return Ok(Err(r)),
        };
        if a.revocations()?.revoked(&self.info.sha256) {
            return Ok(Err(FoldRefused::Revoked));
        }
        let tag = a.store.tag_path(&fold::repository(&self.file)?, CURRENT);
        #[cfg(not(test))]
        let replaces = false;
        #[cfg(test)]
        let replaces = tests::REPLACE.get();
        if !replaces && tag_at(&tag)?.is_some() {
            return Ok(Err(FoldRefused::Folded));
        }
        if let Some(hex) = a.store.first_missing(hexes(blobs))? {
            return Ok(Err(FoldRefused::Missing(format!("sha256:{hex}"))));
        }
        let held = self.held.as_mut().context("nothing is reserved")?;
        if let Err(e) = a.put_objects(&objects, held) {
            return match WriteRefused::of(&e) {
                Some(r) => Ok(Err(r.into())),
                None => Err(e),
            };
        }
        // An object the store had already was kept, so check what readers will get.
        let hex = digest_hex(&digest).context("a fold's digest")?;
        match a.store.stored_fold(hex)? {
            Ok(stored) if stored.fold == fold => {}
            Ok(_) => bail!("the stored fold {digest} is not the one published"),
            Err(why) => bail!("the stored fold does not read back: {why}"),
        }
        let dest = durable::place(&tag)?;
        if let Err(e) = durable::replace(&dest, digest.as_bytes(), &a.store.uploads()?) {
            let named = tag_at(&tag).is_ok_and(|t| t.as_deref() == Some(&digest));
            return Err(if named { e.context(NotDurable) } else { e });
        }
        drop(locks);
        Ok(Ok(digest))
    }

    /// Remove the file's fold, once every chunk of the file is stored again: each is read, checked
    /// against its digest and made durable before the tag goes. Returns whether there was a
    /// fold. Either way, the absence of a fold is then durable, or the error says [`NotDurable`].
    /// `patient` is asked before each chunk whether to go on, then whether to keep waiting for a gc
    /// to end, as in [`FoldChange::publish`].
    pub fn remove(
        &mut self,
        patient: &dyn Fn() -> bool,
    ) -> Result<std::result::Result<bool, FoldRefused>> {
        let a = self.artifacts;
        let mut seen = HashSet::new();
        for c in &self.chunks {
            if !seen.insert(c) {
                continue;
            }
            if a.handing_over() {
                return Ok(Err(FoldRefused::HandingOver));
            }
            if !patient() {
                return Ok(Err(FoldRefused::Busy));
            }
            let hex = digest_hex(&c.digest).context("a chunk's digest")?;
            let missing = || Ok(Err(FoldRefused::Missing(c.digest.clone())));
            // Its length first, so that no more than a chunk is read.
            if c.size > MAX_CHUNK as u64 || a.store.blob_len(hex)? != Some(c.size) {
                return missing();
            }
            let Some(raw) = a.store.get_blob(hex)? else {
                return missing();
            };
            ensure!(
                crate::sha256_hex_raw(&raw) == hex,
                "the chunk {} is damaged: keeping the fold",
                c.digest
            );
            let Some((blob, _)) = a.store.locate_blob(hex)? else {
                return missing();
            };
            durable::sync_existing(&blob)?;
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
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Ok(false)),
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
        // Also when it was gone already: a crash may have come before that was synced.
        durable::sync_dir(&dir).context(NotDurable)?;
        drop(locks);
        Ok(Ok(removed))
    }

    /// The locks a fold's tag changes under, the gc's first, so that no pass has planned on the
    /// fold there was. The file object is checked again under them.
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
                if a.handing_over() {
                    return Ok(Err(FoldRefused::HandingOver));
                }
                if !patient() {
                    return Ok(Err(FoldRefused::Busy));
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

/// What [`FoldChange::lock`] holds. The fields are in the order to release them, the reverse of
/// that they were taken in.
struct Locks<'a> {
    _shared: LockGuard,
    _writing: super::Writing<'a>,
    _gc: LockGuard,
}

/// Files of up to this many bytes get no fold: they may be read as checksum files, and keep their
/// chunks for that.
pub(super) fn smallest() -> u64 {
    #[cfg(test)]
    if tests::FOLD_SMALL.get() {
        return 0;
    }
    MAX_SUMS
}

/// What the tag at `tag` holds, or `None` if there is no tag there. A tag that is there but cannot
/// be read is an error.
pub(super) fn tag_at(tag: &vk_fs::At<'_>) -> Result<Option<String>> {
    match tag.read_to_string() {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {tag}")),
    }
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
        Durability, age, file, open, open_at, publish, released_binary, set, store_file,
    };
    use super::super::dirs::{Directory, MissingObject};
    use super::super::durable::log::{self, Event};
    use super::super::objects::fold::Engine;
    use super::super::objects::{Entry, Kind, MANIFEST, ObjectRef, Retention};
    use super::*;
    use crate::{GcOutcome, GcPolicy, GcReport, Hex, Phase};

    pub(crate) const DAY: Duration = Duration::from_secs(86_400);

    std::thread_local! {
        /// Whether files of up to [`MAX_SUMS`] may be folded, as most of these tests do.
        pub(crate) static FOLD_SMALL: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
        /// Whether publishing a fold may replace the one the file has. No release does this yet.
        pub(super) static REPLACE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// Hooks that this thread runs once, after a read has found a chunk missing. `BEFORE_TAG`
        /// runs before the read looks for the tag of the file's fold, `BEFORE_FOLD` before it reads
        /// the fold.
        pub(crate) static BEFORE_FOLD: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::RefCell::new(None) };
        pub(crate) static BEFORE_TAG: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::RefCell::new(None) };
    }

    /// What the engine of these tests is told: drop the first byte of each of its leaves.
    const RECIPE: &[u8] = b"drop the heads";

    /// The one folded span making `bytes`, its blobs stored through `change`. The engine's
    /// leaves make up to 32 bytes each; end to end, they are cut into blobs of 17.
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

    pub(crate) fn span_of(change: &mut FoldChange<'_>, bytes: &[u8]) -> Span {
        try_span_of(change, bytes).unwrap()
    }

    /// Fold the file object `file`, of `bytes`, whole: the fold's digest.
    pub(crate) fn fold(a: &Artifacts, file: &str, bytes: &[u8]) -> String {
        let mut change = a.change_fold(file).unwrap().unwrap();
        let span = span_of(&mut change, bytes);
        change.publish(vec![span], &|| false).unwrap().unwrap()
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

    /// Store a file of `bytes` in chunks of `cut` bytes, named by nothing.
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

    /// Whether the store holds the file object `file` whole, as its own chunks and as a fold.
    /// The bytes of each are checked to be the file's.
    pub(crate) fn forms(a: &Artifacts, file: &str) -> (bool, bool) {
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

    pub(crate) const BYTES: &[u8] = b"a file of a few chunks, four bytes each, folded whole";

    in_both_layouts! {
    /// Everything a fold names is synced before its tag names it, and every chunk of the file
    /// before the tag goes; each change of the tag is synced before the call returns.
    fn a_fold_changes_durably() {
        let a = open("fold-durable");
        let (_, file) = store_file(&a, BYTES).unwrap();
        let mut change = a.change_fold(&file).unwrap().unwrap();
        log::start();
        let span = span_of(&mut change, BYTES);
        let digest = change.publish(vec![span], &|| false).unwrap().unwrap();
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

    /// A change that is refused leaves the fold there was.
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
        assert_eq!(change.publish(spans(), &|| false).unwrap(), handing_over);
        assert_eq!(
            change.remove(&|| true).unwrap(),
            Err(FoldRefused::HandingOver)
        );
        assert_eq!(change.put(b"more").unwrap(), Err(FoldRefused::HandingOver));
        a.resume_writes();

        // Spans short of the file, for another engine, or with a blob that is missing or of
        // another length.
        assert!(change.publish(vec![rest.clone()], &|| false).is_err());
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
        assert!(change.publish(other(newer, vec![]), &|| false).is_err());
        let leaf = Chunk {
            digest: absent.clone(),
            size: 1,
        };
        let refused = change.publish(other(Engine::current(), vec![leaf]), &|| false);
        assert_eq!(refused.unwrap(), Err(FoldRefused::Missing(absent)));
        let short = Chunk {
            size: recipe.size - 1,
            ..recipe.clone()
        };
        let refused = change.publish(other(Engine::current(), vec![short]), &|| false);
        assert_eq!(
            refused.unwrap(),
            Err(FoldRefused::Missing(recipe.digest.clone()))
        );
        // A recipe blob that is none, and one for more leaves than the span has.
        let Span::Folded { leaves, .. } = rest.clone() else {
            unreachable!()
        };
        let fewer = other(Engine::current(), leaves[1..].to_vec());
        assert!(change.publish(fewer, &|| false).is_err());
        let none = Span::Folded {
            recipe: change.put(RECIPE).unwrap().unwrap(),
            engine: Engine::current(),
            leaves,
            output: output.clone(),
        };
        let none = vec![raw.clone(), none];
        assert!(change.publish(none, &|| false).is_err());
        assert_eq!(current(), old);

        // Another valid fold of the file does not replace the current fold either.
        assert_eq!(
            change.publish(spans(), &|| false).unwrap(),
            Err(FoldRefused::Folded)
        );
        assert_eq!(current(), old);
        assert_eq!(change.remove(&|| true).unwrap(), Ok(true));
        let new = change.publish(spans(), &|| false).unwrap().unwrap();
        assert_ne!(new, old);
        assert_eq!(current(), new);
        assert_eq!(forms(&a, &file), (true, true));

        assert_eq!(change.remove(&|| true).unwrap(), Ok(true));
        a.revoke(&crate::sha256_hex_raw(BYTES), "test")
            .unwrap()
            .unwrap();
        assert_eq!(
            change.publish(spans(), &|| false).unwrap(),
            Err(FoldRefused::Revoked)
        );
        assert!(!tag(&a, &file).exists());
    }

    /// A tag that cannot be read is not mistaken for a missing tag, and is not overwritten.
    #[test]
    fn a_tag_that_cannot_be_read_is_not_replaced() {
        let a = open("fold-unread-tag");
        let (_, file) = store_file(&a, BYTES).unwrap();
        let mut change = a.change_fold(&file).unwrap().unwrap();
        let span = span_of(&mut change, BYTES);
        let tag = tag(&a, &file);
        std::fs::create_dir_all(tag.parent().unwrap()).unwrap();
        std::fs::write(&tag, [0xff]).unwrap();
        assert!(change.publish(vec![span], &|| false).is_err());
        assert_eq!(std::fs::read(&tag).unwrap(), [0xff]);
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
        let made = change.publish(vec![span.clone()], &patient).unwrap();
        assert!(made.is_ok());
        assert_eq!(asked.replace(0), 3);
        taken.set(Some(gc()));
        // `remove` asks `patient` once for each chunk before it waits for the locks.
        let chunks: HashSet<&Chunk> = change.chunks().iter().collect();
        enough.set(chunks.len() + 3);
        assert_eq!(change.remove(&patient).unwrap(), Ok(true));
        assert_eq!(asked.get(), enough.get());

        let gc = gc();
        let patient = || {
            assert!(a.stop_writes(Duration::ZERO));
            true
        };
        let refused = change.publish(vec![span], &patient).unwrap();
        assert_eq!(refused, Err(FoldRefused::HandingOver));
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
        assert!(change.publish(vec![span], &|| false).unwrap().is_ok());
        let (after, reserved) = usage();
        assert!(after > used);
        assert_eq!(after + reserved, a.cap);
        drop(change);
        assert_eq!(usage(), (after, 0));
    }

    /// A file that may be read as a checksum file is given no fold; one a byte larger is.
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
            let made = change.publish(vec![raw], &|| false).unwrap();
            assert_eq!(made.is_ok(), folds);
            assert!(folds || made == Err(FoldRefused::Small));
            assert_eq!(tag(&a, &file).exists(), folds);
        }
    }

    /// The fold is removed only once each chunk of the file is back, whole.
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

    in_both_layouts! {
    /// While a change is under way, a gc of no grace keeps the file and what was stored for it;
    /// afterwards, only what a tag names.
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
        let fold = change.publish(vec![span.clone()], &|| false).unwrap().unwrap();
        assert_eq!(gc().blobs_dropped, 0);
        assert!(forms(&a, &file).0 && has(&a, &fold));
        assert!(span.blobs().all(|b| has(&a, &b.digest)));
        drop(change);
        gc();
        assert!(!has(&a, &file), "nothing names the file");

        let (_, file) = store_file(&a, BYTES).unwrap();
        let mut change = a.change_fold(&file).unwrap().unwrap();
        let recipe = change.put(b"never published").unwrap().unwrap();
        drop(change);
        gc();
        assert!(!has(&a, &recipe.digest) && !has(&a, &file));
    }
    }
    /// Have the directory `top` name `entries` alone, with no history of what it named.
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

    /// Publish a file of `bytes` as all that `top` holds: its object's digest.
    pub(crate) fn published(a: &Artifacts, top: &str, bytes: &[u8]) -> String {
        let mut digest = String::new();
        name(a, top, |set| {
            let e = file(a, "f", bytes, set);
            digest = e.object.digest.clone();
            vec![e]
        });
        digest
    }

    /// [`published`], the file of one chunk.
    fn published_whole(a: &Artifacts, top: &str, bytes: &[u8]) -> String {
        published_as(a, top, bytes, bytes.len())
    }

    /// [`published`], the file in chunks of `cut` bytes.
    pub(crate) fn published_as(a: &Artifacts, top: &str, bytes: &[u8], cut: usize) -> String {
        let (info, object) = store_cut(a, bytes, cut);
        name(a, top, |set| {
            vec![Entry {
                name: "f".into(),
                kind: Kind::File(info),
                object: object.clone(),
                mode: 0o644,
                mtime: 0,
                set: set.clone(),
                owner: None,
                order: None,
                origin: None,
            }]
        });
        object.digest
    }

    fn unpublish(a: &Artifacts, top: &str) {
        let Directory::Publish { root, .. } = publish(top) else {
            unreachable!()
        };
        std::fs::remove_dir_all(a.root().join("repos/publish").join(root).join(top)).unwrap();
    }

    /// A pass with no grace over a store idle for 60 days, `between` before each spell.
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

    /// Whether every chunk of `file` is stored, whole.
    fn chunks_whole(a: &Artifacts, file: &str) -> bool {
        let chunks = chunks_of(a, file);
        chunks
            .iter()
            .all(|c| blob(a, c).is_some_and(|b| digest(&b) == *c))
    }

    /// The chunks of `file` only.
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

    /// Every blob the fold tagged for `file` needs, its objects included.
    pub(crate) fn blobs_of_fold(a: &Artifacts, file: &str) -> Vec<String> {
        let named = std::fs::read_to_string(tag(a, file)).unwrap();
        let stored = a.store.stored_fold(digest_hex(&named).unwrap()).unwrap();
        let stored = stored.ok().unwrap();
        let blobs = stored.fold.blobs().map(|b| b.digest.clone());
        blobs
            .chain(stored.objects.iter().map(|h| format!("sha256:{h}")))
            .collect()
    }

    in_both_layouts! {
    /// A folded file gives up its chunks, and passes that follow keep its fold. Once nothing
    /// names the file, the fold's tag goes in one pass, and its blobs in the next.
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

        // Unfolded, it keeps its chunks, and the fold's blobs go.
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
        assert!(events[gone.unwrap()..].contains(&tags), "gone for good");
        assert!(!tag(&a, &folded).exists() && !has(&a, &folded));
        assert!(blobs.iter().all(|b| has(&a, b)), "kept for this pass");
        assert!(gc(&a).blobs_dropped > 0);
        let config = objects::empty_config().digest;
        assert!(!blobs.iter().any(|b| *b != config && has(&a, b)));
        assert_eq!(forms(&a, &other), (true, false));
    }
    }

    in_both_layouts! {
    /// A file whose chunks a gc has freed can be published again under another name, as long as
    /// its fold can stand in for the chunks. Otherwise the commit is refused, and the error names
    /// the first missing chunk so that the writer can send that chunk again.
    fn a_commit_takes_a_folded_file() {
        let a = Arc::new(open("fold-commit"));
        let file = published(&a, "first", BYTES);
        fold(&a, &file, BYTES);
        gc(&a);
        let object = ObjectRef {
            media_type: MANIFEST.into(),
            digest: file.clone(),
            size: 0,
        };
        let (info, _) = a.file(&object).unwrap();
        let commit = |top: &str| {
            let txn = a.begin(&publish(top)).unwrap();
            let entry = Entry {
                name: "f".into(),
                kind: Kind::File(info.clone()),
                object: object.clone(),
                mode: 0o644,
                mtime: 0,
                set: set(&txn, &["f"]),
                owner: None,
                order: None,
                origin: None,
            };
            let tree = txn.put_tree(&objects::tree(vec![entry]).unwrap()).unwrap();
            txn.commit(&tree, Retention::Keep, None, false, vk_peer::now_secs())
        };
        commit("again").unwrap();
        // Once the file is published only as `again`, a gc still keeps the file whole in its fold.
        unpublish(&a, "first");
        gc(&a);
        assert_eq!(forms(&a, &file), (false, true));

        let missing = chunks_of(&a, &file)[0].clone();
        let refused = |top| MissingObject::of(&commit(top).unwrap_err()).map(|m| m.0.clone());
        let leaf = &blobs_of_fold(&a, &file)[2];
        let leaf = crate::path_of(a.store.find_blob(digest_hex(leaf).unwrap()).unwrap().0);
        let aside = leaf.with_extension("aside");
        std::fs::rename(&leaf, &aside).unwrap();
        assert_eq!(refused("unfit"), Some(missing.clone()));
        std::fs::rename(&aside, &leaf).unwrap();
        let named = std::fs::read(tag(&a, &file)).unwrap();
        std::fs::remove_file(tag(&a, &file)).unwrap();
        assert_eq!(refused("unfolded"), Some(missing));

        // The file is unfolded after the commit finds a chunk missing, but before the commit looks
        // for the fold. The chunks are stored again by then, so the commit succeeds.
        std::fs::write(tag(&a, &file), named).unwrap();
        let (tag, unfolded) = (tag(&a, &file), Arc::clone(&a));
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

    in_both_layouts! {
    /// Only the chunks nothing but folded files hold go: not those of a file that shares a part
    /// or a chunk with one, nor those a fold holds in a raw span.
    fn a_gc_keeps_the_chunks_a_folded_file_shares() {
        let a = open("fold-shared");
        // Past what one object holds, so that both files have the same first part. The chunks
        // repeat, but the first one is in no other part.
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
            assert!(built.len() > 2, "parts");
            let _shared = a.store.lock_shared().unwrap();
            let mut held = a.reserve(a.needed(&built), false).unwrap();
            a.put_objects(&built, &mut held).unwrap();
            (info, built)
        };
        let ((info, folded), (longer_info, whole)) = (store(&bytes), store(&longer));
        assert_eq!(folded[0].digest, whole[0].digest, "a shared part");
        let parts = [&whole[0], &whole[1]].map(|p| objects::parse_part(&p.bytes).unwrap());
        assert!(!parts[1].contains(&parts[0][0]), "the first chunk is in no other part");
        let entry = |name: &str, info: &FileInfo, built: &[objects::Object], set: &ObjectRef| Entry {
            name: name.into(),
            kind: Kind::File(info.clone()),
            object: ObjectRef {
                media_type: MANIFEST.into(),
                digest: built.last().unwrap().digest.clone(),
                size: 0,
            },
            mode: 0o644,
            mtime: 0,
            set: set.clone(),
            owner: None,
            order: None,
            origin: None,
        };
        let small = b"\0\0\x01\0"; // its one chunk, of four bytes, is no other's
        let mut raw = String::new();
        name(&a, "both", |set| {
            let small = file(&a, "small", small, set);
            raw = small.object.digest.clone();
            vec![entry("a", &info, &folded, set), entry("b", &longer_info, &whole, set), small]
        });
        let digest = |built: &[objects::Object]| built.last().unwrap().digest.clone();
        let (folded, whole) = (digest(&folded), digest(&whole));
        gc(&a);
        fold(&a, &folded, &bytes);
        gc(&a);
        assert_eq!((forms(&a, &folded), forms(&a, &whole)), ((true, true), (true, false)));

        // Folded too, but for its first chunks: those stay, and the rest goes.
        let mut change = a.change_fold(&whole).unwrap().unwrap();
        let kept = change.chunks()[..100].to_vec();
        let first = Span::Raw {
            chunks: kept.clone(),
            skip: 0,
            len: 199,
        };
        let rest = span_of(&mut change, &longer[199..]);
        change.publish(vec![first, rest], &|| false).unwrap().unwrap();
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
    /// A fold that may not rebuild its file, for whatever reason, frees none of its chunks, and
    /// keeps the blobs it still has.
    fn a_fold_in_doubt_frees_no_chunk() {
        let a = open("fold-doubt");
        let whole = published(&a, "whole", BYTES);
        let other = published(&a, "other", b"another file, folded as well");
        fold(&a, &other, b"another file, folded as well");
        let good = fold(&a, &whole, BYTES);
        let blobs = blobs_of_fold(&a, &whole);
        let old = a.store.stored_fold(digest_hex(&good).unwrap()).unwrap();
        let old = old.ok().unwrap().fold;
        // Stored without the checks of publication.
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
        // Kept, tagged or not, until their case.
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
            // Its own fold is otherwise unnamed: held as by a change of it. The one of another
            // engine is of the same blobs, and keeps them.
            let unnamed = tagged.is_some() && why != "another engine";
            let _named = unnamed.then(|| hold(&blobs));
            // The tag is synced even if its fold is unfit: a power cut could else bring back the
            // one before it, whose blobs the pass frees.
            log::start();
            let policy = GcPolicy::new(DAY, Duration::ZERO, false);
            a.store.gc_plan(&policy, &mut GcReport::default()).unwrap();
            let tags = tag(&a, &whole).parent().unwrap().to_path_buf();
            // One that names no fold is a tag as any other, and goes as they do.
            let ordinary = why == "no fold object";
            assert!(ordinary || log::take().contains(&Event::SyncedDir(tags)), "{why}");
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
        // Damaged, it cannot say what it needs: the pass sweeps nothing at all.
        std::fs::write(tag(&a, &whole), &good).unwrap();
        let path = crate::path_of(a.store.find_blob(digest_hex(&good).unwrap()).unwrap().0);
        let bytes = std::fs::read(&path).unwrap();
        std::fs::write(&path, &bytes[1..]).unwrap();
        assert!(a.gc(DAY, Duration::ZERO, false).is_err());
        // Another digest in place of a leaf's still reads as a fold: it is not trusted.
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
    /// Whatever is published, uploaded or taken away between the spells of a pass, every file
    /// named then stays whole. No fold can change until the pass is over.
    fn a_pass_honours_what_changes_between_its_spells() {
        // A file folded, named by nothing when the pass plans, published again before the
        // spell of each phase.
        for at in [Phase::Folds, Phase::Sweep, Phase::Last] {
            let a = open("fold-republished");
            let (_, file) = store_file(&a, BYTES).unwrap();
            fold(&a, &file, BYTES);
            // Something to drop at the end, so every phase has a spell.
            a.put_chunk(&staging(), &digest(b"stray"), b"stray").unwrap().unwrap();
            let done = std::cell::Cell::new(false);
            let again = std::cell::RefCell::new(String::new());
            let report = pass(&a, false, &|phase| {
                if phase == at && !done.replace(true) {
                    *again.borrow_mut() = published(&a, "again", BYTES);
                    // Not spared for being fresh.
                    age(&a.root().join("blobs"), 60 * DAY);
                }
            });
            assert!(done.get(), "{at:?}");
            assert_eq!(*again.borrow(), file);
            let kept = at == Phase::Folds;
            assert_eq!(report.folds_dropped, usize::from(!kept), "{at:?}");
            assert_eq!(forms(&a, &file), (true, kept), "{at:?}");
            // It kept its chunks for the pass. The next one frees them if the fold is still there.
            gc(&a);
            assert_eq!(forms(&a, &file), (!kept, kept), "{at:?}");
        }

        // A file folded and named: taken away while the pass runs, its fold stays until the
        // next one. Changing the fold meanwhile is refused; uploading a chunk again is not.
        let a = open("fold-superseded");
        let file = published(&a, "dir", BYTES);
        fold(&a, &file, BYTES);
        let first = std::cell::Cell::new(true);
        let report = pass(&a, false, &|phase| {
            assert_ne!(phase, Phase::Folds, "no orphan");
            let mut change = a.change_fold(&file).unwrap().unwrap();
            let span = span_of(&mut change, BYTES);
            assert_eq!(change.publish(vec![span], &|| false).unwrap(), Err(FoldRefused::Busy));
            if forms(&a, &file).0 {
                assert_eq!(change.remove(&|| false).unwrap(), Err(FoldRefused::Busy));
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
        assert!(has(&a, &digest(&BYTES[..4])), "uploaded again");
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

    /// Of a fold that was replaced, only the blobs the new one does not need go.
    #[test]
    fn a_gc_frees_what_a_replaced_fold_held() {
        let a = open("fold-replaced");
        let file = published(&a, "dir", BYTES);
        fold(&a, &file, BYTES);
        gc(&a);
        let old = blobs_of_fold(&a, &file);
        REPLACE.set(true);
        let mut change = a.change_fold(&file).unwrap().unwrap();
        let mut spans = vec![span_of(&mut change, &BYTES[..16])];
        spans.push(span_of(&mut change, &BYTES[16..]));
        let two = spans.clone();
        assert!(change.publish(spans, &|| false).unwrap().is_ok());
        assert_eq!(gc(&a).blobs_dropped, 0, "a live change's lease");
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
    /// A reader's lease keeps the chunks a fold stands in for, and the blobs of a fold that
    /// went. The first gc after the reader is gone frees them.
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
        // A reader killed without a destructor leaves its file, unlocked.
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
    /// A dry run tells what the pass then does with a sound fold, one whose file nothing names,
    /// and one that lacks a blob.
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
    /// Whatever spell a pass is cut short at, each file that something names is whole in one form
    /// at least, and the passes that follow finish.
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

    /// The hub's gc, `vk-registry gc --config` and `vk-registry gc --root` free the same of an
    /// artifact store. Without the marker that says it is one, both forms stay.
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
                // The hub's and the config's compact the directories first, which puts the marker
                // back: without it, only the store's own gc can be tried.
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

    in_both_layouts! {
    /// A size cap drops no fold, and drops no tag for chunks that a fold frees. The size it
    /// reports is what the store then holds.
    fn a_size_cap_counts_what_folds_free() {
        let a = open("fold-cap");
        let bytes: Vec<u8> = (0..40u8).flat_map(|i| [i, 1, 2, 3]).collect();
        let file = published(&a, "dir", &bytes);
        let layer = a.store.put_blob(&[7; 100]).unwrap();
        let idle = serde_json::json!({
            "schemaVersion": 2,
            "layers": [{"mediaType": "x", "digest": layer, "size": 100}],
        });
        a.store
            .put_manifest("plain/idle", "t", crate::DEFAULT_MANIFEST_TYPE, idle.to_string().as_bytes())
            .unwrap();
        fold(&a, &file, &bytes);
        // Its fold's blobs outlast the first pass, and count as staying.
        let (_, orphan) = store_file(&a, b"named by nothing").unwrap();
        fold(&a, &orphan, b"named by nothing");
        age(a.root(), 60 * DAY);
        let used = || {
            let mut used = 0;
            for sub in ["blobs/sha256", "blobs/zstd"] {
                used += crate::artifacts::allocated(&a.store.root.at(sub), a.is_sharded()).unwrap();
            }
            used
        };
        let capped = |max_bytes: u64, dry_run: bool| {
            let policy = GcPolicy {
                retention: None,
                max_bytes: Some(max_bytes),
                ..GcPolicy::new(DAY, Duration::ZERO, dry_run)
            };
            match a.store.gc_with(&policy).unwrap() {
                GcOutcome::Done(r) => r,
                GcOutcome::Busy => panic!("the lock was free"),
            }
        };
        let before = used();
        let freed: u64 = chunks_of(&a, &file)
            .iter()
            .map(|c| crate::disk_bytes(&a.store.find_blob(&c[7..]).unwrap().0.at().unwrap()))
            .sum();
        // To the byte: a cap of what the pass leaves drops no tag, and one of a byte less does.
        let left = capped(u64::MAX, true).bytes_after.unwrap();
        assert_eq!(capped(left, true).tags_capped, 0);
        assert_eq!(capped(left - 1, true).tags_capped, 1);
        // A cap the folded chunks alone meet.
        let r = capped(before - freed, false);
        assert_eq!((r.tags_capped, r.folds_dropped, r.bytes_before), (0, 1, Some(before)));
        assert_eq!(forms(&a, &file), (false, true));
        assert!(has(&a, &layer));
        assert_eq!(r.bytes_after, Some(used()));
        let r = capped(0, false);
        assert_eq!((r.tags_capped, r.folds_dropped), (1, 0));
        assert!(!has(&a, &layer));
        assert_eq!(forms(&a, &file), (false, true));
        assert_eq!(r.bytes_after, Some(used()));
    }
    }

    /// Chunks that the pass will keep are not weighed as freed, so a cap they could meet drops
    /// what it may instead: those of a file whose fold is damaged, or, while an object is
    /// missing, of any.
    #[test]
    fn a_size_cap_counts_only_what_folds_do_free() {
        for hurt in ["a leaf", "a tree", "a part of a fold"] {
            let a = open("fold-cap-damaged");
            let file = published(&a, "dir", BYTES);
            let layer = a.store.put_blob(&[7; 100]).unwrap();
            let idle = serde_json::json!({
                "schemaVersion": 2,
                "layers": [{"mediaType": "x", "digest": layer, "size": 100}],
            });
            let ctype = crate::DEFAULT_MANIFEST_TYPE;
            a.store
                .put_manifest("plain/idle", "t", ctype, idle.to_string().as_bytes())
                .unwrap();
            fold(&a, &file, BYTES);
            published(&a, "other", b"another file");
            let large_file = published_whole(&a, "large", &large());
            fold(&a, &large_file, &large());
            match hurt {
                "a leaf" => {
                    let leaf = digest_hex(&blobs_of_fold(&a, &file)[1])
                        .unwrap()
                        .to_string();
                    let leaf = crate::path_of(a.store.find_blob(&leaf).unwrap().0);
                    std::fs::write(&leaf, [0; 17]).unwrap();
                }
                "a tree" => {
                    let (record, _) = a.current(&publish("other")).unwrap().unwrap();
                    let record: serde_json::Value =
                        serde_json::from_slice(&blob(&a, &record).unwrap()).unwrap();
                    take_out(&a, record["manifests"][0]["digest"].as_str().unwrap());
                }
                _ => {
                    take_out(&a, &parts_of_fold(&a, &large_file)[0]);
                }
            }
            age(a.root(), 60 * DAY);
            let gc = |max_bytes: Option<u64>, dry_run: bool| {
                let policy = GcPolicy {
                    retention: None,
                    max_bytes,
                    ..GcPolicy::new(DAY, Duration::ZERO, dry_run)
                };
                match a.store.gc_with(&policy).unwrap() {
                    GcOutcome::Done(r) => r,
                    GcOutcome::Busy => panic!("the lock was free"),
                }
            };
            // What the pass leaves with no tag dropped, to the byte.
            let all = gc(Some(u64::MAX), true);
            let left = all.bytes_after.unwrap();
            assert_eq!(all.bytes_before.unwrap() - left, gc(None, true).bytes_freed);
            assert_eq!(gc(Some(left), true).tags_capped, 0, "{hurt}");
            assert_eq!(gc(Some(left - 1), true).tags_capped, 1, "{hurt}");
            gc(Some(left - 1), false);
            assert!(!has(&a, &layer), "{hurt}");
            let kept = hurt != "a part of a fold";
            assert_eq!(chunks_whole(&a, &file), kept, "{hurt}");
        }
    }

    /// A pass reads a fold's blobs once, weighed for a cap or not, and only while a chunk that
    /// nothing else keeps is stored.
    #[test]
    fn a_pass_reads_a_fold_once() {
        for max_bytes in [None, Some(0)] {
            let a = open("fold-read-once");
            let file = published(&a, "dir", BYTES);
            fold(&a, &file, BYTES);
            let leaf = blobs_of_fold(&a, &file)[1].clone();
            let leaf = a.store.find_blob(digest_hex(&leaf).unwrap()).unwrap().0;
            let leaf = Event::Synced(crate::path_of(leaf));
            for reads in [1, 0] {
                age(a.root(), 60 * DAY);
                let policy = GcPolicy {
                    max_bytes,
                    ..GcPolicy::new(DAY, Duration::ZERO, false)
                };
                log::start();
                a.store.gc_plan(&policy, &mut GcReport::default()).unwrap();
                let read = log::take().iter().filter(|e| **e == leaf).count();
                assert_eq!(read, reads, "{max_bytes:?}");
                gc(&a);
            }
        }
    }

    /// A pass confined to a repository drops no other's fold.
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

    /// Statistics count a folded file's content once, where it is named, and the folds as one
    /// repository, whichever form is stored.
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
        for _ in 0..2 {
            let s = a.store.stats().unwrap();
            assert_eq!(s.logical_naive, before.logical_naive);
            assert_eq!(s.total_tags, before.total_tags + 2);
            assert_eq!(s.repos.len(), before.repos.len() + 1);
            let folds = s.repos.iter().find(|r| r.name == "folds").unwrap();
            assert_eq!((folds.tags, folds.logical_bytes), (2, 0));
            assert_eq!(
                s.referenced_ondisk,
                s.identity_bytes + s.zstd_bytes,
                "none unreferenced"
            );
            gc(&a);
        }
        assert_eq!(forms(&a, &one), (false, true));
    }

    /// The pass ends on a blob of a fold that it cannot look at, which may be there or not.
    #[test]
    fn a_gc_ends_on_a_fold_it_cannot_check() {
        let a = open("fold-unreadable");
        let file = published(&a, "dir", BYTES);
        let good = fold(&a, &file, BYTES);
        let path = tag(&a, &file);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), good);
        let policy = GcPolicy::new(DAY, Duration::ZERO, false);
        let plan = a.store.gc_plan(&policy, &mut GcReport::default()).unwrap();
        let hex = digest_hex(&file).unwrap();
        let check = || a.store.fold_stands_in(hex, &plan.folds[&Hex::of(hex)]);
        assert!(check().unwrap().is_some());
        for blob in &blobs_of_fold(&a, &file) {
            // Its shard leads to itself.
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
        assert!(check().unwrap().is_some());
        assert!(forms(&a, &file).0);
    }

    /// Before it frees a chunk, a gc marks and makes durable all that it found the fold to need,
    /// even what its walk of the tags missed: a part uploaded again since, say.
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
        plan.folds.values().for_each(|f| f.whole.set(None));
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

    /// A part of a file's only form, missing when the gc plans, is uploaded again before the
    /// sweep: what it names stays, and the file is whole again.
    #[test]
    fn a_pass_keeps_a_fold_made_whole_again_while_it_runs() {
        let a = open("fold-part-back");
        let file = published_whole(&a, "dir", &large());
        fold(&a, &file, &large());
        gc(&a);
        assert_eq!(forms(&a, &file), (false, true));
        let part = parts_of_fold(&a, &file)[0].clone();
        let held = take_out(&a, &part);
        pass_with_back(&a, &part, &held);
        assert_eq!(forms(&a, &file), (false, true));
    }

    /// While an object a directory needs is missing, the pass drops no fold and frees no chunk of
    /// a folded file: the object may name the file, and come back while the pass runs.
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
        // Something to sweep, so the pass has a spell for it.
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

        // Back before the listing already, as the walk has gone by.
        let path = a.store.find_blob(digest_hex(&tree).unwrap()).unwrap().0;
        std::fs::remove_file(crate::path_of(path)).unwrap();
        let policy = GcPolicy::new(DAY, Duration::ZERO, false);
        let mut plan = a.store.gc_plan(&policy, &mut GcReport::default()).unwrap();
        assert!(plan.broken);
        let hidden = plan.marked.contains(&Hex::of(digest_hex(&file).unwrap()));
        assert!(hidden, "kept with its fold");
        plan.broken = false;
        plan.absent.clear();
        a.store.put_blob(b"no manifest").unwrap();
        a.store.put_blob(&held).unwrap();
        a.store
            .note_missing(vec![digest(b"no manifest")[7..].into()], &mut plan)
            .unwrap();
        assert!(!plan.broken && plan.absent.is_empty(), "it lists nothing");
        a.store
            .note_missing(vec![tree[7..].into()], &mut plan)
            .unwrap();
        assert!(plan.broken, "it hid what it lists");
        assert!(plan.absent.contains(&tree[7..]), "to walk");
    }

    /// Take the blob `digest` out of the store: its bytes.
    fn take_out(a: &Artifacts, digest: &str) -> Vec<u8> {
        let held = blob(a, digest).unwrap();
        let path = a.store.find_blob(digest_hex(digest).unwrap()).unwrap().0;
        std::fs::remove_file(crate::path_of(path)).unwrap();
        held
    }

    /// A pass with `held` stored again under `digest` before the sweep, none of the store's
    /// blobs fresh.
    fn pass_with_back(a: &Artifacts, digest: &str, held: &[u8]) -> GcReport {
        let done = std::cell::Cell::new(false);
        let report = pass(a, false, &|phase| {
            if phase == Phase::Sweep && !done.replace(true) {
                a.put_chunk(&staging(), digest, held).unwrap().unwrap();
                age(&a.root().join("blobs"), 60 * DAY);
            }
        });
        assert!(done.get());
        report
    }

    /// Bytes whose fold takes more leaves than one object names.
    fn large() -> Vec<u8> {
        (0u32..30_000)
            .flat_map(|i| (i % 1088).to_le_bytes())
            .collect()
    }

    /// The parts of the fold tagged for `file`.
    fn parts_of_fold(a: &Artifacts, file: &str) -> Vec<String> {
        let named = std::fs::read_to_string(tag(a, file)).unwrap();
        let root = fold::parse(&blob(a, &named).unwrap()).unwrap();
        assert!(root.parts().len() > 1);
        root.parts().iter().map(|p| p.digest.clone()).collect()
    }

    /// While the record a tag names is missing, the only form of a file that it names stays: the
    /// record may be back before the pass ends.
    #[test]
    fn a_pass_over_a_missing_record_touches_no_fold() {
        let a = open("fold-record");
        let file = published(&a, "dir", BYTES);
        fold(&a, &file, BYTES);
        gc(&a);
        assert_eq!(forms(&a, &file), (false, true));
        let (record, _) = a.current(&publish("dir")).unwrap().unwrap();
        let held = take_out(&a, &record);
        // The tag alone says how long the record is kept, now: not idle for longer than that.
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

    /// A part of a fold is as much looked for while another directory is broken.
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
        pass_with_back(&a, &part, &held);
        assert_eq!(forms(&a, &file), (false, true));
    }

    /// A part of the file, missing as the pass plans, keeps its chunks once back.
    #[test]
    fn a_pass_keeps_the_chunks_of_a_file_part_that_comes_back() {
        let a = open("fold-file-part");
        let bytes: Vec<u8> = (0u16..9000).flat_map(|i| (i / 8).to_le_bytes()).collect();
        let file = published_as(&a, "dir", &bytes, 2);
        fold(&a, &file, &bytes);
        // Unfit to stand in for the chunks, which are all there is.
        take_out(&a, &blobs_of_fold(&a, &file)[1]);
        let root = blob(&a, &file).unwrap();
        let FileBody::Parts(parts) = objects::parse_file(&root).unwrap().1 else {
            panic!("parts")
        };
        let part = parts[1].0.digest.clone();
        let held = take_out(&a, &part);
        pass_with_back(&a, &part, &held);
        assert_eq!(forms(&a, &file), (true, false));
    }

    /// What the fold of a file nothing names lacks tells nothing of other files: the pass drops
    /// it, and frees what other folds stand in for.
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

    /// The tag of a fold whose file nothing reaches yet is synced as well: the file may be named
    /// again while the pass runs.
    #[test]
    fn a_pass_syncs_the_tag_of_every_fold() {
        let a = open("fold-tags");
        let (_, file) = store_file(&a, BYTES).unwrap();
        fold(&a, &file, BYTES);
        log::start();
        let policy = GcPolicy::new(DAY, Duration::ZERO, false);
        a.store.gc_plan(&policy, &mut GcReport::default()).unwrap();
        let tag = tag(&a, &file);
        let events = log::take();
        let at = events.iter().position(|e| *e == Event::Synced(tag.clone()));
        let tags = Event::SyncedDir(tag.parent().unwrap().to_path_buf());
        assert!(events[at.unwrap()..].contains(&tags));
    }

    /// A chunk that is the only good form of a file does not go for a damaged fold, even when
    /// uploaded once the pass has marked what tags reach.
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

    /// If the new fold's object is already stored, but damaged, the old fold stays.
    #[test]
    fn a_fold_that_does_not_read_back_replaces_none() {
        REPLACE.set(true);
        let a = open("fold-read-back");
        let (_, file) = store_file(&a, BYTES).unwrap();
        let mut change = a.change_fold(&file).unwrap().unwrap();
        let spans = vec![
            span_of(&mut change, &BYTES[..16]),
            span_of(&mut change, &BYTES[16..]),
        ];
        let two = change.publish(spans.clone(), &|| false).unwrap().unwrap();
        let one = fold(&a, &file, BYTES);
        let path = a.store.find_blob(digest_hex(&two).unwrap()).unwrap().0;
        std::fs::write(crate::path_of(path), &one).unwrap();
        assert!(change.publish(spans, &|| false).is_err());
        assert_eq!(std::fs::read_to_string(tag(&a, &file)).unwrap(), one);
        assert_eq!(forms(&a, &file), (true, true));
    }

    /// A lease names each blob once, however many times the file or its fold does, so that a file
    /// of many repeated chunks does not pass the lease's limit.
    #[test]
    fn a_change_leases_each_blob_once() {
        let a = open("fold-repeats");
        let bytes = [7; 4000];
        let (_, file) = store_file(&a, &bytes).unwrap();
        fold(&a, &file, &bytes);
        REPLACE.set(true);
        let mut change = a.change_fold(&file).unwrap().unwrap();
        assert_eq!(change.chunks().len(), 1000);
        for _ in 0..2 {
            let span = span_of(&mut change, &bytes);
            change.publish(vec![span], &|| false).unwrap().unwrap();
        }
        let leases = std::fs::read_dir(a.root().join("leases")).unwrap();
        let named: String = leases
            .map(|l| std::fs::read_to_string(l.unwrap().path()).unwrap())
            .collect();
        let named: Vec<&str> = named.split_whitespace().collect();
        let once: HashSet<&&str> = named.iter().collect();
        assert_eq!(named.len(), once.len());
    }

    /// An image tagged where a fold would be is kept or dropped as any image.
    #[test]
    fn a_gc_drops_only_folds_as_folds() {
        let a = open("fold-image");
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
        let stats = a.store.stats().unwrap();
        let told = stats.repos.iter().find(|r| r.name == name).unwrap();
        assert!(told.logical_bytes >= 5);
        let large = a.store.put_blob(&vec![b' '; crate::MAX_MANIFEST_BYTES + 1]);
        assert!(
            !a.store
                .is_fold(digest_hex(&large.unwrap()).unwrap())
                .unwrap()
        );
    }

    /// The fold of a file nothing reaches stays if its tag changed since the pass read it.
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

    /// Whether anything reaches a file is told by its whole digest. A collision of the marks'
    /// hashes can only keep a blob too many.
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
        // Planned again as if the hashes of the orphan and of a chunk were those of marked
        // blobs.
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

    /// Do what a power cut may: take away the names that `events` leave unsynced, and put `old`,
    /// what the tag `tag` held before, back if its replacement or removal was not synced.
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

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Change {
        Fold,
        Refold,
        Unfold,
    }

    #[test]
    fn a_crash_while_folding_leaves_the_file_whole() {
        crash_everywhere(Change::Fold);
    }

    #[test]
    fn a_crash_while_replacing_a_fold_leaves_the_file_whole() {
        crash_everywhere(Change::Refold);
    }

    #[test]
    fn a_crash_while_unfolding_leaves_the_file_whole() {
        crash_everywhere(Change::Unfold);
    }

    /// Stopped at any step, with a power cut or without, `change` leaves the file whole in one
    /// form at least. It stays so through the gcs of no grace that follow, and through a power cut
    /// after the first of them.
    fn crash_everywhere(change: Change) {
        REPLACE.set(change == Change::Refold);
        let base = crate::testtmp::root().join(format!("artifact-folds-crash-{change:?}"));
        // As in the crash tests of directories, a directory of its own for each run.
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
        let run = |a: &Artifacts, file: &str| -> Result<()> {
            let mut c = a.change_fold(file)?.context("stored")?;
            if change == Change::Unfold {
                for chunk in BYTES.chunks(4) {
                    c.put(chunk)?.expect("room");
                }
                c.remove(&|| true)?.expect("removed");
                return Ok(());
            }
            let cut = if change == Change::Fold { 0 } else { 16 };
            let mut spans = Vec::new();
            for part in [&BYTES[..cut], &BYTES[cut..]] {
                if part.is_empty() {
                    continue;
                }
                spans.push(try_span_of(&mut c, part)?);
            }
            c.publish(spans, &|| false)?.expect("published");
            Ok(())
        };
        let (_, a, file, _) = fresh("count");
        log::start();
        run(&a, &file).unwrap();
        let points = log::take().len();
        assert!(points > 10, "{points}");
        drop(a);
        for n in 1..=points {
            for power_cut in [false, true] {
                let case = format!("{change:?} {n}/{points} {power_cut}");
                let (d, a, file, old) = fresh(&format!("{n}-{power_cut}"));
                let (old, tag) = (old.as_deref(), tag(&a, &file));
                log::start();
                log::crash_after(n);
                if let Err(e) = run(&a, &file) {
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
                whole("found");
                // What the pass syncs as it plans, on this thread for the log to see; the
                // pass then frees what that plan would.
                age(a.root(), 60 * DAY);
                log::start();
                let policy = GcPolicy::new(7 * DAY, Duration::ZERO, false);
                a.store.gc_plan(&policy, &mut GcReport::default()).unwrap();
                events.extend(log::take());
                gc(&a);
                whole("collected");
                cut_power(events, &tag, old);
                whole("collected, then cut");
                gc(&a);
                gc(&a);
                whole("collected again");
                // An unfold cut short of its last sync may leave the tag of a fold since
                // collected; the chunks are then there, and stay.
                if change != Change::Unfold {
                    assert_eq!(forms(&a, &file).1, tag.exists(), "{case}");
                }
            }
        }
        let _ = std::fs::remove_dir_all(&base);
    }
    /// The last release that knows nothing of folds, and the sha256 its GitHub release
    /// publishes beside `vk-registry`.
    pub(crate) const BEFORE_FOLDS: (&str, &str) = (
        "0.142.0",
        "48bf02584c622cce0a963f13bb4158791d8c565a8104d84b5335a1d334de1896",
    );

    in_both_layouts! {
    /// The gc of the release before folds, by `--root` and by `--config`, keeps every file in the
    /// forms it is in, a fold's parts included. A fold whose file nothing names stays too, for
    /// this release to collect. `VK_REGISTRY_BEFORE_FOLDS` may name another file than
    /// [`released_binary`] takes.
    #[ignore = "needs vk-registry 0.142.0"]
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
        // Of more leaves than one object names.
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

        // Back on this release.
        let why = a.unfold_file(&folded, &rebuild::worker::tests::patiently()).unwrap_err();
        assert!(why.to_string().contains("run a gc"), "{why:#}");
        assert_eq!(gc(&a).folds_dropped, 1);
        gc(&a);
        assert!(!has(&a, &blobs[1]), "its first leaf");
        assert_eq!(
            state(),
            [(true, false), (false, false), (false, true), (false, true)]
        );
    }
    }
}
