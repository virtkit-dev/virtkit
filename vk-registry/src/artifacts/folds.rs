//! Folds in the store ([`objects::fold`]). A fold is a second form of a file, published beside the
//! file object. It is removed only once the file's own chunks are stored again. No fold changes
//! while a gc runs.

use std::collections::HashSet;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};

use super::dirs::CURRENT;
use super::durable::SyncRun;
use super::files::MAX_CHUNK;
use super::import::sums::MAX_SUMS;
use super::objects::fold::{self, Fold, Span};
use super::objects::{self, Chunk, FileBody, FileInfo, MAX_OBJECT, ObjectRef};
use super::{Artifacts, Reservation, WriteRefused, durable};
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

    /// Read the fold object `named` and the file object `file`, and check that the fold can replace
    /// the chunks of the file. Both must match their digests, the fold must be a fold of this
    /// file, this release must have the engine of the fold, and every blob of the fold must be
    /// stored. The content of the blobs is not checked. Whoever published the fold checked that the
    /// blobs rebuild the file.
    pub(crate) fn check_fold(&self, file: &str, named: &str) -> Result<Held<Fold>> {
        let StoredFold { fold, objects } = match self.stored_fold(named)? {
            Ok(fold) => fold,
            Err(why) => return Ok(Err(why)),
        };
        if digest_hex(&fold.file) != Some(file) {
            return Ok(Err(format!(
                "the fold is the fold of another file, {}",
                fold.file
            )));
        }
        if let Some(engine) = fold.unknown_engine() {
            return Ok(Err(format!(
                "the fold needs {engine}, which this release does not have"
            )));
        }
        let stored = match self.stored_file(file)? {
            Ok(stored) => stored,
            Err(why) => return Ok(Err(why)),
        };
        if let Err(e) = fold.check_against(&stored.info, &stored.chunks) {
            return Ok(Err(format!("{e:#}")));
        }
        let objects = stored.objects.iter().chain(&objects).map(String::as_str);
        // A fold may name a blob many times.
        let needed: HashSet<&str> = objects.chain(hexes(fold.blobs())).collect();
        if let Some(hex) = self.first_missing(needed)? {
            return Ok(Err(not_stored(hex)));
        }
        Ok(Ok(fold))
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
    /// The file's own chunks, stored or not.
    pub fn chunks(&self) -> &[Chunk] {
        &self.chunks
    }

    /// Lease the blobs `hexes`. `shared` is the store lock under which the caller found these
    /// blobs, or is about to write them.
    fn hold<'h>(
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
    pub fn reserve(&mut self, bytes: u64) -> std::result::Result<(), FoldRefused> {
        self.held = None;
        self.held = Some(self.artifacts.reserve(bytes, true)?);
        Ok(())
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

    /// Publish the fold of `spans` for the file, and return the digest of the fold. The file must
    /// have no fold yet. Before calling `publish`, the caller must read these blobs back from the
    /// store, rebuild the file from them, and check its size and sha256. `publish` checks only that
    /// the blobs have the right lengths and fit together.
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
        let small = MAX_SUMS;
        #[cfg(test)]
        let small = if tests::FOLD_SMALL.get() { 0 } else { small };
        if self.info.size <= small {
            return Ok(Err(FoldRefused::Small));
        }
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
            if c.size > MAX_CHUNK as u64 || a.store.blob_len(hex)? != Some(c.size) {
                return missing();
            }
            let Some(raw) = a.store.get_blob(hex)? else {
                return missing();
            };
            ensure!(
                crate::sha256_hex_raw(&raw) == hex,
                "the chunk {} of the file is damaged, so the file's fold was not removed",
                c.digest
            );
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
fn tag_at(tag: &vk_fs::At<'_>) -> Result<Option<Vec<u8>>> {
    match tag.read() {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {tag}")),
    }
}

/// Make it durable that there is no tag at `tag`, whose directory is gone too: a gc removes empty
/// directories and does not sync that. Syncs the nearest directory above the tag that still exists.
fn sync_absence(tag: &vk_fs::At<'_>) -> Result<()> {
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
fn fold_named(named: &[u8]) -> Option<&str> {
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

    use super::super::dirs::MissingObject;
    use super::super::dirs::tests::{
        Durability, age, entry, open, open_at, publish, set, store_file,
    };
    use super::super::durable::log::{self, Event};
    use super::super::objects::fold::Engine;
    use super::super::objects::{Entry, Retention};
    use super::*;

    const DAY: Duration = Duration::from_secs(86_400);

    std::thread_local! {
        /// Whether files of up to [`MAX_SUMS`] may be folded, as most of these tests do.
        pub(super) static FOLD_SMALL: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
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
    fn fold(a: &Artifacts, file: &str, bytes: &[u8]) -> String {
        let mut change = a.change_fold(file).unwrap().unwrap();
        let span = span_of(&mut change, bytes);
        change.publish(vec![span], &|| true).unwrap().unwrap()
    }

    fn has(a: &Artifacts, digest: &str) -> bool {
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
        assert_eq!(change.reserve(a.cap), Err(FoldRefused::Full));
        assert_eq!(usage(), (used, 0));
        change.reserve(a.cap - used).unwrap();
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
        assert!(has(&a, &fold) && span.blobs().all(|b| has(&a, &b.digest)));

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
    fn name(a: &Artifacts, top: &str, entries: impl FnOnce(&ObjectRef) -> Vec<Entry>) {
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
}
