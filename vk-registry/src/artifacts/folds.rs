//! Folds in the store ([`objects::fold`]): a file's second form published beside the file
//! object, replaced, or removed once the file's own chunks are back. None changes while a gc
//! runs.

use std::collections::HashSet;

use anyhow::{Context, Result, bail, ensure};

use super::dirs::CURRENT;
use super::files::MAX_CHUNK;
use super::import::sums::MAX_SUMS;
use super::objects::fold::{self, Fold, Span};
use super::objects::{self, Chunk, FileBody, FileInfo, MAX_OBJECT};
use super::{Artifacts, WriteRefused, durable};
use crate::{GC_LOCK, Hex, Lease, LockGuard, STORE_LOCK, Store, Wait, digest_hex};

/// Why a fold was left as it was.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FoldRefused {
    /// A gc runs, or the store lock is held: try again later.
    Busy,
    /// The store is at its cap.
    Full,
    /// The registry is handing over: retry.
    HandingOver,
    /// The file is revoked.
    Revoked,
    /// The file is small enough to be read as a checksum file, and keeps its chunks for that.
    Small,
    /// The store does not hold this digest, or holds a blob of another length under it.
    Missing(String),
}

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
}

impl Artifacts {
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

impl FoldChange<'_> {
    /// The file's size and sha256.
    pub fn info(&self) -> &FileInfo {
        &self.info
    }

    /// The file's own chunks, stored or not.
    pub fn chunks(&self) -> &[Chunk] {
        &self.chunks
    }

    /// Lease `hexes`, under the store lock `shared` they were found or are written under.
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

    /// Store the blob `raw` durably: a recipe, a leaf, or a chunk of the file put back.
    pub fn put(&mut self, raw: &[u8]) -> Result<std::result::Result<Chunk, FoldRefused>> {
        let a = self.artifacts;
        let hex = crate::sha256_hex_raw(raw);
        let _writing = match a.writing() {
            Ok(w) => w,
            Err(r) => return Ok(Err(r.into())),
        };
        let (path, bytes, need) = a.stored_form(&hex, raw)?;
        let mut held = match a.reserve(need, true) {
            Ok(r) => r,
            Err(r) => return Ok(Err(r.into())),
        };
        let shared = a.store.lock_shared()?;
        self.hold(&shared, [&hex])?;
        if let Err(e) = a.put_blob(&hex, &path, &bytes, &mut held) {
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

    /// Publish the fold of `spans`, in place of the one the file has, if any: its digest. The
    /// caller must first have rebuilt the file from these very blobs, read back from the store,
    /// and found its size and sha256: this checks the blobs' lengths and how they fit together,
    /// not what they rebuild. The blobs are durable before the tag names the fold, and the tag is
    /// before this returns. No gc, whichever release's, runs while the tag changes.
    pub fn publish(
        &mut self,
        spans: Vec<Span>,
        wait: Wait,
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
            bail!("a fold for {engine}, unknown to this release");
        }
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
        let mut held = match a.reserve(a.needed(&objects), true) {
            Ok(r) => r,
            Err(r) => return Ok(Err(r.into())),
        };
        let locks = match self.lock(wait)? {
            Ok(locks) => locks,
            Err(r) => return Ok(Err(r)),
        };
        if a.revocations()?.revoked(&self.info.sha256) {
            return Ok(Err(FoldRefused::Revoked));
        }
        if let Some(hex) = a.store.first_missing(hexes(blobs))? {
            return Ok(Err(FoldRefused::Missing(format!("sha256:{hex}"))));
        }
        if let Err(e) = a.put_objects(&objects, &mut held) {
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
        let repository = fold::repository(&self.file)?;
        durable::replace(
            &durable::place(&a.store.tag_path(&repository, CURRENT))?,
            digest.as_bytes(),
            &a.store.uploads()?,
        )?;
        drop(locks);
        Ok(Ok(digest))
    }

    /// Remove the file's fold, once every chunk of the file is stored again: each is read, checked
    /// against its digest and made durable before the tag goes. Returns whether there was a
    /// fold; either way, its absence is then durable.
    pub fn remove(&mut self, wait: Wait) -> Result<std::result::Result<bool, FoldRefused>> {
        let a = self.artifacts;
        let mut seen = HashSet::new();
        for c in &self.chunks {
            if !seen.insert(c) {
                continue;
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
        let locks = match self.lock(wait)? {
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
            Ok(()) => {
                durable::log::event(durable::log::Event::Removed(dir.shown().join(&name)))?;
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e).with_context(|| format!("removing {tag}")),
        };
        // Also when it was gone already: a crash may have come before that was synced.
        durable::sync_dir(&dir)?;
        drop(locks);
        Ok(Ok(removed))
    }

    /// The locks a fold's tag changes under, the gc's first, so that no pass has planned on the
    /// fold there was. The file object is checked again under them.
    fn lock(&self, wait: Wait) -> Result<std::result::Result<Locks<'_>, FoldRefused>> {
        let a = self.artifacts;
        let Some(gc) = a.store.lock_for(GC_LOCK, libc::LOCK_EX, wait)? else {
            return Ok(Err(FoldRefused::Busy));
        };
        let writing = match a.writing() {
            Ok(w) => w,
            Err(r) => return Ok(Err(r.into())),
        };
        let Some(shared) = a.store.lock_for(STORE_LOCK, libc::LOCK_SH, wait)? else {
            return Ok(Err(FoldRefused::Busy));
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

fn hexes_of(objects: &[objects::Object]) -> impl Iterator<Item = &str> {
    objects.iter().filter_map(|o| digest_hex(&o.digest))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use super::super::dirs::tests::{Durability, age, open, store_file};
    use super::super::durable::log::{self, Event};
    use super::super::objects::fold::Engine;
    use super::*;

    pub(crate) const DAY: Duration = Duration::from_secs(86_400);

    std::thread_local! {
        /// Whether files of up to [`MAX_SUMS`] may be folded, as most of these tests do.
        pub(super) static FOLD_SMALL: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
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
        change.publish(vec![span], Wait::Try).unwrap().unwrap()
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
    fn store_cut(a: &Artifacts, bytes: &[u8], cut: usize) -> (FileInfo, objects::ObjectRef) {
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
        let digest = change.publish(vec![span], Wait::Try).unwrap().unwrap();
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
        assert_eq!(change.remove(Wait::Try).unwrap(), Ok(true));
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
            change.publish(spans(), Wait::Try).unwrap(),
            Err(FoldRefused::Busy)
        );
        assert_eq!(change.remove(Wait::Try).unwrap(), Err(FoldRefused::Busy));
        drop(gc);
        assert!(a.stop_writes(Duration::from_secs(1)));
        let handing_over = Err(FoldRefused::HandingOver);
        assert_eq!(change.publish(spans(), Wait::Try).unwrap(), handing_over);
        assert_eq!(
            change.remove(Wait::Try).unwrap(),
            Err(FoldRefused::HandingOver)
        );
        assert_eq!(change.put(b"more").unwrap(), Err(FoldRefused::HandingOver));
        a.resume_writes();

        // Spans short of the file, for another engine, or with a blob that is missing or of
        // another length.
        assert!(change.publish(vec![rest.clone()], Wait::Try).is_err());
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
        assert!(change.publish(other(newer, vec![]), Wait::Try).is_err());
        let leaf = Chunk {
            digest: absent.clone(),
            size: 1,
        };
        let refused = change.publish(other(Engine::current(), vec![leaf]), Wait::Try);
        assert_eq!(refused.unwrap(), Err(FoldRefused::Missing(absent)));
        let short = Chunk {
            size: recipe.size - 1,
            ..recipe.clone()
        };
        let refused = change.publish(other(Engine::current(), vec![short]), Wait::Try);
        assert_eq!(
            refused.unwrap(),
            Err(FoldRefused::Missing(recipe.digest.clone()))
        );
        // A recipe blob that is none, and one for more leaves than the span has.
        let Span::Folded { leaves, .. } = rest.clone() else {
            unreachable!()
        };
        let fewer = other(Engine::current(), leaves[1..].to_vec());
        assert!(change.publish(fewer, Wait::Try).is_err());
        let none = Span::Folded {
            recipe: change.put(RECIPE).unwrap().unwrap(),
            engine: Engine::current(),
            leaves,
            output: output.clone(),
        };
        let none = vec![raw.clone(), none];
        assert!(change.publish(none, Wait::Try).is_err());
        assert_eq!(current(), old);

        let new = change.publish(spans(), Wait::Try).unwrap().unwrap();
        assert_ne!(new, old);
        assert_eq!(current(), new);
        assert_eq!(forms(&a, &file), (true, true));

        a.revoke(&crate::sha256_hex_raw(BYTES), "test")
            .unwrap()
            .unwrap();
        assert_eq!(
            change.publish(spans(), Wait::Try).unwrap(),
            Err(FoldRefused::Revoked)
        );
        assert_eq!(current(), new);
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
            let made = change.publish(vec![raw], Wait::Try).unwrap();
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
            change.remove(Wait::Try).unwrap(),
            Err(FoldRefused::Missing(chunk.digest.clone()))
        );
        std::fs::write(&path, b"else").unwrap();
        assert!(change.remove(Wait::Try).is_err());
        assert!(tag(&a, &file).exists());
        std::fs::remove_file(&path).unwrap();
        assert_eq!(change.put(&bytes).unwrap().unwrap(), chunk);
        assert_eq!(change.remove(Wait::Try).unwrap(), Ok(true));
        assert!(!tag(&a, &file).exists());
        assert_eq!(forms(&a, &file), (true, false));
        assert_eq!(change.remove(Wait::Try).unwrap(), Ok(false));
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
        let fold = change.publish(vec![span.clone()], Wait::Try).unwrap().unwrap();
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

    /// If the new fold's object is already stored, but damaged, the old fold stays.
    #[test]
    fn a_fold_that_does_not_read_back_replaces_none() {
        let a = open("fold-read-back");
        let (_, file) = store_file(&a, BYTES).unwrap();
        let mut change = a.change_fold(&file).unwrap().unwrap();
        let spans = vec![
            span_of(&mut change, &BYTES[..16]),
            span_of(&mut change, &BYTES[16..]),
        ];
        let two = change.publish(spans.clone(), Wait::Try).unwrap().unwrap();
        let one = fold(&a, &file, BYTES);
        let path = a.store.find_blob(digest_hex(&two).unwrap()).unwrap().0;
        std::fs::write(crate::path_of(path), &one).unwrap();
        assert!(change.publish(spans, Wait::Try).is_err());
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
        let mut change = a.change_fold(&file).unwrap().unwrap();
        assert_eq!(change.chunks().len(), 1000);
        for _ in 0..2 {
            let span = span_of(&mut change, &bytes);
            change.publish(vec![span], Wait::Try).unwrap().unwrap();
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
