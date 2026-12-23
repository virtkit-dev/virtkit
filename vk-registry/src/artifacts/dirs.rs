//! A directory's `current` tag names its record. Writers serialize per directory and exclude
//! gc's deletions until the tag is durable.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, anyhow, bail};

use super::objects::{
    self, BuiltTree, Chunk, DirOwner, Entry, FileBody, FileInfo, INDEX, Kind, MANIFEST, MAX_OBJECT,
    Object, ObjectRef, ParsedTree, Provenance, Received, Record, RefOwner, Released, Retention,
    Stamp, TreeTotals, Usage,
};
use super::{Artifacts, Reservation, WriteRefused, Writing, durable};
use crate::{LockGuard, digest_hex};

/// The tag naming a directory's record.
pub const CURRENT: &str = "current";

/// Where directory locks live, by the sha256 of the directory's repository name.
pub(crate) const DIR_LOCKS: &str = "dirlocks";

/// The most links one path resolution follows.
pub const MAX_HOPS: usize = 8;

/// A directory of the artifact store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Directory {
    /// A pipeline's space.
    Space {
        gitlab: String,
        project_id: u64,
        pipeline: u64,
    },
    /// A top directory of a publication root.
    Publish { root: String, top: String },
    /// An export a job of the pipeline sealed, by its ID ([`super::exports::valid_id`]).
    Export {
        gitlab: String,
        project_id: u64,
        pipeline: u64,
        id: String,
    },
}

impl Directory {
    /// Its repository in the artifact store: `space/<gitlab>/<project>/<pipeline>`,
    /// `publish/<root>/<top>`, as the hub names publication directories, or
    /// `export/<gitlab>/<project>/<pipeline>/<id>`.
    pub fn repository(&self) -> Result<String> {
        match self {
            Directory::Space {
                gitlab,
                project_id,
                pipeline,
            } => {
                if !vk_hub_proto::valid_id(gitlab) {
                    bail!("{gitlab:?} is not an instance ID");
                }
                Ok(format!("space/{gitlab}/{project_id}/{pipeline}"))
            }
            Directory::Publish { root, top } => {
                vk_hub_proto::token::publication_repository(root, top)
                    .with_context(|| format!("{root}:{top} names no publication directory"))
            }
            Directory::Export {
                gitlab,
                project_id,
                pipeline,
                id,
            } => {
                if !vk_hub_proto::valid_id(gitlab) {
                    bail!("{gitlab:?} is not an instance ID");
                }
                if !super::exports::valid_id(id) {
                    bail!("{id:?} is not an export's ID");
                }
                Ok(format!("export/{gitlab}/{project_id}/{pipeline}/{id}"))
            }
        }
    }
}

/// What a path names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resolved {
    /// A directory: the root, or a subtree entry.
    Dir(ObjectRef),
    File(Box<Entry>),
}

/// Where resolving a path ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Walk {
    /// What it names, and the names it resolved to, from the root.
    Found(Resolved, Vec<String>),
    /// Nothing: a name that is not there, or a file with names after it.
    Missing,
    /// Above the root, or past [`MAX_HOPS`] links.
    Escapes,
}

impl Artifacts {
    /// What storing `objects` may add to the store, for a reservation: the allocation of each
    /// it does not hold yet.
    pub(crate) fn needed(&self, objects: &[Object]) -> u64 {
        objects
            .iter()
            .filter(|o| digest_hex(&o.digest).is_none_or(|h| self.store.find_blob(h).is_none()))
            .map(|o| self.allocation(o.bytes.len() as u64))
            .sum()
    }

    /// Store `objects` durably, under the store lock shared, each new one charged to `held`.
    pub(crate) fn put_objects(&self, objects: &[Object], held: &mut Reservation<'_>) -> Result<()> {
        for o in objects {
            if o.bytes.len() > MAX_OBJECT {
                bail!("an artifact object over {MAX_OBJECT} bytes");
            }
            let hex = digest_hex(&o.digest).context("an object's digest")?;
            self.put_blob(hex, &self.store.blob_path(hex), &o.bytes, held)?;
        }
        Ok(())
    }

    /// Store `bytes` at `path`, the stored form of blob `hex`, durably, under the store lock
    /// shared, charging its allocation to `held`. A blob already there in either form is synced,
    /// since a crash may have left it unsynced, and touched, as a reference to it.
    pub(crate) fn put_blob(
        &self,
        hex: &str,
        path: &vk_fs::At<'_>,
        bytes: &[u8],
        held: &mut Reservation<'_>,
    ) -> Result<()> {
        if let Some((existing, _)) = self.store.find_blob(hex) {
            crate::touch(&existing);
            return durable::sync_existing(&existing);
        }
        let need = self.allocation(bytes.len() as u64);
        if held.bytes < need {
            held.grow(need - held.bytes)?;
        }
        // Made at open, durably; one gone since, or never synced by this handle, is made
        // or synced now.
        let (Some(dir), Some(name)) = (path.rel().parent(), path.rel().file_name()) else {
            bail!("a blob path with no directory");
        };
        let blob = self.durable_dir(dir)?.hold(name);
        if !durable::publish_new(&blob, bytes)? {
            // Another writer published it meanwhile; it is charged there.
            return durable::sync_existing(&blob);
        }
        // Charged once on disk, before anything else can fail: what it took counts whatever
        // becomes of the write. What it takes is the reservation's estimate if unreadable.
        let allocated = blob.stat().map_or(need, |m| m.blocks.saturating_mul(512));
        let charged = held.charge(allocated);
        durable::sync_dir(blob.dir())?;
        charged.map_err(Into::into)
    }

    /// The bytes of the object `r` names, stored or deferred by a transaction under way.
    pub(crate) fn object(&self, r: &ObjectRef) -> Result<Vec<u8>> {
        let hex = digest_hex(&r.digest).context("an object's digest")?;
        if let Some((_, bytes)) = self.pending_objects().get(hex) {
            return Ok(bytes.to_vec());
        }
        self.store
            .read_blob_capped(hex, MAX_OBJECT)?
            .with_context(|| format!("the artifact object {} is missing", r.digest))
    }

    /// Lock `dir` for a change, as [`Txn`]; refused while the registry hands over.
    pub fn begin(&self, dir: &Directory) -> Result<Txn<'_>> {
        let lock = crate::sha256_hex_raw(dir.repository()?.as_bytes());
        self.begin_under(dir, &lock)
    }

    /// Like [`Artifacts::begin`] for a write-once directory. Hash `scope` to one of 256
    /// locks to bound the number of lock files. Scopes sharing a lock take turns.
    pub(super) fn begin_within(&self, dir: &Directory, scope: &str) -> Result<Txn<'_>> {
        let hash = crate::sha256_hex_raw(scope.as_bytes());
        self.begin_under(dir, &format!("seals-{}", &hash[..2]))
    }

    /// Hold `dir`'s lock, as a change of it does, to read it between two changes: whoever
    /// then changes it took the lock, and its time, after this reader did.
    pub(super) fn between_changes(&self, dir: &Directory) -> Result<crate::LockGuard> {
        let lock = format!(
            "{DIR_LOCKS}/{}",
            crate::sha256_hex_raw(dir.repository()?.as_bytes())
        );
        self.store.flock_at(&lock, libc::LOCK_EX)
    }

    /// [`Artifacts::begin`] under the lock file `lock` names.
    fn begin_under(&self, dir: &Directory, lock: &str) -> Result<Txn<'_>> {
        static TXNS: AtomicU64 = AtomicU64::new(0);
        let repository = dir.repository()?;
        let writing = self.writing()?;
        let lock = format!("{DIR_LOCKS}/{lock}");
        let dir_lock = self.store.flock_at(&lock, libc::LOCK_EX)?;
        let shared = self.store.lock_shared()?;
        Ok(Txn {
            artifacts: self,
            repository,
            id: TXNS.fetch_add(1, Ordering::Relaxed),
            deferred: RefCell::new(None),
            received: RefCell::default(),
            _writing: writing,
            _shared: shared,
            _dir: dir_lock,
        })
    }

    /// Sync `repository`'s `current` tag and its parent directories. A retry can find
    /// the new tag after a failure between rename and sync.
    pub(crate) fn sync_tag(&self, repository: &str) -> Result<()> {
        durable::sync_existing(&durable::place(&self.store.tag_path(repository, CURRENT))?)
    }

    /// `dir`'s record and its digest, `None` if it has none or it expired: an expired
    /// directory reads, resolves and takes writes as absent before gc removes it.
    pub fn current(&self, dir: &Directory) -> Result<Option<(String, Record)>> {
        self.record_of(&dir.repository()?)
    }

    fn record_of(&self, repository: &str) -> Result<Option<(String, Record)>> {
        let tag = self.store.tag_path(repository, CURRENT);
        let digest = match tag.read_to_string() {
            Ok(d) => d.trim().to_string(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("reading {}", tag.display())),
        };
        let r = ObjectRef {
            media_type: INDEX.to_string(),
            digest,
            size: 0,
        };
        let record = objects::parse_record(&self.object(&r)?)?;
        if matches!(record.retention, Retention::Expires(at) if at <= vk_peer::now_secs()) {
            return Ok(None);
        }
        Ok(Some((r.digest, record)))
    }

    /// Drop trees superseded more than [`objects::HISTORY_WINDOW`] before `now` so gc can
    /// reclaim them even in idle publication directories. Reread each record under its
    /// directory lock. Stop at handover and return the number of directories compacted.
    pub fn compact_histories(&self, now: u64) -> Result<usize> {
        let mut compacted = 0;
        for dir in self.publication_dirs()? {
            let txn = match self.begin(&dir) {
                Ok(t) => t,
                Err(e) if WriteRefused::of(&e).is_some() => break,
                Err(e) => return Err(e),
            };
            if txn
                .compact(now)
                .with_context(|| format!("compacting the history of {dir:?}"))?
            {
                compacted += 1;
            }
        }
        Ok(compacted)
    }

    /// Publication directories found on disk. Check for a record under the directory lock.
    pub(super) fn publication_dirs(&self) -> Result<Vec<Directory>> {
        let mut failed = None;
        let dirs = self.publication_dirs_past(&mut |_, e| {
            failed.get_or_insert(e);
        });
        failed.map_or(Ok(dirs), Err)
    }

    /// [`Artifacts::publication_dirs`], but going past what cannot be listed. `failed` is given
    /// each error, and the name of the root it is in. The name is empty for an error in the list of
    /// roots itself.
    pub(super) fn publication_dirs_past(
        &self,
        failed: &mut dyn FnMut(String, anyhow::Error),
    ) -> Vec<Directory> {
        let publish = self.store.root.at("repos/publish");
        let mut dirs = Vec::new();
        for root in subdirs_past(&publish, &mut |e| failed(String::new(), e)) {
            let at = publish.clone().join(&root);
            for top in subdirs_past(&at, &mut |e| failed(root.clone(), e)) {
                let dir = Directory::Publish {
                    root: root.clone(),
                    top,
                };
                // Not a directory a batch could make: none of the store's.
                if dir.repository().is_ok() {
                    dirs.push(dir);
                }
            }
        }
        dirs
    }

    /// Call `found` for every file below `tree`, and `failed` for every directory that cannot be
    /// read. Both are given the names that lead there: those of `tree` itself, which are `at`, then
    /// those below. A link is skipped: what it leads to in the tree is found under its own name.
    pub(super) fn files_past(
        &self,
        tree: &ObjectRef,
        at: &mut Vec<String>,
        found: &mut dyn FnMut(&[String], &Entry, &FileInfo),
        failed: &mut dyn FnMut(&[String], anyhow::Error),
    ) {
        let entries = match self.entries(tree) {
            Ok(entries) => entries,
            Err(e) => return failed(at, e),
        };
        for e in entries {
            at.push(e.name.clone());
            match &e.kind {
                Kind::File(info) => found(at, &e, info),
                Kind::Dir(_) => self.files_past(&e.object, at, found, failed),
                Kind::Link { .. } => {}
            }
            at.pop();
        }
    }

    /// Every space of project `project_id` of instance `gitlab` laid out on disk, expired or
    /// not; of every project of every instance with no `project`.
    pub(crate) fn spaces(&self, project: Option<(&str, u64)>) -> Result<Vec<Directory>> {
        let base = self.store.root.at("repos/space");
        let projects: Vec<(String, u64)> = match project {
            Some((gitlab, id)) => vec![(gitlab.to_string(), id)],
            None => {
                let mut all = Vec::new();
                for gitlab in subdirs(&base)? {
                    for id in subdirs(&base.clone().join(&gitlab))? {
                        if let Ok(id) = id.parse() {
                            all.push((gitlab.clone(), id));
                        }
                    }
                }
                all
            }
        };
        let mut dirs = Vec::new();
        for (gitlab, project_id) in projects {
            for pipeline in subdirs(&base.clone().join(&gitlab).join(project_id.to_string()))? {
                let Ok(pipeline) = pipeline.parse() else {
                    continue;
                };
                let dir = Directory::Space {
                    gitlab: gitlab.clone(),
                    project_id,
                    pipeline,
                };
                if dir.repository().is_ok() {
                    dirs.push(dir);
                }
            }
        }
        Ok(dirs)
    }

    /// Every export of project `project_id` of instance `gitlab` laid out on disk, expired or
    /// not; of every project of every instance with no `project`.
    pub(crate) fn exports(&self, project: Option<(&str, u64)>) -> Result<Vec<Directory>> {
        let base = self.store.root.at("repos/export");
        let projects: Vec<(String, u64)> = match project {
            Some((gitlab, id)) => vec![(gitlab.to_string(), id)],
            None => {
                let mut all = Vec::new();
                for gitlab in subdirs(&base)? {
                    for id in subdirs(&base.clone().join(&gitlab))? {
                        if let Ok(id) = id.parse() {
                            all.push((gitlab.clone(), id));
                        }
                    }
                }
                all
            }
        };
        let mut dirs = Vec::new();
        for (gitlab, project_id) in projects {
            let project = base.clone().join(&gitlab).join(project_id.to_string());
            for pipeline in subdirs(&project)? {
                let Ok(n) = pipeline.parse() else {
                    continue;
                };
                for id in subdirs(&project.clone().join(&pipeline))? {
                    let dir = Directory::Export {
                        gitlab: gitlab.clone(),
                        project_id,
                        pipeline: n,
                        id,
                    };
                    if dir.repository().is_ok() {
                        dirs.push(dir);
                    }
                }
            }
        }
        Ok(dirs)
    }

    /// Every directory of the store: spaces, exports and publication directories.
    pub(crate) fn directories(&self) -> Result<Vec<Directory>> {
        let mut dirs = self.spaces(None)?;
        dirs.extend(self.exports(None)?);
        dirs.extend(self.publication_dirs()?);
        Ok(dirs)
    }

    /// Every entry of `tree`, its shards read.
    pub fn entries(&self, tree: &ObjectRef) -> Result<Vec<Entry>> {
        match objects::parse_tree(&self.object(tree)?)? {
            ParsedTree::Whole(entries, _) => Ok(entries),
            ParsedTree::Sharded(shards, _) => {
                let mut all = Vec::new();
                for shard in shards {
                    all.extend(objects::parse_shard(&self.object(&shard.object)?)?);
                }
                Ok(all)
            }
        }
    }

    /// The entry `name` of `tree`, reading only the shard that would hold it.
    pub fn lookup(&self, tree: &ObjectRef, name: &str) -> Result<Option<Entry>> {
        let entries = match objects::parse_tree(&self.object(tree)?)? {
            ParsedTree::Whole(entries, _) => entries,
            ParsedTree::Sharded(shards, _) => {
                let Some(shard) = shards.get(objects::shard_for(&shards, name)) else {
                    return Ok(None);
                };
                objects::parse_shard(&self.object(&shard.object)?)?
            }
        };
        Ok(entries
            .binary_search_by(|e| e.name.as_bytes().cmp(name.as_bytes()))
            .ok()
            .map(|i| entries[i].clone()))
    }

    /// Resolve `/`-separated `path` from `root`, following links in any component. Return
    /// the target and its path from `root` for the caller's access check. A missing target,
    /// a climb above `root` or more than [`MAX_HOPS`] links yields `None`.
    pub fn resolve(&self, root: &ObjectRef, path: &str) -> Result<Option<(Resolved, Vec<String>)>> {
        Ok(match self.walk(root, path)? {
            Walk::Found(r, names) => Some((r, names)),
            Walk::Missing | Walk::Escapes => None,
        })
    }

    /// Like [`Artifacts::resolve`], but distinguish a missing path from an escape.
    pub fn walk(&self, root: &ObjectRef, path: &str) -> Result<Walk> {
        Ok(self.walk_links(root, path)?.0)
    }

    /// Like [`Artifacts::walk`], also returning each followed link's path from `root`
    /// so the caller can check read access to every link.
    pub fn walk_links(&self, root: &ObjectRef, path: &str) -> Result<(Walk, Vec<Vec<String>>)> {
        let mut links = Vec::new();
        let walk = self.walk_noting(root, path, &mut links)?;
        Ok((walk, links))
    }

    fn walk_noting(
        &self,
        root: &ObjectRef,
        path: &str,
        links: &mut Vec<Vec<String>>,
    ) -> Result<Walk> {
        let mut todo: VecDeque<String> = names(path)?.into_iter().collect();
        // The directories from the root down to where resolution stands, and their names.
        let mut at: Vec<ObjectRef> = vec![root.clone()];
        let mut names_at: Vec<String> = Vec::new();
        let mut hops = 0;
        while let Some(name) = todo.pop_front() {
            if name == ".." {
                if at.len() == 1 {
                    return Ok(Walk::Escapes);
                }
                at.pop();
                names_at.pop();
                continue;
            }
            let here = at.last().expect("the root stays");
            let Some(entry) = self.lookup(here, &name)? else {
                return Ok(Walk::Missing);
            };
            match &entry.kind {
                Kind::Dir(_) => {
                    at.push(entry.object.clone());
                    names_at.push(name);
                }
                Kind::File(_) if todo.is_empty() => {
                    names_at.push(name);
                    return Ok(Walk::Found(Resolved::File(Box::new(entry)), names_at));
                }
                Kind::File(_) => return Ok(Walk::Missing),
                Kind::Link { target } => {
                    hops += 1;
                    if hops > MAX_HOPS {
                        return Ok(Walk::Escapes);
                    }
                    links.push([names_at.as_slice(), std::slice::from_ref(&name)].concat());
                    for c in target.split('/').rev() {
                        todo.push_front(c.to_string());
                    }
                }
            }
        }
        let dir = at.pop().expect("the root stays");
        Ok(Walk::Found(Resolved::Dir(dir), names_at))
    }

    /// Count entries removed or replaced between `old` and `new`, including descendants
    /// of removed subtrees. Metadata changes alone release nothing. `""` holds the total.
    /// Each path in `paths` counts releases at or below it, relative to the root.
    /// Skip shared shards and unchanged subtrees.
    pub fn released(
        &self,
        old: &ObjectRef,
        new: &ObjectRef,
        paths: &[Vec<String>],
    ) -> Result<Released> {
        let mut out = Released::new();
        out.insert(String::new(), Usage::default());
        self.release_below(old, new, &mut Vec::new(), paths, &mut out)?;
        Ok(out)
    }

    fn release_below(
        &self,
        old: &ObjectRef,
        new: &ObjectRef,
        at: &mut Vec<String>,
        paths: &[Vec<String>],
        out: &mut Released,
    ) -> Result<()> {
        if old.digest == new.digest {
            return Ok(());
        }
        let (gone, after) = self.differing(old, new)?;
        let after: HashMap<&str, &Entry> = after.iter().map(|e| (e.name.as_str(), e)).collect();
        for e in gone {
            match after.get(e.name.as_str()) {
                Some(n) if n.object.digest == e.object.digest => {}
                Some(n) if matches!((&e.kind, &n.kind), (Kind::Dir(_), Kind::Dir(_))) => {
                    at.push(e.name.clone());
                    self.release_below(&e.object, &n.object, at, paths, out)?;
                    at.pop();
                }
                _ => {
                    at.push(e.name.clone());
                    self.release(&e, at, paths, out)?;
                    at.pop();
                }
            }
        }
        Ok(())
    }

    /// The entries of trees `old` and `new` outside the shards they share.
    fn differing(&self, old: &ObjectRef, new: &ObjectRef) -> Result<(Vec<Entry>, Vec<Entry>)> {
        let (old, new) = (
            objects::parse_tree(&self.object(old)?)?,
            objects::parse_tree(&self.object(new)?)?,
        );
        let shards = |t: &ParsedTree| -> HashSet<String> {
            match t {
                ParsedTree::Whole(..) => HashSet::new(),
                ParsedTree::Sharded(s, _) => s.iter().map(|s| s.object.digest.clone()).collect(),
            }
        };
        let (old_shards, new_shards) = (shards(&old), shards(&new));
        let entries = |t: ParsedTree, other: &HashSet<String>| -> Result<Vec<Entry>> {
            Ok(match t {
                ParsedTree::Whole(e, _) => e,
                ParsedTree::Sharded(s, _) => {
                    let mut all = Vec::new();
                    for shard in s.iter().filter(|s| !other.contains(&s.object.digest)) {
                        all.extend(objects::parse_shard(&self.object(&shard.object)?)?);
                    }
                    all
                }
            })
        };
        Ok((entries(old, &new_shards)?, entries(new, &old_shards)?))
    }

    /// Charge all of `e` to `""` and to each requested path at or above `at`.
    /// For paths below `at`, count only the corresponding part of `e`.
    fn release(
        &self,
        e: &Entry,
        at: &[String],
        paths: &[Vec<String>],
        out: &mut Released,
    ) -> Result<()> {
        let all = Usage::from(e.totals());
        out.entry(String::new()).or_default().add(all);
        for p in paths {
            let part = if at.starts_with(p) {
                Some(all)
            } else if p.starts_with(at) {
                self.below(e, &p[at.len()..])?
                    .map(|x| Usage::from(x.totals()))
            } else {
                None
            };
            if let Some(u) = part {
                out.entry(p.join("/")).or_default().add(u);
            }
        }
        Ok(())
    }

    /// The entry `names` leads to from tree `root`, links not followed.
    pub(crate) fn entry_at(&self, root: &ObjectRef, names: &[String]) -> Result<Option<Entry>> {
        let Some((first, rest)) = names.split_first() else {
            return Ok(None);
        };
        match self.lookup(root, first)? {
            Some(e) => self.below(&e, rest),
            None => Ok(None),
        }
    }

    /// The entry `names` leads to from entry `e`, links not followed.
    pub(crate) fn below(&self, e: &Entry, names: &[String]) -> Result<Option<Entry>> {
        let mut at = e.clone();
        for name in names {
            let Kind::Dir(_) = at.kind else {
                return Ok(None);
            };
            match self.lookup(&at.object, name)? {
                Some(next) => at = next,
                None => return Ok(None),
            }
        }
        Ok(Some(at))
    }

    /// A file's size, sha256 and chunks, its parts read.
    pub fn file(&self, file: &ObjectRef) -> Result<(FileInfo, Vec<Chunk>)> {
        let (info, body) = objects::parse_file(&self.object(file)?)?;
        let chunks = match body {
            FileBody::Chunks(c) => c,
            FileBody::Parts(parts) => {
                let mut all = Vec::new();
                for (part, _) in parts {
                    all.extend(objects::parse_part(&self.object(&part)?)?);
                }
                all
            }
        };
        if chunks.iter().map(|c| c.size).sum::<u64>() != info.size {
            bail!("the file {} does not add up to its size", file.digest);
        }
        Ok((info, chunks))
    }
}

/// The names of the directories in `p` ([`child_dirs`]), sorted; none for a missing `p`.
pub(crate) fn subdirs(p: &vk_fs::At<'_>) -> Result<Vec<String>> {
    let mut failed = None;
    let names = subdirs_past(p, &mut |e| {
        failed.get_or_insert(e);
    });
    failed.map_or(Ok(names), Err)
}

/// [`subdirs`], but going past what cannot be read: `failed` is given each error, as in
/// [`child_dirs_past`].
fn subdirs_past(p: &vk_fs::At<'_>, failed: &mut dyn FnMut(anyhow::Error)) -> Vec<String> {
    let dir = match p.base().dir(p.rel()) {
        Ok(dir) => dir,
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                failed(anyhow::Error::from(e).context(format!("listing {p}")));
            }
            return Vec::new();
        }
    };
    let names = child_dirs_past(&dir, failed).into_iter();
    let mut names: Vec<String> = names.filter_map(|n| n.into_string().ok()).collect();
    names.sort();
    names
}

/// The names of the directories in `dir`. A symlink is an error: what it leads to is no part of
/// the store, and passing over it would leave out what the store kept there.
pub(super) fn child_dirs(dir: &vk_fs::Dir) -> Result<Vec<std::ffi::OsString>> {
    let mut failed = None;
    let names = child_dirs_past(dir, &mut |e| {
        failed.get_or_insert(e);
    });
    failed.map_or(Ok(names), Err)
}

/// [`child_dirs`], but for a symlink or an entry that cannot be read, which `failed` is given
/// the error of.
pub(super) fn child_dirs_past(
    dir: &vk_fs::Dir,
    failed: &mut dyn FnMut(anyhow::Error),
) -> Vec<std::ffi::OsString> {
    let listing = || format!("listing {}", dir.shown().display());
    let mut names = Vec::new();
    let entries = dir.entries().with_context(listing).map_err(&mut *failed);
    for e in entries.into_iter().flatten() {
        match e.with_context(listing) {
            Ok(e) if e.kind() == vk_fs::Kind::Dir => names.push(e.into_name()),
            Ok(e) if e.kind() == vk_fs::Kind::Symlink => {
                failed(anyhow!("{} is a symlink", dir.at(e.name()).display()));
            }
            Ok(_) => {}
            Err(e) => failed(e),
        }
    }
    names
}

/// `path`'s names: none for the root (`""` or `/`); a trailing `/` is allowed.
pub fn names(path: &str) -> Result<Vec<String>> {
    let path = path.strip_suffix('/').unwrap_or(path);
    if path.is_empty() {
        return Ok(Vec::new());
    }
    path.split('/')
        .map(|n| {
            if objects::valid_name(n) || n == ".." {
                Ok(n.to_string())
            } else {
                bail!("{path:?} is not a path")
            }
        })
        .collect()
}

/// A change to one directory, holding its lock and the store's shared lock until dropped.
pub struct Txn<'a> {
    artifacts: &'a Artifacts,
    repository: String,
    /// Which transaction it is, so only a tree it stored is committed through it.
    id: u64,
    /// With [`Txn::defer`], the objects stored but not yet written, which reads find all the
    /// same; written once it commits, dropped with it otherwise.
    deferred: RefCell<Option<Vec<Object>>>,
    /// What the committed record will say the space received from a share, once
    /// [`Txn::receive`] was called. Otherwise the record keeps what the current one says.
    received: RefCell<Option<Option<Box<Received>>>>,
    _writing: Writing<'a>,
    _shared: LockGuard,
    _dir: LockGuard,
}

/// A tree a [`Txn`] stored, which only that transaction commits.
#[derive(Clone, Debug)]
pub struct StoredTree {
    root: ObjectRef,
    totals: TreeTotals,
    txn: u64,
}

impl StoredTree {
    /// The tree, as its parent or record names it.
    pub fn root(&self) -> &ObjectRef {
        &self.root
    }

    pub fn totals(&self) -> TreeTotals {
        self.totals
    }

    /// The tree as a subtree entry `name`.
    pub fn entry(&self, name: &str, mode: u32, mtime: u64, set: ObjectRef) -> Entry {
        Entry {
            name: name.to_string(),
            kind: Kind::Dir(self.totals),
            object: self.root.clone(),
            mode,
            mtime,
            set,
            owner: None,
            order: None,
            origin: None,
        }
    }
}

/// The sets a batch's provenance is stored in, and which holds each path.
#[derive(Clone, Debug, Default)]
pub struct Sets {
    by_path: HashMap<String, ObjectRef>,
}

impl Sets {
    /// The set holding `path`'s provenance.
    pub fn of(&self, path: &str) -> Option<&ObjectRef> {
        self.by_path.get(path)
    }
    /// Merge the paths and provenance sets from `other`.
    pub fn extend(&mut self, other: Sets) {
        self.by_path.extend(other.by_path);
    }
}

impl Txn<'_> {
    /// The directory's record and its digest, `None` if it has none.
    pub fn current(&self) -> Result<Option<(String, Record)>> {
        self.artifacts.record_of(&self.repository)
    }

    /// Drop from the directory's history what [`objects::compact`] drops at `now`, the
    /// current tree as it is. Its few objects may pass the cap: compaction is how a full store
    /// gets space back. Whether there was any to drop.
    pub fn compact(&self, now: u64) -> Result<bool> {
        let Some((_, old)) = self.current()? else {
            return Ok(false);
        };
        let a = self.artifacts;
        let Some((history, shards)) =
            objects::compact(&old.history, |r| objects::parse_history(&a.object(r)?), now)?
        else {
            return Ok(false);
        };
        let record = objects::record(&Record { history, ..old })?;
        let mut held = a.past_cap();
        a.put_objects(&shards, &mut held)?;
        a.put_objects(std::slice::from_ref(&record), &mut held)?;
        let store = &a.store;
        durable::replace(
            &durable::place(&store.tag_path(&self.repository, CURRENT))?,
            record.digest.as_bytes(),
            &store.uploads()?,
        )?;
        Ok(true)
    }

    /// Make the tag naming the current record durable: a change that failed after its rename
    /// may have left it unsynced.
    pub fn sync_current(&self) -> Result<()> {
        self.artifacts.sync_tag(&self.repository)
    }

    /// Store `objects` durably, refused past the cap; deferred, kept for the commit to write.
    pub fn put(&self, objects: &[Object]) -> Result<()> {
        if let Some(deferred) = self.deferred.borrow_mut().as_mut() {
            for o in objects {
                if o.bytes.len() > MAX_OBJECT {
                    bail!("an artifact object over {MAX_OBJECT} bytes");
                }
                self.artifacts.pending(o, true);
                deferred.push(o.clone());
            }
            return Ok(());
        }
        let a = self.artifacts;
        let mut held = a.reserve(a.needed(objects), false)?;
        a.put_objects(objects, &mut held)
    }

    /// Set what the committed record will say the space received: `received`, or nothing if
    /// `None`. Without this call, the commit copies it from the current record, which may have
    /// expired since the caller read it.
    pub(super) fn receive(&self, received: Option<Box<Received>>) {
        *self.received.borrow_mut() = Some(received);
    }

    /// Serve reads from memory until commit so a quota refusal leaves no objects on disk.
    pub(crate) fn defer(&self) {
        self.deferred.borrow_mut().get_or_insert_with(Vec::new);
    }

    /// Write what was deferred, durably, refused past the cap.
    fn flush(&self) -> Result<()> {
        let objects = match self.deferred.borrow_mut().as_mut() {
            Some(d) if !d.is_empty() => std::mem::take(d),
            _ => return Ok(()),
        };
        let a = self.artifacts;
        let written = a
            .reserve(a.needed(&objects), false)
            .map_err(Into::into)
            .and_then(|mut held| a.put_objects(&objects, &mut held));
        for o in &objects {
            a.pending(o, false);
        }
        written
    }

    /// Store the sets of `provenance`, each config before the set naming it.
    pub fn put_sets(&self, provenance: &Provenance) -> Result<Sets> {
        let mut by_path = HashMap::new();
        for s in objects::sets(provenance)? {
            self.put(&[s.config, s.set.clone()])?;
            let at = s.set.at(MANIFEST);
            by_path.extend(s.paths.into_iter().map(|p| (p, at.clone())));
        }
        Ok(Sets { by_path })
    }

    /// Store a link to `target`; how a tree names it.
    pub fn put_link(&self, target: &str) -> Result<ObjectRef> {
        let link = objects::link(target)?;
        self.put(&[objects::empty_config(), link.clone()])?;
        Ok(link.at(MANIFEST))
    }

    /// Store `tree`'s objects, for this transaction to commit or name in a parent.
    pub fn put_tree(&self, tree: &BuiltTree) -> Result<StoredTree> {
        self.put(&tree.objects)?;
        Ok(StoredTree {
            root: tree.root(),
            totals: tree.totals,
            txn: self.id,
        })
    }

    /// Make `tree`, which this transaction stored, the directory's current tree, at `now`
    /// (seconds since the epoch), and return the new record's digest. Everything the tree
    /// reaches that the current one does not is checked to be stored first. With `history`,
    /// the previous tree stays reachable for [`objects::HISTORY_WINDOW`]. This method
    /// records the directory total. Batches can supply per-path totals to `commit_owned`.
    /// Every object is durable before the tag names the record. The tag is durable on
    /// return.
    pub fn commit(
        self,
        tree: &StoredTree,
        retention: Retention,
        owner: Option<DirOwner>,
        history: bool,
        now: u64,
    ) -> Result<String> {
        let released = match (history, self.current()?) {
            (false, _) => None,
            (true, Some((_, old))) => {
                Some(self.artifacts.released(&old.current, &tree.root, &[])?)
            }
            (true, None) => Some(Released::new()),
        };
        self.commit_owned(tree, retention, (owner, None), released, now, Stamp::None)
    }

    /// [`Txn::commit`], the record naming the pipeline and the ref owning the directory; with
    /// `history`, what the current tree, as this transaction reads it, holds that `tree` does
    /// not ([`Artifacts::released`]), which its history keeps; `published` says who made
    /// `tree` current.
    pub(crate) fn commit_owned(
        self,
        tree: &StoredTree,
        retention: Retention,
        owner: (Option<DirOwner>, Option<RefOwner>),
        history: Option<Released>,
        now: u64,
        published: Stamp,
    ) -> Result<String> {
        self.commit_locked(tree, retention, owner, history, now, published)
    }

    /// [`Txn::commit_owned`], the directory still locked until the transaction is dropped.
    /// Use `published` for a new tree. A record-only change keeps the tree's stamp.
    ///
    /// Build the record and shards in memory. If an object exceeds the size limit or the
    /// store is full, retry without stamps on new objects. Missing stamps read as
    /// [`Stamp::Unknown`]. If the record is still too large, rewrite retained shards
    /// without stamps too, so their descriptors match the unstamped format.
    pub(crate) fn commit_locked(
        &self,
        tree: &StoredTree,
        retention: Retention,
        (owner, ref_owner): (Option<DirOwner>, Option<RefOwner>),
        history: Option<Released>,
        now: u64,
        published: Stamp,
    ) -> Result<String> {
        if tree.txn != self.id {
            bail!("a tree stored by another transaction");
        }
        let current = self.current()?;
        let received = (self.received.borrow().clone())
            .unwrap_or_else(|| current.as_ref().and_then(|(_, r)| r.received.clone()));
        let root = tree.root.clone();
        let a = self.artifacts;
        let store = &a.store;
        if let Some((digest, old)) = &current
            && old.current == root
            && old.retention == retention
            && old.owner == owner
            && old.ref_owner == ref_owner
            && old.received == received
        {
            // A retry of a commit that may have failed past its rename: make it durable.
            a.sync_tag(&self.repository)?;
            return Ok(digest.clone());
        }
        self.flush()?;
        let old_root = current.as_ref().map(|(_, r)| r.current.clone());
        Verifier::new(a).tree(&root, old_root.as_ref())?;
        let read = |r: &ObjectRef| objects::parse_history(&a.object(r)?);
        // Level 0 keeps stamps. Level 1 omits them on new objects. Level 2 also strips
        // them from retained shards.
        let build = |level: u8| -> Result<Vec<Object>> {
            let stamped = level == 0;
            let mut written = Vec::new();
            let mut kept = Vec::new();
            let mut stamp = published.clone();
            if let Some((_, old)) = &current {
                match &history {
                    Some(released) if old.current != root => {
                        let (h, shards) = objects::supersede_releasing(
                            &old.history,
                            read,
                            (old.current.clone(), old.published.clone()),
                            released.clone(),
                            now,
                            stamped,
                        )?;
                        written = shards;
                        kept = h;
                    }
                    Some(_) => kept = old.history.clone(),
                    None => {}
                }
                if old.current == root {
                    stamp = old.published.clone();
                }
            }
            if level >= 2 {
                for h in &mut kept {
                    if written.iter().any(|o| o.digest == h.shard.digest) {
                        continue;
                    }
                    let shard = objects::history_stamped(&read(&h.shard)?, false)?;
                    h.shard = shard.at(INDEX);
                    written.push(shard);
                }
            }
            written.push(objects::record(&Record {
                current: root.clone(),
                totals: tree.totals,
                history: kept,
                retention,
                owner: owner.clone(),
                ref_owner: ref_owner.clone(),
                sealer: None,
                received: received.clone(),
                published: if stamped { stamp } else { Stamp::Unknown },
            })?);
            Ok(written)
        };
        let mut level = 0;
        let record = loop {
            let built = match build(level) {
                Err(e) if level < 2 && objects::TooLarge::of(&e).is_some() => {
                    level += 1;
                    continue;
                }
                b => b?,
            };
            let mut held = match a.reserve(a.needed(&built), false) {
                // Unstamped objects are smaller; rewriting the shards kept is not.
                Err(WriteRefused::Full) if level == 0 => {
                    level = 1;
                    continue;
                }
                r => r?,
            };
            a.put_objects(&built, &mut held)?;
            break built
                .into_iter()
                .last()
                .context("a commit writes its record")?;
        };
        durable::replace(
            &durable::place(&store.tag_path(&self.repository, CURRENT))?,
            record.digest.as_bytes(),
            &store.uploads()?,
        )?;
        Ok(record.digest)
    }
}

impl Txn<'_> {
    /// Make the directory, which has no record yet, the export of `tree`, a tree the store
    /// holds already, sealed by job `sealer` of pipeline `owner` and kept until `expires`.
    /// Everything the tree reaches is checked to be stored, and touched, first; the record is
    /// durable before the tag names it. The record's digest.
    pub(crate) fn commit_export(
        &self,
        (tree, totals): (&ObjectRef, TreeTotals),
        expires: u64,
        owner: DirOwner,
        sealer: &vk_hub_proto::token::CiClaims,
    ) -> Result<String> {
        if self.current()?.is_some() {
            bail!("an export is sealed once");
        }
        Verifier::new(self.artifacts).tree(tree, None)?;
        let record = objects::record(&Record {
            current: tree.clone(),
            totals,
            history: Vec::new(),
            retention: Retention::Expires(expires),
            owner: Some(owner),
            ref_owner: None,
            sealer: Some(Box::new(sealer.clone())),
            received: None,
            published: Stamp::None,
        })?;
        self.put(std::slice::from_ref(&record))?;
        self.flush()?;
        let store = &self.artifacts.store;
        durable::replace(
            &durable::place(&store.tag_path(&self.repository, CURRENT))?,
            record.digest.as_bytes(),
            &store.uploads()?,
        )?;
        Ok(record.digest)
    }
}

impl Drop for Txn<'_> {
    /// What it deferred and never wrote is forgotten.
    fn drop(&mut self) {
        if let Some(deferred) = self.deferred.get_mut().take() {
            for o in &deferred {
                self.artifacts.pending(o, false);
            }
        }
    }
}

impl Artifacts {
    /// The objects transactions under way deferred, by digest (hex): how many defer each, and
    /// its bytes.
    fn pending_objects(&self) -> std::sync::MutexGuard<'_, super::Pending> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Count `o` as deferred by one more transaction, or one fewer.
    fn pending(&self, o: &Object, more: bool) {
        let Some(hex) = digest_hex(&o.digest) else {
            return;
        };
        let mut pending = self.pending_objects();
        if more {
            pending
                .entry(hex.to_string())
                .or_insert_with(|| (0, Arc::from(o.bytes.as_slice())))
                .0 += 1;
        } else if let Some((n, _)) = pending.get_mut(hex) {
            *n -= 1;
            if *n == 0 {
                pending.remove(hex);
            }
        }
    }
}

/// Digest of a missing object that blocks the commit. Gc may have collected it
/// between the write and the commit.
#[derive(Debug, PartialEq, Eq)]
pub struct MissingObject(pub String);

impl std::fmt::Display for MissingObject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the tree reaches {}, which the store does not hold",
            self.0
        )
    }
}

impl std::error::Error for MissingObject {}

impl MissingObject {
    /// The missing object `e` reports, if it reports one.
    pub fn of(e: &anyhow::Error) -> Option<&MissingObject> {
        e.downcast_ref::<MissingObject>()
    }
}

/// Checks, under the store lock shared, that everything a new tree reaches is stored, and touches
/// it so that gc's grace period starts again. The chunks of a file may be missing if the file has a
/// complete fold. What the new tree shares with the tree it replaces is not checked again: it was
/// checked when the old tree was committed.
struct Verifier<'a> {
    artifacts: &'a Artifacts,
    checked: HashSet<String>,
}

impl<'a> Verifier<'a> {
    fn new(artifacts: &'a Artifacts) -> Self {
        Verifier {
            artifacts,
            checked: HashSet::new(),
        }
    }

    /// Whether `digest` is stored, touched if so; each digest checked once.
    fn present(&mut self, digest: &str) -> Result<()> {
        if self.checked.contains(digest) {
            return Ok(());
        }
        let hex = digest_hex(digest).with_context(|| format!("{digest:?} is no digest"))?;
        if !self.artifacts.store.has_blob(hex) {
            return Err(MissingObject(digest.to_string()).into());
        }
        self.checked.insert(digest.to_string());
        Ok(())
    }

    /// The parts of tree `r` as (shard digest, entries) groups: one group for a whole tree.
    fn groups(&self, r: &ObjectRef) -> Result<Vec<(Option<String>, Vec<Entry>)>> {
        Ok(match objects::parse_tree(&self.artifacts.object(r)?)? {
            ParsedTree::Whole(entries, _) => vec![(None, entries)],
            // A shard's entries are read only if it changed.
            ParsedTree::Sharded(shards, _) => shards
                .into_iter()
                .map(|s| (Some(s.object.digest), Vec::new()))
                .collect(),
        })
    }

    fn tree(&mut self, new: &ObjectRef, old: Option<&ObjectRef>) -> Result<()> {
        if old.is_some_and(|o| o.digest == new.digest) {
            return Ok(());
        }
        self.present(&new.digest)?;
        let new_groups = self.groups(new)?;
        let old_groups = match old {
            Some(o) => self.groups(o)?,
            None => Vec::new(),
        };
        let shared: HashSet<&String> = new_groups
            .iter()
            .filter_map(|(d, _)| d.as_ref())
            .filter(|d| old_groups.iter().any(|(o, _)| o.as_ref() == Some(*d)))
            .collect();
        // The entries of what changed, on either side.
        let read =
            |groups: &[(Option<String>, Vec<Entry>)], this: &mut Self| -> Result<Vec<Entry>> {
                let mut out = Vec::new();
                for (digest, entries) in groups {
                    match digest {
                        None => out.extend(entries.iter().cloned()),
                        Some(d) if shared.contains(d) => {}
                        Some(d) => {
                            this.present(d)?;
                            let r = ObjectRef {
                                media_type: INDEX.to_string(),
                                digest: d.clone(),
                                size: 0,
                            };
                            out.extend(objects::parse_shard(&this.artifacts.object(&r)?)?);
                        }
                    }
                }
                Ok(out)
            };
        let new_entries = read(&new_groups, self)?;
        let old_entries: HashMap<String, Entry> = read(&old_groups, self)?
            .into_iter()
            .map(|e| (e.name.clone(), e))
            .collect();
        for e in new_entries {
            let was = old_entries.get(&e.name);
            if was.is_some_and(|w| w.object == e.object && w.set == e.set) {
                continue;
            }
            self.set(&e.set)?;
            match &e.kind {
                Kind::File(_) => self.file(&e.object)?,
                Kind::Link { .. } => {
                    self.present(&e.object.digest)?;
                    self.present(&objects::empty_config().digest)?;
                }
                Kind::Dir(_) => {
                    let old_sub = was
                        .filter(|w| matches!(w.kind, Kind::Dir(_)))
                        .map(|w| w.object.clone());
                    self.tree(&e.object, old_sub.as_ref())?;
                }
            }
        }
        Ok(())
    }

    fn set(&mut self, set: &ObjectRef) -> Result<()> {
        if self.checked.contains(&set.digest) {
            return Ok(());
        }
        self.present(&set.digest)?;
        let config = objects::parse_set(&self.artifacts.object(set)?)?;
        self.present(&config)
    }

    fn file(&mut self, file: &ObjectRef) -> Result<()> {
        if self.checked.contains(&file.digest) {
            return Ok(());
        }
        self.present(&file.digest)?;
        self.present(&objects::empty_config().digest)?;
        let (_, body) = objects::parse_file(&self.artifacts.object(file)?)?;
        let chunks = match body {
            FileBody::Chunks(c) => c,
            FileBody::Parts(parts) => {
                let mut all = Vec::new();
                for (part, _) in parts {
                    self.present(&part.digest)?;
                    all.extend(objects::parse_part(&self.artifacts.object(&part)?)?);
                }
                all
            }
        };
        if self.first_gone(&chunks)?.is_none() {
            return Ok(());
        }
        // Some chunks are missing. The file can still be rebuilt if it has a complete fold. The
        // fold does not need to be touched: gc keeps the fold as long as something names the file,
        // and this commit is about to name it.
        let why_not = match self.artifacts.fold_of(file)? {
            Ok(Some(_)) => return Ok(()),
            Ok(None) => None,
            Err(why) => Some(why),
        };
        // The file may have been unfolded after the first check of its chunks. Unfolding stores the
        // chunks again before it removes the fold, so check the chunks a second time.
        match self.first_gone(&chunks)? {
            Some(gone) => {
                if let Some(why) = why_not {
                    eprintln!(
                        "vk-registry: refusing a commit of the file {}: some of its chunks are not \
                         stored, and its fold cannot replace them: {why}",
                        file.digest
                    );
                }
                Err(gone.into())
            }
            None => Ok(()),
        }
    }

    /// The first of `chunks` that is not stored, or `None` if all are stored. The chunks before
    /// the missing chunk are touched, so that gc's grace period for them starts again.
    fn first_gone(&mut self, chunks: &[Chunk]) -> Result<Option<MissingObject>> {
        for c in chunks {
            if let Err(e) = self.present(&c.digest) {
                return e.downcast().map(Some);
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::{Path, PathBuf};
    use std::time::{Duration, SystemTime};

    use super::super::ArtifactsSpec;
    use super::super::durable::log::{self, Event};
    use super::*;
    use crate::artifacts::objects::{SET_CONFIG, Source};

    pub(crate) fn open_at(dir: &Path) -> Artifacts {
        let spec = ArtifactsSpec {
            root: dir.join("artifacts"),
            cap: 1 << 40,
            publish: Vec::new(),
            ..Default::default()
        };
        Artifacts::open(&spec, &dir.join("image")).unwrap()
    }

    pub(crate) fn open(tag: &str) -> Artifacts {
        let dir = crate::testtmp::root().join(format!("artifact-dirs-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        crate::Store::new(dir.join("image")).unwrap();
        open_at(&dir)
    }

    pub(crate) fn job() -> vk_hub_proto::token::CiClaims {
        vk_hub_proto::token::CiClaims {
            gitlab: "ab".repeat(16),
            project_id: 7,
            ref_type: None,
            git_ref: "main".into(),
            sha: Some("cd".repeat(20)),
            before_sha: None,
            protected: true,
            pipeline: 100,
            source: None,
            job_id: 1000,
            job_name: "build".into(),
        }
    }

    /// The directories listed are those of the store opened, whatever is put at its path, and
    /// a symlink among them is refused rather than listed through.
    #[test]
    fn a_listing_stays_in_the_store_opened() {
        let a = open("listing-replaced");
        let root = a.root().to_path_buf();
        let moved = root.with_file_name("moved");
        let project = "ab".repeat(16) + "/7";
        let dirs = ["publish/release/iso".into(), format!("space/{project}/100")];
        for dir in &dirs {
            std::fs::create_dir_all(root.join("repos").join(dir)).unwrap();
        }
        std::fs::rename(&root, &moved).unwrap();
        for dir in ["publish/release/decoy".into(), format!("space/{project}/9")] {
            std::fs::create_dir_all(root.join("repos").join(dir)).unwrap();
        }
        let space = Directory::Space {
            gitlab: "ab".repeat(16),
            project_id: 7,
            pipeline: 100,
        };
        assert_eq!(a.publication_dirs().unwrap(), [publish("iso")]);
        assert_eq!(a.spaces(None).unwrap(), [space]);
        for sub in ["publish", "space"] {
            std::fs::remove_dir_all(moved.join("repos").join(sub)).unwrap();
            let decoy = root.join("repos").join(sub);
            std::os::unix::fs::symlink(decoy, moved.join("repos").join(sub)).unwrap();
        }
        assert!(a.publication_dirs().is_err());
        assert!(a.spaces(None).is_err());
    }

    pub(crate) fn publish(top: &str) -> Directory {
        Directory::Publish {
            root: "release".into(),
            top: top.into(),
        }
    }

    /// A file of `bytes` stored durably in chunks of four bytes, as a completed upload leaves
    /// it: its size and sha256, and its object's digest.
    pub(crate) fn store_file(a: &Artifacts, bytes: &[u8]) -> Result<(FileInfo, String)> {
        let _shared = a.store.lock_shared()?;
        let mut chunks = Vec::new();
        for c in bytes.chunks(4) {
            let hex = crate::sha256_hex_raw(c);
            let mut held = a.reserve(a.allocation(c.len() as u64), false)?;
            a.put_blob(&hex, &a.store.blob_path(&hex), c, &mut held)?;
            chunks.push(Chunk {
                digest: format!("sha256:{hex}"),
                size: c.len() as u64,
            });
        }
        let info = FileInfo {
            size: bytes.len() as u64,
            sha256: crate::sha256_hex_raw(bytes),
        };
        let mut file = vec![objects::empty_config()];
        file.extend(objects::file(&chunks, &info)?);
        a.put_objects(&file, &mut a.reserve(a.needed(&file), false)?)?;
        Ok((info, file.last().expect("a file has a root").digest.clone()))
    }

    /// A file of `bytes`, stored, as an entry `name` of `set`.
    pub(crate) fn file(a: &Artifacts, name: &str, bytes: &[u8], set: &ObjectRef) -> Entry {
        let (info, digest) = store_file(a, bytes).unwrap();
        entry(name, info, &digest, set)
    }

    pub(crate) fn entry(name: &str, info: FileInfo, digest: &str, set: &ObjectRef) -> Entry {
        Entry {
            name: name.into(),
            kind: Kind::File(info),
            object: ObjectRef {
                media_type: MANIFEST.into(),
                digest: digest.into(),
                size: 0,
            },
            mode: 0o644,
            mtime: 1_700_000_000,
            set: set.clone(),
            owner: None,
            order: None,
            origin: None,
        }
    }

    pub(crate) fn provenance(paths: &[&str]) -> Provenance {
        Provenance {
            published: Some(job()),
            owner: Some(DirOwner {
                gitlab: "ab".repeat(16),
                project_id: 7,
                pipeline: 100,
            }),
            sources: paths
                .iter()
                .map(|p| (p.to_string(), Source::Writer))
                .collect(),
        }
    }

    /// The set holding the provenance of `paths`.
    pub(crate) fn set(txn: &Txn<'_>, paths: &[&str]) -> ObjectRef {
        txn.put_sets(&provenance(paths))
            .unwrap()
            .of(paths[0])
            .unwrap()
            .clone()
    }

    fn now() -> u64 {
        vk_peer::now_secs()
    }

    /// Every blob the object `digest` reaches, itself included, each checked stored, as gc's
    /// mark follows them: a manifest's config and layers, an index's manifests. A set's config
    /// reads as provenance.
    pub(crate) fn reach(a: &Artifacts, digest: &str, seen: &mut HashSet<String>) {
        if !seen.insert(digest.to_string()) {
            return;
        }
        let hex = digest_hex(digest).unwrap();
        let bytes = a
            .store
            .get_blob(hex)
            .unwrap()
            .unwrap_or_else(|| panic!("{digest} is gone"));
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        if let Some(c) = v.get("config") {
            let d = c["digest"].as_str().unwrap();
            let config = a
                .store
                .get_blob(digest_hex(d).unwrap())
                .unwrap()
                .unwrap_or_else(|| panic!("the config {d} of {digest} is gone"));
            if c["mediaType"] == SET_CONFIG {
                objects::parse_provenance(&config).unwrap();
            }
            seen.insert(d.to_string());
        }
        for l in v["layers"].as_array().into_iter().flatten() {
            let d = l["digest"].as_str().unwrap();
            assert!(
                a.store.find_blob(digest_hex(d).unwrap()).is_some(),
                "the chunk {d} of {digest} is gone"
            );
            seen.insert(d.to_string());
        }
        for m in v["manifests"].as_array().into_iter().flatten() {
            reach(a, m["digest"].as_str().unwrap(), seen);
        }
    }

    /// Check the whole graph `dir`'s record reaches is stored, and return its record's digest.
    fn whole(a: &Artifacts, dir: &Directory) -> Option<String> {
        let (digest, _) = a.current(dir).unwrap()?;
        reach(a, &digest, &mut HashSet::new());
        Some(digest)
    }

    pub(crate) fn age(dir: &Path, by: Duration) {
        let then = SystemTime::now() - by;
        for e in std::fs::read_dir(dir).unwrap() {
            let e = e.unwrap();
            let t = e.file_type().unwrap();
            if t.is_dir() {
                age(&e.path(), by);
            } else if t.is_file() {
                std::fs::File::options()
                    .write(true)
                    .open(e.path())
                    .unwrap()
                    .set_modified(then)
                    .unwrap();
            }
        }
    }

    const DAY: Duration = Duration::from_secs(86_400);

    /// The caller needs the missing object's digest to restore it and retry the commit.
    #[test]
    fn a_commit_names_the_object_it_misses() {
        let a = open("missing");
        let dir = publish("iso");
        let txn = a.begin(&dir).unwrap();
        let set = set(&txn, &["a.iso"]);
        let (info, _) = store_file(&a, b"stored").unwrap();
        let absent = format!("sha256:{}", "0".repeat(64));
        let tree = objects::tree(vec![entry("a.iso", info, &absent, &set)]).unwrap();
        let stored = txn.put_tree(&tree).unwrap();
        let e = txn
            .commit(&stored, Retention::Keep, None, true, now())
            .unwrap_err();
        assert_eq!(MissingObject::of(&e), Some(&MissingObject(absent)));
        assert!(a.current(&dir).unwrap().is_none());
    }

    /// Every object a commit makes reachable is synced, with its name, before the tag is: the
    /// chunks and file a job completed, the sets, the link and its config, the trees, the
    /// record. The tag's directories are synced into their parents before it, and its rename
    /// after, through its own directory and the one it was staged in.
    #[test]
    fn a_commit_syncs_what_it_reaches_before_the_tag() {
        let a = open("durable");
        let dir = publish("iso");
        log::start();
        let entry = file(
            &a,
            "a.iso",
            b"0123456789",
            &ObjectRef {
                media_type: MANIFEST.into(),
                digest: String::new(),
                size: 0,
            },
        );
        let txn = a.begin(&dir).unwrap();
        let set = set(&txn, &["a.iso", "latest"]);
        let entry = Entry {
            set: set.clone(),
            ..entry
        };
        let link = Entry {
            name: "latest".into(),
            kind: Kind::Link {
                target: "a.iso".into(),
            },
            object: txn.put_link("a.iso").unwrap(),
            mode: 0o777,
            mtime: 0,
            set: set.clone(),
            owner: None,
            order: None,
            origin: None,
        };
        let tree = txn
            .put_tree(&objects::tree(vec![entry, link]).unwrap())
            .unwrap();
        let record = txn
            .commit(&tree, Retention::Keep, None, true, now())
            .unwrap();
        let events = log::take();
        let tag = crate::path_of(a.store.tag_path("publish/release/iso", CURRENT));
        let at = |e: &Event| events.iter().position(|x| x == e);
        let tag_synced = at(&Event::Synced(tag.clone())).expect("the tag is synced");
        let tag_renamed = at(&Event::Renamed(tag.clone())).expect("and renamed");
        assert!(tag_synced < tag_renamed);
        let tags_dir = tag.parent().unwrap().to_path_buf();
        assert_eq!(
            events[tag_renamed + 1..],
            [
                Event::SyncedDir(tags_dir.clone()),
                Event::SyncedDir(crate::path_of(a.store.uploads_dir()))
            ]
        );
        // The directories made for the tag, each synced into its parent before the tag.
        let made: Vec<usize> = events
            .iter()
            .enumerate()
            .filter_map(|(i, e)| matches!(e, Event::MadeDir(_)).then_some(i))
            .collect();
        assert!(!made.is_empty());
        for i in made {
            let Event::MadeDir(d) = &events[i] else {
                unreachable!()
            };
            assert_eq!(
                events[i + 1],
                Event::SyncedDir(d.parent().unwrap().to_path_buf())
            );
            assert!(i < tag_synced);
        }
        assert!(events.contains(&Event::MadeDir(tags_dir)));
        // Everything the record reaches: synced, renamed, and its directory synced, before the
        // tag.
        let mut reached = HashSet::new();
        reach(&a, &record, &mut reached);
        assert!(reached.len() >= 10, "{reached:?}");
        for digest in &reached {
            let (path, _) = a.store.find_blob(digest_hex(digest).unwrap()).unwrap();
            let path = crate::path_of(path);
            let synced = at(&Event::Synced(path.clone())).expect(digest);
            let renamed = at(&Event::Renamed(path.clone())).expect(digest);
            assert!(synced < renamed && renamed < tag_synced, "{digest}");
            let dir_synced = events[renamed..]
                .iter()
                .position(|e| *e == Event::SyncedDir(path.parent().unwrap().to_path_buf()))
                .expect(digest);
            assert!(renamed + dir_synced < tag_synced, "{digest}");
        }
        let (digest, r) = a.current(&dir).unwrap().unwrap();
        assert_eq!(digest, record);
        assert_eq!(&r.current, tree.root());
    }

    /// A blob is charged once renamed into place, even when syncing its directory fails after:
    /// what the counter says matches what the blobs take on disk.
    #[test]
    fn a_blob_is_charged_even_when_its_directory_sync_fails() {
        let a = open("charge");
        let mut x = 7u64;
        let bytes: Vec<u8> = (0..20_000)
            .map(|_| {
                x = x
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (x >> 56) as u8
            })
            .collect();
        let hex = crate::sha256_hex_raw(&bytes);
        let before = a.used();
        {
            let _shared = a.store.lock_shared().unwrap();
            let mut held = a.reserve(a.allocation(bytes.len() as u64), false).unwrap();
            log::start();
            // Its bytes synced, the rename, then the directory's sync, which fails.
            log::crash_after(3);
            let e = a
                .put_blob(&hex, &a.store.blob_path(&hex), &bytes, &mut held)
                .unwrap_err();
            assert!(format!("{e:#}").contains(log::CRASHED), "{e:#}");
            let events = log::take();
            assert!(
                matches!(events.last(), Some(Event::SyncedDir(_))),
                "{events:?}"
            );
        }
        assert!(a.store.find_blob(&hex).is_some());
        let charged = a.used();
        assert!(charged >= before + bytes.len() as u64, "{charged}");
        a.recount().unwrap();
        assert_eq!(a.used(), charged, "the count on disk");
    }

    /// A retry of a commit whose tag was renamed but not synced syncs it before answering, and
    /// a tree stored by another transaction, or one reaching what is not stored, is refused.
    #[test]
    fn a_commit_is_durable_on_retry_and_complete() {
        let a = open("retry");
        let dir = publish("docs");
        let txn = a.begin(&dir).unwrap();
        let set = set(&txn, &["f"]);
        drop(txn);
        let f = file(&a, "f", b"some bytes", &set);
        let txn = a.begin(&dir).unwrap();
        let tree = txn
            .put_tree(&objects::tree(vec![f.clone()]).unwrap())
            .unwrap();
        let record = txn
            .commit(&tree, Retention::Keep, None, true, now())
            .unwrap();
        log::start();
        let txn = a.begin(&dir).unwrap();
        let again = txn
            .put_tree(&objects::tree(vec![f.clone()]).unwrap())
            .unwrap();
        assert_eq!(
            txn.commit(&again, Retention::Keep, None, true, now())
                .unwrap(),
            record
        );
        let tag = crate::path_of(a.store.tag_path("publish/release/docs", CURRENT));
        let events = log::take();
        assert!(events.contains(&Event::Synced(tag.clone())), "{events:?}");
        assert_eq!(
            events.last(),
            Some(&Event::SyncedDir(tag.parent().unwrap().to_path_buf()))
        );

        let other = a.begin(&publish("other")).unwrap();
        let foreign = other
            .put_tree(&objects::tree(vec![f.clone()]).unwrap())
            .unwrap();
        drop(other);
        let txn = a.begin(&dir).unwrap();
        let e = txn
            .commit(&foreign, Retention::Keep, None, true, now())
            .unwrap_err();
        assert!(format!("{e:#}").contains("another transaction"), "{e:#}");
        // A file whose chunk went, and one whose object went, before the batch named them.
        for (name, content, lose_chunk) in [
            ("g", b"gone chunk".as_slice(), true),
            ("h", b"gone file", false),
        ] {
            let g = file(&a, name, content, &set);
            let (_, chunks) = a.file(&g.object).unwrap();
            let lost = if lose_chunk {
                chunks[1].digest.clone()
            } else {
                g.object.digest.clone()
            };
            let (path, _) = a.store.find_blob(digest_hex(&lost).unwrap()).unwrap();
            path.unlink().unwrap();
            let txn = a.begin(&dir).unwrap();
            let tree = txn
                .put_tree(&objects::tree(vec![f.clone(), g]).unwrap())
                .unwrap();
            let e = txn
                .commit(&tree, Retention::Keep, None, true, now())
                .unwrap_err();
            assert!(format!("{e:#}").contains(lost.as_str()), "{e:#}");
            assert_eq!(a.current(&dir).unwrap().unwrap().0, record);
        }
    }

    /// Both collectors skip `tags`, `manifests` and `blobs`. Using any of them as a
    /// root or top directory would hide the record.
    #[test]
    fn no_directory_is_named_after_the_store_layout() {
        assert_eq!(publish("iso").repository().unwrap(), "publish/release/iso");
        for name in ["tags", "manifests", "blobs"] {
            let as_root = Directory::Publish {
                root: name.into(),
                top: "iso".into(),
            };
            assert!(as_root.repository().is_err(), "{name}");
            assert!(publish(name).repository().is_err(), "{name}");
        }
    }

    /// If syncing the tag fails after rename, a retry in the same process must make
    /// the tag durable before returning the same record.
    #[test]
    fn a_change_recovers_from_a_failed_sync_without_a_restart() {
        let renamed_tag = |events: &[Event]| {
            events
                .iter()
                .position(|e| matches!(e, Event::Renamed(p) if p.ends_with("tags/current")))
                .unwrap()
        };
        let probe = open("failed-sync-probe");
        log::start();
        change(&probe, &publish("docs"), b"a release").unwrap();
        let at = renamed_tag(&log::take()) + 1;
        let a = open("failed-sync");
        let dir = publish("docs");
        log::start();
        log::crash_after(at);
        let e = change(&a, &dir, b"a release").unwrap_err();
        assert!(format!("{e:#}").contains(log::CRASHED), "{e:#}");
        log::take();
        let (landed, _) = a.current(&dir).unwrap().unwrap();
        log::start();
        assert_eq!(change(&a, &dir, b"a release").unwrap(), landed);
        let tag = crate::path_of(a.store.tag_path("publish/release/docs", CURRENT));
        let events = log::take();
        assert!(events.contains(&Event::Synced(tag.clone())), "{events:?}");
        assert_eq!(
            events.last(),
            Some(&Event::SyncedDir(tag.parent().unwrap().to_path_buf()))
        );
    }

    /// Superseded trees stay reachable through the record's history; a directory without
    /// history keeps none.
    #[test]
    fn a_record_keeps_superseded_trees_with_history_only() {
        let a = open("history");
        let commit = |dir: &Directory, content: &[u8], history: bool| {
            let txn = a.begin(dir).unwrap();
            let set = set(&txn, &["f"]);
            drop(txn);
            let f = file(&a, "f", content, &set);
            let txn = a.begin(dir).unwrap();
            let tree = txn.put_tree(&objects::tree(vec![f]).unwrap()).unwrap();
            txn.commit(&tree, Retention::Keep, None, history, now())
                .unwrap();
            tree.root().clone()
        };
        let dir = publish("docs");
        let first = commit(&dir, b"one", true);
        let second = commit(&dir, b"two", true);
        let (_, r) = a.current(&dir).unwrap().unwrap();
        assert_eq!(r.current, second);
        let shard = objects::parse_history(&a.object(&r.history[0].shard).unwrap()).unwrap();
        assert_eq!(shard.len(), 1);
        assert_eq!(shard[0].tree, first);
        commit(&dir, b"three", true);
        let (_, r) = a.current(&dir).unwrap().unwrap();
        assert_eq!(r.history.len(), 1, "the newest shard grows");
        let shard = objects::parse_history(&a.object(&r.history[0].shard).unwrap()).unwrap();
        assert_eq!(
            shard.iter().map(|s| &s.tree).collect::<Vec<_>>(),
            [&first, &second]
        );
        let space = Directory::Space {
            gitlab: "ab".repeat(16),
            project_id: 7,
            pipeline: 100,
        };
        commit(&space, b"one", false);
        commit(&space, b"two", false);
        assert!(a.current(&space).unwrap().unwrap().1.history.is_empty());
    }

    /// An idle directory's history goes once past its window: the gc compacts it first, and
    /// the configured collector, or the bare-root one after a compaction, takes the trees only
    /// it kept. What is within the window stays, and so does a dry run's.
    #[test]
    fn idle_history_expires() {
        let a = open("idle-history");
        let commit = |dir: &Directory, content: &[u8], at: u64| {
            let txn = a.begin(dir).unwrap();
            let set = set(&txn, &["f"]);
            drop(txn);
            let f = file(&a, "f", content, &set);
            let txn = a.begin(dir).unwrap();
            let tree = txn.put_tree(&objects::tree(vec![f]).unwrap()).unwrap();
            txn.commit(&tree, Retention::Keep, None, true, at).unwrap();
        };
        let day = DAY.as_secs();
        let (old, recent) = (publish("old"), publish("recent"));
        let stored = |a: &Artifacts, chunk: &[u8]| {
            a.store.find_blob(&crate::sha256_hex_raw(chunk)).is_some()
        };
        let history = |a: &Artifacts, dir: &Directory| a.current(dir).unwrap().unwrap().1.history;
        commit(&old, b"one1", now() - 3 * day);
        commit(&old, b"two2", now() - 2 * day);
        commit(&recent, b"thr3", now() - 3 * day);
        commit(&recent, b"fou4", now() - 3600);
        age(a.root(), 2 * DAY);
        a.gc(7 * DAY, DAY, true).unwrap();
        assert_eq!(history(&a, &old).len(), 1, "a dry run compacts nothing");
        a.gc(7 * DAY, DAY, false).unwrap();
        assert!(history(&a, &old).is_empty());
        assert!(!stored(&a, b"one1"));
        assert!(stored(&a, b"two2"));
        assert_eq!(history(&a, &recent).len(), 1);
        assert!(stored(&a, b"thr3"));
        whole(&a, &old);
        whole(&a, &recent);
        // The bare-root collector follows what the compaction left.
        commit(&old, b"one5", now() - 3 * day);
        commit(&old, b"two6", now() - 2 * day);
        assert_eq!(a.compact_histories(now()).unwrap(), 1);
        assert_eq!(a.compact_histories(now()).unwrap(), 0);
        age(a.root(), 2 * DAY);
        crate::gc("vk-registry", a.root().to_path_buf(), 7 * DAY, DAY, false).unwrap();
        assert!(!stored(&a, b"one5"));
        assert!(stored(&a, b"two6"));
        whole(&a, &old);
        whole(&a, &recent);
    }

    fn by(git_ref: &str, pipeline: u64) -> Stamp {
        Stamp::By(objects::tests::published(git_ref, pipeline))
    }

    /// A record carries its current tree's stamp, which goes into the history with the tree
    /// once another replaces it. A record changed with its tree kept, for a claim, keeps that
    /// stamp whatever the commit says; a space and an export carry none.
    #[test]
    fn a_stamp_follows_its_tree_and_a_claim_keeps_it() {
        let a = open("stamps");
        let dir = publish("docs");
        let commit = |content: &[u8], ref_owner: Option<RefOwner>, stamp: Stamp| {
            let txn = a.begin(&dir).unwrap();
            let set = set(&txn, &["f"]);
            drop(txn);
            let f = file(&a, "f", content, &set);
            let txn = a.begin(&dir).unwrap();
            let tree = txn.put_tree(&objects::tree(vec![f]).unwrap()).unwrap();
            txn.commit_owned(
                &tree,
                Retention::Keep,
                (None, ref_owner),
                Some(Released::new()),
                now(),
                stamp,
            )
            .unwrap();
        };
        let record = || a.current(&dir).unwrap().unwrap().1;
        commit(b"one", None, by("refs/heads/main", 1));
        let first = record();
        assert_eq!(first.published, by("refs/heads/main", 1));
        let owner = RefOwner {
            gitlab: "ab".repeat(16),
            project_id: 7,
            git_ref: "refs/heads/main".into(),
            protected: true,
        };
        commit(b"one", Some(owner.clone()), by("refs/heads/other", 2));
        let claimed = record();
        assert_eq!(claimed.current, first.current);
        assert_eq!(claimed.ref_owner, Some(owner.clone()));
        assert_eq!(claimed.published, by("refs/heads/main", 1));
        assert!(claimed.history.is_empty());
        commit(b"two", Some(owner), Stamp::None);
        let second = record();
        assert_eq!(second.published, Stamp::None);
        let shard = objects::parse_history(&a.object(&second.history[0].shard).unwrap()).unwrap();
        assert_eq!(shard[0].tree, first.current);
        assert_eq!(shard[0].published, by("refs/heads/main", 1));

        let space = Directory::Space {
            gitlab: "ab".repeat(16),
            project_id: 7,
            pipeline: 100,
        };
        let txn = a.begin(&space).unwrap();
        let set = set(&txn, &["f"]);
        drop(txn);
        let f = file(&a, "f", b"space", &set);
        let txn = a.begin(&space).unwrap();
        let tree = txn.put_tree(&objects::tree(vec![f]).unwrap()).unwrap();
        txn.commit(&tree, Retention::Keep, None, false, now())
            .unwrap();
        assert_eq!(a.current(&space).unwrap().unwrap().1.published, Stamp::None);
        let export = Directory::Export {
            gitlab: "ab".repeat(16),
            project_id: 7,
            pipeline: 100,
            id: "e".repeat(32),
        };
        let txn = a.begin(&export).unwrap();
        txn.commit_export(
            (&second.current, second.totals),
            now() + 60,
            DirOwner {
                gitlab: "ab".repeat(16),
                project_id: 7,
                pipeline: 100,
            },
            &job(),
        )
        .unwrap();
        assert_eq!(
            a.current(&export).unwrap().unwrap().1.published,
            Stamp::None
        );
    }

    /// A failed sync after rename leaves the stamped tree current even if the writer
    /// received no confirmation. A retry preserves the record.
    #[test]
    fn a_failed_sync_leaves_its_stamp() {
        let renamed_tag = |events: &[Event]| {
            events
                .iter()
                .position(|e| matches!(e, Event::Renamed(p) if p.ends_with("tags/current")))
                .unwrap()
        };
        let stamp = by("refs/heads/main", 1);
        let probe = open("failed-sync-stamp-probe");
        log::start();
        change_by(&probe, &publish("docs"), b"a release", stamp.clone()).unwrap();
        let at = renamed_tag(&log::take()) + 1;
        let a = open("failed-sync-stamp");
        let dir = publish("docs");
        log::start();
        log::crash_after(at);
        change_by(&a, &dir, b"a release", stamp.clone()).unwrap_err();
        log::take();
        let (landed, record) = a.current(&dir).unwrap().unwrap();
        assert_eq!(record.published, stamp);
        let retried = change_by(&a, &dir, b"a release", by("refs/heads/other", 2)).unwrap();
        assert_eq!(retried, landed);
        assert_eq!(a.current(&dir).unwrap().unwrap().1.published, stamp);
    }

    /// Stamps never fail a commit, nor move a shard boundary: objects that would pass their
    /// limit with them are written without, as a release keeping none would write them, and
    /// what they lose reads as unknown.
    #[test]
    fn a_stamp_never_fails_a_write() {
        let a = open("stamp-fits");
        let dir = publish("docs");
        let repo = dir.repository().unwrap();
        let day = DAY.as_secs();
        let t = now();
        let stored = |objects: &[Object]| {
            let _shared = a.store.lock_shared().unwrap();
            a.put_objects(objects, &mut a.past_cap()).unwrap();
        };
        let tree_ref = |n: u64| ObjectRef {
            media_type: INDEX.into(),
            digest: format!("sha256:{}", crate::sha256_hex_raw(&n.to_le_bytes())),
            size: 10,
        };
        // Install `history` and a record of it, as an earlier commit would have left them.
        let install = |history: Vec<objects::HistoryRef>, published: Stamp, current: ObjectRef| {
            let record = objects::record(&Record {
                current,
                totals: TreeTotals::default(),
                history,
                retention: Retention::Keep,
                owner: None,
                ref_owner: None,
                sealer: None,
                received: None,
                published,
            })
            .unwrap();
            stored(std::slice::from_ref(&record));
            durable::mkdirs(&a.store.root, &Path::new("repos").join(&repo).join("tags")).unwrap();
            a.store
                .atomic_write(&a.store.tag_path(&repo, CURRENT), record.digest.as_bytes())
                .unwrap();
        };
        let commit = |content: &[u8], stamp: Stamp| {
            let txn = a.begin(&dir).unwrap();
            let set = set(&txn, &["f"]);
            drop(txn);
            let f = file(&a, "f", content, &set);
            let txn = a.begin(&dir).unwrap();
            let tree = txn.put_tree(&objects::tree(vec![f]).unwrap()).unwrap();
            txn.commit_owned(
                &tree,
                Retention::Keep,
                (None, None),
                Some(Released::new()),
                t,
                stamp,
            )
        };
        let read = |r: &ObjectRef| objects::parse_history(&a.object(r).unwrap()).unwrap();
        // The tree each installed record names current: one the commit can read.
        let current = {
            let txn = a.begin(&dir).unwrap();
            txn.put_tree(&objects::tree(vec![]).unwrap())
                .unwrap()
                .root()
                .clone()
        };

        // A shard of stamped trees that only fits as it is: one more stamped tree passes
        // what an object holds, though the shard is far under its target unstamped.
        let stamp = by(&format!("refs/heads/{}", "b".repeat(280)), 1);
        let tree = |n: u64, published: Stamp| objects::Superseded {
            tree: tree_ref(n),
            at: t - day / 2,
            released: Released::new(),
            published,
        };
        let trees = |n: u64| -> Vec<objects::Superseded> {
            (0..n).map(|i| tree(i, stamp.clone())).collect()
        };
        // What one shard of `n` such trees takes; past an object, more than it holds.
        let len = |n: u64| {
            objects::history(&trees(n)).map_or(MAX_OBJECT as u64 + 1, |h| h.bytes.len() as u64)
        };
        let per = (len(200) - len(100)) / 100;
        let mut n = (MAX_OBJECT as u64 - len(0)) / per;
        while len(n) > MAX_OBJECT as u64 {
            n -= 1;
        }
        while len(n + 1) <= MAX_OBJECT as u64 {
            n += 1;
        }
        let trees = trees(n);
        let shard = objects::history(&trees).unwrap();
        assert!(
            objects::history_stamped(&trees, false).unwrap().bytes.len() < objects::SHARD_TARGET
        );
        stored(std::slice::from_ref(&shard));
        let history = vec![objects::HistoryRef {
            shard: shard.at(INDEX),
            oldest: t - day / 2,
            newest: t - day / 2,
            released: Released::new(),
        }];
        install(history, stamp.clone(), current.clone());
        commit(b"one", stamp.clone()).unwrap();
        let r = a.current(&dir).unwrap().unwrap().1;
        assert_eq!(r.history.len(), 1, "no shard boundary moved");
        let kept = read(&r.history[0].shard);
        assert_eq!(kept.len(), trees.len() + 1);
        assert!(kept.iter().all(|t| t.published == Stamp::Unknown));
        assert_eq!(r.published, Stamp::Unknown);
        // The next commit stamps again.
        commit(b"two", stamp.clone()).unwrap();
        assert_eq!(a.current(&dir).unwrap().unwrap().1.published, stamp);

        // A record that only fits unstamped: its history's released paths fill it.
        let fill = |len: usize| {
            let released = Released::from([("p".repeat(len), objects::Usage::default())]);
            let shard = objects::history(&[objects::Superseded {
                tree: tree_ref(7),
                at: t - day / 2,
                released: released.clone(),
                published: Stamp::Unknown,
            }])
            .unwrap();
            (
                shard.clone(),
                vec![objects::HistoryRef {
                    shard: shard.at(INDEX),
                    oldest: t - day / 2,
                    newest: t - day / 2,
                    released,
                }],
            )
        };
        // The record the commit writes, unstamped, for a fill of `len`: as long as can be.
        let after = |len: usize| {
            let (shard, history) = fill(len);
            let (h, _) = objects::supersede_releasing(
                &history,
                |_| objects::parse_history(&shard.bytes),
                (current.clone(), Stamp::Unknown),
                Released::new(),
                t,
                false,
            )
            .unwrap();
            let record = objects::record(&Record {
                current: tree_ref(1 << 42),
                totals: TreeTotals::default(),
                history: h,
                retention: Retention::Keep,
                owner: None,
                ref_owner: None,
                sealer: None,
                received: None,
                published: Stamp::Unknown,
            });
            record.map_or(usize::MAX, |r| r.bytes.len())
        };
        let mut len = MAX_OBJECT - 4096;
        len += MAX_OBJECT - after(len);
        while after(len) > MAX_OBJECT {
            len -= 1;
        }
        // Room for the digits the tree's actual totals may take.
        len -= 16;
        let (shard, history) = fill(len);
        stored(std::slice::from_ref(&shard));
        install(history, Stamp::Unknown, current.clone());
        commit(b"three", stamp.clone()).unwrap();
        let (_, r) = a.current(&dir).unwrap().unwrap();
        assert_eq!(r.published, Stamp::Unknown);
        assert_eq!(r.history.len(), 2);
        assert!(
            objects::record(&Record {
                published: stamp.clone(),
                ..r
            })
            .is_err()
        );
    }

    /// Paths resolve through subtrees and links, `..` included, never above the root nor
    /// past the hops, and say where they led, or whether they led out.
    #[test]
    fn paths_resolve_through_links_within_the_directory() {
        let a = open("resolve");
        let dir = publish("repo");
        let txn = a.begin(&dir).unwrap();
        let set = set(&txn, &["x"]);
        drop(txn);
        let release = file(&a, "Release", b"release", &set);
        let txn = a.begin(&dir).unwrap();
        let link = |name: &str, target: &str| Entry {
            name: name.into(),
            kind: Kind::Link {
                target: target.into(),
            },
            object: txn.put_link(target).unwrap(),
            mode: 0o777,
            mtime: 0,
            set: set.clone(),
            owner: None,
            order: None,
            origin: None,
        };
        let snapshot = txn
            .put_tree(&objects::tree(vec![release.clone()]).unwrap())
            .unwrap();
        let snapshots = txn
            .put_tree(
                &objects::tree(vec![
                    snapshot.entry("v1", 0o755, 0, set.clone()),
                    link("latest", "v1"),
                ])
                .unwrap(),
            )
            .unwrap();
        let mut loop_links = vec![link("loop0", "loop1")];
        loop_links
            .extend((1..=MAX_HOPS).map(|i| link(&format!("loop{i}"), &format!("loop{}", i + 1))));
        let mut top = vec![
            snapshots.entry("snapshots", 0o755, 0, set.clone()),
            link("dists", "snapshots/latest"),
            link("up", ".."),
            link("deep", "snapshots/latest/../v1/Release"),
            link("close", "loop3"),
        ];
        top.extend(loop_links);
        top.push(link(&format!("loop{}", MAX_HOPS + 1), "snapshots"));
        let root = txn.put_tree(&objects::tree(top).unwrap()).unwrap();
        let r = root.root().clone();
        let file_at = |path: &str| match a.resolve(&r, path).unwrap() {
            Some((Resolved::File(e), names)) => Some((e.object, names.join("/"))),
            _ => None,
        };
        let release_at = Some((release.object.clone(), "snapshots/v1/Release".to_string()));
        assert_eq!(file_at("snapshots/v1/Release"), release_at);
        assert_eq!(file_at("dists/Release"), release_at);
        assert_eq!(file_at("deep"), release_at);
        assert_eq!(file_at("snapshots/v1/Release/x"), None);
        assert_eq!(file_at("snapshots/../dists/Release"), release_at);
        // `..` after a link climbs from where the link led, as a filesystem does.
        assert_eq!(file_at("dists/../latest/Release"), release_at);
        assert_eq!(
            a.resolve(&r, "").unwrap(),
            Some((Resolved::Dir(r.clone()), Vec::new()))
        );
        assert_eq!(
            a.resolve(&r, "dists/").unwrap(),
            Some((
                Resolved::Dir(snapshot.root().clone()),
                vec!["snapshots".to_string(), "v1".to_string()]
            ))
        );
        assert_eq!(a.resolve(&r, "up").unwrap(), None, "above the root");
        assert_eq!(a.resolve(&r, "..").unwrap(), None);
        assert_eq!(a.resolve(&r, "missing").unwrap(), None);
        // `close` takes MAX_HOPS links to reach a directory; `loop0` one more.
        assert!(matches!(
            a.resolve(&r, "close").unwrap(),
            Some((Resolved::Dir(_), _))
        ));
        assert_eq!(a.resolve(&r, "loop0").unwrap(), None, "past the hops");
        // An escape differs from a missing target.
        assert_eq!(a.walk(&r, "up").unwrap(), Walk::Escapes);
        assert_eq!(a.walk(&r, "loop0").unwrap(), Walk::Escapes);
        assert_eq!(a.walk(&r, "missing").unwrap(), Walk::Missing);
        assert_eq!(a.walk(&r, "deep/x").unwrap(), Walk::Missing);
        assert!(a.resolve(&r, "a//b").is_err());
        // Record each link at its resolved location, including repeated visits.
        let (walk, links) = a.walk_links(&r, "dists/../latest/Release").unwrap();
        assert!(matches!(walk, Walk::Found(Resolved::File(_), _)));
        let latest = vec!["snapshots".to_string(), "latest".into()];
        assert_eq!(links, [vec!["dists".to_string()], latest.clone(), latest]);
    }

    /// One change of every kind a directory sees: chunks and a file stored, sets, a link, a
    /// subtree, a tree, a commit with history.
    fn change(a: &Artifacts, dir: &Directory, content: &[u8]) -> Result<String> {
        change_by(a, dir, content, Stamp::None)
    }

    /// [`change`], its tree stamped `published`.
    fn change_by(
        a: &Artifacts,
        dir: &Directory,
        content: &[u8],
        published: Stamp,
    ) -> Result<String> {
        change_at(a, dir, content, published, now())
    }

    /// [`change_by`], committed at `at`, which the record's history keeps.
    fn change_at(
        a: &Artifacts,
        dir: &Directory,
        content: &[u8],
        published: Stamp,
        at: u64,
    ) -> Result<String> {
        let (info, digest) = store_file(a, content)?;
        let txn = a.begin(dir)?;
        let sets = txn.put_sets(&provenance(&["sub/new.iso", "latest"]))?;
        let set = sets.of("latest").unwrap().clone();
        let f = entry("new.iso", info, &digest, &set);
        let sub = txn.put_tree(&objects::tree(vec![f])?)?;
        let link = Entry {
            name: "latest".into(),
            kind: Kind::Link {
                target: "sub/new.iso".into(),
            },
            object: txn.put_link("sub/new.iso")?,
            mode: 0o777,
            mtime: 0,
            set: set.clone(),
            owner: None,
            order: None,
            origin: None,
        };
        let tree = txn.put_tree(&objects::tree(vec![sub.entry("sub", 0o755, 0, set), link])?)?;
        let released = match txn.current()? {
            Some((_, old)) => a.released(&old.current, &tree.root, &[])?,
            None => Released::new(),
        };
        txn.commit_owned(
            &tree,
            Retention::Keep,
            (None, None),
            Some(released),
            at,
            published,
        )
    }

    /// Whether each name an operation published survives a power cut: synced into a directory
    /// after its last rename or creation, below directories that are themselves.
    pub(crate) struct Durability {
        pub(crate) events: Vec<Event>,
    }

    impl Durability {
        fn entry_durable(&self, path: &Path, since: usize) -> bool {
            let parent = path.parent().unwrap().to_path_buf();
            self.events[since..].contains(&Event::SyncedDir(parent))
        }

        /// The paths the operation made, file or directory, that a power cut may take away.
        pub(crate) fn lost(&self) -> Vec<PathBuf> {
            let mut lost = Vec::new();
            for (i, e) in self.events.iter().enumerate() {
                let (Event::Renamed(p) | Event::MadeDir(p)) = e else {
                    continue;
                };
                let last = self.events.iter().rposition(|x| x == e).unwrap();
                if last == i && !self.entry_durable(p, i) {
                    lost.push(p.clone());
                }
            }
            lost
        }
    }

    /// At every step, a crash or power cut leaves the old record (none on the first write)
    /// or the new one. All referenced objects survive, including provenance. No staged tag
    /// in the tags directory keeps unreachable objects alive through gc.
    #[test]
    fn a_crash_or_power_cut_anywhere_leaves_a_whole_graph() {
        for first in [false, true] {
            crash_everywhere(first);
        }
    }

    fn crash_everywhere(first: bool) {
        let base = crate::testtmp::root().join(format!("artifact-dirs-crash-{first}"));
        let dir = publish("delivery");
        // One time for every change: a record's history keeps it, so the record's digest, and
        // with it the shard a sharded store files it in, would otherwise differ from the run
        // that counted the crash points.
        let at = now();
        let change = |a: &Artifacts, dir: &Directory, content: &[u8]| {
            change_at(a, dir, content, Stamp::None, at)
        };
        // A directory of its own for each run: the directories this process synced are
        // remembered by path and inode, and one made again at a path a run before used may
        // get that inode back, which would skip its sync.
        let fresh = |n: usize, power_cut: bool| {
            let d = base.join(format!("{n}-{power_cut}"));
            let _ = std::fs::remove_dir_all(&d);
            crate::Store::new(d.join("image")).unwrap();
            let a = open_at(&d);
            let old = (!first).then(|| change(&a, &dir, b"the release before").unwrap());
            (d, a, old)
        };
        let (_, a, _) = fresh(0, false);
        log::start();
        change(&a, &dir, b"the new release").unwrap();
        let points = log::take().len();
        assert!(points > 30, "{points}");
        drop(a);
        for (n, power_cut) in (1..=points).flat_map(|n| [(n, false), (n, true)]) {
            let (d, a, old) = fresh(n, power_cut);
            let tag = crate::path_of(a.store.tag_path(&dir.repository().unwrap(), CURRENT));
            log::start();
            log::crash_after(n);
            // Past the last step that must succeed, the change answers as it would have.
            if let Err(e) = change(&a, &dir, b"the new release") {
                assert!(format!("{e:#}").contains(log::CRASHED), "{n}: {e:#}");
            } else {
                assert_eq!(n, points, "{first}");
            }
            let events = log::take();
            drop(a);
            if power_cut {
                for p in (Durability { events }).lost() {
                    if p == tag
                        && let Some(old) = &old
                    {
                        std::fs::write(&p, old).unwrap();
                    } else if p.is_dir() {
                        std::fs::remove_dir_all(&p).unwrap();
                    } else {
                        let _ = std::fs::remove_file(&p);
                    }
                }
            }
            let a = open_at(&d);
            let tags: Vec<_> = match std::fs::read_dir(tag.parent().unwrap()) {
                Ok(dir) => dir.map(|e| e.unwrap().file_name()).collect(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                Err(e) => panic!("{e}"),
            };
            let before = whole(&a, &dir);
            assert_eq!(tags.len(), usize::from(before.is_some()), "{n}: {tags:?}");
            // A committed replacement must retain its history accounting after a crash.
            if let Some((_, r)) = a.current(&dir).unwrap()
                && let Some(h) = r.history.first()
            {
                assert!(!first, "{n}: a history");
                assert!(!h.released.is_empty(), "{n} {power_cut}: no accounting");
            }
            assert!(tags.iter().all(|t| t == CURRENT), "{n}: {tags:?}");
            assert!(first || before.is_some(), "{n}: a record");
            age(a.root(), 60 * DAY);
            a.gc(7 * DAY, DAY, false).unwrap();
            assert_eq!(whole(&a, &dir), before, "{n} {power_cut}");
            let mut reached = HashSet::new();
            if let Some(before) = &before {
                reach(&a, before, &mut reached);
                let (_, r) = a.current(&dir).unwrap().unwrap();
                for h in &r.history {
                    reach(&a, &h.shard.digest, &mut reached);
                }
            }
            // Nothing else is left: what the change wrote and nothing named went.
            let mut left: Vec<String> = crate::pooled_files(a.root())
                .into_iter()
                .map(|p| format!("sha256:{}", p.file_name().unwrap().to_str().unwrap()))
                .filter(|d| !reached.contains(d))
                .collect();
            left.sort();
            assert_eq!(left, Vec::<String>::new(), "{n} {power_cut}");
            assert_eq!(
                a.store.dir_files(Path::new("uploads")),
                Vec::<PathBuf>::new()
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// GC must keep the publication's sharded tree, multipart file, link, sets with
    /// provenance, history with release accounting, and the revocation list. It must
    /// collect the expired space and blobs reachable only from it.
    struct GcFixture {
        kept: Directory,
        /// A directory as an import leaves it: legacy sets, one naming a publisher.
        imported: Directory,
        space: Directory,
        big: Vec<objects::Object>,
        info: FileInfo,
        bytes: Vec<u8>,
        /// A blob only the space reaches.
        only_space: String,
    }

    impl GcFixture {
        fn new(a: &Artifacts) -> GcFixture {
            // A file of more chunks than one manifest holds.
            let chunks: Vec<objects::Chunk> = (0u16..9000)
                .map(|i| objects::Chunk {
                    digest: a.store.put_blob(&i.to_le_bytes()).unwrap(),
                    size: 2,
                })
                .collect();
            let bytes: Vec<u8> = (0u16..9000).flat_map(u16::to_le_bytes).collect();
            let info = FileInfo {
                size: bytes.len() as u64,
                sha256: crate::sha256_hex_raw(&bytes),
            };
            let big = objects::file(&chunks, &info).unwrap();
            assert!(big.len() > 2, "parts");
            let f = GcFixture {
                kept: publish("delivery"),
                imported: publish("imported"),
                space: Directory::Space {
                    gitlab: "ab".repeat(16),
                    project_id: 7,
                    pipeline: 100,
                },
                big,
                info,
                bytes,
                only_space: crate::sha256_hex_raw(b"spac"),
            };
            f.commit(a, &f.kept, Retention::Keep, "v1");
            f.commit(a, &f.kept, Retention::Keep, "v2");
            f.commit_space(a);
            f.commit_imported(a);
            let (_, r) = a.current(&f.kept).unwrap().unwrap();
            assert_eq!(r.history.len(), 1);
            assert!(!r.history[0].released.is_empty());
            a.revoke(&crate::sha256_hex_raw(b"leaked"), "gc")
                .unwrap()
                .unwrap();
            assert!(a.store.find_blob(&f.only_space).is_some());
            f
        }

        /// Two files imported, with and without the identity of the job that built them.
        fn commit_imported(&self, a: &Artifacts) {
            let legacy = |path: &str, published| Provenance {
                published,
                owner: None,
                sources: [(path.to_string(), Source::Legacy)].into(),
            };
            let txn = a.begin(&self.imported).unwrap();
            let plain = txn.put_sets(&legacy("plain", None)).unwrap();
            let named = txn.put_sets(&legacy("named", Some(job()))).unwrap();
            let (plain, named) = (
                plain.of("plain").unwrap().clone(),
                named.of("named").unwrap().clone(),
            );
            drop(txn);
            let files = vec![
                file(a, "plain", b"imported", &plain),
                file(a, "named", b"identified", &named),
            ];
            let txn = a.begin(&self.imported).unwrap();
            let tree = txn.put_tree(&objects::tree(files).unwrap()).unwrap();
            txn.commit_owned(
                &tree,
                Retention::Keep,
                (None, None),
                Some(Released::new()),
                now(),
                Stamp::None,
            )
            .unwrap();
        }

        fn commit_space(&self, a: &Artifacts) {
            self.commit(
                a,
                &self.space,
                Retention::Expires(now() - 1),
                "only-in-the-space",
            );
        }

        fn commit(&self, a: &Artifacts, dir: &Directory, retention: Retention, extra: &str) {
            let txn = a.begin(dir).unwrap();
            let mut paths: Vec<String> = (0..6000).map(|i| format!("pool/{i:0>100}")).collect();
            paths.push("big".into());
            paths.push("latest".into());
            let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
            let set = set(&txn, &refs);
            let mut objects = vec![objects::empty_config()];
            objects.extend(self.big.iter().cloned());
            txn.put(&objects).unwrap();
            let big_entry = entry(
                "big",
                self.info.clone(),
                &self.big.last().unwrap().digest,
                &set,
            );
            drop(txn);
            let small = file(a, extra, extra.as_bytes(), &set);
            let txn = a.begin(dir).unwrap();
            let pool: Vec<Entry> = (0..6000)
                .map(|i| Entry {
                    name: format!("{i:0>100}"),
                    ..small.clone()
                })
                .collect();
            let pool = objects::tree(pool).unwrap();
            assert!(pool.objects.len() > 2, "shards");
            let pool = txn.put_tree(&pool).unwrap();
            let link = Entry {
                name: "latest".into(),
                kind: Kind::Link {
                    target: "big".into(),
                },
                object: txn.put_link("big").unwrap(),
                mode: 0o777,
                mtime: 0,
                set: set.clone(),
                owner: None,
                order: None,
                origin: None,
            };
            let tree = objects::tree(vec![
                pool.entry("pool", 0o755, 0, set.clone()),
                big_entry.clone(),
                link,
                small,
            ])
            .unwrap();
            let tree = txn.put_tree(&tree).unwrap();
            let released = match txn.current().unwrap() {
                Some((_, r)) => a
                    .released(&r.current, tree.root(), &[vec!["pool".to_string()]])
                    .unwrap(),
                None => Released::new(),
            };
            txn.commit_owned(
                &tree,
                retention,
                (None, None),
                Some(released),
                now(),
                Stamp::None,
            )
            .unwrap();
        }

        /// Everything the kept directory and the revocation list reach.
        fn reached(&self, a: &Artifacts) -> HashSet<String> {
            let (digest, r) = a.current(&self.kept).unwrap().unwrap();
            let mut seen = HashSet::new();
            reach(a, &digest, &mut seen);
            let history = objects::parse_history(&a.object(&r.history[0].shard).unwrap()).unwrap();
            assert!(seen.contains(&history[0].tree.digest));
            let list = a.revocations().unwrap();
            assert_eq!(list.generation(), 1);
            assert!(list.revoked(&crate::sha256_hex_raw(b"leaked")));
            let tag = a
                .store
                .root
                .shown()
                .join("repos")
                .join(super::super::revoke::REPOSITORY)
                .join("tags/current");
            reach(a, std::fs::read_to_string(tag).unwrap().trim(), &mut seen);
            let (imported, _) = a.current(&self.imported).unwrap().unwrap();
            reach(a, &imported, &mut seen);
            seen
        }

        /// Check that the publication and revocation graphs are intact, the expired
        /// space is gone and the multipart file still reads back whole.
        fn check(&self, a: &Artifacts, before: &HashSet<String>) {
            assert_eq!(&self.reached(a), before);
            self.check_kept(a);
        }

        /// Verify the expired space and its private blob are gone, then read the
        /// multipart file through `latest` and compare every byte.
        fn check_kept(&self, a: &Artifacts) {
            assert!(a.current(&self.space).unwrap().is_none());
            assert!(a.store.find_blob(&self.only_space).is_none());
            let (_, r) = a.current(&self.kept).unwrap().unwrap();
            let Some((Resolved::File(e), _)) = a.resolve(&r.current, "latest").unwrap() else {
                panic!("the link leads nowhere");
            };
            let (got, chunks) = a.file(&e.object).unwrap();
            assert_eq!(got, self.info);
            let mut read = Vec::new();
            for c in chunks {
                read.extend(
                    a.store
                        .get_blob(digest_hex(&c.digest).unwrap())
                        .unwrap()
                        .unwrap(),
                );
            }
            assert_eq!(read, self.bytes);
            let (_, r) = a.current(&self.imported).unwrap().unwrap();
            for (name, published) in [("plain", None), ("named", Some(job()))] {
                let Some((Resolved::File(e), _)) = a.resolve(&r.current, name).unwrap() else {
                    panic!("{name} is gone");
                };
                let p = super::super::dist::listing::provenance_of(a, &e.set).unwrap();
                assert_eq!((p.published, p.owner), (published, None), "{name}");
                assert_eq!(p.sources.get(name), Some(&Source::Legacy));
            }
        }
    }

    /// With file mtimes set back 60 days, both configured gc and `vk-registry gc --root`
    /// must keep the fixture's publication graph and collect the expired space.
    #[test]
    fn gc_keeps_every_reachable_object_after_sixty_idle_days() {
        let a = open("gc");
        let f = GcFixture::new(&a);
        let before = f.reached(&a);
        // This release's collector, as the hub and `vk-registry gc --config` run it.
        age(a.root(), 60 * DAY);
        let report = a.gc(7 * DAY, DAY, false).unwrap();
        assert_eq!(report.tags_dropped, 1, "the space");
        f.check(&a, &before);
        // The bare-root collector: `vk-registry gc --root <artifact root>`.
        f.commit_space(&a);
        age(a.root(), 60 * DAY);
        crate::gc("vk-registry", a.root().to_path_buf(), 7 * DAY, DAY, false).unwrap();
        f.check(&a, &before);
    }

    /// The release [`the_previous_release_gc_keeps_every_reachable_object`] checks against,
    /// and the sha256 its GitHub release publishes beside `vk-registry`.
    const PREVIOUS_RELEASE: (&str, &str) = (
        "0.131.1",
        "009583f8f2942ed0e0f340f388926eefad08d349d602170ef73ace764e53675e",
    );

    /// The path of the `vk-registry` binary of `release`. Panics if the sha256 of the binary is not
    /// `published`, which the GitHub release page gives, or if the binary reports another version.
    /// The environment variable `var` can give the path. The default path is
    /// `target/previous-release/vk-registry-<release>`. To fetch the binary, run
    /// `gh release download v<release> -p vk-registry`.
    pub(crate) fn released_binary(release: &str, published: &str, var: &str) -> PathBuf {
        let binary = std::env::var_os(var).map(PathBuf::from).unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("../target/previous-release/vk-registry-{release}"))
        });
        let bytes = std::fs::read(&binary).unwrap_or_else(|e| panic!("{}: {e}", binary.display()));
        assert_eq!(
            crate::sha256_hex_raw(&bytes),
            published,
            "{} is not the published vk-registry {release}",
            binary.display()
        );
        let version = std::process::Command::new(&binary)
            .arg("--version")
            .output()
            .unwrap();
        assert!(
            version.status.success(),
            "{}: --version failed",
            binary.display()
        );
        let version = String::from_utf8_lossy(&version.stdout).trim().to_string();
        assert_eq!(version, format!("vk-registry {release}"));
        binary
    }

    /// Run the previous release's `vk-registry gc --root` on a store this release wrote.
    /// After 60 simulated idle days it must preserve the publication graph. After this
    /// release compacts expired history it must collect objects only that history reached.
    /// `VK_REGISTRY_PREVIOUS` can give the path of the binary ([`released_binary`]).
    #[test]
    #[ignore = "needs the previous release's vk-registry binary"]
    fn the_previous_release_gc_keeps_every_reachable_object() {
        let (release, published) = PREVIOUS_RELEASE;
        let previous = released_binary(release, published, "VK_REGISTRY_PREVIOUS");
        let version = format!("vk-registry {release}");
        let gc = |a: &Artifacts| {
            let out = std::process::Command::new(&previous)
                .args(["gc", "--retention-days", "7", "--grace-days", "1", "--root"])
                .arg(a.root())
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{version}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            eprintln!(
                "{version} gc: {}",
                String::from_utf8_lossy(&out.stdout).trim()
            );
        };
        // A release from before shards collects an unsharded store only.
        let _unsharded = crate::layout::NewUnsharded::set();
        let a = open("gc-previous");
        assert!(!a.store.is_sharded());
        let f = GcFixture::new(&a);
        let before = f.reached(&a);
        age(a.root(), 60 * DAY);
        gc(&a);
        f.check(&a, &before);
        // Compact two days later. The previous collector must then reclaim objects
        // reachable only from expired history and leave the current publication intact.
        let (_, r) = a.current(&f.kept).unwrap().unwrap();
        let superseded = objects::parse_history(&a.object(&r.history[0].shard).unwrap()).unwrap()
            [0]
        .tree
        .digest
        .clone();
        assert_eq!(a.compact_histories(now() + 2 * DAY.as_secs()).unwrap(), 1);
        age(a.root(), 60 * DAY);
        gc(&a);
        let v1 = crate::sha256_hex_raw(b"v1");
        assert!(a.store.find_blob(&v1).is_none(), "v1 outlived its history");
        assert!(
            a.store
                .find_blob(digest_hex(&superseded).unwrap())
                .is_none()
        );
        assert!(a.store.find_blob(&crate::sha256_hex_raw(b"v2")).is_some());
        assert!(a.current(&f.kept).unwrap().unwrap().1.history.is_empty());
        f.check_kept(&a);
    }
}
