//! Layers of installed guests in the build cache registry, so the hosts sharing one build an
//! install and each `RUN`/`COPY` once between them, as the steps of image builds are shared.
//!
//! A layer is pushed as the build cache pushes an image's step: chunked by content (FastCDC),
//! each chunk stored once registry-wide, under `build-cache:win-<key>`. A layer whose parent
//! came from or went to the registry is pushed as a diff: the parent's chunks are reused, and
//! only the ranges the step wrote are chunked again. A host missing a layer pulls it lazily: a
//! `.vk_ro_img` view over the chunks, fetched now and decompressed as the guest reads them, which
//! the next step's overlay builds on. A pulled layer stands alone; it needs none of the layers
//! under it, here or anywhere.
//!
//! Each entry's config records the password vk gave its install, if any, and Windows'
//! licensing, when read. Concurrent installs of the same key get different passwords, so each
//! layer records its own.
//!
//! While a host makes a layer it holds the registry's build lock on its key, so the others
//! wait for its push instead of installing again, for up to [`LOCK_WAIT`].

use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};

use crate::config::Registry;
use crate::registry::ChunkCache;
use vk_fs::{Dir, Held, Kind, LockFile, Named, Open};
use vk_ro_img::ChunkDirs;

const CACHE_REPO: &str = vk_registry::BUILD_CACHE_REPO;
/// The disk of a layer this host made: a qcow2 overlay over its parent's.
pub const BUILT_DISK: &str = "disk.qcow2";
/// The disk of a layer pulled from the registry: a lazy view over its chunks.
pub const PULLED_DISK: &str = "disk.vk_ro_img";
/// In a layer's directory: the registry manifest the layer's disk is, byte for byte, when it
/// was pulled from or pushed to the registry. Only then can a child's push reuse its chunks.
const DIGEST: &str = "registry-digest";
/// In a layer's directory: the Administrator password of a layer that recorded one.
const PASSWORD: &str = "admin-password";

/// What looking a layer up in the build cache found. `Failed` has been warned of: the build
/// goes on as if the registry lacked the layer, best effort as a push is.
pub enum Lookup<T> {
    Found(T),
    Missing,
    Failed,
}

#[cfg(test)]
impl<T> Lookup<T> {
    /// What was found, missing and failed alike `None`.
    pub fn found(self) -> Option<T> {
        match self {
            Lookup::Found(t) => Some(t),
            Lookup::Missing | Lookup::Failed => None,
        }
    }
}

/// What every layer's registry tag starts with.
pub const TAG_PREFIX: &str = "win-";

/// The registry tag of layer `key`.
fn tag(key: &str) -> String {
    format!("{TAG_PREFIX}{key}")
}

/// The disk of the layer whose directory is `dir`, built here or pulled.
pub fn layer_disk(dir: &Path) -> Result<PathBuf> {
    let pulled = has(dir, PULLED_DISK)?;
    // Looked at all the same: the disk is opened by its path.
    if !pulled {
        has(dir, BUILT_DISK)?;
    }
    Ok(dir.join(if pulled { PULLED_DISK } else { BUILT_DISK }))
}

/// The password the layer in `dir` recorded, if it recorded one.
pub fn password(dir: &Path) -> Result<Option<String>> {
    let recorded = read(dir, PASSWORD)?;
    Ok((recorded.map(|p| p.trim().to_string())).filter(|p| !p.is_empty()))
}

/// The cache entry `dir`, open; `None` if there is none. What reads an entry follows links only
/// where a sweep does ([`part`]): one in place of the directory of its kind is followed, one in
/// place of the entry, or in it, is an error.
pub fn open_entry(dir: &Path) -> Result<Option<Dir>> {
    let (kind, key) = kind_and_key(dir)?;
    match Dir::open(kind).and_then(|kind| kind.dir(key.as_ref())) {
        Ok(entry) => Ok(Some(entry)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("opening {}", dir.display())),
    }
}

/// Whether the cache entry `dir` is there and has the file `name`.
pub fn has(dir: &Path, name: impl AsRef<OsStr>) -> Result<bool> {
    let Some(entry) = open_entry(dir)? else {
        return Ok(false);
    };
    let at = entry.at(name.as_ref());
    match at.stat() {
        Ok(st) if st.is_file() => Ok(true),
        Ok(st) if st.is_symlink() => {
            bail!("{at} is a symbolic link, which is not followed here")
        }
        Ok(_) => bail!("{at} is not a file"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("looking at {at}")),
    }
}

/// The file `name` of the cache entry `dir`, if it is there and has one.
pub fn read(dir: &Path, name: &str) -> Result<Option<String>> {
    match open_entry(dir)? {
        Some(entry) => read_in(&entry, name),
        None => Ok(None),
    }
}

fn read_in(dir: &Dir, name: &str) -> Result<Option<String>> {
    let at = dir.at(name);
    match at.read_to_string() {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {at}")),
    }
}

/// The record `name` in the directory `dir` of the cache, if there is one: links are followed as
/// in an entry's place, to `dir` and not below.
pub fn read_record(dir: &Path, name: &str) -> Result<Option<String>> {
    match Dir::open(dir) {
        Ok(dir) => read_in(&dir, name),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("opening {}", dir.display())),
    }
}

/// Write the record `name` in the directory `dir` of the cache ([`replace`]), made if missing.
pub fn write_record(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let dir = Dir::create_all(dir, 0o777).with_context(|| format!("creating {}", dir.display()))?;
    replace(&dir, name, bytes)
}

/// A file of the cache entry `dir` whose name does not start with a dot, if it has one.
pub fn any_file(dir: &Path) -> Result<Option<PathBuf>> {
    let Some(entry) = open_entry(dir)? else {
        return Ok(None);
    };
    let listing = || format!("listing {}", dir.display());
    for file in entry.entries().with_context(listing)? {
        let file = file.with_context(listing)?;
        if file.kind() == Kind::File && !file.name().as_encoded_bytes().starts_with(b".") {
            return Ok(Some(dir.join(file.name())));
        }
    }
    Ok(None)
}

/// Record `password` in the unpublished layer directory `dir`, readable only by its owner.
pub fn write_password(dir: &Dir, password: &str) -> Result<()> {
    write_new(dir, PASSWORD, 0o600, password.as_bytes())
}

/// Make the file `name` in the unpublished entry `dir`, with `mode`, holding `bytes`.
pub fn write_new(dir: &Dir, name: &str, mode: u32, bytes: &[u8]) -> Result<()> {
    let at = dir.at(name);
    at.open_with(Open::new().write().create_new(mode))
        .and_then(|mut file| std::io::Write::write_all(&mut file, bytes))
        .with_context(|| format!("writing {at}"))
}

/// Put `bytes` in the file `name` of the published entry `entry`, or of another directory of the
/// cache, whole or not at all.
pub fn replace(entry: &Dir, name: &str, bytes: &[u8]) -> Result<()> {
    replace_from(entry, name, bytes, || scratch_name(name.as_ref(), true))
}

/// [`replace`] through a file under the first of `names` that is free.
fn replace_from(
    entry: &Dir,
    name: &str,
    bytes: &[u8],
    mut names: impl FnMut() -> OsString,
) -> Result<()> {
    let to = entry.at(name);
    let writing = || format!("writing {to}");
    let (tmp, mut file) = loop {
        let tmp = entry.at(names());
        match tmp.open_with(Open::new().write().create_new(0o666)) {
            Ok(file) => break (tmp, file),
            // Another's: left alone.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(writing),
        }
    };
    let placed = std::io::Write::write_all(&mut file, bytes).and_then(|()| tmp.rename(&to));
    if placed.is_err() {
        // Best effort: it goes with the entry.
        let _ = tmp.unlink();
    }
    placed.with_context(writing)
}

/// How long a host waits for another to make a layer: longer than a Windows 11 install with
/// its settle, the longest step there is. A holder that dies loses its lease long before.
pub const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(3 * 3600);

/// Take the build lock on layer `key`, waiting while another host of the fleet, or with a
/// local store another process of this one, makes it. `None` when the lock cannot be taken
/// or the wait runs out: the build then goes on uncoordinated, and says so if it had said
/// it waits.
pub fn lock(rg: &Registry, key: &str, what: &str) -> Option<crate::registry::BuildLock> {
    let mut waited = false;
    let started = std::time::Instant::now();
    let lock = crate::registry::build_lock_waiting(
        rg,
        &crate::registry::lock_name(rg, CACHE_REPO, &tag(key)),
        LOCK_WAIT,
        &mut |holder| {
            waited = true;
            eprintln!(
                "virtkit:   {what} {}: waiting for {holder}, which makes it",
                &key[..12]
            );
        },
    );
    if waited && lock.is_none() {
        eprintln!("{}", gave_up(what, key, started.elapsed()));
    }
    lock
}

/// What a build says when it stops waiting for another to make layer `key`, `waited` into
/// the wait: that can be long before [`LOCK_WAIT`], when the lock is lost track of.
fn gave_up(what: &str, key: &str, waited: std::time::Duration) -> String {
    format!(
        "virtkit: warning: {what} {}: gave up waiting after {}; making it here too",
        &key[..12],
        crate::build::fmt_wait(waited)
    )
}

/// Whether the registry has layer `key`, without pulling it: the manifest digest that names it,
/// and what it was pushed with. A build takes a layer's password and licensing from here, and
/// pulls the layer only once something builds on it or boots it ([`pull`] with the digest).
pub fn remote(rg: &Registry, key: &str) -> Result<Option<(String, serde_json::Value)>> {
    Ok(crate::registry::fetch_bundle(rg, CACHE_REPO, &tag(key))?
        .map(|b| (b.digest, b.meta.unwrap_or_default())))
}

/// [`pull_from`] the build cache: layer `key`, the manifest `digest` names when given, else what
/// its tag names now.
pub fn pull(
    rg: &Registry,
    chunks: &HeldChunks,
    key: &str,
    digest: Option<&str>,
    tmp: &Scratch,
) -> Result<Option<(serde_json::Value, Arc<Dir>)>> {
    let label = format!("bundle layer {}", &key[..12]);
    let reference = digest.map_or_else(|| tag(key), str::to_string);
    pull_from(rg, CACHE_REPO, &reference, &label, chunks, tmp)
}

/// Pull the disk `repo`:`reference` of `rg`, `label` in messages, into the unpublished layer
/// `tmp`, the chunks into the chunk store `chunks` holds, one for every layer of its cache.
/// Returns what the disk was pushed with and the directory its view reads, or `None` when the
/// registry says it does not have it. [`HeldChunks::publish`] ends the pull.
pub fn pull_from(
    rg: &Registry,
    repo: &str,
    reference: &str,
    label: &str,
    chunks: &HeldChunks,
    tmp: &Scratch,
) -> Result<Option<(serde_json::Value, Arc<Dir>)>> {
    // The view outlives this process, so it takes no lease: over a local store, what keeps
    // its chunks is the layer's `win-` tag, which `vk gc` never drops, but which a store gc
    // that does not keep that prefix — `vk registry gc`, `vk-registry gc`, a hub-run gc —
    // drops past its retention like any other.
    let Some(crate::registry::LazyView { digest, dir, .. }) =
        crate::registry::try_pull_ext4_lazy_into(
            rg,
            repo,
            reference,
            &tmp.dir().hold(PULLED_DISK.as_ref()),
            label,
            &chunks.cache,
        )?
    else {
        return Ok(None);
    };
    // By digest: the tag may have moved since.
    let meta = crate::registry::fetch_bundle(rg, repo, &digest)?
        .with_context(|| format!("{label}: {digest} vanished from the registry"))?
        .meta
        .unwrap_or_default();
    write_new(tmp.dir(), DIGEST, 0o666, digest.as_bytes())?;
    if let Some(password) = meta["password"].as_str() {
        write_password(tmp.dir(), password)?;
    }
    Ok(Some((meta, dir)))
}

/// Push the layer `key` whose disk is `disk`, a qcow2 overlay in the published layer directory,
/// with `meta`; `parent` is the directory of the layer under it, `None` for an install. Records
/// the manifest's digest in the layer's directory. A diff over the parent's chunks when the
/// parent is in the registry as this host has it, the whole chain otherwise. A pulled layer under
/// it is read from the directory `dirs` holds for it, if any.
pub fn push(
    rg: &Registry,
    key: &str,
    disk: &Path,
    dirs: &ChunkDirs,
    parent: Option<&Path>,
    meta: serde_json::Value,
) -> Result<String> {
    let dir = disk.parent().context("a layer disk with no directory")?;
    let entry = Dir::open(dir).with_context(|| format!("opening {}", dir.display()))?;
    let (dirty, holes, total_size) = {
        let mut q = crate::qcow2::Qcow2::open_held(disk, dirs)?;
        let (data, zero) = q.own_extents()?;
        (data, zero, q.virtual_size())
    };
    let parent_layers = match parent.and_then(|dir| read(dir, DIGEST).ok().flatten()) {
        // Best effort: a parent the registry cannot give back now makes a whole-disk push,
        // not a failed one.
        Some(digest) => crate::registry::fetch_bundle(rg, CACHE_REPO, digest.trim())
            .ok()
            .flatten()
            .filter(|b| b.total_size == total_size)
            .map(|b| b.chunks)
            .unwrap_or_default(),
        None => Vec::new(),
    };
    eprintln!(
        "virtkit:   pushing layer {} to the build cache ({})",
        &key[..12],
        if parent_layers.is_empty() {
            "whole disk"
        } else {
            "diff"
        }
    );
    let (_, _, digest) = crate::registry::push_disk_diff(
        rg,
        CACHE_REPO,
        &tag(key),
        disk,
        dirs,
        // The registry's only boot kind: the entry is a disk, as a Linux build step's is.
        crate::image::boot_kind_tag(crate::image::BootKind::GenericDisk),
        total_size,
        &dirty,
        &holes,
        &parent_layers,
        Some(meta),
    )?;
    replace(&entry, DIGEST, digest.as_bytes())?;
    Ok(digest)
}

/// The kinds of [`ENTRY_KINDS`] a pull makes an entry of.
pub const LAYERS: &str = "layers";
pub const SETTLED: &str = "winiso/settled";

/// The directories of a Windows cache, from its root, that hold one entry each, by key: a layer,
/// an install's settled base, the install itself, an install's medium, a fetched ISO.
const ENTRY_KINDS: [&str; 5] = [
    LAYERS,
    SETTLED,
    "winiso/install",
    "winiso/media",
    "winiso/iso",
];

/// How many of [`ENTRY_KINDS`], the first ones, have a disk that can stand on another entry's.
const CHAINED: usize = 3;

/// The [`crate::cachelock`] sidecars of the cache entry `key`, named beside it.
fn sidecars(key: &str) -> (String, String) {
    (format!("{key}.inuse"), format!("{key}.used"))
}

/// The directory of its kind the cache entry `dir` is in, by path, and its key.
fn kind_and_key(dir: &Path) -> Result<(&Path, &str)> {
    let key = dir.file_name().and_then(OsStr::to_str);
    let (Some(kind), Some(key)) = (dir.parent(), key) else {
        bail!("{} names no cache entry", dir.display());
    };
    Ok((kind, key))
}

/// Reference the cache entry `dir` for as long as the guard lives, so [`gc`] leaves it. Taken
/// before the entry is looked at, so a sweep cannot reclaim it between the look and the use.
pub fn reference(dir: &Path) -> Result<crate::cachelock::Guard> {
    Ok(Referenced::take(dir)?.guard)
}

/// A reference ([`reference`]), and the directory of the entry's kind it was taken in.
struct Referenced {
    guard: crate::cachelock::Guard,
    kind: Arc<Dir>,
}

impl Referenced {
    fn take(dir: &Path) -> Result<Referenced> {
        let (kind, key) = kind_and_key(dir)?;
        // A first install references its entry before anything has made the directory holding
        // it.
        let kind =
            Dir::create_all(kind, 0o777).with_context(|| format!("creating {}", kind.display()))?;
        Self::take_in(Arc::new(kind), key)
    }

    fn take_in(kind: Arc<Dir>, key: &str) -> Result<Referenced> {
        let (lock, used) = sidecars(key);
        let guard = crate::cachelock::acquire_shared_in(&kind, &lock, &used)?;
        Ok(Referenced { guard, kind })
    }
}

/// The references a build or a job holds on entries of the Windows cache, one per entry, for
/// as long as this lives or the guards it hands over do; and the directories the views among
/// them are read from.
#[derive(Default)]
pub struct Refs {
    entries: std::cell::RefCell<std::collections::BTreeMap<PathBuf, Referenced>>,
    chunk_dirs: std::cell::RefCell<ChunkDirs>,
    /// The other names `chunk_dirs` has views under, each with the cache's own: what a chain
    /// calls one, which may lead elsewhere by the time a VM reads it.
    aliases: std::cell::RefCell<std::collections::BTreeMap<PathBuf, PathBuf>>,
}

/// What a caller keeps of [`Refs`] past the build or job that took them.
#[derive(Default)]
pub struct HeldEntries {
    pub guards: Vec<crate::cachelock::Guard>,
    /// For the VMs over the entries.
    pub chunk_dirs: ChunkDirs,
}

impl Refs {
    /// Reference the entry `dir` ([`reference`]), unless this holds it already. An error if
    /// another cache took the place of the one it is held in: the reference is not on what is
    /// there now, nor what was built so far.
    pub fn reference(&self, dir: &Path) -> Result<()> {
        if let Some(held) = self.entries.borrow().get(dir) {
            return still_named(&held.kind);
        }
        let taken = Referenced::take(dir)?;
        self.entries.borrow_mut().insert(dir.to_path_buf(), taken);
        Ok(())
    }

    /// A fresh directory to make the entry `dir` in, which this references: beside it, in the
    /// directory the reference is in.
    pub fn scratch(&self, dir: &Path) -> Result<Scratch> {
        let (_, key) = kind_and_key(dir)?;
        let entries = self.entries.borrow();
        let held = entries.get(dir);
        let held = held.with_context(|| format!("{} is not referenced", dir.display()))?;
        Scratch::make(Arc::clone(&held.kind), key.as_ref())
    }

    /// Reference every entry of the Windows cache rooted at `root` that `disk` stands on
    /// ([`walk_chain`]), each before its disk is opened. One a sweep took since it was found is
    /// an error: a later build of its key could make a disk over it read other bytes. For a
    /// bundle a job boots, or a disk a build builds on. A pulled layer the chain ends on is
    /// read, from then on, from the directory its view names now, unless one is held for it.
    pub fn reference_chain(&self, root: &Path, disk: &Path) -> Result<()> {
        let mut kinds = Vec::with_capacity(CHAINED);
        for kind in &ENTRY_KINDS[..CHAINED] {
            let kind = root.join(kind);
            if let Some(id) = dir_id(&kind)? {
                kinds.push((id, kind));
            }
        }
        let end = self.reference_under(&kinds, disk)?;
        self.attach(root, end)
    }

    /// [`Self::reference_chain`] for a disk that may have nothing to do with the cache, which
    /// need not be whole then ([`reached_kinds`]). Calls `looked` once its kinds are looked at.
    fn reference_reached(&self, root: &Path, disk: &Path, mut looked: impl FnMut()) -> Result<()> {
        loop {
            let kinds = reached_kinds(root)?;
            looked();
            let end = self.reference_under(&kinds, disk);
            // One mounted since may hold what was walked, and one unmounted fail the walk.
            if reached_kinds(root)? == kinds {
                return self.attach(root, end?);
            }
        }
    }

    /// Reference what `disk` stands on under `kinds`. The end of its chain, as [`walk_chain`]
    /// returns it.
    fn reference_under(&self, kinds: &[KindId], disk: &Path) -> Result<(PathBuf, PathBuf)> {
        walk_chain(kinds, disk, &mut Vec::new(), |entry| {
            self.reference(entry)?;
            if open_entry(entry)?.is_none() {
                bail!(
                    "{} is gone from the Windows build cache; build again",
                    entry.display()
                );
            }
            Ok(())
        })
    }

    /// Hold the directory of the view a chain ends on, if it ends on one.
    fn attach(&self, root: &Path, (last, named): (PathBuf, PathBuf)) -> Result<()> {
        let view = last.extension() == Some(OsStr::new(crate::registry::VK_RO_IMG_EXT))
            && matches!(
                crate::qcow2::sniff_kind(
                    &std::fs::File::open(&last)
                        .with_context(|| format!("opening {}", last.display()))?
                ),
                crate::qcow2::ImageKind::Lazy
            );
        if !view {
            return Ok(());
        }
        let held = self.chunk_dirs.borrow().get(&named).map(Arc::clone);
        let dir = match held {
            Some(dir) => dir,
            None => {
                let manifest = crate::qcow2::ViewManifest::read(&named)?;
                let dir = open_chunks(root, manifest.cache_dir())
                    .with_context(|| format!("attaching {}", named.display()))?;
                Arc::new(dir)
            }
        };
        // By the name the cache has for it, which [`Self::release`] forgets it by, and by the
        // one the chain has, which a VM asks for.
        self.read_from(&named, Arc::clone(&dir));
        if last != named {
            self.read_from(&last, dir);
            self.aliases.borrow_mut().insert(last, named);
        }
        Ok(())
    }

    /// Have the VMs over the view `view` read its chunks from `dir`, which it was made over.
    pub fn read_from(&self, view: &Path, dir: Arc<Dir>) {
        self.chunk_dirs.borrow_mut().insert(view, dir);
    }

    /// The directories held for the views the entries read.
    pub fn chunk_dirs(&self) -> ChunkDirs {
        self.chunk_dirs.borrow().clone()
    }

    /// References of their own over the same directories, with no entry referenced yet.
    pub fn with_dirs_of(other: &Refs) -> Refs {
        Refs::with_dirs(other.chunk_dirs())
    }

    /// No entry referenced yet, and the views of `chunk_dirs` read from what it holds.
    pub fn with_dirs(chunk_dirs: ChunkDirs) -> Refs {
        Refs {
            chunk_dirs: chunk_dirs.into(),
            ..Refs::default()
        }
    }

    /// Drop this reference to the entry `dir`, if it holds one.
    pub fn release(&self, dir: &Path) {
        self.entries.borrow_mut().remove(dir);
        // What is made there next is another view.
        let mut chunk_dirs = self.chunk_dirs.borrow_mut();
        chunk_dirs.remove_below(dir);
        self.aliases.borrow_mut().retain(|alias, view| {
            let kept = !view.starts_with(dir);
            if !kept {
                chunk_dirs.remove_below(alias);
            }
            kept
        });
    }

    /// Whether this references the entry `dir`.
    #[cfg(test)]
    pub fn holds(&self, dir: &Path) -> bool {
        self.entries.borrow().contains_key(dir)
    }

    /// The references, for a caller that keeps them past the build or job that took them.
    pub fn into_held(self) -> HeldEntries {
        HeldEntries {
            guards: (self.entries.into_inner().into_values())
                .map(|held| held.guard)
                .collect(),
            chunk_dirs: self.chunk_dirs.into_inner(),
        }
    }
}

/// The entries of the host's Windows cache that `disks` stand on, referenced
/// ([`Refs::reference_reached`]) for a VM over them, and the directories it reads their chunks
/// from: those of `dirs`, which its caller holds, else those the views name now. No entry for
/// disks no build here made. A local scope's are its job's to hold.
pub fn reference_disks(disks: &[PathBuf], dirs: &ChunkDirs) -> Result<HeldEntries> {
    let root = crate::run::located_windows_cache()?;
    let refs = Refs::with_dirs(dirs.clone());
    for disk in disks {
        refs.reference_reached(&root, disk, || {})?;
    }
    Ok(refs.into_held())
}

/// The directory `path` a view names, of a Windows cache at `root`. In the cache's own chunk
/// store it is reached as a pull or a sweep does, through no link in place of it. Elsewhere, a
/// registry's store on this host, it is named by whoever set that up, and is read whatever the
/// state of the cache.
fn open_chunks(root: &Path, path: &Path) -> Result<Dir> {
    let opening = |dir: &Path| format!("opening {}", dir.display());
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        let named = Dir::open(parent).with_context(|| opening(parent))?;
        let own = (Dir::open(root).with_context(|| opening(root)))
            .and_then(|root| part(&root, TIER))
            .and_then(|tier| match tier {
                Some(tier) => Ok(id_of(&tier)? == id_of(&named)?),
                None => Ok(false),
            });
        let own = match own {
            // By its name it is the cache's own, which has to be there and be that one.
            own if parent == root.join(TIER) => {
                if !own? {
                    bail!("{} was replaced or removed meanwhile", parent.display());
                }
                true
            }
            own => own.unwrap_or(false),
        };
        if own {
            return named.dir(name.as_ref()).with_context(|| opening(path));
        }
    }
    Dir::open(path).with_context(|| format!("opening the chunk cache {}", path.display()))
}

/// A kind's directory as a chain is matched against it: its device and inode, and its path.
type KindId = ((u64, u64), PathBuf);

/// The device and inode of the directory at `path`, links followed; `None` if nothing is there.
fn dir_id(path: &Path) -> Result<Option<(u64, u64)>> {
    use std::os::unix::fs::MetadataExt;
    Ok(look(path)?.map(|m| (m.dev(), m.ino())))
}

/// Those of the first [`CHAINED`] of [`ENTRY_KINDS`] that can be reached under `root`. A disk that
/// opens by its path in the cache lies in no other, be its link one that leads nowhere, as to a
/// disk not mounted, or a directory on its way one this user may not search. A sweep, which
/// removes what it does not see used, passes over none ([`list_chained`]).
fn reached_kinds(root: &Path) -> Result<Vec<KindId>> {
    use std::os::unix::fs::MetadataExt;
    let mut kinds = Vec::with_capacity(CHAINED);
    for kind in &ENTRY_KINDS[..CHAINED] {
        let kind = root.join(kind);
        match std::fs::metadata(&kind) {
            Ok(m) => kinds.push(((m.dev(), m.ino()), kind)),
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP | libc::EACCES)
                ) => {}
            Err(e) => return Err(e).with_context(|| format!("looking at {}", kind.display())),
        }
    }
    Ok(kinds)
}

/// Walk `disk`'s backing chain in a Windows cache whose entries' kinds are `kinds`, those of
/// [`CHAINED`] there. Pass each entry under one to `enter` before opening its disk, then add it
/// to `entries` once. Returns the last disk, as the one over it names it, and by the name the
/// cache has for it when it is in an entry.
/// Stop at a disk with no backing, including a pulled layer, which needs only its chunks.
/// An unreadable disk leaves the rest of the chain unknown. Return an error and retain the
/// entries already found.
fn walk_chain(
    kinds: &[KindId],
    disk: &Path,
    entries: &mut Vec<PathBuf>,
    mut enter: impl FnMut(&Path) -> Result<()>,
) -> Result<(PathBuf, PathBuf)> {
    use std::os::unix::fs::MetadataExt;
    let mut visited = std::collections::HashSet::new();
    let mut disk = disk.to_path_buf();
    loop {
        let mut named = None;
        if let Some((entry, name)) = place_of(kinds, &disk)? {
            if !entries.contains(&entry) {
                enter(&entry)?;
                entries.push(entry.clone());
            }
            // Opened by its path below, and by a VM later: not through a link.
            has(&entry, &name)?;
            named = Some(entry.join(name));
        }
        let meta = look(&disk)?
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
            .with_context(|| format!("opening {}", disk.display()))?;
        if !visited.insert((meta.dev(), meta.ino())) {
            bail!("{}: its backing chain loops", disk.display());
        }
        match crate::qcow2::backing_name(&disk)? {
            Some(backing) => disk = backing,
            None => return Ok((disk.clone(), named.unwrap_or(disk))),
        }
    }
}

/// The entry of one of `kinds` that `disk` lies in, as the cache names it, and the disk's name
/// there. A link to it from outside the cache is followed, link by link: one met in an entry is
/// for [`has`] to refuse.
fn place_of(kinds: &[KindId], disk: &Path) -> Result<Option<(PathBuf, OsString)>> {
    /// As many as the kernel follows.
    const LINKS: usize = 40;
    let looking = || format!("looking at {}", disk.display());
    let mut at = std::path::absolute(disk).with_context(looking)?;
    for _ in 0..=LINKS {
        if let (Some(entry), Some(name)) = (entry_of(kinds, &at)?, at.file_name()) {
            return Ok(Some((entry, name.to_os_string())));
        }
        match std::fs::read_link(&at) {
            Ok(to) => at = at.parent().unwrap_or(Path::new("/")).join(to),
            // No link, or nothing there.
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    || e.raw_os_error() == Some(libc::EINVAL) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(e).with_context(looking),
        }
    }
    bail!("{}: too many symbolic links", disk.display())
}

/// The entry of one of `kinds` whose directory holds the name `disk`, as the cache names it. The
/// kind is matched by identity, as the path may use an alias of it, or of the entry: so by the
/// path as it is, then with its links resolved. Missing directories never match. Other lookup
/// failures ([`look`]) propagate.
fn entry_of(kinds: &[KindId], disk: &Path) -> Result<Option<PathBuf>> {
    let Some(dir) = disk.parent() else {
        return Ok(None);
    };
    let entry = |dir: &Path| -> Result<Option<PathBuf>> {
        let (Some(kind), Some(key)) = (dir.parent(), dir.file_name()) else {
            return Ok(None);
        };
        let Some(id) = dir_id(kind)? else {
            return Ok(None);
        };
        let kind = kinds.iter().find(|(listed, _)| *listed == id);
        Ok(kind.map(|(_, kind)| kind.join(key)))
    };
    if let Some(found) = entry(dir)? {
        return Ok(Some(found));
    }
    match dir.canonicalize() {
        Ok(dir) => entry(&dir),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("looking at {}", dir.display())),
    }
}

/// Follow symlinks and return `None` for a missing path. A dangling symlink anywhere in
/// `path` is an error because its target may be on an unmounted filesystem.
fn look(path: &Path) -> Result<Option<std::fs::Metadata>> {
    let absent = |e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
    let looking = || format!("looking at {}", path.display());
    match std::fs::metadata(path) {
        Ok(meta) => return Ok(Some(meta)),
        Err(e) if absent(&e) => {}
        Err(e) => return Err(e).with_context(looking),
    }
    // Check the nearest existing component, including `path` if it has since appeared.
    for at in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        match std::fs::symlink_metadata(at) {
            Ok(_) => {}
            Err(e) if absent(&e) => continue,
            Err(e) => return Err(e).with_context(looking),
        }
        return match std::fs::metadata(at) {
            Ok(meta) => Ok((at == path).then_some(meta)),
            Err(e) if absent(&e) && at.is_symlink() => {
                bail!("{} is a link that leads nowhere", at.display())
            }
            // Removed since.
            Err(e) if absent(&e) => Ok(None),
            Err(e) => Err(e).with_context(looking),
        };
    }
    Ok(None)
}

/// The directory `name` of the Windows cache open as `root`, one of [`ENTRY_KINDS`] or [`TIER`];
/// `None` when there is none. This is as far as a link is followed, once: a part of the cache
/// may be kept on another disk. One that leads nowhere is an error, as its disk may only not be
/// mounted.
fn part(root: &Dir, name: &str) -> Result<Option<Arc<Dir>>> {
    let mut dir = root.try_clone()?;
    for name in name.split('/') {
        match step(&dir, name)? {
            Some(next) => dir = next,
            None => return Ok(None),
        }
    }
    Ok(Some(Arc::new(dir)))
}

/// [`part`], made if missing.
fn make_part(root: &Dir, name: &str) -> Result<Arc<Dir>> {
    let mut dir = root.try_clone()?;
    for name in name.split('/') {
        dir = match step(&dir, name)? {
            Some(next) => next,
            None => (dir.dir_or_create(name.as_ref(), 0o777))
                .with_context(|| format!("creating {}", dir.at(name)))?
                .into_dir(),
        };
    }
    Ok(Arc::new(dir))
}

/// The directory `name` in `dir`, a link there followed.
fn step(dir: &Dir, name: &str) -> Result<Option<Dir>> {
    let absent = |e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
    let opening = || format!("opening {}", dir.at(name));
    match dir.dir(name.as_ref()) {
        Ok(next) => return Ok(Some(next)),
        Err(e) if absent(&e) => return Ok(None),
        Err(e) if vk_fs::is_refused_link(&e) => {}
        Err(e) => return Err(e).with_context(opening),
    }
    let link = std::ffi::CString::new(name)?;
    let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC;
    // SAFETY: `dir` keeps its descriptor open and `link` is NUL-terminated.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), link.as_ptr(), flags) };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        if absent(&e) {
            bail!("{} is a link that leads nowhere", dir.at(name));
        }
        return Err(e).with_context(opening);
    }
    // SAFETY: `openat` just returned it, and nothing else owns it.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let next = Dir::from_fd(fd, dir.shown().join(name)).with_context(opening)?;
    Ok(Some(next))
}

/// The registry tier of a Windows cache, from its root: its chunk store, and the store's
/// [`crate::cachelock`] sidecars.
const TIER: &str = "registry";
const CHUNKS_INUSE: &str = "chunks.inuse";
const CHUNKS_USED: &str = "chunks.used";

/// The chunk store of a Windows cache, held for a pull: the store and the sidecars that hold it
/// are those of the one directory opened, on release as well, and the entry pulled is staged
/// and published below the root it was opened from.
pub struct HeldChunks {
    root: Dir,
    cache: ChunkCache,
    _held: crate::cachelock::Guard,
}

impl HeldChunks {
    /// A fresh directory to pull the entry `key` of `kind` ([`LAYERS`] or [`SETTLED`]) into.
    pub fn scratch(&self, kind: &str, key: &str) -> Result<Scratch> {
        Scratch::make(make_part(&self.root, kind)?, key.as_ref())
    }

    /// Publish what was pulled into `tmp` ([`Scratch::publish`]), a view over the chunks in
    /// `from`, which `refs` then has it read from. The view names that directory by its path,
    /// for whoever opens it later, so both have to be there still, and the cache too. An entry
    /// published first by a concurrent pull may read another one: `refs` finds out which when
    /// it references the entry's chain. A reference `refs` has on the entry has to be in the
    /// directory it goes in, or it would protect another.
    pub fn publish(&self, tmp: &Scratch, from: Arc<Dir>, refs: &Refs) -> Result<()> {
        self.still_there(&from)?;
        if let Some(held) = refs.entries.borrow().get(&tmp.entry())
            && !held.kind.same(tmp.at.dir())?
        {
            let kind = held.kind.shown().display();
            bail!("{kind} was replaced or removed meanwhile");
        }
        if tmp.publish()? {
            refs.read_from(&tmp.entry().join(PULLED_DISK), from);
        }
        Ok(())
    }

    /// That the cache, its store and `from` are still what their paths name.
    fn still_there(&self, from: &Dir) -> Result<()> {
        still_named(&self.root)?;
        still_named(self.cache.tier())?;
        still_named(from)
    }
}

/// That the open `dir` is still what its path names, by the same mount: another of the same
/// directory may have others mounted below it.
fn still_named(dir: &Dir) -> Result<()> {
    let path = dir.shown().display();
    match dir.names(dir.shown()) {
        Named::Here => {
            let same = Dir::open(dir.shown()).and_then(|now| now.same_mount(dir));
            match same.with_context(|| format!("looking at {path}"))? {
                true => Ok(()),
                false => bail!("{path} was mounted again meanwhile"),
            }
        }
        Named::Elsewhere | Named::Gone => bail!("{path} was replaced or removed meanwhile"),
        Named::Unknown(e) => Err(e).with_context(|| format!("looking at {path}")),
    }
}

/// A cache entry in the making: a directory of this attempt's own beside the entry, which no
/// other is given and none removes while this lives. It stays where it is if neither published
/// nor removed, as the logs of a failed step do, for [`gc`] to clear once idle.
pub struct Scratch {
    /// Its name, in the directory of its kind.
    at: Held,
    dir: Arc<Dir>,
    /// The entry it is to be.
    key: OsString,
    /// Told by a sweep in another pid namespace, to which this process's pid means nothing.
    /// None where the filesystem has no such lock.
    _claim: Option<LockFile>,
}

impl Scratch {
    /// A fresh one beside the cache entry `dir`, the directory of whose kind is made if missing.
    #[cfg(test)]
    pub fn beside(dir: &Path) -> Result<Scratch> {
        let (kind, key) = kind_and_key(dir)?;
        let kind =
            Dir::create_all(kind, 0o777).with_context(|| format!("creating {}", kind.display()))?;
        Self::make(Arc::new(kind), key.as_ref())
    }

    fn make(kind: Arc<Dir>, key: &OsStr) -> Result<Scratch> {
        Self::make_named(kind, key, |claimed| scratch_name(key, claimed))
    }

    /// [`Self::make`] under the first of `names` that is free, each for an attempt claimed or
    /// not.
    fn make_named(
        kind: Arc<Dir>,
        key: &OsStr,
        mut names: impl FnMut(bool) -> OsString,
    ) -> Result<Scratch> {
        let mut claimed = true;
        loop {
            let at = kind.hold(&names(claimed));
            let making = || format!("creating {at}");
            let made = match kind.dir_or_create(at.name().as_ref(), 0o777) {
                Ok(made) => made,
                // A sweep took it before it was opened, unless it is the kind that went.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    still_named(&kind).with_context(making)?;
                    continue;
                }
                Err(e) => return Err(e).with_context(making),
            };
            // Another's, of a process with this pid elsewhere or before: left alone.
            if !made.made_any() {
                continue;
            }
            let dir = Arc::new(made.into_dir());
            let claim = match claim(&dir) {
                // Its name would have whoever can claim it take it for a dead one's.
                Ok(None) if claimed => {
                    // Best effort: a sweep takes it.
                    let _ = at.at().and_then(|at| at.rmdir());
                    claimed = false;
                    continue;
                }
                Ok(claim) => claim,
                // A sweep took it for a dead one's before it was claimed.
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => {
                    // Best effort: unclaimed, a sweep takes it.
                    let _ = at.at().and_then(|at| at.rmdir());
                    return Err(e).with_context(|| format!("claiming {at}"));
                }
            };
            if !at.binds(&dir).with_context(making)? {
                continue;
            }
            return Ok(Scratch {
                at,
                dir,
                key: key.to_os_string(),
                _claim: claim,
            });
        }
    }

    pub fn dir(&self) -> &Arc<Dir> {
        &self.dir
    }

    /// The directory's path, for the tools and VMs that fill it by one, and for what a running
    /// machine keeps in its working directory (its identifiers, its firmware variables). A disk
    /// is made there only where nothing is. The records of an entry, and what is removed, go
    /// through [`Self::dir`].
    pub fn path(&self) -> &Path {
        self.dir.shown()
    }

    /// Make the directory `name` in it, for a tool or a VM to fill. Its path.
    pub fn make_dir(&self, name: &str) -> Result<PathBuf> {
        self.make_dir_with(name, 0o777)
    }

    /// [`Self::make_dir`], with `mode` (left to the umask).
    pub fn make_dir_with(&self, name: &str, mode: u32) -> Result<PathBuf> {
        let made = self.dir.dir_or_create(name.as_ref(), mode);
        let made = made.with_context(|| format!("creating {}", self.dir.at(name)))?;
        Ok(made.dir().shown().to_path_buf())
    }

    /// Remove the directory `name` in it.
    pub fn remove_dir(&self, name: &str) -> Result<()> {
        let at = self.dir.at(name);
        let removing = || format!("removing {at}");
        let dir = self.dir.dir(name.as_ref()).with_context(removing)?;
        let done = vk_fs::remove_tree_in(self.dir.as_fd(), name.as_ref(), dir.as_fd())
            .with_context(removing)?;
        if !done.skipped.is_empty() {
            bail!("left in place: {}", done.kept(self.path()).join(", "));
        }
        Ok(())
    }

    /// The path of the entry it is to be.
    fn entry(&self) -> PathBuf {
        self.at.dir().shown().join(&self.key)
    }

    /// Publish the finished entry. When a concurrent build published the same key first, theirs
    /// stays and this goes: the key names the content, so either will do. Returns whether this
    /// one is the entry. An error if another directory took the place of the entries': nothing
    /// published here would be found.
    pub fn publish(&self) -> Result<bool> {
        let publishing = || format!("renaming {} into place", self.at);
        if !self.at.binds(&self.dir).with_context(publishing)? {
            bail!("{} was replaced or removed meanwhile", self.at);
        }
        still_named(self.at.dir())?;
        match self.at.rename(&self.at.dir().hold(&self.key)) {
            Ok(()) => Ok(true),
            Err(e) if matches!(e.raw_os_error(), Some(libc::EEXIST | libc::ENOTEMPTY)) => {
                self.remove();
                Ok(false)
            }
            Err(e) => Err(e).with_context(publishing),
        }
    }

    /// Try to remove the empty scratch directory, preserving any logs.
    pub fn remove_if_empty(&self) {
        if self.dir.entries().is_ok_and(|mut e| e.next().is_none()) {
            self.remove();
        }
    }

    /// Remove it, and only it. Best effort: a sweep clears a leftover.
    pub fn remove(&self) {
        let _ = vk_fs::remove_tree_in(self.at.dir().as_fd(), self.at.name(), self.dir.as_fd());
    }
}

/// A name for an unpublished directory of the entry `key`, one this process has not
/// used: `<key>.tmp-<pid>.<n>`, or `<key>.tmp-<pid>.<n>u` for one that cannot be `claimed`. Up to
/// 0.141.1 it was `<key>.tmp-<pid>`, which a sweep there takes for a dead process's by the pid
/// alone; it passes over a longer name.
fn scratch_name(key: &OsStr, claimed: bool) -> OsString {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let mut name = key.to_os_string();
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let u = if claimed { "" } else { "u" };
    name.push(format!(".tmp-{}.{n}{u}", std::process::id()));
    name
}

/// What the name of an unpublished directory says.
struct Unpublished<'a> {
    key: &'a str,
    pid: u32,
    /// Its maker claims it ([`claim`]) for as long as it may publish it: not where it could not,
    /// nor up to 0.141.1.
    claimed: bool,
    /// Made up to 0.141.1: its maker holds a reference to its entry alone.
    unnumbered: bool,
}

/// `name` read as [`scratch_name`] writes one, in this release or before.
fn unpublished(name: &OsStr) -> Option<Unpublished<'_>> {
    let (key, of) = name.to_str()?.split_once(".tmp-")?;
    let (pid, n) = of.split_once('.').unwrap_or((of, ""));
    // A pid is positive: `kill` reads 0 and the negatives as process groups.
    let pid = pid.parse::<i32>().ok().filter(|&p| p > 0)?;
    Some(Unpublished {
        key,
        pid: u32::try_from(pid).ok()?,
        claimed: n.parse::<u64>().is_ok(),
        unnumbered: n.is_empty(),
    })
}

/// Lock the unpublished directory `dir`, without waiting: `WouldBlock` while its maker lives.
/// `None` where the filesystem has no such lock; any other error leaves unknown whether it
/// lives.
fn claim(dir: &Dir) -> std::io::Result<Option<LockFile>> {
    let lock = || {
        #[cfg(test)]
        dir.hooks().fire(CLAIMING)?;
        let file = vk_fs::reopen_dir(dir.as_fd()).map_err(std::io::Error::other)?;
        let file = LockFile::new(std::fs::File::from(file));
        // SAFETY: the fd is owned by `file`, which outlives the call.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(file)
    };
    match lock() {
        Ok(file) => Ok(Some(file)),
        Err(e) if has_no_locks(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Whether to treat a failed lock as unsupported by the filesystem.
pub fn has_no_locks(e: &std::io::Error) -> bool {
    // NFS requires a writable descriptor for an exclusive lock. Directories cannot
    // be opened for writing, so locking one can fail with `EBADF`.
    matches!(
        e.raw_os_error(),
        Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::EINVAL | libc::EBADF)
    )
}

/// The point where [`claim`] runs the hooks its directory carries.
#[cfg(test)]
const CLAIMING: &str = "vk-run.wincache-claiming";

/// Hold the chunk store of the Windows cache rooted at `root` for a pull, from before its first
/// chunk until its view is published under its entry's name: [`gc`] sweeps the store only while
/// no pull holds it, so it never takes a chunk a view it has yet to see reads. Only Windows
/// pulls fill this store; a Linux pull fills `<state_dir>/registry/chunks`, which
/// `image::sweep_chunks` sweeps by the `chunks.list` each pull writes first, and takes no such
/// lock.
pub fn hold_chunks(root: &Path) -> Result<HeldChunks> {
    let root =
        Dir::create_all(root, 0o777).with_context(|| format!("creating {}", root.display()))?;
    hold_chunks_in(root)
}

fn hold_chunks_in(root: Dir) -> Result<HeldChunks> {
    let made = || format!("opening {}", root.at(TIER));
    let tier = make_part(&root, TIER)?;
    Ok(HeldChunks {
        _held: crate::cachelock::acquire_shared_in(&tier, CHUNKS_INUSE, CHUNKS_USED)?,
        cache: ChunkCache::new_in(tier).with_context(made)?,
        root,
    })
}

/// [`gc`] on the host's Windows cache at `root`.
pub fn gc_all(root: &Path, idle: std::time::Duration) {
    gc_all_in(root, idle, &|_| true);
}

/// Like [`gc_all`], but target the directories from [`each_directory`] that `wanted` accepts.
/// The sweep can also remove idle layers elsewhere that depend on a selected base or chunk store.
pub fn gc_all_in(root: &Path, idle: std::time::Duration, wanted: &dyn Fn(&Dir) -> bool) {
    match open_root(root) {
        Ok(Some(root)) => gc(&root, idle, wanted),
        Ok(None) => {}
        Err(e) => warn(&format!("not swept: {e:#}")),
    }
}

/// Open the host's Windows cache at `root`. Return `None` if the cache does not exist.
fn open_root(root: &Path) -> Result<Option<Dir>> {
    match look(root)? {
        Some(_) => {
            (Dir::open(root).map(Some)).with_context(|| format!("opening {}", root.display()))
        }
        None => Ok(None),
    }
}

/// Call `visit` for each directory holding entries or chunks in the Windows cache at `root`
/// and its local scopes. Links can place these directories on different filesystems.
/// Warn and skip directories that cannot be opened. Open one directory at a time because
/// the number of scopes can exceed the process's file descriptor limit.
pub fn each_directory(root: &Path, visit: &mut dyn FnMut(Arc<Dir>)) {
    let unseen = |e: anyhow::Error| warn(&format!("free space not checked: {e:#}"));
    let root = match open_root(root) {
        Ok(Some(root)) => root,
        Ok(None) => return,
        Err(e) => return unseen(e),
    };
    let caches = all_caches(&root).unwrap_or_else(|e| {
        unseen(e);
        vec![None]
    });
    for scope in caches {
        let cache = match open_cache(&root, scope.as_deref()) {
            Ok(Some(cache)) => cache,
            Ok(None) => continue,
            Err(e) => {
                unseen(e);
                continue;
            }
        };
        for name in ENTRY_KINDS.into_iter().chain([TIER]) {
            match part(&cache, name) {
                Ok(Some(dir)) => visit(dir),
                Ok(None) => {}
                Err(e) => unseen(e),
            }
        }
    }
}

/// The caches under the one open as `root`, as [`open_cache`] takes them: that one, and those of
/// its local scopes.
fn all_caches(root: &Dir) -> Result<Vec<Option<String>>> {
    let scopes = scope_names(root)?.into_iter().map(Some);
    Ok(std::iter::once(None).chain(scopes).collect())
}

/// The local scopes with a cache under the one open as `root`, by name.
fn scope_names(root: &Dir) -> Result<Vec<String>> {
    let Some(scopes) = part(root, crate::bundle::build::SCOPES)? else {
        return Ok(Vec::new());
    };
    let listing = || format!("listing {}", scopes.shown().display());
    let mut names = Vec::new();
    for entry in scopes.entries().with_context(listing)? {
        let entry = entry.with_context(listing)?;
        if let (Kind::Dir | Kind::Symlink, Some(name)) = (entry.kind(), entry.name().to_str())
            && name != "lost+found"
        {
            names.push(name.to_string());
        }
    }
    Ok(names)
}

/// The cache of the local scope `scope` under the one open as `root`, or that one. `None` if
/// there is none.
fn open_cache(root: &Dir, scope: Option<&str>) -> Result<Option<Dir>> {
    let Some(name) = scope else {
        return Ok(Some(root.try_clone()?));
    };
    match part(root, crate::bundle::build::SCOPES)? {
        Some(scopes) => step(&scopes, name),
        None => Ok(None),
    }
}

/// Reclaim what the Windows cache open as `root`, and every local scope's under it
/// ([`crate::bundle::build::scope_root`]), have not used for `idle`: entries nobody references
/// ([`reference`]), never one a kept entry stands on, then the chunks no pulled layer still
/// reads, what a process that is gone left unpublished, and the sidecars of references to
/// entries never made. Entries made before this sweep existed are dated now. Each scope's
/// chains stand on its own entries alone, but links may lead several caches to one chunk store.
/// A scope's directory stays once its entries are gone; it holds nothing then but empty kinds.
/// Cleanup is best effort. If listing layers, settled bases or installs fails, skip this
/// cache because a hidden entry may depend on any base. An empty mount point looks empty
/// even when its filesystem is unmounted. All of it is in the directories opened, whatever
/// their paths name by then.
///
/// Target the directories that `wanted` accepts. The sweep can also remove an idle layer
/// elsewhere if it depends on a base in a selected directory and no entry in use needs
/// that base. An idle pulled layer can also be removed if `wanted` selects its chunk store.
/// Chunks that another layer still reads stay in the store.
fn gc(root: &Dir, idle: std::time::Duration, wanted: &dyn Fn(&Dir) -> bool) {
    let now = std::time::SystemTime::now();
    let (mut freed, mut chunks) = (0usize, 0usize);
    // What keeps every chunk: a cache not looked at may read them from any store.
    let mut unseen = None;
    let caches = all_caches(root).unwrap_or_else(|e| {
        warn(&format!("scopes not swept: {e:#}"));
        unseen = Some("the scopes".to_string());
        vec![None]
    });
    let mut stores = std::collections::BTreeMap::<_, Store>::new();
    for scope in caches {
        let cache = match open_cache(root, scope.as_deref()) {
            Ok(Some(cache)) => cache,
            Ok(None) => continue,
            Err(e) => {
                unseen = Some(format!("{e:#}"));
                continue;
            }
        };
        let store = store_id(&cache).unwrap_or_else(|e| {
            unseen = Some(format!("{e:#}"));
            None
        });
        let swept = sweep_cache(&cache, idle, now, locked_at_once(), wanted, &mut freed);
        if let Err(e) = &swept {
            warn(&format!("{e:#}"));
        }
        if let Some(id) = store {
            let store = stores.entry(id).or_default();
            store.kept |= swept.is_err();
            store.wanted |= matches!(part(&cache, TIER), Ok(Some(tier)) if wanted(&tier));
            store.caches.push(scope);
        }
    }
    if let Some(e) = unseen {
        warn(&format!(
            "no chunk swept, as a cache not looked at may read it: {e}"
        ));
        stores.clear();
    }
    for (id, store) in stores {
        if !store.kept && store.wanted {
            chunks = chunks.saturating_add(sweep_chunks(root, id, &store.caches, idle, now));
        }
    }
    if freed > 0 || chunks > 0 {
        say(format_args!(
            "virtkit: Windows cache: reclaimed {freed} entries and {chunks} chunks idle for {}s",
            idle.as_secs()
        ));
    }
}

/// How many idle entries a sweep locks at a time, each with a descriptor: at most a quarter of
/// those this process may have, as it reads disks and removes directories meanwhile.
fn locked_at_once() -> usize {
    const MOST: usize = 256;
    // SAFETY: zeroed, a `rlimit` is a valid one, for the kernel to fill.
    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    // SAFETY: `limit` is live and writable.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return MOST;
    }
    usize::try_from(limit.rlim_cur / 4).map_or(MOST, |quarter| quarter.clamp(1, MOST))
}

/// The chunk store of one or more caches ([`TIER`]).
#[derive(Default)]
struct Store {
    /// Whose it is, as [`open_cache`] takes them.
    caches: Vec<Option<String>>,
    /// The entries of one could not all be read, so nothing goes.
    kept: bool,
    /// Whether [`gc`] should free space in this chunk store.
    wanted: bool,
}

/// What tells the chunk store of the cache open as `cache` from another's; `None` if it has none.
fn store_id(cache: &Dir) -> Result<Option<(u64, u64)>> {
    let tier = part(cache, TIER)?;
    tier.map(|tier| id_of(&tier)).transpose()
}

/// The device and inode of `dir`.
fn id_of(dir: &Dir) -> Result<(u64, u64)> {
    let st = dir.stat();
    let st = st.with_context(|| format!("looking at {}", dir.shown().display()))?;
    Ok((st.dev, st.ino))
}

/// [`gc`] of the entries of the cache open as `root`, `most` idle ones at a time; what goes is
/// counted in `freed`. As one may be kept only by one of another batch, it goes on until all
/// were looked at and none went.
fn sweep_cache(
    root: &Dir,
    idle: std::time::Duration,
    now: std::time::SystemTime,
    most: usize,
    wanted: &dyn Fn(&Dir) -> bool,
    freed: &mut usize,
) -> Result<()> {
    let mut seen = std::collections::HashSet::new();
    let mut before = *freed;
    loop {
        let whole = seen.is_empty();
        if sweep_entries(root, idle, now, most, wanted, &mut seen, freed)? {
            continue;
        }
        if whole || *freed == before {
            return Ok(());
        }
        seen.clear();
        before = *freed;
    }
}

/// One batch of [`sweep_cache`]: at most `most` idle entries that are not in `seen`, where they
/// are put. Returns whether idle entries were left as there were more. An error leaves every
/// entry.
fn sweep_entries(
    root: &Dir,
    idle: std::time::Duration,
    now: std::time::SystemTime,
    most: usize,
    wanted: &dyn Fn(&Dir) -> bool,
    seen: &mut std::collections::HashSet<PathBuf>,
    freed: &mut usize,
) -> Result<bool> {
    let mut kinds = list_chained(root).context("not swept")?;
    let chained = kinds.len();
    let ids = kind_ids(&kinds).context("not swept")?;
    for kind in &ENTRY_KINDS[CHAINED..] {
        // Media and ISOs back no other entries, so skip only what cannot be read.
        match list_kind(root, kind, warn_unseen) {
            Ok(listed) => kinds.extend(listed),
            Err(e) => warn(&format!("{} alone not swept: {e:#}", root.at(*kind))),
        }
    }
    let store_wanted = matches!(part(root, TIER), Ok(Some(tier)) if wanted(&tier));
    let wanted: std::collections::HashSet<&Path> = (kinds.iter())
        .filter(|(kind, _)| wanted(kind))
        .map(|(kind, _)| kind.shown())
        .collect();
    let in_wanted = |dir: &Path| dir.parent().is_some_and(|kind| wanted.contains(kind));
    // First the idle entries nobody holds are locked, up to `most`, and stay locked to the end:
    // a build waits for the sweep before it references one, then finds it kept or gone. Every
    // other entry — held, used lately, undated or of another batch — keeps what it stands on.
    let mut more = false;
    let mut candidates = Vec::new();
    // Distinguish entries in use from idle entries kept for now.
    let mut standing = Vec::new();
    for (n, (kind, entries)) in kinds.iter().enumerate() {
        let clean = wanted.contains(kind.shown());
        if clean {
            *freed = freed.saturating_add(clear_dead_scratch_in(kind, None, idle, now));
        }
        for (name, is_dir) in entries {
            if !clean && (!is_dir || name.contains('.')) {
                continue;
            }
            if !is_dir {
                // A reference to an entry that was never made (a layer that stayed in the
                // registry) leaves its sidecars alone: they go once idle.
                if let Some(key) = name.strip_suffix(".used")
                    && gone(kind, key)
                {
                    let (lock, used) = sidecars(key);
                    crate::cachelock::try_reclaim_in(kind, &lock, &used, idle, now, || {
                        // Looked at under the lock: an entry published since keeps its own.
                        if gone(kind, key) {
                            remove_sidecars(kind, key);
                        }
                    });
                } else if let Some(key) = name.strip_suffix(".inuse")
                    && gone(kind, key)
                    && gone(kind, &sidecars(key).1)
                {
                    // An interrupted removal can leave just the lock file.
                    let held = try_exclusive(kind, key)?;
                    clear_taken(kind, key, held.as_ref());
                }
                continue;
            }
            // Finish interrupted removals under the original key's lock.
            if let Some(key) = name.strip_suffix(DOOMED) {
                let held = try_exclusive(kind, key)?;
                if held.is_some() {
                    match clear_doomed(kind, key) {
                        Ok(()) => *freed = freed.saturating_add(1),
                        Err(e) => warn(&format!("{e:#}")),
                    }
                    clear_taken(kind, key, held.as_ref());
                }
                continue;
            }
            // Keys only: an unpublished directory is `clear_dead_scratch`'s.
            if name.contains('.') {
                continue;
            }
            let (lock, used) = sidecars(name);
            let held = try_exclusive(kind, name)?;
            if clear_taken(kind, name, held.as_ref()) {
                continue;
            }
            let entry = kind.shown().join(name);
            let mut in_use = true;
            if !kind.at(used.as_str()).exists().unwrap_or(false) {
                // Undated: dated now, and kept this time with what it stands on.
                crate::cachelock::stamp_in(kind, &lock, &used);
            } else if let Some(held) = held
                // Judged under the lock: a user dates its entry before it lets go.
                && crate::cachelock::is_idle_in(kind, &used, idle, now)
            {
                let chain = if n < chained {
                    chain_of(&ids, &entry)
                } else {
                    Some(Vec::new())
                };
                in_use = false;
                let frees = in_wanted(&entry)
                    || chain.iter().flatten().any(|dir| in_wanted(dir))
                    || (store_wanted && n < chained && is_pulled(kind, name));
                if seen.contains(&entry) || !frees {
                    // An earlier batch considered this entry, or removal would not help
                    // free space in a selected directory.
                } else if candidates.len() < most {
                    seen.insert(entry);
                    candidates.push((kind, name, held, chain));
                    continue;
                } else {
                    more = true;
                }
            }
            if n < chained {
                standing.push((entry, in_use));
            }
        }
    }
    let mut kept = std::collections::HashSet::new();
    let mut used = std::collections::HashSet::new();
    for (dir, in_use) in &standing {
        let mut chain = Vec::new();
        let disk = layer_disk(dir);
        match disk.and_then(|disk| walk_chain(&ids, &disk, &mut chain, |_| Ok(()))) {
            Ok(_) => {}
            // What it stands on is gone already: nothing under it is left to keep.
            Err(e) if crate::cachelock::is_not_found(&e) => {
                // An entry a concurrent sweep took is no news.
                if dir.exists() {
                    warn(&format!("{}: {e:#}; its chain ends there", dir.display()));
                }
            }
            // A disk whose chain cannot be read keeps the whole cache: what it stands on is
            // unknown.
            Err(e) => {
                return Err(e.context(format!("no entry reclaimed: {}", dir.display())));
            }
        }
        if *in_use {
            used.extend(chain.iter().cloned());
        }
        kept.extend(chain);
    }
    // Removing an idle layer cannot free a base that another entry still uses.
    candidates.retain(|(kind, key, _, chain)| {
        let entry = kind.shown().join(key);
        let frees = in_wanted(&entry)
            || (chain.iter().flatten()).any(|dir| in_wanted(dir) && !used.contains(dir))
            || (store_wanted && is_pulled(kind, key));
        if !frees {
            kept.extend(chain.iter().flatten().cloned());
        }
        frees
    });
    still_the_cache(root, &kinds).context("no entry reclaimed")?;
    // Remove layers before their bases so a failed removal can still protect the base.
    candidates.sort_by_key(|(_, _, _, chain)| {
        std::cmp::Reverse(chain.as_ref().map_or(usize::MAX, Vec::len))
    });
    for (kind, key, held, chain) in candidates {
        if kept.contains(&kind.shown().join(key)) {
            continue;
        }
        match remove_entry(kind, key) {
            Ok(()) => *freed = freed.saturating_add(1),
            Err(e) => {
                warn(&format!("{e:#}"));
                // A surviving entry with an unknown chain may need any remaining candidate.
                if !gone(kind, key) {
                    let Some(chain) = chain else {
                        break;
                    };
                    kept.extend(chain);
                }
            }
        }
        // Released only once the entry and its sidecars are gone.
        drop(held);
    }
    Ok(more)
}

/// What a chain is matched against in the directories of `kinds`.
fn kind_ids(kinds: &[Listed]) -> Result<Vec<KindId>> {
    let ids = (kinds.iter()).map(|(kind, _)| Ok((id_of(kind)?, kind.shown().to_path_buf())));
    ids.collect()
}

/// That the paths of the cache open as `root` and of its `kinds` still lead to them. A backing
/// disk is named by its path, so the chains read are those of this cache only then.
fn still_the_cache(root: &Dir, kinds: &[Listed]) -> Result<()> {
    std::iter::once(root)
        .chain(kinds.iter().map(|(kind, _)| &**kind))
        .try_for_each(still_named)
}

/// The backing chain including `dir`. A missing disk ends the chain. Other errors yield `None`.
fn chain_of(kinds: &[KindId], dir: &Path) -> Option<Vec<PathBuf>> {
    let mut chain = Vec::new();
    let disk = layer_disk(dir);
    match disk.and_then(|disk| walk_chain(kinds, &disk, &mut chain, |_| Ok(()))) {
        Err(e) if !crate::cachelock::is_not_found(&e) => None,
        _ => Some(chain),
    }
}

/// Check whether entry `key` in `kind` has a pulled disk that reads from the chunk store.
/// Return false if the check fails.
fn is_pulled(kind: &Dir, key: &str) -> bool {
    kind.at(key).join(PULLED_DISK).exists().unwrap_or(false)
}

/// True only if a lookup confirms that `key` is absent from `kind`.
fn gone(kind: &Dir, key: &str) -> bool {
    matches!(kind.at(key).exists(), Ok(false))
}

/// Lock the entry `key` of `kind` against its users. Best effort: one that cannot be locked is
/// kept, as one held is, with a warning. Out of descriptors is an error: it says nothing of the
/// entry, and nothing further could be read either.
fn try_exclusive(kind: &Arc<Dir>, key: &str) -> Result<Option<crate::cachelock::Exclusive>> {
    let out_of_them = |e: &anyhow::Error| {
        let mut causes = e.chain().filter_map(|c| c.downcast_ref::<std::io::Error>());
        causes.any(|e| matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)))
    };
    match crate::cachelock::try_exclusive_in(kind, &sidecars(key).0) {
        Err(e) if out_of_them(&e) => Err(e.context("not swept")),
        Err(e) => {
            warn(&format!("{} not swept: {e:#}", kind.at(key)));
            Ok(None)
        }
        Ok(locked) => Ok(locked),
    }
}

/// If another sweep removed the entry `key` of `kind` after listing, clear its sidecars under
/// the exclusive lock. Taking the lock may have recreated its sidecar.
fn clear_taken(kind: &Dir, key: &str, held: Option<&crate::cachelock::Exclusive>) -> bool {
    let taken = held.is_some() && gone(kind, key);
    if taken {
        remove_sidecars(kind, key);
    }
    taken
}

/// The directory of a kind, and what [`list_dir`] found in it.
type Listed = (Arc<Dir>, Vec<(String, bool)>);

/// List the first [`CHAINED`] of [`ENTRY_KINDS`] there are under `root` or fail the entire
/// listing.
fn list_chained(root: &Dir) -> Result<Vec<Listed>> {
    let kinds = ENTRY_KINDS[..CHAINED].iter();
    kinds
        .filter_map(|kind| list_kind(root, kind, Err).transpose())
        .collect()
}

/// List the directory `kind` under `root` with [`list_dir`]. `None` if it is missing.
fn list_kind(
    root: &Dir,
    kind: &str,
    unseen: impl Fn(anyhow::Error) -> Result<()>,
) -> Result<Option<Listed>> {
    let Some(dir) = part(root, kind)? else {
        return Ok(None);
    };
    let entries = list_dir(&dir, unseen)?;
    Ok(Some((dir, entries)))
}

/// List names and directory flags in `dir`. Listing errors propagate. `unseen` can reject or
/// skip a symbolic link, which may hide an entry, and a name no key has. Dotted links
/// (sidecars and scratch) bypass `unseen`. Never flag `lost+found` as a directory.
fn list_dir(
    dir: &Dir,
    unseen: impl Fn(anyhow::Error) -> Result<()>,
) -> Result<Vec<(String, bool)>> {
    let listing = || format!("listing {}", dir.shown().display());
    let mut listed = Vec::new();
    for entry in dir.entries().with_context(listing)? {
        let entry = entry.with_context(listing)?;
        let at = dir.at(entry.name());
        let Some(name) = entry.name().to_str() else {
            unseen(anyhow::anyhow!("{at} is no cache entry"))?;
            continue;
        };
        if entry.kind() == Kind::Symlink && !name.contains('.') {
            unseen(anyhow::anyhow!(
                "{at} is a symbolic link, which is not followed here"
            ))?;
        }
        listed.push((
            name.to_string(),
            entry.kind() == Kind::Dir && name != "lost+found",
        ));
    }
    Ok(listed)
}

/// Suppress repeated Windows cache warnings across the node's periodic sweeps.
/// Each process tracks its own messages up to `TOLD_MAX`.
pub fn warn(message: &str) {
    if first_time(message) {
        say(format_args!("virtkit: warning: Windows cache: {message}"));
    }
}

/// Return true for a new warning. A new message beyond [`TOLD_MAX`] clears the set,
/// so earlier warnings can recur.
fn first_time(message: &str) -> bool {
    static TOLD: std::sync::Mutex<std::collections::BTreeSet<String>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    let mut told = TOLD.lock().unwrap_or_else(|e| e.into_inner());
    if told.len() >= TOLD_MAX && !told.contains(message) {
        told.clear();
    }
    told.insert(message.to_string())
}

/// How many warnings [`first_time`] remembers.
const TOLD_MAX: usize = 1024;

/// Keep sweeping if writing to stderr fails. `eprintln!` would panic.
fn say(line: std::fmt::Arguments<'_>) {
    use std::io::Write as _;
    // Nowhere left to report a failed write to.
    let _ = writeln!(std::io::stderr(), "{line}");
}

/// Warn and skip an unreadable entry when no other entry depends on it.
fn warn_unseen(e: anyhow::Error) -> Result<()> {
    warn(&format!("passed over: {e:#}"));
    Ok(())
}

/// [`remove_entry`] appends this suffix to the key. Builds never use it for scratch,
/// so a sweep can finish any process's interrupted removal.
const DOOMED: &str = ".doomed";

/// Remove the entry `key` of `kind` and its sidecars under the caller's exclusive lock. Rename
/// it first so no user sees a partial removal. A waiter acquires the unlinked lock file, retries
/// through [`crate::cachelock::acquire_shared_in`], then finds the entry gone. Remove sidecars
/// last to hold the lock throughout. [`gc`] finishes interrupted removals.
fn remove_entry(kind: &Dir, key: &str) -> Result<()> {
    // A leftover directory can block the rename.
    clear_doomed(kind, key)?;
    let entry = kind.at(key);
    let dir = kind
        .dir(key.as_ref())
        .with_context(|| format!("removing {entry}"))?;
    entry
        .rename_noreplace(&kind.at(format!("{key}{DOOMED}")))
        .with_context(|| format!("renaming {entry} out of the way"))?;
    let removed = remove_doomed(kind, key, &dir);
    remove_sidecars(kind, key);
    removed
}

/// Remove what a removal of the entry `key` of `kind` renamed out of the way, if anything, under
/// the caller's exclusive lock.
fn clear_doomed(kind: &Dir, key: &str) -> Result<()> {
    let doomed = format!("{key}{DOOMED}");
    match kind.dir(doomed.as_ref()) {
        Ok(dir) => remove_doomed(kind, key, &dir),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("removing {}", kind.at(&doomed))),
    }
}

/// Remove the entry `key` of `kind`, open as `dir`, once renamed out of the way.
fn remove_doomed(kind: &Dir, key: &str, dir: &Dir) -> Result<()> {
    let doomed = format!("{key}{DOOMED}");
    let done = vk_fs::remove_tree_in(kind.as_fd(), doomed.as_ref(), dir.as_fd())
        .with_context(|| format!("removing {}", kind.at(&doomed)))?;
    if !done.skipped.is_empty() {
        bail!("left in place: {}", done.kept(kind.shown()).join(", "));
    }
    Ok(())
}

/// What [`discard`] did with an entry.
#[derive(Debug, PartialEq, Eq)]
pub enum Discarded {
    /// The entry its caller used is gone.
    Gone,
    /// Someone references it, so it stays, for [`gc`] to take once idle.
    Referenced,
    /// This published entry stands on it, so it stays, as [`gc`] would keep it.
    Under(PathBuf),
}

/// Remove the entry `dir` of the cache at `root` now, as [`gc`] would, for a build that found it
/// unusable: the one it holds open as `used`, none made there since, and only if nobody
/// references it and no published entry stands on it. When what one stands on cannot be read,
/// it stays and that is an error.
pub fn discard(root: &Path, dir: &Path, used: &std::fs::File) -> Result<Discarded> {
    let (kind, key) = kind_and_key(dir)?;
    let kind = kind.strip_prefix(root).ok().and_then(Path::to_str);
    let kind = kind.with_context(|| format!("{} is not in this cache", dir.display()))?;
    let root = Dir::open(root).with_context(|| format!("opening {}", root.display()))?;
    discard_in(&root, kind, key, used)
}

/// [`discard`] of the entry `key` of `kind`: it, and what may stand on it, are looked for in the
/// one cache open as `root`.
fn discard_in(root: &Dir, kind: &str, key: &str, used: &std::fs::File) -> Result<Discarded> {
    let Some(kind) = part(root, kind)? else {
        return Ok(Discarded::Gone);
    };
    let (lock, _) = sidecars(key);
    let Some(held) = crate::cachelock::try_exclusive_in(&kind, &lock)? else {
        return Ok(Discarded::Referenced);
    };
    let entry = kind.hold(key.as_ref());
    let looking = || format!("looking at {entry}");
    if entry.exists().with_context(looking)? {
        if !entry.binds(used).with_context(looking)? {
            return Ok(Discarded::Gone);
        }
        // Looked for under the lock: whoever builds on the entry references it until what it
        // makes is published.
        if let Some(over) = stands_on(root, &kind, key)? {
            return Ok(Discarded::Under(over));
        }
        remove_entry(&kind, key)?;
    } else {
        // A sweep took it meanwhile: the lock just taken is a sidecar of nothing.
        remove_sidecars(&kind, key);
    }
    // Released only once the entry and its sidecars are gone.
    drop(held);
    Ok(Discarded::Gone)
}

/// A published entry of the cache open as `root` whose backing chain the entry `key` of its
/// `of` is in, if any. One hidden, or whose chain cannot be read, is an error: it may be such an
/// entry.
fn stands_on(root: &Dir, of: &Dir, key: &str) -> Result<Option<PathBuf>> {
    let kinds = list_chained(root)?;
    let ids = kind_ids(&kinds)?;
    let id = id_of(of)?;
    let (_, named) = (ids.iter().find(|(listed, _)| *listed == id))
        .with_context(|| format!("{} was replaced meanwhile", of.shown().display()))?;
    let dir = named.join(key);
    for (kind, entries) in &kinds {
        // Keys only, as a sweep looks at.
        for (name, _) in entries.iter().filter(|(n, d)| *d && !n.contains('.')) {
            let over = kind.shown().join(name);
            if over == dir {
                continue;
            }
            let mut chain = Vec::new();
            let disk = layer_disk(&over);
            match disk.and_then(|disk| walk_chain(&ids, &disk, &mut chain, |_| Ok(()))) {
                // Whatever the state of its disk.
                _ if chain.contains(&dir) => return Ok(Some(over)),
                // One whose disk is gone ends the chain there.
                Err(e) if !crate::cachelock::is_not_found(&e) => {
                    return Err(e.context(format!("reading what {} stands on", over.display())));
                }
                _ => {}
            }
        }
    }
    still_the_cache(root, &kinds)?;
    Ok(None)
}

/// Remove the sidecars of the entry `key` of `kind`, the lock last; one already gone is no
/// matter. Best effort, with a warning: a sidecar left behind costs an inode, and goes with the
/// next sweep.
fn remove_sidecars(kind: &Dir, key: &str) {
    let (lock, used) = sidecars(key);
    for name in [used, lock] {
        let at = kind.at(name);
        match at.unlink() {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => warn(&format!("removing {at}: {e}")),
        }
    }
}

/// Remove unpublished directories ([`scratch_name`]) in `kind` which nobody claims, or whose
/// process is gone where that says nothing, and which have been untouched for `idle`; restrict
/// to `key` when given. One made up to 0.141.1, which nobody claims, stays while its entry is
/// referenced, as its maker does. The idle window preserves failed attempts' logs for readers of
/// their errors. Return the removal count; failures stay for the next sweep.
pub fn clear_dead_scratch(
    kind: &Path,
    key: Option<&str>,
    idle: std::time::Duration,
    now: std::time::SystemTime,
) -> usize {
    Dir::open(kind).map_or(0, |kind| {
        clear_dead_scratch_in(&Arc::new(kind), key, idle, now)
    })
}

/// [`clear_dead_scratch`] of the kind `kind` holds open.
fn clear_dead_scratch_in(
    kind: &Arc<Dir>,
    key: Option<&str>,
    idle: std::time::Duration,
    now: std::time::SystemTime,
) -> usize {
    let mut removed = 0usize;
    for entry in kind.entries().into_iter().flatten().flatten() {
        let name = entry.name();
        let Some(left) = unpublished(name).filter(|left| key.is_none_or(|k| k == left.key)) else {
            continue;
        };
        let Ok(dir) = kind.dir(name.as_ref()) else {
            continue;
        };
        // Held while the tree goes. Refused by its maker, or where taking it failed, when its
        // maker may live.
        let Ok(claim) = claim(&dir) else {
            continue;
        };
        // A pid tells of the maker only where no claim does: it may be another process's by
        // now, or since a container began, or be one of another pid namespace.
        if !(left.claimed && claim.is_some()) && crate::spawn::pid_alive(left.pid) {
            continue;
        }
        // Held while the tree goes, too. A pull's staging has none: the chunk store's lock
        // covers it.
        let entry_lock = (left.unnumbered && !gone(kind, &sidecars(left.key).0))
            .then(|| try_exclusive(kind, left.key));
        if !matches!(entry_lock, None | Some(Ok(Some(_)))) {
            continue;
        }
        let quiet = dir
            .stat()
            .is_ok_and(|st| now.duration_since(st.modified()).unwrap_or_default() >= idle);
        if quiet
            && vk_fs::remove_tree_in(kind.as_fd(), name, dir.as_fd())
                .is_ok_and(|done| done.skipped.is_empty())
        {
            removed = removed.saturating_add(1);
        }
    }
    removed
}

/// Remove the chunks of the store `id` that no pulled layer of `caches`, those under `root` that
/// keep their chunks there, reads — published, or an earlier release's pull still staged — and
/// nothing used for `idle`, with the staging files and directories of pulls whose process is
/// gone. None goes when another cache under `root` keeps its chunks there by now. Only while no pull holds the store ([`hold_chunks`]): one gathers its chunks before it
/// writes the view that reads them. Returns how many chunks went.
fn sweep_chunks(
    root: &Dir,
    id: (u64, u64),
    caches: &[Option<String>],
    idle: std::time::Duration,
    now: std::time::SystemTime,
) -> usize {
    let mut removed = 0;
    if let Err(e) = sweep_chunks_in(root, id, caches, idle, now, &mut removed) {
        warn(&format!("chunks not swept: {e:#}"));
    }
    removed
}

/// [`sweep_chunks`], counting what goes in `removed`: the store's lock, the views that say what
/// is live and the chunks are all reached from `root`.
fn sweep_chunks_in(
    root: &Dir,
    id: (u64, u64),
    caches: &[Option<String>],
    idle: std::time::Duration,
    now: std::time::SystemTime,
    removed: &mut usize,
) -> Result<()> {
    let mut held = None;
    let mut live = std::collections::HashSet::new();
    for scope in caches {
        // One removed since reads nothing.
        let Some(cache) = open_cache(root, scope.as_deref())? else {
            continue;
        };
        let Some(tier) = part(&cache, TIER)? else {
            bail!("{} was removed meanwhile", cache.at(TIER));
        };
        if id_of(&tier)? != id {
            bail!("{} was replaced meanwhile", cache.at(TIER));
        }
        if held.is_none() {
            let Some(store) = crate::cachelock::try_exclusive_in(&tier, CHUNKS_INUSE)? else {
                return Ok(());
            };
            // A cache that joined before the lock was taken may have pulled a layer already.
            for scope in all_caches(root)? {
                if !caches.contains(&scope)
                    && let Some(cache) = open_cache(root, scope.as_deref())?
                    && store_id(&cache)? == Some(id)
                {
                    bail!("{} leads to them since", cache.at(TIER));
                }
            }
            clear_dead_scratch_in(&tier, None, idle, now);
            // An earlier release moves a view from its staging to its entry: staging first, so
            // it is seen in either.
            read_chunks(&tier, &mut live)?;
            held = Some((tier, store));
        }
        for kind in &ENTRY_KINDS[..CHAINED] {
            if let Some(dir) = part(&cache, kind)? {
                read_chunks(&dir, &mut live)?;
            }
        }
    }
    let Some((tier, _store)) = held else {
        return Ok(());
    };
    let opening = format!("opening {}", tier.shown().display());
    let cache = ChunkCache::new_in(tier).context(opening)?;
    // A chunk is named by its hex digest, in any generation of the cache.
    cache.for_each_file(|chunk| {
        let name = chunk.name();
        let dead = if name.ends_with(".tmp") {
            crate::image::staging_writer_is_gone(name)
        } else {
            !live.contains(name)
                && chunk
                    .stat()
                    .is_ok_and(|st| now.duration_since(st.modified()).unwrap_or_default() >= idle)
        };
        if dead && chunk.unlink().is_ok() {
            *removed = removed.saturating_add(1);
        }
    })
}

/// Add to `live` the chunks read by the views in the directory `kind` of a Windows cache: those
/// of its published layers or bases and what an earlier release left unpublished, or, in a chunk
/// store, those staged by a pull of an earlier release. If it cannot be listed, or an entry or a
/// view cannot be read, a symlink included, that is an error: it reads chunks nobody can name.
fn read_chunks(kind: &Dir, live: &mut std::collections::HashSet<String>) -> Result<()> {
    let gone = |e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
    let listing = || format!("listing {}", kind.shown().display());
    for entry in kind.entries().with_context(listing)? {
        let entry = entry.with_context(listing)?;
        let name = entry.name();
        // A name with a dot is a scratch directory's or a sidecar's, never a linked entry's.
        let hides = match entry.kind() {
            // Nor is an unpublished view of this release one: a pull publishes it before it lets
            // go of the store, so its pull is gone.
            Kind::Dir => name != "lost+found" && !unpublished(name).is_some_and(|u| u.claimed),
            Kind::Symlink => !name.as_encoded_bytes().contains(&b'.'),
            _ => false,
        };
        if !hides {
            continue;
        }
        let view = kind.at(name).join(PULLED_DISK);
        let bytes = match view.read() {
            Ok(bytes) => bytes,
            // None there, or the entry gone meanwhile.
            Err(e) if gone(&e) => continue,
            Err(e) => return Err(e).with_context(|| format!("reading {view}")),
        };
        let view = crate::qcow2::ViewManifest::parse(&bytes, Path::new(&view.to_string()))?;
        live.extend(view.digests().map(|d| crate::build::hex(d)));
    }
    Ok(())
}

/// Resolve a Windows build's shared registry: `--cache-registry` and `--cache-insecure`
/// override `[build]`. Only registry servers can be shared across hosts. Reject a store on
/// disk named on the command line; ignore one named in config. With nothing configured,
/// use no registry and skip resolving the on-disk builtin store that Linux builds default to.
pub fn windows_registry(
    cli: Option<&str>,
    insecure: bool,
    b: &crate::config::Build,
) -> Result<Option<crate::config::Registry>> {
    let cache = crate::build::CacheOpts::resolve(cli, insecure, b);
    let registry = if cache.registry.is_some() {
        crate::build::shared_cache_registry(&cache)?
    } else {
        None
    };
    if let Some(named) = cli
        && named != "none"
        && registry.is_none()
    {
        bail!(
            "--cache-registry {named}: a Windows build shares only through a registry server, \
             not a store on disk"
        );
    }
    if insecure && registry.is_none() {
        bail!("--cache-insecure: this Windows build uses no registry server");
    }
    Ok(registry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    const SIZE: u64 = 8 << 20;

    fn gc(root: &Path, idle: std::time::Duration) {
        super::gc(&Dir::open(root).unwrap(), idle, &|_| true);
    }

    fn sweep_chunks(root: &Path, idle: std::time::Duration, now: std::time::SystemTime) -> usize {
        let root = Dir::open(root).unwrap();
        let id = store_id(&root).unwrap().unwrap();
        super::sweep_chunks(&root, id, &[None], idle, now)
    }

    /// The paths of the sidecars of the entry `dir`: the lock, then the stamp.
    fn sidecars(dir: &Path) -> (PathBuf, PathBuf) {
        let (lock, used) = super::sidecars(dir.file_name().unwrap().to_str().unwrap());
        (dir.with_file_name(lock), dir.with_file_name(used))
    }

    /// The directory of its kind the entry `dir` is in, open, and its key.
    fn opened(dir: &Path) -> (Arc<Dir>, &str) {
        let (kind, key) = kind_and_key(dir).unwrap();
        (Arc::new(Dir::open(kind).unwrap()), key)
    }

    /// A wait given up on is reported as long as it was, not as the longest it may be.
    #[test]
    fn a_wait_given_up_on_says_how_long_it_was() {
        assert_eq!(
            gave_up(
                "layer",
                "0123456789abcdef",
                std::time::Duration::from_secs(95)
            ),
            "virtkit: warning: layer 0123456789ab: gave up waiting after 1m35s; making it \
             here too"
        );
    }

    fn have(tool: &str) -> bool {
        Command::new(tool).arg("--version").output().is_ok()
    }

    /// Write `len` bytes of `pattern` at `off` into the qcow2 `img`, as a guest would.
    fn write(img: &Path, pattern: u8, off: u64, len: u64) {
        let ok = Command::new("qemu-io")
            .args(["-c", &format!("write -P {pattern} {off} {len}")])
            .arg(img)
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "qemu-io write into {}", img.display());
    }

    /// Every byte of `disk`, a qcow2 or, through an overlay over it, a `.vk_ro_img`.
    fn contents(disk: &Path, scratch: &Path) -> Vec<u8> {
        let disk = if disk.extension().is_some_and(|e| e == "vk_ro_img") {
            let ovl = scratch.join(format!(
                "read-{}.qcow2",
                disk.parent()
                    .unwrap()
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
            ));
            let _ = std::fs::remove_file(&ovl);
            crate::qcow2::create_overlay(&ovl, disk).unwrap();
            ovl
        } else {
            disk.to_path_buf()
        };
        let mut q = crate::qcow2::Qcow2::open(&disk).unwrap();
        let mut buf = vec![0u8; q.virtual_size() as usize];
        q.read_at(0, &mut buf).unwrap();
        buf
    }

    fn key(n: u8) -> String {
        format!("{n:02x}").repeat(32)
    }

    /// Round-trip layers through a local store, preserving disk contents and each password.
    /// Diff pushes over both pushed and pulled parents restore the whole disk.
    #[test]
    fn layers_round_trip_through_a_local_store() {
        if !have("qemu-io") {
            eprintln!("skipping: qemu-io not available");
            return;
        }
        let tmp = std::env::temp_dir().join(format!("vk-wincache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let rg = Registry::for_share(
            tmp.join("store").display().to_string(),
            false,
            None,
            String::new(),
            None,
            None,
            None,
        );
        round_trip(&rg, &tmp, false);
    }

    /// [`layers_round_trip_through_a_local_store`] through a fleet's registry server.
    /// Pulled chunks land in the cache shared by all layers.
    #[test]
    fn layers_round_trip_through_a_registry_server() {
        if !have("qemu-io") {
            eprintln!("skipping: qemu-io not available");
            return;
        }
        let tmp = std::env::temp_dir().join(format!("vk-wincache-http-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let rg = crate::registry::testutil::served_store(&tmp.join("store"));
        round_trip(&rg, &tmp, true);
    }

    fn round_trip(rg: &Registry, tmp: &Path, over_http: bool) {
        let host_a = tmp.join("a");
        let host_b = tmp.join("b");
        for dir in [&host_a, &host_b] {
            std::fs::create_dir_all(dir.join("layers")).unwrap();
        }

        // Host A installs: a raw disk with data under an overlay the install wrote into.
        let raw = host_a.join("install.raw");
        let mut bytes = vec![0u8; SIZE as usize];
        for (i, b) in bytes.iter_mut().enumerate().take(3 << 20) {
            *b = (i * 7 % 251) as u8 + 1;
        }
        std::fs::write(&raw, &bytes).unwrap();
        let base_dir = host_a.join("layers").join(key(1));
        std::fs::create_dir_all(&base_dir).unwrap();
        let base = base_dir.join(BUILT_DISK);
        crate::qcow2::create_overlay(&base, &raw).unwrap();
        write(&base, 0x11, 4 << 20, 1 << 20);
        push(
            rg,
            &key(1),
            &base,
            &ChunkDirs::default(),
            None,
            serde_json::json!({"password": "pa"}),
        )
        .unwrap();
        assert!(base_dir.join(DIGEST).exists());

        // A step over it, pushed as a diff over the base's chunks.
        let step_dir = host_a.join("layers").join(key(2));
        std::fs::create_dir_all(&step_dir).unwrap();
        let step = step_dir.join(BUILT_DISK);
        crate::qcow2::create_overlay(&step, &base).unwrap();
        write(&step, 0x22, 1 << 20, 64 << 10);
        write(&step, 0x33, 6 << 20, 1 << 20);
        push(
            rg,
            &key(2),
            &step,
            &ChunkDirs::default(),
            Some(&base_dir),
            serde_json::json!({"password": "pa"}),
        )
        .unwrap();

        // Host B pulls the step alone, and gets every byte of it.
        let pulled = host_b.join("layers").join(key(2));
        std::fs::create_dir_all(&pulled).unwrap();
        let held = hold_chunks(&host_b).unwrap();
        let scratch = held.scratch(LAYERS, &key(2)).unwrap();
        let (meta, from) = pull(rg, &held, &key(2), None, &scratch).unwrap().unwrap();
        held.publish(&scratch, from, &Refs::default()).unwrap();
        assert_eq!(meta["password"], "pa");
        assert_eq!(password(&pulled).unwrap().as_deref(), Some("pa"));
        assert!(layer_disk(&pulled).unwrap().ends_with(PULLED_DISK));
        assert_eq!(
            contents(&layer_disk(&pulled).unwrap(), tmp),
            contents(&step, tmp)
        );
        if over_http {
            let chunks = host_b.join("registry").join("chunks");
            let mut found = 0;
            held.cache.for_each_file(|_| found += 1).unwrap();
            assert!(found > 0, "no chunk in {}", chunks.display());
        }

        // Host B makes a step over the pulled one, with a password of its own; its diff push
        // reuses the pulled layer's chunks and still reads back whole.
        let next_dir = host_b.join("layers").join(key(3));
        std::fs::create_dir_all(&next_dir).unwrap();
        let next = next_dir.join(BUILT_DISK);
        crate::qcow2::create_overlay(&next, &layer_disk(&pulled).unwrap()).unwrap();
        write(&next, 0x44, 2 << 20, 128 << 10);
        push(
            rg,
            &key(3),
            &next,
            &ChunkDirs::default(),
            Some(&pulled),
            serde_json::json!({"password": "pb"}),
        )
        .unwrap();
        let again = tmp.join("c/layers").join(key(3));
        let held_c = hold_chunks(&tmp.join("c")).unwrap();
        let scratch = held_c.scratch(LAYERS, &key(3)).unwrap();
        let (meta, from) = pull(rg, &held_c, &key(3), None, &scratch).unwrap().unwrap();
        held_c.publish(&scratch, from, &Refs::default()).unwrap();
        assert_eq!(meta["password"], "pb");
        assert_eq!(
            contents(&layer_disk(&again).unwrap(), tmp),
            contents(&next, tmp)
        );

        // A layer the registry does not have.
        let none = held.scratch(LAYERS, &key(9)).unwrap();
        assert!(pull(rg, &held, &key(9), None, &none).unwrap().is_none());
        none.remove();
        assert!(!none.path().exists());
        let _ = std::fs::remove_dir_all(tmp);
    }

    /// A sweep dates what it finds undated, then reclaims what nobody references, keeps what a
    /// build or job references, and drops the chunks no pulled layer reads.
    #[test]
    fn a_sweep_keeps_what_is_referenced() {
        let root = std::env::temp_dir().join(format!("vk-wincache-gc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let layers = root.join("layers");
        for dir in [
            layers.join(key(1)),
            layers.join(key(2)),
            root.join("winiso/settled").join(key(3)),
        ] {
            std::fs::create_dir_all(&dir).unwrap();
        }
        // The view reads raw chunk 7, zstd chunk 10 and, in its shard, zstd chunk 14. Chunk 7
        // also has a legacy root link. Dead pulls left staging files in the zstd directory and
        // in a shard.
        let chunks = root.join("registry/chunks");
        let [zstd, raw, _] = crate::registry::chunk_cache_dirs(&chunks);
        for dir in [&zstd, &raw] {
            std::fs::create_dir_all(dir).unwrap();
        }
        for c in [key(7), key(8)] {
            std::fs::write(chunks.join(c), b"chunk").unwrap();
        }
        std::fs::hard_link(chunks.join(key(7)), raw.join(key(7))).unwrap();
        for (dir, c) in [(&zstd, key(10)), (&zstd, key(11)), (&raw, key(12))] {
            std::fs::write(dir.join(c), b"chunk").unwrap();
        }
        // No process has this pid, past the largest pid_max: a writer gone for good.
        let dead = i32::MAX;
        let dead_tmp = format!("{}.{dead}-0.tmp", key(13));
        std::fs::write(zstd.join(&dead_tmp), b"chunk").unwrap();
        let (zshard, rshard) = (zstd.join("0e"), raw.join("0f"));
        for dir in [&zshard, &rshard] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let dead_shard_tmp = format!("{}.{dead}-1.tmp", key(14));
        for (dir, c) in [
            (&zshard, key(14)),
            (&rshard, key(15)),
            (&zshard, dead_shard_tmp.clone()),
        ] {
            std::fs::write(dir.join(c), b"chunk").unwrap();
        }
        let pulled = layers.join(key(4));
        crate::registry::write_vk_ro_img(
            &pulled.join(PULLED_DISK),
            12288,
            crate::registry::VK_RO_IMG_LAYOUT_STORE_ROOT,
            &chunks,
            &[
                crate::registry::LazyChunk {
                    offset: 0,
                    length: 4096,
                    codec: crate::registry::VK_RO_IMG_CODEC_RAW,
                    digest: [0x07; 32],
                },
                crate::registry::LazyChunk {
                    offset: 4096,
                    length: 4096,
                    codec: crate::registry::VK_RO_IMG_CODEC_ZSTD,
                    digest: [0x0a; 32],
                },
                crate::registry::LazyChunk {
                    offset: 8192,
                    length: 4096,
                    codec: crate::registry::VK_RO_IMG_CODEC_ZSTD,
                    digest: [0x0e; 32],
                },
            ],
        )
        .unwrap();
        let view = crate::qcow2::ViewManifest::read(&pulled.join(PULLED_DISK)).unwrap();
        assert_eq!(
            view.digests().collect::<Vec<_>>(),
            [&[0x07; 32], &[0x0a; 32], &[0x0e; 32]]
        );

        // Referenced before anything made its kind's directory, as a first install is.
        drop(reference(&root.join("winiso/media").join(key(5))).unwrap());

        let idle = std::time::Duration::ZERO;
        gc(&root, idle);
        assert!(
            layers.join(key(2)).exists(),
            "an undated entry is dated, not reclaimed"
        );

        let held = [
            reference(&layers.join(key(1))).unwrap(),
            reference(&pulled).unwrap(),
        ];
        gc(&root, idle);
        assert!(
            !layers.join(key(2)).exists() && !root.join("winiso/settled").join(key(3)).exists()
        );
        assert!(layers.join(key(1)).exists() && pulled.exists());
        for c in [
            chunks.join(key(7)),
            raw.join(key(7)),
            zstd.join(key(10)),
            zshard.join(key(14)),
        ] {
            assert!(c.exists(), "a pulled layer's chunk stays: {}", c.display());
        }
        for c in [
            chunks.join(key(8)),
            zstd.join(key(11)),
            raw.join(key(12)),
            rshard.join(key(15)),
        ] {
            assert!(!c.exists(), "an unread chunk goes: {}", c.display());
        }
        for t in [zstd.join(&dead_tmp), zshard.join(&dead_shard_tmp)] {
            assert!(!t.exists(), "a dead pull's staging goes: {}", t.display());
        }

        drop(held);
        gc(&root, idle);
        assert!(!layers.join(key(1)).exists() && !pulled.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The host's sweep reaches every local scope's cache, as it does the unscoped one.
    #[test]
    fn a_sweep_reaches_every_scope() {
        let root = std::env::temp_dir().join(format!("vk-wincache-scopes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let scoped = crate::bundle::build::scope_root(&root, "ab12");
        let entries = [
            root.join("layers").join(key(1)),
            scoped.join("layers").join(key(2)),
        ];
        for dir in &entries {
            std::fs::create_dir_all(dir).unwrap();
        }
        let idle = std::time::Duration::ZERO;
        gc_all(&root, idle);
        assert!(
            entries.iter().all(|e| e.exists()),
            "undated entries are dated first"
        );
        gc_all(&root, idle);
        assert!(entries.iter().all(|e| !e.exists()));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A bundle's chain references each layer it stands on, down to the install, and stops at a
    /// pulled layer, which needs nothing under it.
    #[test]
    fn a_chain_references_every_layer_under_a_disk() {
        let root = std::env::temp_dir().join(format!("vk-wincache-chain-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let install = root.join("winiso/install").join(key(1));
        let step = root.join("layers").join(key(2));
        let bundle = root.join("job/win-dc");
        for dir in [&install, &step, &bundle] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let raw = install.join("disk.raw");
        std::fs::write(&raw, vec![0u8; 1 << 20]).unwrap();
        crate::qcow2::create_overlay(&install.join(BUILT_DISK), &raw).unwrap();
        crate::qcow2::create_overlay(&step.join(BUILT_DISK), &install.join(BUILT_DISK)).unwrap();
        crate::qcow2::create_overlay(&bundle.join("disk.qcow2"), &step.join(BUILT_DISK)).unwrap();
        // The bundle's own dir is the job's, not the cache's: two references, step and install.
        let refs = Refs::default();
        refs.reference_chain(&root, &bundle.join("disk.qcow2"))
            .unwrap();
        assert!(refs.holds(&step) && refs.holds(&install));
        assert_eq!(refs.into_held().guards.len(), 2);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A chain that ends on a pulled layer is read from the directory its view named when the
    /// chain was referenced, or from the one the pull held: not from what takes its path
    /// later. A layer released is forgotten, as another may be made there.
    #[test]
    fn a_chain_keeps_the_directory_its_chunks_are_in() {
        let root = vk_testtmp::Scratch::dir("vk-wincache-chunk-dirs");
        let (cache, away) = (root.join("registry/chunks"), root.join("away"));
        std::fs::create_dir_all(&cache).unwrap();
        let (pulled, step) = (
            root.join("layers").join(key(1)),
            root.join("layers").join(key(2)),
        );
        for dir in [&pulled, &step] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let view = pulled.join(PULLED_DISK);
        let layout = crate::registry::VK_RO_IMG_LAYOUT_STORE_ROOT;
        crate::registry::write_vk_ro_img(&view, 1 << 20, layout, &cache, &[]).unwrap();
        let disk = step.join(BUILT_DISK);
        crate::qcow2::create_overlay(&disk, &view).unwrap();

        let made_over = Dir::open(&cache).unwrap();
        let refs = Refs::default();
        refs.reference_chain(&root, &disk).unwrap();
        std::fs::rename(&cache, &away).unwrap();
        std::fs::create_dir(&cache).unwrap();
        // A later build step references the chain again, and a bundle takes the build's.
        refs.reference_chain(&root, &disk).unwrap();
        let bundle = Refs::with_dirs_of(&refs);
        bundle.reference_chain(&root, &disk).unwrap();
        for refs in [&refs, &bundle] {
            let held = refs.chunk_dirs().open(&view, &cache).unwrap();
            assert!(held.same(&made_over).unwrap());
        }
        let held = bundle.into_held();
        assert_eq!(held.guards.len(), 2);
        assert!(
            held.chunk_dirs
                .get(&view)
                .unwrap()
                .same(&made_over)
                .unwrap()
        );

        refs.release(&pulled);
        assert!(refs.chunk_dirs().is_empty());
        // The pull's own directory comes before the path.
        refs.read_from(&view, Arc::new(Dir::open(&away).unwrap()));
        refs.reference_chain(&root, &disk).unwrap();
        assert!(
            refs.chunk_dirs()
                .get(&view)
                .unwrap()
                .same(&made_over)
                .unwrap()
        );
    }

    /// A disk that names a pulled layer through an alias of the cache reads it from the
    /// directory held for the layer already, and the layer is one whatever its name: released,
    /// it is forgotten under both.
    #[test]
    fn a_layer_named_through_an_alias_keeps_its_chunk_directory() {
        let root = vk_testtmp::Scratch::dir("vk-wincache-chunk-alias");
        let (cache, away) = (root.join("registry/chunks"), root.join("away"));
        std::fs::create_dir_all(&cache).unwrap();
        let pulled = root.join("layers").join(key(1));
        std::fs::create_dir_all(&pulled).unwrap();
        let alias = root.join("alias");
        std::os::unix::fs::symlink(root.join("layers"), &alias).unwrap();
        let view = pulled.join(PULLED_DISK);
        let layout = crate::registry::VK_RO_IMG_LAYOUT_STORE_ROOT;
        crate::registry::write_vk_ro_img(&view, 1 << 20, layout, &cache, &[]).unwrap();
        let by_alias = alias.join(key(1)).join(PULLED_DISK);
        let disk = root.join("disk.qcow2");
        crate::qcow2::create_overlay(&disk, &by_alias).unwrap();

        let made_over = Dir::open(&cache).unwrap();
        let refs = Refs::default();
        refs.reference_chain(&root, &view).unwrap();
        std::fs::rename(&cache, &away).unwrap();
        std::fs::create_dir(&cache).unwrap();
        refs.reference_chain(&root, &disk).unwrap();
        for view in [&view, &by_alias] {
            let dir = refs.chunk_dirs().open(view, &cache).unwrap();
            assert!(dir.same(&made_over).unwrap(), "{}", view.display());
        }
        refs.release(&pulled);
        assert!(refs.chunk_dirs().is_empty());
        refs.reference_chain(&root, &disk).unwrap();
        refs.release(&pulled);
        assert!(refs.chunk_dirs().is_empty());
    }

    /// A part of the cache behind a link that leads nowhere concerns only the disks standing on
    /// it, and is looked at again once a disk was walked: mounted meanwhile, it may hold it.
    #[test]
    fn a_part_that_leads_nowhere_holds_no_disk_elsewhere() {
        let tmp = vk_testtmp::Scratch::dir("wincache-unmounted");
        let root = tmp.join("root");
        let (install, step) = install_and_step(&root);
        let (elsewhere, raw) = (tmp.join("elsewhere"), tmp.join("raw"));
        std::fs::write(&raw, vec![0u8; 1 << 20]).unwrap();
        crate::qcow2::create_overlay(&elsewhere, &raw).unwrap();
        let over = tmp.join("over");
        crate::qcow2::create_overlay(&over, &step.join(BUILT_DISK)).unwrap();
        let (layers, volume) = (root.join(LAYERS), tmp.join("volume"));
        for to in [&tmp.join("nowhere"), &layers] {
            with_link(&layers, to, || {
                let refs = Refs::default();
                refs.reference_reached(&root, &elsewhere, || {}).unwrap();
                assert_eq!(refs.into_held().guards.len(), 0);
                let refs = Refs::default();
                assert!(refs.reference_reached(&root, &over, || {}).is_err());
            });
        }

        std::fs::rename(&layers, &volume).unwrap();
        std::os::unix::fs::symlink(tmp.join("nowhere"), &layers).unwrap();
        let refs = Refs::default();
        let mut mounted = false;
        let physical = volume.join(key(2)).join(BUILT_DISK);
        refs.reference_reached(&root, &physical, || {
            if !mounted {
                std::fs::remove_file(&layers).unwrap();
                std::os::unix::fs::symlink(&volume, &layers).unwrap();
                mounted = true;
            }
        })
        .unwrap();
        assert!(refs.holds(&step) && refs.holds(&install));
    }

    /// A sweep never takes what a kept layer stands on, however long ago it was used itself;
    /// it takes what a process that is gone left unpublished once that is idle too, and keeps
    /// the chunks a pull still in progress staged a view over.
    #[test]
    fn a_sweep_keeps_the_chain_of_a_kept_layer() {
        let root = std::env::temp_dir().join(format!("vk-wincache-kept-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let install = root.join("winiso/install").join(key(1));
        let step = root.join("layers").join(key(2));
        for dir in [&install, &step] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let raw = install.join("disk.raw");
        std::fs::write(&raw, vec![0u8; 1 << 20]).unwrap();
        crate::qcow2::create_overlay(&install.join(BUILT_DISK), &raw).unwrap();
        crate::qcow2::create_overlay(&step.join(BUILT_DISK), &install.join(BUILT_DISK)).unwrap();
        // Dated: the install long ago, the step just now.
        drop(reference(&install).unwrap());
        let (_, install_used) = sidecars(&install);
        std::fs::File::options()
            .write(true)
            .open(&install_used)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600))
            .unwrap();
        drop(reference(&step).unwrap());

        // What a dead process left: an unpublished entry, and a pull's staging with its view.
        // No process has this pid, past the largest pid_max.
        let dead = i32::MAX;
        let unpublished = root.join("layers").join(format!("{}.tmp-{dead}", key(3)));
        std::fs::create_dir_all(&unpublished).unwrap();
        let chunks = root.join("registry/chunks");
        std::fs::create_dir_all(&chunks).unwrap();
        std::fs::write(chunks.join(key(9)), b"chunk").unwrap();
        let staged = root
            .join("registry")
            .join(format!("{}.tmp-{}", key(4), std::process::id()));
        crate::registry::write_vk_ro_img(
            &staged.join(PULLED_DISK),
            4096,
            vk_disk::vk_ro_img::VK_RO_IMG_LAYOUT_FLAT,
            &chunks,
            &[crate::registry::LazyChunk {
                offset: 0,
                length: 4096,
                codec: crate::registry::VK_RO_IMG_CODEC_RAW,
                digest: [0x09; 32],
            }],
        )
        .unwrap();

        gc(&root, std::time::Duration::from_secs(60));
        assert!(install.exists(), "a kept layer's install stays");
        assert!(step.exists());
        assert!(
            unpublished.exists(),
            "a dead process's recent attempt keeps its logs"
        );
        std::fs::File::open(&unpublished)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600))
            .unwrap();
        gc(&root, std::time::Duration::from_secs(60));
        assert!(
            !unpublished.exists(),
            "a dead process's idle unpublished entry goes"
        );
        assert!(staged.exists(), "a live pull's staging stays");
        std::fs::File::options()
            .write(true)
            .open(chunks.join(key(9)))
            .unwrap()
            .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600))
            .unwrap();
        gc(&root, std::time::Duration::from_secs(60));
        assert!(chunks.join(key(9)).exists(), "a staged view's chunk stays");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// An image that cannot be read is an error, not the end of its chain: what it stands on
    /// would otherwise go unreferenced.
    #[test]
    fn an_unreadable_disk_breaks_its_chain() {
        let root = std::env::temp_dir().join(format!("vk-wincache-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let step = root.join("layers").join(key(1));
        std::fs::create_dir_all(&step).unwrap();
        assert!(
            Refs::default()
                .reference_chain(&root, &step.join(BUILT_DISK))
                .is_err()
        );
        std::fs::write(step.join("raw.img"), vec![0u8; 512]).unwrap();
        let refs = Refs::default();
        refs.reference_chain(&root, &step.join("raw.img")).unwrap();
        assert_eq!(refs.into_held().guards.len(), 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// An entry a sweep finds undated keeps what it stands on that sweep too; a reference to an
    /// entry never made leaves sidecars that go once idle.
    #[test]
    fn a_sweep_keeps_under_an_undated_layer_and_drops_orphan_sidecars() {
        let root = std::env::temp_dir().join(format!("vk-wincache-undated-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let install = root.join("winiso/install").join(key(1));
        let step = root.join("layers").join(key(2));
        for dir in [&install, &step] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let raw = install.join("disk.raw");
        std::fs::write(&raw, vec![0u8; 1 << 20]).unwrap();
        crate::qcow2::create_overlay(&install.join(BUILT_DISK), &raw).unwrap();
        crate::qcow2::create_overlay(&step.join(BUILT_DISK), &install.join(BUILT_DISK)).unwrap();
        // The install dated long ago; the step, from before sweeps existed, not at all.
        drop(reference(&install).unwrap());
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        let set_old = |path: &Path| {
            std::fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(old)
                .unwrap();
        };
        set_old(&sidecars(&install).1);
        // A layer referenced but never made.
        let never = root.join("layers").join(key(3));
        drop(reference(&never).unwrap());
        set_old(&sidecars(&never).1);

        let (lock, used) = sidecars(&never);
        gc(&root, std::time::Duration::from_secs(60));
        assert!(
            !used.exists() && !lock.exists(),
            "orphan sidecars go once idle"
        );
        assert!(install.exists(), "the install under an undated layer stays");
        assert!(
            step.exists() && sidecars(&step).1.exists(),
            "the undated layer is dated"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Date the `.used` marker of the entry `dir` an hour back.
    fn age(dir: &Path) {
        set_old(&sidecars(dir).1);
    }

    /// Set the mtime of `path` an hour back.
    fn set_old(path: &Path) {
        std::fs::File::open(path)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600))
            .unwrap();
    }

    /// An install, and a layer over it, both as a build makes them; both dated an hour back.
    fn install_and_step(root: &Path) -> (PathBuf, PathBuf) {
        let install = root.join("winiso/install").join(key(1));
        let step = root.join("layers").join(key(2));
        for dir in [&install, &step] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let raw = install.join("disk.raw");
        std::fs::write(&raw, vec![0u8; 1 << 20]).unwrap();
        crate::qcow2::create_overlay(&install.join(BUILT_DISK), &raw).unwrap();
        crate::qcow2::create_overlay(&step.join(BUILT_DISK), &install.join(BUILT_DISK)).unwrap();
        for dir in [&install, &step] {
            drop(reference(dir).unwrap());
            age(dir);
        }
        (install, step)
    }

    /// The sweep skips unrelated directories. To remove an idle install, it can also
    /// remove an idle layer in another directory that depends on the install.
    #[test]
    fn a_sweep_frees_space_only_where_asked() {
        let tmp = crate::testtmp::Scratch::dir("wincache-wanted");
        let root = tmp.join("root");
        let only = |name: &str| {
            let dir = root.join(name);
            gc_all_in(&root, IDLE, &|d| d.shown() == dir);
        };
        let (install, step) = install_and_step(&root);
        let iso = root.join("winiso/iso").join(key(4));
        std::fs::create_dir_all(&iso).unwrap();
        drop(reference(&iso).unwrap());
        age(&iso);
        let mut names = Vec::new();
        each_directory(&root, &mut |d| {
            names.push(d.shown().strip_prefix(&root).unwrap().to_path_buf());
        });
        assert_eq!(
            names,
            ["layers", "winiso/install", "winiso/iso"].map(PathBuf::from)
        );

        only("layers");
        assert!(!step.exists());
        assert!(install.exists() && iso.exists());

        let (install, step) = install_and_step(&root);
        only("winiso/install");
        assert!(!install.exists() && !step.exists());
        assert!(iso.exists());
        only("winiso/iso");
        assert!(!iso.exists());

        // An install in use stays, and so does the idle layer over it.
        let (install, step) = install_and_step(&root);
        let held = reference(&install).unwrap();
        only("winiso/install");
        assert!(install.exists() && step.exists());
        drop(held);

        // Finish a dead process's interrupted removal only if the sweep selects that directory.
        let scratch = root
            .join("winiso/install")
            .join(format!("{}.doomed", key(9)));
        std::fs::create_dir(&scratch).unwrap();
        only("winiso/iso");
        assert!(scratch.exists());
        only("winiso/install");
        assert!(!scratch.exists());
    }

    /// Selecting only the chunk store also removes idle pulled layers and their idle
    /// chunks that no remaining layer reads.
    #[test]
    fn a_sweep_of_the_chunk_store_takes_the_idle_layers_that_read_it() {
        let tmp = crate::testtmp::Scratch::dir("wincache-store-wanted");
        let root = tmp.join("root");
        let (install, step) = install_and_step(&root);
        let [read, unread] = read_and_unread(&root);
        let pulled = root.join("layers").join(key(4));
        let store = root.join(TIER);
        let sweep = || gc_all_in(&root, IDLE, &|d| d.shown() == store);

        drop(reference(&pulled).unwrap());
        sweep();
        assert!(pulled.exists() && read.exists() && !unread.exists());

        age(&pulled);
        sweep();
        assert!(!pulled.exists() && !read.exists());
        assert!(install.exists() && step.exists());
    }

    /// Visit every scope even when the number of scopes exceeds the file descriptor limit.
    #[test]
    fn more_scopes_than_descriptors_are_visited() {
        let test = "bundle::cache::tests::more_scopes_than_descriptors_are_visited";
        if vk_testchild::rerun_alone(test) {
            return;
        }
        let tmp = crate::testtmp::Scratch::dir("wincache-scopes");
        let root = tmp.join("root");
        for n in 0..200 {
            let scope = root
                .join(crate::bundle::build::SCOPES)
                .join(format!("s{n}"));
            std::fs::create_dir_all(scope.join("layers")).unwrap();
        }
        let limit = libc::rlimit {
            rlim_cur: 64,
            rlim_max: 64,
        };
        // SAFETY: `limit` is a fully initialized, live `rlimit`. This test runs in its own process.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
        let mut visited = 0;
        each_directory(&root, &mut |_| visited += 1);
        assert_eq!(visited, 200);
    }

    /// A layer a build or job holds keeps what it stands on, however idle and unheld that is.
    #[test]
    fn a_held_layer_keeps_its_idle_install() {
        let root = std::env::temp_dir().join(format!("vk-wincache-held-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (install, step) = install_and_step(&root);
        let held = reference(&step).unwrap();
        age(&step);
        gc(&root, std::time::Duration::from_secs(60));
        assert!(install.exists() && step.exists());
        drop(held);
        age(&step);
        gc(&root, std::time::Duration::from_secs(60));
        assert!(!install.exists() && !step.exists());
        let (lock, used) = sidecars(&install);
        assert!(
            !lock.exists() && !used.exists(),
            "a reclaimed entry's sidecars go"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A directory mounted over itself is no longer what its path names, as other directories
    /// may be mounted below it. In a mount namespace of its own, by running this test again
    /// under `unshare`: skipped where it makes none.
    #[test]
    fn a_directory_mounted_again_is_not_the_one_held() {
        const TEST: &str = "bundle::cache::tests::a_directory_mounted_again_is_not_the_one_held";
        const INSIDE: &str = "VK_RUN_TEST_NAMESPACE";
        let unshare = || {
            let mut cmd = std::process::Command::new("unshare");
            cmd.args(["--user", "--map-root-user", "--mount"]);
            cmd
        };
        if std::env::var_os(INSIDE).is_none() {
            if !unshare().arg("true").status().is_ok_and(|s| s.success()) {
                eprintln!("skipping: no mount namespace of its own");
                return;
            }
            let test = std::env::current_exe().unwrap();
            let mut again = unshare();
            again.arg(test).args(["--exact", TEST]).env(INSIDE, "1");
            assert!(again.status().unwrap().success());
            return;
        }
        let tmp = vk_testtmp::Scratch::dir("wincache-mounted-again");
        let dir = Dir::open(&tmp).unwrap();
        still_named(&dir).unwrap();
        let mount = std::process::Command::new("mount")
            .arg("--bind")
            .args([&*tmp, &*tmp])
            .status();
        assert!(mount.unwrap().success());
        let err = still_named(&dir).unwrap_err();
        let unmount = std::process::Command::new("umount").arg(&*tmp).status();
        assert!(unmount.unwrap().success());
        assert!(format!("{err:#}").contains("mounted again"), "{err:#}");
    }

    /// Wait until `done`, for at most a minute.
    fn eventually(what: &str, mut done: impl FnMut() -> bool) {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while !done() {
            assert!(std::time::Instant::now() < end, "{what}");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// A sweep cannot lock an entry a reference holds; and an entry it has locked, a build
    /// that references it meanwhile waits for, then finds gone and says so.
    #[test]
    fn a_reference_waits_for_a_sweep_and_finds_its_entry_gone() {
        let root = std::env::temp_dir().join(format!("vk-wincache-wait-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (install, step) = install_and_step(&root);
        let (kind, name) = opened(&step);
        let (lock, _) = super::sidecars(name);
        let exclusive = || crate::cachelock::try_exclusive_in(&kind, &lock).unwrap();
        let held = reference(&step).unwrap();
        assert!(exclusive().is_none());
        drop(held);
        // A child another test forks meanwhile may hold it a little longer.
        let mut swept = None;
        eventually("the reference is let go", || {
            swept = exclusive();
            swept.is_some()
        });
        let (from, entry, key) = (root.clone(), step.clone(), name.to_string());
        let (waits, waiting) = std::sync::mpsc::channel();
        let hooks = vk_fs::Hooks::new();
        hooks.once(crate::cachelock::WAITS, move || {
            waits.send(()).map_err(std::io::Error::other)
        });
        let hooked = Arc::new(kind.try_clone().unwrap().with_hooks(hooks));
        let build = std::thread::spawn(move || {
            let refs = Refs::default();
            let taken = Referenced::take_in(hooked, &key)?;
            refs.entries.borrow_mut().insert(entry.clone(), taken);
            refs.reference_chain(&from, &entry.join(BUILT_DISK))
                .map(|()| refs.into_held().guards.len())
        });
        // Dropped unsent, had the lock not been held.
        waiting.recv().expect("a reference waits for the sweep");
        assert!(!build.is_finished());
        remove_entry(&kind, name).unwrap();
        drop(swept);
        let err = format!("{:#}", build.join().unwrap().unwrap_err());
        assert!(err.contains("gone from the Windows build cache"), "{err}");
        assert!(install.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A cache with more idle entries than this process may have descriptors is swept whole, but
    /// for what is used.
    #[test]
    fn a_sweep_takes_more_entries_than_descriptors() {
        let test = "bundle::cache::tests::a_sweep_takes_more_entries_than_descriptors";
        if vk_testchild::rerun_alone(test) {
            return;
        }
        let tmp = crate::testtmp::Scratch::dir("wincache-descriptors");
        let root = tmp.join("root");
        let (install, step) = install_and_step(&root);
        let layers = root.join("layers");
        for n in 0..200 {
            let dir = layers.join(format!("{n:064x}"));
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join(BUILT_DISK), [0; 512]).unwrap();
            drop(reference(&dir).unwrap());
            age(&dir);
        }
        drop(reference(&step).unwrap());
        let limit = libc::rlimit {
            rlim_cur: 64,
            rlim_max: 64,
        };
        // SAFETY: `limit` is a live, whole `rlimit`; the process is this test's alone.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
        gc(&root, IDLE);
        assert!(step.exists() && install.exists());
        let left = std::fs::read_dir(&layers).unwrap().map(|e| e.unwrap());
        assert_eq!(left.filter(|e| e.path().is_dir()).count(), 1);
    }

    /// Idle entries locked one at a time go though the first ones found are those the others
    /// stand on.
    #[test]
    fn a_sweep_goes_past_a_batch_of_which_nothing_goes() {
        let tmp = crate::testtmp::Scratch::dir("wincache-batches");
        let root = tmp.join("root");
        let layers = root.join(LAYERS);
        for n in 0..8 {
            std::fs::create_dir_all(layers.join(key(n))).unwrap();
        }
        let raw = tmp.join("raw");
        std::fs::write(&raw, vec![0; 1 << 16]).unwrap();
        // Each on the one listed before it.
        let mut under = raw;
        let listed: Vec<PathBuf> = (std::fs::read_dir(&layers).unwrap())
            .map(|e| e.unwrap().path())
            .collect();
        for dir in &listed {
            let disk = dir.join(BUILT_DISK);
            crate::qcow2::create_overlay(&disk, &under).unwrap();
            drop(reference(dir).unwrap());
            age(dir);
            under = disk;
        }
        let root = Dir::open(&root).unwrap();
        let sweep = |freed: &mut usize| {
            sweep_cache(
                &root,
                IDLE,
                std::time::SystemTime::now(),
                1,
                &|_| true,
                freed,
            )
            .unwrap();
        };
        // One in use keeps those under it, and the sweep ends.
        let used = reference(&listed[4]).unwrap();
        let mut freed = 0;
        sweep(&mut freed);
        assert_eq!(freed, 3);
        assert!(listed[..5].iter().all(|dir| dir.exists()));
        drop(used);
        listed
            .iter()
            .filter(|dir| dir.exists())
            .for_each(|d| age(d));
        sweep(&mut freed);
        assert_eq!(freed, 8);
    }

    /// A kept layer whose backing is gone ends its chain there: the sweep goes on with the rest.
    #[test]
    fn a_missing_backing_ends_a_chain_without_stopping_the_sweep() {
        let root = std::env::temp_dir().join(format!("vk-wincache-gone-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (install, step) = install_and_step(&root);
        // Its install vanished behind the cache's back; the step is used just now.
        std::fs::remove_dir_all(&install).unwrap();
        drop(reference(&step).unwrap());
        let other = root.join("winiso/media").join(key(3));
        std::fs::create_dir_all(&other).unwrap();
        drop(reference(&other).unwrap());
        age(&other);
        gc(&root, std::time::Duration::from_secs(60));
        assert!(!other.exists());
        assert!(step.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Allow for test stalls while keeping entries dated by [`age`] idle.
    const IDLE: std::time::Duration = std::time::Duration::from_secs(1800);

    /// Replace `path` with a symlink to `to` while `check` runs.
    fn with_link(path: &Path, to: &Path, check: impl FnOnce()) {
        let aside = path.with_extension("aside");
        std::fs::rename(path, &aside).unwrap();
        std::os::unix::fs::symlink(to, path).unwrap();
        check();
        std::fs::remove_file(path).unwrap();
        std::fs::rename(&aside, path).unwrap();
    }

    /// A looping or dangling symlink at a layer or an ancestor stops the entire sweep,
    /// protecting the idle install under the layer.
    #[test]
    fn a_listing_that_fails_sweeps_nothing() {
        let tmp = crate::testtmp::Scratch::dir("wincache-unlisted-kind");
        let root = tmp.join("root");
        let (install, step) = install_and_step(&root);
        // A recent reference keeps the install alive.
        drop(reference(&step).unwrap());
        let never = root.join("winiso/media").join(key(3));
        drop(reference(&never).unwrap());
        age(&never);
        let scratch = root.join("winiso/iso").join(format!("k.tmp-{}", i32::MAX));
        std::fs::create_dir_all(&scratch).unwrap();
        set_old(&scratch);

        let (layers, nowhere) = (root.join("layers"), tmp.join("not-mounted"));
        for hidden in [&layers, &step] {
            for to in [hidden, &nowhere] {
                with_link(hidden, to, || {
                    gc(&root, IDLE);
                    assert!(install.join(BUILT_DISK).exists() && sidecars(&install).1.exists());
                    assert!(sidecars(&never).1.exists() && scratch.exists());
                });
            }
        }
        // Hiding `winiso` hides the settled bases and protects even an idle layer.
        age(&step);
        with_link(&root.join("winiso"), &nowhere, || {
            gc(&root, IDLE);
            assert!(step.exists());
        });
        drop(reference(&step).unwrap());

        // The visible step keeps its install. The sweep removes the scratch and unused sidecars.
        gc(&root, IDLE);
        assert!(install.join(BUILT_DISK).exists() && step.exists());
        assert!(!sidecars(&never).1.exists() && !scratch.exists());
    }

    /// A kind kept on another disk, through a link to a directory there, is swept as any other:
    /// its layer keeps what it stands on while used, then goes. A link in place of an entry is
    /// not followed.
    #[test]
    fn a_kind_linked_to_another_directory_is_swept() {
        let tmp = crate::testtmp::Scratch::dir("wincache-linked-kind");
        let root = tmp.join("root");
        let (install, step) = install_and_step(&root);
        for (kind, to) in [("layers", "a"), ("winiso", "b")] {
            std::fs::rename(root.join(kind), tmp.join(to)).unwrap();
            std::os::unix::fs::symlink(tmp.join(to), root.join(kind)).unwrap();
        }
        drop(reference(&step).unwrap());
        gc(&root, IDLE);
        assert!(step.exists() && install.join(BUILT_DISK).exists());
        age(&step);
        let link = root.join("layers").join(key(3));
        std::os::unix::fs::symlink(tmp.join("a"), &link).unwrap();
        gc(&root, IDLE);
        assert!(step.exists() && install.exists());
        std::fs::remove_file(&link).unwrap();
        gc(&root, IDLE);
        assert!(!step.exists() && !install.exists());
        assert!(root.join("layers").is_symlink() && tmp.join("a").exists());
    }

    /// What reads a layer follows a link in place of the directory of its kind, as a sweep does,
    /// and none below it: to an entry, or to its disk or records.
    #[test]
    fn a_link_below_a_kind_is_not_read_through() {
        let tmp = crate::testtmp::Scratch::dir("wincache-linked-entry");
        let root = tmp.join("root");
        let (install, step) = install_and_step(&root);
        std::fs::rename(root.join("layers"), tmp.join("a")).unwrap();
        std::os::unix::fs::symlink(tmp.join("a"), root.join("layers")).unwrap();
        std::fs::write(step.join(PASSWORD), "p").unwrap();
        let disk = step.join(BUILT_DISK);
        let chain = |disk: &Path| Refs::default().reference_chain(&root, disk);
        chain(&disk).unwrap();
        assert_eq!(layer_disk(&step).unwrap(), disk);
        assert_eq!(password(&step).unwrap().as_deref(), Some("p"));

        let elsewhere = tmp.join("elsewhere");
        let refused = |e: anyhow::Error| {
            assert!(format!("{e:#}").contains("symbolic link"), "{e:#}");
        };
        for (entry, linked) in [
            (&step, &step),
            (&step, &disk),
            (&install, &install),
            (&install, &install.join(BUILT_DISK)),
        ] {
            std::fs::rename(linked, &elsewhere).unwrap();
            std::os::unix::fs::symlink(&elsewhere, linked).unwrap();
            refused(chain(&disk).unwrap_err());
            refused(layer_disk(entry).unwrap_err());
            std::fs::remove_file(linked).unwrap();
            std::fs::rename(&elsewhere, linked).unwrap();
        }
        let recorded = step.join(PASSWORD);
        std::fs::rename(&recorded, &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &recorded).unwrap();
        refused(password(&step).unwrap_err());
    }

    /// A disk outside the cache that leads to a layer by a link, or names one as its backing,
    /// holds the layer, with the layers on another disk as well: whatever spells the way there.
    #[test]
    fn a_layer_is_held_whatever_leads_to_it() {
        let tmp = vk_testtmp::Scratch::dir("wincache-aliases");
        let root = tmp.join("root");
        let (install, step) = install_and_step(&root);
        let volume = tmp.join("volume");
        std::fs::rename(root.join(LAYERS), &volume).unwrap();
        std::os::unix::fs::symlink(&volume, root.join(LAYERS)).unwrap();
        let view = root.join(LAYERS).join(key(3)).join(PULLED_DISK);
        let layout = crate::registry::VK_RO_IMG_LAYOUT_STORE_ROOT;
        let chunks = root.join("registry/chunks");
        crate::registry::write_vk_ro_img(&view, 1 << 20, layout, &chunks, &[]).unwrap();
        std::fs::create_dir_all(&chunks).unwrap();
        let bundle = tmp.join("bundle");
        std::fs::create_dir(&bundle).unwrap();
        let link = |to: &Path, name: &str| {
            let link = bundle.join(name);
            std::os::unix::fs::symlink(to, &link).unwrap();
            link
        };
        let over = |backing: &Path, name: &str| {
            let disk = bundle.join(name);
            crate::qcow2::create_overlay(&disk, backing).unwrap();
            disk
        };
        let physical = volume.join(key(2));
        let direct = link(
            &Path::new("../volume").join(key(2)).join(BUILT_DISK),
            "direct",
        );
        let twice = link(&direct, "twice");
        let by_entry = link(&physical, "entry").join(BUILT_DISK);
        for disk in [
            &physical.join(BUILT_DISK),
            &direct,
            &twice,
            &by_entry,
            &over(&direct, "over-direct"),
            &over(&by_entry, "over-entry"),
            &over(&step.join(BUILT_DISK), "over-step"),
        ] {
            let refs = Refs::default();
            refs.reference_chain(&root, disk).unwrap();
            assert!(refs.holds(&step) && refs.holds(&install), "{disk:?}");
            gc(&root, IDLE);
            assert!(step.exists() && install.exists());
        }
        let linked = link(&volume.join(key(3)).join(PULLED_DISK), PULLED_DISK);
        for disk in [&linked, &over(&linked, "over-view")] {
            let refs = Refs::default();
            refs.reference_chain(&root, disk).unwrap();
            assert!(refs.holds(view.parent().unwrap()), "{disk:?}");
            // By its name in the cache, which releasing the layer forgets.
            assert!(refs.chunk_dirs().get(&view).is_some());
            refs.release(view.parent().unwrap());
            assert!(refs.chunk_dirs().is_empty());
        }
        let endless = link(&bundle.join("endless"), "endless");
        assert!(Refs::default().reference_chain(&root, &endless).is_err());
    }

    /// A view is read from the directory it was referenced over by the name the chain gives it,
    /// though what led from the cache to it does no more.
    #[test]
    fn a_view_is_read_from_what_it_was_referenced_over_once_its_alias_changed() {
        let tmp = vk_testtmp::Scratch::dir("wincache-changed-alias");
        let root = tmp.join("root");
        let (volume, other) = (tmp.join("volume"), tmp.join("other"));
        for dir in [&volume, &other, &root] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let layers = root.join(LAYERS);
        std::os::unix::fs::symlink(&volume, &layers).unwrap();
        let chunks = root.join("registry/chunks");
        std::fs::create_dir_all(&chunks).unwrap();
        let view = volume.join(key(1)).join(PULLED_DISK);
        let layout = crate::registry::VK_RO_IMG_LAYOUT_STORE_ROOT;
        crate::registry::write_vk_ro_img(&view, 1 << 20, layout, &chunks, &[]).unwrap();
        let disk = tmp.join("disk.qcow2");
        crate::qcow2::create_overlay(&disk, &view).unwrap();

        let refs = Refs::default();
        refs.reference_chain(&root, &disk).unwrap();
        let referenced = Dir::open(&chunks).unwrap();
        std::fs::remove_file(&layers).unwrap();
        std::os::unix::fs::symlink(&other, &layers).unwrap();
        std::fs::rename(&chunks, tmp.join("away")).unwrap();
        std::fs::create_dir(&chunks).unwrap();

        // As the VM's disks are matched to what is held for them.
        let end = crate::qcow2::chain_end(&disk).unwrap();
        let dirs = refs.chunk_dirs().only([end.clone()]);
        let read = dirs.get(&end).expect("held by the name the chain gives it");
        assert!(read.same_mount(&referenced).unwrap());
    }

    /// A pulled layer's chunks are read through a link in place of the cache's `registry`, as
    /// they are pulled and swept, and not through one in place of its chunks. A view over a
    /// registry's own store is read as that one is named.
    #[test]
    fn a_linked_chunk_directory_is_not_read_through() {
        let tmp = crate::testtmp::Scratch::dir("wincache-linked-chunks");
        let (root, store) = (tmp.join("root"), tmp.join("store"));
        let tier = tmp.join("tier");
        for dir in [&store, &tier.join("chunks"), &root] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::os::unix::fs::symlink(&tier, root.join(TIER)).unwrap();
        let alias = tmp.join("alias");
        std::os::unix::fs::symlink(&store, &alias).unwrap();
        let view = |n, over: &Path| {
            let view = root.join(LAYERS).join(key(n)).join(PULLED_DISK);
            let layout = crate::registry::VK_RO_IMG_LAYOUT_STORE_ROOT;
            crate::registry::write_vk_ro_img(&view, 1 << 20, layout, over, &[]).unwrap();
            view
        };
        let read = |view: &Path| {
            let refs = Refs::default();
            refs.reference_chain(&root, view)?;
            anyhow::Ok(Arc::clone(refs.chunk_dirs().get(view).unwrap()))
        };
        let (pulled, local) = (view(1, &root.join("registry/chunks")), view(2, &alias));
        let chunks = Dir::open(&tier.join("chunks")).unwrap();
        assert!(read(&pulled).unwrap().same(&chunks).unwrap());
        std::fs::rename(tier.join("chunks"), tmp.join("moved")).unwrap();
        std::os::unix::fs::symlink(tmp.join("moved"), tier.join("chunks")).unwrap();
        let err = read(&pulled).unwrap_err();
        assert!(format!("{err:#}").contains("symbolic link"), "{err:#}");
        let store = Dir::open(&store).unwrap();
        assert!(read(&local).unwrap().same(&store).unwrap());

        // Nor is the cache's own store needed to read one, or a cache.
        std::fs::rename(&tier, tmp.join("unmounted")).unwrap();
        assert!(read(&local).unwrap().same(&store).unwrap());
        assert!(read(&pulled).is_err());
        let outside = tmp.join(PULLED_DISK);
        std::fs::rename(&local, &outside).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        assert!(read(&outside).unwrap().same(&store).unwrap());
    }

    /// Unreadable media, ISOs and stray dotted files cannot back other entries or block
    /// their removal.
    #[test]
    fn what_nothing_stands_on_does_not_stop_a_sweep() {
        let tmp = crate::testtmp::Scratch::dir("wincache-unlisted-media");
        let root = tmp.join("root");
        let (install, step) = install_and_step(&root);
        let media = root.join("winiso/media");
        std::os::unix::fs::symlink(&media, &media).unwrap();
        let stray = root.join("layers/stray.link");
        std::os::unix::fs::symlink(tmp.join("nowhere"), &stray).unwrap();
        std::fs::create_dir(root.join("layers/lost+found")).unwrap();
        // A dangling ISO link leaves other ISOs eligible for removal.
        let iso = root.join("winiso/iso").join(key(4));
        std::fs::create_dir_all(&iso).unwrap();
        drop(reference(&iso).unwrap());
        age(&iso);
        std::os::unix::fs::symlink(tmp.join("nowhere"), iso.with_file_name(key(5))).unwrap();
        gc(&root, IDLE);
        assert!(!install.exists() && !step.exists() && !iso.exists());
        assert!(!sidecars(&root.join("layers/lost+found")).0.exists());
    }

    /// Each scope is swept independently of the unscoped cache and other scopes.
    #[test]
    fn a_scope_is_swept_when_the_unscoped_cache_cannot_be() {
        let tmp = crate::testtmp::Scratch::dir("wincache-unlisted-root");
        let root = tmp.join("root");
        let (install, _) = install_and_step(&root);
        let (scoped, _) = install_and_step(&crate::bundle::build::scope_root(&root, "s"));
        let unseen = crate::bundle::build::scope_root(&root, "unseen");
        std::os::unix::fs::symlink(&unseen, &unseen).unwrap();
        let layers = root.join("layers");
        with_link(&layers, &layers, || gc_all(&root, IDLE));
        assert!(install.exists() && !scoped.exists());
    }

    /// Referencing a chain fails if a cache directory cannot be inspected.
    #[test]
    fn a_kind_that_cannot_be_looked_at_fails_a_reference() {
        let tmp = crate::testtmp::Scratch::dir("wincache-unseen-reference");
        let root = tmp.join("root");
        let (install, _) = install_and_step(&root);
        let layers = root.join("layers");
        for to in [layers.clone(), tmp.join("nowhere")] {
            with_link(&layers, &to, || {
                let refs = Refs::default();
                let e = refs
                    .reference_chain(&root, &install.join(BUILT_DISK))
                    .unwrap_err();
                assert!(!crate::cachelock::is_not_found(&e), "{e:#}");
                assert!(format!("{e:#}").contains("layers"), "{e:#}");
            });
        }
    }

    /// An idle layer that cannot be removed keeps the idle install it stands on.
    #[test]
    fn a_layer_that_cannot_be_removed_keeps_its_install() {
        let tmp = crate::testtmp::Scratch::dir("wincache-unremovable");
        let root = tmp.join("root");
        let (install, step) = install_and_step(&root);
        // Block the sweep's rename with a file at the destination.
        let taken = step.with_file_name(format!("{}{DOOMED}", key(2)));
        std::fs::write(&taken, b"").unwrap();
        gc(&root, IDLE);
        assert!(step.exists() && install.join(BUILT_DISK).exists());
        std::fs::remove_file(&taken).unwrap();
        gc(&root, IDLE);
        assert!(!step.exists() && !install.exists());
    }

    /// The next sweep finishes interrupted removals once the key is free. Leftovers
    /// never protect a new entry under the same key. Live build scratch survives.
    #[test]
    fn an_interrupted_removal_is_finished() {
        let tmp = crate::testtmp::Scratch::dir("wincache-doomed");
        let root = tmp.join("root");
        let (install, step) = install_and_step(&root);
        let doomed = |n| root.join("layers").join(format!("{}{DOOMED}", key(n)));
        for n in [2, 3, 4] {
            std::fs::create_dir_all(doomed(n)).unwrap();
            std::fs::write(doomed(n).join(BUILT_DISK), b"").unwrap();
        }
        // Key 3 still has both sidecars. Key 5 has only the lock.
        let left = |n| sidecars(&root.join("layers").join(key(n)));
        for path in [left(3).0, left(3).1, left(5).0] {
            std::fs::write(path, b"").unwrap();
        }
        let scratch = Scratch::beside(&step).unwrap();
        let held = reference(&root.join("layers").join(key(4))).unwrap();
        gc(&root, IDLE);
        assert!(!step.exists() && !install.exists());
        assert!(!doomed(2).exists() && !doomed(3).exists());
        assert!(!left(5).0.exists());
        assert!(doomed(4).exists() && scratch.path().exists());
        drop(held);
        gc(&root, IDLE);
        assert!(!doomed(4).exists() && scratch.path().exists());
        assert!(!left(3).0.exists() && !left(3).1.exists());
    }

    #[test]
    fn a_warning_is_given_once() {
        assert!(first_time("a_warning_is_given_once: one"));
        assert!(!first_time("a_warning_is_given_once: one"));
        assert!(first_time("a_warning_is_given_once: another"));
    }

    /// An entry whose lock cannot be opened is kept, with a warning that says why; one held is no
    /// news.
    #[test]
    fn an_entry_that_cannot_be_locked_is_told_of() {
        let tmp = crate::testtmp::Scratch::dir("wincache-unlockable");
        let root = tmp.join("root");
        let (install, step) = install_and_step(&root);
        let (layers, name) = opened(&step);
        let told = |held: &str| !first_time(&format!("{} not swept: {held}", step.display()));
        let held = reference(&step).unwrap();
        gc(&root, IDLE);
        drop(held);
        age(&step);
        let lock = sidecars(&step).0;
        std::fs::remove_file(&lock).unwrap();
        std::fs::create_dir(&lock).unwrap();
        let why = crate::cachelock::try_exclusive_in(&layers, &super::sidecars(name).0);
        let why = format!("{:#}", why.err().unwrap());
        gc(&root, IDLE);
        assert!(step.exists() && install.exists());
        assert!(told(&why));
        std::fs::remove_dir(&lock).unwrap();
        gc(&root, IDLE);
        assert!(!step.exists() && !install.exists());
    }

    /// Remove layers top down regardless of listing order so a layer that survives
    /// keeps the layers below it.
    #[test]
    fn a_layer_that_cannot_be_removed_keeps_the_layer_under_it() {
        let tmp = crate::testtmp::Scratch::dir("wincache-unremovable-top");
        let root = tmp.join("root");
        let (_, base) = install_and_step(&root);
        // Exercise removal order across a long chain of layers.
        let mut tops = Vec::new();
        let mut under = base;
        for n in 10..26 {
            let top = root.join("layers").join(key(n));
            std::fs::create_dir_all(&top).unwrap();
            crate::qcow2::create_overlay(&top.join(BUILT_DISK), &under.join(BUILT_DISK)).unwrap();
            drop(reference(&top).unwrap());
            age(&top);
            tops.push(top.clone());
            under = top;
        }
        let taken = root.join("layers").join(format!("{}{DOOMED}", key(25)));
        std::fs::write(&taken, b"").unwrap();
        gc(&root, IDLE);
        assert!(tops.iter().all(|top| top.exists()));
        std::fs::remove_file(&taken).unwrap();
        gc(&root, IDLE);
        assert!(!tops.iter().any(|top| top.exists()));
    }

    /// Clear sidecars if another sweep removed the entry after listing, unless a rebuild
    /// holds a reference.
    #[test]
    fn an_entry_taken_since_it_was_listed_leaves_no_sidecar() {
        let tmp = crate::testtmp::Scratch::dir("wincache-taken");
        let dir = tmp.join("layers").join(key(1));
        let (lock, used) = sidecars(&dir);
        let made = reference(&dir).unwrap();
        let (kind, name) = opened(&dir);
        let exclusive =
            || crate::cachelock::try_exclusive_in(&kind, &super::sidecars(name).0).unwrap();
        let held = exclusive();
        assert!(!clear_taken(&kind, name, held.as_ref()));
        assert!(lock.exists() && used.exists());
        drop(made);
        let held = exclusive();
        assert!(clear_taken(&kind, name, held.as_ref()));
        assert!(!lock.exists() && !used.exists());
    }

    /// A dangling symlink at any path component is a lookup error.
    #[test]
    fn a_link_that_leads_nowhere_is_not_nothing() {
        let tmp = crate::testtmp::Scratch::dir("wincache-look");
        let link = tmp.join("link");
        std::os::unix::fs::symlink(tmp.join("nowhere"), &link).unwrap();
        assert!(look(&tmp.join("a/b/c")).unwrap().is_none());
        assert!(look(&link).is_err() && look(&link.join("a/b")).is_err());
        std::fs::create_dir(tmp.join("nowhere")).unwrap();
        assert!(look(&link).unwrap().is_some());
        assert!(look(&link.join("a/b")).unwrap().is_none());
    }

    /// Keep all chunks if a layer, a base directory or a view may be hidden.
    #[test]
    fn chunks_stay_while_a_view_may_be_hidden() {
        let tmp = crate::testtmp::Scratch::dir("wincache-hidden-view");
        let root = tmp.join("root");
        let (_, step) = install_and_step(&root);
        let chunks = root.join("registry/chunks");
        std::fs::create_dir_all(&chunks).unwrap();
        let chunk = chunks.join(key(1));
        std::fs::write(&chunk, b"chunk").unwrap();
        set_old(&chunk);
        let sweep = || sweep_chunks(&root, IDLE, std::time::SystemTime::now());
        let nowhere = tmp.join("nowhere");
        for hidden in [&root.join("layers"), &step, &root.join("winiso")] {
            with_link(hidden, &nowhere, || assert_eq!(sweep(), 0));
        }
        let view = step.join(PULLED_DISK);
        std::os::unix::fs::symlink(&nowhere, &view).unwrap();
        assert_eq!(sweep(), 0);
        std::fs::remove_file(&view).unwrap();
        assert!(chunk.exists());
        assert_eq!(sweep(), 1);
        assert!(!chunk.exists());
    }

    /// The chunk store is swept only while no pull holds it, and then only of chunks idle and
    /// read by no view.
    #[test]
    fn a_busy_chunk_store_is_not_swept() {
        let root = std::env::temp_dir().join(format!("vk-wincache-busy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let chunks = root.join("registry/chunks");
        std::fs::create_dir_all(&chunks).unwrap();
        let (old, new) = (chunks.join(key(1)), chunks.join(key(2)));
        for c in [&old, &new] {
            std::fs::write(c, b"chunk").unwrap();
        }
        set_old(&old);
        let idle = std::time::Duration::from_secs(60);
        let pull = hold_chunks(&root).unwrap();
        assert_eq!(sweep_chunks(&root, idle, std::time::SystemTime::now()), 0);
        assert!(old.exists());
        drop(pull);
        sweep_chunks(&root, idle, std::time::SystemTime::now());
        assert!(!old.exists());
        assert!(new.exists(), "a chunk written lately stays");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A layer directory that cannot be listed, or an entry in it that cannot be looked at,
    /// may hide a view: no chunk is swept, the sharded one that view reads included.
    #[test]
    fn a_view_listing_that_fails_sweeps_no_chunk() {
        let root =
            std::env::temp_dir().join(format!("vk-wincache-unlisted-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let chunks = root.join("registry/chunks");
        let [zstd, _, _] = crate::registry::chunk_cache_dirs(&chunks);
        let (idle, now) = (
            std::time::Duration::from_secs(60),
            std::time::SystemTime::now(),
        );
        let (read, unread) = (zstd.join("0e").join(key(14)), zstd.join("0f").join(key(15)));
        for c in [&read, &unread] {
            std::fs::create_dir_all(c.parent().unwrap()).unwrap();
            std::fs::write(c, b"chunk").unwrap();
            let f = std::fs::File::options().write(true).open(c).unwrap();
            f.set_modified(now - idle * 60).unwrap();
        }
        let layers = root.join(LAYERS);
        let pulled = layers.join(key(4));
        std::fs::create_dir_all(&pulled).unwrap();
        crate::registry::write_vk_ro_img(
            &pulled.join(PULLED_DISK),
            4096,
            crate::registry::VK_RO_IMG_LAYOUT_STORE_ROOT,
            &chunks,
            &[crate::registry::LazyChunk {
                offset: 0,
                length: 4096,
                codec: crate::registry::VK_RO_IMG_CODEC_ZSTD,
                digest: [0x0e; 32],
            }],
        )
        .unwrap();
        let sweep = || sweep_chunks(&root, idle, now);

        // The layers' directory a link to itself: listing it fails.
        let hidden = layers.with_extension("hidden");
        std::fs::rename(&layers, &hidden).unwrap();
        std::os::unix::fs::symlink(&layers, &layers).unwrap();
        assert_eq!(sweep(), 0);
        assert!(read.exists() && unread.exists(), "no chunk goes");
        std::fs::remove_file(&layers).unwrap();
        std::fs::rename(&hidden, &layers).unwrap();

        // An entry beside the view that cannot be looked at.
        let looped = layers.join(key(5));
        std::os::unix::fs::symlink(&looped, &looped).unwrap();
        assert_eq!(sweep(), 0);
        assert!(read.exists() && unread.exists(), "no chunk goes");
        std::fs::remove_file(&looped).unwrap();

        // Listed in full, the view keeps its chunk and the unread one goes.
        assert_eq!(sweep(), 1);
        assert!(read.exists() && !unread.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A Windows cache at `root` holding two idle chunks: key 14's, which a published view
    /// reads, and key 15's, which none does. Their paths.
    fn read_and_unread(root: &Path) -> [PathBuf; 2] {
        let chunks = root.join("registry/chunks");
        let [zstd, ..] = crate::registry::chunk_cache_dirs(&chunks);
        let paths = [("0e", 14), ("0f", 15)].map(|(shard, n)| zstd.join(shard).join(key(n)));
        for c in &paths {
            std::fs::create_dir_all(c.parent().unwrap()).unwrap();
            std::fs::write(c, b"chunk").unwrap();
            set_old(c);
        }
        let pulled = root.join("layers").join(key(4));
        std::fs::create_dir_all(&pulled).unwrap();
        crate::registry::write_vk_ro_img(
            &pulled.join(PULLED_DISK),
            4096,
            crate::registry::VK_RO_IMG_LAYOUT_STORE_ROOT,
            &chunks,
            &[crate::registry::LazyChunk {
                offset: 0,
                length: 4096,
                codec: crate::registry::VK_RO_IMG_CODEC_ZSTD,
                digest: [0x0e; 32],
            }],
        )
        .unwrap();
        paths
    }

    /// A cache replaced once its sweep has opened it: the lock, the views and the chunks are
    /// those of the directory opened, and nothing goes from the one at the path, whose chunks
    /// no view reads.
    #[test]
    fn a_sweep_stays_in_the_cache_it_opened() {
        let tmp = crate::testtmp::Scratch::dir("wincache-displaced");
        let (root, held, decoy) = (tmp.join("root"), tmp.join("held"), tmp.join("decoy"));
        read_and_unread(&root);
        let there = read_and_unread(&decoy).map(|p| root.join(p.strip_prefix(&decoy).unwrap()));
        std::fs::remove_dir_all(decoy.join("layers")).unwrap();
        let hooks = vk_fs::Hooks::new();
        let (from, to) = (root.clone(), held.clone());
        hooks.once(vk_fs::dir::hook::COMPONENT, move || {
            std::fs::rename(&from, &to)?;
            std::fs::rename(&decoy, &from)
        });
        let pin = Dir::open(&root).unwrap().with_hooks(hooks);
        let mut removed = 0;
        let (idle, now) = (
            std::time::Duration::from_secs(60),
            std::time::SystemTime::now(),
        );
        let id = store_id(&pin).unwrap().unwrap();
        sweep_chunks_in(&pin, id, &[None], idle, now, &mut removed).unwrap();
        assert_eq!(removed, 1);
        let [read, unread] = there
            .clone()
            .map(|p| held.join(p.strip_prefix(&root).unwrap()));
        assert!(read.exists() && !unread.exists());
        assert!(held.join("registry/chunks.inuse").exists());
        assert!(there.iter().all(|c| c.exists()));
        assert!(!root.join("registry/chunks.inuse").exists());
    }

    /// A chunk store that links from several caches lead to is swept by what the layers of all of
    /// them read, and not at all while one of them, or a scope that may be one, cannot be read.
    #[test]
    fn a_shared_chunk_store_keeps_what_any_cache_reads() {
        let tmp = crate::testtmp::Scratch::dir("wincache-shared-store");
        let root = tmp.join("root");
        // Its own view reads chunk 14; another scope's reads 15, which this one does not.
        let one = crate::bundle::build::scope_root(&root, "one");
        let [read, theirs] = read_and_unread(&one);
        let unread = theirs.with_file_name(format!("0f{}", &key(16)[2..]));
        std::fs::write(&unread, b"chunk").unwrap();
        set_old(&unread);
        let two = crate::bundle::build::scope_root(&root, "two");
        let pulled = two.join("winiso/settled").join(key(5));
        std::fs::create_dir_all(&pulled).unwrap();
        for (cache, link) in [(&one, &root), (&one, &two)] {
            std::os::unix::fs::symlink(cache.join("registry"), link.join("registry")).unwrap();
        }
        crate::registry::write_vk_ro_img(
            &pulled.join(PULLED_DISK),
            4096,
            crate::registry::VK_RO_IMG_LAYOUT_STORE_ROOT,
            &two.join("registry/chunks"),
            &[crate::registry::LazyChunk {
                offset: 0,
                length: 4096,
                codec: crate::registry::VK_RO_IMG_CODEC_ZSTD,
                digest: [0x0f; 32],
            }],
        )
        .unwrap();
        let nowhere = tmp.join("nowhere");
        for hidden in [&two, &pulled, &two.join("winiso"), &root.join("scopes")] {
            with_link(hidden, &nowhere, || gc_all(&root, IDLE));
            assert!(read.exists() && theirs.exists() && unread.exists());
        }
        gc_all(&root, IDLE);
        assert!(read.exists() && theirs.exists() && !unread.exists());
        // Nor when the sweep has yet to see one of them: its links may be as recent.
        set_old(&theirs);
        let now = std::time::SystemTime::now();
        let opened = Dir::open(&root).unwrap();
        let id = store_id(&opened).unwrap().unwrap();
        let sweep = |caches: &[Option<&str>]| {
            let caches: Vec<_> = caches.iter().map(|c| c.map(str::to_string)).collect();
            super::sweep_chunks(&opened, id, &caches, IDLE, now)
        };
        assert_eq!(sweep(&[None, Some("one")]), 0);
        assert!(theirs.exists());
        // Its reader gone, a chunk goes.
        std::fs::remove_dir_all(&pulled).unwrap();
        gc_all(&root, IDLE);
        assert!(read.exists() && !theirs.exists());
    }

    /// A symlink where a shard, or the directory of the codecs, goes is no chunk: a view may
    /// read through it, and the sweep leaves it and what it names.
    #[test]
    fn a_sweep_leaves_a_symlink_in_place_of_a_shard() {
        let tmp = crate::testtmp::Scratch::dir("wincache-linked-shard");
        let root = tmp.join("root");
        let [read, unread] = read_and_unread(&root);
        let (idle, now) = (
            std::time::Duration::from_secs(60),
            std::time::SystemTime::now(),
        );
        // As old as a chunk that goes, or the sweep would leave it for that alone.
        let swap = |dir: &Path, to: &Path| {
            std::fs::rename(dir, to).unwrap();
            std::os::unix::fs::symlink(to, dir).unwrap();
            let link = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()).unwrap();
            let epoch = [libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            }; 2];
            // SAFETY: a NUL-terminated path and an array of two times, alive for the call.
            let set = unsafe {
                libc::utimensat(
                    libc::AT_FDCWD,
                    link.as_ptr(),
                    epoch.as_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            assert_eq!(set, 0);
        };
        let shard = read.parent().unwrap();
        swap(shard, &tmp.join("shard"));
        assert_eq!(sweep_chunks(&root, idle, now), 1);
        assert!(shard.is_symlink() && read.exists() && !unread.exists());
        let blobs = root.join("registry/chunks/blobs");
        swap(&blobs, &tmp.join("blobs"));
        assert_eq!(sweep_chunks(&root, idle, now), 0);
        assert!(blobs.is_symlink() && read.exists());
    }

    /// A store held for a pull is held where it was opened, and dated there on release, the
    /// cache at its path another one by then; a pull that ends so fails, its view naming the
    /// store by path.
    #[test]
    fn a_held_store_stays_the_one_opened() {
        let tmp = crate::testtmp::Scratch::dir("wincache-held");
        let (root, held) = (tmp.join("root"), tmp.join("held"));
        let [_, unread] = read_and_unread(&root);
        let pull = hold_chunks(&root).unwrap();
        let from = pull.cache.dir().unwrap();
        pull.still_there(&from).unwrap();
        // The chunks replaced alone.
        let chunks = root.join("registry/chunks");
        std::fs::rename(&chunks, tmp.join("chunks")).unwrap();
        std::fs::create_dir(&chunks).unwrap();
        assert!(pull.still_there(&from).is_err());
        std::fs::remove_dir(&chunks).unwrap();
        std::fs::rename(tmp.join("chunks"), &chunks).unwrap();
        pull.still_there(&from).unwrap();
        std::fs::rename(&root, &held).unwrap();
        let err = pull.still_there(&from).unwrap_err();
        assert!(
            format!("{err:#}").contains("replaced or removed"),
            "{err:#}"
        );
        read_and_unread(&root);
        assert!(pull.still_there(&from).is_err());
        let (idle, now) = (
            std::time::Duration::from_secs(60),
            std::time::SystemTime::now(),
        );
        assert_eq!(sweep_chunks(&held, idle, now), 0, "held under its new path");
        assert_eq!(sweep_chunks(&root, idle, now), 1, "nobody holds the other");
        assert!(!unread.exists());
        std::fs::remove_file(held.join("registry/chunks.used")).unwrap();
        drop(pull);
        assert!(held.join("registry/chunks.used").exists());
        assert!(!root.join("registry/chunks.used").exists());
        assert_eq!(sweep_chunks(&held, idle, now), 1);
    }

    /// A cache replaced during a pull: its entry is staged below the root opened and never
    /// published, nothing is made or removed below the one at the path, and what the pull
    /// staged goes with it. The entries of a kind go to the directory a symlink there leads to,
    /// and nowhere when it leads nowhere.
    #[test]
    fn a_pull_stays_in_the_cache_it_opened() {
        let tmp = crate::testtmp::Scratch::dir("wincache-pull");
        let (root, away) = (tmp.join("root"), tmp.join("away"));
        std::fs::create_dir_all(&root).unwrap();
        let held = hold_chunks(&root).unwrap();
        let first = held.scratch(LAYERS, &key(1)).unwrap();
        std::fs::rename(&root, &away).unwrap();
        // Another cache there, with a directory of the name the pull uses.
        let decoy = first.path().join("theirs");
        std::fs::create_dir_all(&decoy).unwrap();
        write_new(first.dir(), "complete", 0o666, b"").unwrap();
        let from = held.cache.dir().unwrap();
        let err = held.publish(&first, from, &Refs::default()).unwrap_err();
        assert!(
            format!("{err:#}").contains("replaced or removed"),
            "{err:#}"
        );
        let there = away.join(LAYERS).join(first.at.name());
        assert!(there.join("complete").exists());
        first.remove();
        assert!(!there.exists() && decoy.exists());
        // And one started since.
        let second = held.scratch(SETTLED, &key(1)).unwrap();
        assert!(away.join(SETTLED).join(second.at.name()).exists());
        assert!(!root.join("winiso").exists());

        std::fs::remove_dir_all(away.join(LAYERS)).unwrap();
        std::os::unix::fs::symlink(root.join(LAYERS), away.join(LAYERS)).unwrap();
        let third = held.scratch(LAYERS, &key(1)).unwrap();
        assert!(root.join(LAYERS).join(third.at.name()).exists());
        std::fs::remove_dir_all(root.join(LAYERS)).unwrap();
        let err = held.scratch(LAYERS, &key(1)).err().unwrap();
        assert!(format!("{err:#}").contains("leads nowhere"), "{err:#}");
        assert!(!root.join(LAYERS).exists());
    }

    /// The layers' directory replaced under a build: its reference is not taken for one on what
    /// is there now, and neither what it makes nor what it pulls is published, in either.
    #[test]
    fn an_entry_is_published_where_it_is_referenced() {
        let tmp = crate::testtmp::Scratch::dir("wincache-moved-reference");
        let root = tmp.join("root");
        let layers = root.join(LAYERS);
        let entry = layers.join(key(1));
        let refs = Refs::default();
        assert!(refs.scratch(&entry).is_err(), "not referenced yet");
        refs.reference(&entry).unwrap();
        refs.reference(&entry).unwrap();
        let made = refs.scratch(&entry).unwrap();
        let away = tmp.join("away");
        std::fs::rename(&layers, &away).unwrap();
        std::fs::create_dir(&layers).unwrap();
        let replaced = |e: anyhow::Error| {
            assert!(format!("{e:#}").contains("replaced or removed"), "{e:#}");
        };
        replaced(made.publish().unwrap_err());
        replaced(refs.reference(&entry).unwrap_err());
        // Pulled into the directory there now, which the reference is not in.
        let held = hold_chunks(&root).unwrap();
        let pulled = held.scratch(LAYERS, &key(1)).unwrap();
        let from = held.cache.dir().unwrap();
        replaced(held.publish(&pulled, Arc::clone(&from), &refs).unwrap_err());
        assert!(!entry.exists() && !away.join(key(1)).exists());
        // Made again by a build that references it there.
        let refs = Refs::default();
        refs.reference(&entry).unwrap();
        held.publish(&pulled, from, &refs).unwrap();
        assert!(entry.exists());
    }

    /// Of two pulls of one entry, the one published first is what is there: the other reads
    /// what that one's view names, not the directory it pulled its own chunks into.
    #[test]
    fn a_pull_published_second_reads_the_first_s_chunks() {
        let tmp = crate::testtmp::Scratch::dir("wincache-second");
        let root = tmp.join("root");
        let theirs = tmp.join("theirs");
        std::fs::create_dir_all(&theirs).unwrap();
        let held = hold_chunks(&root).unwrap();
        let ours = held.cache.dir().unwrap();
        let entry = root.join(LAYERS).join(key(1));
        let view = |scratch: &Scratch, cache: &Path| {
            let layout = crate::registry::VK_RO_IMG_LAYOUT_STORE_ROOT;
            let at = scratch.path().join(PULLED_DISK);
            crate::registry::write_vk_ro_img(&at, 1 << 20, layout, cache, &[]).unwrap();
        };
        let mine = held.scratch(LAYERS, &key(1)).unwrap();
        view(&mine, ours.shown());
        let first = Scratch::beside(&entry).unwrap();
        view(&first, &theirs);
        assert!(first.publish().unwrap());
        let refs = Refs::default();
        held.publish(&mine, Arc::clone(&ours), &refs).unwrap();
        refs.reference_chain(&root, &layer_disk(&entry).unwrap())
            .unwrap();
        let dirs = refs.chunk_dirs();
        let read = dirs.get(&entry.join(PULLED_DISK)).unwrap();
        assert!(read.same(&Dir::open(&theirs).unwrap()).unwrap());
        // Alone, it reads its own.
        let other = held.scratch(LAYERS, &key(2)).unwrap();
        view(&other, &theirs);
        held.publish(&other, Arc::clone(&ours), &refs).unwrap();
        let read = refs.chunk_dirs();
        let read = read.get(&root.join(LAYERS).join(key(2)).join(PULLED_DISK));
        assert!(read.unwrap().same(&ours).unwrap());
    }

    /// An attempt's directory replaced while a step runs: what vk writes and removes when it is
    /// done stays in the one made, and the one at its path, a link to another's, is untouched.
    #[test]
    fn an_attempt_is_finished_in_the_directory_made() {
        let tmp = crate::testtmp::Scratch::dir("wincache-scratch-replaced");
        let scratch = Scratch::beside(&tmp.join("layers").join(key(1))).unwrap();
        let run = scratch.make_dir("run").unwrap();
        std::fs::write(run.join("console.log"), b"").unwrap();
        let (away, theirs) = (tmp.join("away"), tmp.join("theirs"));
        std::fs::create_dir_all(theirs.join("run/kept")).unwrap();
        std::fs::rename(scratch.path(), &away).unwrap();
        std::os::unix::fs::symlink(&theirs, scratch.path()).unwrap();
        scratch.remove_dir("run").unwrap();
        write_new(scratch.dir(), "complete", 0o666, b"").unwrap();
        assert!(!away.join("run").exists() && away.join("complete").exists());
        assert!(theirs.join("run/kept").exists() && !theirs.join("complete").exists());
        // Nor is a link below it followed.
        std::os::unix::fs::symlink(&theirs, away.join("run")).unwrap();
        assert!(scratch.remove_dir("run").is_err() && scratch.make_dir("run").is_err());
        assert!(theirs.join("run/kept").exists());
        assert!(scratch.publish().is_err());
    }

    /// A record of a published entry is replaced whole, through no link in place of it.
    #[test]
    fn a_record_is_replaced_whole() {
        let tmp = crate::testtmp::Scratch::dir("wincache-record");
        let entry = tmp.join("entry");
        std::fs::create_dir(&entry).unwrap();
        let theirs = tmp.join("theirs");
        std::fs::write(&theirs, b"theirs").unwrap();
        // Links where the record goes, and under the first name tried for its file.
        for link in [DIGEST, "taken"] {
            std::os::unix::fs::symlink(&theirs, entry.join(link)).unwrap();
        }
        let opened = Dir::open(&entry).unwrap();
        for bytes in ["one", "two"] {
            let mut names = ["taken", "free"].map(OsString::from).into_iter();
            replace_from(&opened, DIGEST, bytes.as_bytes(), || names.next().unwrap()).unwrap();
            assert_eq!(std::fs::read_to_string(entry.join(DIGEST)).unwrap(), bytes);
            assert!(entry.join("taken").is_symlink() && !entry.join("free").exists());
        }
        assert_eq!(std::fs::read(&theirs).unwrap(), b"theirs");
    }

    /// Two attempts at one entry in one process never share a directory, nor is one made
    /// elsewhere under the same pid taken over; the first published stays, and the second goes
    /// alone. An attempt under way is not cleared as a dead one's, whatever its pid.
    #[test]
    fn attempts_at_one_entry_are_apart() {
        let tmp = crate::testtmp::Scratch::dir("wincache-attempts");
        let entry = tmp.join("layers").join(key(1));
        let first = Scratch::beside(&entry).unwrap();
        // The first two names of the second attempt taken: by the first, and by an attempt made
        // elsewhere under this pid.
        let theirs = entry.with_file_name("theirs.tmp-1");
        std::fs::create_dir(&theirs).unwrap();
        std::fs::write(theirs.join("theirs"), b"").unwrap();
        let mut names = [
            first.at.name(),
            "theirs.tmp-1".as_ref(),
            "free.tmp-1".as_ref(),
        ]
        .map(OsStr::to_os_string)
        .into_iter();
        let (kind, name) = opened(&entry);
        let second = Scratch::make_named(kind, name.as_ref(), |_| names.next().unwrap()).unwrap();
        assert_eq!(second.at.name(), "free.tmp-1");
        for (scratch, content) in [(&first, "first"), (&second, "second")] {
            write_new(scratch.dir(), "f", 0o666, content.as_bytes()).unwrap();
        }
        assert!(first.publish().unwrap());
        assert!(!second.publish().unwrap());
        assert!(!first.path().exists() && !second.path().exists());
        assert_eq!(std::fs::read_to_string(entry.join("f")).unwrap(), "first");
        assert!(theirs.join("theirs").exists());

        // As a process with another pid namespace's view would find it.
        let third = Scratch::beside(&entry).unwrap();
        let foreign = entry.with_file_name(format!("{}.tmp-{}.0", key(1), i32::MAX));
        std::fs::rename(third.path(), &foreign).unwrap();
        let clear = || {
            let now = std::time::SystemTime::now();
            let layers = tmp.join("layers");
            clear_dead_scratch(&layers, Some(&key(1)), std::time::Duration::ZERO, now)
        };
        // Where the filesystem has no such lock, only its pid tells.
        let locks = third._claim.is_some();
        assert_eq!(clear(), usize::from(!locks));
        assert_eq!(foreign.exists(), locks);
        drop(third);
        assert_eq!(clear(), usize::from(locks));
        assert!(!foreign.exists());

        // An earlier release's, whose process is not seen: what it holds is its entry.
        let old = entry.with_file_name(format!("{}.tmp-{}", key(1), i32::MAX));
        std::fs::create_dir(&old).unwrap();
        let held = reference(&entry).unwrap();
        assert_eq!(clear(), 0);
        drop(held);
        assert_eq!(clear(), 1);
        assert!(!old.exists());
    }

    /// A sweep of 0.141.1 looks for `<key>.tmp-<pid>`, and takes a name with no dot for a key.
    #[test]
    fn an_earlier_release_passes_over_an_attempt() {
        for claimed in [true, false] {
            let name = scratch_name(key(1).as_ref(), claimed);
            let name = name.to_str().unwrap();
            let (_, pid) = name.rsplit_once(".tmp-").unwrap();
            assert!(pid.parse::<i32>().is_err(), "{name}");
            assert!(name.contains('.'), "{name}");
            let read = unpublished(name.as_ref()).unwrap();
            assert_eq!(read.key, key(1));
            assert_eq!((read.pid, read.claimed), (std::process::id(), claimed));
        }
    }

    /// An attempt is made unclaimed where the filesystem has no such lock, and fails where it
    /// cannot be claimed otherwise; a sweep then leaves one alone, whatever its pid.
    #[test]
    fn a_claim_that_fails_is_not_one_the_filesystem_lacks() {
        let tmp = crate::testtmp::Scratch::dir("wincache-claim");
        let layers = tmp.join("layers");
        std::fs::create_dir(&layers).unwrap();
        let hooks = vk_fs::Hooks::new();
        let kind = Arc::new(Dir::open(&layers).unwrap().with_hooks(hooks.clone()));
        let make = || Scratch::make(Arc::clone(&kind), key(1).as_ref());
        let fails = |errno| {
            hooks.clear(CLAIMING);
            hooks.on(CLAIMING, move || {
                Err(std::io::Error::from_raw_os_error(errno))
            });
        };
        let there = || std::fs::read_dir(&layers).unwrap().count();
        fails(libc::EIO);
        let err = make().err().unwrap();
        assert!(format!("{err:#}").contains("claiming"), "{err:#}");
        assert_eq!(there(), 0);
        let foreign = layers.join(format!("{}.tmp-{}.0", key(1), i32::MAX));
        std::fs::create_dir(&foreign).unwrap();
        let clear = || {
            let now = std::time::SystemTime::now();
            clear_dead_scratch_in(&kind, None, std::time::Duration::ZERO, now)
        };
        assert_eq!(clear(), 0);
        fails(libc::EOPNOTSUPP);
        let made = make().unwrap();
        assert!(made._claim.is_none());
        assert_eq!(clear(), 1);
        assert!(!foreign.exists() && made.path().exists());
        // Nor is it taken by who can claim it, as its process lives.
        hooks.clear(CLAIMING);
        assert_eq!(clear(), 0);
        assert_eq!(there(), 1);
    }

    /// An attempt another build of its layer clears as a dead one's, before it is opened or
    /// before it is claimed, is made again.
    #[test]
    fn an_attempt_cleared_before_its_claim_is_made_again() {
        let tmp = crate::testtmp::Scratch::dir("wincache-unclaimed");
        let layers = tmp.join("layers");
        std::fs::create_dir(&layers).unwrap();
        let hooks = vk_fs::Hooks::new();
        let kind = Arc::new(Dir::open(&layers).unwrap().with_hooks(hooks.clone()));
        let make = || Scratch::make(Arc::clone(&kind), key(1).as_ref());
        hooks.once(vk_fs::dir::hook::COMPONENT, || {
            Err(std::io::ErrorKind::NotFound.into())
        });
        let first = make().unwrap();
        let from = layers.clone();
        hooks.once(CLAIMING, move || {
            let now = std::time::SystemTime::now();
            clear_dead_scratch(&from, Some(&key(1)), std::time::Duration::ZERO, now);
            // Where the filesystem has no such lock, it stays: its process lives.
            for left in std::fs::read_dir(&from)? {
                let left = left?.path();
                if std::fs::read_dir(&left)?.next().is_none() {
                    std::fs::remove_dir(left)?;
                }
            }
            Ok(())
        });
        write_new(first.dir(), "f", 0o666, b"").unwrap();
        let second = make().unwrap();
        assert!(first.path().join("f").exists() && second.path().exists());
        assert!(first.publish().unwrap() && !second.publish().unwrap());

        // With the directory of its kind gone, it fails.
        std::fs::remove_dir_all(&layers).unwrap();
        assert!(make().is_err());
    }

    /// What a killed pull leaves keeps no chunk, its view cut short or whole, and goes once idle
    /// though another process has its pid. An earlier release's, which claims nothing, is told by
    /// its pid.
    #[test]
    fn an_abandoned_pull_keeps_nothing() {
        let tmp = crate::testtmp::Scratch::dir("wincache-abandoned");
        let root = tmp.join("root");
        let [read, unread] = read_and_unread(&root);
        let layers = root.join(LAYERS);
        let pid = std::process::id();
        let (cut, whole) = (
            layers.join(format!("{}.tmp-{pid}.0", key(5))),
            layers.join(format!("{}.tmp-{pid}.1", key(5))),
        );
        let old = layers.join(format!("{}.tmp-{pid}", key(5)));
        let layout = crate::registry::VK_RO_IMG_LAYOUT_STORE_ROOT;
        let chunk = crate::registry::LazyChunk {
            offset: 0,
            length: 4096,
            codec: crate::registry::VK_RO_IMG_CODEC_ZSTD,
            digest: [0x0f; 32],
        };
        let chunks = root.join("registry/chunks");
        let view = whole.join(PULLED_DISK);
        crate::registry::write_vk_ro_img(&view, 4096, layout, &chunks, &[chunk]).unwrap();
        for dir in [&cut, &old] {
            std::fs::create_dir(dir).unwrap();
            std::fs::write(dir.join(PULLED_DISK), b"VKROIMG1").unwrap();
        }
        let now = std::time::SystemTime::now();
        let sweep = || sweep_chunks(&root, IDLE, now);
        assert_eq!(sweep(), 0, "an earlier release's may be published yet");
        std::fs::remove_file(old.join(PULLED_DISK)).unwrap();
        assert_eq!(sweep(), 1);
        assert!(read.exists() && !unread.exists());

        let hooks = vk_fs::Hooks::new();
        let kind = Arc::new(Dir::open(&layers).unwrap().with_hooks(hooks.clone()));
        let clear = || clear_dead_scratch_in(&kind, None, IDLE, now);
        assert_eq!(clear(), 0);
        for dir in [&cut, &whole, &old] {
            set_old(dir);
        }
        // Where the filesystem has no such lock, the pid tells of each.
        hooks.on(CLAIMING, || {
            Err(std::io::Error::from_raw_os_error(libc::EOPNOTSUPP))
        });
        assert_eq!(clear(), 0);
        hooks.clear(CLAIMING);
        let locks = claim(&Dir::open(&cut).unwrap()).unwrap().is_some();
        assert_eq!(clear(), if locks { 2 } else { 0 });
        assert!(cut.exists() != locks && whole.exists() != locks && old.exists());
    }

    /// A cache replaced while its entries are swept: nothing goes from the one at the path,
    /// nor from the one opened, whose chains were read through that path.
    #[test]
    fn an_entry_sweep_stays_in_the_cache_it_opened() {
        let tmp = crate::testtmp::Scratch::dir("wincache-displaced-entries");
        let (root, away, decoy) = (tmp.join("root"), tmp.join("away"), tmp.join("decoy"));
        let (install, step) = install_and_step(&root);
        install_and_step(&decoy);
        let hooks = vk_fs::Hooks::new();
        let (from, to) = (root.clone(), away.clone());
        hooks.once(vk_fs::dir::hook::PARENT, move || {
            std::fs::rename(&from, &to)?;
            std::fs::rename(&decoy, &from)
        });
        let pin = Dir::open(&root).unwrap().with_hooks(hooks);
        super::gc(&pin, std::time::Duration::from_secs(60), &|_| true);
        for entry in [&install, &step] {
            assert!(entry.join(BUILT_DISK).exists() && sidecars(entry).1.exists());
            let opened = away.join(entry.strip_prefix(&root).unwrap());
            assert!(opened.join(BUILT_DISK).exists());
        }
        // Nothing replaced, both go.
        gc(&root, std::time::Duration::from_secs(60));
        assert!(!install.exists() && !step.exists());
    }

    /// A backing chain that loops is an error, not a hang.
    #[test]
    fn a_looping_chain_is_an_error() {
        let root = std::env::temp_dir().join(format!("vk-wincache-loop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (install, step) = install_and_step(&root);
        // The install's disk swapped for one backed by the step over it.
        let looped = install.join("looped.qcow2");
        crate::qcow2::create_overlay(&looped, &step.join(BUILT_DISK)).unwrap();
        std::fs::rename(&looped, install.join(BUILT_DISK)).unwrap();
        let err = Refs::default()
            .reference_chain(&root, &step.join(BUILT_DISK))
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("backing chain loops"),
            "{err:#}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A build discards an install it could not use only once its own reference is gone, nobody
    /// else holds it and nothing published stands on it, taking its sidecars with it.
    #[test]
    fn a_discarded_entry_goes_unless_referenced_or_stood_on() {
        let tmp = crate::testtmp::Scratch::dir("wincache-discard");
        let root = tmp.join("root");
        let (install, step) = install_and_step(&root);
        let used = std::fs::File::open(&install).unwrap();
        let refs = Refs::default();
        refs.reference(&install).unwrap();
        let other = reference(&install).unwrap();
        refs.release(&install);
        assert!(!refs.holds(&install));
        let discard = || super::discard(&root, &install, &used);
        assert_eq!(discard().unwrap(), Discarded::Referenced);
        drop(other);
        assert_eq!(discard().unwrap(), Discarded::Under(step.clone()));
        // A layer that may stand on it: hidden, or of an unreadable disk.
        with_link(&step, &tmp.join("nowhere"), || assert!(discard().is_err()));
        let aside = step.join("aside");
        std::fs::rename(step.join(BUILT_DISK), &aside).unwrap();
        std::fs::write(step.join(BUILT_DISK), b"QFI\xfb, cut short").unwrap();
        assert!(discard().is_err());
        std::fs::rename(&aside, step.join(BUILT_DISK)).unwrap();
        assert!(install.join(BUILT_DISK).exists());
        // Another layer keeps nothing of it.
        std::fs::remove_dir_all(&step).unwrap();
        let apart = root.join("layers").join(key(3));
        std::fs::create_dir(&apart).unwrap();
        std::fs::write(apart.join(BUILT_DISK), [0; 512]).unwrap();
        assert_eq!(discard().unwrap(), Discarded::Gone);
        let (lock, used) = sidecars(&install);
        assert!(!install.exists() && !lock.exists() && !used.exists());
        assert!(apart.exists());
    }

    /// Another cache put where a build's was, in which nothing stands on the install, says
    /// nothing of the build's own.
    #[test]
    fn a_discarded_entry_is_looked_at_in_its_own_cache() {
        let tmp = crate::testtmp::Scratch::dir("wincache-discard-displaced");
        let root = tmp.join("root");
        let (install, _) = install_and_step(&root);
        let used = std::fs::File::open(&install).unwrap();
        let opened = Dir::open(&root).unwrap();
        let away = tmp.join("away");
        std::fs::rename(&root, &away).unwrap();
        std::fs::create_dir_all(&install).unwrap();
        std::fs::create_dir(root.join(LAYERS)).unwrap();
        let discard = || discard_in(&opened, "winiso/install", &key(1), &used);
        let err = discard().unwrap_err();
        assert!(format!("{err:#}").contains("replaced"), "{err:#}");
        let own = away.join(install.strip_prefix(&root).unwrap());
        assert!(own.join(BUILT_DISK).exists() && install.exists());
    }

    /// An install made since where a build's was is not the one it could not use.
    #[test]
    fn an_install_made_since_is_not_discarded() {
        let tmp = crate::testtmp::Scratch::dir("wincache-discard-other");
        let root = tmp.join("root");
        let (install, step) = install_and_step(&root);
        std::fs::remove_dir_all(&step).unwrap();
        let used = std::fs::File::open(&install).unwrap();
        std::fs::rename(&install, tmp.join("theirs")).unwrap();
        let (install, step) = install_and_step(&root);
        std::fs::remove_dir_all(&step).unwrap();
        assert_eq!(discard(&root, &install, &used).unwrap(), Discarded::Gone);
        assert!(install.join(BUILT_DISK).exists() && sidecars(&install).1.exists());
    }

    #[test]
    fn a_cache_entry_published_twice_keeps_the_first() {
        let root = std::env::temp_dir().join(format!("vk-winiso-pub-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("key");
        for content in ["first", "second"] {
            let tmp = Scratch::beside(&dir).unwrap();
            std::fs::write(tmp.path().join("f"), content).unwrap();
            tmp.publish().unwrap();
            assert!(!tmp.path().exists());
        }
        assert_eq!(std::fs::read_to_string(dir.join("f")).unwrap(), "first");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_windows_build_shares_only_through_a_registry_server() {
        let none = crate::config::Build::default();
        let on_disk = crate::config::Build {
            cache_registry: Some("/var/cache/vk".to_string()),
            ..Default::default()
        };
        assert!(windows_registry(None, false, &none).unwrap().is_none());
        assert!(
            windows_registry(Some("none"), false, &on_disk)
                .unwrap()
                .is_none()
        );
        // A store the config names is not shared, and not an error either.
        assert!(windows_registry(None, false, &on_disk).unwrap().is_none());
        let configured = crate::config::Build {
            cache_registry: Some("127.0.0.1:5000".to_string()),
            ..Default::default()
        };
        assert!(
            windows_registry(None, false, &configured)
                .unwrap()
                .is_some()
        );
        assert!(windows_registry(Some("/var/cache/vk"), false, &none).is_err());
        assert!(windows_registry(None, true, &none).is_err());
        assert!(windows_registry(Some("none"), true, &none).is_err());
        let server = windows_registry(Some("127.0.0.1:5000"), true, &none)
            .unwrap()
            .unwrap();
        assert!(server.local_root().is_none());
    }
}
