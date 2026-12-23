//! Windows layers in the build cache registry, so the hosts sharing one build an install and
//! each `RUN`/`COPY` once between them, as Linux build steps are shared.
//!
//! A layer is pushed as the build cache pushes a Linux step: chunked by content (FastCDC),
//! each chunk stored once registry-wide, under `build-cache:win-<key>`. A layer whose parent
//! came from or went to the registry is pushed as a diff: the parent's chunks are reused, and
//! only the ranges the step wrote are chunked again. A host missing a layer pulls it lazily: a
//! `.vk_ro_img` view over the chunks, fetched now and decompressed as Windows reads them, which
//! the next step's overlay builds on. A pulled layer stands alone; it needs none of the layers
//! under it, here or anywhere.
//!
//! Each entry's config records its install's Administrator password and Windows' licensing,
//! when read. Concurrent installs of the same key get different passwords, so each layer
//! records its own.
//!
//! While a host makes a layer it holds the registry's build lock on its key, so the others
//! wait for its push instead of installing Windows again, for up to [`LOCK_WAIT`].

use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use vk_fs::{Dir, Kind, LockFile, Named};

use crate::config::Registry;
use crate::registry::ChunkCache;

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
pub fn layer_disk(dir: &Path) -> PathBuf {
    let pulled = dir.join(PULLED_DISK);
    if pulled.exists() {
        pulled
    } else {
        dir.join(BUILT_DISK)
    }
}

/// The password the layer in `dir` recorded, if it recorded one.
pub fn password(dir: &Path) -> Result<Option<String>> {
    let path = dir.join(PASSWORD);
    match std::fs::read_to_string(&path) {
        Ok(p) => Ok(Some(p.trim().to_string()).filter(|p| !p.is_empty())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Record `password` in the unpublished layer directory `dir`, readable only by its owner.
pub fn write_password(dir: &Path, password: &str) -> Result<()> {
    let path = dir.join(PASSWORD);
    // A record left by an earlier attempt in this unpublished directory; absent is the norm.
    let _ = std::fs::remove_file(&path);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("writing {}", path.display()))?;
    std::io::Write::write_all(&mut file, password.as_bytes())?;
    Ok(())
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

/// Pull layer `key` — the manifest `digest` names when given, else what its tag names now —
/// into the unpublished layer directory `tmp`, the chunks into the chunk store `chunks` holds,
/// one for every Windows layer of its cache. Returns what the layer was pushed with, or `None`
/// when the registry does not have it.
pub fn pull(
    rg: &Registry,
    chunks: &HeldChunks,
    key: &str,
    digest: Option<&str>,
    tmp: &Path,
) -> Result<Option<serde_json::Value>> {
    let label = format!("Windows layer {}", &key[..12]);
    let reference = digest.map_or_else(|| tag(key), str::to_string);
    // The view outlives this process, so it takes no lease: over a local store, what keeps
    // its chunks is the layer's `win-` tag, which `vk gc` never drops, but which a store gc
    // that does not keep that prefix — `vk registry gc`, `vk-registry gc`, a hub-run gc —
    // drops past its retention like any other.
    let Some(crate::registry::LazyView { digest, .. }) = crate::registry::try_pull_ext4_lazy_into(
        rg,
        CACHE_REPO,
        &reference,
        &tmp.join(PULLED_DISK),
        &label,
        &chunks.cache,
    )?
    else {
        return Ok(None);
    };
    // By digest: the tag may have moved since.
    let meta = crate::registry::fetch_bundle(rg, CACHE_REPO, &digest)?
        .with_context(|| format!("{label}: {digest} vanished from the registry"))?
        .meta
        .unwrap_or_default();
    std::fs::write(tmp.join(DIGEST), &digest)
        .with_context(|| format!("writing {}", tmp.join(DIGEST).display()))?;
    if let Some(password) = meta["password"].as_str() {
        write_password(tmp, password)?;
    }
    // The view names the store by its path, for whoever opens it later.
    chunks.still_there()?;
    Ok(Some(meta))
}

/// Push the layer `key` whose disk is `disk`, a qcow2 overlay in the published layer directory,
/// with `meta`; `parent` is the directory of the layer under it, `None` for an install. Records
/// the manifest's digest in the layer's directory. A diff over the parent's chunks when the
/// parent is in the registry as this host has it, the whole chain otherwise.
pub fn push(
    rg: &Registry,
    key: &str,
    disk: &Path,
    parent: Option<&Path>,
    meta: serde_json::Value,
) -> Result<String> {
    let (dirty, holes, total_size) = {
        let mut q = crate::qcow2::Qcow2::open(disk)?;
        let (data, zero) = q.own_extents()?;
        (data, zero, q.virtual_size())
    };
    let parent_layers = match parent.and_then(|dir| std::fs::read_to_string(dir.join(DIGEST)).ok())
    {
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
        // The registry's only boot kind: the entry is a disk, as a Linux build step's is.
        crate::image::boot_kind_tag(crate::image::BootKind::GenericDisk),
        total_size,
        &dirty,
        &holes,
        &parent_layers,
        Some(meta),
    )?;
    let dir = disk.parent().context("a layer disk with no directory")?;
    let tmp = dir.join(format!("{DIGEST}.tmp-{}", std::process::id()));
    std::fs::write(&tmp, &digest).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, dir.join(DIGEST))
        .with_context(|| format!("renaming {} into place", tmp.display()))?;
    Ok(digest)
}

/// The directories of a Windows cache, from its root, that hold one entry each, by key: a layer,
/// an install's settled base, the install itself, an install's medium, a fetched ISO.
const ENTRY_KINDS: [&str; 5] = [
    "layers",
    "winiso/settled",
    "winiso/install",
    "winiso/media",
    "winiso/iso",
];

/// How many of [`ENTRY_KINDS`], the first ones, have a disk that can stand on another entry's.
const CHAINED: usize = 3;

/// The first [`CHAINED`] directories of [`ENTRY_KINDS`] of the Windows cache rooted at `root`.
fn chained_kinds(root: &Path) -> [PathBuf; 3] {
    let [layers, settled, install, ..] = entry_dirs(root);
    [layers, settled, install]
}

/// The directories of [`ENTRY_KINDS`] of the Windows cache rooted at `root`.
fn entry_dirs(root: &Path) -> [PathBuf; 5] {
    ENTRY_KINDS.map(|kind| root.join(kind))
}

/// The [`crate::cachelock`] sidecars of the cache entry `dir`, beside it.
fn sidecars(dir: &Path) -> (PathBuf, PathBuf) {
    let name = dir.file_name().unwrap_or_default();
    let beside = |suffix: &str| {
        let mut n = name.to_os_string();
        n.push(suffix);
        dir.with_file_name(n)
    };
    (beside(".inuse"), beside(".used"))
}

/// Reference the cache entry `dir` for as long as the guard lives, so [`gc`] leaves it. Taken
/// before the entry is looked at, so a sweep cannot reclaim it between the look and the use.
pub fn reference(dir: &Path) -> Result<crate::cachelock::Guard> {
    // A first install references its entry before anything has made the directory holding it.
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let (lock, used) = sidecars(dir);
    crate::cachelock::acquire_shared(&lock, &used)
}

/// The references a build or a job holds on entries of the Windows cache, one per entry, for
/// as long as this lives or the guards it hands over do.
#[derive(Default)]
pub struct Refs(std::cell::RefCell<std::collections::BTreeMap<PathBuf, crate::cachelock::Guard>>);

impl Refs {
    /// Reference the entry `dir` ([`reference`]), unless this holds it already.
    pub fn reference(&self, dir: &Path) -> Result<()> {
        if self.0.borrow().contains_key(dir) {
            return Ok(());
        }
        let guard = reference(dir)?;
        self.0.borrow_mut().insert(dir.to_path_buf(), guard);
        Ok(())
    }

    /// Reference every entry of the Windows cache rooted at `root` that `disk` stands on
    /// ([`walk_chain`]), each before its disk is opened. One a sweep took since it was found is
    /// an error: a later build of its key could make a disk over it read other bytes. For a
    /// bundle a job boots, or a disk a build builds on.
    pub fn reference_chain(&self, root: &Path, disk: &Path) -> Result<()> {
        self.reference_under(&chained_kinds(root), disk)
    }

    /// [`Self::reference_chain`] for a disk that may have nothing to do with the cache, which
    /// need not be whole then ([`reached_kinds`]). Calls `looked` once its kinds are looked at.
    fn reference_reached(&self, root: &Path, disk: &Path, mut looked: impl FnMut()) -> Result<()> {
        loop {
            let kinds = reached_kinds(root)?;
            looked();
            let walked = self.reference_under(&kinds, disk);
            // One mounted since may hold what was walked, and one unmounted fail the walk.
            if reached_kinds(root)? == kinds {
                return walked;
            }
        }
    }

    fn reference_under(&self, kinds: &[PathBuf], disk: &Path) -> Result<()> {
        walk_chain(kinds, disk, &mut Vec::new(), |entry| {
            self.reference(entry)?;
            match std::fs::metadata(entry) {
                Ok(_) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => bail!(
                    "{} is gone from the Windows build cache; build again",
                    entry.display()
                ),
                Err(e) => Err(e).with_context(|| format!("looking at {}", entry.display())),
            }
        })
    }

    /// Drop this reference to the entry `dir`, if it holds one.
    pub fn release(&self, dir: &Path) {
        self.0.borrow_mut().remove(dir);
    }

    /// Whether this references the entry `dir`.
    #[cfg(test)]
    pub fn holds(&self, dir: &Path) -> bool {
        self.0.borrow().contains_key(dir)
    }

    /// The references, for a caller that keeps them past the build or job that took them.
    pub fn into_guards(self) -> Vec<crate::cachelock::Guard> {
        self.0.into_inner().into_values().collect()
    }
}

/// The entries of the host's Windows cache that `disks` stand on, referenced
/// ([`Refs::reference_reached`]) for a VM over them: none for disks no build here made. A local
/// scope's are its job's to hold.
pub fn reference_disks(disks: &[PathBuf]) -> Result<Vec<crate::cachelock::Guard>> {
    let root = crate::run::located_windows_cache()?;
    let refs = Refs::default();
    for disk in disks {
        refs.reference_reached(&root, disk, || {})?;
    }
    Ok(refs.into_guards())
}

/// Those of the [`chained_kinds`] of `root` that can be reached. A disk that opens by its path in
/// the cache lies in no other, be its link one that leads nowhere, as to a disk not mounted, or
/// a directory on its way one this user may not search. A sweep, which removes what it does not
/// see used, passes over none.
fn reached_kinds(root: &Path) -> Result<Vec<PathBuf>> {
    let mut kinds = Vec::new();
    for kind in chained_kinds(root) {
        match std::fs::metadata(&kind) {
            Ok(_) => kinds.push(kind),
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

/// Walk `disk`'s backing chain in a Windows cache whose [`chained_kinds`] are `kinds`. Pass each
/// entry under one to `enter` before opening its disk, then add it to `entries` once.
/// Stop at a disk with no backing, including a pulled layer, which needs only its chunks.
/// An unreadable disk or cache directory leaves the rest of the chain unknown.
/// Return an error and retain the entries already found.
fn walk_chain(
    kinds: &[PathBuf],
    disk: &Path,
    entries: &mut Vec<PathBuf>,
    mut enter: impl FnMut(&Path) -> Result<()>,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let mut visited = std::collections::HashSet::new();
    let mut next = Some(disk.to_path_buf());
    while let Some(disk) = next.take() {
        if let Some(entry) = place_of(kinds, &disk)?
            && !entries.contains(&entry)
        {
            enter(&entry)?;
            entries.push(entry);
        }
        let meta = look(&disk)?
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
            .with_context(|| format!("opening {}", disk.display()))?;
        if !visited.insert((meta.dev(), meta.ino())) {
            bail!("{}: its backing chain loops", disk.display());
        }
        next = crate::qcow2::backing_name(&disk)?;
    }
    Ok(())
}

/// The entry of one of `kinds` that `disk` lies in, named as the cache names it. A link to it
/// from outside the cache is followed, link by link.
fn place_of(kinds: &[PathBuf], disk: &Path) -> Result<Option<PathBuf>> {
    /// As many as the kernel follows.
    const LINKS: usize = 40;
    let looking = || format!("looking at {}", disk.display());
    let mut at = std::path::absolute(disk).with_context(looking)?;
    for _ in 0..=LINKS {
        if let Some(entry) = entry_of(kinds, &at)? {
            return Ok(Some(entry));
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
fn entry_of(kinds: &[PathBuf], disk: &Path) -> Result<Option<PathBuf>> {
    use std::os::unix::fs::MetadataExt;
    let Some(dir) = disk.parent() else {
        return Ok(None);
    };
    let id = |p: &Path| anyhow::Ok(look(p)?.map(|m| (m.dev(), m.ino())));
    let entry = |dir: &Path| -> Result<Option<PathBuf>> {
        let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) else {
            return Ok(None);
        };
        let Some(parent) = id(parent)? else {
            return Ok(None);
        };
        for kind in kinds {
            if id(kind)? == Some(parent) {
                return Ok(Some(kind.join(name)));
            }
        }
        Ok(None)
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

/// True only if [`look`] confirms that `path` is absent.
fn gone(path: &Path) -> bool {
    matches!(look(path), Ok(None))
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
/// are those of the one directory opened, on release as well.
pub struct HeldChunks {
    cache: ChunkCache,
    _held: crate::cachelock::Guard,
}

impl HeldChunks {
    /// That the store is still what its path names.
    fn still_there(&self) -> Result<()> {
        let tier = self.cache.tier();
        match tier.names(tier.shown()) {
            Named::Here => Ok(()),
            Named::Elsewhere | Named::Gone => bail!(
                "{} was replaced or removed during the pull",
                tier.shown().display()
            ),
            Named::Unknown(e) => {
                Err(e).with_context(|| format!("looking at {}", tier.shown().display()))
            }
        }
    }
}

/// Hold the chunk store of the Windows cache rooted at `root` for a pull, from before its first
/// chunk until its view is published under its entry's name: [`gc`] sweeps the store only while
/// no pull holds it, so it never takes a chunk a view it has yet to see reads. Only Windows
/// pulls fill this store; a Linux pull fills `<state_dir>/registry/chunks`, which
/// `image::sweep_chunks` sweeps by the `chunks.list` each pull writes first, and takes no such
/// lock.
pub fn hold_chunks(root: &Path) -> Result<HeldChunks> {
    let root =
        Dir::create_all(root, 0o777).with_context(|| format!("creating {}", root.display()))?;
    hold_chunks_in(&root)
}

fn hold_chunks_in(root: &Dir) -> Result<HeldChunks> {
    let made = || format!("opening {}", root.at(TIER));
    let tier = make_part(root, TIER)?;
    Ok(HeldChunks {
        _held: crate::cachelock::acquire_shared_in(&tier, CHUNKS_INUSE, CHUNKS_USED)?,
        cache: ChunkCache::new_in(tier).with_context(made)?,
    })
}

/// [`gc`] on the host's Windows cache at `root` and on every local scope's under it
/// ([`crate::winbuild::scope_root`]): each scope's chains stand on its own entries alone. A
/// scope's directory stays once its entries are gone; it holds nothing then but empty kinds.
pub fn gc_all(root: &Path, idle: std::time::Duration) {
    gc(root, idle);
    let scopes = root.join(crate::winbuild::SCOPES);
    match list_dir(&scopes, warn_unseen) {
        Ok(listed) => {
            for (name, _) in listed.into_iter().filter(|(_, is_dir)| *is_dir) {
                gc(&scopes.join(name), idle);
            }
        }
        Err(e) => warn(&format!("scopes not swept: {e:#}")),
    }
}

/// Reclaim what the Windows cache rooted at `root` has not used for `idle`: entries nobody
/// references ([`reference`]), never one a kept entry stands on, then the chunks no pulled
/// layer still reads, what a process that is gone left unpublished, and the sidecars of
/// references to entries never made. Entries made before this sweep existed are dated now.
/// Cleanup is best effort. If listing layers, settled bases or installs fails, skip this
/// cache because a hidden entry may depend on any base. An empty mount point looks empty
/// even when its filesystem is unmounted.
pub fn gc(root: &Path, idle: std::time::Duration) {
    let now = std::time::SystemTime::now();
    let mut freed = 0usize;
    let mut kinds = match list_chained(root) {
        Ok(kinds) => kinds,
        Err(e) => {
            warn(&format!("not swept: {e:#}"));
            return;
        }
    };
    let chained = kinds.len();
    for kind in entry_dirs(root).into_iter().skip(chained) {
        // Media and ISOs back no other entries, so skip only what cannot be read.
        match list_dir(&kind, warn_unseen) {
            Ok(entries) => kinds.push((kind, entries)),
            Err(e) => warn(&format!("{} alone not swept: {e:#}", kind.display())),
        }
    }
    // First every idle entry nobody holds is locked, and stays locked to the end: a build
    // waits for the sweep before it references one, then finds it kept or gone. Every other
    // entry — held, used lately, or undated — keeps what it stands on.
    let mut candidates = Vec::new();
    let mut standing = Vec::new();
    for (n, (kind, entries)) in kinds.into_iter().enumerate() {
        freed = freed.saturating_add(clear_dead_scratch(&kind, None, idle, now));
        for (name, is_dir) in entries {
            let dir = kind.join(&name);
            if !is_dir {
                // A reference to an entry that was never made (a layer that stayed in the
                // registry) leaves its sidecars alone: they go once idle.
                if let Some(key) = name.to_str().and_then(|n| n.strip_suffix(".used"))
                    && gone(&kind.join(key))
                {
                    let never = kind.join(key);
                    let (lock, used) = sidecars(&never);
                    crate::cachelock::try_reclaim(&lock, &used, idle, now, || {
                        // Looked at under the lock: an entry published since keeps its own.
                        if gone(&never) {
                            remove_sidecars(&lock, &used);
                        }
                    });
                } else if let Some(key) = name.to_str().and_then(|n| n.strip_suffix(".inuse"))
                    && gone(&kind.join(key))
                    && gone(&sidecars(&kind.join(key)).1)
                {
                    // An interrupted removal can leave just the lock file.
                    let entry = kind.join(key);
                    let held = crate::cachelock::try_exclusive(&sidecars(&entry).0);
                    clear_taken(&entry, held.as_ref());
                }
                continue;
            }
            // Finish interrupted removals under the original key's lock.
            if let Some(key) = name.to_str().and_then(|n| n.strip_suffix(DOOMED)) {
                let entry = kind.join(key);
                let held = crate::cachelock::try_exclusive(&sidecars(&entry).0);
                if held.is_some() {
                    match std::fs::remove_dir_all(&dir) {
                        Ok(()) => freed = freed.saturating_add(1),
                        Err(e) => warn(&format!("removing {}: {e}", dir.display())),
                    }
                    clear_taken(&entry, held.as_ref());
                }
                continue;
            }
            // Keys only: an unpublished directory ([`scratch_beside`]) is `clear_dead_scratch`'s.
            if name.as_encoded_bytes().contains(&b'.') {
                continue;
            }
            let (lock, used) = sidecars(&dir);
            let held = crate::cachelock::try_exclusive(&lock);
            if clear_taken(&dir, held.as_ref()) {
                continue;
            }
            if !used.exists() {
                // Undated: dated now, and kept this time with what it stands on.
                crate::cachelock::stamp(&lock, &used);
            } else if let Some(held) = held
                // Judged under the lock: a user dates its entry before it lets go.
                && crate::cachelock::is_idle(&used, idle, now)
            {
                let chain = if n < chained {
                    chain_of(root, &dir)
                } else {
                    Some(Vec::new())
                };
                candidates.push((dir, held, chain));
                continue;
            }
            if n < chained {
                standing.push(dir);
            }
        }
    }
    let mut kept = std::collections::HashSet::new();
    for dir in &standing {
        let disk = layer_disk(dir);
        let mut chain = Vec::new();
        match walk_chain(&chained_kinds(root), &disk, &mut chain, |_| Ok(())) {
            Ok(()) => {}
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
                warn(&format!("no entry reclaimed: {}: {e:#}", dir.display()));
                return;
            }
        }
        kept.extend(chain);
    }
    // Remove layers before their bases so a failed removal can still protect the base.
    candidates.sort_by_key(|(_, _, chain)| {
        std::cmp::Reverse(chain.as_ref().map_or(usize::MAX, Vec::len))
    });
    for (dir, held, chain) in candidates {
        if kept.contains(&dir) {
            continue;
        }
        match remove_entry(&dir) {
            Ok(()) => freed = freed.saturating_add(1),
            Err(e) => {
                warn(&format!("{e:#}"));
                // A surviving entry with an unknown chain may need any remaining candidate.
                if !gone(&dir) {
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
    let chunks = sweep_chunks(root, idle, now);
    if freed > 0 || chunks > 0 {
        say(format_args!(
            "virtkit: Windows cache: reclaimed {freed} entries and {chunks} chunks idle for {}s",
            idle.as_secs()
        ));
    }
}

/// The backing chain including `dir`. A missing disk ends the chain. Other errors yield `None`.
fn chain_of(root: &Path, dir: &Path) -> Option<Vec<PathBuf>> {
    let mut chain = Vec::new();
    match walk_chain(&chained_kinds(root), &layer_disk(dir), &mut chain, |_| {
        Ok(())
    }) {
        Err(e) if !crate::cachelock::is_not_found(&e) => None,
        _ => Some(chain),
    }
}

/// If another sweep removed `dir` after listing, clear its sidecars under the exclusive
/// lock. Taking the lock may have recreated its sidecar.
fn clear_taken(dir: &Path, held: Option<&crate::cachelock::Exclusive>) -> bool {
    let taken = held.is_some() && gone(dir);
    if taken {
        let (lock, used) = sidecars(dir);
        remove_sidecars(&lock, &used);
    }
    taken
}

/// A directory, and what [`list_dir`] found in it.
type Listed = (PathBuf, Vec<(std::ffi::OsString, bool)>);

/// List all [`chained_kinds`] under `root` or fail the entire listing.
fn list_chained(root: &Path) -> Result<Vec<Listed>> {
    chained_kinds(root)
        .into_iter()
        .map(|kind| Ok((kind.clone(), list_dir(&kind, Err)?)))
        .collect()
}

/// List names and directory flags in `dir`, treating a missing directory as empty.
/// Listing errors propagate. If [`look`] fails, `unseen` can reject or skip the name.
/// Dotted names (sidecars and scratch) bypass `unseen`. Never flag `lost+found` as a directory.
fn list_dir(
    dir: &Path,
    unseen: impl Fn(anyhow::Error) -> Result<()>,
) -> Result<Vec<(std::ffi::OsString, bool)>> {
    let listing = || format!("listing {}", dir.display());
    if look(dir)?.is_none() {
        return Ok(Vec::new());
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && gone(dir) => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(listing),
    };
    let mut listed = Vec::new();
    for entry in entries {
        let entry = entry.with_context(listing)?;
        let name = entry.file_name();
        let is_dir = match look(&entry.path()) {
            Ok(meta) => meta.is_some_and(|m| m.is_dir()) && name != "lost+found",
            Err(e) => {
                if !name.as_encoded_bytes().contains(&b'.') {
                    unseen(e)?;
                }
                false
            }
        };
        listed.push((name, is_dir));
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

/// Remove `dir` and its sidecars under the caller's exclusive lock. Rename it first so no user
/// sees a partial removal. A waiter acquires the unlinked lock file, retries through
/// [`crate::cachelock::acquire_shared`], then finds the entry gone. Remove sidecars last
/// to hold the lock throughout. [`gc`] finishes interrupted removals.
fn remove_entry(dir: &Path) -> Result<()> {
    let mut name = dir
        .file_name()
        .context("a cache entry with no name")?
        .to_os_string();
    name.push(DOOMED);
    let doomed = dir.with_file_name(name);
    let clear = || match std::fs::remove_dir_all(&doomed) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("removing {}", doomed.display()))
        }
        _ => Ok(()),
    };
    // A leftover directory can block the rename.
    clear()?;
    std::fs::rename(dir, &doomed)
        .with_context(|| format!("renaming {} out of the way", dir.display()))?;
    let removed = clear();
    let (lock, used) = sidecars(dir);
    remove_sidecars(&lock, &used);
    removed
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
    let (lock, marker) = sidecars(dir);
    let Some(held) = crate::cachelock::try_exclusive(&lock) else {
        return Ok(Discarded::Referenced);
    };
    if dir.exists() {
        if !crate::cachelock::same_file(used, dir)? {
            return Ok(Discarded::Gone);
        }
        // Looked for under the lock: whoever builds on the entry references it until what it
        // makes is published.
        if let Some(over) = stands_on(root, dir)? {
            return Ok(Discarded::Under(over));
        }
        remove_entry(dir)?;
    } else {
        // A sweep took it meanwhile: the lock just taken is a sidecar of nothing.
        remove_sidecars(&lock, &marker);
    }
    // Released only once the entry and its sidecars are gone.
    drop(held);
    Ok(Discarded::Gone)
}

/// A published entry of the cache at `root` whose backing chain the entry `dir` is in, if any.
/// One hidden, or whose chain cannot be read, is an error: it may be such an entry.
fn stands_on(root: &Path, dir: &Path) -> Result<Option<PathBuf>> {
    let dir = entry_of(&chained_kinds(root), &dir.join(BUILT_DISK))?
        .with_context(|| format!("{} is no entry of this cache", dir.display()))?;
    for (kind, entries) in list_chained(root)? {
        // Keys only, as a sweep looks at.
        let keys = entries
            .into_iter()
            .filter(|(name, is_dir)| *is_dir && !name.as_encoded_bytes().contains(&b'.'));
        for over in keys.map(|(name, _)| kind.join(name)).filter(|o| *o != dir) {
            let mut chain = Vec::new();
            match walk_chain(&chained_kinds(root), &layer_disk(&over), &mut chain, |_| {
                Ok(())
            }) {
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
    Ok(None)
}

/// Remove an entry's sidecars, `lock` last; one already gone is no matter. Best effort, with a
/// warning: a sidecar left behind costs an inode, and goes with the next sweep.
fn remove_sidecars(lock: &Path, used: &Path) {
    for path in [used, lock] {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => warn(&format!("removing {}: {e}", path.display())),
        }
    }
}

/// An unpublished directory to make a cache entry in ([`scratch_beside`]), claimed by a lock on
/// it for as long as this lives: a pid says nothing to a process in another pid namespace, as
/// that of a container sharing the cache.
pub struct Scratch {
    path: PathBuf,
    /// `None` where the filesystem has no such lock.
    _claim: Option<LockFile>,
}

impl std::ops::Deref for Scratch {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

/// A fresh directory beside `dir` to make its entry in, no other attempt's:
/// `<key>.tmp-<pid>.<nonce>`. Up to 0.141.1 it was `<key>.tmp-<pid>`, which a sweep there takes
/// for a dead process's by the pid alone; it passes over a longer name.
pub fn scratch_beside(dir: &Path) -> Result<Scratch> {
    use std::io::ErrorKind::{AlreadyExists, NotFound, WouldBlock};
    let key = dir.file_name().context("a cache entry with no name")?;
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    loop {
        let mut name = key.to_os_string();
        let nonce = crate::scratch::random_nonce()?;
        name.push(format!(".tmp-{}.{nonce}", std::process::id()));
        let path = dir.with_file_name(name);
        match std::fs::create_dir(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| format!("creating {}", path.display())),
        }
        let claimed = Dir::open(&path).and_then(|dir| {
            let claim = claim(&dir)?;
            match dir.names(&path) {
                Named::Here => Ok(claim),
                Named::Elsewhere | Named::Gone => Err(NotFound.into()),
                Named::Unknown(e) => Err(e),
            }
        });
        match claimed {
            Ok(_claim) => return Ok(Scratch { path, _claim }),
            // A sweep took it for a dead process's before it was claimed.
            Err(e) if matches!(e.kind(), NotFound | WouldBlock) => {}
            Err(e) => {
                // Best effort: a sweep takes it.
                let _ = std::fs::remove_dir(&path);
                return Err(e).with_context(|| format!("claiming {}", path.display()));
            }
        }
    }
}

/// Lock the unpublished directory `dir`, without waiting: `WouldBlock` when it is claimed, `None`
/// where the filesystem has no such lock.
fn claim(dir: &Dir) -> std::io::Result<Option<LockFile>> {
    let file = vk_fs::reopen_dir(dir.as_fd()).map_err(std::io::Error::other)?;
    let file = LockFile::new(std::fs::File::from(file));
    // SAFETY: the fd is owned by `file`, which outlives the call.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let e = std::io::Error::last_os_error();
        // `EBADF`: NFS locks exclusively only what is open for writing, which no directory is.
        return match e.raw_os_error() {
            Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::EINVAL | libc::EBADF) => Ok(None),
            _ => Err(e),
        };
    }
    Ok(Some(file))
}

/// Remove unpublished directories ([`scratch_beside`]) in `kind` which nobody claims, whose
/// process is gone and which have been untouched for `idle`; restrict to `key` when given. One
/// made up to 0.141.1, which nobody claims, stays while its entry is referenced, as its maker
/// does. The idle window preserves failed attempts' logs for readers of their errors. Return the
/// removal count; failures stay for the next sweep.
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
        let Some((of, pid)) = name.to_str().and_then(|n| n.split_once(".tmp-")) else {
            continue;
        };
        let (pid, claimed) = match pid.split_once('.') {
            Some((pid, _)) => (pid, true),
            None => (pid, false),
        };
        // A pid is positive: `kill` reads 0 and the negatives as process groups.
        let Some(pid) = pid
            .parse::<i32>()
            .ok()
            .filter(|&p| p > 0)
            .and_then(|p| u32::try_from(p).ok())
        else {
            continue;
        };
        if key.is_some_and(|k| k != of) {
            continue;
        }
        let Ok(dir) = kind.dir(name.as_ref()) else {
            continue;
        };
        // Held while it goes. An error is its maker's claim, or says nothing of it.
        let Ok(claim) = claim(&dir) else {
            continue;
        };
        // This process claims all of its own: unclaimed, it is of one that had the pid before,
        // as each does that starts a container.
        let before = claimed && claim.is_some() && pid == std::process::id();
        if !before && crate::spawn::pid_alive(pid) {
            continue;
        }
        // Held while it goes, too. A pull's staging has none: the chunk store's lock covers it.
        let lock = format!("{of}.inuse");
        let entry_lock = (!claimed && !matches!(kind.at(&lock).exists(), Ok(false)))
            .then(|| crate::cachelock::try_exclusive_in(kind, &lock));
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

/// Remove the chunks under `root`'s chunk cache that no pulled layer reads — published, or an
/// earlier release's pull still staged — and nothing used for `idle`, with the staging files and
/// directories of pulls whose process is gone. Only while no pull holds the store
/// ([`hold_chunks`]): one gathers its chunks before it writes the view that reads them. Returns
/// how many chunks went.
fn sweep_chunks(root: &Path, idle: std::time::Duration, now: std::time::SystemTime) -> usize {
    let mut removed = 0;
    let swept = match Dir::open(root) {
        Ok(root) => sweep_chunks_in(&root, idle, now, &mut removed),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("opening {}", root.display())),
    };
    if let Err(e) = swept {
        warn(&format!("chunks not swept: {e:#}"));
    }
    removed
}

/// [`sweep_chunks`] of the cache whose root is open as `root`: its lock, the views that say what
/// is live and the chunks are all reached from there. Counts what goes in `removed`.
fn sweep_chunks_in(
    root: &Dir,
    idle: std::time::Duration,
    now: std::time::SystemTime,
    removed: &mut usize,
) -> Result<()> {
    let Some(tier) = part(root, TIER)? else {
        return Ok(());
    };
    let Some(_store) = crate::cachelock::try_exclusive_in(&tier, CHUNKS_INUSE)? else {
        return Ok(());
    };
    clear_dead_scratch_in(&tier, None, idle, now);
    let live = live_chunks(root, &tier)?;
    let cache = ChunkCache::new_in(tier).with_context(|| format!("opening {}", root.at(TIER)))?;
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

/// The chunks read by the views of the Windows cache open as `root`: those of its published
/// layers and bases and unpublished ones, and those staged in `tier` by a pull of an earlier
/// release. A kind's directory not there holds none; one that cannot be listed, or an entry or
/// a view that cannot be read, a symlink included, is an error: it reads chunks nobody can name.
fn live_chunks(root: &Dir, tier: &Dir) -> Result<std::collections::HashSet<String>> {
    let gone = |e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
    let mut live = std::collections::HashSet::new();
    let mut read = |kind: &Dir| -> Result<()> {
        let listing = || format!("listing {}", kind.shown().display());
        for entry in kind.entries().with_context(listing)? {
            let entry = entry.with_context(listing)?;
            let name = entry.name();
            // A name with a dot is a scratch directory's or a sidecar's, never a linked entry's.
            let hides = match entry.kind() {
                Kind::Dir => name != "lost+found",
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
            let view = crate::qcow2::VkRoImg::parse(&bytes, Path::new(&view.to_string()))?;
            live.extend(view.digests().map(|d| crate::build::hex(d)));
        }
        Ok(())
    };
    // An earlier release moves a view from its staging to its entry: staging first, so it is
    // seen in either.
    read(tier)?;
    for kind in &ENTRY_KINDS[..CHAINED] {
        if let Some(dir) = part(root, kind)? {
            read(&dir)?;
        }
    }
    Ok(live)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    const SIZE: u64 = 8 << 20;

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
    /// Pulled chunks land in the cache shared by all Windows layers.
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
            Some(&base_dir),
            serde_json::json!({"password": "pa"}),
        )
        .unwrap();

        // Host B pulls the step alone, and gets every byte of it.
        let pulled = host_b.join("layers").join(key(2));
        std::fs::create_dir_all(&pulled).unwrap();
        let held = hold_chunks(&host_b).unwrap();
        let meta = pull(rg, &held, &key(2), None, &pulled).unwrap().unwrap();
        assert_eq!(meta["password"], "pa");
        assert_eq!(password(&pulled).unwrap().as_deref(), Some("pa"));
        assert!(layer_disk(&pulled).ends_with(PULLED_DISK));
        assert_eq!(contents(&layer_disk(&pulled), tmp), contents(&step, tmp));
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
        crate::qcow2::create_overlay(&next, &layer_disk(&pulled)).unwrap();
        write(&next, 0x44, 2 << 20, 128 << 10);
        push(
            rg,
            &key(3),
            &next,
            Some(&pulled),
            serde_json::json!({"password": "pb"}),
        )
        .unwrap();
        let again = tmp.join("c").join(key(3));
        std::fs::create_dir_all(&again).unwrap();
        let held_c = hold_chunks(&tmp.join("c")).unwrap();
        let meta = pull(rg, &held_c, &key(3), None, &again).unwrap().unwrap();
        assert_eq!(meta["password"], "pb");
        assert_eq!(contents(&layer_disk(&again), tmp), contents(&next, tmp));

        // A layer the registry does not have.
        let none = tmp.join("none");
        std::fs::create_dir_all(&none).unwrap();
        assert!(pull(rg, &held, &key(9), None, &none).unwrap().is_none());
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
        let view = crate::qcow2::VkRoImg::open(&pulled.join(PULLED_DISK)).unwrap();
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
        let scoped = crate::winbuild::scope_root(&root, "ab12");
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
        assert_eq!(refs.into_guards().len(), 2);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A disk outside the cache that leads to a layer by a link, or names one as its backing,
    /// holds the layer, with the layers on another disk as well: whatever spells the way there.
    #[test]
    fn a_layer_is_held_whatever_leads_to_it() {
        let tmp = crate::testtmp::Scratch::dir("wincache-aliases");
        let root = tmp.join("root");
        let (install, step) = install_and_step(&root);
        let (layers, volume) = (root.join("layers"), tmp.join("volume"));
        std::fs::rename(&layers, &volume).unwrap();
        std::os::unix::fs::symlink(&volume, &layers).unwrap();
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
        let endless = link(&bundle.join("endless"), "endless");
        assert!(Refs::default().reference_chain(&root, &endless).is_err());
    }

    /// A part of the cache behind a link that leads nowhere concerns only the disks standing on
    /// it, and is looked at again once a disk was walked: mounted meanwhile, it may hold it.
    #[test]
    fn a_part_that_leads_nowhere_holds_no_disk_elsewhere() {
        let tmp = crate::testtmp::Scratch::dir("wincache-unmounted");
        let root = tmp.join("root");
        let (install, step) = install_and_step(&root);
        let (elsewhere, raw) = (tmp.join("elsewhere"), tmp.join("raw"));
        std::fs::write(&raw, vec![0u8; 1 << 20]).unwrap();
        crate::qcow2::create_overlay(&elsewhere, &raw).unwrap();
        let over = tmp.join("over");
        crate::qcow2::create_overlay(&over, &step.join(BUILT_DISK)).unwrap();
        let (layers, volume) = (root.join("layers"), tmp.join("volume"));
        for to in [&tmp.join("nowhere"), &layers] {
            with_link(&layers, to, || {
                let refs = Refs::default();
                refs.reference_reached(&root, &elsewhere, || {}).unwrap();
                assert_eq!(refs.into_guards().len(), 0);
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
        assert_eq!(refs.into_guards().len(), 1);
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

    /// A sweep cannot lock an entry a reference holds; and an entry it has locked, a build
    /// that references it meanwhile waits for, then finds gone and says so.
    #[test]
    fn a_reference_waits_for_a_sweep_and_finds_its_entry_gone() {
        let root = std::env::temp_dir().join(format!("vk-wincache-wait-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (install, step) = install_and_step(&root);
        let (lock, _) = sidecars(&step);
        let held = reference(&step).unwrap();
        assert!(crate::cachelock::try_exclusive(&lock).is_none());
        drop(held);
        let swept = loop {
            if let Some(locked) = crate::cachelock::try_exclusive(&lock) {
                break locked;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        let (from, disk) = (root.clone(), step.join(BUILT_DISK));
        let build = std::thread::spawn(move || {
            let refs = Refs::default();
            refs.reference_chain(&from, &disk)
                .map(|()| refs.into_guards().len())
        });
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(!build.is_finished(), "a reference waits for the sweep");
        remove_entry(&step).unwrap();
        drop(swept);
        let err = format!("{:#}", build.join().unwrap().unwrap_err());
        assert!(err.contains("gone from the Windows build cache"), "{err}");
        assert!(install.exists());
        let _ = std::fs::remove_dir_all(&root);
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
        let (scoped, _) = install_and_step(&crate::winbuild::scope_root(&root, "s"));
        let unseen = crate::winbuild::scope_root(&root, "unseen");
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
        let scratch = scratch_beside(&step).unwrap();
        let held = reference(&root.join("layers").join(key(4))).unwrap();
        gc(&root, IDLE);
        assert!(!step.exists() && !install.exists());
        assert!(!doomed(2).exists() && !doomed(3).exists());
        assert!(!left(5).0.exists());
        assert!(doomed(4).exists() && scratch.exists());
        drop(held);
        gc(&root, IDLE);
        assert!(!doomed(4).exists() && scratch.exists());
        assert!(!left(3).0.exists() && !left(3).1.exists());
    }

    #[test]
    fn a_warning_is_given_once() {
        assert!(first_time("a_warning_is_given_once: one"));
        assert!(!first_time("a_warning_is_given_once: one"));
        assert!(first_time("a_warning_is_given_once: another"));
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
        let held = crate::cachelock::try_exclusive(&lock);
        assert!(!clear_taken(&dir, held.as_ref()));
        assert!(lock.exists() && used.exists());
        drop(made);
        let held = crate::cachelock::try_exclusive(&lock);
        assert!(clear_taken(&dir, held.as_ref()));
        assert!(!lock.exists() && !used.exists());
    }

    /// A dangling symlink at any path component is a lookup error.
    #[test]
    fn a_link_that_leads_nowhere_is_not_nothing() {
        let tmp = crate::testtmp::Scratch::dir("wincache-look");
        let link = tmp.join("link");
        std::os::unix::fs::symlink(tmp.join("nowhere"), &link).unwrap();
        assert!(gone(&tmp.join("a/b/c")));
        assert!(look(&link).is_err() && look(&link.join("a/b")).is_err());
        std::fs::create_dir(tmp.join("nowhere")).unwrap();
        assert!(look(&link).unwrap().is_some());
        assert!(gone(&link.join("a/b")));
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

    /// Two attempts at one entry never share a directory, though their processes have one pid;
    /// the first published stays. One under way is not cleared where its process is not seen,
    /// and one left by an earlier process of this pid is.
    #[test]
    fn attempts_at_one_entry_are_apart() {
        let tmp = crate::testtmp::Scratch::dir("wincache-attempts");
        let layers = tmp.join("layers");
        let entry = layers.join(key(1));
        let (first, second) = (
            scratch_beside(&entry).unwrap(),
            scratch_beside(&entry).unwrap(),
        );
        for (scratch, content) in [(&first, "first"), (&second, "second")] {
            std::fs::write(scratch.join("f"), content).unwrap();
        }
        crate::winiso::publish(&first, &entry).unwrap();
        crate::winiso::publish(&second, &entry).unwrap();
        assert!(!first.exists() && !second.exists());
        assert_eq!(std::fs::read_to_string(entry.join("f")).unwrap(), "first");

        let clear = || {
            let now = std::time::SystemTime::now();
            clear_dead_scratch(&layers, Some(&key(1)), std::time::Duration::ZERO, now)
        };
        // As a process in another pid namespace finds it.
        let third = scratch_beside(&entry).unwrap();
        // Where the filesystem has no such lock, only the pid tells.
        let locks = third._claim.is_some();
        let foreign = layers.join(format!("{}.tmp-{}.0", key(1), i32::MAX));
        std::fs::rename(&third, &foreign).unwrap();
        assert_eq!(clear(), usize::from(!locks));
        drop(third);
        assert_eq!(clear(), usize::from(locks));
        assert!(!foreign.exists());

        let left = scratch_beside(&entry).unwrap().to_path_buf();
        let live = scratch_beside(&entry).unwrap();
        assert_eq!(clear(), usize::from(locks));
        assert_eq!(left.exists(), !locks);
        assert!(live.exists() && entry.exists());

        // An earlier release's, whose process is not seen: what it holds is its entry.
        let old = layers.join(format!("{}.tmp-{}", key(1), i32::MAX));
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
        let tmp = crate::testtmp::Scratch::dir("wincache-attempt-name");
        let made = scratch_beside(&tmp.join(key(1))).unwrap();
        let name = made.file_name().unwrap().to_str().unwrap();
        let (_, pid) = name.rsplit_once(".tmp-").unwrap();
        assert!(pid.parse::<i32>().is_err(), "{name}");
        assert!(name.contains('.'), "{name}");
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
        let [layers, ..] = chained_kinds(&root);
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
        sweep_chunks_in(&pin, idle, now, &mut removed).unwrap();
        assert_eq!(removed, 1);
        let [read, unread] = there
            .clone()
            .map(|p| held.join(p.strip_prefix(&root).unwrap()));
        assert!(read.exists() && !unread.exists());
        assert!(held.join("registry/chunks.inuse").exists());
        assert!(there.iter().all(|c| c.exists()));
        assert!(!root.join("registry/chunks.inuse").exists());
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
        pull.still_there().unwrap();
        std::fs::rename(&root, &held).unwrap();
        let err = pull.still_there().unwrap_err();
        assert!(
            format!("{err:#}").contains("replaced or removed"),
            "{err:#}"
        );
        read_and_unread(&root);
        assert!(pull.still_there().is_err());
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
}
