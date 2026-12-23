//! `vk-registry migrate-layout`: shard an unsharded store offline, and put back in place what
//! a sharded store holds outside it (`--repair`).
//!
//! Nothing may use the store meanwhile: the store's layout lock taken exclusive keeps out
//! every handle of this release, and its store and gc locks the writers and collectors of a
//! release from before; a live lease, a reader of a release from before, refuses the change.
//!
//! Each directory to shard, a blob pool or a repository's markers, is rebuilt beside itself:
//! every file is hard-linked into its shard of a sibling tree, which is then exchanged with
//! the directory in one rename, and the old tree, links only, is removed once each of its
//! files is found in the new one. The directory being sharded never gains an entry, so one at
//! its filesystem's entry limit shards all the same, and a blob is at its unsharded name or in
//! its shard at every point: a lazy image reading it meanwhile finds it.
//! [`LAYOUT_FILE`](crate::layout::LAYOUT_FILE) says `migrating-v1` from before the first
//! directory changes to after the last, so a run cut short is resumed by the next, and no
//! store handle opens it until then. The names a change makes, [`SCRATCH`] and [`EXCHANGED`],
//! are none a repository, a blob or a store's own file may take.
//!
//! The store is named by its path, resolved once; it is its owner who runs the change, under
//! the store's locks, so only the owner could move its directories meanwhile.

use std::collections::{BTreeMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::layout::{self, Access, Layout, Pool};

/// What one store's change did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Changed {
    pub root: PathBuf,
    /// Already sharded: nothing to change but what is out of place.
    pub already: bool,
    /// Unsharded, which a repair leaves as it is: nothing is out of place.
    pub unsharded: bool,
    /// `vk`'s own local cache, left as it is, sharded or not.
    pub kept: bool,
    /// The files moved into their shards.
    pub files: u64,
}

/// A store to change.
pub struct Root {
    pub path: PathBuf,
    /// The image store of the registry whose config file names this one as its artifact
    /// store: its update state is the artifact store's too. An artifact store named without
    /// it is refused.
    pub registry: Option<PathBuf>,
}

impl Root {
    /// A store named by itself.
    pub fn alone(path: PathBuf) -> Root {
        Root {
            path,
            registry: None,
        }
    }
}

/// Which stores to change, and what keeps one from it.
pub struct Selected<'a> {
    pub roots: &'a [Root],
    /// Where `vk`'s own local cache is, which this never changes: refused by any of its
    /// names, but as a config's image store, left as it is.
    pub builtin: &'a Path,
}

/// The suffix of the sibling tree a directory is rebuilt in: `+` is in no repository name.
const SCRATCH: &str = "+sharding";

/// The file in a rebuilt tree that tells it from the directory it replaces: in the sibling
/// tree until the exchange, in the directory from then until the old tree is gone.
const EXCHANGED: &str = "+sharded";

/// The locks a change holds on one store, from before it reads it to after it is done.
struct Held {
    _layout: vk_fs::LockFile,
    _gc: vk_fs::LockFile,
    _store: vk_fs::LockFile,
}

/// A store found fit for a change, locked.
struct Prepared {
    /// As named, for what is reported.
    named: PathBuf,
    /// As resolved, for every change.
    root: PathBuf,
    /// The directory locked, which its layout is recorded in.
    pin: std::sync::Arc<vk_fs::Dir>,
    layout: Layout,
    /// `vk`'s own local cache, sharded or not, which the change leaves as it is.
    kept: bool,
    _held: Held,
}

/// Shard the unsharded stores `sel` names, or finish sharding them, once every one of them is
/// found fit for it: none is `vk`'s own local cache, each is this user's, none is in use or
/// the store of a registry whose update is on trial, and each unsharded one holds only what
/// sharding moves.
pub fn migrate(sel: &Selected<'_>) -> Result<Vec<Changed>> {
    let stores = prepare_all(sel)?;
    for s in stores.iter().filter(|s| !s.kept) {
        match s.layout {
            Layout::Unsharded => check_fresh(&s.root)?,
            // A run cut short may have left the marker unsynced.
            Layout::Migrating | Layout::Sharded => resync(&s.root)?,
        }
    }
    // Every store found fit before any is marked.
    for s in stores.iter().filter(|s| !s.kept) {
        if s.layout == Layout::Unsharded {
            layout::record(&s.pin, Layout::Migrating)?;
            step("recorded migrating")?;
        }
    }
    // A store sharded beside one still to shard, by a run cut short maybe: a release from
    // before may have written to it since, outside its shards. Put back before any other is
    // recorded sharded, so a run cut short after that leaves one still to shard, and the next
    // run puts back again.
    let partial = stores
        .iter()
        .any(|s| !s.kept && s.layout != Layout::Sharded);
    let mut changed: Vec<Changed> = stores
        .iter()
        .map(|s| Changed {
            root: s.named.clone(),
            already: s.layout == Layout::Sharded,
            kept: s.kept,
            ..Changed::default()
        })
        .collect();
    for (s, c) in stores.iter().zip(&mut changed) {
        if c.already && !s.kept && partial {
            for (dir, pool) in sharded_dirs(&s.root, false)? {
                c.files += put_in_place(&dir, pool)?;
            }
        }
    }
    for (s, c) in stores.iter().zip(&mut changed) {
        if !c.already && !c.kept {
            let dirs = sharded_dirs(&s.root, false)?;
            for (dir, pool) in &dirs {
                c.files += shard_dir(dir, *pool)?;
            }
            // Whatever a run before left unsynced.
            for (dir, _) in &dirs {
                if exists(dir)? {
                    sync(dir)?;
                    sync(parent(dir)?)?;
                }
            }
            step("synced the store")?;
            layout::record(&s.pin, Layout::Sharded)?;
            step("recorded sharded")?;
        }
    }
    drop(stores);
    Ok(changed)
}

/// Put every blob and marker the sharded stores `sel` names hold outside their shard into
/// it, found fit as [`migrate`] finds them.
pub fn repair(sel: &Selected<'_>) -> Result<Vec<Changed>> {
    let stores = prepare_all(sel)?;
    for s in stores.iter().filter(|s| !s.kept) {
        match s.layout {
            Layout::Sharded => resync(&s.root)?,
            // Nothing out of place: a config's other store may be sharded.
            Layout::Unsharded => {}
            Layout::Migrating => bail!(
                "{}: its sharding was cut short; `vk-registry migrate-layout` without --repair \
                 finishes it",
                s.named.display()
            ),
        }
    }
    let mut changed = Vec::new();
    for s in &stores {
        let mut c = Changed {
            root: s.named.clone(),
            unsharded: s.layout == Layout::Unsharded,
            kept: s.kept,
            ..Changed::default()
        };
        if !c.unsharded && !c.kept {
            for (dir, pool) in sharded_dirs(&s.root, false)? {
                c.files += put_in_place(&dir, pool)?;
            }
        }
        changed.push(c);
    }
    drop(stores);
    Ok(changed)
}

fn identity(m: &std::fs::Metadata) -> (u64, u64) {
    (m.dev(), m.ino())
}

/// Sync the layout file of the store at `root` and its entry: a run before may have been cut
/// short between writing it and syncing it.
fn resync(root: &Path) -> Result<()> {
    sync_file(&root.join(layout::LAYOUT_FILE))?;
    sync(root)?;
    step("resynced the layout")
}

/// one as the image store of a config, which the change leaves as it is.
/// [`prepare`] every store `sel` names, refusing `vk`'s own local cache, except as the image
/// store of a config, which the change leaves as it is. Every root is opened
fn prepare_all(sel: &Selected<'_>) -> Result<Vec<Prepared>> {
    // A cache not there is none to refuse; one that cannot be looked at may be any store.
    let builtin = match std::fs::metadata(sel.builtin) {
        Ok(m) => Some(identity(&m)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(e).with_context(|| {
                format!(
                    "looking at {}, vk's own local cache, which this refuses",
                    sel.builtin.display()
                )
            });
        }
    };
    let mut out = Vec::new();
    for root in sel.roots {
        let companion = sel
            .roots
            .iter()
            .any(|r| r.registry.as_deref() == Some(root.path.as_path()));
        out.push(prepare(root, builtin, companion)?);
    }
    Ok(out)
}

/// A real directory at `path`, not a link to one; `None` if there is nothing there.
fn real_dir(path: &Path) -> Result<Option<std::fs::Metadata>> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => Ok(Some(m)),
        Ok(_) => bail!("{} is not a directory", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("looking at {}", path.display())),
    }
}

/// Find the store at `named` fit for a change of its layout, and lock it against every other
/// user: its locks and its layout. `vk`'s own local cache is refused, unless `companion`, and
/// its layout is not changing: a store the change leaves as it is, checked as any other.
fn prepare(selected: &Root, builtin: Option<(u64, u64)>, companion: bool) -> Result<Prepared> {
    let named = &selected.path;
    let root =
        std::fs::canonicalize(named).with_context(|| format!("resolving {}", named.display()))?;
    let m = real_dir(&root)?.with_context(|| format!("{} is no store", named.display()))?;
    let is_builtin = builtin == Some(identity(&m));
    let refuse_builtin = || {
        anyhow::anyhow!(
            "{} is vk's own local cache, which this does not change: an unsharded one stays so, \
             and a new one is sharded",
            named.display()
        )
    };
    if is_builtin && !companion {
        return Err(refuse_builtin());
    }
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if euid != m.uid() {
        bail!(
            "{} belongs to uid {}: run this as its owner, so what it makes is the owner's too",
            named.display(),
            m.uid()
        );
    }
    for (sub, required) in [
        ("blobs", true),
        ("blobs/sha256", true),
        ("blobs/zstd", false),
        ("repos", false),
    ] {
        if real_dir(&root.join(sub))?.is_none() && required {
            bail!("{} is no store: it has no {sub}", named.display());
        }
    }
    if selected.registry.is_none() && exists(&root.join(crate::artifacts::dirs::DIR_LOCKS))? {
        bail!(
            "{} is an artifact store: name it by its registry's --config, so the registry's \
             update state is checked with it",
            named.display()
        );
    }
    let in_use = |e: anyhow::Error| {
        if e.downcast_ref::<layout::Busy>().is_some() {
            e.context(format!(
                "{} is in use: stop every vk-registry and vk using it first",
                named.display()
            ))
        } else {
            e
        }
    };
    let pin = vk_fs::Dir::open(&root).with_context(|| format!("opening {}", named.display()))?;
    let pin = std::sync::Arc::new(pin);
    let held = Held {
        _layout: layout::flock(&pin, layout::LAYOUT_LOCK, Access::Exclusive, false)
            .map_err(in_use)?,
        _gc: layout::flock(&pin, crate::GC_LOCK, Access::Exclusive, false).map_err(in_use)?,
        _store: layout::flock(&pin, crate::STORE_LOCK, Access::Exclusive, false).map_err(in_use)?,
    };
    // The directory locked is the one looked at.
    if real_dir(&root)?.map(|n| identity(&n)) != Some(identity(&m)) {
        bail!("{} changed while it was being locked", named.display());
    }
    let registry = match &selected.registry {
        Some(registry) => Some(crate::hub::state_dir_at(registry)?),
        None => None,
    };
    let states = std::iter::once(crate::hub::state_dir(&pin)).chain(registry);
    let mut pending = false;
    for state in states {
        pending |= crate::hub::update_pending(&state)?;
    }
    if pending {
        bail!(
            "{}: an update of its registry is under way or on trial; change the layout once \
             it is confirmed or rolled back",
            named.display()
        );
    }
    let live = crate::live_leases(&pin)?;
    if live > 0 {
        bail!(
            "{}: {live} live lease(s), each a vk reading the store, maybe a VM's lazy image; \
             stop them first",
            named.display()
        );
    }
    let layout = layout::settled(&pin)?.unwrap_or(Layout::Unsharded);
    if is_builtin && layout == Layout::Migrating {
        return Err(refuse_builtin());
    }
    Ok(Prepared {
        named: named.to_path_buf(),
        root,
        pin,
        layout,
        kept: is_builtin,
        _held: held,
    })
}

/// That the unsharded store at `root` holds only what sharding it moves: plain files in each
/// directory it shards, none of them a change's own, and no sibling tree of one.
fn check_fresh(root: &Path) -> Result<()> {
    for (dir, pool) in sharded_dirs(root, true)? {
        let side = sibling(&dir)?;
        if exists(&side)? {
            bail!(
                "{} is there in a store never sharded; remove it first",
                side.display()
            );
        }
        let Some(_) = real_dir(&dir)? else { continue };
        for e in std::fs::read_dir(&dir).with_context(|| format!("reading {}", dir.display()))? {
            let e = e.with_context(|| format!("reading {}", dir.display()))?;
            let ft = e
                .file_type()
                .with_context(|| format!("looking at {}", e.path().display()))?;
            let name = e.file_name();
            // A file where a shard goes would keep it from being made, as one named as a
            // shard is while it is made would.
            let shard = name
                .to_str()
                .is_some_and(|n| pool.is_shard(n.strip_suffix(SCRATCH).unwrap_or(n)));
            if !ft.is_file() || name == EXCHANGED || shard {
                bail!(
                    "{} is not a file an unsharded store holds; nothing was changed",
                    e.path().display()
                );
            }
        }
    }
    Ok(())
}

/// Every directory the store at `root` shards: its two blob pools, and each repository's
/// markers. A link in the repository tree is refused; so is a sibling tree when `fresh`.
fn sharded_dirs(root: &Path, fresh: bool) -> Result<Vec<(PathBuf, Pool)>> {
    let mut dirs = vec![
        (root.join("blobs/sha256"), Pool::Blobs),
        (root.join("blobs/zstd"), Pool::Blobs),
    ];
    let mut stack = vec![root.join("repos")];
    while let Some(d) = stack.pop() {
        let entries = match std::fs::read_dir(&d) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| format!("reading {}", d.display())),
        };
        for e in entries {
            let e = e.with_context(|| format!("reading {}", d.display()))?;
            let ft = e
                .file_type()
                .with_context(|| format!("looking at {}", e.path().display()))?;
            if ft.is_symlink() {
                bail!("{} is a link; a store holds none there", e.path().display());
            }
            let name = e.file_name();
            let scratch = name.to_str().is_some_and(|n| n.ends_with(SCRATCH));
            if fresh && scratch {
                bail!(
                    "{} is there in a store never sharded; remove it first",
                    e.path().display()
                );
            }
            if !ft.is_dir() {
                continue;
            }
            match name.to_str() {
                Some("blobs") => dirs.push((e.path(), Pool::Markers)),
                Some("tags" | "manifests") => {}
                // The sibling tree of a repository's markers: found again from them.
                Some(n) if n.ends_with(SCRATCH) => {}
                _ => stack.push(e.path()),
            }
        }
    }
    Ok(dirs)
}

/// The sibling tree [`shard_dir`] builds `dir` in.
fn sibling(dir: &Path) -> Result<PathBuf> {
    let name = dir
        .file_name()
        .and_then(|n| n.to_str())
        .context("a directory with no name")?;
    Ok(dir.with_file_name(format!("{name}{SCRATCH}")))
}

fn parent(path: &Path) -> Result<&Path> {
    path.parent()
        .with_context(|| format!("{} has no parent", path.display()))
}

fn exists(p: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(p) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("looking at {}", p.display())),
    }
}

/// Whether `dir` holds a directory.
fn has_subdir(dir: &Path) -> Result<bool> {
    for e in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let e = e.with_context(|| format!("reading {}", dir.display()))?;
        if e.file_type()
            .with_context(|| format!("looking at {}", e.path().display()))?
            .is_dir()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether `name` is staging a writer left, which the closed store no longer finishes, as
/// the store's listings tell it ([`layout::Found::Temp`]): a name not UTF-8 is none.
fn is_staging(name: &std::ffi::OsStr) -> bool {
    name.to_str().is_some_and(|n| n.starts_with(".tmp."))
}

/// Whether `path`, the mark of an exchanged tree, is there: a plain file, never a link.
fn marked(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => Ok(true),
        Ok(_) => bail!("{} is not a plain file", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("looking at {}", path.display())),
    }
}

/// Shard `dir` as `pool` says, resuming where a run before stopped: build its sibling tree,
/// exchange the two, remove the old one. Returns the files it put in a shard.
fn shard_dir(dir: &Path, pool: Pool) -> Result<u64> {
    let side = sibling(dir)?;
    let Some(m) = real_dir(dir)? else {
        if exists(&side)? {
            bail!("{} is there without {}", side.display(), dir.display());
        }
        return Ok(0);
    };
    let owner = (m.mode() & 0o7777, m.gid());
    let mut moved = 0;
    if !marked(&dir.join(EXCHANGED))? {
        if real_dir(&side)?.is_none() {
            // Sharded by a run before, which a release from before may have written to since.
            if has_subdir(dir)? {
                return put_in_place(dir, pool);
            }
            make_dir(&side, owner)?;
            step("made sibling")?;
        } else {
            set_mode(&side, owner)?;
        }
        let mut shards = HashSet::new();
        for e in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
            let e = e.with_context(|| format!("reading {}", dir.display()))?;
            let ft = e
                .file_type()
                .with_context(|| format!("looking at {}", e.path().display()))?;
            if !ft.is_file() {
                bail!("{} is not a plain file", e.path().display());
            }
            let name = e.file_name();
            if is_staging(&name) {
                continue;
            }
            let target = match name.to_str().filter(|n| crate::is_blob_hex(n)) {
                Some(hex) => {
                    let shard = side.join(&hex[..pool.digits()]);
                    if shards.insert(shard.clone()) {
                        match real_dir(&shard)? {
                            Some(_) => set_mode(&shard, owner)?,
                            None => make_dir(&shard, owner)?,
                        }
                        step("made shard")?;
                    }
                    moved += 1;
                    shard.join(hex)
                }
                // No file of the store: kept beside the shards, as gc keeps it.
                None => side.join(&name),
            };
            link_once(&e.path(), &target)?;
            step("linked")?;
        }
        // Every shard, those a run before made included.
        for e in std::fs::read_dir(&side).with_context(|| format!("reading {}", side.display()))? {
            let e = e.with_context(|| format!("reading {}", side.display()))?;
            let ft = e
                .file_type()
                .with_context(|| format!("looking at {}", e.path().display()))?;
            if ft.is_dir() {
                sync(&e.path())?;
            }
        }
        if !marked(&side.join(EXCHANGED))? {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(side.join(EXCHANGED))
                .with_context(|| format!("creating {}", side.join(EXCHANGED).display()))?;
        }
        sync(&side)?;
        step("synced sibling")?;
        exchange(dir, &side)?;
        step("exchanged")?;
    }
    // Exchanged: `dir` is the new tree, and what is beside it the old one.
    sync(parent(dir)?)?;
    step("synced the exchange")?;
    if real_dir(&side)?.is_some() {
        remove_old(&side, dir, pool)?;
        sync(parent(dir)?)?;
        step("removed the old tree")?;
    }
    // What a release from before wrote to it while a run was cut short.
    moved += put_in_place(dir, pool)?;
    std::fs::remove_file(dir.join(EXCHANGED))
        .with_context(|| format!("removing {}", dir.join(EXCHANGED).display()))?;
    step("unmarked")?;
    sync(dir)?;
    step("synced unmarked")?;
    Ok(moved)
}

/// Remove `old`, the tree `new` was exchanged with, once each of its files is found in `new`:
/// at the same inode where `new` puts it, or one of the same bytes. Staging goes without.
fn remove_old(old: &Path, new: &Path, pool: Pool) -> Result<()> {
    for e in std::fs::read_dir(old).with_context(|| format!("reading {}", old.display()))? {
        let e = e.with_context(|| format!("reading {}", old.display()))?;
        let path = e.path();
        let m = std::fs::symlink_metadata(&path)
            .with_context(|| format!("looking at {}", path.display()))?;
        if !m.is_file() {
            bail!(
                "{} is not a plain file; leaving {}",
                path.display(),
                old.display()
            );
        }
        let name = e.file_name();
        if !is_staging(&name) {
            let there = match name.to_str().filter(|n| crate::is_blob_hex(n)) {
                Some(hex) => new.join(pool.rel(hex, true)),
                None => new.join(&name),
            };
            // Its shard a real one: a link could reach a file of the same bytes elsewhere.
            real_dir(parent(&there)?)?
                .with_context(|| format!("{} is gone", parent(&there).unwrap_or(new).display()))?;
            let same = match std::fs::symlink_metadata(&there) {
                Ok(t) if identity(&t) == identity(&m) => true,
                Ok(t) if t.is_file() && same_bytes(&path, &there)? => {
                    keep_newest(&there, std::slice::from_ref(&path))?;
                    true
                }
                Ok(_) => false,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(e) => return Err(e).with_context(|| format!("looking at {}", there.display())),
            };
            if !same {
                bail!(
                    "{} is not at {}; leaving {}",
                    path.display(),
                    there.display(),
                    old.display()
                );
            }
        }
        std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        step("removed an old link")?;
    }
    std::fs::remove_dir(old).with_context(|| format!("removing {}", old.display()))
}

/// Move every digest file in the sharded directory `dir` that is not in its shard into it.
/// Every copy of one digest, and the file in its shard if there is one, must agree before
/// any is moved.
fn put_in_place(dir: &Path, pool: Pool) -> Result<u64> {
    // An optional pool not there holds nothing.
    let Some(m) = real_dir(dir)? else {
        return Ok(0);
    };
    let owner = (m.mode() & 0o7777, m.gid());
    clear_scratch_shards(dir, pool)?;
    let mut groups = BTreeMap::<String, Vec<PathBuf>>::new();
    let listed = vk_fs::Dir::open(dir).with_context(|| format!("opening {}", dir.display()))?;
    layout::each_entry(&listed, pool, true, |e| {
        match e.found {
            layout::Found::Misplaced => groups
                .entry(e.hex.to_string())
                .or_default()
                .push(dir.join(e.rel)),
            layout::Found::Odd => return Err(layout::stray(e, dir)),
            _ => {}
        }
        Ok(std::ops::ControlFlow::Continue(()))
    })?;
    if groups.is_empty() {
        return Ok(0);
    }
    let mut moved = 0;
    for (hex, paths) in &groups {
        let target = dir.join(pool.rel(hex, true));
        let present = exists(&target)?;
        let reference = if present { &target } else { &paths[0] };
        for p in paths.iter().filter(|p| *p != reference) {
            agree(p, reference)?;
        }
    }
    let mut synced = HashSet::new();
    for (hex, paths) in groups {
        let target = dir.join(pool.rel(&hex, true));
        let shard = parent(&target)?.to_path_buf();
        // With the mode and group of `dir`, as a migration makes them, under a name of a
        // change's until it has them: a cut leaves no shard without them.
        if real_dir(&shard)?.is_none() {
            let scratch = sibling(&shard)?;
            make_dir(&scratch, owner)?;
            step("made scratch shard")?;
            std::fs::rename(&scratch, &shard).with_context(|| {
                format!("renaming {} to {}", scratch.display(), shard.display())
            })?;
            step("made shard")?;
        }
        // A shard a run before made, maybe not yet synced into `dir`.
        if synced.insert(shard.clone()) {
            sync(dir)?;
        }
        match std::fs::hard_link(&paths[0], &target) {
            Ok(()) => step("linked")?,
            // Compared again: it may be one of other bytes the first look did not see.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => agree(&paths[0], &target)?,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("linking {} at {}", paths[0].display(), target.display())
                });
            }
        }
        keep_newest(&target, &paths)?;
        sync(&shard)?;
        for p in &paths {
            std::fs::remove_file(p).with_context(|| format!("removing {}", p.display()))?;
            sync(parent(p)?)?;
            step("removed a misplaced file")?;
        }
        moved += paths.len() as u64;
    }
    Ok(moved)
}

/// Remove the shards a cut left under their scratch name in `dir` ([`put_in_place`]), empty
/// as they are until renamed.
fn clear_scratch_shards(dir: &Path, pool: Pool) -> Result<()> {
    for e in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let e = e.with_context(|| format!("reading {}", dir.display()))?;
        let scratch = e
            .file_name()
            .to_str()
            .and_then(|n| n.strip_suffix(SCRATCH))
            .is_some_and(|n| pool.is_shard(n));
        if !scratch {
            continue;
        }
        let path = e.path();
        if real_dir(&path)?.is_none() {
            bail!("{} is not a directory", path.display());
        }
        std::fs::remove_dir(&path).with_context(|| format!("removing {}", path.display()))?;
        step("removed a scratch shard")?;
    }
    Ok(())
}

/// Give `kept` the latest modification time of it and `copies`, the same blob or marker,
/// and sync it: gc and quotas date a file by it, so the copy kept is as recent as any.
fn keep_newest(kept: &Path, copies: &[PathBuf]) -> Result<()> {
    let mtime = |p: &Path| {
        std::fs::symlink_metadata(p)
            .and_then(|m| m.modified())
            .with_context(|| format!("looking at {}", p.display()))
    };
    let own = mtime(kept)?;
    let mut newest = own;
    for c in copies {
        newest = newest.max(mtime(c)?);
    }
    // Its owner dates it through any descriptor, a blob read-only to all included.
    let f = std::fs::File::open(kept).with_context(|| format!("opening {}", kept.display()))?;
    if newest > own {
        f.set_modified(newest)
            .with_context(|| format!("dating {}", kept.display()))?;
    }
    f.sync_all()
        .with_context(|| format!("syncing {}", kept.display()))
}

/// That the files at `a` and `b` are one, or hold the same bytes; nothing is chosen between
/// two that differ.
fn agree(a: &Path, b: &Path) -> Result<()> {
    let (x, y) = (
        std::fs::symlink_metadata(a).with_context(|| format!("looking at {}", a.display()))?,
        std::fs::symlink_metadata(b).with_context(|| format!("looking at {}", b.display()))?,
    );
    if identity(&x) == identity(&y) || (y.is_file() && same_bytes(a, b)?) {
        return Ok(());
    }
    bail!(
        "{} and {} differ; refusing to choose one",
        a.display(),
        b.display()
    )
}

/// Make `dir`, private until it has `want`, the mode and group of the directory it shards:
/// the group the store is shared through comes with it.
fn make_dir(dir: &Path, want: (u32, u32)) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("creating {}", dir.display()))?;
    set_mode(dir, want)
}

/// Give the directory `dir` exactly `want`, a mode and a group, through a descriptor of it:
/// the group first, as changing it may drop the setgid bit.
fn set_mode(dir: &Path, (mode, gid): (u32, u32)) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let d = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)
        .with_context(|| format!("opening {}", dir.display()))?;
    std::os::unix::fs::fchown(&d, None, Some(gid))
        .with_context(|| format!("giving {} group {gid}", dir.display()))?;
    d.set_permissions(std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("setting the mode of {}", dir.display()))?;
    let m = d.metadata()?;
    if (m.mode() & 0o7777, m.gid()) != (mode, gid) {
        bail!(
            "{} has mode {:o} and group {}, not {mode:o} and {gid}: is its owner in that group?",
            dir.display(),
            m.mode() & 0o7777,
            m.gid()
        );
    }
    Ok(())
}

/// Link `from` at `to`, unless `to` is it already, or another file with the same bytes. A
/// file with other bytes there is refused: nothing is replaced.
fn link_once(from: &Path, to: &Path) -> Result<()> {
    match std::fs::hard_link(from, to) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            agree(from, to)?;
            keep_newest(to, &[from.to_path_buf()])?;
            if identity(&std::fs::symlink_metadata(from)?)
                != identity(&std::fs::symlink_metadata(to)?)
            {
                sync_file(to)?;
            }
            Ok(())
        }
        Err(e) => Err(e).with_context(|| format!("linking {} at {}", from.display(), to.display())),
    }
}

/// Whether the files at `a` and `b` hold the same bytes, read in full.
fn same_bytes(a: &Path, b: &Path) -> Result<bool> {
    use std::io::Read;
    let open =
        |p: &Path| std::fs::File::open(p).with_context(|| format!("opening {}", p.display()));
    let (mut a, mut b) = (open(a)?, open(b)?);
    if a.metadata()?.len() != b.metadata()?.len() {
        return Ok(false);
    }
    let (mut x, mut y) = (vec![0u8; 1 << 16], vec![0u8; 1 << 16]);
    loop {
        let n = a.read(&mut x)?;
        if n == 0 {
            return Ok(b.read(&mut y[..1])? == 0);
        }
        b.read_exact(&mut y[..n])?;
        if x[..n] != y[..n] {
            return Ok(false);
        }
    }
}

/// Exchange the directories `dir` and `side`, both real ones, in one rename.
fn exchange(dir: &Path, side: &Path) -> Result<()> {
    for d in [dir, side] {
        real_dir(d)?.with_context(|| format!("{} is gone", d.display()))?;
    }
    let c = |p: &Path| {
        std::ffi::CString::new(p.as_os_str().as_encoded_bytes())
            .with_context(|| format!("{} has a NUL in it", p.display()))
    };
    let (a, b) = (c(dir)?, c(side)?);
    // SAFETY: both paths are NUL-terminated and outlive the call.
    let r = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            a.as_ptr(),
            libc::AT_FDCWD,
            b.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if r != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("exchanging {} with {}", dir.display(), side.display()));
    }
    Ok(())
}

fn sync(dir: &Path) -> Result<()> {
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .with_context(|| format!("syncing {}", dir.display()))
}

fn sync_file(path: &Path) -> Result<()> {
    std::fs::File::open(path)
        .and_then(|f| f.sync_all())
        .with_context(|| format!("syncing {}", path.display()))
}

/// A test's hook on each step of a change.
#[cfg(test)]
type Step = Box<dyn FnMut(&str) -> Result<()>>;

#[cfg(test)]
thread_local! {
    /// What [`step`] runs on this thread: a test stops the change at any of its steps.
    static STEP: std::cell::RefCell<Option<Step>> =
        const { std::cell::RefCell::new(None) };
}

/// A step of a change done: where a test may cut it short.
pub(crate) fn step(_what: &str) -> Result<()> {
    #[cfg(test)]
    return STEP.with(|s| match s.borrow_mut().as_mut() {
        Some(f) => f(_what),
        None => Ok(()),
    });
    #[cfg(not(test))]
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    /// The store directory at `root`, for the layout functions.
    fn pin(root: &Path) -> vk_fs::Dir {
        vk_fs::Dir::open(root).unwrap()
    }
    use std::os::unix::ffi::OsStrExt;

    fn area(name: &str) -> PathBuf {
        let root = crate::testtmp::root().join(format!("migrate-{name}"));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    fn message<T>(r: Result<T>) -> String {
        match r {
            Ok(_) => panic!("succeeded"),
            Err(e) => format!("{e:#}"),
        }
    }

    /// Where no local cache of vk is.
    fn nowhere() -> PathBuf {
        crate::testtmp::root().join("migrate-no-builtin")
    }

    fn alone(roots: &[PathBuf]) -> Vec<Root> {
        roots.iter().cloned().map(Root::alone).collect()
    }

    fn run(roots: &[PathBuf]) -> Result<Vec<Changed>> {
        migrate(&Selected {
            roots: &alone(roots),
            builtin: &nowhere(),
        })
    }

    fn run_repair(roots: &[PathBuf]) -> Result<Vec<Changed>> {
        repair(&Selected {
            roots: &alone(roots),
            builtin: &nowhere(),
        })
    }

    /// Run `f` with [`step`] failing at the step numbered `cut` (from 0), if any; return it
    /// with the steps taken.
    fn cut_at<T>(cut: Option<usize>, f: impl FnOnce() -> T) -> (T, usize) {
        let taken = std::rc::Rc::new(std::cell::Cell::new(0));
        let count = std::rc::Rc::clone(&taken);
        STEP.with(|s| {
            *s.borrow_mut() = Some(Box::new(move |what: &str| {
                let n = count.get();
                count.set(n + 1);
                match Some(n) == cut {
                    true => bail!("injected cut at {n}, after {what}"),
                    false => Ok(()),
                }
            }))
        });
        let r = f();
        STEP.with(|s| *s.borrow_mut() = None);
        (r, taken.get())
    }

    /// Run `f` with [`step`] failing the first time it is told `what`.
    fn cut_after<T>(what: &'static str, f: impl FnOnce() -> T) -> T {
        let mut done = false;
        STEP.with(|s| {
            *s.borrow_mut() = Some(Box::new(move |w: &str| {
                if w == what && !done {
                    done = true;
                    bail!("injected cut after {w}");
                }
                Ok(())
            }))
        });
        let r = f();
        STEP.with(|s| *s.borrow_mut() = None);
        r
    }

    /// Run `f` with `then` run the first time [`step`] is told `what`.
    fn cut_after_with<T>(
        what: &'static str,
        then: impl FnOnce() + 'static,
        f: impl FnOnce() -> T,
    ) -> T {
        let mut then = Some(then);
        STEP.with(|s| {
            *s.borrow_mut() = Some(Box::new(move |w: &str| {
                if w == what
                    && let Some(then) = then.take()
                {
                    then();
                }
                Ok(())
            }))
        });
        let r = f();
        STEP.with(|s| *s.borrow_mut() = None);
        r
    }

    /// What a fixture store holds, to find again once sharded.
    struct Held {
        blobs: Vec<(String, Vec<u8>)>,
        markers: Vec<(&'static str, String)>,
        tag: String,
    }

    /// Non-UTF-8 names, of no file of the store, one as staging is named.
    fn odd_names() -> [&'static std::ffi::OsStr; 2] {
        [
            std::ffi::OsStr::from_bytes(b"\xffnotes"),
            std::ffi::OsStr::from_bytes(b".tmp.\xff"),
        ]
    }

    /// An unsharded store at `root`, as a release from before shards wrote it: blobs in both
    /// pools, markers in three repositories, one inside another and one whose name starts
    /// with a dot, a tagged manifest, abandoned staging, and files that are none of the
    /// store's.
    fn unsharded(root: &Path) -> Held {
        let _unsharded = layout::NewUnsharded::set();
        let store = Store::new(root.to_path_buf()).unwrap();
        assert!(!store.is_sharded());
        let mut held = Held {
            blobs: Vec::new(),
            markers: Vec::new(),
            tag: String::new(),
        };
        for (n, body) in [vec![7u8; 100_000], b"plain".to_vec(), b"other".to_vec()]
            .into_iter()
            .enumerate()
        {
            let hex = crate::sha256_hex_raw(&body);
            store.put_blob(&body).unwrap();
            let repo = ["app", "app/sub", ".private"][n];
            store.record_blob(repo, &hex).unwrap();
            held.markers.push((repo, hex.clone()));
            held.blobs.push((hex, body));
        }
        assert!(
            store.find_blob(&held.blobs[0].0).unwrap().1,
            "one blob a frame"
        );
        let body = br#"{"schemaVersion":2,"layers":[]}"#;
        held.tag = store
            .put_manifest("app", "v1", crate::DEFAULT_MANIFEST_TYPE, body)
            .unwrap();
        std::fs::write(root.join("blobs/sha256/.tmp.1.1"), b"partial").unwrap();
        std::fs::write(root.join("blobs/sha256/notes"), b"mine").unwrap();
        for name in odd_names() {
            std::fs::write(root.join("blobs/sha256").join(name), b"odd").unwrap();
        }
        held
    }

    /// The store at `root` is sharded and holds all of `held`, and nothing of the change is
    /// left.
    fn check(root: &Path, held: &Held) {
        let store = Store::open(root).unwrap().unwrap();
        assert!(store.is_sharded());
        for (hex, body) in &held.blobs {
            assert_eq!(store.get_blob(hex).unwrap().as_deref(), Some(&body[..]));
        }
        for (repo, hex) in &held.markers {
            assert!(store.repo_has_blob(repo, hex), "{repo} {hex}");
        }
        assert!(store.repo_has_manifest("app", &held.tag[7..]));
        let pool = root.join("blobs/sha256");
        assert_eq!(std::fs::read(pool.join("notes")).unwrap(), b"mine");
        for name in odd_names() {
            assert_eq!(std::fs::read(pool.join(name)).unwrap(), b"odd");
        }
        let mut stack = vec![root.join("blobs"), root.join("repos")];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let e = e.unwrap();
                let name = e.file_name();
                let staging = name.to_str().is_some_and(|n| n.starts_with(".tmp."));
                assert!(
                    !name.as_bytes().contains(&b'+') && !staging,
                    "{} left",
                    e.path().display()
                );
                if e.file_type().unwrap().is_dir() {
                    stack.push(e.path());
                }
            }
        }
        store.gc(DAY * 30, DAY, true).unwrap();
    }

    const DAY: std::time::Duration = std::time::Duration::from_secs(86_400);

    /// A change of two stores cut short at any of its steps is finished by the next run, and
    /// a store marked opens only once recorded sharded.
    #[test]
    fn a_change_cut_short_anywhere_is_finished_by_the_next() {
        let fixture = |n: &str| {
            let roots = [area(&format!("cut-{n}-a")), area(&format!("cut-{n}-b"))];
            let held = roots.each_ref().map(|r| unsharded(r));
            (roots, held)
        };
        let (roots, held) = fixture("all");
        let (done, steps) = cut_at(None, || run(&roots));
        // Four blobs, the manifest's among them, and three markers.
        assert_eq!(done.unwrap()[0].files, 7);
        for (root, held) in roots.iter().zip(&held) {
            check(root, held);
        }
        assert!(steps > 20, "{steps} steps");
        for cut in 0..steps {
            let (roots, held) = fixture(&cut.to_string());
            let (first, _) = cut_at(Some(cut), || run(&roots));
            let err = message(first);
            assert!(err.contains(&format!("injected cut at {cut}")), "{err}");
            for root in &roots {
                match (layout::recorded(&pin(root)).unwrap(), Store::open(root)) {
                    (Some(Layout::Migrating), Err(e)) => {
                        assert!(format!("{e:#}").contains("cut short"), "{cut}: {e:#}");
                    }
                    (Some(Layout::Sharded), Ok(s)) => assert!(s.unwrap().is_sharded()),
                    (None, Ok(s)) => assert!(!s.unwrap().is_sharded()),
                    (l, r) => panic!("{cut}: {l:?} opened {:?}", r.map(|_| ())),
                }
            }
            run(&roots).unwrap();
            for (root, held) in roots.iter().zip(&held) {
                check(root, held);
            }
            for root in &roots {
                let _ = std::fs::remove_dir_all(root);
            }
        }
    }

    /// Every file, directory and link below `dir`: its name, mode, and bytes or target.
    fn snapshot(dir: &Path) -> Vec<(PathBuf, u32, Vec<u8>)> {
        use std::os::unix::fs::MetadataExt;
        let mut all = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let path = e.unwrap().path();
                let m = std::fs::symlink_metadata(&path).unwrap();
                let held = if m.is_dir() {
                    stack.push(path.clone());
                    Vec::new()
                } else if m.is_symlink() {
                    let to = std::fs::read_link(&path).unwrap();
                    to.into_os_string().into_encoded_bytes()
                } else {
                    std::fs::read(&path).unwrap()
                };
                all.push((path, m.mode(), held));
            }
        }
        all.sort();
        all
    }

    /// A sharded store is left as it is; a new store is sharded, and migrating it does
    /// nothing either.
    #[test]
    fn a_sharded_store_is_left_as_it_is() {
        let root = area("already");
        drop(Store::new(root.clone()).unwrap());
        let changed = run(std::slice::from_ref(&root)).unwrap();
        assert!(changed[0].already, "{changed:?}");
    }

    /// The change refuses vk's local cache by any of its names, a store in use, one a lease
    /// reads, an artifact store named alone, and a store holding what no unsharded store
    /// holds: none of the stores it was asked for is changed.
    #[test]
    fn what_the_change_refuses_it_leaves_as_it_is() {
        let (root, other) = (area("refused"), area("refused-other"));
        unsharded(&root);
        unsharded(&other);
        let alias = area("refused-alias").join("alias");
        std::os::unix::fs::symlink(&root, &alias).unwrap();
        let both = [other.clone(), alias.clone()];
        let untouched = |why: &str| {
            for r in [&root, &other] {
                assert!(
                    !r.join(layout::LAYOUT_FILE).exists(),
                    "{why}: {}",
                    r.display()
                );
            }
        };
        let err = message(migrate(&Selected {
            roots: &alone(&both),
            builtin: &root,
        }));
        assert!(err.contains("vk's own local cache"), "{err}");
        let err = message(repair(&Selected {
            roots: &alone(&both),
            builtin: &root,
        }));
        assert!(err.contains("vk's own local cache"), "{err}");
        // One that cannot be looked at may be any store.
        let file = area("refused-file").join("f");
        std::fs::write(&file, b"").unwrap();
        let err = message(migrate(&Selected {
            roots: &alone(&both),
            builtin: &file.join("cache"),
        }));
        assert!(err.contains("vk's own local cache"), "{err}");
        untouched("builtin");

        let store = Store::open(&root).unwrap().unwrap();
        assert!(message(run(&both)).contains("is in use"));
        let lock = store.lock_shared().unwrap();
        let lease = store.lease(&lock).unwrap();
        drop(lock);
        drop(store);
        assert!(message(run(&both)).contains("live lease"));
        drop(lease);
        untouched("in use");

        // An artifact store named alone, or by a config whose registry has an update on trial;
        // a store whose own registry has one.
        let artifacts = root.join(crate::artifacts::dirs::DIR_LOCKS);
        std::fs::create_dir(&artifacts).unwrap();
        assert!(message(run(&both)).contains("artifact store"));
        let registry = area("refused-registry");
        unsharded(&registry);
        crate::hub::put_on_trial(&registry);
        let by_config = [
            Root::alone(registry.clone()),
            Root {
                path: root.clone(),
                registry: Some(registry.clone()),
            },
        ];
        let sel = Selected {
            roots: &by_config,
            builtin: &nowhere(),
        };
        assert!(message(migrate(&sel)).contains("on trial"));
        let artifacts_only = Selected {
            roots: &by_config[1..],
            builtin: &nowhere(),
        };
        assert!(message(migrate(&artifacts_only)).contains("on trial"));
        assert!(message(run(std::slice::from_ref(&registry))).contains("on trial"));
        std::fs::remove_dir(&artifacts).unwrap();
        untouched("artifacts");

        // An empty shard beside unsharded blobs, a sibling tree, and links where directories
        // go.
        let pool = root.join("blobs/sha256");
        for (make, undo) in [
            (
                Box::new(|| std::fs::create_dir(pool.join("aa"))) as Box<dyn Fn() -> _>,
                Box::new(|| std::fs::remove_dir(pool.join("aa"))) as Box<dyn Fn() -> _>,
            ),
            (
                Box::new(|| std::fs::create_dir(root.join("blobs/sha256+sharding"))),
                Box::new(|| std::fs::remove_dir(root.join("blobs/sha256+sharding"))),
            ),
            (
                Box::new(|| std::fs::create_dir(root.join("repos/app/blobs+sharding"))),
                Box::new(|| std::fs::remove_dir(root.join("repos/app/blobs+sharding"))),
            ),
            // With no markers beside it, a directory or a file.
            (
                Box::new(|| std::fs::create_dir_all(root.join("repos/new/blobs+sharding"))),
                Box::new(|| std::fs::remove_dir_all(root.join("repos/new"))),
            ),
            (
                Box::new(|| std::fs::write(root.join("repos/app/sub/blobs+sharding"), b"")),
                Box::new(|| std::fs::remove_file(root.join("repos/app/sub/blobs+sharding"))),
            ),
            // Files where shards go, of either width, in the other store, or named as one is
            // while it is made.
            (
                Box::new(|| std::fs::write(other.join("blobs/sha256/ab+sharding"), b"")),
                Box::new(|| std::fs::remove_file(other.join("blobs/sha256/ab+sharding"))),
            ),
            (
                Box::new(|| std::fs::write(other.join("repos/app/blobs/a+sharding"), b"")),
                Box::new(|| std::fs::remove_file(other.join("repos/app/blobs/a+sharding"))),
            ),
            (
                Box::new(|| std::fs::write(other.join("blobs/zstd/ab"), b"")),
                Box::new(|| std::fs::remove_file(other.join("blobs/zstd/ab"))),
            ),
            (
                Box::new(|| std::fs::write(other.join("repos/app/blobs/a"), b"")),
                Box::new(|| std::fs::remove_file(other.join("repos/app/blobs/a"))),
            ),
            (
                Box::new(|| std::os::unix::fs::symlink(&other, root.join("repos/elsewhere"))),
                Box::new(|| std::fs::remove_file(root.join("repos/elsewhere"))),
            ),
        ] {
            make().unwrap();
            let err = message(run(&both));
            assert!(
                err.contains("unsharded store holds")
                    || err.contains("never sharded")
                    || err.contains("is a link"),
                "{err}"
            );
            undo().unwrap();
            untouched("odd");
        }
        // A pool that is a link to a directory elsewhere, whose files stay.
        let elsewhere = area("refused-elsewhere");
        std::fs::write(elsewhere.join("kept"), b"kept").unwrap();
        let zstd = root.join("blobs/zstd");
        std::fs::rename(&zstd, root.join("blobs/zstd.real")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &zstd).unwrap();
        assert!(message(run(&both)).contains("not a directory"));
        assert!(elsewhere.join("kept").exists());
        std::fs::remove_file(&zstd).unwrap();
        std::fs::rename(root.join("blobs/zstd.real"), &zstd).unwrap();
        untouched("link");
        run(&both).unwrap();
    }

    /// A run resumed over a sibling tree a run before left refuses a file of other bytes
    /// where a blob goes, and takes one of the same bytes.
    #[test]
    fn a_resumed_change_refuses_other_bytes() {
        let root = area("resumed");
        let held = unsharded(&root);
        let one = std::slice::from_ref(&root);
        assert!(message(cut_after("made sibling", || run(one))).contains("injected"));
        let hex = crate::sha256_hex_raw(b"plain");
        let side = root.join("blobs/sha256+sharding");
        std::fs::create_dir_all(side.join(&hex[..2])).unwrap();
        std::fs::write(side.join(&hex[..2]).join(&hex), b"PLAIN").unwrap();
        let err = message(run(one));
        assert!(err.contains("differ"), "{err}");
        assert_eq!(
            std::fs::read(root.join("blobs/sha256").join(&hex)).unwrap(),
            b"plain"
        );
        assert!(Store::open(&root).is_err(), "still marked");
        std::fs::write(side.join(&hex[..2]).join(&hex), b"plain").unwrap();
        run(one).unwrap();
        check(&root, &held);
    }

    /// A run resumed after the exchange removes no file of the old tree that it finds only
    /// through a link where a shard goes, and makes no mark through a link.
    #[test]
    fn a_resumed_change_follows_no_link() {
        let root = area("links");
        let held = unsharded(&root);
        let one = std::slice::from_ref(&root);
        assert!(message(cut_after("exchanged", || run(one))).contains("injected"));
        let pool = root.join("blobs/sha256");
        let side = root.join("blobs/sha256+sharding");
        let hex = crate::sha256_hex_raw(b"plain");
        let shard = pool.join(&hex[..2]);
        let elsewhere = area("links-elsewhere");
        std::fs::copy(shard.join(&hex), elsewhere.join(&hex)).unwrap();
        std::fs::rename(&shard, root.join("blobs/kept")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &shard).unwrap();
        let err = message(run(one));
        assert!(err.contains("not a directory"), "{err}");
        assert!(side.join(&hex).exists(), "the old tree's file stays");
        std::fs::remove_file(&shard).unwrap();
        std::fs::rename(root.join("blobs/kept"), &shard).unwrap();
        run(one).unwrap();
        check(&root, &held);

        let root = area("links-mark");
        let held = unsharded(&root);
        let one = std::slice::from_ref(&root);
        assert!(message(cut_after("made sibling", || run(one))).contains("injected"));
        let outside = area("links-mark-outside").join("made");
        let mark = root.join("blobs/sha256+sharding").join(EXCHANGED);
        std::os::unix::fs::symlink(&outside, &mark).unwrap();
        let err = message(run(one));
        assert!(err.contains("not a plain file"), "{err}");
        assert!(!outside.exists());
        std::fs::remove_file(&mark).unwrap();
        run(one).unwrap();
        check(&root, &held);
    }

    /// A run cut short after an exchange puts in its shard what a release from before wrote
    /// to the exchanged directory meanwhile.
    #[test]
    fn a_resumed_change_shards_what_was_written_meanwhile() {
        let root = area("meanwhile");
        let held = unsharded(&root);
        let one = std::slice::from_ref(&root);
        assert!(message(cut_after("exchanged", || run(one))).contains("injected"));
        let late = crate::sha256_hex_raw(b"late");
        std::fs::write(root.join("blobs/sha256").join(&late), b"late").unwrap();
        run(one).unwrap();
        check(&root, &held);
        let store = Store::open(&root).unwrap().unwrap();
        assert_eq!(
            store.get_blob(&late).unwrap().as_deref(),
            Some(&b"late"[..])
        );
    }

    /// A store cut short tells how to finish it: an artifact store by its registry's config.
    #[test]
    fn a_store_cut_short_names_how_to_finish_it() {
        let root = area("hint");
        drop(Store::new(root.clone()).unwrap());
        layout::record(&pin(&root), Layout::Migrating).unwrap();
        let err = message(Store::open(&root).map(|_| ()));
        assert!(err.contains("migrate-layout --root"), "{err}");
        std::fs::create_dir(root.join(crate::artifacts::dirs::DIR_LOCKS)).unwrap();
        let err = message(Store::open(&root).map(|_| ()));
        assert!(err.contains("migrate-layout --config"), "{err}");
    }

    /// A repair keeps the latest date of the copies of a blob, refuses one of other bytes
    /// that appears where it goes once compared, and leaves an unsharded store of a config
    /// as it is.
    #[test]
    fn a_repair_keeps_the_latest_copy_date() {
        let root = area("repair-dates");
        let store = Store::new(root.clone()).unwrap();
        let hex = crate::sha256_hex_raw(b"plain");
        store.put_blob(b"plain").unwrap();
        drop(store);
        let pool = root.join("blobs/sha256");
        let placed = pool.join(&hex[..2]).join(&hex);
        let copy = pool.join(&hex);
        std::fs::copy(&placed, &copy).unwrap();
        let date = |p: &Path, secs: u64| {
            let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs);
            std::fs::File::open(p).unwrap().set_modified(t).unwrap();
        };
        date(&placed, 1_000);
        date(&copy, 2_000);
        let old = area("repair-dates-old");
        unsharded(&old);
        let changed = run_repair(&[old.clone(), root.clone()]).unwrap();
        assert!(changed[0].unsharded && !changed[1].unsharded, "{changed:?}");
        let got = std::fs::metadata(&placed).unwrap().modified().unwrap();
        assert_eq!(
            got,
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(2_000)
        );
        assert!(!copy.exists());

        // Other bytes where it goes, once compared.
        let other = crate::sha256_hex_raw(b"other");
        let shard = pool.join(&other[..2]);
        if shard.exists() {
            std::fs::remove_dir_all(&shard).unwrap();
        }
        let misplaced = pool.join(&other);
        std::fs::write(&misplaced, b"other").unwrap();
        let target = shard.join(&other);
        let after = target.clone();
        let err = message(cut_after_with(
            "made shard",
            move || {
                std::fs::write(&after, b"OTHER").unwrap();
            },
            || run_repair(std::slice::from_ref(&root)),
        ));
        assert!(err.contains("differ"), "{err}");
        assert_eq!(std::fs::read(&misplaced).unwrap(), b"other");
        assert_eq!(std::fs::read(&target).unwrap(), b"OTHER");
    }

    /// A repair of a store with no zstd pool still puts a marker back in its shard.
    #[test]
    fn a_repair_needs_no_zstd_pool() {
        let root = area("repair-no-zstd");
        let store = Store::new(root.clone()).unwrap();
        let hex = crate::sha256_hex_raw(b"plain");
        store.put_blob(b"plain").unwrap();
        store.record_blob("app", &hex).unwrap();
        drop(store);
        std::fs::remove_dir_all(root.join("blobs/zstd")).unwrap();
        let markers = root.join("repos/app/blobs");
        std::fs::rename(markers.join(&hex[..1]).join(&hex), markers.join(&hex)).unwrap();
        assert_eq!(run_repair(std::slice::from_ref(&root)).unwrap()[0].files, 1);
        assert!(markers.join(&hex[..1]).join(&hex).exists());
    }

    /// Shards are made with the mode of the directory they shard, the setgid bit a group
    /// shares the store through included: by a migration, a sibling tree a run before left
    /// included; by a repair, cut short or not; and by a resumed migration, for what a release
    /// from before wrote meanwhile.
    #[test]
    fn shards_keep_the_mode_of_their_directory() {
        use std::os::unix::fs::PermissionsExt;
        // Another group of this user's than its parent's, if it has one.
        let shared = |root: &Path| {
            let pool = root.join("blobs/sha256");
            let parent_gid = std::fs::metadata(root).unwrap().gid();
            let mut groups = vec![0 as libc::gid_t; 256];
            // SAFETY: the buffer holds as many entries as the length passed.
            let n = unsafe { libc::getgroups(groups.len() as libc::c_int, groups.as_mut_ptr()) };
            let gid = groups[..usize::try_from(n).unwrap_or(0)]
                .iter()
                .copied()
                .find(|g| *g != parent_gid)
                .unwrap_or(parent_gid);
            std::os::unix::fs::chown(&pool, None, Some(gid)).unwrap();
            std::fs::set_permissions(&pool, std::fs::Permissions::from_mode(0o2750)).unwrap();
            (pool, gid)
        };
        let check_mode = |dirs: &[PathBuf], gid: u32| {
            for dir in dirs {
                let m = std::fs::metadata(dir).unwrap();
                assert_eq!(m.permissions().mode() & 0o7777, 0o2750, "{}", dir.display());
                assert_eq!(m.gid(), gid, "{}", dir.display());
            }
        };
        // A blob of `pool` whose shard is not there yet, written where a release from before
        // writes it.
        let unsharded_write = |pool: &Path| {
            let (hex, body) = (0u32..)
                .map(|n| format!("late {n}").into_bytes())
                .map(|b| (crate::sha256_hex_raw(&b), b))
                .find(|(hex, _)| !pool.join(&hex[..2]).exists())
                .unwrap();
            std::fs::write(pool.join(&hex), body).unwrap();
            pool.join(&hex[..2])
        };

        let root = area("mode");
        unsharded(&root);
        let (pool, gid) = shared(&root);
        let one = std::slice::from_ref(&root);
        assert!(message(cut_after("made sibling", || run(one))).contains("injected"));
        let side = root.join("blobs/sha256+sharding");
        std::fs::set_permissions(&side, std::fs::Permissions::from_mode(0o700)).unwrap();
        run(one).unwrap();
        let hex = crate::sha256_hex_raw(b"plain");
        check_mode(&[pool.clone(), pool.join(&hex[..2])], gid);

        let shard = unsharded_write(&pool);
        assert!(message(cut_after("made scratch shard", || run_repair(one))).contains("injected"));
        assert!(!shard.exists());
        assert_eq!(run_repair(one).unwrap()[0].files, 1);
        check_mode(std::slice::from_ref(&shard), gid);
        assert!(!sibling(&shard).unwrap().exists(), "the scratch shard went");

        let root = area("mode-resumed");
        unsharded(&root);
        let (pool, gid) = shared(&root);
        let one = std::slice::from_ref(&root);
        assert!(message(cut_after("exchanged", || run(one))).contains("injected"));
        let shard = unsharded_write(&pool);
        run(one).unwrap();
        check_mode(&[pool, shard], gid);
    }

    /// A store sharded already, before one still to shard, has what a release from before
    /// wrote to it outside its shards put back before the other is recorded sharded.
    #[test]
    fn a_sharded_store_after_one_to_shard_is_put_back_first() {
        let roots = [area("partner-last-a"), area("partner-last-b")];
        let held = unsharded(&roots[0]);
        let store = Store::new(roots[1].clone()).unwrap();
        assert!(store.is_sharded());
        drop(store);
        let late = crate::sha256_hex_raw(b"late");
        std::fs::write(roots[1].join("blobs/sha256").join(&late), b"late").unwrap();
        let err = message(cut_after("recorded sharded", || run(&roots)));
        assert!(err.contains("injected"), "{err}");
        assert_eq!(
            layout::recorded(&pin(&roots[0])).unwrap(),
            Some(Layout::Sharded)
        );
        check(&roots[0], &held);
        let store = Store::open(&roots[1]).unwrap().unwrap();
        assert_eq!(
            store.get_blob(&late).unwrap().as_deref(),
            Some(&b"late"[..])
        );
    }

    /// A change of two stores cut short once the first is recorded sharded puts back into its
    /// shards what a release from before wrote to that one meanwhile.
    #[test]
    fn a_resumed_change_of_two_stores_shards_what_was_written_to_the_first() {
        let roots = [area("partner-a"), area("partner-b")];
        let held = roots.each_ref().map(|r| unsharded(r));
        assert!(message(cut_after("recorded sharded", || run(&roots))).contains("injected"));
        assert_eq!(
            layout::recorded(&pin(&roots[0])).unwrap(),
            Some(Layout::Sharded)
        );
        assert_eq!(
            layout::recorded(&pin(&roots[1])).unwrap(),
            Some(Layout::Migrating)
        );
        let late = crate::sha256_hex_raw(b"late");
        std::fs::write(roots[0].join("blobs/sha256").join(&late), b"late").unwrap();
        std::fs::write(roots[0].join("repos/app/blobs").join(&late), b"").unwrap();
        let changed = run(&roots).unwrap();
        assert!(changed[0].already && changed[0].files == 2, "{changed:?}");
        for (root, held) in roots.iter().zip(&held) {
            check(root, held);
        }
        let store = Store::open(&roots[0]).unwrap().unwrap();
        assert_eq!(
            store.get_blob(&late).unwrap().as_deref(),
            Some(&b"late"[..])
        );
        assert!(store.repo_has_blob("app", &late));
    }

    /// A config whose image store is vk's own local cache, sharded or not, has its artifact
    /// store sharded or repaired beside it, the cache left as it is and checked all the same;
    /// the cache named alone is refused.
    #[test]
    fn a_config_on_vks_own_cache_changes_only_its_artifact_store() {
        for sharded in [false, true] {
            let image = area(&format!("builtin-image-{sharded}"));
            if sharded {
                misplaced(&image);
            } else {
                unsharded(&image);
            }
            let artifacts = area(&format!("builtin-artifacts-{sharded}"));
            let held = unsharded(&artifacts);
            std::fs::create_dir(artifacts.join(crate::artifacts::dirs::DIR_LOCKS)).unwrap();
            let roots = [
                Root::alone(image.clone()),
                Root {
                    path: artifacts.clone(),
                    registry: Some(image.clone()),
                },
            ];
            let sel = Selected {
                roots: &roots,
                builtin: &image,
            };
            let alone = Selected {
                roots: &roots[..1],
                builtin: &image,
            };
            let cache = || {
                let mut there = snapshot(&image);
                there.retain(|(path, _, _)| !path.to_string_lossy().ends_with(".lock"));
                there
            };
            let before = cache();
            let changed = migrate(&sel).unwrap();
            assert!(changed[0].kept && changed[1].files == 7, "{changed:?}");
            assert_eq!(cache(), before);
            check(&artifacts, &held);
            assert!(message(migrate(&alone)).contains("vk's own local cache"));

            let hex = crate::sha256_hex_raw(b"plain");
            let pool = artifacts.join("blobs/sha256");
            std::fs::rename(pool.join(&hex[..2]).join(&hex), pool.join(&hex)).unwrap();
            let changed = repair(&sel).unwrap();
            assert!(changed[0].kept && changed[1].files == 1, "{changed:?}");
            assert_eq!(cache(), before);
            assert!(pool.join(&hex[..2]).join(&hex).exists());
            assert!(message(repair(&alone)).contains("vk's own local cache"));

            // Its locks and its registry's update state still count.
            let image_store = Store::open(&image).unwrap().unwrap();
            assert!(message(repair(&sel)).contains("is in use"));
            drop(image_store);
            crate::hub::put_on_trial(&image);
            assert!(message(repair(&sel)).contains("on trial"));
        }
    }

    /// A sharded store with a blob moved out of its shard, a copy of another beside it, and a
    /// marker in another digest's shard, as gc and repository deletes refuse past.
    fn misplaced(root: &Path) -> (String, String) {
        let store = Store::new(root.to_path_buf()).unwrap();
        let hex = crate::sha256_hex_raw(b"plain");
        store.put_blob(b"plain").unwrap();
        store.record_blob("app", &hex).unwrap();
        let other = crate::sha256_hex_raw(b"other");
        store.put_blob(b"other").unwrap();
        drop(store);
        let pool = root.join("blobs/sha256");
        std::fs::rename(pool.join(&hex[..2]).join(&hex), pool.join(&hex)).unwrap();
        std::fs::copy(pool.join(&other[..2]).join(&other), pool.join(&other)).unwrap();
        let markers = root.join("repos/app/blobs");
        let wrong = if &hex[..1] == "0" { "1" } else { "0" };
        std::fs::create_dir_all(markers.join(wrong)).unwrap();
        std::fs::rename(
            markers.join(&hex[..1]).join(&hex),
            markers.join(wrong).join(&hex),
        )
        .unwrap();
        (hex, other)
    }

    fn gc(root: &Path) -> Result<()> {
        Store::open(root)
            .unwrap()
            .unwrap()
            .gc(DAY, DAY, true)
            .map(|_| ())
    }

    /// `--repair` puts a blob or a marker found outside its shard into it, takes a copy of the
    /// same bytes for the same blob, refuses one of other bytes, and, cut short anywhere, is
    /// finished by the next run.
    #[test]
    fn a_repair_puts_back_in_place_what_gc_refuses() {
        let root = area("repair");
        let (hex, other) = misplaced(&root);
        let pool = root.join("blobs/sha256");
        assert!(message(gc(&root)).contains("not where the store's layout puts it"));
        let one = std::slice::from_ref(&root);
        let (changed, steps) = cut_at(None, || run_repair(one));
        assert_eq!(changed.unwrap()[0].files, 3);
        let store = Store::open(&root).unwrap().unwrap();
        assert_eq!(
            store.get_blob(&hex).unwrap().as_deref(),
            Some(&b"plain"[..])
        );
        assert!(store.repo_has_blob("app", &hex));
        assert!(!pool.join(&other).exists());
        drop(store);
        gc(&root).unwrap();

        std::fs::write(pool.join(&other), b"OTHER").unwrap();
        let err = message(run_repair(one));
        assert!(err.contains("differ"), "{err}");
        assert!(pool.join(&other).exists());

        for cut in 0..steps {
            let root = area(&format!("repair-cut-{cut}"));
            let (hex, _) = misplaced(&root);
            let one = std::slice::from_ref(&root);
            let err = message(cut_at(Some(cut), || run_repair(one)).0);
            assert!(err.contains(&format!("injected cut at {cut}")), "{err}");
            run_repair(one).unwrap();
            gc(&root).unwrap();
            let store = Store::open(&root).unwrap().unwrap();
            assert_eq!(
                store.get_blob(&hex).unwrap().as_deref(),
                Some(&b"plain"[..])
            );
            assert!(store.repo_has_blob("app", &hex));
            drop(store);
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    /// Copies of one blob in two wrong shards that differ are refused before either is moved,
    /// whichever is listed first.
    #[test]
    fn a_repair_chooses_between_no_copies_that_differ() {
        for (first, second) in [(&b"plain"[..], &b"PLAIN"[..]), (b"PLAIN", b"plain")] {
            let root = area("repair-differ");
            let store = Store::new(root.clone()).unwrap();
            let hex = crate::sha256_hex_raw(b"plain");
            store.put_blob(b"plain").unwrap();
            drop(store);
            let pool = root.join("blobs/sha256");
            std::fs::remove_file(pool.join(&hex[..2]).join(&hex)).unwrap();
            let wrong: Vec<_> = ["00", "ff"]
                .into_iter()
                .filter(|s| *s != &hex[..2])
                .take(2)
                .collect();
            let (a, b) = (pool.join(wrong[0]).join(&hex), pool.join(hex.clone()));
            std::fs::create_dir_all(a.parent().unwrap()).unwrap();
            std::fs::write(&a, first).unwrap();
            std::fs::write(&b, second).unwrap();
            let err = message(run_repair(std::slice::from_ref(&root)));
            assert!(err.contains("differ"), "{err}");
            assert_eq!(std::fs::read(&a).unwrap(), first);
            assert_eq!(std::fs::read(&b).unwrap(), second);
            assert!(!pool.join(&hex[..2]).join(&hex).exists());
        }
    }

    /// A lease released while the leases are listed is skipped, and the others still count.
    #[test]
    fn a_lease_released_while_listed_hides_no_other() {
        let root = area("leases");
        let store = Store::new(root.clone()).unwrap();
        let lock = store.lock_shared().unwrap();
        let kept = store.lease(&lock).unwrap();
        let mut released = Some(store.lease(&lock).unwrap());
        drop(lock);
        STEP.with(|s| {
            *s.borrow_mut() = Some(Box::new(move |what: &str| {
                if what == "listed leases" {
                    drop(released.take());
                }
                Ok(())
            }))
        });
        let live = crate::live_leases(&pin(&root));
        STEP.with(|s| *s.borrow_mut() = None);
        assert_eq!(live.unwrap(), 1);
        drop(kept);
        assert_eq!(crate::live_leases(&pin(&root)).unwrap(), 0);
    }
}
