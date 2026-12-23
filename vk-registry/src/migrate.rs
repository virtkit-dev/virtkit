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
//! Each store is named by its path, resolved once: every root is opened, and locked, before
//! any is changed, and all that follows is below the directories opened. A path found to name
//! another directory meanwhile fails the run, once every store it marked is finished in the
//! directory it was opened in. A directory below a root that is replaced while it is being
//! exchanged stops the run at once, and leaves the store marked and everything in place.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use vk_fs::{At, Dir, Held, Kind, Named, Open, Stat};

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
    /// What each root opened runs at its [`step`]s.
    #[cfg(test)]
    pub(crate) hooks: vk_fs::Hooks,
}

/// The suffix of the sibling tree a directory is rebuilt in: `+` is in no repository name.
const SCRATCH: &str = "+sharding";

/// The file in a rebuilt tree that tells it from the directory it replaces: in the sibling
/// tree until the exchange, in the directory from then until the old tree is gone.
const EXCHANGED: &str = "+sharded";

/// The locks a change holds on one store, from before it reads it to after it is done.
struct Locks {
    _layout: vk_fs::LockFile,
    _gc: vk_fs::LockFile,
    _store: vk_fs::LockFile,
}

/// A store found fit for a change, locked.
struct Prepared {
    /// As named, for what is reported.
    named: PathBuf,
    /// The directory locked and changed, whatever `named` names by now.
    root: Arc<Dir>,
    layout: Layout,
    /// `vk`'s own local cache, sharded or not, which the change leaves as it is.
    kept: bool,
    /// `named` was seen to name another directory, or nothing.
    displaced: bool,
    _locks: Locks,
}

impl Prepared {
    /// Look at what `named` names now. A lookup that fails tells nothing: the one at the end
    /// of the run counts ([`settle`]).
    fn look(&mut self) {
        self.displaced |= matches!(self.root.names(&self.named), Named::Elsewhere | Named::Gone);
    }
}

/// Shard the unsharded stores `sel` names, or finish sharding them, once every one of them is
/// found fit for it: none is `vk`'s own local cache, each is this user's, none is in use or
/// the store of a registry whose update is on trial, and each unsharded one holds only what
/// sharding moves.
pub fn migrate(sel: &Selected<'_>) -> Result<Vec<Changed>> {
    let mut stores = prepare_all(sel)?;
    let done = migrate_all(&mut stores);
    settle(&mut stores, done)
}

fn migrate_all(stores: &mut [Prepared]) -> Result<Vec<Changed>> {
    for s in stores.iter().filter(|s| !s.kept) {
        match s.layout {
            Layout::Unsharded => check_fresh(&s.root)?,
            // A run cut short may have left the marker unsynced.
            Layout::Migrating | Layout::Sharded => resync(&s.root)?,
        }
    }
    let mut changed: Vec<Changed> = stores
        .iter()
        .map(|s| Changed {
            root: s.named.clone(),
            already: s.layout == Layout::Sharded,
            kept: s.kept,
            ..Changed::default()
        })
        .collect();
    // Every store found fit before any is marked; none once a path was replaced, as the run
    // then fails.
    for i in 0..stores.len() {
        stores.iter_mut().for_each(Prepared::look);
        if stores.iter().any(|s| s.displaced) {
            break;
        }
        let s = &mut stores[i];
        if s.layout == Layout::Unsharded && !s.kept {
            layout::record(&s.root, Layout::Migrating)?;
            s.layout = Layout::Migrating;
            step(&s.root, "recorded migrating")?;
        }
    }
    // A store sharded beside one still to shard, by a run cut short maybe: a release from
    // before may have written to it since, outside its shards. Put back before any other is
    // recorded sharded, so a run cut short after that leaves one still to shard, and the next
    // run puts back again.
    let partial = stores
        .iter()
        .any(|s| !s.kept && s.layout != Layout::Sharded);
    for (s, c) in stores.iter().zip(&mut changed) {
        if c.already && !s.kept && partial {
            c.files += put_back(&s.root)?;
        }
    }
    for (s, c) in stores.iter_mut().zip(&mut changed) {
        if s.layout != Layout::Migrating {
            continue;
        }
        let dirs = sharded_dirs(&s.root, false)?;
        let mut done = Vec::with_capacity(dirs.len());
        for (rel, pool) in &dirs {
            let (moved, is) = shard_dir(&s.root, rel, *pool)?;
            c.files += moved;
            done.push(is);
        }
        // Whatever a run before left unsynced, in each directory as it was sharded: one put
        // in its place since may not be.
        for ((rel, _), was) in dirs.iter().zip(done) {
            let at = s.root.at(rel);
            let dir = dir_at(&at)?;
            let is = dir.as_ref().map(identity).transpose()?;
            let kept = match (&is, &was) {
                (Some(is), Some(was)) => is.same(was),
                (None, None) => true,
                _ => false,
            };
            if !kept {
                return Err(replaced(&at));
            }
            if let Some(dir) = dir {
                sync(&dir)?;
                sync(parent(&at)?.dir())?;
            }
        }
        step(&s.root, "synced the store")?;
        s.look();
        layout::record(&s.root, Layout::Sharded)?;
        s.layout = Layout::Sharded;
        step(&s.root, "recorded sharded")?;
    }
    Ok(changed)
}

/// Put every blob and marker the sharded stores `sel` names hold outside their shard into
/// it, found fit as [`migrate`] finds them.
pub fn repair(sel: &Selected<'_>) -> Result<Vec<Changed>> {
    let mut stores = prepare_all(sel)?;
    let done = repair_all(&stores);
    settle(&mut stores, done)
}

fn repair_all(stores: &[Prepared]) -> Result<Vec<Changed>> {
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
    for s in stores {
        let mut c = Changed {
            root: s.named.clone(),
            unsharded: s.layout == Layout::Unsharded,
            kept: s.kept,
            ..Changed::default()
        };
        if !c.unsharded && !c.kept {
            c.files = put_back(&s.root)?;
        }
        changed.push(c);
    }
    Ok(changed)
}

/// What a run on `stores` answers, `done` as the run left them: an error if a store's path
/// does not name the directory it worked in, or cannot be looked at.
fn settle(stores: &mut [Prepared], done: Result<Vec<Changed>>) -> Result<Vec<Changed>> {
    let mut lost = Vec::new();
    for s in stores {
        let why = match s.root.names(&s.named) {
            Named::Here | Named::Unknown(_) if s.displaced => None,
            Named::Here => continue,
            Named::Unknown(e) => Some(format!("cannot be looked at any more ({e})")),
            Named::Elsewhere | Named::Gone => None,
        };
        let why = why
            .as_deref()
            .unwrap_or("no longer names the directory it did when this started");
        let state = match s.layout {
            Layout::Sharded => "sharded",
            Layout::Unsharded => "left unsharded",
            Layout::Migrating => "marked as being sharded, for a run on it to finish",
        };
        lost.push(format!(
            "{} {why}; the directory it named then, wherever it is now, is {state}",
            s.named.display()
        ));
    }
    match (done, lost.is_empty()) {
        (done, true) => done,
        (Ok(_), false) => bail!("{}", lost.join("; ")),
        (Err(e), false) => Err(e.context(lost.join("; "))),
    }
}

/// Sync the layout file of the store at `root` and its entry: a run before may have been cut
/// short between writing it and syncing it.
fn resync(root: &Dir) -> Result<()> {
    let at = root.at(layout::LAYOUT_FILE);
    at.sync().with_context(|| format!("syncing {at}"))?;
    sync(root)?;
    step(root, "resynced the layout")
}

/// [`prepare`] every store `sel` names, refusing `vk`'s own local cache, except as the image
/// store of a config, which the change leaves as it is. Every root is opened
/// before any is looked at, and still named by its path once all are locked.
fn prepare_all(sel: &Selected<'_>) -> Result<Vec<Prepared>> {
    // A cache not there is none to refuse; one that cannot be looked at may be any store.
    let builtin = match Dir::open(sel.builtin) {
        Ok(dir) => Some(dir),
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
    let mut pins = Vec::new();
    for root in sel.roots {
        let dir =
            Dir::open(&root.path).with_context(|| format!("opening {}", root.path.display()))?;
        #[cfg(test)]
        let dir = dir.with_hooks(sel.hooks.clone());
        pins.push(Arc::new(dir));
    }
    let mut out = Vec::new();
    for (root, pin) in sel.roots.iter().zip(&pins) {
        let companion = sel
            .roots
            .iter()
            .any(|r| r.registry.as_deref() == Some(root.path.as_path()));
        let registry = match &root.registry {
            Some(registry) => Some(
                match sel
                    .roots
                    .iter()
                    .zip(&pins)
                    .find(|(r, _)| r.path == *registry)
                {
                    Some((_, pin)) => crate::hub::state_dir(pin),
                    None => crate::hub::state_dir_at(registry)?,
                },
            ),
            None => None,
        };
        out.push(prepare(root, pin, registry, builtin.as_ref(), companion)?);
    }
    for s in &out {
        match s.root.names(&s.named) {
            Named::Here => {}
            Named::Unknown(e) => {
                return Err(e).with_context(|| format!("looking at {} again", s.named.display()));
            }
            Named::Elsewhere | Named::Gone => bail!(
                "{} names another directory than when it was opened, or none; nothing was changed",
                s.named.display()
            ),
        }
    }
    Ok(out)
}

/// The directory at `at`, or `None` if there is nothing there: a link to one is refused.
fn dir_at(at: &At<'_>) -> Result<Option<Dir>> {
    match at.base().dir(at.rel()) {
        Ok(dir) => Ok(Some(dir)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) || vk_fs::is_refused_link(&e) => {
            Err(e).with_context(|| format!("{at} is not a directory"))
        }
        Err(e) => Err(e).with_context(|| format!("opening {at}")),
    }
}

/// Find the store at `root`, opened as `selected` names it, fit for a change of its layout,
/// and lock it against every other user: its locks and its layout. `registry` is where the
/// registry that serves it as its artifact store keeps its update state. `vk`'s own local
/// cache is refused, unless `companion`, and its layout is not changing: a store the change
/// leaves as it is, checked as any other.
fn prepare(
    selected: &Root,
    root: &Arc<Dir>,
    registry: Option<crate::cachehome::ServerDir>,
    builtin: Option<&Dir>,
    companion: bool,
) -> Result<Prepared> {
    let named = &selected.path;
    let looking = || format!("looking at {}", named.display());
    let is_builtin = match builtin {
        Some(b) => root.same(b).with_context(looking)?,
        None => false,
    };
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
    let owner = root.stat().with_context(looking)?.uid;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if euid != owner {
        bail!(
            "{} belongs to uid {owner}: run this as its owner, so what it makes is the owner's \
             too",
            named.display()
        );
    }
    for (sub, required) in [
        ("blobs", true),
        ("blobs/sha256", true),
        ("blobs/zstd", false),
        ("repos", false),
    ] {
        if dir_at(&root.at(sub))?.is_none() && required {
            bail!("{} is no store: it has no {sub}", named.display());
        }
    }
    if selected.registry.is_none() && exists(&root.at(crate::artifacts::dirs::DIR_LOCKS))? {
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
    let locks = Locks {
        _layout: layout::flock(root, layout::LAYOUT_LOCK, Access::Exclusive, false)
            .map_err(in_use)?,
        _gc: layout::flock(root, crate::GC_LOCK, Access::Exclusive, false).map_err(in_use)?,
        _store: layout::flock(root, crate::STORE_LOCK, Access::Exclusive, false).map_err(in_use)?,
    };
    let states = std::iter::once(crate::hub::state_dir(root)).chain(registry);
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
    let live = crate::live_leases(root)?;
    if live > 0 {
        bail!(
            "{}: {live} live lease(s), each a vk reading the store, maybe a VM's lazy image; \
             stop them first",
            named.display()
        );
    }
    let layout = layout::settled(root)?.unwrap_or(Layout::Unsharded);
    if is_builtin && layout == Layout::Migrating {
        return Err(refuse_builtin());
    }
    Ok(Prepared {
        named: named.to_path_buf(),
        root: Arc::clone(root),
        layout,
        kept: is_builtin,
        displaced: false,
        _locks: locks,
    })
}

/// Every entry of `dir`, each with its name in it, to `each`.
fn each_in(dir: &Dir, mut each: impl FnMut(&At<'_>, &vk_fs::DirEntry) -> Result<()>) -> Result<()> {
    let shown = dir.shown().display();
    for e in dir.entries().with_context(|| format!("reading {shown}"))? {
        let e = e.with_context(|| format!("reading {shown}"))?;
        each(&dir.at(e.name()), &e)?;
    }
    Ok(())
}

/// That the unsharded store at `root` holds only what sharding it moves: plain files in each
/// directory it shards, none of them a change's own, and no sibling tree of one.
fn check_fresh(root: &Dir) -> Result<()> {
    for (rel, pool) in sharded_dirs(root, true)? {
        let side = root.at(sibling(&rel)?);
        if exists(&side)? {
            bail!("{side} is there in a store never sharded; remove it first");
        }
        let Some(dir) = dir_at(&root.at(rel))? else {
            continue;
        };
        each_in(&dir, |at, e| {
            // A file where a shard goes would keep it from being made, as one named as a
            // shard is while it is made would.
            let shard = e
                .name()
                .to_str()
                .is_some_and(|n| pool.is_shard(n.strip_suffix(SCRATCH).unwrap_or(n)));
            if e.kind() != Kind::File || e.name() == EXCHANGED || shard {
                bail!("{at} is not a file an unsharded store holds; nothing was changed");
            }
            Ok(())
        })?;
    }
    Ok(())
}

/// The name below `root` of every directory a store shards: its two blob pools, and each
/// repository's markers. A link in the repository tree is refused; so is a sibling tree when
/// `fresh`.
fn sharded_dirs(root: &Dir, fresh: bool) -> Result<Vec<(PathBuf, Pool)>> {
    let mut dirs = vec![
        (PathBuf::from("blobs/sha256"), Pool::Blobs),
        (PathBuf::from("blobs/zstd"), Pool::Blobs),
    ];
    let mut stack = vec![PathBuf::from("repos")];
    while let Some(rel) = stack.pop() {
        let Some(dir) = dir_at(&root.at(&rel))? else {
            continue;
        };
        each_in(&dir, |at, e| {
            if e.kind() == Kind::Symlink {
                bail!("{at} is a link; a store holds none there");
            }
            let name = e.name().to_str();
            if fresh && name.is_some_and(|n| n.ends_with(SCRATCH)) {
                bail!("{at} is there in a store never sharded; remove it first");
            }
            if e.kind() != Kind::Dir {
                return Ok(());
            }
            match name {
                Some("blobs") => dirs.push((rel.join("blobs"), Pool::Markers)),
                Some("tags" | "manifests") => {}
                // The sibling tree of a repository's markers: found again from them.
                Some(n) if n.ends_with(SCRATCH) => {}
                _ => stack.push(rel.join(e.name())),
            }
            Ok(())
        })?;
    }
    Ok(dirs)
}

/// The name of the sibling tree [`shard_dir`] builds `dir` in.
fn sibling(dir: &Path) -> Result<PathBuf> {
    let name = dir
        .file_name()
        .and_then(|n| n.to_str())
        .context("a directory with no name")?;
    Ok(dir.with_file_name(format!("{name}{SCRATCH}")))
}

/// `at` with the directory it is in, held.
fn parent(at: &At<'_>) -> Result<Held> {
    at.pin_parent()
        .with_context(|| format!("opening the directory {at} is in"))
}

fn stat(at: &At<'_>) -> Result<Stat> {
    at.stat().with_context(|| format!("looking at {at}"))
}

fn exists(at: &At<'_>) -> Result<bool> {
    at.exists().with_context(|| format!("looking at {at}"))
}

/// Whether `dir` holds a directory.
fn has_subdir(dir: &Dir) -> Result<bool> {
    let mut found = false;
    each_in(dir, |_, e| {
        found |= e.kind() == Kind::Dir;
        Ok(())
    })?;
    Ok(found)
}

/// Whether `name` is staging a writer left, which the closed store no longer finishes, as
/// the store's listings tell it ([`layout::Found::Temp`]): a name not UTF-8 is none.
fn is_staging(name: &std::ffi::OsStr) -> bool {
    name.to_str().is_some_and(|n| n.starts_with(".tmp."))
}

/// Whether the tree `dir` bears the mark of an exchanged one: a plain file, never a link.
fn marked(dir: &Dir) -> Result<bool> {
    let at = dir.at(EXCHANGED);
    match at.stat() {
        Ok(m) if m.is_file() => Ok(true),
        Ok(_) => bail!("{at} is not a plain file"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("looking at {at}")),
    }
}

/// The mode and group of `dir`, for what is made beside or in it.
fn owner(dir: &Dir) -> Result<(u32, u32)> {
    let m = dir
        .stat()
        .with_context(|| format!("looking at {}", dir.shown().display()))?;
    Ok((m.mode & 0o7777, m.gid))
}

/// Which directory `dir` is ([`Stat::same`]).
fn identity(dir: &Dir) -> Result<Stat> {
    dir.stat()
        .with_context(|| format!("looking at {}", dir.shown().display()))
}

fn replaced(at: &dyn std::fmt::Display) -> anyhow::Error {
    anyhow::anyhow!("{at} was replaced while its store was changed; nothing more was changed")
}

/// That `at` still names the directory `dir`, looked at now.
fn check_names(at: &Held, dir: &Dir) -> Result<()> {
    if !(at.binds(dir)).with_context(|| format!("looking at {}", at.display()))? {
        return Err(replaced(&at.display()));
    }
    Ok(())
}

/// Shard the directory `rel` below `root` as `pool` says, resuming where a run before
/// stopped: build its sibling tree, exchange the two, remove the old one. Returns the files
/// it put in a shard, and which directory it left there, if any. Both trees and the directory
/// they are in are held throughout, so a name replaced meanwhile, any above them below `root`
/// included, stops it before it removes anything more.
fn shard_dir(root: &Dir, rel: &Path, pool: Pool) -> Result<(u64, Option<Stat>)> {
    let at = parent(&root.at(rel))?;
    let side_at = at.dir().hold(sibling(Path::new(at.name()))?.as_os_str());
    let (at_shown, side_shown) = (at.display(), side_at.display());
    let side = dir_at(&side_at.at()?)?;
    let Some(dir) = dir_at(&at.at()?)? else {
        if side.is_some() {
            bail!("{side_shown} is there without {at_shown}");
        }
        return Ok((0, None));
    };
    // That the store finds `there` at `rel`, and `beside` in the sibling's place.
    let named = |there: &Dir, beside: Option<&Dir>| {
        let at = parent(&root.at(rel))?;
        check_names(&at, there)?;
        beside.map_or(Ok(()), |b| check_names(&at.dir().hold(side_at.name()), b))
    };
    let mut moved = 0;
    let (new, old) = if marked(&dir)? {
        if let Some(side) = &side
            && marked(side)?
        {
            bail!("both {at_shown} and {side_shown} are marked as the new tree");
        }
        (dir, side)
    } else {
        let owner = owner(&dir)?;
        let side = match side {
            Some(side) => {
                set_mode(&side, owner)?;
                side
            }
            // Sharded by a run before, which a release from before may have written to since.
            None if has_subdir(&dir)? => {
                return Ok((put_in_place(&dir, pool)?, Some(identity(&dir)?)));
            }
            None => {
                let side = make_dir(&side_at.at()?, owner)?;
                step(root, "made sibling")?;
                side
            }
        };
        moved += fill(&dir, &side, pool, owner)?;
        // Each tree where it was opened, looked at last thing before they are exchanged and
        // first thing after.
        named(&dir, Some(&side))?;
        (at.at()?.exchange(&side_at.at()?))
            .with_context(|| format!("exchanging {at_shown} with {side_shown}"))?;
        step(root, "exchanged")?;
        (side, Some(dir))
    };
    // Exchanged: `at` names the new tree, and what is beside it is the old one.
    let exchanged = || named(&new, old.as_ref());
    exchanged()?;
    sync(at.dir())?;
    step(root, "synced the exchange")?;
    if let Some(old) = &old {
        remove_old(old, &new, pool, &exchanged)?;
        exchanged()?;
        (side_at.at()?.rmdir()).with_context(|| format!("removing {side_shown}"))?;
        sync(at.dir())?;
        step(root, "removed the old tree")?;
    }
    // What a release from before wrote to it while a run was cut short.
    moved += put_in_place(&new, pool)?;
    // Unmarked only where the store finds it.
    named(&new, None)?;
    let mark = new.at(EXCHANGED);
    mark.unlink().with_context(|| format!("removing {mark}"))?;
    step(root, "unmarked")?;
    sync(&new)?;
    step(root, "synced unmarked")?;
    Ok((moved, Some(identity(&new)?)))
}

/// Link every file of the unsharded tree `dir` into its shard of `side`, or beside the shards
/// if it is no file of the store, mark `side` and sync it. Returns how many went in a shard.
fn fill(dir: &Dir, side: &Dir, pool: Pool, owner: (u32, u32)) -> Result<u64> {
    let mut moved = 0;
    let mut shards = HashSet::new();
    each_in(dir, |from, e| {
        if e.kind() != Kind::File {
            bail!("{from} is not a plain file");
        }
        if is_staging(e.name()) {
            return Ok(());
        }
        let target = match e.name().to_str().filter(|n| crate::is_blob_hex(n)) {
            Some(hex) => {
                let shard = &hex[..pool.digits()];
                if shards.insert(shard.to_string()) {
                    let at = side.at(shard);
                    match dir_at(&at)? {
                        Some(found) => set_mode(&found, owner)?,
                        None => drop(make_dir(&at, owner)?),
                    }
                    step(side, "made shard")?;
                }
                moved += 1;
                side.at(pool.rel(hex, true))
            }
            // No file of the store: kept beside the shards, as gc keeps it.
            None => side.at(e.name()),
        };
        link_once(from, &target)?;
        step(side, "linked")
    })?;
    // Every shard, those a run before made included.
    each_in(side, |at, e| {
        if e.kind() == Kind::Dir {
            at.sync().with_context(|| format!("syncing {at}"))?;
        }
        Ok(())
    })?;
    if !marked(side)? {
        let mark = side.at(EXCHANGED);
        mark.open_with(Open::new().write().create_new(0o666))
            .with_context(|| format!("creating {mark}"))?;
    }
    sync(side)?;
    step(side, "synced sibling")?;
    Ok(moved)
}

/// Remove every file of `old`, the tree `new` was exchanged with, once it is found in `new`:
/// at the same inode where `new` puts it, or one of the same bytes. Staging goes without.
/// `exchanged` checks, before each goes, that the two are still in place.
fn remove_old(old: &Dir, new: &Dir, pool: Pool, exchanged: &dyn Fn() -> Result<()>) -> Result<()> {
    let leaving = old.shown().display();
    each_in(old, |at, e| {
        let m = stat(at)?;
        if !m.is_file() {
            bail!("{at} is not a plain file; leaving {leaving}");
        }
        if !is_staging(e.name()) {
            let there = match e.name().to_str().filter(|n| crate::is_blob_hex(n)) {
                Some(hex) => {
                    // Its shard a real one: a link could reach a file of the same bytes
                    // elsewhere.
                    let shard = new.at(&hex[..pool.digits()]);
                    dir_at(&shard)?.with_context(|| format!("{shard} is gone"))?;
                    new.at(pool.rel(hex, true))
                }
                None => new.at(e.name()),
            };
            let same = match there.stat() {
                Ok(t) if t.same(&m) => true,
                Ok(t) if t.is_file() && same_bytes(at, &there)? => {
                    keep_newest(&there, std::slice::from_ref(at))?;
                    true
                }
                Ok(_) => false,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(e) => return Err(e).with_context(|| format!("looking at {there}")),
            };
            if !same {
                bail!("{at} is not at {there}; leaving {leaving}");
            }
        }
        exchanged()?;
        at.unlink().with_context(|| format!("removing {at}"))?;
        step(old, "removed an old link")
    })
}

/// [`put_in_place`] every directory the sharded store at `root` shards.
fn put_back(root: &Dir) -> Result<u64> {
    let mut moved = 0;
    for (rel, pool) in sharded_dirs(root, false)? {
        // An optional pool not there holds nothing.
        if let Some(dir) = dir_at(&root.at(rel))? {
            moved += put_in_place(&dir, pool)?;
        }
    }
    Ok(moved)
}

/// Move every digest file in the sharded directory `dir` that is not in its shard into it.
/// Every copy of one digest, and the file in its shard if there is one, must agree before
/// any is moved.
fn put_in_place(dir: &Dir, pool: Pool) -> Result<u64> {
    let owner = owner(dir)?;
    clear_scratch_shards(dir, pool)?;
    let mut groups = BTreeMap::<String, Vec<At<'_>>>::new();
    layout::each_entry(dir, pool, true, |e| {
        match e.found {
            layout::Found::Misplaced => groups
                .entry(e.hex.to_string())
                .or_default()
                .push(dir.at(e.rel)),
            layout::Found::Odd => return Err(layout::stray(e, dir.shown())),
            _ => {}
        }
        Ok(std::ops::ControlFlow::Continue(()))
    })?;
    let mut moved = 0;
    for (hex, copies) in &groups {
        let target = dir.at(pool.rel(hex, true));
        let (reference, others) = if exists(&target)? {
            (&target, &copies[..])
        } else {
            (&copies[0], &copies[1..])
        };
        for c in others {
            agree(c, reference)?;
        }
    }
    let mut synced = HashSet::new();
    for (hex, copies) in groups {
        let shard = &hex[..pool.digits()];
        let target = dir.at(pool.rel(&hex, true));
        // With the mode and group of `dir`, as a migration makes them, under a name of a
        // change's until it has them: a cut leaves no shard without them.
        if dir_at(&dir.at(shard))?.is_none() {
            let (scratch, shard) = (dir.at(sibling(Path::new(shard))?), dir.at(shard));
            make_dir(&scratch, owner)?;
            step(dir, "made scratch shard")?;
            scratch
                .rename(&shard)
                .with_context(|| format!("renaming {scratch} to {shard}"))?;
            step(dir, "made shard")?;
        }
        // A shard a run before made, maybe not yet synced into `dir`.
        if synced.insert(shard.to_string()) {
            sync(dir)?;
        }
        match copies[0].link(&target) {
            Ok(()) => step(dir, "linked")?,
            // Compared again: it may be one of other bytes the first look did not see.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => agree(&copies[0], &target)?,
            Err(e) => {
                return Err(e).with_context(|| format!("linking {} at {target}", copies[0]));
            }
        }
        keep_newest(&target, &copies)?;
        sync(parent(&target)?.dir())?;
        // Again, last thing before the copies go: the file kept is still the one linked, or
        // one of its bytes.
        agree(&copies[0], &target)?;
        for c in &copies {
            c.unlink().with_context(|| format!("removing {c}"))?;
            sync(parent(c)?.dir())?;
            step(dir, "removed a misplaced file")?;
        }
        moved += copies.len() as u64;
    }
    Ok(moved)
}

/// Remove the shards a cut left under their scratch name in `dir` ([`put_in_place`]), empty
/// as they are until renamed.
fn clear_scratch_shards(dir: &Dir, pool: Pool) -> Result<()> {
    each_in(dir, |at, e| {
        let scratch = e
            .name()
            .to_str()
            .and_then(|n| n.strip_suffix(SCRATCH))
            .is_some_and(|n| pool.is_shard(n));
        if !scratch {
            return Ok(());
        }
        if e.kind() != Kind::Dir {
            bail!("{at} is not a directory");
        }
        at.rmdir().with_context(|| format!("removing {at}"))?;
        step(dir, "removed a scratch shard")
    })
}

/// Give `kept` the latest modification time of it and `copies`, the same blob or marker,
/// and sync it: gc and quotas date a file by it, so the copy kept is as recent as any.
fn keep_newest(kept: &At<'_>, copies: &[At<'_>]) -> Result<()> {
    let own = stat(kept)?.modified();
    let mut newest = own;
    for c in copies {
        newest = newest.max(stat(c)?.modified());
    }
    // Its owner dates it through any descriptor, a blob read-only to all included.
    let f = kept.open().with_context(|| format!("opening {kept}"))?;
    if newest > own {
        f.set_modified(newest)
            .with_context(|| format!("dating {kept}"))?;
    }
    f.sync_all().with_context(|| format!("syncing {kept}"))
}

/// That the files at `a` and `b` are one, or hold the same bytes; nothing is chosen between
/// two that differ.
fn agree(a: &At<'_>, b: &At<'_>) -> Result<()> {
    let (x, y) = (stat(a)?, stat(b)?);
    if x.same(&y) || (y.is_file() && same_bytes(a, b)?) {
        return Ok(());
    }
    bail!("{a} and {b} differ; refusing to choose one")
}

/// Make the directory `at`, private until it has `want`, the mode and group of the directory
/// it shards: the group the store is shared through comes with it.
fn make_dir(at: &At<'_>, want: (u32, u32)) -> Result<Dir> {
    let made =
        (at.base().dir_or_create(at.rel(), 0o700)).with_context(|| format!("creating {at}"))?;
    if !made.made_any() {
        bail!("{at} was made by another process meanwhile");
    }
    let dir = made.into_dir();
    set_mode(&dir, want)?;
    Ok(dir)
}

/// Give the directory `dir` exactly `want`, a mode and a group.
fn set_mode(dir: &Dir, (mode, gid): (u32, u32)) -> Result<()> {
    dir.chgrp_chmod(gid, mode).with_context(|| {
        format!(
            "giving {} mode {mode:o} and group {gid}",
            dir.shown().display()
        )
    })
}

/// Link `from` at `to`, unless `to` is it already, or another file with the same bytes. A
/// file with other bytes there is refused: nothing is replaced.
fn link_once(from: &At<'_>, to: &At<'_>) -> Result<()> {
    match from.link(to) {
        Ok(()) => Ok(()),
        // Synced as it is dated.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            agree(from, to)?;
            keep_newest(to, std::slice::from_ref(from))
        }
        Err(e) => Err(e).with_context(|| format!("linking {from} at {to}")),
    }
}

/// Whether the files at `a` and `b` hold the same bytes, read in full.
fn same_bytes(a: &At<'_>, b: &At<'_>) -> Result<bool> {
    use std::io::Read;
    let open = |at: &At<'_>| at.open().with_context(|| format!("opening {at}"));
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

fn sync(dir: &Dir) -> Result<()> {
    dir.sync()
        .with_context(|| format!("syncing {}", dir.shown().display()))
}

/// Every step of a change: a test may set a hook at each, on the root changed.
#[cfg(test)]
pub(crate) const STEPS: &[&str] = &[
    "listed leases",
    "resynced the layout",
    "recorded migrating",
    "made sibling",
    "made shard",
    "linked",
    "synced sibling",
    "exchanged",
    "synced the exchange",
    "removed an old link",
    "removed the old tree",
    "unmarked",
    "synced unmarked",
    "synced the store",
    "recorded sharded",
    "made scratch shard",
    "removed a misplaced file",
    "removed a scratch shard",
];

/// A step of a change done, in the store `dir` is of: where a test may cut it short.
pub(crate) fn step(_dir: &Dir, _what: &str) -> Result<()> {
    #[cfg(test)]
    {
        assert!(STEPS.contains(&_what), "{_what} is in no list of steps");
        layout::fire(_dir, _what)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use vk_fs::Hooks;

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
        run_on(roots, &Hooks::new())
    }

    fn run_on(roots: &[PathBuf], hooks: &Hooks) -> Result<Vec<Changed>> {
        migrate(&Selected {
            roots: &alone(roots),
            builtin: &nowhere(),
            hooks: hooks.clone(),
        })
    }

    fn run_repair(roots: &[PathBuf]) -> Result<Vec<Changed>> {
        repair_on(roots, &Hooks::new())
    }

    fn repair_on(roots: &[PathBuf], hooks: &Hooks) -> Result<Vec<Changed>> {
        repair(&Selected {
            roots: &alone(roots),
            builtin: &nowhere(),
            hooks: hooks.clone(),
        })
    }

    /// Hooks telling `at` each step taken, numbered from 0; and the steps taken so far.
    fn at_steps(
        at: impl FnMut(usize, &str) -> std::io::Result<()> + Send + 'static,
    ) -> (Hooks, Arc<AtomicUsize>) {
        let hooks = Hooks::new();
        let taken = Arc::new(AtomicUsize::new(0));
        let at = Arc::new(Mutex::new(at));
        for what in STEPS {
            let (taken, at) = (Arc::clone(&taken), Arc::clone(&at));
            hooks.on(what, move || {
                (at.lock().unwrap())(taken.fetch_add(1, Ordering::SeqCst), what)
            });
        }
        (hooks, taken)
    }

    /// Run `f` with [`step`] failing at the step numbered `cut` (from 0), if any; return it
    /// with the steps taken.
    fn cut_at<T>(cut: Option<usize>, f: impl FnOnce(&Hooks) -> T) -> (T, usize) {
        let (hooks, taken) = at_steps(move |n, what| match Some(n) == cut {
            true => Err(std::io::Error::other(format!(
                "injected cut at {n}, after {what}"
            ))),
            false => Ok(()),
        });
        let r = f(&hooks);
        (r, taken.load(Ordering::SeqCst))
    }

    /// Run `f` with [`step`] failing the first time it is told `what`.
    fn cut_after<T>(what: &'static str, f: impl FnOnce(&Hooks) -> T) -> T {
        let hooks = Hooks::new();
        hooks.once(what, move || {
            Err(std::io::Error::other(format!("injected cut after {what}")))
        });
        f(&hooks)
    }

    /// Run `f` with `then` run the first time [`step`] is told `what`.
    fn cut_after_with<T>(
        what: &'static str,
        then: impl FnOnce() + Send + 'static,
        f: impl FnOnce(&Hooks) -> T,
    ) -> T {
        let hooks = Hooks::new();
        hooks.once(what, move || {
            then();
            Ok(())
        });
        f(&hooks)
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
        let (done, steps) = cut_at(None, |h| run_on(&roots, h));
        // Four blobs, the manifest's among them, and three markers.
        assert_eq!(done.unwrap()[0].files, 7);
        for (root, held) in roots.iter().zip(&held) {
            check(root, held);
        }
        assert!(steps > 20, "{steps} steps");
        for cut in 0..steps {
            let (roots, held) = fixture(&cut.to_string());
            let (first, _) = cut_at(Some(cut), |h| run_on(&roots, h));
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

    /// Move the store at `root` to `moved` and put at `root` another: unsharded, with a blob,
    /// a marker and a tree a change would remove.
    fn displace(root: &Path, moved: &Path) {
        std::fs::rename(root, moved).unwrap();
        for d in [
            "blobs/sha256",
            "blobs/sha256+sharding",
            "blobs/zstd",
            "repos/app/blobs",
        ] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        for (hex, body) in [("a", "decoy"), ("b", "other")] {
            std::fs::write(root.join("blobs/sha256").join(hex.repeat(64)), body).unwrap();
            std::fs::write(root.join("repos/app/blobs").join(hex.repeat(64)), b"").unwrap();
        }
    }

    /// Two stores, one of them renamed away at any step of the change with another put at its
    /// path: every store marked is finished in the directory it was opened in, the run fails
    /// naming the path, and the other store there stays as it was put.
    #[test]
    fn a_store_displaced_at_any_step_is_finished_where_it_went() {
        let fixture = |n: &str| {
            let roots = [area(&format!("gone-{n}-a")), area(&format!("gone-{n}-b"))];
            let held = roots.each_ref().map(|r| {
                std::fs::create_dir(r.join(crate::LEASES_DIR)).unwrap();
                unsharded(r)
            });
            (roots, held)
        };
        let (roots, _) = fixture("all");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let told = Arc::clone(&seen);
        let (hooks, _) = at_steps(move |_, what| {
            told.lock().unwrap().push(what.to_string());
            Ok(())
        });
        run_on(&roots, &hooks).unwrap();
        let steps = std::mem::take(&mut *seen.lock().unwrap());
        let mark = |nth: usize| {
            let mut marks = (steps.iter().enumerate()).filter(|(_, s)| *s == "recorded migrating");
            marks.nth(nth).unwrap().0
        };
        // The first and the last of each step: in the first store changed, and in the second.
        let first_or_last =
            |n: &usize| !steps[..*n].contains(&steps[*n]) || !steps[n + 1..].contains(&steps[*n]);
        for cut in (0..steps.len()).filter(first_or_last) {
            for gone in 0..2 {
                let (roots, held) = fixture(&format!("{cut}-{gone}"));
                let moved = area(&format!("gone-{cut}-{gone}-moved")).join("store");
                let decoy = Arc::new(Mutex::new(Vec::new()));
                let (from, to, put) = (roots[gone].clone(), moved.clone(), Arc::clone(&decoy));
                let (hooks, _) = at_steps(move |n, _| {
                    if n == cut {
                        displace(&from, &to);
                        *put.lock().unwrap() = snapshot(&from);
                    }
                    Ok(())
                });
                let err = message(run_on(&roots, &hooks));
                let shown = roots[gone].display().to_string();
                assert!(err.contains(&shown), "{cut}, {}: {err}", steps[cut]);
                assert_eq!(snapshot(&roots[gone]), *decoy.lock().unwrap(), "{cut}");
                for (n, held) in held.iter().enumerate() {
                    let at = if n == gone { &moved } else { &roots[n] };
                    // The run marks no store once it sees the other's path replaced.
                    let marked = cut >= mark(n);
                    match layout::recorded(&pin(at)).unwrap() {
                        Some(Layout::Sharded) if marked => check(at, held),
                        None if !marked => assert!(!Store::open(at).unwrap().unwrap().is_sharded()),
                        l => panic!("store {n} is {l:?} after {cut}, {}", steps[cut]),
                    }
                }
                for dir in roots.iter().chain([&moved]) {
                    let _ = std::fs::remove_dir_all(dir);
                }
            }
        }
    }

    /// A repaired store renamed away at any step, another put at its path, is repaired in the
    /// directory it was opened in; the run fails, and the other store stays as it was put.
    #[test]
    fn a_repair_displaced_at_any_step_is_finished_where_the_store_went() {
        let root = area("repair-gone");
        misplaced(&root);
        let (done, steps) = cut_at(None, |h| repair_on(std::slice::from_ref(&root), h));
        done.unwrap();
        for cut in 0..steps {
            let root = area(&format!("repair-gone-{cut}"));
            let moved = area(&format!("repair-gone-{cut}-moved")).join("store");
            let (hex, _) = misplaced(&root);
            let decoy = Arc::new(Mutex::new(Vec::new()));
            let (from, to, put) = (root.clone(), moved.clone(), Arc::clone(&decoy));
            let (hooks, _) = at_steps(move |n, _| {
                if n == cut {
                    displace(&from, &to);
                    *put.lock().unwrap() = snapshot(&from);
                }
                Ok(())
            });
            let err = message(repair_on(std::slice::from_ref(&root), &hooks));
            assert!(err.contains(&root.display().to_string()), "{cut}: {err}");
            assert_eq!(snapshot(&root), *decoy.lock().unwrap(), "{cut}");
            gc(&moved).unwrap();
            let store = Store::open(&moved).unwrap().unwrap();
            assert_eq!(
                store.get_blob(&hex).unwrap().as_deref(),
                Some(&b"plain"[..])
            );
            assert!(store.repo_has_blob("app", &hex));
            drop(store);
            for dir in [&root, &moved] {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    /// A path found replaced by the last look of a run fails it, though the run saw nothing.
    #[test]
    fn a_store_displaced_at_the_last_is_reported() {
        let root = area("settled");
        let _held = unsharded(&root);
        let one = std::slice::from_ref(&root);
        let mut stores = prepare_all(&Selected {
            roots: &alone(one),
            builtin: &nowhere(),
            hooks: Hooks::new(),
        })
        .unwrap();
        assert!(settle(&mut stores, Ok(Vec::new())).is_ok());
        std::fs::rename(&root, area("settled-moved").join("store")).unwrap();
        let err = message(settle(&mut stores, Ok(Vec::new())));
        assert!(err.contains("no longer names"), "{err}");
    }

    /// The directory a pool is in, moved away with another put in its place, stops the change
    /// where it is: nothing more of either tree goes, and the next run finishes once it is back.
    #[test]
    fn a_change_stops_at_a_directory_above_replaced() {
        for (n, what) in ["synced sibling", "exchanged", "removed an old link"]
            .into_iter()
            .enumerate()
        {
            let root = area(&format!("above-{n}"));
            let held = unsharded(&root);
            let (blobs, stash) = (root.join("blobs"), root.join("stash"));
            let (from, to) = (blobs.clone(), stash.clone());
            let was = Arc::new(Mutex::new(Vec::new()));
            let seen = Arc::clone(&was);
            let one = std::slice::from_ref(&root);
            let err = message(cut_after_with(
                what,
                move || {
                    std::fs::rename(&from, &to).unwrap();
                    for d in ["sha256", "sha256+sharding", "zstd"] {
                        std::fs::create_dir_all(from.join(d)).unwrap();
                    }
                    *seen.lock().unwrap() = snapshot(&to);
                },
                |h| run_on(one, h),
            ));
            assert!(err.contains("was replaced"), "{what}: {err}");
            assert_eq!(snapshot(&stash), *was.lock().unwrap(), "{what}");
            let recorded = layout::recorded(&pin(&root)).unwrap();
            assert_eq!(recorded, Some(Layout::Migrating), "{what}");
            std::fs::remove_dir_all(&blobs).unwrap();
            std::fs::rename(&stash, &blobs).unwrap();
            run(one).unwrap();
            check(&root, &held);
        }
    }

    /// A pool put in place of one already sharded keeps the store from being recorded sharded,
    /// which would hide what it holds.
    #[test]
    fn a_pool_replaced_once_sharded_is_not_recorded_sharded() {
        let root = area("replaced-after");
        let held = unsharded(&root);
        let (pool, stash) = (root.join("blobs/sha256"), root.join("stash"));
        let (from, to) = (pool.clone(), stash.clone());
        let one = std::slice::from_ref(&root);
        let err = message(cut_after_with(
            "synced unmarked",
            move || {
                std::fs::rename(&from, &to).unwrap();
                std::fs::create_dir(&from).unwrap();
                std::fs::write(from.join("a".repeat(64)), b"flat").unwrap();
            },
            |h| run_on(one, h),
        ));
        assert!(err.contains("was replaced"), "{err}");
        let recorded = layout::recorded(&pin(&root)).unwrap();
        assert_eq!(recorded, Some(Layout::Migrating));
        std::fs::remove_dir_all(&pool).unwrap();
        std::fs::rename(&stash, &pool).unwrap();
        run(one).unwrap();
        check(&root, &held);
    }

    /// A repair whose link was replaced by other bytes keeps the copy it linked.
    #[test]
    fn a_repair_keeps_the_copy_whose_link_was_replaced() {
        let root = area("repair-relinked");
        let store = Store::new(root.clone()).unwrap();
        let hex = crate::sha256_hex_raw(b"plain");
        store.put_blob(b"plain").unwrap();
        drop(store);
        let pool = root.join("blobs/sha256");
        let (shard, out) = (pool.join(&hex[..2]).join(&hex), pool.join(&hex));
        std::fs::rename(&shard, &out).unwrap();
        let target = shard.clone();
        let err = message(cut_after_with(
            "linked",
            move || {
                std::fs::remove_file(&target).unwrap();
                std::fs::write(&target, b"other").unwrap();
            },
            |h| repair_on(std::slice::from_ref(&root), h),
        ));
        assert!(err.contains("differ"), "{err}");
        assert_eq!(std::fs::read(&out).unwrap(), b"plain");
    }

    /// The name of a pool, or of the tree it is rebuilt in, bound to another directory or to a
    /// link before or after the two are exchanged, stops the change: the store stays marked,
    /// what was put there is not touched and no file of the pool is gone. Once the tree is
    /// back at its name, the next run finishes.
    #[test]
    fn a_change_stops_at_a_tree_replaced_around_the_exchange() {
        let pool = "blobs/sha256";
        let side = "blobs/sha256+sharding";
        for (n, (what, exchanged)) in [
            ("made sibling", false),
            ("linked", false),
            ("synced sibling", false),
            ("exchanged", true),
            ("synced the exchange", true),
        ]
        .into_iter()
        .enumerate()
        {
            for (m, name) in [pool, side].into_iter().enumerate() {
                for link in [false, true] {
                    let case = format!("{what}, {name}, link {link}");
                    let root = area(&format!("rebound-{n}-{m}-{link}"));
                    let held = unsharded(&root);
                    let stash = root.join("stash");
                    let elsewhere = area(&format!("rebound-{n}-{m}-{link}-elsewhere"));
                    std::fs::write(elsewhere.join("kept"), b"kept").unwrap();
                    let at = root.join(name);
                    let (from, to, far) = (at.clone(), stash.clone(), elsewhere.clone());
                    let one = std::slice::from_ref(&root);
                    let err = message(cut_after_with(
                        what,
                        move || {
                            std::fs::rename(&from, &to).unwrap();
                            if link {
                                std::os::unix::fs::symlink(&far, &from).unwrap();
                            } else {
                                std::fs::create_dir(&from).unwrap();
                                std::fs::write(from.join("kept"), b"kept").unwrap();
                            }
                        },
                        |h| run_on(one, h),
                    ));
                    assert!(err.contains("was replaced"), "{case}: {err}");
                    assert_eq!(
                        layout::recorded(&pin(&root)).unwrap(),
                        Some(Layout::Migrating),
                        "{case}"
                    );
                    assert_eq!(std::fs::read(at.join("kept")).unwrap(), b"kept", "{case}");
                    assert_eq!(std::fs::read_dir(&at).unwrap().count(), 1, "{case}");
                    assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 1, "{case}");
                    // The tree the pool was: under its name, or its sibling's once exchanged.
                    let was = if exchanged { side } else { pool };
                    let was = if was == name {
                        stash.clone()
                    } else {
                        root.join(was)
                    };
                    for (hex, body) in held.blobs.iter().skip(1) {
                        assert_eq!(std::fs::read(was.join(hex)).unwrap(), *body, "{case}");
                    }
                    if link {
                        std::fs::remove_file(&at).unwrap();
                    } else {
                        std::fs::remove_dir_all(&at).unwrap();
                    }
                    std::fs::rename(&stash, &at).unwrap();
                    run(one).unwrap();
                    check(&root, &held);
                }
            }
        }
    }

    /// Two trees that both say they are the new one are neither removed.
    #[test]
    fn a_resumed_change_refuses_two_new_trees() {
        let root = area("two-new");
        unsharded(&root);
        let one = std::slice::from_ref(&root);
        assert!(message(cut_after("synced sibling", |h| run_on(one, h))).contains("injected"));
        std::fs::write(root.join("blobs/sha256").join(EXCHANGED), b"").unwrap();
        let before = snapshot(&root);
        let err = message(run(one));
        assert!(err.contains("both"), "{err}");
        assert_eq!(snapshot(&root), before);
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
            hooks: Hooks::new(),
        }));
        assert!(err.contains("vk's own local cache"), "{err}");
        let err = message(repair(&Selected {
            roots: &alone(&both),
            builtin: &root,
            hooks: Hooks::new(),
        }));
        assert!(err.contains("vk's own local cache"), "{err}");
        // One that cannot be looked at may be any store.
        let file = area("refused-file").join("f");
        std::fs::write(&file, b"").unwrap();
        let err = message(migrate(&Selected {
            roots: &alone(&both),
            builtin: &file.join("cache"),
            hooks: Hooks::new(),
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
            hooks: Hooks::new(),
        };
        assert!(message(migrate(&sel)).contains("on trial"));
        let artifacts_only = Selected {
            roots: &by_config[1..],
            builtin: &nowhere(),
            hooks: Hooks::new(),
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
        assert!(message(cut_after("made sibling", |h| run_on(one, h))).contains("injected"));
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
        assert!(message(cut_after("exchanged", |h| run_on(one, h))).contains("injected"));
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
        assert!(message(cut_after("made sibling", |h| run_on(one, h))).contains("injected"));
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
        assert!(message(cut_after("exchanged", |h| run_on(one, h))).contains("injected"));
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

        // `status` of a registry says so of its artifact store too.
        let image = area("hint-image");
        drop(Store::new(image.clone()).unwrap());
        let status = |artifacts| {
            crate::status_with("vk-registry", image.clone(), Default::default(), artifacts)
        };
        let err = message(status(Some(&root)));
        assert!(err.contains("migrate-layout --config"), "{err}");
        status(Some(&image)).unwrap();
        status(None).unwrap();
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
            |h| repair_on(std::slice::from_ref(&root), h),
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
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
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
        assert!(message(cut_after("made sibling", |h| run_on(one, h))).contains("injected"));
        let side = root.join("blobs/sha256+sharding");
        std::fs::set_permissions(&side, std::fs::Permissions::from_mode(0o700)).unwrap();
        run(one).unwrap();
        let hex = crate::sha256_hex_raw(b"plain");
        check_mode(&[pool.clone(), pool.join(&hex[..2])], gid);

        let shard = unsharded_write(&pool);
        assert!(
            message(cut_after("made scratch shard", |h| repair_on(one, h))).contains("injected")
        );
        assert!(!shard.exists());
        assert_eq!(run_repair(one).unwrap()[0].files, 1);
        check_mode(std::slice::from_ref(&shard), gid);
        assert!(!sibling(&shard).unwrap().exists(), "the scratch shard went");

        let root = area("mode-resumed");
        unsharded(&root);
        let (pool, gid) = shared(&root);
        let one = std::slice::from_ref(&root);
        assert!(message(cut_after("exchanged", |h| run_on(one, h))).contains("injected"));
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
        let err = message(cut_after("recorded sharded", |h| run_on(&roots, h)));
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
        assert!(message(cut_after("recorded sharded", |h| run_on(&roots, h))).contains("injected"));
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
                hooks: Hooks::new(),
            };
            let alone = Selected {
                roots: &roots[..1],
                builtin: &image,
                hooks: Hooks::new(),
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
        let (changed, steps) = cut_at(None, |h| repair_on(one, h));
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
            let err = message(cut_at(Some(cut), |h| repair_on(one, h)).0);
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
        let hooks = Hooks::new();
        hooks.on("listed leases", move || {
            drop(released.take());
            Ok(())
        });
        let live = crate::live_leases(&pin(&root).with_hooks(hooks));
        assert_eq!(live.unwrap(), 1);
        drop(kept);
        assert_eq!(crate::live_leases(&pin(&root)).unwrap(), 0);
    }
}
