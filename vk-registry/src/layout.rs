//! Where a store keeps its blobs and its repositories' membership markers, and the lock that
//! keeps that from changing under a handle that read it.
//!
//! A store from before shards keeps every blob directly in its pool directory
//! (`blobs/sha256/<hex>`, `blobs/zstd/<hex>`) and every membership marker directly in its
//! repository's `blobs/`: it is unsharded. A sharded store keeps each in a shard directory
//! named by the first hex digits of its digest ([`Pool`]): 256 per pool, 16 per repository.
//! [`LAYOUT_FILE`] at the store root says which: a store without it is unsharded.
//!
//! Every [`crate::Store`] handle holds [`LAYOUT_LOCK`] shared from before it reads the layout
//! for as long as it lives; changing the layout takes it exclusive. Neither waits: a store
//! whose layout is changing refuses to open rather than hang.
//!
//! The marker and the locks are reached through a descriptor of the store's root
//! ([`vk_fs::Dir`]), never through a symlink: a root renamed or replaced meanwhile does not
//! split them across two directories.

use std::io::Read;
use std::ops::ControlFlow;
use std::os::fd::{AsFd, AsRawFd};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use vk_fs::Dir;

/// The file at a store's root naming its layout ([`Layout`]).
pub const LAYOUT_FILE: &str = ".layout";

/// What [`LAYOUT_FILE`] holds for a sharded store, and what the `store_layout` setting of
/// `vk-registry serve` asserts.
pub const SHARDED_V1: &str = "sharded-v1";

/// The lock every store handle holds shared ([`lock`]).
pub(crate) const LAYOUT_LOCK: &str = ".layout.lock";

/// The layouts a store can have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// Blobs and markers directly in their directories: no [`LAYOUT_FILE`].
    Unsharded,
    /// Being sharded, or a sharding cut short: neither layout is whole.
    Migrating,
    /// Blobs and markers in their shards ([`SHARDED_V1`]).
    Sharded,
}

impl Layout {
    /// [`LAYOUT_FILE`]'s contents for `self`; none for an unsharded store.
    pub(crate) fn contents(self) -> Option<String> {
        match self {
            Layout::Unsharded => None,
            Layout::Migrating => Some("migrating-v1\n".to_string()),
            Layout::Sharded => Some(format!("{SHARDED_V1}\n")),
        }
    }

    fn parse(bytes: &[u8]) -> Option<Layout> {
        [Layout::Migrating, Layout::Sharded]
            .into_iter()
            .find(|l| l.contents().is_some_and(|c| c.as_bytes() == bytes))
    }
}

/// The layout [`LAYOUT_FILE`] records at `root`; `None` without one. Anything but a regular
/// file holding exactly one of the layouts this binary knows is an error, never a store
/// read as another layout.
pub(crate) fn recorded(root: &Dir) -> Result<Option<Layout>> {
    let at = root.at(LAYOUT_FILE);
    let file = match at.open() {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::EISDIR) => {
            bail!("{at} is not a regular file")
        }
        Err(e) => return Err(e).with_context(|| format!("opening {at}")),
    };
    let mut bytes = Vec::new();
    file.take(64)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {at}"))?;
    match Layout::parse(&bytes) {
        Some(l) => Ok(Some(l)),
        None => bail!(
            "{at}: unsupported store layout {:?}; a newer vk-registry may have written it",
            String::from_utf8_lossy(&bytes).trim()
        ),
    }
}

/// Record `layout` at `root`, durably: the file's bytes, then its name in the root.
pub(crate) fn record(root: &Dir, layout: Layout) -> Result<()> {
    let at = root.at(LAYOUT_FILE);
    match layout.contents() {
        Some(c) => {
            vk_fs::write_atomic_durable_in(root.as_fd(), LAYOUT_FILE.as_ref(), c.as_bytes(), 0o644)
                .with_context(|| format!("writing {at}"))
        }
        None => bail!("an unsharded store has no {LAYOUT_FILE}"),
    }
}

/// The directories a store from before shards may have: what makes a root without
/// [`LAYOUT_FILE`] an unsharded store rather than none yet. Whatever made one of them, a
/// binary from before shards or a [`crate::Store::new`] cut short, may have put blobs
/// there unsharded.
const STORE_DIRS: [&str; 4] = ["blobs/sha256", "blobs/zstd", "uploads", "repos"];

/// The layout of the store at `root`, if it has one yet. The directories are looked at
/// before [`LAYOUT_FILE`], which a new store gets before any of them: a root found with
/// one of them and still no layout file is a store from before shards.
pub(crate) fn settled(root: &Dir) -> Result<Option<Layout>> {
    let mut established = false;
    for d in STORE_DIRS {
        let at = root.at(d);
        match at.stat() {
            Ok(_) => established = true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("looking at {at}")),
        }
    }
    Ok(match recorded(root)? {
        Some(l) => Some(l),
        None if established => Some(Layout::Unsharded),
        None => None,
    })
}

/// That the store at `root` is sharded, or none yet, which a new store will be. A store being
/// sharded is not: what holds it may still read it unsharded.
pub(crate) fn check_sharded(root: &Dir) -> Result<()> {
    match settled(root)? {
        None | Some(Layout::Sharded) => Ok(()),
        Some(Layout::Unsharded) => bail!("{} is an unsharded store", root.shown().display()),
        Some(Layout::Migrating) => Err(cut_short(root.shown())),
    }
}

/// The error for a store whose sharding was cut short.
fn cut_short(root: &Path) -> anyhow::Error {
    anyhow::anyhow!(
        "{}: its sharding was cut short; `vk-registry migrate-layout {}` finishes it",
        root.display(),
        selector(root)
    )
}

/// How `vk-registry migrate-layout` is told the store at `root`: an artifact store by its
/// registry's config file, which names its registry with it.
fn selector(root: &Path) -> String {
    match std::fs::symlink_metadata(root.join(crate::artifacts::dirs::DIR_LOCKS)) {
        Ok(_) => "--config <its registry's config file>".to_string(),
        Err(_) => format!("--root {}", root.display()),
    }
}

/// Print the migration hint when the registry opens the store.
pub(crate) fn note_unsharded(store: &crate::Store, embedded: bool) {
    if let Some(note) = unsharded_note(store, embedded) {
        eprintln!("vk-registry: {note}");
    }
}

/// Skip stores managed by `vk` or another program.
fn unsharded_note(store: &crate::Store, embedded: bool) -> Option<String> {
    if embedded || store.is_sharded() || is_builtin(store.root.shown()) {
        return None;
    }
    let root = store.root.shown();
    Some(format!(
        "the store at {} is unsharded. Sharding is permanent. To shard the store, first upgrade \
         every vk and vk-registry that uses it to {SHARDED_SINCE} or later. Then back up the \
         store, stop those programs and run `vk-registry migrate-layout {}` as the store's owner.",
        root.display(),
        selector(root)
    ))
}

/// Whether the store at `root` is `vk`'s own local cache, which `migrate-layout` refuses.
fn is_builtin(root: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let id = |p: &Path| std::fs::metadata(p).ok().map(|m| (m.dev(), m.ino()));
    let builtin = crate::located_default_root().ok().and_then(|b| id(&b));
    builtin.is_some() && builtin == id(root)
}

/// What puts back in place what the store at `root` holds outside its shards.
pub(crate) fn repair_hint(root: &Path) -> String {
    if is_builtin(root) {
        return "it is vk's own local cache: remove it, and vk fills it again".to_string();
    }
    format!(
        "`vk-registry migrate-layout --repair {}` puts it in place",
        selector(root)
    )
}

/// The first release that reads a sharded store ([`Layout::Sharded`]): an update of a
/// registry or a node using one refuses an older release, which would find none of its
/// blobs.
pub const SHARDED_SINCE: &str = "0.142.0";

/// Whether the store at `root` may need a reader of [`SHARDED_SINCE`] or later: it has a
/// [`LAYOUT_FILE`], whatever it holds, or one that cannot be looked at.
pub fn needs_sharded_reader(root: &Path) -> bool {
    match std::fs::symlink_metadata(root.join(LAYOUT_FILE)) {
        Ok(_) => true,
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

/// [`needs_sharded_reader`] of the store open on `root`.
pub(crate) fn needs_sharded_reader_in(root: &Dir) -> bool {
    match root.at(LAYOUT_FILE).stat() {
        Ok(_) => true,
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

/// Whether a store laid out as `layout` is sharded; an error for one no handle may open.
pub(crate) fn opens_sharded(root: &Path, layout: Layout) -> Result<bool> {
    match layout {
        Layout::Unsharded => Ok(false),
        Layout::Sharded => Ok(true),
        Layout::Migrating => Err(cut_short(root)),
    }
}

/// The layout of the store at `root`, recording one for a store that has none yet: a new
/// store is sharded. The caller holds [`LAYOUT_LOCK`] shared, so no layout change runs
/// meanwhile; initialisers take the store lock exclusive between them and look again under
/// it, so none acts on what it read before another recorded a layout.
pub(crate) fn initialise(root: &Dir) -> Result<bool> {
    // Recorded, but the store's directories not made yet: the initialiser that recorded it
    // may not have synced it. Its lock waits for that; one that died before is done here,
    // before anything is written in that layout.
    let unsynced =
        |l: Option<Layout>| l == Some(Layout::Sharded) && root.at(STORE_DIRS[0]).stat().is_err();
    let shown = root.shown();
    let found = settled(root)?;
    if let Some(l) = found.filter(|_| !unsynced(found)) {
        return opens_sharded(shown, l);
    }
    let _init = flock(root, crate::STORE_LOCK, Access::Exclusive, true)?;
    #[cfg(test)]
    fire(root, hook::INITIALISING)?;
    let found = settled(root)?;
    if unsynced(found) {
        root.sync()
            .with_context(|| format!("syncing {}", shown.display()))?;
        return Ok(true);
    }
    if let Some(l) = found {
        return opens_sharded(shown, l);
    }
    #[cfg(test)]
    if NEW_UNSHARDED.get() {
        return Ok(false);
    }
    record(root, Layout::Sharded)?;
    Ok(true)
}

#[cfg(test)]
thread_local! {
    /// Whether [`initialise`] leaves a new store unsharded, as a vk-registry from before
    /// shards made it, on this thread ([`crate::in_both_layouts`]).
    pub(crate) static NEW_UNSHARDED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// New stores made on this thread are unsharded until this is dropped
/// ([`crate::in_both_layouts`]).
#[cfg(test)]
pub(crate) struct NewUnsharded;

#[cfg(test)]
impl NewUnsharded {
    pub(crate) fn set() -> NewUnsharded {
        NEW_UNSHARDED.set(true);
        NewUnsharded
    }
}

#[cfg(test)]
impl Drop for NewUnsharded {
    fn drop(&mut self) {
        NEW_UNSHARDED.set(false);
    }
}

/// The points at which a store's root runs a test's hooks ([`vk_fs::Dir::with_hooks`]),
/// besides those of [`vk_fs::dir::hook`].
#[cfg(test)]
pub(crate) mod hook {
    /// A lock of the store is taken, its name not looked at again yet.
    pub(crate) const LOCKED: &str = "vk-registry.locked";
    /// [`super::initialise`] holds the store lock, the layout not looked at again yet.
    pub(crate) const INITIALISING: &str = "vk-registry.initialising";
    /// A gc pass has marked what the tags reach. It has not listed the blobs yet.
    pub(crate) const MARKED: &str = "vk-registry.marked";
    /// A gc pass has checked whether an object is stored. It has not read the object yet.
    pub(crate) const LOOKED: &str = "vk-registry.looked";
    /// A gc pass has planned what to sweep, on the thread it planned on, before any
    /// exclusive spell.
    pub(crate) const PLANNED: &str = "vk-registry.planned";
    /// `serve` found a change of its enrollment under way, and waits for it.
    pub(crate) const CHANGE_AWAITED: &str = "vk-registry.change-awaited";
    /// A shard of a flat area is open, not watched yet.
    pub(crate) const SHARD_OPENED: &str = "vk-registry.shard-opened";
}

/// Run the hooks `root` carries at `point`.
#[cfg(test)]
pub(crate) fn fire(root: &Dir, point: &str) -> std::io::Result<()> {
    root.hooks().fire(point).map(drop)
}

/// The lock file `name` below `root`, opened as `how` says: made if missing, with its mode
/// left to the umask for stores shared by a group, never truncated or followed through a
/// symlink, and only a regular file.
pub(crate) fn open_lock(
    root: &Dir,
    name: &str,
    how: vk_fs::Open,
) -> std::io::Result<std::fs::File> {
    root.at(name).open_with(how)
}

/// `lock`, just taken on the file opened as `name` below `root`, if that name still binds
/// it: a lock taken on a file whose name was replaced meanwhile is no lock the store's other
/// users share, and is refused.
pub(crate) fn still_named(
    root: &Dir,
    name: &str,
    lock: vk_fs::LockFile,
) -> Result<vk_fs::LockFile> {
    #[cfg(test)]
    fire(root, hook::LOCKED)?;
    use std::os::unix::fs::MetadataExt;
    let at = root.at(name);
    let held = lock.metadata().with_context(|| format!("reading {at}"))?;
    match at.stat() {
        Ok(st) if (st.dev, st.ino) == (held.dev(), held.ino()) => Ok(lock),
        Ok(_) => bail!(
            "{at} was replaced while it was being locked: whoever replaced it does not share \
             the store's locks"
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => bail!(
            "{at} was removed while it was being locked: whoever removed it does not share \
             the store's locks"
        ),
        Err(e) => Err(e).with_context(|| format!("looking at {at}")),
    }
}

/// How [`flock`] takes a lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Access {
    Shared,
    Exclusive,
}

/// The lock [`flock`] did not wait for: another process holds it.
#[derive(Debug)]
pub struct Busy {
    pub path: PathBuf,
}

impl std::fmt::Display for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} is held by another process", self.path.display())
    }
}

impl std::error::Error for Busy {}

/// Lock `name` in the store at `root` as `access` says, waiting for it if `wait`, else failing
/// with [`Busy`]. The file is opened as [`open_lock`] opens it, and the lock kept only if its
/// name still binds it ([`still_named`]). A shared lock this user cannot open for writing, the
/// file being another's or the filesystem read-only, is taken on the same file opened
/// read-only: a lock file this user cannot make fails, rather than leave the handle unlocked.
pub(crate) fn flock(root: &Dir, name: &str, access: Access, wait: bool) -> Result<vk_fs::LockFile> {
    use vk_fs::Open;
    let path = root.shown().join(name);
    let file = match open_lock(root, name, Open::new().read().write().create(0o666)) {
        Ok(f) => f,
        Err(e)
            if access == Access::Shared
                && matches!(e.raw_os_error(), Some(libc::EACCES | libc::EROFS)) =>
        {
            match open_lock(root, name, Open::new().read()) {
                Ok(f) => f,
                Err(r) if r.kind() == std::io::ErrorKind::NotFound => {
                    return Err(e).with_context(|| {
                        format!(
                            "creating {}, which every user of the store locks: have the \
                             store's owner create it",
                            path.display()
                        )
                    });
                }
                Err(r) => return Err(r).with_context(|| format!("opening {}", path.display())),
            }
        }
        Err(e) => return Err(e).with_context(|| format!("opening {}", path.display())),
    };
    let mut op = match access {
        Access::Shared => libc::LOCK_SH,
        Access::Exclusive => libc::LOCK_EX,
    };
    if !wait {
        op |= libc::LOCK_NB;
    }
    loop {
        // SAFETY: the fd is owned by `file`, which the returned lock keeps open.
        if unsafe { libc::flock(file.as_raw_fd(), op) } == 0 {
            return still_named(root, name, vk_fs::LockFile::new(file));
        }
        let e = std::io::Error::last_os_error();
        match e.kind() {
            std::io::ErrorKind::Interrupted => continue,
            std::io::ErrorKind::WouldBlock => return Err(Busy { path }.into()),
            _ => return Err(e).with_context(|| format!("locking {}", path.display())),
        }
    }
}

/// [`LAYOUT_LOCK`] of the store at `root`, as `access` says, without waiting. If the lock is
/// busy, the error says what may hold it.
pub(crate) fn lock(root: &Dir, access: Access) -> Result<vk_fs::LockFile> {
    flock(root, LAYOUT_LOCK, access, false).map_err(|e| {
        if e.downcast_ref::<Busy>().is_some() {
            e.context(format!(
                "{}: another process has locked the store: perhaps the store's layout is being \
                 changed, or its files are being folded or unfolded; open the store again once \
                 that process is done",
                root.shown().display()
            ))
        } else {
            e
        }
    })
}

/// A directory the layout shards: a blob pool or a repository's membership markers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pool {
    /// `blobs/sha256` or `blobs/zstd`: 256 shards, named by two hex digits. A pool of tens
    /// of millions of blobs stays far below the ten million entries an ext4 directory holds
    /// without `large_dir`.
    Blobs,
    /// A repository's `blobs/`: 16 shards, named by one hex digit. A repository may hold a
    /// marker per chunk of a few TiB, but most hold few, and reading a repository's markers
    /// lists every shard it has.
    Markers,
}

impl Pool {
    /// The hex digits naming a shard.
    pub(crate) const fn digits(self) -> usize {
        match self {
            Pool::Blobs => 2,
            Pool::Markers => 1,
        }
    }

    /// Whether `name` names a shard of this pool: [`Pool::digits`] lowercase hex digits.
    pub(crate) fn is_shard(self, name: &str) -> bool {
        name.len() == self.digits() && name.bytes().all(is_lower_hex)
    }

    /// Where the file named `name`, a digest's hex, goes in the directory `dir`: in its shard
    /// when `sharded`, else directly in `dir`.
    pub(crate) fn path<'a>(self, dir: vk_fs::At<'a>, name: &str, sharded: bool) -> vk_fs::At<'a> {
        dir.join(self.rel(name, sharded))
    }

    /// [`Pool::path`], relative to the pool's directory.
    pub(crate) fn rel(self, name: &str, sharded: bool) -> PathBuf {
        match name.get(..self.digits()) {
            Some(shard) if sharded => Path::new(shard).join(name),
            _ => PathBuf::from(name),
        }
    }
}

fn is_lower_hex(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

/// `hex`'s path in the sharded blob pool `dir`: `dir/<first two hex digits>/hex`.
pub fn shard_path(dir: &Path, hex: &str) -> PathBuf {
    dir.join(Pool::Blobs.rel(hex, true))
}

/// What a listing of a pool ([`each_entry`]) found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Found {
    /// A regular file named by a digest, where the layout puts it.
    Placed,
    /// A regular `.tmp.*` file: a write's staging, live or abandoned.
    Temp,
    /// A regular file named by a digest, but not where the layout puts it: directly in a
    /// sharded pool, or in another digest's shard. No lookup reaches it.
    Misplaced,
    /// Any other regular file. Not the store's.
    Unknown,
    /// Not a regular file, and not a shard directory to list.
    Odd,
}

/// One entry of a pool listing.
pub(crate) struct Entry<'a> {
    pub(crate) found: Found,
    /// The name below the pool directory: `<shard>/<name>` in a shard. Empty for a name that
    /// is not UTF-8, which is never [`Found::Placed`], [`Found::Temp`] nor
    /// [`Found::Misplaced`].
    pub(crate) rel: &'a str,
    /// The digest, for [`Found::Placed`] and [`Found::Misplaced`].
    pub(crate) hex: &'a str,
    /// The directory listed, the pool's or a shard's, held for the listing.
    pub(crate) parent: &'a Dir,
    /// The entry's name in `parent`.
    pub(crate) name: &'a std::ffi::OsStr,
}

impl<'a> Entry<'a> {
    /// The entry, in the directory it was listed in.
    pub(crate) fn at(&self) -> vk_fs::At<'a> {
        self.parent.at(self.name)
    }
}

/// The pool directory `at`, held for a listing; with `opt`, `None` when it is missing. A
/// symlink at it, or anywhere above it below its base, is refused.
pub(crate) fn pool_dir(at: &vk_fs::At<'_>, opt: bool) -> Result<Option<Dir>> {
    match at.base().dir(at.rel()) {
        Ok(dir) => Ok(Some(dir)),
        Err(e) if opt && e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("opening {at}")),
    }
}

/// Every entry of the pool directory `dir`, one directory read at a time, handed to `each`
/// as it is read and classified by `pool` laid out as `sharded` says, until `each` breaks.
/// Sharded, the shard directories are listed in place of themselves, each entered from
/// `dir` without following a symlink. Anything this cannot read fails it, rather than leave
/// the listing shorter.
pub(crate) fn each_entry(
    dir: &Dir,
    pool: Pool,
    sharded: bool,
    mut each: impl FnMut(&Entry<'_>) -> Result<ControlFlow<()>>,
) -> Result<()> {
    let shown = dir.shown().display();
    let entries = dir.entries().with_context(|| format!("reading {shown}"))?;
    for e in entries {
        let e = e.with_context(|| format!("reading an entry of {shown}"))?;
        let name = e.name().to_str();
        if sharded
            && e.kind() == vk_fs::Kind::Dir
            && let Some(shard) = name.filter(|n| pool.is_shard(n))
        {
            let inner = dir
                .dir(Path::new(shard))
                .with_context(|| format!("opening {}", dir.at(shard)))?;
            let entries = inner
                .entries()
                .with_context(|| format!("reading {}", inner.shown().display()))?;
            for f in entries {
                let f =
                    f.with_context(|| format!("reading an entry of {}", inner.shown().display()))?;
                let n = f.name().to_str();
                let rel = n.map(|n| format!("{shard}/{n}")).unwrap_or_default();
                let (found, hex) = classify(f.kind(), n, |hex| hex.starts_with(shard));
                let entry = Entry {
                    found,
                    rel: &rel,
                    hex,
                    parent: &inner,
                    name: f.name(),
                };
                if each(&entry)?.is_break() {
                    return Ok(());
                }
            }
            continue;
        }
        let (found, hex) = classify(e.kind(), name, |_| !sharded);
        let entry = Entry {
            found,
            rel: name.unwrap_or_default(),
            hex,
            parent: dir,
            name: e.name(),
        };
        if each(&entry)?.is_break() {
            return Ok(());
        }
    }
    Ok(())
}

/// What an entry of kind `kind` named `name` is, where a digest is placed if `placed` says.
fn classify(kind: vk_fs::Kind, name: Option<&str>, placed: impl Fn(&str) -> bool) -> (Found, &str) {
    let file = kind == vk_fs::Kind::File;
    let Some(name) = name.filter(|_| file) else {
        return (if file { Found::Unknown } else { Found::Odd }, "");
    };
    if crate::is_blob_hex(name) {
        return match placed(name) {
            true => (Found::Placed, name),
            false => (Found::Misplaced, name),
        };
    }
    match name.starts_with(".tmp.") {
        true => (Found::Temp, ""),
        false => (Found::Unknown, ""),
    }
}

/// The error for a pool entry no lookup of this layout reaches, or that is not a file:
/// what stops a gc or an exact count, rather than leave it out.
pub(crate) fn stray(entry: &Entry<'_>, root: &Path) -> anyhow::Error {
    let at = entry.at();
    match entry.found {
        Found::Misplaced => anyhow::anyhow!(
            "{at} is not where the store's layout puts it, so no lookup finds it; {}",
            repair_hint(root)
        ),
        _ => anyhow::anyhow!("{at} is not a plain file"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    fn area(name: &str) -> PathBuf {
        let root = crate::testtmp::root().join(format!("layout-{name}"));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    fn pin(root: &Path) -> Dir {
        Dir::open(root).unwrap()
    }

    fn message(r: Result<impl Sized>) -> String {
        match r {
            Ok(_) => panic!("succeeded"),
            Err(e) => format!("{e:#}"),
        }
    }

    /// A new store is sharded, and says so; one a vk-registry from before shards made, its
    /// directories there and no layout file, stays unsharded and gets none. A directory
    /// named as the layout file is without its dot, as a pulled image may be, is no layout.
    #[test]
    fn a_new_store_is_sharded_and_an_old_one_stays_unsharded() {
        let root = area("new");
        std::fs::create_dir(root.join("layout")).unwrap();
        let store = Store::new(root.clone()).unwrap();
        assert!(store.is_sharded());
        assert_eq!(
            std::fs::read(root.join(LAYOUT_FILE)).unwrap(),
            b"sharded-v1\n"
        );
        drop(store);
        assert!(Store::open(&root).unwrap().unwrap().is_sharded());

        for d in STORE_DIRS {
            let root = area(&format!("old-{}", d.replace('/', "-")));
            std::fs::create_dir_all(root.join(d)).unwrap();
            let store = Store::new(root.clone()).unwrap();
            assert!(!store.is_sharded(), "{d}");
            assert!(!root.join(LAYOUT_FILE).exists(), "{d}");
            drop(store);
            assert!(!Store::open(&root).unwrap().unwrap().is_sharded(), "{d}");
        }
    }

    #[test]
    fn migration_hint_only_for_standalone_unsharded_stores() {
        let root = area("note-old");
        std::fs::create_dir_all(root.join(STORE_DIRS[0])).unwrap();
        let old = Store::new(root.clone()).unwrap();
        assert!(!old.is_sharded());
        let note = unsharded_note(&old, false).expect("missing migration hint");
        let command = format!("`vk-registry migrate-layout --root {}`", root.display());
        assert!(note.contains(&command), "{note}");
        assert_eq!(unsharded_note(&old, true), None);

        std::fs::create_dir_all(root.join(crate::artifacts::dirs::DIR_LOCKS)).unwrap();
        let note = unsharded_note(&old, false).expect("missing migration hint");
        assert!(note.contains("migrate-layout --config"), "{note}");

        let new = Store::new(area("note-new")).unwrap();
        assert!(new.is_sharded());
        assert_eq!(unsharded_note(&new, false), None);
    }

    /// `migrate-layout` refuses vk's default local cache, so the hint must not suggest it there.
    /// The test runs again in a child process whose `XDG_CACHE_HOME` is a scratch directory.
    #[test]
    fn no_migration_hint_for_the_default_local_cache() {
        const CHILD: &str = "VK_TEST_LAYOUT_DEFAULT_CACHE";
        const NAME: &str = "layout::tests::no_migration_hint_for_the_default_local_cache";
        if vk_testchild::child_marker(CHILD).is_none() {
            let cache = area("note-default");
            let output = {
                let _guard = vk_testchild::env_guard();
                vk_testchild::child_test(NAME)
                    .env(CHILD, "1")
                    .env("XDG_CACHE_HOME", &cache)
                    .output()
                    .unwrap()
            };
            vk_testchild::ran_alone(NAME, &output);
            return;
        }
        let root = crate::located_default_root().unwrap();
        std::fs::create_dir_all(root.join(STORE_DIRS[0])).unwrap();
        let store = Store::new(root).unwrap();
        assert!(!store.is_sharded());
        assert_eq!(unsharded_note(&store, false), None);
    }

    /// Only a regular file holding exactly a layout this binary knows names one.
    #[test]
    fn a_layout_file_is_read_strictly() {
        let root = area("strict");
        drop(Store::new(root.clone()).unwrap());
        let path = root.join(LAYOUT_FILE);
        for bad in [
            &b"sharded-v1"[..],
            b"sharded-v1\n\n",
            b" sharded-v1\n",
            b"sharded-v2\n",
        ] {
            std::fs::write(&path, bad).unwrap();
            let err = message(Store::new(root.clone()));
            assert!(err.contains("unsupported store layout"), "{bad:?}: {err}");
            assert!(
                message(Store::open(&root)).contains("unsupported"),
                "{bad:?}"
            );
        }
        std::fs::write(&path, b"migrating-v1\n").unwrap();
        for err in [
            message(Store::new(root.clone())),
            message(Store::open(&root)),
        ] {
            assert!(err.contains("was cut short"), "{err}");
            assert!(err.contains("migrate-layout --root"), "{err}");
        }
        std::fs::remove_file(&path).unwrap();
        std::fs::write(root.join("elsewhere"), b"sharded-v1\n").unwrap();
        std::os::unix::fs::symlink("elsewhere", &path).unwrap();
        assert!(message(Store::new(root.clone())).contains(LAYOUT_FILE));
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(message(Store::new(root.clone())).contains("not a regular file"));
    }

    /// A store whose layout is changing does not open, nor wait for it to open.
    #[test]
    fn a_store_whose_layout_changes_does_not_open() {
        let root = area("busy");
        drop(Store::new(root.clone()).unwrap());
        let changing = lock(&pin(&root), Access::Exclusive).unwrap();
        for err in [
            message(Store::new(root.clone())),
            message(Store::open(&root)),
        ] {
            assert!(err.contains("layout is being changed"), "{err}");
        }
        drop(changing);
        let store = Store::new(root.clone()).unwrap();
        // Nor does a change start under a handle.
        let err = message(lock(&pin(&root), Access::Exclusive));
        assert!(err.contains("layout is being changed"), "{err}");
        drop(store);
        drop(lock(&pin(&root), Access::Exclusive).unwrap());
    }

    /// A layout lock that is a symlink or no regular file is refused, and so is a missing one
    /// this user cannot make: a handle is never without its lock.
    #[test]
    fn a_layout_lock_is_a_regular_file_of_the_store() {
        let root = area("lockfile");
        drop(Store::new(root.clone()).unwrap());
        let path = root.join(LAYOUT_LOCK);
        std::fs::remove_file(&path).unwrap();
        std::fs::write(root.join("elsewhere"), b"").unwrap();
        std::os::unix::fs::symlink("elsewhere", &path).unwrap();
        assert!(message(Store::open(&root)).contains(LAYOUT_LOCK));
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(message(Store::open(&root)).contains(LAYOUT_LOCK));
        std::fs::remove_dir(&path).unwrap();

        // SAFETY: geteuid has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            return; // permissions bind no root
        }
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path, m: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        };
        mode(&root, 0o555);
        let err = message(Store::open(&root));
        mode(&root, 0o755);
        assert!(err.contains("have the store's owner create it"), "{err}");

        // One this user may only read is locked read-only, shared, and excludes a change.
        drop(Store::new(root.clone()).unwrap());
        mode(&path, 0o444);
        let store = Store::open(&root);
        mode(&path, 0o644);
        let store = store.unwrap().unwrap();
        let err = message(lock(&pin(&root), Access::Exclusive));
        assert!(err.contains("layout is being changed"), "{err}");
        drop(store);
    }

    /// Stores opened at once on a new root agree on its layout, and record it once.
    #[test]
    fn concurrent_first_opens_agree_on_the_layout() {
        let root = area("concurrent");
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|s| {
            let opened: Vec<_> = (0..8)
                .map(|_| {
                    s.spawn(|| {
                        start.wait();
                        Store::new(root.clone()).map(|s| s.is_sharded())
                    })
                })
                .collect();
            for o in opened {
                assert!(o.join().unwrap().unwrap());
            }
        });
        assert_eq!(
            std::fs::read(root.join(LAYOUT_FILE)).unwrap(),
            b"sharded-v1\n"
        );
    }

    /// Any layout file, or one that cannot be looked at, may need a reader of shards; only a
    /// store without one does not.
    #[test]
    fn any_layout_file_may_need_a_reader_of_shards() {
        let root = area("reader");
        assert!(!needs_sharded_reader(&root));
        let path = root.join(LAYOUT_FILE);
        for body in [&b"sharded-v1\n"[..], b"migrating-v1\n", b"garbage"] {
            std::fs::write(&path, body).unwrap();
            assert!(needs_sharded_reader(&root), "{body:?}");
        }
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(needs_sharded_reader(&root));
        std::fs::remove_dir(&path).unwrap();
        std::os::unix::fs::symlink("nowhere", &path).unwrap();
        assert!(needs_sharded_reader(&root));
        // A root that is a file: ENOTDIR, not a missing file.
        let file = root.join("file");
        std::fs::write(&file, b"").unwrap();
        assert!(needs_sharded_reader(&file));
    }

    /// A strict marker listing, for quota and revocation, fails on what may hide markers: a
    /// shard that is a symlink, or a directory that is no shard; a lenient one skips them.
    #[test]
    fn a_strict_marker_listing_reads_every_marker_or_fails() {
        let root = area("markers");
        let store = Store::new(root.clone()).unwrap();
        let hex = "a".repeat(64);
        store.record_blob("app", &hex).unwrap();
        let markers = root.join("repos/app/blobs");
        let count = |strict: bool| {
            let mut n = 0;
            store
                .each_marker(Path::new("repos/app/blobs"), strict, |_, _| {
                    n += 1;
                    Ok(ControlFlow::Continue(()))
                })
                .map(|()| n)
        };
        assert_eq!(count(true).unwrap(), 1);
        std::fs::rename(markers.join("a"), root.join("aside")).unwrap();
        std::os::unix::fs::symlink(root.join("aside"), markers.join("a")).unwrap();
        assert!(message(count(true)).contains("not a plain file"));
        assert_eq!(count(false).unwrap(), 0);
        std::fs::remove_file(markers.join("a")).unwrap();
        std::fs::rename(root.join("aside"), markers.join("hidden")).unwrap();
        assert!(message(count(true)).contains("not a plain file"));
    }

    /// A pool listing finds each file where the layout puts it, tells a misplaced digest
    /// from a staging file and a stranger, and stops when asked.
    #[test]
    fn a_pool_listing_classifies_what_it_finds() {
        let dir = area("listing");
        let (a, b) = ("ab".repeat(32), "f3".repeat(32));
        for p in [
            dir.join("ab").join(&a),
            dir.join("ab").join(&b),
            dir.join(&a),
            dir.join(".tmp.1.2"),
            dir.join("ab/.tmp.1.3"),
            dir.join("notes"),
        ] {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, b"x").unwrap();
        }
        std::fs::create_dir_all(dir.join("zz")).unwrap();
        let seen = |sharded: bool| {
            let mut seen = Vec::new();
            each_entry(&pin(&dir), Pool::Blobs, sharded, |e| {
                seen.push((e.rel.to_string(), e.found));
                Ok(ControlFlow::Continue(()))
            })
            .unwrap();
            seen.sort_by(|x, y| x.0.cmp(&y.0));
            seen
        };
        assert_eq!(
            seen(true),
            [
                (".tmp.1.2".to_string(), Found::Temp),
                ("ab/.tmp.1.3".to_string(), Found::Temp),
                (format!("ab/{a}"), Found::Placed),
                (format!("ab/{b}"), Found::Misplaced),
                (a.clone(), Found::Misplaced),
                ("notes".to_string(), Found::Unknown),
                ("zz".to_string(), Found::Odd),
            ]
        );
        assert_eq!(
            seen(false),
            [
                (".tmp.1.2".to_string(), Found::Temp),
                ("ab".to_string(), Found::Odd),
                (a.clone(), Found::Placed),
                ("notes".to_string(), Found::Unknown),
                ("zz".to_string(), Found::Odd),
            ]
        );
        let mut first = 0;
        let pin = pin(&dir);
        each_entry(&pin, Pool::Blobs, true, |_| {
            first += 1;
            Ok(ControlFlow::Break(()))
        })
        .unwrap();
        assert_eq!(first, 1);
        assert!(pool_dir(&pin.at("none"), false).is_err());
        assert!(pool_dir(&pin.at("none"), true).unwrap().is_none());
        // A shard swapped for a symlink is not listed through.
        let outside = area("listing-outside");
        std::fs::write(outside.join(&a), b"x").unwrap();
        std::fs::rename(dir.join("ab"), dir.join("ab.aside")).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("ab")).unwrap();
        let mut odd = Vec::new();
        each_entry(&pin, Pool::Blobs, true, |e| {
            if e.rel == "ab" {
                odd.push(e.found);
            }
            assert!(
                !e.rel.starts_with("ab/"),
                "listed through the link: {}",
                e.rel
            );
            Ok(ControlFlow::Continue(()))
        })
        .unwrap();
        assert_eq!(odd, [Found::Odd]);
        assert_eq!(
            Pool::Markers.path(pin.join("x"), &a, true).rel(),
            Path::new("x/a").join(&a)
        );
        assert_eq!(shard_path(&dir, &b), dir.join("f3").join(&b));
    }

    /// What a test puts at a store's name once it has moved the store away.
    const DECOY: &[u8] = b"not a store\n";

    /// Where [`displace`] moves `root`.
    fn moved(root: &Path) -> PathBuf {
        root.with_extension("moved")
    }

    /// Rename `root` to [`moved`] and put a decoy directory at its name.
    fn displace(root: &Path) -> impl FnOnce() -> std::io::Result<()> + Send + 'static {
        let root = root.to_path_buf();
        move || {
            std::fs::rename(&root, moved(&root))?;
            std::fs::create_dir(&root)?;
            std::fs::write(root.join("decoy"), DECOY)
        }
    }

    /// That the decoy [`displace`] put at `root` holds what it put there and nothing else.
    fn assert_decoy(root: &Path) {
        let names: Vec<_> = std::fs::read_dir(root)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["decoy"]);
        assert_eq!(std::fs::read(root.join("decoy")).unwrap(), DECOY);
    }

    /// `root`, opened, with [`displace`] run the first time `point` is reached.
    fn displaced_at(root: &Path, point: &str) -> Dir {
        let _ = std::fs::remove_dir_all(moved(root));
        let hooks = vk_fs::Hooks::new();
        hooks.once(point, displace(root));
        Dir::open(root).unwrap().with_hooks(hooks)
    }

    /// A new store's root renamed away and replaced once its layout lock is taken, before its
    /// layout is looked at, or once the store lock is taken, before the layout is recorded:
    /// the layout, the locks and the store's directories are all made in the directory
    /// opened, and the decoy is left as it was, by the store's later locks too.
    #[test]
    fn a_new_store_is_made_in_the_directory_opened() {
        for (name, point) in [
            ("locked", hook::LOCKED),
            ("initialising", hook::INITIALISING),
        ] {
            let root = area(&format!("displaced-new-{name}"));
            let store = Store::new_in(displaced_at(&root, point)).unwrap();
            assert!(store.is_sharded(), "{name}");
            let moved = moved(&root);
            assert_eq!(
                std::fs::read(moved.join(LAYOUT_FILE)).unwrap(),
                b"sharded-v1\n",
                "{name}"
            );
            for f in [LAYOUT_LOCK, crate::STORE_LOCK] {
                assert!(moved.join(f).is_file(), "{name}: {f}");
            }
            for d in STORE_DIRS {
                assert!(moved.join(d).is_dir(), "{name}: {d}");
            }
            assert_decoy(&root);
            drop(store.lock_exclusive().unwrap());
            drop(store.lock_namespace().unwrap());
            assert_decoy(&root);
        }
    }

    /// An existing store's root renamed away and replaced once its layout lock is taken,
    /// before its layout is read: the handle reads the layout of the directory it locked.
    #[test]
    fn an_existing_store_is_read_in_the_directory_opened() {
        let root = area("displaced-old");
        std::fs::create_dir_all(root.join("blobs/sha256")).unwrap();
        let store = Store::open_in(displaced_at(&root, hook::LOCKED))
            .unwrap()
            .unwrap();
        assert!(!store.is_sharded());
        assert!(moved(&root).join(LAYOUT_LOCK).is_file());
        assert!(!moved(&root).join(LAYOUT_FILE).exists());
        assert_decoy(&root);
    }

    /// A lock taken on a file whose name is replaced, or removed, before the name is looked at
    /// again is refused, and released: the store's other users lock what the name binds.
    #[test]
    fn a_lock_whose_name_is_replaced_once_taken_is_refused() {
        let root = area("relocked");
        drop(Store::new(root.clone()).unwrap());
        // The file locked stays at `aside`, to look at its lock.
        let aside = root.join("aside");
        let replace = |name: &'static str| {
            let (root, aside) = (root.clone(), aside.clone());
            move || {
                std::fs::rename(root.join(name), aside)?;
                std::fs::write(root.join(name), b"")
            }
        };
        let released = || {
            let f = std::fs::File::open(&aside).unwrap();
            // SAFETY: flock(2) on a descriptor `f` keeps open; LOCK_NB never waits.
            let got = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            drop(vk_fs::LockFile::new(f));
            got == 0
        };
        let hooks = vk_fs::Hooks::new();
        let opened = || Dir::open(&root).unwrap().with_hooks(hooks.clone());
        hooks.once(hook::LOCKED, replace(LAYOUT_LOCK));
        let err = message(Store::open_in(opened()));
        assert!(
            err.contains("was replaced while it was being locked"),
            "{err}"
        );
        assert!(err.contains(LAYOUT_LOCK), "{err}");
        assert!(released());
        drop(lock(&pin(&root), Access::Exclusive).unwrap());

        let store = Store::open_in(opened()).unwrap().unwrap();
        hooks.once(hook::LOCKED, replace(crate::STORE_LOCK));
        let err = message(store.lock_exclusive());
        assert!(
            err.contains("was replaced while it was being locked"),
            "{err}"
        );
        assert!(released());
        let (gone, kept) = (root.join(crate::STORE_LOCK), aside.clone());
        hooks.once(hook::LOCKED, move || std::fs::rename(&gone, kept));
        let err = message(store.lock_shared());
        assert!(
            err.contains("was removed while it was being locked"),
            "{err}"
        );
        assert!(released());
        drop(store.lock_exclusive().unwrap());
    }
}
