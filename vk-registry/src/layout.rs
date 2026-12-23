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

use std::io::Read;
use std::ops::ControlFlow;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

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
pub(crate) fn recorded(root: &Path) -> Result<Option<Layout>> {
    use std::os::unix::fs::OpenOptionsExt;
    let path = root.join(LAYOUT_FILE);
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("opening {}", path.display())),
    };
    if !file
        .metadata()
        .with_context(|| format!("reading {}", path.display()))?
        .is_file()
    {
        bail!("{} is not a regular file", path.display());
    }
    let mut bytes = Vec::new();
    file.take(64)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {}", path.display()))?;
    match Layout::parse(&bytes) {
        Some(l) => Ok(Some(l)),
        None => bail!(
            "{}: unsupported store layout {:?}; a newer vk-registry may have written it",
            path.display(),
            String::from_utf8_lossy(&bytes).trim()
        ),
    }
}

/// Record `layout` at `root`, durably: the file's bytes, then its name in the root.
pub(crate) fn record(root: &Path, layout: Layout) -> Result<()> {
    let path = root.join(LAYOUT_FILE);
    match layout.contents() {
        Some(c) => vk_fs::write_atomic_durable(&path, c.as_bytes(), 0o644)
            .with_context(|| format!("writing {}", path.display())),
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
pub(crate) fn settled(root: &Path) -> Result<Option<Layout>> {
    let mut established = false;
    for d in STORE_DIRS {
        let p = root.join(d);
        match std::fs::symlink_metadata(&p) {
            Ok(_) => established = true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("looking at {}", p.display())),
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
pub(crate) fn check_sharded(root: &Path) -> Result<()> {
    match settled(root)? {
        None | Some(Layout::Sharded) => Ok(()),
        Some(Layout::Unsharded) => bail!("{} is an unsharded store", root.display()),
        Some(Layout::Migrating) => Err(cut_short(root)),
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

/// Say once that `store`, being served, is unsharded and how to shard it, unless it is vk's own
/// local cache, which stays so.
pub(crate) fn note_unsharded(store: &crate::Store) {
    if store.is_sharded() || is_builtin(&store.root) {
        return;
    }
    eprintln!(
        "vk-registry: the store at {} is unsharded; offline, `vk-registry migrate-layout` shards \
         it for good, once every vk-registry and vk using it is of this release or later",
        store.root.display()
    );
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
pub(crate) fn initialise(root: &Path) -> Result<bool> {
    // Recorded, but the store's directories not made yet: the initialiser that recorded it
    // may not have synced it. Its lock waits for that; one that died before is done here,
    // before anything is written in that layout.
    let unsynced =
        |l: Option<Layout>| l == Some(Layout::Sharded) && !root.join(STORE_DIRS[0]).exists();
    let found = settled(root)?;
    if let Some(l) = found.filter(|_| !unsynced(found)) {
        return opens_sharded(root, l);
    }
    let _init = flock(root, crate::STORE_LOCK, Access::Exclusive, true)?;
    let found = settled(root)?;
    if unsynced(found) {
        std::fs::File::open(root)
            .and_then(|d| d.sync_all())
            .with_context(|| format!("syncing {}", root.display()))?;
        return Ok(true);
    }
    if let Some(l) = found {
        return opens_sharded(root, l);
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
/// with [`Busy`]. The file is made if missing, never truncated or followed through a symlink,
/// and must be a regular file. A shared lock this user cannot open for writing, the file
/// being another's or the filesystem read-only, is taken on the same file opened read-only:
/// a lock file this user cannot make fails, rather than leave the handle unlocked.
pub(crate) fn flock(
    root: &Path,
    name: &str,
    access: Access,
    wait: bool,
) -> Result<vk_fs::LockFile> {
    use std::os::unix::fs::OpenOptionsExt;
    let path = root.join(name);
    // Leave the mode to the umask, for stores shared by a group.
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&path)
    {
        Ok(f) => f,
        Err(e)
            if access == Access::Shared
                && matches!(e.raw_os_error(), Some(libc::EACCES | libc::EROFS)) =>
        {
            match std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(&path)
            {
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
    if !file
        .metadata()
        .with_context(|| format!("reading {}", path.display()))?
        .is_file()
    {
        bail!("{} is not a regular file", path.display());
    }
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
            return Ok(vk_fs::LockFile::new(file));
        }
        let e = std::io::Error::last_os_error();
        match e.kind() {
            std::io::ErrorKind::Interrupted => continue,
            std::io::ErrorKind::WouldBlock => return Err(Busy { path }.into()),
            _ => return Err(e).with_context(|| format!("locking {}", path.display())),
        }
    }
}

/// [`LAYOUT_LOCK`] of the store at `root`, as `access` says, without waiting. Busy, the
/// error says the layout is changing.
pub(crate) fn lock(root: &Path, access: Access) -> Result<vk_fs::LockFile> {
    flock(root, LAYOUT_LOCK, access, false).map_err(|e| {
        if e.downcast_ref::<Busy>().is_some() {
            e.context(format!(
                "{}: the store's layout is being changed; open it again once that is done",
                root.display()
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
    pub(crate) fn path(self, dir: &Path, name: &str, sharded: bool) -> PathBuf {
        match name.get(..self.digits()) {
            Some(shard) if sharded => dir.join(shard).join(name),
            _ => dir.join(name),
        }
    }
}

fn is_lower_hex(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

/// `hex`'s path in the sharded blob pool `dir`: `dir/<first two hex digits>/hex`.
pub fn shard_path(dir: &Path, hex: &str) -> PathBuf {
    Pool::Blobs.path(dir, hex, true)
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
    pub(crate) dirent: &'a std::fs::DirEntry,
}

/// Every entry of the pool directory `dir`, one directory read at a time, handed to `each`
/// as it is read and classified by `pool` laid out as `sharded` says, until `each` breaks.
/// Sharded, the shard directories are listed in place of themselves. With `opt`, a missing
/// `dir` is an empty one; anything this cannot read fails it, rather than leave the listing
/// shorter.
pub(crate) fn each_entry(
    dir: &Path,
    pool: Pool,
    sharded: bool,
    opt: bool,
    mut each: impl FnMut(&Entry<'_>) -> Result<ControlFlow<()>>,
) -> Result<()> {
    let entries = match std::fs::read_dir(dir) {
        Err(e) if opt && e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        r => r.with_context(|| format!("reading {}", dir.display()))?,
    };
    for e in entries {
        let e = e.with_context(|| format!("reading an entry of {}", dir.display()))?;
        let ft = e
            .file_type()
            .with_context(|| format!("stat-ing {}", e.path().display()))?;
        let name = e.file_name();
        let name = name.to_str();
        if sharded
            && ft.is_dir()
            && let Some(shard) = name.filter(|n| pool.is_shard(n))
        {
            let inner = e.path();
            let entries = std::fs::read_dir(&inner)
                .with_context(|| format!("reading {}", inner.display()))?;
            for f in entries {
                let f = f.with_context(|| format!("reading an entry of {}", inner.display()))?;
                let ft = f
                    .file_type()
                    .with_context(|| format!("stat-ing {}", f.path().display()))?;
                let n = f.file_name();
                let n = n.to_str();
                let rel = n.map(|n| format!("{shard}/{n}")).unwrap_or_default();
                let (found, hex) = classify(ft, n, |hex| hex.starts_with(shard));
                let entry = Entry {
                    found,
                    rel: &rel,
                    hex,
                    dirent: &f,
                };
                if each(&entry)?.is_break() {
                    return Ok(());
                }
            }
            continue;
        }
        let (found, hex) = classify(ft, name, |_| !sharded);
        let entry = Entry {
            found,
            rel: name.unwrap_or_default(),
            hex,
            dirent: &e,
        };
        if each(&entry)?.is_break() {
            return Ok(());
        }
    }
    Ok(())
}

/// What an entry of type `ft` named `name` is, where a digest is placed if `placed` says.
fn classify(
    ft: std::fs::FileType,
    name: Option<&str>,
    placed: impl Fn(&str) -> bool,
) -> (Found, &str) {
    let Some(name) = name.filter(|_| ft.is_file()) else {
        return (
            if ft.is_file() {
                Found::Unknown
            } else {
                Found::Odd
            },
            "",
        );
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
    let path = entry.dirent.path();
    match entry.found {
        Found::Misplaced => anyhow::anyhow!(
            "{} is not where the store's layout puts it, so no lookup finds it; {}",
            path.display(),
            repair_hint(root)
        ),
        _ => anyhow::anyhow!("{} is not a plain file", path.display()),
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
        let changing = lock(&root, Access::Exclusive).unwrap();
        for err in [
            message(Store::new(root.clone())),
            message(Store::open(&root)),
        ] {
            assert!(err.contains("layout is being changed"), "{err}");
        }
        drop(changing);
        let store = Store::new(root.clone()).unwrap();
        // Nor does a change start under a handle.
        let err = message(lock(&root, Access::Exclusive));
        assert!(err.contains("layout is being changed"), "{err}");
        drop(store);
        drop(lock(&root, Access::Exclusive).unwrap());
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
        let err = message(lock(&root, Access::Exclusive));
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
                .each_marker(&markers, strict, |_, _| {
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
            each_entry(&dir, Pool::Blobs, sharded, false, |e| {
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
        each_entry(&dir, Pool::Blobs, true, false, |_| {
            first += 1;
            Ok(ControlFlow::Break(()))
        })
        .unwrap();
        assert_eq!(first, 1);
        assert!(
            each_entry(
                &dir.join("none"),
                Pool::Blobs,
                true,
                false,
                |_| unreachable!()
            )
            .is_err()
        );
        each_entry(
            &dir.join("none"),
            Pool::Blobs,
            true,
            true,
            |_| unreachable!(),
        )
        .unwrap();
        assert_eq!(Pool::Markers.path(&dir, &a, true), dir.join("a").join(&a));
        assert_eq!(shard_path(&dir, &b), dir.join("f3").join(&b));
    }
}
