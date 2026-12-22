//! An acknowledged write must survive power loss. File contents are synced before the rename
//! that publishes them and directory entries afterward, every directory on the way included.

use std::collections::HashMap;
use std::ffi::CString;
use std::io::Write as _;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result};

use log::Event;

static SEQ: AtomicU64 = AtomicU64::new(0);

/// Directories this process synced into their parents, by path, each held open: another
/// writer finding the same directory there need not sync it again. Held open, a directory
/// keeps its inode even once removed, so one made there again, by any process, is told apart.
/// Bounded: past it, the set starts over, which costs syncs, never safety.
static SYNCED_DIRS: Mutex<Option<HashMap<PathBuf, Held>>> = Mutex::new(None);

/// The directories [`SYNCED_DIRS`] holds open at most.
pub(crate) const SYNCED_DIRS_MAX: usize = 64;

/// What [`SYNCED_DIRS`] keeps of a directory: the directory, held open. Tests keep its
/// identity only, and never start over: tests side by side would otherwise run out of
/// descriptors, or change what the others sync, which their crash points count.
#[cfg(not(test))]
type Held = std::fs::File;
#[cfg(test)]
type Held = (u64, u64);

#[cfg(not(test))]
const KEPT_MAX: usize = SYNCED_DIRS_MAX;
#[cfg(test)]
const KEPT_MAX: usize = 1 << 20;

fn identity(m: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (m.dev(), m.ino())
}

/// The identity of the directory `held` is.
fn held_identity(held: &Held) -> Option<(u64, u64)> {
    #[cfg(not(test))]
    return held.metadata().ok().map(|m| identity(&m));
    #[cfg(test)]
    Some(*held)
}

fn synced_before(dir: &Path) -> bool {
    let held = {
        let set = SYNCED_DIRS.lock().unwrap_or_else(|e| e.into_inner());
        set.as_ref()
            .and_then(|s| s.get(dir))
            .and_then(held_identity)
    };
    let Some(held) = held else { return false };
    std::fs::symlink_metadata(dir).is_ok_and(|m| identity(&m) == held)
}

/// `dir` itself, held without reading it.
fn hold(dir: &Path) -> Option<Held> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)
        .ok()?;
    #[cfg(not(test))]
    return Some(file);
    #[cfg(test)]
    file.metadata().ok().map(|m| identity(&m))
}

fn note_synced(dir: &Path, held: Held) {
    let mut set = SYNCED_DIRS.lock().unwrap_or_else(|e| e.into_inner());
    let set = set.get_or_insert_with(HashMap::new);
    if set.len() >= KEPT_MAX {
        set.clear();
    }
    set.insert(dir.to_path_buf(), held);
}

/// Make `rel`'s directories under `base`, whose own entry is durable, each synced into its
/// parent: one this call made, and one another writer made that may not be synced yet.
pub(crate) fn mkdirs(base: &Path, rel: &Path) -> Result<()> {
    let mut dir = base.to_path_buf();
    for c in rel.components() {
        let parent = dir.clone();
        dir.push(c);
        match std::fs::create_dir(&dir) {
            Ok(()) => log::event(Event::MadeDir(dir.clone()))?,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if synced_before(&dir) {
                    continue;
                }
            }
            Err(e) => return Err(e).with_context(|| format!("creating {}", dir.display())),
        }
        // Held before the sync: whatever directory it is, its entry is synced after.
        let held = hold(&dir);
        sync_dir(&parent)?;
        if let Some(held) = held {
            note_synced(&dir, held);
        }
    }
    Ok(())
}

/// Sync `dir` and every directory above it that can be opened, so a store root made by
/// `create_dir_all` keeps its place on a power cut.
pub(crate) fn sync_chain(dir: &Path) -> Result<()> {
    let dir = std::path::absolute(dir).with_context(|| dir.display().to_string())?;
    sync_dir(&dir)?;
    for up in dir.ancestors().skip(1) {
        match std::fs::File::open(up) {
            Ok(d) => d
                .sync_all()
                .with_context(|| format!("syncing the directory {}", up.display()))?,
            // A directory above the store this user cannot read is not one it made.
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {}
            Err(e) => return Err(e).with_context(|| format!("opening {}", up.display())),
        }
        log::event(Event::SyncedDir(up.to_path_buf()))?;
    }
    Ok(())
}

/// A synced staging file in `dir`, holding `bytes`.
fn stage(dir: &Path, bytes: &[u8]) -> Result<PathBuf> {
    let tmp = dir.join(format!(
        ".tmp.{}.{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let staged = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()
    })();
    if let Err(e) = staged {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("writing {}", tmp.display()));
    }
    Ok(tmp)
}

/// Publish `bytes` at `path`, replacing what is there, by a synced file staged in `staging`
/// (on `path`'s filesystem, outside the directory `path` is read from) and renamed over it;
/// then sync both directories.
pub(crate) fn replace(path: &Path, bytes: &[u8], staging: &Path) -> Result<()> {
    let dir = path.parent().context("a path with no directory")?;
    let tmp = stage(staging, bytes)?;
    log::event(Event::Synced(path.to_path_buf()))?;
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("renaming into {}", path.display()));
    }
    log::event(Event::Renamed(path.to_path_buf()))?;
    sync_dir(dir)?;
    sync_dir(staging)
}

/// Stage and sync `bytes` beside `path` in its existing directory. Return whether the
/// rename published the file without replacing an existing one. The caller charges the
/// allocation before [`sync_dir`] so a failed sync still counts against the cap.
pub(crate) fn publish_new(path: &Path, bytes: &[u8]) -> Result<bool> {
    let dir = path.parent().context("a path with no directory")?;
    let tmp = stage(dir, bytes)?;
    log::event(Event::Synced(path.to_path_buf()))?;
    match rename_noreplace(&tmp, path) {
        Ok(()) => {}
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                return Ok(false);
            }
            return Err(e).with_context(|| format!("renaming into {}", path.display()));
        }
    }
    log::event(Event::Renamed(path.to_path_buf()))?;
    Ok(true)
}

/// `rename(2)` of `from` to `to` unless something is at `to`; by `link(2)` where the
/// filesystem has no `RENAME_NOREPLACE`.
fn rename_noreplace(from: &Path, to: &Path) -> std::io::Result<()> {
    let c = |p: &Path| {
        CString::new(p.as_os_str().as_bytes()).map_err(|_| std::io::ErrorKind::InvalidInput)
    };
    let (f, t) = (c(from)?, c(to)?);
    // SAFETY: both names are NUL-terminated and outlive the call. The raw system call: not
    // every libc wraps `renameat2`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            f.as_ptr(),
            libc::AT_FDCWD,
            t.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let e = std::io::Error::last_os_error();
    match e.raw_os_error() {
        Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP) => {
            std::fs::hard_link(from, to)?;
            let _ = std::fs::remove_file(from);
            Ok(())
        }
        _ => Err(e),
    }
}

/// Create the empty file `path`, whose directory exists, unless it is there already, and
/// make it durable either way; whether this call created it.
pub(crate) fn create(path: &Path) -> Result<bool> {
    let created = match std::fs::File::create_new(path) {
        Ok(_) => {
            log::event(Event::Renamed(path.to_path_buf()))?;
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(e) => return Err(e).with_context(|| format!("creating {}", path.display())),
    };
    sync_existing(path)?;
    Ok(created)
}

/// Make sure the file at `path`, which some earlier write may have published without syncing
/// before a crash, is durable now: its bytes, and its name in its directory.
pub(crate) fn sync_existing(path: &Path) -> Result<()> {
    std::fs::File::open(path)
        .and_then(|f| f.sync_all())
        .with_context(|| format!("syncing {}", path.display()))?;
    log::event(Event::Synced(path.to_path_buf()))?;
    sync_dir(path.parent().context("a path with no directory")?)
}

pub(crate) fn sync_dir(dir: &Path) -> Result<()> {
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .with_context(|| format!("syncing the directory {}", dir.display()))?;
    log::event(Event::SyncedDir(dir.to_path_buf()))
}

/// What a test reads back of the writes this thread made, in order, and where it makes the
/// thread stop as a crash would.
pub(crate) mod log {
    use std::path::PathBuf;

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) enum Event {
        /// A file's bytes are synced, under the name it is published as.
        Synced(PathBuf),
        /// A name now leads to the file.
        Renamed(PathBuf),
        /// A name no longer leads to any.
        Removed(PathBuf),
        /// A file's times changed.
        Touched(PathBuf),
        SyncedDir(PathBuf),
        MadeDir(PathBuf),
    }

    #[cfg(test)]
    thread_local! {
        static LOG: std::cell::RefCell<Option<Vec<Event>>> = const { std::cell::RefCell::new(None) };
        static CRASH: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    }

    /// Record `e`, which has happened. Past the crash point [`crash_after`] set, the write
    /// stops there with an error, as if the process had died.
    #[cfg(test)]
    pub(crate) fn event(e: Event) -> anyhow::Result<()> {
        LOG.with(|l| {
            if let Some(log) = l.borrow_mut().as_mut() {
                log.push(e);
            }
        });
        CRASH.with(|c| match c.get() {
            Some(0) => anyhow::bail!("{}", CRASHED),
            Some(n) => {
                c.set(Some(n - 1));
                if n == 1 {
                    anyhow::bail!("{}", CRASHED);
                }
                Ok(())
            }
            None => Ok(()),
        })
    }

    #[cfg(not(test))]
    pub(crate) fn event(_: Event) -> anyhow::Result<()> {
        Ok(())
    }

    /// The error a crash point leaves.
    #[cfg(test)]
    pub(crate) const CRASHED: &str = "crashed at the injected point";

    /// Record this thread's events until [`take`].
    #[cfg(test)]
    pub(crate) fn start() {
        LOG.with(|l| *l.borrow_mut() = Some(Vec::new()));
    }

    #[cfg(test)]
    pub(crate) fn take() -> Vec<Event> {
        CRASH.with(|c| c.set(None));
        LOG.with(|l| l.borrow_mut().take().unwrap_or_default())
    }

    /// Stop this thread's writes after `n` more events, every later one failing too, until
    /// [`take`].
    #[cfg(test)]
    pub(crate) fn crash_after(n: usize) {
        CRASH.with(|c| c.set(Some(n)));
    }
}

#[cfg(test)]
mod tests {
    use super::log::{self, Event};
    use super::*;

    /// A directory found where one was synced is synced into its parent again unless it is the
    /// same directory.
    #[test]
    fn a_directory_made_again_is_synced_again() {
        let base = crate::testtmp::root().join("artifact-durable-mkdirs");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let (a, b) = (base.join("a"), base.join("a/b"));
        let rel = Path::new("a/b");
        mkdirs(&base, rel).unwrap();
        // Removed, by gc in this process or another, and made again by a writer that has not
        // synced it yet: never the inode held, so synced again. Tests hold no directory
        // open, so this one holds it as the store would.
        let held = std::fs::File::open(&b).unwrap();
        std::fs::remove_dir(&b).unwrap();
        std::fs::create_dir(&b).unwrap();
        log::start();
        mkdirs(&base, rel).unwrap();
        let events = log::take();
        assert!(events.contains(&Event::SyncedDir(a)), "{events:?}");
        drop(held);
        let _ = std::fs::remove_dir_all(&base);
    }
}
