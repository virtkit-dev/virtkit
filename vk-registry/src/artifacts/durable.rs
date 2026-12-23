//! An acknowledged write must survive power loss. File contents are synced before the rename
//! that publishes them and directory entries afterward, every directory on the way included.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use vk_fs::{At, Dir};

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
type Held = Dir;
#[cfg(test)]
type Held = (u64, u64);

#[cfg(not(test))]
const KEPT_MAX: usize = SYNCED_DIRS_MAX;
#[cfg(test)]
const KEPT_MAX: usize = 1 << 20;

fn identity(m: &vk_fs::Stat) -> (u64, u64) {
    (m.dev, m.ino)
}

/// The identity of the directory `held` is.
fn held_identity(held: &Held) -> Option<(u64, u64)> {
    #[cfg(not(test))]
    return held.stat().ok().map(|m| identity(&m));
    #[cfg(test)]
    Some(*held)
}

/// Whether `dir`, found at `shown`, is the directory synced there before.
fn synced_before(shown: &Path, dir: &Dir) -> bool {
    let held = {
        let set = SYNCED_DIRS.lock().unwrap_or_else(|e| e.into_inner());
        set.as_ref()
            .and_then(|s| s.get(shown))
            .and_then(held_identity)
    };
    let Some(held) = held else { return false };
    dir.stat().is_ok_and(|m| identity(&m) == held)
}

/// `dir` itself, held.
fn hold(dir: &Dir) -> Option<Held> {
    #[cfg(not(test))]
    return dir.try_clone().ok();
    #[cfg(test)]
    dir.stat().ok().map(|m| identity(&m))
}

fn note_synced(shown: &Path, held: Held) {
    let mut set = SYNCED_DIRS.lock().unwrap_or_else(|e| e.into_inner());
    let set = set.get_or_insert_with(HashMap::new);
    if set.len() >= KEPT_MAX {
        set.clear();
    }
    set.insert(shown.to_path_buf(), held);
}

/// The path `at` is shown as, for the log.
pub(crate) fn shown(at: &At<'_>) -> PathBuf {
    at.base().shown().join(at.rel())
}

/// Make `rel`'s directories under `base`, whose own entry is durable, each synced into its
/// parent: one this call made, and one another writer made that may not be synced yet. The
/// last of them, held.
pub(crate) fn mkdirs(base: &Dir, rel: &Path) -> Result<Dir> {
    let mut dir = base.try_clone()?;
    for c in rel.components() {
        let chain = dir
            .dir_or_create(Path::new(c.as_os_str()), 0o777)
            .with_context(|| format!("creating {}", dir.shown().join(c).display()))?;
        let made = chain.made_any();
        let child = chain.into_dir();
        if made {
            log::event(Event::MadeDir(child.shown().to_path_buf()))?;
        } else if synced_before(child.shown(), &child) {
            dir = child;
            continue;
        }
        // Held before the sync: whatever directory it is, its entry is synced after.
        let held = hold(&child);
        sync_dir(&dir)?;
        if let Some(held) = held {
            note_synced(child.shown(), held);
        }
        dir = child;
    }
    Ok(dir)
}

/// Sync `dir` and every directory above it that can be opened, so a store root made by
/// `create_dir_all` keeps its place on a power cut.
pub(crate) fn sync_chain(dir: &Path) -> Result<()> {
    let dir = std::path::absolute(dir).with_context(|| dir.display().to_string())?;
    std::fs::File::open(&dir)
        .and_then(|d| d.sync_all())
        .with_context(|| format!("syncing the directory {}", dir.display()))?;
    log::event(Event::SyncedDir(dir.clone()))?;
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
fn stage(dir: &Arc<Dir>, bytes: &[u8]) -> Result<vk_fs::Held> {
    let tmp = dir.hold(OsStr::new(&format!(
        ".tmp.{}.{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    )));
    let staged = tmp.create_new(0o666).and_then(|mut f| {
        f.write_all(bytes)?;
        f.sync_all()
    });
    if let Err(e) = staged {
        let _ = tmp.unlink();
        return Err(e).with_context(|| format!("writing {tmp}"));
    }
    Ok(tmp)
}

/// Publish `bytes` at `path`, replacing what is there, by a synced file staged in `staging`
/// (on `path`'s filesystem, outside the directory `path` is read from) and renamed over it;
/// then sync both directories.
pub(crate) fn replace(path: &At<'_>, bytes: &[u8], staging: &Arc<Dir>) -> Result<()> {
    let dest = path
        .pin_parent()
        .with_context(|| format!("opening {path}"))?;
    let tmp = stage(staging, bytes)?;
    log::event(Event::Synced(shown(path)))?;
    if let Err(e) = tmp.rename(&dest) {
        let _ = tmp.unlink();
        return Err(e).with_context(|| format!("renaming into {path}"));
    }
    log::event(Event::Renamed(shown(path)))?;
    sync_dir(dest.dir())?;
    sync_dir(staging)
}

/// Stage and sync `bytes` beside `path` in its existing directory. Return whether the
/// rename published the file without replacing an existing one. The caller charges the
/// allocation before [`sync_dir`] so a failed sync still counts against the cap.
pub(crate) fn publish_new(path: &At<'_>, bytes: &[u8]) -> Result<bool> {
    let dest = path
        .pin_parent()
        .with_context(|| format!("opening {path}"))?;
    let tmp = stage(dest.dir(), bytes)?;
    log::event(Event::Synced(shown(path)))?;
    match tmp.rename_noreplace(&dest) {
        Ok(()) => {}
        Err(e) => {
            let _ = tmp.unlink();
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                return Ok(false);
            }
            return Err(e).with_context(|| format!("renaming into {path}"));
        }
    }
    log::event(Event::Renamed(shown(path)))?;
    Ok(true)
}

/// Create the empty file `path`, whose directory exists, unless it is there already, and
/// make it durable either way; whether this call created it.
pub(crate) fn create(path: &At<'_>) -> Result<bool> {
    let created = match path.open_with(vk_fs::Open::new().write().create_new(0o666)) {
        Ok(_) => {
            log::event(Event::Renamed(shown(path)))?;
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(e) => return Err(e).with_context(|| format!("creating {path}")),
    };
    sync_existing(path)?;
    Ok(created)
}

/// Make sure the file at `path`, which some earlier write may have published without syncing
/// before a crash, is durable now: its bytes, and its name in its directory.
pub(crate) fn sync_existing(path: &At<'_>) -> Result<()> {
    let (dir, _) = path.parent().with_context(|| format!("syncing {path}"))?;
    path.sync().with_context(|| format!("syncing {path}"))?;
    log::event(Event::Synced(shown(path)))?;
    sync_dir(&dir)
}

pub(crate) fn sync_dir(dir: &Dir) -> Result<()> {
    dir.sync()
        .with_context(|| format!("syncing the directory {}", dir.shown().display()))?;
    log::event(Event::SyncedDir(dir.shown().to_path_buf()))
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
        let pinned = Dir::open(&base).unwrap();
        mkdirs(&pinned, rel).unwrap();
        // Removed, by gc in this process or another, and made again by a writer that has not
        // synced it yet: never the inode held, so synced again. Tests hold no directory
        // open, so this one holds it as the store would.
        let held = std::fs::File::open(&b).unwrap();
        std::fs::remove_dir(&b).unwrap();
        std::fs::create_dir(&b).unwrap();
        log::start();
        mkdirs(&pinned, rel).unwrap();
        let events = log::take();
        assert!(events.contains(&Event::SyncedDir(a)), "{events:?}");
        drop(held);
        let _ = std::fs::remove_dir_all(&base);
    }
}
