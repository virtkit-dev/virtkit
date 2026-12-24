//! An acknowledged write must survive power loss. File contents are synced before the rename
//! that publishes them and directory entries afterward, every directory on the way included.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use vk_fs::{At, Dir, Held};

use log::Event;

static SEQ: AtomicU64 = AtomicU64::new(0);

/// Directories this process synced into their parents, by path, each held open: another
/// writer finding the same directory there need not sync it again. Held open, a directory
/// keeps its inode even once removed, so one made there again, by any process, is told apart.
/// Bounded: past it, the set starts over, which costs syncs, never safety.
static SYNCED_DIRS: Mutex<Option<HashMap<PathBuf, Kept>>> = Mutex::new(None);

/// The directories [`SYNCED_DIRS`] holds open at most.
pub(crate) const SYNCED_DIRS_MAX: usize = 64;

/// A directory kept, to tell one made again at its name apart: held open. The tests of a process
/// keep its identity only, and never start over: side by side they would run out of
/// descriptors, or change what the others sync, which their crash points count. One alone in
/// its process keeps directories as a server does ([`tests::as_served`]).
enum Kept {
    Open(Dir),
    #[cfg(test)]
    Identity((u64, u64)),
}

/// Whether directories are kept open, as anywhere but in tests side by side.
fn keeps_open() -> bool {
    #[cfg(test)]
    return tests::AS_SERVED.load(Ordering::Relaxed);
    #[cfg(not(test))]
    true
}

impl Kept {
    /// `dir` itself.
    fn of(dir: &Dir) -> Option<Kept> {
        #[cfg(test)]
        if !keeps_open() {
            return dir.stat().ok().map(|m| Kept::Identity(identity(&m)));
        }
        dir.try_clone().ok().map(Kept::Open)
    }

    fn identity(&self) -> Option<(u64, u64)> {
        match self {
            Kept::Open(dir) => dir.stat().ok().map(|m| identity(&m)),
            #[cfg(test)]
            Kept::Identity(i) => Some(*i),
        }
    }
}

fn identity(m: &vk_fs::Stat) -> (u64, u64) {
    (m.dev, m.ino)
}

/// The directories [`SYNCED_DIRS`] may keep: at most an eighth of the files this process may
/// open.
fn synced_dirs_max() -> usize {
    match keeps_open() {
        true => SYNCED_DIRS_MAX.min(open_files_max() / 8),
        false => usize::MAX,
    }
}

fn synced_dirs<T>(f: impl FnOnce(&mut HashMap<PathBuf, Kept>) -> T) -> T {
    let mut set = SYNCED_DIRS.lock().unwrap_or_else(|e| e.into_inner());
    f(set.get_or_insert_with(HashMap::new))
}

/// Whether `dir`, found at its shown path, is the directory synced there before.
fn synced_before(dir: &Dir) -> bool {
    let kept = synced_dirs(|set| set.get(dir.shown()).and_then(Kept::identity));
    kept.is_some_and(|kept| dir.stat().is_ok_and(|m| identity(&m) == kept))
}

/// Forget what was synced below `dir`, which is not the directory its name led to before: one
/// moved into it since is not synced there.
fn forget_below(dir: &Path) {
    synced_dirs(|set| set.retain(|path, _| path == dir || !path.starts_with(dir)));
}

/// Keep `dir`, whose entry the caller syncs next, or the directories kept already give way to
/// what this process has to open.
fn keep(dir: &Dir) -> Option<Kept> {
    if synced_dirs_max() == 0 {
        return None;
    }
    let kept = Kept::of(dir);
    if kept.is_none() {
        synced_dirs(HashMap::clear);
    }
    kept
}

fn note_synced(shown: &Path, kept: Kept) {
    let max = synced_dirs_max();
    synced_dirs(|set| {
        if set.len() >= max {
            set.clear();
        }
        set.insert(shown.to_path_buf(), kept);
    });
}

/// The blob shards the artifact store of a server holds open: those of both pools.
pub(crate) const SHARDS_HELD: usize = 2 * 256;

/// The [`HeldShard`]s of this process.
static HELD_SHARDS: AtomicUsize = AtomicUsize::new(0);

/// A blob directory whose entry is synced, held open as [`SYNCED_DIRS`] holds its own, so that
/// one made again at its name is told apart.
pub(crate) struct HeldShard(Kept);

impl HeldShard {
    /// `None` once this process holds a quarter of the files it may open: the directory's
    /// entry is then synced again at its next use.
    pub(crate) fn of(dir: &Dir) -> Option<HeldShard> {
        let max = match keeps_open() {
            true => open_files_max() / 4,
            false => usize::MAX, // of identities
        };
        let before = HELD_SHARDS.fetch_add(1, Ordering::Relaxed);
        let held = (before < max)
            .then(|| Kept::of(dir))
            .flatten()
            .map(HeldShard);
        if held.is_none() {
            HELD_SHARDS.fetch_sub(1, Ordering::Relaxed);
        }
        held
    }

    /// Whether it is the directory `found` describes.
    pub(crate) fn is(&self, found: &vk_fs::Stat) -> bool {
        self.0.identity() == Some(identity(found))
    }
}

impl Drop for HeldShard {
    fn drop(&mut self) {
        HELD_SHARDS.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The files this process may have open now.
fn open_files_max() -> usize {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit only writes the struct passed.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return 0;
    }
    usize::try_from(lim.rlim_cur).unwrap_or(usize::MAX)
}

/// The path `at` is shown as, for the log.
pub(crate) fn shown(at: &Held) -> PathBuf {
    at.dir().shown().join(at.name())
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
        } else if synced_before(&child) {
            dir = child;
            continue;
        }
        forget_below(child.shown());
        // Kept before the sync: whatever directory it is, its entry is synced after.
        let kept = keep(&child);
        sync_dir(&dir)?;
        if let Some(kept) = kept {
            note_synced(child.shown(), kept);
        }
        dir = child;
    }
    Ok(dir)
}

/// The name `path`, in its directory, made durably ([`mkdirs`]) below the store's root. What is
/// then written, looked at and synced there is all in that one directory, whatever its path
/// leads to by then.
pub(crate) fn place(path: &At<'_>) -> Result<Held> {
    let (Some(dir), Some(name)) = (path.rel().parent(), path.rel().file_name()) else {
        anyhow::bail!("{path} names no file");
    };
    Ok(Arc::new(mkdirs(path.base(), dir)?).hold(name))
}

/// Sync `dir` and every directory it is in now, up to the root, so a store root made with its
/// parents keeps its place on a power cut. Those above are reached from `dir` itself.
pub(crate) fn sync_chain(dir: &Dir) -> Result<()> {
    let mut shown =
        std::path::absolute(dir.shown()).with_context(|| dir.shown().display().to_string())?;
    dir.sync()
        .with_context(|| format!("syncing the directory {}", shown.display()))?;
    log::event(Event::SyncedDir(shown.clone()))?;
    let mut at = dir.try_clone()?;
    loop {
        at = match at.above() {
            Ok(Some(up)) => up,
            Ok(None) => return Ok(()),
            // Above one this user cannot search is nothing it made.
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Ok(()),
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("opening the directory {} is in", shown.display()));
            }
        };
        shown.pop();
        match at.sync() {
            Ok(()) => {}
            // A directory above the store this user cannot read is not one it made.
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {}
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("syncing the directory {}", shown.display()));
            }
        }
        log::event(Event::SyncedDir(shown.clone()))?;
    }
}

/// A synced staging file in `dir`, holding `bytes`. A name already there, of another process
/// with this one's pid in its namespace or of one that crashed, is left to its writer.
fn stage(dir: &Arc<Dir>, bytes: &[u8]) -> Result<Held> {
    let (tmp, mut f) = loop {
        let tmp = dir.hold(OsStr::new(&format!(
            ".tmp.{}.{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        )));
        match tmp.create_new(0o666) {
            Ok(f) => break (tmp, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| format!("creating {tmp}")),
        }
    };
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        let _ = tmp.unlink();
        return Err(e).with_context(|| format!("writing {tmp}"));
    }
    Ok(tmp)
}

/// Publish `bytes` at `dest`, replacing what is there, by a synced file staged in `staging`
/// (on `dest`'s filesystem, outside the directory `dest` is read from) and renamed over it;
/// then sync both directories.
pub(crate) fn replace(dest: &Held, bytes: &[u8], staging: &Arc<Dir>) -> Result<()> {
    let tmp = stage(staging, bytes)?;
    log::event(Event::Synced(shown(dest)))?;
    if let Err(e) = tmp.rename(dest) {
        let _ = tmp.unlink();
        return Err(e).with_context(|| format!("renaming into {dest}"));
    }
    log::event(Event::Renamed(shown(dest)))?;
    sync_dir(dest.dir())?;
    sync_dir(staging)
}

/// Stage and sync `bytes` beside `dest` in its directory. Return whether the rename published
/// the file without replacing an existing one. The caller charges the allocation before
/// [`sync_dir`] so a failed sync still counts against the cap.
pub(crate) fn publish_new(dest: &Held, bytes: &[u8]) -> Result<bool> {
    let tmp = stage(dest.dir(), bytes)?;
    log::event(Event::Synced(shown(dest)))?;
    match tmp.rename_noreplace(dest) {
        Ok(()) => {}
        Err(e) => {
            let _ = tmp.unlink();
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                return Ok(false);
            }
            return Err(e).with_context(|| format!("renaming into {dest}"));
        }
    }
    log::event(Event::Renamed(shown(dest)))?;
    Ok(true)
}

/// Create the empty file `path`, unless it is there already, and make it durable either way;
/// whether this call created it.
pub(crate) fn create(path: &Held) -> Result<bool> {
    let created = match path.create_new(0o666) {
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
pub(crate) fn sync_existing(path: &Held) -> Result<()> {
    path.at()
        .and_then(|at| at.sync())
        .with_context(|| format!("syncing {path}"))?;
    log::event(Event::Synced(shown(path)))?;
    sync_dir(path.dir())
}

pub(crate) fn sync_dir(dir: &Dir) -> Result<()> {
    dir.sync()
        .with_context(|| format!("syncing the directory {}", dir.shown().display()))?;
    log::event(Event::SyncedDir(dir.shown().to_path_buf()))
}

/// [`sync_existing`] for many files, given in the order of their directories. The directory of
/// consecutive files is synced once, after these files. The files are durable once
/// [`SyncRun::end`] returns.
#[derive(Default)]
pub(crate) struct SyncRun {
    /// The last file synced. The sync of its directory is still to come.
    last: Option<Held>,
}

impl SyncRun {
    /// Sync the file at `path`, and first the directory of the files before it, if it is another.
    pub(crate) fn file(&mut self, path: Held) -> Result<()> {
        if let Some(last) = &self.last
            && identity(&last.dir().stat()?) != identity(&path.dir().stat()?)
        {
            sync_dir(last.dir())?;
        }
        path.at()
            .and_then(|at| at.sync())
            .with_context(|| format!("syncing {path}"))?;
        log::event(Event::Synced(shown(&path)))?;
        self.last = Some(path);
        Ok(())
    }

    /// Sync the directory of the last files.
    pub(crate) fn end(self) -> Result<()> {
        self.last.map_or(Ok(()), |last| sync_dir(last.dir()))
    }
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
        static CALL: std::cell::RefCell<Option<Call>> = const { std::cell::RefCell::new(None) };
    }

    /// The function that [`call_after`] calls, and the number of events left before the call.
    #[cfg(test)]
    type Call = (usize, Box<dyn FnOnce()>);

    /// Record `e`, which has happened. Past the crash point [`crash_after`] set, the write
    /// stops there with an error, as if the process had died.
    #[cfg(test)]
    pub(crate) fn event(e: Event) -> anyhow::Result<()> {
        LOG.with(|l| {
            if let Some(log) = l.borrow_mut().as_mut() {
                log.push(e);
            }
        });
        let call = CALL.with(|c| {
            let mut c = c.borrow_mut();
            if let Some((left, _)) = c.as_mut() {
                *left -= 1;
            }
            c.take_if(|(left, _)| *left == 0)
        });
        if let Some((_, call)) = call {
            call();
        }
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
        CALL.with(|c| c.borrow_mut().take());
        LOG.with(|l| l.borrow_mut().take().unwrap_or_default())
    }

    /// Stop this thread's writes after `n` more events, every later one failing too, until
    /// [`take`].
    #[cfg(test)]
    pub(crate) fn crash_after(n: usize) {
        CRASH.with(|c| c.set(Some(n)));
    }

    /// Call `f` on this thread right after its `n`th event from now, in the middle of the write
    /// that made it, unless [`take`] comes first.
    #[cfg(test)]
    pub(crate) fn call_after(n: usize, f: impl FnOnce() + 'static) {
        assert!(n > 0, "the event a call follows");
        CALL.with(|c| *c.borrow_mut() = Some((n, Box::new(f))));
    }
}

#[cfg(test)]
mod tests {
    use super::log::{self, Event};
    use super::*;
    use std::sync::atomic::AtomicBool;

    /// Whether this process keeps directories as a server does ([`Kept`]).
    pub(super) static AS_SERVED: AtomicBool = AtomicBool::new(false);

    /// Keep directories as a server does from now on: of a test alone in its process.
    pub(crate) fn as_served() {
        AS_SERVED.store(true, Ordering::Relaxed);
        synced_dirs(HashMap::clear);
    }

    /// A staging name another writer has is left as it is, and another one taken.
    #[test]
    fn a_staging_name_taken_is_left_to_its_writer() {
        // Alone: the names are counted by process.
        if vk_testchild::rerun_alone(
            "artifacts::durable::tests::a_staging_name_taken_is_left_to_its_writer",
        ) {
            return;
        }
        let base = crate::testtmp::root().join("artifact-durable-taken");
        std::fs::create_dir_all(&base).unwrap();
        let dir = Arc::new(Dir::open(&base).unwrap());
        let seq = SEQ.load(Ordering::Relaxed);
        let taken = [seq, seq + 1].map(|n| base.join(format!(".tmp.{}.{n}", std::process::id())));
        for t in &taken {
            std::fs::write(t, b"another's").unwrap();
        }
        assert!(publish_new(&dir.hold(OsStr::new("new")), b"mine").unwrap());
        assert_eq!(std::fs::read(base.join("new")).unwrap(), b"mine");
        for t in &taken {
            assert_eq!(std::fs::read(t).unwrap(), b"another's");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The directories synced above a store's root are those it is in, whatever its path leads
    /// to by then: here nothing.
    #[test]
    fn a_chain_is_synced_up_from_the_directory_held() {
        let base = crate::testtmp::root().join("artifact-durable-chain");
        std::fs::create_dir_all(base.join("a/root")).unwrap();
        let held = Dir::open(&base.join("a/root")).unwrap();
        std::fs::rename(base.join("a"), base.join("b")).unwrap();
        log::start();
        sync_chain(&held).unwrap();
        let events = log::take();
        assert_eq!(events[0], Event::SyncedDir(base.join("a/root")));
        assert_eq!(events.last(), Some(&Event::SyncedDir("/".into())));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The files of a directory are synced one by one, then the directory once, before the next.
    #[test]
    fn a_run_syncs_each_directory_once_after_its_files() {
        let base = crate::testtmp::root().join("artifact-durable-run");
        std::fs::create_dir_all(base.join("a")).unwrap();
        std::fs::create_dir_all(base.join("b")).unwrap();
        let files = ["a/1", "a/2", "b/1"].map(|f| base.join(f));
        let mut run = SyncRun::default();
        log::start();
        for f in &files {
            std::fs::write(f, b"x").unwrap();
            // Each file is held in a directory opened for it alone, as a lookup returns it.
            let dir = Arc::new(Dir::open(f.parent().unwrap()).unwrap());
            run.file(dir.hold(f.file_name().unwrap())).unwrap();
        }
        run.end().unwrap();
        SyncRun::default().end().unwrap();
        let [a1, a2, b1] = files;
        let expected = [
            Event::Synced(a1),
            Event::Synced(a2),
            Event::SyncedDir(base.join("a")),
            Event::Synced(b1),
            Event::SyncedDir(base.join("b")),
        ];
        assert_eq!(log::take(), expected);
        let _ = std::fs::remove_dir_all(&base);
    }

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

    /// A directory synced where it was and moved into another put at its parent's name is
    /// synced there too.
    #[test]
    fn a_directory_moved_under_another_parent_is_synced_there() {
        let base = crate::testtmp::root().join("artifact-durable-reparented");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let (a, aside) = (base.join("a"), base.join("aside"));
        let pinned = Dir::open(&base).unwrap();
        mkdirs(&pinned, Path::new("a/b")).unwrap();
        std::fs::rename(&a, &aside).unwrap();
        std::fs::create_dir(&a).unwrap();
        std::fs::rename(aside.join("b"), a.join("b")).unwrap();
        log::start();
        mkdirs(&pinned, Path::new("a/b")).unwrap();
        let events = log::take();
        assert!(events.contains(&Event::SyncedDir(a)), "{events:?}");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The directories kept leave a process the descriptors it works with, however few it may
    /// have, and one kept is held open: its inode is not another's while it is.
    #[test]
    fn the_directories_kept_leave_descriptors_to_work_with() {
        // Alone: the limit and the descriptors are the process's.
        if vk_testchild::rerun_alone(
            "artifacts::durable::tests::the_directories_kept_leave_descriptors_to_work_with",
        ) {
            return;
        }
        as_served();
        let base = crate::testtmp::root().join("artifact-durable-budget");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let pinned = Dir::open(&base).unwrap();
        let limit = |n| {
            let lim = libc::rlimit {
                rlim_cur: n,
                rlim_max: 1024,
            };
            // SAFETY: setrlimit only reads the struct passed.
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) }, 0);
        };
        limit(64);
        let mut shards = Vec::new();
        for n in 0..100 {
            let dir = mkdirs(&pinned, Path::new(&format!("shard-{n}"))).unwrap();
            shards.extend(HeldShard::of(&dir));
        }
        assert_eq!(shards.len(), 16);
        assert!(synced_dirs(|set| set.len()) <= 8);
        // One dropped is one more to keep; one that cannot be opened takes none.
        shards.pop();
        let mut full = Vec::new();
        while let Ok(f) = std::fs::File::open("/dev/null") {
            full.push(f);
        }
        assert!(HELD_SHARDS.load(Ordering::Relaxed) < open_files_max() / 4);
        assert!(HeldShard::of(&pinned).is_none(), "no descriptor left");
        drop(full);
        shards.extend(HeldShard::of(&pinned));
        assert_eq!(shards.len(), 16);
        assert!(HeldShard::of(&pinned).is_none());
        // Removed, the directory of a shard kept is still there to tell another from it.
        let open = |of: &Path| {
            std::fs::read_dir("/proc/self/fd")
                .unwrap()
                .filter_map(|e| std::fs::read_link(e.unwrap().path()).ok())
                .any(|to| to == of)
        };
        let gone = base.join("shard-0");
        assert!(open(&gone));
        std::fs::remove_dir(&gone).unwrap();
        std::fs::create_dir(&gone).unwrap();
        assert!(open(&base.join("shard-0 (deleted)")));
        assert!(!shards[0].is(&pinned.dir(Path::new("shard-0")).unwrap().stat().unwrap()));
        // None at all to spare: directories are made and synced all the same.
        limit(7);
        assert_eq!(synced_dirs_max(), 0);
        limit(1024);
        let _ = std::fs::remove_dir_all(&base);
    }
}
