//! A flat store for caches such as sccache's. Each object occupies one file and retains
//! its original bytes. An optional size cap evicts the least recently modified files first.
//! An indexed miss avoids looking up the absent name and creating a negative dentry.
//!
//! ```text
//! <area>/objects/<hh>/<sha256(key) hex>   the objects, verbatim
//! <area>/runs/<id>/s-<n>                  an upload being written
//! <area>/runs/<id>/t-<n>/                 objects on their way out
//! <area>/evict.lock                       flock'd by the area's evictor
//! ```
//!
//! The area is worked through the directory it was opened on, whatever its path names later,
//! and a symlink below it is refused.
//!
//! Processes sharing an area each have a [`FlatStore`] and an in-memory [`Index`] updated
//! by inotify. Requests take no cross-process locks. Each key has one name.
//!
//! - A miss in a loaded shard needs no object lookup.
//! - A hit opens the object. When [`Options::refresh`] is due, it tries to update mtime
//!   through the descriptor. A concurrent replacement keeps its own timestamp.
//! - A put writes a staging file in the instance's run directory, syncs it if
//!   [`Options::durable`], and renames it over the key's name. The last rename wins.
//! - A delete drains pending events before removing the key, so it sees puts that
//!   other instances completed before the delete began.
//!
//! Writers drain their own changes before returning. Other instances see changes when
//! they process their queues. If an indexed name vanishes before open, the reader drains
//! the queue and retries, up to three opens in all. These failed opens require a removal
//! racing the read. Ordinary index misses never open the name.
//!
//! Deletes and evictions normally move objects to trash under the run directory before
//! unlinking them. Trash rotates after [`TRASH_ROTATE`] moves. Removing the directory
//! frees the negative dentries left by its unlinks. If space or quota prevents creating
//! the trash directory or moving the object, the store unlinks the object in place.
//!
//! By default, power loss can leave a partial object. A cache that checks entries on
//! read, such as sccache with its ZIP checksums, can treat corruption as a miss.
//! [`Options::durable`] syncs each upload's bytes before publication. Neither mode syncs
//! directory changes. After power loss, an acknowledged put or delete can revert to the
//! previous object or leave the key absent. A process crash preserves acknowledged
//! changes in either mode.
//!
//! Each instance locks its run directory with `flock`. At startup and every
//! [`MAINTENANCE_INTERVAL`], it tries to reap abandoned runs. Temporary run names get
//! a grace period while their creators acquire the lock.
//!
//! Among capped instances, the holder of `evict.lock` loads all shards and checks object
//! sizes and modification times. Above the cap it aims for [`Options::evict_to`] times
//! the cap. It rechecks each candidate before removal. A replacement that lands after
//! the check can be evicted, leaving the key absent. Other capped instances retry the
//! lock and can take over when the evictor drops its [`FlatStore`] or exits.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd as _, AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result, ensure};
use vk_fs::{Dir, Kind, Open};

pub use crate::objindex::Meta;
use crate::objindex::{Index, KeyHash, SHARDS, Stat, object_name, object_path, parse_name};

/// Moves per trash directory before rotation. A pass also rotates its last directory.
pub const TRASH_ROTATE: u64 = 1024;

/// Interval between background attempts to reap abandoned runs.
pub const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(60);

/// Grace period before an unlocked temporary run can be reaped.
const UNNAMED_RUN_GRACE: Duration = Duration::from_secs(60);

/// Minimum background retry interval after an eviction error.
const EVICT_BACKOFF: Duration = Duration::from_secs(30);

/// A clock, in seconds since the epoch.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Whether a store may be changed in the background ([`Options::may_change`]): always, unless
/// a server says so of the stores it opens, all of whose clones answer alike.
#[derive(Clone, Default)]
pub struct MayChange(Arc<Asked>);

#[derive(Default)]
struct Asked {
    waits: std::sync::atomic::AtomicBool,
    ask: std::sync::OnceLock<Box<dyn Fn() -> bool + Send + Sync>>,
}

impl MayChange {
    /// Not until [`MayChange::ask`].
    pub fn wait(&self) {
        self.0.waits.store(true, Ordering::SeqCst);
    }

    /// When `may` says so, from now on. Set once.
    pub fn ask(&self, may: impl Fn() -> bool + Send + Sync + 'static) {
        let _ = self.0.ask.set(Box::new(may));
    }

    fn allows(&self) -> bool {
        match self.0.ask.get() {
            Some(may) => may(),
            None => !self.0.waits.load(Ordering::SeqCst),
        }
    }
}

/// How a [`FlatStore`] behaves.
#[derive(Clone)]
pub struct Options {
    /// Area size cap in bytes. `None` disables eviction by this instance.
    pub cap: Option<u64>,
    /// Eviction target as a fraction of the cap, within `0..=1`. Values below one
    /// leave room for more puts between passes.
    pub evict_to: f64,
    /// Minimum age for a hit to attempt an mtime refresh, measured in whole seconds.
    /// The mtime must precede the current second.
    pub refresh: Duration,
    /// Background interval for checking the cap and retrying `evict.lock`, from 1 ms
    /// to one day.
    pub evict_interval: Duration,
    /// Clock for object timestamps. With `None`, the kernel timestamps each change so
    /// a delayed hit cannot write an earlier userspace sample.
    pub clock: Option<Clock>,
    /// Sync each upload's bytes before publication to protect them against power loss.
    /// Off by default so caches that reject corrupt entries can skip an `fdatasync` per put.
    pub durable: bool,
    /// Asked before each background eviction.
    pub may_change: MayChange,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            cap: None,
            evict_to: 0.9,
            refresh: Duration::from_secs(3600),
            evict_interval: Duration::from_secs(1),
            clock: None,
            durable: false,
            may_change: MayChange::default(),
        }
    }
}

impl Options {
    fn validate(&self) -> Result<()> {
        ensure!(
            (0.0..=1.0).contains(&self.evict_to),
            "evict_to must be within 0..=1, not {}",
            self.evict_to
        );
        ensure!(
            (Duration::from_millis(1)..=Duration::from_secs(86400)).contains(&self.evict_interval),
            "evict_interval must be from 1 ms to a day, not {:?}",
            self.evict_interval
        );
        Ok(())
    }
}

/// The [`Options`] an open store can change ([`FlatStore::set_policy`]).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Policy {
    pub cap: Option<u64>,
    pub evict_to: f64,
    pub durable: bool,
}

impl Policy {
    fn of(opts: &Options) -> Policy {
        Policy {
            cap: opts.cap,
            evict_to: opts.evict_to,
            durable: opts.durable,
        }
    }
}

/// An area's size, as the index knows it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// Keys present.
    pub objects: u64,
    /// Their bytes.
    pub bytes: u64,
}

/// What an eviction pass did.
#[derive(Clone, Debug, Default)]
pub struct EvictReport {
    /// Indexed bytes counted at the start of the pass.
    pub before: u64,
    /// Objects removed.
    pub evicted: u64,
    /// Measured bytes credited for successful unlinks.
    pub freed: u64,
    /// Candidates skipped after a removal, touch or replacement.
    pub raced: u64,
    /// Time spent draining events, loading shards and refreshing missing or stale stats.
    pub listed: Duration,
    /// Time spent choosing what to remove, listing included.
    pub select: Duration,
    /// The whole pass.
    pub total: Duration,
}

/// An object opened for reading.
#[derive(Debug)]
pub struct Object {
    pub file: File,
    pub meta: Meta,
}

/// One area, served by this process.
pub struct FlatStore {
    inner: Arc<Inner>,
    stop: OwnedFd,
    thread: Option<JoinHandle<()>>,
}

struct Inner {
    root: Dir,
    /// `objects/`, which `<hh>/<name>` paths are resolved from.
    objects: Dir,
    run: Run,
    index: Index,
    /// Options at open. Read mutable settings from `policy` (see [`FlatStore::set_policy`]).
    opts: Options,
    policy: Mutex<Policy>,
    /// `evict.lock`, held while this instance is the evictor.
    evictor: Mutex<Option<vk_fs::LockFile>>,
    is_evictor: AtomicBool,
    /// Held through a pass, so the background thread's and a caller's run one at a time.
    evicting: Mutex<()>,
    next_upload: AtomicU64,
}

/// This instance's run directory, flock'd for its lifetime.
struct Run {
    runs: Dir,
    name: String,
    dir: Dir,
    trash: Mutex<Trash>,
}

#[derive(Default)]
struct Trash {
    generation: u64,
    dir: Option<Dir>,
    count: u64,
}

/// What [`Run::discard`] did.
#[derive(Debug, PartialEq, Eq)]
enum Discarded {
    /// Removed from the area. Carries the measured size, or zero if unmeasured or
    /// the trash unlink failed.
    Removed(u64),
    /// Already gone.
    Gone,
}

/// Whether `e` is the filesystem out of blocks or inodes, or the user out of quota.
fn out_of_space(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT))
}

/// [`Run::discard`] with no room to move `path` into the trash: unlinked where it lives,
/// leaving a negative dentry, rather than no space ever freed.
fn unlink_in_place(from: &Dir, path: &str, measure: bool) -> Result<Discarded> {
    let size = match measure {
        true => match from.at(path).stat() {
            Ok(st) => st.size,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Discarded::Gone),
            Err(e) => return Err(e).with_context(|| format!("stat {path}")),
        },
        false => 0,
    };
    match from.at(path).unlink() {
        Ok(()) => Ok(Discarded::Removed(size)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Discarded::Gone),
        Err(e) => Err(e).with_context(|| format!("unlinking {path}")),
    }
}

fn errno() -> std::io::Error {
    std::io::Error::last_os_error()
}

/// The directory `name` in `dir`, made owner-only if it is not there. One that lacks owner
/// permissions gets them back: the umask can mask them, and a process can die before it
/// restores them.
fn make_dir(dir: &Dir, name: &str) -> std::io::Result<Dir> {
    let made = dir.dir_or_create(Path::new(name), 0o700)?.into_dir();
    let mode = made.stat()?.mode;
    if mode & 0o700 != 0o700 {
        made.chmod((mode & 0o7777) | 0o700)?;
    }
    Ok(made)
}

/// [`make_dir`], its error naming the directory.
fn ensure_dir(dir: &Dir, name: &str) -> Result<Dir> {
    make_dir(dir, name).with_context(|| format!("creating {}", dir.at(name).display()))
}

/// The directory at `rel` below `dir`, each component made as [`make_dir`] does.
pub(crate) fn make_dirs(dir: &Dir, rel: &Path) -> Result<Dir> {
    let mut at = dir.try_clone()?;
    for name in rel {
        let name = name.to_str().context("an area's directory is not UTF-8")?;
        at = ensure_dir(&at, name)?;
    }
    Ok(at)
}

/// The directory `name` in `dir`, on a descriptor `flock` takes.
fn open_lockable(dir: &Dir, name: &str) -> Result<Dir> {
    let found = dir.dir(Path::new(name))?;
    let fd = vk_fs::reopen_dir(found.as_fd())?;
    Ok(Dir::from_fd(fd, found.shown().to_path_buf())?)
}

/// Open `root`, made with any missing parent as [`make_dir`] does. One that exists is left
/// as it is.
fn open_root(root: &Path) -> Result<Dir> {
    match Dir::open(root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        done => return Ok(done?),
    }
    let parent = match root.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let name = root
        .file_name()
        .and_then(|n| n.to_str())
        .with_context(|| format!("{} has no UTF-8 final component", root.display()))?;
    ensure_dir(&open_root(parent)?, name)
}

/// Give `fd` the mode `mode`, whatever the umask made it.
fn fchmod(fd: &impl AsRawFd, mode: libc::mode_t) -> std::io::Result<()> {
    // SAFETY: a live descriptor.
    if unsafe { libc::fchmod(fd.as_raw_fd(), mode) } != 0 {
        return Err(errno());
    }
    Ok(())
}

fn try_flock(fd: &impl AsRawFd) -> std::io::Result<bool> {
    // SAFETY: plain flock on a live descriptor.
    if unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(true);
    }
    let e = errno();
    if e.kind() == std::io::ErrorKind::WouldBlock {
        Ok(false)
    } else {
        Err(e)
    }
}

/// Set mtime to `secs` capped at `i64::MAX`, or to kernel time for `None`. Preserve atime.
fn set_mtime(file: &File, secs: Option<u64>) -> std::io::Result<()> {
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        match secs {
            Some(secs) => libc::timespec {
                tv_sec: secs.min(i64::MAX as u64) as _,
                tv_nsec: 0,
            },
            None => libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_NOW,
            },
        },
    ];
    // SAFETY: a live descriptor and two timespecs.
    if unsafe { libc::futimens(file.as_raw_fd(), times.as_ptr()) } != 0 {
        return Err(errno());
    }
    Ok(())
}

/// List UTF-8 entry names without statting individual entries.
fn names(dir: &Dir) -> Result<Vec<String>> {
    // The store creates only UTF-8 names.
    Ok(vk_fs::dir_names(dir.as_fd())?
        .into_iter()
        .filter_map(|n| n.into_string().ok())
        .collect())
}

/// Remove interrupted uploads and trash from a run. Unrecognized top-level entries
/// stay. A later cleanup can retry failed removals.
fn clear_run(dir: &Dir) {
    let numbered = |name: &str, prefix: &str| {
        name.strip_prefix(prefix)
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
    };
    for entry in names(dir).unwrap_or_default() {
        if !numbered(&entry, "s-") && !numbered(&entry, "t-") {
            continue; // not this store's
        }
        if entry.starts_with("t-") {
            if let Ok(t) = dir.dir(Path::new(&entry)) {
                for n in names(&t).unwrap_or_default() {
                    let _ = t.at(n).unlink();
                }
            }
            let _ = dir.at(entry).rmdir();
        } else {
            let _ = dir.at(entry).unlink();
        }
    }
}

/// Whether `name` is one [`Run::create`] gives: `<pid>-<16 hex digits>`.
pub fn is_run_name(name: &str) -> bool {
    name.split_once('-').is_some_and(|(pid, token)| {
        !pid.is_empty()
            && pid.bytes().all(|c| c.is_ascii_digit())
            && token.len() == 16
            && token
                .bytes()
                .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    })
}

impl Run {
    /// Create the run under a temporary dot name. Publish its final name after
    /// acquiring the lock so a reaper can recognize a live published run.
    fn create(root: &Dir) -> Result<Run> {
        let runs = ensure_dir(root, "runs")?;
        let name = format!(
            "{}-{}",
            std::process::id(),
            crate::accounts::random_token(8)
        );
        let tmp = format!(".{name}");
        ensure_dir(&runs, &tmp)?;
        let dir = open_lockable(&runs, &tmp).with_context(|| format!("opening runs/{tmp}"))?;
        // A reaper can briefly hold the lock while checking the temporary name's age.
        // SAFETY: plain flock on a live descriptor.
        if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(errno()).context("locking a run directory");
        }
        (runs.at(&tmp).rename(&runs.at(&name))).with_context(|| format!("naming runs/{name}"))?;
        Ok(Run {
            runs,
            name,
            dir,
            trash: Mutex::new(Trash::default()),
        })
    }

    /// Try to remove abandoned runs and their interrupted uploads and trash.
    /// Skip locked runs and young temporary names.
    fn reap(&self) -> Result<u64> {
        let mut reaped = 0;
        for name in names(&self.runs)? {
            if name == self.name || !is_run_name(name.strip_prefix('.').unwrap_or(&name)) {
                continue;
            }
            let Ok(dir) = open_lockable(&self.runs, &name) else {
                continue; // another reaper may already have removed it
            };
            if !try_flock(&dir)? {
                continue;
            }
            if name.starts_with('.') {
                // Being made, or left by a process that died making it.
                let age = (dir.stat().ok())
                    .and_then(|st| st.modified().elapsed().ok())
                    .unwrap_or_default();
                if age < UNNAMED_RUN_GRACE {
                    continue;
                }
            }
            clear_run(&dir);
            if self.runs.at(&name).rmdir().is_ok() {
                reaped += 1;
            }
        }
        Ok(reaped)
    }

    /// Remove `path` relative to `from`. If `measure` is set, measure the object in
    /// trash. The in-place fallback measures the public name before unlinking it.
    fn discard(&self, from: &Dir, path: &str, measure: bool) -> Result<Discarded> {
        let leaf = path.rsplit('/').next().unwrap_or(path);
        let mut t = self.trash.lock().unwrap_or_else(PoisonError::into_inner);
        let dir = match t.dir.take() {
            Some(dir) => dir,
            None => {
                let name = format!("t-{}", t.generation);
                // It is there already when an earlier call made it but failed to open it.
                match make_dir(&self.dir, &name) {
                    Ok(dir) => dir,
                    Err(e) if out_of_space(&e) => return unlink_in_place(from, path, measure),
                    Err(e) => return Err(e).with_context(|| format!("creating {name}")),
                }
            }
        };
        let dir = t.dir.insert(dir);
        match from.at(path).rename(&dir.at(leaf)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Discarded::Gone),
            Err(e) if out_of_space(&e) => return unlink_in_place(from, path, measure),
            Err(e) => return Err(e).with_context(|| format!("moving {path} out")),
        }
        let size = match measure {
            true => dir.at(leaf).stat().map_or(0, |st| st.size),
            false => 0,
        };
        // A failure leaves it for the rotation to retry, and its bytes uncounted.
        let size = match dir.at(leaf).unlink() {
            Ok(()) => size,
            Err(_) => 0,
        };
        t.count += 1;
        if t.count >= TRASH_ROTATE {
            self.rotate(&mut t);
        }
        Ok(Discarded::Removed(size))
    }

    /// Retire the current trash directory. [`clear_run`] retries failed removals at
    /// shutdown or when a reaper finds the abandoned run.
    fn rotate(&self, t: &mut Trash) {
        if let Some(dir) = t.dir.take() {
            for n in names(&dir).unwrap_or_default() {
                let _ = dir.at(n).unlink();
            }
            let _ = self.dir.at(format!("t-{}", t.generation)).rmdir();
            t.generation += 1;
            t.count = 0;
        }
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        let mut t = self.trash.lock().unwrap_or_else(PoisonError::into_inner);
        self.rotate(&mut t);
        clear_run(&self.dir);
        // Left for the next reaper if it fails: the lock goes with the descriptor.
        let _ = self.runs.at(&self.name).rmdir();
    }
}

/// An object being uploaded: written to a staging file, published by [`Upload::commit`],
/// discarded if dropped first.
pub struct Upload {
    inner: Arc<Inner>,
    file: Option<File>,
    name: String,
}

impl Write for Upload {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.file
            .as_mut()
            .ok_or(std::io::ErrorKind::BrokenPipe)?
            .write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Upload {
    /// Clone the staging descriptor for writers that cannot use [`Write`], including async
    /// writers. Finish their writes before [`Upload::commit`].
    pub fn writer(&self) -> Result<File> {
        self.file
            .as_ref()
            .context("an upload's file is gone")?
            .try_clone()
            .context("duplicating an upload's descriptor")
    }

    /// Publish the upload under `key`, replacing its previous object. [`Options::durable`]
    /// syncs the bytes before publication. Drain queued events before returning.
    pub fn commit(mut self, key: &[u8]) -> Result<Meta> {
        let inner = Arc::clone(&self.inner);
        let file = self.file.take().context("an upload's file is gone")?;
        set_mtime(&file, inner.opts.clock.as_ref().map(|c| c())).context("stamping an upload")?;
        // Report data-sync errors before publishing the staging file.
        if inner.policy().durable {
            file.sync_data().context("syncing an upload")?;
        }
        let meta = Stat::of_file(&file).context("an upload's size")?.meta;
        drop(file);
        let hash = KeyHash::of(key);
        let path = object_path(&hash);
        (inner
            .run
            .dir
            .at(&self.name)
            .rename(&inner.objects.at(&path)))
        .with_context(|| format!("publishing {path}"))?;
        self.name.clear();
        inner.index.drain()?;
        Ok(meta)
    }
}

impl Drop for Upload {
    fn drop(&mut self) {
        if !self.name.is_empty() {
            drop(self.file.take());
            // Through the trash, so the unlink's negative dentry goes with it. Should that
            // fail (no room for a trash directory, say), unlinked in place: the run directory
            // goes, and the dentry with it, when this instance ends.
            if self
                .inner
                .run
                .discard(&self.inner.run.dir, &self.name, false)
                .is_err()
            {
                let _ = self.inner.run.dir.at(&self.name).unlink();
            }
        }
    }
}

impl Inner {
    fn policy(&self) -> Policy {
        *self.policy.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn usage(&self) -> Usage {
        let mut u = Usage::default();
        self.index.each_loaded(|_, s| {
            u.objects += s.keys.len() as u64;
            u.bytes += s.bytes;
        });
        u
    }

    /// Apply what is queued, load every shard and `stat` what is not known yet.
    fn catch_up(&self) -> Result<()> {
        self.index.drain()?;
        self.index.load_all()?;
        self.index.fill()
    }

    /// Take `evict.lock` if no one holds it; whether this instance is the evictor. Holding the
    /// lock of a file no longer at that name is holding none: others lock the one there.
    fn elect(&self) -> Result<bool> {
        let mut held = self.evictor.lock().unwrap_or_else(PoisonError::into_inner);
        let lock = self.root.at("evict.lock");
        let bound = |file: &vk_fs::LockFile| match lock.pin_parent()?.binds(&**file) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            bound => bound,
        };
        if let Some(file) = &*held {
            if bound(file).context("looking at evict.lock")? {
                return Ok(true);
            }
            self.is_evictor.store(false, Ordering::Relaxed);
            *held = None;
        }
        let file = lock
            .open_with(Open::new().write().create(0o600))
            .context("opening evict.lock")?;
        fchmod(&file, 0o600).context("evict.lock's mode")?;
        if !try_flock(&file).context("locking evict.lock")? {
            return Ok(false);
        }
        let file = vk_fs::LockFile::new(file);
        if !bound(&file).context("looking at evict.lock")? {
            return Ok(false);
        }
        *held = Some(file);
        self.is_evictor.store(true, Ordering::Relaxed);
        Ok(true)
    }

    /// Give `evict.lock` up, for another instance to take.
    fn resign(&self) {
        let mut held = self.evictor.lock().unwrap_or_else(PoisonError::into_inner);
        self.is_evictor.store(false, Ordering::Relaxed);
        drop(held.take());
    }

    /// Serialize election and eviction under `evicting`. With `only_over`, check usage
    /// before starting a pass. On a pass error, release the role so another instance
    /// can try.
    fn evict(&self, cap: u64, evict_to: f64, only_over: bool) -> Result<Option<EvictReport>> {
        let _pass = self.evicting.lock().unwrap_or_else(PoisonError::into_inner);
        if !self.elect()? {
            return Ok(None);
        }
        let done = (|| {
            if only_over {
                self.catch_up()?;
                if self.usage().bytes <= cap {
                    return Ok(None);
                }
            }
            self.pass(cap, evict_to).map(Some)
        })();
        if done.is_err() {
            self.resign();
        }
        done
    }

    fn pass(&self, cap: u64, evict_to: f64) -> Result<EvictReport> {
        let start = Instant::now();
        self.index.drain()?;
        // Recount before selecting candidates. Running totals can retain a replaced
        // object's old size when an event invalidates its stat, making an area under
        // cap appear over.
        let (_, before) = self.index.usage()?;
        let mut report = EvictReport {
            before,
            listed: start.elapsed(),
            ..EvictReport::default()
        };
        let mut live = Vec::new();
        self.index.each_loaded(|_, s| {
            live.extend(s.stats.iter().map(|(k, st)| (*st, *k)));
        });
        if report.before > cap {
            let target = (cap as f64 * evict_to) as u64;
            live.sort_unstable_by_key(|(st, _)| st.meta.mtime);
            report.select = start.elapsed();
            for (st, hash) in live {
                // Since selection, other processes may have freed space, replaced or
                // touched a candidate, or caused a queue overflow that requires relisting.
                self.index.drain()?;
                if self.index.usage()?.1 <= target {
                    break;
                }
                // Check both the cached stat and the name in case its event is still queued.
                // Looked at and removed in one directory, the shard as it is now.
                let (hh, name) = (format!("{:02x}", hash.shard()), object_name(&hash));
                let looked = self.objects.dir(Path::new(&hh)).and_then(|shard| {
                    let now = shard.at(&name).stat()?;
                    Ok((shard, Stat::of(&now)))
                });
                let shard = match looked {
                    Ok((shard, now)) if now == st && self.index.stat(&hash) == Some(st) => shard,
                    Ok(_) => {
                        report.raced += 1;
                        continue;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        report.raced += 1;
                        continue;
                    }
                    Err(e) => return Err(e).with_context(|| format!("stat {hh}/{name}")),
                };
                // A replacement after this check may be evicted, leaving a miss.
                match self.run.discard(&shard, &name, true)? {
                    Discarded::Removed(size) => {
                        report.evicted += 1;
                        report.freed += size;
                    }
                    Discarded::Gone => report.raced += 1,
                }
            }
            self.index.drain()?;
        } else {
            report.select = start.elapsed();
        }
        {
            let mut t = self
                .run
                .trash
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            self.run.rotate(&mut t);
        }
        self.run.reap()?;
        report.total = start.elapsed();
        Ok(report)
    }
}

impl FlatStore {
    /// Open or create the area at `root` and reap abandoned runs. Shard contents
    /// load on demand.
    pub fn open(root: &Path, opts: Options) -> Result<FlatStore> {
        FlatStore::open_with(root, opts, true)
    }

    /// With `spawn` false, callers drive event processing and [`FlatStore::evict`]
    /// enforces the cap.
    fn open_with(root: &Path, opts: Options, spawn: bool) -> Result<FlatStore> {
        opts.validate()?;
        let root = open_root(root).with_context(|| format!("opening {}", root.display()))?;
        FlatStore::start(root, opts, spawn)
    }

    /// [`FlatStore::open`] of the area `root` is, which exists.
    pub fn open_in(root: Dir, opts: Options) -> Result<FlatStore> {
        FlatStore::start(root, opts, true)
    }

    fn start(root: Dir, opts: Options, spawn: bool) -> Result<FlatStore> {
        opts.validate()?;
        let objects = ensure_dir(&root, "objects")?;
        // List shards to identify missing directories without probing absent names.
        let mut present = [false; SHARDS];
        for entry in objects.entries().context("listing objects/")? {
            let entry = entry.context("listing objects/")?;
            if let Some(name) = entry.name().to_str()
                && let Ok(s) = u8::from_str_radix(name, 16)
                && name.len() == 2
                && name == format!("{s:02x}")
            {
                ensure!(
                    entry.kind() == Kind::Dir,
                    "objects/{name} is not a directory"
                );
                ensure_dir(&objects, name)?;
                present[usize::from(s)] = true;
            }
        }
        for s in (0..=u8::MAX).filter(|s| !present[usize::from(*s)]) {
            ensure_dir(&objects, &format!("{s:02x}"))?;
        }
        let run = Run::create(&root)?;
        run.reap()?;
        let index = Index::new(&objects)?;
        let inner = Arc::new(Inner {
            root,
            objects,
            run,
            index,
            policy: Mutex::new(Policy::of(&opts)),
            opts,
            evictor: Mutex::new(None),
            is_evictor: AtomicBool::new(false),
            evicting: Mutex::new(()),
            next_upload: AtomicU64::new(0),
        });
        // SAFETY: no pointers; the result is checked.
        let stop = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if stop < 0 {
            return Err(errno()).context("creating an eventfd");
        }
        // SAFETY: fresh descriptor.
        let stop = unsafe { OwnedFd::from_raw_fd(stop) };
        let thread = if spawn {
            let inner = Arc::clone(&inner);
            let stop = stop.as_raw_fd();
            std::thread::Builder::new()
                .name("flatstore".into())
                .spawn(move || background(&inner, stop))
                .map(Some)
                .context("starting the flatstore thread")?
        } else {
            None
        };
        Ok(FlatStore {
            inner,
            stop,
            thread,
        })
    }

    /// Whether the area is the one at `dir`, as both are now.
    pub(crate) fn is_at(&self, dir: &Dir) -> std::io::Result<bool> {
        self.inner.root.same(dir)
    }

    /// Check the index for `key`, loading its shard on first use.
    pub fn contains(&self, key: &[u8]) -> Result<bool> {
        self.inner.index.contains(&KeyHash::of(key))
    }

    /// Open `key`'s object. An index miss in a loaded shard requires no object lookup.
    pub fn get(&self, key: &[u8]) -> Result<Option<Object>> {
        let inner = &self.inner;
        let hash = KeyHash::of(key);
        let path = object_path(&hash);
        // A removal can race the open. Drain its event and any replacement before retrying.
        for _ in 0..3 {
            if !inner.index.contains(&hash)? {
                return Ok(None);
            }
            let file = match inner.objects.at(&path).open() {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    inner.index.drain()?;
                    continue;
                }
                Err(e) => return Err(e).with_context(|| format!("opening {path}")),
            };
            let mut meta = (Stat::of_file(&file).with_context(|| format!("stat {path}"))?).meta;
            let fixed = inner.opts.clock.as_ref().map(|c| c());
            let now = fixed.unwrap_or_else(|| {
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs())
            });
            // Refresh the open file even if its name has been replaced. A failed touch,
            // for example on another owner's object, affects only recency.
            if now > meta.mtime
                && now - meta.mtime >= inner.opts.refresh.as_secs()
                && set_mtime(&file, fixed).is_ok()
            {
                // Read back a kernel-chosen mtime when available.
                meta.mtime = match fixed {
                    Some(t) => t,
                    None => Stat::of_file(&file).map_or(now, |st| st.meta.mtime),
                };
            }
            return Ok(Some(Object { file, meta }));
        }
        Ok(None)
    }

    /// Start an upload, to [`Upload::commit`] under a key once written.
    pub fn upload(&self) -> Result<Upload> {
        let inner = &self.inner;
        let name = format!("s-{}", inner.next_upload.fetch_add(1, Ordering::Relaxed));
        let file = (inner.run.dir.at(&name))
            .open_with(Open::new().write().create_new(0o600))
            .with_context(|| format!("creating {name}"))?;
        let up = Upload {
            inner: Arc::clone(inner),
            file: Some(file),
            name,
        };
        // Readable by the instances that will open it, whatever the umask.
        if let Some(f) = &up.file {
            fchmod(f, 0o600).context("an upload's mode")?;
        }
        Ok(up)
    }

    /// Put `body` as `key`'s object.
    pub fn put(&self, key: &[u8], body: &mut impl Read) -> Result<Meta> {
        let mut up = self.upload()?;
        std::io::copy(body, &mut up).context("writing an upload")?;
        up.commit(key)
    }

    /// Remove `key`'s object; whether there was one. Removes any put, by any instance, that
    /// returned before this call began.
    pub fn delete(&self, key: &[u8]) -> Result<bool> {
        let inner = &self.inner;
        let hash = KeyHash::of(key);
        inner.index.drain()?;
        if !inner.index.contains(&hash)? {
            return Ok(false);
        }
        let done = inner
            .run
            .discard(&inner.objects, &object_path(&hash), false)?;
        inner.index.drain()?;
        Ok(done != Discarded::Gone)
    }

    /// Remove every object the area holds, as listed from disk shard by shard, and add the
    /// number removed and the bytes freed to `cleared`, also when it fails part way. Puts
    /// made meanwhile may survive.
    pub fn clear(&self, cleared: &mut (u64, u64)) -> Result<()> {
        let inner = &self.inner;
        // Serialize clear with this instance's eviction pass.
        let _pass = inner
            .evicting
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for s in 0..SHARDS {
            let hh = format!("{s:02x}");
            let shard = (inner.objects.dir(Path::new(&hh)))
                .with_context(|| format!("opening objects/{hh}"))?;
            for name in names(&shard).with_context(|| format!("listing objects/{hh}"))? {
                let Some(hash) = parse_name(name.as_bytes()) else {
                    continue;
                };
                // One of another shard is no object here: none is looked for at this name.
                if usize::from(hash.shard()) != s {
                    continue;
                }
                let name = object_name(&hash);
                if let Discarded::Removed(size) = inner.run.discard(&shard, &name, true)? {
                    cleared.0 += 1;
                    cleared.1 += size;
                }
            }
        }
        inner.index.drain()?;
        {
            let mut t = inner
                .run
                .trash
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            inner.run.rotate(&mut t);
        }
        Ok(())
    }

    /// The area's usage. Loads every shard and `stat`s every object not `stat`ed yet.
    pub fn usage(&self) -> Result<Usage> {
        self.inner.index.drain()?;
        let (objects, bytes) = self.inner.index.usage()?;
        Ok(Usage { objects, bytes })
    }

    /// Run an eviction pass now if this instance is, or can become, the evictor: `None` if
    /// another holds `evict.lock`, or this instance has no cap.
    pub fn evict(&self) -> Result<Option<EvictReport>> {
        // Use the same cap and target throughout the pass.
        let p = self.inner.policy();
        match p.cap {
            Some(cap) => self.inner.evict(cap, p.evict_to, false),
            None => Ok(None),
        }
    }

    /// The current cap, eviction target and durability.
    pub fn policy(&self) -> Policy {
        self.inner.policy()
    }

    /// Change the cap, eviction target and durability. The background thread reads the cap
    /// at its next check and releases `evict.lock` if still uncapped. Checks are scheduled
    /// every [`Options::evict_interval`] (one second by default). After an eviction error,
    /// the delay is the longer of that interval and [`EVICT_BACKOFF`].
    pub fn set_policy(&self, policy: Policy) -> Result<()> {
        Options {
            evict_to: policy.evict_to,
            ..self.inner.opts.clone()
        }
        .validate()?;
        *self
            .inner
            .policy
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = policy;
        Ok(())
    }

    /// Apply the queued inotify events now rather than when the background thread wakes.
    pub fn sync(&self) -> Result<()> {
        self.inner.index.drain()?;
        Ok(())
    }

    /// How many shards this instance has loaded, and so watches.
    pub fn loaded_shards(&self) -> usize {
        self.inner.index.loaded()
    }

    /// Run a background check now, on this thread.
    #[cfg(test)]
    pub(crate) fn check_now(&self) {
        check(&self.inner);
    }

    /// Whether this instance holds `evict.lock`.
    pub fn is_evictor(&self) -> bool {
        self.inner.is_evictor.load(Ordering::Relaxed)
    }
}

impl Drop for FlatStore {
    fn drop(&mut self) {
        let one = 1u64.to_ne_bytes();
        // SAFETY: an 8-byte write to a live eventfd. On failure, detach because joining
        // could block indefinitely.
        if let Some(t) = self.thread.take()
            && unsafe { libc::write(self.stop.as_raw_fd(), one.as_ptr().cast(), 8) } == 8
        {
            let _ = t.join();
        }
        // An upload still open keeps the rest of `Inner`, but not the evictor's role.
        self.inner.resign();
    }
}

/// One background check: enforce the cap, if there is one and this instance is or becomes the
/// evictor, or leave the role without one. How long to wait for the next.
fn check(inner: &Inner) -> Duration {
    let tick = inner.opts.evict_interval;
    if !inner.opts.may_change.allows() {
        return tick;
    }
    let p = inner.policy();
    match p.cap {
        // Only the elected instance loads all shards for background eviction.
        Some(cap) => {
            if let Err(e) = inner.evict(cap, p.evict_to, true) {
                eprintln!(
                    "flatstore {}: evicting: {e:#}",
                    inner.root.shown().display()
                );
                // Leave the role to others a while before trying again.
                return tick.max(EVICT_BACKOFF);
            }
        }
        None if inner.is_evictor.load(Ordering::Relaxed) => {
            // Let any active pass finish before releasing the role.
            // The cap may change while waiting.
            let _pass = inner
                .evicting
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if inner.policy().cap.is_none() {
                inner.resign();
            }
        }
        None => {}
    }
    tick
}

/// Apply inotify events as they come, enforce the cap, and reap.
fn background(inner: &Inner, stop: i32) {
    let tick = inner.opts.evict_interval;
    let mut next_check = Instant::now() + tick;
    let mut next_reap = Instant::now() + MAINTENANCE_INTERVAL;
    loop {
        let mut fds = [
            libc::pollfd {
                fd: inner.index.event_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: stop,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: inner.index.wake_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let wait = next_check
            .min(next_reap)
            .saturating_duration_since(Instant::now());
        let ms = wait.as_micros().div_ceil(1000).min(60_000) as i32;
        // SAFETY: three valid pollfds.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), 3, ms) };
        if n < 0 && errno().kind() != std::io::ErrorKind::Interrupted {
            eprintln!(
                "flatstore {}: poll: {}",
                inner.root.shown().display(),
                errno()
            );
            return;
        }
        if fds[1].revents != 0 {
            return;
        }
        if fds[2].revents != 0 {
            inner.index.woken(); // re-read the event descriptor on the next poll
        }
        // Bound each drain so new arrivals cannot indefinitely postpone the deadline checks.
        if fds[0].revents != 0
            && let Err(e) = inner.index.drain()
        {
            eprintln!("flatstore {}: {e:#}", inner.root.shown().display());
        }
        let now = Instant::now();
        if now >= next_check {
            next_check = now + check(inner);
        }
        if now >= next_reap {
            next_reap = now + MAINTENANCE_INTERVAL;
            if let Err(e) = inner.run.reap() {
                eprintln!("flatstore {}: reaping: {e:#}", inner.root.shown().display());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;

    fn area(name: &str) -> PathBuf {
        crate::testtmp::root().join(format!("flatstore-{name}"))
    }

    /// Options on a clock the test sets.
    fn opts(clock: &Arc<AtomicU64>) -> Options {
        let clock = Arc::clone(clock);
        Options {
            clock: Some(Arc::new(move || clock.load(Ordering::Relaxed))),
            ..Options::default()
        }
    }

    fn quiet(root: &Path, opts: Options) -> FlatStore {
        FlatStore::open_with(root, opts, false).unwrap()
    }

    fn put(store: &FlatStore, key: &str, body: &[u8]) -> Meta {
        store.put(key.as_bytes(), &mut &body[..]).unwrap()
    }

    fn read(store: &FlatStore, key: &str) -> Option<Vec<u8>> {
        let mut obj = store.get(key.as_bytes()).unwrap()?;
        let mut out = Vec::new();
        obj.file.read_to_end(&mut out).unwrap();
        Some(out)
    }

    /// Every file under `dir`, relative to it.
    fn files(dir: &Path) -> Vec<String> {
        let mut out = Vec::new();
        let mut todo = vec![dir.to_path_buf()];
        while let Some(d) = todo.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let e = e.unwrap();
                if e.file_type().unwrap().is_dir() {
                    todo.push(e.path());
                } else {
                    let rel = e.path().strip_prefix(dir).unwrap().display().to_string();
                    out.push(rel);
                }
            }
        }
        out.sort();
        out
    }

    /// `clear` removes what a shard lists there, and nothing it names in another: an object's
    /// name in a shard not its own is none of the area's.
    #[test]
    fn clear_removes_objects_from_the_shard_listed() {
        let root = area("clear-misplaced");
        let store = quiet(&root, opts(&Arc::new(AtomicU64::new(1000))));
        put(&store, "k", b"kept?");
        let hash = KeyHash::of(b"k");
        let other = format!("{:02x}", hash.shard().wrapping_add(1));
        let stray = root.join("objects").join(other).join(object_name(&hash));
        std::fs::write(&stray, b"stray").unwrap();
        let mut cleared = (0, 0);
        store.clear(&mut cleared).unwrap();
        assert_eq!(cleared, (1, 5));
        assert_eq!(std::fs::read(&stray).unwrap(), b"stray");
        assert!(!store.contains(b"k").unwrap());
    }

    /// A shard replaced while it is being watched and listed: what is indexed is the one there
    /// now, and what is put there is seen.
    #[test]
    fn a_shard_replaced_as_it_is_loaded_is_loaded_again() {
        let root = area("shard-displaced");
        let hooks = vk_fs::Hooks::new();
        drop(quiet(&root, Options::default()));
        let dir = Dir::open(&root).unwrap().with_hooks(hooks.clone());
        let store = FlatStore::start(dir, Options::default(), false).unwrap();
        let hash = KeyHash::of(b"k");
        let shard = root.join(format!("objects/{:02x}", hash.shard()));
        let aside = root.with_extension("aside");
        let _ = std::fs::remove_dir_all(&aside);
        hooks.once(crate::layout::hook::SHARD_OPENED, move || {
            std::fs::rename(&shard, &aside)?;
            std::fs::create_dir(&shard)
        });
        assert!(!store.contains(b"k").unwrap());
        let other = quiet(&root, Options::default());
        put(&other, "k", b"there");
        store.inner.index.drain().unwrap();
        assert!(store.contains(b"k").unwrap());
        assert_eq!(read(&store, "k").as_deref(), Some(&b"there"[..]));
    }

    /// The evictor whose lock file was replaced is none any more: the one that locks what is
    /// at the name now is.
    #[test]
    fn a_displaced_evict_lock_elects_no_one() {
        let root = area("evict-lock-displaced");
        let capped = || Options {
            cap: Some(1),
            ..Options::default()
        };
        let (a, b) = (quiet(&root, capped()), quiet(&root, capped()));
        assert!(a.evict().unwrap().is_some());
        assert!(b.evict().unwrap().is_none());
        std::fs::rename(root.join("evict.lock"), root.join("aside")).unwrap();
        assert!(b.evict().unwrap().is_some());
        assert!(a.evict().unwrap().is_none());
        assert!(!a.is_evictor() && b.is_evictor());
    }

    #[test]
    fn two_instances_see_each_others_puts_replacements_and_deletes() {
        let root = area("coherence");
        let clock = Arc::new(AtomicU64::new(1000));
        let (a, b) = (quiet(&root, opts(&clock)), quiet(&root, opts(&clock)));
        assert!(!b.contains(b"k").unwrap()); // loads b's shard before a writes
        let first = put(&a, "k", b"one");
        assert_eq!(
            first,
            Meta {
                size: 3,
                mtime: 1000
            }
        );
        b.sync().unwrap();
        assert!(b.contains(b"k").unwrap());
        assert_eq!(read(&b, "k").as_deref(), Some(&b"one"[..]));

        clock.store(1001, Ordering::Relaxed);
        put(&a, "k", b"second");
        assert_eq!(read(&b, "k").as_deref(), Some(&b"second"[..]));
        // one name per key, and nothing left beside the object
        assert_eq!(files(&root.join("objects")).len(), 1);
        assert!(files(&root.join("runs")).is_empty());

        assert!(b.delete(b"k").unwrap());
        a.sync().unwrap();
        assert!(!a.contains(b"k").unwrap());
        assert_eq!(read(&a, "k"), None);
        assert!(files(&root.join("objects")).is_empty());
    }

    #[test]
    fn the_later_of_two_puts_wins_whatever_its_size_or_the_index_lag() {
        let root = area("order");
        let clock = Arc::new(AtomicU64::new(1000));
        let (a, b) = (quiet(&root, opts(&clock)), quiet(&root, opts(&clock)));
        assert!(!b.contains(b"k").unwrap());
        put(&a, "k", &[1; 100]);
        // b has not applied a's put, and puts a smaller object in the same second
        put(&b, "k", &[2; 10]);
        a.sync().unwrap();
        for s in [&a, &b] {
            assert_eq!(read(s, "k"), Some(vec![2; 10]));
            assert_eq!(
                s.usage().unwrap(),
                Usage {
                    objects: 1,
                    bytes: 10
                }
            );
        }
        assert_eq!(files(&root.join("objects")).len(), 1);
    }

    #[test]
    fn a_delete_removes_a_put_its_instance_had_not_applied() {
        let root = area("delete-lag");
        let (a, b) = (
            quiet(&root, Options::default()),
            quiet(&root, Options::default()),
        );
        assert!(!a.contains(b"k").unwrap());
        put(&b, "k", b"x");
        assert!(a.delete(b"k").unwrap());
        assert!(!a.contains(b"k").unwrap());
        // and a put after the delete, by the instance that has not seen it, stays
        put(&b, "k", b"y");
        a.sync().unwrap();
        assert_eq!(read(&a, "k").as_deref(), Some(&b"y"[..]));
        assert!(!a.delete(b"absent").unwrap());
    }

    /// Every object goes, whatever the index has loaded: the clear lists the disk. Another
    /// instance sees its objects disappear on sync and can write new ones.
    #[test]
    fn a_clear_removes_every_object() {
        let root = area("clear");
        let (a, b) = (
            quiet(&root, Options::default()),
            quiet(&root, Options::default()),
        );
        let clear = |s: &FlatStore| {
            let mut cleared = (0, 0);
            s.clear(&mut cleared).map(|()| cleared)
        };
        for k in ["k1", "k2", "k3"] {
            put(&b, k, b"four");
        }
        assert_eq!(a.loaded_shards(), 0);
        assert_eq!(clear(&a).unwrap(), (3, 12));
        assert!(files(&root.join("objects")).is_empty());
        assert!(files(&root.join("runs")).is_empty());
        b.sync().unwrap();
        assert_eq!(read(&b, "k1"), None);
        assert_eq!(b.usage().unwrap(), Usage::default());
        assert_eq!(clear(&a).unwrap(), (0, 0));

        put(&b, "k1", b"x");
        a.sync().unwrap();
        assert_eq!(read(&a, "k1").as_deref(), Some(&b"x"[..]));

        // What went before a failure is counted.
        for k in ["k2", "k3"] {
            put(&b, k, b"four");
        }
        let objects = root.join("objects");
        let held = |s: u8| {
            let shard = objects.join(format!("{s:02x}"));
            let sizes = files(&shard).into_iter();
            sizes.map(move |f| std::fs::metadata(shard.join(f)).unwrap().len())
        };
        let broken = (0..=u8::MAX).rev().find(|&s| held(s).count() == 0).unwrap();
        let before = (0..broken)
            .flat_map(held)
            .fold((0, 0), |(n, b), size| (n + 1, b + size));
        assert!(before.0 > 0);
        let shard = objects.join(format!("{broken:02x}"));
        std::fs::remove_dir(&shard).unwrap();
        std::fs::write(&shard, "").unwrap();
        let mut cleared = (0, 0);
        assert!(a.clear(&mut cleared).is_err());
        assert_eq!(cleared, before);
    }

    #[test]
    fn shards_load_on_first_touch_only() {
        let root = area("lazy");
        let a = quiet(&root, Options::default());
        put(&a, "x", b"x");
        let b = quiet(&root, Options::default());
        assert_eq!(b.loaded_shards(), 0);
        assert!(b.contains(b"x").unwrap());
        assert_eq!(b.loaded_shards(), 1);
        assert_eq!(
            b.usage().unwrap(),
            Usage {
                objects: 1,
                bytes: 1
            }
        );
        assert_eq!(b.loaded_shards(), SHARDS);
    }

    #[test]
    fn a_name_gone_under_the_index_is_a_miss_and_forgotten() {
        let root = area("enoent");
        let a = quiet(&root, Options::default());
        put(&a, "gone", b"abc");
        assert!(a.contains(b"gone").unwrap()); // loads the shard
        let path = root
            .join("objects")
            .join(object_path(&KeyHash::of(b"gone")));
        std::fs::rename(&path, root.join("elsewhere")).unwrap();
        // no sync: the index still has it
        assert!(a.contains(b"gone").unwrap());
        assert!(a.get(b"gone").unwrap().is_none());
        assert!(!a.contains(b"gone").unwrap());
    }

    #[test]
    fn a_hit_past_the_refresh_interval_renews_the_mtime_in_place() {
        let root = area("refresh");
        let clock = Arc::new(AtomicU64::new(1000));
        let (a, b) = (quiet(&root, opts(&clock)), quiet(&root, opts(&clock)));
        put(&a, "r", b"r");
        let name = files(&root.join("objects"));
        clock.store(1000 + 3599, Ordering::Relaxed);
        assert_eq!(a.get(b"r").unwrap().unwrap().meta.mtime, 1000);
        clock.store(1000 + 3600, Ordering::Relaxed);
        assert_eq!(a.get(b"r").unwrap().unwrap().meta.mtime, 4600);
        assert_eq!(files(&root.join("objects")), name);
        // b caches the refreshed mtime. The next touch invalidates it.
        assert_eq!(b.usage().unwrap().bytes, 1);
        let hash = KeyHash::of(b"r");
        assert_eq!(b.inner.index.stat(&hash).unwrap().meta.mtime, 4600);
        clock.store(9000, Ordering::Relaxed);
        a.get(b"r").unwrap().unwrap();
        b.sync().unwrap();
        assert_eq!(b.inner.index.stat(&hash), None);
        b.usage().unwrap();
        assert_eq!(b.inner.index.stat(&hash).unwrap().meta.mtime, 9000);
    }

    #[test]
    fn a_hit_with_a_lagging_index_reads_the_newest_object_and_keeps_it() {
        let root = area("refresh-race");
        let clock = Arc::new(AtomicU64::new(1000));
        let (a, b) = (quiet(&root, opts(&clock)), quiet(&root, opts(&clock)));
        put(&a, "k", b"old");
        let held = a.get(b"k").unwrap().unwrap();
        clock.store(1000 + 7200, Ordering::Relaxed);
        put(&b, "k", b"new");
        // a still holds the old file and has not applied b's put. Its next read opens the replacement.
        assert_eq!(read(&a, "k").as_deref(), Some(&b"new"[..]));
        drop(held);
        b.sync().unwrap();
        assert_eq!(read(&b, "k").as_deref(), Some(&b"new"[..]));
        assert_eq!(files(&root.join("objects")).len(), 1);
    }

    #[test]
    fn an_upload_dropped_uncommitted_leaves_nothing() {
        let root = area("abort");
        let a = quiet(&root, Options::default());
        let mut up = a.upload().unwrap();
        up.write_all(b"partial").unwrap();
        drop(up);
        assert!(files(&root.join("runs")).is_empty());
        assert!(files(&root.join("objects")).is_empty());
    }

    #[test]
    fn one_of_two_racing_evictors_brings_the_area_under_its_cap_oldest_first() {
        let root = area("evict");
        let clock = Arc::new(AtomicU64::new(1000));
        let capped = Options {
            cap: Some(1000),
            evict_to: 0.5,
            ..opts(&clock)
        };
        let (a, b) = (quiet(&root, capped.clone()), quiet(&root, capped));
        for i in 0..20u64 {
            clock.store(1000 + i, Ordering::Relaxed);
            put(
                if i % 2 == 0 { &a } else { &b },
                &format!("k{i}"),
                &[0; 100],
            );
        }
        let reports: Vec<_> = std::thread::scope(|s| {
            let ta = s.spawn(|| a.evict().unwrap());
            let tb = s.spawn(|| b.evict().unwrap());
            [ta.join().unwrap(), tb.join().unwrap()]
        })
        .into_iter()
        .flatten()
        .collect();
        assert_eq!(reports.len(), 1, "{reports:?}");
        assert_eq!((reports[0].before, reports[0].evicted), (2000, 15));
        assert_eq!(a.is_evictor() as u8 + b.is_evictor() as u8, 1);
        for s in [&a, &b] {
            s.sync().unwrap();
            assert_eq!(
                s.usage().unwrap(),
                Usage {
                    objects: 5,
                    bytes: 500
                }
            );
            for i in 0..20 {
                assert_eq!(s.contains(format!("k{i}").as_bytes()).unwrap(), i >= 15);
            }
        }
        assert_eq!(files(&root.join("objects")).len(), 5);
        // Under the cap, a pass removes nothing.
        let again = if a.is_evictor() { &a } else { &b };
        assert_eq!(again.evict().unwrap().unwrap().evicted, 0);
    }

    #[test]
    fn what_a_dead_instance_left_is_removed_and_a_live_ones_kept() {
        let root = area("reap");
        let live = quiet(&root, Options::default());
        let runs = root.join("runs");
        let (dead1, dead2, young) = (
            "1-00000000000000d1",
            ".2-00000000000000d2",
            ".3-00000000000000a3",
        );
        std::fs::create_dir_all(runs.join("build-42")).unwrap();
        std::fs::write(runs.join("build-42").join("output"), b"not ours").unwrap();
        for dead in [dead1, dead2] {
            std::fs::create_dir_all(runs.join(dead).join("t-0")).unwrap();
            std::fs::write(runs.join(dead).join("s-0"), b"cut short").unwrap();
            std::fs::write(runs.join(dead).join("t-0").join("obj"), b"evicted").unwrap();
        }
        // A file this store would not make is left, and with it the directory.
        std::fs::write(runs.join(dead1).join("notes"), b"not ours").unwrap();
        // A dot name is young: kept until it is past the grace period.
        let born = File::open(runs.join(dead2)).unwrap();
        born.set_modified(SystemTime::now() - UNNAMED_RUN_GRACE * 2)
            .unwrap();
        std::fs::create_dir(runs.join(young)).unwrap();
        let _next = quiet(&root, Options::default());
        let mut left = files(&runs);
        left.retain(|f| !f.starts_with(&_next.inner.run.name));
        assert_eq!(
            left,
            vec![format!("{dead1}/notes"), "build-42/output".to_string()]
        );
        assert!(runs.join(&live.inner.run.name).is_dir());
        assert!(runs.join(young).is_dir());
        assert!(!runs.join(dead2).exists());
    }

    #[test]
    fn trash_directories_rotate_and_a_leftover_one_is_reused() {
        let root = area("rotate");
        let a = quiet(&root, Options::default());
        let run = root.join("runs").join(&a.inner.run.name);
        // As an earlier call that made it but failed to open it would leave it.
        std::fs::create_dir(run.join("t-0")).unwrap();
        for _ in 0..TRASH_ROTATE + 3 {
            put(&a, "same", b"x");
            assert!(a.delete(b"same").unwrap());
        }
        let trash: Vec<_> = std::fs::read_dir(&run)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(trash, vec!["t-1".to_string()]);
        drop(a);
        assert!(!run.exists());
    }

    #[test]
    fn an_upload_left_open_does_not_keep_the_evictor_role() {
        let root = area("resign");
        let capped = Options {
            cap: Some(1 << 30),
            ..Options::default()
        };
        let a = quiet(&root, capped.clone());
        assert!(a.evict().unwrap().is_some());
        let mut up = a.upload().unwrap();
        drop(a);
        let b = quiet(&root, capped);
        assert!(b.evict().unwrap().is_some());
        up.write_all(b"late").unwrap();
        up.commit(b"late").unwrap();
        b.sync().unwrap();
        assert_eq!(read(&b, "late").as_deref(), Some(&b"late"[..]));
    }

    #[test]
    fn options_out_of_range_are_refused() {
        let root = area("options");
        for bad in [
            Options {
                evict_to: 2.0,
                ..Options::default()
            },
            Options {
                evict_to: f64::NAN,
                ..Options::default()
            },
            Options {
                evict_interval: Duration::ZERO,
                ..Options::default()
            },
        ] {
            assert!(FlatStore::open_with(&root, bad, false).is_err());
        }
    }

    #[test]
    fn the_background_thread_applies_foreign_writes() {
        let root = area("background");
        let a = FlatStore::open(&root, Options::default()).unwrap();
        let b = quiet(&root, Options::default());
        assert!(!a.contains(b"bg").unwrap());
        put(&b, "bg", b"x");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !a.contains(b"bg").unwrap() {
            assert!(Instant::now() < deadline, "never saw the put");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn a_missing_root_and_its_parents_are_made_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let parent = area("made").join("parent");
        let root = parent.join("root");
        drop(quiet(&root, Options::default()));
        for dir in [&parent, &root] {
            let mode = std::fs::metadata(dir).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700, "{}", dir.display());
        }
    }

    #[test]
    fn puts_publish_whole_objects_durable_or_not() {
        for durable in [false, true] {
            let root = area(&format!("durable-{durable}"));
            let store = quiet(
                &root,
                Options {
                    durable,
                    ..Options::default()
                },
            );
            assert_eq!(put(&store, "k", b"body").size, 4);
            assert_eq!(read(&store, "k").as_deref(), Some(&b"body"[..]));
            assert!(files(&root.join("runs")).is_empty());
        }
    }

    #[test]
    fn a_shard_moved_away_and_remade_is_listed_again() {
        let root = area("moved-shard");
        let (a, b) = (
            quiet(&root, Options::default()),
            quiet(&root, Options::default()),
        );
        assert!(!a.contains(b"k").unwrap()); // a watches k's shard
        let hh = format!("{:02x}", KeyHash::of(b"k").shard());
        let objects = root.join("objects");
        std::fs::rename(objects.join(&hh), root.join("aside")).unwrap();
        std::fs::create_dir(objects.join(&hh)).unwrap();
        put(&b, "k", b"x");
        a.sync().unwrap();
        assert_eq!(read(&a, "k").as_deref(), Some(&b"x"[..]));
    }

    /// The area renamed away and another put at its path: puts, hits, removals and passes
    /// stay in the one opened.
    #[test]
    fn an_area_stays_on_the_directory_it_opened() {
        let base = area("pinned");
        let root = base.join("area");
        let store = quiet(
            &root,
            Options {
                cap: Some(1),
                ..Options::default()
            },
        );
        put(&store, "before", b"x");
        let moved = base.join("moved");
        std::fs::rename(&root, &moved).unwrap();
        std::fs::create_dir_all(root.join("objects")).unwrap();
        std::fs::create_dir(root.join("runs")).unwrap();
        std::fs::write(root.join("objects/decoy"), b"decoy").unwrap();
        put(&store, "after", b"y");
        assert_eq!(read(&store, "before").as_deref(), Some(&b"x"[..]));
        assert_eq!(read(&store, "after").as_deref(), Some(&b"y"[..]));
        assert_eq!(files(&moved.join("objects")).len(), 2);
        assert!(store.delete(b"before").unwrap());
        assert_eq!(files(&moved.join("objects")).len(), 1);
        assert!(store.evict().unwrap().is_some());
        assert!(moved.join("evict.lock").exists());
        drop(store);
        assert_eq!(files(&root), vec!["objects/decoy".to_string()]);
        assert!(files(&moved.join("runs")).is_empty());
    }

    /// A store told to wait may not be changed until its server says when.
    #[test]
    fn a_store_told_to_wait_may_not_be_changed_until_asked() {
        let may = MayChange::default();
        assert!(may.allows());
        let held = may.clone();
        may.wait();
        assert!(!held.allows());
        may.ask(|| true);
        assert!(held.allows());
    }

    /// A store told it may not be changed evicts nothing in the background, however far past
    /// its cap.
    #[test]
    fn no_background_eviction_runs_unless_it_may() {
        let (asked, asks) = std::sync::mpsc::channel();
        let may_change = MayChange::default();
        let asked = std::sync::Mutex::new(asked);
        may_change.ask(move || {
            let _ = asked.lock().unwrap().send(());
            false
        });
        let root = area("may-not");
        let options = Options {
            cap: Some(1),
            evict_interval: Duration::from_millis(1),
            may_change,
            ..Options::default()
        };
        let store = FlatStore::open(&root, options).unwrap();
        put(&store, "k", b"past the cap");
        // The second ask since comes after the pass the first would have run.
        while asks.try_recv().is_ok() {}
        asks.recv().unwrap();
        asks.recv().unwrap();
        assert_eq!(read(&store, "k").as_deref(), Some(&b"past the cap"[..]));
        assert!(!root.join("evict.lock").exists());
    }

    /// A shard replaced by a symlink is not gone through, whatever it leads to.
    #[test]
    fn a_shard_that_became_a_symlink_is_refused() {
        let root = area("linked-shard");
        let store = quiet(&root, Options::default());
        put(&store, "k", b"inside");
        let path = object_path(&KeyHash::of(b"k"));
        let (hh, name) = path.split_once('/').unwrap();
        let outside = root.join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join(name), b"outside").unwrap();
        let shard = root.join("objects").join(hh);
        std::fs::rename(&shard, root.join("aside")).unwrap();
        std::os::unix::fs::symlink(&outside, &shard).unwrap();
        assert!(store.get(b"k").is_err());
        assert!(store.delete(b"k").is_err());
        assert!(store.clear(&mut (0, 0)).is_err());
        assert!(store.put(b"k", &mut &b"new"[..]).is_err());
        assert_eq!(std::fs::read(outside.join(name)).unwrap(), b"outside");
        assert_eq!(files(&outside).len(), 1);
        assert_eq!(files(&root.join("aside")).len(), 1);
    }

    #[test]
    fn opening_restores_the_owner_bits_of_a_shard() {
        use std::os::unix::fs::PermissionsExt;
        let root = area("shard-mode");
        drop(quiet(&root, Options::default()));
        let shard = root.join("objects").join("2a");
        std::fs::set_permissions(&shard, std::fs::Permissions::from_mode(0o000)).unwrap();
        drop(quiet(&root, Options::default()));
        let mode = std::fs::metadata(&shard).unwrap().permissions().mode();
        assert_eq!(mode & 0o700, 0o700);
    }
}
