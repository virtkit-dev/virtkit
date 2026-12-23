//! The reference-and-idle protocol the host's reclaimable caches share. A cache entry is a
//! directory some processes are using while another process may want the space back, and the
//! two questions are always the same: is anyone using it, and how long has nobody been?
//!
//! Two sidecar files answer them. Every user holds a shared advisory lock on the entry's
//! `.inuse` for as long as it needs the entry — the kernel releases it when the process exits
//! for any reason, so a crashed job never pins an entry — and a reclaim takes the same lock
//! exclusively and non-blocking, which fails outright while any user holds it. The `.used`
//! marker dates the entry, so one nobody is holding is still kept for a grace window instead
//! of being evicted the moment it falls idle.
//!
//! Callers own where the sidecars live and what removing an entry means; everything else about
//! the protocol is here, so the caches on it cannot drift apart from each other.
//!
//! The `_in` forms are for a cache worked through a pinned directory ([`vk_fs::Dir`]) that
//! holds the sidecars too: both are reached from that directory, on release as on acquisition,
//! whatever its path names by then.

use std::io::ErrorKind;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};

use vk_fs::{Dir, Held, LockFile, Named, Open};

/// A held reference to a cache entry: the shared lock lives exactly as long as this guard, so
/// a reclaim can never remove the entry underneath its user. Released on drop, which re-dates
/// the entry — every reference here is held for a whole job (a checkout, a base under a live
/// overlay, a base a later phase still means to boot), so dating the idle window from
/// acquisition instead would leave a long job's entry looking idle for the length of it.
// `Debug` so a `Result` carrying a guard stays `unwrap_err`-able in tests.
#[derive(Debug)]
pub struct Guard {
    /// `None` only from [`acquire_shared_or_read_only`].
    _file: Option<LockFile>,
    used: Used,
}

/// Where the marker a [`Guard`] dates is.
#[derive(Debug)]
enum Used {
    Path(PathBuf),
    /// In a pinned directory, which this holds.
    In(Held),
}

impl Guard {
    /// That the path of the entry still leads to it, for a user about to open its files by path.
    /// One referenced by path is not told apart from another put there.
    pub fn check_path(&self) -> Result<()> {
        let Used::In(used) = &self.used else {
            return Ok(());
        };
        let path = used.dir().shown().display();
        match used.dir().names(used.dir().shown()) {
            Named::Here => Ok(()),
            Named::Elsewhere | Named::Gone => anyhow::bail!("{path} was replaced or removed"),
            Named::Unknown(e) => Err(e).with_context(|| format!("looking at {path}")),
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        // Best-effort, like every other stamp: an entry with no marker is one `try_reclaim`
        // leaves alone. Runs before `_file`, so the shared lock still holds off a reclaim.
        let _ = match &self.used {
            Used::Path(used) => std::fs::File::create(used).map(drop),
            Used::In(used) => date(used),
        };
    }
}

/// Date an entry to now by its marker `used`, made if missing.
fn date(used: &Held) -> std::io::Result<()> {
    used.open_with(Open::new().create(0o666).truncate())
        .map(drop)
}

/// How many times [`acquire_shared`] re-opens the lock file before giving up on ever seeing a
/// stable entry. Only a rebuild that recreated the entry needs a retry at all — in the image
/// tiers, whose reclaim takes the whole directory, the next open just fails instead — so a
/// handful is already far past what a real sweep can produce.
const ACQUIRE_ATTEMPTS: u32 = 3;

/// Whether `e` is (or wraps) a "no such file or directory" — how an acquisition reports an
/// entry a reclaim took away entirely, which the image tiers read as "rebuild it".
pub fn is_not_found(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
    })
}

/// Take a shared reference on the entry named by `lock`/`used`, waiting only behind a
/// reclaim's exclusive lock, and date the entry to now — and again on release. Stamping
/// `used` is best-effort: an entry with no marker is one [`try_reclaim`] leaves alone, and
/// the next acquisition stamps it again.
pub fn acquire_shared(lock: &Path, used: &Path) -> Result<Guard> {
    for _ in 0..ACQUIRE_ATTEMPTS {
        let file = LockFile::new(open_lock(lock)?);
        // SAFETY: `file` owns this fd and the returned guard keeps it open.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH) } != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("shared-locking {}", lock.display()));
        }
        // A reclaim removes the entry while holding the lock exclusively, so blocking behind
        // one hands back a lock on a file that has since been unlinked — and if a rebuild
        // recreated the entry meanwhile, the next sweep sees its *new* sidecar unheld and
        // evicts an entry this guard claims to protect. Only a lock on the file the path
        // still names is worth anything; anything else, take again.
        if same_file(&file, lock)? {
            let _ = std::fs::File::create(used);
            return Ok(Guard {
                _file: Some(file),
                used: Used::Path(used.to_path_buf()),
            });
        }
    }
    anyhow::bail!(
        "{} was replaced under every attempt to reference it",
        lock.display()
    )
}

/// [`acquire_shared`] on the sidecars named `lock` and `used` in `dir`. Neither is followed
/// through a symlink.
pub fn acquire_shared_in(dir: &Arc<Dir>, lock: &str, used: &str) -> Result<Guard> {
    acquire_in(dir, lock, used, |lock| open_lock_in(lock).map(Some))
}

/// [`acquire_shared_in`], for an entry to read that may be on a read-only mount. No reclaim can
/// remove it through that mount, so the lock file is only read there, and an entry with none
/// this user can read is not locked.
pub fn acquire_shared_or_read_only(dir: &Arc<Dir>, lock: &str, used: &str) -> Result<Guard> {
    let read_only = || (dir.statvfs()).is_ok_and(|st| st.f_flag & libc::ST_RDONLY != 0);
    acquire_in(dir, lock, used, |lock| match open_lock_in(lock) {
        Err(_) if read_only() => match lock.open() {
            Ok(file) => Ok(Some(LockFile::new(file))),
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::PermissionDenied) => {
                Ok(None)
            }
            Err(e) => Err(e).with_context(|| format!("opening {lock}")),
        },
        opened => opened.map(Some),
    })
}

/// [`acquire_shared_in`] with the lock file `open` opens; nothing to lock if it returns `None`.
fn acquire_in(
    dir: &Arc<Dir>,
    lock: &str,
    used: &str,
    open: impl Fn(&Held) -> Result<Option<LockFile>>,
) -> Result<Guard> {
    let (lock, used) = (dir.hold(lock.as_ref()), dir.hold(used.as_ref()));
    for _ in 0..ACQUIRE_ATTEMPTS {
        let Some(file) = open(&lock)? else {
            return Ok(Guard {
                _file: None,
                used: Used::In(used),
            });
        };
        lock_shared(&file, dir).with_context(|| format!("shared-locking {lock}"))?;
        // As in `acquire_shared`.
        if lock
            .binds(&*file)
            .with_context(|| format!("looking at {lock}"))?
        {
            let _ = date(&used);
            return Ok(Guard {
                _file: Some(file),
                used: Used::In(used),
            });
        }
    }
    anyhow::bail!("{lock} was replaced under every attempt to reference it")
}

/// Lock the open sidecar `file`, of an entry in `dir`, shared, waiting behind an exclusive lock.
fn lock_shared(file: &std::fs::File, dir: &Dir) -> std::io::Result<()> {
    // SAFETY: the fd is owned by `file`, which outlives the call.
    let lock = |how| match unsafe { libc::flock(file.as_raw_fd(), how) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    };
    match lock(libc::LOCK_SH | libc::LOCK_NB) {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
            waits(dir)?;
            lock(libc::LOCK_SH)
        }
        done => done,
    }
}

/// The point where a reference found its entry locked, and waits. Run by the entry's directory.
#[cfg(any(test, feature = "test-util"))]
pub const WAITS: &str = "vk-host.reference-waits";

#[cfg(any(test, feature = "test-util"))]
fn waits(dir: &Dir) -> std::io::Result<()> {
    dir.hooks().fire(WAITS).map(drop)
}

#[cfg(not(any(test, feature = "test-util")))]
#[inline(always)]
fn waits(_dir: &Dir) -> std::io::Result<()> {
    Ok(())
}

/// Whether the open `file` is still the file `path` names — `false` once a reclaim has
/// unlinked it, or a rebuild has replaced it with a new one. Works on a directory just as
/// well as a file: `build::claim_scratch` uses it to check the scratch dir it locked is
/// still the one its path names.
pub fn same_file(file: &std::fs::File, path: &Path) -> Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let held = file
        .metadata()
        .with_context(|| format!("stat-ing the held {}", path.display()))?;
    match std::fs::metadata(path) {
        Ok(named) => Ok((held.dev(), held.ino()) == (named.dev(), named.ino())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("stat-ing {}", path.display())),
    }
}

/// Ensure the entry's lock sidecar exists and bump its `.used` marker to now, without taking
/// a reference — for callers that resolve an entry before taking their reference, so both
/// sidecars are always created by this module with one mode. Best-effort.
pub fn stamp(lock: &Path, used: &Path) {
    let _ = open_lock(lock);
    let _ = std::fs::File::create(used);
}

/// [`stamp`] on the sidecars named `lock` and `used` in `dir`, neither followed through a
/// symlink.
pub fn stamp_in(dir: &Arc<Dir>, lock: &str, used: &str) {
    let _ = open_lock_in(&dir.hold(lock.as_ref()));
    let _ = date(&dir.hold(used.as_ref()));
}

/// Reclaim the entry named by `lock`/`used` when nobody holds it and it has been idle at least
/// `idle`, by running `remove` while still holding the exclusive lock — a would-be new user
/// blocks on it, then finds the entry gone and rebuilds it. Returns whether `remove` ran. Pass
/// one `now` for a whole sweep, so every entry in it is judged against the same instant.
/// Best-effort: an entry that cannot be locked or dated is left for the next sweep.
pub fn try_reclaim(
    lock: &Path,
    used: &Path,
    idle: Duration,
    now: SystemTime,
    remove: impl FnOnce(),
) -> bool {
    let Ok(file) = open_lock(lock) else {
        return false;
    };
    reclaim_opened(&LockFile::new(file), lock, used, idle, now, remove)
}

/// [`try_reclaim`] on the sidecars named `lock` and `used` in `dir`.
pub fn try_reclaim_in(
    dir: &Arc<Dir>,
    lock: &str,
    used: &str,
    idle: Duration,
    now: SystemTime,
    remove: impl FnOnce(),
) -> bool {
    let Ok(Some(_held)) = try_exclusive_in(dir, lock) else {
        return false;
    };
    if !is_idle_in(dir, used, idle, now) {
        return false;
    }
    remove();
    true
}

/// [`try_reclaim`] with `lock` already open as `file`.
fn reclaim_opened(
    file: &std::fs::File,
    lock: &Path,
    used: &Path,
    idle: Duration,
    now: SystemTime,
    remove: impl FnOnce(),
) -> bool {
    if !lock_exclusive(file, lock) || !is_idle(used, idle, now) {
        return false;
    }
    remove();
    true
}

/// Whether the entry dated by `used` has been idle at least `idle` at `now`. A missing or
/// unreadable marker is an entry mid-setup, never idle.
pub fn is_idle(used: &Path, idle: Duration, now: SystemTime) -> bool {
    idle_since(
        std::fs::metadata(used).and_then(|m| m.modified()),
        idle,
        now,
    )
}

/// [`is_idle`] by the marker named `used` in `dir`, a symlink there being no marker.
pub fn is_idle_in(dir: &Dir, used: &str, idle: Duration, now: SystemTime) -> bool {
    idle_since(dir.at(used).metadata().map(|st| st.modified()), idle, now)
}

fn idle_since(used: std::io::Result<SystemTime>, idle: Duration, now: SystemTime) -> bool {
    match used {
        // A `.used` timestamp can read microseconds *ahead* of `now`: the filesystem stamps
        // mtime from a coarse clock while `now` is precise, so under load the marker can appear
        // to be in the future. Treat that as "used just now" (zero elapsed) rather than "keep
        // forever", so a zero idle window still reclaims an unreferenced entry.
        Ok(t) => now.duration_since(t).unwrap_or_default() >= idle,
        Err(_) => false,
    }
}

/// Lock the open sidecar `file` exclusively without waiting. Return `false` if a user holds
/// it or `lock` names another file.
fn lock_exclusive(file: &std::fs::File, lock: &Path) -> bool {
    // A live user holds LOCK_SH, so a non-blocking LOCK_EX fails (EWOULDBLOCK): a sweep never
    // waits behind one.
    // SAFETY: the fd is owned by `file`, which outlives the call.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return false;
    }
    // As in `acquire_shared`, a lock on an unlinked file does not exclude users of an entry
    // rebuilt at the same path after reclamation.
    same_file(file, lock).unwrap_or(false)
}

/// A sweep's exclusive lock on an entry, held for as long as this lives: every would-be user
/// waits behind it in [`acquire_shared`], then finds the entry as the sweep left it.
#[derive(Debug)]
pub struct Exclusive {
    _file: LockFile,
}

/// Lock the entry whose sidecar is `lock` exclusively, without waiting. Returns `None` if held,
/// unopenable or replaced. Unlike [`try_reclaim`], keeps new references blocked across steps.
pub fn try_exclusive(lock: &Path) -> Option<Exclusive> {
    let file = LockFile::new(open_lock(lock).ok()?);
    lock_exclusive(&file, lock).then_some(Exclusive { _file: file })
}

/// Lock the entry whose sidecar is named `lock` in `dir` exclusively, without waiting and never
/// through a symlink. `None` if held or replaced; one that cannot be opened or locked is an
/// error. Unlike [`try_reclaim`], keeps new references blocked across steps.
pub fn try_exclusive_in(dir: &Arc<Dir>, lock: &str) -> Result<Option<Exclusive>> {
    let lock = dir.hold(lock.as_ref());
    let file = open_lock_in(&lock)?;
    // SAFETY: the fd is owned by `file`, which outlives the call.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let e = std::io::Error::last_os_error();
        return match e.kind() {
            std::io::ErrorKind::WouldBlock => Ok(None),
            _ => Err(e).with_context(|| format!("locking {lock}")),
        };
    }
    // As in `lock_exclusive`.
    let named = lock
        .binds(&*file)
        .with_context(|| format!("looking at {lock}"))?;
    Ok(named.then_some(Exclusive { _file: file }))
}

/// Lock `lock` exclusively, waiting up to `wait` behind whoever holds it: for a step one
/// process on the host takes at a time. `None` once `wait` is out. Polled rather than blocked
/// on, so the wait has an end. Created 0600 as every sidecar here is.
pub fn lock_exclusive_within(lock: &Path, wait: Duration) -> Result<Option<Exclusive>> {
    let file = LockFile::new(open_lock(lock)?);
    let deadline = std::time::Instant::now() + wait;
    loop {
        // SAFETY: the fd is owned by `file`, which outlives the call.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(Some(Exclusive { _file: file }));
        }
        let e = std::io::Error::last_os_error();
        match e.kind() {
            std::io::ErrorKind::WouldBlock => {}
            std::io::ErrorKind::Interrupted => continue,
            _ => return Err(e).with_context(|| format!("locking {}", lock.display())),
        }
        if std::time::Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn open_lock(lock: &Path) -> Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(lock)
        .with_context(|| format!("opening {}", lock.display()))
}

/// [`open_lock`] of a sidecar in a pinned directory.
fn open_lock_in(lock: &Held) -> Result<LockFile> {
    lock.open_with(Open::new().read().write().create(0o600))
        .map(LockFile::new)
        .with_context(|| format!("opening {lock}"))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;

    use super::*;

    /// `(dir, lock, used)` under a fresh private directory; remove `dir` when done.
    fn sidecars(name: &str) -> (PathBuf, PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("vk-cachelock-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let lock = dir.join(".inuse");
        let used = dir.join(".used");
        (dir, lock, used)
    }

    // Replacing the entry between open and lock leaves us holding its old lock file;
    // users of the new entry lock the replacement.
    #[test]
    fn a_lock_file_replaced_since_opened_reclaims_nothing() {
        let (dir, lock, used) = sidecars("replaced");
        stamp(&lock, &used);
        let file = open_lock(&lock).unwrap();
        std::fs::remove_file(&lock).unwrap();
        stamp(&lock, &used);
        let mut removed = false;
        let reclaimed = reclaim_opened(
            &file,
            &lock,
            &used,
            Duration::ZERO,
            SystemTime::now(),
            || {
                removed = true;
            },
        );
        assert!(!reclaimed && !removed);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_held_entry_is_never_reclaimed() {
        let (dir, lock, used) = sidecars("held");
        let guard = acquire_shared(&lock, &used).unwrap();
        let mut removed = false;
        assert!(!try_reclaim(
            &lock,
            &used,
            Duration::ZERO,
            SystemTime::now(),
            || removed = true
        ));
        assert!(!removed, "a live reference must block the reclaim");
        drop(guard);
        assert!(try_reclaim(
            &lock,
            &used,
            Duration::ZERO,
            SystemTime::now(),
            || removed = true
        ));
        assert!(removed, "a released entry is reclaimable");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_entry_inside_its_idle_window_is_kept() {
        let (dir, lock, used) = sidecars("window");
        drop(acquire_shared(&lock, &used).unwrap());
        assert!(!try_reclaim(
            &lock,
            &used,
            Duration::from_secs(3600),
            SystemTime::now(),
            || panic!("a freshly used entry must be kept")
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_entry_is_dated_from_the_last_reference_going_away() {
        // The marker is rewritten as the guard drops, so an entry held for a long job is not
        // already at the far end of its idle window by the time the job ends.
        let (dir, lock, used) = sidecars("release");
        let guard = acquire_shared(&lock, &used).unwrap();
        // Backdate the stamp by an hour. A coarse filesystem clock can give acquisition
        // and release the same timestamp even after a short sleep.
        let at_acquire = SystemTime::now() - Duration::from_secs(3600);
        std::fs::File::options()
            .write(true)
            .open(&used)
            .unwrap()
            .set_modified(at_acquire)
            .unwrap();
        drop(guard);
        assert!(std::fs::metadata(&used).unwrap().modified().unwrap() > at_acquire);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_reference_is_only_ever_held_on_the_file_the_path_names() {
        // What the retry in `acquire_shared` turns on. A reclaim unlinks the sidecar while
        // holding it exclusively, so a lock taken from behind that reclaim can come back on an
        // inode the path no longer names — worthless, because the next sweep sees the *new*
        // sidecar unheld. Reproducing that interleaving needs the unlink to land while a caller
        // is blocked in `flock`, which no test can force, so the predicate is what is pinned.
        let (dir, lock, used) = sidecars("identity");
        let stale = open_lock(&lock).unwrap();
        assert!(same_file(&stale, &lock).unwrap());
        std::fs::remove_file(&lock).unwrap();
        assert!(
            !same_file(&stale, &lock).unwrap(),
            "an unlinked sidecar names nothing"
        );
        let _ = open_lock(&lock).unwrap();
        assert!(
            !same_file(&stale, &lock).unwrap(),
            "a recreated sidecar is a different file"
        );
        // And a reference taken across all that holds the file that is actually there.
        let guard = acquire_shared(&lock, &used).unwrap();
        let named = std::fs::metadata(&lock).unwrap();
        let held = guard._file.as_ref().unwrap().metadata().unwrap();
        assert_eq!((held.dev(), held.ino()), (named.dev(), named.ino()));
        drop((stale, guard));

        // The entry gone for good surfaces as a not-found, which callers read as "rebuild".
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(is_not_found(&acquire_shared(&lock, &used).unwrap_err()));
    }

    #[test]
    fn an_undated_entry_is_left_alone() {
        // No marker means an entry mid-setup, whose user has not taken its reference yet.
        let (dir, lock, used) = sidecars("undated");
        assert!(!try_reclaim(
            &lock,
            &used,
            Duration::ZERO,
            SystemTime::now(),
            || panic!("an entry with no marker must be left alone")
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_marker_ahead_of_the_sweep_clock_counts_as_just_used() {
        // The filesystem stamps `.used` from a coarse clock, so the marker can read ahead of a
        // precise `now`. That must mean "zero elapsed", not "keep forever": a non-zero idle
        // window keeps the entry, a zero window still reclaims it.
        let (dir, lock, used) = sidecars("skew");
        drop(acquire_shared(&lock, &used).unwrap());
        let earlier = SystemTime::now() - Duration::from_secs(60);
        assert!(!try_reclaim(
            &lock,
            &used,
            Duration::from_secs(1),
            earlier,
            || { panic!("zero elapsed is inside a non-zero idle window") }
        ));
        let mut removed = false;
        assert!(try_reclaim(&lock, &used, Duration::ZERO, earlier, || {
            removed = true
        }));
        assert!(removed, "a zero idle window reclaims despite the skew");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `dir` renamed to `held`, and a directory holding only `mark` put at its path.
    fn displace(dir: &Path, held: &Path) {
        std::fs::rename(dir, held).unwrap();
        std::fs::create_dir(dir).unwrap();
        std::fs::write(dir.join("mark"), b"decoy").unwrap();
    }

    /// The names in `dir`, sorted.
    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// With another directory at its path, on acquisition and on release, the sidecars are
    /// those of the directory held.
    #[test]
    fn a_reference_in_a_pinned_directory_stays_in_it() {
        let (dir, _, _) = sidecars("pinned");
        let (tier, held) = (dir.join("tier"), dir.join("held"));
        std::fs::create_dir(&tier).unwrap();
        // Displaced before the first sidecar is opened: both are made in the directory held.
        let hooks = vk_fs::Hooks::new();
        let (from, to) = (tier.clone(), held.clone());
        hooks.once(vk_fs::dir::hook::PARENT, move || {
            displace(&from, &to);
            Ok(())
        });
        let pin = Arc::new(Dir::open(&tier).unwrap().with_hooks(hooks));
        let guard = acquire_shared_in(&pin, ".inuse", ".used").unwrap();
        assert_eq!(names(&held), [".inuse", ".used"]);
        assert_eq!(names(&tier), ["mark"]);
        assert!(try_exclusive_in(&pin, ".inuse").unwrap().is_none());
        // The directory at the path has a lock of its own, which nobody holds.
        let decoy = Arc::new(Dir::open(&tier).unwrap());
        drop(try_exclusive_in(&decoy, ".inuse").unwrap().unwrap());
        std::fs::remove_file(tier.join(".inuse")).unwrap();
        // The stamp on release is made where the reference was taken.
        std::fs::remove_file(held.join(".used")).unwrap();
        drop(guard);
        assert_eq!(names(&held), [".inuse", ".used"]);
        assert_eq!(names(&tier), ["mark"]);
        assert_eq!(std::fs::read(tier.join("mark")).unwrap(), b"decoy");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A lock file replaced before it is locked is no reference: the one there now is taken.
    /// A sidecar that is a symlink is refused, its target left alone.
    #[test]
    fn a_pinned_sidecar_is_the_file_its_name_binds() {
        let (dir, lock, used) = sidecars("pinned-name");
        let hooks = vk_fs::Hooks::new();
        let pin = Arc::new(Dir::open(&dir).unwrap().with_hooks(hooks.clone()));
        std::fs::write(&lock, b"first").unwrap();
        // The first look after the lock file is opened finds another file at its name.
        let (from, fresh) = (lock.clone(), dir.join("fresh"));
        let mut calls = 0;
        hooks.on(vk_fs::dir::hook::PARENT, move || {
            calls += 1;
            if calls == 2 {
                std::fs::write(&fresh, b"second")?;
                std::fs::rename(&fresh, &from)?;
            }
            Ok(())
        });
        let guard = acquire_shared_in(&pin, ".inuse", ".used").unwrap();
        assert!(same_file(guard._file.as_ref().unwrap(), &lock).unwrap());
        assert_eq!(std::fs::read(&lock).unwrap(), b"second");
        drop(guard);
        hooks.clear(vk_fs::dir::hook::PARENT);

        let outside = dir.join("outside");
        std::fs::write(&outside, b"kept").unwrap();
        let link = |sidecar: &Path| {
            std::fs::remove_file(sidecar).unwrap();
            std::os::unix::fs::symlink(&outside, sidecar).unwrap();
        };
        // The stamp alone, as it is taken and as it is released: dating it empties it.
        link(&used);
        let guard = acquire_shared_in(&pin, ".inuse", ".used").unwrap();
        assert_eq!(std::fs::read(&outside).unwrap(), b"kept");
        drop(guard);
        assert_eq!(std::fs::read(&outside).unwrap(), b"kept");
        link(&lock);
        assert!(acquire_shared_in(&pin, ".inuse", ".used").is_err());
        assert!(try_exclusive_in(&pin, ".inuse").is_err());
        assert_eq!(std::fs::read(&outside).unwrap(), b"kept");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
