//! Host-side git checkout for the GitLab executor's `[executor] host_checkout` mode.
//!
//! `prepare` checks the job's sources out ON THE HOST and shares the tree into the guest, so
//! the git credential (embedded by GitLab in `CI_REPOSITORY_URL`) never enters the guest and
//! the host has the tree to build a git-defined image (see the `ci-boots-git-defined-images`
//! design). virtkit runs `git` itself with fixed arguments — never a configured hook command,
//! which would be an injection surface for the runner user. Only `http(s)` URLs are accepted:
//! an `ext::`/`file::` transport would let a crafted `CI_REPOSITORY_URL` run an arbitrary
//! remote helper (a git-remote-ext RCE). The token-bearing URL is never rendered into an error
//! or log — only its redacted form — so a git failure cannot spill the credential into the
//! runner's job trace.
//!
//! Host checkouts use an executable `git` from `[executor] tools_dir`, falling back to PATH.
//! The CI tools are static, so they run on hosts as well as guests.
//!
//! A checkout is kept and reused by later jobs on the same slot, so it is a cache and is
//! reclaimed like one — on [`vk_host::cachelock`]'s protocol, the same one the materialized image
//! bases use. That matters most where a checkout is worth caching at all: a `checkout_dir` on a
//! tmpfs, where an abandoned tree costs host RAM that the runner's own concurrency is measured
//! against.

use std::ffi::OsString;
use std::io::Write;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail};

/// Hold a checkout across the clone and the job that uses it, so the idle sweep cannot remove
/// the tree while prepare is updating it or a supervisor is sharing it into a guest.
pub fn acquire_use_lock(dest: &Path) -> Result<vk_host::cachelock::Guard> {
    let s = sidecars(dest)?;
    // The lock and markers name a private, token-bearing checkout, so create their directory
    // 0700 from the start rather than chmod'ing it afterwards. An explicit `checkout_dir` may
    // belong to another executor, but `Config::checkout_root` places both our slots and this
    // metadata beneath a private subtree of it.
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&s.dir)
        .with_context(|| format!("creating {}", s.dir.display()))?;
    vk_host::cachelock::acquire_shared(&s.lock, &s.used)
}

/// Create the checkout directory and record the identity of what it created, while the caller
/// holds its use lock. Recorded before anything fills the tree, so a prepare killed part-way
/// through a clone still leaves a remnant the idle sweep can find. [`tree_at`] rechecks the
/// record immediately before removal, so bookkeeping detached from an externally removed tree
/// cannot authorize removing a replacement that has appeared at the same path since.
pub fn claim(dest: &Path) -> Result<()> {
    let s = sidecars(dest)?;
    // A checkout's `.git/config` holds the job's token-bearing remote, so the tree is private
    // from the moment it exists rather than from the chmod after its first clone.
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dest)
        .with_context(|| format!("creating {}", dest.display()))?;
    let sx = statx(dest, IDENTITY)
        .with_context(|| format!("reading checkout identity {}", dest.display()))?;
    if !is_dir(&sx) {
        bail!("host checkout {} is not a directory", dest.display());
    }
    // Staged and renamed into place, so the record is either absent or whole: a kill between
    // a truncate and its write would otherwise leave an empty record no tree can ever match,
    // holding the tree out of the sweep until the same slot and project is claimed again.
    let tmp = s.id.with_extension("tree-id.new");
    let mut marker = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("opening {}", tmp.display()))?;
    writeln!(marker, "{}", tree_id(&sx)).with_context(|| format!("writing {}", tmp.display()))?;
    drop(marker);
    std::fs::rename(&tmp, &s.id).with_context(|| format!("recording {}", s.id.display()))
}

/// How a checkout directory is told apart from a later one at the same path: its device, inode
/// and birth time, all out of the one `statx(2)` that also says it is a directory — an inode from
/// one call paired with a birth time from another would describe no single tree. The inode alone
/// would not do: ext4 hands a directory removed and recreated at the same path the very inode it
/// just freed. The birth time is in turn only as fine as the kernel's timestamp granularity, so
/// two directories created inside one tick share one — a tree that has sat out its idle window is
/// far older than that. Written and compared as one opaque line, never parsed back into fields.
fn tree_id(sx: &Statx) -> String {
    // Record a missing birth time explicitly so it never matches a known one.
    // Without it, told_apart trusts device and inode only on tmpfs.
    let born = match sx.stx_mask & STATX_BTIME {
        0 => "-".to_string(),
        _ => format!("{}.{:09}", sx.stx_btime.tv_sec, sx.stx_btime.tv_nsec),
    };
    format!(
        "{}:{} {} {born}",
        sx.stx_dev_major, sx.stx_dev_minor, sx.stx_ino
    )
}

fn is_dir(sx: &Statx) -> bool {
    u32::from(sx.stx_mode) & libc::S_IFMT == libc::S_IFDIR
}

/// Can [`tree_id`] distinguish this checkout from a replacement? Without a birth time
/// (before Linux 4.11 or on filesystems that omit it), ext4 can reuse the same device
/// and inode. Trust that pair only on tmpfs, which assigns inode numbers from a counter.
fn told_apart(sx: &Statx, dir: BorrowedFd<'_>) -> bool {
    sx.stx_mask & STATX_BTIME != 0 || on_tmpfs(dir)
}

/// Whether what `fd` holds is on a tmpfs; `false` when that cannot be told.
fn on_tmpfs(fd: BorrowedFd<'_>) -> bool {
    // SAFETY: `statfs` is plain old data, for which all-zero bytes are a valid value.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is open for the borrow and `st` is a writable `statfs`.
    if unsafe { libc::fstatfs(fd.as_raw_fd(), &mut st) } != 0 {
        return false;
    }
    #[allow(clippy::unnecessary_cast)] // f_type's width differs between libcs
    let fs = st.f_type as i64;
    #[allow(clippy::unnecessary_cast)]
    let tmpfs = libc::TMPFS_MAGIC as i64;
    fs == tmpfs
}

/// One `statx(2)` on `dest`, never following a final symlink. Used in place of
/// `symlink_metadata` because `Metadata::created()` answers "not available on this platform" on
/// the musl target virtkit ships, which would leave [`tree_id`] nothing but a device and inode to
/// go on — no discrimination at all on a filesystem that reuses them.
fn statx(dest: &Path, mask: u32) -> std::io::Result<Statx> {
    statx_at(dest, libc::AT_SYMLINK_NOFOLLOW, mask)
}

/// Set once `statx(2)` has failed as unsupported: later paths are inspected with `fstatat(2)`
/// without trying it again.
static NO_STATX: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Call `statx(2)` on `path` with `AT_*` flags and the requested `mask`, or `fstatat(2)` where
/// the kernel has no `statx` (before Linux 4.11) or a filter denies it. That reply has no birth
/// time or mount ID, as its `stx_mask` says.
pub fn statx_at(path: &Path, flags: libc::c_int, mask: u32) -> std::io::Result<Statx> {
    use std::os::unix::ffi::OsStrExt;

    let path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    statx_in(libc::AT_FDCWD, &path, flags, mask)
}

/// [`statx_at`] on what `fd` holds.
fn statx_fd(fd: BorrowedFd<'_>, mask: u32) -> std::io::Result<Statx> {
    statx_in(fd.as_raw_fd(), c"", libc::AT_EMPTY_PATH, mask)
}

/// [`statx_at`] on `path` relative to `dirfd`.
fn statx_in(
    dirfd: libc::c_int,
    path: &std::ffi::CStr,
    flags: libc::c_int,
    mask: u32,
) -> std::io::Result<Statx> {
    use std::sync::atomic::Ordering;
    if !NO_STATX.load(Ordering::Relaxed) {
        match statx_raw_in(dirfd, path, flags, mask) {
            // `statx` itself never fails with EPERM: that is a seccomp filter.
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) => {
                NO_STATX.store(true, Ordering::Relaxed);
            }
            done => return done,
        }
    }
    fstatat_in(dirfd, path, flags)
}

/// [`statx_at`] by `fstatat(2)`: the basic fields, no birth time and no mount ID.
#[cfg(test)]
fn fstatat(path: &std::ffi::CStr, flags: libc::c_int) -> std::io::Result<Statx> {
    fstatat_in(libc::AT_FDCWD, path, flags)
}

/// [`fstatat`] on `path` relative to `dirfd`.
fn fstatat_in(
    dirfd: libc::c_int,
    path: &std::ffi::CStr,
    flags: libc::c_int,
) -> std::io::Result<Statx> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `path` is NUL-terminated and alive for the call, `dirfd` is `AT_FDCWD` or open,
    // and the kernel writes one `struct stat` through `st`, which is exactly that size.
    if unsafe { libc::fstatat(dirfd, path.as_ptr(), st.as_mut_ptr(), flags) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a successful `fstatat` filled the whole struct.
    let st = unsafe { st.assume_init() };
    let range = |what| std::io::Error::other(format!("fstatat reported a {what} out of range"));
    let time = |tv_sec: i64, tv_nsec: i64| -> std::io::Result<StatxTimestamp> {
        Ok(StatxTimestamp {
            tv_sec,
            tv_nsec: u32::try_from(tv_nsec).map_err(|_| range("timestamp"))?,
            _reserved: 0,
        })
    };
    Ok(Statx {
        stx_mask: STATX_BASIC_STATS,
        stx_blksize: u32::try_from(st.st_blksize).map_err(|_| range("block size"))?,
        stx_attributes: 0,
        stx_nlink: u32::try_from(st.st_nlink).map_err(|_| range("link count"))?,
        stx_uid: st.st_uid,
        stx_gid: st.st_gid,
        stx_mode: u16::try_from(st.st_mode).map_err(|_| range("mode"))?,
        _spare0: [0],
        stx_ino: st.st_ino,
        stx_size: u64::try_from(st.st_size).map_err(|_| range("size"))?,
        stx_blocks: u64::try_from(st.st_blocks).map_err(|_| range("block count"))?,
        stx_attributes_mask: 0,
        stx_atime: time(st.st_atime, st.st_atime_nsec)?,
        stx_btime: time(0, 0)?,
        stx_ctime: time(st.st_ctime, st.st_ctime_nsec)?,
        stx_mtime: time(st.st_mtime, st.st_mtime_nsec)?,
        stx_rdev_major: libc::major(st.st_rdev),
        stx_rdev_minor: libc::minor(st.st_rdev),
        stx_dev_major: libc::major(st.st_dev),
        stx_dev_minor: libc::minor(st.st_dev),
        stx_mnt_id: 0,
        stx_dio_mem_align: 0,
        stx_dio_offset_align: 0,
        _spare3: [0; 12],
    })
}

/// `STATX_BASIC_STATS`: what `fstatat(2)` fills, everything but the birth time and mount ID.
const STATX_BASIC_STATS: u32 = 0x07ff;

#[cfg(test)]
fn statx_raw(path: &std::ffi::CStr, flags: libc::c_int, mask: u32) -> std::io::Result<Statx> {
    statx_raw_in(libc::AT_FDCWD, path, flags, mask)
}

fn statx_raw_in(
    dirfd: libc::c_int,
    path: &std::ffi::CStr,
    flags: libc::c_int,
    mask: u32,
) -> std::io::Result<Statx> {
    let mut buf = std::mem::MaybeUninit::<Statx>::uninit();
    // SAFETY: the kernel writes one `struct statx` through `buf`, which is exactly that size and
    // outlives the call, and reads `path` (NUL-terminated, alive here) only for its duration;
    // `dirfd` is `AT_FDCWD` or open.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_statx,
            dirfd,
            path.as_ptr(),
            flags,
            mask,
            buf.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so the kernel initialized the struct.
    Ok(unsafe { buf.assume_init() })
}

/// What [`tree_id`] asks `statx(2)` for. The reply reports which of them were really filled.
const IDENTITY: u32 = STATX_TYPE | STATX_INO | STATX_BTIME;
const STATX_TYPE: u32 = 0x0001;
const STATX_INO: u32 = 0x0100;
const STATX_BTIME: u32 = 0x0800;

/// The kernel's `struct statx_timestamp` (`linux/stat.h`).
#[repr(C)]
struct StatxTimestamp {
    tv_sec: i64,
    tv_nsec: u32,
    _reserved: i32,
}

/// The kernel's `struct statx` (`linux/stat.h`), mirrored here because `libc` defines it only for
/// musl builds configured with `RUST_LIBC_UNSTABLE_MUSL_V1_2_3`, which virtkit's is not. Every
/// field is laid out because `statx(2)` fills the whole struct, whatever is read back out of it.
#[repr(C)]
#[allow(
    dead_code,
    reason = "an ABI mirror: the kernel writes every field, this reads a handful"
)]
pub struct Statx {
    pub stx_mask: u32,
    stx_blksize: u32,
    stx_attributes: u64,
    stx_nlink: u32,
    stx_uid: u32,
    stx_gid: u32,
    stx_mode: u16,
    _spare0: [u16; 1],
    stx_ino: u64,
    stx_size: u64,
    stx_blocks: u64,
    stx_attributes_mask: u64,
    stx_atime: StatxTimestamp,
    stx_btime: StatxTimestamp,
    stx_ctime: StatxTimestamp,
    stx_mtime: StatxTimestamp,
    stx_rdev_major: u32,
    stx_rdev_minor: u32,
    pub stx_dev_major: u32,
    pub stx_dev_minor: u32,
    pub stx_mnt_id: u64,
    stx_dio_mem_align: u32,
    stx_dio_offset_align: u32,
    _spare3: [u64; 12],
}

/// What sits at a checkout's path, relative to the bookkeeping that dates it.
enum Tree {
    /// The directory [`claim`] recorded, held open for removal after its idle window.
    Same(OpenTree),
    /// Nothing is there any more: removed from outside virtkit, leaving nothing to reclaim.
    Gone,
    /// A different directory, or one whose identity was never recorded — another executor's
    /// tree, or a replacement made after ours went away — or one whose record cannot tell it
    /// from such a replacement ([`told_apart`]).
    Other,
}

/// Open descriptors for the checkout and its parent. The checkout itself cannot be a symlink.
struct OpenTree {
    parent: OwnedFd,
    dir: OwnedFd,
}

/// Open the parent, then refuse a symlink at `dest` itself. Missing paths yield `Ok(None)`.
fn open_tree(dest: &Path) -> std::io::Result<Option<OpenTree>> {
    let (Some(parent), Some(name)) = (dest.parent(), dest.file_name()) else {
        return Err(std::io::ErrorKind::InvalidInput.into());
    };
    let io = |e: anyhow::Error| {
        let e = io_error(&e);
        (e.kind() != std::io::ErrorKind::NotFound).then_some(e)
    };
    let parent = match vk_fs::open_dir(parent) {
        Ok(parent) => parent,
        Err(e) => return io(e).map_or(Ok(None), Err),
    };
    match vk_fs::open_dir_in(parent.as_fd(), name) {
        Ok(dir) => Ok(Some(OpenTree { parent, dir })),
        Err(e) => io(e).map_or(Ok(None), Err),
    }
}

/// The OS error at the root of `e`, keeping its errno, or `e` as an error of no kind.
fn io_error(e: &anyhow::Error) -> std::io::Error {
    match e.root_cause().downcast_ref::<std::io::Error>() {
        Some(io) => io.raw_os_error().map_or_else(
            || std::io::Error::new(io.kind(), format!("{e:#}")),
            std::io::Error::from_raw_os_error,
        ),
        None => std::io::Error::other(format!("{e:#}")),
    }
}

/// Whether `id` still names the directory now at `dest`. Anything unreadable, unrecorded or
/// mismatched answers [`Tree::Other`]: keeping a tree one sweep too long costs a re-clone, while
/// guessing costs someone else's checkout. Read identity and filesystem from the same
/// descriptor and pass it to the removal walk in [`Tree::Same`].
fn tree_at(dest: &Path, id: &Path) -> Tree {
    let tree = match open_tree(dest) {
        Ok(Some(tree)) => tree,
        Ok(None) => return Tree::Gone,
        // A symlink or a file at the path, or unreadable for any other reason, which is not
        // proof the tree is gone.
        Err(_) => return Tree::Other,
    };
    let Ok(sx) = statx_fd(tree.dir.as_fd(), IDENTITY) else {
        return Tree::Other;
    };
    if !is_dir(&sx) {
        return Tree::Other;
    }
    match std::fs::read_to_string(id) {
        Ok(recorded) if recorded.trim() == tree_id(&sx) && told_apart(&sx, tree.dir.as_fd()) => {
            Tree::Same(tree)
        }
        _ => Tree::Other,
    }
}

/// Reclaim virtkit-created checkouts under `root` that no job is using and that have been idle
/// for at least `idle`. Only a tree whose bookkeeping still names it qualifies; an explicit
/// `checkout_dir` also puts this whole root in a private namespace, outside sibling trees
/// belonging to another GitLab executor.
pub fn gc_idle(root: &Path, idle: Duration) {
    gc_idle_in(root, idle, &|_| true);
}

/// Like [`gc_idle`], but remove a checkout only if `wanted` accepts its open directory.
/// The sweep removes the same directory it checked.
pub fn gc_idle_in(root: &Path, idle: Duration, wanted: &dyn Fn(&vk_fs::Dir) -> bool) {
    sweep(root, idle, Sweep::Evict, wanted);
}

/// What [`collect_idle`] reclaimed: trees and the disk space they held.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Reclaimed {
    pub trees: u64,
    pub bytes: u64,
    /// What a removal left in place: a mount, another filesystem, another user's entry.
    pub left: Vec<String>,
}

/// [`gc_idle`] without naming each tree, measuring what each held instead. With `dry_run`,
/// what it would remove, judged under the same locks and left in place.
pub fn collect_idle(root: &Path, idle: Duration, dry_run: bool) -> Reclaimed {
    sweep(
        root,
        idle,
        if dry_run {
            Sweep::Count
        } else {
            Sweep::Collect
        },
        &|_| true,
    )
}

/// What [`sweep`] does with a tree it may reclaim.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sweep {
    /// Name it and remove it.
    Evict,
    /// Measure it and remove it.
    Collect,
    /// Measure it and leave it.
    Count,
}

fn sweep(
    root: &Path,
    idle: Duration,
    how: Sweep,
    wanted: &dyn Fn(&vk_fs::Dir) -> bool,
) -> Reclaimed {
    let now = SystemTime::now();
    let mut done = Reclaimed::default();
    for (dest, s) in checkouts(root) {
        let mut counted = false;
        vk_host::cachelock::try_reclaim(&s.lock, &s.used, idle, now, || {
            let tree = match tree_at(&dest, &s.id) {
                // Not the tree this bookkeeping dates, so removing it is not ours to do — and
                // nothing ties the markers to the stranger standing in its place, so retiring
                // them on its account would be a guess of the same kind. Both stay.
                Tree::Other => return,
                // Removed in the window between this sweep listing the tree and reaching it —
                // the same race the `NotFound` arm below covers on the far side of the check.
                // Nothing is left to protect, so retire the markers as our own removal would.
                Tree::Gone => {
                    if how != Sweep::Count {
                        retire(&s);
                    }
                    return;
                }
                Tree::Same(tree) => tree,
            };
            let open =
                (tree.dir.try_clone()).and_then(|dir| vk_fs::Dir::from_fd(dir, dest.clone()));
            if !open.is_ok_and(|dir| wanted(&dir)) {
                return;
            }
            // Measured once the lock is let go.
            if how == Sweep::Count {
                counted = true;
                return;
            }
            if how == Sweep::Evict {
                vk_host::quiet::try_println!(
                    "virtkit: evicting idle host checkout {}",
                    dest.display()
                );
            }
            let (removed, held) = match remove_tree_counted(&dest, &tree) {
                Ok(Removal::Done(held)) => (true, held),
                Ok(Removal::Left(what)) => {
                    let what = format!("{}: left in place: {what}", dest.display());
                    if how == Sweep::Evict {
                        vk_host::quiet::try_eprintln!(
                            "virtkit: evicting idle host checkout {what}"
                        );
                    }
                    done.left.push(what);
                    (false, 0)
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (true, 0),
                // Kept, and still a candidate: never removed by a walk that could enter a mount.
                Err(e) => {
                    let what = format!("{}: left in place: {e}", dest.display());
                    if how == Sweep::Evict {
                        vk_host::quiet::try_eprintln!(
                            "virtkit: evicting idle host checkout {what}"
                        );
                    }
                    done.left.push(what);
                    (false, 0)
                }
            };
            // Retire the markers with the tree they date, so a slot's metadata does not
            // accumulate one file per project the runner has ever built — but only once the tree
            // is really gone. A removal that failed part-way (a job left behind a directory it
            // cannot unlink from) has to stay a candidate, or the remnant holds host memory no
            // later sweep can find. The lock stays either way: it is the inode a new user of this
            // destination blocks on.
            if removed {
                retire(&s);
                done.trees += 1;
                done.bytes = done.bytes.saturating_add(held);
            }
        });
        if counted {
            done.trees += 1;
            // A tree that cannot be read counts as nothing.
            let held = crate::usage::removable_bytes(&dest).unwrap_or(0);
            done.bytes = done.bytes.saturating_add(held);
        }
    }
    done
}

/// What [`remove_tree_counted`] did with a tree.
enum Removal {
    /// Removed it whole, freeing this much.
    Done(u64),
    /// Removed what it could and left these, named relative to the tree's parent: mounts,
    /// entries on another filesystem, another user's. The tree stays a candidate.
    Left(String),
}

/// Remove the checkout `tree`, open as `dest`, through its descriptors with
/// [`vk_fs::remove_tree_in`], counting what it frees. That walk enters no mount nor another
/// filesystem, removes no other user's entry, and removes the tree only while `dest` still
/// names it; what it leaves is [`Removal::Left`]. A walk that fails, on a directory a guest
/// made unreadable (`chmod 000`) say, is retried once after [`open_up_dirs`]; a second failure
/// is the error and the tree stays. Nothing is removed by path, which would enter mounts.
fn remove_tree_counted(dest: &Path, tree: &OpenTree) -> std::io::Result<Removal> {
    let Some(name) = dest.file_name() else {
        return Err(std::io::ErrorKind::InvalidInput.into());
    };
    let walk = || vk_fs::remove_tree_in(tree.parent.as_fd(), name, tree.dir.as_fd());
    let done = match walk() {
        Ok(done) => done,
        Err(_) => {
            open_up_dirs(tree.dir.as_fd());
            walk().map_err(|e| io_error(&e))?
        }
    };
    if done.skipped.is_empty() {
        return Ok(Removal::Done(done.bytes));
    }
    Ok(Removal::Left(done.kept(Path::new("")).join(", ")))
}

/// Remove the deleted tree's usage, identity and guest-writable markers, keeping the lock a
/// new user blocks on. Called under the sweep's exclusive lock or a use lock whose guard
/// re-stamps `.used` on release, so the destination cannot be reclaimed meanwhile.
fn retire(s: &Sidecars) {
    let _ = std::fs::remove_file(&s.used);
    let _ = std::fs::remove_file(&s.id);
    let _ = std::fs::remove_file(&s.guest_rw);
}

/// A checkout's bookkeeping, at `<root>/.virtkit/<slot>/<project>.{inuse,used,tree-id,guest-rw}`.
/// Stored outside the checkout so a sweep can lock the destination before its first clone
/// and remove the tree without unlinking the lock inode the next user will use.
struct Sidecars {
    /// The private per-slot directory holding them.
    dir: PathBuf,
    lock: PathBuf,
    used: PathBuf,
    /// Names the filesystem identity of the checkout this bookkeeping dates.
    id: PathBuf,
    /// Present once the tree has been shared read-write with a guest ([`mark_guest_writable`]).
    guest_rw: PathBuf,
}

fn sidecars(dest: &Path) -> Result<Sidecars> {
    let slot_dir = dest
        .parent()
        .with_context(|| format!("checkout {} has no slot directory", dest.display()))?;
    let root = slot_dir
        .parent()
        .with_context(|| format!("checkout {} has no root", dest.display()))?;
    let slot = slot_dir
        .file_name()
        .with_context(|| format!("checkout {} has no slot", dest.display()))?;
    let project = dest
        .file_name()
        .with_context(|| format!("checkout {} has no name", dest.display()))?;
    let dir = root.join(".virtkit").join(slot);
    let sidecar = |ext: &str| {
        let mut name = project.to_os_string();
        name.push(ext);
        dir.join(name)
    };
    Ok(Sidecars {
        lock: sidecar(".inuse"),
        used: sidecar(".used"),
        id: sidecar(".tree-id"),
        guest_rw: sidecar(".guest-rw"),
        dir,
    })
}

/// Every reclaimable checkout under `root`, with its bookkeeping. A checkout is exactly two
/// directories below the root (`<concurrent slot>/<project>`, see `jobctx::JobCtx`), and
/// must carry both a `.used` marker and the identity [`claim`] recorded for it — so a tree
/// virtkit never made is never a candidate.
fn checkouts(root: &Path) -> Vec<(PathBuf, Sidecars)> {
    let mut out = Vec::new();
    for slot in subdirectories(root) {
        for dest in subdirectories(&slot) {
            let Ok(s) = sidecars(&dest) else {
                continue;
            };
            if s.used.is_file() && s.id.is_file() {
                out.push((dest, s));
            }
        }
    }
    out
}

/// The directories directly under `dir`, skipping dotted names — which is what keeps the sweep
/// out of the `.virtkit` metadata tree beside the slots.
fn subdirectories(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|e| {
            !e.file_name().as_encoded_bytes().starts_with(b".")
                && e.file_type().is_ok_and(|t| t.is_dir())
        })
        .map(|e| e.path())
        .collect()
}

/// Mark `dest` before sharing it read-write with a job's guest (`checkout_overlay = false`).
/// The marker stays outside the tree, beyond the guest's reach. The guest can rewrite
/// everything under `dest`, including `.git`, so [`discard_if_untrusted`] prevents later
/// jobs from running host `git` in it.
pub fn mark_guest_writable(dest: &Path) -> Result<()> {
    let s = sidecars(dest)?;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&s.guest_rw)
        .map(drop)
        .with_context(|| format!("writing {}", s.guest_rw.display()))
}

/// Remove `dest` if it was shared read-write with an earlier job's guest, whose `.git` config,
/// hooks and attributes would run on the host the moment `fetch`, `reset` or `clean` read them;
/// or if its origin differs or `.git` is not a real directory, so the next job's guest cannot
/// read another remote's objects and refs. This also covers id-less runs whose slugs fold
/// together. Called before [`claim`]; a fresh clone follows.
pub fn discard_if_untrusted(dest: &Path, url: &str, git: &Git) -> Result<()> {
    let s = sidecars(dest)?;
    // A mark that cannot be checked is taken as present: re-cloning costs a fetch's worth of
    // time, trusting a tree the guest wrote costs the host.
    let marked = !matches!(
        s.guest_rw.symlink_metadata(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    );
    let reason = if marked {
        "it was shared read-write with a guest"
    } else if dest.exists()
        && origin_of(dest, git).as_deref().map(without_userinfo) != Some(without_userinfo(url))
    {
        "it is not a checkout of this project's remote"
    } else {
        return Ok(());
    };
    println!(
        "virtkit: re-cloning host checkout {}: {reason}",
        dest.display()
    );
    let tree = open_tree(dest).with_context(|| format!("opening {}", dest.display()))?;
    match tree.map(|tree| remove_tree_counted(dest, &tree)) {
        None | Some(Ok(Removal::Done(_))) => {}
        Some(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
        Some(Ok(Removal::Left(what))) => {
            bail!("removing {}: left in place: {what}", dest.display())
        }
        Some(Err(e)) => return Err(e).with_context(|| format!("removing {}", dest.display())),
    }
    retire(&s);
    Ok(())
}

/// Add `u+rwx` to the directory open as `root` and every directory below it on its device.
/// Each directory is reached by an `O_NOFOLLOW` descriptor opened relative to its parent's,
/// and changed and listed through that descriptor, so a guest that swaps a directory for a
/// symlink mid-walk sends it nowhere else. Iterative, since the guest chose the depth; a
/// directory is opened only when popped, and its parent's descriptor lives only while children
/// of it wait on the stack.
fn open_up_dirs(root: BorrowedFd<'_>) {
    use std::os::unix::fs::MetadataExt;
    let Ok(root) = root.try_clone_to_owned() else {
        return;
    };
    let Ok(dev) = std::fs::metadata(format!("/proc/self/fd/{}", root.as_raw_fd())).map(|m| m.dev())
    else {
        return;
    };
    let mut stack: Vec<(Rc<OwnedFd>, OsString)> = Vec::new();
    let visit = |dir: OwnedFd, stack: &mut Vec<(Rc<OwnedFd>, OsString)>| {
        // An `O_PATH` descriptor cannot be `fchmod`ed or listed itself; its `/proc` link names
        // the very inode it holds, never a path to re-resolve.
        let at = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
        // Nothing on another filesystem: a mount there is not the tree's to change.
        let Ok(md) = std::fs::metadata(&at) else {
            return;
        };
        if md.dev() != dev {
            return;
        }
        let mode = md.permissions().mode() & 0o7777;
        if mode & 0o700 != 0o700 {
            let _ = std::fs::set_permissions(&at, std::fs::Permissions::from_mode(mode | 0o700));
        }
        let Ok(entries) = std::fs::read_dir(&at) else {
            return;
        };
        let dir = Rc::new(dir);
        stack.extend(
            entries
                .flatten()
                .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                .map(|e| (Rc::clone(&dir), e.file_name())),
        );
    };
    visit(root, &mut stack);
    while let Some((parent, name)) = stack.pop() {
        let child = vk_fs::open_dir_in(parent.as_fd(), &name);
        drop(parent);
        if let Ok(child) = child {
            visit(child, &mut stack);
        }
    }
}

/// The `origin` URL recorded in `dest`'s own `.git/config`, read as a file rather than by
/// running `git` in the tree. `None` when `.git` is not a real directory there — a symlink or
/// a `gitdir:` file could send the host's `git` into another repository.
fn origin_of(dest: &Path, git: &Git) -> Option<String> {
    let git_dir = dest.join(".git");
    if !std::fs::symlink_metadata(&git_dir).is_ok_and(|m| m.is_dir()) {
        return None;
    }
    // From `/`, so git finds no repository of its own around the process's cwd to read.
    let out = git
        .command()
        .current_dir("/")
        .args(["config", "--file"])
        .arg(git_dir.join("config"))
        .args(["--get", "remote.origin.url"])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// `url` without its `user:token@` userinfo: the token rotates per job, the remote does not.
fn without_userinfo(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    format!("{scheme}://{host}{path}")
}

/// Clone-or-fetch `url` into the existing `dest` ([`claim`] creates it) and hard-checkout `sha`.
/// Idempotent: a populated `dest` is fetched and re-pointed at `sha` rather than re-cloned (so a
/// reused per-slot dir amortises the clone). `ref_name` (the branch/tag) is fetched first so a
/// bare commit resolves without server-side `uploadpack.allowAnySHA1InWant`. The tree is
/// cleaned to match a fresh CI checkout. Submodules and LFS are not handled here — add them if
/// a job needs them.
pub fn ensure(url: &str, ref_name: &str, sha: &str, dest: &Path, git: &Git) -> Result<()> {
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        bail!(
            "refusing to clone {}: only http(s) URLs are allowed for host_checkout",
            redact_url(url)
        );
    }
    if sha.is_empty() || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid commit sha {sha:?}");
    }
    // `ref_name` is `--`-guarded below, so it can never be read as an option; validating it
    // against git's own ref-name rules is defence-in-depth against a crafted refspec (a glob
    // or `remote:local` pair) fetching extra refs into the reused per-slot repo.
    if !ref_name.is_empty() && !ref_name_ok(ref_name) {
        bail!("invalid ref name {ref_name:?}");
    }

    if dest.join(".git").is_dir() {
        // Re-point at the current URL (the embedded token rotates per job), then fetch.
        git.run_in(
            dest,
            &["remote", "set-url", "origin", url],
            "remote set-url",
        )?;
    } else {
        // Clone without checkout; the explicit detach below pins the exact commit.
        // `--filter=blob:none` makes this a blobless partial clone: commits and trees
        // transfer but historical file blobs do not — the checkout below lazily fetches
        // only the blobs of the one pinned commit. The filter is recorded on the remote,
        // so the reused-slot `fetch` below stays blobless too.
        let dest_s = dest.to_str().context("checkout dir is not utf-8")?;
        run(
            git.command().args([
                "clone",
                "--quiet",
                "--no-checkout",
                "--filter=blob:none",
                "--",
                url,
                dest_s,
            ]),
            "clone",
        )?;
    }
    // The checkout's `.git/config` records the token-bearing remote URL; keep the tree private
    // to the runner user so a co-tenant on the host cannot read the credential at rest.
    std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("securing {}", dest.display()))?;
    // Fetch the ref tip so `sha` is reachable, then detach onto exactly that commit. `sha` is
    // validated hex above. `--quiet` drops git's transfer summary (the "From <url>" /
    // "forced update" block) from the job trace — virtkit already prints its own
    // `host checkout of <sha>` line.
    if ref_name.is_empty() {
        git.run_in(dest, &["fetch", "--quiet", "--prune", "origin"], "fetch")?;
    } else {
        fetch_ref(dest, ref_name, git)?;
    }
    // Detach onto exactly `sha`. HEAD is moved with `update-ref` rather than
    // `git checkout --detach`: this per-slot repo is always on a detached HEAD, and after a
    // force-pushed branch the prior HEAD commit is unreachable, so `checkout` would spill a
    // noisy "you are leaving N commits behind" orphan warning into the job trace. Moving HEAD
    // by ref skips that detection; `reset --hard` then syncs the index + working tree (lazily
    // fetching the pinned commit's blobs from the blobless promisor remote). `sha` is
    // validated hex above, so it cannot be read as an option even without a `--` guard.
    git.run_in(dest, &["update-ref", "--no-deref", "HEAD", sha], "detach")?;
    git.run_in(dest, &["reset", "--hard", sha], "reset")?;
    git.run_in(dest, &["clean", "-ffdx"], "clean")?;
    settle_index(dest, git)?;
    trust_stat_for_guest(dest, git)?;
    Ok(())
}

/// Make the guest's git trust the index it inherits from the host.
///
/// Git's index records each file's uid, gid, inode and ctime along with mtime and size, and
/// by default any of them differing from what `lstat` returns means "maybe modified": the file
/// is re-read and re-hashed. The checkout is written on the host as the user vk runs as, and
/// the guest sees it through the share's id-map as the job user — so every entry's owner
/// differs and the job's first `git checkout`/`status` re-hashes the entire tree over
/// virtio-fs (on the wab repository 30k files, 650 MiB: 13s and 6s of CPU per job, against a
/// stat pass of a second). `core.checkStat = minimal` compares mtime and size only, both of
/// which the share carries unchanged; racy-git's protection for files written within the
/// index's own second is independent of it and stays. Set in the repository's config, which
/// the guest reads through the share.
fn trust_stat_for_guest(dest: &Path, git: &Git) -> Result<()> {
    git.run_in(
        dest,
        &["config", "core.checkStat", "minimal"],
        "config core.checkStat",
    )
}

/// Leave the checkout with no racily-clean index entries.
///
/// `reset --hard` writes the index right after the files, so every file written in the index's
/// own second has an mtime equal to the index timestamp. Git cannot tell from stat data whether
/// such a file changed after it was indexed (racy-git), so it re-reads and re-hashes those
/// entries at the next refresh. Here that refresh would run in the job guest, over virtio-fs,
/// on every job; a fast checkout (a small tree, or a tmpfs host) can leave the whole tree racy.
/// Waiting out the index's second and refreshing once on the host rewrites the index with a
/// later timestamp, so the guest's first git command is a stat pass. The one-second wait
/// assumes ≤1s mtime granularity (tmpfs/ext4, as `checkout_dir` realistically is); on a coarser
/// filesystem it may not clear the second, harmlessly leaving the refresh a no-op.
fn settle_index(dest: &Path, git: &Git) -> Result<()> {
    let index = dest.join(".git").join("index");
    // A failed stat or backward clock step (Err from duration_since) skips only the wait.
    // The refresh still runs; it remains correct but may take the pre-settle slow path.
    if let Ok(written) = std::fs::metadata(&index).and_then(|m| m.modified())
        && let Ok(age) = SystemTime::now().duration_since(written)
        && age < Duration::from_secs(1)
    {
        std::thread::sleep(Duration::from_secs(1) - age);
    }
    git.run_in(dest, &["update-index", "-q", "--refresh"], "refresh")
}

/// Fetch the job's `ref_name` from `origin` into slot repository `dest`, clearing stale
/// tracking refs first ([`drop_conflicting_tracking_refs`]). With an explicit refspec,
/// `--prune` only removes matching refs, leaving these conflicts.
fn fetch_ref(dest: &Path, ref_name: &str, git: &Git) -> Result<()> {
    drop_conflicting_tracking_refs(dest, ref_name, git)?;
    // `--` guards a ref that begins with '-'.
    git.run_in(
        dest,
        &["fetch", "--quiet", "--prune", "origin", "--", ref_name],
        "fetch",
    )
}

/// Delete tracking refs that conflict with branch `ref_name`: `origin/<p>` for an ancestor
/// path `p`, or anything under `origin/<ref_name>/`. Git cannot hold both `origin/a` and
/// `origin/a/b`, whether loose, packed or reftable. The remote cannot hold both branches
/// either, so a conflicting tracking ref is stale. Tags occupy a separate namespace:
/// fetching one may delete tracking refs that the next fetch of their branches restores.
/// Names with empty path components are invalid for fetch and leave tracking refs untouched.
fn drop_conflicting_tracking_refs(dest: &Path, ref_name: &str, git: &Git) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    if ref_name.split('/').any(str::is_empty) {
        return Ok(());
    }
    // `for-each-ref` matches a pattern and every ref under it, so the name's first component
    // lists every ref that can be in the way; the check below keeps those that are.
    let first = ref_name.split_once('/').map_or(ref_name, |(f, _)| f);
    let out = git
        .command()
        .arg("-C")
        .arg(dest)
        .args(["for-each-ref", "--format=%(refname)"])
        .arg(format!("refs/remotes/origin/{first}"))
        .stderr(std::process::Stdio::inherit())
        .output()
        .context("spawning git for-each-ref")?;
    if !out.status.success() {
        bail!("git for-each-ref failed ({})", out.status);
    }
    let target = format!("refs/remotes/origin/{ref_name}");
    let target = target.as_bytes();
    for r in out.stdout.split(|&b| b == b'\n').filter(|r| !r.is_empty()) {
        let above = target
            .strip_prefix(r)
            .is_some_and(|rest| rest.starts_with(b"/"));
        let below = r
            .strip_prefix(target)
            .is_some_and(|rest| rest.starts_with(b"/"));
        if above || below {
            // `--no-deref`: `origin/HEAD` is a symref, whose own name is what is in the way.
            run(
                git.command()
                    .arg("-C")
                    .arg(dest)
                    .args(["update-ref", "--no-deref", "-d"])
                    .arg(std::ffi::OsStr::from_bytes(r)),
                "update-ref -d",
            )?;
        }
    }
    Ok(())
}

/// A git ref name safe to pass as a fetch argument: git's own rules already forbid these in a
/// branch/tag, so rejecting them cannot turn away a legitimate ref. `/` stays allowed
/// (`feature/x`); a leading `-`/`+` and refspec/glob metacharacters are refused.
fn ref_name_ok(r: &str) -> bool {
    !r.starts_with('-')
        && !r.starts_with('+')
        && r.chars().all(|c| {
            !c.is_control() && !matches!(c, ':' | '?' | '*' | '[' | '\\' | '~' | '^' | ' ')
        })
}

/// Strip `user[:password]@` userinfo from an http(s) URL so the embedded job token never
/// reaches a log or error. A URL without userinfo is returned unchanged.
fn redact_url(url: &str) -> String {
    match url.split_once("://") {
        Some((scheme, rest)) => match rest.split_once('@') {
            Some((_userinfo, host)) => format!("{scheme}://<redacted>@{host}"),
            // No `@` means no `user:token@` userinfo, so there is no credential to hide.
            None => url.to_string(),
        },
        None => "<redacted>".to_string(),
    }
}

/// Host CA bundle paths, shared with vk-agent's guest lookup. The static CI tools' git
/// defaults to a build-environment CA path that may be absent on the host.
const CA_CANDIDATES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt", // debian/ubuntu/alpine
    "/etc/pki/tls/certs/ca-bundle.crt",   // rhel/fedora
    "/etc/ssl/ca-bundle.pem",             // suse
    "/etc/ssl/cert.pem",                  // alpine/busybox default
];

/// Host checkout's executable `git` from `[executor] tools_dir`, falling back to PATH.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Git {
    /// The tools directory holding the `git` to run; `None` for PATH's.
    tools: Option<PathBuf>,
}

impl Git {
    /// `tools_dir`'s git when it holds an executable one, else PATH's.
    pub fn host(tools_dir: Option<&Path>) -> Git {
        let tools = tools_dir
            .filter(|dir| {
                std::fs::metadata(dir.join("git"))
                    .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            })
            .map(Path::to_path_buf);
        Git { tools }
    }

    /// The `git` program, as the job log names it.
    pub fn shown(&self) -> String {
        self.tools.as_ref().map_or_else(
            || "git from PATH".to_string(),
            |dir| dir.join("git").display().to_string(),
        )
    }

    /// Use the C locale for consistent job-log messages. As in guests, the tools' git finds
    /// `git-remote-https` and `git-lfs` on PATH, so put their directory first. Use the first
    /// available host CA bundle unless `GIT_SSL_CAINFO` is set.
    fn command(&self) -> Command {
        let mut cmd = match &self.tools {
            None => Command::new("git"),
            Some(dir) => {
                let mut cmd = Command::new(dir.join("git"));
                let mut path = OsString::from(dir.as_os_str());
                if let Some(rest) = std::env::var_os("PATH").filter(|p| !p.is_empty()) {
                    path.push(":");
                    path.push(rest);
                }
                cmd.env("PATH", path);
                if std::env::var_os("GIT_SSL_CAINFO").is_none()
                    && let Some(ca) = CA_CANDIDATES.iter().find(|p| Path::new(p).exists())
                {
                    cmd.env("GIT_SSL_CAINFO", ca);
                }
                cmd
            }
        };
        cmd.env("LC_ALL", "C").env_remove("LANGUAGE");
        cmd
    }

    /// Run `git -C <dir> <args…>`, erroring on a non-zero exit. `what` is a fixed, secret-free
    /// label for diagnostics — the command (which may carry the token-bearing URL) is never
    /// rendered.
    fn run_in(&self, dir: &Path, args: &[&str], what: &str) -> Result<()> {
        let mut cmd = self.command();
        cmd.arg("-C").arg(dir).args(args);
        run(&mut cmd, what)
    }
}

fn run(cmd: &mut Command, what: &str) -> Result<()> {
    let status = cmd
        .status()
        .with_context(|| format!("spawning git {what}"))?;
    if !status.success() {
        bail!("git {what} failed ({status})");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PATH's git, as the tests run it.
    fn git_command() -> Command {
        Git::default().command()
    }

    fn git(dir: &Path, args: &[&str], what: &str) -> Result<()> {
        Git::default().run_in(dir, args, what)
    }

    /// The tools directory's git is run, with its helpers first on PATH, only when it holds an
    /// executable one; otherwise PATH's.
    #[test]
    fn host_git_is_the_tools_dirs_when_it_has_one() {
        use std::ffi::OsStr;
        let tools = root("tools");
        std::fs::create_dir_all(&tools).unwrap();
        assert_eq!(Git::host(None), Git::default());
        assert_eq!(Git::host(Some(&tools)), Git::default(), "no git there");
        let git = tools.join("git");
        std::fs::write(&git, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&git, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(Git::host(Some(&tools)), Git::default(), "not executable");
        std::fs::set_permissions(&git, std::fs::Permissions::from_mode(0o755)).unwrap();
        let host = Git::host(Some(&tools));
        assert_eq!(host.shown(), git.display().to_string());
        let cmd = host.command();
        assert_eq!(cmd.get_program(), git.as_os_str());
        let path = cmd
            .get_envs()
            .find(|(k, _)| *k == OsStr::new("PATH"))
            .and_then(|(_, v)| v)
            .unwrap();
        assert!(
            path.as_encoded_bytes()
                .starts_with(tools.as_os_str().as_encoded_bytes()),
            "{path:?}"
        );
        assert_eq!(Git::default().command().get_program(), "git");
        assert_eq!(Git::default().shown(), "git from PATH");
        std::fs::remove_dir_all(&tools).unwrap();
    }

    #[test]
    fn host_git_speaks_the_c_locale() {
        use std::ffi::OsStr;
        let cmd = git_command();
        let env: Vec<_> = cmd.get_envs().collect();
        assert!(env.contains(&(OsStr::new("LC_ALL"), Some(OsStr::new("C")))));
        assert!(env.contains(&(OsStr::new("LANGUAGE"), None)));
    }

    #[test]
    fn without_userinfo_keeps_the_remote_and_drops_the_token() {
        assert_eq!(
            without_userinfo("https://gitlab-ci-token:t0k@gitlab.example.com/g/p.git"),
            "https://gitlab.example.com/g/p.git"
        );
        assert_eq!(
            without_userinfo("https://gitlab.example.com/g/p.git"),
            "https://gitlab.example.com/g/p.git"
        );
        // An `@` in the path is not userinfo.
        assert_eq!(
            without_userinfo("https://h.example/g/p@v1.git"),
            "https://h.example/g/p@v1.git"
        );
    }

    /// A tree shared read-write with a guest, or one of another remote, is removed before
    /// reuse: the host's `git` must never run in a repository a guest could configure.
    #[test]
    fn an_untrusted_checkout_is_discarded_before_reuse() {
        let root = root("untrusted");
        let dest = root.join("0").join("42-project");
        let _guard = acquire_use_lock(&dest).unwrap();
        let url = "https://gitlab-ci-token:a@gitlab.example.com/g/project.git";
        let init = |origin: &str| {
            let _ = std::fs::remove_dir_all(&dest);
            claim(&dest).unwrap();
            run(git_command().args(["init", "--quiet"]).arg(&dest), "init").unwrap();
            git(&dest, &["remote", "add", "origin", origin], "remote add").unwrap();
        };

        // Its own remote, under another job's token: kept.
        init("https://gitlab-ci-token:b@gitlab.example.com/g/project.git");
        discard_if_untrusted(&dest, url, &Git::default()).unwrap();
        assert!(dest.join(".git").is_dir());

        // Another project's remote: removed.
        init("https://gitlab-ci-token:b@gitlab.example.com/g/other.git");
        discard_if_untrusted(&dest, url, &Git::default()).unwrap();
        assert!(!dest.exists());

        // Shared read-write with a guest, whatever its remote now says: removed, once.
        init(url);
        mark_guest_writable(&dest).unwrap();
        discard_if_untrusted(&dest, url, &Git::default()).unwrap();
        assert!(!dest.exists());
        init(url);
        discard_if_untrusted(&dest, url, &Git::default()).unwrap();
        assert!(dest.exists(), "the mark goes with the tree it dated");

        // A `.git` that is not a real directory names no remote of ours: removed.
        std::fs::remove_dir_all(dest.join(".git")).unwrap();
        std::os::unix::fs::symlink("/", dest.join(".git")).unwrap();
        discard_if_untrusted(&dest, url, &Git::default()).unwrap();
        assert!(!dest.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_tree_a_guest_locked_itself_out_of_is_still_discarded() {
        // With `checkout_overlay = false` the guest can leave a directory its owner cannot list
        // or unlink from; failing the removal would fail every later job on the slot.
        let root = root("locked-out");
        let dest = root.join("0").join("project");
        let _guard = acquire_use_lock(&dest).unwrap();
        let sealed = dest.join("a").join("sealed");
        std::fs::create_dir_all(sealed.join("inner")).unwrap();
        std::fs::write(sealed.join("inner").join("f"), b"x").unwrap();
        std::fs::set_permissions(sealed.join("inner"), std::fs::Permissions::from_mode(0o000))
            .unwrap();
        std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(0o000)).unwrap();
        mark_guest_writable(&dest).unwrap();

        discard_if_untrusted(&dest, "https://h/p.git", &Git::default()).unwrap();
        assert!(!dest.exists());
        assert!(!sidecars(&dest).unwrap().guest_rw.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A tree the descriptor walk cannot remove, here one nested past its depth limit, is
    /// kept and reported rather than removed by path, which would enter any mount inside it.
    #[test]
    fn a_tree_the_walk_cannot_remove_is_kept_and_reported() {
        let root = root("too-deep");
        let dest = root.join("0").join("project");
        let mut deep = dest.clone();
        for _ in 0..520 {
            deep.push("d");
        }
        std::fs::create_dir_all(&deep).unwrap();
        drop(acquire_use_lock(&dest).unwrap());
        claim(&dest).unwrap();
        if !sweepable(&dest) {
            let _ = std::fs::remove_dir_all(&root);
            return;
        }
        let done = collect_idle(&root, Duration::ZERO, false);
        assert_eq!(done.trees, 0);
        assert!(deep.exists(), "removed by path");
        assert!(
            done.left
                .iter()
                .any(|l| l.starts_with(&*dest.to_string_lossy())),
            "{:?}",
            done.left
        );
        assert_eq!(checkouts(&root).len(), 1, "still a candidate");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn redact_url_strips_the_embedded_token() {
        assert_eq!(
            redact_url("https://gitlab-ci-token:secrettoken@gitlab.example.com/g/p.git"),
            "https://<redacted>@gitlab.example.com/g/p.git"
        );
        // No userinfo: nothing to hide, returned unchanged.
        assert_eq!(
            redact_url("https://gitlab.example.com/g/p.git"),
            "https://gitlab.example.com/g/p.git"
        );
        // A non-URL never echoes back verbatim.
        assert_eq!(redact_url("gitlab-ci-token:secret"), "<redacted>");
    }

    #[test]
    fn ref_name_rejects_injection_but_keeps_real_branches() {
        for ok in [
            "main",
            "feature/foo",
            "release-1.2.3",
            "v1.0",
            "user/fix.bug",
        ] {
            assert!(ref_name_ok(ok), "{ok:?} is a legitimate ref");
        }
        for bad in [
            "-upload-pack=x",
            "+refs/heads/*",
            "evil:refs/heads/x",
            "a b",
            "glob*",
            "q?",
            "ca^ret",
            "ti~lde",
            "back\\slash",
        ] {
            assert!(!ref_name_ok(bad), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn ensure_refuses_non_http_and_bad_sha_before_touching_git() {
        let dest = Path::new("/nonexistent/vk-checkout-test");
        // A non-http(s) transport (git-remote-ext RCE vector) is refused, and the error is
        // redacted — never echoing the raw ref back verbatim.
        let err = ensure("ext::sh -c whoami", "main", "abcdef", dest, &Git::default()).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("only http(s)"), "got: {msg}");
        assert!(!msg.contains("ext::sh"), "raw ext URL leaked: {msg}");
        // A non-hex sha is refused before any git runs.
        assert!(
            ensure(
                "https://h/p.git",
                "main",
                "deadbeefZZ",
                dest,
                &Git::default()
            )
            .is_err()
        );
        // An option-injection ref is refused before any git runs.
        assert!(ensure("https://h/p.git", "-x", "deadbeef", dest, &Git::default()).is_err());
    }

    /// Fetch past stale tracking refs in a reused slot: ancestor and descendant conflicts,
    /// including deeper paths and multiple refs. Preserve names that only share a prefix.
    #[test]
    fn a_fetch_gets_past_a_deleted_branchs_tracking_ref() {
        let root = root("df-conflict");
        let remote = root.join("remote");
        let dest = root.join("dest");
        let git_in = |dir: &Path, args: &[&str]| git(dir, args, "test").unwrap();
        run(
            git_command()
                .args(["init", "--quiet", "-b", "main"])
                .arg(&remote),
            "init",
        )
        .unwrap();
        git_in(
            &remote,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "commit",
                "--quiet",
                "--allow-empty",
                "-m",
                "c",
            ],
        );
        git_in(&remote, &["branch", "a"]);
        // A clone packs its refs, so `origin/a` starts in packed-refs, not as a file.
        run(
            git_command()
                .args(["clone", "--quiet"])
                .arg(&remote)
                .arg(&dest),
            "clone",
        )
        .unwrap();
        let has = |name: &str| {
            git_command()
                .arg("-C")
                .arg(&dest)
                .args(["rev-parse", "--verify", "--quiet"])
                .arg(format!("refs/remotes/origin/{name}"))
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap()
                .success()
        };
        let swap = |gone: &[&str], new: &str| {
            for b in gone {
                git_in(&remote, &["branch", "-q", "-D", b]);
            }
            git_in(&remote, &["branch", new]);
            fetch_ref(&dest, new, &Git::default()).unwrap();
            assert!(has(new), "{new}");
            for b in gone {
                assert!(!has(b), "{b}");
            }
        };

        // `a` goes, `a/b` comes: `origin/a` is in the way of `origin/a/b`; and back.
        swap(&["a"], "a/b");
        swap(&["a/b"], "a");
        // Deeper: `origin/a` is in the way of `origin/a/b/c`.
        swap(&["a"], "a/b/c");
        // Several below at once.
        git_in(&remote, &["branch", "a/d"]);
        fetch_ref(&dest, "a/d", &Git::default()).unwrap();
        swap(&["a/b/c", "a/d"], "a");

        // A name merely sharing a prefix is not in the way.
        git_in(&remote, &["branch", "ab"]);
        fetch_ref(&dest, "ab", &Git::default()).unwrap();
        fetch_ref(&dest, "a", &Git::default()).unwrap();
        assert!(has("ab") && has("a"));

        // A tag named under a branch costs that branch's tracking ref, until it is fetched again.
        git_in(&remote, &["tag", "a/t"]);
        fetch_ref(&dest, "a/t", &Git::default()).unwrap();
        assert!(!has("a"));
        fetch_ref(&dest, "a", &Git::default()).unwrap();
        assert!(has("a"));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A checkout root with two slot/project trees in it, one of them ours to reclaim.
    fn root(name: &str) -> PathBuf {
        let root = vk_testtmp::root().join(format!("checkout-{name}"));
        let _ = std::fs::remove_dir_all(&root);
        root
    }

    /// Whether a sweep may take the claimed tree at `dest`: one whose record tells it apart
    /// from a replacement ([`told_apart`]), which without a birth time only a tmpfs's does.
    fn sweepable(dest: &Path) -> bool {
        let dir = vk_fs::open_dir_nofollow(dest).unwrap();
        told_apart(&statx_fd(dir.as_fd(), IDENTITY).unwrap(), dir.as_fd())
    }

    /// Sweep with a zero window, which must take `dest` where it is [`sweepable`] and keep it
    /// elsewhere (before Linux 4.11, off a tmpfs): whether it took it.
    fn evicted(root: &Path, dest: &Path) -> bool {
        let sweepable = sweepable(dest);
        gc_idle(root, Duration::ZERO);
        assert_eq!(
            !dest.exists(),
            sweepable,
            "checkout {} reclaimed: {}",
            dest.display(),
            !dest.exists()
        );
        sweepable
    }

    #[test]
    fn gc_reclaims_only_idle_checkouts_that_are_ours() {
        let base = root("gc");
        let root = base.join("vk");
        let ours = root.join("0").join("live-project");
        // Our own shape, inside the swept root, but with no bookkeeping at all: a directory
        // virtkit never made is not a candidate even where it is allowed to look.
        let unmarked = root.join("1").join("docker-project");
        // And a tree another GitLab executor put beside our private namespace in `/builds`,
        // which the sweep never even walks.
        let sibling = base.join("2").join("docker-project");
        std::fs::create_dir_all(unmarked.join(".git")).unwrap();
        std::fs::create_dir_all(sibling.join(".git")).unwrap();

        // A held reference protects the tree even against a zero idle window.
        let guard = acquire_use_lock(&ours).unwrap();
        claim(&ours).unwrap();
        gc_idle(&root, Duration::ZERO);
        assert!(ours.exists(), "a checkout in use must not be reclaimed");

        // Releasing dates the tree. A window it is inside keeps it; a zero window reclaims it.
        drop(guard);
        gc_idle(&root, Duration::from_secs(3600));
        assert!(ours.exists(), "a just-released checkout stays cached");
        evicted(&root, &ours);
        assert!(
            unmarked.exists(),
            "a tree virtkit never made is not a candidate"
        );
        assert!(
            sibling.exists(),
            "a shared checkout root may hold another executor's trees"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The sweep must continue when the disk that holds the log is full.
    #[test]
    fn gc_goes_on_when_its_output_is_refused() {
        if vk_testchild::rerun_alone("checkout::tests::gc_goes_on_when_its_output_is_refused") {
            return;
        }
        let root = root("output-refused");
        let trees = ["0", "1"].map(|slot| root.join(slot).join("project"));
        for tree in &trees {
            drop(acquire_use_lock(tree).unwrap());
            claim(tree).unwrap();
        }
        let sweepable = trees.each_ref().map(|tree| sweepable(tree));
        vk_testchild::with_full_output(|| gc_idle(&root, Duration::ZERO));
        assert_eq!(trees.each_ref().map(|tree| !tree.exists()), sweepable);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A sweep limited to some checkouts leaves the others alone.
    #[test]
    fn gc_reclaims_only_the_checkouts_asked_for() {
        let root = root("gc-wanted");
        let [asked, other] = ["0", "1"].map(|slot| root.join(slot).join("project"));
        for tree in [&asked, &other] {
            drop(acquire_use_lock(tree).unwrap());
            claim(tree).unwrap();
        }
        let sweepable = sweepable(&asked);
        gc_idle_in(&root, Duration::ZERO, &|dir| dir.shown() == asked);
        assert_eq!(!asked.exists(), sweepable);
        assert!(other.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_dry_run_counts_an_idle_checkout_and_leaves_it() {
        let root = root("dry");
        let dest = root.join("0").join("project");
        std::fs::create_dir_all(dest.join(".git")).unwrap();
        std::fs::write(dest.join("file"), vec![7u8; 16 * 1024]).unwrap();
        drop(acquire_use_lock(&dest).unwrap());
        claim(&dest).unwrap();

        let dry = collect_idle(&root, Duration::ZERO, true);
        if !sweepable(&dest) {
            // Kept, and so not counted either.
            assert_eq!(dry.trees, 0);
            assert!(dest.join("file").is_file());
            let _ = std::fs::remove_dir_all(&root);
            return;
        }
        assert_eq!(dry.trees, 1);
        assert!(dry.bytes >= 16 * 1024, "{}", dry.bytes);
        assert!(dest.join("file").is_file(), "a dry run removes nothing");
        let real = collect_idle(&root, Duration::ZERO, false);
        assert!(!dest.exists());
        assert_eq!(real.trees, 1);
        assert!(
            real.bytes.abs_diff(dry.bytes) <= 8192,
            "{} {}",
            real.bytes,
            dry.bytes
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_lock_creates_the_private_root_0700() {
        // In production the lock is taken before the clone creates any tree, so a root that
        // does not exist yet — the private `vk` subtree of an explicit `checkout_dir` — is
        // born 0700 from the metadata dir's recursive creation, never chmod'd after the fact.
        let root = root("mode");
        let guard = acquire_use_lock(&root.join("0").join("project")).unwrap();
        assert_eq!(
            std::fs::metadata(&root).unwrap().permissions().mode() & 0o777,
            0o700
        );
        drop(guard);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_tree_is_swept_only_once_its_identity_is_recorded() {
        // What a prepare killed between taking its reference and claiming the destination leaves
        // behind, and what every checkout made before this bookkeeping existed looks like: held
        // out of the sweep rather than guessed to be ours.
        let root = root("unclaimed");
        let dest = root.join("0").join("project");
        std::fs::create_dir_all(dest.join(".git")).unwrap();
        drop(acquire_use_lock(&dest).unwrap());

        assert!(checkouts(&root).is_empty());
        gc_idle(&root, Duration::ZERO);
        assert!(dest.exists(), "a `.used` marker alone is not proof of ours");

        // And how such a tree rejoins the sweep, which is the upgrade path for the unmoved
        // default root: the next job on that slot and project claims the tree it finds.
        let guard = acquire_use_lock(&dest).unwrap();
        claim(&dest).unwrap();
        drop(guard);
        assert_eq!(
            checkouts(&root).len(),
            1,
            "claiming it makes it a candidate"
        );
        evicted(&root, &dest);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_sidecars_outlive_the_tree_they_name() {
        // The lock has to be an inode a new user can still block on while the tree it names is
        // being removed, so it lives beside the root's slots rather than inside the checkout.
        let root = root("sidecars");
        let dest = root.join("0").join("project");
        let guard = acquire_use_lock(&dest).unwrap();
        claim(&dest).unwrap();
        let Sidecars {
            dir,
            lock,
            used,
            id,
            guest_rw,
        } = sidecars(&dest).unwrap();
        assert_eq!(dir, root.join(".virtkit").join("0"));
        assert_eq!(lock.parent(), Some(dir.as_path()));
        assert_eq!(used.parent(), Some(dir.as_path()));
        assert_eq!(id.parent(), Some(dir.as_path()));
        assert!(!lock.starts_with(&dest));
        // The tree is private from creation: its `.git/config` will carry the job's token.
        assert_eq!(
            std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o700
        );
        // And that metadata tree is private, since its names describe token-bearing checkouts.
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        mark_guest_writable(&dest).unwrap();
        drop(guard);

        if !evicted(&root, &dest) {
            let _ = std::fs::remove_dir_all(&root);
            return;
        }
        assert!(lock.exists(), "the synchronization inode stays stable");
        // The markers go with the tree, so a slot's metadata does not grow a file per project
        // forever — and the reclaimed tree is not a candidate again either way.
        assert!(!used.exists());
        assert!(!id.exists());
        assert!(
            !guest_rw.exists(),
            "the guest-writable mark goes with its tree"
        );
        assert!(checkouts(&root).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_replacement_tree_is_never_reclaimed() {
        // The bookkeeping outlives the tree it names, so a directory that reappears at the same
        // path after an external removal would inherit an idle window measured for another tree.
        // Both ways a replacement can arrive have to be recognized as a stranger.
        let root = root("replacement");
        let moved_in = root.join("0").join("moved-in");
        let recreated = root.join("0").join("recreated");
        for dest in [&moved_in, &recreated] {
            let guard = acquire_use_lock(dest).unwrap();
            claim(dest).unwrap();
            drop(guard);
        }

        // Built elsewhere while ours still held its inode, then moved into place: a different
        // inode on any filesystem.
        let elsewhere = root.join("0").join("elsewhere");
        std::fs::create_dir_all(elsewhere.join(".git")).unwrap();
        std::fs::remove_dir_all(&moved_in).unwrap();
        std::fs::rename(&elsewhere, &moved_in).unwrap();

        // Removed and recreated in place, which is the same inode straight back on ext4 — told
        // apart by the birth time recorded beside it.
        std::fs::remove_dir_all(&recreated).unwrap();
        std::fs::create_dir_all(recreated.join(".git")).unwrap();

        gc_idle(&root, Duration::ZERO);
        assert!(moved_in.exists(), "a tree moved into our path is not ours");
        assert!(recreated.exists(), "a tree remade at our path is not ours");
        // The bookkeeping stays put too: nothing ties it to the stranger either way.
        for dest in [&moved_in, &recreated] {
            let s = sidecars(dest).unwrap();
            assert!(s.used.is_file() && s.id.is_file());
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_statx_mirror_matches_the_kernel_abi() {
        // `statx(2)` fills a fixed 256-byte struct. A mirror that drifted from it would have the
        // kernel write past the buffer, or the birth time read out of the wrong offset.
        assert_eq!(std::mem::size_of::<StatxTimestamp>(), 16);
        assert_eq!(std::mem::size_of::<Statx>(), 256);
        // Matching sizes do not put the two fields that are read back where the kernel writes
        // them: a mirror that widened one member and shortened the reserved tail would still be
        // 256 bytes and silently read the wrong offset.
        assert_eq!(std::mem::offset_of!(Statx, stx_mask), 0x00);
        assert_eq!(std::mem::offset_of!(Statx, stx_ino), 0x20);
        assert_eq!(std::mem::offset_of!(Statx, stx_btime), 0x50);
        assert_eq!(std::mem::offset_of!(Statx, stx_dev_major), 0x88);

        // And the call has to actually answer: a wrong syscall number or mask silently degrades
        // every identity record to a device and inode, which ext4 hands straight to a
        // replacement. Both tmpfs and ext4 — anything a `checkout_dir` realistically is —
        // record a birth time.
        // Where there is no `statx` there is nothing to check, and before Linux 4.11 ext4
        // reports no birth time either.
        let root = root("statx");
        std::fs::create_dir_all(&root).unwrap();
        if let Some(sx) = statx_if_any(&root, libc::AT_SYMLINK_NOFOLLOW, IDENTITY) {
            assert!(is_dir(&sx));
            assert_eq!(
                sx.stx_mask & (STATX_TYPE | STATX_INO),
                STATX_TYPE | STATX_INO
            );
            assert!(
                sx.stx_mask & STATX_BTIME != 0 || !on_ext4(&root),
                "statx reported no birth time for {}",
                root.display()
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn fstatat_reads_what_statx_reads() {
        let root = root("fstatat");
        std::fs::create_dir_all(&root).unwrap();
        let file = root.join("file");
        std::fs::write(&file, b"twelve bytes").unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        for (path, flags) in [
            (&root, 0),
            (&file, 0),
            (&link, libc::AT_SYMLINK_NOFOLLOW),
            (&link, 0),
        ] {
            let st = fstatat(&cstr(path), flags).unwrap();
            assert_eq!(st.stx_mask, STATX_BASIC_STATS, "{}", path.display());
            // Nothing to compare against without statx.
            let Some(sx) = statx_if_any(path, flags, STATX_BASIC_STATS) else {
                continue;
            };
            let fields = |s: &Statx| {
                (
                    s.stx_mode,
                    s.stx_ino,
                    s.stx_nlink,
                    s.stx_uid,
                    s.stx_size,
                    s.stx_blocks,
                    s.stx_dev_major,
                    s.stx_dev_minor,
                    s.stx_mtime.tv_sec,
                    s.stx_mtime.tv_nsec,
                )
            };
            assert_eq!(fields(&sx), fields(&st), "{} {flags}", path.display());
        }
        // No birth time, so a tree recorded by it is told by device and inode alone, which
        // is trusted only on a tmpfs.
        let st = fstatat(&cstr(&root), 0).unwrap();
        assert!(tree_id(&st).ends_with(" -"));
        let dir = vk_fs::open_dir(&root).unwrap();
        assert_eq!(told_apart(&st, dir.as_fd()), on_tmpfs(dir.as_fd()));
        let proc = vk_fs::open_dir(Path::new("/proc")).unwrap();
        assert!(!told_apart(
            &fstatat(&cstr(Path::new("/proc")), 0).unwrap(),
            proc.as_fd()
        ));
        // The sweep reads the same identity through the open descriptor.
        let by_fd = statx_fd(dir.as_fd(), IDENTITY).unwrap();
        let by_path = statx(&root, IDENTITY).unwrap();
        assert_eq!(tree_id(&by_fd), tree_id(&by_path));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_tree_recorded_without_a_birth_time_is_swept_only_on_a_tmpfs() {
        let root = root("no-btime");
        let dest = root.join("0").join("project");
        let guard = acquire_use_lock(&dest).unwrap();
        claim(&dest).unwrap();
        drop(guard);
        let s = sidecars(&dest).unwrap();
        // The record `claim` would have written without `statx`.
        let st = fstatat(&cstr(&dest), libc::AT_SYMLINK_NOFOLLOW).unwrap();
        std::fs::write(&s.id, format!("{}\n", tree_id(&st))).unwrap();
        let tmpfs = on_tmpfs(vk_fs::open_dir(&dest).unwrap().as_fd());
        let same = matches!(tree_at(&dest, &s.id), Tree::Same(_));
        if statx_if_any(&dest, libc::AT_SYMLINK_NOFOLLOW, IDENTITY)
            .is_some_and(|sx| sx.stx_mask & STATX_BTIME != 0)
        {
            // The tree now reports a birth time its record lacks: not the one recorded.
            assert!(!same);
        } else {
            assert_eq!(same, tmpfs);
        }
        gc_idle(&root, Duration::ZERO);
        assert_eq!(dest.exists(), !same, "swept only when told apart");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// `statx(2)` on `path` with `flags`, or `None` where the kernel has none or a filter
    /// denies it.
    fn statx_if_any(path: &Path, flags: libc::c_int, mask: u32) -> Option<Statx> {
        match statx_raw(&cstr(path), flags, mask) {
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) => None,
            sx => Some(sx.unwrap()),
        }
    }

    fn on_ext4(path: &Path) -> bool {
        // SAFETY: `statfs` is plain old data, for which all-zero bytes are a valid value.
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: the path is NUL-terminated and `st` is a writable `statfs`.
        assert_eq!(unsafe { libc::statfs(cstr(path).as_ptr(), &mut st) }, 0);
        #[allow(clippy::unnecessary_cast)] // f_type's width differs between libcs
        let fs = st.f_type as i64;
        #[allow(clippy::unnecessary_cast)]
        let ext4 = libc::EXT4_SUPER_MAGIC as i64;
        fs == ext4
    }

    fn cstr(path: &Path) -> std::ffi::CString {
        use std::os::unix::ffi::OsStrExt;
        std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap()
    }

    #[test]
    fn a_recorded_identity_names_one_tree_and_no_other() {
        // The three answers the sweep acts on, tested here rather than through `gc_idle`: it
        // finds its candidates by walking directories, so a tree that is already gone is one
        // only this classifier ever sees.
        let root = root("identity");
        let dest = root.join("0").join("project");
        let guard = acquire_use_lock(&dest).unwrap();
        claim(&dest).unwrap();
        drop(guard);
        let s = sidecars(&dest).unwrap();
        // Without a birth time, only a tmpfs's record is trusted to name its tree.
        assert_eq!(
            matches!(tree_at(&dest, &s.id), Tree::Same(_)),
            sweepable(&dest)
        );

        // A link in the tree's place is not the tree, wherever it leads.
        let real = root.join("0").join("real");
        std::fs::rename(&dest, &real).unwrap();
        std::os::unix::fs::symlink(&real, &dest).unwrap();
        assert!(matches!(tree_at(&dest, &s.id), Tree::Other));
        std::fs::remove_file(&dest).unwrap();
        std::fs::rename(&real, &dest).unwrap();

        std::fs::remove_dir_all(&dest).unwrap();
        assert!(matches!(tree_at(&dest, &s.id), Tree::Gone));

        // Remade at the same path: a fresh inode on a tmpfs, and on ext4 the very inode just
        // freed, told apart by the birth time recorded with it.
        std::fs::create_dir_all(&dest).unwrap();
        assert!(matches!(tree_at(&dest, &s.id), Tree::Other));

        // A record half-written by a killed prepare says nothing about any tree.
        std::fs::write(&s.id, b"12 34").unwrap();
        assert!(matches!(tree_at(&dest, &s.id), Tree::Other));

        // Neither does bookkeeping that never got one.
        std::fs::remove_file(&s.id).unwrap();
        assert!(matches!(tree_at(&dest, &s.id), Tree::Other));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn claim_refuses_a_destination_that_is_not_a_directory() {
        // `claim` records what its non-following `statx` sees, which is what the sweep
        // compares against.
        // A symlink at the destination would have it record the target's identity and then hand
        // the sweep a path it must not follow, so it is refused outright.
        let root = root("symlink");
        let dest = root.join("0").join("project");
        let target = root.join("0").join("target");
        std::fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, &dest).unwrap();

        let err = format!("{:#}", claim(&dest).unwrap_err());
        assert!(err.contains("is not a directory"), "got: {err}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_checkout_root_that_does_not_exist_yet_sweeps_clean() {
        // The first prepare on a runner sweeps before the root has ever been created.
        gc_idle(&root("absent"), Duration::ZERO);
    }

    #[test]
    fn a_tree_that_cannot_be_removed_stays_a_candidate() {
        // An eviction can fail part-way where opening up the tree's own directories does not
        // help — here the slot directory above it is read-only, so the emptied tree cannot be
        // unlinked. The remnant has to stay reclaimable: dropping its marker would hide it, and
        // the host memory it holds, from every later sweep.
        if unsafe { libc::geteuid() } == 0 {
            return; // root ignores the write bit, so there would be no failure to observe
        }
        let root = root("stuck");
        let slot = root.join("0");
        let dest = slot.join("project");
        std::fs::create_dir_all(dest.join("build-output")).unwrap();
        std::fs::write(dest.join("build-output").join("artifact"), b"x").unwrap();
        let guard = acquire_use_lock(&dest).unwrap();
        claim(&dest).unwrap();
        drop(guard);
        std::fs::set_permissions(&slot, std::fs::Permissions::from_mode(0o555)).unwrap();

        gc_idle(&root, Duration::ZERO);
        assert!(dest.exists(), "the unremovable directory is still there");
        let s = sidecars(&dest).unwrap();
        assert!(s.used.is_file(), "the markers outlive a failed removal");
        assert!(s.id.is_file());
        assert_eq!(
            checkouts(&root).len(),
            1,
            "and the tree is still a candidate"
        );

        // Once the obstruction is gone the next sweep finishes the job.
        std::fs::set_permissions(&slot, std::fs::Permissions::from_mode(0o755)).unwrap();
        if evicted(&root, &dest) {
            assert!(!s.used.exists());
            assert!(!s.id.exists());
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// After `settle_index` no entry is racily clean: the index is strictly newer than every
    /// file `reset --hard` wrote, so a refresh in another mount (the job guest) is a stat pass.
    #[test]
    fn settle_index_leaves_the_index_newer_than_the_tree() {
        let repo = root("settle");
        std::fs::create_dir_all(&repo).unwrap();
        let repo = repo.as_path();
        let sh = |args: &[&str]| {
            let st = git_command()
                .arg("-C")
                .arg(repo)
                .args(["-c", "user.email=t@t", "-c", "user.name=t"])
                .args(args)
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?}");
        };
        sh(&["init", "-q"]);
        for i in 0..50 {
            std::fs::write(repo.join(format!("f{i}")), format!("{i}")).unwrap();
        }
        sh(&["add", "-A"]);
        sh(&["commit", "-qm", "init"]);
        for i in 0..50 {
            std::fs::remove_file(repo.join(format!("f{i}"))).unwrap();
        }
        sh(&["reset", "-q", "--hard"]);
        settle_index(repo, &Git::default()).unwrap();
        let index = std::fs::metadata(repo.join(".git/index"))
            .unwrap()
            .modified()
            .unwrap();
        let newest = (0..50)
            .map(|i| {
                std::fs::metadata(repo.join(format!("f{i}")))
                    .unwrap()
                    .modified()
                    .unwrap()
            })
            .max()
            .unwrap();
        assert!(
            index > newest,
            "index {index:?} not newer than newest file {newest:?}"
        );
        // git's own view: refreshing again touches nothing (no racy entries left to re-hash).
        sh(&["update-index", "--refresh"]);
    }

    /// The host checkout's config tells the guest's git to compare mtime and size only, so an
    /// index whose recorded owner is the host user is not re-hashed by the id-mapped job user.
    #[test]
    fn the_guest_trusts_mtime_and_size_only() {
        let repo = root("checkstat");
        std::fs::create_dir_all(&repo).unwrap();
        let repo = repo.as_path();
        let sh = |args: &[&str]| {
            let st = git_command()
                .arg("-C")
                .arg(repo)
                .args(args)
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?}");
        };
        let checkstat = || {
            let out = git_command()
                .arg("-C")
                .arg(repo)
                .args(["config", "--get-all", "core.checkStat"])
                .output()
                .unwrap();
            String::from_utf8(out.stdout).unwrap()
        };
        sh(&["init", "-q"]);
        trust_stat_for_guest(repo, &Git::default()).unwrap();
        assert_eq!(checkstat().trim(), "minimal");
        // Idempotent: a reused slot sets it again without error or duplication.
        trust_stat_for_guest(repo, &Git::default()).unwrap();
        assert_eq!(checkstat().lines().count(), 1);
    }
}
