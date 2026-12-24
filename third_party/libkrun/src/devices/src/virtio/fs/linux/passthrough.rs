// Copyright 2019 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use std::collections::BTreeMap;
use std::collections::btree_map;
use std::convert::TryInto;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io;
use std::mem::{self, MaybeUninit, size_of};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use caps::{CapSet, Capability, has_cap};
use nix::request_code_read;

use vm_memory::ByteValued;

use super::super::fd_pressure;
use super::super::filesystem::{
    Context, DirEntry, Entry, ExportTable, Extensions, FileSystem, FsOptions, GetxattrReply,
    ListxattrReply, OpenOptions, SetattrValid, ZeroCopyReader, ZeroCopyWriter,
};
use super::super::fuse;
use super::super::inode_alloc::InodeAllocator;
use super::super::multikey::MultikeyBTreeMap;

const EMPTY_CSTR: &[u8] = b"\0";
const PROC_CSTR: &[u8] = b"/proc/self/fd\0";

type Inode = u64;
type Handle = u64;

#[derive(Clone, Copy, PartialOrd, Ord, PartialEq, Eq)]
struct InodeAltKey {
    ino: libc::ino64_t,
    dev: libc::dev_t,
    mnt_id: u64,
}

struct InodeData {
    inode: Inode,
    // Most of these aren't actually files but ¯\_(ツ)_/¯.
    file: File,
    dev: u64,
    mnt_id: u64,
    refcount: AtomicU64,
    /// Whether closing a descriptor of this inode does anything on the host: `FLUSH_UNKNOWN`
    /// until the first open that asks. The descriptor above pins the inode to its filesystem,
    /// so the answer holds for as long as this does.
    flush: AtomicU8,
    /// The same of this inode's filesystem as a whole; only the share's root keeps it.
    fs_flush: AtomicU8,
}

const FLUSH_UNKNOWN: u8 = 0;
const FLUSH_NEEDED: u8 = 1;
const FLUSH_IDLE: u8 = 2;

/// Whether a filesystem has no flush of its own for its regular files, so that closing a
/// descriptor of one only drops it. `magic` is the low 32 bits of `statfs`'s `f_type`. The
/// list is of filesystems checked for it (ext2/3/4, XFS, btrfs, tmpfs); the others keep
/// their flush, among them every network and stacked one, where a close reports write
/// errors or reaches another filesystem's.
fn fs_has_no_flush(magic: u32) -> bool {
    const EXT: u32 = 0xEF53;
    const XFS: u32 = 0x5846_5342;
    const BTRFS: u32 = 0x9123_683E;
    const TMPFS: u32 = 0x0102_1994;
    matches!(magic, EXT | XFS | BTRFS | TMPFS)
}

/// [`fs_has_no_flush`] of the filesystem holding an open file; one that cannot be asked
/// keeps its flush.
fn fs_of_file_has_no_flush(file: &File) -> bool {
    let mut fs = MaybeUninit::<libc::statfs64>::zeroed();
    // Safe because the kernel only writes to `fs`, and we check the return value.
    unsafe {
        libc::fstatfs64(file.as_raw_fd(), fs.as_mut_ptr()) == 0
            && fs_has_no_flush(fs.assume_init().f_type as u32)
    }
}

/// Whether an open file is a regular one; a file that cannot be asked is not.
fn is_regular(file: &File) -> bool {
    let mut st = MaybeUninit::<libc::stat64>::zeroed();
    // Safe because the kernel only writes to `st`, and we check the return value.
    unsafe {
        libc::fstat64(file.as_raw_fd(), st.as_mut_ptr()) == 0
            && st.assume_init().st_mode & libc::S_IFMT == libc::S_IFREG
    }
}

/// Live `InodeData` across every share of this process; see [`held_inodes`].
static HELD_INODES: AtomicU64 = AtomicU64::new(0);

/// How many descriptors this process keeps open for inodes its guests have looked up and
/// not forgotten, plus one for each share's root. A guest forgets an inode only when it drops
/// it from its own caches, so on a guest with memory to spare the count keeps growing, towards
/// `RLIMIT_NOFILE`. The descriptors of open files and directories are not included.
pub fn held_inodes() -> u64 {
    HELD_INODES.load(Ordering::Relaxed)
}

impl InodeData {
    fn new(inode: Inode, file: File, dev: u64, mnt_id: u64, refcount: u64) -> Self {
        HELD_INODES.fetch_add(1, Ordering::Relaxed);
        InodeData {
            inode,
            file,
            dev,
            mnt_id,
            refcount: AtomicU64::new(refcount),
            flush: AtomicU8::new(FLUSH_UNKNOWN),
            fs_flush: AtomicU8::new(FLUSH_UNKNOWN),
        }
    }

    /// Whether this inode's filesystem has no flush of its own, asking `probe` the first
    /// time.
    fn fs_flush(&self, probe: impl FnOnce() -> bool) -> bool {
        match self.fs_flush.load(Ordering::Relaxed) {
            FLUSH_IDLE => true,
            FLUSH_NEEDED => false,
            _ => {
                let idle = probe();
                let known = if idle { FLUSH_IDLE } else { FLUSH_NEEDED };
                self.fs_flush.store(known, Ordering::Relaxed);
                idle
            }
        }
    }
}

impl Drop for InodeData {
    fn drop(&mut self) {
        HELD_INODES.fetch_sub(1, Ordering::Relaxed);
        fd_pressure::release();
    }
}

/// A descriptor's name under `/proc/self/fd`, held on the stack.
struct FdName([u8; 12]);

impl FdName {
    fn new(fd: RawFd) -> FdName {
        use std::io::Write as _;

        let mut name = [0; 12];
        // A descriptor has at most ten digits, so the last byte stays NUL.
        write!(&mut name[..11], "{fd}").expect("a descriptor fits in eleven bytes");
        FdName(name)
    }

    fn as_ptr(&self) -> *const libc::c_char {
        self.0.as_ptr().cast()
    }
}

struct HandleData {
    inode: Inode,
    file: RwLock<File>,
    exported: AtomicBool,
}

#[repr(C, packed)]
#[derive(Clone, Copy, Debug, Default)]
struct LinuxDirent64 {
    d_ino: libc::ino64_t,
    d_off: libc::off64_t,
    d_reclen: libc::c_ushort,
    d_ty: libc::c_uchar,
}
unsafe impl ByteValued for LinuxDirent64 {}

macro_rules! scoped_cred {
    ($name:ident, $ty:ty, $syscall_nr:expr_2021, $get_current:expr_2021) => {
        #[derive(Debug)]
        struct $name {
            old: $ty,
        }

        impl $name {
            // Changes the effective uid/gid of the current thread to `val`.  Changes
            // the thread's credentials back to the previous value when the returned
            // struct is dropped.
            fn new(val: $ty) -> io::Result<Option<$name>> {
                // We want credential changes to be per-thread because otherwise
                // we might interfere with operations being carried out on other
                // threads with different uids/gids.  However, posix requires that
                // all threads in a process share the same credentials.  To do this
                // libc uses signals to ensure that when one thread changes its
                // credentials the other threads do the same thing.
                //
                // So instead we invoke the syscall directly in order to get around
                // this limitation.  Another option is to use the setfsuid and
                // setfsgid systems calls.   However since those calls have no way to
                // return an error, it's preferable to do this instead.

                // Remember the current effective id so Drop can restore it.
                // Restoring a hardcoded 0 instead is wrong when the server
                // runs as an unprivileged user granted CAP_SETUID/CAP_SETGID:
                // the first Drop parks the thread at euid 0, the next switch
                // to a non-zero uid then clears the thread's effective
                // capability set (see capabilities(7), "Effect of user ID
                // changes on capabilities"), and the restore after that fails
                // with EPERM -- leaving the worker thread stuck with the guest
                // uid's credentials for every subsequent request.
                let old = unsafe { $get_current() } as $ty;

                // This call is safe because it doesn't modify any memory and we
                // check the return value.
                let res = unsafe { libc::syscall($syscall_nr, -1, val, -1) };
                if res == 0 {
                    Ok(Some($name { old }))
                } else {
                    Err(io::Error::last_os_error())
                }
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                let res = unsafe { libc::syscall($syscall_nr, -1, self.old, -1) };
                if res < 0 {
                    error!(
                        "failed to restore credentials: {}",
                        io::Error::last_os_error(),
                    );
                }
            }
        }
    };
}
scoped_cred!(ScopedUid, libc::uid_t, libc::SYS_setresuid, libc::geteuid);
scoped_cred!(ScopedGid, libc::gid_t, libc::SYS_setresgid, libc::getegid);

#[must_use]
pub struct ScopedCaps {
    cap: Capability,
}

impl ScopedCaps {
    fn new(cap: Capability) -> io::Result<Option<Self>> {
        if has_cap(None, CapSet::Effective, cap).map_err(|e| {
            error!("couldn't check {cap:?} capability: {e}");
            einval()
        })? {
            caps::drop(None, CapSet::Effective, cap).map_err(|e| {
                error!("couldn't drop {cap:?} capability: {e}");
                einval()
            })?;
            Ok(Some(Self { cap }))
        } else {
            Ok(None)
        }
    }
}

impl Drop for ScopedCaps {
    fn drop(&mut self) {
        caps::raise(None, CapSet::Effective, self.cap)
            .unwrap_or_else(|e| panic!("couldn't restore {:?} capability: {e}", self.cap));
    }
}

pub fn drop_effective_cap(cap: Capability) -> io::Result<Option<ScopedCaps>> {
    ScopedCaps::new(cap)
}

fn ebadf() -> io::Error {
    io::Error::from_raw_os_error(libc::EBADF)
}

fn einval() -> io::Error {
    io::Error::from_raw_os_error(libc::EINVAL)
}

fn fsync_fd(fd: RawFd, datasync: bool) -> io::Result<()> {
    // Safe because this doesn't modify any memory and we check the return value.
    let res = unsafe {
        if datasync {
            libc::fdatasync(fd)
        } else {
            libc::fsync(fd)
        }
    };

    if res == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn stat(f: &File) -> io::Result<libc::stat64> {
    let mut st = MaybeUninit::<libc::stat64>::zeroed();

    // Safe because this is a constant value and a valid C string.
    let pathname = unsafe { CStr::from_bytes_with_nul_unchecked(EMPTY_CSTR) };

    // Safe because the kernel will only write data in `st` and we check the return
    // value.
    let res = unsafe {
        libc::fstatat64(
            f.as_raw_fd(),
            pathname.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if res >= 0 {
        // Safe because the kernel guarantees that the struct is now fully initialized.
        Ok(unsafe { st.assume_init() })
    } else {
        Err(io::Error::last_os_error())
    }
}

// libc dropped its musl `statx` struct/fn and STATX_* constants after 0.2.183
// (rust-lang/libc), but virtkit needs a newer libc. `struct statx` is defined by the
// kernel UAPI to be architecture-independent, so we reproduce exactly the subset this
// device reads and invoke the raw SYS_statx syscall. Behaviour matches the previous
// `libc::statx` path, including the returned stx_mnt_id.
pub(crate) mod statx_compat {
    pub const STATX_BASIC_STATS: libc::c_uint = 0x0000_07ff;
    pub const STATX_MNT_ID: libc::c_uint = 0x0000_1000;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct StatxTimestamp {
        pub tv_sec: i64,
        pub tv_nsec: u32,
        pub __reserved: i32,
    }

    // Layout mirrors the kernel `struct statx` (256 bytes, arch-independent).
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Statx {
        pub stx_mask: u32,
        pub stx_blksize: u32,
        pub stx_attributes: u64,
        pub stx_nlink: u32,
        pub stx_uid: u32,
        pub stx_gid: u32,
        pub stx_mode: u16,
        __statx_pad1: [u16; 1],
        pub stx_ino: u64,
        pub stx_size: u64,
        pub stx_blocks: u64,
        pub stx_attributes_mask: u64,
        pub stx_atime: StatxTimestamp,
        pub stx_btime: StatxTimestamp,
        pub stx_ctime: StatxTimestamp,
        pub stx_mtime: StatxTimestamp,
        pub stx_rdev_major: u32,
        pub stx_rdev_minor: u32,
        pub stx_dev_major: u32,
        pub stx_dev_minor: u32,
        pub stx_mnt_id: u64,
        __statx_pad2: u64,
        __statx_pad3: [u64; 12],
    }
    const _: () = assert!(core::mem::size_of::<Statx>() == 256);

    /// # Safety
    /// `pathname` must be a valid C string and `statxbuf` a valid writable pointer.
    pub unsafe fn statx(
        dirfd: libc::c_int,
        pathname: *const libc::c_char,
        flags: libc::c_int,
        mask: libc::c_uint,
        statxbuf: *mut Statx,
    ) -> libc::c_int {
        unsafe {
            libc::syscall(libc::SYS_statx, dirfd, pathname, flags, mask, statxbuf) as libc::c_int
        }
    }
}

/// Set once `statx(2)` has failed as unsupported: later inodes are inspected without trying
/// it again.
static NO_STATX: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// `with_statx`, a `statx(2)` call, or `fallback` where the kernel has no `statx` (before
/// Linux 4.11) or a filter denies it.
pub(crate) fn statx_or<T>(
    with_statx: impl FnOnce() -> io::Result<T>,
    fallback: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    use std::sync::atomic::Ordering;
    if !NO_STATX.load(Ordering::Relaxed) {
        match with_statx() {
            // `statx` itself never fails with EPERM: that is a seccomp filter.
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) => {
                NO_STATX.store(true, Ordering::Relaxed);
            }
            done => return done,
        }
    }
    fallback()
}

/// The stat and mount ID of `f`, by `statx(2)`, or by `fstat(2)` and `/proc/self/fdinfo`
/// where there is no `statx`.
fn statx(f: &File) -> io::Result<(libc::stat64, u64)> {
    statx_or(|| statx_raw(f), || fstat_mnt_id(f))
}

/// [`statx`] by `fstat(2)` and `/proc/self/fdinfo`.
fn fstat_mnt_id(f: &File) -> io::Result<(libc::stat64, u64)> {
    let mut st = MaybeUninit::<libc::stat64>::zeroed();
    // Safe because the kernel will only write data in `st` and we check the return value.
    if unsafe { libc::fstat64(f.as_raw_fd(), st.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // Safe because the kernel guarantees that the struct is now fully initialized.
    let st = unsafe { st.assume_init() };
    Ok((st, fdinfo_mnt_id(f)?))
}

/// The mount ID `/proc/self/fdinfo` gives for `f` (Linux 3.15 and later).
fn fdinfo_mnt_id(f: &File) -> io::Result<u64> {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", f.as_raw_fd()))?;
    info.lines()
        .find_map(|line| line.strip_prefix("mnt_id:"))
        .and_then(|id| id.trim().parse().ok())
        .ok_or_else(|| io::Error::other("no mnt_id in /proc/self/fdinfo"))
}

fn statx_raw(f: &File) -> io::Result<(libc::stat64, u64)> {
    let mut stx = MaybeUninit::<statx_compat::Statx>::zeroed();

    // Safe because this is a constant value and a valid C string.
    let pathname = unsafe { CStr::from_bytes_with_nul_unchecked(EMPTY_CSTR) };

    // Safe because the kernel will only write data in `st` and we check the return
    // value.
    let res = unsafe {
        statx_compat::statx(
            f.as_raw_fd(),
            pathname.as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
            statx_compat::STATX_BASIC_STATS | statx_compat::STATX_MNT_ID,
            stx.as_mut_ptr(),
        )
    };
    if res >= 0 {
        // Safe because the kernel guarantees that the struct is now fully initialized.
        let stx = unsafe { stx.assume_init() };

        // Unfortunately, we cannot use an initializer to create the stat64 object,
        // because it may contain padding and reserved fields (depending on the
        // architecture), and it does not implement the Default trait.
        // So we take a zeroed struct and set what we can. (Zero in all fields is
        // wrong, but safe.)
        let mut st = unsafe { MaybeUninit::<libc::stat64>::zeroed().assume_init() };

        st.st_dev = libc::makedev(stx.stx_dev_major, stx.stx_dev_minor);
        st.st_ino = stx.stx_ino;
        st.st_mode = stx.stx_mode as _;
        st.st_nlink = stx.stx_nlink as _;
        st.st_uid = stx.stx_uid;
        st.st_gid = stx.stx_gid;
        st.st_rdev = libc::makedev(stx.stx_rdev_major, stx.stx_rdev_minor);
        st.st_size = stx.stx_size as _;
        st.st_blksize = stx.stx_blksize as _;
        st.st_blocks = stx.stx_blocks as _;
        st.st_atime = stx.stx_atime.tv_sec;
        st.st_atime_nsec = stx.stx_atime.tv_nsec as _;
        st.st_mtime = stx.stx_mtime.tv_sec;
        st.st_mtime_nsec = stx.stx_mtime.tv_nsec as _;
        st.st_ctime = stx.stx_ctime.tv_sec;
        st.st_ctime_nsec = stx.stx_ctime.tv_nsec as _;
        Ok((st, stx.stx_mnt_id))
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The caching policy that the file system should report to the FUSE client. By default the FUSE
/// protocol uses close-to-open consistency. This means that any cached contents of the file are
/// invalidated the next time that file is opened.
#[derive(Default, Debug, Clone)]
pub enum CachePolicy {
    /// The client should never cache file data and all I/O should be directly forwarded to the
    /// server. This policy must be selected when file contents may change without the knowledge of
    /// the FUSE client (i.e., the file system does not have exclusive access to the directory).
    Never,

    /// The client is free to choose when and how to cache file data. This is the default policy and
    /// uses close-to-open consistency as described in the enum documentation.
    #[default]
    Auto,

    /// The client should always cache file data. This means that the FUSE client will not
    /// invalidate any cached data that was returned by the file system the last time the file was
    /// opened. This policy should only be selected when the file system has exclusive access to the
    /// directory.
    Always,
}

impl FromStr for CachePolicy {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "never" | "Never" | "NEVER" => Ok(CachePolicy::Never),
            "auto" | "Auto" | "AUTO" => Ok(CachePolicy::Auto),
            "always" | "Always" | "ALWAYS" => Ok(CachePolicy::Always),
            _ => Err("invalid cache policy"),
        }
    }
}

/// The permission semantics to be emulated by this file system personality.
#[derive(Debug, Default, Clone, Copy)]
pub enum PermissionSemantics {
    /// Be as close as possible to the common semantics of Linux file systems.
    #[default]
    LinuxComplete,

    /// As `LinuxComplete`, with the following simplifications:
    ///  - Extended attributes are not supported.
    ///  - Idmaps are not supported.
    ///  - Ownership bits are ignored, always returning the uid/gid from the process
    ///    requesting the operation within the guest (obtained from `Context`).
    ///  - Permissions bits are stored in the host, not as extended attributes.
    LinuxSimplified,
}

/// Options that configure the behavior of the file system.
#[derive(Debug, Clone)]
pub struct Config {
    /// How long the FUSE client should consider directory entries to be valid. If the contents of a
    /// directory can only be modified by the FUSE client (i.e., the file system has exclusive
    /// access), then this should be a large value.
    ///
    /// The default value for this option is 5 seconds.
    pub entry_timeout: Duration,

    /// How long the FUSE client should consider file and directory attributes to be valid. If the
    /// attributes of a file or directory can only be modified by the FUSE client (i.e., the file
    /// system has exclusive access), then this should be set to a large value.
    ///
    /// The default value for this option is 5 seconds.
    pub attr_timeout: Duration,

    /// How long the FUSE client may cache a failed (ENOENT) lookup. Zero (the default)
    /// disables caching: every miss is a round-trip, which build tools that probe many
    /// nonexistent paths (compiler include search) pay thousands of times. A nonzero
    /// value bounds how long a host-created file can stay invisible to the guest after
    /// a miss on the same name.
    pub negative_timeout: Duration,

    /// The caching policy the file system should use. See the documentation of `CachePolicy` for
    /// more details.
    pub cache_policy: CachePolicy,

    /// Whether the file system should enabled writeback caching. This can improve performance as it
    /// allows the FUSE client to cache and coalesce multiple writes before sending them to the file
    /// system. However, enabling this option can increase the risk of data corruption if the file
    /// contents can change without the knowledge of the FUSE client (i.e., the server does **NOT**
    /// have exclusive access). Additionally, the file system should have read access to all files
    /// in the directory it is serving as the FUSE client may send read requests even for files
    /// opened with `O_WRONLY`.
    ///
    /// Therefore callers should only enable this option when they can guarantee that: 1) the file
    /// system has exclusive access to the directory and 2) the file system has read permissions for
    /// all files in that directory.
    ///
    /// The default value for this option is `false`.
    pub writeback: bool,

    /// Whether the share needs no durability: `flush`, `fsync` and `fsyncdir` are declined
    /// with `ENOSYS`, which the FUSE client takes as "not supported" and never sends again
    /// for the life of the mount — so a close or an `fsync` costs no round trip at all. Use
    /// it for a tree discarded when the VM exits (a CI job's scratch), where a host crash
    /// loses nothing worth keeping and each of those round trips is pure cost.
    ///
    /// The default value for this option is `false`.
    pub no_sync: bool,

    /// The path of the root directory.
    ///
    /// The default is `/`.
    pub root_dir: String,

    /// Whether the file system should support Extended Attributes (xattr). Enabling this feature may
    /// have a significant impact on performance, especially on write parallelism. This is the result
    /// of FUSE attempting to remove the special file privileges after each write request.
    ///
    /// The default value for this options is `false`.
    pub xattr: bool,

    /// Optional file descriptor for /proc/self/fd. Callers can obtain a file descriptor and pass it
    /// here, so there's no need to open it in PassthroughFs::new(). This is specially useful for
    /// sandboxing.
    ///
    /// The default is `None`.
    pub proc_sfd_rawfd: Option<RawFd>,

    /// ID of this filesystem to uniquely identify exports.
    pub export_fsid: u64,

    /// Table of exported FDs to share with other subsystems.
    pub export_table: Option<ExportTable>,

    /// Per-inode DAX: `Some(bytes)` marks regular files at least this large for DAX
    /// (`ATTR_DAX` on their entries, `HAS_INODE_DAX` at INIT) so a guest mounted
    /// `dax=inode` maps only those; `None` leaves DAX to the mount option alone.
    pub dax_inode_min: Option<u64>,

    /// The permission semantics to be emulated. See the documentation for `PermissionSemantics` for
    /// more details.
    pub semantics: PermissionSemantics,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            entry_timeout: Duration::from_secs(5),
            attr_timeout: Duration::from_secs(5),
            negative_timeout: Duration::ZERO,
            cache_policy: Default::default(),
            writeback: false,
            no_sync: false,
            root_dir: String::from("/"),
            xattr: true,
            proc_sfd_rawfd: None,
            export_fsid: 0,
            export_table: None,
            dax_inode_min: None,
            semantics: PermissionSemantics::LinuxComplete,
        }
    }
}

/// A file system that simply "passes through" all requests it receives to the underlying file
/// system. To keep the implementation simple it servers the contents of its root directory. Users
/// that wish to serve only a specific directory should set up the environment so that that
/// directory ends up as the root of the file system process. One way to accomplish this is via a
/// combination of mount namespaces and the pivot_root system call.
pub struct PassthroughFs {
    // File descriptors for various points in the file system tree. These fds are always opened with
    // the `O_PATH` option so they cannot be used for reading or writing any data. See the
    // documentation of the `O_PATH` flag in `open(2)` for more details on what one can and cannot
    // do with an fd opened with this flag.
    inodes: RwLock<MultikeyBTreeMap<Inode, InodeAltKey, Arc<InodeData>>>,
    inode_alloc: Arc<InodeAllocator>,

    // File descriptors for open files and directories. Unlike the fds in `inodes`, these _can_ be
    // used for reading and writing data.
    handles: RwLock<BTreeMap<Handle, Arc<HandleData>>>,
    next_handle: AtomicU64,

    // File descriptor pointing to the `/proc/self/fd` directory. This is used to convert an fd from
    // `inodes` into one that can go into `handles`. This is accomplished by reading the
    // `/proc/self/fd/{}` symlink. We keep an open fd here in case the file system tree that we are
    // meant to be serving doesn't have access to `/proc/self/fd`.
    proc_self_fd: File,

    // Whether writeback caching is enabled for this directory. This will only be true when
    // `cfg.writeback` is true and `init` was called with `FsOptions::WRITEBACK_CACHE`.
    writeback: AtomicBool,
    announce_submounts: AtomicBool,

    // Whether the guest was told to skip OPENDIR and RELEASEDIR. Set in `init` for a
    // cache=always share only; directory requests then arrive with no handle and are served
    // through an fd opened for the request alone.
    zero_message_opendir: AtomicBool,

    my_uid: Option<libc::uid_t>,
    my_gid: Option<libc::gid_t>,
    cap_fowner: bool,

    /// Above this many held inodes across the process, a lookup of a new inode fails with
    /// `EMFILE`, leaving the rest of `RLIMIT_NOFILE` to open files and directories and to the
    /// rest of the VMM. A soft reserve: the check is not atomic with the insert, so
    /// concurrent workers can pass it by up to their number.
    max_held: u64,

    cfg: Config,
}

/// The [`PassthroughFs::max_held`] of a soft `RLIMIT_NOFILE`: three quarters of it.
fn max_held(nofile: Option<u64>) -> u64 {
    nofile.map_or(u64::MAX, |n| n - n / 4)
}

/// The process's soft `RLIMIT_NOFILE`, or `None` if unlimited or unreadable.
fn nofile() -> Option<u64> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes only the `rlimit` passed to it.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return None;
    }
    (lim.rlim_cur != libc::RLIM_INFINITY).then_some(lim.rlim_cur)
}

/// Some operations can only be performed on opened FDs without O_PATH, or on symlink paths.
/// This enum encodes a fallback to handle those symlinks separately.
enum FileOrLink {
    File(File),
    Link(CString),
}

impl PassthroughFs {
    pub fn new(cfg: Config, inode_alloc: Arc<InodeAllocator>) -> io::Result<PassthroughFs> {
        let fd = if let Some(fd) = cfg.proc_sfd_rawfd {
            fd
        } else {
            // Safe because this is a constant value and a valid C string.
            let proc_cstr = unsafe { CStr::from_bytes_with_nul_unchecked(PROC_CSTR) };

            // Safe because this doesn't modify any memory and we check the return value.
            let fd = unsafe {
                libc::openat(
                    libc::AT_FDCWD,
                    proc_cstr.as_ptr(),
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }

            fd
        };

        let my_uid = if has_cap(None, CapSet::Effective, Capability::CAP_SETUID).unwrap_or_default()
        {
            None
        } else {
            // SAFETY: This syscall is always safe to call and always succeeds.
            Some(unsafe { libc::getuid() })
        };

        let my_gid = if has_cap(None, CapSet::Effective, Capability::CAP_SETGID).unwrap_or_default()
        {
            None
        } else {
            // SAFETY: This syscall is always safe to call and always succeeds.
            Some(unsafe { libc::getgid() })
        };

        let cap_fowner =
            has_cap(None, CapSet::Effective, Capability::CAP_FOWNER).unwrap_or_default();

        // Safe because we just opened this fd or it was provided by our caller.
        let proc_self_fd = unsafe { File::from_raw_fd(fd) };

        Ok(PassthroughFs {
            inodes: RwLock::new(MultikeyBTreeMap::new()),
            inode_alloc,

            handles: RwLock::new(BTreeMap::new()),
            next_handle: AtomicU64::new(1),

            proc_self_fd,

            writeback: AtomicBool::new(false),
            announce_submounts: AtomicBool::new(false),
            zero_message_opendir: AtomicBool::new(false),
            my_uid,
            my_gid,
            cap_fowner,
            max_held: max_held(nofile()),
            cfg,
        })
    }

    fn open_inode(&self, inode: Inode, mut flags: i32) -> io::Result<File> {
        let data = self
            .inodes
            .read()
            .unwrap()
            .get(&inode)
            .cloned()
            .ok_or_else(ebadf)?;

        let pathname = FdName::new(data.file.as_raw_fd());

        // When writeback caching is enabled, the kernel may send read requests even if the
        // userspace program opened the file write-only. So we need to ensure that we have opened
        // the file for reading as well as writing.
        let writeback = self.writeback.load(Ordering::Relaxed);
        if writeback && flags & libc::O_ACCMODE == libc::O_WRONLY {
            flags &= !libc::O_ACCMODE;
            flags |= libc::O_RDWR;
        }

        // When writeback caching is enabled the kernel is responsible for handling `O_APPEND`.
        // However, this breaks atomicity as the file may have changed on disk, invalidating the
        // cached copy of the data in the kernel and the offset that the kernel thinks is the end of
        // the file. Just allow this for now as it is the user's responsibility to enable writeback
        // caching only for directories that are not shared. It also means that we need to clear the
        // `O_APPEND` flag.
        if writeback && flags & libc::O_APPEND != 0 {
            flags &= !libc::O_APPEND;
        }

        // Safe because this doesn't modify any memory and we check the return value. We don't
        // really check `flags` because if the kernel can't handle poorly specified flags then we
        // have much bigger problems. Also, clear the `O_NOFOLLOW` flag if it is set since we need
        // to follow the `/proc/self/fd` symlink to get the file.
        let fd = unsafe {
            libc::openat(
                self.proc_self_fd.as_raw_fd(),
                pathname.as_ptr(),
                (flags | libc::O_CLOEXEC) & (!libc::O_NOFOLLOW),
            )
        };
        if fd < 0 {
            let err = io::Error::last_os_error();
            if fd_pressure::is_starved(&err) {
                fd_pressure::kick();
            }
            return Err(err);
        }

        // Safe because we just opened this fd.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn open_inode_or_path(&self, inode: Inode, flags: i32) -> io::Result<FileOrLink> {
        match self.open_inode(inode, flags) {
            Ok(a) => Ok(FileOrLink::File(a)),
            Err(e) => {
                if e.raw_os_error() == Some(libc::ELOOP) {
                    let data = self
                        .inodes
                        .read()
                        .unwrap()
                        .get(&inode)
                        .cloned()
                        .ok_or_else(ebadf)?;

                    let pathname = CString::new(format!("/proc/self/fd/{}", data.file.as_raw_fd()))
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    Ok(FileOrLink::Link(pathname))
                } else {
                    Err(e)
                }
            }
        }
    }

    /// Look `name` up in `parent`, holding a descriptor for it until the guest forgets it.
    /// When `capped`, a lookup of a new inode past [`PassthroughFs::max_held`] fails with
    /// `EMFILE`; lookups that complete a change already made (a create, a link) pass `false`.
    /// Lacking a descriptor, the reclaimer is asked to have the guest forget inodes.
    fn do_lookup(&self, parent: Inode, name: &CStr, capped: bool) -> io::Result<Entry> {
        let p = self
            .inodes
            .read()
            .unwrap()
            .get(&parent)
            .cloned()
            .ok_or_else(ebadf)?;

        // Safe because this doesn't modify any memory and we check the return value.
        let fd = unsafe {
            libc::openat(
                p.file.as_raw_fd(),
                name.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = io::Error::last_os_error();
            // A zero-inode entry with a timeout lets the FUSE client cache the
            // ENOENT (the kernel sends no FORGET for nodeid 0); a plain error
            // reply creates a negative dentry the client must revalidate on
            // every touch.
            if !self.cfg.negative_timeout.is_zero() && err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(Entry {
                    inode: 0,
                    generation: 0,
                    // Safe: a fully-zeroed stat64 is a valid value of the C
                    // struct; the client ignores attrs on a negative entry.
                    attr: unsafe { std::mem::zeroed() },
                    attr_flags: 0,
                    attr_timeout: Duration::ZERO,
                    entry_timeout: self.cfg.negative_timeout,
                });
            }
            if fd_pressure::is_starved(&err) {
                fd_pressure::kick();
            }
            return Err(err);
        }

        // Safe because we just opened this fd.
        let f = unsafe { File::from_raw_fd(fd) };

        let (st, mnt_id) = statx(&f)?;

        let mut attr_flags: u32 = 0;

        if st.st_mode & libc::S_IFMT == libc::S_IFDIR
            && self.announce_submounts.load(Ordering::Relaxed)
            && (st.st_dev != p.dev || mnt_id != p.mnt_id)
        {
            attr_flags |= fuse::ATTR_SUBMOUNT;
        }
        // Per-inode DAX by size: mapping a 2 MiB range costs the same for a 2 KiB file as for
        // a large one, and only the large one repays it. The kernel decides DAX for an inode
        // from the entry that instantiates it, and every entry-creating path (lookup,
        // readdirplus, create) comes through here.
        if let Some(min) = self.cfg.dax_inode_min
            && st.st_mode & libc::S_IFMT == libc::S_IFREG
            && u64::try_from(st.st_size).is_ok_and(|size| size >= min)
        {
            attr_flags |= fuse::ATTR_DAX;
        }

        let altkey = InodeAltKey {
            ino: st.st_ino,
            dev: st.st_dev,
            mnt_id,
        };
        let data = self.inodes.read().unwrap().get_alt(&altkey).cloned();

        let inode = if let Some(data) = data {
            // Matches with the release store in `forget`.
            data.refcount.fetch_add(1, Ordering::Acquire);
            data.inode
        } else if capped && held_inodes() >= self.max_held {
            fd_pressure::kick();
            return Err(io::Error::from_raw_os_error(libc::EMFILE));
        } else {
            // There is a possible race here where 2 threads end up adding the same file
            // into the inode list.  However, since each of those will get a unique Inode
            // value and unique file descriptors this shouldn't be that much of a problem.
            let inode = self.inode_alloc.next();
            self.inodes.write().unwrap().insert(
                inode,
                InodeAltKey {
                    ino: st.st_ino,
                    dev: st.st_dev,
                    mnt_id,
                },
                Arc::new(InodeData::new(inode, f, st.st_dev, mnt_id, 1)),
            );

            inode
        };

        debug!("lookup: {}, inode: {:?}", name.to_string_lossy(), inode);

        Ok(Entry {
            inode,
            generation: 0,
            attr: st,
            attr_flags,
            attr_timeout: self.cfg.attr_timeout,
            entry_timeout: self.cfg.entry_timeout,
        })
    }

    fn do_readdir<F>(
        &self,
        inode: Inode,
        handle: Handle,
        size: u32,
        offset: u64,
        mut add_entry: F,
    ) -> io::Result<()>
    where
        F: FnMut(DirEntry, &CStr) -> io::Result<usize>,
    {
        if size == 0 {
            return Ok(());
        }

        let data = if self.zero_message_opendir.load(Ordering::Relaxed) {
            // The guest never sent an OPENDIR, so there is no handle to read through. The
            // request carries the offset the kernel wants, so an fd opened for this request
            // alone answers it.
            let file = self
                .open_inode(inode, libc::O_RDONLY | libc::O_DIRECTORY)
                .inspect_err(|e| {
                    if fd_pressure::is_starved(e) {
                        fd_pressure::starved();
                    }
                })?;
            Arc::new(HandleData {
                inode,
                file: RwLock::new(file),
                exported: Default::default(),
            })
        } else {
            self.handles
                .read()
                .unwrap()
                .get(&handle)
                .filter(|hd| hd.inode == inode)
                .cloned()
                .ok_or_else(ebadf)?
        };

        // Keep one directory buffer per worker. Oversized requests get a temporary buffer.
        const MAX_CACHED: usize = 64 << 10;
        thread_local! {
            static DIR_BUF: std::cell::Cell<Vec<u8>> = const { std::cell::Cell::new(Vec::new()) };
        }
        let size = size as usize;
        let mut buf = if size <= MAX_CACHED {
            DIR_BUF.take()
        } else {
            Vec::new()
        };
        if buf.len() < size {
            // Grow to the request and no further, or the buffer outgrows what is kept.
            buf.reserve_exact(size - buf.len());
            buf.resize(size, 0);
        }

        let nread = {
            // Since we are going to work with the kernel offset, we have to acquire the file lock
            // for both the `lseek64` and `getdents64` syscalls to ensure that no other thread
            // changes the kernel offset while we are using it.
            let dir = data.file.write().unwrap();

            // Safe because this doesn't modify any memory and we check the return value.
            let res =
                unsafe { libc::lseek64(dir.as_raw_fd(), offset as libc::off64_t, libc::SEEK_SET) };
            if res < 0 {
                return Err(io::Error::last_os_error());
            }

            // Safe because the kernel guarantees that it will only write to `buf` and we check the
            // return value.
            let res = unsafe {
                libc::syscall(
                    libc::SYS_getdents64,
                    dir.as_raw_fd(),
                    buf.as_mut_ptr() as *mut LinuxDirent64,
                    size as libc::c_int,
                )
            };
            if res < 0 {
                return Err(io::Error::last_os_error());
            }
            // The offset is no longer in use while we fill the FUSE reply.
            drop(dir);
            res as usize
        };

        let mut rem = &buf[..nread];
        while !rem.is_empty() {
            // We only use debug asserts here because these values are coming from the kernel and we
            // trust them implicitly.
            debug_assert!(
                rem.len() >= size_of::<LinuxDirent64>(),
                "not enough space left in `rem`"
            );

            let (front, back) = rem.split_at(size_of::<LinuxDirent64>());

            let dirent64 =
                LinuxDirent64::from_slice(front).expect("unable to get LinuxDirent64 from slice");

            let namelen = dirent64.d_reclen as usize - size_of::<LinuxDirent64>();
            debug_assert!(namelen <= back.len(), "back is smaller than `namelen`");

            let name = CStr::from_bytes_until_nul(&back[..namelen])
                .expect("LinuxDirent64 name not NUL-terminated");
            let res = add_entry(
                DirEntry {
                    ino: dirent64.d_ino,
                    offset: dirent64.d_off as u64,
                    type_: u32::from(dirent64.d_ty),
                    name: name.to_bytes(),
                },
                name,
            );

            debug_assert!(
                rem.len() >= dirent64.d_reclen as usize,
                "rem is smaller than `d_reclen`"
            );

            match res {
                Ok(0) => break,
                Ok(_) => rem = &rem[dirent64.d_reclen as usize..],
                Err(e) => return Err(e),
            }
        }

        if buf.capacity() <= MAX_CACHED {
            DIR_BUF.set(buf);
        }
        Ok(())
    }

    /// Whether the guest may skip the FLUSH of each close of `file`, just opened on `inode`
    /// with `flags`: an open that can only read, of a regular file whose close does nothing
    /// on the host.
    ///
    /// Decided per open and not once for the share, as declining FLUSH would: a filesystem
    /// mounted under the share later gets its own answer. Only for read-only opens, because
    /// the guest then also skips writing out what it holds for the file on close, which is
    /// what makes a shared mapping's changes reach the host when its descriptor closes.
    fn reads_need_no_flush(&self, inode: Inode, flags: u32, file: &File) -> bool {
        let flags = flags as i32;
        // A `no_sync` share declines FLUSH altogether.
        if self.cfg.no_sync
            || flags & libc::O_ACCMODE != libc::O_RDONLY
            || flags & (libc::O_TRUNC | libc::O_DIRECTORY) != 0
        {
            return false;
        }
        let (data, root) = {
            let inodes = self.inodes.read().unwrap();
            let Some(data) = inodes.get(&inode).cloned() else {
                return false;
            };
            (data, inodes.get(&fuse::ROOT_ID).cloned())
        };
        match data.flush.load(Ordering::Relaxed) {
            FLUSH_IDLE => true,
            FLUSH_NEEDED => false,
            _ => {
                // The share's root stays held, and with it its mount: a file of that mount
                // is on the root's filesystem, which is asked once and not per file (a
                // `statfs` goes to the server on a network filesystem).
                let on_roots = root
                    .filter(|root| (root.dev, root.mnt_id) == (data.dev, data.mnt_id))
                    .map(|root| root.fs_flush(|| fs_of_file_has_no_flush(file)));
                let idle =
                    is_regular(file) && on_roots.unwrap_or_else(|| fs_of_file_has_no_flush(file));
                let known = if idle { FLUSH_IDLE } else { FLUSH_NEEDED };
                data.flush.store(known, Ordering::Relaxed);
                idle
            }
        }
    }

    fn do_open(
        &self,
        inode: Inode,
        kill_priv: bool,
        mut flags: u32,
    ) -> io::Result<(Option<Handle>, OpenOptions)> {
        debug!("do_open: {inode:?}");
        if !self.cap_fowner {
            // O_NOATIME can only be used with CAP_FOWNER or if we are the file
            // owner. Not worth checking the latter, just drop it if we don't
            // have the cap. This makes overlayfs mounts with virtiofs lower dirs
            // work.
            flags &= !(libc::O_NOATIME as u32);
        }

        let file = {
            let _killpriv_guard = if kill_priv {
                drop_effective_cap(Capability::CAP_FSETID)?
            } else {
                None
            };
            // Nothing has changed yet: the worker may serve the request again.
            self.open_inode(inode, flags as i32).inspect_err(|e| {
                if fd_pressure::is_starved(e) {
                    fd_pressure::starved();
                }
            })?
        };
        let no_flush = self.reads_need_no_flush(inode, flags, &file);
        let file = RwLock::new(file);

        let handle = self.next_handle.fetch_add(1, Ordering::Relaxed);
        let data = HandleData {
            inode,
            file,
            exported: Default::default(),
        };

        self.handles.write().unwrap().insert(handle, Arc::new(data));

        let mut opts = OpenOptions::empty();
        opts.set(OpenOptions::NOFLUSH, no_flush);
        match self.cfg.cache_policy {
            // We only set the direct I/O option on files.
            CachePolicy::Never => opts.set(
                OpenOptions::DIRECT_IO,
                flags & (libc::O_DIRECTORY as u32) == 0,
            ),
            CachePolicy::Always => {
                if flags & (libc::O_DIRECTORY as u32) == 0 {
                    opts |= OpenOptions::KEEP_CACHE;
                } else {
                    // FOPEN_KEEP_CACHE as well: `fuse_dir_open` (fs/fuse/dir.c) drops the
                    // directory's page cache on every opendir without it, which is where the
                    // FOPEN_CACHE_DIR readdir cache lives, so every directory would be
                    // re-read from the host on every pass over the tree.
                    opts |= OpenOptions::CACHE_DIR | OpenOptions::KEEP_CACHE;
                }
            }
            _ => {}
        };

        Ok((Some(handle), opts))
    }

    fn do_release(&self, inode: Inode, handle: Handle) -> io::Result<()> {
        let mut handles = self.handles.write().unwrap();

        if let btree_map::Entry::Occupied(e) = handles.entry(handle)
            && e.get().inode == inode
        {
            if e.get().exported.load(Ordering::Relaxed) {
                self.cfg
                    .export_table
                    .as_ref()
                    .unwrap()
                    .lock()
                    .unwrap()
                    .remove(&(self.cfg.export_fsid, handle));
            }

            // We don't need to close the file here because that will happen automatically when
            // the last `Arc` is dropped.
            e.remove();
            return Ok(());
        }

        Err(ebadf())
    }

    fn do_getattr(&self, inode: Inode) -> io::Result<(libc::stat64, Duration)> {
        let data = self
            .inodes
            .read()
            .unwrap()
            .get(&inode)
            .cloned()
            .ok_or_else(ebadf)?;

        let st = stat(&data.file)?;

        Ok((st, self.cfg.attr_timeout))
    }

    fn do_unlink(&self, parent: Inode, name: &CStr, flags: libc::c_int) -> io::Result<()> {
        let data = self
            .inodes
            .read()
            .unwrap()
            .get(&parent)
            .cloned()
            .ok_or_else(ebadf)?;

        // Safe because this doesn't modify any memory and we check the return value.
        let res = unsafe { libc::unlinkat(data.file.as_raw_fd(), name.as_ptr(), flags) };
        if res == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn set_creds(
        &self,
        uid: libc::uid_t,
        gid: libc::gid_t,
    ) -> io::Result<(Option<ScopedUid>, Option<ScopedGid>)> {
        // Change the gid first, since once we change the uid we lose the capability to change the gid.
        let scoped_gid = if gid == 0 || self.my_gid == Some(gid) {
            // Always allow "root" accesses even if we don't have root powers.
            // This means guest processes running as root can use /tmp (though
            // the files will not be actually owned by root), which is desirable.
            None
        } else if self.my_gid.is_some() {
            // Reject writes as any other gid if we do not have setgid
            // privileges.
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        } else {
            ScopedGid::new(gid)?
        };

        // Same logic as above, for uid.
        let scoped_uid = if uid == 0 || self.my_uid == Some(uid) {
            None
        } else if self.my_uid.is_some() {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        } else {
            ScopedUid::new(uid)?
        };

        Ok((scoped_uid, scoped_gid))
    }
}

fn forget_one(
    inodes: &mut MultikeyBTreeMap<Inode, InodeAltKey, Arc<InodeData>>,
    inode: Inode,
    count: u64,
) {
    if let Some(data) = inodes.get(&inode) {
        // Acquiring the write lock on the inode map prevents new lookups from incrementing the
        // refcount but there is the possibility that a previous lookup already acquired a
        // reference to the inode data and is in the process of updating the refcount so we need
        // to loop here until we can decrement successfully.
        loop {
            let refcount = data.refcount.load(Ordering::Relaxed);

            // Saturating sub because it doesn't make sense for a refcount to go below zero and
            // we don't want misbehaving clients to cause integer overflow.
            let new_count = refcount.saturating_sub(count);

            // Synchronizes with the acquire load in `lookup`.
            if data
                .refcount
                .compare_exchange(refcount, new_count, Ordering::Release, Ordering::Relaxed)
                .unwrap()
                == refcount
            {
                if new_count == 0 {
                    // We just removed the last refcount for this inode. There's no need for an
                    // acquire fence here because we hold a write lock on the inode map and any
                    // thread that is waiting to do a forget on the same inode will have to wait
                    // until we release the lock. So there's is no other release store for us to
                    // synchronize with before deleting the entry.
                    inodes.remove(&inode);
                }
                break;
            }
        }
    }
}

/// Coalesce the `(moffset, len)` window ranges of a REMOVEMAPPING batch: sorted by offset,
/// touching or overlapping ranges merged, so each run costs one mmap. Zero-length ranges drop
/// out. Callers bounds-check `moffset + len` against the window first; the `saturating_add`
/// only keeps an unchecked caller from overflowing.
pub(crate) fn merge_mappings(requests: &[fuse::RemovemappingOne]) -> Vec<(u64, u64)> {
    let mut ranges: Vec<(u64, u64)> = requests
        .iter()
        .filter(|r| r.len > 0)
        .map(|r| (r.moffset, r.moffset.saturating_add(r.len)))
        .collect();
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        match merged.last_mut() {
            Some((_, last_end)) if start <= *last_end => *last_end = (*last_end).max(end),
            _ => merged.push((start, end)),
        }
    }
    merged.into_iter().map(|(s, e)| (s, e - s)).collect()
}

impl FileSystem for PassthroughFs {
    type Inode = Inode;
    type Handle = Handle;

    fn init(&self, capable: FsOptions) -> io::Result<FsOptions> {
        let root = CString::new(self.cfg.root_dir.as_str()).expect("CString::new failed");

        // Safe because this doesn't modify any memory and we check the return value.
        // We use `O_PATH` because we just want this for traversing the directory tree
        // and not for actually reading the contents.
        let fd = unsafe {
            libc::openat(
                libc::AT_FDCWD,
                root.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        // Safe because we just opened this fd above.
        let f = unsafe { File::from_raw_fd(fd) };

        let (st, mnt_id) = statx(&f)?;

        // Safe because this doesn't modify any memory and there is no need to check the return
        // value because this system call always succeeds. We need to clear the umask here because
        // we want the client to be able to set all the bits in the mode.
        unsafe { libc::umask(0o000) };

        let mut inodes = self.inodes.write().unwrap();

        // Not sure why the root inode gets a refcount of 2 but that's what libfuse does.
        inodes.insert(
            fuse::ROOT_ID,
            InodeAltKey {
                ino: st.st_ino,
                dev: st.st_dev,
                mnt_id,
            },
            Arc::new(InodeData::new(fuse::ROOT_ID, f, st.st_dev, mnt_id, 2)),
        );

        let mut opts = FsOptions::DO_READDIRPLUS | FsOptions::READDIRPLUS_AUTO;
        if self.cfg.writeback && capable.contains(FsOptions::WRITEBACK_CACHE) {
            opts |= FsOptions::WRITEBACK_CACHE;
            self.writeback.store(true, Ordering::Relaxed);
        }

        // The guest offers HAS_INODE_DAX when mounted `dax=inode`; taking it is what makes it
        // honour ATTR_DAX on the entries below. Without a floor configured, decline it and the
        // mount option alone decides (`always` maps every file, `inode` none).
        if self.cfg.dax_inode_min.is_some() && capable.contains(FsOptions::HAS_INODE_DAX) {
            opts |= FsOptions::HAS_INODE_DAX;
        }
        if capable.contains(FsOptions::SUBMOUNTS) {
            opts |= FsOptions::SUBMOUNTS;
            self.announce_submounts.store(true, Ordering::Relaxed);
        }

        // A cache=always share's tree cannot change behind the guest's back, so let it skip
        // OPENDIR and RELEASEDIR for every directory and use the kernel's own
        // FOPEN_KEEP_CACHE|FOPEN_CACHE_DIR defaults — two fewer round trips per directory per
        // pass over the tree. cache=auto keeps them: the OPENDIR is where the kernel drops a
        // directory's cached listing.
        if matches!(self.cfg.cache_policy, CachePolicy::Always)
            && capable.contains(FsOptions::ZERO_MESSAGE_OPENDIR)
        {
            opts |= FsOptions::ZERO_MESSAGE_OPENDIR;
            self.zero_message_opendir.store(true, Ordering::Relaxed);
        }

        Ok(opts)
    }

    fn destroy(&self) {
        self.handles.write().unwrap().clear();
        self.inodes.write().unwrap().clear();
    }

    fn statfs(&self, _ctx: Context, inode: Inode) -> io::Result<libc::statvfs64> {
        let data = self
            .inodes
            .read()
            .unwrap()
            .get(&inode)
            .cloned()
            .ok_or_else(ebadf)?;

        let mut out = MaybeUninit::<libc::statvfs64>::zeroed();

        // Safe because this will only modify `out` and we check the return value.
        let res = unsafe { libc::fstatvfs64(data.file.as_raw_fd(), out.as_mut_ptr()) };
        if res == 0 {
            // Safe because the kernel guarantees that `out` has been initialized.
            Ok(unsafe { out.assume_init() })
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn lookup(&self, _ctx: Context, parent: Inode, name: &CStr) -> io::Result<Entry> {
        // A lookup that fails changes nothing: the worker may serve it again.
        self.do_lookup(parent, name, true).inspect_err(|e| {
            if fd_pressure::is_starved(e) {
                fd_pressure::starved();
            }
        })
    }

    fn forget(&self, _ctx: Context, inode: Inode, count: u64) {
        let mut inodes = self.inodes.write().unwrap();

        forget_one(&mut inodes, inode, count)
    }

    fn batch_forget(&self, _ctx: Context, requests: Vec<(Inode, u64)>) {
        let mut inodes = self.inodes.write().unwrap();

        for (inode, count) in requests {
            forget_one(&mut inodes, inode, count)
        }
    }

    fn opendir(
        &self,
        _ctx: Context,
        inode: Inode,
        flags: u32,
    ) -> io::Result<(Option<Handle>, OpenOptions)> {
        if self.zero_message_opendir.load(Ordering::Relaxed) {
            // Declining OPENDIR is what actually stops it: `fuse_file_open` (fs/fuse/file.c)
            // sets `fc->no_opendir` on ENOSYS and sends no further OPENDIR or RELEASEDIR on
            // this connection. Advertising FUSE_NO_OPENDIR_SUPPORT only says we may do so.
            return Err(io::Error::from_raw_os_error(libc::ENOSYS));
        }
        self.do_open(inode, false, flags | (libc::O_DIRECTORY as u32))
    }

    fn releasedir(
        &self,
        _ctx: Context,
        inode: Inode,
        _flags: u32,
        handle: Handle,
    ) -> io::Result<()> {
        if self.zero_message_opendir.load(Ordering::Relaxed) {
            return Ok(());
        }
        self.do_release(inode, handle)
    }

    fn mkdir(
        &self,
        ctx: Context,
        parent: Inode,
        name: &CStr,
        mode: u32,
        umask: u32,
        extensions: Extensions,
    ) -> io::Result<Entry> {
        if extensions.secctx.is_some() {
            unimplemented!("SECURITY_CTX is not supported and should not be used by the guest");
        }

        let (_uid, _gid) = self.set_creds(ctx.uid, ctx.gid)?;
        let data = self
            .inodes
            .read()
            .unwrap()
            .get(&parent)
            .cloned()
            .ok_or_else(ebadf)?;

        // Safe because this doesn't modify any memory and we check the return value.
        let res = unsafe { libc::mkdirat(data.file.as_raw_fd(), name.as_ptr(), mode & !umask) };
        if res == 0 {
            self.do_lookup(parent, name, false)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn rmdir(&self, _ctx: Context, parent: Inode, name: &CStr) -> io::Result<()> {
        self.do_unlink(parent, name, libc::AT_REMOVEDIR)
    }

    fn readdir<F>(
        &self,
        _ctx: Context,
        inode: Inode,
        handle: Handle,
        size: u32,
        offset: u64,
        mut add_entry: F,
    ) -> io::Result<()>
    where
        F: FnMut(DirEntry) -> io::Result<usize>,
    {
        self.do_readdir(inode, handle, size, offset, |dir_entry, _| {
            add_entry(dir_entry)
        })
    }

    fn readdirplus<F>(
        &self,
        _ctx: Context,
        inode: Inode,
        handle: Handle,
        size: u32,
        offset: u64,
        mut add_entry: F,
    ) -> io::Result<()>
    where
        F: FnMut(DirEntry, Entry) -> io::Result<usize>,
    {
        // Listed without attributes, as the guest takes an inode 0: it counts no lookup for
        // it, and looks the name up itself when it needs one.
        let bare = || Entry {
            inode: 0,
            generation: 0,
            // Safe because an all-zero `stat64` is a valid value.
            attr: unsafe { mem::zeroed() },
            attr_flags: 0,
            attr_timeout: Duration::ZERO,
            entry_timeout: Duration::ZERO,
        };
        self.do_readdir(inode, handle, size, offset, |dir_entry, name| {
            // `.` and `..` are listed bare: `..` of the root is outside the share.
            if dir_entry.name == b"." || dir_entry.name == b".." {
                return add_entry(dir_entry, bare());
            }
            // So is an entry that cannot be looked up, for lack of a descriptor or because it
            // went away: failing the request would end the guest's listing early, and lose
            // the references of the entries already looked up for this reply.
            let entry = self.do_lookup(inode, name, true).unwrap_or_else(|_| bare());
            add_entry(dir_entry, entry)
        })
    }

    fn open(
        &self,
        _ctx: Context,
        inode: Inode,
        kill_priv: bool,
        flags: u32,
    ) -> io::Result<(Option<Handle>, OpenOptions)> {
        self.do_open(inode, kill_priv, flags)
    }

    fn release(
        &self,
        _ctx: Context,
        inode: Inode,
        _flags: u32,
        handle: Handle,
        _flush: bool,
        _flock_release: bool,
        _lock_owner: Option<u64>,
    ) -> io::Result<()> {
        self.do_release(inode, handle)
    }

    fn create(
        &self,
        ctx: Context,
        parent: Inode,
        name: &CStr,
        mode: u32,
        kill_priv: bool,
        flags: u32,
        umask: u32,
        extensions: Extensions,
    ) -> io::Result<(Entry, Option<Handle>, OpenOptions)> {
        if extensions.secctx.is_some() {
            unimplemented!("SECURITY_CTX is not supported and should not be used by the guest");
        }

        let (_uid, _gid) = self.set_creds(ctx.uid, ctx.gid)?;
        let _killpriv_guard = if kill_priv {
            drop_effective_cap(Capability::CAP_FSETID)?
        } else {
            None
        };

        let data = self
            .inodes
            .read()
            .unwrap()
            .get(&parent)
            .cloned()
            .ok_or_else(ebadf)?;

        // Safe because this doesn't modify any memory and we check the return value. We don't
        // really check `flags` because if the kernel can't handle poorly specified flags then we
        // have much bigger problems.
        let fd = unsafe {
            libc::openat(
                data.file.as_raw_fd(),
                name.as_ptr(),
                flags as i32 | libc::O_CREAT | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                mode & !(umask & 0o777),
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        // Safe because we just opened this fd.
        let file = RwLock::new(unsafe { File::from_raw_fd(fd) });

        let entry = self.do_lookup(parent, name, false)?;

        let handle = self.next_handle.fetch_add(1, Ordering::Relaxed);
        let data = HandleData {
            inode: entry.inode,
            file,
            exported: Default::default(),
        };

        self.handles.write().unwrap().insert(handle, Arc::new(data));

        let mut opts = OpenOptions::empty();
        match self.cfg.cache_policy {
            CachePolicy::Never => opts |= OpenOptions::DIRECT_IO,
            CachePolicy::Always => opts |= OpenOptions::KEEP_CACHE,
            _ => {}
        };

        Ok((entry, Some(handle), opts))
    }

    fn unlink(&self, _ctx: Context, parent: Inode, name: &CStr) -> io::Result<()> {
        self.do_unlink(parent, name, 0)
    }

    fn read<W: io::Write + ZeroCopyWriter>(
        &self,
        _ctx: Context,
        inode: Inode,
        handle: Handle,
        mut w: W,
        size: u32,
        offset: u64,
        _lock_owner: Option<u64>,
        _flags: u32,
    ) -> io::Result<usize> {
        debug!("read: {inode:?}");
        let data = self
            .handles
            .read()
            .unwrap()
            .get(&handle)
            .filter(|hd| hd.inode == inode)
            .cloned()
            .ok_or_else(ebadf)?;

        // This is safe because write_from uses positional reads, so the underlying file descriptor
        // offset is not affected by this operation.
        let f = data.file.read().unwrap();
        w.write_from(&f, size as usize, offset)
    }

    fn write<R: io::Read + ZeroCopyReader>(
        &self,
        _ctx: Context,
        inode: Inode,
        handle: Handle,
        mut r: R,
        size: u32,
        offset: u64,
        _lock_owner: Option<u64>,
        _delayed_write: bool,
        kill_priv: bool,
        _flags: u32,
    ) -> io::Result<usize> {
        let _killpriv_guard = if kill_priv {
            // We need to drop FSETID during a write so that the kernel will remove setuid
            // or setgid bits from the file if it was written to by someone other than the
            // owner.
            drop_effective_cap(Capability::CAP_FSETID)?
        } else {
            None
        };

        let data = self
            .handles
            .read()
            .unwrap()
            .get(&handle)
            .filter(|hd| hd.inode == inode)
            .cloned()
            .ok_or_else(ebadf)?;

        // This is safe because read_to uses positional writes, so the underlying file descriptor
        // offset is not affected by this operation.
        let f = data.file.read().unwrap();
        r.read_to(&f, size as usize, offset)
    }

    fn getattr(
        &self,
        _ctx: Context,
        inode: Inode,
        _handle: Option<Handle>,
    ) -> io::Result<(libc::stat64, Duration)> {
        self.do_getattr(inode)
    }

    fn setattr(
        &self,
        _ctx: Context,
        inode: Inode,
        attr: libc::stat64,
        handle: Option<Handle>,
        valid: SetattrValid,
    ) -> io::Result<(libc::stat64, Duration)> {
        let inode_data = self
            .inodes
            .read()
            .unwrap()
            .get(&inode)
            .cloned()
            .ok_or_else(ebadf)?;

        enum Data {
            Handle(RawFd),
            ProcPath(FdName),
        }

        // If we have a handle then use it otherwise get a new fd from the inode.
        let data = if let Some(handle) = handle {
            let hd = self
                .handles
                .read()
                .unwrap()
                .get(&handle)
                .filter(|hd| hd.inode == inode)
                .cloned()
                .ok_or_else(ebadf)?;

            let fd = hd.file.write().unwrap().as_raw_fd();
            Data::Handle(fd)
        } else {
            let pathname = FdName::new(inode_data.file.as_raw_fd());
            Data::ProcPath(pathname)
        };

        if valid.contains(SetattrValid::MODE) {
            // Safe because this doesn't modify any memory and we check the return value.
            let res = unsafe {
                match data {
                    Data::Handle(fd) => libc::fchmod(fd, attr.st_mode),
                    Data::ProcPath(ref p) => {
                        libc::fchmodat(self.proc_self_fd.as_raw_fd(), p.as_ptr(), attr.st_mode, 0)
                    }
                }
            };
            if res < 0 {
                return Err(io::Error::last_os_error());
            }
        }

        if valid.intersects(SetattrValid::UID | SetattrValid::GID) {
            let uid = if valid.contains(SetattrValid::UID) {
                attr.st_uid
            } else {
                // Cannot use -1 here because these are unsigned values.
                u32::MAX
            };
            let gid = if valid.contains(SetattrValid::GID) {
                attr.st_gid
            } else {
                // Cannot use -1 here because these are unsigned values.
                u32::MAX
            };

            // Safe because this is a constant value and a valid C string.
            let empty = unsafe { CStr::from_bytes_with_nul_unchecked(EMPTY_CSTR) };

            // Safe because this doesn't modify any memory and we check the return value.
            let res = unsafe {
                libc::fchownat(
                    inode_data.file.as_raw_fd(),
                    empty.as_ptr(),
                    uid,
                    gid,
                    libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if res < 0 {
                return Err(io::Error::last_os_error());
            }
        }

        if valid.contains(SetattrValid::SIZE) {
            // Safe because this doesn't modify any memory and we check the return value.
            let res = match data {
                Data::Handle(fd) => unsafe { libc::ftruncate(fd, attr.st_size) },
                _ => {
                    // There is no `ftruncateat` so we need to get a new fd and truncate it.
                    let f = self.open_inode(inode, libc::O_NONBLOCK | libc::O_RDWR)?;
                    unsafe { libc::ftruncate(f.as_raw_fd(), attr.st_size) }
                }
            };
            if res < 0 {
                return Err(io::Error::last_os_error());
            }
        }

        if valid.intersects(SetattrValid::ATIME | SetattrValid::MTIME) {
            let mut tvs = [
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_OMIT,
                },
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_OMIT,
                },
            ];

            if valid.contains(SetattrValid::ATIME_NOW) {
                tvs[0].tv_nsec = libc::UTIME_NOW;
            } else if valid.contains(SetattrValid::ATIME) {
                tvs[0].tv_sec = attr.st_atime;
                tvs[0].tv_nsec = attr.st_atime_nsec;
            }

            if valid.contains(SetattrValid::MTIME_NOW) {
                tvs[1].tv_nsec = libc::UTIME_NOW;
            } else if valid.contains(SetattrValid::MTIME) {
                tvs[1].tv_sec = attr.st_mtime;
                tvs[1].tv_nsec = attr.st_mtime_nsec;
            }

            // Safe because this doesn't modify any memory and we check the return value.
            let res = match data {
                Data::Handle(fd) => unsafe { libc::futimens(fd, tvs.as_ptr()) },
                Data::ProcPath(ref p) => unsafe {
                    libc::utimensat(self.proc_self_fd.as_raw_fd(), p.as_ptr(), tvs.as_ptr(), 0)
                },
            };
            if res < 0 {
                return Err(io::Error::last_os_error());
            }
        }

        self.do_getattr(inode)
    }

    fn rename(
        &self,
        _ctx: Context,
        olddir: Inode,
        oldname: &CStr,
        newdir: Inode,
        newname: &CStr,
        flags: u32,
    ) -> io::Result<()> {
        let old_inode = self
            .inodes
            .read()
            .unwrap()
            .get(&olddir)
            .cloned()
            .ok_or_else(ebadf)?;
        let new_inode = self
            .inodes
            .read()
            .unwrap()
            .get(&newdir)
            .cloned()
            .ok_or_else(ebadf)?;

        // Safe because this doesn't modify any memory and we check the return value.
        // TODO: Switch to libc::renameat2 once https://github.com/rust-lang/libc/pull/1508 lands
        // and we have glibc 2.28.
        let res = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                old_inode.file.as_raw_fd(),
                oldname.as_ptr(),
                new_inode.file.as_raw_fd(),
                newname.as_ptr(),
                flags,
            )
        };
        if res == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn mknod(
        &self,
        ctx: Context,
        parent: Inode,
        name: &CStr,
        mode: u32,
        rdev: u32,
        umask: u32,
        extensions: Extensions,
    ) -> io::Result<Entry> {
        if extensions.secctx.is_some() {
            unimplemented!("SECURITY_CTX is not supported and should not be used by the guest");
        }

        let (_uid, _gid) = self.set_creds(ctx.uid, ctx.gid)?;
        let data = self
            .inodes
            .read()
            .unwrap()
            .get(&parent)
            .cloned()
            .ok_or_else(ebadf)?;

        // Safe because this doesn't modify any memory and we check the return value.
        let res = unsafe {
            libc::mknodat(
                data.file.as_raw_fd(),
                name.as_ptr(),
                (mode & !umask) as libc::mode_t,
                u64::from(rdev),
            )
        };

        if res < 0 {
            Err(io::Error::last_os_error())
        } else {
            self.do_lookup(parent, name, false)
        }
    }

    fn link(
        &self,
        _ctx: Context,
        inode: Inode,
        newparent: Inode,
        newname: &CStr,
    ) -> io::Result<Entry> {
        let data = self
            .inodes
            .read()
            .unwrap()
            .get(&inode)
            .cloned()
            .ok_or_else(ebadf)?;
        let new_inode = self
            .inodes
            .read()
            .unwrap()
            .get(&newparent)
            .cloned()
            .ok_or_else(ebadf)?;

        let procname = FdName::new(data.file.as_raw_fd());

        // Safe because this doesn't modify any memory and we check the return value.
        let res = unsafe {
            libc::linkat(
                self.proc_self_fd.as_raw_fd(),
                procname.as_ptr(),
                new_inode.file.as_raw_fd(),
                newname.as_ptr(),
                libc::AT_SYMLINK_FOLLOW,
            )
        };
        if res == 0 {
            self.do_lookup(newparent, newname, false)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn symlink(
        &self,
        ctx: Context,
        linkname: &CStr,
        parent: Inode,
        name: &CStr,
        extensions: Extensions,
    ) -> io::Result<Entry> {
        // Set security context on symlink.
        if extensions.secctx.is_some() {
            unimplemented!("SECURITY_CTX is not supported and should not be used by the guest");
        }

        let (_uid, _gid) = self.set_creds(ctx.uid, ctx.gid)?;
        let data = self
            .inodes
            .read()
            .unwrap()
            .get(&parent)
            .cloned()
            .ok_or_else(ebadf)?;

        // Safe because this doesn't modify any memory and we check the return value.
        let res =
            unsafe { libc::symlinkat(linkname.as_ptr(), data.file.as_raw_fd(), name.as_ptr()) };
        if res == 0 {
            self.do_lookup(parent, name, false)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn readlink(&self, _ctx: Context, inode: Inode) -> io::Result<Vec<u8>> {
        let data = self
            .inodes
            .read()
            .unwrap()
            .get(&inode)
            .cloned()
            .ok_or_else(ebadf)?;

        let mut buf = vec![0; libc::PATH_MAX as usize];

        // Safe because this is a constant value and a valid C string.
        let empty = unsafe { CStr::from_bytes_with_nul_unchecked(EMPTY_CSTR) };

        // Safe because this will only modify the contents of `buf` and we check the return value.
        let res = unsafe {
            libc::readlinkat(
                data.file.as_raw_fd(),
                empty.as_ptr(),
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
            )
        };
        if res < 0 {
            return Err(io::Error::last_os_error());
        }

        buf.resize(res as usize, 0);
        Ok(buf)
    }

    fn flush(
        &self,
        _ctx: Context,
        inode: Inode,
        handle: Handle,
        _lock_owner: u64,
    ) -> io::Result<()> {
        // ENOSYS makes the guest stop sending FLUSH for the life of the mount (`fc->no_flush`);
        // a plain success would still cost a round trip per close.
        if self.cfg.no_sync {
            return Err(io::Error::from_raw_os_error(libc::ENOSYS));
        }
        let data = self
            .handles
            .read()
            .unwrap()
            .get(&handle)
            .filter(|hd| hd.inode == inode)
            .cloned()
            .ok_or_else(ebadf)?;

        // Since this method is called whenever an fd is closed in the client, we can emulate that
        // behavior by doing the same thing (dup-ing the fd and then immediately closing it). Safe
        // because this doesn't modify any memory and we check the return values.
        unsafe {
            let newfd = libc::dup(data.file.write().unwrap().as_raw_fd());
            if newfd < 0 {
                return Err(io::Error::last_os_error());
            }

            if libc::close(newfd) < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }
    }

    fn fsync(&self, _ctx: Context, inode: Inode, datasync: bool, handle: Handle) -> io::Result<()> {
        // As in `flush`: ENOSYS sets `fc->no_fsync`, so the guest never asks again.
        if self.cfg.no_sync {
            return Err(io::Error::from_raw_os_error(libc::ENOSYS));
        }
        let data = self
            .handles
            .read()
            .unwrap()
            .get(&handle)
            .filter(|hd| hd.inode == inode)
            .cloned()
            .ok_or_else(ebadf)?;

        let fd = data.file.write().unwrap().as_raw_fd();

        fsync_fd(fd, datasync)
    }

    fn fsyncdir(
        &self,
        ctx: Context,
        inode: Inode,
        datasync: bool,
        handle: Handle,
    ) -> io::Result<()> {
        // As in `flush`: ENOSYS sets `fc->no_fsyncdir`, so the guest never asks again.
        if self.cfg.no_sync {
            return Err(io::Error::from_raw_os_error(libc::ENOSYS));
        }
        if self.zero_message_opendir.load(Ordering::Relaxed) {
            // No OPENDIR, so no handle: reach the directory through the inode instead.
            let dir = self.open_inode(inode, libc::O_RDONLY | libc::O_DIRECTORY)?;
            return fsync_fd(dir.as_raw_fd(), datasync);
        }
        self.fsync(ctx, inode, datasync, handle)
    }

    fn access(&self, ctx: Context, inode: Inode, mask: u32) -> io::Result<()> {
        let data = self
            .inodes
            .read()
            .unwrap()
            .get(&inode)
            .cloned()
            .ok_or_else(ebadf)?;

        let st = stat(&data.file)?;
        let mode = mask as i32 & (libc::R_OK | libc::W_OK | libc::X_OK);

        if mode == libc::F_OK {
            // The file exists since we were able to call `stat(2)` on it.
            return Ok(());
        }

        // We use ctx.uid/ctx.gid for these checks, but when idmapped mounts
        // support is enabled on the guest side, it means that "default_permissions"
        // flag is set on virtiofs mount and FUSE_ACCESS request should never be
        // sent to the userspace. Please, refer to the kernel commit
        // ("fs/fuse: warn if fuse_access is called when idmapped mounts are allowed").
        // In case when idmapped mounts are not enabled we are good to rely on ctx.uid/ctx.gid values.

        if (mode & libc::R_OK) != 0
            && ctx.uid != 0
            && (st.st_uid != ctx.uid || st.st_mode & 0o400 == 0)
            && (st.st_gid != ctx.gid || st.st_mode & 0o040 == 0)
            && st.st_mode & 0o004 == 0
        {
            return Err(io::Error::from_raw_os_error(libc::EACCES));
        }

        if (mode & libc::W_OK) != 0
            && ctx.uid != 0
            && (st.st_uid != ctx.uid || st.st_mode & 0o200 == 0)
            && (st.st_gid != ctx.gid || st.st_mode & 0o020 == 0)
            && st.st_mode & 0o002 == 0
        {
            return Err(io::Error::from_raw_os_error(libc::EACCES));
        }

        // root can only execute something if it is executable by one of the owner, the group, or
        // everyone.
        if (mode & libc::X_OK) != 0
            && (ctx.uid != 0 || st.st_mode & 0o111 == 0)
            && (st.st_uid != ctx.uid || st.st_mode & 0o100 == 0)
            && (st.st_gid != ctx.gid || st.st_mode & 0o010 == 0)
            && st.st_mode & 0o001 == 0
        {
            return Err(io::Error::from_raw_os_error(libc::EACCES));
        }

        Ok(())
    }

    fn setxattr(
        &self,
        _ctx: Context,
        inode: Inode,
        name: &CStr,
        value: &[u8],
        flags: u32,
    ) -> io::Result<()> {
        if !self.cfg.xattr {
            return Err(io::Error::from_raw_os_error(libc::ENOSYS));
        }

        // The f{set,get,remove,list}xattr functions don't work on an fd opened with `O_PATH` so we
        // need to get a new fd. This doesn't work for symlinks, so we use the l* family of
        // functions in that case.
        let res = match self.open_inode_or_path(inode, libc::O_RDONLY | libc::O_NONBLOCK)? {
            FileOrLink::File(file) => {
                // Safe because this doesn't modify any memory and we check the return value.
                unsafe {
                    libc::fsetxattr(
                        file.as_raw_fd(),
                        name.as_ptr(),
                        value.as_ptr() as *const libc::c_void,
                        value.len(),
                        flags as libc::c_int,
                    )
                }
            }
            FileOrLink::Link(link) => {
                // Safe because this doesn't modify any memory and we check the return value.
                unsafe {
                    libc::lsetxattr(
                        link.as_ptr(),
                        name.as_ptr(),
                        value.as_ptr() as *const libc::c_void,
                        value.len(),
                        flags as libc::c_int,
                    )
                }
            }
        };

        if res == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn getxattr(
        &self,
        _ctx: Context,
        inode: Inode,
        name: &CStr,
        size: u32,
    ) -> io::Result<GetxattrReply> {
        if !self.cfg.xattr {
            return Err(io::Error::from_raw_os_error(libc::ENOSYS));
        }

        let mut buf = vec![0; size as usize];

        // The f{set,get,remove,list}xattr functions don't work on an fd opened with `O_PATH` so we
        // need to get a new fd. This doesn't work for symlinks, so we use the l* family of
        // functions in that case.
        let res = match self.open_inode_or_path(inode, libc::O_RDONLY | libc::O_NONBLOCK)? {
            FileOrLink::File(file) => {
                // Safe because this will only modify the contents of `buf`.
                unsafe {
                    libc::fgetxattr(
                        file.as_raw_fd(),
                        name.as_ptr(),
                        buf.as_mut_ptr() as *mut libc::c_void,
                        size as libc::size_t,
                    )
                }
            }
            FileOrLink::Link(link) => {
                // Safe because this will only modify the contents of `buf`.
                unsafe {
                    libc::lgetxattr(
                        link.as_ptr(),
                        name.as_ptr(),
                        buf.as_mut_ptr() as *mut libc::c_void,
                        size as libc::size_t,
                    )
                }
            }
        };

        if res < 0 {
            return Err(io::Error::last_os_error());
        }

        if size == 0 {
            Ok(GetxattrReply::Count(res as u32))
        } else {
            buf.resize(res as usize, 0);
            Ok(GetxattrReply::Value(buf))
        }
    }

    fn listxattr(&self, _ctx: Context, inode: Inode, size: u32) -> io::Result<ListxattrReply> {
        if !self.cfg.xattr {
            return Err(io::Error::from_raw_os_error(libc::ENOSYS));
        }

        let mut buf = vec![0; size as usize];

        // The f{set,get,remove,list}xattr functions don't work on an fd opened with `O_PATH` so we
        // need to get a new fd. This doesn't work for symlinks, so we use the l* family of
        // functions in that case.
        let res = match self.open_inode_or_path(inode, libc::O_RDONLY | libc::O_NONBLOCK)? {
            FileOrLink::File(file) => {
                // Safe because this will only modify the contents of `buf`.
                unsafe {
                    libc::flistxattr(
                        file.as_raw_fd(),
                        buf.as_mut_ptr() as *mut libc::c_char,
                        size as libc::size_t,
                    )
                }
            }
            FileOrLink::Link(link) => unsafe {
                libc::llistxattr(
                    link.as_ptr(),
                    buf.as_mut_ptr() as *mut libc::c_char,
                    size as libc::size_t,
                )
            },
        };
        if res < 0 {
            return Err(io::Error::last_os_error());
        }

        if size == 0 {
            Ok(ListxattrReply::Count(res as u32))
        } else {
            buf.resize(res as usize, 0);
            Ok(ListxattrReply::Names(buf))
        }
    }

    fn removexattr(&self, _ctx: Context, inode: Inode, name: &CStr) -> io::Result<()> {
        if !self.cfg.xattr {
            return Err(io::Error::from_raw_os_error(libc::ENOSYS));
        }

        // The f{set,get,remove,list}xattr functions don't work on an fd opened with `O_PATH` so we
        // need to get a new fd. This doesn't work for symlinks, so we use the l* family of
        // functions in that case.
        let res = match self.open_inode_or_path(inode, libc::O_RDONLY | libc::O_NONBLOCK)? {
            FileOrLink::File(file) => {
                // Safe because this doesn't modify any memory and we check the return value.
                unsafe { libc::fremovexattr(file.as_raw_fd(), name.as_ptr()) }
            }
            FileOrLink::Link(link) => {
                // Safe because this doesn't modify any memory and we check the return value.
                unsafe { libc::lremovexattr(link.as_ptr(), name.as_ptr()) }
            }
        };

        if res == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn fallocate(
        &self,
        _ctx: Context,
        inode: Inode,
        handle: Handle,
        mode: u32,
        offset: u64,
        length: u64,
    ) -> io::Result<()> {
        let data = self
            .handles
            .read()
            .unwrap()
            .get(&handle)
            .filter(|hd| hd.inode == inode)
            .cloned()
            .ok_or_else(ebadf)?;

        let fd = data.file.write().unwrap().as_raw_fd();
        // Safe because this doesn't modify any memory and we check the return value.
        let res = unsafe {
            libc::fallocate64(
                fd,
                mode as libc::c_int,
                offset as libc::off64_t,
                length as libc::off64_t,
            )
        };
        if res == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn lseek(
        &self,
        _ctx: Context,
        inode: Inode,
        handle: Handle,
        offset: u64,
        whence: u32,
    ) -> io::Result<u64> {
        let data = self
            .handles
            .read()
            .unwrap()
            .get(&handle)
            .filter(|hd| hd.inode == inode)
            .cloned()
            .ok_or_else(ebadf)?;

        let fd = data.file.write().unwrap().as_raw_fd();

        // Safe because this doesn't modify any memory and we check the return value.
        let res = unsafe { libc::lseek(fd, offset as libc::off64_t, whence as libc::c_int) };
        if res < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(res as u64)
        }
    }

    fn copyfilerange(
        &self,
        _ctx: Context,
        inode_in: Inode,
        handle_in: Handle,
        offset_in: u64,
        inode_out: Inode,
        handle_out: Handle,
        offset_out: u64,
        len: u64,
        flags: u64,
    ) -> io::Result<usize> {
        let data_in = self
            .handles
            .read()
            .unwrap()
            .get(&handle_in)
            .filter(|hd| hd.inode == inode_in)
            .cloned()
            .ok_or_else(ebadf)?;

        // Take just a read lock as we're not going to alter the file descriptor offset.
        let fd_in = data_in.file.read().unwrap().as_raw_fd();

        let data_out = self
            .handles
            .read()
            .unwrap()
            .get(&handle_out)
            .filter(|hd| hd.inode == inode_out)
            .cloned()
            .ok_or_else(ebadf)?;

        // Take just a read lock as we're not going to alter the file descriptor offset.
        let fd_out = data_out.file.read().unwrap().as_raw_fd();

        // Safe because this will only modify `offset_in` and `offset_out` and we check
        // the return value.
        let res = unsafe {
            libc::copy_file_range(
                fd_in,
                &mut (offset_in as i64) as &mut _ as *mut _,
                fd_out,
                &mut (offset_out as i64) as &mut _ as *mut _,
                len.try_into().unwrap(),
                flags.try_into().unwrap(),
            )
        };
        if res < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(res as usize)
        }
    }

    fn setupmapping(
        &self,
        _ctx: Context,
        inode: Inode,
        _handle: Handle,
        foffset: u64,
        len: u64,
        flags: u64,
        moffset: u64,
        host_shm_base: u64,
        shm_size: u64,
    ) -> io::Result<()> {
        let want_write = (flags & fuse::SetupmappingFlags::WRITE.bits()) != 0;
        let prot_flags = if want_write {
            libc::PROT_READ | libc::PROT_WRITE
        } else {
            libc::PROT_READ
        };

        if (moffset + len) > shm_size {
            return Err(einval());
        }

        let addr = host_shm_base + moffset;

        debug!("setupmapping: ino {inode:?} addr={addr:x} len={len}");

        // The guest passes fh = u64::MAX (no handle) for DAX mappings, so serve the
        // window from an fd already open on this inode rather than reopening it by
        // path. A reopen re-derives access from the inode's current mode bits, so a
        // file the guest opened writable and then chmod'd read-only (0444) can no
        // longer be mapped writable — the reopen fails with EACCES even though the
        // open fd is still valid, which POSIX keeps working. git's incremental fetch
        // is exactly this: it rewrites its 0444 temp pack's header through an O_RDWR
        // fd it keeps open, and under DAX that in-place write is serviced through a
        // writable mapping — the reopen turned it into EACCES (and a guest MAP_SHARED
        // store into SIGBUS). Any open fd of the right access mode for the inode
        // establishes the same page-cache mapping; reopen only when none is open
        // (e.g. a read mapping after the file was closed), where O_RDONLY is fine.
        let open_handle = {
            let handles = self.handles.read().unwrap();
            handles
                .values()
                .find(|hd| {
                    if hd.inode != inode {
                        return false;
                    }
                    let fd = hd.file.read().unwrap().as_raw_fd();
                    // On an F_GETFL error (-1) acc is O_ACCMODE, matching neither arm below,
                    // so this handle is passed over and the reopen fallback takes it.
                    let acc = unsafe { libc::fcntl(fd, libc::F_GETFL) } & libc::O_ACCMODE;
                    if want_write {
                        acc == libc::O_RDWR
                    } else {
                        acc == libc::O_RDONLY || acc == libc::O_RDWR
                    }
                })
                .cloned()
        };
        let reopened;
        let fd = match &open_handle {
            // The File lives in the Arc for the rest of this call, so the fd from the
            // dropped read guard stays valid across the mmap.
            Some(hd) => hd.file.read().unwrap().as_raw_fd(),
            None => {
                reopened = self.open_inode(
                    inode,
                    if want_write {
                        libc::O_RDWR
                    } else {
                        libc::O_RDONLY
                    },
                )?;
                reopened.as_raw_fd()
            }
        };

        let ret = unsafe {
            libc::mmap(
                addr as *mut libc::c_void,
                len as usize,
                prot_flags,
                libc::MAP_SHARED | libc::MAP_FIXED,
                fd,
                foffset as libc::off_t,
            )
        };
        if std::ptr::eq(ret, libc::MAP_FAILED) {
            return Err(io::Error::last_os_error());
        }

        Ok(())
    }

    fn removemapping(
        &self,
        _ctx: Context,
        requests: Vec<fuse::RemovemappingOne>,
        host_shm_base: u64,
        shm_size: u64,
    ) -> io::Result<()> {
        for req in &requests {
            if req
                .moffset
                .checked_add(req.len)
                .is_none_or(|end| end > shm_size)
            {
                return Err(einval());
            }
        }
        // The guest reclaims DAX ranges in batches; each range torn down is one mmap over
        // the window and one KVM invalidation of that guest-physical span. Adjacent ranges
        // in a batch are torn down with a single call.
        for (moffset, len) in merge_mappings(&requests) {
            let addr = host_shm_base + moffset;
            debug!("removemapping: addr={addr:x} len={len}");
            let ret = unsafe {
                libc::mmap(
                    addr as *mut libc::c_void,
                    len as usize,
                    libc::PROT_NONE,
                    libc::MAP_ANONYMOUS | libc::MAP_PRIVATE | libc::MAP_FIXED,
                    -1,
                    0_i64,
                )
            };
            if std::ptr::eq(ret, libc::MAP_FAILED) {
                return Err(io::Error::last_os_error());
            }
        }

        Ok(())
    }

    fn ioctl(
        &self,
        _ctx: Context,
        inode: Self::Inode,
        handle: Self::Handle,
        _flags: u32,
        cmd: u32,
        _arg: u64,
        _in_size: u32,
        out_size: u32,
        _exit_code: &Arc<AtomicI32>,
    ) -> io::Result<Vec<u8>> {
        const VIRTIO_IOC_MAGIC: u8 = b'v';

        const VIRTIO_IOC_TYPE_EXPORT_FD: u8 = 1;
        const VIRTIO_IOC_EXPORT_FD_SIZE: usize = 2 * mem::size_of::<u64>();
        const VIRTIO_IOC_EXPORT_FD_REQ: u32 = request_code_read!(
            VIRTIO_IOC_MAGIC,
            VIRTIO_IOC_TYPE_EXPORT_FD,
            VIRTIO_IOC_EXPORT_FD_SIZE
        ) as u32;

        match cmd {
            VIRTIO_IOC_EXPORT_FD_REQ => {
                if out_size as usize != VIRTIO_IOC_EXPORT_FD_SIZE {
                    return Err(einval());
                }

                let mut exports = self
                    .cfg
                    .export_table
                    .as_ref()
                    .ok_or(io::Error::from_raw_os_error(libc::EOPNOTSUPP))?
                    .lock()
                    .unwrap();

                let handles = self.handles.read().unwrap();
                let data = handles
                    .get(&handle)
                    .filter(|hd| hd.inode == inode)
                    .ok_or_else(ebadf)?;

                data.exported.store(true, Ordering::Relaxed);

                let fd = data.file.read().unwrap().try_clone()?;

                exports.insert((self.cfg.export_fsid, handle), fd);

                let mut ret: Vec<_> = self.cfg.export_fsid.to_ne_bytes().into();
                ret.extend_from_slice(&handle.to_ne_bytes());
                Ok(ret)
            }
            // OverlayFS treats ENOTTY as an unsupported lower fileattr query.
            _ => Err(io::Error::from_raw_os_error(libc::ENOTTY)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fstat_and_fdinfo_read_what_statx_reads() {
        // Not /proc itself: its link count changes whenever a process starts or exits.
        for path in ["/", "/proc/version", "/dev/null"] {
            let f = File::open(path).unwrap();
            let (st, st_mnt) = fstat_mnt_id(&f).unwrap();
            // Nothing to compare against without statx.
            let (sx, sx_mnt) = match statx_raw(&f) {
                Err(e) if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) => continue,
                sx => sx.unwrap(),
            };
            // Before Linux 5.8 statx leaves the mount ID unreported, at zero.
            if sx_mnt != 0 {
                assert_eq!(sx_mnt, st_mnt, "{path}");
            }
            assert_eq!(
                (
                    sx.st_dev,
                    sx.st_ino,
                    sx.st_mode,
                    sx.st_nlink,
                    sx.st_uid,
                    sx.st_rdev
                ),
                (
                    st.st_dev,
                    st.st_ino,
                    st.st_mode,
                    st.st_nlink,
                    st.st_uid,
                    st.st_rdev
                ),
                "{path}"
            );
        }
    }

    // A non-zero uid the server can be made to run as, plus a guest
    // uid distinct from it and from root. Both must be mappable when
    // the test runs inside a user namespace (e.g. `buildah unshare`),
    // so keep them inside the conventional 65536-wide subid range.
    const SERVER_UID: libc::uid_t = 1;
    const SERVER_GID: libc::gid_t = 1;
    const GUEST_UID: libc::uid_t = 1000;

    /// Regression test for the `scoped_cred` credential restore.
    ///
    /// The fs server switches the worker thread's effective uid per
    /// request (`ScopedUid`) and restores it on drop. When the server
    /// runs as a non-root user that holds CAP_SETUID — e.g. an
    /// unprivileged daemon granted the capability via systemd's
    /// `AmbientCapabilities=` — restoring to a hardcoded euid 0 (the
    /// old behavior) wedges the thread: the next switch from euid 0 to
    /// a non-zero uid clears its effective capability set, the restore
    /// after that fails EPERM, and the thread is stranded at the guest
    /// uid, failing every later request (including ones for guest
    /// root). Restoring the *previous* euid keeps switching between
    /// non-zero uids only, which never clears the capabilities.
    ///
    /// This drives the real `ScopedUid` through repeated switches and
    /// asserts the thread is left back at the server uid. Credential
    /// changes are per-thread (raw syscalls, by design), so it runs on
    /// a dedicated thread and leaves the rest of the test binary
    /// untouched. It needs CAP_SETUID and the ability to move to a
    /// non-zero uid; without them (a plain `cargo test` as a normal
    /// user) it skips rather than fails.
    #[test]
    fn scoped_uid_restores_server_uid_without_wedging() {
        let outcome = std::thread::spawn(scoped_uid_no_wedge_body)
            .join()
            .expect("worker thread panicked");
        match outcome {
            Ok(()) => {}
            Err(skip) => eprintln!("SKIP scoped_uid_restores_server_uid_without_wedging: {skip}"),
        }
    }

    /// Establish the non-root-with-CAP_SETUID substrate on the current
    /// thread, then exercise `ScopedUid`. `Err(reason)` means the
    /// substrate could not be set up and the test should skip; a real
    /// regression (the thread left wedged) panics via `assert` so the
    /// test fails.
    fn scoped_uid_no_wedge_body() -> Result<(), String> {
        if !has_cap(None, CapSet::Effective, Capability::CAP_SETUID).map_err(|e| e.to_string())? {
            return Err("missing CAP_SETUID (run as root or under a userns with caps)".into());
        }

        // Keep the permitted caps across the upcoming uid change.
        if unsafe { libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0) } != 0 {
            return Err(format!("PR_SET_KEEPCAPS: {}", io::Error::last_os_error()));
        }
        // Per-thread setresgid/setresuid via raw syscalls, mirroring how
        // `scoped_cred` changes only the calling thread's credentials.
        // gid first — once euid is non-zero the right to setgid may be
        // gone. A failure here is a substrate problem (e.g. the target
        // uid is not mapped into the namespace), so it skips.
        if unsafe { libc::syscall(libc::SYS_setresgid, SERVER_GID, SERVER_GID, SERVER_GID) } != 0 {
            return Err(format!("setresgid: {}", io::Error::last_os_error()));
        }
        if unsafe { libc::syscall(libc::SYS_setresuid, SERVER_UID, SERVER_UID, SERVER_UID) } != 0 {
            return Err(format!("setresuid: {}", io::Error::last_os_error()));
        }
        // The euid 0 -> non-zero move cleared the effective set; raise
        // back the caps the server relies on from the retained permitted
        // set. This is the state an AmbientCapabilities= daemon boots in.
        for cap in [Capability::CAP_SETUID, Capability::CAP_SETGID] {
            caps::raise(None, CapSet::Effective, cap).map_err(|e| e.to_string())?;
        }
        assert_eq!(
            unsafe { libc::geteuid() },
            SERVER_UID,
            "precondition: thread should now run as the server uid"
        );

        // From here the substrate is in place: anything wrong below is a
        // real regression and must fail (assert), not skip.
        //
        // The server's per-request switch: a handful as a non-zero guest
        // uid. Two already suffice (the first restore parks euid at the
        // old hardcoded 0, the second switch then clears the caps), but
        // run more so a wedge is unmistakable.
        for i in 0..4 {
            let scoped = ScopedUid::new(GUEST_UID)
                .expect("switching to the guest uid should succeed while caps are held");
            assert_eq!(
                unsafe { libc::geteuid() },
                GUEST_UID,
                "switch #{i} should land on the guest uid"
            );
            drop(scoped);
        }

        assert_eq!(
            unsafe { libc::geteuid() },
            SERVER_UID,
            "worker thread wedged after repeated switches: euid was not restored to \
             the server uid (the scoped_cred Drop regressed to restoring euid 0)"
        );
        Ok(())
    }

    #[test]
    fn unknown_ioctl_returns_enotty() {
        let fs = PassthroughFs::new(Config::default(), Arc::new(InodeAllocator::new())).unwrap();
        let exit_code = Arc::new(AtomicI32::new(0));
        let err = fs
            .ioctl(
                Context {
                    uid: 0,
                    gid: 0,
                    pid: 0,
                },
                0,
                0,
                0,
                u32::MAX,
                0,
                0,
                0,
                &exit_code,
            )
            .unwrap_err();

        assert_eq!(err.raw_os_error(), Some(libc::ENOTTY));
    }

    fn tmp_root() -> String {
        // Unique per call: the tests run in parallel and each roots its own dir.
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "vk-ptf-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.to_str().unwrap().to_owned()
    }

    fn ctx() -> Context {
        Context {
            uid: 0,
            gid: 0,
            pid: 0,
        }
    }

    // Returns the fs alongside its root path so the caller can remove the temp dir.
    fn rooted_fs(negative_timeout: Duration) -> (PassthroughFs, String) {
        let root_dir = tmp_root();
        let cfg = Config {
            root_dir: root_dir.clone(),
            negative_timeout,
            ..Default::default()
        };
        let fs = PassthroughFs::new(cfg, Arc::new(InodeAllocator::new())).unwrap();
        // init() registers the root inode that lookup() traverses from.
        fs.init(FsOptions::empty()).unwrap();
        (fs, root_dir)
    }

    #[test]
    fn readdir_at_eof_does_not_replay_the_cached_buffer() {
        let (fs, root) = rooted_fs(Duration::ZERO);
        std::fs::write(std::path::Path::new(&root).join("entry"), b"").unwrap();
        let handle = fs.opendir(ctx(), fuse::ROOT_ID, 0).unwrap().0.unwrap();
        let mut end = 0;
        fs.do_readdir(fuse::ROOT_ID, handle, 4096, 0, |entry, _| {
            end = entry.offset;
            Ok(1)
        })
        .unwrap();
        assert_ne!(end, 0);
        fs.do_readdir(fuse::ROOT_ID, handle, 4096, end, |_, _| {
            panic!("entry returned past the directory end")
        })
        .unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    /// READDIRPLUS lists `.` and `..` without looking them up: the guest counts no lookup
    /// for them, and `..` of the root is the directory above the share.
    #[test]
    fn readdirplus_does_not_look_up_the_dot_entries() {
        let (fs, root) = rooted_fs(Duration::ZERO);
        std::fs::write(std::path::Path::new(&root).join("entry"), b"").unwrap();
        let handle = fs.opendir(ctx(), fuse::ROOT_ID, 0).unwrap().0.unwrap();

        let mut entries = Vec::new();
        fs.readdirplus(ctx(), fuse::ROOT_ID, handle, 4096, 0, |d, e| {
            entries.push((d.name.to_vec(), e.inode));
            Ok(1)
        })
        .unwrap();
        entries.sort();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0], (b".".to_vec(), 0));
        assert_eq!(entries[1], (b"..".to_vec(), 0));
        assert_eq!(entries[2].0, b"entry");
        assert_ne!(entries[2].1, 0);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Looks up `count` new files of the share's root, `prefix` keeping their names apart.
    fn lookup_new_files(fs: &PassthroughFs, root: &str, prefix: &str, count: u64) -> Vec<Inode> {
        (0..count)
            .map(|i| {
                let name = format!("{prefix}{i}");
                std::fs::write(std::path::Path::new(root).join(&name), b"").unwrap();
                let entry = fs
                    .lookup(ctx(), fuse::ROOT_ID, &CString::new(name).unwrap())
                    .unwrap();
                entry.inode
            })
            .collect()
    }

    /// The count is the process's, and other tests add and drop a few inodes concurrently:
    /// `a` and `b` are equal up to that drift.
    fn assert_held(a: u64, b: u64, what: &str) {
        const OTHERS: u64 = 50;
        assert!(a.abs_diff(b) <= OTHERS, "{what}: {a} vs {b}");
    }

    // Few enough files to stay well under a soft RLIMIT_NOFILE of 1024.
    const HELD_FILES: u64 = 200;

    /// An inode is counted once from its first lookup until the guest has forgotten every
    /// lookup of it, or the share is torn down. One test, as two moving the count by
    /// `HELD_FILES` at once would be each other's drift.
    #[test]
    fn held_inodes_follow_lookups_forgets_and_teardown() {
        let (fs, root) = rooted_fs(Duration::ZERO);
        let before = held_inodes();
        let inodes = lookup_new_files(&fs, &root, "f", HELD_FILES);
        let held = held_inodes();
        assert_held(held, before + HELD_FILES, "after the lookups");

        // A second lookup of a known inode holds no new descriptor.
        for i in 0..HELD_FILES {
            let name = CString::new(format!("f{i}")).unwrap();
            fs.lookup(ctx(), fuse::ROOT_ID, &name).unwrap();
        }
        assert_held(held_inodes(), held, "after looking each up again");

        // Forgetting one of the two lookups keeps the inode.
        let released = fd_pressure::released();
        fs.batch_forget(ctx(), inodes.iter().map(|&i| (i, 1)).collect());
        assert_held(held_inodes(), held, "after forgetting one lookup of two");

        fs.batch_forget(ctx(), inodes.into_iter().map(|i| (i, 1)).collect());
        assert_held(held_inodes() + HELD_FILES, held, "after forgetting both");
        // The released count only grows, whatever other tests look up meanwhile.
        assert!(fd_pressure::released() >= released + HELD_FILES);

        // Tearing the share down releases the inodes its guest never forgot.
        lookup_new_files(&fs, &root, "g", HELD_FILES);
        let held = held_inodes();
        fs.destroy();
        assert_held(held_inodes() + HELD_FILES, held, "after destroy");

        std::fs::remove_dir_all(&root).ok();
    }

    /// Every entry of the share's root through READDIRPLUS from the start: its name and the
    /// inode it came with.
    fn readdirplus_all(fs: &PassthroughFs) -> Vec<(Vec<u8>, Inode)> {
        let handle = fs.opendir(ctx(), fuse::ROOT_ID, 0).unwrap().0.unwrap();
        let mut entries = Vec::new();
        let mut offset = 0;
        loop {
            let before = entries.len();
            fs.readdirplus(ctx(), fuse::ROOT_ID, handle, 4096, offset, |d, e| {
                entries.push((d.name.to_vec(), e.inode));
                offset = d.offset;
                Ok(1)
            })
            .unwrap();
            if entries.len() == before {
                break;
            }
        }
        fs.releasedir(ctx(), fuse::ROOT_ID, 0, handle).unwrap();
        entries
    }

    /// The names a listing must hold: `.`, `..` and `count` files `f<i>`.
    fn listing(count: usize) -> Vec<Vec<u8>> {
        let mut names: Vec<Vec<u8>> = (0..count).map(|i| format!("f{i}").into_bytes()).collect();
        names.extend([b".".to_vec(), b"..".to_vec()]);
        names.sort();
        names
    }

    fn names(entries: &[(Vec<u8>, Inode)]) -> Vec<Vec<u8>> {
        let mut names: Vec<_> = entries.iter().map(|(n, _)| n.clone()).collect();
        names.sort();
        names
    }

    /// Forget every lookup READDIRPLUS made for `entries`.
    fn forget_listed(fs: &PassthroughFs, entries: &[(Vec<u8>, Inode)]) {
        let looked_up = entries
            .iter()
            .filter(|(_, i)| *i != 0)
            .map(|&(_, i)| (i, 1));
        fs.batch_forget(ctx(), looked_up.collect());
    }

    /// Past its cap, a share lists the entries it can no longer look up without attributes
    /// rather than end the listing, and a LOOKUP of one fails with `EMFILE`, marked for the
    /// worker to serve again.
    #[test]
    fn a_share_past_its_cap_lists_every_entry_and_refuses_lookups() {
        const FILES: usize = 20;
        let (mut fs, root) = rooted_fs(Duration::ZERO);
        for i in 0..FILES {
            std::fs::write(std::path::Path::new(&root).join(format!("f{i}")), b"").unwrap();
        }
        fs.max_held = 0;
        let entries = readdirplus_all(&fs);
        assert_eq!(names(&entries), listing(FILES));
        assert!(entries.iter().all(|&(_, inode)| inode == 0), "{entries:?}");
        assert!(
            !fd_pressure::take_starved(),
            "a listing is never served again"
        );

        let err = fs.lookup(ctx(), fuse::ROOT_ID, c"f0").err().unwrap();
        assert_eq!(err.raw_os_error(), Some(libc::EMFILE));
        assert!(fd_pressure::take_starved());
        // An inode already held costs no new descriptor.
        let root_entry = fs.lookup(ctx(), fuse::ROOT_ID, c".").unwrap();
        assert!(!fd_pressure::take_starved());
        fs.forget(ctx(), root_entry.inode, 1);
        // A change already made is looked up past the cap: refusing it would leave the guest
        // without the inode it just made.
        let made = [
            fs.mkdir(ctx(), fuse::ROOT_ID, c"d", 0o755, 0, Extensions::default()),
            fs.symlink(ctx(), c"f0", fuse::ROOT_ID, c"l", Extensions::default()),
            fs.create(
                ctx(),
                fuse::ROOT_ID,
                c"c",
                0o644,
                false,
                libc::O_RDWR as u32,
                0,
                Extensions::default(),
            )
            .map(|(entry, handle, _)| {
                if let Some(h) = handle {
                    fs.release(ctx(), entry.inode, 0, h, false, false, None)
                        .unwrap();
                }
                entry
            }),
        ];
        for entry in made {
            let entry = entry.unwrap();
            assert_ne!(entry.inode, 0);
            fs.forget(ctx(), entry.inode, 1);
        }
        assert!(
            !fd_pressure::take_starved(),
            "a change made is never served again"
        );

        fs.max_held = u64::MAX;
        let entry = fs.lookup(ctx(), fuse::ROOT_ID, c"f0").unwrap();
        assert_ne!(entry.inode, 0);
        fs.forget(ctx(), entry.inode, 1);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn the_cap_is_three_quarters_of_the_soft_limit() {
        assert_eq!(max_held(None), u64::MAX);
        assert_eq!(max_held(Some(4)), 3);
        assert_eq!(max_held(Some(128)), 96);
        assert_eq!(max_held(Some(0)), 0);
    }

    /// Set in the child [`a_share_out_of_descriptors_lists_every_entry`] reruns itself in.
    const LOW_NOFILE_CHILD: &str = "VK_PTF_LOW_NOFILE_CHILD";

    /// Under a soft `RLIMIT_NOFILE` far below the share's file count, READDIRPLUS lists every
    /// entry, up to the cap and past it when the process runs out of descriptors before the
    /// cap, and a LOOKUP that cannot be served fails with `EMFILE`. Lowering the limit is
    /// process-wide, so the test reruns itself alone in a child.
    #[test]
    fn a_share_out_of_descriptors_lists_every_entry() {
        if std::env::var_os(LOW_NOFILE_CHILD).is_none() {
            let module = module_path!().split_once("::").unwrap().1;
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    &format!("{module}::a_share_out_of_descriptors_lists_every_entry"),
                    "--exact",
                    "--test-threads=1",
                    "--nocapture",
                ])
                .env(LOW_NOFILE_CHILD, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success(),
                "the child test failed: {}\n{stdout}",
                out.status
            );
            // A renamed test matches nothing, and libtest passes that too.
            assert!(
                stdout.contains("test result: ok. 1 passed"),
                "the child ran no test:\n{stdout}"
            );
            return;
        }

        const NOFILE: u64 = 128;
        const FILES: usize = 600;
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit and setrlimit only read or write the `rlimit` passed to them.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) }, 0);
        lim.rlim_cur = NOFILE;
        // SAFETY: as above.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) }, 0);

        let (mut fs, root) = rooted_fs(Duration::ZERO);
        assert_eq!(fs.max_held, NOFILE - NOFILE / 4);
        for i in 0..FILES {
            std::fs::write(std::path::Path::new(&root).join(format!("f{i}")), b"").unwrap();
        }

        // Up to the cap.
        let entries = readdirplus_all(&fs);
        assert_eq!(names(&entries), listing(FILES));
        let looked_up = entries.iter().filter(|&&(_, i)| i != 0).count() as u64;
        assert!(
            looked_up > 0 && looked_up < fs.max_held,
            "{looked_up} entries looked up"
        );
        // The cap stopped the lookups, not the limit: the child runs alone, so the count is
        // exact.
        assert_eq!(held_inodes(), fs.max_held);
        let (bare, _) = entries
            .iter()
            .find(|(n, i)| *i == 0 && n.starts_with(b"f"))
            .unwrap();
        let bare = CString::new(bare.clone()).unwrap();
        let err = fs.lookup(ctx(), fuse::ROOT_ID, &bare).err().unwrap();
        assert_eq!(err.raw_os_error(), Some(libc::EMFILE));
        assert!(fd_pressure::take_starved());

        // Once the guest forgets them, the descriptors serve again.
        forget_listed(&fs, &entries);
        let entry = fs.lookup(ctx(), fuse::ROOT_ID, &bare).unwrap();
        fs.forget(ctx(), entry.inode, 1);

        // Out of descriptors before the cap.
        fs.max_held = u64::MAX;
        let entries = readdirplus_all(&fs);
        assert_eq!(names(&entries), listing(FILES));
        assert!(entries.iter().any(|&(_, i)| i == 0));
        let (bare, _) = entries
            .iter()
            .find(|(n, i)| *i == 0 && n.starts_with(b"f"))
            .unwrap();
        let bare = CString::new(bare.clone()).unwrap();
        // Closing the directory freed a descriptor or two: take them back.
        let taken: Vec<File> = std::iter::from_fn(|| File::open("/dev/null").ok()).collect();
        let err = fs.lookup(ctx(), fuse::ROOT_ID, &bare).err().unwrap();
        assert!(fd_pressure::is_starved(&err), "{err}");
        assert!(fd_pressure::take_starved());
        drop(taken);
        forget_listed(&fs, &entries);

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn negative_lookup_caches_miss_when_timeout_set() {
        let timeout = Duration::from_millis(500);
        let (fs, root) = rooted_fs(timeout);

        let entry = fs
            .lookup(
                ctx(),
                fuse::ROOT_ID,
                &CString::new("does-not-exist").unwrap(),
            )
            .unwrap();

        // A zero-inode entry carrying the timeout tells the client to cache the miss.
        assert_eq!(entry.inode, 0);
        assert_eq!(entry.entry_timeout, timeout);
        assert_eq!(entry.attr_timeout, Duration::ZERO);

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn negative_lookup_errors_when_timeout_zero() {
        let (fs, root) = rooted_fs(Duration::ZERO);

        // Entry isn't Debug, so match rather than unwrap_err().
        match fs.lookup(
            ctx(),
            fuse::ROOT_ID,
            &CString::new("does-not-exist").unwrap(),
        ) {
            Ok(_) => panic!("expected ENOENT, got a cached negative entry"),
            Err(err) => assert_eq!(err.raw_os_error(), Some(libc::ENOENT)),
        }

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn only_regular_files_on_filesystems_without_a_flush_close_idle() {
        let (ext, xfs, btrfs, tmpfs) = (0xEF53, 0x5846_5342, 0x9123_683E, 0x0102_1994);
        let (nfs, fuse, overlay, f2fs) = (0x6969, 0x6573_5546, 0x794c_7630, 0xF2F5_2010);
        for magic in [ext, xfs, btrfs, tmpfs] {
            assert!(fs_has_no_flush(magic));
        }
        // btrfs's magic has its high bit set, and reads negative where `f_type` is a signed
        // 32-bit field.
        assert!(fs_has_no_flush(-0x6EDC_97C2_i32 as i64 as u32));
        for magic in [nfs, fuse, overlay, f2fs, 0] {
            assert!(!fs_has_no_flush(magic));
        }

        let (_fs, root) = rooted_fs(Duration::ZERO);
        let path = std::path::Path::new(&root).join("f");
        std::fs::write(&path, b"x").unwrap();
        assert!(is_regular(&File::open(&path).unwrap()));
        assert!(!is_regular(&File::open(&root).unwrap()));
        assert!(!is_regular(&File::open("/dev/null").unwrap()));
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Opens `name` of the share's root with `flags`; whether the reply lets the guest skip
    /// the FLUSH of its closes.
    fn open_skips_flush(fs: &PassthroughFs, name: &str, flags: i32) -> bool {
        let entry = fs
            .lookup(ctx(), fuse::ROOT_ID, &CString::new(name).unwrap())
            .unwrap();
        let (_, opts) = fs.open(ctx(), entry.inode, false, flags as u32).unwrap();
        opts.contains(OpenOptions::NOFLUSH)
    }

    #[test]
    fn a_read_only_open_skips_flush_where_the_host_close_is_idle() {
        let (fs, root) = rooted_fs(Duration::ZERO);
        let path = std::path::Path::new(&root).join("f");
        std::fs::write(&path, b"x").unwrap();
        // Whatever holds the temporary directory: the open must agree with it.
        let idle = fs_of_file_has_no_flush(&File::open(&path).unwrap());

        assert_eq!(open_skips_flush(&fs, "f", libc::O_RDONLY), idle);
        // Again, from what the inode remembers.
        assert_eq!(open_skips_flush(&fs, "f", libc::O_RDONLY), idle);
        assert!(!open_skips_flush(&fs, "f", libc::O_WRONLY));
        assert!(!open_skips_flush(&fs, "f", libc::O_RDWR));
        assert!(!open_skips_flush(&fs, "f", libc::O_RDONLY | libc::O_TRUNC));
        // Another file of the root's filesystem takes the root's answer.
        std::fs::write(std::path::Path::new(&root).join("g"), b"x").unwrap();
        assert_eq!(open_skips_flush(&fs, "g", libc::O_RDONLY), idle);

        let (_, opts) = fs.opendir(ctx(), fuse::ROOT_ID, 0).unwrap();
        assert!(!opts.contains(OpenOptions::NOFLUSH));
        let (_, _, opts) = fs
            .create(
                ctx(),
                fuse::ROOT_ID,
                &CString::new("new").unwrap(),
                0o644,
                false,
                libc::O_RDONLY as u32,
                0,
                Extensions::default(),
            )
            .unwrap();
        assert!(!opts.contains(OpenOptions::NOFLUSH));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_share_that_declines_flush_never_asks_to_skip_it() {
        let root_dir = tmp_root();
        std::fs::write(std::path::Path::new(&root_dir).join("f"), b"x").unwrap();
        let cfg = Config {
            root_dir: root_dir.clone(),
            no_sync: true,
            ..Default::default()
        };
        let fs = PassthroughFs::new(cfg, Arc::new(InodeAllocator::new())).unwrap();
        fs.init(FsOptions::empty()).unwrap();
        assert!(!open_skips_flush(&fs, "f", libc::O_RDONLY));
        std::fs::remove_dir_all(root_dir).unwrap();
    }

    // A `no_sync` share declines flush/fsync/fsyncdir with ENOSYS, so the guest kernel marks
    // them unsupported (`fc->no_flush`/`no_fsync`/`no_fsyncdir`) and stops sending them.
    #[test]
    fn no_sync_declines_flush_and_fsync_with_enosys() {
        let root_dir = tmp_root();
        let cfg = Config {
            root_dir: root_dir.clone(),
            no_sync: true,
            ..Default::default()
        };
        let fs = PassthroughFs::new(cfg, Arc::new(InodeAllocator::new())).unwrap();
        fs.init(FsOptions::empty()).unwrap();

        let (entry, handle, _) = fs
            .create(
                ctx(),
                fuse::ROOT_ID,
                &CString::new("f").unwrap(),
                0o644,
                false,
                libc::O_RDWR as u32,
                0,
                Extensions::default(),
            )
            .unwrap();
        let handle = handle.expect("create returned a handle");

        assert_eq!(
            fs.flush(ctx(), entry.inode, handle, 0)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOSYS),
        );
        assert_eq!(
            fs.fsync(ctx(), entry.inode, false, handle)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOSYS),
        );
        // fsyncdir returns before it touches the handle, so the root inode is fine here.
        assert_eq!(
            fs.fsyncdir(ctx(), fuse::ROOT_ID, false, handle)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOSYS),
        );

        std::fs::remove_dir_all(&root_dir).ok();
    }

    // A writable DAX mapping of a file that is mode 0444 on disk but is held open
    // writable must succeed and reach the file. The guest passes no handle
    // (fh = u64::MAX) with a DAX mapping, so setupmapping locates an open fd for the
    // inode; reopening the inode by path instead re-derives access from the 0444 mode
    // and fails O_RDWR with EACCES, turning every such in-place write under
    // `dax=always` into EACCES/SIGBUS. git's `odb_mkstemp` is exactly this file: an
    // O_RDWR fd kept open on a 0444 temp pack whose header it rewrites in place on an
    // incremental fetch.
    #[test]
    fn setupmapping_write_uses_open_fd_not_current_mode() {
        let (fs, root) = rooted_fs(Duration::ZERO);
        let page = 4096usize;

        // Read-only on disk, but with a writable (O_RDWR) handle — as create with a
        // 0444 mode and an O_RDWR flag yields.
        let (entry, handle, _) = fs
            .create(
                ctx(),
                fuse::ROOT_ID,
                &CString::new("pack").unwrap(),
                0o444,
                false,
                libc::O_RDWR as u32,
                0,
                Extensions::default(),
            )
            .unwrap();
        let handle = handle.expect("create returned a handle");

        // The guard condition behind the old bug: a fresh O_RDWR open of the 0444
        // file is denied, so the reopen the mapping used to do could not work. Root
        // bypasses the mode bits (CAP_DAC_OVERRIDE), so only assert this unprivileged
        // — the harness runs the tests as a non-root uid.
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(
                fs.open_inode(entry.inode, libc::O_RDWR)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EACCES),
            );
        }

        // Give the mapping a page of file to back it (ftruncate via the handle).
        let mut attr: libc::stat64 = unsafe { mem::zeroed() };
        attr.st_size = page as libc::off64_t;
        fs.setattr(ctx(), entry.inode, attr, Some(handle), SetattrValid::SIZE)
            .unwrap();

        // A host shm window, as the DAX path supplies to setupmapping.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                page,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert!(!std::ptr::eq(base, libc::MAP_FAILED));

        // u64::MAX: the guest passes no handle for a DAX mapping.
        fs.setupmapping(
            ctx(),
            entry.inode,
            u64::MAX,
            0,
            page as u64,
            fuse::SetupmappingFlags::WRITE.bits(),
            0,
            base as u64,
            page as u64,
        )
        .expect("writable mapping of a 0444-but-open-writable file must succeed");

        // The mapping is the file and is writable: a store lands in the file.
        unsafe { (base as *mut u8).write(0xAB) };
        let on_disk = std::fs::read(std::path::Path::new(&root).join("pack")).unwrap();
        assert_eq!(on_disk.first(), Some(&0xAB));

        unsafe { libc::munmap(base, page) };
        std::fs::remove_dir_all(&root).ok();
    }

    // A read mapping when the inode has no fd open (and the guest passes no handle)
    // must fall back to an O_RDONLY reopen and map, not fail with EBADF.
    #[test]
    fn setupmapping_read_falls_back_to_reopen_when_no_fd_open() {
        use std::os::unix::fs::FileExt;

        let (fs, root) = rooted_fs(Duration::ZERO);
        let page = 4096usize;

        let (entry, handle, _) = fs
            .create(
                ctx(),
                fuse::ROOT_ID,
                &CString::new("rf").unwrap(),
                0o644,
                false,
                libc::O_RDWR as u32,
                0,
                Extensions::default(),
            )
            .unwrap();
        let handle = handle.expect("create returned a handle");

        // A page of file with a known first byte, so the read mapping has something to
        // verify. setattr zero-fills to length; the marker goes in via the same inode.
        let mut attr: libc::stat64 = unsafe { mem::zeroed() };
        attr.st_size = page as libc::off64_t;
        fs.setattr(ctx(), entry.inode, attr, Some(handle), SetattrValid::SIZE)
            .unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(std::path::Path::new(&root).join("rf"))
            .unwrap()
            .write_at(&[0xCD], 0)
            .unwrap();

        // Close the only handle, so the inode has no open fd and the mapping must reopen.
        fs.release(ctx(), entry.inode, 0, handle, false, false, None)
            .unwrap();

        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                page,
                libc::PROT_READ,
                libc::MAP_SHARED | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert!(!std::ptr::eq(base, libc::MAP_FAILED));

        // u64::MAX: the guest passes no handle for a DAX mapping.
        fs.setupmapping(
            ctx(),
            entry.inode,
            u64::MAX,
            0,
            page as u64,
            fuse::SetupmappingFlags::READ.bits(),
            0,
            base as u64,
            page as u64,
        )
        .expect("read mapping must fall back to a reopen, not fail");

        assert_eq!(unsafe { (base as *const u8).read() }, 0xCD);

        unsafe { libc::munmap(base, page) };
        std::fs::remove_dir_all(&root).ok();
    }

    /// Touching and overlapping window ranges of one REMOVEMAPPING batch collapse into single
    /// runs, in offset order; zero-length entries drop out.
    #[test]
    fn removemapping_batches_merge_adjacent_ranges() {
        let r = |moffset, len| fuse::RemovemappingOne { moffset, len };
        let two_mib = 2u64 << 20;
        let merged = merge_mappings(&[
            r(4 * two_mib, two_mib),
            r(0, two_mib),
            r(two_mib, two_mib),
            r(9 * two_mib, 0),
            r(4 * two_mib + 4096, two_mib),
        ]);
        assert_eq!(
            merged,
            vec![(0, 2 * two_mib), (4 * two_mib, two_mib + 4096)]
        );
        assert!(merge_mappings(&[]).is_empty());
    }

    /// With a size floor, lookup marks the regular files at or above it for DAX and nothing
    /// else, and INIT takes HAS_INODE_DAX only from a guest that offers it.
    #[test]
    fn lookup_marks_large_regular_files_for_dax() {
        let root_dir = tmp_root();
        let root = std::path::Path::new(&root_dir);
        std::fs::write(root.join("small"), vec![0u8; 4095]).unwrap();
        std::fs::write(root.join("exact"), vec![0u8; 4096]).unwrap();
        std::fs::write(root.join("large"), vec![0u8; 65536]).unwrap();
        std::fs::create_dir(root.join("dir")).unwrap();
        let with_floor = |floor: Option<u64>| {
            PassthroughFs::new(
                Config {
                    root_dir: root_dir.clone(),
                    dax_inode_min: floor,
                    ..Default::default()
                },
                Arc::new(InodeAllocator::new()),
            )
            .unwrap()
        };
        let fs = with_floor(Some(4096));
        let taken = fs
            .init(FsOptions::HAS_INODE_DAX | FsOptions::SUBMOUNTS)
            .unwrap();
        assert!(taken.contains(FsOptions::HAS_INODE_DAX));
        let flags = |name: &CStr| fs.lookup(ctx(), fuse::ROOT_ID, name).unwrap().attr_flags;
        assert_eq!(flags(c"small") & fuse::ATTR_DAX, 0, "under the floor");
        assert_eq!(
            flags(c"exact") & fuse::ATTR_DAX,
            fuse::ATTR_DAX,
            "at the floor"
        );
        assert_eq!(flags(c"large") & fuse::ATTR_DAX, fuse::ATTR_DAX);
        assert_eq!(
            flags(c"dir") & fuse::ATTR_DAX,
            0,
            "directories are never DAX"
        );
        // A guest mounted `dax=always` offers no HAS_INODE_DAX; the server must not claim it.
        let fs2 = with_floor(Some(4096));
        assert!(
            !fs2.init(FsOptions::SUBMOUNTS)
                .unwrap()
                .contains(FsOptions::HAS_INODE_DAX)
        );
        // Without a floor the flag is neither taken nor set, whatever the guest offers.
        let fs3 = with_floor(None);
        assert!(
            !fs3.init(FsOptions::HAS_INODE_DAX)
                .unwrap()
                .contains(FsOptions::HAS_INODE_DAX)
        );
        assert_eq!(
            fs3.lookup(ctx(), fuse::ROOT_ID, c"large")
                .unwrap()
                .attr_flags
                & fuse::ATTR_DAX,
            0
        );
        std::fs::remove_dir_all(root).ok();
    }
}
