//! A directory pinned by its descriptor, and the names below it.
//!
//! [`Dir`] is a directory resolved once: whatever its path names later, every operation of
//! the handle lands in the directory it opened. Names below it are reached from that
//! descriptor, no link followed, so no operation leaves it through a symlink, `..` or an
//! absolute name — a link anywhere below the pin is refused, at a middle component as at the
//! leaf, and the error names it ([`is_refused_link`]).
//!
//! A name's parent is resolved in one `openat2(2)` where the kernel can, and otherwise by a
//! walk that opens each component `O_NOFOLLOW`. The walk is the contract: whatever the one call
//! fails with, the walk is tried and its answer returned. The one difference is that the call
//! needs a descriptor fewer, so it succeeds where the walk, holding a directory while it opens
//! the next, would run out of them (`EMFILE`).
//!
//! What a descriptor does not give is a stable namespace below the root: a name resolved
//! twice may bind two different things if someone who may write the directory renames in
//! between. Callers that need a binding to hold across steps keep the parent ([`At::parent`],
//! [`Held`]) and compare identities ([`Dir::same`], [`At::stat`]) around the step.
//!
//! [`At`] is a name below a `Dir`, borrowed, shaped after `std::fs` so code written against
//! paths converts mechanically; [`Held`] is the owned form, for a name kept across threads,
//! awaits and `Drop`. Errors are plain [`io::Error`]s, as `std::fs` returns them: callers
//! add the name, which `Display` on `At` and `Held` prints as the operator's path.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use crate::beneath;

#[cfg(any(test, feature = "test-util"))]
pub use hooks::Hooks;

/// The points at which a [`Dir`] runs a test's [`Hooks`].
pub mod hook {
    /// Once for each directory component of a name, the base's own descriptor excluded: before
    /// each is opened when they are walked, and all of them before the one call that resolves
    /// the name whole. Not again if that call fails and the name is then walked.
    pub const COMPONENT: &str = "vk-fs.component";
    /// Before each attempt to resolve a name's directories in one call, after
    /// [`COMPONENT`]'s: an error the hook returns stands for that attempt's.
    pub const ONE_CALL: &str = "vk-fs.one-call";
    /// Before a name of several directories is walked: the call that would have resolved it
    /// failed, or is not made here.
    pub const WALK: &str = "vk-fs.walk";
    /// After the parent of a leaf has been resolved, before the operation on the leaf. A
    /// two-name operation runs it once per name, after both parents are resolved, one the names
    /// share being resolved once.
    pub const PARENT: &str = "vk-fs.parent";
    /// For each listed entry: when a hook is set here, the entry's type is looked up as if
    /// the filesystem had reported `DT_UNKNOWN`.
    pub const ENTRY_TYPE: &str = "vk-fs.entry-type";
}

/// A directory resolved once. Everything below it is reached from this descriptor and never
/// through a symlink.
pub struct Dir {
    /// `O_PATH | O_DIRECTORY`, unless adopted by [`Dir::from_fd`]; always close-on-exec
    fd: OwnedFd,
    /// The path it was opened by, for messages only.
    shown: PathBuf,
    #[cfg(any(test, feature = "test-util"))]
    hooks: Hooks,
}

/// What [`Dir::names`] observed a path to name, at one instant: no guarantee about the next.
#[derive(Debug)]
pub enum Named {
    /// The directory itself.
    Here,
    /// Something else.
    Elsewhere,
    /// Nothing.
    Gone,
    /// The lookup failed, so it is not known.
    Unknown(io::Error),
}

impl Dir {
    /// Open the directory at `path`, following symlinks on the way and at its end: aliases
    /// above the pin are the operator's to make.
    pub fn open(path: &Path) -> io::Result<Dir> {
        Self::open_flags(path, 0)
    }

    /// [`Dir::open`], refusing a symlink at the final component.
    pub fn open_nofollow(path: &Path) -> io::Result<Dir> {
        Self::open_flags(path, libc::O_NOFOLLOW)
    }

    fn open_flags(path: &Path, extra: libc::c_int) -> io::Result<Dir> {
        let fd = super::open_path_dir(path, extra).map_err(|e| {
            if extra & libc::O_NOFOLLOW != 0 && e.raw_os_error() == Some(libc::ENOTDIR) {
                // `O_PATH | O_DIRECTORY | O_NOFOLLOW` fails `ENOTDIR` on a final link.
                match std::fs::symlink_metadata(path) {
                    Ok(m) if m.file_type().is_symlink() => refused(path.to_path_buf()),
                    _ => e,
                }
            } else {
                e
            }
        })?;
        Ok(Dir::new(fd, path.to_path_buf()))
    }

    /// [`Dir::open`] of `path`, made first with `mode` (left to the umask, as `mkdir -p`
    /// does), and its missing ancestors, when it does not exist.
    pub fn create_all(path: &Path, mode: u32) -> io::Result<Dir> {
        use std::os::unix::fs::DirBuilderExt;
        match Dir::open(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(mode)
                    .create(path)?;
                Dir::open(path)
            }
            done => done,
        }
    }

    /// Adopt `fd`, a descriptor of a directory opened elsewhere — inherited across an
    /// `exec`, say — under the name `shown`, and make it close-on-exec. Refused unless it is a
    /// directory.
    pub fn from_fd(fd: OwnedFd, shown: PathBuf) -> io::Result<Dir> {
        if !fstat(fd.as_fd())?.is_dir() {
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
        }
        // An inherited descriptor is not passed on to whatever this process runs next.
        // SAFETY: the descriptor is live.
        cvt(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) })?;
        Ok(Dir::new(fd, shown))
    }

    fn new(fd: OwnedFd, shown: PathBuf) -> Dir {
        Dir {
            fd,
            shown,
            #[cfg(any(test, feature = "test-util"))]
            hooks: Hooks::default(),
        }
    }

    /// The same directory through a duplicate descriptor, its hooks included.
    pub fn try_clone(&self) -> io::Result<Dir> {
        Ok(self.child(self.fd.try_clone()?, self.shown.clone()))
    }

    /// A directory reached from this one: it carries the same hooks.
    fn child(&self, fd: OwnedFd, shown: PathBuf) -> Dir {
        Dir {
            fd,
            shown,
            #[cfg(any(test, feature = "test-util"))]
            hooks: self.hooks.clone(),
        }
    }

    /// Run the hooks set at `point`; whether any is.
    #[cfg(any(test, feature = "test-util"))]
    fn fire(&self, point: &str) -> io::Result<bool> {
        self.hooks.fire(point)
    }

    #[cfg(not(any(test, feature = "test-util")))]
    #[inline(always)]
    fn fire(&self, _point: &str) -> io::Result<bool> {
        Ok(false)
    }

    /// This directory with `hooks` run at its [`hook`] points, and at those of every
    /// directory reached from it.
    #[cfg(any(test, feature = "test-util"))]
    pub fn with_hooks(mut self, hooks: Hooks) -> Dir {
        self.hooks = hooks;
        self
    }

    /// The hooks this directory runs.
    #[cfg(any(test, feature = "test-util"))]
    pub fn hooks(&self) -> &Hooks {
        &self.hooks
    }

    /// The path the directory was opened by, for messages: not where it is now.
    pub fn shown(&self) -> &Path {
        &self.shown
    }

    /// The directory at `rel` below this one.
    pub fn dir(&self, rel: &Path) -> io::Result<Dir> {
        let names = split(rel)?;
        let fd = self.resolve(&names)?.into_owned()?;
        Ok(self.child(fd, self.shown.join(rel)))
    }

    /// The directory at `rel` below this one, each missing directory on the way made with
    /// `mode` (left to the umask), and every directory of the chain, found or made.
    pub fn dir_or_create(&self, rel: &Path, mode: u32) -> io::Result<Chain> {
        let names = split(rel)?;
        let mut links: Vec<Link> = Vec::with_capacity(names.len());
        for (i, name) in names.iter().enumerate() {
            let parent = links.last().map_or(self, |l| &l.dir);
            self.fire(hook::COMPONENT)?;
            let (fd, made) = match super::openat_dir_raw(parent.fd.as_fd(), name) {
                Ok(fd) => (fd, false),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    // SAFETY: the descriptor is live and the name NUL-terminated.
                    let rc = unsafe {
                        libc::mkdirat(parent.fd.as_raw_fd(), name.as_ptr(), mode as libc::mode_t)
                    };
                    let made = if rc == 0 {
                        true
                    } else {
                        let e = io::Error::last_os_error();
                        // Made by someone else meanwhile: open what is there.
                        if e.kind() != io::ErrorKind::AlreadyExists {
                            return Err(e);
                        }
                        false
                    };
                    let fd = super::openat_dir_raw(parent.fd.as_fd(), name)
                        .map_err(|e| self.explain(parent.fd.as_fd(), name, &names[..=i], e))?;
                    (fd, made)
                }
                Err(e) => return Err(self.explain(parent.fd.as_fd(), name, &names[..=i], e)),
            };
            let shown = parent.shown.join(OsStr::from_bytes(name.as_bytes()));
            links.push(Link {
                name: OsString::from_vec(name.as_bytes().to_vec()),
                dir: self.child(fd, shown),
                made,
            });
        }
        Ok(Chain {
            base: self.try_clone()?,
            links,
        })
    }

    /// The name `rel` below this directory. Nothing is resolved until it is used.
    pub fn at(&self, rel: impl Into<PathBuf>) -> At<'_> {
        At {
            base: self,
            rel: rel.into(),
        }
    }

    /// [`Dir::at`], read as `Path::join` reads: the name `rel` below this directory.
    pub fn join(&self, rel: impl Into<PathBuf>) -> At<'_> {
        self.at(rel)
    }

    /// The name `name`, one component, in this directory, owned.
    pub fn hold(self: &Arc<Dir>, name: &OsStr) -> Held {
        Held {
            dir: Arc::clone(self),
            name: name.to_os_string(),
        }
    }

    /// The entries of this directory, `.` and `..` excluded, read from the directory this
    /// handle holds.
    pub fn entries(&self) -> io::Result<Entries<'_>> {
        let listing = super::open_listing(self.fd.as_fd())?;
        // SAFETY: the descriptor is fresh and ours; the stream takes it over.
        let stream = unsafe { libc::fdopendir(listing.as_raw_fd()) };
        if stream.is_null() {
            return Err(io::Error::last_os_error());
        }
        let fd = listing.as_raw_fd();
        // The stream owns the descriptor now and closes it with itself.
        std::mem::forget(listing);
        Ok(Entries {
            dir: self,
            stream,
            fd,
            ended: false,
        })
    }

    /// Fsync this directory, so names published in it survive a crash.
    pub fn sync(&self) -> io::Result<()> {
        super::fsync_dir(self.fd.as_fd())
    }

    /// The directory's own inode.
    pub fn stat(&self) -> io::Result<Stat> {
        fstat(self.fd.as_fd())
    }

    /// The filesystem the directory is on.
    pub fn statvfs(&self) -> io::Result<libc::statvfs> {
        let mut st = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: the descriptor is live and the kernel writes one `struct statvfs`. An
        // `O_PATH` descriptor is accepted by `fstatfs`, which musl's `fstatvfs` calls, since
        // Linux 3.12.
        if unsafe { libc::fstatvfs(self.fd.as_raw_fd(), st.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a successful call filled the struct.
        Ok(unsafe { st.assume_init() })
    }

    /// Give the directory group `gid`, then `mode`, through its own descriptor, and check
    /// both took: changing the group of a directory one owns fails silently, as far as the
    /// mode bits go, when one is not in that group.
    pub fn chgrp_chmod(&self, gid: u32, mode: u32) -> io::Result<()> {
        let d = File::from(super::open_listing(self.fd.as_fd())?);
        std::os::unix::fs::fchown(&d, None, Some(gid))?;
        // SAFETY: the descriptor is live.
        if unsafe { libc::fchmod(d.as_raw_fd(), mode as libc::mode_t) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let st = fstat(d.as_fd())?;
        if (st.mode & 0o7777, st.gid) != (mode, gid) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} has mode {:o} and group {}, not {mode:o} and {gid}: is its owner in that \
                     group?",
                    self.shown.display(),
                    st.mode & 0o7777,
                    st.gid
                ),
            ));
        }
        Ok(())
    }

    /// Give the directory `mode`, whatever the umask made it. Unlike [`Dir::chgrp_chmod`] it
    /// need not be readable, so this also repairs the owner's own bits; it takes procfs at
    /// `/proc`, which is how the kernel lets a mode be set through an `O_PATH` descriptor.
    pub fn chmod(&self, mode: u32) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            format!("/proc/self/fd/{}", self.fd.as_raw_fd()),
            std::fs::Permissions::from_mode(mode),
        )
    }

    /// The directory this one is in now, wherever that is; `None` for the root directory, which
    /// is in itself.
    pub fn above(&self) -> io::Result<Option<Dir>> {
        let fd = super::openat_dir_raw(self.fd.as_fd(), &CString::from(c".."))?;
        let up = self.child(fd, self.shown.join(".."));
        Ok((!self.same(&up)?).then_some(up))
    }

    /// Whether `other` is this directory: both descriptors' inodes, looked at now.
    pub fn same(&self, other: &Dir) -> io::Result<bool> {
        Ok(self.stat()?.same(&other.stat()?))
    }

    /// Whether `other` leads to all this one does: the same directory, opened through the same
    /// mount. Through another one of it, something else may be mounted below. `false` when the
    /// mounts cannot be told.
    pub fn same_mount(&self, other: &Dir) -> io::Result<bool> {
        Ok(self.same(other)?
            && !super::other_mount(
                super::mount_id(self.as_fd()),
                super::mount_id(other.as_fd()),
            ))
    }

    /// What `path` names now, links followed: this directory, another one, or nothing.
    pub fn names(&self, path: &Path) -> Named {
        let there = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return Named::Gone;
            }
            Err(e) => return Named::Unknown(e),
        };
        match self.stat() {
            Ok(here) => {
                use std::os::unix::fs::MetadataExt;
                if (here.dev, here.ino) == (there.dev(), there.ino()) {
                    Named::Here
                } else {
                    Named::Elsewhere
                }
            }
            Err(e) => Named::Unknown(e),
        }
    }

    /// The directory at `names` below this one, no link followed: in one call where the kernel
    /// can, else walked.
    fn resolve<'a>(&'a self, names: &[CString]) -> io::Result<Fd<'a>> {
        // A single component is one call either way.
        if names.len() < 2 {
            return self.walk(names, true);
        }
        let call = one_call();
        if call {
            for _ in names {
                self.fire(hook::COMPONENT)?;
            }
            match self.resolve_in_one(names) {
                Ok(fd) => return Ok(Fd::Owned(fd)),
                Err(e) if e.raw_os_error() == Some(libc::ENOSYS) => {
                    NO_OPENAT2.store(true, Ordering::Relaxed);
                }
                // Of this call only: a seccomp filter may answer anything, and the walk names
                // the link refused.
                Err(_) => {}
            }
        }
        self.fire(hook::WALK)?;
        self.walk(names, !call)
    }

    fn resolve_in_one(&self, names: &[CString]) -> io::Result<OwnedFd> {
        let names: Vec<&[u8]> = names.iter().map(|n| n.as_bytes()).collect();
        let rel = CString::new(names.join(&b'/'))?;
        let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW;
        beneath::retried(|| {
            self.fire(hook::ONE_CALL)?;
            beneath::openat2(self.fd.as_fd(), &rel, flags, 0)
        })
    }

    /// The directory at `names` below this one, one `O_NOFOLLOW` component at a time, `fire`
    /// running the [`hook::COMPONENT`] hooks before each.
    fn walk<'a>(&'a self, names: &[CString], fire: bool) -> io::Result<Fd<'a>> {
        let mut cur = Fd::Base(self.fd.as_fd());
        for (i, name) in names.iter().enumerate() {
            if fire {
                self.fire(hook::COMPONENT)?;
            }
            match super::openat_dir_raw(cur.as_fd(), name) {
                Ok(fd) => cur = Fd::Owned(fd),
                Err(e) => return Err(self.explain(cur.as_fd(), name, &names[..=i], e)),
            }
        }
        Ok(cur)
    }

    /// `e`, from opening `name` in `dir` without following it, as a refused link when that is
    /// what `name` is. `upto` is the path from this directory to `name`, for the message.
    fn explain(
        &self,
        dir: BorrowedFd<'_>,
        name: &CStr,
        upto: &[CString],
        e: io::Error,
    ) -> io::Error {
        // `O_DIRECTORY | O_NOFOLLOW` fails `ENOTDIR` on a link, a plain `O_NOFOLLOW` `ELOOP`.
        if !matches!(e.raw_os_error(), Some(libc::ENOTDIR | libc::ELOOP)) {
            return e;
        }
        match fstatat(dir, name, libc::AT_SYMLINK_NOFOLLOW) {
            Ok(st) if st.kind() == Kind::Symlink => {
                let mut path = self.shown.clone();
                for n in upto {
                    path.push(OsStr::from_bytes(n.as_bytes()));
                }
                refused(path)
            }
            _ => e,
        }
    }
}

/// Set for the whole process once a call answered that the kernel has no `openat2`.
static NO_OPENAT2: AtomicBool = AtomicBool::new(false);

/// Whether names are resolved in one call.
fn one_call() -> bool {
    !walk_forced() && !NO_OPENAT2.load(Ordering::Relaxed)
}

/// Whether a test run asked for the walk alone, with [`RESOLVE_VAR`].
#[cfg(any(test, feature = "test-util"))]
fn walk_forced() -> bool {
    static FORCED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *FORCED.get_or_init(|| std::env::var_os(RESOLVE_VAR).is_some_and(|v| v == "walk"))
}

#[cfg(not(any(test, feature = "test-util")))]
#[inline(always)]
fn walk_forced() -> bool {
    false
}

/// `walk` in this environment variable runs a test process without `openat2`.
#[cfg(any(test, feature = "test-util"))]
const RESOLVE_VAR: &str = "VK_FS_TEST_RESOLVE";

impl AsFd for Dir {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl AsRawFd for Dir {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl fmt::Debug for Dir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dir")
            .field("fd", &self.fd.as_raw_fd())
            .field("shown", &self.shown)
            .finish()
    }
}

/// A parent directory: the base's own descriptor, or one opened below it.
enum Fd<'a> {
    Base(BorrowedFd<'a>),
    Owned(OwnedFd),
}

impl Fd<'_> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match self {
            Fd::Base(fd) => *fd,
            Fd::Owned(fd) => fd.as_fd(),
        }
    }

    fn into_owned(self) -> io::Result<OwnedFd> {
        match self {
            Fd::Base(fd) => fd.try_clone_to_owned(),
            Fd::Owned(fd) => Ok(fd),
        }
    }
}

/// The two names of a call that takes two ([`At::pair`]), each in its parent.
struct Pair<'a, 'b> {
    from_dir: Fd<'a>,
    from: CString,
    /// `None` for one the names share.
    to_dir: Option<Fd<'b>>,
    to: CString,
}

impl Pair<'_, '_> {
    fn src(&self) -> BorrowedFd<'_> {
        self.from_dir.as_fd()
    }

    fn dst(&self) -> BorrowedFd<'_> {
        (self.to_dir.as_ref()).map_or_else(|| self.src(), Fd::as_fd)
    }
}

/// The directories [`Dir::dir_or_create`] went through, each with the name it has in the one
/// before, and whether the call made it.
#[derive(Debug)]
pub struct Chain {
    base: Dir,
    links: Vec<Link>,
}

/// One step of a [`Chain`].
#[derive(Debug)]
pub struct Link {
    /// Its name in the directory before it.
    pub name: OsString,
    pub dir: Dir,
    /// Whether this call made it, rather than finding it.
    pub made: bool,
}

impl Chain {
    /// The directory the chain ends at.
    pub fn dir(&self) -> &Dir {
        self.links.last().map_or(&self.base, |l| &l.dir)
    }

    /// [`Chain::dir`], owned.
    pub fn into_dir(mut self) -> Dir {
        self.links.pop().map_or(self.base, |l| l.dir)
    }

    /// Each step with the directory it is in, from the base down.
    pub fn links(&self) -> impl Iterator<Item = (&Dir, &Link)> {
        self.links.iter().enumerate().map(|(i, l)| {
            let parent = match i.checked_sub(1).and_then(|p| self.links.get(p)) {
                Some(p) => &p.dir,
                None => &self.base,
            };
            (parent, l)
        })
    }

    /// Whether the call made any directory.
    pub fn made_any(&self) -> bool {
        self.links.iter().any(|l| l.made)
    }
}

/// How [`At::open_with`] opens a file. Never through a symlink, and only a regular file.
#[derive(Clone, Copy, Debug, Default)]
pub struct Open {
    read: bool,
    write: bool,
    append: bool,
    truncate: bool,
    create: bool,
    create_new: bool,
    mode: u32,
}

impl Open {
    /// Opening for nothing yet: add what is wanted.
    pub fn new() -> Open {
        Open::default()
    }

    pub fn read(mut self) -> Open {
        self.read = true;
        self
    }

    pub fn write(mut self) -> Open {
        self.write = true;
        self
    }

    /// Writes go to the end. Implies [`Open::write`].
    pub fn append(mut self) -> Open {
        self.append = true;
        self
    }

    pub fn truncate(mut self) -> Open {
        self.truncate = true;
        self
    }

    /// Create the file with `mode` (left to the umask) if it does not exist. Implies
    /// [`Open::write`] unless reading was asked for.
    pub fn create(mut self, mode: u32) -> Open {
        self.create = true;
        self.mode = mode;
        self
    }

    /// Create the file with `mode` (left to the umask), failing if anything — a symlink
    /// included — is at the name. Implies [`Open::write`] unless reading was asked for.
    pub fn create_new(mut self, mode: u32) -> Open {
        self.create_new = true;
        self.mode = mode;
        self
    }

    fn flags(&self) -> libc::c_int {
        let write = self.write || self.append || self.truncate;
        let creating = self.create || self.create_new;
        let mut flags = match (self.read, write || (creating && !self.read)) {
            (true, true) => libc::O_RDWR,
            (_, true) => libc::O_WRONLY,
            _ => libc::O_RDONLY,
        };
        if self.append {
            flags |= libc::O_APPEND;
        }
        if self.truncate {
            flags |= libc::O_TRUNC;
        }
        if self.create_new {
            flags |= libc::O_CREAT | libc::O_EXCL;
        } else if self.create {
            flags |= libc::O_CREAT;
        }
        flags
    }
}

/// A name below a [`Dir`], `std::fs`-shaped. Borrowed: for synchronous code that uses it at
/// once. Each operation resolves the name's parent from the `Dir` again.
#[derive(Clone)]
pub struct At<'a> {
    base: &'a Dir,
    rel: PathBuf,
}

impl<'a> At<'a> {
    /// The directory the name is below.
    pub fn base(&self) -> &'a Dir {
        self.base
    }

    /// The name, relative to [`At::base`].
    pub fn rel(&self) -> &Path {
        &self.rel
    }

    /// The name `rel` below this one. Unlike `Path::join`, an absolute `rel` does not replace
    /// the name: the result is refused when used, as is any `.`, `..` or empty component.
    pub fn join(self, rel: impl AsRef<Path>) -> Self {
        let mut bytes = self.rel.into_os_string().into_vec();
        bytes.push(b'/');
        bytes.extend_from_slice(rel.as_ref().as_os_str().as_bytes());
        At {
            base: self.base,
            rel: PathBuf::from(OsString::from_vec(bytes)),
        }
    }

    /// The name, as the operator's path, for messages.
    pub fn display(&self) -> &Self {
        self
    }

    /// The name's parent, resolved now and held, with the name in it: what a transaction
    /// keeps so that its steps all act in one directory.
    pub fn pin_parent(&self) -> io::Result<Held> {
        let (dir, name) = self.parent()?;
        Ok(Arc::new(dir).hold(&name))
    }

    /// The name's parent, resolved from the base, and the name in it.
    fn located(&self) -> io::Result<(Fd<'a>, CString)> {
        let (up, leaf) = self.names()?;
        Ok((self.base.resolve(&up)?, leaf))
    }

    /// The names of the directories from the base to the parent, and the name in it.
    fn names(&self) -> io::Result<(Vec<CString>, CString)> {
        let mut names = split(&self.rel)?;
        let leaf = names.pop().ok_or_else(|| invalid(&self.rel))?;
        Ok((names, leaf))
    }

    /// Open the regular file for reading.
    pub fn open(&self) -> io::Result<File> {
        self.open_with(Open::new().read())
    }

    /// Open the regular file as `how` says. A symlink at the name is refused, and so is
    /// anything but a regular file, which is opened non-blocking until it is known to be
    /// one, so a FIFO cannot hang the call.
    pub fn open_with(&self, how: Open) -> io::Result<File> {
        let (parent, leaf) = self.located()?;
        self.base.fire(hook::PARENT)?;
        let flags = how.flags() | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
        // SAFETY: the descriptor is live and the name NUL-terminated.
        let fd = unsafe {
            libc::openat(
                parent.as_fd().as_raw_fd(),
                leaf.as_ptr(),
                flags,
                libc::c_uint::from(how.mode),
            )
        };
        if fd < 0 {
            let e = io::Error::last_os_error();
            return Err(self.explain(&parent, &leaf, e));
        }
        // SAFETY: `fd` is a fresh descriptor this call owns.
        let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        let kind = fstat(file.as_fd())?.kind();
        if kind != Kind::File {
            return Err(not_regular(&self.to_string(), kind));
        }
        clear_nonblock(&file)?;
        Ok(file)
    }

    /// The name's own inode, a symlink's included.
    pub fn stat(&self) -> io::Result<Stat> {
        let (parent, leaf) = self.located()?;
        self.base.fire(hook::PARENT)?;
        fstatat(parent.as_fd(), &leaf, libc::AT_SYMLINK_NOFOLLOW)
    }

    /// [`At::stat`], a symlink at the name refused as one anywhere above it is.
    pub fn metadata(&self) -> io::Result<Stat> {
        let st = self.stat()?;
        if st.is_symlink() {
            return Err(refused(self.base.shown.join(&self.rel)));
        }
        Ok(st)
    }

    /// Whether anything is at the name, a symlink included. Its absence is `false`; other
    /// errors are errors.
    pub fn exists(&self) -> io::Result<bool> {
        match self.stat() {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Whether the name is a regular file. Its absence is `false`; other errors are errors.
    pub fn is_file(&self) -> io::Result<bool> {
        match self.stat() {
            Ok(st) => Ok(st.is_file()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// The whole regular file.
    pub fn read(&self) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.open()?.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    /// The whole regular file, as UTF-8.
    pub fn read_to_string(&self) -> io::Result<String> {
        let mut text = String::new();
        self.open()?.read_to_string(&mut text)?;
        Ok(text)
    }

    /// Unlink the name, which is not a directory; a symlink is removed as itself.
    pub fn unlink(&self) -> io::Result<()> {
        self.unlinkat(0)
    }

    /// Remove the name, an empty directory.
    pub fn rmdir(&self) -> io::Result<()> {
        self.unlinkat(libc::AT_REMOVEDIR)
    }

    fn unlinkat(&self, flags: libc::c_int) -> io::Result<()> {
        let (parent, leaf) = self.located()?;
        self.base.fire(hook::PARENT)?;
        // SAFETY: the descriptor is live and the name NUL-terminated.
        cvt(unsafe { libc::unlinkat(parent.as_fd().as_raw_fd(), leaf.as_ptr(), flags) })
    }

    /// Both names' parents, held across the call that takes them: resolved once when it is the
    /// same directory of the same base, so that the two names stay in one directory.
    fn pair<'b>(&self, to: &At<'b>) -> io::Result<Pair<'a, 'b>> {
        let ((from_up, from), (to_up, dest)) = (self.names()?, to.names()?);
        let pair = Pair {
            from_dir: self.base.resolve(&from_up)?,
            to_dir: match std::ptr::eq(self.base, to.base) && from_up == to_up {
                true => None,
                false => Some(to.base.resolve(&to_up)?),
            },
            from,
            to: dest,
        };
        self.base.fire(hook::PARENT)?;
        to.base.fire(hook::PARENT)?;
        Ok(pair)
    }

    /// Rename the name to `to`, replacing what is there as `rename(2)` does.
    pub fn rename(&self, to: &At<'_>) -> io::Result<()> {
        let pair = self.pair(to)?;
        // SAFETY: the descriptors are live and the names NUL-terminated.
        cvt(unsafe {
            libc::renameat(
                pair.src().as_raw_fd(),
                pair.from.as_ptr(),
                pair.dst().as_raw_fd(),
                pair.to.as_ptr(),
            )
        })
    }

    /// Rename the name to `to` unless something is there, failing `AlreadyExists` if it is.
    /// Where the filesystem has no `RENAME_NOREPLACE`, by linking `to` and then unlinking
    /// the name, which is not atomic: if the unlink fails the file keeps both names.
    pub fn rename_noreplace(&self, to: &At<'_>) -> io::Result<()> {
        let pair = self.pair(to)?;
        super::rename_noreplace(pair.src(), &pair.from, pair.dst(), &pair.to)
    }

    /// Exchange what the name and `with` bind, atomically. Never emulated: a filesystem
    /// without `RENAME_EXCHANGE` fails the call.
    pub fn exchange(&self, with: &At<'_>) -> io::Result<()> {
        let pair = self.pair(with)?;
        // SAFETY: the descriptors are live and the names NUL-terminated. The raw syscall: not
        // every libc wraps `renameat2`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                pair.src().as_raw_fd(),
                pair.from.as_ptr(),
                pair.dst().as_raw_fd(),
                pair.to.as_ptr(),
                libc::RENAME_EXCHANGE,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Link what the name binds at `to` too; a symlink is linked as itself.
    pub fn link(&self, to: &At<'_>) -> io::Result<()> {
        let pair = self.pair(to)?;
        // SAFETY: the descriptors are live and the names NUL-terminated.
        cvt(unsafe {
            libc::linkat(
                pair.src().as_raw_fd(),
                pair.from.as_ptr(),
                pair.dst().as_raw_fd(),
                pair.to.as_ptr(),
                0,
            )
        })
    }

    /// Set the regular file's access and modification times to now.
    pub fn touch(&self) -> io::Result<()> {
        let (parent, leaf) = self.located()?;
        self.base.fire(hook::PARENT)?;
        let kind = fstatat(parent.as_fd(), &leaf, libc::AT_SYMLINK_NOFOLLOW)?.kind();
        if kind != Kind::File {
            return Err(not_regular(&self.to_string(), kind));
        }
        // SAFETY: the descriptor is live, the name NUL-terminated, and null times mean now.
        cvt(unsafe {
            libc::utimensat(
                parent.as_fd().as_raw_fd(),
                leaf.as_ptr(),
                std::ptr::null(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        })
    }

    /// Fsync the regular file or directory at the name.
    pub fn sync(&self) -> io::Result<()> {
        let (parent, leaf) = self.located()?;
        self.base.fire(hook::PARENT)?;
        // SAFETY: the descriptor is live and the name NUL-terminated.
        let fd = unsafe {
            libc::openat(
                parent.as_fd().as_raw_fd(),
                leaf.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if fd < 0 {
            let e = io::Error::last_os_error();
            return Err(self.explain(&parent, &leaf, e));
        }
        // SAFETY: `fd` is a fresh descriptor this call owns.
        let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        match fstat(file.as_fd())?.kind() {
            Kind::File | Kind::Dir => file.sync_all(),
            kind => Err(not_regular(&self.to_string(), kind)),
        }
    }

    /// The name's parent, resolved now, and the name in it: to keep for a transaction.
    pub fn parent(&self) -> io::Result<(Dir, OsString)> {
        let (parent, leaf) = self.located()?;
        let shown = match self.rel.parent() {
            Some(up) => self.base.shown.join(up),
            None => self.base.shown.clone(),
        };
        let dir = self.base.child(parent.into_owned()?, shown);
        Ok((dir, OsString::from_vec(leaf.into_bytes())))
    }

    fn explain(&self, parent: &Fd<'_>, leaf: &CStr, e: io::Error) -> io::Error {
        // Only the leaf can be a link here: any on the way was refused.
        match e.raw_os_error() {
            Some(libc::ELOOP | libc::ENOTDIR) => {
                match fstatat(parent.as_fd(), leaf, libc::AT_SYMLINK_NOFOLLOW) {
                    Ok(st) if st.kind() == Kind::Symlink => {
                        refused(self.base.shown.join(&self.rel))
                    }
                    _ => e,
                }
            }
            _ => e,
        }
    }
}

impl fmt::Display for At<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.base.shown.join(&self.rel).display().fmt(f)
    }
}

impl fmt::Debug for At<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("At")
            .field(&self.base.shown.join(&self.rel))
            .finish()
    }
}

/// One name in a held directory, owned: what a staging file, an upload, a lease or a gc
/// candidate keeps across threads, awaits and `Drop`.
#[derive(Clone)]
pub struct Held {
    dir: Arc<Dir>,
    name: OsString,
}

impl Held {
    /// The directory the name is in.
    pub fn dir(&self) -> &Arc<Dir> {
        &self.dir
    }

    pub fn name(&self) -> &OsStr {
        &self.name
    }

    /// The name as an [`At`], refused unless it is one component.
    pub fn at(&self) -> io::Result<At<'_>> {
        if self.name.as_bytes().contains(&b'/') {
            return Err(invalid(Path::new(&self.name)));
        }
        Ok(self.dir.at(&self.name))
    }

    pub fn open(&self) -> io::Result<File> {
        self.at()?.open()
    }

    pub fn open_with(&self, how: Open) -> io::Result<File> {
        self.at()?.open_with(how)
    }

    /// Create the file with `mode`, failing if anything is at the name.
    pub fn create_new(&self, mode: u32) -> io::Result<File> {
        self.at()?.open_with(Open::new().create_new(mode))
    }

    pub fn stat(&self) -> io::Result<Stat> {
        self.at()?.stat()
    }

    pub fn metadata(&self) -> io::Result<Stat> {
        self.at()?.metadata()
    }

    pub fn read(&self) -> io::Result<Vec<u8>> {
        self.at()?.read()
    }

    pub fn touch(&self) -> io::Result<()> {
        self.at()?.touch()
    }

    pub fn is_file(&self) -> io::Result<bool> {
        self.at()?.is_file()
    }

    pub fn exists(&self) -> io::Result<bool> {
        self.at()?.exists()
    }

    pub fn unlink(&self) -> io::Result<()> {
        self.at()?.unlink()
    }

    pub fn rename(&self, to: &Held) -> io::Result<()> {
        self.at()?.rename(&to.at()?)
    }

    pub fn rename_noreplace(&self, to: &Held) -> io::Result<()> {
        self.at()?.rename_noreplace(&to.at()?)
    }

    pub fn link(&self, to: &Held) -> io::Result<()> {
        self.at()?.link(&to.at()?)
    }

    /// The name, as the operator's path, for messages.
    pub fn display(&self) -> &Self {
        self
    }

    /// Whether the name binds `file` now: the same inode. Nothing at the name is `false`.
    pub fn binds(&self, file: impl AsFd) -> io::Result<bool> {
        let held = fstat(file.as_fd())?;
        match self.stat() {
            Ok(st) => Ok(st.same(&held)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }
}

impl fmt::Display for Held {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.dir.shown.join(&self.name).display().fmt(f)
    }
}

impl fmt::Debug for Held {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Held")
            .field(&self.dir.shown.join(&self.name))
            .finish()
    }
}

/// What an inode is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    Other,
}

impl Kind {
    fn of_mode(mode: u32) -> Kind {
        match mode & libc::S_IFMT {
            libc::S_IFREG => Kind::File,
            libc::S_IFDIR => Kind::Dir,
            libc::S_IFLNK => Kind::Symlink,
            _ => Kind::Other,
        }
    }
}

/// An inode, as `stat(2)` reports it.
#[derive(Clone, Copy, Debug)]
pub struct Stat {
    pub dev: u64,
    pub ino: u64,
    pub uid: u32,
    pub gid: u32,
    /// Type and permission bits.
    pub mode: u32,
    pub nlink: u64,
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    /// 512-byte blocks allocated.
    pub blocks: u64,
    pub blksize: u64,
}

impl Stat {
    // `nlink_t` is 64 bits on x86_64, 32 on other architectures.
    #[allow(clippy::useless_conversion)]
    fn from_raw(st: &libc::stat) -> Stat {
        Stat {
            dev: st.st_dev,
            ino: st.st_ino,
            uid: st.st_uid,
            gid: st.st_gid,
            mode: st.st_mode,
            nlink: u64::from(st.st_nlink),
            size: u64::try_from(st.st_size).unwrap_or(0),
            mtime_sec: st.st_mtime,
            mtime_nsec: st.st_mtime_nsec,
            blocks: u64::try_from(st.st_blocks).unwrap_or(0),
            blksize: u64::try_from(st.st_blksize).unwrap_or(0),
        }
    }

    pub fn kind(&self) -> Kind {
        Kind::of_mode(self.mode)
    }

    pub fn is_file(&self) -> bool {
        self.kind() == Kind::File
    }

    pub fn is_dir(&self) -> bool {
        self.kind() == Kind::Dir
    }

    pub fn is_symlink(&self) -> bool {
        self.kind() == Kind::Symlink
    }

    /// The size in bytes.
    pub fn len(&self) -> u64 {
        self.size
    }

    pub fn is_empty(&self) -> bool {
        self.size == 0
    }

    /// Whether both are the same inode.
    pub fn same(&self, other: &Stat) -> bool {
        (self.dev, self.ino) == (other.dev, other.ino)
    }

    /// The modification time.
    pub fn modified(&self) -> SystemTime {
        let nsec = u32::try_from(self.mtime_nsec).unwrap_or(0);
        match u64::try_from(self.mtime_sec) {
            Ok(sec) => SystemTime::UNIX_EPOCH + Duration::new(sec, nsec),
            Err(_) => {
                SystemTime::UNIX_EPOCH - Duration::from_secs(self.mtime_sec.unsigned_abs())
                    + Duration::from_nanos(u64::from(nsec))
            }
        }
    }
}

/// The entries of a [`Dir`], read lazily. An error reading the directory ends them; one
/// looking at an entry is that entry's alone.
pub struct Entries<'a> {
    dir: &'a Dir,
    stream: *mut libc::DIR,
    /// The stream's descriptor, for `fstatat`.
    fd: RawFd,
    /// Read to the end, or to an error, which would come again.
    ended: bool,
}

// SAFETY: the stream is used by one thread at a time, through `&mut self`.
unsafe impl Send for Entries<'_> {}

/// One entry of [`Entries`].
#[derive(Debug, Clone)]
pub struct DirEntry {
    name: OsString,
    kind: Kind,
}

impl DirEntry {
    pub fn name(&self) -> &OsStr {
        &self.name
    }

    pub fn into_name(self) -> OsString {
        self.name
    }

    /// What the entry is, a symlink as itself.
    pub fn kind(&self) -> Kind {
        self.kind
    }
}

impl Iterator for Entries<'_> {
    type Item = io::Result<DirEntry>;

    fn next(&mut self) -> Option<io::Result<DirEntry>> {
        if self.ended {
            return None;
        }
        loop {
            // `readdir` returns null at the end and on error; errno tells them apart.
            // SAFETY: errno is this thread's own.
            unsafe { *libc::__errno_location() = 0 };
            // SAFETY: the stream is open until `drop`.
            let entry = unsafe { libc::readdir(self.stream) };
            if entry.is_null() {
                let e = io::Error::last_os_error();
                self.ended = true;
                return (e.raw_os_error() != Some(0)).then_some(Err(e));
            }
            // SAFETY: a non-null entry's fields are valid until the next `readdir`, and its
            // `d_name` is NUL-terminated. No reference is made to `d_name`, whose declared
            // length may reach past the record.
            let (name, d_type) = unsafe {
                (
                    CStr::from_ptr((&raw const (*entry).d_name).cast()),
                    (*entry).d_type,
                )
            };
            if name.to_bytes() == b"." || name.to_bytes() == b".." {
                continue;
            }
            let forced = match self.dir.fire(hook::ENTRY_TYPE) {
                Ok(forced) => forced,
                Err(e) => return Some(Err(e)),
            };
            let kind = match d_type {
                _ if forced => None,
                libc::DT_REG => Some(Kind::File),
                libc::DT_DIR => Some(Kind::Dir),
                libc::DT_LNK => Some(Kind::Symlink),
                libc::DT_UNKNOWN => None,
                _ => Some(Kind::Other),
            };
            let name = name.to_owned();
            let kind = match kind {
                Some(kind) => kind,
                // SAFETY: the stream's descriptor is open until `drop`.
                None => match fstatat(
                    unsafe { BorrowedFd::borrow_raw(self.fd) },
                    &name,
                    libc::AT_SYMLINK_NOFOLLOW,
                ) {
                    Ok(st) => st.kind(),
                    // Gone since it was listed: as if it had not been.
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) => return Some(Err(e)),
                },
            };
            return Some(Ok(DirEntry {
                name: OsString::from_vec(name.into_bytes()),
                kind,
            }));
        }
    }
}

impl Drop for Entries<'_> {
    fn drop(&mut self) {
        // SAFETY: the stream is open, and closing it closes the descriptor it owns.
        unsafe { libc::closedir(self.stream) };
    }
}

/// Whether `e` is a refusal to go through a symlink below a [`Dir`].
pub fn is_refused_link(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<RefusedLink>())
}

/// A symlink met below a pinned directory.
#[derive(Debug)]
struct RefusedLink(PathBuf);

impl fmt::Display for RefusedLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} is a symbolic link, which is not followed here",
            self.0.display()
        )
    }
}

impl std::error::Error for RefusedLink {}

fn refused(path: PathBuf) -> io::Error {
    io::Error::new(
        io::Error::from_raw_os_error(libc::ELOOP).kind(),
        RefusedLink(path),
    )
}

fn invalid(rel: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "{rel:?} is not a name below a directory: it must be relative, without `.`, `..` \
             or empty components, and without NUL"
        ),
    )
}

fn not_regular(shown: &str, kind: Kind) -> io::Error {
    match kind {
        Kind::Dir => io::Error::from_raw_os_error(libc::EISDIR),
        _ => io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{shown} is not a regular file"),
        ),
    }
}

/// `rel`'s components, checked on its raw bytes: relative, non-empty, no `.`, `..` or empty
/// component, no NUL.
fn split(rel: &Path) -> io::Result<Vec<CString>> {
    let bytes = rel.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.first() == Some(&b'/') || bytes.contains(&0) {
        return Err(invalid(rel));
    }
    bytes
        .split(|&b| b == b'/')
        .map(|c| {
            if c.is_empty() || c == b"." || c == b".." {
                return Err(invalid(rel));
            }
            CString::new(c).map_err(|_| invalid(rel))
        })
        .collect()
}

fn cvt(rc: libc::c_int) -> io::Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn fstat(fd: BorrowedFd<'_>) -> io::Result<Stat> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: the descriptor is live and the kernel writes one `struct stat`; `fstat` accepts
    // an `O_PATH` descriptor since Linux 3.6.
    if unsafe { libc::fstat(fd.as_raw_fd(), st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful call filled the struct.
    Ok(Stat::from_raw(&unsafe { st.assume_init() }))
}

/// What `name` is in `dir`, a symlink not followed.
pub(crate) fn lstat_in(dir: BorrowedFd<'_>, name: &CStr) -> io::Result<Stat> {
    fstatat(dir, name, libc::AT_SYMLINK_NOFOLLOW)
}

fn fstatat(dir: BorrowedFd<'_>, name: &CStr, flags: libc::c_int) -> io::Result<Stat> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: the descriptor is live, the name NUL-terminated, and the kernel writes one
    // `struct stat`.
    if unsafe { libc::fstatat(dir.as_raw_fd(), name.as_ptr(), st.as_mut_ptr(), flags) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful call filled the struct.
    Ok(Stat::from_raw(&unsafe { st.assume_init() }))
}

/// Make `file`, opened `O_NONBLOCK` to be looked at first, blocking again.
fn clear_nonblock(file: &File) -> io::Result<()> {
    // SAFETY: the descriptor is live.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: as above.
    cvt(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK) })
}

#[cfg(any(test, feature = "test-util"))]
mod hooks {
    use std::collections::HashMap;
    use std::io;
    use std::sync::{Arc, Mutex, PoisonError};

    type Hook = Box<dyn FnMut() -> io::Result<()> + Send>;

    /// A test's hooks: closures run at named points of the operations of the object that
    /// carries them (a [`super::Dir`], and whatever other crates build on one), so a test can
    /// replace a path between two of its syscalls or fail it there. Clones share the hooks.
    /// Carried by the object rather than by a thread, so work the object hands to other
    /// threads runs them too.
    #[derive(Clone, Default)]
    pub struct Hooks(Arc<Mutex<HashMap<String, Vec<Hook>>>>);

    impl Hooks {
        pub fn new() -> Hooks {
            Hooks::default()
        }

        /// Run `f` each time `point` is reached; an error it returns is the operation's.
        pub fn on(&self, point: &str, f: impl FnMut() -> io::Result<()> + Send + 'static) {
            self.lock()
                .entry(point.to_owned())
                .or_default()
                .push(Box::new(f));
        }

        /// Run `f` the next time `point` is reached, then never again.
        pub fn once(&self, point: &str, f: impl FnOnce() -> io::Result<()> + Send + 'static) {
            let mut f = Some(f);
            self.on(point, move || match f.take() {
                Some(f) => f(),
                None => Ok(()),
            });
        }

        /// Remove every hook at `point`.
        pub fn clear(&self, point: &str) {
            self.lock().remove(point);
        }

        /// Run the hooks at `point`, in the order they were set; whether there were any.
        /// They run unlocked, so a hook may itself reach a point of the same hooks.
        pub fn fire(&self, point: &str) -> io::Result<bool> {
            let Some(mut hooks) = self.lock().remove(point) else {
                return Ok(false);
            };
            let mut done = Ok(true);
            for hook in &mut hooks {
                if let Err(e) = hook() {
                    done = Err(e);
                    break;
                }
            }
            // Put them back ahead of any a hook set meanwhile.
            let mut map = self.lock();
            let added = map.remove(point).unwrap_or_default();
            hooks.extend(added);
            map.insert(point.to_owned(), hooks);
            done
        }

        fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Vec<Hook>>> {
            self.0.lock().unwrap_or_else(PoisonError::into_inner)
        }
    }

    impl std::fmt::Debug for Hooks {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_set().entries(self.lock().keys()).finish()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, symlink};
    use std::sync::atomic::AtomicUsize;
    use vk_testtmp::Scratch;

    /// `tmp/root` holding `sub/file` ("inside"), and `tmp/outside` holding `secret`
    /// ("secret") and the directory `far`.
    fn tree(name: &str) -> (Scratch, PathBuf, PathBuf) {
        let tmp = Scratch::dir(name);
        let root = tmp.join("root");
        let outside = tmp.join("outside");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/file"), b"inside").unwrap();
        std::fs::create_dir_all(outside.join("far")).unwrap();
        std::fs::write(outside.join("secret"), b"secret").unwrap();
        (tmp, root, outside)
    }

    /// Everything under `dir`, relative, with each file's bytes and each link's target.
    fn snapshot(dir: &Path) -> Vec<(PathBuf, String)> {
        let mut out = Vec::new();
        let mut todo = vec![dir.to_path_buf()];
        while let Some(d) = todo.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                let m = std::fs::symlink_metadata(&p).unwrap();
                let what = if m.file_type().is_symlink() {
                    format!("-> {}", std::fs::read_link(&p).unwrap().display())
                } else if m.is_dir() {
                    todo.push(p.clone());
                    "dir".to_owned()
                } else {
                    String::from_utf8(std::fs::read(&p).unwrap()).unwrap()
                };
                out.push((p.strip_prefix(dir).unwrap().to_path_buf(), what));
            }
        }
        out.sort();
        out
    }

    fn assert_refused<T: fmt::Debug>(r: io::Result<T>, link: &Path) {
        let e = r.unwrap_err();
        assert!(is_refused_link(&e), "{e}");
        assert!(e.to_string().contains(&link.display().to_string()), "{e}");
    }

    #[test]
    fn the_directory_above_is_where_the_directory_is_now() {
        let (_tmp, root, outside) = tree("above");
        let sub = Dir::open(&root).unwrap().dir(Path::new("sub")).unwrap();
        let is_in = |p: &Path| {
            let up = sub.above().unwrap().unwrap();
            up.same(&Dir::open(p).unwrap()).unwrap()
        };
        assert!(is_in(&root));
        std::fs::rename(root.join("sub"), outside.join("sub")).unwrap();
        assert!(is_in(&outside));
        assert!(
            Dir::open(Path::new("/"))
                .unwrap()
                .above()
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn a_mode_is_set_on_the_directory_held() {
        use std::os::unix::fs::PermissionsExt;
        let (_tmp, root, _) = tree("chmod");
        let mode = |name: &str| std::fs::metadata(root.join(name)).unwrap().mode() & 0o7777;
        let held = Dir::open(&root).unwrap().dir(Path::new("sub")).unwrap();
        // One its owner may not read, renamed away with another at its name.
        held.chmod(0o000).unwrap();
        std::fs::rename(root.join("sub"), root.join("moved")).unwrap();
        std::fs::create_dir(root.join("sub")).unwrap();
        std::fs::set_permissions(root.join("sub"), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(mode("moved"), 0);
        held.chmod(0o700).unwrap();
        assert_eq!((mode("moved"), mode("sub")), (0o700, 0o755));
    }

    #[test]
    fn names_that_leave_or_are_not_names_are_refused() {
        let (_tmp, root, outside) = tree("dir-bad-names");
        let before = snapshot(&outside);
        let dir = Dir::open(&root).unwrap();
        let rels: [&[u8]; 11] = [
            b"",
            b"/",
            b"/etc/passwd",
            b"..",
            b"../outside/secret",
            b"sub/../../outside/secret",
            b".",
            b"./sub/file",
            b"sub//file",
            b"sub/",
            b"sub/fi\0le",
        ];
        for rel in rels {
            let rel = Path::new(OsStr::from_bytes(rel));
            let at = dir.at(rel);
            for e in [
                at.stat().unwrap_err(),
                at.open().unwrap_err(),
                at.unlink().unwrap_err(),
                at.open_with(Open::new().create(0o600)).unwrap_err(),
                dir.dir(rel).unwrap_err(),
                dir.dir_or_create(rel, 0o755).unwrap_err(),
            ] {
                assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{rel:?}: {e}");
            }
        }
        let held = Arc::new(Dir::open(&root).unwrap()).hold(OsStr::new("sub/file"));
        assert_eq!(held.open().unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert_eq!(snapshot(&outside), before);
        assert_eq!(std::fs::read(root.join("sub/file")).unwrap(), b"inside");
    }

    #[test]
    fn a_link_at_the_leaf_is_refused_and_its_target_untouched() {
        let (_tmp, root, outside) = tree("dir-leaf-link");
        symlink(outside.join("secret"), root.join("link")).unwrap();
        symlink(outside.join("far"), root.join("dirlink")).unwrap();
        let before = snapshot(&outside);
        let dir = Dir::open(&root).unwrap();
        let at = dir.at("link");
        let shown = root.join("link");
        assert_refused(at.open(), &shown);
        assert_refused(at.read(), &shown);
        assert_refused(at.open_with(Open::new().write().truncate()), &shown);
        assert_refused(at.open_with(Open::new().append()), &shown);
        assert_refused(at.open_with(Open::new().create(0o600)), &shown);
        assert_eq!(
            at.open_with(Open::new().create_new(0o600))
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_refused(at.sync(), &shown);
        assert_eq!(
            at.touch().unwrap_err().kind(),
            io::ErrorKind::InvalidInput,
            "a link is no regular file"
        );
        assert!(!at.is_file().unwrap());
        assert!(at.stat().unwrap().is_symlink(), "seen as itself");
        assert_refused(dir.dir(Path::new("dirlink")), &root.join("dirlink"));
        assert_refused(
            dir.dir_or_create(Path::new("dirlink"), 0o755),
            &root.join("dirlink"),
        );
        assert_eq!(
            dir.at("dirlink").rmdir().unwrap_err().raw_os_error(),
            Some(libc::ENOTDIR),
            "`rmdir` takes the link as itself, which is no directory"
        );
        assert_eq!(snapshot(&outside), before);
        at.unlink().unwrap();
        assert!(
            std::fs::symlink_metadata(&shown).is_err(),
            "the link itself went"
        );
        assert_eq!(snapshot(&outside), before);
    }

    #[test]
    fn a_link_in_the_middle_is_refused_and_its_target_untouched() {
        let (_tmp, root, outside) = tree("dir-middle-link");
        symlink(&outside, root.join("mid")).unwrap();
        std::fs::create_dir(root.join("real")).unwrap();
        symlink(&outside, root.join("real/deeper")).unwrap();
        let before = snapshot(&outside);
        let dir = Dir::open(&root).unwrap();
        let mid = root.join("mid");
        assert_refused(dir.at("mid/secret").open(), &mid);
        assert_refused(dir.at("mid/secret").stat(), &mid);
        assert_refused(dir.at("mid/secret").unlink(), &mid);
        assert_refused(
            dir.at("mid/new").open_with(Open::new().create_new(0o600)),
            &mid,
        );
        assert_refused(dir.at("mid/far").rmdir(), &mid);
        assert_refused(dir.at("mid/secret").touch(), &mid);
        assert_refused(dir.at("sub/file").rename(&dir.at("mid/file")), &mid);
        assert_refused(dir.at("sub/file").link(&dir.at("mid/file")), &mid);
        assert_refused(dir.at("sub/file").exchange(&dir.at("mid/secret")), &mid);
        assert_refused(dir.dir(Path::new("mid/far")), &mid);
        assert_refused(dir.dir_or_create(Path::new("mid/new/deep"), 0o755), &mid);
        assert_refused(dir.at("mid/secret").parent(), &mid);
        let deeper = root.join("real/deeper");
        assert_refused(dir.at("real/deeper/secret").open(), &deeper);
        assert_refused(
            dir.dir_or_create(Path::new("real/deeper/x"), 0o755),
            &deeper,
        );
        assert_eq!(snapshot(&outside), before);
        assert_eq!(std::fs::read(root.join("sub/file")).unwrap(), b"inside");
    }

    #[test]
    fn a_root_link_is_followed_or_refused_as_asked() {
        let (tmp, root, _outside) = tree("dir-root-link");
        let alias = tmp.join("alias");
        symlink(&root, &alias).unwrap();
        let dir = Dir::open(&alias).unwrap();
        assert_eq!(dir.at("sub/file").read().unwrap(), b"inside");
        assert_eq!(dir.shown(), alias);
        assert_refused(Dir::open_nofollow(&alias), &alias);
        Dir::open_nofollow(&root).unwrap();
        let made = Dir::create_all(&tmp.join("a/b/c"), 0o755).unwrap();
        assert!(made.same(&Dir::open(&tmp.join("a/b/c")).unwrap()).unwrap());
        let again = Dir::create_all(&tmp.join("a/b/c"), 0o755).unwrap();
        assert!(again.same(&made).unwrap());
    }

    #[test]
    fn every_operation_works_below_the_directory() {
        let (tmp, root, _outside) = tree("dir-ops");
        let dir = Dir::open(&root).unwrap();
        let new = dir.at("sub/new");
        assert_eq!(new.to_string(), root.join("sub/new").display().to_string());
        assert!(!new.is_file().unwrap());
        {
            use std::io::Write;
            let mut f = new.open_with(Open::new().create_new(0o640)).unwrap();
            f.write_all(b"one").unwrap();
            let mut f = new.open_with(Open::new().append()).unwrap();
            f.write_all(b" two").unwrap();
        }
        assert_eq!(
            new.open_with(Open::new().create_new(0o640))
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        assert!(new.is_file().unwrap());
        assert_eq!(new.read_to_string().unwrap(), "one two");
        let st = new.stat().unwrap();
        assert_eq!((st.size, st.kind(), st.nlink), (7, Kind::File, 1));
        assert_eq!(st.mode & 0o7777 & !0o640, 0, "never laxer than asked");
        assert!(!dir.at("sub").is_file().unwrap(), "a directory is no file");
        assert_eq!(
            dir.at("sub").open().unwrap_err().raw_os_error(),
            Some(libc::EISDIR)
        );
        assert!(!dir.at("sub/missing/x").is_file().unwrap());
        std::fs::write(root.join("plain"), b"").unwrap();
        assert_eq!(
            dir.at("plain/x").is_file().unwrap_err().raw_os_error(),
            Some(libc::ENOTDIR),
            "only absence is false"
        );
        {
            use std::io::Write;
            let mut f = new
                .open_with(Open::new().write().truncate().create(0o600))
                .unwrap();
            f.write_all(b"three").unwrap();
        }
        assert_eq!(new.read().unwrap(), b"three");
        new.sync().unwrap();
        dir.at("sub").sync().unwrap();

        // Two names: rename, without replacing, exchange, link.
        let other = dir.at("other");
        new.rename(&other).unwrap();
        assert!(!new.is_file().unwrap());
        assert_eq!(other.read().unwrap(), b"three");
        assert_eq!(
            dir.at("sub/file")
                .rename_noreplace(&other)
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(other.read().unwrap(), b"three");
        assert_eq!(dir.at("sub/file").read().unwrap(), b"inside");
        other.rename_noreplace(&new).unwrap();
        assert!(!other.is_file().unwrap());
        new.exchange(&dir.at("sub/file")).unwrap();
        assert_eq!(new.read().unwrap(), b"inside");
        assert_eq!(dir.at("sub/file").read().unwrap(), b"three");
        assert_eq!(
            new.exchange(&dir.at("absent")).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        new.link(&other).unwrap();
        assert_eq!(new.stat().unwrap().nlink, 2);
        assert!(new.stat().unwrap().same(&other.stat().unwrap()));
        assert_eq!(
            new.link(&other).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );

        // Times: aged by hand, then touched.
        let aged = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        std::fs::File::options()
            .write(true)
            .open(root.join("other"))
            .unwrap()
            .set_modified(aged)
            .unwrap();
        assert_eq!(other.stat().unwrap().modified(), aged);
        other.touch().unwrap();
        assert_ne!(other.stat().unwrap().modified(), aged);
        assert_eq!(
            dir.at("sub").touch().unwrap_err().raw_os_error(),
            Some(libc::EISDIR)
        );

        // A parent kept for a transaction.
        let (parent, name) = dir.at("sub/new").parent().unwrap();
        assert_eq!(name, "new");
        assert_eq!(parent.shown(), root.join("sub"));
        assert!(parent.same(&dir.dir(Path::new("sub")).unwrap()).unwrap());
        let (top, name) = dir.at("other").parent().unwrap();
        assert_eq!(name, "other");
        assert!(top.same(&dir).unwrap());

        other.unlink().unwrap();
        assert_eq!(other.unlink().unwrap_err().kind(), io::ErrorKind::NotFound);
        assert!(!root.join("other").exists());
        assert_eq!(
            dir.at("sub").rmdir().unwrap_err().kind(),
            io::ErrorKind::DirectoryNotEmpty
        );
        std::fs::create_dir(root.join("empty")).unwrap();
        dir.at("empty").rmdir().unwrap();
        assert!(!root.join("empty").exists());

        // The directory itself.
        dir.sync().unwrap();
        let st = dir.stat().unwrap();
        let m = std::fs::metadata(&root).unwrap();
        assert_eq!((st.dev, st.ino, st.kind()), (m.dev(), m.ino(), Kind::Dir));
        assert!(dir.statvfs().unwrap().f_bsize > 0);
        // SAFETY: `getegid` cannot fail.
        let gid = unsafe { libc::getegid() };
        let sub = dir.dir(Path::new("sub")).unwrap();
        sub.chgrp_chmod(gid, 0o2750).unwrap();
        let m = std::fs::metadata(root.join("sub")).unwrap();
        assert_eq!((m.mode() & 0o7777, m.gid()), (0o2750, gid));
        sub.chgrp_chmod(gid, 0o755).unwrap();

        // Adopted from a descriptor, and cloned.
        let fd = OwnedFd::from(File::open(&root).unwrap());
        let adopted = Dir::from_fd(fd, root.clone()).unwrap();
        assert!(adopted.same(&dir).unwrap());
        assert!(dir.try_clone().unwrap().same(&dir).unwrap());
        let file = OwnedFd::from(File::open(root.join("sub/file")).unwrap());
        assert_eq!(
            Dir::from_fd(file, root.join("sub/file"))
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOTDIR)
        );
        drop(tmp);
    }

    #[test]
    fn missing_directories_are_made_and_found_ones_reported() {
        let (_tmp, root, _outside) = tree("dir-chain");
        let dir = Dir::open(&root).unwrap();
        let chain = dir.dir_or_create(Path::new("sub/a/b"), 0o750).unwrap();
        let steps: Vec<_> = chain
            .links()
            .map(|(parent, l)| (parent.shown().to_path_buf(), l.name.clone(), l.made))
            .collect();
        assert_eq!(
            steps,
            [
                (root.clone(), "sub".into(), false),
                (root.join("sub"), "a".into(), true),
                (root.join("sub/a"), "b".into(), true),
            ]
        );
        assert!(chain.made_any());
        for (parent, l) in chain.links() {
            let st = parent.at(&l.name).stat().unwrap();
            assert!(
                st.same(&l.dir.stat().unwrap()),
                "{}",
                l.dir.shown().display()
            );
        }
        assert!(root.join("sub/a/b").is_dir());
        let end = chain.into_dir();
        assert_eq!(end.shown(), root.join("sub/a/b"));
        let again = dir.dir_or_create(Path::new("sub/a/b"), 0o750).unwrap();
        assert!(!again.made_any());
        assert!(again.dir().same(&end).unwrap());
        std::fs::write(root.join("plain"), b"").unwrap();
        assert_eq!(
            dir.dir_or_create(Path::new("plain/x"), 0o750)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOTDIR)
        );
    }

    #[test]
    fn a_replaced_root_keeps_every_operation_in_the_directory_opened() {
        let (tmp, root, _outside) = tree("dir-root-replaced");
        let dir = Dir::open(&root).unwrap();
        let moved = tmp.join("moved");
        std::fs::rename(&root, &moved).unwrap();
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/file"), b"decoy").unwrap();
        let decoy = snapshot(&root);

        assert_eq!(dir.at("sub/file").read().unwrap(), b"inside");
        dir.at("sub/new")
            .open_with(Open::new().create_new(0o600))
            .unwrap();
        dir.at("sub/file").rename(&dir.at("top")).unwrap();
        dir.dir_or_create(Path::new("made/deep"), 0o755).unwrap();
        assert!(
            dir.dir(Path::new("made"))
                .unwrap()
                .same(&Dir::open(&moved.join("made")).unwrap())
                .unwrap()
        );

        assert_eq!(snapshot(&root), decoy, "the decoy is untouched");
        assert_eq!(std::fs::read(moved.join("top")).unwrap(), b"inside");
        assert!(moved.join("sub/new").is_file());
        assert!(moved.join("made/deep").is_dir());
        assert!(matches!(dir.names(&root), Named::Elsewhere));
        assert!(matches!(dir.names(&moved), Named::Here));
    }

    /// Two names in one directory are in the one directory, resolved once: a replacement of
    /// it as the second name would be resolved again finds nothing to redirect.
    #[test]
    fn two_names_of_one_directory_resolve_it_once() {
        type Act = fn(&At<'_>, &At<'_>) -> io::Result<()>;
        let acts: [(&str, Act, &[&str]); 3] = [
            ("rename", |a, b| a.rename(b), &["renamed"]),
            ("noreplace", |a, b| a.rename_noreplace(b), &["renamed"]),
            ("link", |a, b| a.link(b), &["file", "renamed"]),
        ];
        for (name, act, left) in acts {
            let (tmp, root, _outside) = tree(&format!("dir-pair-{name}"));
            let hooks = Hooks::new();
            let mut resolved = 0;
            let (sub, moved) = (root.join("sub"), tmp.join("moved"));
            hooks.on(hook::COMPONENT, move || {
                resolved += 1;
                if resolved == 2 {
                    std::fs::rename(&sub, &moved)?;
                    std::fs::create_dir(&sub)?;
                }
                Ok(())
            });
            let dir = Dir::open(&root).unwrap().with_hooks(hooks);
            act(&dir.at("sub/file"), &dir.at("sub/renamed")).unwrap();
            let want: Vec<_> = (left.iter().map(|n| (n.into(), "inside".into()))).collect();
            assert_eq!(snapshot(&root.join("sub")), want, "{name}");
        }
    }

    /// A directory that cannot be read ends its entries with one error, which would come
    /// again for ever.
    #[test]
    fn an_unreadable_listing_ends() {
        let (_tmp, root, _outside) = tree("dir-unreadable");
        let dir = Dir::open(&root).unwrap();
        let mut entries = dir.entries().unwrap();
        let file = File::open(root.join("sub/file")).unwrap();
        // The stream reads a file from now on, which is no directory.
        // SAFETY: both descriptors are live, and the stream owns the one replaced.
        assert!(unsafe { libc::dup3(file.as_raw_fd(), entries.fd, libc::O_CLOEXEC) } >= 0);
        let e = entries.next().unwrap().unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ENOTDIR));
        assert!(entries.next().is_none());
    }

    /// The parent of a leaf is replaced after the operation resolved it: the operation lands
    /// in the directory it resolved, the decoy put at the name stays as it was made.
    #[test]
    fn a_parent_swapped_after_resolution_still_receives_the_operation() {
        let (tmp, root, _outside) = tree("dir-parent-swapped");
        let moved = tmp.join("moved");
        let hooks = Hooks::new();
        let swap = {
            let (root, moved) = (root.clone(), moved.clone());
            move || {
                std::fs::rename(root.join("sub"), &moved)?;
                std::fs::create_dir(root.join("sub"))?;
                std::fs::write(root.join("sub/file"), b"decoy")
            }
        };
        let dir = Dir::open(&root).unwrap().with_hooks(hooks.clone());

        hooks.once(hook::PARENT, swap.clone());
        {
            use std::io::Write;
            let mut f = dir
                .at("sub/new")
                .open_with(Open::new().create_new(0o600))
                .unwrap();
            f.write_all(b"landed").unwrap();
        }
        assert_eq!(std::fs::read(moved.join("new")).unwrap(), b"landed");
        assert_eq!(
            snapshot(&root.join("sub")),
            [("file".into(), "decoy".into())]
        );

        // Two names: their parent is held across the call.
        std::fs::remove_dir_all(root.join("sub")).unwrap();
        std::fs::rename(&moved, root.join("sub")).unwrap();
        hooks.once(hook::PARENT, swap.clone());
        dir.at("sub/file").rename(&dir.at("sub/renamed")).unwrap();
        assert_eq!(
            snapshot(&moved),
            [
                ("new".into(), "landed".into()),
                ("renamed".into(), "inside".into())
            ]
        );
        assert_eq!(
            snapshot(&root.join("sub")),
            [("file".into(), "decoy".into())]
        );

        // Unlinking removes the name where it was resolved.
        std::fs::remove_dir_all(root.join("sub")).unwrap();
        std::fs::rename(&moved, root.join("sub")).unwrap();
        hooks.once(hook::PARENT, swap);
        dir.at("sub/new").unlink().unwrap();
        assert_eq!(snapshot(&moved), [("renamed".into(), "inside".into())]);
        assert_eq!(
            snapshot(&root.join("sub")),
            [("file".into(), "decoy".into())]
        );
    }

    /// A component is replaced by a link just before the walk opens it: refused, and the
    /// link's target untouched. A hook's error is the operation's, before anything is done.
    #[test]
    fn a_component_turned_link_mid_walk_is_refused() {
        let (tmp, root, outside) = tree("dir-component-swapped");
        let before = snapshot(&outside);
        let hooks = Hooks::new();
        let dir = Dir::open(&root).unwrap().with_hooks(hooks.clone());
        let (r, o, t) = (root.clone(), outside.clone(), tmp.to_path_buf());
        hooks.once(hook::COMPONENT, move || {
            std::fs::rename(r.join("sub"), t.join("aside"))?;
            symlink(&o, r.join("sub"))
        });
        assert_refused(
            dir.at("sub/secret")
                .open_with(Open::new().write().truncate()),
            &root.join("sub"),
        );
        assert_eq!(snapshot(&outside), before);

        hooks.once(hook::PARENT, || {
            Err(io::Error::from_raw_os_error(libc::EPERM))
        });
        let e = dir
            .at("made")
            .open_with(Open::new().create_new(0o600))
            .unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::EPERM));
        assert!(!root.join("made").exists());
    }

    #[test]
    fn names_says_what_a_path_names_now() {
        let (tmp, root, _outside) = tree("dir-names");
        let dir = Dir::open(&root).unwrap();
        assert!(matches!(dir.names(&root), Named::Here));
        let alias = tmp.join("alias");
        symlink(&root, &alias).unwrap();
        assert!(
            matches!(dir.names(&alias), Named::Here),
            "links are followed"
        );
        assert!(matches!(dir.names(&root.join("sub")), Named::Elsewhere));
        assert!(matches!(
            dir.names(&root.join("sub/file")),
            Named::Elsewhere
        ));
        assert!(matches!(dir.names(&tmp.join("missing")), Named::Gone));
        assert!(matches!(dir.names(&root.join("sub/file/x")), Named::Gone));
        let moved = tmp.join("moved");
        std::fs::rename(&root, &moved).unwrap();
        assert!(matches!(dir.names(&root), Named::Gone));
        assert!(matches!(dir.names(&moved), Named::Here));
        std::fs::create_dir(&root).unwrap();
        assert!(matches!(dir.names(&root), Named::Elsewhere));
        let looped = tmp.join("loop");
        symlink(&looped, &looped).unwrap();
        match dir.names(&looped) {
            Named::Unknown(e) => assert_eq!(e.raw_os_error(), Some(libc::ELOOP)),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn same_compares_the_directories_held() {
        let (tmp, root, outside) = tree("dir-same");
        let a = Dir::open(&root).unwrap();
        let b = Dir::open(&root).unwrap();
        assert!(a.same(&b).unwrap());
        assert!(!a.same(&Dir::open(&outside).unwrap()).unwrap());
        let sub = a.dir(Path::new("sub")).unwrap();
        assert!(sub.same(&Dir::open(&root.join("sub")).unwrap()).unwrap());
        // Replaced at its path: the held one is no longer what the path opens.
        std::fs::rename(&root, tmp.join("moved")).unwrap();
        std::fs::create_dir(&root).unwrap();
        assert!(!a.same(&Dir::open(&root).unwrap()).unwrap());
        assert!(a.same(&Dir::open(&tmp.join("moved")).unwrap()).unwrap());
        assert!(a.same(&b).unwrap());
    }

    fn listed(dir: &Dir) -> Vec<(OsString, Kind)> {
        let mut out: Vec<_> = dir
            .entries()
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (e.name().to_os_string(), e.kind())
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    #[test]
    fn entries_are_typed_whether_or_not_the_filesystem_says() {
        let (_tmp, root, outside) = tree("dir-entries");
        symlink(&outside, root.join("link")).unwrap();
        let fifo = CString::new(root.join("fifo").as_os_str().as_bytes()).unwrap();
        // SAFETY: the path is NUL-terminated.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        std::fs::write(root.join("plain"), b"").unwrap();
        let want: Vec<(OsString, Kind)> = vec![
            ("fifo".into(), Kind::Other),
            ("link".into(), Kind::Symlink),
            ("plain".into(), Kind::File),
            ("sub".into(), Kind::Dir),
        ];
        let hooks = Hooks::new();
        let dir = Dir::open(&root).unwrap().with_hooks(hooks.clone());
        assert_eq!(listed(&dir), want);
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&asked);
        hooks.on(hook::ENTRY_TYPE, move || {
            count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        });
        assert_eq!(listed(&dir), want, "types looked up as for DT_UNKNOWN");
        assert_eq!(asked.load(std::sync::atomic::Ordering::Relaxed), 4);
        // A listing reads the directory held, whatever its path names now.
        let sub = dir.dir(Path::new("sub")).unwrap();
        std::fs::rename(root.join("sub"), root.join("gone")).unwrap();
        std::fs::create_dir(root.join("sub")).unwrap();
        assert_eq!(listed(&sub), [("file".into(), Kind::File)]);
        // A FIFO is not opened as a file, and opening it does not wait for a writer.
        assert_eq!(
            dir.at("fifo").open().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    /// A held name keeps its directory across threads, its hooks included.
    #[test]
    fn a_held_name_works_where_it_was_held() {
        let (tmp, root, _outside) = tree("dir-held");
        let hooks = Hooks::new();
        let dir = Arc::new(Dir::open(&root).unwrap().with_hooks(hooks.clone()));
        let sub = Arc::new(dir.dir(Path::new("sub")).unwrap());
        let staged = sub.hold(OsStr::new("staged"));
        let fin = sub.hold(OsStr::new("final"));
        assert_eq!(
            staged.to_string(),
            root.join("sub/staged").display().to_string()
        );
        let moved = tmp.join("moved");
        let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let f = Arc::clone(&fired);
        let (r, m) = (root.clone(), moved.clone());
        hooks.once(hook::PARENT, move || {
            f.store(true, std::sync::atomic::Ordering::Relaxed);
            std::fs::rename(&r, &m)?;
            std::fs::create_dir_all(r.join("sub"))
        });
        std::thread::spawn(move || {
            use std::io::Write;
            staged
                .create_new(0o600)
                .unwrap()
                .write_all(b"staged")
                .unwrap();
            assert!(staged.is_file().unwrap());
            staged.rename_noreplace(&fin).unwrap();
            assert!(!staged.is_file().unwrap());
            fin.link(&staged).unwrap();
            assert!(staged.stat().unwrap().same(&fin.stat().unwrap()));
            staged.unlink().unwrap();
        })
        .join()
        .unwrap();
        assert!(fired.load(std::sync::atomic::Ordering::Relaxed));
        assert_eq!(std::fs::read(moved.join("sub/final")).unwrap(), b"staged");
        assert!(!moved.join("sub/staged").exists());
        assert_eq!(snapshot(&root), [("sub".into(), "dir".into())]);
    }

    /// A name joined below another stays below the base, however it is spelt; the parent
    /// pinned for a transaction is the one the name was in, and a name binds the file opened
    /// through it until it is replaced.
    #[test]
    fn joined_names_stay_below_and_pinned_parents_hold() {
        let (_tmp, root, outside) = tree("dir-join");
        let dir = Dir::open(&root).unwrap();
        assert_eq!(dir.join("sub").join("file").read().unwrap(), b"inside");
        assert_eq!(
            dir.join("sub").join("file").display().to_string(),
            root.join("sub/file").display().to_string()
        );
        for bad in [outside.join("secret"), PathBuf::from("../outside/secret")] {
            let e = dir.join("sub").join(&bad).read().unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{bad:?}");
        }
        std::os::unix::fs::symlink("file", root.join("sub/link")).unwrap();
        assert!(dir.join("sub/link").stat().unwrap().is_symlink());
        assert!(is_refused_link(
            &dir.join("sub/link").metadata().unwrap_err()
        ));
        assert!(dir.join("sub/file").metadata().unwrap().is_file());

        let held = dir.join("sub/file").pin_parent().unwrap();
        assert_eq!(held.name(), "file");
        let file = held.open().unwrap();
        assert!(held.binds(&file).unwrap());
        std::fs::write(root.join("sub/fresh"), b"other").unwrap();
        std::fs::rename(root.join("sub/fresh"), root.join("sub/file")).unwrap();
        assert!(!held.binds(&file).unwrap());
        std::fs::remove_file(root.join("sub/file")).unwrap();
        assert!(!held.binds(&file).unwrap());
    }

    /// A bind mount of a directory is the same directory, and not the same mount. In a mount
    /// namespace of its own, by running this test again under `unshare`: skipped where it
    /// makes none.
    #[test]
    fn a_bind_mount_is_another_mount_of_the_same_directory() {
        const TEST: &str = "dir::tests::a_bind_mount_is_another_mount_of_the_same_directory";
        const INSIDE: &str = "VK_FS_TEST_NAMESPACE";
        let unshare = || {
            let mut cmd = std::process::Command::new("unshare");
            cmd.args(["--user", "--map-root-user", "--mount"]);
            cmd
        };
        if std::env::var_os(INSIDE).is_none() {
            if !unshare().arg("true").status().is_ok_and(|s| s.success()) {
                eprintln!("skipping: no mount namespace of its own");
                return;
            }
            let test = std::env::current_exe().unwrap();
            let mut again = unshare();
            again.arg(test).args(["--exact", TEST]).env(INSIDE, "1");
            assert!(again.status().unwrap().success());
            return;
        }
        let tmp = Scratch::dir("dir-same-mount");
        let (dir, bound) = (tmp.join("dir"), tmp.join("bound"));
        std::fs::create_dir(&dir).unwrap();
        std::fs::create_dir(&bound).unwrap();
        let open = |path: &Path| Dir::open(path).unwrap();
        assert!(open(&dir).same_mount(&open(&dir)).unwrap());
        assert!(!open(&dir).same_mount(&open(&bound)).unwrap());
        let path = |p: &Path| CString::new(p.as_os_str().as_bytes()).unwrap();
        let (from, to) = (path(&dir), path(&bound));
        let null = std::ptr::null();
        // SAFETY: NUL-terminated paths alive for the call, and null where none is read.
        let rc =
            unsafe { libc::mount(from.as_ptr(), to.as_ptr(), null, libc::MS_BIND, null.cast()) };
        assert_eq!(rc, 0, "{}", io::Error::last_os_error());
        let (one, other) = (open(&dir), open(&bound));
        // SAFETY: a NUL-terminated path. Only its name goes: `other` keeps the mount.
        unsafe { libc::umount2(to.as_ptr(), libc::MNT_DETACH) };
        assert!(one.same(&other).unwrap());
        assert!(!one.same_mount(&other).unwrap());
    }

    /// How many times `COMPONENT`, `ONE_CALL` and `WALK` ran since last asked, the attempts of
    /// `ONE_CALL` answered with `answers` in turn, and by the kernel after them.
    fn counted(
        hooks: &Hooks,
        answers: &[libc::c_int],
    ) -> impl Fn() -> (usize, usize, usize) + use<> {
        let counter = |point: &str, answers: Vec<libc::c_int>| {
            let count = Arc::new(AtomicUsize::new(0));
            let seen = Arc::clone(&count);
            let mut answers = answers.into_iter();
            hooks.on(point, move || {
                seen.fetch_add(1, Ordering::Relaxed);
                match answers.next() {
                    Some(errno) => Err(io::Error::from_raw_os_error(errno)),
                    None => Ok(()),
                }
            });
            count
        };
        let components = counter(hook::COMPONENT, Vec::new());
        let calls = counter(hook::ONE_CALL, answers.to_vec());
        let walks = counter(hook::WALK, Vec::new());
        move || {
            let taken = |n: &AtomicUsize| n.swap(0, Ordering::Relaxed);
            (taken(&components), taken(&calls), taken(&walks))
        }
    }

    /// Whether the test `name` ran in a process of its own, where no other test's names decide
    /// whether this process still asks for `openat2`. `false` in that process.
    fn ran_alone(name: &str) -> bool {
        vk_testchild::rerun_alone(&format!("dir::tests::{name}"))
    }

    /// `root/a/b/file` ("deep"), beside what [`tree`] makes, opened with fresh hooks.
    fn deep_tree(name: &str) -> (Scratch, PathBuf, Dir, Hooks) {
        let (tmp, root, _) = tree(name);
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        std::fs::write(root.join("a/b/file"), b"deep").unwrap();
        let hooks = Hooks::new();
        let dir = Dir::open(&root).unwrap().with_hooks(hooks.clone());
        (tmp, root, dir, hooks)
    }

    /// The rest of this module once more, without `openat2`.
    #[test]
    fn every_test_here_passes_with_the_walk_alone() {
        if walk_forced() {
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["dir::tests::", "--skip", "with_the_walk_alone"])
            .env(RESOLVE_VAR, "walk")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{stdout}");
        assert!(!stdout.contains(" 0 passed"), "{stdout}");
    }

    /// Resolved by the call itself, not by the walk after it failed; and the directory opened
    /// is the same descriptor either way.
    #[test]
    fn a_deep_name_takes_one_call_and_a_short_one_none() {
        if ran_alone("a_deep_name_takes_one_call_and_a_short_one_none")
            || !(walk_forced() || beneath::kernel_has_it())
        {
            return;
        }
        let (_tmp, _root, dir, hooks) = deep_tree("dir-one-call");
        let counts = counted(&hooks, &[]);
        let deep = match walk_forced() {
            true => (2, 0, 1),
            false => (2, 1, 0),
        };
        assert_eq!(dir.at("a/b/file").read().unwrap(), b"deep");
        assert_eq!(counts(), deep);
        assert_eq!(dir.at("sub/file").read().unwrap(), b"inside");
        assert_eq!(counts(), (1, 0, 0));
        dir.at("a/b/file").rename(&dir.at("a/b/moved")).unwrap();
        assert_eq!(counts(), deep, "one parent, shared");
        let b = dir.dir(Path::new("a/b")).unwrap();
        assert_eq!(counts(), deep);
        // SAFETY: the descriptor is live.
        let (status, own) = unsafe {
            (
                libc::fcntl(b.as_raw_fd(), libc::F_GETFL),
                libc::fcntl(b.as_raw_fd(), libc::F_GETFD),
            )
        };
        let asked = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW;
        assert_eq!((status & asked, own), (asked, libc::FD_CLOEXEC));
    }

    /// Whatever one call fails with, the walk answers for that call: the names found, the link
    /// refused, what is absent. The next name is asked for in one call again. The kernel is not
    /// asked, so this holds with any.
    #[test]
    fn a_failed_call_is_walked_and_the_next_one_made() {
        if walk_forced() || ran_alone("a_failed_call_is_walked_and_the_next_one_made") {
            return;
        }
        let (_tmp, root, dir, hooks) = deep_tree("dir-call-fails");
        symlink("a", root.join("link")).unwrap();
        let spent = [libc::EAGAIN; beneath::ATTEMPTS];
        let cases: [&[libc::c_int]; 4] = [
            &spent,
            &[libc::EPERM],
            &[libc::EINVAL],
            &[libc::EAGAIN, libc::EACCES],
        ];
        for answers in cases {
            let ask = |rel: &str| {
                for point in [hook::COMPONENT, hook::ONE_CALL, hook::WALK] {
                    hooks.clear(point);
                }
                let counts = counted(&hooks, answers);
                let read = dir.at(rel).read();
                assert_eq!(counts(), (2, answers.len(), 1), "{answers:?}");
                read
            };
            assert_eq!(ask("a/b/file").unwrap(), b"deep", "{answers:?}");
            assert_refused(ask("link/b/file"), &root.join("link"));
            let absent = ask("a/none/file").unwrap_err();
            assert_eq!(absent.raw_os_error(), Some(libc::ENOENT), "{answers:?}");
            let through_a_file = ask("sub/file/x").unwrap_err();
            assert_eq!(through_a_file.raw_os_error(), Some(libc::ENOTDIR));
        }
    }

    /// Where there is no `openat2` it is asked for once in the process, by any directory.
    #[test]
    fn a_kernel_without_the_call_is_asked_once() {
        if walk_forced() || ran_alone("a_kernel_without_the_call_is_asked_once") {
            return;
        }
        let (_tmp, root, dir, hooks) = deep_tree("dir-no-call");
        let counts = counted(&hooks, &[libc::ENOSYS]);
        assert_eq!(dir.at("a/b/file").read().unwrap(), b"deep");
        assert_eq!(counts(), (2, 1, 1));
        assert_eq!(dir.at("a/b/file").read().unwrap(), b"deep");
        assert_eq!(counts(), (2, 0, 1));
        let hooks = Hooks::new();
        let counts = counted(&hooks, &[]);
        let other = Dir::open(&root).unwrap().with_hooks(hooks);
        assert_eq!(other.at("a/b/file").read().unwrap(), b"deep");
        assert_eq!(counts(), (2, 0, 1));
    }

    /// A name longer than the kernel takes in one path is a name all the same.
    #[test]
    fn a_name_longer_than_a_path_is_resolved() {
        let (_tmp, root, _) = tree("dir-long");
        let dir = Dir::open(&root).unwrap();
        let rel: PathBuf = std::iter::repeat_n("d".repeat(250), 20).collect();
        assert!(rel.as_os_str().len() > libc::PATH_MAX as usize);
        let end = dir.dir_or_create(&rel, 0o755).unwrap().into_dir();
        assert!(dir.dir(&rel).unwrap().same(&end).unwrap());
        dir.at(rel.join("f"))
            .open_with(Open::new().create_new(0o600))
            .unwrap();
        assert!(end.at("f").is_file().unwrap());
    }

    /// A directory below on a filesystem of its own is reached like any other.
    #[test]
    fn a_mount_below_is_crossed() {
        let below = Dir::open(Path::new("/")).unwrap();
        let there = Dir::open(Path::new("/proc/sys")).unwrap();
        let reached = below.dir(Path::new("proc/sys")).unwrap();
        assert!(reached.same(&there).unwrap());
    }

    /// [`deep_tree`] with `root/link` leading to `outside`, which holds a `b/file` of its own
    /// ("secret").
    fn tree_with_a_way_out(name: &str) -> (Scratch, PathBuf, Dir, Hooks) {
        let (tmp, root, dir, hooks) = deep_tree(name);
        let out = tmp.join("outside");
        std::fs::create_dir(out.join("b")).unwrap();
        std::fs::write(out.join("b/file"), b"secret").unwrap();
        symlink(&out, root.join("link")).unwrap();
        (tmp, root, dir, hooks)
    }

    /// A component exchanged with a link at each point of a resolution: refused when it is a
    /// link by the time it is opened, and of no effect once it was opened.
    #[test]
    fn a_component_exchanged_at_any_point_never_leads_out() {
        if ran_alone("a_component_exchanged_at_any_point_never_leads_out")
            || !(walk_forced() || beneath::kernel_has_it())
        {
            return;
        }
        // The points at which `a` and the link are exchanged, each with which time it is
        // reached, and whether the name is then read or `a` refused.
        let refused_first = (&[(hook::COMPONENT, 1)][..], false);
        let resolved = (&[(hook::PARENT, 1)][..], true);
        let cases = match walk_forced() {
            // Between the two components `a` is already open.
            true => vec![refused_first, (&[(hook::COMPONENT, 2)], true), resolved],
            false => vec![
                refused_first,
                (&[(hook::COMPONENT, 2)], false),
                (&[(hook::ONE_CALL, 1)], false),
                // The call meets the link, and the walk after it the directory.
                (&[(hook::ONE_CALL, 1), (hook::WALK, 1)], true),
                resolved,
            ],
        };
        for (i, (points, read)) in cases.into_iter().enumerate() {
            let (_tmp, root, dir, hooks) = tree_with_a_way_out(&format!("dir-exchange-{i}"));
            let done = Arc::new(AtomicUsize::new(0));
            for &(point, nth) in points {
                let (done, root, mut reached) = (Arc::clone(&done), root.clone(), 0);
                hooks.on(point, move || {
                    reached += 1;
                    if reached == nth {
                        done.fetch_add(1, Ordering::Relaxed);
                        let dir = Dir::open(&root)?;
                        dir.at("a").exchange(&dir.at("link"))?;
                    }
                    Ok(())
                });
            }
            let got = dir.at("a/b/file").read();
            assert_eq!(done.load(Ordering::Relaxed), points.len(), "{points:?}");
            match read {
                true => assert_eq!(got.unwrap(), b"deep", "{points:?}"),
                false => assert_refused(got, &root.join("a")),
            }
        }
    }

    /// The same without a point chosen: exchanges running beside the resolutions, wherever they
    /// fall.
    #[test]
    fn a_component_exchanged_for_a_link_never_leads_out() {
        let (_tmp, _root, dir, _) = tree_with_a_way_out("dir-race");
        let (a, link) = (dir.at("a"), dir.at("link"));
        std::thread::scope(|s| {
            let swapping = s.spawn(|| {
                for _ in 0..20_000 {
                    a.exchange(&link).unwrap();
                }
            });
            loop {
                let last = swapping.is_finished();
                match dir.at("a/b/file").read() {
                    Ok(read) => assert_eq!(read, b"deep"),
                    // `ENOTDIR` for a link gone again when it was looked at.
                    Err(e) => assert!(
                        is_refused_link(&e) || e.raw_os_error() == Some(libc::ENOTDIR),
                        "{e}"
                    ),
                }
                if last {
                    break;
                }
            }
        });
    }
}
