//! A name resolved below a directory in one `openat2(2)`: never through a symlink or a magic
//! link, never out of the directory. The kernel does so since Linux 5.6.

use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// How many times a resolution the kernel asks to be tried again is tried in all.
pub(crate) const ATTEMPTS: usize = 4;

/// Open `rel` below `dir` with `flags`, close-on-exec, in one call that follows no symlink and
/// stays beneath `dir`. `resolve` adds `RESOLVE_*` restrictions to those, such as
/// `RESOLVE_NO_XDEV`. Retried a few times when a rename raced it, then failed with `EAGAIN`.
///
/// There is no fallback: `ENOSYS` where the kernel has no `openat2`. [`Dir`](crate::Dir) falls
/// back to a walk, component by component.
pub fn open_beneath(
    dir: BorrowedFd<'_>,
    rel: &Path,
    flags: libc::c_int,
    resolve: u64,
) -> io::Result<OwnedFd> {
    let rel = CString::new(rel.as_os_str().as_bytes())
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    retried(|| openat2(dir, &rel, flags, resolve))
}

/// What `attempt` returns once it is not `EAGAIN`, or the last of [`ATTEMPTS`].
pub(crate) fn retried<T>(mut attempt: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    for _ in 1..ATTEMPTS {
        match attempt() {
            Err(e) if e.raw_os_error() == Some(libc::EAGAIN) => {}
            done => return done,
        }
    }
    attempt()
}

/// [`open_beneath`], tried once.
pub(crate) fn openat2(
    dir: BorrowedFd<'_>,
    rel: &CStr,
    flags: libc::c_int,
    resolve: u64,
) -> io::Result<OwnedFd> {
    let invalid = |_| io::Error::from_raw_os_error(libc::EINVAL);
    // SAFETY: a zeroed `open_how` is a valid value.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = u64::try_from(flags | libc::O_CLOEXEC).map_err(invalid)?;
    how.resolve =
        libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS | resolve;
    // SAFETY: the descriptor is live, `rel` NUL-terminated, and `how` a valid `open_how` of the
    // size passed. The raw syscall: not every libc wraps `openat2`.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.as_raw_fd(),
            rel.as_ptr(),
            &raw const how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = RawFd::try_from(fd).map_err(|_| io::Error::from_raw_os_error(libc::EBADF))?;
    // SAFETY: `fd` is a fresh descriptor this call owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Whether the kernel, and whatever filters its calls, lets a test use `openat2`; says so when
/// not. Asked with a call of its own, so that one made wrongly above does not skip the tests
/// that would find it.
#[cfg(test)]
pub(crate) fn kernel_has_it() -> bool {
    // SAFETY: a zeroed `open_how` is a valid value.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_CLOEXEC) as u64;
    // SAFETY: the path is NUL-terminated and `how` a valid `open_how` of the size passed.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            c"/".as_ptr(),
            &raw const how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        eprintln!("skipping: no openat2 here: {}", io::Error::last_os_error());
        return false;
    }
    // SAFETY: `fd` is a fresh descriptor this call owns.
    drop(unsafe { OwnedFd::from_raw_fd(fd as RawFd) });
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;
    use std::os::unix::fs::{MetadataExt, symlink};
    use vk_testtmp::Scratch;

    #[test]
    fn a_call_to_try_again_is_tried_a_bounded_number_of_times() {
        let answers = |again: usize| {
            let mut tried = 0;
            let done = retried(|| {
                tried += 1;
                match tried > again {
                    true => Ok(()),
                    false => Err(io::Error::from_raw_os_error(libc::EAGAIN)),
                }
            });
            (tried, done.map_err(|e| e.raw_os_error()))
        };
        assert_eq!(answers(0), (1, Ok(())));
        assert_eq!(answers(ATTEMPTS - 1), (ATTEMPTS, Ok(())));
        assert_eq!(answers(ATTEMPTS), (ATTEMPTS, Err(Some(libc::EAGAIN))));
    }

    #[test]
    fn nothing_is_opened_through_a_link_or_outside() {
        if !kernel_has_it() {
            return;
        }
        let tmp = Scratch::dir("beneath");
        std::fs::create_dir_all(tmp.join("root/sub")).unwrap();
        std::fs::write(tmp.join("root/sub/file"), b"inside").unwrap();
        std::fs::write(tmp.join("secret"), b"secret").unwrap();
        symlink("sub", tmp.join("root/link")).unwrap();
        let root = std::fs::File::open(tmp.join("root")).unwrap();
        let open = |rel: &str| {
            open_beneath(root.as_fd(), Path::new(rel), libc::O_RDONLY, 0)
                .map(|fd| std::io::read_to_string(std::fs::File::from(fd)).unwrap())
                .map_err(|e| e.raw_os_error())
        };
        assert_eq!(open("sub/file").as_deref(), Ok("inside"));
        assert_eq!(open("sub/none"), Err(Some(libc::ENOENT)));
        assert_eq!(open("link/file"), Err(Some(libc::ELOOP)));
        assert_eq!(open("../secret"), Err(Some(libc::EXDEV)));
        assert_eq!(open("/"), Err(Some(libc::EXDEV)));
        assert_eq!(open("sub/fi\0le"), Err(Some(libc::EINVAL)));
    }

    /// `RESOLVE_NO_XDEV` is the caller's to ask for: without it a mount is crossed.
    #[test]
    fn a_mount_is_crossed_unless_refused() {
        if !kernel_has_it() {
            return;
        }
        let root = std::fs::File::open("/").unwrap();
        let open = |resolve| {
            let flags = libc::O_PATH | libc::O_DIRECTORY;
            open_beneath(root.as_fd(), Path::new("proc/sys"), flags, resolve)
        };
        let fd = std::fs::File::from(open(0).unwrap()).metadata().unwrap();
        let there = std::fs::metadata("/proc/sys").unwrap();
        assert_eq!((fd.dev(), fd.ino()), (there.dev(), there.ino()));
        let e = open(libc::RESOLVE_NO_XDEV).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::EXDEV));
    }
}
