//! Track a process while signalling it or waiting for exit. A pidfd identifies the
//! original process even after PID reuse. Before Linux 5.3 or when a filter blocks
//! `pidfd_open`, use the PID and start time. This can miss reuse within one clock
//! tick or between the start-time check and `kill(2)`.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Set once `pidfd_open` has failed as unsupported: later processes are held by start time
/// without trying it again.
static NO_PIDFD: AtomicBool = AtomicBool::new(false);

/// How often [`Held::gone`] looks again at a process held by its start time.
const PROC_POLL: Duration = Duration::from_millis(20);

/// Signal and wait for the original process, subject to the PID reuse limits above.
/// Exit is visible even before the process is reaped.
pub struct Held {
    by: By,
    pid: i32,
}

enum By {
    Pidfd(OwnedFd),
    /// its start time, in clock ticks since boot
    Start(u64),
}

impl Held {
    /// Process `pid`, or `None` when it is gone.
    pub fn open(pid: i32) -> std::io::Result<Option<Self>> {
        Self::open_with(pid, !NO_PIDFD.load(Ordering::Relaxed))
    }

    /// [`Held::open`], trying a pidfd only with `pidfd`.
    fn open_with(pid: i32, pidfd: bool) -> std::io::Result<Option<Self>> {
        if pidfd {
            // SAFETY: `pidfd_open` takes a pid and flags and returns a new descriptor or -1.
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
            if fd >= 0 {
                let fd =
                    i32::try_from(fd).map_err(|_| std::io::Error::other("pidfd out of range"))?;
                // SAFETY: a fresh descriptor nothing else owns.
                let fd = unsafe { OwnedFd::from_raw_fd(fd) };
                return Ok(Some(Held {
                    by: By::Pidfd(fd),
                    pid,
                }));
            }
            let e = std::io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::ESRCH) => return Ok(None),
                // `pidfd_open` itself never fails with EPERM: that is a seccomp filter.
                Some(libc::ENOSYS | libc::EPERM) => NO_PIDFD.store(true, Ordering::Relaxed),
                _ => return Err(e),
            }
        }
        // Gone or a zombie reads as `None`; a /proc entry that cannot be read or parsed is
        // an error, never taken for an exit.
        Ok(crate::usage::proc_start(pid)?.map(|start| Held {
            by: By::Start(start),
            pid,
        }))
    }

    /// Its pid.
    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// Another handle on the same process.
    pub fn try_clone(&self) -> std::io::Result<Self> {
        let by = match &self.by {
            By::Pidfd(fd) => By::Pidfd(fd.try_clone()?),
            By::Start(start) => By::Start(*start),
        };
        Ok(Held { by, pid: self.pid })
    }

    /// Send `signal`. Return `Ok(false)` if the process is gone and propagate any error
    /// checking its start time.
    pub fn signal(&self, signal: libc::c_int) -> std::io::Result<bool> {
        let rc = match &self.by {
            // SAFETY: `pidfd_send_signal` on a pidfd this value owns, with no siginfo.
            By::Pidfd(fd) => unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd.as_raw_fd(),
                    signal,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            },
            // Signalled only once its start time is read again and matches: an entry that
            // cannot be read says nothing about who has the pid now. The pid can still be
            // reused between this check and the `kill`, by a process whose start time then
            // goes unchecked.
            By::Start(start) => {
                if !still_started(*start, crate::usage::proc_start(self.pid))? {
                    return Ok(false);
                }
                // SAFETY: `kill` takes a pid and a signal number and touches no memory.
                libc::c_long::from(unsafe { libc::kill(self.pid, signal) })
            }
        };
        if rc == 0 {
            return Ok(true);
        }
        let e = std::io::Error::last_os_error();
        match e.raw_os_error() {
            Some(libc::ESRCH) => Ok(false),
            _ => Err(e),
        }
    }

    /// Whether it has exited.
    pub fn exited(&self) -> bool {
        self.gone(Duration::ZERO)
    }

    /// Whether it has exited, waiting up to `timeout` for it to.
    pub fn gone(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        match &self.by {
            By::Pidfd(fd) => loop {
                let mut poll = libc::pollfd {
                    fd: fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                let left = deadline.saturating_duration_since(Instant::now());
                let ms = libc::c_int::try_from(left.as_millis()).unwrap_or(libc::c_int::MAX);
                // SAFETY: one pollfd on the stack, for the duration of the call.
                let n = unsafe { libc::poll(&mut poll, 1, ms) };
                if n >= 0
                    || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted
                {
                    return n > 0;
                }
            },
            By::Start(start) => loop {
                if crate::usage::proc_exited(self.pid, *start) {
                    return true;
                }
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return false;
                }
                std::thread::sleep(left.min(PROC_POLL));
            },
        }
    }
}

/// Compare the saved start time with [`crate::usage::proc_start`]. A missing process
/// or different start time rules out a match. Propagate read errors.
fn still_started(start: u64, now: std::io::Result<Option<u64>>) -> std::io::Result<bool> {
    Ok(now? == Some(start))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_start_time_that_cannot_be_read_again_signals_nothing() {
        assert!(still_started(7, Ok(Some(7))).unwrap());
        assert!(!still_started(7, Ok(Some(8))).unwrap());
        assert!(!still_started(7, Ok(None)).unwrap());
        let unreadable = std::io::Error::from_raw_os_error(libc::EACCES);
        assert!(still_started(7, Err(unreadable)).is_err());
    }

    fn sleeper() -> crate::testchild::Kept {
        crate::testchild::Kept::spawn(std::process::Command::new("sleep").arg("600"))
    }

    fn pid(child: &std::process::Child) -> i32 {
        i32::try_from(child.id()).unwrap()
    }

    #[test]
    fn without_pidfds_a_signal_reaches_a_live_child() {
        let mut child = sleeper();
        let held = Held::open_with(pid(&child), false).unwrap().unwrap();
        assert!(matches!(held.by, By::Start(_)));
        assert!(!held.exited());
        assert!(held.signal(libc::SIGKILL).unwrap());
        // Killed, not yet reaped: a zombie has exited.
        assert!(held.gone(Duration::from_secs(30)));
        assert!(!held.signal(libc::SIGTERM).unwrap());
        assert!(held.try_clone().unwrap().exited());
        child.wait().unwrap();
        // Reaped: its procfs entry is gone, or names another process.
        assert!(held.exited());
        assert!(!held.signal(libc::SIGTERM).unwrap());
    }

    #[test]
    fn without_pidfds_a_zombie_or_reaped_child_is_not_held() {
        let mut child = sleeper();
        let pid = pid(&child);
        let held = Held::open_with(pid, false).unwrap().unwrap();
        child.kill().unwrap();
        assert!(held.gone(Duration::from_secs(30)));
        assert!(Held::open_with(pid, false).unwrap().is_none());
        child.wait().unwrap();
        assert!(Held::open_with(pid, false).unwrap().is_none());
    }

    #[test]
    fn without_pidfds_no_such_pid_is_not_held() {
        assert!(Held::open_with(i32::MAX, false).unwrap().is_none());
    }

    #[test]
    fn a_process_started_at_another_time_is_not_the_one_held() {
        let child = sleeper();
        let real = Held::open_with(pid(&child), false).unwrap().unwrap();
        let By::Start(start) = real.by else {
            unreachable!()
        };
        let other = Held {
            by: By::Start(start + 1),
            pid: pid(&child),
        };
        assert!(other.exited());
        assert!(!other.signal(libc::SIGKILL).unwrap());
        assert!(
            !real.exited(),
            "a process held by another start time was signalled"
        );
    }

    #[test]
    fn a_pidfd_and_a_start_time_agree() {
        let mut child = sleeper();
        let fd = Held::open_with(pid(&child), true).unwrap().unwrap();
        let start = Held::open_with(pid(&child), false).unwrap().unwrap();
        assert!(!fd.exited() && !start.exited());
        assert!(!fd.gone(Duration::from_millis(50)) && !start.gone(Duration::from_millis(50)));
        assert!(fd.signal(libc::SIGKILL).unwrap());
        assert!(fd.gone(Duration::from_secs(30)) && start.gone(Duration::from_secs(30)));
        child.wait().unwrap();
    }
}
