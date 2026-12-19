//! A periodic timer on the device's event loop, which asks the guest for its memory statistics.

use std::io;
use std::time::Duration;

use polly::event_manager::Pollable;

/// A monotonic timerfd; expirations the event loop missed collapse into one.
#[cfg(target_os = "linux")]
pub(crate) struct Ticker(std::os::fd::OwnedFd);

#[cfg(target_os = "linux")]
impl Ticker {
    pub(crate) fn new() -> io::Result<Self> {
        use std::os::fd::FromRawFd;
        // SAFETY: no pointers; the descriptor returned is owned here.
        let fd = unsafe {
            libc::timerfd_create(
                libc::CLOCK_MONOTONIC,
                libc::TFD_NONBLOCK | libc::TFD_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just created and nothing else owns it.
        Ok(Self(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) }))
    }

    pub(crate) fn fd(&self) -> Pollable {
        use std::os::fd::AsRawFd;
        self.0.as_raw_fd()
    }

    /// Fire every `period` from now on; a zero period stops it.
    pub(crate) fn set(&self, period: Duration) -> io::Result<()> {
        let spec = libc::timespec {
            tv_sec: period.as_secs() as _,
            tv_nsec: period.subsec_nanos() as libc::c_long,
        };
        let value = libc::itimerspec {
            it_interval: spec,
            it_value: spec,
        };
        // SAFETY: `value` is a valid itimerspec; the old value is not asked for.
        if unsafe { libc::timerfd_settime(self.fd(), 0, &value, std::ptr::null_mut()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Consume the expirations so far.
    pub(crate) fn consume(&self) {
        let mut count = [0u8; 8];
        // SAFETY: reads at most 8 bytes into `count`. Any error is ignored: nothing to read
        // (EAGAIN, a timer stopped since it fired) is the only one a valid timerfd returns.
        unsafe { libc::read(self.fd(), count.as_mut_ptr().cast(), count.len()) };
    }
}

/// No timer outside Linux, so no balloon sizing either.
#[cfg(not(target_os = "linux"))]
pub(crate) struct Ticker(std::convert::Infallible);

#[cfg(not(target_os = "linux"))]
impl Ticker {
    pub(crate) fn new() -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(crate) fn fd(&self) -> Pollable {
        match self.0 {}
    }

    pub(crate) fn set(&self, _period: Duration) -> io::Result<()> {
        match self.0 {}
    }

    pub(crate) fn consume(&self) {
        match self.0 {}
    }
}
