//! Requests that failed for lack of host descriptors, and the reclaimer that frees them.
//!
//! A share keeps a descriptor for every inode its guest has looked up and not forgotten, so a
//! guest walking a large tree can use up the process's `RLIMIT_NOFILE`. Only the guest can give
//! those descriptors back, by dropping its caches and sending FORGETs. An embedder that can make
//! it do so waits in [`wait`]; a share that runs out of descriptors wakes it with [`starved`] or
//! [`kick`], and it reads what the guest gave back from [`released`].
//!
//! A request marked with [`starved`] failed before changing anything, so the worker may set it
//! aside and serve it again once the guest has forgotten inodes ([`take_starved`],
//! [`may_wait`], [`Hold`]), instead of answering with `EMFILE` straight away. The worker serves
//! its queues meanwhile: what the guest does to drop its caches may itself need the share.

// Only the Linux passthrough reports starvation.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::cell::Cell;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// A deferred request fails once no inode was released for this long.
pub(crate) const WAIT: Duration = Duration::from_secs(5);

/// How long requests fail at once after one waited for [`WAIT`] in vain, unless an inode is
/// released first.
const GIVE_UP: Duration = Duration::from_secs(30);

/// How often deferred requests are served again when no released inode prompts it: other
/// descriptors, which [`released`] does not count, may have been closed.
pub(crate) const RETRY: Duration = Duration::from_millis(10);

/// The most requests a worker defers at a time; further ones fail at once.
pub(crate) const MAX_DEFERRED: usize = 64;

thread_local! {
    /// Whether the request this thread is serving failed for lack of descriptors, before any
    /// change, and may be served again.
    static STARVED: Cell<bool> = const { Cell::new(false) };
}

/// Whether an embedder waits in [`wait`] to reclaim descriptors.
static RECLAIMER: AtomicBool = AtomicBool::new(false);

/// Set by [`kick`], cleared by [`wait`].
static KICKED: Mutex<bool> = Mutex::new(false);
static KICK: Condvar = Condvar::new();

static RELEASED: AtomicU64 = AtomicU64::new(0);

static GAVE_UP: Mutex<GiveUp> = Mutex::new(GiveUp(None));

/// Whether `e` is the failure to allocate a descriptor, process-wide or system-wide.
pub(crate) fn is_starved(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE))
}

/// Ask the reclaimer to have the guest forget inodes now.
pub(crate) fn kick() {
    if let Ok(mut kicked) = KICKED.lock() {
        *kicked = true;
        KICK.notify_all();
    }
}

/// The request this thread serves failed for lack of descriptors and changed nothing: it may
/// be served again. Kicks the reclaimer.
pub(crate) fn starved() {
    STARVED.with(|s| s.set(true));
    kick();
}

/// Whether the request this thread served was marked with [`starved`]; clears the mark.
pub(crate) fn take_starved() -> bool {
    STARVED.with(|s| s.replace(false))
}

/// A share closed the descriptor of an inode its guest forgot.
pub(crate) fn release() {
    RELEASED.fetch_add(1, Ordering::Relaxed);
}

/// How many inode descriptors the shares of this process have closed since it started. Unlike
/// the count of those held, it shows what a guest gave back even when new lookups took as
/// many again.
pub fn released() -> u64 {
    RELEASED.load(Ordering::Relaxed)
}

/// Until when requests stopped waiting, and the [`released`] count then.
struct GiveUp(Option<(Instant, u64)>);

impl GiveUp {
    /// Whether requests wait again: time is up, or the guest forgot an inode after all.
    fn over(&self, now: Instant, released: u64) -> bool {
        self.0
            .is_none_or(|(until, at)| now >= until || released != at)
    }

    /// Stop waiting from `now`. Whether requests waited until then.
    fn start(&mut self, now: Instant, released: u64) -> bool {
        let waited = self.over(now, released);
        if waited {
            self.0 = Some((now + GIVE_UP, released));
        }
        waited
    }
}

/// Whether a starved request should wait for the reclaimer rather than fail: there is one,
/// and no request has just waited in vain.
pub(crate) fn may_wait() -> bool {
    RECLAIMER.load(Ordering::Relaxed)
        && GAVE_UP
            .lock()
            .map(|gave_up| gave_up.over(Instant::now(), released()))
            .unwrap_or(false)
}

/// A request waited for [`WAIT`] and is still starved: later ones fail at once for a while.
/// Whether this is the first to give up, for one warning per episode.
pub(crate) fn gave_up() -> bool {
    GAVE_UP
        .lock()
        .map(|mut gave_up| gave_up.start(Instant::now(), released()))
        .unwrap_or(false)
}

/// How long a deferred request still waits.
pub(crate) struct Hold {
    deadline: Instant,
}

impl Hold {
    pub(crate) fn new(now: Instant) -> Hold {
        Hold {
            deadline: now + WAIT,
        }
    }

    /// Whether the request, starved again at `now`, keeps waiting. `progress`: inodes were
    /// released since it was last served, so the guest is forgetting them and the wait
    /// starts over.
    pub(crate) fn renew(&mut self, now: Instant, progress: bool) -> bool {
        if progress {
            self.deadline = now + WAIT;
        }
        now < self.deadline
    }
}

/// For the reclaimer: wait up to `timeout` for a share to run out of descriptors. Whether one
/// did. The first call announces the reclaimer, which starved requests then wait for.
pub fn wait(timeout: Duration) -> bool {
    RECLAIMER.store(true, Ordering::Relaxed);
    let Ok(kicked) = KICKED.lock() else {
        std::thread::sleep(timeout);
        return false;
    };
    match KICK.wait_timeout_while(kicked, timeout, |kicked| !*kicked) {
        Ok((mut kicked, _)) => std::mem::replace(&mut *kicked, false),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_starved_mark_is_per_thread_and_taken_once() {
        starved();
        std::thread::spawn(|| assert!(!take_starved()))
            .join()
            .unwrap();
        assert!(take_starved());
        assert!(!take_starved());
    }

    #[test]
    fn only_descriptor_exhaustion_is_starvation() {
        for (errno, starved) in [
            (libc::EMFILE, true),
            (libc::ENFILE, true),
            (libc::ENOENT, false),
            (libc::ENOMEM, false),
        ] {
            assert_eq!(
                is_starved(&io::Error::from_raw_os_error(errno)),
                starved,
                "{errno}"
            );
        }
    }

    #[test]
    fn a_deferred_request_waits_while_inodes_are_released() {
        let t0 = Instant::now();
        let mut hold = Hold::new(t0);
        assert!(hold.renew(t0 + WAIT - RETRY, false));
        assert!(!hold.renew(t0 + WAIT, false));

        // Progress starts the wait over, as often as it comes.
        let mut hold = Hold::new(t0);
        assert!(hold.renew(t0 + WAIT, true));
        assert!(hold.renew(t0 + WAIT * 2 - RETRY, false));
        assert!(hold.renew(t0 + WAIT * 2, true));
        assert!(!hold.renew(t0 + WAIT * 3, false));
    }

    #[test]
    fn giving_up_lasts_until_its_time_or_a_released_inode() {
        let t0 = Instant::now();
        let mut gave_up = GiveUp(None);
        assert!(gave_up.over(t0, 7));

        assert!(gave_up.start(t0, 7), "the first to give up");
        assert!(!gave_up.over(t0, 7));
        assert!(!gave_up.start(t0 + GIVE_UP / 2, 7), "already given up");
        assert!(!gave_up.over(t0 + GIVE_UP - RETRY, 7), "not extended");
        assert!(gave_up.over(t0 + GIVE_UP, 7));
        assert!(gave_up.over(t0 + RETRY, 8), "the guest forgot an inode");

        assert!(gave_up.start(t0 + GIVE_UP, 7));
        assert!(!gave_up.over(t0 + GIVE_UP * 2 - RETRY, 7));
    }
}
