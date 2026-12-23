//! The copies of files rebuilt from their folds, and the rebuilds that make these copies. A copy is
//! kept so that the file can be read again. Each file is rebuilt once for all the readers who wait
//! for it, and only a few rebuilds run at once.
//!
//! Jobs and maintenance keys are both called jobs here. They wait for their turn and for room,
//! first come first served. Room is the number of bytes and of files that the copies may take
//! ([`Bounds`]). The other readers, those of the distribution surfaces, are called public readers
//! here. They have a share of the turns and of the room, and are refused past that share.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use tokio::sync::watch;

use super::worker::{Limits, OverLimit, Program, Stopped, TooLong, Until};
use crate::Lease;
use crate::artifacts::Artifacts;
use crate::artifacts::objects::fold::{Fold, MAX_FILE};

/// The limits of the copies and the rebuilds of a store, in this process.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Bounds {
    /// Bytes of the copies, those being made included.
    pub(crate) bytes: u64,
    /// The number of copies. Each copy keeps a file descriptor open.
    pub(crate) files: usize,
    /// Bytes that must stay free on the filesystem beside the copies.
    pub(crate) headroom: u64,
    /// Background work evicts no copy asked for within this time.
    pub(crate) spared: Duration,
    /// Rebuilds at once.
    pub(crate) running: usize,
    /// Rebuilds at once for public readers.
    pub(crate) running_public: usize,
    /// Rebuilds that public readers asked for and that wait for their turn: in total, and for one
    /// client address.
    pub(crate) waiting_public: usize,
    pub(crate) waiting_client: usize,
    /// Rebuilds that jobs asked for and that wait for their turn or for room.
    pub(crate) waiting_jobs: usize,
    /// The longest a reader waits for a rebuild. The virtual switch of a job's guest resets a
    /// connection on which the guest has sent no packet for 15 minutes, so the registry has to
    /// answer before that.
    pub(crate) patience: Duration,
}

/// Public readers together hold at most 1/`PUBLIC_SHARE` of the room. One client address holds at
/// most 1/`CLIENT_SHARE` of that part, because a client may read as slowly as it likes.
const PUBLIC_SHARE: usize = 2;
const CLIENT_SHARE: usize = 2;

/// The largest file that can have a fold fits in the part of one client address, so any reader can
/// get a copy of any file that has a fold.
const _: () = assert!(MAX_FILE <= Bounds::ROOM / (PUBLIC_SHARE * CLIENT_SHARE) as u64);

/// How often the registry looks for room again for a job that lacks room, and how often work that
/// waits for a [`Turn`] checks whether it can start. Room appears when readers end, and when
/// something else frees space on the filesystem.
const LOOK_AGAIN: Duration = Duration::from_millis(200);

impl Bounds {
    const ROOM: u64 = 4 << 30;
}

impl Default for Bounds {
    fn default() -> Self {
        Bounds {
            // Unit tests keep their stores on a filesystem that may have little free space.
            bytes: if cfg!(test) { 64 << 20 } else { Bounds::ROOM },
            files: 64,
            headroom: if cfg!(test) { 0 } else { 1 << 30 },
            spared: Duration::from_secs(3600),
            running: 2,
            running_public: 1,
            waiting_public: 4,
            waiting_client: 2,
            waiting_jobs: 256,
            patience: Duration::from_secs(14 * 60),
        }
    }
}

/// Who a rebuild is for.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Asker {
    /// The client address that the connection limits count: an IPv4 address, or an IPv6 /64.
    pub(crate) client: Option<IpAddr>,
    /// Whether this is a job or a maintenance key. Otherwise it is a public reader, on a
    /// distribution surface.
    pub(crate) job: bool,
}

/// Why there is no copy to read.
#[derive(Clone, Debug)]
pub(crate) enum Refused {
    /// What reading the file costs the reader, such as body slots, is not available now: try again.
    Unpaid,
    /// There was no room or no turn for the rebuild, the rebuild did not end in time, or the
    /// filesystem filled up during the rebuild: try again once a rebuild may have ended.
    Busy,
    /// The file is too large: a copy of it can never have room on this registry.
    TooLarge(Arc<str>),
    /// The way the store holds the file changed meanwhile, for example because the file was
    /// unfolded: try again.
    Changed,
    /// The registry is being replaced: try again.
    HandingOver,
    /// The file was revoked meanwhile.
    Revoked,
    Failed(Arc<str>),
}

type Outcome = std::result::Result<Arc<Copy>, Refused>;

/// A rebuilt file, checked to be the file asked for. The copy takes its room until the cache and
/// the last reader of the copy have dropped it.
pub(crate) struct Copy {
    pub(crate) file: File,
    room: Arc<Room>,
}

/// A copy, for as long as it is read.
pub(crate) struct Reading {
    pub(crate) copy: Arc<Copy>,
    _share: Option<Share>,
}

/// What the copies take: those kept, those being made, and those only their readers still hold.
#[derive(Default)]
struct Used {
    all: Taken,
    /// The part of `all` taken by copies that a public reader has asked for, even if a copy was
    /// first made for a job.
    public: Taken,
    /// The part of `all` reserved for copies that are being made. The filesystem may still count
    /// this space as free.
    making: Taken,
    /// The copies that public readers hold, by client address. A copy is identified by the address
    /// of its [`Room`] in memory. The value is the size of the copy in bytes, and the number of the
    /// client's reads that hold the copy.
    clients: HashMap<Option<IpAddr>, HashMap<usize, (u64, usize)>>,
}

impl Used {
    /// What the copies held by `client` take, without the copy that `room` belongs to.
    fn held_by(&self, client: Option<IpAddr>, room: Option<&Arc<Room>>) -> Taken {
        let mut held = Taken::default();
        let this = room.map(|r| Arc::as_ptr(r).addr());
        for (room, (bytes, _)) in self.clients.get(&client).into_iter().flatten() {
            if Some(*room) != this {
                held.take(*bytes);
            }
        }
        held
    }
}

/// One read by a public reader, which holds a copy or a copy that is being made.
struct Share {
    client: Option<IpAddr>,
    room: Arc<Room>,
}

impl Share {
    fn new(used: &mut Used, client: Option<IpAddr>, room: &Arc<Room>) -> Share {
        let held = used.clients.entry(client).or_default();
        held.entry(Arc::as_ptr(room).addr())
            .or_insert((room.bytes, 0))
            .1 += 1;
        Share {
            client,
            room: Arc::clone(room),
        }
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        let mut used = lock(&self.room.used);
        let Some(held) = used.clients.get_mut(&self.client) else {
            return;
        };
        let room = Arc::as_ptr(&self.room).addr();
        if let Some((_, reads)) = held.get_mut(&room) {
            *reads -= 1;
            if *reads == 0 {
                held.remove(&room);
            }
        }
        if held.is_empty() {
            used.clients.remove(&self.client);
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Taken {
    bytes: u64,
    files: usize,
}

impl Taken {
    fn take(&mut self, bytes: u64) {
        self.bytes += bytes;
        self.files += 1;
    }

    fn give(&mut self, bytes: u64) {
        self.bytes -= bytes;
        self.files -= 1;
    }

    /// Whether one more copy, of `bytes`, fits within 1/`share` of `bounds`.
    fn fits(&self, bytes: u64, bounds: &Bounds, share: usize) -> bool {
        self.files < bounds.files.div_ceil(share)
            && self.bytes.saturating_add(bytes) <= bounds.bytes / share as u64
    }
}

/// The room of one copy, given back when it is dropped.
pub(crate) struct Room {
    used: Arc<Mutex<Used>>,
    bytes: u64,
    /// Whether this room counts in [`Used::making`], and whether it counts in [`Used::public`].
    /// Both change only while `used` is locked.
    making: AtomicBool,
    public: AtomicBool,
}

impl Room {
    /// Record that the whole file is written. The filesystem now counts the file's bytes as used,
    /// so they no longer have to be kept free for it.
    pub(crate) fn made(&self) {
        let mut used = lock(&self.used);
        if self.making.swap(false, Ordering::Relaxed) {
            used.making.give(self.bytes);
        }
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        self.made();
        let mut used = lock(&self.used);
        used.all.give(self.bytes);
        if *self.public.get_mut() {
            used.public.give(self.bytes);
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

enum Slot {
    Making {
        made: watch::Receiver<Option<Outcome>>,
        /// The number of the [`Ticket`] of this rebuild.
        number: u64,
        /// `None` while a rebuild for a job waits for its turn and its room.
        room: Option<Arc<Room>>,
    },
    Kept {
        copy: Arc<Copy>,
        /// The count of [`State::clock`] when the copy was last asked for.
        used: u64,
        /// When a reader last asked for it.
        at: Instant,
    },
}

#[derive(Default)]
struct State {
    /// By the file's sha256.
    slots: HashMap<String, Slot>,
    clock: u64,
    /// The rebuilds that wait for their turn or for room, and those under way, by the number of
    /// their [`Ticket`]. The work of a [`Turn`] is in `running` too, by the number of that turn.
    waiting: HashMap<u64, Asker>,
    running: HashMap<u64, Asker>,
    /// Whether the work of a [`Turn`] is under way. There is at most one turn at a time.
    maintaining: bool,
    /// In the order they were asked for.
    queue: VecDeque<Job>,
    /// Whether a job in the queue lacked room when the queue was last looked at.
    lacking: bool,
    /// Whether a thread runs that looks for room again for the jobs that lack it.
    looking: bool,
    /// Whether rebuilds are stopped: none may start.
    closed: bool,
    /// Whether another process serves the store now: no copy is kept.
    retired: bool,
    /// Rebuilds asked for since the start, readers who joined one, and passes that looked for room
    /// again.
    #[cfg(test)]
    begun: usize,
    #[cfg(test)]
    joined: usize,
    #[cfg(test)]
    looked: usize,
    /// Turns given to work that no reader waits for.
    #[cfg(test)]
    turns: usize,
}

impl State {
    /// Drop the queued rebuilds nobody waits for any more, and their room.
    fn forget_unwanted(&mut self) {
        let State {
            slots,
            waiting,
            queue,
            lacking,
            ..
        } = self;
        queue.retain_mut(|job| {
            let ticket = &mut job.ticket;
            if ticket.is_wanted() {
                return true;
            }
            // Drop the ticket without telling anybody: nobody waits, and telling would lock the
            // state, which is already locked here.
            ticket.told = None;
            waiting.remove(&ticket.number);
            slots.remove(&ticket.sha256);
            false
        });
        // With no job left, no job lacks room. Clear `lacking` here: [`Copies::next`] may not look
        // at the queue again before a rebuild ends.
        if queue.is_empty() {
            *lacking = false;
        }
    }
}

/// Why there is no room for a copy.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lack {
    /// The copies, including those being made, take too much of the room or of the filesystem's
    /// space. There will be room once enough of them are gone.
    Copies,
    /// Even without any copy, the filesystem would have too little free space.
    Filesystem,
}

/// The copies of a store.
pub(crate) struct Copies {
    bounds: Bounds,
    pub(crate) program: Program,
    /// The program that takes a file apart.
    pub(crate) taker: Program,
    limits: Limits,
    /// When both `state` and `used` are locked, `state` is locked first.
    state: Mutex<State>,
    used: Arc<Mutex<Used>>,
    /// Tells the rebuilds under way to stop.
    stop: AtomicBool,
    /// Woken when a rebuild or the work of a [`Turn`] ends, and when the rebuilds are stopped.
    ended: Condvar,
    /// The bytes that the filesystem would have free without the copies, if a test sets this.
    /// Otherwise the filesystem is asked.
    #[cfg(test)]
    pub(crate) beside: Mutex<Option<u64>>,
}

impl Default for Copies {
    fn default() -> Self {
        Copies::new(Bounds::default(), Program::default(), Limits::default())
    }
}

/// What [`Copies::ask`] answers.
pub(crate) enum Asked {
    Copy(Reading),
    /// Another reader's rebuild is making the copy.
    Pending(Pending),
    /// There is no copy and nobody is making it: the asker has to start the rebuild.
    Begin(Ticket),
    Refused(Refused),
}

/// A copy being made.
pub(crate) struct Pending {
    made: watch::Receiver<Option<Outcome>>,
    share: Option<Share>,
    patience: Duration,
}

impl Pending {
    /// Wait for the copy. If this reader gives up, a rebuild that has begun goes on. A rebuild that
    /// has not begun is dropped if nobody else waits for it.
    pub(crate) async fn copy(mut self) -> std::result::Result<Reading, Refused> {
        let made = self.made.wait_for(|o| o.is_some());
        let Ok(outcome) = tokio::time::timeout(self.patience, made).await else {
            return Err(Refused::Busy);
        };
        let ended = |_| Refused::Failed("the rebuild of this file ended without a result".into());
        let outcome = outcome.map_err(ended)?.clone();
        let copy = outcome.unwrap_or(Err(Refused::Changed))?;
        Ok(Reading {
            copy,
            _share: self.share,
        })
    }
}

impl Copies {
    pub(crate) fn new(bounds: Bounds, program: Program, limits: Limits) -> Self {
        Copies {
            bounds,
            program,
            taker: Program::taker(),
            limits,
            state: Mutex::default(),
            used: Arc::default(),
            stop: AtomicBool::new(false),
            ended: Condvar::new(),
            #[cfg(test)]
            beside: Mutex::default(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    /// The copy of the file `sha256` for `by`, or the rebuild that is making this copy. `None` if
    /// there is neither.
    pub(crate) fn find(&self, sha256: &str, by: Asker) -> Option<Asked> {
        self.find_in(&mut self.state(), sha256, by)
    }

    fn find_in(&self, s: &mut State, sha256: &str, by: Asker) -> Option<Asked> {
        s.clock += 1;
        let now = s.clock;
        // The clone holds the copy or its room from here on, so `share` below does not evict the
        // copy.
        let (found, room) = match s.slots.get_mut(sha256)? {
            Slot::Kept { copy, used, at } => {
                (*used, *at) = (now, Instant::now());
                (Ok(Arc::clone(copy)), Some(Arc::clone(&copy.room)))
            }
            Slot::Making { made, room, .. } => (Err(made.clone()), room.clone()),
        };
        let share = match (by.job, room) {
            (true, _) => None,
            (false, Some(room)) => match self.share(s, &room, by) {
                None => return Some(Asked::Refused(Refused::Busy)),
                share => share,
            },
            // This rebuild was asked for by a job and has no room yet. Whether this public reader
            // can have a share of that room is not known, so the reader is refused.
            (false, None) => return Some(Asked::Refused(Refused::Busy)),
        };
        Some(match found {
            Ok(copy) => Asked::Copy(Reading {
                copy,
                _share: share,
            }),
            Err(made) => Asked::Pending(Pending {
                made,
                share,
                patience: self.bounds.patience,
            }),
        })
    }

    /// Ask for the file `sha256`, of `size` bytes, for `by`. The asker calls this before it checks
    /// the fold, so that others who ask meanwhile wait for the same rebuild.
    ///
    /// A job gets its room together with its turn, so that jobs hold no room while they wait. A
    /// public reader takes its room here, or is refused. `a` is the store that holds these copies.
    pub(crate) fn ask(
        &self,
        a: &Arc<Artifacts>,
        sha256: &str,
        size: u64,
        by: Asker,
    ) -> Result<Asked> {
        let mut s = self.state();
        if let Some(found) = self.find_in(&mut s, sha256, by) {
            #[cfg(test)]
            {
                s.joined += matches!(found, Asked::Pending(_)) as usize;
            }
            // If a job waits for this rebuild, the rebuild counts as a job's, even if a public
            // reader asked for it first.
            let state = &mut *s;
            if by.job
                && let Some(Slot::Making { number, .. }) = state.slots.get(sha256)
                && let Some(waiting) = state.waiting.get_mut(number)
                && !waiting.job
            {
                waiting.job = true;
                drop(s);
                self.pump();
            }
            return Ok(found);
        }
        if s.closed {
            return Ok(Asked::Refused(Refused::HandingOver));
        }
        let root = a.store.root.as_ref();
        if self.never_fits(size, root)? {
            let why = format!("a file of {size} bytes is too large to rebuild on this registry");
            return Ok(Asked::Refused(Refused::TooLarge(why.into())));
        }
        s.forget_unwanted();
        if !self.admits(&s, by) {
            return Ok(Asked::Refused(Refused::Busy));
        }
        let (room, share) = match by.job {
            true => (None, None),
            false => {
                let room = self
                    .room(&mut s, size, by, root, false, Duration::ZERO)?
                    .ok();
                let share = room.as_ref().and_then(|r| self.share(&mut s, r, by));
                if share.is_none() {
                    return Ok(Asked::Refused(Refused::Busy));
                }
                (room, share)
            }
        };
        let (told, made) = watch::channel(None);
        let number = s.clock;
        s.waiting.insert(number, by);
        #[cfg(test)]
        {
            s.begun += 1;
        }
        let slot = Slot::Making {
            made,
            number,
            room: room.clone(),
        };
        s.slots.insert(sha256.to_string(), slot);
        Ok(Asked::Begin(Ticket {
            artifacts: Arc::clone(a),
            sha256: sha256.to_string(),
            number,
            room,
            share,
            told: Some(told),
            otherwise: Refused::Changed,
        }))
    }

    /// Whether `by` may wait for a turn.
    fn admits(&self, s: &State, by: Asker) -> bool {
        let waiting =
            |like: &dyn Fn(&Asker) -> bool| s.waiting.values().filter(|w| like(w)).count();
        match by.job {
            true => waiting(&|w| w.job) < self.bounds.waiting_jobs,
            false => {
                waiting(&|w| !w.job) < self.bounds.waiting_public
                    && waiting(&|w| !w.job && w.client == by.client) < self.bounds.waiting_client
            }
        }
    }

    /// Whether one more rebuild may start: for a job if `job` is true, otherwise for a public
    /// reader.
    fn may_run(&self, s: &State, job: bool) -> bool {
        let public = s.running.values().filter(|r| !r.job).count();
        s.running.len() < self.bounds.running && (job || public < self.bounds.running_public)
    }

    /// The size of the filesystem of `root` and the space free on it, both in bytes.
    fn space(&self, root: &vk_fs::Dir, used: &Used) -> Result<(u64, u64)> {
        let fs = root
            .statvfs()
            .context("looking at the store's filesystem")?;
        let bytes = |blocks: u64| blocks.saturating_mul(fs.f_frsize);
        #[cfg(not(test))]
        let _ = used;
        #[cfg(test)]
        if let Some(beside) = *lock(&self.beside) {
            let copies = used.all.bytes - used.making.bytes;
            return Ok((bytes(fs.f_blocks), beside.saturating_sub(copies)));
        }
        Ok((bytes(fs.f_blocks), bytes(fs.f_bavail)))
    }

    /// Whether a copy of `bytes` can never have room on the filesystem of `root`, even if there is
    /// no other copy.
    fn never_fits(&self, bytes: u64, root: &vk_fs::Dir) -> Result<bool> {
        let whole = self.space(root, &lock(&self.used))?.0;
        Ok(!Taken::default().fits(bytes, &self.bounds, 1)
            || whole < bytes.saturating_add(self.bounds.headroom))
    }

    /// Whether the filesystem of `root` has room for `bytes`, beside all that the copies may still
    /// take and [`Bounds::headroom`]. If so, there is still disk space for the copy of a file that
    /// a reader asks for once those `bytes` are used.
    pub(crate) fn leave_free(&self, bytes: u64, root: &vk_fs::Dir) -> Result<bool> {
        let used = lock(&self.used);
        let free = self.space(root, &used)?.1;
        let copies = self.bounds.bytes.saturating_sub(used.all.bytes);
        let kept = (used.making.bytes)
            .saturating_add(copies)
            .saturating_add(self.bounds.headroom);
        Ok(free >= kept.saturating_add(bytes))
    }

    /// Room for a copy of `bytes` for `by` on the filesystem of `root`. Copies that nobody reads
    /// are evicted to make that room, the longest unused first, but no copy asked for within
    /// `spared`. If evicting them is not enough, returns why there is no room. `waits` tells
    /// whether `by` then waits for the room.
    fn room(
        &self,
        s: &mut State,
        bytes: u64,
        by: Asker,
        root: &vk_fs::Dir,
        waits: bool,
        spared: Duration,
    ) -> Result<std::result::Result<Arc<Room>, Lack>> {
        let (evicted, lack) = {
            let used = lock(&self.used);
            let free = self.space(root, &used)?.1;
            let (evicted, enough) = self.make_way(s, &used, bytes, by, None, free, spared);
            // The filesystem counts only some of the bytes of a copy being made, so none of these
            // bytes are counted here.
            let copies = used.all.bytes - used.making.bytes;
            let needed = bytes.saturating_add(self.bounds.headroom);
            let lack = match free.saturating_add(copies) >= needed {
                true => Lack::Copies,
                false => Lack::Filesystem,
            };
            (evicted, (!enough).then_some(lack))
        };
        // A job that waits for copies to give their room back is the next to get room. The idle
        // copies are evicted for it now: otherwise somebody could start to read them again first.
        // An asker who is refused evicts nothing. Nor does a job that would lack space on the
        // filesystem even without any copy.
        if lack.is_none() || (waits && lack == Some(Lack::Copies)) {
            for sha256 in &evicted {
                s.slots.remove(sha256);
            }
        }
        if let Some(lack) = lack {
            return Ok(Err(lack));
        }
        let mut used = lock(&self.used);
        used.all.take(bytes);
        used.making.take(bytes);
        Ok(Ok(Arc::new(Room {
            used: Arc::clone(&self.used),
            bytes,
            making: AtomicBool::new(true),
            public: AtomicBool::new(false),
        })))
    }

    /// Give `by`, a public reader, a share in the copy that `room` belongs to. `None` if public
    /// readers, or this client, have no share left for it. Public readers together stay within
    /// their part of the room, even when they read copies made for jobs. The rest of the room is
    /// left to jobs.
    fn share(&self, s: &mut State, room: &Arc<Room>, by: Asker) -> Option<Share> {
        let used = lock(&self.used);
        let (evicted, enough) =
            self.make_way(s, &used, room.bytes, by, Some(room), 0, Duration::ZERO);
        drop(used);
        if !enough {
            return None;
        }
        for sha256 in &evicted {
            s.slots.remove(sha256);
        }
        let mut used = lock(&self.used);
        if !room.public.swap(true, Ordering::Relaxed) {
            used.public.take(room.bytes);
        }
        Some(Share::new(&mut used, by.client, room))
    }

    /// The copies to evict for `by` to hold a copy of `bytes`, and whether evicting them is enough.
    /// The copy to hold is the one that `room` belongs to or, if `room` is `None`, a new copy on a
    /// filesystem with `free` bytes left. The copies to evict are named by their file's sha256, the
    /// longest unused first. A copy that is being read is not evicted: it would still take its room
    /// until its last reader ends. A copy asked for within `spared` is not evicted either. Readers
    /// take their copy with the state locked, so a copy found idle here stays idle.
    #[allow(clippy::too_many_arguments)]
    fn make_way(
        &self,
        s: &State,
        used: &Used,
        bytes: u64,
        by: Asker,
        room: Option<&Arc<Room>>,
        mut free: u64,
        spared: Duration,
    ) -> (Vec<String>, bool) {
        let bounds = &self.bounds;
        let mut evicted = Vec::new();
        let client = PUBLIC_SHARE * CLIENT_SHARE;
        if !by.job && !(used.held_by(by.client, room)).fits(bytes, bounds, client) {
            return (evicted, false);
        }
        let mut idle: Vec<_> = (s.slots.iter())
            .filter_map(|(sha256, slot)| match slot {
                Slot::Kept { copy, used, at }
                    if Arc::strong_count(copy) == 1 && at.elapsed() >= spared =>
                {
                    Some((*used, sha256, &copy.room))
                }
                _ => None,
            })
            .collect();
        idle.sort_unstable_by_key(|(used, ..)| *used);
        let is_public = |room: &Room| room.public.load(Ordering::Relaxed);
        let to_share = !by.job && !room.is_some_and(|r| is_public(r));
        let (mut all, mut public) = (used.all, used.public);
        // The filesystem may have less space than the copies may take. A public reader must then
        // leave free what jobs may still take of their part of the room.
        let theirs = bounds.bytes - bounds.bytes / PUBLIC_SHARE as u64;
        loop {
            let jobs = all.bytes - public.bytes;
            let left = match by.job {
                true => 0,
                false => theirs.saturating_sub(jobs),
            };
            let kept = (used.making.bytes)
                .saturating_add(bounds.headroom)
                .saturating_add(left);
            let public_only = if to_share && !public.fits(bytes, bounds, PUBLIC_SHARE) {
                true
            } else if room.is_none() && !all.fits(bytes, bounds, 1) {
                false
            } else if room.is_none() && free < kept.saturating_add(bytes) {
                // While jobs have not used all their part, evicting a copy of the jobs does not
                // help a public reader: the space it frees is left to jobs.
                left > 0
            } else {
                return (evicted, true);
            };
            let next = idle
                .iter()
                .position(|(_, _, room)| !public_only || is_public(room));
            let Some(next) = next else {
                return (evicted, false);
            };
            let (_, sha256, room) = idle.remove(next);
            all.give(room.bytes);
            if is_public(room) {
                public.give(room.bytes);
            }
            free = free.saturating_add(room.bytes);
            evicted.push(sha256.clone());
        }
    }

    /// Wait for a turn for work that no reader waits for: taking a file apart, or a rebuild. Fails
    /// if `until` ends before the turn comes, or if the rebuilds are stopped. At most one such turn
    /// is given at a time, and only while no reader waits for a rebuild. `until.stop` is called
    /// while the state is locked, so it must not lock the state.
    pub(crate) fn turn(&self, until: &Until<'_>) -> Result<Turn<'_>> {
        let mut s = self.state();
        loop {
            // Another program may be about to be executed in this process, so no work may start.
            if s.closed {
                return Err(Stopped.into());
            }
            let left = until.left()?;
            s.forget_unwanted();
            if !s.maintaining && s.waiting.is_empty() && self.may_run(&s, true) {
                break;
            }
            let woken = self.ended.wait_timeout(s, left.min(LOOK_AGAIN));
            s = woken.unwrap_or_else(|e| e.into_inner()).0;
        }
        s.clock += 1;
        let number = s.clock;
        s.running.insert(number, Turn::BY);
        s.maintaining = true;
        #[cfg(test)]
        {
            s.turns += 1;
        }
        Ok(Turn {
            copies: self,
            number,
        })
    }

    /// Start the rebuilds whose turn it is.
    fn pump(&self) {
        while let Some((job, room)) = self.next() {
            // If the thread cannot be started, the job is dropped, and those who wait for the file
            // are told.
            let started = std::thread::Builder::new()
                .name("vk-rebuild".into())
                .spawn(move || job.run(room));
            if let Err(e) = started {
                eprintln!("vk-registry: artifacts: cannot start a thread to rebuild a file: {e}");
            }
        }
    }

    /// Take out of the queue the first rebuild that can start: it has both its turn and its room. A
    /// rebuild for a job gets its room here. If looking for room fails with an error, the rebuild
    /// is returned with this error, and the caller ends it with the error.
    ///
    /// A job that lacks room holds back the jobs after it, because they would take the room it
    /// waits for. It does not hold back a rebuild that already has its room: the job may be waiting
    /// for that very room. It holds back no other reader if the filesystem would have too little
    /// space for it even without any copy: then only something outside this process can free enough
    /// space.
    fn next(&self) -> Option<(Job, Result<()>)> {
        let mut s = self.state();
        s.forget_unwanted();
        if s.running.len() >= self.bounds.running {
            return None;
        }
        let (mut lacking, mut blocked) = (false, false);
        let mut next = None;
        for i in 0..s.queue.len() {
            let ticket = &s.queue[i].ticket;
            let by = s.waiting[&ticket.number];
            if !self.may_run(&s, by.job) {
                continue;
            }
            if ticket.room.is_some() {
                next = Some((i, Ok(None)));
                break;
            }
            if blocked {
                continue;
            }
            let (a, bytes) = (Arc::clone(&ticket.artifacts), s.queue[i].fold.info.size);
            let root = a.store.root.as_ref();
            match self.room(&mut s, bytes, by, root, by.job, Duration::ZERO) {
                Ok(Err(lack)) => {
                    lacking = true;
                    blocked = lack == Lack::Copies;
                }
                Ok(Ok(room)) => {
                    next = Some((i, Ok(Some(room))));
                    break;
                }
                Err(e) => {
                    next = Some((i, Err(e)));
                    break;
                }
            }
        }
        s.lacking = lacking;
        if lacking && !s.looking {
            s.looking = self.look_again(&s.queue[0].ticket.artifacts);
        }
        let (i, room) = next?;
        let mut job = s.queue.remove(i)?;
        let ticket = &mut job.ticket;
        if let Some(by) = s.waiting.remove(&ticket.number) {
            s.running.insert(ticket.number, by);
        }
        let room = room.map(|new| {
            if new.is_some() {
                ticket.room = new;
            }
            if let Some(Slot::Making { room, .. }) = s.slots.get_mut(&ticket.sha256) {
                room.clone_from(&ticket.room);
            }
        });
        Some((job, room))
    }

    /// Start a thread that looks for room until no job lacks any. Returns whether the thread was
    /// started.
    fn look_again(&self, a: &Arc<Artifacts>) -> bool {
        let a = Arc::clone(a);
        let started = std::thread::Builder::new()
            .name("vk-rebuild-room".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(LOOK_AGAIN);
                    a.copies.pump();
                    let mut s = a.copies.state();
                    #[cfg(test)]
                    {
                        s.looked += 1;
                    }
                    if !s.lacking || s.queue.is_empty() {
                        s.looking = false;
                        return;
                    }
                }
            });
        if let Err(e) = &started {
            eprintln!("vk-registry: artifacts: cannot start a thread to wait for room: {e}");
        }
        started.is_ok()
    }

    /// Whether the rebuilds are told to stop.
    pub(crate) fn stopping(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    /// Stop every rebuild and start no new rebuild, because another program is about to be executed
    /// in this process. Returns whether all rebuilds ended within `patience`. If they did, their
    /// child processes are reaped.
    pub(crate) fn stop(&self, patience: Duration) -> bool {
        let queued = {
            let mut s = self.state();
            s.closed = true;
            std::mem::take(&mut s.queue)
        };
        self.stop.store(true, Ordering::Relaxed);
        for job in queued {
            job.ticket.end(Err(Refused::HandingOver));
        }
        // Wake those who wait for a [`Turn`]: their wait then fails with [`Stopped`].
        self.ended.notify_all();
        let (s, _) = self
            .ended
            .wait_timeout_while(self.state(), patience, |s| !s.running.is_empty())
            .unwrap_or_else(|e| e.into_inner());
        s.running.is_empty()
    }

    /// Allow rebuilds again, after [`Copies::stop`].
    pub(crate) fn resume(&self) {
        self.stop.store(false, Ordering::Relaxed);
        self.state().closed = false;
    }

    /// Keep no copies any more. Another process serves the store now, and this process only
    /// finishes the reads it has open. A copy that is being read is dropped with its last reader.
    pub(crate) fn retire(&self) {
        let mut s = self.state();
        s.retired = true;
        s.slots
            .retain(|_, slot| matches!(slot, Slot::Making { .. }));
    }
}

/// The error of a [`Turn`] whose work finds no room for its file.
#[derive(Debug)]
pub(crate) enum NoRoom {
    /// Readers need the room that the copies may take.
    Copies,
    /// The filesystem has too little free space.
    Filesystem,
}

impl std::fmt::Display for NoRoom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            NoRoom::Copies => "readers need all the room for temporary files now: try again later",
            NoRoom::Filesystem => {
                "there is too little free disk space for a temporary file: free some space, then \
                 try again"
            }
        })
    }
}

impl std::error::Error for NoRoom {}

/// The turn of work that no reader waits for: taking a file apart, or a rebuild. Dropping it ends
/// the turn.
pub(crate) struct Turn<'a> {
    copies: &'a Copies,
    number: u64,
}

impl Turn<'_> {
    const BY: Asker = Asker {
        client: None,
        job: true,
    };

    /// Room for a file of `bytes` on the filesystem of `root`. This room counts with the room of
    /// the copies until it is dropped, even if the turn ends first. If there is no room, or if a
    /// job is known to lack room, the error is [`NoRoom`]. If the filesystem is too small for such
    /// a file, the error says so instead, because trying again is no use. Work in the `background`
    /// evicts no copy asked for within [`Bounds::spared`], because readers may still want that
    /// copy.
    pub(crate) fn room(
        &self,
        bytes: u64,
        root: &vk_fs::Dir,
        background: bool,
    ) -> Result<Arc<Room>> {
        let mut s = self.copies.state();
        s.forget_unwanted();
        ensure!(
            !self.copies.never_fits(bytes, root)?,
            "this work needs a temporary file of {bytes} bytes, and the filesystem of the store is \
             too small for it"
        );
        if s.lacking {
            return Err(NoRoom::Copies.into());
        }
        let spared = match background {
            true => self.copies.bounds.spared,
            false => Duration::ZERO,
        };
        let room = (self.copies).room(&mut s, bytes, Self::BY, root, false, spared)?;
        let lacks = |lack| match lack {
            Lack::Copies => NoRoom::Copies,
            Lack::Filesystem => NoRoom::Filesystem,
        };
        room.map_err(|lack| lacks(lack).into())
    }

    /// Call `work` with an [`Until`] that ends when `until` does, when the wall time of `limits` is
    /// up, or when the rebuilds are told to stop, whichever comes first. If the wall time of
    /// `limits` ends the work, the error is [`OverLimit`].
    pub(crate) fn bounded<T>(
        &self,
        limits: &Limits,
        until: &Until<'_>,
        work: impl FnOnce(&Until<'_>) -> Result<T>,
    ) -> Result<T> {
        let within = Until {
            deadline: until.deadline.min(Instant::now() + limits.wall),
            stop: &|| (until.stop)() || self.copies.stopping(),
        };
        match work(&within) {
            Err(e) if e.is::<TooLong>() && within.deadline < until.deadline => {
                Err(OverLimit.into())
            }
            done => done,
        }
    }

    /// The program that rebuilds a span.
    pub(crate) fn program(&self) -> &Program {
        &self.copies.program
    }

    /// The program that takes a file apart.
    pub(crate) fn taker(&self) -> &Program {
        &self.copies.taker
    }

    /// The limits of a rebuild for a reader.
    pub(crate) fn limits(&self) -> &Limits {
        &self.copies.limits
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        {
            let mut s = self.copies.state();
            s.running.remove(&self.number);
            s.maintaining = false;
        }
        self.copies.ended.notify_all();
        self.copies.pump();
    }
}

/// A rebuild that was asked for: its place among the rebuilds that wait, then its turn and its
/// room. Those who wait for the file are always told how the rebuild ended. If the ticket is
/// dropped, they are told what `otherwise` says.
pub(crate) struct Ticket {
    artifacts: Arc<Artifacts>,
    sha256: String,
    number: u64,
    /// `None` while a rebuild for a job waits for its turn and its room.
    room: Option<Arc<Room>>,
    /// The share of the public reader who asked, until [`Ticket::start`] hands it to that reader.
    share: Option<Share>,
    /// `None` once those who wait have been told how the rebuild ended.
    told: Option<watch::Sender<Option<Outcome>>>,
    /// What those who wait are told if this ticket is dropped.
    otherwise: Refused,
}

impl Ticket {
    /// Whether somebody waits for this rebuild.
    fn is_wanted(&self) -> bool {
        // The slot of this rebuild holds one receiver itself.
        (self.told.as_ref()).is_some_and(|told| told.receiver_count() > 1)
    }

    /// Have the file rebuilt from `fold`, whose blobs `lease` holds. `charge` is what the asker
    /// pays for the rebuild. It is held until the rebuild ends, even if the asker no longer waits.
    pub(crate) fn start(
        mut self,
        fold: Fold,
        lease: Lease,
        charge: Arc<dyn Send + Sync>,
    ) -> Pending {
        let a = Arc::clone(&self.artifacts);
        let pending = Pending {
            made: self.told.as_ref().expect("nobody was told yet").subscribe(),
            share: self.share.take(),
            patience: a.copies.bounds.patience,
        };
        self.otherwise =
            Refused::Failed("the rebuild of this file stopped before it was finished".into());
        let job = Job {
            ticket: self,
            fold,
            _lease: lease,
            _charge: charge,
        };
        let late = {
            let mut s = a.copies.state();
            if s.closed {
                Some(job)
            } else {
                s.queue.push_back(job);
                None
            }
        };
        match late {
            Some(job) => drop(job.ticket.end(Err(Refused::HandingOver))),
            None => a.copies.pump(),
        }
        pending
    }

    /// Tell those who wait how the rebuild ended, and leave its turn to the next rebuild. Returns
    /// whether anybody was still waiting.
    pub(crate) fn end(mut self, outcome: Outcome) -> bool {
        self.tell(outcome)
    }

    fn tell(&mut self, outcome: Outcome) -> bool {
        let Some(told) = self.told.take() else {
            return false;
        };
        // Give the room back before anybody can ask for this file again.
        self.room = None;
        self.share = None;
        let copies = &self.artifacts.copies;
        let heard = {
            let mut s = copies.state();
            s.waiting.remove(&self.number);
            s.running.remove(&self.number);
            s.slots.remove(&self.sha256);
            if let Ok(copy) = &outcome
                && !s.retired
            {
                s.clock += 1;
                let kept = Slot::Kept {
                    copy: Arc::clone(copy),
                    used: s.clock,
                    at: Instant::now(),
                };
                s.slots.insert(self.sha256.clone(), kept);
            }
            // Send, then drop the sender, while the state is locked. The channel holds the copy
            // too. If the sender were still there once the state is unlocked, a copy that nobody
            // reads would look as if it were being read.
            let heard = told.send(Some(outcome)).is_ok();
            drop(told);
            heard
        };
        copies.ended.notify_all();
        copies.pump();
        heard
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        self.tell(Err(self.otherwise.clone()));
    }
}

/// Whether `e` comes from a filesystem that is full, or from a disk quota that is used up.
pub(crate) fn is_full(e: &anyhow::Error) -> bool {
    let full = |e: &std::io::Error| {
        use std::io::ErrorKind::{QuotaExceeded, StorageFull};
        matches!(e.kind(), StorageFull | QuotaExceeded)
    };
    e.chain().any(|c| c.downcast_ref().is_some_and(full))
}

/// Turn the failure `e` of a rebuild into what the readers of the file object `file` are told.
pub(crate) fn refusal(file: &str, e: &anyhow::Error) -> Refused {
    if e.is::<Stopped>() {
        Refused::HandingOver
    } else if is_full(e) {
        eprintln!("vk-registry: artifacts: no room to rebuild a file: {e:#}");
        Refused::Busy
    } else {
        Refused::Failed(format!("the file {file} cannot be read: {e:#}").into())
    }
}

/// A rebuild in the queue or under way.
struct Job {
    ticket: Ticket,
    fold: Fold,
    /// Keeps the blobs of the fold in the store until the rebuild ends. The fold may be removed
    /// before that, and a gc may run.
    _lease: Lease,
    _charge: Arc<dyn Send + Sync>,
}

impl Job {
    /// Rebuild the file, and tell those who wait. This runs on a thread of its own. If `room` is an
    /// error, the job got no room, and the rebuild ends with that error.
    fn run(mut self, room: Result<()>) {
        let rebuilt = room.and_then(|()| self.rebuilt());
        let outcome = rebuilt.map_err(|e| refusal(&self.fold.file, &e));
        let outcome = outcome.and_then(|copy| copy);
        let failed = match &outcome {
            Err(Refused::Failed(why)) => Some(Arc::clone(why)),
            _ => None,
        };
        let Job { ticket, .. } = self;
        let heard = ticket.end(outcome);
        // The requests that wait for the file log the failure. If they have all left, log it here.
        if let Some(why) = failed
            && !heard
        {
            eprintln!("vk-registry: artifacts: {why}");
        }
    }

    fn rebuilt(&mut self) -> Result<Outcome> {
        let a = &self.ticket.artifacts;
        let until = Until {
            deadline: Instant::now() + a.copies.limits.wall,
            stop: &|| a.copies.stopping(),
        };
        let file = super::private_file(&a.store)?;
        let (program, limits) = (&a.copies.program, &a.copies.limits);
        super::rebuild(&a.store, &self.fold, &file, program, limits, &until)?;
        // The file may have been revoked during the rebuild, which takes a while.
        if a.revocations()?.revoked(&self.ticket.sha256) {
            return Ok(Err(Refused::Revoked));
        }
        let room = self
            .ticket
            .room
            .take()
            .context("the rebuilt copy has no room")?;
        room.made();
        Ok(Ok(Arc::new(Copy { file, room })))
    }
}

#[cfg(test)]
impl Copies {
    /// How many rebuilds were asked for, wait for their turn, and run.
    pub(crate) fn counts(&self) -> (usize, usize, usize) {
        let s = self.state();
        (s.begun, s.waiting.len(), s.running.len())
    }

    /// How many turns were given to work that no reader waits for.
    pub(crate) fn turns(&self) -> usize {
        self.state().turns
    }

    /// How many readers joined a rebuild asked for by another.
    pub(super) fn joined(&self) -> usize {
        self.state().joined
    }

    /// How many times a thread has looked for room again for the jobs that lack it.
    pub(super) fn looked(&self) -> usize {
        self.state().looked
    }

    /// How many of the kept copies are being read.
    pub(super) fn read(&self) -> usize {
        let s = self.state();
        let kept = s.slots.values().filter_map(|slot| match slot {
            Slot::Kept { copy, .. } => Some(Arc::strong_count(copy) - 1),
            Slot::Making { .. } => None,
        });
        kept.filter(|readers| *readers > 0).count()
    }

    /// Who the rebuilds under way are for, in the order the rebuilds were asked for.
    pub(super) fn running(&self) -> Vec<Asker> {
        let s = self.state();
        let mut running: Vec<_> = s.running.iter().collect();
        running.sort_by_key(|(number, _)| **number);
        running.into_iter().map(|(_, by)| *by).collect()
    }

    /// The bytes and files the copies take, and the bytes of those being made.
    pub(crate) fn taken(&self) -> (u64, usize, u64) {
        let used = lock(&self.used);
        (used.all.bytes, used.all.files, used.making.bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A full disk does not mean that the file is damaged: the reader is refused for now, and can
    /// try again.
    #[test]
    fn a_full_disk_refuses_the_one_request() {
        let failed = |errno| {
            let e = std::io::Error::from_raw_os_error(errno);
            refusal(
                "f",
                &anyhow::Error::from(e).context("writing the rebuilt file"),
            )
        };
        assert!(matches!(failed(libc::ENOSPC), Refused::Busy));
        assert!(matches!(failed(libc::EDQUOT), Refused::Busy));
        assert!(matches!(failed(libc::EIO), Refused::Failed(_)));
    }
}
