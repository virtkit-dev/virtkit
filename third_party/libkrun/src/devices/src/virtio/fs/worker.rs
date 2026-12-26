#[cfg(target_os = "macos")]
use crossbeam_channel::Sender;
#[cfg(target_os = "macos")]
use utils::worker_message::WorkerMessage;

use std::collections::VecDeque;
use std::io;
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::AtomicI32;
use std::thread;
use std::time::{Duration, Instant};
#[cfg(windows)]
use utils::windows::AsRawFd;

use utils::epoll::{ControlOperation, Epoll, EpollEvent, EventSet};
use utils::eventfd::EventFd;
use vm_memory::GuestMemoryMmap;

use super::super::{FsError, Queue};
use super::augment_fs::AugmentFs;
use super::defs::{HPQ_INDEX, NUM_QUEUES, REQ_INDEX};
use super::descriptor_utils::{Reader, Writer};
use super::entry_filter::EntryFilter;
use super::fd_pressure;
use super::idmap::{IdMap, IdMapFs, IdTable};
use super::inode_alloc::InodeAllocator;
use super::null_fs::NullFs;
use super::passthrough::{self, PassthroughFs};
use super::read_only::PassthroughFsRo;
use super::server::Server;
use super::virtual_entry::VirtualDirEntry;
use crate::virtio::queue::{
    AvailPosition, DescriptorChain, DetachedChain, Error as QueueError, UsedPosition,
};
use crate::virtio::{InterruptTransport, VirtioShmRegion};

enum FsServer {
    ReadWrite(Server<AugmentFs<PassthroughFs>>),
    ReadOnly(Server<AugmentFs<PassthroughFsRo>>),
    // As above, but with a virtiofsd-style soft UID/GID id-map applied at the
    // FileSystem boundary (used when the share carries a non-empty uid/gid map or
    // hidden mode bits).
    ReadWriteMapped(Server<AugmentFs<IdMapFs<PassthroughFs>>>),
    ReadOnlyMapped(Server<AugmentFs<IdMapFs<PassthroughFsRo>>>),
    Null(Server<AugmentFs<NullFs>>),
    // A share whose root is a single host file: serves only that file, never its parent
    // (a single-file bind mount). No AugmentFs — it injects no virtual entries.
    #[cfg(target_os = "linux")]
    SingleFile(Server<super::single_file::SingleFileFs>),
}

impl FsServer {
    fn handle_message(
        &self,
        r: Reader,
        w: Writer,
        allow_idmap: bool,
        shm_region: &Option<VirtioShmRegion>,
        exit_code: &Arc<AtomicI32>,
        #[cfg(target_os = "macos")] map_sender: &Option<Sender<WorkerMessage>>,
    ) -> super::Result<usize> {
        match self {
            FsServer::ReadWrite(s) => s.handle_message(
                r,
                w,
                allow_idmap,
                shm_region,
                exit_code,
                #[cfg(target_os = "macos")]
                map_sender,
            ),
            FsServer::ReadOnly(s) => s.handle_message(
                r,
                w,
                allow_idmap,
                shm_region,
                exit_code,
                #[cfg(target_os = "macos")]
                map_sender,
            ),
            FsServer::ReadWriteMapped(s) => s.handle_message(
                r,
                w,
                allow_idmap,
                shm_region,
                exit_code,
                #[cfg(target_os = "macos")]
                map_sender,
            ),
            FsServer::ReadOnlyMapped(s) => s.handle_message(
                r,
                w,
                allow_idmap,
                shm_region,
                exit_code,
                #[cfg(target_os = "macos")]
                map_sender,
            ),
            FsServer::Null(s) => s.handle_message(
                r,
                w,
                allow_idmap,
                shm_region,
                exit_code,
                #[cfg(target_os = "macos")]
                map_sender,
            ),
            #[cfg(target_os = "linux")]
            FsServer::SingleFile(s) => s.handle_message(
                r,
                w,
                allow_idmap,
                shm_region,
                exit_code,
                #[cfg(target_os = "macos")]
                map_sender,
            ),
        }
    }
}

pub struct FsWorker {
    queues: Vec<Queue>,
    queue_evts: Vec<Arc<EventFd>>,
    interrupt: InterruptTransport,
    mem: GuestMemoryMmap,
    allow_idmap: bool,
    shm_region: Option<VirtioShmRegion>,
    server: FsServer,
    stop_fd: EventFd,
    exit_code: Arc<AtomicI32>,
    #[cfg(target_os = "macos")]
    map_sender: Option<Sender<WorkerMessage>>,
    /// The shared host directory, naming the device in the stall log.
    label: String,
    /// What the stall checks saw of each queue, by queue index.
    stall_watch: [StallWatch; NUM_QUEUES],
    /// Test-only delay to make concurrent large requests exhaust the descriptor ring.
    full_ring_test: bool,
    /// How long to watch the request ring before sleeping.
    poll: PollWindow,
    /// When the worker started the watch of the request ring that found nothing, before it
    /// asked the guest for a kick. `None` when the next kick says nothing of that watch.
    armed: Option<Instant>,
    /// Requests that failed for lack of host descriptors and changed nothing, popped and not
    /// yet answered, oldest first: served again as the guest forgets inodes.
    deferred: VecDeque<Deferred>,
    /// The released-inode count the deferred requests were last served at.
    deferred_seen: u64,
    /// When they are served again even if that count has not moved.
    deferred_retry: Instant,
}

/// A request set aside until descriptors are free again.
struct Deferred {
    chain: DetachedChain,
    hold: fd_pressure::Hold,
}

/// What a stall check reads of one queue: where the avail ring stands, and with `EVENT_IDX`
/// where the used ring does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RingPositions {
    avail: AvailPosition,
    used: Option<UsedPosition>,
}

/// One queue's ring positions at the previous stall check, and those of the stall last
/// reported, so that a stall the recovery does not clear is warned about once.
#[derive(Default)]
struct StallWatch {
    last: Option<RingPositions>,
    reported: Option<RingPositions>,
}

/// A queue whose ring held work and did not move between two stall checks.
#[derive(Debug, PartialEq, Eq)]
struct Stall {
    /// Chains made available and never popped: a kick the worker did not see.
    lost_kick: Option<u16>,
    /// Completions past the driver's `used_event`: an interrupt it did not get.
    lost_interrupt: Option<u16>,
    /// A `used_event` of 0 behind published entries (callbacks left off, or re-armed at a
    /// wrapped index of 0): completions the driver may not be signalled for.
    callbacks_off: bool,
    /// The same positions as the stall last reported: the recovery did not clear it.
    repeat: bool,
}

impl StallWatch {
    /// Record this check's positions and return the stall they show, if the ring did not move
    /// since the previous check. More chains pending than the queue holds are not a ring the
    /// driver could have filled, so they are not read as a lost kick.
    fn observe(&mut self, now: RingPositions, queue_size: u16) -> Option<Stall> {
        if self.last.replace(now) != Some(now) {
            self.reported = None;
            return None;
        }
        let pending = now.avail.pending();
        let lost_kick = Some(pending).filter(|&n| n > 0 && n <= queue_size);
        let lost_interrupt = now.used.map(|u| u.unconsumed()).filter(|&n| n > 0);
        let callbacks_off = now.used.is_some_and(|u| u.callbacks_off());
        if lost_kick.is_none() && lost_interrupt.is_none() && !callbacks_off {
            return None;
        }
        Some(Stall {
            lost_kick,
            lost_interrupt,
            callbacks_off,
            repeat: self.reported.replace(now) == Some(now),
        })
    }
}

/// How often the worker checks its queues for a lost notification, busy or idle: a ring that
/// held work and did not move between two checks is a stall. Idle shares cost one wakeup per
/// period; a lost kick or interrupt costs at most two periods instead of the guest's request
/// blocking for good.
const STALL_CHECK: Duration = Duration::from_secs(10);

/// How long the worker watches the request ring, after serving it, for the guest's next
/// request before it asks to be kicked again and sleeps.
///
/// A kick is a VM exit and a wakeup of this thread; a guest that sends its requests one
/// after the other, each on the reply to the last, pays both for every one that finds the
/// worker asleep. Under nested virtualization the exit costs tens of microseconds.
/// Watching the ring costs host CPU instead, so the window adapts: it closes while the
/// guest's requests come further apart than it could cover, and opens again when a kick
/// shows one that it would have caught. That kick is timed when the worker handles it, late
/// by its own wakeup, so a closed window also opens for a try now and then: a request caught
/// there keeps it open.
#[derive(Debug)]
struct PollWindow {
    /// The longest window, zero when polling is off.
    max: Duration,
    now: Duration,
    /// Kicks since the window closed.
    closed_for: u32,
}

impl PollWindow {
    /// A window halved below this closes.
    const MIN: Duration = Duration::from_micros(8);
    /// `VK_VIRTIOFS_POLL_US` may not ask for more.
    const LIMIT: Duration = Duration::from_millis(1);
    /// How long after a kick the worker still watches an empty ring: past this it sleeps as
    /// soon as the ring is empty, for its other events to get their turn.
    const SLICE: Duration = Duration::from_millis(1);

    /// A closed window opens again for a try every this many kicks.
    const RETRY: u32 = 16;

    /// The longest window on a host that is itself a virtual machine.
    const NESTED: Duration = Duration::from_micros(100);

    /// `VK_VIRTIOFS_POLL_US` gives the longest window in microseconds, 0 for none. Without
    /// it the worker polls only on a host that is itself a virtual machine, where a kick
    /// costs the most, and has a second CPU for the guest to run on meanwhile. Linux only,
    /// where it was measured.
    fn from_env() -> PollWindow {
        let max = match Self::asked() {
            _ if !cfg!(target_os = "linux") => Duration::ZERO,
            Some(max) => max,
            None => nested_poll_window().unwrap_or_default(),
        };
        PollWindow::new(max)
    }

    /// The longest window `VK_VIRTIOFS_POLL_US` asks for, if it does.
    fn asked() -> Option<Duration> {
        std::env::var("VK_VIRTIOFS_POLL_US")
            .ok()
            .and_then(|us| us.parse().ok())
            .map(Duration::from_micros)
    }

    fn new(max: Duration) -> PollWindow {
        let max = max.min(Self::LIMIT);
        PollWindow {
            max,
            now: max,
            closed_for: 0,
        }
    }

    /// A kick was handled `after` the worker started the watch that missed its request. Had the longest
    /// window caught that request, watch that long from now on; otherwise the guest was
    /// away, and each such kick halves the window until it closes. Closed, it opens again
    /// every `RETRY` kicks.
    fn kicked(&mut self, after: Duration) {
        if after < self.max {
            self.caught();
        } else if self.now.is_zero() {
            self.closed_for += 1;
            if self.closed_for == Self::RETRY {
                self.caught();
            }
        } else {
            self.now /= 2;
            if self.now < Self::MIN {
                self.now = Duration::ZERO;
            }
        }
    }

    /// The window caught a request, or would have.
    fn caught(&mut self) {
        self.now = self.max;
        self.closed_for = 0;
    }
}

/// The longest the workers of this process watch their request rings because the host was
/// found to be a virtual machine; `None` when it was not, or when `VK_VIRTIOFS_POLL_US`
/// decides instead.
pub fn nested_poll_window() -> Option<Duration> {
    (cfg!(target_os = "linux")
        && PollWindow::asked().is_none()
        && host_is_virtual()
        && host_cpus() > 1)
        .then_some(PollWindow::NESTED)
}

/// Whether this host runs under a hypervisor, by the bit CPUID reserves for one to say so.
fn host_is_virtual() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::x86_64::__cpuid(1).ecx & (1 << 31) != 0
    }
    #[cfg(not(target_arch = "x86_64"))]
    false
}

/// The CPUs this process may run on.
fn host_cpus() -> usize {
    thread::available_parallelism().map_or(1, |n| n.get())
}

/// Whether INIT offers FUSE_ALLOW_IDMAP. A mapped share does not: with it the guest kernel
/// sends FUSE_INVALID_UIDGID for every request but the creating ones, which the soft map
/// would then translate (or let past `forbid-guest`) instead of the caller's ids.
fn offer_idmap(allow_idmap: bool, mapped: bool) -> bool {
    allow_idmap && !mapped
}

/// Whether a share needs the `IdMapFs` wrapper, which applies the id maps and clears the hidden
/// mode bits.
fn needs_wrap(mapped: bool, hidden_mode: u32) -> bool {
    mapped || hidden_mode != 0
}

/// Whether the share can hide entries: only `PassthroughFsRo` applies a filter.
fn can_hide(read_only: bool, share: Option<&passthrough::Config>) -> bool {
    let is_dir =
        |cfg: &passthrough::Config| std::fs::metadata(&cfg.root_dir).is_ok_and(|m| m.is_dir());
    read_only && share.is_some_and(is_dir)
}

impl FsWorker {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        queues: Vec<Queue>,
        queue_evts: Vec<Arc<EventFd>>,
        interrupt: InterruptTransport,
        mem: GuestMemoryMmap,
        allow_idmap: bool,
        shm_region: Option<VirtioShmRegion>,
        passthrough_cfg: Option<passthrough::Config>,
        read_only: bool,
        uid_map: Vec<String>,
        gid_map: Vec<String>,
        hidden_mode: u32,
        entry_filter: Option<EntryFilter>,
        virtual_entries: Vec<VirtualDirEntry<'static>>,
        stop_fd: EventFd,
        exit_code: Arc<AtomicI32>,
        #[cfg(target_os = "macos")] map_sender: Option<Sender<WorkerMessage>>,
    ) -> Result<Self, io::Error> {
        // Parse the virtiofsd-style spec strings into id tables. Empty maps yield empty
        // (identity) tables. A share with empty maps and no hidden mode bits gets no
        // `IdMapFs` wrapper.
        let parse = |maps: Vec<String>| -> Result<IdTable, io::Error> {
            let parsed = maps
                .iter()
                .map(|m| m.parse::<IdMap>())
                .collect::<Result<Vec<IdMap>, String>>()
                .map_err(io::Error::other)?;
            Ok(IdTable::new(&parsed))
        };
        let uid_table = parse(uid_map)?;
        let gid_table = parse(gid_map)?;
        let mapped = !uid_table.is_empty() || !gid_table.is_empty();
        let allow_idmap = offer_idmap(allow_idmap, mapped);
        let wrapped = needs_wrap(mapped, hidden_mode);

        let label = passthrough_cfg
            .as_ref()
            .map_or_else(|| "(no share)".to_string(), |cfg| cfg.root_dir.clone());
        let inode_alloc = Arc::new(InodeAllocator::new());
        if entry_filter.is_some() && !can_hide(read_only, passthrough_cfg.as_ref()) {
            return Err(io::Error::other(format!(
                "{label}: only a read-only share of a directory can hide entries"
            )));
        }
        let server = match passthrough_cfg {
            // A share rooted at a regular file → serve just that file (single-file bind),
            // never opening or exposing its parent directory. The single-file server does
            // not apply id maps or hide mode bits: a caller that needs id maps or hidden
            // mode bits must share a directory. Linux only: elsewhere a file root keeps
            // failing in `PassthroughFs::new`.
            #[cfg(target_os = "linux")]
            Some(cfg)
                if std::fs::metadata(&cfg.root_dir)
                    .map(|m| m.is_file())
                    .unwrap_or(false) =>
            {
                let fs = super::single_file::SingleFileFs::new(cfg.root_dir.into(), read_only)?;
                FsServer::SingleFile(Server::new(fs))
            }
            Some(cfg) if read_only && wrapped => {
                let inner = PassthroughFsRo::new(cfg, inode_alloc.clone(), entry_filter)?;
                let inner = IdMapFs::new(inner, uid_table, gid_table, hidden_mode);
                FsServer::ReadOnlyMapped(Server::new(AugmentFs::new(
                    inner,
                    &inode_alloc,
                    virtual_entries,
                )))
            }
            Some(cfg) if wrapped => {
                let inner = PassthroughFs::new(cfg, inode_alloc.clone())?;
                let inner = IdMapFs::new(inner, uid_table, gid_table, hidden_mode);
                FsServer::ReadWriteMapped(Server::new(AugmentFs::new(
                    inner,
                    &inode_alloc,
                    virtual_entries,
                )))
            }
            Some(cfg) if read_only => {
                let inner = PassthroughFsRo::new(cfg, inode_alloc.clone(), entry_filter)?;
                FsServer::ReadOnly(Server::new(AugmentFs::new(
                    inner,
                    &inode_alloc,
                    virtual_entries,
                )))
            }
            Some(cfg) => {
                let inner = PassthroughFs::new(cfg, inode_alloc.clone())?;
                FsServer::ReadWrite(Server::new(AugmentFs::new(
                    inner,
                    &inode_alloc,
                    virtual_entries,
                )))
            }
            None => FsServer::Null(Server::new(AugmentFs::new(
                NullFs,
                &inode_alloc,
                virtual_entries,
            ))),
        };
        Ok(Self {
            queues,
            queue_evts,
            interrupt,
            mem,
            allow_idmap,
            shm_region,
            server,
            stop_fd,
            exit_code,
            #[cfg(target_os = "macos")]
            map_sender,
            label,
            stall_watch: Default::default(),
            full_ring_test: std::env::var_os("VK_TEST_VIRTIOFS_ENQUEUE_PC").is_some(),
            poll: PollWindow::from_env(),
            armed: None,
            deferred: VecDeque::new(),
            deferred_seen: 0,
            deferred_retry: Instant::now(),
        })
    }

    pub fn run(self) -> thread::JoinHandle<()> {
        thread::Builder::new()
            .name("fs worker".into())
            .spawn(|| self.work())
            .unwrap()
    }

    fn work(mut self) {
        let virtq_hpq_ev_fd = self.queue_evts[HPQ_INDEX].as_raw_fd();
        let virtq_req_ev_fd = self.queue_evts[REQ_INDEX].as_raw_fd();
        let stop_ev_fd = self.stop_fd.as_raw_fd();

        let mut epoll = Epoll::new().unwrap();

        let _ = epoll.ctl(
            ControlOperation::Add,
            virtq_hpq_ev_fd,
            &EpollEvent::new(EventSet::IN, virtq_hpq_ev_fd as u64),
        );
        let _ = epoll.ctl(
            ControlOperation::Add,
            virtq_req_ev_fd,
            &EpollEvent::new(EventSet::IN, virtq_req_ev_fd as u64),
        );
        let _ = epoll.ctl(
            ControlOperation::Add,
            stop_ev_fd,
            &EpollEvent::new(EventSet::IN, stop_ev_fd as u64),
        );

        let mut epoll_events = vec![EpollEvent::new(EventSet::empty(), 0); 32];
        // On a deadline rather than an idle timeout: under EVENT_IDX, completions after a lost
        // interrupt raise none either, while the guest's other submissions keep waking this
        // thread, so a quiet period may never come.
        let mut next_check = Instant::now() + STALL_CHECK;
        loop {
            if Instant::now() >= next_check {
                self.check_stalled();
                next_check = Instant::now() + STALL_CHECK;
            }
            self.serve_deferred();
            let wake = if self.deferred.is_empty() {
                next_check
            } else {
                next_check.min(self.deferred_retry)
            };
            let timeout = wake.saturating_duration_since(Instant::now());
            let timeout_ms = timeout.as_millis() as i32 + 1;
            match epoll.wait(epoll_events.len(), timeout_ms, epoll_events.as_mut_slice()) {
                Ok(ev_cnt) => {
                    for event in &epoll_events[0..ev_cnt] {
                        let source = event.fd();
                        let event_set = event.event_set();
                        match event_set {
                            EventSet::IN if source == virtq_hpq_ev_fd => {
                                self.handle_event(HPQ_INDEX);
                            }
                            EventSet::IN if source == virtq_req_ev_fd => {
                                self.handle_event(REQ_INDEX);
                            }
                            EventSet::IN if source == stop_ev_fd => {
                                debug!("stopping worker thread");
                                let _ = self.stop_fd.read();
                                return;
                            }
                            _ => {
                                log::warn!(
                                    "Received unknown event: {event_set:?} from fd: {source:?}"
                                );
                            }
                        }
                    }
                }
                Err(e) => {
                    debug!("failed to consume muxer epoll event: {e}");
                }
            }
        }
    }

    fn handle_event(&mut self, queue_index: usize) {
        debug!("Fs: queue event: {queue_index}");
        if let Err(e) = self.queue_evts[queue_index].read() {
            error!("Failed to get queue event: {e:?}");
        }
        if queue_index == REQ_INDEX && !self.poll.max.is_zero() {
            // A kick for a request the last drain already served, having seen it as it
            // asked for kicks again: nothing to serve, and nothing to learn from.
            if self.queues[REQ_INDEX].is_empty(&self.mem) {
                return;
            }
            if let Some(watching) = self.armed.take() {
                self.poll.kicked(watching.elapsed());
            }
            self.armed = Some(self.drain_and_watch());
        } else {
            self.drain(queue_index);
        }
    }

    /// Every `STALL_CHECK`: look for a notification that went missing, from rings that held
    /// work and did not move since the previous check. Chains the driver made available that
    /// were never popped mean a kick this worker did not see; completions published past the
    /// `used_event` the driver last wrote mean an interrupt it did not get (a suspicion: that
    /// field is the driver's notification threshold, which Linux sets to what it last consumed
    /// when it re-arms). Either leaves a guest request blocked until something else happens to
    /// recover it. Log what the rings held, then serve the chains or signal again: a warning
    /// the first time, a debug line while the same positions come back.
    fn check_stalled(&mut self) {
        for queue_index in [HPQ_INDEX, REQ_INDEX] {
            let queue = &self.queues[queue_index];
            let avail = match queue.avail_position(&self.mem) {
                Ok(Some(position)) => position,
                // Bus mastering is off: the device may not touch the rings.
                Ok(None) => {
                    self.stall_watch[queue_index] = StallWatch::default();
                    continue;
                }
                Err(e) => {
                    debug!(
                        "virtio-fs {}: queue {queue_index}: stall check cannot read avail_idx: \
                         {e}",
                        self.label
                    );
                    self.stall_watch[queue_index] = StallWatch::default();
                    continue;
                }
            };
            let used = queue.unconsumed_used(&self.mem);
            if let Err(e) = &used {
                debug!(
                    "virtio-fs {}: queue {queue_index}: stall check cannot read used_event: {e}",
                    self.label
                );
            }
            let now = RingPositions {
                avail,
                used: used.as_ref().ok().copied().flatten(),
            };
            let Some(stall) = self.stall_watch[queue_index].observe(now, queue.actual_size())
            else {
                continue;
            };
            let level = if stall.repeat {
                log::Level::Debug
            } else {
                log::Level::Warn
            };
            if let Some(pending) = stall.lost_kick {
                log!(
                    level,
                    "virtio-fs {}: queue {queue_index}: {pending} request(s) available and not \
                     popped for {}s (avail_idx {}, next_avail {}, {}; {}): \
                     suspected lost kick, serving them",
                    self.label,
                    STALL_CHECK.as_secs(),
                    avail.avail_idx,
                    avail.next_avail,
                    describe_used(&used),
                    self.interrupt.describe(),
                );
                self.drain(queue_index);
                if queue_index == REQ_INDEX {
                    // This drain asked for a kick of its own: the next one measures nothing.
                    self.armed = None;
                }
                // `pop` refuses a chain with an invalid head, leaving `next_avail` where it was.
                if let Ok(Some(after)) = self.queues[queue_index].avail_position(&self.mem)
                    && after.next_avail == avail.next_avail
                {
                    log!(
                        level,
                        "virtio-fs {}: queue {queue_index}: the chain at next_avail {} could not \
                         be popped",
                        self.label,
                        avail.next_avail,
                    );
                }
            }
            if let (Some(count), Some(used)) = (stall.lost_interrupt, now.used) {
                log!(
                    level,
                    "virtio-fs {}: queue {queue_index}: {count} completion(s) past used_event \
                     for {}s (used_event {}, next_used {}, avail_idx {}; {}): suspected \
                     lost interrupt, signalling again",
                    self.label,
                    STALL_CHECK.as_secs(),
                    used.used_event,
                    used.next_used,
                    avail.avail_idx,
                    self.interrupt.describe(),
                );
                self.interrupt.signal_used_queue();
            }
            if let (true, Some(used)) = (stall.callbacks_off, now.used) {
                // Signalled again whatever it holds: a driver with nothing new ignores it.
                log!(
                    level,
                    "virtio-fs {}: queue {queue_index}: used_event 0 with next_used {} for {}s \
                     (avail_idx {}; {}): callbacks off or index wrapped, suspected lost \
                     interrupt, signalling again",
                    self.label,
                    used.next_used,
                    STALL_CHECK.as_secs(),
                    avail.avail_idx,
                    self.interrupt.describe(),
                );
                self.interrupt.signal_used_queue();
            }
        }
    }

    fn drain(&mut self, queue_index: usize) {
        loop {
            self.queues[queue_index]
                .disable_notification(&self.mem)
                .unwrap();

            self.process_queue(queue_index);

            if !self.queues[queue_index]
                .enable_notification(&self.mem)
                .unwrap()
            {
                break;
            }
        }
    }

    /// Serve the request ring, then watch it for the guest's next request instead of asking
    /// for a kick right away. Returns to the event loop once the ring stayed empty for the
    /// window, or is empty past `PollWindow::SLICE`: the other queue and the stop request
    /// wait there, as they do while a guest keeps the ring full. Returns when the last watch,
    /// the one that found nothing, started.
    fn drain_and_watch(&mut self) -> Instant {
        let deadline = Instant::now() + PollWindow::SLICE;
        loop {
            self.queues[REQ_INDEX]
                .disable_notification(&self.mem)
                .unwrap();
            self.process_queue(REQ_INDEX);

            let start = Instant::now();
            if self.watch(start, deadline) {
                self.poll.caught();
                continue;
            }
            if !self.queues[REQ_INDEX]
                .enable_notification(&self.mem)
                .unwrap()
            {
                return start;
            }
        }
    }

    /// Spin until the request ring holds a chain, for the current window from `start` and no
    /// later than `deadline`. Whether one came.
    fn watch(&self, start: Instant, deadline: Instant) -> bool {
        let end = (start + self.poll.now).min(deadline);
        while Instant::now() < end {
            if !self.queues[REQ_INDEX].is_empty(&self.mem) {
                return true;
            }
            std::hint::spin_loop();
        }
        false
    }

    fn process_queue(&mut self, queue_index: usize) {
        loop {
            // Deferred requests first, once inodes were released: a new request must not
            // take the descriptor a FORGET just freed from one that has waited.
            if queue_index == REQ_INDEX {
                self.serve_deferred();
            }
            let Some(head) = self.queues[queue_index].pop(&self.mem) else {
                break;
            };
            if self.full_ring_test
                && queue_index == REQ_INDEX
                && head.clone().into_iter().count() >= 256
            {
                thread::sleep(Duration::from_millis(20));
            }
            let (len, starved) = self.serve(&head);
            // Out of descriptors, and nothing changed: rather than fail, set the request
            // aside until the guest has forgotten inodes. Its ring slot stays taken, and
            // this thread goes on serving both queues: the guest's FORGETs come on one, and
            // what it does to drop its caches may need the other.
            if starved
                && queue_index == REQ_INDEX
                && self.deferred.len() < fd_pressure::MAX_DEFERRED
                && fd_pressure::may_wait()
            {
                let now = Instant::now();
                if self.deferred.is_empty() {
                    self.deferred_seen = fd_pressure::released();
                    self.deferred_retry = now + fd_pressure::RETRY;
                }
                self.deferred.push_back(Deferred {
                    chain: head.detach(),
                    hold: fd_pressure::Hold::new(now),
                });
                continue;
            }
            self.complete(queue_index, head.index, len);
        }
    }

    /// Serve the request in `head`, writing its reply. Returns the reply's length, and
    /// whether the request failed for lack of host descriptors before changing anything, so
    /// that serving it again later is safe.
    fn serve(&self, head: &DescriptorChain) -> (usize, bool) {
        let reader = Reader::new(&self.mem, head.clone())
            .map_err(FsError::QueueReader)
            .unwrap();
        let writer = Writer::new(&self.mem, head.clone())
            .map_err(FsError::QueueWriter)
            .unwrap();

        let len = match self.server.handle_message(
            reader,
            writer,
            self.allow_idmap,
            &self.shm_region,
            &self.exit_code,
            #[cfg(target_os = "macos")]
            &self.map_sender,
        ) {
            Ok(len) => len,
            Err(e) => {
                error!("error handling message: {e:?}");
                0
            }
        };
        (len, fd_pressure::take_starved())
    }

    /// Hand the chain at `index` back to the guest with a reply of `len` bytes.
    fn complete(&mut self, queue_index: usize, index: u16, len: usize) {
        let queue = &mut self.queues[queue_index];
        if let Err(e) = queue.add_used(&self.mem, index, len as u32) {
            error!("failed to add used elements to the queue: {e:?}");
        }

        if queue.needs_notification(&self.mem).unwrap() {
            self.interrupt.signal_used_queue();
        }
    }

    /// Serve the deferred requests again, oldest first, if inodes were released since the
    /// last time or the retry period is over. One still starved goes on waiting while inodes
    /// keep being released, and otherwise gets its `EMFILE` once it has waited
    /// `fd_pressure::WAIT`.
    fn serve_deferred(&mut self) {
        if self.deferred.is_empty() {
            return;
        }
        let now = Instant::now();
        let released = fd_pressure::released();
        let progress = released != self.deferred_seen;
        if !progress && now < self.deferred_retry {
            return;
        }
        self.deferred_seen = released;
        self.deferred_retry = now + fd_pressure::RETRY;
        for _ in 0..self.deferred.len() {
            let Some(mut waiting) = self.deferred.pop_front() else {
                break;
            };
            let head = waiting.chain.attach(&self.mem);
            let (len, starved) = self.serve(&head);
            let index = head.index;
            if starved {
                if waiting.hold.renew(now, progress) {
                    self.deferred.push_back(waiting);
                    continue;
                }
                if fd_pressure::gave_up() {
                    log::warn!(
                        "virtio-fs {}: out of host file descriptors, and the guest released \
                         none for {}s: failing requests with EMFILE",
                        self.label,
                        fd_pressure::WAIT.as_secs()
                    );
                }
            }
            self.complete(REQ_INDEX, index, len);
        }
    }
}

/// The used ring's state for the stall log.
fn describe_used(used: &Result<Option<UsedPosition>, QueueError>) -> String {
    match used {
        Ok(Some(used)) => format!(
            "used_event {}, next_used {}, {}",
            used.used_event,
            used.next_used,
            if used.callbacks_off() {
                "callbacks off".to_string()
            } else {
                format!("{} unconsumed", used.unconsumed())
            }
        ),
        Ok(None) => "used ring unknown without EVENT_IDX".to_string(),
        Err(e) => format!("used ring unreadable: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use std::num::Wrapping;

    use super::{
        AvailPosition, PollWindow, RingPositions, Stall, StallWatch, UsedPosition, needs_wrap,
        offer_idmap,
    };
    use std::time::Duration;

    #[test]
    fn the_poll_window_closes_on_far_kicks_and_reopens_on_a_near_one() {
        let max = Duration::from_micros(100);
        let far = Duration::from_millis(5);
        let near = Duration::from_micros(30);
        let mut window = PollWindow::new(max);
        assert_eq!(window.now, max);

        // Kicks the longest window would have missed: 50, 25, 12, then closed.
        for _ in 0..4 {
            window.kicked(far);
        }
        assert_eq!(window.now, Duration::ZERO);
        window.kicked(far);
        assert_eq!(window.now, Duration::ZERO);

        window.kicked(near);
        assert_eq!(window.now, max);

        // Closed, it opens for a try every RETRY kicks, and a request caught there keeps it.
        for _ in 0..4 {
            window.kicked(far);
        }
        for _ in 1..PollWindow::RETRY {
            window.kicked(far);
            assert_eq!(window.now, Duration::ZERO);
        }
        window.kicked(far);
        assert_eq!(window.now, max);
        window.kicked(far);
        assert_eq!(window.now, max / 2);
        window.caught();
        assert_eq!(window.now, max);

        // Halved by a far kick, it is whole again once a request comes within the longest.
        window.kicked(far);
        assert_eq!(window.now, max / 2);
        window.kicked(near);
        assert_eq!(window.now, max);
    }

    #[test]
    fn a_poll_window_of_zero_stays_closed() {
        let mut window = PollWindow::new(Duration::ZERO);
        window.kicked(Duration::ZERO);
        assert_eq!(window.now, Duration::ZERO);
        assert_eq!(
            PollWindow::new(Duration::from_secs(1)).max,
            PollWindow::LIMIT
        );
    }

    #[test]
    fn only_a_read_only_directory_share_takes_a_filter() {
        let share = |root_dir: &std::path::Path| super::passthrough::Config {
            root_dir: root_dir.to_str().unwrap().to_string(),
            ..Default::default()
        };
        let dir = share(&std::env::temp_dir());
        let file = share(&std::env::current_exe().unwrap());
        assert!(super::can_hide(true, Some(&dir)));
        assert!(!super::can_hide(false, Some(&dir)));
        assert!(!super::can_hide(true, Some(&file)));
        assert!(!super::can_hide(true, None));
    }

    #[test]
    fn a_mapped_share_never_offers_allow_idmap() {
        assert!(offer_idmap(true, false));
        assert!(!offer_idmap(true, true));
        assert!(!offer_idmap(false, false));
        assert!(!offer_idmap(false, true));
    }

    #[test]
    fn a_share_is_wrapped_for_a_map_or_hidden_bits() {
        assert!(!needs_wrap(false, 0));
        assert!(needs_wrap(true, 0));
        assert!(needs_wrap(false, 0o022));
    }

    fn ring(avail_idx: u16, next_avail: u16, used: Option<(u16, u16)>) -> RingPositions {
        RingPositions {
            avail: AvailPosition {
                avail_idx: Wrapping(avail_idx),
                next_avail: Wrapping(next_avail),
            },
            used: used.map(|(used_event, next_used)| UsedPosition {
                used_event: Wrapping(used_event),
                next_used: Wrapping(next_used),
            }),
        }
    }

    fn stall(lost_kick: Option<u16>, lost_interrupt: Option<u16>, repeat: bool) -> Stall {
        Stall {
            lost_kick,
            lost_interrupt,
            callbacks_off: false,
            repeat,
        }
    }

    #[test]
    fn a_stall_needs_two_checks_on_an_unmoved_ring() {
        let mut watch = StallWatch::default();
        let stuck = ring(5, 3, Some((7, 9)));
        assert_eq!(
            watch.observe(stuck, 16),
            None,
            "the first sample is skipped"
        );
        assert_eq!(
            watch.observe(stuck, 16),
            Some(stall(Some(2), Some(2), false))
        );
    }

    #[test]
    fn a_moving_ring_never_stalls() {
        let mut watch = StallWatch::default();
        for i in 0..5 {
            assert_eq!(watch.observe(ring(i + 2, i, Some((i, i + 2))), 16), None);
        }
    }

    #[test]
    fn an_idle_ring_never_stalls() {
        let mut watch = StallWatch::default();
        let idle = ring(4, 4, Some((4, 4)));
        assert_eq!(watch.observe(idle, 16), None);
        assert_eq!(watch.observe(idle, 16), None);
        let no_event_idx = ring(4, 4, None);
        assert_eq!(watch.observe(no_event_idx, 16), None);
        assert_eq!(watch.observe(no_event_idx, 16), None);
        // A fresh ring: the driver's `used_event` at 0 with nothing published yet.
        let fresh = ring(0, 0, Some((0, 0)));
        assert_eq!(watch.observe(fresh, 16), None);
        assert_eq!(watch.observe(fresh, 16), None);
    }

    /// A `used_event` of 0 behind published entries, the driver's callbacks left off, reads
    /// as nothing unconsumed: a stall of its own.
    #[test]
    fn callbacks_left_off_behind_completions_are_a_stall() {
        let mut watch = StallWatch::default();
        let stuck = ring(9, 9, Some((0, 9)));
        assert_eq!(watch.observe(stuck, 16), None);
        let expected = |repeat| Stall {
            lost_kick: None,
            lost_interrupt: None,
            callbacks_off: true,
            repeat,
        };
        assert_eq!(watch.observe(stuck, 16), Some(expected(false)));
        assert_eq!(watch.observe(stuck, 16), Some(expected(true)));

        // Alongside a lost kick: both recoveries run.
        let mut watch = StallWatch::default();
        let both = ring(11, 9, Some((0, 9)));
        assert_eq!(watch.observe(both, 16), None);
        assert_eq!(
            watch.observe(both, 16),
            Some(Stall {
                lost_kick: Some(2),
                ..expected(false)
            })
        );
    }

    #[test]
    fn more_chains_pending_than_the_queue_holds_are_not_a_lost_kick() {
        let mut watch = StallWatch::default();
        let full = ring(16, 0, None);
        watch.observe(full, 16);
        assert_eq!(watch.observe(full, 16), Some(stall(Some(16), None, false)));
        let mut watch = StallWatch::default();
        let past_full = ring(17, 0, None);
        watch.observe(past_full, 16);
        assert_eq!(watch.observe(past_full, 16), None);
    }

    #[test]
    fn a_stall_the_recovery_does_not_clear_is_warned_once() {
        let mut watch = StallWatch::default();
        let stuck = ring(0, 0, Some((1, 3)));
        watch.observe(stuck, 16);
        assert_eq!(watch.observe(stuck, 16), Some(stall(None, Some(2), false)));
        assert_eq!(watch.observe(stuck, 16), Some(stall(None, Some(2), true)));
        assert_eq!(watch.observe(stuck, 16), Some(stall(None, Some(2), true)));

        // The ring moves, then sticks again: a new episode.
        let moved = ring(0, 0, Some((3, 5)));
        assert_eq!(watch.observe(moved, 16), None);
        assert_eq!(watch.observe(moved, 16), Some(stall(None, Some(2), false)));
    }
}
