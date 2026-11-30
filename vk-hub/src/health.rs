//! The hub's own host and health.
//!
//! Every heartbeat interval, `vk-hub serve` samples its host with [`vk_peer::host`], including
//! I/O for the device holding its state. [`crate::usage`] and the usage history identify these
//! samples by [`Source::hub`]. The first heartbeat tick after [`INVENTORY_EVERY`] elapses
//! refreshes the CPU, memory and NIC inventory.
//!
//! [`Status`] reports process CPU time, resident memory and any cgroup memory limit,
//! database and usage history file sizes, and free space on their filesystem. It also
//! reports peer sessions by kind, permit pool occupancy and refusals, client API latency
//! histograms and server errors by fixed [`Route`] class, placement pass durations, and
//! usage history writer lag and dropped minutes.
//!
//! Requests, refusals and placement passes update atomic [`Counters`] as they complete.
//! A status read samples `/proc`, file metadata, sessions, semaphores and writer state.
//! Every heartbeat interval the sampler records hub health through
//! [`crate::history::History::add_gauges`], which also records registry store gauges.
//! History weights gauges by elapsed time and sums counter increases over each interval.

use std::collections::{BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::watch;

use crate::server::Hub;
use crate::usage::{Gauges, Health, Sample, Source};

/// The ID the hub's own host goes by, in the usage history and the metrics.
pub(crate) const ID: &str = "hub";

/// How often the hub reads its host's CPUs, memory and NICs again.
const INVENTORY_EVERY: Duration = Duration::from_secs(60);

/// Host samples and health counters. Host samples wake subscribers to the fleet UI.
pub(crate) struct Own {
    host: Mutex<Option<OwnHost>>,
    changes: watch::Sender<u64>,
    /// Where `vk-hub serve` keeps its state; unset in a hub that does not sample itself.
    paths: OnceLock<Paths>,
    pub(crate) counters: Counters,
    /// Its health as sampled over the last [`RECENT`], oldest first.
    recent: Mutex<VecDeque<(Instant, Status)>>,
}

/// How long the samples of the hub's health are kept in memory, for the dashboard's tiles.
const RECENT: Duration = Duration::from_secs(6 * 60);

impl Default for Own {
    fn default() -> Self {
        Own {
            host: Mutex::default(),
            changes: watch::Sender::new(0),
            paths: OnceLock::new(),
            counters: Counters::default(),
            recent: Mutex::default(),
        }
    }
}

/// Where the hub keeps its state.
#[derive(Clone, Debug)]
pub struct Paths {
    /// The directory holding them, whose filesystem's space is reported.
    pub dir: PathBuf,
    /// The database and the usage history files.
    pub db: PathBuf,
    pub history: PathBuf,
}

/// The hub's host as last read.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct OwnHost {
    pub(crate) hostname: String,
    pub(crate) host: vk_hub_proto::Host,
    /// The device holding the hub's state, `major:minor`; `None` on tmpfs or unreadable.
    pub(crate) device: Option<String>,
}

impl Own {
    /// The hub's host as last read; `None` until the sampler first reads it, and in a hub
    /// that does not sample it.
    pub(crate) fn host(&self) -> Option<OwnHost> {
        self.lock().clone()
    }

    pub(crate) fn set_host(&self, host: OwnHost) {
        *self.lock() = Some(host);
    }

    /// Where the hub keeps its state, once set.
    pub(crate) fn paths(&self) -> Option<&Paths> {
        self.paths.get()
    }

    /// Its health as sampled over the last few minutes, oldest first.
    pub(crate) fn recent(&self) -> Vec<(Instant, Status)> {
        self.lock_recent().iter().cloned().collect()
    }

    /// Keep `status`, sampled at `at`, dropping those too old.
    pub(crate) fn sampled(&self, at: Instant, status: Status) {
        let mut recent = self.lock_recent();
        recent.push_back((at, status));
        while (recent.front()).is_some_and(|(t, _)| at.saturating_duration_since(*t) > RECENT) {
            recent.pop_front();
        }
    }

    /// A panic while it was held leaves at worst one sample too many or too few.
    fn lock_recent(&self) -> std::sync::MutexGuard<'_, VecDeque<(Instant, Status)>> {
        self.recent.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wake on the next sample of the hub's host.
    pub(crate) fn subscribe(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    fn changed(&self) {
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// A panic while it was held leaves the host whole, as it is replaced whole.
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<OwnHost>> {
        self.host.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Record the hub's host `usage` and available memory, taken now.
pub(crate) fn record(hub: &Hub, mut usage: vk_hub_proto::Usage, mem_available_mib: Option<u64>) {
    crate::store::bound_usage(&mut usage);
    let source = Source::hub();
    let gauges = Gauges {
        mem_available_mib,
        admission: None,
    };
    if let Some(sample) = (hub.usage).record(&source, usage, gauges, Instant::now(), hub.heartbeat)
        && let Some(history) = &hub.history
    {
        history.add(&source, &sample, crate::history::now_ms());
    }
    hub.own.changed();
}

/// Sample the hub's host every heartbeat interval, the device holding its state in `paths` as
/// its disk, until the process ends.
pub async fn sample(hub: Arc<Hub>, paths: Paths) {
    let data_dir = paths.dir.clone();
    // Set once, by the one sampler.
    let _ = hub.own.paths.set(paths);
    let mut every = tokio::time::interval(hub.heartbeat);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut inventoried: Option<Instant> = None;
    let mut disks = BTreeSet::new();
    let mut previous: Option<(Instant, Status)> = None;
    loop {
        every.tick().await;
        let host = match inventoried.is_none_or(|t| t.elapsed() >= INVENTORY_EVERY) {
            true => {
                inventoried = Some(Instant::now());
                let dir = data_dir.clone();
                match tokio::task::spawn_blocking(move || own_host(&dir)).await {
                    Ok(host) => Some(host),
                    Err(e) => {
                        eprintln!("vk-hub: reading the hub's host: {e}");
                        None
                    }
                }
            }
            false => None,
        };
        if let Some(host) = host {
            disks = (host.device.as_deref().and_then(device_of))
                .into_iter()
                .collect();
            hub.usage.hardware(
                &Source::hub(),
                host.host.cpus,
                host.host.mem_total_mib,
                host.host.nics.as_deref(),
            );
            hub.own.set_host(host);
        }
        let read = disks.clone();
        let counters = tokio::task::spawn_blocking(move || {
            (
                vk_peer::host::usage(&read),
                vk_peer::host::mem_available_mib(),
            )
        })
        .await;
        match counters {
            Ok((Some(usage), mem)) => record(&hub, usage, mem),
            // No boot ID or boot clock: nothing to place the counters in.
            Ok((None, _)) => {}
            Err(e) => eprintln!("vk-hub: reading the hub's host: {e}"),
        }
        let h = hub.clone();
        match tokio::task::spawn_blocking(move || status(&h)).await {
            Ok(status) => {
                let at = Instant::now();
                let sample = health_sample(previous.as_ref(), &status, at);
                if let Some(history) = &hub.history {
                    history.add_gauges(&Source::hub(), &sample, crate::history::now_ms());
                }
                hub.own.sampled(at, status.clone());
                previous = Some((at, status));
                hub.own.changed();
            }
            Err(e) => eprintln!("vk-hub: reading the hub's health: {e}"),
        }
    }
}

/// [`health_sample`], for the dashboard's tests.
#[cfg(test)]
pub(crate) fn tests_sample(previous: &(Instant, Status), status: &Status, at: Instant) -> Sample {
    health_sample(Some(previous), status, at)
}

/// The first sample establishes a baseline. Later samples count changes since `previous`.
fn health_sample(previous: Option<&(Instant, Status)>, status: &Status, at: Instant) -> Sample {
    let span = previous.map_or(Duration::ZERO, |(t, _)| at.saturating_duration_since(*t));
    let before = previous.map(|(_, s)| s);
    let cpu_ms = match (before.and_then(|b| b.process), status.process) {
        // `USER_HZ` is 100: a tick is 10 ms.
        (Some(b), Some(p)) => Some(p.cpu_ticks.saturating_sub(b.cpu_ticks).saturating_mul(10)),
        _ => None,
    };
    let writer = status.writer.unwrap_or_default();
    let dropped_before = (before.and_then(|b| b.writer)).map_or(writer.dropped, |w| w.dropped);
    let health = Health {
        cpu_ms,
        rss_bytes: status.process.map(|p| p.rss_bytes),
        mem_limit_bytes: status.process.and_then(|p| p.mem_limit_bytes.flatten()),
        storage: status.storage,
        sessions: status.sessions,
        permits: status.permits,
        counted: before.map_or_else(Snapshot::default, |b| status.counters.since(&b.counters)),
        lag_ms: u64::try_from(writer.lag.as_millis()).unwrap_or(u64::MAX),
        dropped: writer.dropped.saturating_sub(dropped_before),
    };
    Sample {
        at,
        joined: previous.is_some() && !span.is_zero(),
        span,
        cpu: None,
        stall: None,
        disks: Box::default(),
        nics: Box::default(),
        mem_available_mib: None,
        mem_total_mib: None,
        cpus: None,
        admission: None,
        storage: None,
        health: Some(health),
        relay: None,
    }
}

/// The hub's host now, the device holding `data_dir` as its disk.
fn own_host(data_dir: &Path) -> OwnHost {
    OwnHost {
        hostname: std::fs::read_to_string("/proc/sys/kernel/hostname")
            .map(|h| h.trim().to_string())
            .unwrap_or_default(),
        host: vk_peer::host::host(),
        device: vk_peer::host::device(data_dir).map(|(major, minor)| format!("{major}:{minor}")),
    }
}

/// `(major, minor)` of a `major:minor` device.
fn device_of(device: &str) -> Option<(u32, u32)> {
    let (major, minor) = device.split_once(':')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// A permit pool bounding the hub's connections and requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Pool {
    /// Connections before they authenticate.
    PreAuth,
    /// Peer sessions in their handshake.
    Handshakes,
    /// Release and tools downloads.
    Downloads,
    /// Client API connections.
    ClientConnections,
    /// Client API requests in flight.
    ClientRequests,
}

pub(crate) const POOLS: usize = 5;

impl Pool {
    pub(crate) const ALL: [Pool; POOLS] = [
        Pool::PreAuth,
        Pool::Handshakes,
        Pool::Downloads,
        Pool::ClientConnections,
        Pool::ClientRequests,
    ];

    /// Its `pool` label.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Pool::PreAuth => "pre_auth",
            Pool::Handshakes => "handshakes",
            Pool::Downloads => "downloads",
            Pool::ClientConnections => "client_connections",
            Pool::ClientRequests => "client_requests",
        }
    }

    /// What it holds, as the web UI names it.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Pool::PreAuth => "connections signing in",
            Pool::Handshakes => "peers connecting",
            Pool::Downloads => "downloads",
            Pool::ClientConnections => "API connections",
            Pool::ClientRequests => "API requests",
        }
    }

    /// How many it holds at most.
    pub(crate) fn limit(self) -> usize {
        use crate::server::{MAX_CLIENT_CONNS, MAX_CLIENT_REQUESTS, MAX_DOWNLOADS, MAX_PRE_AUTH};
        match self {
            Pool::PreAuth | Pool::Handshakes => MAX_PRE_AUTH,
            Pool::Downloads => MAX_DOWNLOADS,
            Pool::ClientConnections => MAX_CLIENT_CONNS,
            Pool::ClientRequests => MAX_CLIENT_REQUESTS,
        }
    }

    /// Its semaphore in `hub`.
    fn semaphore(self, hub: &Hub) -> &tokio::sync::Semaphore {
        match self {
            Pool::PreAuth => &hub.connections,
            Pool::Handshakes => &hub.handshakes,
            Pool::Downloads => &hub.downloads,
            Pool::ClientConnections => &hub.client_conns,
            Pool::ClientRequests => &hub.client_requests,
        }
    }
}

/// The class of a client API request, fixed so its series stay few.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Route {
    /// Asking for room, reserving it, and the reservations' tickets, claims and outcomes.
    Reservations,
    /// Submitting jobs, reading them and their output, canceling and settling them.
    Jobs,
    /// Requests that ask to wait, even if the hub can answer immediately.
    LongPoll,
    Metrics,
    /// Anything else, such as a path the API does not have.
    Other,
}

pub(crate) const ROUTES: usize = 5;

impl Route {
    pub(crate) const ALL: [Route; ROUTES] = [
        Route::Reservations,
        Route::Jobs,
        Route::LongPoll,
        Route::Metrics,
        Route::Other,
    ];

    /// Its `route` label.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Route::Reservations => "reservations",
            Route::Jobs => "jobs",
            Route::LongPoll => "long_poll",
            Route::Metrics => "metrics",
            Route::Other => "other",
        }
    }

    /// What it is, as the web UI names it.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Route::Reservations => "reservations",
            Route::Jobs => "jobs",
            Route::LongPoll => "long polls",
            Route::Metrics => "metrics",
            Route::Other => "other",
        }
    }
}

/// The upper bounds of the client API latency histogram's buckets, in milliseconds; a last
/// bucket takes the rest.
pub(crate) const LATENCY_MS: [u64; 12] = [
    5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10_000, 30_000,
];

/// The same, of the placement pass duration histogram.
pub(crate) const PASS_MS: [u64; 10] = [1, 2, 5, 10, 25, 50, 100, 250, 1000, 5000];

/// The bucket of `bounds` (in milliseconds) `took` falls in: the first whose bound it does
/// not exceed, or the last, past them all.
fn bucket(bounds: &[u64], took: Duration) -> usize {
    let us = took.as_micros();
    (bounds.iter())
        .position(|&ms| us <= u128::from(ms) * 1000)
        .unwrap_or(bounds.len())
}

/// Event counters since hub startup.
pub(crate) struct Counters {
    /// By route class: requests by latency bucket, their summed latency in microseconds, and
    /// those answered with a server error.
    requests: [[AtomicU64; LATENCY_MS.len() + 1]; ROUTES],
    request_us: [AtomicU64; ROUTES],
    errors: [AtomicU64; ROUTES],
    /// Refusals while each [`Pool`] was full.
    refused: [AtomicU64; POOLS],
    /// Placement passes by duration bucket, and their summed duration in microseconds.
    passes: [AtomicU64; PASS_MS.len() + 1],
    pass_us: AtomicU64,
}

impl Default for Counters {
    fn default() -> Self {
        Counters {
            requests: std::array::from_fn(|_| std::array::from_fn(|_| AtomicU64::new(0))),
            request_us: std::array::from_fn(|_| AtomicU64::new(0)),
            errors: std::array::from_fn(|_| AtomicU64::new(0)),
            refused: std::array::from_fn(|_| AtomicU64::new(0)),
            passes: std::array::from_fn(|_| AtomicU64::new(0)),
            pass_us: AtomicU64::new(0),
        }
    }
}

fn micros(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
}

impl Counters {
    /// Count a client API request of class `route` answered `status` after `took`.
    pub(crate) fn request(&self, route: Route, took: Duration, status: hyper::StatusCode) {
        let r = route as usize;
        self.requests[r][bucket(&LATENCY_MS, took)].fetch_add(1, Ordering::Relaxed);
        self.request_us[r].fetch_add(micros(took), Ordering::Relaxed);
        if status.is_server_error() {
            self.errors[r].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Count an ask `pool` turned away, full.
    pub(crate) fn refused(&self, pool: Pool) {
        self.refused[pool as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// Count a placement pass that took `took`.
    pub(crate) fn pass(&self, took: Duration) {
        self.passes[bucket(&PASS_MS, took)].fetch_add(1, Ordering::Relaxed);
        self.pass_us.fetch_add(micros(took), Ordering::Relaxed);
    }

    /// The counts now.
    pub(crate) fn snapshot(&self) -> Snapshot {
        let load = |a: &AtomicU64| a.load(Ordering::Relaxed);
        Snapshot {
            requests: std::array::from_fn(|r| std::array::from_fn(|b| load(&self.requests[r][b]))),
            request_us: std::array::from_fn(|r| load(&self.request_us[r])),
            errors: std::array::from_fn(|r| load(&self.errors[r])),
            refused: std::array::from_fn(|p| load(&self.refused[p])),
            passes: std::array::from_fn(|b| load(&self.passes[b])),
            pass_us: load(&self.pass_us),
        }
    }
}

/// Each counter is read independently. Counts start at hub startup, or cover an interval
/// after [`Snapshot::since`]. Each histogram bucket counts only its own range.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Snapshot {
    pub(crate) requests: [[u64; LATENCY_MS.len() + 1]; ROUTES],
    pub(crate) request_us: [u64; ROUTES],
    pub(crate) errors: [u64; ROUTES],
    pub(crate) refused: [u64; POOLS],
    pub(crate) passes: [u64; PASS_MS.len() + 1],
    pub(crate) pass_us: u64,
}

impl Snapshot {
    /// Counter increases since `earlier`.
    pub(crate) fn since(&self, earlier: &Snapshot) -> Snapshot {
        let minus = |a: &[u64], b: &[u64], out: &mut [u64]| {
            for ((o, a), b) in out.iter_mut().zip(a).zip(b) {
                *o = a.saturating_sub(*b);
            }
        };
        let mut d = Snapshot::default();
        for r in 0..ROUTES {
            minus(&self.requests[r], &earlier.requests[r], &mut d.requests[r]);
        }
        minus(&self.request_us, &earlier.request_us, &mut d.request_us);
        minus(&self.errors, &earlier.errors, &mut d.errors);
        minus(&self.refused, &earlier.refused, &mut d.refused);
        minus(&self.passes, &earlier.passes, &mut d.passes);
        d.pass_us = self.pass_us.saturating_sub(earlier.pass_us);
        d
    }
}

/// The hub's process: CPU time in ticks of `USER_HZ`, resident memory, and the memory limit
/// of its cgroup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Process {
    pub(crate) cpu_ticks: u64,
    pub(crate) rss_bytes: u64,
    /// `Some(None)` when no limit is set, `None` when no limit can be read.
    pub(crate) mem_limit_bytes: Option<Option<u64>>,
}

/// The hub's state files and the filesystem holding them, in bytes; a file is `None` when its
/// size cannot be read, the filesystem when `statvfs` fails.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Storage {
    pub(crate) db_bytes: Option<u64>,
    pub(crate) history_bytes: Option<u64>,
    /// Free to the hub, leaving out what the filesystem reserves for root, and in all.
    pub(crate) free_bytes: Option<u64>,
    pub(crate) size_bytes: Option<u64>,
}

/// One permit pool's occupancy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Permits {
    pub(crate) used: u32,
    pub(crate) limit: u32,
}

/// Age of the oldest queued minute, queue depth and minutes dropped since startup.
/// Drops include a full queue, a disconnected writer and failed writes.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Writer {
    pub(crate) lag: Duration,
    pub(crate) queued: u32,
    pub(crate) dropped: u64,
}

/// The hub's health now.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Status {
    /// Read only by a hub sampling itself, as `vk-hub serve` does.
    pub(crate) process: Option<Process>,
    pub(crate) storage: Option<Storage>,
    /// Peer sessions held, by kind: nodes, registries and relays.
    pub(crate) sessions: [u32; 3],
    /// By [`Pool`].
    pub(crate) permits: [Permits; POOLS],
    pub(crate) counters: Snapshot,
    /// `None` for a hub keeping no usage history.
    pub(crate) writer: Option<Writer>,
}

/// The labels of [`Status::sessions`], in order.
pub(crate) const SESSION_KINDS: [&str; 3] = ["node", "registry", "relay"];

/// The hub's health now. It reads `/proc` and the state files' metadata: call it off the async
/// threads.
pub(crate) fn status(hub: &Hub) -> Status {
    let paths = hub.own.paths();
    Status {
        process: paths.and_then(|_| process()),
        storage: paths.map(storage),
        sessions: hub.sessions_by_kind(),
        permits: Pool::ALL.map(|p| {
            let limit = p.limit();
            let free = p.semaphore(hub).available_permits();
            Permits {
                used: u32::try_from(limit.saturating_sub(free)).unwrap_or(u32::MAX),
                limit: u32::try_from(limit).unwrap_or(u32::MAX),
            }
        }),
        counters: hub.own.counters.snapshot(),
        writer: hub
            .history
            .as_ref()
            .map(|h| h.writer().status(Instant::now())),
    }
}

/// The hub's process now; `None` when `/proc/self` cannot be read.
fn process() -> Option<Process> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    Some(Process {
        cpu_ticks: cpu_ticks(&stat)?,
        rss_bytes: rss_bytes(&status)?,
        mem_limit_bytes: memory_limit(),
    })
}

/// `utime` plus `stime` of a `/proc/<pid>/stat` line, after the command name, which may hold
/// spaces and parentheses.
fn cpu_ticks(stat: &str) -> Option<u64> {
    let (_, after) = stat.rsplit_once(')')?;
    let fields: Vec<&str> = after.split_whitespace().collect();
    // After the name: state (field 3), ..., utime (14), stime (15).
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    Some(utime.saturating_add(stime))
}

/// `VmRSS` of a `/proc/<pid>/status`, in bytes.
fn rss_bytes(status: &str) -> Option<u64> {
    let kib: u64 = (status.lines())
        .find_map(|l| l.strip_prefix("VmRSS:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    Some(kib.saturating_mul(1024))
}

/// Lowest readable memory limit in the hub's cgroup ancestry: `Some(None)` when the limits
/// read set none, `None` when none can be read.
fn memory_limit() -> Option<Option<u64>> {
    let cgroups = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let read = |p: &str| std::fs::read_to_string(p).ok();
    limit_of(&cgroups, read)
}

/// What [`memory_limit`] finds for the `/proc/self/cgroup` text `cgroups`, reading each file
/// with `read`: under cgroup v2, `memory.max` of the cgroup and each ancestor up to the root
/// of the hierarchy mounted at `/sys/fs/cgroup`; under v1, the memory controller's
/// `memory.limit_in_bytes` of the cgroup and each ancestor up to the root of the hierarchy
/// mounted at `/sys/fs/cgroup/memory`. `max`, or a value too large to be a real limit, means
/// none.
fn limit_of(cgroups: &str, read: impl Fn(&str) -> Option<String>) -> Option<Option<u64>> {
    /// v1 says "no limit" with a page-rounded `i64::MAX`.
    const UNLIMITED: u64 = 1 << 60;
    let parse = |text: Option<String>| -> Option<Option<u64>> {
        match text?.trim() {
            "max" => Some(None),
            n => n.parse::<u64>().ok().map(|n| (n < UNLIMITED).then_some(n)),
        }
    };
    // Inside a cgroup namespace the path is relative to the mount's root.
    let lowest = |path: &str, file: &dyn Fn(&str) -> String| {
        let mut lowest: Option<Option<u64>> = None;
        let mut at = path.trim_end_matches('/');
        loop {
            if let Some(n) = parse(read(&file(at))) {
                let l = lowest.flatten();
                lowest = Some(match (l, n) {
                    (Some(l), Some(n)) => Some(l.min(n)),
                    _ => l.or(n),
                });
            }
            match at.rsplit_once('/') {
                Some((parent, _)) => at = parent,
                None => break,
            }
        }
        lowest
    };
    for line in cgroups.lines() {
        let mut parts = line.splitn(3, ':');
        let (Some(_), Some(controllers), Some(path)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if controllers.is_empty() {
            return lowest(path, &|at| format!("/sys/fs/cgroup{at}/memory.max"));
        }
        if controllers.split(',').any(|c| c == "memory") {
            return lowest(path, &|at| {
                format!("/sys/fs/cgroup/memory{at}/memory.limit_in_bytes")
            });
        }
    }
    None
}

/// The hub's state files and their filesystem in `paths`.
fn storage(paths: &Paths) -> Storage {
    let size = |p: &Path| std::fs::metadata(p).ok().map(|m| m.len());
    let (size_bytes, free_bytes) = space(&paths.dir).unzip();
    Storage {
        db_bytes: size(&paths.db),
        history_bytes: size(&paths.history),
        free_bytes,
        size_bytes,
    }
}

/// Total and available bytes on the filesystem holding `path`, or `None` if unreadable.
fn space(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `path` is NUL-terminated and outlives the call; `st` is a zeroed out-struct
    // statvfs fills.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(path.as_ptr(), &mut st) } != 0 {
        return None;
    }
    // The field types differ between libcs.
    #[allow(clippy::unnecessary_cast)]
    let frsize = st.f_frsize as u64;
    #[allow(clippy::unnecessary_cast)]
    Some((
        (st.f_blocks as u64).saturating_mul(frsize),
        (st.f_bavail as u64).saturating_mul(frsize),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_fall_in_the_first_bucket_they_do_not_exceed() {
        let ms = Duration::from_millis;
        assert_eq!(bucket(&LATENCY_MS, Duration::ZERO), 0);
        assert_eq!(bucket(&LATENCY_MS, ms(5)), 0);
        assert_eq!(bucket(&LATENCY_MS, ms(5) + Duration::from_micros(1)), 1);
        assert_eq!(bucket(&LATENCY_MS, ms(30_000)), LATENCY_MS.len() - 1);
        assert_eq!(bucket(&LATENCY_MS, ms(30_001)), LATENCY_MS.len());
        let c = Counters::default();
        c.request(Route::Jobs, ms(7), hyper::StatusCode::OK);
        c.request(Route::Jobs, ms(7), hyper::StatusCode::SERVICE_UNAVAILABLE);
        c.request(Route::Metrics, ms(1), hyper::StatusCode::NOT_FOUND);
        c.refused(Pool::Downloads);
        c.pass(ms(3));
        let s = c.snapshot();
        assert_eq!(s.requests[Route::Jobs as usize][1], 2);
        assert_eq!(s.request_us[Route::Jobs as usize], 14_000);
        assert_eq!(s.errors, [0, 1, 0, 0, 0]);
        assert_eq!(s.requests[Route::Metrics as usize][0], 1);
        assert_eq!(s.refused, [0, 0, 1, 0, 0]);
        assert_eq!(s.passes[2], 1);
        assert_eq!(s.pass_us, 3000);
    }

    /// A health sample counts what grew since the one before, its process's CPU time in
    /// milliseconds; the first covers no interval and counts nothing.
    #[test]
    fn a_health_sample_counts_what_grew_since_the_one_before() {
        let at = Instant::now();
        let mut first = Status {
            process: Some(Process {
                cpu_ticks: 100,
                rss_bytes: 1 << 20,
                mem_limit_bytes: None,
            }),
            writer: Some(Writer {
                dropped: 2,
                ..Writer::default()
            }),
            ..Status::default()
        };
        first.counters.errors[1] = 3;
        let s = health_sample(None, &first, at);
        assert!(!s.joined);
        let h = s.health.unwrap();
        assert_eq!((h.cpu_ms, h.dropped), (None, 0));
        assert_eq!(h.counted, Snapshot::default());
        let mut second = first.clone();
        second.process.as_mut().unwrap().cpu_ticks = 150;
        second.counters.errors[1] = 5;
        second.writer = Some(Writer {
            lag: Duration::from_millis(1200),
            queued: 1,
            dropped: 3,
        });
        let later = at + Duration::from_secs(5);
        let s = health_sample(Some(&(at, first)), &second, later);
        assert!(s.joined);
        assert_eq!(s.span, Duration::from_secs(5));
        let h = s.health.unwrap();
        assert_eq!((h.cpu_ms, h.lag_ms, h.dropped), (Some(500), 1200, 1));
        assert_eq!(h.counted.errors, [0, 2, 0, 0, 0]);
        assert_eq!(h.rss_bytes, Some(1 << 20));
    }

    #[test]
    fn a_command_name_with_spaces_and_parentheses_still_gives_the_cpu_time() {
        let stat = "42 (vk hub) (x)) S 1 42 42 0 -1 4194560 100 0 0 0 250 50 0 0 20 0 9 0 \
                    1000 123456 789 18446744073709551615";
        assert_eq!(cpu_ticks(stat), Some(300));
        assert_eq!(cpu_ticks("42 (vk-hub) S 1"), None);
        assert_eq!(
            rss_bytes("Name:\tvk-hub\nVmRSS:\t  2048 kB\n"),
            Some(2 << 20)
        );
        assert_eq!(rss_bytes("Name:\tvk-hub\n"), None);
    }

    #[test]
    fn the_lowest_cgroup_memory_limit_up_the_hierarchy_holds() {
        let files = |files: &'static [(&'static str, &'static str)]| {
            move |p: &str| {
                (files.iter())
                    .find(|(f, _)| *f == p)
                    .map(|(_, v)| v.to_string())
            }
        };
        let v2 = &files(&[
            ("/sys/fs/cgroup/a/b/memory.max", "max\n"),
            ("/sys/fs/cgroup/a/memory.max", "1073741824\n"),
        ]);
        assert_eq!(limit_of("0::/a/b\n", v2), Some(Some(1 << 30)));
        assert_eq!(
            limit_of("0::/\n", files(&[("/sys/fs/cgroup/memory.max", "max")])),
            Some(None)
        );
        assert_eq!(
            limit_of("0::/\n", files(&[("/sys/fs/cgroup/memory.max", "4096")])),
            Some(Some(4096))
        );
        // Nothing read, or nothing readable as a limit, says nothing of one.
        assert_eq!(limit_of("0::/a/b\n", files(&[])), None);
        assert_eq!(
            limit_of("0::/\n", files(&[("/sys/fs/cgroup/memory.max", "?")])),
            None
        );
        let v1 = &files(&[
            (
                "/sys/fs/cgroup/memory/svc/memory.limit_in_bytes",
                "536870912",
            ),
            (
                "/sys/fs/cgroup/memory/free/memory.limit_in_bytes",
                "9223372036854771712",
            ),
        ]);
        assert_eq!(
            limit_of("4:cpu,cpuacct:/svc\n3:memory:/svc\n", v1),
            Some(Some(1 << 29))
        );
        assert_eq!(limit_of("3:memory:/free\n", v1), Some(None));
        // An unlimited leaf under a limited parent has its parent's limit.
        let nested = files(&[
            (
                "/sys/fs/cgroup/memory/svc/memory.limit_in_bytes",
                "536870912",
            ),
            (
                "/sys/fs/cgroup/memory/svc/leaf/memory.limit_in_bytes",
                "9223372036854771712",
            ),
            (
                "/sys/fs/cgroup/memory/memory.limit_in_bytes",
                "9223372036854771712",
            ),
        ]);
        assert_eq!(
            limit_of("3:memory:/svc/leaf\n", nested),
            Some(Some(1 << 29))
        );
        assert_eq!(limit_of("", v1), None);
    }

    #[test]
    fn a_device_reads_back_as_its_numbers() {
        assert_eq!(device_of("8:1"), Some((8, 1)));
        assert_eq!(device_of("259:12"), Some((259, 12)));
        assert_eq!(device_of("8"), None);
        assert_eq!(device_of("a:1"), None);
    }
}
