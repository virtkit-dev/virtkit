//! On-disk usage history for each [`Source`] beyond the hour [`crate::usage`] keeps in memory.
//!
//! The host's clock gives each sample's interval its length; the hub places it on its wall
//! clock right after the host's previous interval, or right before its receipt when that is
//! more than an interval away, never over time an earlier interval covers, and shares it out
//! among the minutes it spans in proportion to the time in each. A minute closes once no sample can still reach it: [`MISSED_HEARTBEATS`]
//! heartbeats and one more after its end. Then every host's bucket of that minute goes, in one
//! batch, to a thread writing the history file ([`store`]). The queue to it is short: when the
//! file falls behind, a whole minute is dropped and shows as a gap, so neither heartbeats nor
//! admission ever wait on the disk. A stop loses the minutes still open and those the thread
//! has not written yet. How long the oldest minute queued has waited, and the minutes dropped,
//! are kept apart from all that ([`Writer`]), so they can be read while the thread is stuck.
//!
//! Just after each minute ends the hub also reads where each enrolled node stands, from its
//! row: its pools, its CPUs and whether it can take placed work, a change in the seconds the
//! read takes counting for the whole minute. The minute's rows carry it, a
//! silent node's too, so the fleet's history keeps the capacity and pools of the time,
//! whatever changed since. A minute the hub could not read its nodes for has none.
//!
//! After each placement pass the hub also counts the time each request and queued job waited
//! since the one before, by lane, where it may go and why it waited as of that one
//! ([`waits`]), into the minutes it spans; work gone since waited until this pass. Work
//! offered to a node waits on until the node accepts it. Waits that ended in a placement or
//! ran out of time count once, with how long they lasted. Those minutes close with the
//! nodes'.
//!
//! Registry heartbeats report free space, connections, uploads and locks, and relay heartbeats
//! their jobs and job requests, to which the hub adds the relay's configured limits and its
//! work waiting on the hub. The hub samples its own health ([`crate::health`]).
//! [`History::add_gauges`] records all three independently of host counters. Registry and relay
//! samples cover consecutive heartbeats within the session timeout.
//!
//! The hub also follows the CI jobs each node lists, with what each holds as the node
//! measures it, and counts each that ended in the minute its end was seen ([`sizing`]), in
//! the pools its node was in as last read.

pub(crate) mod bucket;
pub(crate) mod fleet;
pub(crate) mod sizing;
pub(crate) mod store;
pub(crate) mod waits;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;

pub(crate) use bucket::Bucket;
pub(crate) use store::{Batch, Store};
pub(crate) use waits::{Reason, Scope, Waits};

use vk_hub_proto::{Acquisition, Workload};

use crate::server::{Hub, MISSED_HEARTBEATS};
use crate::store::NodeRow;
use crate::usage::{Sample, Source};

pub(crate) const MINUTE_MS: u64 = 60_000;

/// A host's buckets over a range, with their start and length in minutes ([`Store::range`]).
pub(crate) type Ranged = Arc<Vec<(u32, u32, Bucket)>>;

/// The host, tier length, and the range's start and end in minutes.
type RangeKey = (Source, u32, u32, u32);

/// A pool, or the whole fleet, and the first and the end of the days read.
type SizingKey = (Option<String>, u32, u32);

/// What the jobs of each class came to over some days ([`History::sizing`]).
#[derive(Debug, Default)]
pub(crate) struct Sizes {
    pub(crate) classes: Vec<(sizing::Class, sizing::Sizes)>,
    /// Every pool their jobs ended in.
    pub(crate) pools: Vec<String>,
}

pub(crate) type Sizing = Arc<Sizes>;

/// How many ranges read are kept at most.
const RANGES: usize = 64;

/// The hosts, tier length, and the range's start and end in minutes ([`History::stores`]).
type StoresKey = (Vec<Source>, u32, u32, u32);

/// Buckets in source order, with each bucket's start and length in minutes ([`History::stores`]).
pub(crate) type Stores = Arc<Vec<Vec<(u32, u32, Bucket)>>>;

/// A pool, or the whole fleet, the tier length read, the grid summed on and the minute read
/// until.
type FleetKey = (Option<String>, u32, fleet::Grid, u32);

/// How many closed minutes may wait for the history file.
const QUEUE: usize = 8;

pub(crate) struct History {
    store: Arc<Store>,
    /// What [`History::range`] last read, by its arguments, and the file's writes then.
    ranges: Mutex<HashMap<RangeKey, (u64, Ranged)>>,
    /// What [`History::fleet`] last summed, by its arguments, and the file's writes then.
    fleets: Mutex<HashMap<FleetKey, (u64, Arc<fleet::Fleet>)>>,
    /// What [`History::sizing`] last summed, by its arguments, and the file's writes then.
    sizings: Mutex<HashMap<SizingKey, (u64, Sizing)>>,
    /// What [`History::stores`] last read, by its arguments, and the file's writes then.
    stores: Mutex<HashMap<StoresKey, (u64, Stores)>>,
    open: Mutex<Open>,
    /// Queued gauge buckets stay available to [`History::open_gauges`] until written or
    /// dropped. Acquire `open` first when both locks are needed.
    closing: Arc<Mutex<Closing>>,
    queue: SyncSender<Batch>,
    /// The hosts whose history was purged: their rows are written no more, whenever their
    /// minutes were closed. Held across each write and each purge, so neither overtakes the
    /// other.
    purged: Arc<Mutex<HashSet<Source>>>,
    writer: Arc<Writer>,
}

/// How the thread writing the file keeps up: never locked across a write.
#[derive(Default)]
pub(crate) struct Writer {
    /// When each minute queued and not written yet was queued, oldest first.
    queued: Mutex<VecDeque<Instant>>,
    /// Minutes never written since the hub started: dropped with the queue full or the thread
    /// gone, or their write failed.
    dropped: AtomicU64,
}

impl Writer {
    /// Where it stands at `now`.
    pub(crate) fn status(&self, now: Instant) -> crate::health::Writer {
        let queued = self.lock();
        crate::health::Writer {
            lag: queued
                .front()
                .map_or(Duration::ZERO, |t| now.saturating_duration_since(*t)),
            queued: u32::try_from(queued.len()).unwrap_or(u32::MAX),
            dropped: self.dropped.load(Ordering::Relaxed),
        }
    }

    fn drop_one(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }

    /// A panic while it was held leaves at worst one entry too many or too few.
    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<Instant>> {
        self.queued.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Gauge buckets by minute and host, as they closed.
type Closing = BTreeMap<u32, Vec<(Source, Bucket)>>;

/// The minutes not yet closed.
struct Open {
    hosts: HashMap<Source, Host>,
    /// The first minute still open: a sample's part before it is dropped.
    first: u32,
    /// Whether the last closed minute was dropped, so a run of them is reported once.
    dropping: bool,
    /// Whether the thread writing the file has gone, reported once.
    gone: bool,
    /// The nodes enrolled at the end of each minute still open that the hub read them for
    /// ([`History::stand`]), by ID.
    standings: BTreeMap<u32, HashMap<String, Enrolled>>,
    /// The waits of each minute still open, by minute.
    waits: BTreeMap<u32, Waits>,
    /// The waits since the hub started, counted as those of the minutes are.
    totals: waits::Totals,
    /// When the waits were last counted, on the hub's wall clock in milliseconds.
    waited_to: Option<u64>,
    /// When the waits were last counted, on the hub's monotonic clock.
    waited_at: Option<Instant>,
    /// The work waiting then, by ID, as it was counted.
    waiting: HashMap<String, Counted>,
    /// The jobs and runner requests waiting then, each with its oldest wait.
    queued: (Queue, Queue),
    /// The same for the work that names each pool, by pool.
    queued_pools: HashMap<String, (Queue, Queue)>,
    /// The CI jobs running on the nodes.
    jobs: sizing::Jobs,
    /// The jobs that ended in each minute still open, by minute, with their node's ID.
    finished: BTreeMap<u32, Vec<(String, sizing::Finished)>>,
    /// Each node's pools, as last read ([`History::stand`]).
    pools: HashMap<String, Vec<String>>,
}

/// Work waiting, as last counted.
struct Counted {
    work: Work,
    reason: Reason,
    /// Counted up to then, on the hub's wall clock in milliseconds.
    to_ms: u64,
    /// The same, on the hub's monotonic clock, which [`History::wait_totals`] count by.
    at: Instant,
    /// Whether its wait's end is counted: a later one is not.
    ended: bool,
}

/// Current count and oldest wait for one kind of work.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Queue {
    pub(crate) count: u64,
    pub(crate) oldest_ms: u64,
}

/// Work that waits for a node: a lane's queued job or a runner's request for room.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Work {
    /// As [`crate::policy::LaneId::param`] names it.
    pub(crate) lane: String,
    pub(crate) scope: Scope,
    /// Counted in each pool's waits; at most [`waits::MAX_POOLS`].
    pub(crate) pools: Vec<String>,
    pub(crate) request: bool,
}

/// Work waiting, by an ID of its own, why, and for how long so far; why is `None` while it is
/// offered to a node: it waits on for what it waited for before, where it was counted then.
#[derive(Clone, Debug)]
pub(crate) struct Waiter {
    pub(crate) id: String,
    pub(crate) work: Work,
    pub(crate) reason: Option<Reason>,
    pub(crate) waited: Duration,
}

/// The wait of work `id` that ended at `at`, by placing it or not, after `waited`; `work`
/// says where it waited if it was never counted waiting.
#[derive(Clone, Debug)]
pub(crate) struct Ended {
    pub(crate) id: String,
    pub(crate) work: Option<Work>,
    pub(crate) placed: bool,
    pub(crate) waited: Duration,
    pub(crate) at: Instant,
}

/// The minutes still open, read at once ([`History::open`]).
pub(crate) struct OpenMinutes {
    /// The first of them: those before are closed.
    pub(crate) first: u32,
    /// Every node's buckets, by minute, with the node's ID.
    pub(crate) rows: Vec<(u32, String, Bucket)>,
    /// The waits, by minute.
    pub(crate) waits: Vec<(u32, Waits)>,
}

/// What a node's row on the hub says of its place in the fleet.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Enrolled {
    pub(crate) pools: Vec<String>,
    /// Its CPUs, as its inventory gave them.
    pub(crate) cpus: Option<u32>,
    /// Whether it can take placed work, as far as its own state goes.
    pub(crate) eligible: bool,
    /// When it was enrolled, in milliseconds since the epoch.
    pub(crate) since_ms: u64,
}

impl Enrolled {
    /// What `row` says: it is eligible when its state lets it take placed work
    /// ([`crate::jobs::takes_placed_work`]) and its acquisition runs.
    pub(crate) fn of(row: &NodeRow) -> Enrolled {
        let acquisition = (row.report.as_ref())
            .and_then(|r| r.acquisition)
            .or(row.desired.as_ref().map(|d| d.acquisition));
        Enrolled {
            pools: row.pools.clone(),
            // A node that could not count its CPUs says 0.
            cpus: (row.inventory.as_ref())
                .map(|i| i.hardware.cpus)
                .filter(|&n| n > 0),
            eligible: crate::jobs::takes_placed_work(row) && acquisition != Some(Acquisition::Stop),
            since_ms: row.enrolled_at.saturating_mul(1000),
        }
    }

    /// Its standing over `minute`, whose usage is `bucket`, up to `until` milliseconds since
    /// the epoch at most, if it was enrolled by then.
    fn standing(&self, minute: u32, bucket: &Bucket, until: u64) -> Option<bucket::Standing> {
        let start = u64::from(minute) * MINUTE_MS;
        let end = (start + MINUTE_MS).min(until);
        let ms = end.checked_sub(self.since_ms.max(start))?;
        let known_ms = if self.cpus.is_some() { ms } else { 0 };
        let eligible_ms = if self.eligible { ms } else { 0 };
        let eligible_core_ms = match (self.eligible, bucket.cpu) {
            (true, Some(c)) => c.total,
            _ => 0,
        };
        Some(bucket::Standing {
            pools: Some(self.pools.clone()),
            ms,
            known_ms,
            eligible_ms,
            core_ms: ms * u64::from(self.cpus.unwrap_or(0)),
            eligible_core_ms,
        })
        .filter(|s| s.ms > 0)
    }
}

#[derive(Default)]
struct Host {
    /// By minute since the epoch.
    buckets: BTreeMap<u32, Bucket>,
    /// Where its latest sample's interval ends on the hub's wall clock, in milliseconds.
    end: Option<u64>,
    /// The same, for its gauge samples: a registry's store, or the hub's health
    /// ([`History::add_gauges`]).
    gauges_end: Option<u64>,
}

impl History {
    /// Keep the history in `store`, from the minute of `now_ms`, writing it from a thread of
    /// its own, once `store` has caught up with that minute as far as it can.
    pub(crate) fn start(store: Store, now_ms: u64) -> Result<Arc<History>> {
        // The writer fills in what it can as it goes.
        if let Err(e) = store.catch_up(minute_of(now_ms)) {
            eprintln!("vk-hub: warning: catching up the usage history: {e:#}");
        }
        let (history, batches) = History::queued(store, now_ms, QUEUE)?;
        let (store, purged) = (history.store.clone(), history.purged.clone());
        let (closing, writer) = (history.closing.clone(), history.writer.clone());
        std::thread::Builder::new()
            .name("vk-hub-history".into())
            .spawn(move || {
                for batch in batches {
                    if let Err(e) = write(&store, &purged, &closing, &writer, batch) {
                        eprintln!("vk-hub: warning: writing the usage history: {e:#}");
                    }
                }
            })?;
        Ok(history)
    }

    /// The history with a queue of `queue` closed minutes, and the end that takes them. It
    /// opens no minute the file already has.
    fn queued(store: Store, now_ms: u64, queue: usize) -> Result<(Arc<History>, Receiver<Batch>)> {
        let (tx, rx) = std::sync::mpsc::sync_channel(queue);
        let first = minute_of(now_ms).max(store.next_minute()?.unwrap_or(0));
        let history = History {
            store: Arc::new(store),
            ranges: Mutex::default(),
            fleets: Mutex::default(),
            sizings: Mutex::default(),
            stores: Mutex::default(),
            closing: Arc::default(),
            open: Mutex::new(Open {
                hosts: HashMap::new(),
                first,
                dropping: false,
                gone: false,
                standings: BTreeMap::new(),
                waits: BTreeMap::new(),
                totals: waits::Totals::default(),
                waited_to: None,
                waited_at: None,
                waiting: HashMap::new(),
                queued: Default::default(),
                queued_pools: HashMap::new(),
                jobs: sizing::Jobs::default(),
                finished: BTreeMap::new(),
                pools: HashMap::new(),
            }),
            queue: tx,
            purged: Arc::default(),
            writer: Arc::default(),
        };
        Ok((Arc::new(history), rx))
    }

    /// Add `sample` of `source`, received at `at_ms` on the hub's wall clock.
    pub(crate) fn add(&self, source: &Source, sample: &Sample, at_ms: u64) {
        self.place(source, sample, at_ms, |h| &mut h.end, true);
    }

    /// The hub times gauge samples, a registry's store, a relay's load or its own health,
    /// independently of host counters. Each ends at receipt (`at_ms`).
    pub(crate) fn add_gauges(&self, source: &Source, sample: &Sample, at_ms: u64) {
        self.place(source, sample, at_ms, |h| &mut h.gauges_end, false);
    }

    /// Split the sample across minutes, excluding time already covered by the interval `end`
    /// selects. With `follow`, align it with that interval if its projected end is within one
    /// sample span of receipt.
    fn place(
        &self,
        source: &Source,
        sample: &Sample,
        at_ms: u64,
        end: impl FnOnce(&mut Host) -> &mut Option<u64>,
        follow: bool,
    ) {
        let span = sample.span_ms();
        let mut open = self.lock();
        let first = u64::from(open.first) * MINUTE_MS;
        if !open.hosts.contains_key(source) {
            open.hosts.insert(source.clone(), Host::default());
        }
        let Some(host) = open.hosts.get_mut(source) else {
            return;
        };
        let last = end(host);
        let previous = last.unwrap_or(0);
        if !sample.joined || span == 0 {
            *last = Some(at_ms.max(previous));
            return;
        }
        let end = match last.map(|e| e.saturating_add(span)) {
            Some(e) if follow && e.abs_diff(at_ms) <= span => e,
            _ => at_ms,
        };
        *last = Some(end.max(previous));
        // What an interval placed before its receipt shares with the one before is left out:
        // that time is counted already.
        let start = end.saturating_sub(span);
        let mut from = start.max(first).max(previous);
        while from < end {
            let minute = minute_of(from);
            let to = end.min((u64::from(minute) + 1) * MINUTE_MS);
            let bucket = host.buckets.entry(minute).or_default();
            bucket.add(sample, from - start, to - start);
            from = to;
        }
    }

    /// Note the nodes `enrolled` at the end of `minute`, by ID: the standing of each when it
    /// closes, a silent one's too, and the pools a CI job that ends on it is counted in from
    /// now on. A minute the hub has not read them for has none.
    pub(crate) fn stand(&self, minute: u32, enrolled: HashMap<String, Enrolled>) {
        let mut open = self.lock();
        open.pools = (enrolled.iter())
            .map(|(id, e)| (id.clone(), e.pools.clone()))
            .collect();
        if minute >= open.first {
            open.standings.insert(minute, enrolled);
        }
        // Minutes not closed for long are dropped, not queued: their standings with them.
        while open.standings.len() > QUEUE {
            open.standings.pop_first();
        }
    }

    /// Count the work `waiting` at `now`, `now_ms` on the hub's wall clock, as waiting since
    /// the last count for why it waited then, work not counted then since it began, and the
    /// work gone since until its wait ended, or now; and count the waits `ended` since, each
    /// once, in the minute it ended. The first count counts no time waited. Time counted never
    /// goes back with the wall clock.
    pub(crate) fn waiting(&self, now: Instant, now_ms: u64, waiting: &[Waiter], ended: &[Ended]) {
        let mut guard = self.lock();
        let open = &mut *guard;
        let previous = open.waited_to;
        let now_ms = now_ms.max(previous.unwrap_or(0));
        open.waited_to = Some(now_ms);
        let previous_at = open.waited_at.replace(now);
        // Minutes past the most kept open would be dropped: they are not counted into.
        let minute = minute_of(now_ms);
        let floor = u64::from(open.first.max(minute.saturating_sub(QUEUE as u32 - 1))) * MINUTE_MS;
        let millis = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        // Up to `to`, `to_at` on the monotonic clock.
        let charge = |waits: &mut BTreeMap<u32, Waits>,
                      totals: &mut waits::Totals,
                      c: &Counted,
                      to: u64,
                      to_at: Instant| {
            // The total since the hub started takes the whole interval, minutes dropped or
            // not, by the monotonic clock: a step of the wall clock adds nothing.
            let ms = &mut totals.kind(&c.work).ms[c.reason as usize];
            *ms = ms.saturating_add(millis(to_at.saturating_duration_since(c.at)));
            let mut from = c.to_ms.max(floor);
            while from < to {
                let m = minute_of(from);
                let end = to.min((u64::from(m) + 1) * MINUTE_MS);
                let ms = &mut kind(waits, m, &c.work).ms[c.reason as usize];
                *ms = ms.saturating_add(end - from);
                from = end;
            }
        };
        // Each wait's first end, and where on the wall clock it fell.
        let mut ends: HashMap<&str, (&Ended, u64)> = HashMap::new();
        for e in ended {
            let at = now_ms.saturating_sub(millis(now.saturating_duration_since(e.at)));
            ends.entry(e.id.as_str()).or_insert((e, at));
        }
        let by_id: HashMap<&str, &Waiter> = match ends.is_empty() {
            true => HashMap::new(),
            false => waiting.iter().map(|w| (w.id.as_str(), w)).collect(),
        };
        let mut done = HashSet::new();
        for (id, (e, at)) in &ends {
            let counted = open.waiting.get(*id);
            if counted.is_some_and(|c| c.ended) {
                continue;
            }
            let work = (counted.map(|c| &c.work))
                .or_else(|| by_id.get(id).map(|w| &w.work))
                .or(e.work.as_ref());
            // In the minute it ended, or the first still counted into.
            if let Some(work) = work {
                open.totals.ended(work, millis(e.waited), e.placed);
                if now_ms >= floor {
                    let m = minute_of((*at).max(floor));
                    kind(&mut open.waits, m, work).ended(millis(e.waited), e.placed);
                }
            }
            done.insert(*id);
        }
        let add = |(jobs, requests): &mut (Queue, Queue), work: &Work, waited: u64| {
            let q = if work.request { requests } else { jobs };
            q.count += 1;
            q.oldest_ms = q.oldest_ms.max(waited);
        };
        open.queued = Default::default();
        open.queued_pools
            .values_mut()
            .for_each(|q| *q = Default::default());
        let mut counted = HashMap::with_capacity(waiting.len());
        for w in waiting {
            let waited = millis(w.waited);
            let mut work = w.work.clone();
            let mut ended = done.contains(w.id.as_str());
            let reason = match open.waiting.remove(&w.id) {
                Some(c) => {
                    charge(&mut open.waits, &mut open.totals, &c, now_ms, now);
                    ended |= c.ended;
                    match w.reason {
                        Some(reason) => reason,
                        None => {
                            work = c.work;
                            c.reason
                        }
                    }
                }
                None => {
                    let reason = w.reason.unwrap_or(Reason::Other);
                    if let (Some(previous), Some(previous_at)) = (previous, previous_at) {
                        let since = now_ms.saturating_sub(waited).max(previous);
                        let since_at = now.checked_sub(w.waited).unwrap_or(now).max(previous_at);
                        let c = Counted {
                            work: w.work.clone(),
                            reason,
                            to_ms: since,
                            at: since_at,
                            ended,
                        };
                        charge(&mut open.waits, &mut open.totals, &c, now_ms, now);
                    }
                    reason
                }
            };
            if now_ms >= floor {
                let kind = kind(&mut open.waits, minute, &work);
                kind.longest_ms = kind.longest_ms.max(waited);
            }
            if !ended {
                add(&mut open.queued, &work, waited);
                for (i, pool) in work.pools.iter().enumerate() {
                    if work.pools[..i].contains(pool) {
                        continue;
                    }
                    if let Some(q) = open.queued_pools.get_mut(pool.as_str()) {
                        add(q, &work, waited);
                    } else {
                        let mut q = Default::default();
                        add(&mut q, &work, waited);
                        open.queued_pools.insert(pool.clone(), q);
                    }
                }
            }
            let c = Counted {
                work,
                reason,
                to_ms: now_ms,
                at: now,
                ended,
            };
            counted.insert(w.id.clone(), c);
        }
        // Pools no longer waited for are dropped; the others keep their keys.
        open.queued_pools
            .retain(|_, (j, r)| j.count > 0 || r.count > 0);
        // Gone since: waited until its wait ended, or now.
        for (id, c) in std::mem::replace(&mut open.waiting, counted) {
            let (to, to_at) =
                (ends.get(id.as_str())).map_or((now_ms, now), |(e, at)| (*at, e.at.min(now)));
            charge(&mut open.waits, &mut open.totals, &c, to, to_at);
        }
        // Minutes not closed for long are dropped, as their standings are.
        while open.waits.len() > QUEUE {
            open.waits.pop_first();
        }
    }

    /// Note the workloads node `node_id` listed at `at_ms`, every CI job it runs if `whole`,
    /// and count each of its jobs that ended ([`sizing::Jobs::listed`]) in the minute of
    /// `at_ms`, in the pools the node was in as last read.
    pub(crate) fn listed(&self, node_id: &str, workloads: &[Workload], whole: bool, at_ms: u64) {
        let mut guard = self.lock();
        let open = &mut *guard;
        let ended = open.jobs.listed(node_id, workloads, whole, at_ms);
        if ended.is_empty() {
            return;
        }
        let pools = open.pools.get(node_id).cloned().unwrap_or_default();
        let minute = minute_of(at_ms).max(open.first);
        let finished = open.finished.entry(minute).or_default();
        finished.extend(ended.into_iter().map(|f| {
            let f = sizing::Finished {
                pools: pools.clone(),
                ..f
            };
            (node_id.to_string(), f)
        }));
        // Minutes not closed for long are dropped, as their standings are.
        while open.finished.len() > QUEUE {
            open.finished.pop_first();
        }
    }

    /// Note what node `node_id`'s heartbeat at `at_ms` says of its CI jobs: those with a
    /// figure in `figures` run, and `measured` holds what some held
    /// ([`sizing::Jobs::heartbeat`]).
    pub(crate) fn heartbeat(
        &self,
        node_id: &str,
        figures: &BTreeMap<String, u64>,
        measured: Option<&vk_hub_proto::MemMeasured>,
        at_ms: u64,
    ) {
        (self.lock().jobs).heartbeat(node_id, figures, measured, at_ms);
    }

    /// Stop following node `node_id`'s CI jobs.
    pub(crate) fn forget_jobs(&self, node_id: &str) {
        self.lock().jobs.forget(node_id);
    }

    /// Close the minutes no sample can reach at `now_ms` any more, given samples arrive within
    /// `grace` of their end, and queue those with buckets, standings, waits or jobs ended for
    /// the file, and the latest.
    pub(crate) fn close(&self, now_ms: u64, grace: Duration) {
        let grace = u64::try_from(grace.as_millis()).unwrap_or(u64::MAX);
        let end = minute_of(now_ms.saturating_sub(grace));
        // What closes is taken out under the lock, and standings added after it: a heartbeat
        // adding its sample waits on neither.
        let mut closed: BTreeMap<u32, BTreeMap<Source, Bucket>> = BTreeMap::new();
        let (standings, mut waits, mut finished) = {
            let mut open = self.lock();
            if end <= open.first {
                return;
            }
            let mut closing = lock_closing(&self.closing);
            for (source, host) in &mut open.hosts {
                let later = host.buckets.split_off(&end);
                for (minute, bucket) in std::mem::replace(&mut host.buckets, later) {
                    if bucket.gauged() {
                        let held = closing.entry(minute).or_default();
                        held.push((source.clone(), bucket.clone()));
                    }
                    closed
                        .entry(minute)
                        .or_default()
                        .insert(source.clone(), bucket);
                }
            }
            // A host silent this long has no interval left to follow on from.
            open.hosts.retain(|_, n| {
                let live = |e: Option<u64>| e.is_some_and(|e| e.saturating_add(grace) >= now_ms);
                !n.buckets.is_empty() || live(n.end) || live(n.gauges_end)
            });
            drop(closing);
            open.first = end;
            let later = open.waits.split_off(&end);
            let waits = std::mem::replace(&mut open.waits, later);
            let later = open.finished.split_off(&end);
            let finished = std::mem::replace(&mut open.finished, later);
            let later = open.standings.split_off(&end);
            (
                std::mem::replace(&mut open.standings, later),
                waits,
                finished,
            )
        };
        for minute in waits.keys().chain(finished.keys()) {
            closed.entry(*minute).or_default();
        }
        for (minute, enrolled) in &standings {
            let rows = closed.entry(*minute).or_default();
            for id in enrolled.keys() {
                rows.entry(Source::node(id)).or_default();
            }
        }
        closed.entry(end - 1).or_default();
        let batches = closed.into_iter().map(|(minute, rows)| {
            let enrolled = standings.get(&minute);
            let rows = rows
                .into_iter()
                .filter_map(|(source, mut bucket)| {
                    bucket.close_minute();
                    if let Some(e) = enrolled.zip(source.node_id()).and_then(|(e, id)| e.get(id)) {
                        bucket.standing = e.standing(minute, &bucket, u64::MAX);
                    }
                    // Not enrolled yet by the minute's end, and silent.
                    (bucket.measured() || bucket.standing.is_some()).then_some((source, bucket))
                })
                .collect();
            let waits = waits.remove(&minute).unwrap_or_default();
            let jobs = finished.remove(&minute).unwrap_or_default();
            Batch {
                minute,
                rows,
                waits,
                jobs,
            }
        });
        let batches: Vec<Batch> = batches.collect();
        let mut open = self.lock();
        let mut warnings = Vec::new();
        for batch in batches {
            let minute = batch.minute;
            // Record the enqueue time before the writer can receive the batch.
            let mut queued = self.writer.lock();
            queued.push_back(Instant::now());
            let sent = self.queue.try_send(batch);
            if sent.is_err() {
                queued.pop_back();
                self.writer.drop_one();
                // Never written: a gap, as it will read once the minute is on file.
                lock_closing(&self.closing).remove(&minute);
            }
            drop(queued);
            match sent {
                Ok(()) => open.dropping = false,
                Err(TrySendError::Full(batch)) => {
                    if !open.dropping {
                        warnings.push(format!(
                            "the usage history is behind; minute {} and any more until it \
                             catches up are left out",
                            batch.minute
                        ));
                    }
                    open.dropping = true;
                }
                Err(TrySendError::Disconnected(_)) => {
                    if !open.gone {
                        warnings.push("the usage history is no longer written".to_string());
                    }
                    open.gone = true;
                }
            }
        }
        // Not under the lock: a heartbeat adding its sample must not wait on stderr.
        drop(open);
        for w in warnings {
            eprintln!("vk-hub: warning: {w}");
        }
    }

    #[cfg(test)]
    pub(crate) fn store(&self) -> &Store {
        &self.store
    }

    /// How the thread writing the file keeps up.
    pub(crate) fn writer(&self) -> &Writer {
        &self.writer
    }

    /// [`Store::range`], read once for every page showing it until the file is written again.
    pub(crate) fn range(
        &self,
        source: &Source,
        tier: &store::Tier,
        from: u32,
        to: u32,
    ) -> Result<Ranged> {
        let writes = self.store.writes();
        let key = (source.clone(), tier.minutes, from, to);
        let lock = || self.ranges.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((w, rows)) = lock().get(&key)
            && *w == writes
        {
            return Ok(rows.clone());
        }
        let rows = Arc::new(self.store.range(source, tier, from, to)?);
        let mut ranges = lock();
        ranges.retain(|_, (w, _)| *w == writes);
        if ranges.len() >= RANGES {
            ranges.clear();
        }
        ranges.insert(key, (writes, rows.clone()));
        Ok(rows)
    }

    /// The usage of the fleet, or of `pool`, with the waits of the work its placement or lane
    /// assigns there, on `grid` up to minute `until`, from `tier` and the finer tiers
    /// ([`Store::scan`]); cached until the file is written again.
    pub(crate) fn fleet(
        &self,
        pool: Option<&str>,
        tier: &store::Tier,
        grid: fleet::Grid,
        until: u32,
    ) -> Result<Arc<fleet::Fleet>> {
        let writes = self.store.writes();
        let key = (pool.map(str::to_string), tier.minutes, grid, until);
        let lock = || self.fleets.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((w, sums)) = lock().get(&key)
            && *w == writes
        {
            return Ok(sums.clone());
        }
        let mut sums = fleet::Fleet::new(grid);
        let to = grid.to.min(until);
        (self.store).scan(tier, grid.from, to, |start, len, row| match row {
            store::Row::Node(id, b) => sums.add(grid, start, len, id, b, pool),
            store::Row::Waits(w) => sums.add_waits(grid, start, len, w, pool),
        })?;
        sums.finish();
        let sums = Arc::new(sums);
        let mut fleets = lock();
        fleets.retain(|_, (w, _)| *w == writes);
        if fleets.len() >= RANGES {
            fleets.clear();
        }
        fleets.insert(key, (writes, sums.clone()));
        Ok(sums)
    }

    /// What each class of jobs came to over days `from` to `to`, in `pool` or any
    /// ([`Store::sizes`]), the jobs of the classes past [`sizing::MAX_CLASSES`] summed
    /// together; cached until the file is written again.
    pub(crate) fn sizing(&self, pool: Option<&str>, from: u32, to: u32) -> Result<Sizing> {
        let writes = self.store.writes();
        let key = (pool.map(str::to_string), from, to);
        let lock = || self.sizings.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((w, sizes)) = lock().get(&key)
            && *w == writes
        {
            return Ok(sizes.clone());
        }
        let mut classes: BTreeMap<sizing::Class, sizing::Sizes> = BTreeMap::new();
        let mut seen = HashSet::new();
        self.store.sizes(from, to, |pools, class, sizes| {
            if pool.is_none_or(|p| pools.iter().any(|q| q == p)) {
                classes.entry(class).or_default().absorb(&sizes);
            }
            seen.extend(pools);
        })?;
        let mut pools: Vec<String> = seen.into_iter().collect();
        pools.sort();
        let sizes: Sizing = Arc::new(Sizes {
            classes: classes.into_iter().collect(),
            pools,
        });
        let mut sizings = lock();
        sizings.retain(|_, (w, _)| *w == writes);
        if sizings.len() >= RANGES {
            sizings.clear();
        }
        sizings.insert(key, (writes, sizes.clone()));
        Ok(sizes)
    }

    /// Read [`Store::range`] for each registry or relay, reusing cached ranges while the
    /// store's write count matches.
    pub(crate) fn stores(
        &self,
        sources: &[Source],
        tier: &store::Tier,
        from: u32,
        to: u32,
    ) -> Result<Stores> {
        let writes = self.store.writes();
        let key = (sources.to_vec(), tier.minutes, from, to);
        let lock = || self.stores.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((w, stored)) = lock().get(&key)
            && *w == writes
        {
            return Ok(stored.clone());
        }
        let mut stored = Vec::with_capacity(sources.len());
        for source in sources {
            stored.push(self.store.range(source, tier, from, to)?);
        }
        let stored = Arc::new(stored);
        let mut stores = lock();
        stores.retain(|_, (w, _)| *w == writes);
        if stores.len() >= RANGES {
            stores.clear();
        }
        stores.insert(key, (writes, stored.clone()));
        Ok(stored)
    }

    /// [`History::open`]'s buckets.
    #[cfg(test)]
    pub(crate) fn open_rows(
        &self,
        enrolled: &HashMap<String, Enrolled>,
        now_ms: u64,
    ) -> Vec<(u32, String, Bucket)> {
        self.open(enrolled, now_ms).rows
    }

    /// Read the open minutes at `now_ms` together. Include only nodes' buckets as they would
    /// close then, a silent node's too, by minute, with the node's ID, standing as the hub read
    /// its row for that minute, or as `enrolled` says otherwise; and the waits.
    pub(crate) fn open(&self, enrolled: &HashMap<String, Enrolled>, now_ms: u64) -> OpenMinutes {
        // Copied under the lock, read after it: a heartbeat adding its sample waits on neither.
        let (first, buckets, standings, waits) = {
            let open = self.lock();
            let buckets: Vec<(u32, String, Bucket)> = (open.hosts.iter())
                .filter_map(|(s, h)| Some((s.node_id()?, h)))
                .flat_map(|(id, h)| {
                    h.buckets
                        .iter()
                        .map(|(m, b)| (*m, id.to_string(), b.clone()))
                })
                .collect();
            let waits = open.waits.iter().map(|(m, w)| (*m, w.clone())).collect();
            (open.first, buckets, open.standings.clone(), waits)
        };
        let mut rows: BTreeMap<(u32, String), Bucket> =
            buckets.into_iter().map(|(m, id, b)| ((m, id), b)).collect();
        for minute in first..=minute_of(now_ms) {
            let read = standings.get(&minute).unwrap_or(enrolled);
            for id in read.keys() {
                rows.entry((minute, id.clone())).or_default();
            }
        }
        let mut out = Vec::new();
        for ((minute, id), mut b) in rows {
            let read = standings.get(&minute).unwrap_or(enrolled);
            b.close_minute();
            b.standing = read.get(&id).and_then(|e| e.standing(minute, &b, now_ms));
            if b.measured() || b.standing.is_some() {
                out.push((minute, id, b));
            }
        }
        OpenMinutes {
            first,
            rows: out,
            waits,
        }
    }

    /// Return each source's unwritten gauge buckets in minute order, including queued minutes
    /// and open minutes finalized as of now. The returned cutoff is the first minute they
    /// may cover. All earlier minutes are on file or permanently missing.
    pub(crate) fn open_gauges(&self, sources: &[Source]) -> (u32, Vec<Vec<(u32, Bucket)>>) {
        let open = self.lock();
        let closing = lock_closing(&self.closing);
        let from = closing
            .keys()
            .next()
            .map_or(open.first, |m| open.first.min(*m));
        let buckets = (sources.iter())
            .map(|source| {
                let closed = (closing.iter()).flat_map(|(m, held)| {
                    (held.iter())
                        .filter(|(s, _)| s == source)
                        .map(move |(_, b)| (*m, b))
                });
                let open = (open.hosts.get(source).into_iter())
                    .flat_map(|h| h.buckets.iter())
                    .filter(|(_, b)| b.gauged())
                    .map(|(m, b)| (*m, b));
                closed
                    .chain(open)
                    .map(|(m, b)| {
                        let mut b = b.clone();
                        b.close_minute();
                        (m, b)
                    })
                    .collect()
            })
            .collect();
        (from, buckets)
    }

    /// Queued jobs and runner requests, in that order, at the last observation.
    /// `Some(pool)` selects work that names the pool. `None` includes all work.
    /// Each oldest wait includes the time since its observation, up to `now`.
    pub(crate) fn queues(&self, pool: Option<&str>, now: Instant) -> (Queue, Queue) {
        let open = self.lock();
        let (mut jobs, mut requests) = match pool {
            Some(p) => open.queued_pools.get(p).copied().unwrap_or_default(),
            None => open.queued,
        };
        let since = open.waited_at.map_or(0, |at| {
            u64::try_from(now.saturating_duration_since(at).as_millis()).unwrap_or(u64::MAX)
        });
        for q in [&mut jobs, &mut requests] {
            if q.count > 0 {
                q.oldest_ms = q.oldest_ms.saturating_add(since);
            }
        }
        (jobs, requests)
    }

    /// The waits since the hub started, as counted so far.
    pub(crate) fn wait_totals(&self) -> waits::Totals {
        self.lock().totals.clone()
    }

    /// The waits of the minutes still open, by minute, as they would close now.
    #[cfg(test)]
    pub(crate) fn open_waits(&self) -> Vec<(u32, Waits)> {
        let open = self.lock();
        open.waits.iter().map(|(m, w)| (*m, w.clone())).collect()
    }

    /// The nodes with usage history, on file or in the minutes still open, that `enrolled`
    /// says are not enrolled.
    pub(crate) fn removed(&self, enrolled: impl Fn(&str) -> bool) -> Result<Vec<String>> {
        let mut ids = self.store.nodes()?;
        ids.extend(
            self.lock()
                .hosts
                .keys()
                .filter_map(|s| Some(s.node_id()?.to_string())),
        );
        let purged = lock(&self.purged);
        ids.retain(|id| !enrolled(id) && !purged.contains(&Source::node(id)));
        ids.sort();
        ids.dedup();
        Ok(ids)
    }

    /// Purge stored and pending usage for `source`. Returns true if the source had a number
    /// on disk or an entry in `open.hosts`.
    pub(crate) fn purge(&self, source: &Source) -> Result<bool> {
        let mut purged = lock(&self.purged);
        let on_file = self.store.purge(source)?;
        purged.insert(source.clone());
        let mut open = self.lock();
        let open_too = open.hosts.remove(source).is_some();
        for held in lock_closing(&self.closing).values_mut() {
            held.retain(|(s, _)| s != source);
        }
        if let Some(node_id) = source.node_id() {
            for enrolled in open.standings.values_mut() {
                enrolled.remove(node_id);
            }
            open.jobs.forget(node_id);
            for jobs in open.finished.values_mut() {
                jobs.retain(|(id, _)| id != node_id);
            }
        }
        Ok(on_file || open_too)
    }

    /// Write `batch` as the thread writing the file does.
    #[cfg(test)]
    pub(crate) fn write(&self, batch: Batch) -> Result<()> {
        write(
            &self.store,
            &self.purged,
            &self.closing,
            &self.writer,
            batch,
        )
    }

    /// The first minute since the epoch still open: those before it are closed.
    pub(crate) fn open_from(&self) -> u32 {
        self.lock().first
    }

    /// A panic while it was held loses at worst a part of a sample or the minutes being closed,
    /// so poisoning is ignored and the history goes on.
    fn lock(&self) -> std::sync::MutexGuard<'_, Open> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What `work` waiting came to in `minute` of `waits`.
fn kind<'a>(waits: &'a mut BTreeMap<u32, Waits>, minute: u32, work: &Work) -> &'a mut waits::Kind {
    (waits.entry(minute).or_default())
        .entry(&work.lane, work.scope, &work.pools)
        .kind(work.request)
}

/// Write `batch` without rows or jobs from purged hosts. On success or failure, remove
/// the minute from the writer queue and discard closing buckets through that minute.
/// Count a failed write as a dropped minute.
fn write(
    store: &Store,
    purged: &Mutex<HashSet<Source>>,
    closing: &Mutex<Closing>,
    writer: &Writer,
    mut batch: Batch,
) -> Result<()> {
    let purged = lock(purged);
    batch.rows.retain(|(source, _)| !purged.contains(source));
    batch
        .jobs
        .retain(|(id, _)| !purged.contains(&Source::node(id)));
    let written = store.write(&batch);
    writer.lock().pop_front();
    if written.is_err() {
        writer.drop_one();
    }
    let mut closing = lock_closing(closing);
    let later = closing.split_off(&batch.minute.saturating_add(1));
    *closing = later;
    written
}

/// Recover the buffered buckets if a previous holder panicked.
fn lock_closing(closing: &Mutex<Closing>) -> std::sync::MutexGuard<'_, Closing> {
    closing.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A panic while it was held leaves the set as it was or with one more host, so poisoning is
/// ignored.
fn lock(purged: &Mutex<HashSet<Source>>) -> std::sync::MutexGuard<'_, HashSet<Source>> {
    purged.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The minute since the epoch `ms` falls in.
pub(crate) fn minute_of(ms: u64) -> u32 {
    u32::try_from(ms / MINUTE_MS).unwrap_or(u32::MAX)
}

/// The hub's wall clock, in milliseconds since the epoch.
pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Note where every node stands at the end of each minute, and close each minute as it can
/// be, for as long as the hub has a history.
pub(crate) async fn drive(hub: Arc<Hub>) {
    let Some(history) = hub.history.clone() else {
        return;
    };
    let grace = hub.heartbeat * (MISSED_HEARTBEATS + 1);
    let grace_ms = u64::try_from(grace.as_millis()).unwrap_or(u64::MAX);
    loop {
        // At the end of each minute, where every node stands; once no sample can reach the
        // minute any more and its standing is in, it closes.
        let now = now_ms();
        let boundary = (now / MINUTE_MS + 1) * MINUTE_MS;
        tokio::time::sleep(Duration::from_millis(boundary - now)).await;
        let db = hub.db.clone();
        match tokio::task::spawn_blocking(move || db.nodes()).await {
            Ok(Ok(rows)) => history.stand(
                minute_of(boundary) - 1,
                rows.iter()
                    .map(|(id, row)| (id.clone(), Enrolled::of(row)))
                    .collect(),
            ),
            Ok(Err(e)) => eprintln!("vk-hub: warning: reading the nodes for their usage: {e:#}"),
            Err(e) => eprintln!("vk-hub: warning: reading the nodes for their usage: {e}"),
        }
        let close = boundary + grace_ms;
        tokio::time::sleep(Duration::from_millis(close.saturating_sub(now_ms()))).await;
        history.close(now_ms(), grace);
    }
}

#[cfg(test)]
mod tests;
