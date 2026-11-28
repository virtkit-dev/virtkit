//! Each node's usage history, kept on disk past the hour [`crate::usage`] holds in memory.
//!
//! The node's clock gives each sample's interval its length; the hub places it on its wall
//! clock right after the node's previous interval, or right before its receipt when that is
//! more than an interval away, never over time an earlier interval covers, and shares it out
//! among the minutes it spans in proportion to the time in each. A minute closes once no sample can still reach it: [`MISSED_HEARTBEATS`]
//! heartbeats and one more after its end. Then every node's bucket of that minute goes, in one
//! batch, to a thread writing the history file ([`store`]). The queue to it is short: when the
//! file falls behind, a whole minute is dropped and shows as a gap, so neither heartbeats nor
//! admission ever wait on the disk. A stop loses the minutes still open and those the thread
//! has not written yet.
//!
//! Just after each minute ends the hub also reads where each enrolled node stands, from its
//! row: its pools, its CPUs and whether it can take placed work, a change in the seconds the
//! read takes counting for the whole minute. The minute's rows carry it, a
//! silent node's too, so the fleet's history keeps the capacity and pools of the time,
//! whatever changed since. A minute the hub could not read its nodes for has none.

pub(crate) mod bucket;
pub(crate) mod fleet;
pub(crate) mod store;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Result;

pub(crate) use bucket::Bucket;
pub(crate) use store::{Batch, Store};

use vk_hub_proto::Acquisition;

use crate::server::{Hub, MISSED_HEARTBEATS};
use crate::store::NodeRow;
use crate::usage::Sample;

pub(crate) const MINUTE_MS: u64 = 60_000;

/// A node's buckets over a range, with their start and length in minutes ([`Store::range`]).
pub(crate) type Ranged = Arc<Vec<(u32, u32, Bucket)>>;

/// Node ID, tier length, and the range's start and end in minutes.
type RangeKey = (String, u32, u32, u32);

/// How many ranges read are kept at most.
const RANGES: usize = 64;

/// A pool, or the whole fleet, the tier length read and the grid summed on.
type FleetKey = (Option<String>, u32, fleet::Grid);

/// How many closed minutes may wait for the history file.
const QUEUE: usize = 8;

pub(crate) struct History {
    store: Arc<Store>,
    /// What [`History::range`] last read, by its arguments, and the file's writes then.
    ranges: Mutex<HashMap<RangeKey, (u64, Ranged)>>,
    /// What [`History::fleet`] last summed, by its arguments, and the file's writes then.
    fleets: Mutex<HashMap<FleetKey, (u64, Arc<fleet::Fleet>)>>,
    open: Mutex<Open>,
    queue: SyncSender<Batch>,
    /// The nodes whose history was purged: their rows are written no more, whenever their
    /// minutes were closed. Held across each write and each purge, so neither overtakes the
    /// other.
    purged: Arc<Mutex<HashSet<String>>>,
}

/// The minutes not yet closed.
struct Open {
    nodes: HashMap<String, Node>,
    /// The first minute still open: a sample's part before it is dropped.
    first: u32,
    /// Whether the last closed minute was dropped, so a run of them is reported once.
    dropping: bool,
    /// Whether the thread writing the file has gone, reported once.
    gone: bool,
    /// The nodes enrolled at the end of each minute still open that the hub read them for
    /// ([`History::stand`]), by ID.
    standings: BTreeMap<u32, HashMap<String, Enrolled>>,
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
struct Node {
    /// By minute since the epoch.
    buckets: BTreeMap<u32, Bucket>,
    /// Where its latest sample's interval ends on the hub's wall clock, in milliseconds.
    end: Option<u64>,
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
        std::thread::Builder::new()
            .name("vk-hub-history".into())
            .spawn(move || {
                for batch in batches {
                    if let Err(e) = write(&store, &purged, batch) {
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
            open: Mutex::new(Open {
                nodes: HashMap::new(),
                first,
                dropping: false,
                gone: false,
                standings: BTreeMap::new(),
            }),
            queue: tx,
            purged: Arc::default(),
        };
        Ok((Arc::new(history), rx))
    }

    /// Add `sample` of node `node_id`, received at `at_ms` on the hub's wall clock.
    pub(crate) fn add(&self, node_id: &str, sample: &Sample, at_ms: u64) {
        let span = u64::try_from(sample.span.as_millis()).unwrap_or(u64::MAX);
        let mut open = self.lock();
        let first = u64::from(open.first) * MINUTE_MS;
        if !open.nodes.contains_key(node_id) {
            open.nodes.insert(node_id.to_string(), Node::default());
        }
        let Some(node) = open.nodes.get_mut(node_id) else {
            return;
        };
        let previous = node.end.unwrap_or(0);
        if !sample.joined || span == 0 {
            node.end = Some(at_ms.max(previous));
            return;
        }
        let end = match node.end.map(|e| e.saturating_add(span)) {
            Some(e) if e.abs_diff(at_ms) <= span => e,
            _ => at_ms,
        };
        node.end = Some(end.max(previous));
        // What an interval placed before its receipt shares with the one before is left out:
        // that time is counted already.
        let start = end.saturating_sub(span);
        let mut from = start.max(first).max(previous);
        while from < end {
            let minute = minute_of(from);
            let to = end.min((u64::from(minute) + 1) * MINUTE_MS);
            let bucket = node.buckets.entry(minute).or_default();
            bucket.add(sample, from - start, to - start);
            from = to;
        }
    }

    /// Note the nodes `enrolled` at the end of `minute`, by ID: the standing of each when it
    /// closes, a silent one's too. A minute the hub has not read them for has none.
    pub(crate) fn stand(&self, minute: u32, enrolled: HashMap<String, Enrolled>) {
        let mut open = self.lock();
        if minute >= open.first {
            open.standings.insert(minute, enrolled);
        }
        // Minutes not closed for long are dropped, not queued: their standings with them.
        while open.standings.len() > QUEUE {
            open.standings.pop_first();
        }
    }

    /// Close the minutes no sample can reach at `now_ms` any more, given samples arrive within
    /// `grace` of their end, and queue those with buckets or standings for the file, and the
    /// latest.
    pub(crate) fn close(&self, now_ms: u64, grace: Duration) {
        let grace = u64::try_from(grace.as_millis()).unwrap_or(u64::MAX);
        let end = minute_of(now_ms.saturating_sub(grace));
        // What closes is taken out under the lock, and standings added after it: a heartbeat
        // adding its sample waits on neither.
        let mut closed: BTreeMap<u32, BTreeMap<String, Bucket>> = BTreeMap::new();
        let standings = {
            let mut open = self.lock();
            if end <= open.first {
                return;
            }
            for (id, node) in &mut open.nodes {
                let later = node.buckets.split_off(&end);
                for (minute, bucket) in std::mem::replace(&mut node.buckets, later) {
                    closed.entry(minute).or_default().insert(id.clone(), bucket);
                }
            }
            // A node silent this long has no interval left to follow on from.
            open.nodes.retain(|_, n| {
                !n.buckets.is_empty() || n.end.is_some_and(|e| e.saturating_add(grace) >= now_ms)
            });
            open.first = end;
            let later = open.standings.split_off(&end);
            std::mem::replace(&mut open.standings, later)
        };
        for (minute, enrolled) in &standings {
            let rows = closed.entry(*minute).or_default();
            for id in enrolled.keys() {
                rows.entry(id.clone()).or_default();
            }
        }
        closed.entry(end - 1).or_default();
        let batches = closed.into_iter().map(|(minute, rows)| {
            let enrolled = standings.get(&minute);
            let rows = rows
                .into_iter()
                .filter_map(|(id, mut bucket)| {
                    bucket.close_minute();
                    if let Some(e) = enrolled.and_then(|e| e.get(&id)) {
                        bucket.standing = e.standing(minute, &bucket, u64::MAX);
                    }
                    // Not enrolled yet by the minute's end, and silent.
                    (bucket.measured() || bucket.standing.is_some()).then_some((id, bucket))
                })
                .collect();
            Batch { minute, rows }
        });
        let batches: Vec<Batch> = batches.collect();
        let mut open = self.lock();
        let mut warnings = Vec::new();
        for batch in batches {
            match self.queue.try_send(batch) {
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

    /// [`Store::range`], read once for every page showing it until the file is written again.
    pub(crate) fn range(
        &self,
        node_id: &str,
        tier: &store::Tier,
        from: u32,
        to: u32,
    ) -> Result<Ranged> {
        let writes = self.store.writes();
        let key = (node_id.to_string(), tier.minutes, from, to);
        let lock = || self.ranges.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((w, rows)) = lock().get(&key)
            && *w == writes
        {
            return Ok(rows.clone());
        }
        let rows = Arc::new(self.store.range(node_id, tier, from, to)?);
        let mut ranges = lock();
        ranges.retain(|_, (w, _)| *w == writes);
        if ranges.len() >= RANGES {
            ranges.clear();
        }
        ranges.insert(key, (writes, rows.clone()));
        Ok(rows)
    }

    /// The usage of `pool`, or of the whole fleet, on `grid`, from `tier` and the finer tiers
    /// ([`Store::scan`]), summed once for every page showing it until the file is written
    /// again.
    pub(crate) fn fleet(
        &self,
        pool: Option<&str>,
        tier: &store::Tier,
        grid: fleet::Grid,
    ) -> Result<Arc<fleet::Fleet>> {
        let writes = self.store.writes();
        let key = (pool.map(str::to_string), tier.minutes, grid);
        let lock = || self.fleets.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((w, sums)) = lock().get(&key)
            && *w == writes
        {
            return Ok(sums.clone());
        }
        let mut sums = fleet::Fleet::new(grid);
        (self.store).scan(tier, grid.from, grid.to, |start, len, id, b| {
            sums.add(grid, start, len, id, b, pool);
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

    /// Every node's buckets of the minutes still open to `now_ms`, as they would close then, a
    /// silent node's too: by minute, with the node's ID, standing as the hub read its row for
    /// that minute, or as `enrolled` says otherwise.
    pub(crate) fn open_rows(
        &self,
        enrolled: &HashMap<String, Enrolled>,
        now_ms: u64,
    ) -> Vec<(u32, String, Bucket)> {
        // Copied under the lock, read after it: a heartbeat adding its sample waits on neither.
        let (first, buckets, standings) = {
            let open = self.lock();
            let buckets: Vec<(u32, String, Bucket)> = (open.nodes.iter())
                .flat_map(|(id, n)| n.buckets.iter().map(|(m, b)| (*m, id.clone(), b.clone())))
                .collect();
            (open.first, buckets, open.standings.clone())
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
        out
    }

    /// The nodes with usage history, on file or in the minutes still open, that `enrolled`
    /// says are not enrolled.
    pub(crate) fn removed(&self, enrolled: impl Fn(&str) -> bool) -> Result<Vec<String>> {
        let mut ids = self.store.nodes()?;
        ids.extend(self.lock().nodes.keys().cloned());
        let purged = lock(&self.purged);
        ids.retain(|id| !enrolled(id) && !purged.contains(id));
        ids.sort();
        ids.dedup();
        Ok(ids)
    }

    /// Delete node `node_id`'s usage history, the minutes not yet written too. Returns whether
    /// any was deleted.
    pub(crate) fn purge(&self, node_id: &str) -> Result<bool> {
        let mut purged = lock(&self.purged);
        let on_file = self.store.purge(node_id)?;
        purged.insert(node_id.to_string());
        let mut open = self.lock();
        let open_too = open.nodes.remove(node_id).is_some();
        for enrolled in open.standings.values_mut() {
            enrolled.remove(node_id);
        }
        Ok(on_file || open_too)
    }

    /// Write `batch` as the thread writing the file does.
    #[cfg(test)]
    pub(crate) fn write(&self, batch: Batch) -> Result<()> {
        write(&self.store, &self.purged, batch)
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

/// Write `batch` to `store` but for the rows of nodes `purged`.
fn write(store: &Store, purged: &Mutex<HashSet<String>>, mut batch: Batch) -> Result<()> {
    let purged = lock(purged);
    batch.rows.retain(|(id, _)| !purged.contains(id));
    store.write(&batch)
}

/// A panic while it was held leaves the set as it was or with one more ID, so poisoning is
/// ignored.
fn lock(purged: &Mutex<HashSet<String>>) -> std::sync::MutexGuard<'_, HashSet<String>> {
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
