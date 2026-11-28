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

pub(crate) mod bucket;
pub(crate) mod store;

use std::collections::{BTreeMap, HashMap};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Result;

pub(crate) use bucket::Bucket;
pub(crate) use store::{Batch, Store};

use crate::server::{Hub, MISSED_HEARTBEATS};
use crate::usage::Sample;

const MINUTE_MS: u64 = 60_000;

/// A node's buckets over a range, with their start and length in minutes ([`Store::range`]).
pub(crate) type Ranged = Arc<Vec<(u32, u32, Bucket)>>;

/// Node ID, tier length, and the range's start and end in minutes.
type RangeKey = (String, u32, u32, u32);

/// How many ranges read are kept at most.
const RANGES: usize = 64;

/// How many closed minutes may wait for the history file.
const QUEUE: usize = 8;

pub(crate) struct History {
    store: Arc<Store>,
    /// What [`History::range`] last read, by its arguments, and the file's writes then.
    ranges: Mutex<HashMap<RangeKey, (u64, Ranged)>>,
    open: Mutex<Open>,
    queue: SyncSender<Batch>,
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
        let store = history.store.clone();
        std::thread::Builder::new()
            .name("vk-hub-history".into())
            .spawn(move || {
                for batch in batches {
                    if let Err(e) = store.write(&batch) {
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
            open: Mutex::new(Open {
                nodes: HashMap::new(),
                first,
                dropping: false,
                gone: false,
            }),
            queue: tx,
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

    /// Close the minutes no sample can reach at `now_ms` any more, given samples arrive within
    /// `grace` of their end, and queue those with buckets for the file, and the latest.
    pub(crate) fn close(&self, now_ms: u64, grace: Duration) {
        let grace = u64::try_from(grace.as_millis()).unwrap_or(u64::MAX);
        let mut open = self.lock();
        let end = minute_of(now_ms.saturating_sub(grace));
        if end <= open.first {
            return;
        }
        let mut batches: BTreeMap<u32, Batch> = BTreeMap::new();
        for (id, node) in &mut open.nodes {
            let later = node.buckets.split_off(&end);
            for (minute, mut bucket) in std::mem::replace(&mut node.buckets, later) {
                bucket.close_minute();
                let batch = batches.entry(minute).or_insert_with(|| Batch {
                    minute,
                    rows: Vec::new(),
                });
                batch.rows.push((id.clone(), bucket));
            }
        }
        // A node silent this long has no interval left to follow on from.
        open.nodes.retain(|_, n| {
            !n.buckets.is_empty() || n.end.is_some_and(|e| e.saturating_add(grace) >= now_ms)
        });
        batches.entry(end - 1).or_insert_with(|| Batch {
            minute: end - 1,
            rows: Vec::new(),
        });
        open.first = end;
        let mut warnings = Vec::new();
        for (_, batch) in batches {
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

/// Close each minute as it can be, for as long as the hub has a history.
pub(crate) async fn drive(hub: Arc<Hub>) {
    let Some(history) = hub.history.clone() else {
        return;
    };
    let grace = hub.heartbeat * (MISSED_HEARTBEATS + 1);
    let grace_ms = u64::try_from(grace.as_millis()).unwrap_or(u64::MAX);
    loop {
        let now = now_ms();
        let next = (now.saturating_sub(grace_ms) / MINUTE_MS + 1) * MINUTE_MS + grace_ms;
        tokio::time::sleep(Duration::from_millis(next - now)).await;
        history.close(now_ms(), grace);
    }
}

#[cfg(test)]
mod tests;
