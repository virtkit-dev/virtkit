//! The usage history file: a [`redb`] database beside the hub's, of [`Bucket`] rows keyed by
//! period and host, so each period's rows of every host are written together at the end of
//! its tier's table, and of each period's [`Waits`] row in a table of their own.
//!
//! Three tiers: [`MINUTES`] for two days, [`QUARTERS`] of an hour for 30 days and
//! [`SIX_HOURS`] for two years. A coarser bucket is the sum of the finer rows of its period,
//! written once the period has ended, keyed so that writing it again writes the same row. The
//! file records the next period to fill in each coarser tier, and fills every period with
//! finer rows before those rows expire, after a stop of any length too. A row is kept while
//! its period ends within its tier's retention.
//!
//! Each closed minute is one durable commit, with quick repair so that opening the file after
//! a crash does not walk it whole. A minute once written, or filled into a coarser tier, is
//! final: the file records the next minute it takes. Hosts are numbered in the file, so a row's
//! key is two integers; a host's number goes once its last row has expired, and is never given
//! again. Nodes are numbered in a table of their own, other hosts by [`Kind`] in another: the
//! fleet's sums ([`Store::scan`]) read the nodes' rows alone.
//!
//! Relay load has separate tables and roll-up progress at each tier, with the same retention
//! as host rows. Older hubs compact host rows and leave relay rows for a later hub.
//!
//! The CI jobs that ended are summed by day and node in a table of their own ([`sizing`]),
//! each into the rows of the day it was last seen running as the minute its end was seen
//! in is written, kept for [`sizing::KEEP_DAYS`].

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use anyhow::{Context, Result};
use redb::{
    Database, Durability, ReadableDatabase, ReadableTable, Table, TableDefinition, TableHandle,
    WriteTransaction,
};

use super::bucket::{Bucket, MAX_STANDINGS};
use super::minute_of;
use super::sizing::{self, Class, Finished, Sizes};
use super::waits::Waits;
#[cfg(doc)]
use crate::usage::Kind;
use crate::usage::Source;

/// Key: node ID. Value: its number in the file, and the last minute since the epoch written
/// for it.
const NODES: TableDefinition<&str, (u32, u32)> = TableDefinition::new("nodes");
/// Maps a non-node host's ([`Kind::name`], ID) to its number and last written minute.
const COMPONENTS: TableDefinition<(&str, &str), (u32, u32)> = TableDefinition::new("components");
/// Key: a tier's table name. Value: the next minute since the epoch it takes; a coarser tier's
/// periods before it are filled. Key [`NEXT_NODE`]: the next host's number, a node's or not.
const PROGRESS: TableDefinition<&str, u32> = TableDefinition::new("progress");
const NEXT_NODE: &str = "next node";
/// Key: day since the epoch, node number, and [`sizing::key`]. Value: a [`Sizes`] row.
const JOB_SIZES: TableDefinition<(u32, u32, &[u8]), &[u8]> = TableDefinition::new("job_sizes");

/// Periods of one length, kept for so long.
pub(crate) struct Tier {
    /// Its periods' length, in minutes; each starts at a multiple of it since the epoch.
    pub(crate) minutes: u32,
    /// How long its rows are kept, in minutes.
    pub(crate) keep: u32,
    /// Key: (period start in minutes since the epoch, host number). Value: a [`Bucket`] row.
    table: TableDefinition<'static, (u32, u32), &'static [u8]>,
    /// Key: period start in minutes since the epoch. Value: a [`Waits`] row.
    waits: TableDefinition<'static, u32, &'static [u8]>,
    /// Key as `table`'s. Value: a [`Bucket`] row of a relay's load alone.
    relays: TableDefinition<'static, (u32, u32), &'static [u8]>,
}

/// Minutes in a day.
pub(crate) const DAY: u32 = 24 * 60;

pub(crate) const MINUTES: Tier = Tier {
    minutes: 1,
    keep: 2 * DAY,
    table: TableDefinition::new("minutes"),
    waits: TableDefinition::new("waits_minutes"),
    relays: TableDefinition::new("relays_minutes"),
};

pub(crate) const QUARTERS: Tier = Tier {
    minutes: 15,
    keep: 30 * DAY,
    table: TableDefinition::new("quarters"),
    waits: TableDefinition::new("waits_quarters"),
    relays: TableDefinition::new("relays_quarters"),
};

pub(crate) const SIX_HOURS: Tier = Tier {
    minutes: 6 * 60,
    keep: 730 * DAY,
    table: TableDefinition::new("six_hours"),
    waits: TableDefinition::new("waits_six_hours"),
    relays: TableDefinition::new("relays_six_hours"),
};

/// Finest first.
pub(crate) const TIERS: [&Tier; 3] = [&MINUTES, &QUARTERS, &SIX_HOURS];

/// Each tier rolls up host rows with their waits, and relay load separately.
#[derive(Clone, Copy)]
enum Family {
    Hosts,
    Relays,
}

impl Family {
    const ALL: [Family; 2] = [Family::Hosts, Family::Relays];

    fn table(self, tier: &Tier) -> TableDefinition<'static, (u32, u32), &'static [u8]> {
        match self {
            Family::Hosts => tier.table,
            Family::Relays => tier.relays,
        }
    }

    fn waits(self, tier: &Tier) -> Option<TableDefinition<'static, u32, &'static [u8]>> {
        match self {
            Family::Hosts => Some(tier.waits),
            Family::Relays => None,
        }
    }
}

/// `bucket` without its relay load, and that load as a bucket of its own.
fn apart(bucket: &Bucket) -> (Bucket, Option<Bucket>) {
    let relay = (bucket.relay).map(|r| Bucket {
        relay: Some(r),
        ..Bucket::default()
    });
    let host = Bucket {
        relay: None,
        ..bucket.clone()
    };
    (host, relay)
}

/// The history file's cache: reads of a node's range are point lookups, and writes append.
const CACHE_BYTES: usize = 64 << 20;

/// A row [`Store::scan`] reads: a node's bucket, by node ID, or a period's waits.
pub(crate) enum Row<'a> {
    Node(&'a str, &'a Bucket),
    Waits(&'a Waits),
}

/// Every host's buckets of one closed minute, its waits, and the CI jobs that ended in it.
#[derive(Debug, Default)]
pub(crate) struct Batch {
    /// Minutes since the epoch.
    pub(crate) minute: u32,
    pub(crate) rows: Vec<(Source, Bucket)>,
    pub(crate) waits: Waits,
    /// By node ID.
    pub(crate) jobs: Vec<(String, Finished)>,
}

pub(crate) struct Store {
    db: Database,
    /// Bumped by each write, so a reader can tell what it read is still current.
    writes: std::sync::atomic::AtomicU64,
}

impl Store {
    /// Open the history file at `path`, creating it if absent.
    pub(crate) fn open(path: &Path) -> Result<Store> {
        let file = crate::store::open_file(path, "usage history")?;
        let db = redb::backends::FileBackend::new(file)
            .and_then(|backend| {
                Database::builder()
                    .set_cache_size(CACHE_BYTES)
                    .create_with_backend(backend)
            })
            .with_context(|| {
                format!(
                    "opening the usage history at {}: only one vk-hub may hold it",
                    path.display()
                )
            })?;
        Store::init(db)
    }

    #[cfg(test)]
    pub(crate) fn memory() -> Store {
        let db = Database::builder()
            .create_with_backend(redb::backends::InMemoryBackend::new())
            .unwrap();
        Store::init(db).unwrap()
    }

    fn init(db: Database) -> Result<Store> {
        let txn = db
            .begin_write()
            .context("starting the history's first write")?;
        txn.open_table(NODES)
            .context("opening the history's nodes")?;
        txn.open_table(COMPONENTS)
            .context("opening the history's components")?;
        txn.open_table(PROGRESS)
            .context("opening the history's progress")?;
        txn.open_table(JOB_SIZES)
            .context("opening the history's job sizes")?;
        for tier in TIERS {
            txn.open_table(tier.table)
                .with_context(|| format!("opening the history table {}", tier.table))?;
            txn.open_table(tier.waits)
                .with_context(|| format!("opening the history table {}", tier.waits))?;
            txn.open_table(tier.relays)
                .with_context(|| format!("opening the history table {}", tier.relays))?;
        }
        txn.commit().context("creating the history's tables")?;
        Ok(Store {
            db,
            writes: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// Write `batch`, then fill the coarser tiers and drop the rows it makes too old. A batch
    /// of a minute already written or filled into a coarser tier is left out.
    ///
    /// The batch is committed first, without waiting for the disk, so a coarser period that
    /// cannot be filled loses no minute; the filling's commit is durable, and with it the
    /// batch.
    pub(crate) fn write(&self, batch: &Batch) -> Result<()> {
        let mut txn = self.db.begin_write().context("starting a history write")?;
        txn.set_durability(Durability::None)?;
        {
            let mut progress = txn.open_table(PROGRESS)?;
            if next_minute(&progress)?.is_some_and(|m| m > batch.minute) {
                return Ok(());
            }
            progress.insert(MINUTES.table.name(), batch.minute + 1)?;
            let mut nodes = txn.open_table(NODES)?;
            let mut components = txn.open_table(COMPONENTS)?;
            let mut minutes = txn.open_table(MINUTES.table)?;
            let mut relays = txn.open_table(MINUTES.relays)?;
            for (source, bucket) in &batch.rows {
                let mut numbers = Numbers {
                    nodes: &mut nodes,
                    components: &mut components,
                    progress: &mut progress,
                };
                let host = numbers.written(source, batch.minute)?;
                let (rest, relay) = apart(bucket);
                if relay.is_none() || rest != Bucket::default() {
                    minutes.insert((batch.minute, host), rest.encode().as_slice())?;
                }
                if let Some(relay) = relay {
                    relays.insert((batch.minute, host), relay.encode().as_slice())?;
                }
            }
            if !batch.waits.is_empty() {
                (txn.open_table(MINUTES.waits)?)
                    .insert(batch.minute, batch.waits.encode().as_slice())?;
            }
            if !batch.jobs.is_empty() {
                let mut sizes = txn.open_table(JOB_SIZES)?;
                let mut counted = HashMap::new();
                for (id, job) in &batch.jobs {
                    let mut numbers = Numbers {
                        nodes: &mut nodes,
                        components: &mut components,
                        progress: &mut progress,
                    };
                    let node = numbers.written(&Source::node(id), batch.minute)?;
                    let day = minute_of(job.end_ms) / DAY;
                    let rows = match counted.entry((day, node)) {
                        std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                        std::collections::hash_map::Entry::Vacant(e) => {
                            e.insert(day_rows(&sizes, day, node)?)
                        }
                    };
                    add_job(&mut sizes, day, node, rows, job)?;
                }
            }
        }
        txn.commit().context("committing a history write")?;
        self.writes
            .fetch_add(1, std::sync::atomic::Ordering::Release);
        let settled = self.catch_up(batch.minute + 1);
        if settled.is_err() {
            let mut txn = self.db.begin_write().context("starting a history write")?;
            txn.set_quick_repair(true);
            txn.commit().context("committing a history write")?;
        }
        settled
    }

    /// The first minute since the epoch the file takes: after every minute written or filled
    /// into a coarser tier.
    pub(crate) fn next_minute(&self) -> Result<Option<u32>> {
        let txn = self.db.begin_read().context("starting a history read")?;
        next_minute(&txn.open_table(PROGRESS)?)
    }

    #[cfg(test)]
    pub(crate) fn with_backend(backend: impl redb::StorageBackend) -> Store {
        let db = Database::builder()
            .set_cache_size(CACHE_BYTES)
            .create_with_backend(backend)
            .unwrap();
        Store::init(db).unwrap()
    }

    /// Put `rows` as `tier`'s at `start`, and mark the tier taken up to their period's end.
    #[cfg(test)]
    pub(crate) fn prefill(&self, tier: &Tier, start: u32, rows: &[(Source, Bucket)]) {
        let mut txn = self.db.begin_write().unwrap();
        txn.set_durability(Durability::None).unwrap();
        {
            let mut progress = txn.open_table(PROGRESS).unwrap();
            let mut nodes = txn.open_table(NODES).unwrap();
            let mut components = txn.open_table(COMPONENTS).unwrap();
            let mut table = txn.open_table(tier.table).unwrap();
            let mut relays = txn.open_table(tier.relays).unwrap();
            for (source, bucket) in rows {
                let mut numbers = Numbers {
                    nodes: &mut nodes,
                    components: &mut components,
                    progress: &mut progress,
                };
                let host = numbers.written(source, start).unwrap();
                let (rest, relay) = apart(bucket);
                table
                    .insert((start, host), rest.encode().as_slice())
                    .unwrap();
                if let Some(relay) = relay {
                    relays
                        .insert((start, host), relay.encode().as_slice())
                        .unwrap();
                }
            }
            for family in Family::ALL {
                (progress.insert(family.table(tier).name(), start + tier.minutes)).unwrap();
            }
        }
        txn.commit().unwrap();
    }

    /// The IDs of the nodes with a number in the file.
    pub(crate) fn nodes(&self) -> Result<Vec<String>> {
        let txn = self.db.begin_read().context("starting a history read")?;
        let mut ids = Vec::new();
        for node in txn.open_table(NODES)?.iter()? {
            ids.push(node?.0.value().to_string());
        }
        Ok(ids)
    }

    /// Drop every row of `source`, and its number; returns whether it had one.
    pub(crate) fn purge(&self, source: &Source) -> Result<bool> {
        let txn = self.db.begin_write().context("starting a history write")?;
        let removed = match source.kind.name() {
            None => (txn.open_table(NODES)?.remove(source.id.as_str())?).map(|n| n.value()),
            Some(kind) => (txn
                .open_table(COMPONENTS)?
                .remove((kind, source.id.as_str()))?)
            .map(|n| n.value()),
        };
        let Some((host, _)) = removed else {
            return Ok(false);
        };
        for tier in TIERS {
            txn.open_table(tier.table)?.retain(|(_, n), _| n != host)?;
            txn.open_table(tier.relays)?.retain(|(_, n), _| n != host)?;
        }
        txn.open_table(JOB_SIZES)?
            .retain(|(_, n, _), _| n != host)?;
        txn.commit().context("purging a host's history")?;
        self.writes
            .fetch_add(1, std::sync::atomic::Ordering::Release);
        Ok(true)
    }

    /// Put `row` as node `node_id`'s at `minute`, whatever it holds.
    #[cfg(test)]
    pub(crate) fn write_row(&self, minute: u32, node_id: &str, row: &[u8]) {
        let txn = self.db.begin_write().unwrap();
        let node = txn
            .open_table(NODES)
            .unwrap()
            .get(node_id)
            .unwrap()
            .unwrap()
            .value()
            .0;
        txn.open_table(MINUTES.table)
            .unwrap()
            .insert((minute, node), row)
            .unwrap();
        txn.commit().unwrap();
    }

    /// Forget the next period of each coarser tier, as a file written before they were.
    #[cfg(test)]
    pub(crate) fn forget_filled(&self) {
        let txn = self.db.begin_write().unwrap();
        let mut progress = txn.open_table(PROGRESS).unwrap();
        for tier in &TIERS[1..] {
            progress.remove(tier.table.name()).unwrap();
        }
        drop(progress);
        txn.commit().unwrap();
    }

    /// Fill the coarser tiers with what was written before minute `now`, and drop the rows
    /// too old by then: what a stop left undone.
    pub(crate) fn catch_up(&self, now: u32) -> Result<()> {
        self.settle(now, &Family::ALL)
    }

    /// [`Store::catch_up`] as a hub that keeps no relay load does it.
    #[cfg(test)]
    pub(crate) fn catch_up_without_relays(&self, now: u32) {
        self.settle(now, &[Family::Hosts]).unwrap();
    }

    fn settle(&self, now: u32, families: &[Family]) -> Result<()> {
        let mut txn = self.db.begin_write().context("starting a history write")?;
        txn.set_quick_repair(true);
        settle(&txn, now, families)?;
        txn.commit().context("committing a history write")?;
        self.writes
            .fetch_add(1, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    /// How many writes have been committed.
    pub(crate) fn writes(&self) -> u64 {
        self.writes.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Hand `each` every row of the CI jobs that ended from day `from` and before `to` on a
    /// node with a number in the file, with the pools and class it is of; an unreadable row
    /// is skipped.
    pub(crate) fn sizes(
        &self,
        from: u32,
        to: u32,
        mut each: impl FnMut(Vec<String>, Class, Sizes),
    ) -> Result<()> {
        let txn = self.db.begin_read().context("starting a history read")?;
        let mut numbers = std::collections::HashSet::new();
        for node in txn.open_table(NODES)?.iter()? {
            numbers.insert(node?.1.value().0);
        }
        let table = txn.open_table(JOB_SIZES)?;
        for row in table.range((from, 0, &[][..])..(to, 0, &[][..]))? {
            let (key, row) = row?;
            let (_, node, key) = key.value();
            if numbers.contains(&node)
                && let Some((pools, class)) = sizing::decode_key(key)
                && let Some(sizes) = Sizes::decode(row.value())
            {
                each(pools, class, sizes);
            }
        }
        Ok(())
    }

    /// `source`'s buckets overlapping minutes `from` to `to`, oldest first, with their start
    /// and length in minutes: `tier`'s up to its next period to fill, then each finer tier's
    /// for the rest.
    pub(crate) fn range(
        &self,
        source: &Source,
        tier: &Tier,
        from: u32,
        to: u32,
    ) -> Result<Vec<(u32, u32, Bucket)>> {
        let txn = self.db.begin_read().context("starting a history read")?;
        let numbered = match source.kind.name() {
            None => txn
                .open_table(NODES)?
                .get(source.id.as_str())?
                .map(|n| n.value()),
            Some(kind) => (txn
                .open_table(COMPONENTS)?
                .get((kind, source.id.as_str()))?)
            .map(|n| n.value()),
        };
        let Some((node, _)) = numbered else {
            return Ok(Vec::new());
        };
        let progress = txn.open_table(PROGRESS)?;
        let mut out = Vec::new();
        for family in Family::ALL {
            for (t, mut at, end) in spans(&progress, family, tier, from, to)? {
                let table = txn.open_table(family.table(t))?;
                while at < end {
                    if let Some(row) = table.get((at, node))?
                        && let Some(parts) = Bucket::decode_parts(row.value())
                    {
                        out.push((at, t.minutes, whole(&parts)));
                    }
                    at += t.minutes;
                }
            }
        }
        // A relay's load joins its host's row of the same period.
        out.sort_by_key(|(at, minutes, _)| (*at, *minutes));
        out.dedup_by(|(at, minutes, later), (was_at, was_minutes, kept)| {
            let same = (at, minutes) == (was_at, was_minutes);
            if same {
                kept.absorb(later);
            }
            same
        });
        Ok(out)
    }

    /// Visit the nodes' [`Store::range`] buckets by period then node, with their start and length
    /// in minutes and the node ID. Include each bucket or, for a longer period kept
    /// in parts, each part; and the waits of those periods. All as of one read.
    pub(crate) fn scan(
        &self,
        tier: &Tier,
        from: u32,
        to: u32,
        mut each: impl FnMut(u32, u32, Row<'_>),
    ) -> Result<()> {
        let txn = self.db.begin_read().context("starting a history read")?;
        let mut ids = HashMap::new();
        for node in txn.open_table(NODES)?.iter()? {
            let (id, number) = node?;
            ids.insert(number.value().0, id.value().to_string());
        }
        for (t, at, end) in spans(&txn.open_table(PROGRESS)?, Family::Hosts, tier, from, to)? {
            if at >= end {
                continue;
            }
            for row in txn.open_table(t.table)?.range((at, 0)..(end, 0))? {
                let (key, row) = row?;
                let (start, node) = key.value();
                if let Some(id) = ids.get(&node)
                    && let Some(parts) = Bucket::decode_parts(row.value())
                {
                    for part in &parts {
                        each(start, t.minutes, Row::Node(id, part));
                    }
                }
            }
            for row in txn.open_table(t.waits)?.range(at..end)? {
                let (start, row) = row?;
                if let Some(waits) = Waits::decode(row.value()) {
                    each(start.value(), t.minutes, Row::Waits(&waits));
                }
            }
        }
        Ok(())
    }

    /// The waits [`Store::scan`] reads, with their start and length in minutes.
    #[cfg(test)]
    pub(crate) fn scan_waits(
        &self,
        tier: &Tier,
        from: u32,
        to: u32,
        mut each: impl FnMut(u32, u32, &Waits),
    ) -> Result<()> {
        self.scan(tier, from, to, |start, len, row| {
            if let Row::Waits(w) = row {
                each(start, len, w);
            }
        })
    }

    /// The parts of node `node_id`'s row of `tier` at `start`.
    #[cfg(test)]
    pub(crate) fn parts(&self, node_id: &str, tier: &Tier, start: u32) -> Vec<Bucket> {
        let txn = self.db.begin_read().unwrap();
        let node = txn
            .open_table(NODES)
            .unwrap()
            .get(node_id)
            .unwrap()
            .unwrap()
            .value()
            .0;
        let table = txn.open_table(tier.table).unwrap();
        let row = table.get((start, node)).unwrap().unwrap();
        Bucket::decode_parts(row.value()).unwrap()
    }

    /// Node `node_id`'s buckets of `tier` that start from minute `from` and before `to`, with
    /// their start, oldest first.
    #[cfg(test)]
    pub(crate) fn read(
        &self,
        node_id: &str,
        tier: &Tier,
        from: u32,
        to: u32,
    ) -> Result<Vec<(u32, Bucket)>> {
        let txn = self.db.begin_read().context("starting a history read")?;
        let Some((node, _)) = txn.open_table(NODES)?.get(node_id)?.map(|n| n.value()) else {
            return Ok(Vec::new());
        };
        let table = txn.open_table(tier.table)?;
        let mut out = Vec::new();
        let mut start = from.next_multiple_of(tier.minutes);
        while start < to {
            if let Some(row) = table.get((start, node))?
                && let Some(parts) = Bucket::decode_parts(row.value())
            {
                out.push((start, whole(&parts)));
            }
            start += tier.minutes;
        }
        Ok(out)
    }
}

/// Where to read buckets overlapping minutes `from` to `to`: each tier from `tier` to the
/// finest, with the first and the end of its periods to read, `tier`'s up to its next period
/// to fill, then each finer tier's for the rest.
fn spans(
    progress: &impl ReadableTable<&'static str, u32>,
    family: Family,
    tier: &Tier,
    from: u32,
    to: u32,
) -> Result<Vec<(&'static Tier, u32, u32)>> {
    let mut out = Vec::new();
    let mut start = from;
    for &t in TIERS.iter().rev().skip_while(|t| t.minutes > tier.minutes) {
        let end = if t.minutes == MINUTES.minutes {
            to
        } else {
            let next = progress.get(family.table(t).name())?.map(|n| n.value());
            next.unwrap_or(start).min(to)
        };
        // From the period that holds `start`, the first one overlapping.
        out.push((t, start - start % t.minutes, end));
        start = start.max(end);
    }
    Ok(out)
}

/// One bucket of `parts`.
fn whole(parts: &[Bucket]) -> Bucket {
    let mut sum = Bucket::default();
    for p in parts {
        sum.absorb(p);
    }
    sum
}

/// Add `part` into the part of `parts` of its set of pools: a bucket without a standing into
/// the one without, and past [`MAX_STANDINGS`] sets, into the one of no pool's.
fn add_part(parts: &mut Vec<Bucket>, part: &Bucket) {
    let pools = |b: &Bucket| b.standing.as_ref().map(|s| s.pools.clone());
    let key = pools(part);
    let sets = parts
        .iter()
        .filter(|p| matches!(pools(p), Some(Some(_))))
        .count();
    let key = match key {
        Some(Some(_)) if sets >= MAX_STANDINGS && !parts.iter().any(|p| pools(p) == key) => {
            Some(None)
        }
        key => key,
    };
    let i = match parts.iter().position(|p| pools(p) == key) {
        Some(i) => i,
        None => {
            parts.push(Bucket::default());
            parts.len() - 1
        }
    };
    parts[i].absorb(part);
    // Each part has the latest CPU count and memory total, so the parts read whole in any
    // order end with them.
    for p in parts.iter_mut() {
        p.cpus = part.cpus.or(p.cpus);
        p.mem_total_mib = part.mem_total_mib.or(p.mem_total_mib);
    }
    // Time of sets no longer kept apart counts in no pool's.
    if let (Some(None), Some(s)) = (key, parts[i].standing.as_mut()) {
        s.pools = None;
    }
}

/// The first minute since the epoch `progress` lets the file take.
fn next_minute(progress: &impl ReadableTable<&'static str, u32>) -> Result<Option<u32>> {
    let mut next = None;
    for tier in TIERS {
        for family in Family::ALL {
            if let Some(m) = progress.get(family.table(tier).name())? {
                next = next.max(Some(m.value()));
            }
        }
    }
    Ok(next)
}

/// The tables that number the hosts, open for a write.
struct Numbers<'a, 't> {
    nodes: &'a mut Table<'t, &'static str, (u32, u32)>,
    components: &'a mut Table<'t, (&'static str, &'static str), (u32, u32)>,
    progress: &'a mut Table<'t, &'static str, u32>,
}

impl Numbers<'_, '_> {
    /// Record the last written `minute` and return the source's number, allocating one if needed.
    fn written(&mut self, source: &Source, minute: u32) -> Result<u32> {
        let id = source.id.as_str();
        let had = match source.kind.name() {
            None => self.nodes.get(id)?.map(|n| n.value().0),
            Some(kind) => self.components.get((kind, id))?.map(|n| n.value().0),
        };
        let number = match had {
            Some(n) => n,
            None => {
                let next = self.progress.get(NEXT_NODE)?.map_or(0, |n| n.value());
                self.progress.insert(NEXT_NODE, next + 1)?;
                next
            }
        };
        match source.kind.name() {
            None => self.nodes.insert(id, (number, minute))?,
            Some(kind) => self.components.insert((kind, id), (number, minute))?,
        };
        Ok(number)
    }
}

/// With every minute before `end` closed, fill each coarser tier of `families` with the
/// periods ended by then. Drop expired rows and host numbers for both nodes and other hosts.
/// Keep finer rows until their coarser period is filled.
fn settle(txn: &WriteTransaction, end: u32, families: &[Family]) -> Result<()> {
    let mut progress = txn.open_table(PROGRESS)?;
    // A row goes once its period's end is older than the tier keeps.
    let cutoff = |tier: &Tier| end.saturating_sub(tier.keep + tier.minutes - 1);
    for &family in families {
        let mut complete = end;
        let mut cutoffs = Vec::new();
        for pair in TIERS.windows(2) {
            let [finer, coarser] = pair else {
                continue;
            };
            let expiring = cutoff(finer);
            complete = fill(
                txn,
                &mut progress,
                family,
                finer,
                coarser,
                complete,
                expiring,
            )?;
            cutoffs.push(cutoff(finer).min(complete));
        }
        cutoffs.push(cutoff(TIERS[TIERS.len() - 1]));
        for (tier, cutoff) in TIERS.iter().zip(cutoffs) {
            txn.open_table(family.table(tier))?
                .retain_in(..(cutoff, 0), |_, _| false)?;
            if let Some(waits) = family.waits(tier) {
                txn.open_table(waits)?.retain_in(..cutoff, |_, _| false)?;
            }
        }
    }
    let last = TIERS[TIERS.len() - 1];
    let cutoff = end.saturating_sub(last.keep + last.minutes);
    txn.open_table(NODES)?
        .retain(|_, (_, written)| written >= cutoff)?;
    txn.open_table(COMPONENTS)?
        .retain(|_, (_, written)| written >= cutoff)?;
    // The days before the last kept, today's being the one of the minute before `end`.
    let first = (end.saturating_sub(1) / DAY).saturating_sub(sizing::KEEP_DAYS - 1);
    txn.open_table(JOB_SIZES)?
        .retain_in(..(first, 0, &[][..]), |_, _| false)?;
    Ok(())
}

/// How many rows node `node` has on `day` in `table`.
fn day_rows(table: &Table<(u32, u32, &[u8]), &[u8]>, day: u32, node: u32) -> Result<usize> {
    let rows = table.range((day, node, &[][..])..(day, node + 1, &[][..]))?;
    Ok(rows.count())
}

/// Add `job` into node `node`'s row of its class and pools on `day` in `table`, of which it
/// has `rows`. A class with no row once the node has [`sizing::MAX_CLASSES`] goes into its
/// row of the rest, of no pool. A row that does not decode is replaced.
fn add_job(
    table: &mut Table<(u32, u32, &[u8]), &[u8]>,
    day: u32,
    node: u32,
    rows: &mut usize,
    job: &Finished,
) -> Result<()> {
    let mut key = sizing::key(&job.pools, &job.class);
    let mut row = (table.get((day, node, key.as_slice()))?).map(|r| r.value().to_vec());
    if row.is_none() && *rows >= sizing::MAX_CLASSES {
        key = sizing::key(&[], &Class::default());
        row = (table.get((day, node, key.as_slice()))?).map(|r| r.value().to_vec());
    }
    if row.is_none() {
        *rows += 1;
    }
    let mut sizes = row.as_deref().and_then(Sizes::decode).unwrap_or_default();
    sizes.add(job);
    table.insert((day, node, key.as_slice()), sizes.encode().as_slice())?;
    Ok(())
}

/// Resume at `progress` and roll up `family` through minute `complete`. Include waits for
/// the host family. Return the start of the next period to fill.
///
/// A period with an unreadable row is held back, and the rows after it with it, until its
/// rows are due to go before minute `expiring`: then it is filled without that row.
fn fill(
    txn: &WriteTransaction,
    progress: &mut Table<&str, u32>,
    family: Family,
    finer: &Tier,
    coarser: &Tier,
    complete: u32,
    expiring: u32,
) -> Result<u32> {
    let coarse = family.table(coarser);
    let name = coarse.name();
    let width = coarser.minutes;
    let next = progress.get(name)?.map_or(0, |f| f.value());
    let mut start = next - next % width;
    let from = txn.open_table(family.table(finer))?;
    let mut to = txn.open_table(coarse)?;
    let waits_of = |t: &Tier| family.waits(t).map(|w| txn.open_table(w)).transpose();
    let (from_waits, mut to_waits) = (waits_of(finer)?, waits_of(coarser)?);
    'periods: loop {
        // The period of the first finer row from `start` on: those between have none.
        let node = from.range((start, 0)..)?.next().transpose()?;
        let waits = match &from_waits {
            Some(w) => w
                .range(start..)?
                .next()
                .transpose()?
                .map(|(k, _)| k.value()),
            None => None,
        };
        let first = node.map(|(k, _)| k.value().0);
        let Some(first) = first.into_iter().chain(waits).min() else {
            start = start.max(complete - complete % width);
            break;
        };
        start = start.max(first - first % width);
        if start + width > complete {
            break;
        }
        // By node, a part for each set of pools.
        let mut sums: BTreeMap<u32, Vec<Bucket>> = BTreeMap::new();
        for row in from.range((start, 0)..(start + width, 0))? {
            let (key, row) = row?;
            let (minute, node) = key.value();
            let Some(parts) = Bucket::decode_parts(row.value()) else {
                eprintln!(
                    "vk-hub: warning: the usage history's {} row of host number {node} at \
                     minute {minute} is unreadable",
                    family.table(finer)
                );
                if start + width <= expiring {
                    continue;
                }
                break 'periods;
            };
            let sum = sums.entry(node).or_default();
            for part in &parts {
                add_part(sum, part);
            }
        }
        let mut waits = Waits::default();
        let finer_waits = match &from_waits {
            Some(w) => Some(w.range(start..start + width)?),
            None => None,
        };
        for row in finer_waits.into_iter().flatten() {
            let (minute, row) = row?;
            let Some(w) = Waits::decode(row.value()) else {
                eprintln!(
                    "vk-hub: warning: the usage history's {} row at minute {} is unreadable",
                    finer.waits,
                    minute.value()
                );
                if start + width <= expiring {
                    continue;
                }
                break 'periods;
            };
            waits.absorb(&w);
        }
        for (node, parts) in sums {
            to.insert((start, node), Bucket::encode_parts(&parts).as_slice())?;
        }
        if let Some(to_waits) = to_waits.as_mut()
            && !waits.is_empty()
        {
            to_waits.insert(start, waits.encode().as_slice())?;
        }
        start += width;
    }
    let start = start.max(next);
    progress.insert(name, start)?;
    Ok(start)
}
