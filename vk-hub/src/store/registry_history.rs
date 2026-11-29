//! Store counts and non-dry GC runs are durable on receipt. Each registry's counts are
//! keyed by when they were taken, to the millisecond, and its runs by start time and command.
//! Replays in any order, including after a restart, leave one record per key.
//!
//! The registry counts periodically and after GC. At startup and hourly, the hub keeps
//! the last count per 15 minutes after two days and per six hours after 30 days. Counts
//! and GC runs expire at 730 days. Age starts at the earlier of the registry timestamp
//! and first hub receipt. GC runs with the same start second share that receipt time.
//! Removing a registry deletes both histories.
//!
//! On upgrade, the hub imports the count and GC report from each registry row once.
//! Reopening the database cannot restore expired records from those rows.

use std::collections::HashMap;

use anyhow::{Context, Result};
use redb::{ReadableDatabase, ReadableTable, TableDefinition, TableHandle, WriteTransaction};
use serde::{Deserialize, Serialize};
use vk_hub_proto::registry::{GcRun, Usage};

use super::registries::{REGISTRIES, RegistryRow};
use super::{Db, decode, encode};

/// Key: (registry ID, when the count was taken on its clock, in milliseconds since the
/// epoch). Value: JSON [`StoreCount`].
pub(super) const REGISTRY_COUNTS: TableDefinition<(&str, u64), &[u8]> =
    TableDefinition::new("registry_counts");

/// Key: (registry ID, when the run started on its clock, in seconds since the epoch). Value:
/// JSON [`GcStarted`].
pub(super) const REGISTRY_GC_RUNS: TableDefinition<(&str, u64), &[u8]> =
    TableDefinition::new("registry_gc_runs");

/// Reports further ahead of the hub clock are retained but rank below those within this
/// tolerance.
pub const CLOCK_SKEW_SECS: u64 = 300;

const DAY_SECS: u64 = 86_400;
/// Counts older than this are thinned to one per [`QUARTER_SECS`].
const THIN_AFTER_SECS: u64 = 2 * DAY_SECS;
const QUARTER_SECS: u64 = 15 * 60;
/// Counts older than this are thinned to one per [`SIX_HOURS_SECS`].
const THIN_MORE_AFTER_SECS: u64 = 30 * DAY_SECS;
const SIX_HOURS_SECS: u64 = 6 * 3600;
/// Counts and gc runs older than this go.
const KEEP_SECS: u64 = 730 * DAY_SECS;

/// The totals of a registry's store count.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreCount {
    /// When it was taken, on the registry's clock, in seconds and in milliseconds.
    pub at: u64,
    pub at_ms: u64,
    /// When the hub received it, on its clock, in seconds.
    pub received: u64,
    pub blobs: u64,
    /// Bytes its blobs take, and of those what tags reference.
    pub stored_bytes: u64,
    pub referenced_bytes: u64,
    pub tags: u64,
    pub manifests: u64,
    /// Flat-store bytes and objects, counted separately from blobs. Both totals are `None`
    /// unless the registry said it counted every flat store ([`Usage::flat_complete`]).
    pub flat_bytes: Option<u64>,
    pub flat_objects: Option<u64>,
}

impl StoreCount {
    /// Its totals as a usage report, without repositories or flat stores.
    pub fn totals(&self) -> Usage {
        Usage {
            at: self.at,
            at_ms: Some(self.at_ms),
            blobs: self.blobs,
            stored_bytes: self.stored_bytes,
            referenced_bytes: self.referenced_bytes,
            tags: self.tags,
            manifests: self.manifests,
            ..Usage::default()
        }
    }

    /// `usage`, received at `received`.
    pub fn of(usage: &Usage, received: u64) -> StoreCount {
        let flat = |f: fn(&vk_hub_proto::registry::FlatUsage) -> u64| {
            (usage.flat_complete()).then(|| usage.flat.iter().map(f).fold(0, u64::saturating_add))
        };
        StoreCount {
            at: usage.at,
            at_ms: usage.when_ms(),
            received,
            blobs: usage.blobs,
            stored_bytes: usage.stored_bytes,
            referenced_bytes: usage.referenced_bytes,
            tags: usage.tags,
            manifests: usage.manifests,
            flat_bytes: flat(|f| f.bytes),
            flat_objects: flat(|f| f.objects),
        }
    }
}

/// The gc runs that started in one second, and when the hub first heard of one.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct GcStarted {
    received: u64,
    /// Told apart by their command.
    runs: Vec<GcRun>,
}

/// Prefer timestamps at most [`CLOCK_SKEW_SECS`] ahead of the hub clock, then the later
/// timestamp within each group.
pub fn rank(at: u64, now: u64) -> (bool, u64) {
    (at <= now.saturating_add(CLOCK_SKEW_SECS), at)
}

/// [`rank`] for a count taken at `at_ms`, in milliseconds.
pub(super) fn rank_ms(at_ms: u64, now: u64) -> (bool, u64) {
    (rank(at_ms / 1000, now).0, at_ms)
}

/// Age since the earlier of the registry timestamp and hub receipt. A zero receipt
/// means only the registry timestamp is available.
fn age_of(at: u64, received: u64, now: u64) -> u64 {
    let at = match received {
        0 => at,
        r => at.min(r),
    };
    now.saturating_sub(at)
}

/// Counts with the same millisecond timestamp replace each other and retain the first receipt
/// time. For older registries, the last report received for a given second wins.
pub(super) fn record_count(
    txn: &WriteTransaction,
    id: &str,
    usage: &Usage,
    now: u64,
) -> Result<()> {
    let mut table = txn.open_table(REGISTRY_COUNTS)?;
    let key = (id, usage.when_ms());
    let received = match table.get(key)? {
        Some(v) => decode::<StoreCount>(v.value())?.received,
        None => now,
    };
    table.insert(key, encode(&StoreCount::of(usage, received))?.as_slice())?;
    Ok(())
}

/// Record registry `id`'s gc run `gc`, received at `now`, unless it was a dry run or is
/// recorded already.
pub(super) fn record_gc(txn: &WriteTransaction, id: &str, gc: &GcRun, now: u64) -> Result<()> {
    if gc.dry_run {
        return Ok(());
    }
    let mut table = txn.open_table(REGISTRY_GC_RUNS)?;
    let mut started: GcStarted = match table.get((id, gc.at))? {
        Some(v) => decode(v.value())?,
        None => GcStarted {
            received: now,
            runs: Vec::new(),
        },
    };
    if !started.runs.iter().any(|r| r.command == gc.command) {
        started.runs.push(gc.clone());
        table.insert((id, gc.at), encode(&started)?.as_slice())?;
    }
    Ok(())
}

/// Record the gc runs `report` carries: its recent ones and its last.
pub(super) fn record_report(
    txn: &WriteTransaction,
    id: &str,
    report: &vk_hub_proto::registry::Report,
    now: u64,
) -> Result<()> {
    for gc in report.recent_gc.iter().chain(&report.last_gc) {
        record_gc(txn, id, gc, now)?;
    }
    Ok(())
}

/// Thin registry `id`'s counts and drop its counts and gc runs too old to keep, at `now`.
pub(super) fn prune(txn: &WriteTransaction, id: &str, now: u64) -> Result<()> {
    let mut counts = txn.open_table(REGISTRY_COUNTS)?;
    // Each count's key and age, in key order.
    let mut ages = Vec::new();
    for entry in counts.range((id, 0)..=(id, u64::MAX))? {
        let (key, value) = entry?;
        let c: StoreCount = decode(value.value())?;
        ages.push((key.value().1, age_of(c.at, c.received, now)));
    }
    let mut gone = Vec::new();
    // Of counts in the same thinning period, keep the last.
    let period = |age: u64| match age {
        a if a >= KEEP_SECS => None,
        a if a >= THIN_MORE_AFTER_SECS => Some((0, now.saturating_sub(a) / SIX_HOURS_SECS)),
        a if a >= THIN_AFTER_SECS => Some((1, now.saturating_sub(a) / QUARTER_SECS)),
        _ => Some((2, 0)),
    };
    // Out of order or stamped ahead, counts of one period need not be next to each other in
    // key order: each period keeps its last by key.
    let mut kept: HashMap<(u8, u64), u64> = HashMap::new();
    for &(key, age) in &ages {
        match period(age) {
            None => gone.push(key),
            Some((2, _)) => {}
            Some(p) => {
                if let Some(earlier) = kept.insert(p, key) {
                    gone.push(earlier);
                }
            }
        }
    }
    for key in gone {
        counts.remove((id, key))?;
    }
    let mut runs = txn.open_table(REGISTRY_GC_RUNS)?;
    let mut gone = Vec::new();
    for entry in runs.range((id, 0)..=(id, u64::MAX))? {
        let (key, value) = entry?;
        let started: GcStarted = decode(value.value())?;
        if age_of(key.value().1, started.received, now) >= KEEP_SECS {
            gone.push(key.value().1);
        }
    }
    for at in gone {
        runs.remove((id, at))?;
    }
    Ok(())
}

/// Prune every registry's counts and gc runs, as [`prune`] does.
pub(super) fn prune_all(txn: &WriteTransaction, now: u64) -> Result<()> {
    let mut ids = Vec::new();
    for entry in txn.open_table(REGISTRIES)?.iter()? {
        ids.push(entry?.0.value().to_string());
    }
    for id in ids {
        prune(txn, &id, now)?;
    }
    Ok(())
}

/// Drop registry `id`'s counts and gc runs.
pub(super) fn remove_of(txn: &WriteTransaction, id: &str) -> Result<()> {
    txn.open_table(REGISTRY_COUNTS)?
        .retain_in((id, 0)..=(id, u64::MAX), |_, _| false)?;
    txn.open_table(REGISTRY_GC_RUNS)?
        .retain_in((id, 0)..=(id, u64::MAX), |_, _| false)?;
    Ok(())
}

/// Whether the database has no registry history yet: it was last opened by an older hub, or
/// is new.
pub(super) fn missing(txn: &WriteTransaction) -> Result<bool> {
    Ok(!(txn.list_tables()?).any(|t| t.name() == REGISTRY_COUNTS.name()))
}

/// If `backfill`, record the latest count and gc report each registry row holds, as older hubs
/// kept them only there; then prune the history.
pub(super) fn record_rows(txn: &WriteTransaction, backfill: bool, now: u64) -> Result<()> {
    if !backfill {
        return prune_all(txn, now);
    }
    let mut rows = Vec::new();
    for entry in txn.open_table(REGISTRIES)?.iter()? {
        let (id, value) = entry?;
        rows.push((
            id.value().to_string(),
            decode::<RegistryRow>(value.value())?,
        ));
    }
    for (id, row) in rows {
        if let Some(usage) = &row.usage {
            record_count(txn, &id, usage, now)?;
        }
        if let Some(report) = &row.report {
            record_report(txn, &id, report, now)?;
        }
    }
    prune_all(txn, now)
}

/// Registry `id`'s latest count at `now` in `txn`, ranked as [`rank`] does.
fn latest_count(txn: &redb::ReadTransaction, id: &str, now: u64) -> Result<Option<StoreCount>> {
    let table = txn.open_table(REGISTRY_COUNTS)?;
    let mut best: Option<StoreCount> = None;
    // Newest first: the first plausible one is the latest such; any before it is ahead.
    for entry in table.range((id, 0)..=(id, u64::MAX))?.rev() {
        let count: StoreCount = decode(entry?.1.value())?;
        let plausible = rank_ms(count.at_ms, now).0;
        if best.is_none() || plausible {
            best = Some(count);
        }
        if plausible {
            break;
        }
    }
    Ok(best)
}

impl Db {
    /// Registry `id`'s latest count at `now`, ranked as [`rank`] does.
    #[cfg(test)]
    pub fn latest_registry_count(&self, id: &str, now: u64) -> Result<Option<StoreCount>> {
        let txn = self.db.begin_read().context("starting a read")?;
        latest_count(&txn, id, now)
    }

    /// Read the latest count and the stored row's usage in one transaction. Return full
    /// usage if its timestamp matches the count chosen by [`rank`], totals alone if it
    /// differs, and no usage if the history is empty.
    pub fn registry_as_of(
        &self,
        id: &str,
        mut row: RegistryRow,
        now: u64,
    ) -> Result<(RegistryRow, Option<StoreCount>)> {
        let txn = self.db.begin_read().context("starting a read")?;
        let latest = latest_count(&txn, id, now)?;
        let stored = (txn.open_table(REGISTRIES)?.get(id)?)
            .map(|g| decode::<RegistryRow>(g.value()))
            .transpose()?
            .and_then(|r| r.usage);
        row.usage = match (stored, &latest) {
            (_, None) => None,
            (Some(u), Some(c)) if u.when_ms() == c.at_ms => Some(u),
            (_, Some(c)) => Some(c.totals()),
        };
        Ok((row, latest))
    }

    /// Thin each registry's counts and expire its old counts and GC runs at `now`.
    pub fn prune_registry_history(&self, now: u64) -> Result<()> {
        let txn = self.db.begin_write().context("starting a write")?;
        prune_all(&txn, now)?;
        txn.commit()
            .context("committing the pruned registry history")
    }
}

/// Where a change over a day is measured from, against a registry's latest count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DayBefore {
    /// The last count taken at least a day before the latest.
    Count(StoreCount),
    /// Earlier counts, but none a day before the latest.
    TooRecent,
    /// No count before the latest.
    None,
}

impl Db {
    /// Registry `id`'s counts taken from `from` until `to`, in seconds, oldest first.
    pub fn registry_counts(&self, id: &str, from: u64, to: u64) -> Result<Vec<StoreCount>> {
        let txn = self.db.begin_read().context("starting a read")?;
        let table = txn.open_table(REGISTRY_COUNTS)?;
        let (from, to) = (from.saturating_mul(1000), to.max(from).saturating_mul(1000));
        let mut out = Vec::new();
        for entry in table.range((id, from)..(id, to))? {
            out.push(decode(entry?.1.value())?);
        }
        Ok(out)
    }

    /// Where registry `id`'s change over a day is measured from, against its count `latest`.
    pub fn registry_day_before(&self, id: &str, latest: &StoreCount) -> Result<DayBefore> {
        let txn = self.db.begin_read().context("starting a read")?;
        let table = txn.open_table(REGISTRY_COUNTS)?;
        let day_before = latest.at_ms.saturating_sub(DAY_SECS * 1000);
        if latest.at_ms >= DAY_SECS * 1000
            && let Some(entry) = table.range((id, 0)..=(id, day_before))?.next_back()
        {
            return Ok(DayBefore::Count(decode(entry?.1.value())?));
        }
        Ok(
            match table.range((id, 0)..(id, latest.at_ms))?.next_back() {
                Some(_) => DayBefore::TooRecent,
                None => DayBefore::None,
            },
        )
    }

    /// Registry `id`'s gc runs that were not dry runs, started from `from` until `to`, oldest
    /// first.
    pub fn registry_gc_runs(&self, id: &str, from: u64, to: u64) -> Result<Vec<GcRun>> {
        let txn = self.db.begin_read().context("starting a read")?;
        let table = txn.open_table(REGISTRY_GC_RUNS)?;
        let mut out = Vec::new();
        for entry in table.range((id, from)..(id, to.max(from)))? {
            out.extend(decode::<GcStarted>(entry?.1.value())?.runs);
        }
        Ok(out)
    }

    /// Registry `id`'s latest non-dry gc run at `now`, ranked as [`rank`] does.
    pub fn last_registry_gc(&self, id: &str, now: u64) -> Result<Option<GcRun>> {
        let txn = self.db.begin_read().context("starting a read")?;
        let table = txn.open_table(REGISTRY_GC_RUNS)?;
        let mut best: Option<GcRun> = None;
        // Newest first: the first plausible one is the latest such; any before it is ahead.
        for entry in table.range((id, 0)..=(id, u64::MAX))?.rev() {
            let started: GcStarted = decode(entry?.1.value())?;
            let Some(last) = started.runs.into_iter().next_back() else {
                continue;
            };
            let plausible = rank(last.at, now).0;
            if best.is_none() || plausible {
                best = Some(last);
            }
            if plausible {
                break;
            }
        }
        Ok(best)
    }
}

#[cfg(test)]
impl Db {
    /// Drop the registry history's tables, as a database an older hub wrote has none.
    pub fn drop_registry_history(&self) -> Result<()> {
        let txn = self.db.begin_write().context("starting a write")?;
        txn.delete_table(REGISTRY_COUNTS)?;
        txn.delete_table(REGISTRY_GC_RUNS)?;
        txn.commit().context("committing")
    }
}
