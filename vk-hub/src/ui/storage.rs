//! Fleet → *Dashboard*'s *Storage* view, of the managed registries, at
//! `/dashboard?view=storage`. Fleet-wide tiles summarize current usage. Each registry has
//! charts for free space, blob storage, connections and gc over the selected [`Range`],
//! followed by the CPU, memory, disk I/O and network charts from its Usage tab. Free
//! space and connections come from [`crate::history`]'s buckets, the hourly charts' open
//! minutes included; blob storage and gc from the counts and runs the hub recorded as each
//! registry reported them.

use std::sync::Arc;

use anyhow::Result;
use hyper::{Response, StatusCode};
use vk_hub_proto::registry::GcRun;

use super::html::Html;
use super::usage::{Chart, Line, Plot, Range, Reach, Scale, Times, Unit, bytes_text, value_text};
use super::utilization::Board;
use super::{Auth, Body, Ui, blocking, decode_form, field, page};
use crate::history::Stores;
use crate::history::bucket::{Bucket, ratio};
use crate::history::store::MINUTES;
use crate::history::{MINUTE_MS, minute_of};
use crate::registries::RegistryView;
use crate::server::{Hub, MISSED_HEARTBEATS};
use crate::store::{DayBefore, StoreCount, report_rank};
use crate::usage::Source;

/// The stream's name under `/events/`.
pub(super) const EVENT: &str = "storage";

/// The `tab` value that redirects to the Storage dashboard.
const OLD_TAB: &str = "dashboard";

/// The range `query` names; `None` for one it does not know.
fn range_of(query: Option<&str>) -> Option<Range> {
    let form = decode_form(query.unwrap_or("").as_bytes());
    Range::of(field(&form, "range"))
}

/// Redirect dashboard links from the Storage page, preserving valid ranges.
pub(super) fn moved(query: Option<&str>) -> Option<String> {
    let form = decode_form(query.unwrap_or("").as_bytes());
    (field(&form, "tab") == Some(OLD_TAB))
        .then(|| Board::Storage.href(range_of(query).unwrap_or(Range::Hour)))
}

/// A registry, with its buckets, counts and gc runs over the range.
struct Registry {
    view: RegistryView,
    /// Whether it is connected and heard from within a few heartbeats.
    reporting: bool,
    /// One-minute buckets for the last-hour view, oldest first, including open minutes
    /// and closed minutes awaiting a write.
    open: Vec<(u32, u32, Bucket)>,
    /// Its counts taken and gc runs started over the range, oldest first.
    counts: Vec<StoreCount>,
    gc_runs: Vec<GcRun>,
    /// Where its change over a day is measured from, against its latest count
    /// ([`RegistryView::latest`]).
    day_before: DayBefore,
    /// Its last gc run that was not a dry run.
    last_gc: Option<GcRun>,
}

/// Dashboard snapshot.
struct View {
    range: Range,
    /// Hub wall time in seconds and fractional minutes since the epoch.
    now_secs: u64,
    now: f64,
    /// Maximum combined unmeasured time in the two rows at a chart point boundary.
    quiet: std::time::Duration,
    /// First bucket, bucket width and exclusive end, in minutes. The range includes the
    /// current minute.
    first: u32,
    width: u32,
    end: u32,
    /// The registries' closed buckets, in their order, if the hub keeps a usage history.
    stored: Option<Stores>,
    registries: Vec<Registry>,
    /// Host usage in `registries` order.
    hosts: Vec<super::usage::View>,
}

impl View {
    fn read(hub: &Hub, range: Range) -> Result<View> {
        let now_ms = crate::history::now_ms();
        let now_secs = crate::now_secs();
        let minute = minute_of(now_ms);
        let fresh = hub.heartbeat.as_secs().max(1) * u64::from(MISSED_HEARTBEATS);
        let (from, width, tier) = match range.history() {
            None => (minute.saturating_sub(range.minutes()), 1, &MINUTES),
            Some((minutes, tier, width)) => (minute.saturating_sub(minutes), width, tier),
        };
        let first = from - from % width;
        let end = minute + 1;
        let views = crate::registries::views(hub)?;
        let sources: Vec<Source> = views.iter().map(|v| Source::registry(&v.id)).collect();
        // Read closed buckets only before the open snapshot's cutoff to avoid double counting.
        // A closed bucket may still await its write. After a clock rollback, stop at the
        // current minute.
        let (open_from, mut open) = match (&hub.history, range) {
            (Some(history), Range::Hour) => history.open_gauges(&sources),
            (Some(history), _) => (history.open_from(), Vec::new()),
            (None, _) => (from, Vec::new()),
        };
        open.resize_with(views.len(), Vec::new);
        let (secs_from, secs_to) = (u64::from(from) * 60, u64::from(end) * 60);
        let mut registries = Vec::new();
        for (view, open) in views.into_iter().zip(open) {
            let reporting = view.connected
                && crate::registries::heard_within(view.row.heartbeat_at, now_secs, fresh);
            let db = &hub.db;
            let day_before = match &view.latest {
                Some(c) => db.registry_day_before(&view.id, c)?,
                None => DayBefore::None,
            };
            registries.push(Registry {
                counts: db.registry_counts(&view.id, secs_from, secs_to)?,
                gc_runs: db.registry_gc_runs(&view.id, secs_from, secs_to)?,
                day_before,
                last_gc: db.last_registry_gc(&view.id, now_secs)?,
                view,
                reporting,
                open: open.into_iter().map(|(m, b)| (m, 1, b)).collect(),
            });
        }
        let stored = match &hub.history {
            Some(h) => Some(h.stores(&sources, tier, from, open_from.min(end))?),
            None => None,
        };
        let hosts = (sources.iter().enumerate())
            .map(|(i, source)| {
                let rows = stored
                    .as_ref()
                    .map(|s| s.get(i).cloned().unwrap_or_default());
                super::usage::View::of_rows(hub, source, range, (from, open_from.min(end)), rows)
            })
            .collect();
        Ok(View {
            range,
            now_secs,
            now: now_ms as f64 / MINUTE_MS as f64,
            quiet: hub.heartbeat * MISSED_HEARTBEATS,
            first,
            width,
            end,
            stored,
            registries,
            hosts,
        })
    }

    /// Registry `i`'s persisted buckets followed by its in-memory buckets, oldest first.
    /// In-memory minutes can fall outside the range after a clock change.
    fn rows(&self, i: usize) -> impl Iterator<Item = &(u32, u32, Bucket)> {
        let closed = (self.stored.iter()).flat_map(move |s| s.get(i).into_iter());
        (closed.flatten()).chain(self.registries[i].open.iter())
    }

    /// How many points a chart of the range has.
    fn points(&self) -> usize {
        self.end
            .saturating_sub(self.first)
            .div_ceil(self.width)
            .max(1) as usize
    }

    /// Registry `i`'s buckets summed into the chart's points, aligned to multiples of `width`
    /// minutes as on the host Usage tab, and what each point's store buckets reach.
    fn points_of(&self, i: usize) -> (Vec<Bucket>, Vec<Option<Reach>>) {
        let count = self.points();
        let mut points = vec![Bucket::default(); count];
        let mut spans: Vec<Option<Reach>> = vec![None; count];
        for (start, len, bucket) in self.rows(i) {
            // An open minute older than the range, as after the clock jumped ahead, is not in it.
            let Some(i) = start
                .checked_sub(self.first)
                .map(|m| (m / self.width) as usize)
            else {
                continue;
            };
            if let (Some(p), Some(s)) = (points.get_mut(i), spans.get_mut(i)) {
                p.absorb(bucket);
                if let Some(l) = &bucket.storage {
                    Reach::add(s, *start, *len, l.ms, self.now);
                }
            }
        }
        (points, spans)
    }

    /// Chart bucket containing `at` (epoch seconds), if any.
    fn point_of(&self, at: u64) -> Option<usize> {
        let minute = u32::try_from(at / 60).ok()?;
        let i = (minute.checked_sub(self.first)? / self.width) as usize;
        (i < self.points()).then_some(i)
    }
}

/// `GET /dashboard?view=storage[&range=…]`.
pub(super) async fn get(query: Option<&str>, auth: &Auth, ui: &Ui) -> Result<Response<Body>> {
    let Some(range) = range_of(query) else {
        return Ok(super::message(StatusCode::NOT_FOUND, "No such range."));
    };
    let hub = ui.hub.clone();
    let view = blocking(move || View::read(&hub, range)).await?;
    let mut main = Html::new();
    main.raw("<div id=\"storage\" hx-ext=\"sse\" sse-connect=\"/events/")
        .raw(EVENT);
    if range != Range::Hour {
        main.raw("?range=").raw(range.param());
    }
    main.raw("\" sse-swap=\"")
        .raw(EVENT)
        .raw("\">")
        .html(&fragment(&view))
        .raw("</div>");
    let main = super::utilization::board(Board::Storage, range, |r| Board::Storage.href(r), &main);
    Ok(page(super::fleet::layout(
        "Dashboard",
        super::utilization::PATH,
        auth,
        &main,
    )))
}

/// Render the dashboard fragment for `/events/storage[?range=…]`.
pub(super) fn live_render(hub: &Arc<Hub>, range: Range) -> super::sse::Render {
    let hub = hub.clone();
    Arc::new(move || Ok(fragment(&View::read(&hub, range)?).into_string()))
}

/// The range a `/events/storage` stream's `query` names.
pub(super) fn stream_range(query: Option<&str>) -> Option<Range> {
    range_of(query)
}

fn fragment(v: &View) -> Html {
    let mut h = Html::new();
    if v.registries.is_empty() {
        h.raw("<p class=\"empty\">No registry has enrolled yet.</p>");
        return h;
    }
    tiles(&mut h, v);
    h.raw("<section><h2>").raw(v.range.heading()).raw("</h2>");
    if v.stored.is_none() {
        h.raw("<p class=\"empty\">Usage history is unavailable: free space and connections ")
            .raw("are not charted.</p>");
    }
    for i in 0..v.registries.len() {
        registry(&mut h, v, i);
    }
    h.raw("<p class=\"sub\">")
        .text(v.range.board_note())
        .raw(" A gap in a line means measurements may be missing there.</p>")
        .raw("</section>");
    h
}

fn plural(n: u64, what: &str) -> String {
    match n {
        1 => format!("1 {what}"),
        n => format!("{n} {what}s"),
    }
}

fn pct(share: f64) -> String {
    value_text(share * 100.0, "%")
}

fn tiles(h: &mut Html, v: &View) {
    let tile = |h: &mut Html, key: &str, value: &str, sub: Option<&str>| {
        h.raw("<div class=\"tile\"><span class=\"k\">")
            .text(key)
            .raw("</span><span class=\"v\">")
            .text(value)
            .raw("</span>");
        if let Some(sub) = sub {
            h.raw("<span class=\"s\">").text(sub).raw("</span>");
        }
        h.raw("</div>");
    };
    let dash = "–";
    let reporting: Vec<&Registry> = v.registries.iter().filter(|r| r.reporting).collect();
    h.raw("<div class=\"tiles\">");
    let missing = v.registries.len() - reporting.len();
    let missing = (missing > 0).then(|| format!("{missing} not reporting"));
    tile(
        h,
        "Registries reporting now",
        &format!("{} of {}", reporting.len(), v.registries.len()),
        missing.as_deref(),
    );

    // The fullest store: the least free space as a share of its filesystem, those of
    // unknown size after the rest.
    let free = (reporting.iter())
        .filter_map(|r| {
            let free = r.view.row.heartbeat.as_ref()?.store_free()?;
            let size = (r.view.row.inventory.as_ref()).map_or(0, |i| i.store_size_bytes);
            Some((r, free, size))
        })
        .min_by(|a, b| share_or(a.1, a.2).total_cmp(&share_or(b.1, b.2)));
    const LEAST: &str = "Fullest registry store";
    match free {
        Some((r, free, 0)) => tile(
            h,
            LEAST,
            &format!("{} free", bytes_text(free as f64)),
            Some(&format!("{} · capacity unknown", r.view.row.hostname)),
        ),
        Some((r, free, size)) if free > size => tile(
            h,
            LEAST,
            &format!("{} free", bytes_text(free as f64)),
            Some(&format!("{} · capacity needs refresh", r.view.row.hostname)),
        ),
        Some((r, free, size)) => tile(
            h,
            LEAST,
            &format!("{} free", free_share(free, size)),
            Some(&format!(
                "{} · {} of {} free",
                r.view.row.hostname,
                bytes_text(free as f64),
                bytes_text(size as f64)
            )),
        ),
        None => tile(h, LEAST, dash, None),
    }

    let busiest = (reporting.iter())
        .filter_map(|r| Some((r, r.view.row.heartbeat.as_ref()?)))
        .max_by(|(_, a), (_, b)| {
            ratio(a.connections.into(), a.max_connections.into())
                .total_cmp(&ratio(b.connections.into(), b.max_connections.into()))
                .then(a.connections.cmp(&b.connections))
        });
    const NEAREST: &str = "Registry nearest its connection limit";
    match busiest {
        Some((r, hb)) => {
            let (value, sub) = match hb.max_connections {
                0 => (
                    format!("{} open", hb.connections),
                    format!("{} · limit unavailable", r.view.row.hostname),
                ),
                max => (
                    format!("{} of {max} open", hb.connections),
                    format!(
                        "{} · {} of limit",
                        r.view.row.hostname,
                        pct(ratio(hb.connections.into(), max.into()))
                    ),
                ),
            };
            tile(h, NEAREST, &value, Some(&sub));
        }
        None => tile(h, NEAREST, dash, None),
    }

    let counted =
        (v.registries.iter()).filter_map(|r| Some((r.view.latest.as_ref()?, &r.day_before)));
    let change = Change::of(counted);
    let at_last = |bytes: u64, n: usize, oldest: u64| {
        let age = super::fleet::age(v.now_secs, oldest);
        match n {
            1 => format!("{} at last count, {age}", bytes_text(bytes as f64)),
            _ => format!(
                "{} at last counts, the oldest {age}",
                bytes_text(bytes as f64)
            ),
        }
    };
    let partly = |partial: bool, sub: &mut String| {
        if partial {
            sub.push_str("; some flat stores not counted");
        }
    };
    const CHANGE: &str = "Change in stored data";
    match change {
        None => tile(h, CHANGE, dash, None),
        Some(c) if c.compared == 0 => {
            let why = match c.too_recent {
                0 => "awaiting a comparison count",
                _ => "no count from a day before the last one",
            };
            let mut sub = format!("{}; {why}", at_last(c.stored, c.counted, c.oldest));
            partly(c.flat_partial, &mut sub);
            tile(h, CHANGE, dash, Some(&sub));
        }
        Some(c) => {
            // Over 24 h only if every count compared with is about a day before the latest.
            let mut value = signed_bytes(c.blobs_change + c.flat_change);
            if c.over_a_day {
                value.push_str(" in 24 h");
            }
            let mut sub = format!("since {}; ", super::fleet::age(v.now_secs, c.since));
            if c.compared < c.counted {
                sub.push_str(&format!("{} of {} registries; ", c.compared, c.counted));
            }
            if c.flat {
                sub.push_str(&format!(
                    "image blobs {}, flat stores {}; ",
                    signed_bytes(c.blobs_change),
                    signed_bytes(c.flat_change)
                ));
            }
            sub.push_str(&at_last(c.stored_compared, c.compared, c.oldest_compared));
            partly(c.flat_partial_compared, &mut sub);
            tile(h, CHANGE, &value, Some(&sub));
        }
    }

    const GC: &str = "Latest garbage collection";
    let last = (v.registries.iter())
        .filter_map(|r| Some((r, r.last_gc.as_ref()?)))
        .max_by_key(|(_, g)| report_rank(g.at, v.now_secs));
    match last {
        Some((r, gc)) => {
            let value = match &gc.error {
                Some(_) => "Failed".to_string(),
                None => format!("Freed {}", bytes_text(gc.bytes_freed as f64)),
            };
            let sub = format!(
                "{} · {}",
                r.view.row.hostname,
                super::fleet::age(v.now_secs, gc.at)
            );
            tile(h, GC, &value, Some(&sub));
        }
        None => tile(h, GC, "No run reported", None),
    }
    h.raw("</div>");
}

/// A byte change with its sign.
fn signed_bytes(change: i128) -> String {
    let sign = if change > 0 { "+" } else { "" };
    format!("{sign}{}", bytes_text(change as f64))
}

/// Maximum age of a baseline relative to the latest count for the “over 24 h” label.
const OVER_A_DAY_SECS: u64 = 25 * 3600;

/// Fleet totals at the latest store counts, and their change since a count at least a day
/// before each, where there is one.
#[derive(Debug, PartialEq, Eq)]
struct Change {
    /// Registries counted, and those with a count a day before their latest to compare with.
    counted: usize,
    compared: usize,
    /// Registries with earlier counts, but none a day before their latest.
    too_recent: usize,
    /// Bytes stored at the latest counts, image blobs and flat stores, of all and of those
    /// compared.
    stored: u64,
    stored_compared: u64,
    /// When the oldest of the latest counts was taken, of all and of those compared.
    oldest: u64,
    oldest_compared: u64,
    /// The change in image blob bytes and in flat store bytes of those compared, the flat
    /// stores' only where both counts have them all.
    blobs_change: i128,
    flat_change: i128,
    /// Whether any latest count lacks a flat-store total, whether either count in any
    /// comparison lacks one, and whether any complete pair reported nonzero flat-store bytes.
    flat_partial: bool,
    flat_partial_compared: bool,
    flat: bool,
    /// When the earliest count compared with was taken, and whether each was taken about a
    /// day before its latest ([`OVER_A_DAY_SECS`]).
    since: u64,
    over_a_day: bool,
}

impl Change {
    /// Sum all latest counts. Compare those with a count a day before them.
    /// Return `None` if there are no latest counts.
    fn of<'a>(counts: impl Iterator<Item = (&'a StoreCount, &'a DayBefore)>) -> Option<Change> {
        let mut c = Change {
            counted: 0,
            compared: 0,
            too_recent: 0,
            stored: 0,
            stored_compared: 0,
            oldest: u64::MAX,
            oldest_compared: u64::MAX,
            blobs_change: 0,
            flat_change: 0,
            flat_partial: false,
            flat_partial_compared: false,
            flat: false,
            since: u64::MAX,
            over_a_day: true,
        };
        for (latest, before) in counts {
            let stored = latest
                .stored_bytes
                .saturating_add(latest.flat_bytes.unwrap_or(0));
            c.counted += 1;
            c.stored = c.stored.saturating_add(stored);
            c.oldest = c.oldest.min(latest.at);
            c.flat_partial |= latest.flat_bytes.is_none();
            let then = match before {
                DayBefore::Count(then) => then,
                DayBefore::TooRecent => {
                    c.too_recent += 1;
                    continue;
                }
                DayBefore::None => continue,
            };
            c.compared += 1;
            c.stored_compared = c.stored_compared.saturating_add(stored);
            c.oldest_compared = c.oldest_compared.min(latest.at);
            c.blobs_change += i128::from(latest.stored_bytes) - i128::from(then.stored_bytes);
            match (latest.flat_bytes, then.flat_bytes) {
                (Some(now), Some(then)) => {
                    c.flat_change += i128::from(now) - i128::from(then);
                    c.flat |= now > 0 || then > 0;
                }
                _ => c.flat_partial_compared = true,
            }
            c.since = c.since.min(then.at);
            c.over_a_day &= latest.at.saturating_sub(then.at) <= OVER_A_DAY_SECS;
        }
        (c.counted > 0).then_some(c)
    }
}

/// `free` as a share of the filesystem's `size`, held at 100%: free space comes with each
/// heartbeat, the size with the next inventory, so a grown filesystem can show more free
/// space than its size until then.
fn free_share(free: u64, size: u64) -> String {
    pct(ratio(free, size).clamp(0.0, 1.0))
}

/// Rank known filesystem sizes by free fraction. For unknown sizes, use 1 + free bytes.
fn share_or(free: u64, size: u64) -> f64 {
    match size {
        0 => 1.0 + free as f64,
        size => ratio(free, size),
    }
}

/// Registry `i`'s charts over the range.
fn registry(h: &mut Html, v: &View, i: usize) {
    let r = &v.registries[i];
    let row = &r.view.row;
    h.raw("<h3><a href=\"")
        .raw(super::registries::DETAIL_PREFIX)
        .text(&r.view.id)
        .raw("\">")
        .node(&row.hostname)
        .raw("</a>");
    if !r.view.connected {
        h.raw(" <span class=\"badge bad\">Offline</span>");
    }
    h.raw("</h3><h4>Store</h4>");
    store(h, v, i);
    h.raw("<h4>Host resources · <a href=\"")
        .raw(super::registries::DETAIL_PREFIX)
        .text(&r.view.id)
        .raw("?")
        .text(super::usage::query(v.range))
        .raw("\">Usage page</a></h4>");
    v.hosts[i].charts(h, &super::usage::Host::registry(row.inventory.as_ref()));
}

/// Registry `i`'s store charts over the range.
fn store(h: &mut Html, v: &View, i: usize) {
    let r = &v.registries[i];
    let row = &r.view.row;
    let (points, spans) = v.points_of(i);
    if points.iter().all(|p| p.storage.is_none()) && r.counts.is_empty() && r.gc_runs.is_empty() {
        h.raw("<p class=\"empty\">Nothing reported in the ")
            .text(v.range.heading().to_lowercase())
            .raw(".</p>");
        return;
    }
    let plot = Plot::reaching(v.range, v.now, v.first, v.width, &spans, v.quiet);
    let storage = |b: &Bucket| b.storage.filter(|s| s.ms > 0);
    let free = |b: &Bucket| storage(b).filter(|s| s.free.ms > 0);
    h.raw("<div class=\"charts\">");

    if v.stored.is_some() {
        let mib = (1u64 << 20) as f64;
        let size_now = (row.inventory.as_ref()).map_or(0, |i| i.store_size_bytes);
        let free_now = (row.heartbeat.as_ref()).and_then(|hb| hb.store_free());
        let note = free_now.filter(|_| size_now > 0).map(|free| {
            let share = free_share(free, size_now);
            let note = match (r.reporting, row.heartbeat_at) {
                (false, Some(at)) => format!(
                    "{share} free when last reported, {}",
                    super::fleet::age(v.now_secs, at)
                ),
                _ => format!("{share} free now"),
            };
            if free > size_now {
                format!("{note}; free space is above the filesystem's last reported size")
            } else {
                note
            }
        });
        plot.chart(
            h,
            "Free space",
            Scale::Fit,
            Unit::Bytes,
            &[
                Line::from("Mean free", "s1", &points, |b| {
                    free(b).map(|s| ratio(s.free.sum, s.free.ms) * mib)
                }),
                Line::from("Lowest free", "s1 peak", &points, |b| {
                    free(b).map(|s| s.least_free as f64)
                })
                .lowest(),
                Line::from("Filesystem capacity", "ref", &points, |b| {
                    let s = storage(b)?;
                    (s.size.ms > 0).then(|| ratio(s.size.sum, s.size.ms) * mib)
                }),
            ],
            note.as_deref(),
        );
    }

    counts_chart(h, v, &plot, &r.counts, r.view.latest.as_ref());

    if v.stored.is_some() {
        // Use the limit from the peak sample. Keep it in the caption so a high limit cannot
        // flatten the chart.
        let peak = (points.iter().filter_map(storage))
            .filter_map(|s| Some((s.peak_occupancy()?, s.peak_connections, s.peak_limit)))
            .max_by(|a, b| a.0.total_cmp(&b.0));
        let note = peak.map(|(share, open, limit)| {
            format!(
                "At peak utilization, {open} of {limit} allowed connections were open ({}).",
                pct(share)
            )
        });
        let used = [Line::from(
            "Peak connection limit used",
            "s1 peak",
            &points,
            |b| storage(b)?.peak_occupancy().map(|s| s * 100.0),
        )];
        let details: Vec<Option<String>> = (points.iter())
            .map(|b| {
                let s = storage(b).filter(|s| s.peak_limit > 0)?;
                Some(format!(
                    "{} of {} open at peak",
                    s.peak_connections, s.peak_limit
                ))
            })
            .collect();
        let chart = Chart::new("Connection load", Scale::Fixed(100.0), Unit::Percent, &used)
            .note(note.as_deref())
            .empty("No connection limit reported in this range.")
            .details(&details);
        plot.draw(h, &chart);
        plot.chart(
            h,
            "Connections",
            Scale::Fit,
            Unit::Count,
            &[
                Line::from("Mean open", "s1", &points, |b| {
                    storage(b).map(|s| ratio(s.connections, s.ms))
                }),
                Line::from("Most open at once", "s1 peak", &points, |b| {
                    storage(b).map(|s| f64::from(s.most_connections))
                }),
                Line::from("Mean uploads", "s2", &points, |b| {
                    storage(b).map(|s| ratio(s.uploads, s.ms))
                }),
                Line::from("Mean locks held", "s3", &points, |b| {
                    storage(b).map(|s| ratio(s.locks, s.ms))
                }),
            ],
            None,
        );
    }

    gc_chart(h, v, &r.gc_runs);
    h.raw("</div>");
}

/// How far apart two store counts may be and still be joined by a line, in minutes: counts
/// normally come ten minutes apart, so a gap of more than two intervals breaks it.
const COUNTS_JOIN: u32 = 20;

/// Join points whose counts are up to [`COUNTS_JOIN`] minutes apart, or one bucket `width`
/// if longer: from the last count of one point, to the first of the next, each `(first, last)`
/// in milliseconds.
fn joins(counted: &[(u64, u64)], width: u32) -> Vec<bool> {
    let most = u64::from(COUNTS_JOIN.max(width)) * MINUTE_MS;
    (0..counted.len())
        .map(|n| n > 0 && counted[n].0.saturating_sub(counted[n - 1].1) <= most)
        .collect()
}

/// Plot the last of `counts` in each point that has one.
fn counts_chart(
    h: &mut Html,
    v: &View,
    plot: &Plot,
    counts: &[StoreCount],
    latest: Option<&StoreCount>,
) {
    let mut last: Vec<Option<StoreCount>> = vec![None; v.points()];
    let mut first: Vec<Option<u64>> = vec![None; v.points()];
    for c in counts {
        if let Some(i) = v.point_of(c.at) {
            last[i] = Some(*c);
            first[i].get_or_insert(c.at_ms);
        }
    }
    let counted: Vec<usize> = (0..last.len()).filter(|&i| last[i].is_some()).collect();
    let spans: Vec<(u64, u64)> = (counted.iter())
        .filter_map(|&i| Some((first[i]?, last[i]?.at_ms)))
        .collect();
    let x = (counted.iter().zip(joins(&spans, v.width)))
        .map(|(&i, joined)| (plot.x[i].0, joined))
        .collect();
    let at_counts = Plot {
        x,
        at: Times::Listed(counted.iter().filter_map(|&i| plot.start(i)).collect()),
        step: plot.step,
        range: v.range,
        latest: counted.len().checked_sub(1),
    };
    let counts: Vec<StoreCount> = last.into_iter().flatten().collect();
    let note = latest.map(|c| {
        let mut note = format!(
            "Last count in each interval. {}, {} and {} at the last count, {}.",
            plural(c.blobs, "blob"),
            plural(c.manifests, "manifest"),
            plural(c.tags, "tag"),
            super::fleet::age(v.now_secs, c.at)
        );
        if c.flat_bytes.is_none() {
            note.push_str(" The flat-store total is unknown at that count.");
        }
        note
    });
    let mut lines = vec![
        Line::from("Image blobs stored", "s1", &counts, |c| {
            Some(c.stored_bytes as f64)
        }),
        Line::from("Blob bytes referenced by tags", "s2", &counts, |c| {
            Some(c.referenced_bytes as f64)
        }),
    ];
    // A count that left flat stores out is a gap in their line, not a drop.
    if counts.iter().any(|c| c.flat_bytes != Some(0)) {
        lines.push(Line::from("Flat-store data", "s3", &counts, |c| {
            c.flat_bytes.map(|b| b as f64)
        }));
    }
    at_counts.chart(
        h,
        "Data size",
        Scale::Fit,
        Unit::Bytes,
        &lines,
        note.as_deref(),
    );
}

/// Gc runs that started in one point.
#[derive(Clone, Copy, Default)]
struct Gc {
    runs: u64,
    failed: u64,
    bytes_freed: u64,
}

/// Plot the bytes `runs` freed by the point they started in, and total the runs and failures
/// over the range.
fn gc_chart(h: &mut Html, v: &View, runs: &[GcRun]) {
    let mut points: Vec<Option<Gc>> = vec![None; v.points()];
    for run in runs {
        if let Some(i) = v.point_of(run.at) {
            let p = points[i].get_or_insert_default();
            p.runs += 1;
            p.failed += u64::from(run.error.is_some());
            p.bytes_freed = p.bytes_freed.saturating_add(run.bytes_freed);
        }
    }
    let total = (points.iter().flatten()).fold(Gc::default(), |t, g| Gc {
        runs: t.runs + g.runs,
        failed: t.failed + g.failed,
        bytes_freed: t.bytes_freed.saturating_add(g.bytes_freed),
    });
    // Each bar sums one point. The legend shows the latest point with a gc run.
    let spans: Vec<Option<(u32, u32)>> = (0..points.len())
        .map(|i| {
            let start = v.first + i as u32 * v.width;
            Some((start, start + v.width))
        })
        .collect();
    let mut plot = Plot::points(v.range, v.now, v.first, v.width, &spans);
    plot.latest = points.iter().rposition(Option::is_some);
    let said = |g: &Gc| {
        format!(
            "{} · {} failed · {} reclaimed",
            plural(g.runs, "run"),
            g.failed,
            bytes_text(g.bytes_freed as f64)
        )
    };
    let note = (total.runs > 0).then(|| said(&total));
    // The Reclaimed series already gives the bytes freed.
    let details: Vec<Option<String>> = (points.iter())
        .map(|p| p.map(|g| format!("{} · {} failed", plural(g.runs, "run"), g.failed)))
        .collect();
    let indices: Vec<usize> = (0..points.len()).collect();
    let layers = [Line::from("Reclaimed", "s3", &indices, |&i| {
        points[i].map(|g| g.bytes_freed as f64)
    })];
    let chart = Chart::new("GC reclaimed", Scale::Fit, Unit::Bytes, &layers)
        .note(note.as_deref())
        .empty("No garbage collection reported in this range.")
        .details(&details);
    plot.stacked(h, &chart);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_space_above_a_stale_size_shows_as_all_free() {
        assert_eq!(free_share(40, 100), pct(0.4));
        assert_eq!(free_share(150, 100), pct(1.0));
    }

    fn counts(at: u64, stored_bytes: u64) -> StoreCount {
        StoreCount {
            at,
            stored_bytes,
            flat_bytes: Some(0),
            ..StoreCount::default()
        }
    }

    fn with_flat(c: StoreCount, flat: Option<u64>) -> StoreCount {
        StoreCount {
            flat_bytes: flat,
            ..c
        }
    }

    /// The change and its byte total cover only registries with a count a day before their
    /// latest, flat stores included; it says since when, and whether each count compared with
    /// is about a day before its latest. Without one, it says whether there is any earlier.
    #[test]
    fn the_stored_change_is_over_a_day_before_the_latest_count() {
        const DAY: u64 = 86_400;
        let a = with_flat(counts(3 * DAY, 300), Some(40));
        let a_then = DayBefore::Count(with_flat(counts(2 * DAY, 100), Some(10)));
        let (b, b_then) = (counts(2 * DAY, 50), DayBefore::TooRecent);
        let (c, c_then) = (counts(DAY, 70), DayBefore::None);
        let of = |counts: &[(&StoreCount, &DayBefore)]| Change::of(counts.iter().copied());
        let change = of(&[(&a, &a_then), (&b, &b_then), (&c, &c_then)]);
        assert_eq!(
            change,
            Some(Change {
                counted: 3,
                compared: 1,
                too_recent: 1,
                stored: 460,
                stored_compared: 340,
                oldest: DAY,
                oldest_compared: 3 * DAY,
                blobs_change: 200,
                flat_change: 30,
                flat_partial: false,
                flat_partial_compared: false,
                flat: true,
                since: 2 * DAY,
                over_a_day: true,
            })
        );
        // An offline registry: its last two counts a day apart, days ago, still compare.
        let old = counts(10 * DAY, 5);
        let old_then = DayBefore::Count(counts(9 * DAY, 1));
        let offline = of(&[(&old, &old_then)]).unwrap();
        assert_eq!(
            (offline.compared, offline.blobs_change, offline.over_a_day),
            (1, 4, true)
        );
        // Compared with a count further back.
        let far = DayBefore::Count(counts(DAY, 100));
        assert!(!of(&[(&a, &far)]).unwrap().over_a_day);
        assert_eq!(of(&[]), None);
        let none = of(&[(&c, &c_then)]).unwrap();
        assert_eq!((none.counted, none.compared, none.too_recent), (1, 0, 0));
    }

    /// A count that left flat stores out adds only its image blobs, and says so.
    #[test]
    fn a_partial_flat_count_is_left_out_of_the_flat_change() {
        let latest = with_flat(counts(200_000, 300), None);
        let then = DayBefore::Count(with_flat(counts(100_000, 100), Some(50)));
        let c = Change::of([(&latest, &then)].into_iter()).unwrap();
        assert_eq!((c.stored, c.blobs_change, c.flat_change), (300, 200, 0));
        assert!(c.flat_partial && c.flat_partial_compared && !c.flat);
    }

    /// A registry with no count a day before its latest adds nothing to the change, so its
    /// missing flat total flags only the total it is part of.
    #[test]
    fn only_a_registry_compared_flags_the_change() {
        let whole = counts(200_000, 300);
        let then = DayBefore::Count(counts(100_000, 100));
        let partial = with_flat(counts(200_000, 50), None);
        let c = Change::of([(&whole, &then), (&partial, &DayBefore::TooRecent)].into_iter());
        let c = c.unwrap();
        assert_eq!(
            (c.compared, c.flat_partial, c.flat_partial_compared),
            (1, true, false)
        );
    }

    /// Totals saturate rather than overflow.
    #[test]
    fn the_stored_total_saturates() {
        let (a, b) = (counts(200_000, u64::MAX), counts(200_000, 1));
        let then = DayBefore::Count(counts(1, 0));
        let c = Change::of([(&a, &then), (&b, &then)].into_iter()).unwrap();
        assert_eq!((c.stored, c.stored_compared), (u64::MAX, u64::MAX));
        assert_eq!(c.blobs_change, i128::from(u64::MAX) + 1);
    }

    /// A clock set back behind the history's open minutes reads and charts the range up to
    /// now, not up to them.
    #[test]
    fn a_clock_set_back_bounds_the_range() {
        let now_ms = crate::history::now_ms();
        let ahead = now_ms + 400 * 86_400_000;
        let history = crate::history::History::start(crate::history::Store::memory(), ahead);
        let db = std::sync::Arc::new(crate::store::Db::open_memory().unwrap());
        let hub = Hub::new(db, None).with_history(history.unwrap());
        crate::tests::tokens::url_registry(&hub, "https://reg.example.com", "k1");
        for range in Range::ALL {
            let v = View::read(&hub, range).unwrap();
            assert!(
                v.end <= minute_of(crate::history::now_ms()) + 1,
                "{range:?}"
            );
            let most = range.minutes() / v.width + 2;
            assert!(v.points() <= most as usize, "{range:?}: {}", v.points());
            let past = v.first + v.points() as u32 * v.width;
            assert_eq!(v.point_of(u64::from(past) * 60), None);
            fragment(&v);
        }
    }

    /// An open minute from before the range, left by a clock that jumped ahead, is charted
    /// nowhere, not in the first point.
    #[test]
    fn an_open_minute_before_the_range_is_not_charted() {
        let hub = Hub::new(
            std::sync::Arc::new(crate::store::Db::open_memory().unwrap()),
            None,
        );
        crate::tests::tokens::url_registry(&hub, "https://reg.example.com", "k1");
        let mut v = View::read(&hub, Range::Hour).unwrap();
        let stored = |connections| Bucket {
            storage: Some(crate::history::bucket::Storage {
                ms: 1000,
                connections,
                ..Default::default()
            }),
            ..Bucket::default()
        };
        v.registries[0].open = vec![(v.first - 90, 1, stored(1)), (v.first, 1, stored(2))];
        let (points, _) = v.points_of(0);
        assert_eq!(points[0].storage.map(|s| s.connections), Some(2));
    }

    /// The counts chart lists bucket starts only for buckets with a count.
    #[test]
    fn the_counts_chart_keeps_the_times_of_its_points() {
        let hub = Hub::new(
            std::sync::Arc::new(crate::store::Db::open_memory().unwrap()),
            None,
        );
        let v = View::read(&hub, Range::Hour).unwrap();
        let plot = Plot::reaching(v.range, v.now, v.first, v.width, &[], v.quiet);
        let plot = Plot {
            x: vec![(0.0, false); v.points()],
            ..plot
        };
        let start = u64::from(v.first) * 60;
        let at = |s: u64| StoreCount {
            at_ms: s * 1000,
            ..counts(s, 1)
        };
        let counted = [at(start + 125), at(start + 130), at(start + 310)];
        let mut h = Html::new();
        counts_chart(&mut h, &v, &plot, &counted, counted.last());
        let text = h.into_string();
        let want = format!(
            "<ul class=\"legend\" data-t0=\"{}\" data-step=\"60\" data-at=\"0 180\" ",
            start + 120
        );
        assert!(text.contains(&want), "{text}");
    }

    /// Counts join across gaps of up to 20 minutes or one bucket width, whichever is longer,
    /// measured between the counts themselves, not the buckets they fall in.
    #[test]
    fn counts_join_across_short_gaps_only() {
        let m = |minutes: &[(u64, u64)]| -> Vec<(u64, u64)> {
            (minutes.iter())
                .map(|&(a, b)| (a * MINUTE_MS, b * MINUTE_MS))
                .collect()
        };
        let one = m(&[(0, 0), (10, 10), (30, 30), (51, 51)]);
        assert_eq!(joins(&one, 1), [false, true, true, false]);
        // In minutes 0 and 20, but 20 minutes and 50 seconds apart.
        let apart = [(0, 0), (20 * MINUTE_MS + 50_000, 20 * MINUTE_MS + 50_000)];
        assert_eq!(joins(&apart, 1), [false, false]);
        let quarters = m(&[(0, 10), (20, 25), (60, 60)]);
        assert_eq!(joins(&quarters, 15), [false, true, false]);
        let six = m(&[(0, 300), (400, 700), (1100, 1100)]);
        assert_eq!(joins(&six, 360), [false, true, false]);
        assert!(joins(&[], 1).is_empty());
    }
}
