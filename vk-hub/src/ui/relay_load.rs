//! Fleet → *Dashboard* → *Relays* (`/dashboard?view=relays`).
//! Tiles show reporting relays, jobs and requests against capacity, the longest hub wait,
//! and runners reported unhealthy or token-refused. Each relay's charts show load, waits and
//! the inventory limits in effect over the selected [`Range`], followed by the host charts
//! from its Usage tab. Even on shared lanes, work
//! counts toward the requesting relay.
//! The hourly view includes open minutes. The hub skips intervals longer than the session
//! timeout. Chart points aggregate rows, so a skipped interval can fall within one point.

use std::fmt::Write as _;
use std::sync::Arc;

use anyhow::Result;
use hyper::{Response, StatusCode};
use vk_hub_proto::gitlab::RunnerState;

use super::html::Html;
use super::usage::{Chart, Line, Plot, Range, Reach, Scale, Unit};
use super::utilization::Board;
use super::{Auth, Body, Ui, blocking, decode_form, field, page};
use crate::history::Stores;
use crate::history::bucket::{Bucket, Gauge, RelayLoad, ratio};
use crate::history::store::MINUTES;
use crate::history::{MINUTE_MS, minute_of};
use crate::jobs::RelayWaits;
use crate::relays::RelayView;
use crate::server::{Hub, MISSED_HEARTBEATS};
use crate::usage::Source;

/// The stream's name under `/events/`.
pub(super) const EVENT: &str = "relays-load";

/// The range `query` names; `None` for one it does not know.
fn range_of(query: Option<&str>) -> Option<Range> {
    let form = decode_form(query.unwrap_or("").as_bytes());
    Range::of(field(&form, "range"))
}

/// The range a `/events/relays-load` stream's `query` names.
pub(super) fn stream_range(query: Option<&str>) -> Option<Range> {
    range_of(query)
}

/// A relay, with its buckets over the range and its work waiting on the hub now.
struct Relay {
    view: RelayView,
    /// Whether it is connected and heard from within a few heartbeats.
    reporting: bool,
    waits: RelayWaits,
    /// One-minute buckets for the last-hour view, oldest first, including open minutes
    /// and closed minutes awaiting a write.
    open: Vec<(u32, u32, Bucket)>,
}

/// Data for one dashboard render.
struct View {
    range: Range,
    /// Hub wall time in fractional minutes since the epoch.
    now: f64,
    /// Maximum combined unmeasured time in the two rows at a chart point boundary.
    quiet: std::time::Duration,
    /// First bucket, bucket width and exclusive end, in minutes. The range includes the
    /// current minute.
    first: u32,
    width: u32,
    end: u32,
    /// The relays' closed buckets, in their order, if the hub keeps a usage history.
    stored: Option<Stores>,
    relays: Vec<Relay>,
    /// Host usage in `relays` order.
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
        let views = crate::relays::views(hub)?;
        let sources: Vec<Source> = views.iter().map(|v| Source::relay(&v.id)).collect();
        // Closed buckets only before the open snapshot's cutoff, so none counts twice.
        let (open_from, mut open) = match (&hub.history, range) {
            (Some(history), Range::Hour) => history.open_gauges(&sources),
            (Some(history), _) => (history.open_from(), Vec::new()),
            (None, _) => (from, Vec::new()),
        };
        open.resize_with(views.len(), Vec::new);
        let mut waits = crate::jobs::relay_waits(hub, None);
        let relays = (views.into_iter().zip(open))
            .map(|(view, open)| Relay {
                reporting: view.connected
                    && crate::registries::heard_within(view.row.heartbeat_at, now_secs, fresh),
                waits: waits.remove(&view.id).unwrap_or_default(),
                view,
                open: open.into_iter().map(|(m, b)| (m, 1, b)).collect(),
            })
            .collect();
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
            now: now_ms as f64 / MINUTE_MS as f64,
            quiet: hub.heartbeat * MISSED_HEARTBEATS,
            first,
            width,
            end,
            stored,
            relays,
            hosts,
        })
    }

    /// Relay `i`'s persisted buckets followed by its in-memory buckets, oldest first.
    fn rows(&self, i: usize) -> impl Iterator<Item = &(u32, u32, Bucket)> {
        let closed = (self.stored.iter()).flat_map(move |s| s.get(i).into_iter());
        (closed.flatten()).chain(self.relays[i].open.iter())
    }

    fn points(&self) -> usize {
        self.end
            .saturating_sub(self.first)
            .div_ceil(self.width)
            .max(1) as usize
    }

    /// Per-point sums and coverage of relay `i`'s load.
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
                if let Some(l) = &bucket.relay {
                    Reach::add(s, *start, *len, l.ms, self.now);
                }
            }
        }
        (points, spans)
    }
}

/// `GET /dashboard?view=relays[&range=…]`.
pub(super) async fn get(query: Option<&str>, auth: &Auth, ui: &Ui) -> Result<Response<Body>> {
    let Some(range) = range_of(query) else {
        return Ok(super::message(StatusCode::NOT_FOUND, "No such range."));
    };
    let hub = ui.hub.clone();
    let view = blocking(move || View::read(&hub, range)).await?;
    let mut main = Html::new();
    main.raw("<div id=\"relays-load\" hx-ext=\"sse\" sse-connect=\"/events/")
        .raw(EVENT);
    if range != Range::Hour {
        main.raw("?range=").raw(range.param());
    }
    main.raw("\" sse-swap=\"")
        .raw(EVENT)
        .raw("\">")
        .html(&fragment(&view))
        .raw("</div>");
    let main = super::utilization::board(Board::Relays, range, &main);
    Ok(page(super::fleet::layout(
        "Dashboard",
        super::utilization::PATH,
        auth,
        &main,
    )))
}

/// Render the dashboard fragment for `/events/relays-load[?range=…]`.
pub(super) fn live_render(hub: &Arc<Hub>, range: Range) -> super::sse::Render {
    let hub = hub.clone();
    Arc::new(move || Ok(fragment(&View::read(&hub, range)?).into_string()))
}

fn fragment(v: &View) -> Html {
    let mut h = Html::new();
    h.raw("<nav class=\"ranges\" aria-label=\"Usage range\">");
    for r in Range::ALL {
        h.raw("<a href=\"")
            .text(Board::Relays.href(r))
            .raw("\"")
            .raw(if r == v.range {
                " aria-current=\"page\""
            } else {
                ""
            })
            .raw(">")
            .raw(r.param())
            .raw("</a>");
    }
    h.raw("</nav>");
    if v.relays.is_empty() {
        h.raw("<p class=\"empty\">No GitLab relay has enrolled yet.</p>");
        return h;
    }
    tiles(&mut h, v);
    h.raw("<section><h2>").raw(v.range.heading()).raw("</h2>");
    for i in 0..v.relays.len() {
        relay(&mut h, v, i);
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

/// Show the count alone when the limit is zero or unknown.
fn of(n: u64, limit: u64) -> String {
    match limit {
        0 => n.to_string(),
        limit => format!("{n} of {limit}"),
    }
}

/// What reporting relays' heartbeats sum to against their limits: unsettled jobs against
/// `concurrent`, or open job requests against `request_concurrency`, with the relay nearest
/// its limit.
struct Use<'a> {
    used: u64,
    limit: u64,
    /// Reporting relays with no known limit for this metric.
    unknown: usize,
    fullest: Option<(&'a Relay, u64, u64)>,
}

impl<'a> Use<'a> {
    fn of(relays: &[&'a Relay], load: impl Fn(&'a Relay) -> Option<(u64, u64)>) -> Option<Self> {
        let mut sum = Use {
            used: 0,
            limit: 0,
            unknown: 0,
            fullest: None,
        };
        let mut any = false;
        for r in relays {
            let Some((used, limit)) = load(r) else {
                continue;
            };
            any = true;
            sum.used = sum.used.saturating_add(used);
            sum.limit = sum.limit.saturating_add(limit);
            sum.unknown += usize::from(limit == 0);
            // Rank by share of capacity, then by load. A zero or unknown limit gives a
            // zero share, so a busy relay still outranks an idle one.
            let key = |(u, l): (u64, u64)| (if l == 0 { 0.0 } else { ratio(u, l) }, u);
            if sum
                .fullest
                .is_none_or(|(_, u, l)| key((used, limit)) > key((u, l)))
            {
                sum.fullest = Some((r, used, limit));
            }
        }
        any.then_some(sum)
    }

    /// Show total slots only when every contributing relay has a known limit.
    fn value(&self, what: &str) -> String {
        match (self.unknown, self.limit) {
            (0, limit) if limit > 0 => format!("{} of {limit} {what}", self.used),
            _ => self.used.to_string(),
        }
    }

    /// Name the busiest relay, if any, and count reporting relays with unknown limits.
    fn sub(&self) -> String {
        let mut sub = match self.fullest.filter(|(_, used, _)| *used > 0) {
            Some((r, used, limit)) => {
                format!(
                    "Busiest relay · {}, {}",
                    r.view.row.hostname,
                    of(used, limit)
                )
            }
            None => "No relay busy".to_string(),
        };
        if self.unknown > 0 {
            sub.push_str(&format!(
                " · {} with no known limit",
                plural(self.unknown as u64, "relay")
            ));
        }
        sub
    }
}

/// A relay's sums over its heartbeat's runners, and the limits its inventory sets.
fn heartbeat_load(r: &Relay, jobs: bool) -> Option<(u64, u64)> {
    let hb = r.view.row.heartbeat.as_ref()?;
    let inventory = r.view.row.inventory.as_ref();
    let used = (hb.runners.iter())
        .map(|l| u64::from(if jobs { l.jobs } else { l.requests }))
        .sum();
    let limit = match (jobs, inventory) {
        (_, None) => 0,
        (true, Some(i)) => u64::from(i.concurrent),
        (false, Some(i)) => (i.runners.iter())
            .map(|r| u64::from(r.request_concurrency))
            .sum(),
    };
    Some((used, limit))
}

fn duration_text(secs: u64) -> String {
    super::usage::duration_text(secs as f64)
}

/// An active wait's age in whole seconds, where 0 is under a second.
fn age_text(secs: u64) -> String {
    match secs {
        0 => "<1 s".to_string(),
        s => duration_text(s),
    }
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
    let reporting: Vec<&Relay> = v.relays.iter().filter(|r| r.reporting).collect();
    h.raw("<div class=\"tiles\">");
    let missing = v.relays.len() - reporting.len();
    let missing = (missing > 0).then(|| format!("{missing} not reporting"));
    tile(
        h,
        "Relays reporting now",
        &format!("{} of {}", reporting.len(), v.relays.len()),
        missing.as_deref(),
    );

    for (key, jobs, what) in [
        ("GitLab jobs held by relays", true, "slots"),
        ("Job requests in progress now", false, "request slots"),
    ] {
        match Use::of(&reporting, |r| heartbeat_load(r, jobs)) {
            Some(u) => tile(h, key, &u.value(what), Some(&u.sub())),
            None => tile(h, key, dash, None),
        }
    }

    let oldest = (v.relays.iter())
        .filter_map(|r| Some((r, r.waits.oldest_secs?)))
        .max_by_key(|(_, secs)| *secs);
    match oldest {
        Some((r, secs)) => {
            let sub = format!(
                "{} · {} and {} waiting",
                r.view.row.hostname,
                plural(r.waits.requests.into(), "request"),
                plural(r.waits.jobs.into(), "queued job")
            );
            tile(
                h,
                "Oldest active placement wait",
                &age_text(secs),
                Some(&sub),
            );
        }
        None => tile(
            h,
            "Oldest active placement wait",
            "Nothing currently waiting",
            None,
        ),
    }

    let mut unhealthy = 0u64;
    let mut refused = 0u64;
    let mut pending = 0u64;
    let mut hosts: Vec<&str> = Vec::new();
    let mut reports = 0usize;
    for r in &reporting {
        reports += usize::from(r.view.row.report.is_some());
        let runners = (r.view.row.report.iter()).flat_map(|p| &p.runners);
        let mut bad = false;
        for runner in runners {
            match runner.state {
                RunnerState::Unhealthy => unhealthy += 1,
                RunnerState::TokenRefused => refused += 1,
                RunnerState::ServerPending => {
                    pending += 1;
                    continue;
                }
                _ => continue,
            }
            bad = true;
        }
        if bad {
            hosts.push(&r.view.row.hostname);
        }
    }
    let mut sub = match hosts.as_slice() {
        [] => "No runner reports a failure".to_string(),
        hosts => format!(
            "{unhealthy} unhealthy · {refused} token rejected · on {}",
            hosts.join(", ")
        ),
    };
    if pending > 0 {
        let _ = write!(sub, " · {pending} awaiting approval");
    }
    match reports {
        0 => tile(
            h,
            "Runners reporting failures",
            dash,
            Some("No fresh runner reports"),
        ),
        _ => tile(
            h,
            "Runners reporting failures",
            &format!("{} affected", unhealthy + refused),
            Some(&sub),
        ),
    }
    h.raw("</div>");
}

/// The relay's load in `b`, if it covers any time.
fn load(b: &Bucket) -> Option<&RelayLoad> {
    b.relay.as_ref().filter(|r| r.ms > 0)
}

/// The mean of `g` where it was known.
fn mean(g: Gauge) -> Option<f64> {
    (g.ms > 0).then(|| ratio(g.sum, g.ms))
}

/// Relay `i`'s charts over the range.
fn relay(h: &mut Html, v: &View, i: usize) {
    let r = &v.relays[i];
    h.raw("<h3><a href=\"")
        .text(super::relays::detail_href(&r.view.id))
        .raw("\">")
        .node(&r.view.row.hostname)
        .raw("</a>");
    if !r.view.connected {
        h.raw(" <span class=\"badge bad\">Offline</span>");
    }
    h.raw("</h3><h4>GitLab work</h4>");
    work(h, v, i);
    h.raw("<h4>Host resources · <a href=\"")
        .text(super::relays::detail_href(&r.view.id))
        .raw("?")
        .text(super::usage::query(v.range))
        .raw("\">Usage page</a></h4>");
    let inventory = r.view.row.inventory.as_ref();
    v.hosts[i].charts(h, &super::usage::Host::relay(inventory));
}

/// Relay `i`'s load and waits over the range.
fn work(h: &mut Html, v: &View, i: usize) {
    if v.stored.is_none() {
        h.raw("<p class=\"empty\">Usage history is unavailable: the relay's load is not ")
            .raw("charted.</p>");
        return;
    }
    let (points, spans) = v.points_of(i);
    if points.iter().all(|p| load(p).is_none()) {
        h.raw("<p class=\"empty\">Nothing reported in the ")
            .text(v.range.heading().to_lowercase())
            .raw(".</p>");
        return;
    }
    let plot = Plot::reaching(v.range, v.now, v.first, v.width, &spans, v.quiet);
    h.raw("<div class=\"charts\">");
    // Configured limits share the count axis with measured load.
    plot.chart(
        h,
        "GitLab jobs held by this relay",
        Scale::AtLeast(1.0),
        Unit::Count,
        &[
            Line::from("Mean held", "s1", &points, |b| {
                load(b).map(|l| ratio(l.jobs, l.ms))
            }),
            Line::from("Most held at once", "s1 peak", &points, |b| {
                load(b).map(|l| f64::from(l.most_jobs))
            }),
            Line::from("Configured job slots", "ref", &points, |b| {
                mean(load(b)?.concurrent)
            }),
        ],
        Some("Jobs taken from GitLab until they are settled, against its concurrent setting."),
    );
    plot.chart(
        h,
        "Job requests in progress",
        Scale::AtLeast(1.0),
        Unit::Count,
        &[
            Line::from("Mean open", "s1", &points, |b| {
                load(b).map(|l| ratio(l.polls, l.ms))
            }),
            Line::from("Most open at once", "s1 peak", &points, |b| {
                load(b).map(|l| f64::from(l.most_polls))
            }),
            Line::from("Configured request slots", "ref", &points, |b| {
                mean(load(b)?.poll_limit)
            }),
        ],
        Some(
            "Job requests in progress, from claiming room on the hub until GitLab answers, \
             against its runners' request concurrency.",
        ),
    );
    let waited = (points.iter().filter_map(load)).filter(|l| l.waiting > 0 || l.queued > 0);
    let note = match waited.map(|l| l.most_wait_secs).max() {
        None => format!(
            "No wait observed in the {}.",
            v.range.heading().to_lowercase()
        ),
        Some(0) => format!(
            "Each wait observed in the {} was under a second.",
            v.range.heading().to_lowercase()
        ),
        Some(secs) => format!(
            "The longest wait observed in the {} was {}.",
            v.range.heading().to_lowercase(),
            duration_text(secs)
        ),
    };
    plot.chart(
        h,
        "Peak work waiting for placement",
        Scale::AtLeast(1.0),
        Unit::Count,
        &[
            Line::from("Queued jobs", "s1 peak", &points, |b| {
                load(b).map(|l| f64::from(l.most_queued))
            }),
            Line::from("Runner requests", "s2 peak", &points, |b| {
                load(b).map(|l| f64::from(l.most_waiting))
            }),
        ],
        Some("The most waiting at once in each interval."),
    );
    // An interval without observed waits has no age to plot.
    let waited = |l: &&RelayLoad| l.most_waiting > 0 || l.most_queued > 0;
    let oldest = [Line::from(
        "Maximum age seen in interval",
        "s1 peak",
        &points,
        |b| load(b).filter(waited).map(|l| l.most_wait_secs as f64),
    )];
    let chart = Chart::new(
        "Oldest active wait observed",
        Scale::AtLeast(1.0),
        Unit::Seconds,
        &oldest,
    )
    .note(Some(&note))
    .empty("No wait observed in this range.");
    plot.draw(h, &chart);
    h.raw("</div>");
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use vk_hub_proto::gitlab::{Heartbeat, Inventory, Report, Runner, RunnerLoad, RunnerReport};

    /// A relay with two runners limited to two requests each. One reports the supplied load,
    /// and GitLab refused the other's token.
    fn row(hostname: &str, concurrent: u32, jobs: u32, requests: u32) -> crate::store::RelayRow {
        let runner = |name: &str| Runner {
            name: name.into(),
            request_concurrency: 2,
            ..Runner::default()
        };
        let state = |name: &str, state| RunnerReport {
            name: name.into(),
            state,
            message: None,
        };
        crate::store::RelayRow {
            hostname: hostname.into(),
            heartbeat_at: Some(crate::now_secs()),
            inventory: Some(Inventory {
                concurrent,
                runners: vec![runner("a"), runner("b")],
                ..Inventory::default()
            }),
            heartbeat: Some(Heartbeat {
                runners: vec![RunnerLoad {
                    name: "a".into(),
                    jobs,
                    requests,
                    ..RunnerLoad::default()
                }],
                ..Heartbeat::default()
            }),
            report: Some(Report {
                runners: vec![
                    state("a", RunnerState::Polling),
                    state("b", RunnerState::TokenRefused),
                ],
                ..Report::default()
            }),
            ..crate::store::RelayRow::default()
        }
    }

    /// Tiles from the relays' rows and sessions now, charts from the history's open minutes;
    /// a relay not in session is neither reporting nor summed.
    #[test]
    fn the_view_shows_the_relays_load() {
        let now_ms = crate::history::now_ms();
        let history = crate::history::History::start(crate::history::Store::memory(), now_ms);
        let db = std::sync::Arc::new(crate::store::Db::open_memory().unwrap());
        let hub = Hub::new(db, None).with_history(history.unwrap());
        let (a, b) = ("a".repeat(32), "b".repeat(32));
        let set = |id: &str, row: crate::store::RelayRow| {
            hub.db.set_raw_relay(id, &serde_json::to_vec(&row).unwrap());
        };
        // A runner awaiting approval is not polling, nor failing.
        let mut ra = row("relay-a", 4, 3, 1);
        ra.report.as_mut().unwrap().runners.push(RunnerReport {
            name: "c".into(),
            state: RunnerState::ServerPending,
            message: None,
        });
        set(&a, ra);
        set(&b, row("relay-b", 8, 8, 4));
        hub.open_session(&a);
        let sample = crate::usage::Sample {
            at: std::time::Instant::now(),
            joined: true,
            span: Duration::from_secs(30),
            cpu: None,
            stall: None,
            disks: Box::default(),
            nics: Box::default(),
            mem_available_mib: None,
            mem_total_mib: None,
            cpus: None,
            admission: None,
            storage: None,
            health: None,
            relay: Some(crate::usage::RelayLoad {
                jobs: 3,
                concurrent: Some(4),
                polls: 1,
                poll_limit: Some(4),
                waiting: 2,
                queued: 1,
                oldest_wait_secs: Some(90),
            }),
        };
        let history = hub.history.as_ref().unwrap();
        history.add_gauges(&Source::relay(&a), &sample, now_ms);
        let html = fragment(&View::read(&hub, Range::Hour).unwrap()).into_string();
        for want in [
            "<span class=\"k\">Relays reporting now</span><span class=\"v\">1 of 2</span>\
             <span class=\"s\">1 not reporting</span>",
            "<span class=\"k\">GitLab jobs held by relays</span><span class=\"v\">3 of 4 \
             slots</span><span class=\"s\">Busiest relay · relay-a, 3 of 4</span>",
            "<span class=\"k\">Job requests in progress now</span><span class=\"v\">1 of 4 \
             request slots</span>",
            "<span class=\"k\">Oldest active placement wait</span><span class=\"v\">Nothing \
             currently waiting</span>",
            "<span class=\"k\">Runners reporting failures</span><span class=\"v\">1 \
             affected</span><span class=\"s\">0 unhealthy · 1 token rejected · on relay-a · 1 \
             awaiting approval</span>",
            &format!("<h3><a href=\"/relay/{a}\">relay-a</a></h3>"),
            &format!("<h3><a href=\"/relay/{b}\">relay-b</a> <span class=\"badge bad\">"),
            "<figcaption>GitLab jobs held by this relay</figcaption>",
            "Mean held <b>3</b>",
            "Configured job slots <b>4</b>",
            "<figcaption>Job requests in progress</figcaption>",
            "Configured request slots <b>4</b>",
            "<figcaption>Peak work waiting for placement</figcaption>",
            "Runner requests <b>2</b>",
            "Queued jobs <b>1</b>",
            "The longest wait observed in the last hour was 1 min 30 s.",
            "<figcaption>Oldest active wait observed (s)</figcaption>",
            "Nothing reported in the last hour.",
        ] {
            assert!(html.contains(want), "{want}: {html}");
        }
    }

    /// A busy relay with a zero limit outranks an idle relay in either order.
    #[test]
    fn a_busy_relay_without_a_limit_is_fuller_than_an_idle_one() {
        let relay = |hostname: &str, concurrent: u32, jobs: u32| Relay {
            view: RelayView {
                id: hostname.into(),
                connected: true,
                server: None,
                row: row(hostname, concurrent, jobs, 0),
            },
            reporting: true,
            waits: RelayWaits::default(),
            open: Vec::new(),
        };
        let (idle, busy) = (relay("idle", 4, 0), relay("busy", 0, 2));
        for relays in [[&idle, &busy], [&busy, &idle]] {
            let u = Use::of(&relays, |r| heartbeat_load(r, true)).unwrap();
            assert_eq!(
                u.sub(),
                "Busiest relay · busy, 2 · 1 relay with no known limit"
            );
            assert_eq!(u.value("slots"), "2");
        }
    }

    #[test]
    fn waits_read_in_a_unit_that_suits_them() {
        assert_eq!(duration_text(0), "0 s");
        assert_eq!(duration_text(119), "1 min 59 s");
        assert_eq!(duration_text(600), "10 min");
        assert_eq!(duration_text(9000), "2 h 30 min");
        assert_eq!(age_text(0), "<1 s");
        assert_eq!(age_text(90), "1 min 30 s");
    }

    /// A clock rollback caps the displayed range at the current minute.
    #[test]
    fn a_view_with_nothing_recorded_reads_and_renders() {
        let now_ms = crate::history::now_ms();
        let ahead = now_ms + 400 * 86_400_000;
        let history = crate::history::History::start(crate::history::Store::memory(), ahead);
        let db = std::sync::Arc::new(crate::store::Db::open_memory().unwrap());
        let hub = Hub::new(db, None).with_history(history.unwrap());
        hub.db.set_raw_relay(
            &"a".repeat(32),
            &serde_json::to_vec(&crate::store::RelayRow::default()).unwrap(),
        );
        for range in Range::ALL {
            let v = View::read(&hub, range).unwrap();
            assert!(
                v.end <= minute_of(crate::history::now_ms()) + 1,
                "{range:?}"
            );
            let html = fragment(&v).into_string();
            assert!(html.contains("Nothing reported in the "), "{html}");
        }
    }
}
