//! Fleet → *Dashboard* at [`PATH`], in views a [`Board`] names: *Compute*, the default,
//! *Storage* ([`super::storage`]), *Relays* ([`super::relay_load`]) and *Hub*
//! ([`super::hub_health`]).
//!
//! *Compute* charts the fleet's CPU, memory, job storage, network and jobs
//! over a [`Range`], or a pool's, as the node *Usage* tab charts a node's
//! ([`crate::history::fleet`]), with how much of the enrolled nodes' time was reported, and
//! how long work that could go there waited to be placed, and why
//! ([`crate::history::waits`]); and the memory the CI jobs that ended there reserved next to
//! what they held ([`crate::history::sizing`]).

use std::sync::Arc;
use std::time::Instant;

use anyhow::Result;
use hyper::body::Incoming;
use hyper::header::{self, HeaderValue};
use hyper::{Request, Response, StatusCode};

use super::fleet::FleetSite;
use super::html::Html;
use super::usage::{
    Chart, Line, Plot, Range, STALE, Scale, Unit, bytes_text, duration_text, interval_text,
    significant, value_text,
};
use super::{Auth, Body, Ui, actions, blocking, decode_form, field, page};
use crate::history::fleet::{Fleet, Grid, NodeUse, Sums};
use crate::history::sizing::{PEAKS, Sizes};
use crate::history::store::{DAY, MINUTES};
use crate::history::waits::{Kind, Kinds, Reason, WAITED};
use crate::history::{Enrolled, MINUTE_MS, Queue, Sizing, minute_of};
use crate::server::Hub;
use crate::store::Role;

/// The page, and its stream's name under `/events/`.
pub(super) const PATH: &str = "/dashboard";
pub(super) const EVENT: &str = "dashboard";

/// The Grafana dashboard charting the hub's metrics as the page charts its history.
pub(super) const GRAFANA_PATH: &str = "/dashboard/grafana-dashboard.json";
pub(super) const GRAFANA: &str = include_str!("../../grafana/fleet-dashboard.json");

const OLD_PATH: &str = "/utilization";

/// A view of the dashboard, as its `view` query value names it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Board {
    /// The nodes' usage, and how long work waited for them.
    #[default]
    Compute,
    /// The registries' stores and load.
    Storage,
    /// The GitLab relays' load against their configured capacity.
    Relays,
    /// The hub's own health.
    Hub,
}

impl Board {
    const ALL: [Board; 4] = [Board::Compute, Board::Storage, Board::Relays, Board::Hub];

    fn param(self) -> &'static str {
        match self {
            Board::Compute => "compute",
            Board::Storage => "storage",
            Board::Relays => "relays",
            Board::Hub => "hub",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Board::Compute => "Compute",
            Board::Storage => "Storage",
            Board::Relays => "Relays",
            Board::Hub => "Hub",
        }
    }

    /// A missing `view` selects the default. An unknown value returns `None`.
    pub(super) fn of(query: Option<&str>) -> Option<Board> {
        let form = decode_form(query.unwrap_or("").as_bytes());
        match field(&form, "view") {
            None => Some(Board::default()),
            Some(v) => Board::ALL.into_iter().find(|b| b.param() == v),
        }
    }

    /// Its address over `range`, the defaults left out.
    pub(super) fn href(self, range: Range) -> String {
        let mut parts = Vec::new();
        if self != Board::default() {
            parts.push(format!("view={}", self.param()));
        }
        if range != Range::Hour {
            parts.push(format!("range={}", range.param()));
        }
        match parts.join("&") {
            q if q.is_empty() => PATH.to_string(),
            q => format!("{PATH}?{q}"),
        }
    }
}

/// Render the toolbar above `body`. View links keep `range`. The caller builds range
/// links so they can preserve view-specific filters.
pub(super) fn board(
    here: Board,
    range: Range,
    range_href: impl Fn(Range) -> String,
    body: &Html,
) -> Html {
    let mut h = Html::new();
    let link = |h: &mut Html, href: String, label: &'static str, current: bool| {
        h.raw("<a href=\"")
            .text(href)
            .raw("\"")
            .raw(if current {
                " aria-current=\"page\""
            } else {
                ""
            })
            .raw(">")
            .raw(label)
            .raw("</a>");
    };
    h.raw("<div class=\"board-bar\"><nav class=\"ranges\" aria-label=\"Dashboard views\">");
    for b in Board::ALL {
        link(&mut h, b.href(range), b.label(), b == here);
    }
    h.raw("</nav><nav class=\"ranges\" aria-label=\"Usage range\">");
    for r in Range::ALL {
        link(&mut h, range_href(r), r.param(), r == range);
    }
    h.raw("</nav></div>").html(body);
    h
}

/// What the page shows: a range, a pool or the whole fleet, and the nodes' order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Query {
    pub(super) range: Range,
    pub(super) pool: Option<String>,
    pub(super) sort: Sort,
}

/// What the nodes are ranked by.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Sort {
    /// CPU busy on average, highest first.
    #[default]
    Busy,
    /// CPU busy at its peak, highest first.
    Peak,
    /// The least memory available, lowest first.
    Free,
    /// The most time stalled on any of CPU, memory and I/O, highest first.
    Stall,
    /// Coverage, lowest first.
    Coverage,
    /// Name.
    Node,
}

impl Sort {
    const ALL: [Sort; 6] = [
        Sort::Busy,
        Sort::Peak,
        Sort::Free,
        Sort::Stall,
        Sort::Coverage,
        Sort::Node,
    ];

    fn param(self) -> &'static str {
        match self {
            Sort::Busy => "busy",
            Sort::Peak => "peak",
            Sort::Free => "free",
            Sort::Stall => "stall",
            Sort::Coverage => "coverage",
            Sort::Node => "node",
        }
    }
}

impl Query {
    /// The query `query` names; `None` for a value it does not know.
    pub(super) fn of(query: Option<&str>) -> Option<Query> {
        let form = decode_form(query.unwrap_or("").as_bytes());
        // A value given that does not decode names nothing.
        let given = (query.unwrap_or("").split('&'))
            .filter_map(|kv| kv.split('=').next())
            .filter(|k| ["range", "pool", "sort"].contains(k));
        for key in given {
            field(&form, key)?;
        }
        let pool = match field(&form, "pool") {
            None | Some("") => None,
            Some(p) if crate::store::valid_name(p) => Some(p.to_string()),
            Some(_) => return None,
        };
        let sort = match field(&form, "sort") {
            None => Sort::default(),
            Some(v) => Sort::ALL.into_iter().find(|s| s.param() == v)?,
        };
        Some(Query {
            range: Range::of(field(&form, "range"))?,
            pool,
            sort,
        })
    }

    /// Its query string, without the `?`, its defaults left out.
    pub(super) fn string(&self) -> String {
        let mut parts = Vec::new();
        if self.range != Range::Hour {
            parts.push(format!("range={}", self.range.param()));
        }
        if let Some(pool) = &self.pool {
            parts.push(format!("pool={pool}"));
        }
        if self.sort != Sort::default() {
            parts.push(format!("sort={}", self.sort.param()));
        }
        parts.join("&")
    }

    /// The page's address for this query.
    fn href(&self) -> String {
        match self.string() {
            q if q.is_empty() => PATH.to_string(),
            q => format!("{PATH}?{q}"),
        }
    }
}

/// Redirect old page and Grafana download links. The page retains valid range, pool and
/// sort settings. An invalid value for any of those settings resets all three to defaults.
pub(super) fn moved(path: &str, query: Option<&str>) -> Option<String> {
    match path.strip_prefix(OLD_PATH)? {
        "" => Some(Query::of(query).map_or_else(|| PATH.to_string(), |q| q.href())),
        "/grafana-dashboard.json" => Some(GRAFANA_PATH.to_string()),
        _ => None,
    }
}

/// What the page charts, as of when it was read.
pub(super) struct View {
    query: Query,
    /// Every pool a node is in now or stood in over the range.
    pools: Vec<String>,
    grid: Grid,
    /// Now on the hub's wall clock, in minutes since the epoch: where the charts end.
    now: f64,
    /// Where the range's rows may start and where it ends, in milliseconds since the epoch.
    from_ms: u64,
    to_ms: u64,
    /// `None` when the hub keeps no history.
    fleet: Option<Arc<Fleet>>,
    /// The jobs and runner requests waiting now in the pool shown.
    queues: (Queue, Queue),
    /// The CI jobs that ended over the last [`View::sizing_days`]; `None` when the hub keeps
    /// no history.
    sizing: Option<Sizing>,
    sizing_days: u32,
    /// The nodes in the pool now, and how many of them reported in the last minute.
    enrolled: usize,
    reporting: usize,
    /// Every node enrolled.
    roster: Vec<Member>,
    /// The nodes no longer enrolled that have usage history.
    removed: Vec<String>,
    /// The lanes with waits, as the *Lanes* page names them, by [`crate::policy::LaneId::param`].
    lanes: std::collections::HashMap<String, String>,
    /// Whether an operator reads the page.
    operator: bool,
}

/// A node enrolled, as the ranking names it.
struct Member {
    id: String,
    hostname: String,
    pools: Vec<String>,
    cpus: Option<u32>,
    /// The node's last reported limit on total job vCPUs, if available.
    cpu_budget: Option<u32>,
    /// Whether it is in the pool shown now.
    in_pool: bool,
}

impl View {
    /// The usage `query` asks for, as of now; the removed nodes with history too for an
    /// `operator`.
    pub(super) fn read(hub: &Hub, query: Query, operator: bool) -> Result<View> {
        let rows = hub.db.nodes()?;
        let now = Instant::now();
        let now_ms = crate::history::now_ms();
        let pool = query.pool.as_deref();
        let in_pool: Vec<_> = (rows.iter())
            .filter(|(_, r)| pool.is_none_or(|p| r.pools.iter().any(|q| q == p)))
            .collect();
        let reporting = (in_pool.iter())
            .filter(|(id, _)| {
                (hub.usage.latest(&crate::usage::Source::node(id)))
                    .is_some_and(|at| now.saturating_duration_since(at) < STALE)
            })
            .count();
        // Read before the ended waits so a wait ending in between counts at least once.
        let queues = (hub.history.as_ref())
            .map(|h| h.queues(pool, now))
            .unwrap_or_default();
        let (grid, from_ms, to_ms, fleet) = match query.range.history() {
            // The minutes closed, and those still open as they would close now.
            None => {
                // From the start of the minute an hour ago: its bucket is whole.
                let from =
                    minute_of(now_ms.saturating_sub(u64::from(query.range.minutes()) * MINUTE_MS));
                let from_ms = u64::from(from) * MINUTE_MS;
                let grid = Grid {
                    from,
                    to: minute_of(now_ms) + 1,
                    width: 1,
                    period: 1,
                };
                let fleet = match &hub.history {
                    Some(history) => {
                        let enrolled = (rows.iter())
                            .map(|(id, r)| (id.clone(), Enrolled::of(r)))
                            .collect();
                        // The minutes open first, then those closed before them: a minute
                        // closing meanwhile is in neither until written, never in both.
                        let open = history.open(&enrolled, now_ms);
                        let mut fleet = (*history.fleet(pool, &MINUTES, grid, open.first)?).clone();
                        for (minute, id, b) in &open.rows {
                            fleet.add(grid, *minute, 1, id, b, pool);
                        }
                        for (minute, waits) in &open.waits {
                            fleet.add_waits(grid, *minute, 1, waits, pool);
                        }
                        Some(Arc::new(fleet))
                    }
                    None => None,
                };
                (grid, from_ms, now_ms, fleet)
            }
            Some((minutes, tier, width)) => {
                let from = minute_of(now_ms).saturating_sub(minutes);
                let to = hub.history.as_ref().map_or(from, |h| h.open_from());
                let grid = Grid {
                    from,
                    to,
                    width,
                    // The busiest minute over a day; percentiles of the tier's own over more.
                    period: if query.range == Range::Day {
                        1
                    } else {
                        tier.minutes
                    },
                };
                let fleet = match &hub.history {
                    Some(history) => Some(history.fleet(pool, tier, grid, grid.to)?),
                    None => None,
                };
                let from_ms = u64::from(from - from % tier.minutes) * MINUTE_MS;
                (grid, from_ms, u64::from(to) * MINUTE_MS, fleet)
            }
        };
        let sizing_days = match query.range {
            Range::Hour | Range::Day | Range::Week => 7,
            Range::Month | Range::Year => 30,
        };
        let today = minute_of(now_ms) / DAY;
        let sizing = match &hub.history {
            Some(history) => {
                Some(history.sizing(pool, (today + 1).saturating_sub(sizing_days), today + 1)?)
            }
            None => None,
        };
        let mut pools: Vec<String> = rows.iter().flat_map(|(_, r)| r.pools.clone()).collect();
        pools.extend(fleet.iter().flat_map(|f| f.pools.iter().cloned()));
        pools.extend(sizing.iter().flat_map(|s| s.pools.iter().cloned()));
        pools.sort();
        pools.dedup();
        let removed = match &hub.history {
            Some(history) if operator => {
                let ids: std::collections::HashSet<&str> =
                    rows.iter().map(|(id, _)| id.as_str()).collect();
                history.removed(|id| ids.contains(id))?
            }
            _ => Vec::new(),
        };
        let ids = (fleet.iter())
            .flat_map(|f| f.lanes.keys().flatten())
            .filter_map(|l| crate::policy::LaneId::parse(l));
        let ids: Vec<_> = ids.collect();
        let lanes = match ids.is_empty() {
            true => Default::default(),
            false => super::lanes::labels(hub, ids)?,
        };
        let roster = (rows.iter())
            .map(|(id, r)| Member {
                id: id.clone(),
                hostname: r.hostname.clone(),
                pools: r.pools.clone(),
                cpus: r.inventory.as_ref().map(|i| i.hardware.cpus),
                cpu_budget: (r.heartbeat.as_ref())
                    .and_then(|h| h.admission.as_ref())
                    .and_then(|a| a.cpu_budget),
                in_pool: pool.is_none_or(|p| r.pools.iter().any(|q| q == p)),
            })
            .collect();
        Ok(View {
            query,
            pools,
            grid,
            now: now_ms as f64 / MINUTE_MS as f64,
            from_ms,
            to_ms,
            fleet,
            queues,
            sizing,
            sizing_days,
            enrolled: in_pool.len(),
            reporting,
            roster,
            removed,
            lanes,
            operator,
        })
    }
}

/// `GET /dashboard[?range=…&pool=…]`.
pub(super) async fn get(
    query: Option<&str>,
    auth: &Auth,
    hub: &Arc<Hub>,
) -> Result<Response<Body>> {
    let Some(query) = Query::of(query) else {
        return Ok(super::message(
            StatusCode::NOT_FOUND,
            "No such range, pool or order.",
        ));
    };
    let csrf = (auth.session.role >= Role::Operator).then_some(auth.csrf.as_str());
    let hub = hub.clone();
    let operator = csrf.is_some();
    let view = blocking(move || View::read(&hub, query, operator)).await?;
    let mut main = Html::new();
    if operator {
        // Outside the live fragment, so an update never clears what an action said.
        main.raw("<div id=\"flash\"></div>");
    }
    main.raw("<div id=\"utilization\" hx-ext=\"sse\" sse-connect=\"/events/")
        .raw(EVENT);
    let q = view.query.string();
    if !q.is_empty() {
        main.raw("?").text(&q);
    }
    main.raw("\" sse-swap=\"")
        .raw(EVENT)
        .raw("\">")
        .html(&fragment(&view, csrf))
        .raw("</div><p class=\"sub\">Prometheus can scrape these figures from the hub's ")
        .raw("<code>/v1/metrics</code> with an API key of scope <code>metrics</code>. <a href=\"")
        .raw(GRAFANA_PATH)
        .raw("\" download>Download the Grafana dashboard</a> to chart them.</p>");
    let query = view.query.clone();
    let main = board(
        Board::Compute,
        query.range,
        |range| {
            Query {
                range,
                ..query.clone()
            }
            .href()
        },
        &main,
    );
    Ok(page(super::fleet::layout("Dashboard", PATH, auth, &main)))
}

/// `GET /dashboard/grafana-dashboard.json`: the Grafana dashboard, as a file to import.
pub(super) fn grafana() -> Response<Body> {
    let mut resp = Response::new(Body::from(GRAFANA.as_bytes()));
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"vk-hub-fleet-dashboard.json\""),
    );
    resp
}

/// What `/events/dashboard[?query]` renders: the page's fragment, with the purge forms of
/// an operator's session of CSRF token `csrf`.
pub(super) fn live_render(
    hub: &Arc<Hub>,
    query: Query,
    csrf: Option<String>,
) -> super::sse::Render {
    let hub = hub.clone();
    Arc::new(move || {
        let view = View::read(&hub, query.clone(), csrf.is_some())?;
        Ok(fragment(&view, csrf.as_deref()).into_string())
    })
}

/// Links to each pool, marking the current one.
fn filters(h: &mut Html, view: &View) {
    let link = |h: &mut Html, q: Query, label: &str, here: bool| {
        h.raw("<a href=\"")
            .text(q.href())
            .raw("\"")
            .raw(if here { " aria-current=\"page\"" } else { "" })
            .raw(">")
            .text(label)
            .raw("</a>");
    };
    if !view.pools.is_empty() || view.query.pool.is_some() {
        h.raw("<nav class=\"ranges\" aria-label=\"Pool\">");
        let all = Query {
            pool: None,
            ..view.query.clone()
        };
        link(h, all, "All nodes", view.query.pool.is_none());
        let mut pools = view.pools.clone();
        if let Some(p) = &view.query.pool
            && !pools.contains(p)
        {
            pools.push(p.clone());
        }
        for p in pools {
            let here = view.query.pool.as_ref() == Some(&p);
            let q = Query {
                pool: Some(p.clone()),
                ..view.query.clone()
            };
            link(h, q, &format!("pool {p}"), here);
        }
        h.raw("</nav>");
    }
}

/// Show mean reserved vCPUs per core and the reported limit per core. Include the
/// covered and total core counts when only some known cores have a limit.
fn per_core(
    reserved: Option<f64>,
    nodes: impl Iterator<Item = (Option<u32>, Option<u32>)>,
) -> Option<String> {
    let (mut cores, mut limited, mut limited_cores) = (0u64, 0u64, 0u64);
    for (c, budget) in nodes {
        let c = u64::from(c.unwrap_or(0));
        cores += c;
        if let Some(b) = budget
            && c > 0
        {
            (limited, limited_cores) = (limited + u64::from(b), limited_cores + c);
        }
    }
    let mut sub = Vec::new();
    if let Some(n) = reserved {
        sub.push(format!("{} per core", ratio_text(n)));
    }
    if limited_cores > 0 {
        let limit = ratio_text(limited as f64 / limited_cores as f64);
        sub.push(if limited_cores < cores {
            format!("limit {limit} per core on {limited_cores} of {cores} cores")
        } else {
            format!("limit {limit} per core")
        });
    }
    (!sub.is_empty()).then(|| sub.join(" · "))
}

/// Format up to two decimals without trailing zeros. Show positive values below 0.01 as `<0.01`.
fn ratio_text(v: f64) -> String {
    if v > 0.0 && v < 0.01 {
        return "<0.01".to_string();
    }
    let s = format!("{v:.2}");
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// GiB, or TiB from 1024 GiB on, of MiB `of`; `with` is read in the same unit.
fn pair(with: f64, of: f64) -> String {
    let (per, unit) = if of >= 1024.0 * 1024.0 {
        (1024.0 * 1024.0, "TiB")
    } else {
        (1024.0, "GiB")
    };
    format!(
        "{} of {}",
        significant(with / per),
        value_text(of / per, unit)
    )
}

/// Bytes in a MiB.
const MIB: f64 = (1u64 << 20) as f64;

fn pct(share: f64) -> String {
    value_text(share * 100.0, "%")
}

fn fragment(v: &View, csrf: Option<&str>) -> Html {
    let mut h = Html::new();
    filters(&mut h, v);
    usage(&mut h, v);
    if let Some(sizing) = &v.sizing {
        job_sizing(&mut h, v.sizing_days, sizing);
    }
    if let Some(csrf) = csrf {
        removed(&mut h, &v.removed, csrf);
    }
    h
}

/// The tiles, charts and ranking, or a line saying there is nothing to show.
fn usage(h: &mut Html, v: &View) {
    let range = v.query.range;
    h.raw("<section><h2>").raw(range.heading()).raw("</h2>");
    let none = Fleet::default();
    let Some(fleet) = &v.fleet else {
        h.raw("<div class=\"tiles\">");
        reporting_tile(h, v, None);
        h.raw("</div><p class=\"empty\">Usage history is unavailable.</p>");
        ranking(h, v, &none);
        h.raw("</section>");
        return;
    };
    let t = &fleet.total;
    if t.enrolled_ms == 0 && t.reported_ms == 0 && fleet.waits == Kinds::default() {
        // Work can be waiting before any usage is recorded.
        h.raw("<div class=\"tiles\">");
        wait_tile(h, "Job wait", &fleet.waits.jobs, v.queues.0, JOBS);
        let requests = &fleet.waits.requests;
        wait_tile(h, "Runner request wait", requests, v.queues.1, REQUESTS);
        reporting_tile(h, v, None);
        h.raw("</div><p class=\"empty\">No usage recorded in the ")
            .text(range.heading().to_lowercase())
            .raw(".</p>");
        ranking(h, v, fleet);
        h.raw("</section>");
        return;
    }
    // Averages over the range are over the time it has rows for.
    let since = fleet
        .since
        .map_or(v.from_ms, |s| (u64::from(s) * MINUTE_MS).max(v.from_ms));
    let span = v.to_ms.saturating_sub(since).max(1) as f64;
    let avg = |n: u64| n as f64 / span;
    tiles(h, v, fleet, avg);

    let first = v.grid.first();
    let spans: Vec<_> = fleet.points.iter().map(|(_, s)| *s).collect();
    let mut plot = Plot::points(range, v.now, first, v.grid.width, &spans);
    plot.latest = fleet.points.iter().rposition(|(s, _)| s.reported_ms > 0);
    let point_ms: Vec<u64> = (0..fleet.points.len())
        .map(|i| v.grid.point_ms(i, v.from_ms, v.to_ms))
        .collect();
    let indices: Vec<usize> = (0..fleet.points.len()).collect();
    // Each point's mean of `n`, where `measured` says it was measured for any time.
    let mean = |i: &usize, n: fn(&Sums) -> u64, measured: fn(&Sums) -> u64| {
        let (s, span) = &fleet.points[*i];
        span.as_ref()?;
        let ms = point_ms[*i];
        (measured(s) > 0 && ms > 0).then(|| n(s) as f64 / ms as f64)
    };
    let line = |label: &'static str,
                class: &'static str,
                n: fn(&Sums) -> u64,
                measured: fn(&Sums) -> u64,
                k: f64| {
        Line::from(label, class, &indices, |i| {
            mean(i, n, measured).map(|m| m * k)
        })
    };
    // The waits' points: those with rows of nodes or of waits, a minute with no wait row
    // having none.
    let wait_spans: Vec<_> = (fleet.points.iter().zip(&fleet.wait_points))
        .map(|((_, a), (_, b))| match (a, b) {
            (Some((s, e)), Some((t, f))) => Some(((*s).min(*t), (*e).max(*f))),
            (a, b) => a.or(*b),
        })
        .collect();
    let wait_plot = Plot::points(range, v.now, first, v.grid.width, &wait_spans);
    let coverage = t.coverage().map(|c| {
        format!(
            "Interval means across the nodes that reported: {} of enrolled node-time.",
            pct(c)
        )
    });
    let note = coverage.as_deref();
    let cpu: fn(&Sums) -> u64 = |s| s.cpu_ms;
    let jobs: fn(&Sums) -> u64 = |s| s.jobs_ms;
    let mem: fn(&Sums) -> u64 = |s| s.mem_ms;
    h.raw("<div class=\"charts\">");
    // Zero reporting is measurable whenever enrolled node-time is positive.
    let reported = [Line::from("Reporting coverage", "s1", &indices, |&i| {
        let (s, span) = &fleet.points[i];
        span.as_ref()?;
        (s.enrolled_ms > 0).then(|| s.reported_ms as f64 / s.enrolled_ms as f64 * 100.0)
    })];
    let chart = Chart::new(
        "Node reporting",
        Scale::Fixed(100.0),
        Unit::Percent,
        &reported,
    )
    .note(Some(
        "Node-time reported over node-time enrolled, in each interval.",
    ))
    .empty("No nodes enrolled in this range.");
    // Its latest interval is the latest with nodes enrolled, even if none reported.
    let mut coverage_plot = Plot::points(range, v.now, first, v.grid.width, &spans);
    coverage_plot.latest =
        (fleet.points.iter()).rposition(|(s, span)| span.is_some() && s.enrolled_ms > 0);
    coverage_plot.draw(h, &chart);
    plot.chart(
        h,
        "CPU",
        Scale::Fit,
        Unit::Of("cores"),
        &[
            line("Busy cores · mean", "s1", |s| s.busy_core_ms, cpu, 1.0),
            line(
                "Reserved vCPUs · mean",
                "s2",
                |s| s.vcpus,
                |s| s.vcpus_ms,
                1.0,
            ),
            line("Online cores", "ref", |s| s.online_core_ms, cpu, 1.0),
            line(
                "Eligible cores",
                "ref ref2",
                |s| s.eligible_core_ms,
                cpu,
                1.0,
            ),
        ],
        note,
    );
    wait_charts(h, v, fleet, &wait_plot, &wait_spans);
    let gib = (1u64 << 20) as f64;
    plot.chart(
        h,
        "Memory",
        Scale::Fit,
        Unit::Bytes,
        &[
            line("Host memory used", "s1", |s| s.mem_used, mem, gib),
            line("Job memory reserved", "s2", |s| s.mem_committed, jobs, gib),
            line("Reported host memory", "ref", |s| s.mem_total, mem, gib),
        ],
        note,
    );
    let disk: fn(&Sums) -> u64 = |s| s.disk_ms;
    plot.chart(
        h,
        "Disk I/O",
        Scale::Fit,
        Unit::BytesPerS,
        &[
            line("Read", "s1", |s| s.read_bytes, disk, 1000.0),
            line("Write", "s2", |s| s.write_bytes, disk, 1000.0),
        ],
        note,
    );
    let nic: fn(&Sums) -> u64 = |s| s.nic_ms;
    plot.chart(
        h,
        "Network",
        Scale::Fit,
        Unit::BytesPerS,
        &[
            line("Received", "s1", |s| s.rx_bytes, nic, 1000.0),
            line("Sent", "s2", |s| s.tx_bytes, nic, 1000.0),
        ],
        note,
    );
    plot.chart(
        h,
        "Jobs",
        Scale::Fit,
        Unit::Count,
        &[
            line("Running · mean", "s1", |s| s.running, jobs, 1.0),
            line("Waiting on node · mean", "s2", |s| s.waiting, jobs, 1.0),
        ],
        note,
    );
    h.raw("</div>");
    lanes(h, v, fleet);
    ranking(h, v, fleet);
    h.raw("</section>");
}

/// The figures over the whole range, `avg` the mean over its time of a sum.
fn tiles(h: &mut Html, v: &View, fleet: &Fleet, avg: impl Fn(u64) -> f64) {
    let t = &fleet.total;
    h.raw("<div class=\"tiles\">");
    let peak = match v.query.range {
        Range::Hour | Range::Day => fleet
            .busiest()
            .map(|b| format!("Busiest minute {}", pct(b))),
        Range::Week | Range::Month => fleet
            .p95()
            .map(|p| format!("95th percentile of 15-min means {}", pct(p))),
        Range::Year => fleet
            .p95()
            .map(|p| format!("95th percentile of 6-hour means {}", pct(p))),
    };
    const MEAN: Option<&str> = Some("Mean over the range");
    tile(
        h,
        "CPU busy",
        &t.busy().map_or("–".to_string(), pct),
        peak.as_deref(),
        MEAN,
    );
    let unavailable = Some("Budget unavailable");
    let vcpus = (t.vcpus_ms > 0).then(|| avg(t.vcpus));
    let members = (v.roster.iter())
        .filter(|m| m.in_pool)
        .map(|m| (m.cpus, m.cpu_budget));
    let sub = per_core(t.vcpus_per_core(), members);
    let reserved = Some("Reserved by jobs; mean over the range");
    tile(
        h,
        "CPU reserved",
        &vcpus.map_or("–".to_string(), |n| format!("{} vCPUs", significant(n))),
        sub.as_deref(),
        reserved,
    );
    if t.mem_budget > 0 {
        tile(
            h,
            "Memory reserved",
            &pair(avg(t.mem_committed_budgeted), avg(t.mem_budget)),
            Some(&format!(
                "{} of reported budget",
                pct(t.mem_committed_budgeted as f64 / t.mem_budget as f64)
            )),
            reserved,
        );
    } else {
        let value = (t.jobs_ms > 0).then(|| bytes_text(avg(t.mem_committed) * MIB));
        tile(
            h,
            "Memory reserved",
            value.as_deref().unwrap_or("–"),
            unavailable,
            reserved,
        );
    }
    let lowest = t.least_available.map(|l| {
        format!(
            "Lowest available on any node · {}",
            bytes_text(l as f64 * MIB)
        )
    });
    tile(
        h,
        "Host memory used",
        &if t.mem_total > 0 {
            pair(avg(t.mem_used), avg(t.mem_total))
        } else {
            "–".to_string()
        },
        lowest.as_deref(),
        MEAN,
    );
    wait_tile(h, "Job wait", &fleet.waits.jobs, v.queues.0, JOBS);
    wait_tile(
        h,
        "Runner request wait",
        &fleet.waits.requests,
        v.queues.1,
        REQUESTS,
    );
    reporting_tile(h, v, t.coverage());
    h.raw("</div>");
}

fn tile(h: &mut Html, key: &str, value: &str, sub: Option<&str>, tip: Option<&str>) {
    h.raw("<div class=\"tile\"");
    if let Some(tip) = tip {
        h.raw(" title=\"").text(tip).raw("\"");
    }
    h.raw("><span class=\"k\">")
        .text(key)
        .raw("</span><span class=\"v\">")
        .text(value)
        .raw("</span>");
    if let Some(sub) = sub {
        h.raw("<span class=\"s\">").text(sub).raw("</span>");
    }
    h.raw("</div>");
}

/// Show the mean recorded wait, or the count if all durations are missing.
/// If no waits ended in the range, show the current queue.
fn wait_tile(h: &mut Html, key: &str, k: &Kind, waiting: Queue, noun: Noun) {
    let n = k.ended_count();
    if n == 0 {
        let tip = Some("No waits ended in this range");
        match waiting.count {
            0 => tile(h, key, "None", None, tip),
            count => {
                let oldest = format!(
                    "oldest {}",
                    duration_text(waiting.oldest_ms as f64 / 1000.0)
                );
                tile(h, key, &format!("{count} waiting"), Some(&oldest), tip);
            }
        }
        return;
    }
    let mut tip = match k.p95() {
        Some(Some(secs)) => format!("95th percentile up to {}", duration_text(secs as f64)),
        _ => format!(
            "95th percentile over {}",
            duration_text(WAITED[WAITED.len() - 1] as f64)
        ),
    };
    let mut parts = Vec::new();
    let value = match k.exact {
        0 => {
            tip.push_str("; no exact durations recorded");
            counted(n, noun)
        }
        exact => {
            tip.insert_str(0, "Mean wait; ");
            if exact < n {
                tip.push_str(&format!(
                    ". Mean and max of {exact} of {n} waits; older ones have no exact duration"
                ));
            }
            parts.push(format!(
                "max {}",
                duration_text(k.longest_ended_ms as f64 / 1000.0)
            ));
            parts.push(counted(n, noun));
            duration_text(k.exact_ms as f64 / exact as f64 / 1000.0)
        }
    };
    h.raw("<div class=\"tile\" title=\"")
        .text(tip)
        .raw("\"><span class=\"k\">")
        .text(key)
        .raw("</span><span class=\"v\">")
        .text(value)
        .raw("</span>");
    if !parts.is_empty() || k.timed_out > 0 {
        h.raw("<span class=\"s\">").text(parts.join(" · "));
        if k.timed_out > 0 {
            if !parts.is_empty() {
                h.raw(" · ");
            }
            h.raw("<span class=\"bad\">")
                .text(k.timed_out)
                .raw(" timed out</span>");
        }
        h.raw("</span>");
    }
    h.raw("</div>");
}

/// Current reporting and enrolled node counts, with reporting coverage over the selected range if known.
fn reporting_tile(h: &mut Html, v: &View, coverage: Option<f64>) {
    h.raw("<div class=\"tile\"><span class=\"k\">Nodes reporting now</span><span class=\"v\">")
        .text(format!("{} of {}", v.reporting, v.enrolled))
        .raw("</span>");
    let missing = v.enrolled.saturating_sub(v.reporting);
    if missing > 0 {
        h.raw("<span class=\"s\">")
            .text(format!("{missing} missing recent usage"))
            .raw("</span>");
    }
    if let Some(c) = coverage {
        h.raw("<span class=\"s\">")
            .text(format!("{} of enrolled node-time reported", pct(c)))
            .raw("</span>");
    }
    h.raw("</div>");
}

/// Singular and plural labels, in that order.
type Noun = (&'static str, &'static str);
const JOBS: Noun = ("job", "jobs");
const REQUESTS: Noun = ("request", "requests");

fn counted(n: u64, (one, many): Noun) -> String {
    match n {
        1 => format!("1 {one}"),
        n => format!("{n} {many}"),
    }
}

/// Mean and longest completed wait if all have durations, else how many have one, if any.
fn lengths(k: &Kind) -> String {
    match k.ended_ms() {
        Some((mean, max)) => format!(
            "mean {} · max {}",
            duration_text(mean / 1000.0),
            duration_text(max as f64 / 1000.0)
        ),
        None if k.exact == 0 => "durations not recorded".to_string(),
        None => format!(
            "durations recorded for {} of {} waits",
            k.exact,
            k.ended_count()
        ),
    }
}

/// Completed waits, e.g. `12 jobs · mean 8 s · max 42 s`. Returns `None` if no waits ended.
fn ended(k: &Kind, noun: Noun) -> Option<String> {
    let n = k.ended_count();
    (n > 0).then(|| format!("{} · {}", counted(n, noun), lengths(k)))
}

/// Interval width in whole hours or minutes.
fn width_text(width: u32) -> String {
    match width {
        w if w % 60 == 0 => format!("{}-hour", w / 60),
        w => format!("{w}-minute"),
    }
}

/// Mean and longest completed waits per interval, plus each reason's share of job waiting time.
/// Runner requests get a chart if any finished waiting. `spans` identifies intervals with rows.
fn wait_charts(h: &mut Html, v: &View, fleet: &Fleet, plot: &Plot, spans: &[Option<(u32, u32)>]) {
    let points: Vec<usize> = (0..fleet.points.len()).collect();
    let width = v.grid.width;
    let start = |i: usize| v.grid.first() + i as u32 * width;
    let pool_note = v.query.pool.as_ref().map(|_| {
        " Only work whose placement or lane names this pool, which may also count in \
                 other pools. Work allowed on any node counts only under All nodes."
    });
    for (title, kind, noun, empty) in [
        (
            "Job wait time",
            (|k: &Kinds| &k.jobs) as fn(&Kinds) -> &Kind,
            JOBS,
            "No job finished waiting in this range.",
        ),
        ("Runner request wait", |k: &Kinds| &k.requests, REQUESTS, ""),
    ] {
        if empty.is_empty() && kind(&fleet.waits).ended_count() == 0 {
            continue;
        }
        let at = |i: usize| spans[i].and(Some(kind(&fleet.wait_points[i].0)));
        let lines = [
            Line::from("Mean wait", "s1", &points, |&i| {
                Some(at(i)?.ended_ms()?.0 / 1000.0)
            }),
            Line::from("Longest wait", "s1 peak", &points, |&i| {
                Some(at(i)?.ended_ms()?.1 as f64 / 1000.0)
            }),
        ];
        let details: Vec<Option<String>> = (points.iter())
            .map(|&i| {
                let text = ended(at(i)?, noun)?;
                Some(format!("{}: {text}", interval_text(start(i), width)))
            })
            .collect();
        let note = format!(
            "{} placed or timed out in each {} interval, each wait from queueing to its end.{}",
            if noun == JOBS {
                "Jobs"
            } else {
                "Runner requests"
            },
            width_text(width),
            pool_note.unwrap_or("")
        );
        // Older rows count completed waits without recording their durations.
        let all = kind(&fleet.waits);
        let empty = match all.ended_count() {
            0 => empty,
            _ if all.exact == 0 => "The lengths of these waits were not recorded.",
            _ => "No interval has the lengths of all its waits recorded.",
        };
        let chart = Chart::new(title, Scale::Fit, Unit::Seconds, &lines)
            .note(Some(&note))
            .empty(empty)
            .details(&details);
        plot.draw(h, &chart);
    }

    let shown: Vec<(usize, Reason)> = (Reason::ALL.into_iter().enumerate())
        .filter(|(i, _)| fleet.waits.jobs.ms[*i] > 0)
        .collect();
    let jobs = |i: usize| spans[i].and(Some(&fleet.wait_points[i].0.jobs));
    let layers: Vec<Line> = (shown.iter())
        .map(|&(r, reason)| {
            Line::from(reason.label(), CLASSES[r], &points, move |&i| {
                let k = jobs(i)?;
                let all = k.total_ms();
                (all > 0).then(|| k.ms[r] as f64 / all as f64 * 100.0)
            })
        })
        .collect();
    let details: Vec<Option<String>> = (points.iter())
        .map(|&i| {
            let k = jobs(i)?;
            let all = k.total_ms();
            let when = interval_text(start(i), width);
            if all == 0 {
                return Some(format!("{when}: no queued-job waiting time"));
            }
            let parts: Vec<String> = (Reason::ALL.iter().zip(k.ms))
                .filter(|(_, ms)| *ms > 0)
                .map(|(r, ms)| {
                    format!(
                        "{} {} ({})",
                        r.label(),
                        super::usage::percent_text(ms as f64 / all as f64 * 100.0),
                        duration_text(ms as f64 / 1000.0)
                    )
                })
                .collect();
            Some(format!("{when}: {}", parts.join(" · ")))
        })
        .collect();
    let note = format!(
        "Share of the time queued jobs spent waiting in each {} interval, jobs still waiting \
         included.{}",
        width_text(width),
        pool_note.unwrap_or("")
    );
    let chart = Chart::new("Wait reasons", Scale::Fixed(100.0), Unit::Percent, &layers)
        .note(Some(&note))
        .empty("No queued job waited in this range.")
        .details(&details)
        .rows(Reason::ALL.len());
    plot.stacked(h, &chart);
}

/// Each reason's classes in `ui.css`, in [`Reason::ALL`]'s order.
const CLASSES: [&str; Reason::ALL.len()] = ["s1", "s2", "s3", "s4", "s5", "s6", "s7"];

/// The lanes whose queued jobs or runner requests waited, most waited first, each named as
/// the *Lanes* page names it, leading an operator to its form there, with why its jobs waited
/// most leading to the page's live view.
fn lanes(h: &mut Html, v: &View, fleet: &Fleet) {
    let mut rows: Vec<_> = (fleet.lanes.iter())
        .filter(|(_, k)| {
            [&k.jobs, &k.requests]
                .iter()
                .any(|k| k.total_ms() > 0 || k.longest_ms > 0 || k.ended_count() > 0)
        })
        .collect();
    if rows.is_empty() {
        return;
    }
    let key = |k: &Kinds| {
        (
            k.jobs.timed_out,
            k.jobs.longest_ended_ms,
            k.jobs.total_ms(),
            k.requests.total_ms(),
        )
    };
    rows.sort_by(|(a, x), (b, y)| key(y).cmp(&key(x)).then(a.cmp(b)));
    h.raw("<h3>Placement waits by lane</h3>")
        .raw("<p class=\"sub\">Most job timeouts first, then the longest recorded job wait.</p>")
        .raw("<table class=\"grid\"><thead><tr><th>Lane</th>")
        .raw("<th>Jobs that waited</th><th>Main reason by waiting time</th>")
        .raw("<th class=\"num\">Timed out</th>")
        .raw("<th>Runner requests that waited</th></tr></thead><tbody>");
    for (lane, k) in rows {
        h.raw("<tr><td>");
        match lane.as_deref().and_then(crate::policy::LaneId::parse) {
            Some(id) => {
                let param = id.param();
                let name = v
                    .lanes
                    .get(&param)
                    .cloned()
                    .unwrap_or_else(|| id.to_string());
                if v.operator {
                    h.raw("<a href=\"")
                        .text(super::lanes::edit_href(&id))
                        .raw("\">")
                        .text(name)
                        .raw("</a>");
                } else {
                    h.text(name);
                }
            }
            None => {
                h.raw("Other lanes");
            }
        }
        let most = (Reason::ALL.into_iter().zip(k.jobs.ms))
            .filter(|(_, ms)| *ms > 0)
            .max_by_key(|(_, ms)| *ms);
        let none = || "None ended".to_string();
        h.raw("</td><td>")
            .text(ended(&k.jobs, JOBS).unwrap_or_else(none))
            .raw("</td><td>");
        match most {
            Some((r, ms)) => {
                let share = ms as f64 / k.jobs.total_ms() as f64 * 100.0;
                h.raw("<a href=\"")
                    .raw(super::lanes::PATH)
                    .raw("#live\">")
                    .text(r.label())
                    .raw("</a> · ")
                    .text(super::usage::percent_text(share));
            }
            None => {
                h.raw("–");
            }
        }
        h.raw("</td><td class=\"num\">")
            .text(k.jobs.timed_out)
            .raw("</td><td>")
            .text(ended(&k.requests, REQUESTS).unwrap_or_else(none))
            .raw("</td></tr>");
    }
    h.raw("</tbody></table>");
}

/// The least coverage of a node ranked with the first group.
const THIN: f64 = 0.5;

/// The enrolled nodes in the pool now or counted in it over the range, ranked by the query's
/// order, each leading to its own *Usage* tab over the same range.
fn ranking(h: &mut Html, v: &View, fleet: &Fleet) {
    let empty = NodeUse::default();
    let mut rows: Vec<(&Member, &NodeUse)> = (v.roster.iter())
        .filter_map(|m| {
            let used = fleet.nodes.get(&m.id);
            (m.in_pool || used.is_some()).then(|| (m, used.unwrap_or(&empty)))
        })
        .collect();
    if rows.is_empty() {
        return;
    }
    let stall = |n: &NodeUse| -> Option<[f64; 3]> {
        let ms = n.sums.stall_ms.checked_mul(1000).filter(|&ms| ms > 0)?;
        Some(n.sums.stall_us.map(|us| us as f64 / ms as f64))
    };
    let short = matches!(v.query.range, Range::Hour | Range::Day);
    let peak = |n: &NodeUse| if short { n.peak_minute } else { n.p95 };
    // Each order's key, its unknowns last.
    let key = |n: &NodeUse| -> Option<f64> {
        match v.query.sort {
            Sort::Busy => n.sums.busy().map(|b| -b),
            Sort::Peak => peak(n).map(|p| -p),
            Sort::Free => n.sums.least_available.map(|l| l as f64),
            Sort::Stall => stall(n).map(|s| -s.into_iter().fold(0.0, f64::max)),
            Sort::Coverage => n.sums.coverage(),
            Sort::Node => Some(0.0),
        }
    };
    let thin = |n: &NodeUse| n.sums.coverage().is_none_or(|c| c < THIN);
    rows.sort_by(|(am, a), (bm, b)| {
        let known = |n| key(n).map_or((1, 0.0), |k| (0, k));
        (thin(a), known(a).0)
            .cmp(&(thin(b), known(b).0))
            .then(known(a).1.total_cmp(&known(b).1))
            .then(am.hostname.cmp(&bm.hostname))
    });
    let header = |h: &mut Html, sort: Sort, label: &str, num: bool| {
        let q = Query {
            sort,
            ..v.query.clone()
        };
        h.raw(if num { "<th class=\"num\">" } else { "<th>" })
            .raw("<a href=\"")
            .text(q.href())
            .raw("\"")
            .raw(if sort == v.query.sort {
                " aria-current=\"true\""
            } else {
                ""
            })
            .raw(">")
            .text(label)
            .raw("</a></th>");
    };
    h.raw("<h3>Nodes</h3><table class=\"grid\"><thead><tr>");
    header(h, Sort::Node, "Node", false);
    h.raw("<th>Pools now</th><th class=\"num\">CPUs now</th>");
    header(h, Sort::Busy, "Mean CPU busy", true);
    header(
        h,
        Sort::Peak,
        match v.query.range {
            Range::Hour | Range::Day => "Busiest minute",
            Range::Week | Range::Month => "95th percentile of 15-min means",
            Range::Year => "95th percentile of 6-hour means",
        },
        true,
    );
    header(h, Sort::Free, "Lowest available memory", true);
    header(h, Sort::Stall, "Time stalled · CPU / memory / I/O", true);
    header(h, Sort::Coverage, "Node-time reported", true);
    h.raw("</tr></thead><tbody>");
    let or_dash = |v: Option<String>| v.unwrap_or_else(|| "–".to_string());
    let mut said_thin = false;
    for (m, n) in rows {
        if thin(n) && !said_thin {
            said_thin = true;
            h.raw(
                "<tr><th colspan=\"8\" class=\"sub\">Under half of their time reported</th></tr>",
            );
        }
        h.raw("<tr><td><a href=\"/node/")
            .text(&m.id)
            .raw("?")
            .text(super::usage::query(v.query.range))
            .raw("\">")
            .node(&m.hostname)
            .raw("</a></td><td>")
            .text(m.pools.join(", "))
            .raw("</td><td class=\"num\">")
            .text(or_dash(m.cpus.filter(|&c| c > 0).map(|c| c.to_string())))
            .raw("</td><td class=\"num\">")
            .text(or_dash(n.sums.busy().map(pct)))
            .raw("</td><td class=\"num\">")
            .text(or_dash(peak(n).map(pct)))
            .raw("</td><td class=\"num\">")
            .text(or_dash(
                (n.sums.least_available).map(|l| value_text(l as f64 / 1024.0, "GiB")),
            ))
            .raw("</td><td class=\"num\">")
            .text(or_dash(stall(n).map(|s| {
                let [cpu, mem, io] = s.map(|s| value_text(s * 100.0, ""));
                format!("{cpu} / {mem} / {io} %")
            })))
            .raw("</td><td class=\"num")
            .raw(if thin(n) { " bad" } else { "" })
            .raw("\">")
            .text(or_dash(n.sums.coverage().map(pct)))
            .raw("</td></tr>");
    }
    h.raw("</tbody></table>");
}

/// The most classes of jobs the sizing table lists.
const SIZED: usize = 100;

/// The CI jobs that ended over the last `days`, by class, the most memory reserved above
/// their measured peaks first.
fn job_sizing(h: &mut Html, days: u32, sizing: &Sizing) {
    h.raw("<section><details class=\"fold\" data-keep=\"job-sizing\"><summary>Job sizing, last ")
        .text(days)
        .raw(" days</summary>");
    if sizing.classes.is_empty() {
        h.raw("<p class=\"empty\">No CI job ended in the last ")
            .text(days)
            .raw(" days.</p></details></section>");
        return;
    }
    let above = |s: &Sizes| s.measured_reserved_mib.saturating_sub(s.peak_mib);
    let mut rows: Vec<_> = sizing.classes.iter().collect();
    rows.sort_by(|(a, x), (b, y)| above(y).cmp(&above(x)).then(a.cmp(b)));
    // A project of the same path on more than one GitLab is named with its GitLab.
    let servers = |project: &str| {
        let mut servers: Vec<&str> = (sizing.classes.iter())
            .filter(|(c, _)| c.project == project)
            .map(|(c, _)| c.server.as_str())
            .collect();
        servers.dedup();
        servers.len()
    };
    h.raw("<table class=\"grid\"><thead><tr><th>Project</th><th>Job</th>")
        .raw("<th class=\"num\">Jobs</th><th class=\"num\">Measured</th>")
        .raw("<th class=\"num\">Mean vCPUs</th><th class=\"num\">Mean reserved</th>")
        .raw("<th class=\"num\">Peak / reserved, p95</th>")
        .raw("<th class=\"num\">Highest peak</th>")
        .raw("<th class=\"num\">Sum of unused reservations across measured jobs</th>")
        .raw("<th class=\"num\">Run time measured</th></tr></thead><tbody>");
    let gib = |mib: f64| value_text(mib / 1024.0, "GiB");
    let dash = || "–".to_string();
    for (class, s) in rows.into_iter().take(SIZED) {
        let jobs = s.jobs.max(1) as f64;
        if class.is_rest() {
            h.raw("<tr><td colspan=\"2\">Other jobs</td>");
        } else {
            h.raw("<tr><td>").text(&class.project);
            if !class.server.is_empty() && servers(&class.project) > 1 {
                h.raw(" on ").text(&class.server);
            }
            h.raw("</td><td>").text(&class.job).raw("</td>");
        }
        let p95 = match s.p95() {
            Some(Some(pct)) => format!("≤ {pct} %"),
            Some(None) => format!("> {} %", PEAKS[PEAKS.len() - 1]),
            None => dash(),
        };
        let measured = s.measured > 0;
        h.raw("<td class=\"num\">")
            .text(s.jobs)
            .raw("</td><td class=\"num\">")
            .text(s.measured)
            .raw("</td><td class=\"num\">")
            .text(significant(s.cpus as f64 / jobs))
            .raw("</td><td class=\"num\">")
            .text(gib(s.reserved_mib as f64 / jobs))
            .raw("</td><td class=\"num\">")
            .text(p95)
            .raw("</td><td class=\"num\">")
            .text(if measured {
                gib(s.peak_max_mib as f64)
            } else {
                dash()
            })
            .raw("</td><td class=\"num\">")
            .text(if measured {
                gib(above(s) as f64)
            } else {
                dash()
            })
            .raw("</td><td class=\"num\">")
            .text(s.coverage().map_or_else(dash, pct))
            .raw("</td></tr>");
    }
    h.raw("</tbody></table></details></section>");
}

/// The removed nodes with usage history, each with a form purging it.
fn removed(h: &mut Html, removed: &[String], csrf: &str) {
    if removed.is_empty() {
        return;
    }
    h.raw(
        "<section><h2>Removed nodes</h2><p class=\"sub\">Nodes removed from the \
           fleet whose usage history the hub still keeps, in any pool and range.</p><table class=\"grid\"><tbody>",
    );
    for id in removed {
        h.raw("<tr><td><code>").text(id).raw("</code></td><td>");
        super::fleet::form_open(h, PATH, csrf);
        h.raw("<input type=\"hidden\" name=\"op\" value=\"")
            .raw(PURGE)
            .raw("\"><input type=\"hidden\" name=\"node\" value=\"")
            .text(id)
            .raw("\"><button class=\"danger\">Purge usage history</button></form></td></tr>");
    }
    h.raw("</tbody></table></section>");
}

const PURGE: &str = "purge";

/// `POST /dashboard`: purge a removed node's usage history, once the operator confirms.
pub(super) async fn action(
    req: Request<Incoming>,
    ui: &Ui,
    site: &FleetSite,
) -> Result<Response<Body>> {
    let htmx = req.headers().contains_key("hx-request");
    let (auth, form) = match super::check_post(req, ui, Role::Operator).await? {
        Ok(checked) => checked,
        Err((status, text)) => return Ok(actions::refused(htmx, status, text)),
    };
    let node = field(&form, "node").unwrap_or("").to_string();
    if field(&form, "op") != Some(PURGE) || !vk_hub_proto::valid_id(&node) {
        return Ok(actions::refused(
            htmx,
            StatusCode::BAD_REQUEST,
            "No such action.",
        ));
    }
    let mut detail = Html::new();
    detail.raw("<p>Node <code>").text(&node).raw("</code></p>");
    let ask = actions::Ask {
        path: PATH.to_string(),
        back: PATH.to_string(),
        op: PURGE.into(),
        what: "Purge this node's usage history? Its usage leaves the fleet's and its pools' \
               figures over every range, for good."
            .into(),
        detail,
        asked: vec![("node", node.clone())],
    };
    if let Some(asked) = actions::ask_first(
        &site.questions,
        super::fleet::layout,
        htmx,
        &auth,
        &form,
        &ask,
    )? {
        return Ok(asked);
    }
    let principal = auth.session.principal();
    let hub = ui.hub.clone();
    let id = node.clone();
    let purged = blocking(move || {
        if hub.db.node(&id)?.is_some() {
            return Ok(Err("Refused: the node is enrolled. Remove it first."));
        }
        let Some(history) = &hub.history else {
            return Ok(Err("Usage history is unavailable."));
        };
        if !history.removed(|_| false)?.contains(&id) {
            return Ok(Err("This node has no usage history."));
        }
        // Audited before, so a purge leaves its trail however it ends.
        let event = format!("{principal} purged the usage history of removed node {id}");
        hub.db
            .audit_node(Some(&id), &principal, &event, crate::now_secs())?;
        history.purge(&crate::usage::Source::node(&id))?;
        eprintln!("vk-hub: {event}");
        hub.touch();
        anyhow::Ok(Ok(()))
    })
    .await?;
    if let Err(why) = purged {
        return Ok(actions::refused(htmx, StatusCode::CONFLICT, why));
    }
    if !htmx {
        let mut resp = Response::new(Body::default());
        *resp.status_mut() = StatusCode::SEE_OTHER;
        resp.headers_mut()
            .insert(header::LOCATION, HeaderValue::from_static(PATH));
        return Ok(resp);
    }
    Ok(super::fleet::said_so(&format!(
        "Purged the usage history of removed node {node}."
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_vcpus_read_against_the_nodes_cores_and_their_limit() {
        // Partial coverage is reported in cores.
        let nodes = [(Some(8), Some(16)), (Some(4), None), (None, Some(4))];
        assert_eq!(
            per_core(Some(0.5), nodes.into_iter()).as_deref(),
            Some("0.5 per core · limit 2 per core on 8 of 12 cores")
        );
        assert_eq!(
            per_core(None, [(Some(4), Some(6)), (Some(4), Some(4))].into_iter()).as_deref(),
            Some("limit 1.25 per core")
        );
        assert_eq!(
            per_core(None, [(Some(4), None)].into_iter()).as_deref(),
            None
        );
        assert_eq!(
            per_core(Some(0.00486), [(Some(4), None)].into_iter()).as_deref(),
            Some("<0.01 per core")
        );
        assert_eq!(
            per_core(Some(1.0 / 3.0), [(Some(3), Some(4))].into_iter()).as_deref(),
            Some("0.33 per core · limit 1.33 per core")
        );
    }
}
