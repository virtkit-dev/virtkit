//! Fleet → *Utilization* at [`PATH`]: the fleet's CPU, memory, job storage, network and jobs
//! over a [`Range`], or a pool's, as the node *Usage* tab charts a node's
//! ([`crate::history::fleet`]), with how much of the enrolled nodes' time was reported.

use std::sync::Arc;
use std::time::Instant;

use anyhow::Result;
use hyper::Response;

use super::html::Html;
use super::usage::{Line, Plot, Range, STALE, Scale, Unit, significant, value_text};
use super::{Auth, Body, blocking, decode_form, field, page};
use crate::history::fleet::{Fleet, Grid, Sums};
use crate::history::store::MINUTES;
use crate::history::{Enrolled, MINUTE_MS, minute_of};
use crate::server::Hub;

/// The page, and its stream's name under `/events/`.
pub(super) const PATH: &str = "/utilization";
pub(super) const EVENT: &str = "utilization";

/// What the page shows: a range, and a pool or the whole fleet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Query {
    pub(super) range: Range,
    pub(super) pool: Option<String>,
}

impl Query {
    /// The query `query` names; `None` for a value it does not know.
    pub(super) fn of(query: Option<&str>) -> Option<Query> {
        let form = decode_form(query.unwrap_or("").as_bytes());
        let pool = match field(&form, "pool") {
            None | Some("") => None,
            Some(p) if crate::store::valid_name(p) => Some(p.to_string()),
            Some(_) => return None,
        };
        Some(Query {
            range: Range::of(field(&form, "range"))?,
            pool,
        })
    }

    /// Its query string, without the `?`; empty for the whole fleet's last hour.
    pub(super) fn string(&self) -> String {
        let mut parts = Vec::new();
        if self.range != Range::Hour {
            parts.push(format!("range={}", self.range.param()));
        }
        if let Some(pool) = &self.pool {
            parts.push(format!("pool={pool}"));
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
    /// The nodes in the pool now, and how many of them reported in the last minute.
    enrolled: usize,
    reporting: usize,
}

impl View {
    /// The usage `query` asks for, as of now.
    pub(super) fn read(hub: &Hub, query: Query) -> Result<View> {
        let rows = hub.db.nodes()?;
        let now = Instant::now();
        let now_ms = crate::history::now_ms();
        let pool = query.pool.as_deref();
        let in_pool: Vec<_> = (rows.iter())
            .filter(|(_, r)| pool.is_none_or(|p| r.pools.iter().any(|q| q == p)))
            .collect();
        let reporting = (in_pool.iter())
            .filter(|(id, _)| {
                (hub.usage.latest(id)).is_some_and(|at| now.saturating_duration_since(at) < STALE)
            })
            .count();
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
                        let mut fleet = (*history.fleet(pool, &MINUTES, grid)?).clone();
                        let enrolled = (rows.iter())
                            .map(|(id, r)| (id.clone(), Enrolled::of(r)))
                            .collect();
                        for (minute, _, b) in history.open_rows(&enrolled, now_ms) {
                            fleet.add(grid, minute, 1, &b, pool);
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
                    Some(history) => Some(history.fleet(pool, tier, grid)?),
                    None => None,
                };
                let from_ms = u64::from(from - from % tier.minutes) * MINUTE_MS;
                (grid, from_ms, u64::from(to) * MINUTE_MS, fleet)
            }
        };
        let mut pools: Vec<String> = rows.iter().flat_map(|(_, r)| r.pools.clone()).collect();
        pools.extend(fleet.iter().flat_map(|f| f.pools.iter().cloned()));
        pools.sort();
        pools.dedup();
        Ok(View {
            query,
            pools,
            grid,
            now: now_ms as f64 / MINUTE_MS as f64,
            from_ms,
            to_ms,
            fleet,
            enrolled: in_pool.len(),
            reporting,
        })
    }
}

/// `GET /utilization[?range=…&pool=…]`.
pub(super) async fn get(
    query: Option<&str>,
    auth: &Auth,
    hub: &Arc<Hub>,
) -> Result<Response<Body>> {
    let Some(query) = Query::of(query) else {
        return Ok(super::message(
            hyper::StatusCode::NOT_FOUND,
            "There is no such range or pool.",
        ));
    };
    let hub = hub.clone();
    let view = blocking(move || View::read(&hub, query)).await?;
    let mut main = Html::new();
    main.raw("<h1>Utilization</h1>");
    main.raw("<div id=\"utilization\" hx-ext=\"sse\" sse-connect=\"/events/")
        .raw(EVENT);
    let q = view.query.string();
    if !q.is_empty() {
        main.raw("?").text(&q);
    }
    main.raw("\" sse-swap=\"")
        .raw(EVENT)
        .raw("\">")
        .html(&fragment(&view))
        .raw("</div>");
    Ok(page(super::fleet::layout("Utilization", PATH, auth, &main)))
}

/// What `/events/utilization[?query]` renders: the page's fragment.
pub(super) fn live_render(hub: &Arc<Hub>, query: Query) -> super::sse::Render {
    let hub = hub.clone();
    Arc::new(move || Ok(fragment(&View::read(&hub, query.clone())?).into_string()))
}

/// Links to each pool and each range, marking the current ones.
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
    h.raw("<nav class=\"ranges\" aria-label=\"Usage range\">");
    for r in Range::ALL {
        let q = Query {
            range: r,
            ..view.query.clone()
        };
        link(h, q, r.param(), r == view.query.range);
    }
    h.raw("</nav>");
}

/// GiB, or TiB from 1024 GiB on, of MiB `of`; `with` is read in the same unit.
fn pair(with: f64, of: f64) -> String {
    let (per, unit) = if of >= 1024.0 * 1024.0 {
        (1024.0 * 1024.0, "TiB")
    } else {
        (1024.0, "GiB")
    };
    format!(
        "{} / {}",
        significant(with / per),
        value_text(of / per, unit)
    )
}

fn pct(share: f64) -> String {
    value_text(share * 100.0, "%")
}

pub(super) fn fragment(v: &View) -> Html {
    let mut h = Html::new();
    let range = v.query.range;
    filters(&mut h, v);
    h.raw("<section><h2>").raw(range.heading()).raw("</h2>");
    let Some(fleet) = &v.fleet else {
        h.raw("<p class=\"empty\">Usage history is unavailable.</p></section>");
        return h;
    };
    let t = &fleet.total;
    if t.enrolled_ms == 0 && t.reported_ms == 0 {
        h.raw("<p class=\"empty\">No usage recorded in the ")
            .text(range.heading().to_lowercase())
            .raw(".</p></section>");
        return h;
    }
    // Averages over the range are over the time it has rows for.
    let since = fleet
        .since
        .map_or(v.from_ms, |s| (u64::from(s) * MINUTE_MS).max(v.from_ms));
    let span = v.to_ms.saturating_sub(since).max(1) as f64;
    let avg = |n: u64| n as f64 / span;
    tiles(&mut h, v, fleet, avg);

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
    let coverage = t
        .coverage()
        .map(|c| format!("Coverage: {} of enrolled node time reported.", pct(c)));
    let note = coverage.as_deref();
    let enrolled: fn(&Sums) -> u64 = |s| s.enrolled_ms;
    let cpu: fn(&Sums) -> u64 = |s| s.cpu_ms;
    let jobs: fn(&Sums) -> u64 = |s| s.jobs_ms;
    let mem: fn(&Sums) -> u64 = |s| s.mem_ms;
    h.raw("<div class=\"charts\">");
    plot.chart(
        &mut h,
        "Nodes",
        Scale::Fit,
        Unit::Count,
        &[
            line("enrolled", "s4", enrolled, enrolled, 1.0),
            // None reporting is known as soon as some are enrolled.
            line("reporting", "s1", |s| s.reported_ms, enrolled, 1.0),
        ],
        note,
    );
    plot.chart(
        &mut h,
        "CPU capacity and use (CPUs)",
        Scale::Fit,
        Unit::Count,
        &[
            line("online", "s4", |s| s.online_core_ms, cpu, 1.0),
            line(
                "eligible for placed jobs",
                "s4 ref",
                |s| s.eligible_core_ms,
                cpu,
                1.0,
            ),
            line("committed vCPUs", "s2", |s| s.vcpus, jobs, 1.0),
            line("busy", "s1", |s| s.busy_core_ms, cpu, 1.0),
        ],
        note,
    );
    let gib = 1.0 / 1024.0;
    plot.chart(
        &mut h,
        "Memory",
        Scale::Fit,
        Unit::GiB,
        &[
            line("total", "s4", |s| s.mem_total, mem, gib),
            line("committed", "s2", |s| s.mem_committed, jobs, gib),
            line("in use", "s1", |s| s.mem_used, mem, gib),
        ],
        note,
    );
    let disk: fn(&Sums) -> u64 = |s| s.disk_ms;
    plot.chart(
        &mut h,
        "Job storage",
        Scale::Fit,
        Unit::BytesPerS,
        &[
            line("read", "s1", |s| s.read_bytes, disk, 1000.0),
            line("write", "s2", |s| s.write_bytes, disk, 1000.0),
        ],
        note,
    );
    let nic: fn(&Sums) -> u64 = |s| s.nic_ms;
    plot.chart(
        &mut h,
        "Network",
        Scale::Fit,
        Unit::BytesPerS,
        &[
            line("received", "s1", |s| s.rx_bytes, nic, 1000.0),
            line("sent", "s2", |s| s.tx_bytes, nic, 1000.0),
        ],
        note,
    );
    plot.chart(
        &mut h,
        "Jobs",
        Scale::Fit,
        Unit::Count,
        &[
            line("running", "s1", |s| s.running, jobs, 1.0),
            line("waiting", "s3", |s| s.waiting, jobs, 1.0),
        ],
        note,
    );
    h.raw("</div></section>");
    h
}

/// The figures over the whole range, `avg` the mean over its time of a sum.
fn tiles(h: &mut Html, v: &View, fleet: &Fleet, avg: impl Fn(u64) -> f64) {
    let t = &fleet.total;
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
    h.raw("<div class=\"tiles\">");
    let peak = match v.query.range {
        Range::Hour | Range::Day => fleet
            .busiest()
            .map(|b| format!("busiest minute: {}", pct(b))),
        Range::Week | Range::Month => fleet
            .p95()
            .map(|p| format!("p95 of 15-min means: {}", pct(p))),
        Range::Year => fleet
            .p95()
            .map(|p| format!("p95 of 6-hour means: {}", pct(p))),
    };
    tile(
        h,
        "CPU busy",
        &t.busy().map_or("–".to_string(), pct),
        peak.as_deref(),
    );
    let vcpus = if t.vcpu_budget > 0 {
        (
            format!(
                "{} / {}",
                significant(avg(t.vcpus_budgeted)),
                significant(avg(t.vcpu_budget))
            ),
            Some(format!(
                "{} of budget",
                pct(t.vcpus_budgeted as f64 / t.vcpu_budget as f64)
            )),
        )
    } else if t.jobs_ms > 0 {
        (significant(avg(t.vcpus)), None)
    } else {
        ("–".to_string(), None)
    };
    tile(h, "vCPUs committed", &vcpus.0, vcpus.1.as_deref());
    if t.mem_budget > 0 {
        tile(
            h,
            "Memory committed",
            &pair(avg(t.mem_committed_budgeted), avg(t.mem_budget)),
            Some(&format!(
                "{} of budget",
                pct(t.mem_committed_budgeted as f64 / t.mem_budget as f64)
            )),
        );
    }
    let lowest = t.least_available.map(|l| {
        format!(
            "lowest available on one node: {}",
            value_text(l as f64 / 1024.0, "GiB")
        )
    });
    tile(
        h,
        "Memory in use",
        &if t.mem_total > 0 {
            pair(avg(t.mem_used), avg(t.mem_total))
        } else {
            "–".to_string()
        },
        lowest.as_deref(),
    );
    let reported = t
        .coverage()
        .map(|c| format!("{} of node time reported", pct(c)));
    tile(
        h,
        "Nodes reporting now",
        &format!("{} / {}", v.reporting, v.enrolled),
        reported.as_deref(),
    );
    h.raw("</div>");
}
