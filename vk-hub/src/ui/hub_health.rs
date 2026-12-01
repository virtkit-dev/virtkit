//! Fleet dashboard Hub view at `/dashboard?view=hub`. Tiles use recent [`crate::health`]
//! samples. The five-minute API error count includes server errors and refusals at the
//! client connection and request limits. Charts use [`crate::history`] buckets for the
//! selected [`Range`], including open minutes in the hourly view. The hub's Usage charts
//! follow the service charts.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use hyper::{Response, StatusCode};

use super::html::Html;
use super::usage::{
    Chart, Line, Plot, Range, Reach, Scale, Unit, bytes_text, significant, value_text,
};
use super::utilization::Board;
use super::{Auth, Body, Ui, blocking, decode_form, field, page};
use crate::health::{LATENCY_MS, PASS_MS, Pool, Route, SESSION_KINDS, Status};
use crate::history::bucket::{Bucket, Health, ratio};
use crate::history::store::MINUTES;
use crate::history::{MINUTE_MS, minute_of};
use crate::server::{Hub, MISSED_HEARTBEATS};
use crate::usage::Source;

/// The stream's name under `/events/`.
pub(super) const EVENT: &str = "hub-health";

/// How far back the tiles' API figures look.
const RECENT: Duration = Duration::from_secs(5 * 60);

/// The range `query` names; `None` for one it does not know.
fn range_of(query: Option<&str>) -> Option<Range> {
    let form = decode_form(query.unwrap_or("").as_bytes());
    Range::of(field(&form, "range"))
}

/// The range a `/events/hub-health` stream's `query` names.
pub(super) fn stream_range(query: Option<&str>) -> Option<Range> {
    range_of(query)
}

/// What the view shows, read at once.
struct View {
    range: Range,
    /// Hub wall time in fractional minutes since the epoch.
    now: f64,
    /// Maximum combined unmeasured time in the two rows at a chart point boundary.
    quiet: std::time::Duration,
    /// First bucket, bucket width and exclusive end, in minutes.
    first: u32,
    width: u32,
    end: u32,
    /// The hub's buckets over the range, closed then open, if it keeps a usage history.
    rows: Option<Vec<(u32, u32, Bucket)>>,
    /// Latest sample, previous sample for CPU, and oldest distinct sample within [`RECENT`]
    /// for API figures. The latest sample alone suffices for current gauges.
    latest: Option<(Instant, Status)>,
    before: Option<(Instant, Status)>,
    oldest: Option<(Instant, Status)>,
    /// Its host's CPUs, if known.
    cpus: Option<u32>,
    /// Latest host inventory and usage over the selected range.
    own: Option<crate::health::OwnHost>,
    host: super::usage::View,
}

impl View {
    fn read(hub: &Hub, range: Range) -> Result<View> {
        let now_ms = crate::history::now_ms();
        let minute = minute_of(now_ms);
        let (from, width, tier) = match range.history() {
            None => (minute.saturating_sub(range.minutes()), 1, &MINUTES),
            Some((minutes, tier, width)) => (minute.saturating_sub(minutes), width, tier),
        };
        let first = from - from % width;
        let end = minute + 1;
        let source = Source::hub();
        let mut closed = None;
        let mut closed_to = from;
        let rows = match &hub.history {
            Some(history) => {
                // Closed buckets only before the open snapshot's start, so none counts twice.
                let (open_from, open) = match range {
                    Range::Hour => history.open_gauges(std::slice::from_ref(&source)),
                    _ => (history.open_from(), Vec::new()),
                };
                let mut rows: Vec<(u32, u32, Bucket)> = history
                    .range(&source, tier, from, open_from.min(end))?
                    .to_vec();
                closed_to = open_from.min(end);
                closed = Some(rows.clone());
                let open = open.into_iter().flatten();
                rows.extend(open.map(|(m, b)| (m, 1, b)));
                Some(rows)
            }
            None => None,
        };
        let recent = hub.own.recent();
        let latest = recent.last().cloned();
        let before = recent.len().checked_sub(2).map(|i| recent[i].clone());
        let oldest = latest.as_ref().and_then(|(at, _)| {
            (recent.iter())
                .find(|(t, _)| at.saturating_duration_since(*t) <= RECENT)
                .filter(|(t, _)| t != at)
                .cloned()
        });
        let own = hub.own.host();
        let cpus = own.as_ref().map(|h| h.host.cpus).filter(|&n| n > 0);
        let host = super::usage::View::of_rows(hub, &source, range, (from, closed_to), closed);
        Ok(View {
            range,
            now: now_ms as f64 / MINUTE_MS as f64,
            quiet: hub.heartbeat * MISSED_HEARTBEATS,
            first,
            width,
            end,
            rows,
            latest,
            before,
            oldest,
            cpus,
            own,
            host,
        })
    }

    /// How many points a chart of the range has.
    fn points(&self) -> usize {
        self.end
            .saturating_sub(self.first)
            .div_ceil(self.width)
            .max(1) as usize
    }

    /// Per-point sums and coverage of the hub's health samples.
    fn points_of(&self) -> (Vec<Bucket>, Vec<Option<Reach>>) {
        let count = self.points();
        let mut points = vec![Bucket::default(); count];
        let mut spans: Vec<Option<Reach>> = vec![None; count];
        for (start, len, bucket) in self.rows.iter().flatten() {
            // An open minute older than the range, as after the clock jumped ahead, is not in it.
            let Some(i) = start
                .checked_sub(self.first)
                .map(|m| (m / self.width) as usize)
            else {
                continue;
            };
            if let (Some(p), Some(s)) = (points.get_mut(i), spans.get_mut(i)) {
                p.absorb(bucket);
                if let Some(l) = &bucket.health {
                    Reach::add(s, *start, *len, l.ms, self.now);
                }
            }
        }
        (points, spans)
    }
}

/// `GET /dashboard?view=hub[&range=…]`.
pub(super) async fn get(query: Option<&str>, auth: &Auth, ui: &Ui) -> Result<Response<Body>> {
    let Some(range) = range_of(query) else {
        return Ok(super::message(StatusCode::NOT_FOUND, "No such range."));
    };
    let hub = ui.hub.clone();
    let view = blocking(move || View::read(&hub, range)).await?;
    let mut main = Html::new();
    main.raw("<div id=\"hub-health\" hx-ext=\"sse\" sse-connect=\"/events/")
        .raw(EVENT);
    if range != Range::Hour {
        main.raw("?range=").raw(range.param());
    }
    main.raw("\" sse-swap=\"")
        .raw(EVENT)
        .raw("\">")
        .html(&fragment(&view))
        .raw("</div>");
    let main = super::utilization::board(Board::Hub, range, |r| Board::Hub.href(r), &main);
    Ok(page(super::fleet::layout(
        "Dashboard",
        super::utilization::PATH,
        auth,
        &main,
    )))
}

/// Render the dashboard fragment for `/events/hub-health[?range=…]`.
pub(super) fn live_render(hub: &Arc<Hub>, range: Range) -> super::sse::Render {
    let hub = hub.clone();
    Arc::new(move || Ok(fragment(&View::read(&hub, range)?).into_string()))
}

fn fragment(v: &View) -> Html {
    let mut h = Html::new();
    tiles(&mut h, v);
    h.raw("<section><h2>")
        .raw(v.range.heading())
        .raw("</h2><h3>Hub service</h3>");
    charts(&mut h, v);
    h.raw("<h3>Host resources · <a href=\"")
        .raw(super::hub::PATH)
        .raw("?")
        .text(super::usage::query(v.range))
        .raw("\">Usage page</a></h3>");
    v.host
        .charts(&mut h, &super::usage::Host::hub(v.own.as_ref()));
    h.raw("<p class=\"sub\">")
        .text(v.range.board_note())
        .raw(" A gap in a line means measurements may be missing there.</p></section>");
    h
}

fn pct(share: f64) -> String {
    value_text(share * 100.0, "%")
}

fn plural(n: u64, what: &str) -> String {
    match n {
        1 => format!("1 {what}"),
        n => format!("{n} {what}s"),
    }
}

/// Display milliseconds as seconds for durations of one second or more.
fn ms_text(ms: f64) -> String {
    if ms >= 1000.0 {
        format!("{} s", significant(ms / 1000.0))
    } else {
        format!("{} ms", significant(ms))
    }
}

/// Locate quantile `q` in noncumulative bucket counts. Return the bucket's upper bound
/// in milliseconds, or the last finite bound and `true` for the overflow bucket.
fn quantile(counts: &[u64], bounds: &[u64], q: f64) -> Option<(u64, bool)> {
    let total: u64 = counts.iter().sum();
    if total == 0 {
        return None;
    }
    let rank = ((total as f64 * q).ceil() as u64).max(1);
    let mut seen = 0u64;
    for (i, n) in counts.iter().enumerate() {
        seen += n;
        if seen >= rank {
            return Some(match bounds.get(i) {
                Some(&ms) => (ms, false),
                None => (bounds.last().copied().unwrap_or(0), true),
            });
        }
    }
    None
}

/// Sum client API requests by latency bucket, excluding long polls.
fn answered(requests: &[[u64; LATENCY_MS.len() + 1]]) -> [u64; LATENCY_MS.len() + 1] {
    let mut all = [0u64; LATENCY_MS.len() + 1];
    for (r, counts) in requests.iter().enumerate() {
        if r == Route::LongPoll as usize {
            continue;
        }
        for (a, n) in all.iter_mut().zip(counts) {
            *a = a.saturating_add(*n);
        }
    }
    all
}

/// Client API connections and requests turned away at a full limit; other pools serve peers
/// and downloads.
fn api_refused(refused: &[u64]) -> u64 {
    [Pool::ClientConnections, Pool::ClientRequests]
        .iter()
        .map(|p| refused[*p as usize])
        .sum()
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
    const CPU: &str = "Hub process CPU";
    const MEMORY: &str = "Hub process memory";
    const DISK: &str = "Hub state disk free";
    const LIMIT: &str = "Hub limit nearest capacity";
    const LATENCY: &str = "API response time";
    const FAILURES: &str = "API failures and refusals";
    h.raw("<h3>Hub service now</h3><div class=\"tiles\">");
    let Some((at, now)) = &v.latest else {
        for key in [CPU, MEMORY, DISK, LIMIT] {
            tile(h, key, dash, None);
        }
        h.raw("</div><h3>API activity · last 5 min</h3><div class=\"tiles\">");
        for key in [LATENCY, FAILURES] {
            tile(h, key, dash, Some("Collecting a second sample"));
        }
        h.raw("</div>");
        return;
    };

    let cores = v.before.as_ref().and_then(|(t, b)| {
        let (b, p) = (b.process?, now.process?);
        let secs = at.saturating_duration_since(*t).as_secs_f64();
        (secs > 0.0).then(|| p.cpu_ticks.saturating_sub(b.cpu_ticks) as f64 / 100.0 / secs)
    });
    let of = match v.cpus {
        Some(n) => format!(
            "Latest sample interval · host has {}",
            plural(n.into(), "CPU")
        ),
        None => "Latest sample interval".to_string(),
    };
    match cores {
        Some(c) => tile(h, CPU, &format!("{} cores", significant(c)), Some(&of)),
        None => tile(h, CPU, dash, Some(&of)),
    }

    match now.process {
        Some(p) => {
            let sub = match p.mem_limit_bytes {
                Some(Some(limit)) => format!("Cgroup ceiling {}", bytes_text(limit as f64)),
                Some(None) => "No cgroup limit set".to_string(),
                None => "Limit unavailable".to_string(),
            };
            let rss = format!("{} resident", bytes_text(p.rss_bytes as f64));
            tile(h, MEMORY, &rss, Some(&sub));
        }
        None => tile(h, MEMORY, dash, None),
    }

    match now.storage.filter(|s| s.free_bytes.is_some()) {
        Some(s) => {
            let free = s.free_bytes.unwrap_or(0);
            let sub = (s.size_bytes.filter(|&n| n > 0))
                .map(|size| format!("{} of {}", pct(ratio(free, size)), bytes_text(size as f64)));
            let value = format!("{} free", bytes_text(free as f64));
            tile(h, DISK, &value, sub.as_deref());
        }
        None => tile(h, DISK, dash, None),
    }

    let fullest = (Pool::ALL.iter().zip(now.permits))
        .filter(|(_, p)| p.limit > 0)
        .max_by(|(_, a), (_, b)| {
            ratio(a.used.into(), a.limit.into()).total_cmp(&ratio(b.used.into(), b.limit.into()))
        });
    match fullest {
        Some((pool, p)) => tile(
            h,
            LIMIT,
            &format!("{} of {} in use", p.used, p.limit),
            Some(&format!(
                "{} · {}",
                pool.name(),
                pct(ratio(p.used.into(), p.limit.into()))
            )),
        ),
        None => tile(h, LIMIT, "No limit reported", None),
    }
    h.raw("</div>");

    let since = (v.oldest.as_ref()).map(|(t, s)| (at.saturating_duration_since(*t), s));
    let window = match since {
        Some((d, _)) if d + Duration::from_secs(5) < RECENT => {
            format!("last {}", super::usage::duration_text(d.as_secs_f64()))
        }
        _ => "last 5 min".to_string(),
    };
    h.raw("<h3>API activity · ")
        .text(&window)
        .raw("</h3><div class=\"tiles\">");
    match since.map(|(_, s)| now.counters.since(&s.counters)) {
        Some(c) => {
            let all = answered(&c.requests);
            let n: u64 = all.iter().sum();
            let value = match quantile(&all, &LATENCY_MS, 0.95) {
                Some((ms, false)) => format!("≤ {}", ms_text(ms as f64)),
                Some((ms, true)) => format!("> {}", ms_text(ms as f64)),
                None => "No requests".to_string(),
            };
            h.raw("<div class=\"tile\" title=\"Long polls excluded\"><span class=\"k\">")
                .text(LATENCY)
                .raw("</span><span class=\"v\">")
                .text(&value)
                .raw("</span>");
            if n > 0 {
                h.raw("<span class=\"s\">")
                    .text(format!("95th percentile · {}", plural(n, "request")))
                    .raw("</span>");
            }
            h.raw("</div>");
            let errors: u64 = c.errors.iter().sum();
            let refused = api_refused(&c.refused);
            let sub = format!(
                "{} · {refused} refused at capacity",
                plural(errors, "server error")
            );
            tile(h, FAILURES, &plural(errors + refused, "event"), Some(&sub));
        }
        None => {
            tile(h, LATENCY, dash, Some("Collecting a second sample"));
            tile(h, FAILURES, dash, Some("Collecting a second sample"));
        }
    }
    h.raw("</div>");
}

/// The hub's health in `b`, if it covers any time.
fn health(b: &Bucket) -> Option<&Health> {
    b.health.as_ref().filter(|h| h.ms > 0)
}

/// Series styles indexed by route class or permit pool.
const ROUTE_CLASSES: [&str; 6] = ["s1", "s2", "s3", "s4", "s5", "s6"];

/// The view's charts over the range.
fn charts(h: &mut Html, v: &View) {
    if v.rows.is_none() {
        h.raw("<p class=\"empty\">Usage history is unavailable: the hub's health is not ")
            .raw("charted.</p>");
        return;
    }
    let (points, spans) = v.points_of();
    if points.iter().all(|p| p.health.is_none()) {
        h.raw("<p class=\"empty\">Nothing recorded in the ")
            .text(v.range.heading().to_lowercase())
            .raw(".</p>");
        return;
    }
    let plot = Plot::reaching(v.range, v.now, v.first, v.width, &spans, v.quiet);
    let mean = |g: crate::history::bucket::Gauge| (g.ms > 0).then(|| ratio(g.sum, g.ms));
    let mib = (1u64 << 20) as f64;
    // Per minute of the time a point covers.
    let per_minute = |hl: &Health, n: u64| n as f64 / (hl.ms as f64 / MINUTE_MS as f64);
    let when = |i: usize| super::usage::interval_text(v.first + i as u32 * v.width, v.width);
    h.raw("<div class=\"charts\">");

    // Plotting the host CPU count would flatten the process CPU line.
    let note = v
        .cpus
        .map(|n| format!("Its host has {}.", plural(n.into(), "logical CPU")));
    plot.chart(
        h,
        "Hub CPU",
        Scale::Fit,
        Unit::Of("cores"),
        &[Line::from("Mean cores used", "s1", &points, |b| {
            mean(health(b)?.cpu)
        })],
        note.as_deref(),
    );

    plot.chart(
        h,
        "Hub memory",
        Scale::Fit,
        Unit::Bytes,
        &[
            Line::from("Mean resident", "s1", &points, |b| {
                mean(health(b)?.rss).map(|m| m * mib)
            }),
            Line::from("Peak resident", "s1 peak", &points, |b| {
                let hl = health(b)?;
                (hl.rss.ms > 0).then_some(hl.most_rss as f64)
            }),
            Line::from("Cgroup memory ceiling", "ref", &points, |b| {
                mean(health(b)?.limit).map(|m| m * mib)
            }),
        ],
        None,
    );

    plot.chart(
        h,
        "Free space",
        Scale::Fit,
        Unit::Bytes,
        &[
            Line::from("Mean free", "s1", &points, |b| {
                mean(health(b)?.free).map(|m| m * mib)
            }),
            Line::from("Lowest free", "s1 peak", &points, |b| {
                let hl = health(b)?;
                (hl.free.ms > 0).then_some(hl.least_free as f64)
            }),
            Line::from("Filesystem capacity", "ref", &points, |b| {
                mean(health(b)?.size).map(|m| m * mib)
            }),
        ],
        None,
    );

    // Their sizes are kept in KiB.
    plot.chart(
        h,
        "Database size",
        Scale::Fit,
        Unit::Bytes,
        &[
            Line::from("Hub database · interval mean", "s1", &points, |b| {
                mean(health(b)?.db).map(|k| k * 1024.0)
            }),
            Line::from("Usage history · interval mean", "s2", &points, |b| {
                mean(health(b)?.history).map(|k| k * 1024.0)
            }),
        ],
        None,
    );

    let kinds: [&'static str; 3] = [
        "Peak connected nodes",
        "Peak connected registries",
        "Peak connected relays",
    ];
    debug_assert_eq!(kinds.len(), SESSION_KINDS.len());
    let peaks = ["s1 peak", "s2 peak", "s3 peak"];
    let sessions: Vec<Line> = (0..kinds.len())
        .map(|k| {
            Line::from(kinds[k], peaks[k], &points, move |b| {
                health(b).map(|hl| f64::from(hl.most_sessions[k]))
            })
        })
        .collect();
    plot.chart(
        h,
        "Peak peers",
        Scale::Fit,
        Unit::Count,
        &sessions,
        Some("The most connected at once in each interval."),
    );

    // History retains the latest limit, which may differ from the limit at peak use.
    let latest = points.iter().rev().find_map(|b| {
        let hl = health(b)?;
        hl.limits.iter().any(|&n| n > 0).then_some(hl.limits)
    });
    let limits: Vec<Line> = (Pool::ALL.iter().enumerate())
        .map(|(i, pool)| {
            Line::from(pool.name(), ROUTE_CLASSES[i], &points, move |b| {
                let hl = health(b)?;
                Some(f64::from(hl.most_permits[i]))
            })
        })
        .collect();
    let note = latest.map(|l| {
        let each: Vec<String> = (Pool::ALL.iter().zip(l))
            .filter(|(_, n)| *n > 0)
            .map(|(p, n)| format!("{} {n}", p.name()))
            .collect();
        format!("Latest limit: {}.", each.join(" · "))
    });
    plot.chart(
        h,
        "Peak limit use",
        Scale::Fit,
        Unit::Count,
        &limits,
        note.as_deref(),
    );

    let total = [Line::from("All requests", "s1", &points, |b| {
        let hl = health(b)?;
        let n: u64 = hl.requests.iter().flatten().sum();
        Some(per_minute(hl, n))
    })];
    let details: Vec<Option<String>> = (points.iter().enumerate())
        .map(|(i, b)| {
            let hl = health(b)?;
            let each: Vec<String> = (Route::ALL.iter().zip(&hl.requests))
                .map(|(r, n)| (r, n.iter().sum::<u64>()))
                .filter(|(_, n)| *n > 0)
                .map(|(r, n)| format!("{} {n}", r.name()))
                .collect();
            (!each.is_empty()).then(|| format!("{}: {}", when(i), each.join(" · ")))
        })
        .collect();
    let chart = Chart::new("API requests", Scale::Fit, Unit::Of("requests/min"), &total)
        .note(Some(
            "Long polls included; hover an interval for its routes.",
        ))
        .details(&details);
    plot.draw(h, &chart);

    let latency: Vec<Line> = (Route::ALL.iter().enumerate())
        .filter(|(_, route)| **route != Route::LongPoll)
        .map(|(r, route)| {
            Line::bounded(route.name(), ROUTE_CLASSES[r], &points, move |b| {
                quantile(&health(b)?.requests[r], &LATENCY_MS, 0.95)
                    .map(|(ms, above)| (ms as f64, above))
            })
        })
        .collect();
    let note = format!(
        "Upper bound of the bucket each 95th percentile falls in, long polls excluded; a caret \
         marks one above {}.",
        ms_text(LATENCY_MS[LATENCY_MS.len() - 1] as f64)
    );
    let chart = Chart::new("API latency p95", Scale::Fit, Unit::Of("ms"), &latency)
        .note(Some(&note))
        .empty("No requests other than long polls in this range.");
    plot.draw(h, &chart);

    let failures = [
        Line::from("Server errors", "bad", &points, |b| {
            let hl = health(b)?;
            Some(hl.errors.iter().sum::<u64>() as f64)
        }),
        Line::from("Refused at capacity", "warn", &points, |b| {
            Some(api_refused(&health(b)?.refused) as f64)
        }),
    ];
    let (errors, refused) = (points.iter().filter_map(health)).fold((0u64, 0u64), |(e, r), hl| {
        (
            e + hl.errors.iter().sum::<u64>(),
            r + api_refused(&hl.refused),
        )
    });
    let details: Vec<Option<String>> = (points.iter().enumerate())
        .map(|(i, b)| {
            let hl = health(b)?;
            let (e, r) = (hl.errors.iter().sum::<u64>(), api_refused(&hl.refused));
            (e + r > 0).then(|| {
                format!(
                    "{}: {} · {r} refused at capacity",
                    when(i),
                    plural(e, "server error")
                )
            })
        })
        .collect();
    let note = format!(
        "Events in each {} interval: {} and {refused} refused at capacity in this range.",
        match v.width {
            w if w % 60 == 0 => format!("{}-hour", w / 60),
            w => format!("{w}-minute"),
        },
        plural(errors, "server error")
    );
    let chart = Chart::new("API failures", Scale::Fit, Unit::Count, &failures)
        .note(Some(&note))
        .details(&details);
    plot.stacked(h, &chart);
    h.raw("</div><h4>Diagnostics</h4><div class=\"charts\">");

    plot.chart(
        h,
        "Scheduler pass",
        Scale::Fit,
        Unit::Of("ms"),
        &[
            Line::from("Mean pass time", "s1", &points, |b| {
                let hl = health(b)?;
                let n: u64 = hl.passes.iter().sum();
                (n > 0).then(|| hl.pass_us as f64 / n as f64 / 1000.0)
            }),
            Line::bounded("95th-percentile bound", "s2", &points, |b| {
                quantile(&health(b)?.passes, &PASS_MS, 0.95).map(|(ms, above)| (ms as f64, above))
            }),
        ],
        Some(&format!(
            "One placement pass of the scheduler, not a job's wait; a caret marks a 95th \
             percentile above {}.",
            ms_text(PASS_MS[PASS_MS.len() - 1] as f64)
        )),
    );

    let dropped: u64 = (points.iter().filter_map(health))
        .map(|hl| hl.dropped)
        .sum();
    let note = (dropped > 0).then(|| {
        format!(
            "{} of history missing in this range: they show as gaps.",
            plural(dropped, "minute")
        )
    });
    plot.chart(
        h,
        "History delay",
        Scale::AtLeast(1.0),
        Unit::Seconds,
        &[Line::from(
            "Longest delay in interval",
            "s1 peak",
            &points,
            |b| Some(health(b)?.most_lag_ms as f64 / 1000.0),
        )],
        note.as_deref(),
    );
    h.raw("</div>");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_quantile_is_its_bucket_s_upper_bound() {
        let bounds = [5, 10, 25];
        assert_eq!(quantile(&[0, 0, 0, 0], &bounds, 0.95), None);
        assert_eq!(quantile(&[19, 1, 0, 0], &bounds, 0.95), Some((5, false)));
        assert_eq!(quantile(&[18, 2, 0, 0], &bounds, 0.95), Some((10, false)));
        assert_eq!(quantile(&[1, 0, 0, 1], &bounds, 0.95), Some((25, true)));
        let mut requests = [[0u64; LATENCY_MS.len() + 1]; crate::health::ROUTES];
        requests[Route::Jobs as usize][0] = 2;
        requests[Route::LongPoll as usize][5] = 7;
        assert_eq!(answered(&requests)[0], 2);
        assert_eq!(answered(&requests).iter().sum::<u64>(), 2);
    }

    /// A clock set back behind the history's open minutes reads and charts the range up to
    /// now, and a hub with no samples yet shows dashes.
    #[test]
    fn a_view_with_nothing_sampled_reads_and_renders() {
        let now_ms = crate::history::now_ms();
        let ahead = now_ms + 400 * 86_400_000;
        let history = crate::history::History::start(crate::history::Store::memory(), ahead);
        let db = std::sync::Arc::new(crate::store::Db::open_memory().unwrap());
        let hub = Hub::new(db, None).with_history(history.unwrap());
        for range in Range::ALL {
            let v = View::read(&hub, range).unwrap();
            assert!(
                v.end <= minute_of(crate::history::now_ms()) + 1,
                "{range:?}"
            );
            let html = fragment(&v).into_string();
            assert!(html.contains("<span class=\"v\">–</span>"), "{html}");
        }
    }

    /// Tiles from the samples in memory, charts from the history's open minutes.
    #[test]
    fn the_view_shows_the_hub_s_health() {
        use crate::health::{Permits, Process, Storage, Writer};
        // History discards time before its first minute. End the five-second sample
        // halfway through that minute so the charts receive its full counts.
        let minute_ms = crate::history::MINUTE_MS;
        let now_ms = crate::history::now_ms() / minute_ms * minute_ms + minute_ms / 2;
        let history = crate::history::History::start(crate::history::Store::memory(), now_ms);
        let db = std::sync::Arc::new(crate::store::Db::open_memory().unwrap());
        let hub = Hub::new(db, None).with_history(history.unwrap());
        let status = |ticks: u64, jobs: u64, errors: u64| {
            let mut s = Status {
                process: Some(Process {
                    cpu_ticks: ticks,
                    rss_bytes: 256 << 20,
                    mem_limit_bytes: Some(Some(1 << 30)),
                }),
                storage: Some(Storage {
                    db_bytes: Some(3 << 20),
                    history_bytes: Some(5 << 20),
                    free_bytes: Some(40 << 30),
                    size_bytes: Some(100 << 30),
                }),
                sessions: [4, 1, 1],
                permits: [Permits { used: 1, limit: 4 }; crate::health::POOLS],
                writer: Some(Writer::default()),
                ..Status::default()
            };
            s.permits[Pool::ClientRequests as usize] = Permits { used: 3, limit: 4 };
            s.counters.requests[Route::Jobs as usize][2] = jobs;
            s.counters.requests[Route::LongPoll as usize][11] = 50;
            s.counters.errors[Route::Jobs as usize] = errors;
            // One reservation past the last bucket; downloads turned away, not API requests.
            s.counters.requests[Route::Reservations as usize][LATENCY_MS.len()] = errors / 2;
            s.counters.refused[Pool::Downloads as usize] = 5 * errors;
            s
        };
        let t0 = Instant::now();
        let (first, second) = (status(100, 0, 0), status(150, 40, 2));
        hub.own.sampled(t0, first.clone());
        let t1 = t0 + Duration::from_secs(5);
        hub.own.sampled(t1, second.clone());
        let sample = crate::health::tests_sample(&(t0, first), &second, t1);
        let history = hub.history.as_ref().unwrap();
        history.add_gauges(&Source::hub(), &sample, now_ms);
        let html = fragment(&View::read(&hub, Range::Hour).unwrap()).into_string();
        for want in [
            "<h3>Hub service now</h3>",
            "<span class=\"k\">Hub process CPU</span><span class=\"v\">0.1 cores</span>",
            "<span class=\"v\">256 MiB resident</span><span class=\"s\">Cgroup ceiling 1 GiB</span>",
            "<span class=\"v\">40 GiB free</span><span class=\"s\">40 % of 100 GiB</span>",
            "<span class=\"v\">3 of 4 in use</span><span class=\"s\">API requests · 75 %</span>",
            "<h3>API activity · last 5 s</h3>",
            "<div class=\"tile\" title=\"Long polls excluded\"><span class=\"k\">API response \
             time</span><span class=\"v\">≤ 25 ms</span><span class=\"s\">95th percentile · 41 \
             requests</span></div>",
            "<span class=\"k\">API failures and refusals</span><span class=\"v\">2 events</span>\
             <span class=\"s\">2 server errors · 0 refused at capacity</span>",
            "reservations</span> <b>&gt; 30000 ms</b>",
            " above\" d=\"M",
            "a caret marks one above 30 s.",
            "<h3>Hub service</h3>",
            ">Hub CPU (cores)</figcaption>",
            ">Hub memory (MiB)</figcaption>",
            ">Free space (GiB)</figcaption>",
            "Filesystem capacity</span> <b>100 GiB</b>",
            ">Database size (MiB)</figcaption>",
            "Hub database · interval mean</span> <b>3 MiB</b>",
            ">Peak peers</figcaption>",
            "Peak connected nodes</span> <b>4</b>",
            ">Peak limit use</figcaption>",
            "Latest limit: ",
            ">API requests (requests/min)</figcaption>",
            ">API latency p95 (ms)</figcaption>",
            ">API failures</figcaption>",
            "<path class=\"area bad\"",
            "<h4>Diagnostics</h4>",
            ">Scheduler pass (ms)</figcaption>",
            ">History delay (s)</figcaption>",
            "<h3>Host resources · <a href=\"/hub?tab=usage\">Usage page</a></h3>",
        ] {
            assert!(html.contains(want), "{want}: {html}");
        }
        // A limit that cannot be read is not shown as none set.
        for (limit, want) in [
            (Some(None), "No cgroup limit set"),
            (None, "Limit unavailable"),
        ] {
            let mut s = status(200, 40, 2);
            s.process = s.process.map(|p| Process {
                mem_limit_bytes: limit,
                ..p
            });
            hub.own.sampled(t1 + Duration::from_secs(5), s);
            let html = fragment(&View::read(&hub, Range::Hour).unwrap()).into_string();
            let want =
                format!("<span class=\"v\">256 MiB resident</span><span class=\"s\">{want}</span>");
            assert!(html.contains(&want), "{want}: {html}");
        }
    }

    #[test]
    fn only_long_polls_leave_no_response_time() {
        let db = std::sync::Arc::new(crate::store::Db::open_memory().unwrap());
        let hub = Hub::new(db, None);
        let status = |polls: u64| {
            let mut s = Status::default();
            s.counters.requests[Route::LongPoll as usize][3] = polls;
            s
        };
        let t0 = Instant::now();
        hub.own.sampled(t0, status(0));
        hub.own.sampled(t0 + Duration::from_secs(5), status(9));
        let html = fragment(&View::read(&hub, Range::Hour).unwrap()).into_string();
        let want = "<div class=\"tile\" title=\"Long polls excluded\"><span class=\"k\">API \
                    response time</span><span class=\"v\">No requests</span></div>";
        assert!(html.contains(want), "{html}");
    }
}
