//! The *Usage* tab of a node's page, or of another host's: its CPU, memory, storage, network
//! and, for a node, jobs over the last hour ([`crate::usage`]) or a longer [`Range`]
//! ([`crate::history`]), as SVG charts drawn here and coloured by `ui.css`, so they follow the
//! theme with no script.

use std::time::{Duration, Instant};

use vk_hub_proto::{Inventory, MAX_NICS, MAX_USAGE_DISKS, StorageRole};

use super::html::Html;
use crate::history::Bucket;
use crate::history::bucket::ratio;
use crate::history::store::{MINUTES, QUARTERS, SIX_HOURS, Tier};
use crate::usage::{Disk, Nic, Sample, Source, WINDOW};

/// SVG dimensions and plot bounds, in user units.
const WIDTH: f64 = 600.0;
const HEIGHT: f64 = 170.0;
const LEFT: f64 = 46.0;
const RIGHT: f64 = 592.0;
const TOP: f64 = 8.0;
const BOTTOM: f64 = 146.0;

/// A latest sample older than this is said to be.
pub(super) const STALE: Duration = Duration::from_secs(60);

/// Host inventory supplies disk roles and hardware details missing from earlier samples.
#[derive(Default)]
pub(super) struct Host<'a> {
    pub(super) cpus: Option<u32>,
    pub(super) mem_total_mib: Option<u64>,
    /// What each block device holds, by `major:minor`.
    pub(super) disks: Vec<(&'a str, &'static str)>,
    /// Nodes show committed memory, the memory budget and a jobs chart.
    pub(super) jobs: bool,
}

impl<'a> Host<'a> {
    /// A node's, by its `inventory`.
    pub(super) fn node(inventory: Option<&'a Inventory>) -> Host<'a> {
        let Some(i) = inventory else {
            return Host {
                jobs: true,
                ..Host::default()
            };
        };
        Host {
            cpus: Some(i.hardware.cpus).filter(|&n| n > 0),
            mem_total_mib: i.hardware.mem_total_mib,
            disks: (i.storage.iter())
                .map(|f| {
                    let role = match f.role {
                        StorageRole::Jobs => "jobs",
                        StorageRole::Checkouts => "checkouts",
                    };
                    (f.device.as_str(), role)
                })
                .collect(),
            jobs: true,
        }
    }

    /// A registry's, by its `inventory`.
    pub(super) fn registry(inventory: Option<&'a vk_hub_proto::registry::Inventory>) -> Host<'a> {
        let Some(i) = inventory else {
            return Host::default();
        };
        let host = i.host.as_ref();
        Host {
            cpus: host.map(|h| h.cpus).filter(|&n| n > 0),
            mem_total_mib: host.and_then(|h| h.mem_total_mib),
            disks: (i.store_device.iter())
                .map(|d| (d.as_str(), "store"))
                .collect(),
            jobs: false,
        }
    }

    /// The hub's own, as its sampler last read it.
    pub(super) fn hub(own: Option<&'a crate::health::OwnHost>) -> Host<'a> {
        let Some(own) = own else {
            return Host::default();
        };
        Host {
            cpus: Some(own.host.cpus).filter(|&n| n > 0),
            mem_total_mib: own.host.mem_total_mib,
            disks: (own.device.iter())
                .map(|d| (d.as_str(), "hub state"))
                .collect(),
            jobs: false,
        }
    }

    /// Chart labels from the relay inventory.
    pub(super) fn relay(inventory: Option<&'a vk_hub_proto::gitlab::Inventory>) -> Host<'a> {
        let Some(i) = inventory else {
            return Host::default();
        };
        let host = i.host.as_ref();
        Host {
            cpus: host.map(|h| h.cpus).filter(|&n| n > 0),
            mem_total_mib: host.and_then(|h| h.mem_total_mib),
            disks: (i.state_device.iter())
                .map(|d| (d.as_str(), "relay state"))
                .collect(),
            jobs: false,
        }
    }

    /// The title of disk `device`'s chart.
    fn disk_title(&self, device: &str) -> String {
        let roles: Vec<&str> = (self.disks.iter())
            .filter(|(d, _)| *d == device)
            .map(|(_, role)| *role)
            .collect();
        if roles.is_empty() {
            format!("Disk I/O · {device}")
        } else {
            format!("Disk I/O · {} ({device})", roles.join(" and "))
        }
    }
}

/// The tab's fragment: a chart for each of CPU, memory, the disks and NICs reported in the
/// hour to `now` (those of the latest sample first, at most as many as one sample holds), and
/// a node's jobs; or a line saying there is nothing to chart.
pub(super) fn section(h: &mut Html, samples: &[Sample], host: &Host, now: Instant) {
    h.raw("<section><h2>Last hour</h2>");
    if hour_charts(h, samples, host, now) {
        h.raw("<p class=\"sub\">")
            .text(Range::Hour.interval_note())
            .raw(" A gap in a line is a time it was not measured, or a restart.</p>");
    }
    h.raw("</section>");
}

/// Render the hourly charts without the section heading or footer. Return whether any were drawn.
pub(super) fn hour_charts(h: &mut Html, samples: &[Sample], host: &Host, now: Instant) -> bool {
    let age = |s: &Sample| now.saturating_duration_since(s.at);
    let samples: Vec<&Sample> = samples.iter().filter(|s| age(s) <= WINDOW).collect();
    let Some(latest) = samples.last() else {
        h.raw("<p class=\"empty\">No usage reported in the last hour.</p>");
        return false;
    };
    if age(latest) >= STALE {
        h.raw("<p class=\"sub\">Last reported ")
            .text(age(latest).as_secs() / 60)
            .raw(" min ago.</p>");
    }
    let x = |s: &Sample| RIGHT - age(s).as_secs_f64() / WINDOW.as_secs_f64() * (RIGHT - LEFT);
    // Estimate sample times by subtracting whole seconds of monotonic age from the wall clock.
    let now_secs = crate::now_secs();
    let plot = Plot {
        x: samples.iter().map(|s| (x(s), s.joined)).collect(),
        at: Times::Listed(
            (samples.iter())
                .map(|s| now_secs.saturating_sub(age(s).as_secs()))
                .collect(),
        ),
        step: 0,
        range: Range::Hour,
        latest: samples.len().checked_sub(1),
    };
    h.raw("<div class=\"charts\">");

    let pct = |f: f32| f64::from(f) * 100.0;
    plot.chart(
        h,
        "CPU",
        Scale::Fixed(100.0),
        Unit::Percent,
        &[
            Line::of("CPU busy", "s1", &samples, |s| s.cpu.map(|c| pct(c.busy))),
            Line::of("CPU steal", "s2", &samples, |s| s.cpu.map(|c| pct(c.steal))),
            Line::of("Time tasks waited for CPU", "s3", &samples, |s| {
                s.stall.map(|p| pct(p.cpu_some))
            }),
        ],
        cpus_text(host.cpus).as_deref(),
    );

    let bytes = |mib: u64| mib as f64 * MIB;
    let sampled = |s: &Sample| s.mem_total_mib;
    let total = |s: &Sample| sampled(s).or(host.mem_total_mib);
    let known = samples.iter().any(|s| total(s).is_some());
    let mut lines = vec![match known {
        true => Line::of("Used", "s1", &samples, |s| {
            Some(bytes(total(s)?.saturating_sub(s.mem_available_mib?)))
        }),
        false => Line::of("Available", "s1", &samples, |s| {
            s.mem_available_mib.map(bytes)
        }),
    }];
    if known {
        lines.push(Line::of("Physical memory", "ref", &samples, |s| {
            total(s).map(bytes)
        }));
    }
    if host.jobs {
        lines.extend([
            Line::of("Reserved for jobs", "s2", &samples, |s| {
                s.admission.as_ref().map(|a| bytes(a.committed_mib))
            }),
            Line::of("Job memory budget", "ref ref2", &samples, |s| {
                s.admission.as_ref().and_then(|a| a.budget_mib).map(bytes)
            }),
        ]);
    }
    // Use inventory capacity when a sample omits physical memory.
    let note = (known && !samples.iter().any(|s| sampled(s).is_some()))
        .then_some("Physical memory as last reported.");
    plot.chart(
        h,
        if known {
            "Memory"
        } else {
            "Available host memory"
        },
        Scale::Fit,
        Unit::Bytes,
        &lines,
        note,
    );

    let devices = latest_first(
        &samples,
        |s| s.disks.iter().map(|d| &*d.device),
        MAX_USAGE_DISKS,
    );
    if devices.is_empty() {
        none(h, "Disk I/O", "No disk I/O reported for this host.");
    }
    for device in devices {
        let disk =
            |s: &Sample| -> Option<Disk> { s.disks.iter().find(|d| &*d.device == device).cloned() };
        let title = host.disk_title(device);
        let note = disk(latest).map(|d| {
            format!(
                "Latest: {} reads/s · {} writes/s · busy {}",
                round(f64::from(d.reads_per_s)),
                round(f64::from(d.writes_per_s)),
                percent_text(pct(d.busy))
            )
        });
        plot.chart(
            h,
            &title,
            Scale::Fit,
            Unit::BytesPerS,
            &[
                Line::of("Read", "s1", &samples, |s| {
                    disk(s).map(|d| f64::from(d.read_bytes_per_s))
                }),
                Line::of("Write", "s2", &samples, |s| {
                    disk(s).map(|d| f64::from(d.write_bytes_per_s))
                }),
            ],
            note.as_deref(),
        );
    }

    let names = latest_first(&samples, |s| s.nics.iter().map(|n| &*n.name), MAX_NICS);
    if names.is_empty() {
        none(h, "Network", "No network interface reported.");
    }
    for name in names {
        let nic = |s: &Sample| -> Option<Nic> { s.nics.iter().find(|n| &*n.name == name).cloned() };
        let mut note: Vec<String> = Vec::new();
        if let Some(m) = nic(latest).as_ref().and_then(|n| n.speed_mbps) {
            note.push(format!("Link {}", link_text(m)));
        }
        if let Some(n) = nic(latest).filter(|n| n.drops_per_s > 0.0 || n.errors_per_s > 0.0) {
            note.push(format!(
                "latest: {} drops/s · {} errors/s",
                round(f64::from(n.drops_per_s)),
                round(f64::from(n.errors_per_s))
            ));
        }
        let note = note.join(" · ");
        plot.chart(
            h,
            &format!("Network · {name}"),
            Scale::Fit,
            Unit::BytesPerS,
            &[
                Line::of("Received", "s1", &samples, |s| {
                    nic(s).map(|n| f64::from(n.rx_bytes_per_s))
                }),
                Line::of("Sent", "s2", &samples, |s| {
                    nic(s).map(|n| f64::from(n.tx_bytes_per_s))
                }),
            ],
            Some(&note).filter(|n| !n.is_empty()).map(String::as_str),
        );
    }

    if host.jobs {
        plot.chart(
            h,
            "Jobs",
            Scale::Fit,
            Unit::Count,
            &[
                Line::of("Running", "s1", &samples, |s| {
                    s.admission.as_ref().map(|a| f64::from(a.running))
                }),
                Line::of("Waiting to start", "s2", &samples, |s| {
                    s.admission.as_ref().map(|a| f64::from(a.waiting))
                }),
            ],
            None,
        );
    }
    h.raw("</div>");
    true
}

/// Bytes in a MiB.
const MIB: f64 = (1u64 << 20) as f64;

/// Logical CPU count for the chart note, if known.
fn cpus_text(cpus: Option<u32>) -> Option<String> {
    match cpus? {
        1 => Some("1 logical CPU".to_string()),
        n => Some(format!("{n} logical CPUs")),
    }
}

/// Show why device data is missing and reserve two legend rows for its series.
fn none(h: &mut Html, title: &str, why: &str) {
    empty(h, title, why, None, 2);
}

/// What the tab charts: the samples of the hour, or the history of a longer range.
pub(super) enum View {
    Hour(Vec<Sample>),
    Span(Span),
}

impl View {
    /// `source`'s usage over `range`, as of now.
    pub(super) fn read(
        hub: &crate::server::Hub,
        source: &Source,
        range: Range,
    ) -> anyhow::Result<View> {
        let quiet = hub.heartbeat * crate::server::MISSED_HEARTBEATS;
        let span = read_span(hub.history.as_deref(), source, range, quiet)?;
        Ok(match span {
            Some(span) => View::Span(span),
            None => View::Hour(hub.usage.samples(source, Instant::now())),
        })
    }

    /// Use live samples for the last hour. For longer ranges, reuse the dashboard's closed
    /// rows for `source` in `[from, to)`. `None` means history is unavailable.
    pub(super) fn of_rows(
        hub: &crate::server::Hub,
        source: &Source,
        range: Range,
        (from, to): (u32, u32),
        rows: Option<Vec<(u32, u32, Bucket)>>,
    ) -> View {
        if range == Range::Hour {
            return View::Hour(hub.usage.samples(source, Instant::now()));
        }
        View::Span(Span {
            range,
            from,
            to,
            now: crate::history::now_ms() as f64 / 60_000.0,
            quiet: hub.heartbeat * crate::server::MISSED_HEARTBEATS,
            rows: rows.map(std::sync::Arc::new),
        })
    }

    /// Render this view without the Usage section's heading or footer.
    pub(super) fn charts(&self, h: &mut Html, host: &Host) {
        match self {
            View::Hour(samples) => hour_charts(h, samples, host, Instant::now()),
            View::Span(span) => span_charts(h, span, host),
        };
    }

    pub(super) fn range(&self) -> Range {
        match self {
            View::Hour(_) => Range::Hour,
            View::Span(span) => span.range,
        }
    }

    /// The tab's fragment.
    pub(super) fn section(&self, h: &mut Html, host: &Host) {
        match self {
            View::Hour(samples) => section(h, samples, host, Instant::now()),
            View::Span(span) => history_section(h, span, host),
        }
    }
}

/// The query of the tab over `range`, and of its stream.
pub(super) fn query(range: Range) -> String {
    match range {
        Range::Hour => "tab=usage".to_string(),
        r => format!("tab=usage&range={}", r.param()),
    }
}

/// The range whose tab or stream `query` is, if it is one's.
pub(super) fn of_query(query: &str) -> Option<Range> {
    Range::ALL.into_iter().find(|&r| query == self::query(r))
}

/// Link to each usage range at `path` and mark `here` as current.
pub(super) fn ranges(h: &mut Html, path: &str, here: Range) {
    h.raw("<nav class=\"ranges\" aria-label=\"Usage range\">");
    for r in Range::ALL {
        h.raw("<a href=\"")
            .text(path)
            .raw("?")
            .text(query(r))
            .raw("\"")
            .raw(if r == here {
                " aria-current=\"page\""
            } else {
                ""
            })
            .raw(">")
            .raw(r.param())
            .raw("</a>");
    }
    h.raw("</nav>");
}

/// How far back the tab looks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Range {
    /// From the samples in memory.
    Hour,
    /// From the history's minutes.
    Day,
    /// From its quarter hours.
    Week,
    Month,
    /// From its six-hour periods.
    Year,
}

impl Range {
    pub(super) const ALL: [Range; 5] = [
        Range::Hour,
        Range::Day,
        Range::Week,
        Range::Month,
        Range::Year,
    ];

    /// The range a `range` query value names; the hour without one.
    pub(super) fn of(value: Option<&str>) -> Option<Range> {
        match value {
            None => Some(Range::Hour),
            Some(v) => Range::ALL.into_iter().find(|r| r.param() == v),
        }
    }

    /// Its `range` query value, and its label.
    pub(super) fn param(self) -> &'static str {
        match self {
            Range::Hour => "1h",
            Range::Day => "24h",
            Range::Week => "7d",
            Range::Month => "30d",
            Range::Year => "1y",
        }
    }

    pub(super) fn heading(self) -> &'static str {
        match self {
            Range::Hour => "Last hour",
            Range::Day => "Last 24 hours",
            Range::Week => "Last 7 days",
            Range::Month => "Last 30 days",
            Range::Year => "Last year",
        }
    }

    fn ticks(self) -> &'static [&'static str] {
        match self {
            Range::Hour => &["-60 min", "-45 min", "-30 min", "-15 min", "now"],
            Range::Day => &["-24 h", "-18 h", "-12 h", "-6 h", "now"],
            Range::Week => &[
                "-7 d", "-6 d", "-5 d", "-4 d", "-3 d", "-2 d", "-1 d", "now",
            ],
            Range::Month => &["-30 d", "-20 d", "-10 d", "now"],
            Range::Year => &["-12 mo", "-9 mo", "-6 mo", "-3 mo", "now"],
        }
    }

    /// Sample or aggregation interval represented by each point.
    pub(super) fn interval_note(self) -> &'static str {
        match self {
            Range::Hour => "Each point is a sample.",
            Range::Day => "Each point covers 3 minutes.",
            Range::Week => "Each point covers 30 minutes.",
            Range::Month => "Each point covers 90 minutes.",
            Range::Year => "Each point covers 18 hours.",
        }
    }

    /// Dashboard point intervals. In the hourly view, host charts use samples and service
    /// charts use minutes.
    pub(super) fn board_note(self) -> &'static str {
        match self {
            Range::Hour => "Each point of a host chart is a sample, of the others a minute.",
            r => r.interval_note(),
        }
    }

    /// Its length in minutes.
    pub(super) fn minutes(self) -> u32 {
        const DAY: u32 = 24 * 60;
        match self {
            Range::Hour => 60,
            Range::Day => DAY,
            Range::Week => 7 * DAY,
            Range::Month => 30 * DAY,
            Range::Year => 365 * DAY,
        }
    }

    /// Its length, the history tier it reads, and the minutes each point of a chart sums: at
    /// most one per unit across the plot.
    pub(super) fn history(self) -> Option<(u32, &'static Tier, u32)> {
        let tier: &Tier = match self {
            Range::Hour => return None,
            Range::Day => &MINUTES,
            Range::Week | Range::Month => &QUARTERS,
            Range::Year => &SIX_HOURS,
        };
        let width = match self {
            Range::Hour | Range::Day => 3,
            Range::Week => 30,
            Range::Month => 90,
            Range::Year => 18 * 60,
        };
        Some((self.minutes(), tier, width))
    }
}

/// A host's history over a range longer than the hour.
pub(super) struct Span {
    range: Range,
    /// Minutes since the epoch: the range's start, and its end, the first minute not closed.
    from: u32,
    to: u32,
    /// Now on the hub's wall clock, in minutes since the epoch: where the charts end.
    now: f64,
    /// Maximum combined unmeasured time in the two rows at a chart point boundary.
    quiet: Duration,
    /// The buckets read, with their start and length in minutes, oldest first; `None` when
    /// the hub keeps no history.
    rows: Option<crate::history::Ranged>,
}

/// Read `source`'s history through the latest closed minute for ranges longer than an hour.
pub(super) fn read_span(
    history: Option<&crate::history::History>,
    source: &Source,
    range: Range,
    quiet: Duration,
) -> anyhow::Result<Option<Span>> {
    let Some((minutes, tier, _)) = range.history() else {
        return Ok(None);
    };
    let now = crate::history::now_ms() as f64 / 60_000.0;
    let Some(history) = history else {
        return Ok(Some(Span {
            range,
            from: 0,
            to: 0,
            now,
            quiet,
            rows: None,
        }));
    };
    let to = history.open_from();
    let from = (now as u32).saturating_sub(minutes);
    let rows = history.range(source, tier, from, to)?;
    Ok(Some(Span {
        range,
        from,
        to,
        now,
        quiet,
        rows: Some(rows),
    }))
}

/// The tab's fragment over `span`: the charts [`section`] draws, each point the mean of its
/// period, with the busiest minute, the most memory in use and the most jobs waiting beside
/// the means.
pub(super) fn history_section(h: &mut Html, span: &Span, host: &Host) {
    h.raw("<section><h2>")
        .raw(span.range.heading())
        .raw("</h2>");
    if span_charts(h, span, host) {
        h.raw("<p class=\"sub\">")
            .text(span.range.interval_note())
            .raw(" A gap in a line means measurements may be missing there.</p>");
    }
    h.raw("</section>");
}

/// Render history charts without the section heading or footer. Return whether any were drawn.
pub(super) fn span_charts(h: &mut Html, span: &Span, host: &Host) -> bool {
    let range = span.range;
    let Some((_, _, width)) = range.history() else {
        return false;
    };
    let Some(rows) = &span.rows else {
        h.raw("<p class=\"empty\">Usage history is unavailable.</p>");
        return false;
    };
    if !rows.iter().any(|(_, _, b)| b.host_measured()) {
        h.raw("<p class=\"empty\">No usage recorded in the ")
            .text(range.heading().to_lowercase())
            .raw(".</p>");
        return false;
    }
    // Points sum the rows of `width` minutes each, on multiples of it, so they keep their
    // periods as the range moves on.
    let first = span.from - span.from % width;
    let count = span.to.saturating_sub(first).div_ceil(width).max(1) as usize;
    let mut points = vec![Bucket::default(); count];
    for (start, _, bucket) in rows.iter().filter(|(_, _, b)| b.host_measured()) {
        let i = (start.saturating_sub(first) / width) as usize;
        if let Some(p) = points.get_mut(i) {
            p.absorb(bucket);
        }
    }
    // The plot of the measurement `ms` gives each row's time of: each point spans the first
    // start to the last end of the rows that measured it, so a line breaks where its own
    // measurement stops, even while others go on.
    let plot_of = |ms: &dyn Fn(&Bucket) -> Option<u64>| {
        let mut spans: Vec<Option<Reach>> = vec![None; count];
        for (start, len, bucket) in rows.iter() {
            let Some(ms) = ms(bucket).filter(|&ms| ms > 0) else {
                continue;
            };
            let i = (start.saturating_sub(first) / width) as usize;
            if let Some(s) = spans.get_mut(i) {
                Reach::add(s, *start, *len, ms, span.now);
            }
        }
        Plot::reaching(range, span.now, first, width, &spans, span.quiet)
    };
    let stall = plot_of(&|b| b.stall.map(|s| s.ms));
    let admission = plot_of(&|b| b.admission.map(|a| a.ms));
    let latest = |f: &dyn Fn(&Bucket) -> Option<u64>| points.iter().rev().find_map(f);
    h.raw("<div class=\"charts\">");

    let pct = |share: f64| share * 100.0;
    let cpus = latest(&|b| b.cpus.map(u64::from))
        .or(host.cpus.map(u64::from))
        .and_then(|n| u32::try_from(n).ok())
        .filter(|&n| n > 0);
    let mut note: Vec<String> = cpus_text(cpus).into_iter().collect();
    if range == Range::Month {
        let mut means: Vec<f64> = (rows.iter())
            .filter(|(_, len, _)| *len == QUARTERS.minutes)
            .filter_map(|(_, _, b)| b.cpu.filter(|c| c.total > 0))
            .map(|c| ratio(c.busy, c.total))
            .collect();
        means.sort_by(f64::total_cmp);
        if let Some(at) = (means.len() * 95).div_ceil(100).checked_sub(1)
            && let Some(p) = means.get(at)
        {
            note.push(format!(
                "95th percentile of 15-min means: {}",
                percent_text(pct(*p))
            ));
        }
    }
    let note = note.join(" · ");
    plot_of(&|b| b.cpu.map(|c| c.ms)).chart(
        h,
        "CPU",
        Scale::Fixed(100.0),
        Unit::Percent,
        &[
            Line::from("Mean busy", "s1", &points, |b| {
                b.cpu
                    .filter(|c| c.total > 0)
                    .map(|c| pct(ratio(c.busy, c.total)))
            }),
            Line::from("Busiest 1-min mean", "s1 peak", &points, |b| {
                b.cpu
                    .filter(|c| c.ms > 0)
                    .map(|c| f64::from(c.peak_minute) / 100.0)
            }),
            Line::from("Mean steal", "s2", &points, |b| {
                b.cpu
                    .filter(|c| c.total > 0)
                    .map(|c| pct(ratio(c.steal, c.total)))
            }),
            Line::from("Mean time tasks waited for CPU", "s3", &points, |b| {
                b.stall
                    .filter(|s| s.ms > 0)
                    .map(|s| pct(ratio(s.us[0], s.ms.saturating_mul(1000))))
            })
            .joined_as(&stall),
        ],
        Some(&note).filter(|n| !n.is_empty()).map(String::as_str),
    );

    let bytes = |mib: f64| mib * MIB;
    let recorded = points.iter().any(|b| b.mem.is_some_and(|m| m.total > 0));
    // Older rows measured memory without the host's total: average it over the rows that
    // recorded one.
    let mut total_ms = vec![0u64; count];
    for (start, _, bucket) in rows.iter().filter(|(_, _, b)| b.host_measured()) {
        let i = (start.saturating_sub(first) / width) as usize;
        if let (Some(ms), Some(m)) = (total_ms.get_mut(i), bucket.mem.filter(|m| m.total > 0)) {
            *ms = ms.saturating_add(m.ms);
        }
    }
    let indices: Vec<usize> = (0..count).collect();
    let mut lines = vec![
        Line::from("Mean used", "s1", &points, |b| {
            b.mem
                .filter(|m| m.ms > 0)
                .map(|m| bytes(ratio(m.used, m.ms)))
        }),
        Line::from("Peak used", "s1 peak", &points, |b| {
            let m = b.mem.filter(|m| m.ms > 0)?;
            Some(bytes(m.most_used as f64))
        }),
        Line::from("Physical memory", "ref", &indices, |&i| {
            let m = points[i].mem.filter(|m| m.ms > 0)?;
            match recorded {
                true => (m.total > 0).then(|| bytes(ratio(m.total, total_ms[i]))),
                false => host.mem_total_mib.map(|t| bytes(t as f64)),
            }
        }),
    ];
    if host.jobs {
        lines.extend([
            Line::from("Mean reserved for jobs", "s2", &points, |b| {
                b.admission
                    .filter(|a| a.ms > 0)
                    .map(|a| bytes(ratio(a.committed, a.ms)))
            })
            .joined_as(&admission),
            Line::from("Job memory budget", "ref ref2", &points, |b| {
                let g = b.admission?.budget.filter(|g| g.ms > 0)?;
                Some(bytes(ratio(g.sum, g.ms)))
            })
            .joined_as(&admission),
        ]);
    }
    let note =
        (!recorded && host.mem_total_mib.is_some()).then_some("Physical memory as last reported.");
    plot_of(&|b| b.mem.map(|m| m.ms)).chart(h, "Memory", Scale::Fit, Unit::Bytes, &lines, note);

    let devices = newest_first(
        &points,
        |b| b.disks.iter().map(|d| d.device.as_str()),
        MAX_USAGE_DISKS,
    );
    if devices.is_empty() {
        none(h, "Disk I/O", "No disk I/O reported for this host.");
    }
    for device in devices {
        let disk = |b: &Bucket| {
            b.disks
                .iter()
                .find(|d| d.device == device)
                .filter(|d| d.ms > 0)
                .cloned()
        };
        let title = host.disk_title(device);
        let all = points.iter().filter_map(disk);
        let (busy_ms, ms, peak) = all.fold((0, 0, 0), |(busy, ms, peak), d| {
            (busy + d.busy_ms, ms + d.ms, peak.max(d.peak_minute))
        });
        let note = format!(
            "Disk busy · mean {} · busiest minute {}",
            percent_text(pct(ratio(busy_ms, ms))),
            percent_text(f64::from(peak) / 100.0)
        );
        let per_s = |bytes: u64, ms: u64| ratio(bytes, ms) * 1000.0;
        plot_of(&|b| disk(b).map(|d| d.ms)).chart(
            h,
            &title,
            Scale::Fit,
            Unit::BytesPerS,
            &[
                Line::from("Mean read", "s1", &points, |b| {
                    disk(b).map(|d| per_s(d.read_bytes, d.ms))
                }),
                Line::from("Mean write", "s2", &points, |b| {
                    disk(b).map(|d| per_s(d.write_bytes, d.ms))
                }),
            ],
            Some(&note),
        );
    }

    let names = newest_first(
        &points,
        |b| b.nics.iter().map(|n| n.name.as_str()),
        MAX_NICS,
    );
    if names.is_empty() {
        none(h, "Network", "No network interface reported.");
    }
    for name in names {
        let nic = |b: &Bucket| {
            b.nics
                .iter()
                .find(|n| n.name == name)
                .filter(|n| n.ms > 0)
                .cloned()
        };
        let all = points.iter().filter_map(nic);
        let (rx, tx, drops, errors) = all.fold((0, 0, 0, 0), |(rx, tx, d, e), n| {
            (
                rx.max(n.peak_minute_rx),
                tx.max(n.peak_minute_tx),
                d + n.drops,
                e + n.errors,
            )
        });
        let mut note = Vec::new();
        if let Some(m) = points.iter().rev().find_map(|b| nic(b)?.speed_mbps) {
            note.push(format!("Link {}", link_text(m)));
        }
        note.push(format!(
            "busiest minute received {} · busiest minute sent {}",
            rate_text(rx as f64),
            rate_text(tx as f64)
        ));
        if drops > 0 || errors > 0 {
            note.push(format!("{drops} drops, {errors} errors in range"));
        }
        let per_s = |bytes: u64, ms: u64| ratio(bytes, ms) * 1000.0;
        plot_of(&|b| nic(b).map(|n| n.ms)).chart(
            h,
            &format!("Network · {name}"),
            Scale::Fit,
            Unit::BytesPerS,
            &[
                Line::from("Mean received", "s1", &points, |b| {
                    nic(b).map(|n| per_s(n.rx_bytes, n.ms))
                }),
                Line::from("Mean sent", "s2", &points, |b| {
                    nic(b).map(|n| per_s(n.tx_bytes, n.ms))
                }),
            ],
            Some(&note.join(" · ")),
        );
    }

    if host.jobs {
        admission.chart(
            h,
            "Jobs",
            Scale::Fit,
            Unit::Count,
            &[
                Line::from("Running · mean", "s1", &points, |b| {
                    b.admission
                        .filter(|a| a.ms > 0)
                        .map(|a| ratio(a.running, a.ms))
                }),
                Line::from("Waiting to start · mean", "s2", &points, |b| {
                    b.admission
                        .filter(|a| a.ms > 0)
                        .map(|a| ratio(a.waiting, a.ms))
                }),
                Line::from("Most waiting at once", "s2 peak", &points, |b| {
                    b.admission
                        .filter(|a| a.ms > 0)
                        .map(|a| f64::from(a.most_waiting))
                }),
            ],
            None,
        );
    }
    h.raw("</div>");
    true
}

/// The distinct names `names` gives across `points`, newest first, at most `most` of them.
fn newest_first<'a, I: Iterator<Item = &'a str>>(
    points: &'a [Bucket],
    names: impl Fn(&'a Bucket) -> I,
    most: usize,
) -> Vec<&'a str> {
    let mut order: Vec<&str> = Vec::new();
    for b in points.iter().rev() {
        // A point lists its devices in the order first seen.
        let listed: Vec<&str> = names(b).collect();
        for name in listed.into_iter().rev() {
            if !order.contains(&name) {
                order.push(name);
            }
        }
    }
    order.truncate(most);
    order
}

/// A rate in bytes per second, in the power of 1024 that suits it.
pub(super) fn rate_text(v: f64) -> String {
    let (per, unit) = [
        (1u64 << 30, "GiB/s"),
        (1 << 20, "MiB/s"),
        (1 << 10, "KiB/s"),
    ]
    .into_iter()
    .find(|&(per, _)| v >= per as f64)
    .map_or((1.0, "B/s"), |(per, unit)| (per as f64, unit));
    value_text(v / per, unit)
}

/// Binary unit divisor and label for a byte count.
pub(super) fn bytes_unit(v: f64) -> (f64, &'static str) {
    [
        (1u64 << 40, "TiB"),
        (1 << 30, "GiB"),
        (1 << 20, "MiB"),
        (1 << 10, "KiB"),
    ]
    .into_iter()
    .find(|&(per, _)| v >= per as f64)
    .map_or((1.0, "B"), |(per, unit)| (per as f64, unit))
}

/// Format a signed byte count in binary units.
pub(super) fn bytes_text(v: f64) -> String {
    let (per, unit) = bytes_unit(v.abs());
    value_text(v / per, unit)
}

/// The distinct names `names` gives across `samples`, newest first, at most `most` of them.
fn latest_first<'a, I: Iterator<Item = &'a str>>(
    samples: &[&'a Sample],
    names: impl Fn(&'a Sample) -> I,
    most: usize,
) -> Vec<&'a str> {
    let mut seen = std::collections::HashSet::new();
    let mut order = Vec::new();
    for s in samples.iter().rev() {
        for name in names(s) {
            if seen.insert(name) {
                order.push(name);
            }
        }
    }
    order.truncate(most);
    order
}

/// Where each sample sits across the plot, and whether a line runs to it from the one before.
pub(super) struct Plot {
    pub(super) x: Vec<(f64, bool)>,
    /// Point start times for the legend heading.
    pub(super) at: Times,
    /// Interval length in seconds, or zero for an instantaneous sample.
    pub(super) step: u64,
    pub(super) range: Range,
    /// The point whose values the legends give: the latest measured.
    pub(super) latest: Option<usize>,
}

/// When each point of a [`Plot`] starts, in seconds since the epoch.
#[derive(Clone)]
pub(super) enum Times {
    /// Point `i` starts `i` steps after `first`. Clamp `x0 + i * dx` to the plot edges.
    Every { first: u64, x0: f64, dx: f64 },
    /// Each point's start.
    Listed(Vec<u64>),
}

/// One line of a chart: its value at each sample, where it has one.
pub(super) struct Line {
    label: &'static str,
    /// Its classes in `ui.css`: a series colour `s1`…`s7`, or `warn` or `bad` for a problem;
    /// `peak` for an extreme, drawn dotted; `ref` for a capacity or limit, drawn dashed grey.
    /// By default, `peak` shows the highest point and `ref` omits the range statistic.
    class: &'static str,
    values: Vec<Option<f64>>,
    /// Whether each value is only a bound the true one lies above.
    above: Vec<bool>,
    /// Whether a line runs to each value from the one before, where it differs from the
    /// chart's plot.
    joins: Option<Vec<bool>>,
    /// What the legend gives for the whole range.
    over: Over,
}

/// A line's figure over the whole range shown.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Over {
    /// The mean of its points, for a series of values.
    Mean,
    /// Its highest point, for a series of peaks.
    Max,
    /// Its lowest point, for a series of lows.
    Min,
    /// None, for a capacity or limit.
    Nothing,
}

impl Over {
    /// Legend label and tooltip.
    fn name(self) -> (&'static str, &'static str) {
        match self {
            Over::Mean => ("mean", "Mean of the points shown"),
            Over::Max => ("max", "Highest point shown"),
            Over::Min => ("min", "Lowest point shown"),
            Over::Nothing => ("", ""),
        }
    }
}

impl Line {
    /// The line of `value` at each of `points`.
    pub(super) fn from<T>(
        label: &'static str,
        class: &'static str,
        points: &[T],
        value: impl Fn(&T) -> Option<f64>,
    ) -> Line {
        Line::bounded(label, class, points, |p| value(p).map(|v| (v, false)))
    }

    /// Like [`Line::from`], but a true flag marks a lower bound. Plot it with a caret
    /// and prefix the legend value with `>`.
    pub(super) fn bounded<T>(
        label: &'static str,
        class: &'static str,
        points: &[T],
        value: impl Fn(&T) -> Option<(f64, bool)>,
    ) -> Line {
        let (values, above) = points
            .iter()
            .map(|p| match value(p).filter(|(v, _)| v.is_finite()) {
                Some((v, above)) => (Some(v), above),
                None => (None, false),
            })
            .unzip();
        let has = |c: &str| class.split_whitespace().any(|k| k == c);
        let over = if has("ref") {
            Over::Nothing
        } else if has("peak") {
            Over::Max
        } else {
            Over::Mean
        };
        Line {
            label,
            class,
            values,
            above,
            joins: None,
            over,
        }
    }

    /// For a series of lows: the legend gives its lowest point over the range.
    pub(super) fn lowest(self) -> Line {
        Line {
            over: Over::Min,
            ..self
        }
    }

    /// For a series of highs not drawn as peaks: the legend gives its highest point.
    pub(super) fn highest(self) -> Line {
        Line {
            over: Over::Max,
            ..self
        }
    }

    /// The legend's figure over the range: which, its value, and whether that value is only
    /// a lower bound.
    fn over(&self) -> Option<(Over, f64, bool)> {
        let mut points = (self.values.iter().zip(&self.above))
            .filter_map(|(v, &a)| Some((v.as_ref().copied()?, a)))
            .peekable();
        points.peek()?;
        let (v, above) = match self.over {
            Over::Nothing => return None,
            Over::Mean => {
                let (n, sum, above) = points.fold((0u32, 0.0, false), |(n, sum, above), (v, a)| {
                    (n + 1, sum + v, above || a)
                });
                (sum / f64::from(n), above)
            }
            // The highest value is a bound if any point that high is one.
            Over::Max => points.fold((f64::NEG_INFINITY, false), |(max, above), (v, a)| {
                if v > max {
                    (v, a)
                } else if v == max {
                    (max, above || a)
                } else {
                    (max, above)
                }
            }),
            // The lowest value is a bound only if every point that low is one.
            Over::Min => points.fold((f64::INFINITY, true), |(min, above), (v, a)| {
                if v < min {
                    (v, a)
                } else if v == min {
                    (min, above && a)
                } else {
                    (min, above)
                }
            }),
        };
        Some((self.over, v, above))
    }

    /// The line joined from point to point as `plot` joins them: for a measurement taken
    /// apart from the chart's own.
    pub(super) fn joined_as(self, plot: &Plot) -> Line {
        let joins = Some(plot.x.iter().map(|&(_, joined)| joined).collect());
        Line { joins, ..self }
    }

    fn of(
        label: &'static str,
        class: &'static str,
        samples: &[&Sample],
        value: impl Fn(&Sample) -> Option<f64>,
    ) -> Line {
        Line::from(label, class, samples, |s| value(s))
    }

    fn any(&self) -> bool {
        self.values.iter().any(Option::is_some)
    }
}

/// What a chart's values are, and so how they read.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Unit {
    /// A share in percent, on an axis from 0 to 100 %.
    Percent,
    /// Bytes per second, read in the power of 1024 that suits the chart's highest value.
    BytesPerS,
    /// Bytes in binary units chosen from the largest non-reference value.
    Bytes,
    /// Whole-number ticks and fractional means in the legend.
    Count,
    /// A duration in seconds, read in seconds, minutes or hours.
    Seconds,
    /// Unscaled values in this unit, formatted with [`significant`].
    Of(&'static str),
}

/// How high a chart's axis goes.
#[derive(Clone, Copy)]
pub(super) enum Scale {
    Fixed(f64),
    /// To this or the highest value, whichever is higher, rounded up.
    AtLeast(f64),
    /// To the highest value, rounded up.
    Fit,
}

impl Scale {
    /// This scale on an axis read in units of `per`.
    fn per(self, per: f64) -> Scale {
        match self {
            Scale::AtLeast(least) => Scale::AtLeast(least / per),
            s => s,
        }
    }
}

/// Default message for a chart with no measured values.
pub(super) const NOTHING: &str = "Nothing measured in this range.";

/// Series, axis and annotations for a [`Plot`].
pub(super) struct Chart<'a> {
    title: &'a str,
    scale: Scale,
    unit: Unit,
    lines: &'a [Line],
    note: Option<&'a str>,
    /// Replaces the plot when every series is empty.
    empty: &'a str,
    /// Extra details for each point, excluding its time and series values.
    details: &'a [Option<String>],
}

impl<'a> Chart<'a> {
    pub(super) fn new(title: &'a str, scale: Scale, unit: Unit, lines: &'a [Line]) -> Self {
        Chart {
            title,
            scale,
            unit,
            lines,
            note: None,
            empty: NOTHING,
            details: &[],
        }
    }

    /// With `note` as its caption's description.
    pub(super) fn note(self, note: Option<&'a str>) -> Self {
        Chart { note, ..self }
    }

    /// Override the empty-chart message.
    pub(super) fn empty(self, empty: &'a str) -> Self {
        Chart { empty, ..self }
    }

    pub(super) fn details(self, details: &'a [Option<String>]) -> Self {
        Chart { details, ..self }
    }
}

/// Start and end minutes of a point's measured rows, with unmeasured milliseconds in the
/// first and last rows.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Reach {
    from: u32,
    to: u32,
    head_ms: u64,
    tail_ms: u64,
}

impl Reach {
    /// Append a `len`-minute row with `ms` measured milliseconds. Count elapsed time only,
    /// up to `now` in minutes since the epoch.
    pub(super) fn add(reach: &mut Option<Reach>, start: u32, len: u32, ms: u64, now: f64) {
        let to = start.saturating_add(len);
        let now_ms = (now.max(0.0) * crate::history::MINUTE_MS as f64) as u64;
        let unmeasured = (u64::from(to) * crate::history::MINUTE_MS)
            .min(now_ms)
            .saturating_sub(u64::from(start) * crate::history::MINUTE_MS)
            .saturating_sub(ms);
        *reach = Some(match *reach {
            None => Reach {
                from: start,
                to,
                head_ms: unmeasured,
                tail_ms: unmeasured,
            },
            Some(r) => Reach {
                to,
                tail_ms: unmeasured,
                ..r
            },
        });
    }
}

/// Divisor and axis label for a measured maximum in `unit`.
fn axis_unit(unit: Unit, measured: f64) -> (f64, &'static str) {
    match unit {
        Unit::Percent => (1.0, "%"),
        Unit::Count => (1.0, ""),
        Unit::Of(unit) => (1.0, unit),
        Unit::Seconds => match measured {
            m if m >= 2.0 * 3600.0 => (3600.0, "h"),
            m if m >= 120.0 => (60.0, "min"),
            _ => (1.0, "s"),
        },
        Unit::BytesPerS => [
            (1u64 << 30, "GiB/s"),
            (1 << 20, "MiB/s"),
            (1 << 10, "KiB/s"),
        ]
        .into_iter()
        .find(|&(per, _)| measured >= per as f64)
        .map_or((1.0, "B/s"), |(per, unit)| (per as f64, unit)),
        Unit::Bytes => bytes_unit(measured),
    }
}

impl Plot {
    /// The plot of points `width` minutes each from minute `first`, over `range` to `now` in
    /// minutes since the epoch, each spanning `spans` of its rows' first start and last end.
    /// Join adjacent points only when rows on both sides reach their shared boundary.
    /// Fleet sums do not show when each host went unmeasured.
    pub(super) fn points(
        range: Range,
        now: f64,
        first: u32,
        width: u32,
        spans: &[Option<(u32, u32)>],
    ) -> Plot {
        let whole = |(from, to)| Reach {
            from,
            to,
            head_ms: 0,
            tail_ms: 0,
        };
        let reaches: Vec<_> = spans.iter().map(|s| s.map(whole)).collect();
        Plot::reaching(range, now, first, width, &reaches, Duration::ZERO)
    }

    /// Like [`Plot::points`], but break the line when the two boundary rows together exceed
    /// `quiet` in unmeasured time. Rows do not locate that time. A break can split continuous
    /// measurements at a boundary, and a gap within one point stays hidden.
    pub(super) fn reaching(
        range: Range,
        now: f64,
        first: u32,
        width: u32,
        reaches: &[Option<Reach>],
        quiet: Duration,
    ) -> Plot {
        let minutes = f64::from(range.minutes());
        // Plot each bucket at its midpoint, clamped to the plot edges.
        let x0 = LEFT
            + (f64::from(first) + 0.5 * f64::from(width) - (now - minutes)) / minutes
                * (RIGHT - LEFT);
        let dx = f64::from(width) / minutes * (RIGHT - LEFT);
        let x = |i: usize| (x0 + i as f64 * dx).clamp(LEFT, RIGHT);
        let quiet_ms = u64::try_from(quiet.as_millis()).unwrap_or(u64::MAX);
        // A line runs on from a point only where its rows reach the next one's.
        let joined = |i: usize| {
            let boundary = first + i as u32 * width;
            match (i.checked_sub(1).map(|p| reaches[p]), reaches[i]) {
                (Some(Some(a)), Some(b)) => {
                    a.to == boundary
                        && b.from == boundary
                        && a.tail_ms.saturating_add(b.head_ms) <= quiet_ms
                }
                _ => false,
            }
        };
        Plot {
            x: (0..reaches.len()).map(|i| (x(i), joined(i))).collect(),
            at: Times::Every {
                first: u64::from(first) * 60,
                x0,
                dx,
            },
            step: u64::from(width) * 60,
            range,
            latest: reaches.iter().rposition(Option::is_some),
        }
    }

    /// UTC sample time to the second, or interval start and end to the minute.
    fn when(&self, i: usize) -> Option<String> {
        // `YYYY-MM-DDTHH:MM:SSZ`.
        let from = crate::utc(self.start(i)?);
        Some(match self.step {
            0 => format!("{} {} UTC", &from[..10], &from[11..19]),
            step => {
                let to = crate::utc(self.start(i)? + step);
                // An interval that ends on another day names that day too.
                let end = if to[..10] == from[..10] {
                    to[11..16].to_string()
                } else {
                    format!("{} {}", &to[..10], &to[11..16])
                };
                format!("{} {}–{end} UTC", &from[..10], &from[11..16])
            }
        })
    }

    /// When point `i` starts, in seconds since the epoch; none past the last listed.
    pub(super) fn start(&self, i: usize) -> Option<u64> {
        match &self.at {
            Times::Every { first, .. } => Some(first + i as u64 * self.step),
            Times::Listed(at) => at.get(i).copied(),
        }
    }

    /// A chart of `lines` in `unit`, with `note` as its caption's description.
    pub(super) fn chart(
        &self,
        h: &mut Html,
        title: &str,
        scale: Scale,
        unit: Unit,
        lines: &[Line],
        note: Option<&str>,
    ) {
        self.draw(h, &Chart::new(title, scale, unit, lines).note(note));
    }

    /// Draw `c` as lines.
    pub(super) fn draw(&self, h: &mut Html, c: &Chart) {
        let highest_of = |lines: &mut dyn Iterator<Item = &Line>| {
            lines
                .flat_map(|l| l.values.iter().flatten())
                .fold(0.0f64, |a, &b| a.max(b))
        };
        // The unit suits what was measured; a reference such as a link's speed only raises
        // the axis.
        let measured = highest_of(&mut c.lines.iter().filter(|l| !l.class.contains("ref")));
        let (per, unit) = axis_unit(c.unit, measured);
        let title = titled(c.title, unit);
        if !c.lines.iter().any(Line::any) {
            empty(h, &title, c.empty, c.note, c.lines.len());
            return;
        }
        let highest = highest_of(&mut c.lines.iter()) / per;
        let top = self::top(c.scale.per(per), c.unit, highest);
        let y = |v: f64| BOTTOM - (v / per / top).clamp(0.0, 1.0) * (BOTTOM - TOP);
        self.open(h, &title, c.note, top, unit, c.unit == Unit::Count);
        for line in c.lines {
            let d = self.path(line, y);
            if d.is_empty() {
                continue;
            }
            h.raw("<path class=\"")
                .raw(line.class)
                .raw("\" d=\"")
                .text(d)
                .raw("\"/>");
            for ((&(x, _), v), _) in
                (self.x.iter().zip(&line.values).zip(&line.above)).filter(|(_, above)| **above)
            {
                let Some(v) = v else { continue };
                let y = y(*v);
                h.raw("<path class=\"")
                    .raw(line.class)
                    .raw(" above\" d=\"")
                    .text(format!(
                        "M{:.1} {:.1}L{x:.1} {:.1}L{:.1} {:.1}",
                        x - 3.0,
                        y - 3.0,
                        y - 7.0,
                        x + 3.0,
                        y - 3.0
                    ))
                    .raw("\"/>");
            }
        }
        self.hits(h, c.details);
        cursor(h);
        h.raw("</svg>");
        self.legend(h, c, (per, unit), "");
        h.raw("</figure>");
    }

    /// Half the widest step between points, with a minimum of one SVG unit.
    fn half(&self) -> f64 {
        (self.x.windows(2))
            .map(|w| w[1].0 - w[0].0)
            .fold(2.0, f64::max)
            / 2.0
    }

    /// Without `charts.js`, each point with details shows them in an SVG tooltip,
    /// with its UTC time when available.
    fn hits(&self, h: &mut Html, details: &[Option<String>]) {
        let half = self.half();
        for (i, (&(x, _), detail)) in self.x.iter().zip(details).enumerate() {
            let Some(detail) = detail else { continue };
            let title = match self.when(i) {
                Some(when) => format!("{when}: {detail}"),
                None => detail.clone(),
            };
            let from = (x - half).max(LEFT);
            h.raw("<rect class=\"hit\" x=\"")
                .text(format!("{from:.1}"))
                .raw("\" y=\"")
                .text(TOP)
                .raw("\" width=\"")
                .text(format!("{:.1}", (x + half).min(RIGHT) - from))
                .raw("\" height=\"")
                .text(BOTTOM - TOP)
                .raw("\"><title>")
                .text(title)
                .raw("</title></rect>");
        }
    }

    /// Open the figure and draw the axes. The value axis runs to `top` in `unit`.
    /// With `whole`, omit fractional ticks.
    fn open(
        &self,
        h: &mut Html,
        title: &str,
        note: Option<&str>,
        top: f64,
        unit: &str,
        whole: bool,
    ) {
        caption(h, title, note);
        h.raw("<svg viewBox=\"0 0 ")
            .text(WIDTH)
            .raw(" ")
            .text(HEIGHT)
            .raw("\" role=\"img\" aria-label=\"")
            .text(title)
            .raw(", ")
            .text(self.range.heading().to_lowercase())
            .raw("\">");
        // Axes: the value at the bottom, middle and top; the range's ticks evenly across.
        h.raw("<g class=\"axis\">");
        let middle = top / 2.0;
        let ticks: &[f64] = if whole && middle.fract() != 0.0 {
            &[0.0, top]
        } else {
            &[0.0, middle, top]
        };
        for &v in ticks {
            let at = BOTTOM - (v / top).clamp(0.0, 1.0) * (BOTTOM - TOP);
            h.raw("<line x1=\"")
                .text(LEFT)
                .raw("\" x2=\"")
                .text(RIGHT)
                .raw("\" y1=\"")
                .text(at)
                .raw("\" y2=\"")
                .text(at)
                .raw("\"/><text x=\"")
                .text(LEFT - 4.0)
                .raw("\" y=\"")
                .text(at + 4.0)
                .raw("\" text-anchor=\"end\">")
                .text(axis_value(v, unit))
                .raw("</text>");
        }
        let ticks = self.range.ticks();
        let last = ticks.len() - 1;
        for (i, &label) in ticks.iter().enumerate() {
            let at = LEFT + (RIGHT - LEFT) * i as f64 / last as f64;
            h.raw("<text x=\"")
                .text(at)
                .raw("\" y=\"")
                .text(HEIGHT - 6.0)
                .raw("\" text-anchor=\"")
                .raw(match i {
                    0 => "start",
                    i if i == last => "end",
                    _ => "middle",
                })
                .raw("\">")
                .raw(label)
                .raw("</text>");
        }
        h.raw("</g>");
    }

    /// Draw `c`'s lines as layers stacked, each over those before it, each value across its
    /// point's width: where a layer has no value, none has.
    pub(super) fn stacked(&self, h: &mut Html, c: &Chart) {
        let layers = c.lines;
        // Each layer's top: its value over those before it.
        let mut tops: Vec<Vec<Option<f64>>> = Vec::new();
        for layer in layers {
            let below = tops.last();
            let top = (layer.values.iter().enumerate())
                .map(|(i, v)| {
                    let under = below.map_or(Some(0.0), |b| b[i]);
                    Some(under? + (*v)?)
                })
                .collect();
            tops.push(top);
        }
        let highest = (tops.last().into_iter().flatten().flatten()).fold(0.0f64, |a, &b| a.max(b));
        let (per, unit) = axis_unit(c.unit, highest);
        let title = titled(c.title, unit);
        if !layers.iter().any(Line::any) {
            empty(h, &title, c.empty, c.note, c.lines.len());
            return;
        }
        let top = self::top(c.scale.per(per), c.unit, highest / per);
        self.open(h, &title, c.note, top, unit, c.unit == Unit::Count);
        let y = |v: f64| BOTTOM - (v / per / top).clamp(0.0, 1.0) * (BOTTOM - TOP);
        let half = self.half();
        for (k, layer) in layers.iter().enumerate() {
            let upper = &tops[k];
            let lower = k.checked_sub(1).map(|b| &tops[b]);
            let mut d = String::new();
            // Each run of points following on from each other, as an area.
            let mut i = 0;
            while i < self.x.len() {
                if upper[i].is_none() {
                    i += 1;
                    continue;
                }
                let mut j = i + 1;
                while j < self.x.len() && upper[j].is_some() && self.x[j].1 {
                    j += 1;
                }
                let at = |p: usize, of: Option<&Vec<Option<f64>>>| {
                    y(of.and_then(|v| v[p]).unwrap_or(0.0))
                };
                // Each point's period across its width.
                let xs: Vec<(f64, usize)> = (i..j)
                    .flat_map(|p| {
                        let x = self.x[p].0;
                        [((x - half).max(LEFT), p), ((x + half).min(RIGHT), p)]
                    })
                    .collect();
                for (n, &(x, p)) in xs.iter().enumerate() {
                    let to = if n == 0 { 'M' } else { 'L' };
                    d.push_str(&format!("{to}{x:.1} {:.1}", at(p, Some(upper))));
                }
                for &(x, p) in xs.iter().rev() {
                    d.push_str(&format!("L{x:.1} {:.1}", at(p, lower)));
                }
                d.push('Z');
                i = j;
            }
            if d.is_empty() {
                continue;
            }
            h.raw("<path class=\"area ")
                .raw(layer.class)
                .raw("\" d=\"")
                .text(d)
                .raw("\"/>");
        }
        self.hits(h, c.details);
        cursor(h);
        h.raw("</svg>");
        self.legend(h, c, (per, unit), "area ");
        h.raw("</figure>");
    }

    /// Match each swatch to the chart kind and series style. Show values at the latest
    /// interval, formatted by unit. Scaled axis values use `per` units per `name`.
    /// Include point times, positions and series values for pointer and keyboard selection.
    fn legend(&self, h: &mut Html, c: &Chart, (per, name): (f64, &str), kind: &'static str) {
        let (lines, unit) = (c.lines, c.unit);
        let t0 = match &self.at {
            Times::Every { first, .. } => *first,
            Times::Listed(at) => at.first().copied().unwrap_or_default(),
        };
        h.raw("<ul class=\"legend\" data-t0=\"")
            .text(t0)
            .raw("\" data-step=\"")
            .text(self.step);
        match &self.at {
            // A grid: the script derives each point's time and position.
            Times::Every { x0, dx, .. } => {
                h.raw("\" data-n=\"")
                    .text(self.x.len())
                    .raw("\" data-x0=\"")
                    .text(format!("{x0:.2}"))
                    .raw("\" data-dx=\"")
                    .text(format!("{dx:.4}"))
                    .raw("\" data-within=\"")
                    .text(LEFT)
                    .raw(" ")
                    .text(RIGHT);
            }
            // Seconds from the first.
            Times::Listed(at) => {
                h.raw("\" data-at=\"")
                    .text(joined(
                        at.iter().map(|a| a.saturating_sub(t0).to_string()),
                        " ",
                    ))
                    .raw("\" data-x=\"")
                    .text(joined(self.x.iter().map(|(x, _)| format!("{x:.1}")), " "));
            }
        }
        if let Some(i) = self.latest {
            h.raw("\" data-latest=\"").text(i);
        }
        // Announce the time and all series values together on keyboard selection only.
        h.raw("\" aria-live=\"off\" aria-atomic=\"true\">");
        // `> ` marks a lower bound.
        let formatted = |v: f64, above: bool| {
            let text = match unit {
                Unit::Seconds => duration_text(v),
                Unit::Count => count_text(v),
                Unit::Percent => percent_text(v),
                _ => value_text(v / per, name),
            };
            format!("{}{text}", if above { "> " } else { "" })
        };
        let text = |line: &Line, i: usize| {
            let v = line.values.get(i).copied().flatten()?;
            Some(formatted(v, line.above.get(i) == Some(&true)))
        };
        let shown = |line: &Line| text(line, self.latest?);
        // Reserve the heading row even when no series has a latest value.
        h.raw(if lines.iter().any(|l| shown(l).is_some()) {
            "<li class=\"at\">"
        } else {
            "<li class=\"at unset\">"
        })
        .raw(match self.range {
            Range::Hour => "Latest:",
            _ => "Latest interval:",
        })
        .raw("</li>");
        for line in lines {
            let each = (0..self.x.len()).map(|i| text(line, i).unwrap_or_default());
            h.raw("<li data-v=\"")
                .text(joined(each, "|"))
                .raw("\"><i class=\"")
                .raw(kind)
                .raw(line.class)
                .raw("\"></i><span title=\"")
                .text(line.label)
                .raw("\">")
                .text(line.label)
                .raw("</span>");
            if let Some(text) = shown(line) {
                h.raw(" <b>").text(text).raw("</b>");
            }
            if let Some((over, v, above)) = line.over() {
                let (what, title) = over.name();
                h.raw("<small class=\"over\" title=\"")
                    .text(title)
                    .raw("\">")
                    .text(what)
                    .raw(" ")
                    .text(formatted(v, above))
                    .raw("</small>");
            }
            h.raw("</li>");
        }
        // charts.js shows the selected point's details here.
        if c.details.iter().any(Option::is_some) {
            let each = c.details.iter().map(|d| d.clone().unwrap_or_default());
            h.raw("<li class=\"detail unset\" data-d=\"")
                .text(joined(each, "|"))
                .raw("\"></li>");
        }
        h.raw("</ul>");
    }

    /// SVG path data for `line`: from each point to the next, broken where a value is missing
    /// or a sample does not follow on from the one before; a point alone is a dot.
    fn path(&self, line: &Line, y: impl Fn(f64) -> f64) -> String {
        let mut d = String::new();
        let mut run = 0;
        let mut previous = false;
        for (i, (&(x, joined), v)) in self.x.iter().zip(&line.values).enumerate() {
            let joined = line.joins.as_ref().map_or(joined, |j| j[i]);
            let Some(v) = v else {
                if run == 1 {
                    d.push_str("h0");
                }
                (run, previous) = (0, false);
                continue;
            };
            if previous && joined {
                d.push_str(&format!("L{x:.1} {:.1}", y(*v)));
                run += 1;
            } else {
                if run == 1 {
                    d.push_str("h0");
                }
                d.push_str(&format!("M{x:.1} {:.1}", y(*v)));
                run = 1;
            }
            previous = true;
        }
        if run == 1 {
            d.push_str("h0");
        }
        d
    }
}

fn joined(items: impl Iterator<Item = String>, by: &str) -> String {
    items.collect::<Vec<_>>().join(by)
}

/// Hidden until `charts.js` marks the selected point.
fn cursor(h: &mut Html) {
    h.raw("<line class=\"cursor\" x1=\"0\" x2=\"0\" y1=\"")
        .text(TOP)
        .raw("\" y2=\"")
        .text(BOTTOM)
        .raw("\"/>");
}

/// A chart's title, with the unit of its axis.
fn titled(title: &str, unit: &str) -> String {
    match unit {
        "" => title.to_string(),
        unit => format!("{title} ({unit})"),
    }
}

/// Without a note, the tooltip gives the full title. A note describes the focusable caption
/// and appears below it on hover or keyboard focus, headed by the full title. Focusing a
/// dashboard figure shows its legend. Stable IDs let live updates restore focus to the
/// figure or its noted caption. Repeated titles get numbered IDs.
fn caption(h: &mut Html, title: &str, note: Option<&str>) {
    let key = {
        use std::hash::{Hash, Hasher};
        let mut hash = std::hash::DefaultHasher::new();
        title.hash(&mut hash);
        let key = format!("{:x}", hash.finish());
        match h.as_str().matches(&format!("id=\"chart-{key}")).count() {
            0 => key,
            n => format!("{key}-{}", n + 1),
        }
    };
    h.raw("<figure class=\"chart\" id=\"chart-")
        .text(&key)
        .raw("\" tabindex=\"0\">");
    let Some(note) = note else {
        h.raw("<figcaption title=\"")
            .text(title)
            .raw("\">")
            .text(title)
            .raw("</figcaption>");
        return;
    };
    h.raw("<figcaption class=\"noted\" id=\"caption-")
        .text(&key)
        .raw("\" tabindex=\"0\" aria-describedby=\"note-")
        .text(&key)
        .raw("\">")
        .text(title)
        .raw("</figcaption><span class=\"note\"><b aria-hidden=\"true\">")
        .text(title)
        .raw("</b><span id=\"note-")
        .text(&key)
        .raw("\">")
        .text(note)
        .raw("</span></span>");
}

/// Replace the plot with the reason data is missing. Reserve the legend heading and
/// `series` rows, at least one for incoming data.
fn empty(h: &mut Html, title: &str, why: &str, note: Option<&str>, series: usize) {
    caption(h, title, note);
    h.raw("<p class=\"empty\">")
        .text(why)
        .raw("</p><ul class=\"legend unset\" aria-hidden=\"true\">");
    for _ in 0..=series.max(1) {
        h.raw("<li>&nbsp;</li>");
    }
    h.raw("</ul></figure>");
}

/// The top of an axis on `scale` for values up to `highest` in `unit`: a share's is 100 %, a
/// count's at least 1.
fn top(scale: Scale, unit: Unit, highest: f64) -> f64 {
    if unit == Unit::Percent {
        return 100.0;
    }
    let top = match scale {
        Scale::Fixed(top) => top,
        Scale::AtLeast(least) => rounded_up(highest.max(least)),
        Scale::Fit => rounded_up(highest),
    };
    match unit {
        Unit::Count => top.max(1.0),
        _ => top,
    }
}

/// The smallest of 1, 2 or 5 times a power of ten that is at least `v`; 1 for nothing above 0.
fn rounded_up(v: f64) -> f64 {
    if v <= 0.0 || !v.is_finite() {
        return 1.0;
    }
    let power = 10f64.powf(v.log10().floor());
    [1.0, 2.0, 5.0, 10.0]
        .into_iter()
        .map(|f| f * power)
        .find(|&step| step >= v * (1.0 - 1e-9))
        .unwrap_or(10.0 * power)
}

/// An axis value: at most three significant digits, as `top`'s ticks need.
fn axis_value(v: f64, unit: &str) -> String {
    let n = significant(v);
    match unit {
        "%" => format!("{n}%"),
        _ => n,
    }
}

/// A legend's value, with its unit: a count as [`count_text`], a share as [`percent_text`].
pub(super) fn value_text(v: f64, unit: &str) -> String {
    match unit {
        "" => count_text(v),
        "%" => percent_text(v),
        _ => format!("{} {unit}", significant(v)),
    }
}

/// Round to a whole percent, using `<1 %` and `>99 %` near the endpoints.
pub(super) fn percent_text(v: f64) -> String {
    match v {
        v if v <= 0.0 || !v.is_finite() => "0 %".to_string(),
        v if v < 1.0 => "<1 %".to_string(),
        v if v > 99.0 && v < 100.0 => ">99 %".to_string(),
        v => format!("{v:.0} %"),
    }
}

/// Group whole counts by thousands. Round fractional counts below 100 in magnitude to one
/// decimal, with `<0.1` and `>-0.1` for small fractions outside the integer tolerance.
pub(super) fn count_text(v: f64) -> String {
    if v == 0.0 || !v.is_finite() {
        return "0".to_string();
    }
    if (v - v.round()).abs() < 1e-9 || v.abs() >= 100.0 {
        return grouped(v.round());
    }
    if v.abs() < 0.1 {
        return if v > 0.0 { "<0.1" } else { ">-0.1" }.to_string();
    }
    format!("{v:.1}")
}

/// A whole number with its thousands set apart by commas.
fn grouped(v: f64) -> String {
    let digits = format!("{:.0}", v.abs());
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    if v < 0.0 {
        out.insert(0, '-');
    }
    out
}

/// A duration of `secs` seconds as people say it: `0 s`, `<1 s`, `8 s`, `1 min 30 s`,
/// `2 h 15 min`.
pub(super) fn duration_text(secs: f64) -> String {
    if secs <= 0.0 || !secs.is_finite() {
        return "0 s".to_string();
    }
    if secs < 1.0 {
        return "<1 s".to_string();
    }
    let s = secs.round() as u64;
    match s {
        ..60 => format!("{s} s"),
        60..3600 => match s % 60 {
            0 => format!("{} min", s / 60),
            r => format!("{} min {r} s", s / 60),
        },
        _ => {
            let m = (s + 30) / 60;
            match m % 60 {
                0 => format!("{} h", m / 60),
                r => format!("{} h {r} min", m / 60),
            }
        }
    }
}

/// `v` to three significant digits but at most six decimals, whole from 100 up, trailing
/// zeros dropped.
pub(super) fn significant(v: f64) -> String {
    if v == 0.0 || !v.is_finite() {
        return "0".to_string();
    }
    let decimals = (2 - v.abs().log10().floor() as i32).clamp(0, 6) as usize;
    let s = format!("{v:.decimals$}");
    if s.contains('.') {
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    } else {
        s
    }
}

/// A rate to show as a count per second, `<0.1` for a positive one that rounds to zero.
fn round(v: f64) -> String {
    if v > 0.0 && v < 0.05 {
        "<0.1".to_string()
    } else if v >= 10.0 || v == 0.0 {
        format!("{v:.0}")
    } else {
        format!("{v:.1}")
    }
}

/// A link speed in Mb/s, as Gb/s from 1000 up.
fn link_text(mbps: u32) -> String {
    if mbps >= 1000 && mbps.is_multiple_of(1000) {
        format!("{} Gb/s", mbps / 1000)
    } else if mbps >= 1000 {
        format!("{:.1} Gb/s", f64::from(mbps) / 1000.0)
    } else {
        format!("{mbps} Mb/s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn axes_round_up_to_a_readable_top() {
        let tops: Vec<f64> = [0.0, 0.3, 1.0, 1.2, 3.0, 7.0, 47.0, 250.0, 1192.0]
            .into_iter()
            .map(rounded_up)
            .collect();
        assert_eq!(tops, [1.0, 0.5, 1.0, 2.0, 5.0, 10.0, 50.0, 500.0, 2000.0]);
        assert_eq!(axis_value(0.25, "MiB/s"), "0.25");
        assert_eq!(axis_value(0.005, "MiB/s"), "0.005");
        assert_eq!(axis_value(50.0, "%"), "50%");
        assert_eq!(value_text(1.234_56, "KiB/s"), "1.23 KiB/s");
        assert_eq!(value_text(123.4, "GiB"), "123 GiB");
        assert_eq!(value_text(0.0, "B/s"), "0 B/s");
        assert_eq!(link_text(25_000), "25 Gb/s");
        assert_eq!(link_text(2500), "2.5 Gb/s");
        assert_eq!(link_text(100), "100 Mb/s");
        assert_eq!(bytes_text(0.0), "0 B");
        assert_eq!(bytes_text(1536.0), "1.5 KiB");
        assert_eq!(bytes_text(-3.0 * (1u64 << 30) as f64), "-3 GiB");
        assert_eq!(bytes_text(2.5 * (1u64 << 40) as f64), "2.5 TiB");
    }

    #[test]
    fn values_read_in_their_kind() {
        assert_eq!(count_text(0.4), "0.4");
        assert_eq!(count_text(0.04), "<0.1");
        assert_eq!(count_text(3.0), "3");
        assert_eq!(count_text(12_345.0), "12,345");
        assert_eq!(count_text(0.0), "0");
        assert_eq!(percent_text(0.3), "<1 %");
        assert_eq!(percent_text(99.6), ">99 %");
        assert_eq!(percent_text(34.4), "34 %");
        assert_eq!(percent_text(100.0), "100 %");
        assert_eq!(duration_text(0.0), "0 s");
        assert_eq!(duration_text(0.2), "<1 s");
        assert_eq!(duration_text(8.0), "8 s");
        assert_eq!(duration_text(90.0), "1 min 30 s");
        assert_eq!(duration_text(600.0), "10 min");
        assert_eq!(duration_text(8100.0), "2 h 15 min");
    }

    #[test]
    fn axes_suit_what_they_hold() {
        assert_eq!(top(Scale::AtLeast(10.0), Unit::Percent, 3.0), 100.0);
        assert_eq!(top(Scale::Fit, Unit::Count, 0.3), 1.0);
        let plot = Plot {
            range: Range::Hour,
            latest: Some(1),
            x: vec![(LEFT, false), (RIGHT, true)],
            at: Times::Listed(vec![0, 60]),
            step: 0,
        };
        let mut h = Html::new();
        let lines = [Line::from("waiting", "s1", &[0.4, 0.4], |v| Some(*v))];
        plot.chart(&mut h, "Jobs", Scale::Fit, Unit::Count, &lines, None);
        let text = h.into_string();
        assert!(text.contains("waiting</span> <b>0.4</b>"), "{text}");
        // Ticks at 0 and 1 only: no half a job.
        assert!(!text.contains(">0.5</text>"), "{text}");
        let mut h = Html::new();
        let none = [Line::from("waiting", "s1", &[0.0, 0.0], |_| None)];
        let chart = Chart::new("Jobs", Scale::Fit, Unit::Count, &none).empty("No jobs.");
        plot.draw(&mut h, &chart);
        let text = h.into_string();
        assert!(text.contains("<p class=\"empty\">No jobs.</p>") && !text.contains("<svg"));
    }

    /// A note describes the focusable caption and pops up under it, headed by the full title
    /// a narrow chart may cut short; without a note, the tooltip keeps the whole title.
    #[test]
    fn a_chart_note_is_reachable_and_labels_keep_their_full_text() {
        let plot = Plot {
            range: Range::Hour,
            latest: Some(1),
            x: vec![(LEFT, false), (RIGHT, true)],
            at: Times::Listed(vec![0, 60]),
            step: 0,
        };
        let mut h = Html::new();
        let lines = [Line::from("Committed", "s1", &[1.0, 2.0], |v| Some(*v))];
        plot.chart(
            &mut h,
            "Jobs",
            Scale::Fit,
            Unit::Count,
            &lines,
            Some("Mean."),
        );
        let text = h.into_string();
        let id = text
            .split("aria-describedby=\"")
            .nth(1)
            .and_then(|r| r.split('"').next())
            .unwrap_or_else(|| panic!("{text}"));
        for want in [
            "<figcaption class=\"noted\" id=\"caption-".to_string(),
            format!(
                ">Jobs</figcaption><span class=\"note\"><b aria-hidden=\"true\">Jobs</b>\
                 <span id=\"{id}\">Mean.</span></span>"
            ),
            "<span title=\"Committed\">Committed</span> <b>2</b>".to_string(),
        ] {
            assert!(text.contains(&want), "{want}: {text}");
        }
        let mut h = Html::new();
        plot.chart(&mut h, "Jobs", Scale::Fit, Unit::Count, &lines, None);
        let text = h.into_string();
        assert!(
            text.contains("<figcaption title=\"Jobs\">Jobs</figcaption>"),
            "{text}"
        );
        assert_eq!(text.matches("tabindex").count(), 1, "{text}");
    }

    /// The legend supplies `charts.js` with point times, positions and per-series values.
    #[test]
    fn the_legend_carries_each_points_values() {
        let plot = Plot {
            range: Range::Hour,
            latest: Some(1),
            x: vec![(LEFT, false), (RIGHT, true)],
            at: Times::Listed(vec![600, 660]),
            step: 60,
        };
        let lines = [
            Line::bounded("Queued", "s1", &[(1.0, false), (2.0, true)], |&p| Some(p)),
            Line::from("Lost", "s2", &[Some(3.0), None], |v| *v),
        ];
        let mut h = Html::new();
        plot.chart(&mut h, "Jobs", Scale::Fit, Unit::Count, &lines, None);
        let text = h.into_string();
        for want in [
            "<ul class=\"legend\" data-t0=\"600\" data-step=\"60\" data-at=\"0 60\" \
             data-x=\"46.0 592.0\" data-latest=\"1\" aria-live=\"off\" aria-atomic=\"true\">",
            "<li data-v=\"1|&gt; 2\">",
            "Queued</span> <b>&gt; 2</b><small class=\"over\" \
             title=\"Mean of the points shown\">mean &gt; 1.5</small></li>",
            "<li data-v=\"3|\">",
            "Lost</span><small class=\"over\" title=\"Mean of the points shown\">mean 3</small>\
             </li>",
            "<line class=\"cursor\"",
        ] {
            assert!(text.contains(want), "{want}: {text}");
        }
        assert!(!text.contains("li class=\"detail"), "{text}");
    }

    /// A series of peaks gives its highest point over the range, one of lows its lowest, and a
    /// capacity nothing.
    #[test]
    fn each_series_gives_its_own_figure_over_the_range() {
        let values = [Some(4.0), None, Some(1.0), Some(7.0)];
        let line = |class| Line::from("x", class, &values, |v| *v);
        assert_eq!(line("s1").over(), Some((Over::Mean, 4.0, false)));
        assert_eq!(line("s1 peak").over(), Some((Over::Max, 7.0, false)));
        assert_eq!(line("s1").highest().over(), Some((Over::Max, 7.0, false)));
        assert_eq!(
            line("s1 peak").lowest().over(),
            Some((Over::Min, 1.0, false))
        );
        assert_eq!(line("ref ref2").over(), None);
        assert_eq!(Line::from("x", "s1", &[None::<f64>], |v| *v).over(), None);
        // Any bound flags the mean. The maximum and minimum are bounds only where a bound
        // point reaches them: an exact point tied for the minimum keeps it exact.
        let bounded = [(7.0, false), (3.0, true), (3.0, false)];
        let line = |class| Line::bounded("x", class, &bounded, |&p| Some(p));
        assert_eq!(line("s1 peak").over(), Some((Over::Max, 7.0, false)));
        let high = [(7.0, false), (7.0, true)];
        let tied = Line::bounded("x", "s1 peak", &high, |&p| Some(p));
        assert_eq!(tied.over(), Some((Over::Max, 7.0, true)));
        assert_eq!(line("s1").lowest().over(), Some((Over::Min, 3.0, false)));
        assert_eq!(line("s1").over().map(|o| o.2), Some(true));
    }

    /// A chart's point details ride the legend, and title the hover targets with their time.
    #[test]
    fn point_details_join_the_legend() {
        let plot = Plot {
            range: Range::Day,
            latest: Some(1),
            x: vec![(LEFT, false), (RIGHT, true)],
            at: Times::Listed(vec![600, 900]),
            step: 300,
        };
        let lines = [Line::from("Runs", "s1", &[1.0, 2.0], |v| Some(*v))];
        let details = [None, Some("2 runs · 1 failed".to_string())];
        let chart = Chart::new("GC", Scale::Fit, Unit::Count, &lines).details(&details);
        let mut h = Html::new();
        plot.draw(&mut h, &chart);
        let text = h.into_string();
        for want in [
            "<title>1970-01-01 00:15–00:20 UTC: 2 runs · 1 failed</title>",
            "<li class=\"detail unset\" data-d=\"|2 runs · 1 failed\"></li></ul>",
        ] {
            assert!(text.contains(want), "{want}: {text}");
        }
        // A sample's time is to the second.
        let at = |at: Times, step: u64| Plot {
            range: Range::Day,
            latest: None,
            x: vec![(LEFT, false), (RIGHT, true)],
            at,
            step,
        };
        let samples = at(Times::Listed(vec![61]), 0);
        assert_eq!(samples.when(0).as_deref(), Some("1970-01-01 00:01:01 UTC"));
        // A grid's point `i` starts `i` steps after its first.
        let grid = at(
            Times::Every {
                first: 600,
                x0: LEFT,
                dx: 1.0,
            },
            300,
        );
        assert_eq!(grid.when(1).as_deref(), Some("1970-01-01 00:15–00:20 UTC"));
        // An interval across midnight names the day it ends on.
        let plot = Plot {
            at: Times::Listed(vec![86_400 - 3600, 86_400 + 3600]),
            step: 7200,
            ..plot
        };
        assert_eq!(
            plot.when(0).as_deref(),
            Some("1970-01-01 23:00–1970-01-02 01:00 UTC")
        );
    }

    /// Repeated charts, as on a page with two relays, have distinct figure, caption and note IDs.
    #[test]
    fn a_repeated_chart_s_note_has_its_own_id() {
        let plot = Plot {
            range: Range::Hour,
            latest: Some(1),
            x: vec![(LEFT, false), (RIGHT, true)],
            at: Times::Listed(vec![0, 60]),
            step: 0,
        };
        let lines = [Line::from("Queued", "s1", &[1.0, 2.0], |v| Some(*v))];
        let mut h = Html::new();
        for _ in 0..3 {
            plot.chart(&mut h, "Peak", Scale::Fit, Unit::Count, &lines, Some("N."));
        }
        let text = h.into_string();
        let ids: Vec<&str> = (text.split("aria-describedby=\"").skip(1))
            .map(|r| r.split('"').next().unwrap())
            .collect();
        assert_eq!(ids.len(), 3, "{text}");
        let figures = text.split("<figure class=\"chart\" id=\"").skip(1);
        let charts: Vec<&str> = figures.map(|r| r.split('"').next().unwrap()).collect();
        let captions = text.split("<figcaption class=\"noted\" id=\"").skip(1);
        let captions: Vec<&str> = captions.map(|r| r.split('"').next().unwrap()).collect();
        assert_eq!((charts.len(), captions.len()), (3, 3), "{text}");
        for id in ids.iter().chain(&charts).chain(&captions) {
            let target = format!(" id=\"{id}\"");
            assert_eq!(text.matches(&target).count(), 1, "{id}: {text}");
        }
    }

    /// An empty chart keeps a row for the legend's heading and each series.
    #[test]
    fn an_empty_chart_reserves_its_legend() {
        let plot = Plot {
            range: Range::Hour,
            latest: None,
            x: vec![(LEFT, false), (RIGHT, true)],
            at: Times::Listed(vec![0, 60]),
            step: 0,
        };
        let none = |label| Line::from(label, "s1", &[0.0, 0.0], |_| None);
        let lines = [none("a"), none("b")];
        let mut h = Html::new();
        plot.chart(&mut h, "Jobs", Scale::Fit, Unit::Count, &lines, None);
        let text = h.into_string();
        assert!(
            text.contains(
                "</p><ul class=\"legend unset\" aria-hidden=\"true\">\
                 <li>&nbsp;</li><li>&nbsp;</li><li>&nbsp;</li></ul></figure>"
            ),
            "{text}"
        );
        let mut h = Html::new();
        super::none(&mut h, "Network", "No network interface reported.");
        assert_eq!(h.into_string().matches("<li>&nbsp;</li>").count(), 3);
    }

    /// Adjacent minutes join when their combined unmeasured time is at most `quiet`.
    /// Only elapsed time counts in the current minute.
    #[test]
    fn a_line_breaks_where_measurements_may_have_stopped() {
        let quiet = Duration::from_secs(15);
        let joins = |rows: &[(u32, u64)], now: f64| {
            let mut reaches = vec![None; 3];
            for &(minute, ms) in rows {
                Reach::add(&mut reaches[(minute - 10) as usize], minute, 1, ms, now);
            }
            let plot = Plot::reaching(Range::Hour, now, 10, 1, &reaches, quiet);
            plot.x.iter().map(|(_, joined)| *joined).collect::<Vec<_>>()
        };
        assert_eq!(
            joins(&[(10, 60_000), (11, 50_000), (12, 25_000)], 12.5),
            [false, true, true]
        );
        // 50 s gone from minute 10's end and 10 s from minute 11's start, say.
        assert_eq!(
            joins(&[(10, 10_000), (11, 50_000), (12, 60_000)], 13.0),
            [false, false, true]
        );
        assert_eq!(
            joins(&[(10, 52_000), (11, 53_000), (12, 60_000)], 13.0),
            [false, true, true]
        );
    }

    /// The legend encodes a regular minute grid by its origin and spacing.
    #[test]
    fn a_grid_s_points_start_a_step_apart() {
        let plot = Plot::reaching(Range::Hour, 70.0, 10, 2, &[None; 3], Duration::ZERO);
        assert_eq!(
            (0..3).map(|i| plot.start(i)).collect::<Vec<_>>(),
            [Some(600), Some(720), Some(840)]
        );
        assert_eq!(plot.step, 120);
        let lines = [Line::from("Queued", "s1", &[1.0, 2.0, 3.0], |v| Some(*v))];
        let mut h = Html::new();
        plot.chart(&mut h, "Jobs", Scale::Fit, Unit::Count, &lines, None);
        let text = h.into_string();
        let want = "<ul class=\"legend\" data-t0=\"600\" data-step=\"120\" data-n=\"3\" \
                    data-x0=\"55.10\" data-dx=\"18.2000\" data-within=\"46 592\" \
                    aria-live=\"off\" aria-atomic=\"true\">";
        assert!(text.contains(want), "{text}");
        // A midpoint before the range is clamped to the left edge.
        let plot = Plot::reaching(Range::Hour, 71.5, 10, 2, &[None; 3], Duration::ZERO);
        let Times::Every { x0, .. } = plot.at else {
            panic!("not a grid");
        };
        assert!(x0 < LEFT && plot.x[0].0 == LEFT, "{x0}");
    }

    #[test]
    fn a_line_breaks_at_a_gap_and_a_point_alone_is_a_dot() {
        let plot = Plot {
            range: Range::Hour,
            latest: None,
            x: vec![
                (0.0, false),
                (1.0, true),
                (2.0, true),
                (3.0, false),
                (4.0, true),
                (5.0, true),
            ],
            at: Times::Listed(vec![0; 6]),
            step: 60,
        };
        let y = |v: f64| v;
        let line = |values: &[Option<f64>]| Line::from("l", "s1", values, |v| *v);
        let d = plot.path(
            &line(&[Some(1.0), Some(2.0), None, Some(3.0), Some(4.0), Some(5.0)]),
            y,
        );
        assert_eq!(d, "M0.0 1.0L1.0 2.0M3.0 3.0L4.0 4.0L5.0 5.0");
        let d = plot.path(
            &line(&[Some(1.0), None, Some(2.0), None, Some(3.0), None]),
            y,
        );
        assert_eq!(d, "M0.0 1.0h0M2.0 2.0h0M4.0 3.0h0");
        // A line joined as another plot joins its points.
        let all = Plot {
            x: (0..6).map(|i| (f64::from(i), true)).collect(),
            at: plot.at.clone(),
            ..plot
        };
        let d = all.path(&line(&[Some(1.0); 6]).joined_as(&plot), y);
        assert_eq!(d, "M0.0 1.0L1.0 1.0L2.0 1.0M3.0 1.0L4.0 1.0L5.0 1.0");
    }

    /// A host's CPU line breaks where its CPU went unmeasured, while its memory, measured
    /// throughout, runs on.
    #[test]
    fn a_line_breaks_where_its_own_measurement_stops() {
        let minute = |cpu: bool| Bucket {
            ms: 60_000,
            cpus: Some(4),
            cpu: cpu.then_some(crate::history::bucket::Cpu {
                ms: 60_000,
                total: 240_000,
                busy: 120_000,
                ..Default::default()
            }),
            mem: Some(crate::history::bucket::Mem {
                ms: 60_000,
                used: 60_000 << 10,
                total: 60_000 << 11,
                ..Default::default()
            }),
            ..Bucket::default()
        };
        let rows = [true, true, false, false, true, true];
        let span = Span {
            range: Range::Day,
            from: 0,
            to: 6,
            now: 6.0,
            quiet: Duration::from_secs(15),
            rows: Some(std::sync::Arc::new(
                (0..)
                    .zip(rows)
                    .map(|(m, cpu)| (m, 1, minute(cpu)))
                    .collect(),
            )),
        };
        let host = Host {
            cpus: Some(4),
            mem_total_mib: None,
            disks: Vec::new(),
            jobs: false,
        };
        let mut h = Html::new();
        history_section(&mut h, &span, &host);
        let text = h.into_string();
        let paths: Vec<&str> = (text.split("<path class=\"s1\" d=\"").skip(1))
            .map(|p| p.split('"').next().unwrap())
            .collect();
        let [cpu, mem] = &paths[..] else {
            panic!("{text}");
        };
        assert_eq!((cpu.matches('M').count(), cpu.contains('L')), (2, false));
        assert_eq!((mem.matches('M').count(), mem.contains('L')), (1, true));
    }

    /// A point merging minutes recorded before and after hosts reported their memory size
    /// shows the size those after recorded, not a mean diluted by those before.
    #[test]
    fn physical_memory_averages_over_the_rows_that_recorded_it() {
        let minute = |total: u64| Bucket {
            ms: 60_000,
            mem: Some(crate::history::bucket::Mem {
                ms: 60_000,
                used: 60_000 << 10,
                total: 60_000 * total,
                ..Default::default()
            }),
            ..Bucket::default()
        };
        let span = Span {
            range: Range::Day,
            from: 0,
            to: 3,
            now: 3.0,
            quiet: Duration::from_secs(15),
            rows: Some(std::sync::Arc::new(vec![
                (0, 1, minute(0)),
                (1, 1, minute(64 << 10)),
                (2, 1, minute(64 << 10)),
            ])),
        };
        let host = Host {
            cpus: None,
            mem_total_mib: None,
            disks: Vec::new(),
            jobs: false,
        };
        let mut h = Html::new();
        history_section(&mut h, &span, &host);
        let text = h.into_string();
        assert!(
            text.contains("Physical memory</span> <b>64 GiB</b>"),
            "{text}"
        );
    }

    /// A positive rate too small for a decimal reads as one, not as none.
    #[test]
    fn a_small_rate_is_not_shown_as_zero() {
        assert_eq!(round(0.0), "0");
        assert_eq!(round(1.0 / 30.0), "<0.1");
        assert_eq!(round(0.05), "0.1");
        assert_eq!(round(12.4), "12");
    }

    /// An axis minimum is in the chart's own values, read in whatever unit the axis uses.
    #[test]
    fn a_minimum_scales_with_the_axis_unit() {
        let plot = Plot {
            x: vec![(LEFT, false), (RIGHT, true)],
            at: Times::Listed(vec![0, 60]),
            step: 0,
            range: Range::Hour,
            latest: Some(1),
        };
        let gib = (1u64 << 30) as f64;
        let lines = [Line::from("Used", "s1", &[gib, 2.0 * gib], |v| Some(*v))];
        let mut h = Html::new();
        plot.chart(
            &mut h,
            "Memory",
            Scale::AtLeast(5.0 * gib),
            Unit::Bytes,
            &lines,
            None,
        );
        let text = h.into_string();
        assert!(text.contains(">5</text>"), "{text}");
    }

    /// A registry that sends store samples but no host counters has no host usage to chart.
    #[test]
    fn store_samples_alone_record_no_host_usage() {
        let store = Bucket {
            storage: Some(crate::history::bucket::Storage {
                ms: 60_000,
                ..Default::default()
            }),
            ..Bucket::default()
        };
        let span = Span {
            range: Range::Day,
            from: 0,
            to: 60,
            now: 60.0,
            quiet: Duration::ZERO,
            rows: Some(std::sync::Arc::new(vec![(30, 1, store)])),
        };
        let host = Host {
            cpus: None,
            mem_total_mib: None,
            disks: Vec::new(),
            jobs: false,
        };
        let mut h = Html::new();
        history_section(&mut h, &span, &host);
        let text = h.into_string();
        assert!(text.contains("No usage recorded"), "{text}");
    }
}
