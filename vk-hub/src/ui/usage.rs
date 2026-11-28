//! A node page's *Usage* tab: its last hour of CPU, memory, job storage, network and jobs
//! ([`crate::usage`]), as SVG charts drawn here and coloured by `ui.css`, so they follow the
//! theme with no script.

use std::time::{Duration, Instant};

use vk_hub_proto::{Inventory, MAX_NICS, MAX_USAGE_DISKS, StorageRole};

use super::html::Html;
use crate::usage::{Disk, Nic, Sample, WINDOW};

/// SVG dimensions and plot bounds, in user units.
const WIDTH: f64 = 600.0;
const HEIGHT: f64 = 170.0;
const LEFT: f64 = 46.0;
const RIGHT: f64 = 592.0;
const TOP: f64 = 8.0;
const BOTTOM: f64 = 146.0;

/// A latest sample older than this is said to be.
const STALE: Duration = Duration::from_secs(60);

/// The tab's fragment: a chart for each of CPU, memory, the disks and NICs reported in the
/// hour to `now` (those of the latest sample first, at most as many as one sample holds), and
/// jobs; or a line saying there is nothing to chart. `inventory` stands in for what samples
/// taken before the hub had one lack.
pub(super) fn section(
    h: &mut Html,
    samples: &[Sample],
    inventory: Option<&Inventory>,
    now: Instant,
) {
    let age = |s: &Sample| now.saturating_duration_since(s.at);
    let samples: Vec<&Sample> = samples.iter().filter(|s| age(s) <= WINDOW).collect();
    h.raw("<section><h2>Last hour</h2>");
    let Some(latest) = samples.last() else {
        h.raw("<p class=\"empty\">No usage reported in the last hour.</p></section>");
        return;
    };
    if age(latest) >= STALE {
        h.raw("<p class=\"sub\">Last reported ")
            .text(age(latest).as_secs() / 60)
            .raw(" min ago.</p>");
    }
    let x = |s: &Sample| RIGHT - age(s).as_secs_f64() / WINDOW.as_secs_f64() * (RIGHT - LEFT);
    let plot = Plot {
        x: samples.iter().map(|s| (x(s), s.joined)).collect(),
    };
    h.raw("<div class=\"charts\">");

    let pct = |f: f32| f64::from(f) * 100.0;
    let cpus = inventory.map(|i| i.hardware.cpus).filter(|&n| n > 0);
    plot.chart(
        h,
        &match cpus {
            Some(1) => "CPU, 1 CPU".to_string(),
            Some(n) => format!("CPU, {n} CPUs"),
            None => "CPU".to_string(),
        },
        Scale::Fixed(100.0),
        Unit::Percent,
        &[
            Line::of("busy", "s1", &samples, |s| s.cpu.map(|c| pct(c.busy))),
            Line::of("steal", "s3", &samples, |s| s.cpu.map(|c| pct(c.steal))),
            Line::of("time stalled", "s2", &samples, |s| {
                s.stall.map(|p| pct(p.cpu_some))
            }),
        ],
        None,
    );

    let gib = |mib: u64| mib as f64 / 1024.0;
    let fallback_total = inventory.and_then(|i| i.hardware.mem_total_mib);
    let total = |s: &Sample| s.mem_total_mib.or(fallback_total);
    let most = samples.iter().filter_map(|s| total(s)).max();
    let held = match most {
        Some(_) => Line::of("in use", "s1", &samples, |s| {
            Some(gib(total(s)?.saturating_sub(s.mem_available_mib?)))
        }),
        None => Line::of("available", "s1", &samples, |s| {
            s.mem_available_mib.map(gib)
        }),
    };
    plot.chart(
        h,
        "Memory",
        most.map_or(Scale::Fit, |t| Scale::AtLeast(gib(t))),
        Unit::GiB,
        &[
            held,
            Line::of("committed", "s2", &samples, |s| {
                s.admission.as_ref().map(|a| gib(a.committed_mib))
            }),
            Line::of("budget", "s3 ref", &samples, |s| {
                s.admission.as_ref().and_then(|a| a.budget_mib).map(gib)
            }),
        ],
        None,
    );

    let devices = latest_first(
        &samples,
        |s| s.disks.iter().map(|d| &*d.device),
        MAX_USAGE_DISKS,
    );
    for device in devices {
        let disk =
            |s: &Sample| -> Option<Disk> { s.disks.iter().find(|d| &*d.device == device).cloned() };
        let roles: Vec<&str> = inventory
            .into_iter()
            .flat_map(|i| &i.storage)
            .filter(|f| f.device == device)
            .map(|f| match f.role {
                StorageRole::Jobs => "jobs",
                StorageRole::Checkouts => "checkouts",
            })
            .collect();
        let title = if roles.is_empty() {
            format!("Disk {device}")
        } else {
            format!("Disk {device}, {}", roles.join(" and "))
        };
        let note = disk(latest).map(|d| {
            format!(
                "Latest: {} reads/s, {} writes/s, busy {:.0} %",
                round(f64::from(d.reads_per_s)),
                round(f64::from(d.writes_per_s)),
                pct(d.busy)
            )
        });
        plot.chart(
            h,
            &title,
            Scale::Fit,
            Unit::BytesPerS,
            &[
                Line::of("read", "s1", &samples, |s| {
                    disk(s).map(|d| f64::from(d.read_bytes_per_s))
                }),
                Line::of("write", "s2", &samples, |s| {
                    disk(s).map(|d| f64::from(d.write_bytes_per_s))
                }),
            ],
            note.as_deref(),
        );
    }

    let names = latest_first(&samples, |s| s.nics.iter().map(|n| &*n.name), MAX_NICS);
    for name in names {
        let nic = |s: &Sample| -> Option<Nic> { s.nics.iter().find(|n| &*n.name == name).cloned() };
        let fallback_speed = inventory
            .and_then(|i| i.nics.as_ref())
            .and_then(|nics| nics.iter().find(|n| n.name == name))
            .and_then(|n| n.speed_mbps);
        let speed = |n: &Nic| n.speed_mbps.or(fallback_speed);
        let title = match nic(latest).as_ref().and_then(speed) {
            Some(m) => format!("Network {name}, link {}", link_text(m)),
            None => format!("Network {name}"),
        };
        let note = nic(latest).map(|n| {
            format!(
                "Latest: {} drops/s, {} errors/s",
                round(f64::from(n.drops_per_s)),
                round(f64::from(n.errors_per_s))
            )
        });
        plot.chart(
            h,
            &title,
            Scale::Fit,
            Unit::BytesPerS,
            &[
                Line::of("received", "s1", &samples, |s| {
                    nic(s).map(|n| f64::from(n.rx_bytes_per_s))
                }),
                Line::of("sent", "s2", &samples, |s| {
                    nic(s).map(|n| f64::from(n.tx_bytes_per_s))
                }),
                Line::of("link speed", "s3 ref", &samples, |s| {
                    nic(s)
                        .as_ref()
                        .and_then(speed)
                        .map(|m| f64::from(m) * 1e6 / 8.0)
                }),
            ],
            note.as_deref(),
        );
    }

    plot.chart(
        h,
        "Jobs",
        Scale::Fit,
        Unit::Count,
        &[
            Line::of("running", "s1", &samples, |s| {
                s.admission.as_ref().map(|a| f64::from(a.running))
            }),
            Line::of("waiting", "s3", &samples, |s| {
                s.admission.as_ref().map(|a| f64::from(a.waiting))
            }),
        ],
        None,
    );
    h.raw(
        "</div><p class=\"sub\">A gap in a line is a time it was not measured, or a \
         restart.</p></section>",
    );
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
struct Plot {
    x: Vec<(f64, bool)>,
}

/// One line of a chart: its value at each sample, where it has one.
struct Line {
    label: &'static str,
    /// Its classes in `ui.css`.
    class: &'static str,
    values: Vec<Option<f64>>,
}

impl Line {
    fn of(
        label: &'static str,
        class: &'static str,
        samples: &[&Sample],
        value: impl Fn(&Sample) -> Option<f64>,
    ) -> Line {
        Line {
            label,
            class,
            values: samples
                .iter()
                .map(|s| value(s).filter(|v| v.is_finite()))
                .collect(),
        }
    }
}

/// What a chart's values are, and so how they read.
#[derive(Clone, Copy, PartialEq)]
enum Unit {
    Percent,
    GiB,
    /// Bytes per second, read in the power of 1024 that suits the chart's highest value.
    BytesPerS,
    Count,
}

/// How high a chart's axis goes.
#[derive(Clone, Copy)]
enum Scale {
    Fixed(f64),
    /// To this or the highest value, whichever is higher, rounded up.
    AtLeast(f64),
    /// To the highest value, rounded up.
    Fit,
}

impl Plot {
    /// A chart of `lines` in `unit`, with `note` under its legend.
    fn chart(
        &self,
        h: &mut Html,
        title: &str,
        scale: Scale,
        unit: Unit,
        lines: &[Line],
        note: Option<&str>,
    ) {
        let highest_of = |lines: &mut dyn Iterator<Item = &Line>| {
            lines
                .flat_map(|l| l.values.iter().flatten())
                .fold(0.0f64, |a, &b| a.max(b))
        };
        // The unit suits what was measured; a reference such as a link's speed only raises
        // the axis.
        let measured = highest_of(&mut lines.iter().filter(|l| !l.class.contains("ref")));
        let (per, unit) = match unit {
            Unit::Percent => (1.0, "%"),
            Unit::GiB => (1.0, "GiB"),
            Unit::Count => (1.0, ""),
            Unit::BytesPerS => [
                (1u64 << 30, "GiB/s"),
                (1 << 20, "MiB/s"),
                (1 << 10, "KiB/s"),
            ]
            .into_iter()
            .find(|&(per, _)| measured >= per as f64)
            .map_or((1.0, "B/s"), |(per, unit)| (per as f64, unit)),
        };
        let highest = highest_of(&mut lines.iter()) / per;
        let title = match unit {
            "" => title.to_string(),
            unit => format!("{title} ({unit})"),
        };
        let top = match scale {
            Scale::Fixed(top) => top,
            Scale::AtLeast(least) => rounded_up(highest.max(least)),
            Scale::Fit => rounded_up(highest),
        };
        let y = |v: f64| BOTTOM - (v / per / top).clamp(0.0, 1.0) * (BOTTOM - TOP);
        h.raw("<figure class=\"chart\"><figcaption>")
            .text(&title)
            .raw("</figcaption><svg viewBox=\"0 0 ")
            .text(WIDTH)
            .raw(" ")
            .text(HEIGHT)
            .raw("\" role=\"img\" aria-label=\"")
            .text(&title)
            .raw(", last hour\">");
        // Axes: the value at the bottom, middle and top; a quarter hour apart across.
        h.raw("<g class=\"axis\">");
        for v in [0.0, top / 2.0, top] {
            let at = y(v * per);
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
        for (i, label) in ["-60 min", "-45 min", "-30 min", "-15 min", "now"]
            .into_iter()
            .enumerate()
        {
            let at = LEFT + (RIGHT - LEFT) * i as f64 / 4.0;
            h.raw("<text x=\"")
                .text(at)
                .raw("\" y=\"")
                .text(HEIGHT - 6.0)
                .raw("\" text-anchor=\"")
                .raw(match i {
                    0 => "start",
                    4 => "end",
                    _ => "middle",
                })
                .raw("\">")
                .raw(label)
                .raw("</text>");
        }
        h.raw("</g>");
        for line in lines {
            let d = self.path(&line.values, y);
            if d.is_empty() {
                continue;
            }
            h.raw("<path class=\"")
                .raw(line.class)
                .raw("\" d=\"")
                .text(d)
                .raw("\"/>");
        }
        h.raw("</svg><ul class=\"legend\">");
        for line in lines {
            h.raw("<li><i class=\"")
                .raw(line.class)
                .raw("\"></i>")
                .raw(line.label);
            if let Some(Some(v)) = line.values.last() {
                h.raw(" <b>").text(value_text(v / per, unit)).raw("</b>");
            }
            h.raw("</li>");
        }
        h.raw("</ul>");
        if let Some(note) = note {
            h.raw("<p class=\"sub\">").text(note).raw("</p>");
        }
        h.raw("</figure>");
    }

    /// SVG path data for `values`: a line from each point to the next, broken where a value is
    /// missing or a sample does not follow on from the one before; a point alone is a dot.
    fn path(&self, values: &[Option<f64>], y: impl Fn(f64) -> f64) -> String {
        let mut d = String::new();
        let mut run = 0;
        let mut previous = false;
        for (&(x, joined), v) in self.x.iter().zip(values) {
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

/// A legend's value, with its unit.
fn value_text(v: f64, unit: &str) -> String {
    let n = match unit {
        "" | "%" => format!("{v:.0}"),
        _ => significant(v),
    };
    match unit {
        "" => n,
        "%" => format!("{n} %"),
        _ => format!("{n} {unit}"),
    }
}

/// `v` to three significant digits, whole from 100 up, trailing zeros dropped.
fn significant(v: f64) -> String {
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

/// A rate to show as a count per second.
fn round(v: f64) -> String {
    if v >= 10.0 || v == 0.0 {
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
    }

    #[test]
    fn a_line_breaks_at_a_gap_and_a_point_alone_is_a_dot() {
        let plot = Plot {
            x: vec![
                (0.0, false),
                (1.0, true),
                (2.0, true),
                (3.0, false),
                (4.0, true),
                (5.0, true),
            ],
        };
        let y = |v: f64| v;
        let d = plot.path(
            &[Some(1.0), Some(2.0), None, Some(3.0), Some(4.0), Some(5.0)],
            y,
        );
        assert_eq!(d, "M0.0 1.0L1.0 2.0M3.0 3.0L4.0 4.0L5.0 5.0");
        let d = plot.path(&[Some(1.0), None, Some(2.0), None, Some(3.0), None], y);
        assert_eq!(d, "M0.0 1.0h0M2.0 2.0h0M4.0 3.0h0");
    }
}
