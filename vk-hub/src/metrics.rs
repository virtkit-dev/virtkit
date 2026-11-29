//! `GET /v1/metrics` on the client API, for Prometheus to scrape with a key of scope
//! `metrics`: the fleet as it stands, in Prometheus' text format.
//!
//! A node's counters come from its latest accepted heartbeat, as its kernel counts them since
//! it booted, and are left out once [`MISSED_HEARTBEATS`] heartbeat intervals pass without
//! one. A reboot resets them, as a hub restart resets the placement wait totals; Prometheus
//! takes either as a counter reset. A scrape reads the enrolled nodes' rows and what the hub
//! holds in memory, never the usage history.
//!
//! A node's series are labelled by its ID alone; `vk_node_info` gives its hostname and
//! `vk_node_pool` each of its pools, to join on `node`. Only an API key of scope `metrics`
//! reads them: a relay, which may make every other request, may not.

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use hyper::header::{self, HeaderValue};
use hyper::{Response, StatusCode};
use vk_hub_proto::{Usage, display_safe};

use crate::history::waits::{Reason, Scope, Totals, WAITED};
use crate::server::{Body, Hub, MISSED_HEARTBEATS, Reach, full};
use crate::store::NodeRow;
use crate::usage::Current;

/// The text format's media type.
pub(crate) const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// The ticks `/proc/stat` counts CPU time in per second: `USER_HZ`, 100 on every Linux the
/// nodes run.
const USER_HZ: f64 = 100.0;

const MIB: u64 = 1 << 20;

/// A metric family: its name, type and help.
pub(crate) struct Family {
    pub(crate) name: &'static str,
    kind: &'static str,
    help: &'static str,
}

const fn family(name: &'static str, kind: &'static str, help: &'static str) -> Family {
    Family { name, kind, help }
}

const GAUGE: &str = "gauge";
const COUNTER: &str = "counter";
const HISTOGRAM: &str = "histogram";

const HUB_START: Family = family(
    "vk_hub_start_time_seconds",
    GAUGE,
    "When the hub started, in seconds since the epoch: its placement wait counters start then.",
);
const NODE_INFO: Family = family(
    "vk_node_info",
    GAUGE,
    "Each enrolled node, by ID, with its hostname; always 1.",
);
const NODE_POOL: Family = family(
    "vk_node_pool",
    GAUGE,
    "Each pool of each enrolled node, an empty one for a node in none; always 1.",
);
const NODE_UP: Family = family(
    "vk_node_up",
    GAUGE,
    "Whether the node is connected to the hub and heard from.",
);
const NODE_REPORTING: Family = family(
    "vk_node_usage_reporting",
    GAUGE,
    "Whether the node's usage counters are current: its latest came with one of its last few heartbeats.",
);
const NODE_ELIGIBLE: Family = family(
    "vk_node_eligible",
    GAUGE,
    "Whether the node can take placed jobs, as far as its own state goes.",
);
const NODE_CPUS: Family = family("vk_node_cpus", GAUGE, "The node's CPUs.");
const NODE_CPU: Family = family(
    "vk_node_cpu_seconds_total",
    COUNTER,
    "CPU time of all the node's CPUs since it booted, by mode. Guest time counts in user and nice.",
);
const NODE_STALL: Family = family(
    "vk_node_pressure_stall_seconds_total",
    COUNTER,
    "Time some or all non-idle tasks stalled on a resource since the node booted.",
);
const DISK_READ: Family = family(
    "vk_node_disk_read_bytes_total",
    COUNTER,
    "Bytes read from a device backing the node's storage since it booted.",
);
const DISK_WRITTEN: Family = family(
    "vk_node_disk_written_bytes_total",
    COUNTER,
    "Bytes written to a device backing the node's storage since it booted.",
);
const DISK_READS: Family = family(
    "vk_node_disk_reads_completed_total",
    COUNTER,
    "Reads completed on a device backing the node's storage since it booted.",
);
const DISK_WRITES: Family = family(
    "vk_node_disk_writes_completed_total",
    COUNTER,
    "Writes completed on a device backing the node's storage since it booted.",
);
const DISK_BUSY: Family = family(
    "vk_node_disk_io_time_seconds_total",
    COUNTER,
    "Time a device backing the node's storage had I/O in flight since the node booted.",
);
const NIC_RX: Family = family(
    "vk_node_network_receive_bytes_total",
    COUNTER,
    "Bytes a physical NIC of the node received since it booted.",
);
const NIC_TX: Family = family(
    "vk_node_network_transmit_bytes_total",
    COUNTER,
    "Bytes a physical NIC of the node sent since it booted.",
);
const NIC_RX_PACKETS: Family = family(
    "vk_node_network_receive_packets_total",
    COUNTER,
    "Packets a physical NIC of the node received since it booted.",
);
const NIC_TX_PACKETS: Family = family(
    "vk_node_network_transmit_packets_total",
    COUNTER,
    "Packets a physical NIC of the node sent since it booted.",
);
const NIC_RX_DROPS: Family = family(
    "vk_node_network_receive_drops_total",
    COUNTER,
    "Packets a physical NIC of the node dropped receiving since it booted.",
);
const NIC_TX_DROPS: Family = family(
    "vk_node_network_transmit_drops_total",
    COUNTER,
    "Packets a physical NIC of the node dropped sending since it booted.",
);
const NIC_RX_ERRORS: Family = family(
    "vk_node_network_receive_errors_total",
    COUNTER,
    "Receive errors of a physical NIC of the node since it booted.",
);
const NIC_TX_ERRORS: Family = family(
    "vk_node_network_transmit_errors_total",
    COUNTER,
    "Transmit errors of a physical NIC of the node since it booted.",
);
const NIC_SPEED: Family = family(
    "vk_node_network_speed_bytes_per_second",
    GAUGE,
    "A physical NIC's link speed.",
);
const MEM_TOTAL: Family = family("vk_node_memory_total_bytes", GAUGE, "The node's memory.");
const MEM_AVAILABLE: Family = family(
    "vk_node_memory_available_bytes",
    GAUGE,
    "The node's memory available, as its kernel estimates it.",
);
const MEM_COMMITTED: Family = family(
    "vk_node_admission_memory_committed_bytes",
    GAUGE,
    "Memory the node's admitted jobs hold.",
);
const MEM_BUDGET: Family = family(
    "vk_node_admission_memory_budget_bytes",
    GAUGE,
    "Memory the node admits jobs up to, where it has a budget.",
);
const VCPUS_COMMITTED: Family = family(
    "vk_node_admission_vcpus_committed",
    GAUGE,
    "vCPUs the node's admitted jobs hold.",
);
const VCPUS_BUDGET: Family = family(
    "vk_node_admission_vcpus_budget",
    GAUGE,
    "vCPUs the node admits jobs up to, where it has a budget.",
);
const JOBS_RUNNING: Family = family("vk_node_jobs_running", GAUGE, "Jobs admitted on the node.");
const JOBS_WAITING: Family = family(
    "vk_node_jobs_waiting",
    GAUGE,
    "Jobs waiting for admission on the node.",
);
const WAIT_SECONDS: Family = family(
    "vk_placement_wait_seconds_total",
    COUNTER,
    "Time work waited to be placed since the hub started, summed over the work waiting, by lane, where it may go, kind and reason.",
);
const WAITS_ENDED: Family = family(
    "vk_placement_waits_ended_total",
    COUNTER,
    "Waits to be placed that ended since the hub started, by placing the work or by its running out of time.",
);
const WAIT_DURATION: Family = family(
    "vk_placement_wait_duration_seconds",
    HISTOGRAM,
    "How long each wait to be placed that ended since the hub started had lasted.",
);

/// Every family the endpoint may give, in its order.
pub(crate) const FAMILIES: [&Family; 34] = [
    &HUB_START,
    &NODE_INFO,
    &NODE_POOL,
    &NODE_UP,
    &NODE_REPORTING,
    &NODE_ELIGIBLE,
    &NODE_CPUS,
    &MEM_TOTAL,
    &NODE_CPU,
    &NODE_STALL,
    &MEM_AVAILABLE,
    &MEM_COMMITTED,
    &MEM_BUDGET,
    &VCPUS_COMMITTED,
    &VCPUS_BUDGET,
    &JOBS_RUNNING,
    &JOBS_WAITING,
    &DISK_READ,
    &DISK_WRITTEN,
    &DISK_READS,
    &DISK_WRITES,
    &DISK_BUSY,
    &NIC_SPEED,
    &NIC_RX,
    &NIC_TX,
    &NIC_RX_PACKETS,
    &NIC_TX_PACKETS,
    &NIC_RX_DROPS,
    &NIC_TX_DROPS,
    &NIC_RX_ERRORS,
    &NIC_TX_ERRORS,
    &WAIT_SECONDS,
    &WAITS_ENDED,
    &WAIT_DURATION,
];

/// The samples of each family, in [`FAMILIES`]' order.
struct Out {
    lines: [String; FAMILIES.len()],
}

impl Out {
    fn new() -> Self {
        Out {
            lines: std::array::from_fn(|_| String::new()),
        }
    }

    /// Where `f`'s samples go: every family is one of [`FAMILIES`].
    fn lines(&mut self, f: &Family) -> &mut String {
        let at = FAMILIES
            .iter()
            .position(|g| g.name == f.name)
            .unwrap_or_default();
        &mut self.lines[at]
    }

    /// Add a sample of `f`, its name followed by `suffix`, with `labels`.
    fn sample(
        &mut self,
        f: &Family,
        suffix: &str,
        labels: &[(&str, &str)],
        value: impl std::fmt::Display,
    ) {
        let out = self.lines(f);
        out.push_str(f.name);
        out.push_str(suffix);
        if !labels.is_empty() {
            out.push('{');
            for (i, (name, value)) in labels.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(name);
                out.push_str("=\"");
                escape(out, value, true);
                out.push('"');
            }
            out.push('}');
        }
        let _ = writeln!(out, " {value}");
    }

    fn add(&mut self, f: &Family, labels: &[(&str, &str)], value: impl std::fmt::Display) {
        self.sample(f, "", labels, value);
    }

    /// The text: each family with samples, under its help and type.
    fn text(&self) -> String {
        let mut text = String::new();
        for (f, lines) in FAMILIES.iter().zip(&self.lines) {
            if lines.is_empty() {
                continue;
            }
            text.push_str("# HELP ");
            text.push_str(f.name);
            text.push(' ');
            escape(&mut text, f.help, false);
            let _ = writeln!(text, "\n# TYPE {} {}", f.name, f.kind);
            text.push_str(lines);
        }
        text
    }
}

/// `s` escaped into `out` as the text format wants a label value (`quote`) or a help text.
fn escape(out: &mut String, s: &str, quote: bool) {
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '"' if quote => out.push_str("\\\""),
            c => out.push(c),
        }
    }
}

/// What the endpoint shows of a node.
pub(crate) struct Node<'a> {
    pub(crate) id: &'a str,
    pub(crate) row: &'a NodeRow,
    pub(crate) up: bool,
    pub(crate) eligible: bool,
    /// Its latest counters and gauges, if current.
    pub(crate) current: Option<&'a Current>,
}

/// The text of the metrics of a hub started at `started_at`, of its `nodes` and of its
/// placement waits `waits`.
pub(crate) fn render(started_at: u64, nodes: &[Node], waits: Option<&Totals>) -> String {
    let mut out = Out::new();
    out.add(&HUB_START, &[], started_at);
    for n in nodes {
        node(&mut out, n);
    }
    if let Some(waits) = waits {
        placement(&mut out, waits);
    }
    out.text()
}

fn flag(b: bool) -> u8 {
    u8::from(b)
}

fn node(out: &mut Out, n: &Node) {
    let id = n.id;
    let hostname = display_safe(&n.row.hostname);
    out.add(&NODE_INFO, &[("node", id), ("hostname", &hostname)], 1);
    if n.row.pools.is_empty() {
        out.add(&NODE_POOL, &[("node", id), ("pool", "")], 1);
    }
    for pool in &n.row.pools {
        out.add(
            &NODE_POOL,
            &[("node", id), ("pool", &display_safe(pool))],
            1,
        );
    }
    let node = [("node", id)];
    out.add(&NODE_UP, &node, flag(n.up));
    out.add(&NODE_REPORTING, &node, flag(n.current.is_some()));
    out.add(&NODE_ELIGIBLE, &node, flag(n.eligible));
    if let Some(inventory) = &n.row.inventory {
        let hw = &inventory.hardware;
        if hw.cpus > 0 {
            out.add(&NODE_CPUS, &node, hw.cpus);
        }
        if let Some(mib) = hw.mem_total_mib {
            out.add(&MEM_TOTAL, &node, mib.saturating_mul(MIB));
        }
        let nics = (inventory.nics.iter().flatten()).take(vk_hub_proto::MAX_NICS);
        for (nic, name) in unique(nics.map(|n| (n, display_safe(&n.name)))) {
            if let Some(mbps) = nic.speed_mbps {
                let labels = [("node", id), ("interface", name.as_str())];
                out.add(&NIC_SPEED, &labels, u64::from(mbps) * 125_000);
            }
        }
    }
    let Some(current) = n.current else {
        return;
    };
    if let Some(usage) = &current.counters {
        counters(out, id, usage);
    }
    if let Some(mib) = current.mem_available_mib {
        out.add(&MEM_AVAILABLE, &node, mib.saturating_mul(MIB));
    }
    if let Some(a) = &current.admission {
        out.add(&MEM_COMMITTED, &node, a.committed_mib.saturating_mul(MIB));
        if let Some(mib) = a.budget_mib {
            out.add(&MEM_BUDGET, &node, mib.saturating_mul(MIB));
        }
        if let Some(n) = a.committed_cpus {
            out.add(&VCPUS_COMMITTED, &node, n);
        }
        if let Some(n) = a.cpu_budget {
            out.add(&VCPUS_BUDGET, &node, n);
        }
        out.add(&JOBS_RUNNING, &node, a.running);
        out.add(&JOBS_WAITING, &node, a.waiting);
    }
}

/// The items of `named` whose name no other has: names alike would make one series of two.
fn unique<T>(named: impl Iterator<Item = (T, String)>) -> Vec<(T, String)> {
    let named: Vec<_> = named.collect();
    let alike = |name: &String| named.iter().filter(|(_, n)| n == name).count();
    let keep: Vec<bool> = named.iter().map(|(_, n)| alike(n) == 1).collect();
    (named.into_iter().zip(keep))
        .filter_map(|(item, keep)| keep.then_some(item))
        .collect()
}

fn counters(out: &mut Out, id: &str, usage: &Usage) {
    if let Some(c) = &usage.cpu {
        for (mode, ticks) in [
            ("user", c.user),
            ("nice", c.nice),
            ("system", c.system),
            ("idle", c.idle),
            ("iowait", c.iowait),
            ("irq", c.irq),
            ("softirq", c.softirq),
            ("steal", c.steal),
        ] {
            let secs = ticks as f64 / USER_HZ;
            out.add(&NODE_CPU, &[("node", id), ("mode", mode)], secs);
        }
    }
    if let Some(p) = &usage.pressure {
        for (resource, level, us) in [
            ("cpu", "some", p.cpu_some_us),
            ("memory", "some", p.memory_some_us),
            ("memory", "full", p.memory_full_us),
            ("io", "some", p.io_some_us),
            ("io", "full", p.io_full_us),
        ] {
            let labels = [("node", id), ("resource", resource), ("level", level)];
            out.add(&NODE_STALL, &labels, us as f64 / 1e6);
        }
    }
    let disks = usage.disks.as_deref().unwrap_or_default();
    for (d, device) in unique(disks.iter().map(|d| (d, display_safe(&d.device)))) {
        let labels = [("node", id), ("device", device.as_str())];
        out.add(&DISK_READ, &labels, d.read_sectors.saturating_mul(512));
        out.add(&DISK_WRITTEN, &labels, d.write_sectors.saturating_mul(512));
        out.add(&DISK_READS, &labels, d.reads);
        out.add(&DISK_WRITES, &labels, d.writes);
        out.add(&DISK_BUSY, &labels, d.io_ms as f64 / 1e3);
    }
    let nics = usage.nics.as_deref().unwrap_or_default();
    for (n, name) in unique(nics.iter().map(|n| (n, display_safe(&n.name)))) {
        let labels = [("node", id), ("interface", name.as_str())];
        out.add(&NIC_RX, &labels, n.rx_bytes);
        out.add(&NIC_TX, &labels, n.tx_bytes);
        out.add(&NIC_RX_PACKETS, &labels, n.rx_packets);
        out.add(&NIC_TX_PACKETS, &labels, n.tx_packets);
        out.add(&NIC_RX_DROPS, &labels, n.rx_drops);
        out.add(&NIC_TX_DROPS, &labels, n.tx_drops);
        out.add(&NIC_RX_ERRORS, &labels, n.rx_errors);
        out.add(&NIC_TX_ERRORS, &labels, n.tx_errors);
    }
}

/// How a label names `reason`.
fn reason(reason: Reason) -> &'static str {
    match reason {
        Reason::Memory => "memory",
        Reason::Cpus => "vcpus",
        Reason::Disk => "disk",
        Reason::NoNode => "no_node",
        Reason::Limit => "limit",
        Reason::Turn => "turn",
        Reason::Other => "other",
    }
}

/// How a label names `scope`.
fn scope(scope: Scope) -> &'static str {
    match scope {
        Scope::Any => "any",
        Scope::Pools => "pools",
        Scope::Nothing => "none",
        Scope::Other => "other",
    }
}

/// `base` and one more label.
fn with<'a>(base: &[(&'a str, &'a str)], name: &'a str, value: &'a str) -> Vec<(&'a str, &'a str)> {
    let mut labels = base.to_vec();
    labels.push((name, value));
    labels
}

fn placement(out: &mut Out, totals: &Totals) {
    for (at, l) in totals.waits.lanes.iter().enumerate() {
        let lane = l
            .lane
            .as_deref()
            .map_or_else(|| "other".into(), display_safe);
        let pools = (l.pools.iter().map(|p| display_safe(p)))
            .collect::<Vec<_>>()
            .join(",");
        let ended = totals.ended_ms.get(at).copied().unwrap_or_default();
        for (work, k, ended_ms) in [
            ("job", &l.kinds.jobs, ended[0]),
            ("request", &l.kinds.requests, ended[1]),
        ] {
            let base = [
                ("lane", lane.as_str()),
                ("scope", scope(l.scope)),
                ("pools", pools.as_str()),
                ("work", work),
            ];
            for (r, ms) in Reason::ALL.iter().zip(k.ms) {
                out.add(
                    &WAIT_SECONDS,
                    &with(&base, "reason", reason(*r)),
                    ms as f64 / 1e3,
                );
            }
            out.add(&WAITS_ENDED, &with(&base, "outcome", "placed"), k.placed);
            out.add(
                &WAITS_ENDED,
                &with(&base, "outcome", "timed_out"),
                k.timed_out,
            );
            let mut seen = 0u64;
            for (i, n) in k.waited.iter().enumerate() {
                seen = seen.saturating_add(*n);
                let le = WAITED.get(i).map_or_else(|| "+Inf".into(), u64::to_string);
                out.sample(&WAIT_DURATION, "_bucket", &with(&base, "le", &le), seen);
            }
            out.sample(&WAIT_DURATION, "_sum", &base, ended_ms as f64 / 1e3);
            out.sample(&WAIT_DURATION, "_count", &base, seen);
        }
    }
}

/// How long a node's latest usage counters stay current: as long as the hub waits for its
/// heartbeats before it breaks its usage's lines.
fn fresh(hub: &Hub) -> Duration {
    hub.heartbeat * MISSED_HEARTBEATS
}

/// The metrics now, as the endpoint answers.
pub(crate) async fn response(hub: &Arc<Hub>) -> Result<Response<Body>> {
    let db = hub.db.clone();
    let rows = tokio::task::spawn_blocking(move || db.nodes())
        .await
        .context("reading the nodes")??;
    let current = hub.usage.current(Instant::now(), fresh(hub));
    let nodes: Vec<Node> = (rows.iter())
        .map(|(id, row)| Node {
            id,
            row,
            up: matches!(hub.reach(id), Reach::Connected),
            eligible: crate::history::Enrolled::of(row).eligible,
            current: current.get(&crate::usage::Source::node(id)),
        })
        .collect();
    let totals = hub.history.as_ref().map(|h| h.wait_totals());
    let text = render(hub.started_at, &nodes, totals.as_ref());
    let mut resp = Response::new(full(text));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(CONTENT_TYPE));
    Ok(resp)
}

#[cfg(test)]
mod tests;
