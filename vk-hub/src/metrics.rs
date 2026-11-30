//! `GET /v1/metrics` on the client API, for Prometheus to scrape with a key of scope
//! `metrics`: the fleet as it stands, in Prometheus' text format.
//!
//! A node's counters come from its latest accepted heartbeat, as its kernel counts them since
//! it booted, and are left out once [`MISSED_HEARTBEATS`] heartbeat intervals pass without
//! one. A reboot resets them, as a hub restart resets the placement wait totals; Prometheus
//! takes either as a counter reset. A scrape reads the enrolled nodes', registries' and relays'
//! rows and what the hub holds in memory, never the usage history.
//!
//! A node's series are labelled by its ID alone; `vk_node_info` gives its hostname and
//! `vk_node_pool` each of its pools, to join on `node`. Registries, GitLab relays and the hub's
//! own host expose corresponding host metrics under `vk_host_*`, labelled by `component` and
//! `id`.
//! `vk_host_info` gives the hostname. `vk_registry_*` metrics carry the registry `id`. Heartbeat gauges use the node
//! counter freshness window. Each scrape ranks store counts as the dashboard does. Per-prefix
//! metrics require the retained flat-store details. GC metrics cover the latest non-dry run.
//! `vk_relay_*` metrics carry the relay `id`. Inventory supplies limits. A heartbeat within the
//! node freshness window supplies load and enables runner counts from the latest report.
//! Hub waits count each relay's own requests and queued jobs.
//! Only API keys with the `metrics` scope can scrape. Relays hold every other scope.
//!
//! Each scrape reads hub health ([`crate::health`]) from memory, `/proc` and file metadata.
//! The `vk_hub_*` series use fixed pool, route, peer kind and database labels as applicable.
//! History writer lag and drops remain readable while a write is stalled.

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use hyper::header::{self, HeaderValue};
use hyper::{Response, StatusCode};
use vk_hub_proto::registry::{self, GcRun, Heartbeat};
use vk_hub_proto::{Usage, display_safe};

use crate::health::{LATENCY_MS, PASS_MS, Pool, Route, SESSION_KINDS, Status};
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
const HOST_INFO: Family = family(
    "vk_host_info",
    GAUGE,
    "Each host other than a node's, a peer's or the hub's own, by component and ID, with its hostname; always 1.",
);
const HOST_UP: Family = family(
    "vk_host_up",
    GAUGE,
    "Whether the peer is connected to the hub and heard from; always 1 for the hub's own host.",
);
const HOST_REPORTING: Family = family(
    "vk_host_usage_reporting",
    GAUGE,
    "Whether the host's usage counters are current: its latest came within the last few heartbeat intervals.",
);
const HOST_CPUS: Family = family("vk_host_cpus", GAUGE, "The host's CPUs.");
const HOST_MEM_TOTAL: Family = family("vk_host_memory_total_bytes", GAUGE, "The host's memory.");
const HOST_MEM_AVAILABLE: Family = family(
    "vk_host_memory_available_bytes",
    GAUGE,
    "The host's memory available, as its kernel estimates it.",
);
const HOST: Counters = Counters {
    cpu: &family(
        "vk_host_cpu_seconds_total",
        COUNTER,
        "CPU time of all the host's CPUs since it booted, by mode. Guest time counts in user and nice.",
    ),
    stall: &family(
        "vk_host_pressure_stall_seconds_total",
        COUNTER,
        "Time some or all non-idle tasks stalled on a resource since the host booted.",
    ),
    disk_read: &family(
        "vk_host_disk_read_bytes_total",
        COUNTER,
        "Bytes read from a device backing the component's storage since the host booted.",
    ),
    disk_written: &family(
        "vk_host_disk_written_bytes_total",
        COUNTER,
        "Bytes written to a device backing the component's storage since the host booted.",
    ),
    disk_reads: &family(
        "vk_host_disk_reads_completed_total",
        COUNTER,
        "Reads completed on a device backing the component's storage since the host booted.",
    ),
    disk_writes: &family(
        "vk_host_disk_writes_completed_total",
        COUNTER,
        "Writes completed on a device backing the component's storage since the host booted.",
    ),
    disk_busy: &family(
        "vk_host_disk_io_time_seconds_total",
        COUNTER,
        "Time a device backing the component's storage had I/O in flight since the host booted.",
    ),
    rx: &family(
        "vk_host_network_receive_bytes_total",
        COUNTER,
        "Bytes a device-backed NIC of the host received since it booted.",
    ),
    tx: &family(
        "vk_host_network_transmit_bytes_total",
        COUNTER,
        "Bytes a device-backed NIC of the host sent since it booted.",
    ),
    rx_packets: &family(
        "vk_host_network_receive_packets_total",
        COUNTER,
        "Packets a device-backed NIC of the host received since it booted.",
    ),
    tx_packets: &family(
        "vk_host_network_transmit_packets_total",
        COUNTER,
        "Packets a device-backed NIC of the host sent since it booted.",
    ),
    rx_drops: &family(
        "vk_host_network_receive_drops_total",
        COUNTER,
        "Packets a device-backed NIC of the host dropped receiving since it booted.",
    ),
    tx_drops: &family(
        "vk_host_network_transmit_drops_total",
        COUNTER,
        "Packets a device-backed NIC of the host dropped sending since it booted.",
    ),
    rx_errors: &family(
        "vk_host_network_receive_errors_total",
        COUNTER,
        "Receive errors of a device-backed NIC of the host since it booted.",
    ),
    tx_errors: &family(
        "vk_host_network_transmit_errors_total",
        COUNTER,
        "Transmit errors of a device-backed NIC of the host since it booted.",
    ),
};
const HOST_NIC_SPEED: Family = family(
    "vk_host_network_speed_bytes_per_second",
    GAUGE,
    "A device-backed NIC's link speed.",
);
const STORE_SIZE: Family = family(
    "vk_registry_store_size_bytes",
    GAUGE,
    "The size of the filesystem holding the registry's store.",
);
const STORE_FREE: Family = family(
    "vk_registry_store_free_bytes",
    GAUGE,
    "Space on the filesystem holding the registry's store available to it, leaving out what \
     the filesystem reserves for root.",
);
const CONNECTIONS: Family = family(
    "vk_registry_connections",
    GAUGE,
    "Connections open to the registry.",
);
const CONNECTIONS_LIMIT: Family = family(
    "vk_registry_connections_limit",
    GAUGE,
    "The most connections the registry takes.",
);
const UPLOADS: Family = family(
    "vk_registry_uploads",
    GAUGE,
    "Uploads in progress on the registry.",
);
const LOCKS: Family = family(
    "vk_registry_locks",
    GAUGE,
    "Build-once locks held on the registry.",
);
const BLOBS: Family = family(
    "vk_registry_blobs",
    GAUGE,
    "Blobs in the registry's store, at its latest count.",
);
const BLOB_STORED: Family = family(
    "vk_registry_blob_stored_bytes",
    GAUGE,
    "Bytes the registry's blobs take on disk, at its latest count.",
);
const BLOB_REFERENCED: Family = family(
    "vk_registry_blob_referenced_bytes",
    GAUGE,
    "Stored blob bytes referenced by tags at the registry's latest count.",
);
const TAGS: Family = family(
    "vk_registry_tags",
    GAUGE,
    "Tags in the registry, at its latest count.",
);
const MANIFESTS: Family = family(
    "vk_registry_manifests",
    GAUGE,
    "Manifests in the registry, at its latest count.",
);
const FLAT_BYTES: Family = family(
    "vk_registry_flat_bytes",
    GAUGE,
    "Bytes in each of the registry's flat stores, by prefix, at its latest count; a store it \
     could not count or did not list is left out.",
);
const FLAT_TOTAL_BYTES: Family = family(
    "vk_registry_flat_total_bytes",
    GAUGE,
    "Bytes in all of the registry's flat stores at its latest count; absent unless it counted \
     every one.",
);
const FLAT_TOTAL_OBJECTS: Family = family(
    "vk_registry_flat_total_objects",
    GAUGE,
    "Objects in all of the registry's flat stores at its latest count; absent unless it \
     counted every one.",
);
const FLAT_OBJECTS: Family = family(
    "vk_registry_flat_objects",
    GAUGE,
    "Objects in each of the registry's flat stores, by prefix, at its latest count.",
);
const FLAT_CAP: Family = family(
    "vk_registry_flat_cap_bytes",
    GAUGE,
    "The size cap of each of the registry's flat stores, by prefix.",
);
const GC_TIME: Family = family(
    "vk_registry_last_gc_timestamp_seconds",
    GAUGE,
    "When the registry's last gc that was not a dry run started.",
);
const GC_FREED: Family = family(
    "vk_registry_last_gc_freed_bytes",
    GAUGE,
    "What the registry's last gc that was not a dry run freed.",
);
const GC_FAILED: Family = family(
    "vk_registry_last_gc_failed",
    GAUGE,
    "Whether the registry's last gc that was not a dry run failed.",
);
const RELAY_JOBS: Family = family(
    "vk_relay_jobs_unsettled",
    GAUGE,
    "Jobs the relay took from GitLab and has not settled.",
);
const RELAY_JOBS_LIMIT: Family = family(
    "vk_relay_jobs_limit",
    GAUGE,
    "Jobs the relay's config lets it hold at once: its concurrent.",
);
const RELAY_REQUESTS: Family = family(
    "vk_relay_job_requests_open",
    GAUGE,
    "Job requests the relay has in progress, from claiming the hub's grant until GitLab answers.",
);
const RELAY_REQUESTS_LIMIT: Family = family(
    "vk_relay_job_requests_limit",
    GAUGE,
    "Requests for jobs the relay's runners may keep open at once: their request_concurrency summed.",
);
const RELAY_WAITING: Family = family(
    "vk_relay_hub_waiting",
    GAUGE,
    "The relay's work waiting on the hub, by kind: requests for room, or queued jobs.",
);
const RELAY_OLDEST_WAIT: Family = family(
    "vk_relay_hub_oldest_wait_seconds",
    GAUGE,
    "How long the relay's oldest work waiting on the hub has waited; 0 when none waits.",
);
const RELAY_RUNNERS: Family = family(
    "vk_relay_runners",
    GAUGE,
    "The relay's runners by state, as it last reported them.",
);
const NODE: Counters = Counters {
    cpu: &NODE_CPU,
    stall: &NODE_STALL,
    disk_read: &DISK_READ,
    disk_written: &DISK_WRITTEN,
    disk_reads: &DISK_READS,
    disk_writes: &DISK_WRITES,
    disk_busy: &DISK_BUSY,
    rx: &NIC_RX,
    tx: &NIC_TX,
    rx_packets: &NIC_RX_PACKETS,
    tx_packets: &NIC_TX_PACKETS,
    rx_drops: &NIC_RX_DROPS,
    tx_drops: &NIC_TX_DROPS,
    rx_errors: &NIC_RX_ERRORS,
    tx_errors: &NIC_TX_ERRORS,
};

/// Metric families for node or peer host counters.
struct Counters {
    cpu: &'static Family,
    stall: &'static Family,
    disk_read: &'static Family,
    disk_written: &'static Family,
    disk_reads: &'static Family,
    disk_writes: &'static Family,
    disk_busy: &'static Family,
    rx: &'static Family,
    tx: &'static Family,
    rx_packets: &'static Family,
    tx_packets: &'static Family,
    rx_drops: &'static Family,
    tx_drops: &'static Family,
    rx_errors: &'static Family,
    tx_errors: &'static Family,
}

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

const HUB_CPU: Family = family(
    "vk_hub_process_cpu_seconds_total",
    COUNTER,
    "CPU time the hub's process used since it started.",
);
const HUB_RSS: Family = family(
    "vk_hub_process_resident_memory_bytes",
    GAUGE,
    "Memory the hub's process holds resident.",
);
const HUB_MEM_LIMIT: Family = family(
    "vk_hub_process_memory_limit_bytes",
    GAUGE,
    "The memory limit of the hub's cgroup, the lowest up its hierarchy; absent without one.",
);
const HUB_DATABASE: Family = family(
    "vk_hub_database_size_bytes",
    GAUGE,
    "The size of the hub's database files: its state, and its usage history.",
);
const HUB_FS_FREE: Family = family(
    "vk_hub_state_filesystem_free_bytes",
    GAUGE,
    "Space available to the hub on the filesystem holding its state, leaving out what the filesystem reserves for root.",
);
const HUB_FS_SIZE: Family = family(
    "vk_hub_state_filesystem_size_bytes",
    GAUGE,
    "The size of the filesystem holding the hub's state.",
);
const HUB_SESSIONS: Family = family(
    "vk_hub_sessions",
    GAUGE,
    "Peer sessions the hub holds, by kind of peer.",
);
const HUB_PERMITS: Family = family(
    "vk_hub_permits_in_use",
    GAUGE,
    "Permits taken in each of the pools bounding the hub's connections and requests.",
);
const HUB_PERMITS_LIMIT: Family = family(
    "vk_hub_permits_limit",
    GAUGE,
    "The permits each of the hub's pools holds.",
);
const HUB_REFUSED: Family = family(
    "vk_hub_permits_refused_total",
    COUNTER,
    "Connections, sessions, downloads or requests a pool turned away full since the hub started.",
);
const HUB_API: Family = family(
    "vk_hub_api_request_duration_seconds",
    HISTOGRAM,
    "How long the client API requests served since the hub started took to answer, by route class; a long poll counts in long_poll.",
);
const HUB_API_ERRORS: Family = family(
    "vk_hub_api_server_errors_total",
    COUNTER,
    "Client API requests answered with a server error since the hub started, by route class.",
);
const HUB_PASS: Family = family(
    "vk_hub_scheduler_pass_duration_seconds",
    HISTOGRAM,
    "How long each placement pass took since the hub started.",
);
const HUB_HISTORY_LAG: Family = family(
    "vk_hub_history_write_lag_seconds",
    GAUGE,
    "How long the oldest closed minute waiting for the usage history's writer has waited; 0 when none waits.",
);
const HUB_HISTORY_QUEUED: Family = family(
    "vk_hub_history_queued_minutes",
    GAUGE,
    "Closed minutes waiting for the usage history's writer.",
);
const HUB_HISTORY_DROPPED: Family = family(
    "vk_hub_history_dropped_minutes_total",
    COUNTER,
    "Minutes left out of the usage history since the hub started: its writer was behind or gone, or the write failed.",
);

/// Every family the endpoint may give, in its order.
pub(crate) const FAMILIES: [&Family; 98] = [
    &HUB_START,
    &HUB_CPU,
    &HUB_RSS,
    &HUB_MEM_LIMIT,
    &HUB_DATABASE,
    &HUB_FS_FREE,
    &HUB_FS_SIZE,
    &HUB_SESSIONS,
    &HUB_PERMITS,
    &HUB_PERMITS_LIMIT,
    &HUB_REFUSED,
    &HUB_API,
    &HUB_API_ERRORS,
    &HUB_PASS,
    &HUB_HISTORY_LAG,
    &HUB_HISTORY_QUEUED,
    &HUB_HISTORY_DROPPED,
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
    &HOST_INFO,
    &HOST_UP,
    &HOST_REPORTING,
    &HOST_CPUS,
    &HOST_MEM_TOTAL,
    HOST.cpu,
    HOST.stall,
    &HOST_MEM_AVAILABLE,
    HOST.disk_read,
    HOST.disk_written,
    HOST.disk_reads,
    HOST.disk_writes,
    HOST.disk_busy,
    &HOST_NIC_SPEED,
    HOST.rx,
    HOST.tx,
    HOST.rx_packets,
    HOST.tx_packets,
    HOST.rx_drops,
    HOST.tx_drops,
    HOST.rx_errors,
    HOST.tx_errors,
    &STORE_SIZE,
    &STORE_FREE,
    &CONNECTIONS,
    &CONNECTIONS_LIMIT,
    &UPLOADS,
    &LOCKS,
    &BLOBS,
    &BLOB_STORED,
    &BLOB_REFERENCED,
    &TAGS,
    &MANIFESTS,
    &FLAT_BYTES,
    &FLAT_OBJECTS,
    &FLAT_CAP,
    &FLAT_TOTAL_BYTES,
    &FLAT_TOTAL_OBJECTS,
    &GC_TIME,
    &GC_FREED,
    &GC_FAILED,
    &RELAY_JOBS,
    &RELAY_JOBS_LIMIT,
    &RELAY_REQUESTS,
    &RELAY_REQUESTS_LIMIT,
    &RELAY_WAITING,
    &RELAY_OLDEST_WAIT,
    &RELAY_RUNNERS,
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

/// What the endpoint shows of a host other than a node's: a peer's, or the hub's own.
pub(crate) struct Host<'a> {
    /// What runs there, as the `component` label names it.
    pub(crate) component: &'static str,
    pub(crate) id: &'a str,
    pub(crate) hostname: &'a str,
    pub(crate) up: bool,
    /// Host capacity and NICs from the peer's inventory.
    pub(crate) host: Option<&'a vk_hub_proto::Host>,
    /// Its latest counters and gauges, if current.
    pub(crate) current: Option<&'a Current>,
    /// A registry's store and load.
    pub(crate) storage: Option<Storage<'a>>,
    /// A relay's load and its work waiting on the hub.
    pub(crate) relay: Option<RelayLoad<'a>>,
}

pub(crate) struct RelayLoad<'a> {
    pub(crate) inventory: Option<&'a vk_hub_proto::gitlab::Inventory>,
    /// The heartbeat and latest report are included while the heartbeat is fresh.
    pub(crate) heartbeat: Option<&'a vk_hub_proto::gitlab::Heartbeat>,
    pub(crate) report: Option<&'a vk_hub_proto::gitlab::Report>,
    pub(crate) waits: crate::jobs::RelayWaits,
}

/// Registry load and storage reports.
pub(crate) struct Storage<'a> {
    /// Its latest heartbeat, if current.
    pub(crate) heartbeat: Option<&'a Heartbeat>,
    /// Size of the store's filesystem, from inventory.
    pub(crate) size_bytes: Option<u64>,
    /// The store count selected at scrape time.
    pub(crate) count: Option<&'a crate::store::StoreCount>,
    /// Details for that count, when retained.
    pub(crate) usage: Option<&'a registry::Usage>,
    /// Latest gc, excluding dry runs.
    pub(crate) last_gc: Option<&'a GcRun>,
}

/// Render the hub's start time, node and peer host metrics, and placement waits.
#[cfg(test)]
pub(crate) fn render(
    started_at: u64,
    nodes: &[Node],
    hosts: &[Host],
    waits: Option<&Totals>,
) -> String {
    render_all(started_at, None, nodes, hosts, waits)
}

/// [`render`], with the hub's own `health`.
pub(crate) fn render_all(
    started_at: u64,
    health: Option<&Status>,
    nodes: &[Node],
    hosts: &[Host],
    waits: Option<&Totals>,
) -> String {
    let mut out = Out::new();
    out.add(&HUB_START, &[], started_at);
    if let Some(health) = health {
        hub_health(&mut out, health);
    }
    for n in nodes {
        node(&mut out, n);
    }
    for h in hosts {
        host(&mut out, h);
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
        counters(out, &NODE, &node, usage);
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

fn host(out: &mut Out, h: &Host) {
    let base = [("component", h.component), ("id", h.id)];
    let hostname = display_safe(h.hostname);
    out.add(&HOST_INFO, &with(&base, "hostname", &hostname), 1);
    out.add(&HOST_UP, &base, flag(h.up));
    if let Some(s) = &h.storage {
        storage(out, h.id, s);
    }
    if let Some(r) = &h.relay {
        relay(out, h.id, r);
    }
    out.add(&HOST_REPORTING, &base, flag(h.current.is_some()));
    if let Some(host) = h.host {
        if host.cpus > 0 {
            out.add(&HOST_CPUS, &base, host.cpus);
        }
        if let Some(mib) = host.mem_total_mib {
            out.add(&HOST_MEM_TOTAL, &base, mib.saturating_mul(MIB));
        }
        let nics = (host.nics.iter().flatten()).take(vk_hub_proto::MAX_NICS);
        for (nic, name) in unique(nics.map(|n| (n, display_safe(&n.name)))) {
            if let Some(mbps) = nic.speed_mbps {
                let labels = with(&base, "interface", &name);
                out.add(&HOST_NIC_SPEED, &labels, u64::from(mbps) * 125_000);
            }
        }
    }
    let Some(current) = h.current else {
        return;
    };
    if let Some(usage) = &current.counters {
        counters(out, &HOST, &base, usage);
    }
    if let Some(mib) = current.mem_available_mib {
        out.add(&HOST_MEM_AVAILABLE, &base, mib.saturating_mul(MIB));
    }
}

fn storage(out: &mut Out, id: &str, s: &Storage) {
    let base = [("id", id)];
    if let Some(size) = s.size_bytes.filter(|&n| n > 0) {
        out.add(&STORE_SIZE, &base, size);
    }
    if let Some(h) = s.heartbeat {
        if let Some(free) = h.store_free() {
            out.add(&STORE_FREE, &base, free);
        }
        out.add(&CONNECTIONS, &base, h.connections);
        out.add(&CONNECTIONS_LIMIT, &base, h.max_connections);
        out.add(&UPLOADS, &base, h.uploads);
        out.add(&LOCKS, &base, h.locks);
    }
    if let Some(c) = s.count {
        out.add(&BLOBS, &base, c.blobs);
        out.add(&BLOB_STORED, &base, c.stored_bytes);
        out.add(&BLOB_REFERENCED, &base, c.referenced_bytes);
        out.add(&TAGS, &base, c.tags);
        out.add(&MANIFESTS, &base, c.manifests);
        if let (Some(bytes), Some(objects)) = (c.flat_bytes, c.flat_objects) {
            out.add(&FLAT_TOTAL_BYTES, &base, bytes);
            out.add(&FLAT_TOTAL_OBJECTS, &base, objects);
        }
    }
    if let Some(u) = s.usage {
        for (f, prefix) in unique(u.flat.iter().map(|f| (f, display_safe(&f.prefix)))) {
            let labels = [("id", id), ("prefix", prefix.as_str())];
            out.add(&FLAT_BYTES, &labels, f.bytes);
            out.add(&FLAT_OBJECTS, &labels, f.objects);
            out.add(&FLAT_CAP, &labels, f.cap);
        }
    }
    if let Some(gc) = s.last_gc {
        out.add(&GC_TIME, &base, gc.at);
        out.add(&GC_FREED, &base, gc.bytes_freed);
        out.add(&GC_FAILED, &base, flag(gc.error.is_some()));
    }
}

fn relay(out: &mut Out, id: &str, r: &RelayLoad) {
    let base = [("id", id)];
    if let Some(i) = r.inventory {
        out.add(&RELAY_JOBS_LIMIT, &base, i.concurrent);
        let limit: u64 = (i.runners.iter())
            .map(|r| u64::from(r.request_concurrency))
            .sum();
        out.add(&RELAY_REQUESTS_LIMIT, &base, limit);
    }
    if let Some(hb) = r.heartbeat {
        let sum = |f: fn(&vk_hub_proto::gitlab::RunnerLoad) -> u32| -> u64 {
            hb.runners.iter().map(|l| u64::from(f(l))).sum()
        };
        out.add(&RELAY_JOBS, &base, sum(|l| l.jobs));
        out.add(&RELAY_REQUESTS, &base, sum(|l| l.requests));
    }
    out.add(
        &RELAY_WAITING,
        &with(&base, "work", "request"),
        r.waits.requests,
    );
    out.add(&RELAY_WAITING, &with(&base, "work", "job"), r.waits.jobs);
    out.add(&RELAY_OLDEST_WAIT, &base, r.waits.oldest_secs.unwrap_or(0));
    if let Some(report) = r.report {
        use vk_hub_proto::gitlab::RunnerState;
        let states = [
            (RunnerState::Polling, "polling"),
            (RunnerState::WaitingCapacity, "waiting_capacity"),
            (RunnerState::ServerPending, "server_pending"),
            (RunnerState::Unhealthy, "unhealthy"),
            (RunnerState::TokenRefused, "token_refused"),
            (RunnerState::Other, "other"),
        ];
        for (state, name) in states {
            let n = report.runners.iter().filter(|r| r.state == state).count();
            out.add(&RELAY_RUNNERS, &with(&base, "state", name), n);
        }
    }
}

/// Emit counters with host labels plus the CPU mode, pressure resource and level, device or interface.
fn counters(out: &mut Out, f: &Counters, base: &[(&str, &str)], usage: &Usage) {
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
            out.add(f.cpu, &with(base, "mode", mode), secs);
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
            let labels = with(&with(base, "resource", resource), "level", level);
            out.add(f.stall, &labels, us as f64 / 1e6);
        }
    }
    let disks = usage.disks.as_deref().unwrap_or_default();
    for (d, device) in unique(disks.iter().map(|d| (d, display_safe(&d.device)))) {
        let labels = with(base, "device", &device);
        out.add(f.disk_read, &labels, d.read_sectors.saturating_mul(512));
        out.add(f.disk_written, &labels, d.write_sectors.saturating_mul(512));
        out.add(f.disk_reads, &labels, d.reads);
        out.add(f.disk_writes, &labels, d.writes);
        out.add(f.disk_busy, &labels, d.io_ms as f64 / 1e3);
    }
    let nics = usage.nics.as_deref().unwrap_or_default();
    for (n, name) in unique(nics.iter().map(|n| (n, display_safe(&n.name)))) {
        let labels = with(base, "interface", &name);
        out.add(f.rx, &labels, n.rx_bytes);
        out.add(f.tx, &labels, n.tx_bytes);
        out.add(f.rx_packets, &labels, n.rx_packets);
        out.add(f.tx_packets, &labels, n.tx_packets);
        out.add(f.rx_drops, &labels, n.rx_drops);
        out.add(f.tx_drops, &labels, n.tx_drops);
        out.add(f.rx_errors, &labels, n.rx_errors);
        out.add(f.tx_errors, &labels, n.tx_errors);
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

/// The hub's own `health`.
fn hub_health(out: &mut Out, health: &Status) {
    if let Some(p) = &health.process {
        out.add(&HUB_CPU, &[], p.cpu_ticks as f64 / USER_HZ);
        out.add(&HUB_RSS, &[], p.rss_bytes);
        if let Some(limit) = p.mem_limit_bytes.flatten() {
            out.add(&HUB_MEM_LIMIT, &[], limit);
        }
    }
    if let Some(st) = &health.storage {
        for (database, bytes) in [("state", st.db_bytes), ("history", st.history_bytes)] {
            if let Some(bytes) = bytes {
                out.add(&HUB_DATABASE, &[("database", database)], bytes);
            }
        }
        if let Some(free) = st.free_bytes {
            out.add(&HUB_FS_FREE, &[], free);
        }
        if let Some(size) = st.size_bytes {
            out.add(&HUB_FS_SIZE, &[], size);
        }
    }
    for (kind, n) in SESSION_KINDS.iter().zip(health.sessions) {
        out.add(&HUB_SESSIONS, &[("kind", kind)], n);
    }
    let c = &health.counters;
    for ((pool, permits), refused) in Pool::ALL.iter().zip(health.permits).zip(c.refused) {
        let labels = [("pool", pool.label())];
        out.add(&HUB_PERMITS, &labels, permits.used);
        out.add(&HUB_PERMITS_LIMIT, &labels, permits.limit);
        out.add(&HUB_REFUSED, &labels, refused);
    }
    for (r, route) in Route::ALL.iter().enumerate() {
        let base = [("route", route.label())];
        histogram(
            out,
            &HUB_API,
            &base,
            &LATENCY_MS,
            &c.requests[r],
            c.request_us[r],
        );
        out.add(&HUB_API_ERRORS, &base, c.errors[r]);
    }
    histogram(out, &HUB_PASS, &[], &PASS_MS, &c.passes, c.pass_us);
    if let Some(w) = &health.writer {
        out.add(&HUB_HISTORY_LAG, &[], w.lag.as_secs_f64());
        out.add(&HUB_HISTORY_QUEUED, &[], w.queued);
        out.add(&HUB_HISTORY_DROPPED, &[], w.dropped);
    }
}

/// Render per-bucket counts cumulatively through `+Inf`, converting millisecond bounds and
/// the microsecond sum to seconds.
fn histogram(
    out: &mut Out,
    f: &Family,
    base: &[(&str, &str)],
    bounds: &[u64],
    counts: &[u64],
    sum_us: u64,
) {
    let mut seen = 0u64;
    for (i, n) in counts.iter().enumerate() {
        seen = seen.saturating_add(*n);
        let le = bounds
            .get(i)
            .map_or_else(|| "+Inf".into(), |ms| (*ms as f64 / 1e3).to_string());
        out.sample(f, "_bucket", &with(base, "le", &le), seen);
    }
    out.sample(f, "_sum", base, sum_us as f64 / 1e6);
    out.sample(f, "_count", base, seen);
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
    let db = hub.db.clone();
    // Registry and relay heartbeats use the node counter freshness window.
    let (now, stale) = (crate::now_secs(), fresh(hub).as_secs());
    let registries = tokio::task::spawn_blocking(move || {
        let rows = db.registries()?;
        (rows.into_iter())
            .map(|(id, row)| {
                // The latest count at scrape time, as the dashboard ranks it.
                let (row, count) = db.registry_as_of(&id, row, now)?;
                let gc = db.last_registry_gc(&id, now)?;
                Ok((id, row, count, gc))
            })
            .collect::<Result<Vec<_>>>()
    })
    .await
    .context("reading the registries")??;
    let db = hub.db.clone();
    let relays = tokio::task::spawn_blocking(move || db.relays())
        .await
        .context("reading the relays")??;
    let mut waits = crate::jobs::relay_waits(hub, None);
    let own = hub.own.host();
    let mut hosts: Vec<Host> = (registries.iter())
        .map(|(id, row, count, gc)| Host {
            component: "registry",
            id,
            hostname: &row.hostname,
            up: matches!(hub.reach(id), Reach::Connected),
            host: row.inventory.as_ref().and_then(|i| i.host.as_ref()),
            current: current.get(&crate::usage::Source::registry(id)),
            relay: None,
            storage: Some(Storage {
                heartbeat: (row.heartbeat.as_ref())
                    .filter(|_| crate::registries::heard_within(row.heartbeat_at, now, stale)),
                size_bytes: row.inventory.as_ref().map(|i| i.store_size_bytes),
                count: count.as_ref(),
                usage: row.usage.as_ref(),
                last_gc: gc.as_ref(),
            }),
        })
        .collect();
    hosts.extend(relays.iter().map(|(id, row)| {
        let fresh = crate::registries::heard_within(row.heartbeat_at, now, stale);
        Host {
            component: "relay",
            id,
            hostname: &row.hostname,
            up: matches!(hub.reach(id), Reach::Connected),
            host: row.inventory.as_ref().and_then(|i| i.host.as_ref()),
            current: current.get(&crate::usage::Source::relay(id)),
            storage: None,
            relay: Some(RelayLoad {
                inventory: row.inventory.as_ref(),
                heartbeat: row.heartbeat.as_ref().filter(|_| fresh),
                report: row.report.as_ref().filter(|_| fresh),
                waits: waits.remove(id).unwrap_or_default(),
            }),
        }
    }));
    if let Some(own) = &own {
        hosts.push(Host {
            component: "hub",
            id: crate::health::ID,
            hostname: &own.hostname,
            up: true,
            host: Some(&own.host),
            current: current.get(&crate::usage::Source::hub()),
            storage: None,
            relay: None,
        });
    }
    let totals = hub.history.as_ref().map(|h| h.wait_totals());
    let h = hub.clone();
    let health = tokio::task::spawn_blocking(move || crate::health::status(&h))
        .await
        .context("reading the hub's health")?;
    let text = render_all(
        hub.started_at,
        Some(&health),
        &nodes,
        &hosts,
        totals.as_ref(),
    );
    let mut resp = Response::new(full(text));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(CONTENT_TYPE));
    Ok(resp)
}

#[cfg(test)]
mod tests;
