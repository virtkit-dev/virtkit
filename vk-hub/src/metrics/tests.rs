use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use vk_hub_proto::{
    Admission, CpuTicks, DiskCounters, Hardware, Inventory, Nic, NicCounters, Pressure, Usage,
};

use super::*;
use crate::history::Work;
use crate::usage::{Gauges, Source, Usages};

/// A sample line: its name, its labels as written, its value.
type Line = (String, String, f64);

/// The samples of `text`, checked against the text format as far as this endpoint writes it:
/// each family's help, then its type, then its samples, the family named in [`FAMILIES`];
/// counters end in `_total`; label values escaped.
fn parse(text: &str) -> Vec<Line> {
    let mut family: Option<&Family> = None;
    let mut seen = Vec::new();
    let mut lines = Vec::new();
    let mut it = text.lines();
    while let Some(line) = it.next() {
        if let Some(rest) = line.strip_prefix("# HELP ") {
            let name = rest.split(' ').next().unwrap();
            let f = *FAMILIES.iter().find(|f| f.name == name).unwrap();
            assert!(!seen.contains(&name), "{name} twice");
            seen.push(name);
            let ty = it.next().unwrap();
            assert_eq!(ty, format!("# TYPE {name} {}", f.kind));
            if f.kind == COUNTER {
                assert!(name.ends_with("_total"), "{name}");
            }
            family = Some(f);
            continue;
        }
        let f = family.expect("a sample before any family");
        let (series, value) = line.rsplit_once(' ').unwrap();
        let (name, labels) = match series.split_once('{') {
            Some((name, labels)) => (name, labels.strip_suffix('}').unwrap()),
            None => (series, ""),
        };
        let suffixes: &[&str] = match f.kind {
            HISTOGRAM => &["_bucket", "_sum", "_count"],
            _ => &[""],
        };
        assert!(
            suffixes.iter().any(|s| name == format!("{}{s}", f.name)),
            "{name} under {}",
            f.name
        );
        assert!(
            name.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
        );
        check_labels(labels);
        lines.push((name.to_string(), labels.to_string(), value.parse().unwrap()));
    }
    lines
}

/// Each label is `name="value"`, the value's `\`, `"` and newline escaped.
fn check_labels(mut labels: &str) {
    while !labels.is_empty() {
        let (name, rest) = labels.split_once("=\"").unwrap();
        assert!(name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
        let mut chars = rest.char_indices();
        let end = loop {
            match chars.next().unwrap() {
                (_, '\\') => assert!(matches!(chars.next().unwrap().1, '\\' | '"' | 'n')),
                (_, '\n') => panic!("a raw newline"),
                (i, '"') => break i,
                _ => {}
            }
        };
        labels = rest[end + 1..]
            .strip_prefix(',')
            .unwrap_or(&rest[end + 1..]);
    }
}

fn usage(ticks: u64) -> Usage {
    Usage {
        boot_id: "boot".into(),
        boottime_ms: ticks * 10,
        cpu: Some(CpuTicks {
            user: ticks,
            nice: 1,
            system: ticks / 2,
            idle: ticks * 3,
            iowait: 5,
            irq: 0,
            softirq: 2,
            steal: 0,
            guest: 7,
            guest_nice: 0,
        }),
        pressure: Some(Pressure {
            cpu_some_us: ticks * 1000,
            memory_some_us: 1_500_000,
            memory_full_us: 0,
            io_some_us: 250_000,
            io_full_us: 0,
        }),
        disks: Some(vec![DiskCounters {
            device: "259:0".into(),
            reads: ticks,
            read_sectors: ticks * 8,
            writes: 3,
            write_sectors: 16,
            io_ms: 1500,
        }]),
        nics: Some(vec![NicCounters {
            name: "eno1".into(),
            rx_bytes: ticks * 100,
            rx_packets: ticks,
            rx_errors: 0,
            rx_drops: 1,
            tx_bytes: 4096,
            tx_packets: 4,
            tx_errors: 0,
            tx_drops: 0,
        }]),
    }
}

fn admission() -> Admission {
    Admission {
        committed_mib: 4096,
        budget_mib: Some(12_288),
        running: 2,
        waiting: 1,
        committed_cpus: Some(6),
        cpu_budget: Some(8),
    }
}

fn row(hostname: &str, pools: &[&str], inventory: bool) -> NodeRow {
    NodeRow {
        hostname: hostname.into(),
        pools: pools.iter().map(|p| p.to_string()).collect(),
        inventory: inventory.then(|| Inventory {
            hardware: Hardware {
                cpus: 4,
                mem_total_mib: Some(16_384),
                ..Hardware::default()
            },
            nics: Some(vec![Nic {
                name: "eno1".into(),
                speed_mbps: Some(1000),
            }]),
            ..Inventory::default()
        }),
        ..NodeRow::default()
    }
}

fn work(lane: &str, pools: &[&str], request: bool) -> Work {
    Work {
        lane: lane.into(),
        scope: if pools.is_empty() {
            Scope::Any
        } else {
            Scope::Pools
        },
        pools: pools.iter().map(|p| p.to_string()).collect(),
        request,
    }
}

const GOLDEN: &str = r#"# HELP vk_hub_start_time_seconds When the hub started, in seconds since the epoch: its placement wait counters start then.
# TYPE vk_hub_start_time_seconds gauge
vk_hub_start_time_seconds 1700000000
# HELP vk_node_info Each enrolled node, by ID, with its hostname; always 1.
# TYPE vk_node_info gauge
vk_node_info{node="n1",hostname="web\"1\\x"} 1
vk_node_info{node="n2",hostname="idle"} 1
# HELP vk_node_pool Each pool of each enrolled node, an empty one for a node in none; always 1.
# TYPE vk_node_pool gauge
vk_node_pool{node="n1",pool="ci"} 1
vk_node_pool{node="n1",pool="gpu"} 1
vk_node_pool{node="n2",pool=""} 1
# HELP vk_node_up Whether the node is connected to the hub and heard from.
# TYPE vk_node_up gauge
vk_node_up{node="n1"} 1
vk_node_up{node="n2"} 0
# HELP vk_node_usage_reporting Whether the node's usage counters are current: its latest came with one of its last few heartbeats.
# TYPE vk_node_usage_reporting gauge
vk_node_usage_reporting{node="n1"} 1
vk_node_usage_reporting{node="n2"} 0
# HELP vk_node_eligible Whether the node can take placed jobs, as far as its own state goes.
# TYPE vk_node_eligible gauge
vk_node_eligible{node="n1"} 1
vk_node_eligible{node="n2"} 0
# HELP vk_node_cpus The node's CPUs.
# TYPE vk_node_cpus gauge
vk_node_cpus{node="n1"} 4
# HELP vk_node_memory_total_bytes The node's memory.
# TYPE vk_node_memory_total_bytes gauge
vk_node_memory_total_bytes{node="n1"} 17179869184
# HELP vk_node_cpu_seconds_total CPU time of all the node's CPUs since it booted, by mode. Guest time counts in user and nice.
# TYPE vk_node_cpu_seconds_total counter
vk_node_cpu_seconds_total{node="n1",mode="user"} 12.5
vk_node_cpu_seconds_total{node="n1",mode="nice"} 0.01
vk_node_cpu_seconds_total{node="n1",mode="system"} 6.25
vk_node_cpu_seconds_total{node="n1",mode="idle"} 37.5
vk_node_cpu_seconds_total{node="n1",mode="iowait"} 0.05
vk_node_cpu_seconds_total{node="n1",mode="irq"} 0
vk_node_cpu_seconds_total{node="n1",mode="softirq"} 0.02
vk_node_cpu_seconds_total{node="n1",mode="steal"} 0
# HELP vk_node_pressure_stall_seconds_total Time some or all non-idle tasks stalled on a resource since the node booted.
# TYPE vk_node_pressure_stall_seconds_total counter
vk_node_pressure_stall_seconds_total{node="n1",resource="cpu",level="some"} 1.25
vk_node_pressure_stall_seconds_total{node="n1",resource="memory",level="some"} 1.5
vk_node_pressure_stall_seconds_total{node="n1",resource="memory",level="full"} 0
vk_node_pressure_stall_seconds_total{node="n1",resource="io",level="some"} 0.25
vk_node_pressure_stall_seconds_total{node="n1",resource="io",level="full"} 0
# HELP vk_node_memory_available_bytes The node's memory available, as its kernel estimates it.
# TYPE vk_node_memory_available_bytes gauge
vk_node_memory_available_bytes{node="n1"} 8589934592
# HELP vk_node_admission_memory_committed_bytes Memory the node's admitted jobs hold.
# TYPE vk_node_admission_memory_committed_bytes gauge
vk_node_admission_memory_committed_bytes{node="n1"} 4294967296
# HELP vk_node_admission_memory_budget_bytes Memory the node admits jobs up to, where it has a budget.
# TYPE vk_node_admission_memory_budget_bytes gauge
vk_node_admission_memory_budget_bytes{node="n1"} 12884901888
# HELP vk_node_admission_vcpus_committed vCPUs the node's admitted jobs hold.
# TYPE vk_node_admission_vcpus_committed gauge
vk_node_admission_vcpus_committed{node="n1"} 6
# HELP vk_node_admission_vcpus_budget vCPUs the node admits jobs up to, where it has a budget.
# TYPE vk_node_admission_vcpus_budget gauge
vk_node_admission_vcpus_budget{node="n1"} 8
# HELP vk_node_jobs_running Jobs admitted on the node.
# TYPE vk_node_jobs_running gauge
vk_node_jobs_running{node="n1"} 2
# HELP vk_node_jobs_waiting Jobs waiting for admission on the node.
# TYPE vk_node_jobs_waiting gauge
vk_node_jobs_waiting{node="n1"} 1
# HELP vk_node_disk_read_bytes_total Bytes read from a device backing the node's storage since it booted.
# TYPE vk_node_disk_read_bytes_total counter
vk_node_disk_read_bytes_total{node="n1",device="259:0"} 5120000
# HELP vk_node_disk_written_bytes_total Bytes written to a device backing the node's storage since it booted.
# TYPE vk_node_disk_written_bytes_total counter
vk_node_disk_written_bytes_total{node="n1",device="259:0"} 8192
# HELP vk_node_disk_reads_completed_total Reads completed on a device backing the node's storage since it booted.
# TYPE vk_node_disk_reads_completed_total counter
vk_node_disk_reads_completed_total{node="n1",device="259:0"} 1250
# HELP vk_node_disk_writes_completed_total Writes completed on a device backing the node's storage since it booted.
# TYPE vk_node_disk_writes_completed_total counter
vk_node_disk_writes_completed_total{node="n1",device="259:0"} 3
# HELP vk_node_disk_io_time_seconds_total Time a device backing the node's storage had I/O in flight since the node booted.
# TYPE vk_node_disk_io_time_seconds_total counter
vk_node_disk_io_time_seconds_total{node="n1",device="259:0"} 1.5
# HELP vk_node_network_speed_bytes_per_second A physical NIC's link speed.
# TYPE vk_node_network_speed_bytes_per_second gauge
vk_node_network_speed_bytes_per_second{node="n1",interface="eno1"} 125000000
# HELP vk_node_network_receive_bytes_total Bytes a physical NIC of the node received since it booted.
# TYPE vk_node_network_receive_bytes_total counter
vk_node_network_receive_bytes_total{node="n1",interface="eno1"} 125000
# HELP vk_node_network_transmit_bytes_total Bytes a physical NIC of the node sent since it booted.
# TYPE vk_node_network_transmit_bytes_total counter
vk_node_network_transmit_bytes_total{node="n1",interface="eno1"} 4096
# HELP vk_node_network_receive_packets_total Packets a physical NIC of the node received since it booted.
# TYPE vk_node_network_receive_packets_total counter
vk_node_network_receive_packets_total{node="n1",interface="eno1"} 1250
# HELP vk_node_network_transmit_packets_total Packets a physical NIC of the node sent since it booted.
# TYPE vk_node_network_transmit_packets_total counter
vk_node_network_transmit_packets_total{node="n1",interface="eno1"} 4
# HELP vk_node_network_receive_drops_total Packets a physical NIC of the node dropped receiving since it booted.
# TYPE vk_node_network_receive_drops_total counter
vk_node_network_receive_drops_total{node="n1",interface="eno1"} 1
# HELP vk_node_network_transmit_drops_total Packets a physical NIC of the node dropped sending since it booted.
# TYPE vk_node_network_transmit_drops_total counter
vk_node_network_transmit_drops_total{node="n1",interface="eno1"} 0
# HELP vk_node_network_receive_errors_total Receive errors of a physical NIC of the node since it booted.
# TYPE vk_node_network_receive_errors_total counter
vk_node_network_receive_errors_total{node="n1",interface="eno1"} 0
# HELP vk_node_network_transmit_errors_total Transmit errors of a physical NIC of the node since it booted.
# TYPE vk_node_network_transmit_errors_total counter
vk_node_network_transmit_errors_total{node="n1",interface="eno1"} 0
"#;

#[test]
fn nodes_render_as_the_text_format_wants() {
    let n1 = row("web\"1\\x\n", &["ci", "gpu"], true);
    let n2 = row("idle", &[], false);
    let current = Current {
        counters: Some(usage(1250)),
        mem_available_mib: Some(8192),
        admission: Some(admission()),
    };
    let nodes = [
        Node {
            id: "n1",
            row: &n1,
            up: true,
            eligible: true,
            current: Some(&current),
        },
        Node {
            id: "n2",
            row: &n2,
            up: false,
            eligible: false,
            current: None,
        },
    ];
    let text = render(1_700_000_000, &nodes, &[], None);
    assert_eq!(text, GOLDEN, "{text}");
    parse(&text);
}

fn storage<'a>(
    heartbeat: &'a vk_hub_proto::registry::Heartbeat,
    count: &'a crate::store::StoreCount,
    usage: &'a vk_hub_proto::registry::Usage,
    gc: &'a vk_hub_proto::registry::GcRun,
) -> Storage<'a> {
    Storage {
        heartbeat: Some(heartbeat),
        size_bytes: Some(1000),
        count: Some(count),
        usage: Some(usage),
        last_gc: Some(gc),
    }
}

fn registry_reports() -> (
    vk_hub_proto::registry::Heartbeat,
    vk_hub_proto::registry::Usage,
    vk_hub_proto::registry::GcRun,
) {
    use vk_hub_proto::registry as reg;
    (
        reg::Heartbeat {
            connections: 3,
            max_connections: 10,
            uploads: 1,
            locks: 2,
            store_free_bytes: 400,
            ..reg::Heartbeat::default()
        },
        reg::Usage {
            at: 1,
            blobs: 5,
            stored_bytes: 300,
            referenced_bytes: 200,
            tags: 6,
            manifests: 7,
            flat: vec![reg::FlatUsage {
                prefix: "sccache".into(),
                objects: 4,
                bytes: 50,
                cap: 100,
                ..reg::FlatUsage::default()
            }],
            flat_unreadable: Some(false),
            ..reg::Usage::default()
        },
        reg::GcRun {
            at: 1_700_000_000,
            bytes_freed: 90,
            ..reg::GcRun::default()
        },
    )
}

/// Registry host metrics use `vk_host_*` with component and ID labels. `vk_node_*` is node-only.
#[test]
fn a_registry_s_host_renders_as_a_node_s_counters() {
    let (heartbeat, reported, gc) = registry_reports();
    let count = crate::store::StoreCount::of(&reported, 0);
    // A count that could not read a flat store has no flat total.
    let partial = vk_hub_proto::registry::Usage {
        flat_unreadable: Some(true),
        ..reported.clone()
    };
    let partial_count = crate::store::StoreCount::of(&partial, 0);
    let host = vk_hub_proto::Host {
        cpus: 4,
        mem_total_mib: Some(1024),
        nics: Some(vec![vk_hub_proto::Nic {
            name: "eno1".into(),
            speed_mbps: Some(1000),
        }]),
    };
    let current = Current {
        counters: Some(usage(1250)),
        mem_available_mib: Some(512),
        admission: None,
    };
    let hosts = [
        Host {
            component: "registry",
            id: "r1",
            hostname: "store-1",
            up: true,
            host: Some(&host),
            current: Some(&current),
            storage: Some(storage(&heartbeat, &count, &reported, &gc)),
            relay: None,
        },
        Host {
            component: "registry",
            id: "r3",
            hostname: "store-3",
            up: true,
            host: None,
            current: None,
            storage: Some(storage(&heartbeat, &partial_count, &partial, &gc)),
            relay: None,
        },
        Host {
            component: "registry",
            id: "r2",
            hostname: "store-2",
            up: false,
            host: None,
            current: None,
            storage: Some(Storage {
                heartbeat: None,
                size_bytes: Some(0),
                count: None,
                usage: None,
                last_gc: None,
            }),
            relay: None,
        },
    ];
    let text = render(0, &[], &hosts, None);
    let r1 = r#"component="registry",id="r1""#;
    for want in [
        format!(r#"vk_host_info{{{r1},hostname="store-1"}} 1"#),
        r#"vk_host_info{component="registry",id="r2",hostname="store-2"} 1"#.to_string(),
        format!("vk_host_up{{{r1}}} 1"),
        r#"vk_host_up{component="registry",id="r2"} 0"#.to_string(),
        format!("vk_host_usage_reporting{{{r1}}} 1"),
        r#"vk_host_usage_reporting{component="registry",id="r2"} 0"#.to_string(),
        format!("vk_host_cpus{{{r1}}} 4"),
        format!("vk_host_memory_total_bytes{{{r1}}} 1073741824"),
        format!("vk_host_memory_available_bytes{{{r1}}} 536870912"),
        format!(r#"vk_host_cpu_seconds_total{{{r1},mode="user"}} "#),
        format!(r#"vk_host_pressure_stall_seconds_total{{{r1},resource="io",level="full"}} "#),
        format!(r#"vk_host_disk_written_bytes_total{{{r1},device="259:0"}} "#),
        format!(r#"vk_host_disk_io_time_seconds_total{{{r1},device="259:0"}} 1.5"#),
        format!(r#"vk_host_network_receive_bytes_total{{{r1},interface="eno1"}} 125000"#),
        format!(r#"vk_host_network_speed_bytes_per_second{{{r1},interface="eno1"}} 125000000"#),
        r#"vk_registry_store_size_bytes{id="r1"} 1000"#.to_string(),
        r#"vk_registry_store_free_bytes{id="r1"} 400"#.to_string(),
        r#"vk_registry_connections{id="r1"} 3"#.to_string(),
        r#"vk_registry_connections_limit{id="r1"} 10"#.to_string(),
        r#"vk_registry_uploads{id="r1"} 1"#.to_string(),
        r#"vk_registry_locks{id="r1"} 2"#.to_string(),
        r#"vk_registry_blobs{id="r1"} 5"#.to_string(),
        r#"vk_registry_blob_stored_bytes{id="r1"} 300"#.to_string(),
        r#"vk_registry_blob_referenced_bytes{id="r1"} 200"#.to_string(),
        r#"vk_registry_tags{id="r1"} 6"#.to_string(),
        r#"vk_registry_manifests{id="r1"} 7"#.to_string(),
        r#"vk_registry_flat_bytes{id="r1",prefix="sccache"} 50"#.to_string(),
        r#"vk_registry_flat_objects{id="r1",prefix="sccache"} 4"#.to_string(),
        r#"vk_registry_flat_cap_bytes{id="r1",prefix="sccache"} 100"#.to_string(),
        r#"vk_registry_flat_total_bytes{id="r1"} 50"#.to_string(),
        r#"vk_registry_flat_total_objects{id="r1"} 4"#.to_string(),
        r#"vk_registry_flat_bytes{id="r3",prefix="sccache"} 50"#.to_string(),
        r#"vk_registry_last_gc_timestamp_seconds{id="r1"} 1700000000"#.to_string(),
        r#"vk_registry_last_gc_freed_bytes{id="r1"} 90"#.to_string(),
        r#"vk_registry_last_gc_failed{id="r1"} 0"#.to_string(),
    ] {
        assert!(text.contains(&want), "{want}: {text}");
    }
    assert!(!text.contains("vk_node_"), "{text}");
    assert!(!text.contains(r#"id="r2",mode"#), "{text}");
    // Unknown size and missing reports produce no vk_registry_* series.
    assert!(
        !text.contains(r#"vk_registry_store_size_bytes{id="r2"}"#),
        "{text}"
    );
    assert_eq!(text.matches(r#"{id="r2""#).count(), 0, "{text}");
    assert!(
        !text.contains(r#"vk_registry_flat_total_bytes{id="r3"}"#),
        "{text}"
    );
    parse(&text);
}

#[test]
fn label_values_and_help_are_escaped() {
    let mut out = String::new();
    escape(&mut out, "a\\b\"c\nd", true);
    assert_eq!(out, r#"a\\b\"c\nd"#);
    let mut out = String::new();
    escape(&mut out, "a\\b\"c\nd", false);
    assert_eq!(out, r#"a\\b"c\nd"#);
    // A node naming itself so still yields one well-formed line.
    let n = row("a\"b\\c\u{202e}", &["p\"q"], false);
    let nodes = [Node {
        id: "n",
        row: &n,
        up: true,
        eligible: true,
        current: None,
    }];
    let text = render(0, &nodes, &[], None);
    assert!(
        text.contains(r#"vk_node_info{node="n",hostname="a\"b\\c"} 1"#),
        "{text}"
    );
    assert!(
        text.contains(r#"vk_node_pool{node="n",pool="p\"q"} 1"#),
        "{text}"
    );
    parse(&text);
}

/// The value of every series of `text`, by name and labels.
fn values(text: &str) -> BTreeMap<(String, String), f64> {
    parse(text)
        .into_iter()
        .map(|(name, labels, v)| ((name, labels), v))
        .collect()
}

/// Every counter, and every histogram's series, in `after` is no less than in `before`.
fn grew(before: &str, after: &str) {
    let before = values(before);
    let after = values(after);
    let monotonic = |name: &str| {
        FAMILIES
            .iter()
            .any(|f| f.kind != GAUGE && name.starts_with(f.name))
    };
    let mut counted = 0;
    for ((name, labels), v) in &before {
        if !monotonic(name) {
            continue;
        }
        let now = after[&(name.clone(), labels.clone())];
        assert!(now >= *v, "{name}{{{labels}}} went from {v} to {now}");
        counted += 1;
    }
    assert!(counted > 0);
}

#[test]
fn counters_only_grow_from_heartbeat_to_heartbeat() {
    let usages = Usages::default();
    let n = row("n", &["ci"], true);
    let every = Duration::from_secs(10);
    let start = Instant::now();
    let mut texts = Vec::new();
    for i in 0..4u64 {
        let at = start + every * i as u32;
        let gauges = Gauges {
            mem_available_mib: Some(8192 - i),
            admission: Some(admission()),
        };
        usages.record(
            &Source::node("n"),
            usage(1000 + 1000 * i),
            gauges,
            at,
            every,
        );
        let current = usages.current(at, every * 3);
        let nodes = [Node {
            id: "n",
            row: &n,
            up: true,
            eligible: true,
            current: current.get(&Source::node("n")),
        }];
        texts.push(render(0, &nodes, &[], None));
    }
    for pair in texts.windows(2) {
        grew(&pair[0], &pair[1]);
    }
    assert!(texts[3].contains(r#"vk_node_cpu_seconds_total{node="n",mode="user"} 40"#));
    // A heartbeat that arrives early is not taken: its counters are not shown either.
    let at = start + every * 3 + Duration::from_secs(1);
    let early = Usage {
        boottime_ms: usage(4000).boottime_ms + 1000,
        ..usage(9000)
    };
    usages.record(&Source::node("n"), early, Gauges::default(), at, every);
    let current = usages.current(at, every * 3);
    assert_eq!(current[&Source::node("n")].counters, Some(usage(4000)));
    // iowait may go back on a boot: it stays at its highest until another boot.
    let iowait = |boot: &str, ticks: u64, iowait: u64| {
        let mut u = usage(ticks);
        u.boot_id = boot.into();
        u.cpu.as_mut().unwrap().iowait = iowait;
        u
    };
    let shown = |at: Instant| {
        let current = usages.current(at, every * 3);
        current[&Source::node("n")]
            .counters
            .as_ref()
            .unwrap()
            .cpu
            .as_ref()
            .unwrap()
            .iowait
    };
    for (i, (boot, iowait_now, shown_now)) in [
        ("boot", 4, 5),
        ("boot", 9, 9),
        ("boot", 7, 9),
        ("again", 1, 1),
    ]
    .into_iter()
    .enumerate()
    {
        let at = start + every * (4 + i as u32);
        let ticks = 5000 + 1000 * i as u64;
        usages.record(
            &Source::node("n"),
            iowait(boot, ticks, iowait_now),
            Gauges::default(),
            at,
            every,
        );
        assert_eq!(shown(at), shown_now, "{boot} {iowait_now}");
    }
    // A node unheard from for three heartbeats shows none.
    let late = start + every * 7 + every * 3 + Duration::from_secs(1);
    assert!(usages.current(late, every * 3).is_empty());
    // Back on the same boot after an hour's silence, once its last hour is gone: iowait still
    // carries on from its highest.
    let back = late + Duration::from_secs(7200);
    usages.record(
        &Source::node("other"),
        usage(1),
        Gauges::default(),
        back,
        every,
    );
    usages.record(
        &Source::node("n"),
        iowait("again", 99_000, 0),
        Gauges::default(),
        back,
        every,
    );
    assert_eq!(shown(back), 1);
    usages.forget(&Source::node("n"));
    usages.record(
        &Source::node("n"),
        iowait("again", 99_100, 0),
        Gauges::default(),
        back,
        every,
    );
    assert_eq!(shown(back), 0);
}

#[test]
fn names_alike_once_made_safe_make_no_series() {
    let mut n = row("n", &[], true);
    let inventory = n.inventory.as_mut().unwrap();
    inventory.nics = Some(vec![
        Nic {
            name: "eth0".into(),
            speed_mbps: Some(1000),
        },
        Nic {
            name: "eth\u{7}0".into(),
            speed_mbps: Some(10),
        },
        Nic {
            name: "eno2".into(),
            speed_mbps: Some(100),
        },
    ]);
    let mut counters = usage(100);
    let nics = counters.nics.as_mut().unwrap();
    nics.push(NicCounters {
        name: "eno1\u{200b}".into(),
        ..NicCounters::default()
    });
    let current = Current {
        counters: Some(counters),
        ..Current::default()
    };
    let nodes = [Node {
        id: "n",
        row: &n,
        up: true,
        eligible: true,
        current: Some(&current),
    }];
    let text = render(0, &nodes, &[], None);
    let lines = parse(&text);
    let mut seen = std::collections::HashSet::new();
    for (name, labels, _) in &lines {
        assert!(seen.insert((name, labels)), "{name}{{{labels}}} twice");
    }
    assert!(!text.contains("eth0") && !text.contains("eno1"), "{text}");
    assert!(
        text.contains(
            r#"vk_node_network_speed_bytes_per_second{node="n",interface="eno2"} 12500000"#
        )
    );
}

#[test]
fn wait_histograms_are_cumulative_and_waits_only_grow() {
    let mut totals = Totals::default();
    let job = work("runner/gl/42", &["ci"], false);
    let request = work("default", &[], true);
    let mut texts = Vec::new();
    for (ms, placed) in [
        (5_000, true),
        (45_000, true),
        (8_000_000, false),
        (300_000, true),
    ] {
        totals.ended(&job, ms, placed);
        totals.kind(&request).0.ms[Reason::Limit as usize] += ms;
        texts.push(render(0, &[], &[], Some(&totals)));
    }
    for pair in texts.windows(2) {
        grew(&pair[0], &pair[1]);
    }
    let text = texts.last().unwrap();
    let lines = parse(text);
    let mut buckets: HashMap<String, Vec<(f64, f64)>> = HashMap::new();
    let mut counts: HashMap<String, f64> = HashMap::new();
    for (name, labels, v) in &lines {
        match name.as_str() {
            "vk_placement_wait_duration_seconds_bucket" => {
                let (series, le) = labels.rsplit_once(",le=").unwrap();
                let le = le.trim_matches('"');
                let le = if le == "+Inf" {
                    f64::INFINITY
                } else {
                    le.parse().unwrap()
                };
                buckets
                    .entry(series.to_string())
                    .or_default()
                    .push((le, *v));
            }
            "vk_placement_wait_duration_seconds_count" => {
                counts.insert(labels.clone(), *v);
            }
            _ => {}
        }
    }
    // Both lanes' queued jobs and requests.
    assert_eq!(buckets.len(), 4);
    for (series, b) in &buckets {
        assert_eq!(b.len(), WAITED.len() + 1);
        assert!(
            b.windows(2).all(|w| w[0].0 < w[1].0 && w[0].1 <= w[1].1),
            "{b:?}"
        );
        assert_eq!(b.last().unwrap(), &(f64::INFINITY, counts[series]));
    }
    let job_labels = r#"lane="runner/gl/42",scope="pools",pools="ci",work="job""#;
    let bucket = |le: &str| {
        lines
            .iter()
            .find(|(n, l, _)| {
                n == "vk_placement_wait_duration_seconds_bucket"
                    && *l == format!("{job_labels},le=\"{le}\"")
            })
            .unwrap()
            .2
    };
    assert_eq!(
        [
            bucket("10"),
            bucket("60"),
            bucket("300"),
            bucket("7200"),
            bucket("+Inf")
        ],
        [1.0, 2.0, 3.0, 3.0, 4.0]
    );
    for (suffix, value) in [("_sum", "8350"), ("_count", "4")] {
        let line = format!("vk_placement_wait_duration_seconds{suffix}{{{job_labels}}} {value}\n");
        assert!(text.contains(&line), "{line} in {text}");
    }
    for (outcome, n) in [("placed", 3), ("timed_out", 1)] {
        let line =
            format!("vk_placement_waits_ended_total{{{job_labels},outcome=\"{outcome}\"}} {n}\n");
        assert!(text.contains(&line), "{line} in {text}");
    }
    let limit = r#"vk_placement_wait_seconds_total{lane="default",scope="any",pools="",work="request",reason="limit"} 8350"#;
    assert!(text.contains(limit), "{text}");
}

/// Every label name the samples of each name carry, as [`render`] writes them.
fn labels_of(text: &str) -> HashMap<String, Vec<String>> {
    let mut out: HashMap<String, Vec<String>> = HashMap::new();
    for (name, labels, _) in parse(text) {
        let names = out.entry(name).or_default();
        for label in labels
            .split(',')
            .filter_map(|l| l.split_once('='))
            .map(|(n, _)| n)
        {
            if !names.iter().any(|n| n == label) {
                names.push(label.to_string());
            }
        }
    }
    out
}

/// Words PromQL gives meaning to, which name no metric.
const KEYWORDS: [&str; 10] = [
    "by",
    "without",
    "on",
    "ignoring",
    "group_left",
    "group_right",
    "and",
    "or",
    "unless",
    "bool",
];

/// PromQL's aggregations, which may take `by (…)` before their parentheses.
const AGGREGATIONS: [&str; 12] = [
    "sum",
    "min",
    "max",
    "avg",
    "count",
    "stddev",
    "stdvar",
    "topk",
    "bottomk",
    "quantile",
    "count_values",
    "group",
];

/// Every vector selector of `expr`: each metric name, with the label names of its matchers.
/// Label names in `by (…)`, `on (…)` and the like, a function's name, a quoted string, a
/// `$variable` and a `[range]` are none.
fn selectors(expr: &str) -> Vec<(String, Vec<String>)> {
    let chars: Vec<char> = expr.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    // Whether the parentheses about to open list labels.
    let mut labels_next = false;
    let mut in_labels = false;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '"' => {
                i += 1;
                while chars[i] != '"' {
                    i += if chars[i] == '\\' { 2 } else { 1 };
                }
                i += 1;
            }
            '[' => i = i + chars[i..].iter().position(|&c| c == ']').unwrap() + 1,
            '$' => {
                i += 1;
                while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
            }
            '(' => {
                in_labels = labels_next;
                labels_next = false;
                i += 1;
            }
            ')' => {
                in_labels = false;
                i += 1;
            }
            c if c.is_ascii_alphabetic() || c == '_' || c == ':' => {
                let start = i;
                while i < chars.len()
                    && (chars[i].is_ascii_alphanumeric() || chars[i] == '_' || chars[i] == ':')
                {
                    i += 1;
                }
                let word: String = chars[start..i].iter().collect();
                let rest = chars[i..].iter().find(|c| !c.is_whitespace());
                if in_labels {
                    continue;
                }
                if AGGREGATIONS.contains(&word.as_str()) {
                    continue;
                }
                if KEYWORDS.contains(&word.as_str()) {
                    labels_next = rest == Some(&'(');
                    continue;
                }
                if rest == Some(&'(') {
                    continue; // A function or an aggregation.
                }
                let mut labels = Vec::new();
                if chars.get(i) == Some(&'{') {
                    // `name op "value"`, comma-separated, a value's quote escaped.
                    i += 1;
                    loop {
                        while chars[i] == ',' || chars[i].is_whitespace() {
                            i += 1;
                        }
                        if chars[i] == '}' {
                            i += 1;
                            break;
                        }
                        let start = i;
                        while chars[i].is_ascii_alphanumeric() || chars[i] == '_' {
                            i += 1;
                        }
                        labels.push(chars[start..i].iter().collect());
                        i += chars[i..].iter().position(|&c| c == '"').unwrap() + 1;
                        while chars[i] != '"' {
                            i += if chars[i] == '\\' { 2 } else { 1 };
                        }
                        i += 1;
                    }
                }
                out.push((word, labels));
            }
            _ => i += 1,
        }
    }
    out
}

#[test]
fn selectors_are_found_whatever_surrounds_them() {
    let found = selectors(
        r#"sum by (node, le) (rate(x_total{a=~"(.*,)?($pool)(,.*)?",b!="q\"}"}[$__rate_interval])) * on(node) group_left(hostname) (y and on(node) node_up) > bool 0"#,
    );
    let want = [
        ("x_total", vec!["a", "b"]),
        ("y", vec![]),
        ("node_up", vec![]),
    ];
    let want: Vec<(String, Vec<String>)> = (want.into_iter())
        .map(|(n, l)| (n.to_string(), l.into_iter().map(String::from).collect()))
        .collect();
    assert_eq!(found, want);
}

/// Every string at `key` anywhere in `v`.
fn strings_at<'a>(v: &'a serde_json::Value, key: &str, out: &mut Vec<&'a str>) {
    match v {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                match v {
                    serde_json::Value::String(s) if k == key => out.push(s),
                    v => strings_at(v, key, out),
                }
            }
        }
        serde_json::Value::Array(items) => items.iter().for_each(|v| strings_at(v, key, out)),
        _ => {}
    }
}

/// Label matchers for the selected scrape target.
const SCRAPE_TARGET: &str = r#"job="$job",instance="$instance""#;

/// The queries of `dashboard`: its panels' and its variables'.
fn queries(dashboard: &serde_json::Value) -> Vec<String> {
    let mut panels = Vec::new();
    strings_at(&dashboard["panels"], "expr", &mut panels);
    let mut exprs: Vec<String> = panels.into_iter().map(String::from).collect();
    for v in dashboard["templating"]["list"].as_array().unwrap() {
        if v["type"] == "query" {
            let query = v["query"]["query"].as_str().unwrap();
            assert_eq!(v["definition"], query);
            let query = (query.strip_prefix("query_result("))
                .and_then(|q| q.strip_suffix(')'))
                .unwrap_or(query);
            match (query.strip_prefix("label_values(")).and_then(|q| q.strip_suffix(')')) {
                // Values of a label of a metric: that label of it, matched.
                Some(args) => {
                    let (metric, label) = args.rsplit_once(',').unwrap();
                    let matcher = format!("{}=~\".*\"", label.trim());
                    exprs.push(match metric.strip_suffix('}') {
                        Some(metric) => format!("{metric},{matcher}}}"),
                        None => format!("{metric}{{{matcher}}}"),
                    });
                }
                None => exprs.push(query.to_string()),
            }
        }
    }
    exprs
}

#[test]
fn the_grafana_dashboard_charts_only_what_the_endpoint_gives() {
    let dashboard: serde_json::Value =
        serde_json::from_str(include_str!("../../grafana/fleet-dashboard.json")).unwrap();
    // Every sample the endpoint writes, with every label it may carry.
    let n = row("n", &["ci"], true);
    let current = Current {
        counters: Some(usage(100)),
        mem_available_mib: Some(1),
        admission: Some(admission()),
    };
    let nodes = [Node {
        id: "n",
        row: &n,
        up: true,
        eligible: true,
        current: Some(&current),
    }];
    let mut totals = Totals::default();
    totals.ended(&work("default", &["ci"], false), 1, true);
    let host = vk_hub_proto::Host {
        cpus: 2,
        mem_total_mib: Some(1),
        nics: Some(vec![vk_hub_proto::Nic {
            name: "eno1".into(),
            speed_mbps: Some(1000),
        }]),
    };
    let (heartbeat, usage, gc) = registry_reports();
    let count = crate::store::StoreCount::of(&usage, 0);
    let (inventory, relay_heartbeat, report) = relay_reports();
    let hosts = [
        Host {
            component: "registry",
            id: "r",
            hostname: "store",
            up: true,
            host: Some(&host),
            current: Some(&current),
            storage: Some(storage(&heartbeat, &count, &usage, &gc)),
            relay: None,
        },
        Host {
            component: "relay",
            id: "g",
            hostname: "relay",
            up: true,
            host: Some(&host),
            current: Some(&current),
            storage: None,
            relay: Some(RelayLoad {
                inventory: Some(&inventory),
                heartbeat: Some(&relay_heartbeat),
                report: Some(&report),
                waits: crate::jobs::RelayWaits::default(),
            }),
        },
    ];
    let known = labels_of(&render_all(
        0,
        Some(&health()),
        &nodes,
        &hosts,
        Some(&totals),
    ));

    let exprs = queries(&dashboard);
    assert!(exprs.len() > 20, "{exprs:?}");
    let mut charted = std::collections::HashSet::new();
    for expr in &exprs {
        let found = selectors(expr);
        // Only the job and instance variables can list series across scrape targets.
        let lists_targets = [r#"job=~".*""#, r#"instance=~".*""#].map(|m| expr.contains(m));
        if lists_targets == [false, false] {
            assert_eq!(expr.matches(SCRAPE_TARGET).count(), found.len(), "{expr}");
        }
        for (name, labels) in found {
            let Some(carried) = known.get(&name) else {
                panic!("{name} in {expr}: not a series the hub gives");
            };
            // Prometheus adds the job and instance labels at scrape time.
            let hub_given = |l: &&String| !["job", "instance"].contains(&l.as_str());
            for label in labels.iter().filter(hub_given) {
                assert!(
                    carried.contains(label),
                    "{name}{{{label}}} in {expr}: no such label"
                );
            }
            charted.insert(name);
        }
    }
    // The views the Dashboard page has.
    for name in [
        "vk_node_info",
        "vk_node_up",
        "vk_node_cpu_seconds_total",
        "vk_node_memory_available_bytes",
        "vk_node_admission_memory_committed_bytes",
        "vk_node_admission_vcpus_budget",
        "vk_node_usage_reporting",
        "vk_placement_wait_seconds_total",
        "vk_placement_wait_duration_seconds_bucket",
        "vk_node_disk_read_bytes_total",
        "vk_node_network_transmit_bytes_total",
        "vk_host_info",
        "vk_host_cpu_seconds_total",
        "vk_host_memory_available_bytes",
        "vk_host_disk_written_bytes_total",
        "vk_host_network_receive_bytes_total",
        "vk_registry_store_free_bytes",
        "vk_registry_store_size_bytes",
        "vk_registry_blob_stored_bytes",
        "vk_registry_blob_referenced_bytes",
        "vk_registry_flat_total_bytes",
        "vk_registry_connections",
        "vk_registry_connections_limit",
        "vk_registry_uploads",
        "vk_registry_locks",
        "vk_registry_last_gc_timestamp_seconds",
        "vk_registry_last_gc_freed_bytes",
        "vk_registry_last_gc_failed",
        "vk_hub_process_cpu_seconds_total",
        "vk_hub_process_resident_memory_bytes",
        "vk_hub_process_memory_limit_bytes",
        "vk_hub_database_size_bytes",
        "vk_hub_state_filesystem_free_bytes",
        "vk_hub_sessions",
        "vk_hub_permits_in_use",
        "vk_hub_permits_limit",
        "vk_hub_permits_refused_total",
        "vk_hub_api_request_duration_seconds_count",
        "vk_hub_api_request_duration_seconds_bucket",
        "vk_hub_api_server_errors_total",
        "vk_hub_scheduler_pass_duration_seconds_bucket",
        "vk_hub_history_write_lag_seconds",
        "vk_hub_history_queued_minutes",
        "vk_hub_history_dropped_minutes_total",
        "vk_host_cpus",
        "vk_relay_jobs_unsettled",
        "vk_relay_jobs_limit",
        "vk_relay_job_requests_open",
        "vk_relay_job_requests_limit",
        "vk_relay_hub_waiting",
        "vk_relay_hub_oldest_wait_seconds",
        "vk_relay_runners",
    ] {
        assert!(charted.contains(name), "{name} is not charted");
    }

    // Data source references and variable names.
    let mut sources = Vec::new();
    strings_at(&dashboard, "uid", &mut sources);
    assert!(
        (sources.iter())
            .filter(|s| **s != "vk-hub-fleet")
            .all(|s| *s == "${DS_PROMETHEUS}")
    );
    let mut names = Vec::new();
    strings_at(&dashboard["templating"], "name", &mut names);
    assert_eq!(
        names,
        [
            "DS_PROMETHEUS",
            "job",
            "instance",
            "pool",
            "node",
            "registry",
            "relay"
        ]
    );
    let relays = (exprs.iter()).filter(|e| e.contains("$relay")).count();
    assert!(relays >= 8, "{exprs:?}");
}

/// A scrape takes the latest count as ranked at read time, just like the dashboard.
#[tokio::test]
async fn a_registry_s_count_is_the_latest_when_scraped() {
    use http_body_util::BodyExt;
    use vk_hub_proto::registry as reg;
    let db = std::sync::Arc::new(crate::store::Db::open_memory().unwrap());
    let hub = std::sync::Arc::new(crate::server::Hub::new(db, None));
    let id = crate::tests::tokens::url_registry(&hub, "https://reg.example.com", "k1");
    let now = crate::now_secs();
    // The first count is ahead of the hub clock on receipt. The second wins when it arrives,
    // but the first has the later timestamp once the clock catches up.
    // Each lists a flat store of its own.
    for (at, received, stored_bytes, prefix) in [
        (now - 30, now - 7200, 2, "first"),
        (now - 4000, now - 3600, 1, "second"),
    ] {
        let usage = reg::Usage {
            at,
            stored_bytes,
            flat: vec![reg::FlatUsage {
                prefix: prefix.into(),
                bytes: stored_bytes,
                ..reg::FlatUsage::default()
            }],
            flat_unreadable: Some(false),
            ..reg::Usage::default()
        };
        let write = crate::store::RegistryWrite::Usage(usage);
        hub.db.record_registry(&id, write, received).unwrap();
    }
    let row = hub.db.registry(&id).unwrap().unwrap();
    assert_eq!(row.usage.map(|u| u.stored_bytes), Some(1));
    let reply = response(&hub).await.unwrap();
    let body = reply.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8(body.to_vec()).unwrap();
    // The first count supplies the totals. The second count's prefix must be absent.
    for want in [
        format!(r#"vk_registry_blob_stored_bytes{{id="{id}"}} 2"#),
        format!(r#"vk_registry_flat_total_bytes{{id="{id}"}} 2"#),
    ] {
        assert!(text.contains(&want), "{want}: {text}");
    }
    assert!(!text.contains(r#"prefix="second""#), "{text}");
}

/// The hub's own host is a host of component `hub` once its sampler has read it, its counters
/// current from its latest sample; a hub that samples nothing gives none.
#[tokio::test]
async fn the_hub_s_own_host_is_a_host_of_its_own_component() {
    use http_body_util::BodyExt;
    let db = std::sync::Arc::new(crate::store::Db::open_memory().unwrap());
    let hub = std::sync::Arc::new(crate::server::Hub::new(db, None));
    let scrape = || async {
        let reply = response(&hub).await.unwrap();
        let body = reply.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(body.to_vec()).unwrap()
    };
    assert!(!scrape().await.contains("vk_host_"));
    hub.own.set_host(crate::health::OwnHost {
        hostname: "hub-1".into(),
        host: vk_hub_proto::Host {
            cpus: 2,
            mem_total_mib: Some(1024),
            nics: None,
        },
        device: Some("259:0".into()),
    });
    crate::health::record(&hub, usage(100), Some(512));
    let text = scrape().await;
    let base = r#"component="hub",id="hub""#;
    for want in [
        format!(r#"vk_host_info{{{base},hostname="hub-1"}} 1"#),
        format!("vk_host_up{{{base}}} 1"),
        format!("vk_host_usage_reporting{{{base}}} 1"),
        format!("vk_host_cpus{{{base}}} 2"),
        format!("vk_host_memory_available_bytes{{{base}}} 536870912"),
        format!(r#"vk_host_cpu_seconds_total{{{base},mode="user"}} "#),
        format!(r#"vk_host_disk_written_bytes_total{{{base},device="259:0"}} "#),
    ] {
        assert!(text.contains(&want), "{want}: {text}");
    }
    assert!(!text.contains("vk_node_"), "{text}");
    parse(&text);
}

/// The `relay` series use inventory and the latest usage. Older relays still expose info and up.
#[tokio::test]
async fn a_relay_s_host_is_a_host_of_its_own_component() {
    use http_body_util::BodyExt;
    let db = std::sync::Arc::new(crate::store::Db::open_memory().unwrap());
    let row = |hostname: &str, host: Option<vk_hub_proto::Host>| crate::store::RelayRow {
        hostname: hostname.into(),
        inventory: Some(vk_hub_proto::gitlab::Inventory {
            host,
            state_device: Some("259:0".into()),
            ..vk_hub_proto::gitlab::Inventory::default()
        }),
        ..crate::store::RelayRow::default()
    };
    let host = vk_hub_proto::Host {
        cpus: 4,
        mem_total_mib: Some(2048),
        nics: None,
    };
    let (new, old) = ("a".repeat(32), "b".repeat(32));
    db.set_raw_relay(
        &new,
        &serde_json::to_vec(&row("relay-1", Some(host))).unwrap(),
    );
    db.set_raw_relay(&old, &serde_json::to_vec(&row("relay-0", None)).unwrap());
    let hub = std::sync::Arc::new(crate::server::Hub::new(db, None));
    let source = crate::usage::Source::relay(&new);
    let gauges = || crate::usage::Gauges {
        mem_available_mib: Some(1024),
        admission: None,
    };
    (hub.usage).record(&source, usage(100), gauges(), Instant::now(), hub.heartbeat);
    let reply = response(&hub).await.unwrap();
    let body = reply.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8(body.to_vec()).unwrap();
    let base = format!(r#"component="relay",id="{new}""#);
    for want in [
        format!(r#"vk_host_info{{{base},hostname="relay-1"}} 1"#),
        format!("vk_host_up{{{base}}} 0"),
        format!("vk_host_usage_reporting{{{base}}} 1"),
        format!("vk_host_cpus{{{base}}} 4"),
        format!("vk_host_memory_total_bytes{{{base}}} 2147483648"),
        format!("vk_host_memory_available_bytes{{{base}}} 1073741824"),
        format!(r#"vk_host_cpu_seconds_total{{{base},mode="user"}} 1"#),
        format!(r#"vk_host_disk_written_bytes_total{{{base},device="259:0"}} "#),
        format!(r#"vk_host_info{{component="relay",id="{old}",hostname="relay-0"}} 1"#),
        format!(r#"vk_host_usage_reporting{{component="relay",id="{old}"}} 0"#),
        // The newer relay has host usage but no heartbeat or waiting work.
        format!(r#"vk_relay_hub_waiting{{id="{new}",work="request"}} 0"#),
    ] {
        assert!(text.contains(&want), "{want}: {text}");
    }
    assert!(!text.contains(&format!(r#"vk_host_cpus{{component="relay",id="{old}"}}"#)));
    assert!(!text.contains(&format!(r#"vk_relay_jobs_unsettled{{id="{new}"}}"#)));
    parse(&text);
}

fn relay_reports() -> (
    vk_hub_proto::gitlab::Inventory,
    vk_hub_proto::gitlab::Heartbeat,
    vk_hub_proto::gitlab::Report,
) {
    use vk_hub_proto::gitlab::{Runner, RunnerLoad, RunnerReport, RunnerState};
    let runner = |name: &str| Runner {
        name: name.into(),
        request_concurrency: 2,
        ..Runner::default()
    };
    let report = |name: &str, state| RunnerReport {
        name: name.into(),
        state,
        message: None,
    };
    (
        vk_hub_proto::gitlab::Inventory {
            concurrent: 4,
            runners: vec![runner("a"), runner("b")],
            ..Default::default()
        },
        vk_hub_proto::gitlab::Heartbeat {
            runners: vec![RunnerLoad {
                name: "a".into(),
                jobs: 3,
                requests: 1,
                ..RunnerLoad::default()
            }],
            ..Default::default()
        },
        vk_hub_proto::gitlab::Report {
            runners: vec![
                report("a", RunnerState::Polling),
                report("b", RunnerState::TokenRefused),
            ],
            ..Default::default()
        },
    )
}

/// Inventory limits and hub waits remain available without a fresh heartbeat.
/// A fresh heartbeat enables load gauges and runner counts from the latest report.
#[test]
fn a_relay_s_load_renders_under_its_id() {
    let (inventory, heartbeat, report) = relay_reports();
    let waits = crate::jobs::RelayWaits {
        requests: 2,
        jobs: 1,
        oldest_secs: Some(75),
    };
    let relay = |id, current: bool| Host {
        component: "relay",
        id,
        hostname: "relay",
        up: current,
        host: None,
        current: None,
        storage: None,
        relay: Some(RelayLoad {
            inventory: Some(&inventory),
            heartbeat: current.then_some(&heartbeat),
            report: current.then_some(&report),
            waits: if current { waits } else { Default::default() },
        }),
    };
    let text = render(0, &[], &[relay("g", true), relay("s", false)], None);
    for want in [
        r#"vk_relay_jobs_unsettled{id="g"} 3"#,
        r#"vk_relay_jobs_limit{id="g"} 4"#,
        r#"vk_relay_job_requests_open{id="g"} 1"#,
        r#"vk_relay_job_requests_limit{id="g"} 4"#,
        r#"vk_relay_hub_waiting{id="g",work="request"} 2"#,
        r#"vk_relay_hub_waiting{id="g",work="job"} 1"#,
        r#"vk_relay_hub_oldest_wait_seconds{id="g"} 75"#,
        r#"vk_relay_runners{id="g",state="polling"} 1"#,
        r#"vk_relay_runners{id="g",state="token_refused"} 1"#,
        r#"vk_relay_runners{id="g",state="unhealthy"} 0"#,
        r#"vk_relay_jobs_limit{id="s"} 4"#,
        r#"vk_relay_hub_oldest_wait_seconds{id="s"} 0"#,
    ] {
        assert!(text.contains(want), "{want}: {text}");
    }
    for unwanted in [
        r#"vk_relay_jobs_unsettled{id="s"}"#,
        r#"vk_relay_runners{id="s""#,
    ] {
        assert!(!text.contains(unwanted), "{unwanted}: {text}");
    }
    parse(&text);
}

/// A status with every part the hub's health has, each count distinct.
fn health() -> crate::health::Status {
    use crate::health::{Permits, Process, Snapshot, Storage, Writer};
    let mut counters = Snapshot::default();
    counters.requests[1][0] = 3;
    counters.requests[1][12] = 1;
    counters.request_us[1] = 31_000_000;
    counters.errors[1] = 1;
    counters.refused[4] = 2;
    counters.passes[0] = 5;
    counters.pass_us = 2500;
    crate::health::Status {
        process: Some(Process {
            cpu_ticks: 250,
            rss_bytes: 64 << 20,
            mem_limit_bytes: Some(Some(1 << 30)),
        }),
        storage: Some(Storage {
            db_bytes: Some(4096),
            history_bytes: Some(8192),
            free_bytes: Some(1 << 30),
            size_bytes: Some(2 << 30),
        }),
        sessions: [2, 1, 0],
        permits: [Permits { used: 1, limit: 4 }; crate::health::POOLS],
        counters,
        writer: Some(Writer {
            lag: Duration::from_millis(1500),
            queued: 2,
            dropped: 3,
        }),
    }
}

/// The hub's health renders under `vk_hub_*`: its histograms cumulative, ending in `+Inf`
/// with the count, and the writer's lag and drops beside the rest.
#[test]
fn the_hub_s_health_renders_as_the_text_format_wants() {
    let text = render_all(0, Some(&health()), &[], &[], None);
    for want in [
        "vk_hub_process_cpu_seconds_total 2.5",
        "vk_hub_process_resident_memory_bytes 67108864",
        "vk_hub_process_memory_limit_bytes 1073741824",
        r#"vk_hub_database_size_bytes{database="state"} 4096"#,
        r#"vk_hub_database_size_bytes{database="history"} 8192"#,
        "vk_hub_state_filesystem_free_bytes 1073741824",
        "vk_hub_state_filesystem_size_bytes 2147483648",
        r#"vk_hub_sessions{kind="node"} 2"#,
        r#"vk_hub_sessions{kind="relay"} 0"#,
        r#"vk_hub_permits_in_use{pool="pre_auth"} 1"#,
        r#"vk_hub_permits_limit{pool="client_requests"} 4"#,
        r#"vk_hub_permits_refused_total{pool="client_requests"} 2"#,
        r#"vk_hub_api_request_duration_seconds_bucket{route="jobs",le="0.005"} 3"#,
        r#"vk_hub_api_request_duration_seconds_bucket{route="jobs",le="30"} 3"#,
        r#"vk_hub_api_request_duration_seconds_bucket{route="jobs",le="+Inf"} 4"#,
        r#"vk_hub_api_request_duration_seconds_sum{route="jobs"} 31"#,
        r#"vk_hub_api_request_duration_seconds_count{route="jobs"} 4"#,
        r#"vk_hub_api_request_duration_seconds_count{route="long_poll"} 0"#,
        r#"vk_hub_api_server_errors_total{route="jobs"} 1"#,
        r#"vk_hub_scheduler_pass_duration_seconds_bucket{le="0.001"} 5"#,
        "vk_hub_scheduler_pass_duration_seconds_sum 0.0025",
        "vk_hub_scheduler_pass_duration_seconds_count 5",
        "vk_hub_history_write_lag_seconds 1.5",
        "vk_hub_history_queued_minutes 2",
        "vk_hub_history_dropped_minutes_total 3",
    ] {
        assert!(text.lines().any(|l| l == want), "{want}: {text}");
    }
    parse(&text);
    // Without a history, a limit or the files, those are left out.
    let bare = crate::health::Status::default();
    let text = render_all(0, Some(&bare), &[], &[], None);
    for unwanted in [
        "vk_hub_history_",
        "vk_hub_process_",
        "vk_hub_database_",
        "filesystem",
    ] {
        assert!(!text.contains(unwanted), "{unwanted}: {text}");
    }
    parse(&text);
}

/// A scrape gives the hub's health; a serving hub's process and files too.
#[tokio::test]
async fn a_scrape_gives_the_hub_s_health() {
    use http_body_util::BodyExt;
    let db = std::sync::Arc::new(crate::store::Db::open_memory().unwrap());
    let history =
        crate::history::History::start(crate::history::Store::memory(), crate::history::now_ms())
            .unwrap();
    let hub = std::sync::Arc::new(crate::server::Hub::new(db, None).with_history(history));
    hub.open_peer_session("r", crate::session::PeerKind::Registry);
    hub.own.counters.refused(crate::health::Pool::Downloads);
    let reply = response(&hub).await.unwrap();
    let body = reply.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8(body.to_vec()).unwrap();
    for want in [
        r#"vk_hub_sessions{kind="registry"} 1"#,
        r#"vk_hub_permits_refused_total{pool="downloads"} 1"#,
        r#"vk_hub_permits_limit{pool="downloads"} 64"#,
        "vk_hub_history_write_lag_seconds 0",
        "vk_hub_history_dropped_minutes_total 0",
    ] {
        assert!(text.lines().any(|l| l == want), "{want}: {text}");
    }
    // Only a hub sampling itself reads its process and files.
    assert!(!text.contains("vk_hub_process_"), "{text}");
    parse(&text);
}
