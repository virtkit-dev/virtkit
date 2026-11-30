//! Each host's last hour of usage lives in memory and is lost on restart. Samples pair rates
//! from cumulative heartbeat counters with memory and admission gauges.
//!
//! The hub takes the counters as each heartbeat arrives, before it paces writes to a node's
//! row. Rates divide by the host's own clock between two samples, so a heartbeat lost on the
//! way only widens the next sample; its counter deltas stay exact. Another boot, or a gap over
//! [`MISSED_HEARTBEATS`] heartbeat intervals, starts a new baseline without rates. A counter
//! that went back costs its CPU or pressure family, or its device, the rates of that one
//! interval; a disk or NIC new since the last sample has none until the next. Ages go by the
//! hub's monotonic clock, so a step of its wall clock neither keeps nor drops samples.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use vk_hub_proto::{Admission, CpuTicks, DiskCounters, Inventory, NicCounters, Pressure, Usage};

use crate::server::MISSED_HEARTBEATS;

/// Host role in usage records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Kind {
    Node,
    Registry,
    /// The hub's own host.
    Hub,
    /// A GitLab relay's host.
    Relay,
}

impl Kind {
    /// Non-node kind name in the history file. `None` selects the original node ID table.
    pub(crate) fn name(self) -> Option<&'static str> {
        match self {
            Kind::Node => None,
            Kind::Registry => Some("registry"),
            Kind::Hub => Some("hub"),
            Kind::Relay => Some("relay"),
        }
    }
}

/// Identifies a host's usage by its kind and the ID known to the hub.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Source {
    pub(crate) kind: Kind,
    pub(crate) id: String,
}

impl Source {
    pub(crate) fn node(id: &str) -> Source {
        Source {
            kind: Kind::Node,
            id: id.to_string(),
        }
    }

    pub(crate) fn registry(id: &str) -> Source {
        Source {
            kind: Kind::Registry,
            id: id.to_string(),
        }
    }

    pub(crate) fn relay(id: &str) -> Source {
        Source {
            kind: Kind::Relay,
            id: id.to_string(),
        }
    }

    /// The hub's own host, the one source of its kind.
    pub(crate) fn hub() -> Source {
        Source {
            kind: Kind::Hub,
            id: crate::health::ID.to_string(),
        }
    }

    pub(crate) fn node_id(&self) -> Option<&str> {
        (self.kind == Kind::Node).then_some(self.id.as_str())
    }
}

/// How old a sample may be.
pub(crate) const WINDOW: Duration = Duration::from_secs(3600);

/// Rates over the interval since the previous sample, and the gauges at its end.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Sample {
    /// When the hub received it.
    pub(crate) at: Instant,
    /// Whether it follows the previous sample on the same boot, at most [`MISSED_HEARTBEATS`]
    /// heartbeat intervals later on the node's clock. Only a joined sample has rates.
    pub(crate) joined: bool,
    /// The interval its rates cover on the node's clock; zero unless joined.
    pub(crate) span: Duration,
    pub(crate) cpu: Option<Cpu>,
    pub(crate) stall: Option<Stall>,
    /// The disks with a rate, by device.
    pub(crate) disks: Box<[Disk]>,
    /// The NICs with a rate, by name.
    pub(crate) nics: Box<[Nic]>,
    pub(crate) mem_available_mib: Option<u64>,
    /// The host's memory as its inventory last said when the sample was taken.
    pub(crate) mem_total_mib: Option<u64>,
    /// The host's CPUs as its inventory last said when the sample was taken.
    pub(crate) cpus: Option<u32>,
    pub(crate) admission: Option<Admission>,
    /// A registry's store and load.
    pub(crate) storage: Option<Storage>,
    /// The hub's own health: gauges at the sample's end, and counts over its interval.
    pub(crate) health: Option<Health>,
    /// A GitLab relay's load and its work waiting on the hub.
    pub(crate) relay: Option<RelayLoad>,
}

impl Sample {
    /// [`Sample::span`] in milliseconds, rounded up. Ended at a wall clock millisecond, it
    /// then reaches back at least to where the sample before ended, so short back-to-back
    /// samples leave no gaps between them.
    pub(crate) fn span_ms(&self) -> u64 {
        u64::try_from(self.span.as_nanos().div_ceil(1_000_000)).unwrap_or(u64::MAX)
    }
}

/// Relay load and hub waits at heartbeat receipt, with the limits for that sample.
/// Limits are unknown until the session's first inventory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RelayLoad {
    /// Jobs taken from GitLab and not yet settled, and its `concurrent`.
    pub(crate) jobs: u32,
    pub(crate) concurrent: Option<u32>,
    /// Job requests in progress, including admission claims, and the sum of runner request limits.
    pub(crate) polls: u32,
    pub(crate) poll_limit: Option<u32>,
    /// Its requests waiting for room on the hub, its jobs queued there, and the longest either
    /// has waited.
    pub(crate) waiting: u32,
    pub(crate) queued: u32,
    pub(crate) oldest_wait_secs: Option<u64>,
}

/// The hub's health as its sampler takes it ([`crate::health`]).
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Health {
    /// Process CPU time over the interval (ms), and resident memory and its cgroup limit
    /// at the end (bytes). Unavailable values are `None`.
    pub(crate) cpu_ms: Option<u64>,
    pub(crate) rss_bytes: Option<u64>,
    pub(crate) mem_limit_bytes: Option<u64>,
    pub(crate) storage: Option<crate::health::Storage>,
    pub(crate) sessions: [u32; 3],
    pub(crate) permits: [crate::health::Permits; crate::health::POOLS],
    /// What it counted over the interval.
    pub(crate) counted: crate::health::Snapshot,
    /// Usage history writer lag at the end of the interval and minutes dropped during it.
    pub(crate) lag_ms: u64,
    pub(crate) dropped: u64,
}

/// Registry heartbeat gauges with filesystem size from inventory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Storage {
    /// Free bytes, if the registry could read its store's filesystem, and the latest
    /// inventoried filesystem size in bytes (0 if unknown).
    pub(crate) free_bytes: Option<u64>,
    pub(crate) size_bytes: u64,
    /// Open connections and the configured limit.
    pub(crate) connections: u32,
    pub(crate) max_connections: u32,
    pub(crate) uploads: u32,
    /// Build-once locks held.
    pub(crate) locks: u32,
}

/// Shares of all the host's CPU time.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Cpu {
    /// Running anything, guests and interrupts included.
    pub(crate) busy: f32,
    /// Wanted by this host but taken by its hypervisor.
    pub(crate) steal: f32,
    /// Idle with I/O outstanding: not counted as busy.
    pub(crate) iowait: f32,
}

/// Shares of the time some (`*_some`) or all (`*_full`) non-idle tasks stalled on a resource.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Stall {
    pub(crate) cpu_some: f32,
    pub(crate) memory_some: f32,
    pub(crate) memory_full: f32,
    pub(crate) io_some: f32,
    pub(crate) io_full: f32,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Disk {
    /// `major:minor`.
    pub(crate) device: Arc<str>,
    pub(crate) read_bytes_per_s: f32,
    pub(crate) write_bytes_per_s: f32,
    pub(crate) reads_per_s: f32,
    pub(crate) writes_per_s: f32,
    /// Share of the time the device had I/O in flight.
    pub(crate) busy: f32,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Nic {
    pub(crate) name: Arc<str>,
    pub(crate) rx_bytes_per_s: f32,
    pub(crate) tx_bytes_per_s: f32,
    /// Packets dropped, receiving and sending.
    pub(crate) drops_per_s: f32,
    /// Errors, receiving and sending.
    pub(crate) errors_per_s: f32,
    /// Link speed in Mb/s as the inventory last said when the sample was taken.
    pub(crate) speed_mbps: Option<u32>,
}

/// Every host's samples.
#[derive(Default)]
pub(crate) struct Usages(Mutex<Hosts>);

#[derive(Default)]
struct Hosts {
    by_source: HashMap<Source, Series>,
    /// Per-boot CPU counter maxima survive gaps longer than the sample window. Forgetting
    /// the host clears them.
    cpu_high: HashMap<Source, (String, CpuTicks)>,
    /// When the hub last checked for expired sample series.
    swept: Option<Instant>,
}

/// Minimum interval between sweeps. A heartbeat from any host can expire a silent host's
/// sample series.
const SWEEP: Duration = Duration::from_secs(60);

impl Usages {
    /// Record a heartbeat received at `at` and return its sample, if any. `every` is the
    /// host's heartbeat interval.
    pub(crate) fn record(
        &self,
        source: &Source,
        usage: Usage,
        gauges: Gauges,
        at: Instant,
        every: Duration,
    ) -> Option<Sample> {
        let mut hosts = self.lock();
        let cpu = usage.cpu.clone().map(|c| (usage.boot_id.clone(), c));
        let sample = hosts
            .by_source
            .entry(source.clone())
            .or_default()
            .push(usage, gauges, at, every);
        if sample.is_some()
            && let Some((boot, cpu)) = cpu
        {
            let high = match hosts.cpu_high.remove(source) {
                Some((b, high)) if b == boot => highest(&high, &cpu),
                _ => cpu,
            };
            hosts.cpu_high.insert(source.clone(), (boot, high));
        }
        if hosts
            .swept
            .is_none_or(|t| at.saturating_duration_since(t) >= SWEEP)
        {
            hosts.swept = Some(at);
            hosts.by_source.retain(|_, s| match s.samples.back() {
                Some(l) => at.saturating_duration_since(l.at) <= WINDOW,
                // Only an inventory so far.
                None => true,
            });
        }
        sample
    }

    /// `source`'s samples at most [`WINDOW`] old at `now`, oldest first.
    pub(crate) fn samples(&self, source: &Source, now: Instant) -> Vec<Sample> {
        self.lock()
            .by_source
            .get(source)
            .map(|s| {
                (s.samples.iter())
                    .filter(|s| now.saturating_duration_since(s.at) <= WINDOW)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// When the hub received `source`'s latest sample.
    pub(crate) fn latest(&self, source: &Source) -> Option<Instant> {
        (self.lock().by_source.get(source))
            .and_then(|s| s.samples.back())
            .map(|s| s.at)
    }

    /// The latest counters and gauges of every host whose latest sample came at most `fresh`
    /// before `now`. A CPU counter is its highest on the boot: `/proc/stat`'s `iowait` may go
    /// back.
    pub(crate) fn current(&self, now: Instant, fresh: Duration) -> HashMap<Source, Current> {
        let hosts = self.lock();
        (hosts.by_source.iter())
            .filter_map(|(id, s)| {
                let last = s.samples.back()?;
                if now.saturating_duration_since(last.at) > fresh {
                    return None;
                }
                let mut counters = s.baseline.clone();
                if let Some(u) = counters.as_mut()
                    && let Some(c) = u.cpu.as_mut()
                    && let Some((boot, high)) = hosts.cpu_high.get(id)
                    && *boot == u.boot_id
                {
                    *c = highest(c, high);
                }
                let current = Current {
                    counters,
                    mem_available_mib: last.mem_available_mib,
                    admission: last.admission.clone(),
                };
                Some((id.clone(), current))
            })
            .collect()
    }

    /// Note what node `node_id`'s `inventory` says of its CPUs, memory and NICs, for the
    /// samples taken after it.
    pub(crate) fn inventory(&self, node_id: &str, inventory: &Inventory) {
        let hw = &inventory.hardware;
        let nics = inventory.nics.as_deref();
        self.hardware(&Source::node(node_id), hw.cpus, hw.mem_total_mib, nics);
    }

    /// Apply inventory CPU count, total memory and NIC speeds to subsequent samples.
    /// A CPU count of zero means unknown.
    pub(crate) fn hardware(
        &self,
        source: &Source,
        cpus: u32,
        mem_total_mib: Option<u64>,
        nics: Option<&[vk_hub_proto::Nic]>,
    ) {
        let mut hosts = self.lock();
        let series = hosts.by_source.entry(source.clone()).or_default();
        series.mem_total_mib = mem_total_mib;
        series.cpus = Some(cpus).filter(|&n| n > 0);
        series.speeds = (nics.iter().copied().flatten())
            .take(vk_hub_proto::MAX_NICS)
            .map(|n| (vk_hub_proto::display_safe(&n.name), n.speed_mbps))
            .collect();
    }

    pub(crate) fn forget(&self, source: &Source) {
        let mut hosts = self.lock();
        hosts.by_source.remove(source);
        hosts.cpu_high.remove(source);
    }

    /// A panic while it was held leaves at worst a sample not added or not yet trimmed, so
    /// poisoning is ignored.
    fn lock(&self) -> std::sync::MutexGuard<'_, Hosts> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A host's latest counters and gauges. Each CPU counter is the maximum the hub recorded
/// for that boot.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Current {
    /// The counters of the latest sample.
    pub(crate) counters: Option<Usage>,
    pub(crate) mem_available_mib: Option<u64>,
    pub(crate) admission: Option<Admission>,
}

/// A heartbeat's gauges, sampled with its counters.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Gauges {
    pub(crate) mem_available_mib: Option<u64>,
    pub(crate) admission: Option<Admission>,
}

/// One host's samples and the baseline of its next interval.
#[derive(Default)]
struct Series {
    baseline: Option<Usage>,
    samples: VecDeque<Sample>,
    /// From the latest inventory.
    mem_total_mib: Option<u64>,
    cpus: Option<u32>,
    /// Each NIC's link speed, by name, from the latest inventory.
    speeds: Vec<(String, Option<u32>)>,
}

impl Series {
    /// Add the sample `usage` and `gauges` make at `at`, and return it. On the same boot, one
    /// no later than the baseline or less than half a heartbeat after it is ignored: the
    /// baseline stays, and the next sample spans both.
    fn push(
        &mut self,
        usage: Usage,
        gauges: Gauges,
        at: Instant,
        every: Duration,
    ) -> Option<Sample> {
        let every_ms = u64::try_from(every.as_millis()).unwrap_or(u64::MAX);
        let elapsed_ms = match &self.baseline {
            Some(b) if b.boot_id == usage.boot_id => {
                let elapsed = usage.boottime_ms.checked_sub(b.boottime_ms)?;
                if elapsed == 0 || elapsed < every_ms / 2 {
                    return None;
                }
                Some(elapsed)
            }
            _ => None,
        };
        let joined = elapsed_ms
            .filter(|&e| e <= every_ms.saturating_mul(MISSED_HEARTBEATS.into()))
            .zip(self.baseline.as_ref());
        let last = self.samples.back();
        let sample = match joined {
            Some((elapsed_ms, from)) => {
                let secs = elapsed_ms as f64 / 1000.0;
                Sample {
                    at,
                    joined: true,
                    span: Duration::from_millis(elapsed_ms),
                    cpu: cpu(from.cpu.as_ref(), usage.cpu.as_ref()),
                    stall: stall(from.pressure.as_ref(), usage.pressure.as_ref(), secs),
                    disks: disks(from.disks.as_deref(), usage.disks.as_deref(), secs, last),
                    nics: nics(from.nics.as_deref(), usage.nics.as_deref(), secs, last),
                    mem_available_mib: gauges.mem_available_mib,
                    mem_total_mib: self.mem_total_mib,
                    cpus: self.cpus,
                    admission: gauges.admission,
                    storage: None,
                    health: None,
                    relay: None,
                }
            }
            None => Sample {
                at,
                joined: false,
                span: Duration::ZERO,
                cpu: None,
                stall: None,
                disks: Box::default(),
                nics: Box::default(),
                mem_available_mib: gauges.mem_available_mib,
                mem_total_mib: self.mem_total_mib,
                cpus: self.cpus,
                admission: gauges.admission,
                storage: None,
                health: None,
                relay: None,
            },
        };
        let mut sample = sample;
        for nic in &mut sample.nics {
            nic.speed_mbps = (self.speeds.iter())
                .find(|(name, _)| *name == *nic.name)
                .and_then(|(_, speed)| *speed);
        }
        self.baseline = Some(usage);
        self.samples.push_back(sample.clone());
        let window_ms = u64::try_from(WINDOW.as_millis()).unwrap_or(u64::MAX);
        // Samples of one boot are half a heartbeat apart on the node's clock, but may reach the
        // hub together, and a new boot is a sample at any time: the count is capped as well as
        // the age.
        let most = usize::try_from(2 * window_ms / every_ms.max(1) + 1).unwrap_or(usize::MAX);
        while self.samples.len() > most
            || self
                .samples
                .front()
                .is_some_and(|s| at.saturating_duration_since(s.at) > WINDOW)
        {
            self.samples.pop_front();
        }
        Some(sample)
    }
}

/// Each of the counters of `a` and `b` at its higher.
fn highest(a: &CpuTicks, b: &CpuTicks) -> CpuTicks {
    CpuTicks {
        user: a.user.max(b.user),
        nice: a.nice.max(b.nice),
        system: a.system.max(b.system),
        idle: a.idle.max(b.idle),
        iowait: a.iowait.max(b.iowait),
        irq: a.irq.max(b.irq),
        softirq: a.softirq.max(b.softirq),
        steal: a.steal.max(b.steal),
        guest: a.guest.max(b.guest),
        guest_nice: a.guest_nice.max(b.guest_nice),
    }
}

/// Each counter's increase from `from` to `to`; `None` if any went back.
fn deltas<const N: usize>(from: [u64; N], to: [u64; N]) -> Option<[u64; N]> {
    let mut out = [0; N];
    for (o, (f, t)) in out.iter_mut().zip(from.into_iter().zip(to)) {
        *o = t.checked_sub(f)?;
    }
    Some(out)
}

/// `n` over `of`, as a share no greater than 1.
fn share(n: u64, of: f64) -> f32 {
    (n as f64 / of).min(1.0) as f32
}

fn per_s(n: f64, secs: f64) -> f32 {
    (n / secs) as f32
}

/// `/proc/stat` counts guest time in `user` and `nice` already, so `guest` and `guest_nice`
/// are left out of both busy and the total.
fn cpu(from: Option<&CpuTicks>, to: Option<&CpuTicks>) -> Option<Cpu> {
    let ticks = |c: &CpuTicks| {
        [
            c.user, c.nice, c.system, c.irq, c.softirq, c.steal, c.iowait, c.idle,
        ]
    };
    let d = deltas(ticks(from?), ticks(to?))?.map(u128::from);
    let total: u128 = d.iter().sum();
    if total == 0 {
        return None;
    }
    let [user, nice, system, irq, softirq, steal, iowait, _idle] = d;
    let share = |n: u128| (n as f64 / total as f64).min(1.0) as f32;
    Some(Cpu {
        busy: share(user + nice + system + irq + softirq),
        steal: share(steal),
        iowait: share(iowait),
    })
}

fn stall(from: Option<&Pressure>, to: Option<&Pressure>, secs: f64) -> Option<Stall> {
    let us = |p: &Pressure| {
        [
            p.cpu_some_us,
            p.memory_some_us,
            p.memory_full_us,
            p.io_some_us,
            p.io_full_us,
        ]
    };
    let [cpu_some, memory_some, memory_full, io_some, io_full] = deltas(us(from?), us(to?))?;
    let of = secs * 1e6;
    Some(Stall {
        cpu_some: share(cpu_some, of),
        memory_some: share(memory_some, of),
        memory_full: share(memory_full, of),
        io_some: share(io_some, of),
        io_full: share(io_full, of),
    })
}

/// The rates of each disk in both `from` and `to`, its device ID shared with `last`'s.
fn disks(
    from: Option<&[DiskCounters]>,
    to: Option<&[DiskCounters]>,
    secs: f64,
    last: Option<&Sample>,
) -> Box<[Disk]> {
    let (Some(from), Some(to)) = (from, to) else {
        return Box::default();
    };
    let counters = |d: &DiskCounters| [d.read_sectors, d.write_sectors, d.reads, d.writes, d.io_ms];
    to.iter()
        .filter_map(|t| {
            let f = from.iter().find(|f| f.device == t.device)?;
            let [read, written, reads, writes, io_ms] = deltas(counters(f), counters(t))?;
            Some(Disk {
                device: interned(last.map(|l| l.disks.iter().map(|d| &d.device)), &t.device),
                read_bytes_per_s: per_s(read as f64 * 512.0, secs),
                write_bytes_per_s: per_s(written as f64 * 512.0, secs),
                reads_per_s: per_s(reads as f64, secs),
                writes_per_s: per_s(writes as f64, secs),
                busy: share(io_ms, secs * 1000.0),
            })
        })
        .collect()
}

/// The rates of each NIC in both `from` and `to`, its name shared with `last`'s.
fn nics(
    from: Option<&[NicCounters]>,
    to: Option<&[NicCounters]>,
    secs: f64,
    last: Option<&Sample>,
) -> Box<[Nic]> {
    let (Some(from), Some(to)) = (from, to) else {
        return Box::default();
    };
    let counters = |n: &NicCounters| {
        [
            n.rx_bytes,
            n.tx_bytes,
            n.rx_drops,
            n.tx_drops,
            n.rx_errors,
            n.tx_errors,
            n.rx_packets,
            n.tx_packets,
        ]
    };
    to.iter()
        .filter_map(|t| {
            let f = from.iter().find(|f| f.name == t.name)?;
            let [rx, tx, rx_drops, tx_drops, rx_errors, tx_errors, ..] =
                deltas(counters(f), counters(t))?;
            Some(Nic {
                name: interned(last.map(|l| l.nics.iter().map(|n| &n.name)), &t.name),
                rx_bytes_per_s: per_s(rx as f64, secs),
                tx_bytes_per_s: per_s(tx as f64, secs),
                drops_per_s: per_s(rx_drops as f64 + tx_drops as f64, secs),
                errors_per_s: per_s(rx_errors as f64 + tx_errors as f64, secs),
                speed_mbps: None,
            })
        })
        .collect()
}

/// `name`, shared with the equal one among `known` if there is one, so consecutive samples
/// hold a device's name once.
fn interned<'a>(known: Option<impl Iterator<Item = &'a Arc<str>>>, name: &str) -> Arc<str> {
    known
        .and_then(|mut k| k.find(|k| ***k == *name).cloned())
        .unwrap_or_else(|| Arc::from(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVERY: Duration = Duration::from_secs(5);

    /// `n` milliseconds into the test, on the hub's clock.
    fn ms(n: u64) -> Instant {
        static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        *START.get_or_init(Instant::now) + Duration::from_millis(n)
    }
    const BOOT: &str = "b1";

    /// Counters at `ms` on boot `boot`, every one of them `n`: CPU ticks split as `n` each,
    /// so a step of `n` is a fixed mix.
    fn usage(boot: &str, ms: u64, n: u64) -> Usage {
        Usage {
            boot_id: boot.into(),
            boottime_ms: ms,
            cpu: Some(CpuTicks {
                user: 3 * n,
                nice: 0,
                system: n,
                idle: 4 * n,
                iowait: n,
                irq: 0,
                softirq: 0,
                steal: n,
                guest: 2 * n,
                guest_nice: 0,
            }),
            pressure: Some(Pressure {
                cpu_some_us: n * 1000,
                memory_some_us: 0,
                memory_full_us: 0,
                io_some_us: n * 500,
                io_full_us: 0,
            }),
            disks: Some(vec![disk("259:0", n)]),
            nics: Some(vec![nic("eno1", n)]),
        }
    }

    fn disk(device: &str, n: u64) -> DiskCounters {
        DiskCounters {
            device: device.into(),
            reads: n,
            read_sectors: 8 * n,
            writes: 2 * n,
            write_sectors: 16 * n,
            io_ms: n,
        }
    }

    fn nic(name: &str, n: u64) -> NicCounters {
        NicCounters {
            name: name.into(),
            rx_bytes: 1000 * n,
            tx_bytes: 100 * n,
            rx_drops: n,
            ..NicCounters::default()
        }
    }

    fn gauges(mem: u64) -> Gauges {
        Gauges {
            mem_available_mib: Some(mem),
            admission: None,
        }
    }

    /// `series` after `usages` arrive a second of hub time apart, with no gauges.
    fn fed(usages: impl IntoIterator<Item = Usage>) -> Series {
        let mut series = Series::default();
        for (i, u) in usages.into_iter().enumerate() {
            series.push(u, Gauges::default(), ms(1000 * i as u64), EVERY);
        }
        series
    }

    fn sample(series: &Series, i: usize) -> &Sample {
        &series.samples[i]
    }

    #[test]
    fn rates_divide_by_the_node_s_clock() {
        // Received one second apart by the hub, sampled five apart by the node.
        let s = fed([usage(BOOT, 10_000, 0), usage(BOOT, 15_000, 100)]);
        assert_eq!(s.samples.len(), 2);
        let first = sample(&s, 0);
        assert!(!first.joined && first.cpu.is_none() && first.disks.is_empty());

        let second = sample(&s, 1);
        assert!(second.joined);
        // Ticks: user 300 (guest's 200 within it), system 100, idle 400, iowait 100, steal 100.
        let cpu = second.cpu.unwrap();
        assert_eq!((cpu.busy, cpu.steal, cpu.iowait), (0.4, 0.1, 0.1));
        let stall = second.stall.unwrap();
        assert_eq!((stall.cpu_some, stall.io_some), (0.02, 0.01));
        let [d] = &*second.disks else { panic!() };
        assert_eq!(&*d.device, "259:0");
        assert_eq!(d.read_bytes_per_s, (800 * 512 / 5) as f32);
        assert_eq!(d.write_bytes_per_s, (1600 * 512 / 5) as f32);
        assert_eq!((d.reads_per_s, d.writes_per_s, d.busy), (20.0, 40.0, 0.02));
        let [n] = &*second.nics else { panic!() };
        assert_eq!((n.rx_bytes_per_s, n.tx_bytes_per_s), (20_000.0, 2000.0));
        assert_eq!((n.drops_per_s, n.errors_per_s), (20.0, 0.0));
    }

    #[test]
    fn a_heartbeat_held_back_or_lost_widens_the_next_sample() {
        // The node's second heartbeat never counted: the third's rates span ten seconds.
        let s = fed([usage(BOOT, 0, 0), usage(BOOT, 10_000, 100)]);
        let second = sample(&s, 1);
        assert!(second.joined);
        assert_eq!(second.nics[0].rx_bytes_per_s, 10_000.0);
        // Too soon after the baseline: dropped, and the next one spans both.
        let mut s = fed([usage(BOOT, 0, 0)]);
        s.push(usage(BOOT, 2000, 40), gauges(1), ms(1000), EVERY);
        assert_eq!(s.samples.len(), 1);
        s.push(usage(BOOT, 5000, 100), gauges(2), ms(2000), EVERY);
        assert_eq!(s.samples.len(), 2);
        assert_eq!(sample(&s, 1).nics[0].rx_bytes_per_s, 20_000.0);
        assert_eq!(sample(&s, 1).mem_available_mib, Some(2));
    }

    #[test]
    fn a_sample_out_of_order_is_rejected_and_the_baseline_kept() {
        let mut s = fed([usage(BOOT, 10_000, 100)]);
        s.push(usage(BOOT, 5000, 50), gauges(1), ms(1000), EVERY);
        s.push(usage(BOOT, 10_000, 100), gauges(1), ms(1000), EVERY);
        assert_eq!(s.samples.len(), 1);
        s.push(usage(BOOT, 15_000, 200), gauges(1), ms(2000), EVERY);
        assert_eq!(s.samples.len(), 2);
        assert_eq!(sample(&s, 1).nics[0].rx_bytes_per_s, 20_000.0);
    }

    #[test]
    fn a_reboot_starts_a_new_baseline() {
        let s = fed([
            usage(BOOT, 100_000, 1000),
            usage("b2", 5000, 10),
            usage("b2", 10_000, 110),
        ]);
        let reboot = sample(&s, 1);
        assert!(!reboot.joined && reboot.cpu.is_none() && reboot.nics.is_empty());
        let after = sample(&s, 2);
        assert!(after.joined);
        assert_eq!(after.nics[0].rx_bytes_per_s, 20_000.0);
    }

    #[test]
    fn a_silence_of_three_heartbeats_breaks_the_line() {
        let s = fed([
            usage(BOOT, 0, 0),
            usage(BOOT, 15_000, 10),
            usage(BOOT, 30_001, 20),
            usage(BOOT, 35_001, 30),
        ]);
        let joined: Vec<bool> = s.samples.iter().map(|s| s.joined).collect();
        assert_eq!(joined, [false, true, false, true]);
        assert!(sample(&s, 2).cpu.is_none());
        assert!(sample(&s, 3).cpu.is_some());
    }

    #[test]
    fn a_counter_that_went_back_has_no_rate_in_that_sample() {
        let mut regressed = usage(BOOT, 5000, 100);
        regressed.cpu.as_mut().unwrap().idle = 0;
        regressed.pressure.as_mut().unwrap().io_full_us = 0;
        regressed.disks.as_mut().unwrap()[0].io_ms = 0;
        regressed.nics.as_mut().unwrap()[0].tx_errors = 0;
        let mut base = usage(BOOT, 0, 10);
        base.pressure.as_mut().unwrap().io_full_us = 5;
        base.nics.as_mut().unwrap()[0].tx_errors = 5;
        let s = fed([base, regressed, usage(BOOT, 10_000, 200)]);
        let back = sample(&s, 1);
        assert!(back.joined);
        assert!(back.cpu.is_none() && back.stall.is_none());
        assert!(back.disks.is_empty() && back.nics.is_empty());
        // The next sample's rates start from it.
        let next = sample(&s, 2);
        assert!(next.cpu.is_some() && next.stall.is_some());
        assert_eq!((next.disks.len(), next.nics.len()), (1, 1));
    }

    #[test]
    fn a_missing_family_leaves_the_others() {
        let mut without = usage(BOOT, 5000, 100);
        without.cpu = None;
        without.disks = None;
        let s = fed([usage(BOOT, 0, 0), without, usage(BOOT, 10_000, 200)]);
        let missing = sample(&s, 1);
        assert!(missing.cpu.is_none() && missing.disks.is_empty());
        assert!(missing.stall.is_some() && missing.nics.len() == 1);
        // A family is back with the sample after: it starts from there.
        let back = sample(&s, 2);
        assert!(back.cpu.is_none() && back.disks.is_empty());
        assert!(back.stall.is_some());
    }

    #[test]
    fn a_device_appearing_or_going_affects_it_alone() {
        let mut more = usage(BOOT, 5000, 100);
        more.disks.as_mut().unwrap().push(disk("8:0", 7));
        more.nics.as_mut().unwrap().insert(0, nic("eno2", 7));
        let mut fewer = usage(BOOT, 10_000, 200);
        fewer.disks.as_mut().unwrap().push(disk("8:0", 17));
        fewer.nics = Some(vec![nic("eno2", 17)]);
        let s = fed([usage(BOOT, 0, 0), more, fewer]);
        let appeared = sample(&s, 1);
        let devices: Vec<&str> = appeared.disks.iter().map(|d| &*d.device).collect();
        assert_eq!(devices, ["259:0"]);
        let names: Vec<&str> = appeared.nics.iter().map(|n| &*n.name).collect();
        assert_eq!(names, ["eno1"]);
        let gone = sample(&s, 2);
        let devices: Vec<&str> = gone.disks.iter().map(|d| &*d.device).collect();
        assert_eq!(devices, ["259:0", "8:0"]);
        let names: Vec<&str> = gone.nics.iter().map(|n| &*n.name).collect();
        assert_eq!(names, ["eno2"]);
        assert_eq!(gone.nics[0].rx_bytes_per_s, 2000.0);
        // One name per device across samples.
        assert!(Arc::ptr_eq(
            &appeared.disks[0].device,
            &gone.disks[0].device
        ));
    }

    #[test]
    fn a_sample_has_the_memory_and_link_speeds_of_the_inventory_before_it() {
        let usages = Usages::default();
        let inventory = |mib: u64, speed: u32| Inventory {
            hardware: vk_hub_proto::Hardware {
                mem_total_mib: Some(mib),
                ..Default::default()
            },
            nics: Some(vec![vk_hub_proto::Nic {
                name: "eno1".into(),
                speed_mbps: Some(speed),
            }]),
            ..Default::default()
        };
        usages.inventory("n", &inventory(1024, 1000));
        usages.record(
            &Source::node("n"),
            usage(BOOT, 0, 0),
            gauges(1),
            ms(0),
            EVERY,
        );
        usages.record(
            &Source::node("n"),
            usage(BOOT, 5000, 1),
            gauges(1),
            ms(5000),
            EVERY,
        );
        usages.inventory("n", &inventory(2048, 10_000));
        usages.record(
            &Source::node("n"),
            usage(BOOT, 10_000, 2),
            gauges(1),
            ms(10_000),
            EVERY,
        );
        let samples = usages.samples(&Source::node("n"), ms(10_000));
        let totals: Vec<_> = samples.iter().map(|s| s.mem_total_mib).collect();
        assert_eq!(totals, [Some(1024), Some(1024), Some(2048)]);
        let speeds: Vec<_> = samples
            .iter()
            .flat_map(|s| s.nics.iter())
            .map(|n| n.speed_mbps)
            .collect();
        assert_eq!(speeds, [Some(1000), Some(10_000)]);
    }

    #[test]
    fn samples_keep_an_hour() {
        let mut s = Series::default();
        for i in 0..800u64 {
            s.push(usage(BOOT, i * 5000, i), gauges(i), ms(i * 5000), EVERY);
        }
        let first = s.samples.front().unwrap().at;
        let last = s.samples.back().unwrap().at;
        assert_eq!(last - first, WINDOW);
        assert_eq!(s.samples.len(), 721);
        // However close together the hub received them.
        let mut s = Series::default();
        for i in 0..2000u64 {
            s.push(usage(BOOT, i * 2500, i), gauges(i), ms(0), EVERY);
        }
        assert_eq!(s.samples.len(), 1441);
    }

    #[test]
    fn a_node_s_samples_are_dropped_when_forgotten_or_out_of_the_window() {
        let usages = Usages::default();
        assert!(usages.samples(&Source::node("n"), ms(0)).is_empty());
        usages.record(
            &Source::node("n"),
            usage(BOOT, 0, 0),
            gauges(3),
            ms(0),
            EVERY,
        );
        usages.record(
            &Source::node("m"),
            usage(BOOT, 0, 0),
            gauges(4),
            ms(0),
            EVERY,
        );
        assert_eq!(
            usages.samples(&Source::node("n"), ms(0))[0].mem_available_mib,
            Some(3)
        );
        usages.forget(&Source::node("n"));
        assert!(usages.samples(&Source::node("n"), ms(0)).is_empty());
        assert_eq!(usages.samples(&Source::node("m"), ms(0)).len(), 1);
        // A node that stopped reporting shows nothing an hour on, and is dropped soon after.
        let hour = WINDOW.as_millis() as u64;
        assert_eq!(usages.samples(&Source::node("m"), ms(hour)).len(), 1);
        assert!(usages.samples(&Source::node("m"), ms(hour + 1)).is_empty());
        usages.record(
            &Source::node("n"),
            usage(BOOT, 0, 0),
            gauges(3),
            ms(hour + 1),
            EVERY,
        );
        assert!(!usages.lock().by_source.contains_key(&Source::node("m")));
        assert!(usages.lock().by_source.contains_key(&Source::node("n")));
    }
}
