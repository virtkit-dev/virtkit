//! What a node's usage adds up to over a period: sums that add exactly into those of a longer
//! period, and the extremes within it.
//!
//! Volumes are what the rates of each sample come to over the part of its interval inside the
//! period: CPU time in core-milliseconds, stalled time in microseconds, bytes, I/Os, packets.
//! The parts of one sample add up to its whole rounded volume. Gauges are summed weighted by
//! the milliseconds they stood for, so a sum over the covered milliseconds of its family is
//! the period's mean. A share is held in basis points. Sums saturate rather than wrap.

use crate::health::{LATENCY_MS, PASS_MS, POOLS, ROUTES};
use crate::usage::Sample;

/// One node's usage over one period.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Bucket {
    pub(crate) cpu: Option<Cpu>,
    pub(crate) stall: Option<Stall>,
    pub(crate) mem: Option<Mem>,
    pub(crate) admission: Option<Admission>,
    /// By device: every one seen in the period.
    pub(crate) disks: Vec<Disk>,
    /// By name: every one seen in the period.
    pub(crate) nics: Vec<Nic>,
    /// The host's CPUs and memory its latest sample in the period had from its inventory.
    pub(crate) cpus: Option<u32>,
    pub(crate) mem_total_mib: Option<u64>,
    /// Where the node stood in the fleet; `None` in rows written before the hub recorded
    /// it, and for minutes the hub could not read its nodes in.
    pub(crate) standing: Option<Standing>,
    /// Milliseconds covered by any host sample; a registry's store samples keep their own.
    pub(crate) ms: u64,
    /// A registry's store and load.
    pub(crate) storage: Option<Storage>,
    /// The hub's own health.
    pub(crate) health: Option<Health>,
    /// A GitLab relay's load against its configured capacity, and its work waiting on the hub.
    pub(crate) relay: Option<RelayLoad>,
}

/// The most sets of pools a node's longer period keeps apart, each a part of its row of its
/// own; time in more counts in no pool's.
pub(crate) const MAX_STANDINGS: usize = 8;

/// A node's place in the fleet over a period, as the hub read its row just after each minute
/// ended.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Standing {
    /// The pools it was in; `None` for time in sets of pools no longer kept apart.
    pub(crate) pools: Option<Vec<String>>,
    /// Milliseconds enrolled; of them, with its CPU count known, and able to take placed work.
    pub(crate) ms: u64,
    pub(crate) known_ms: u64,
    pub(crate) eligible_ms: u64,
    /// Core-milliseconds enrolled, of the CPUs its inventory gave.
    pub(crate) core_ms: u64,
    /// Of the CPU time it reported, the core-milliseconds it was able to take placed work.
    pub(crate) eligible_core_ms: u64,
}

impl Standing {
    /// Add `later`'s time; a different set of pools makes them unknown.
    fn absorb(&mut self, later: &Standing) {
        if self.pools != later.pools {
            self.pools = None;
        }
        plus(&mut self.ms, later.ms);
        plus(&mut self.known_ms, later.known_ms);
        plus(&mut self.eligible_ms, later.eligible_ms);
        plus(&mut self.core_ms, later.core_ms);
        plus(&mut self.eligible_core_ms, later.eligible_core_ms);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Cpu {
    /// Milliseconds covered.
    pub(crate) ms: u64,
    /// Core-milliseconds in all, and busy, stolen and in I/O wait.
    pub(crate) total: u64,
    pub(crate) busy: u64,
    pub(crate) steal: u64,
    pub(crate) iowait: u64,
    /// The busiest sample's busy share.
    pub(crate) peak: u16,
    /// The busiest minute's busy share.
    pub(crate) peak_minute: u16,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Stall {
    pub(crate) ms: u64,
    /// Microseconds stalled: CPU some, memory some and full, I/O some and full.
    pub(crate) us: [u64; 5],
    /// The highest share of a minute some task stalled on CPU.
    pub(crate) peak_minute: u16,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Mem {
    pub(crate) ms: u64,
    /// MiB in use, weighted by milliseconds.
    pub(crate) used: u64,
    /// The least MiB available in any sample.
    pub(crate) least_available: u64,
    /// The most MiB in use in any sample.
    pub(crate) most_used: u64,
    /// The host's MiB, weighted by milliseconds.
    pub(crate) total: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Admission {
    pub(crate) ms: u64,
    /// MiB committed, jobs running and jobs waiting, weighted by milliseconds.
    pub(crate) committed: u64,
    pub(crate) running: u64,
    pub(crate) waiting: u64,
    /// The most jobs waiting in any sample.
    pub(crate) most_waiting: u32,
    /// The memory budget in MiB, vCPUs committed and the vCPU budget, where reported.
    pub(crate) budget: Option<Gauge>,
    pub(crate) cpus_committed: Option<Gauge>,
    pub(crate) cpu_budget: Option<Gauge>,
    /// MiB committed while the memory budget was known, and vCPUs committed and the vCPU
    /// budget while both were, weighted by milliseconds: what compares with a budget.
    pub(crate) committed_in_budget: u64,
    pub(crate) cpus_in_budget: u64,
    pub(crate) cpu_budget_paired: u64,
    /// vCPUs committed against the host's CPUs, sample by sample; `None` in rows written
    /// before the hub recorded it.
    pub(crate) per_core: Option<PerCore>,
}

/// vCPUs committed and the host's CPUs over the same time.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct PerCore {
    /// Milliseconds with a reported vCPU commitment, whether or not the host's CPUs were known.
    pub(crate) ms: u64,
    /// While the host's CPUs were also known: vCPU-milliseconds committed, and
    /// core-milliseconds.
    pub(crate) vcpus: u64,
    pub(crate) core_ms: u64,
}

/// A gauge some samples lack, with the milliseconds it covers.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Gauge {
    pub(crate) ms: u64,
    pub(crate) sum: u64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Disk {
    /// `major:minor`.
    pub(crate) device: String,
    pub(crate) ms: u64,
    pub(crate) read_bytes: u64,
    pub(crate) write_bytes: u64,
    pub(crate) reads: u64,
    pub(crate) writes: u64,
    /// Milliseconds with I/O in flight.
    pub(crate) busy_ms: u64,
    /// The busiest minute's busy share.
    pub(crate) peak_minute: u16,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Nic {
    pub(crate) name: String,
    pub(crate) ms: u64,
    pub(crate) rx_bytes: u64,
    pub(crate) tx_bytes: u64,
    pub(crate) drops: u64,
    pub(crate) errors: u64,
    /// The busiest minute's bytes per second, received and sent.
    pub(crate) peak_minute_rx: u64,
    pub(crate) peak_minute_tx: u64,
    /// Link speed in Mb/s its latest sample in the period had from its inventory.
    pub(crate) speed_mbps: Option<u32>,
}

/// Registry gauges weighted by sample duration, with extrema and their limits.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Storage {
    pub(crate) ms: u64,
    /// Free and total space in whole MiB, rounded down, weighted by milliseconds. Each
    /// leaves out the samples it was unknown in.
    pub(crate) free: Gauge,
    pub(crate) size: Gauge,
    /// Minimum free bytes and the filesystem size at that sample (0 if unknown). Round free
    /// space down to whole MiB for both the minimum and the mean so the minimum cannot
    /// exceed the mean. Both fields are zero without a free-space sample.
    pub(crate) least_free: u64,
    pub(crate) least_free_of: u64,
    /// Open connections, connection limit, active uploads and held locks, weighted by milliseconds.
    pub(crate) connections: u64,
    pub(crate) max_connections: u64,
    pub(crate) uploads: u64,
    pub(crate) locks: u64,
    /// The most of each in any sample.
    pub(crate) most_connections: u32,
    pub(crate) most_uploads: u32,
    pub(crate) most_locks: u32,
    /// Open connections and limit at the highest observed connections-to-limit ratio. Both
    /// are zero if no sample had a positive limit.
    pub(crate) peak_connections: u32,
    pub(crate) peak_limit: u32,
}

impl Storage {
    /// Does this sample exceed the peak fraction of the connection limit?
    fn above_peak(&self, connections: u32, limit: u32) -> bool {
        limit > 0
            && (self.peak_limit == 0
                || u64::from(connections) * u64::from(self.peak_limit)
                    > u64::from(self.peak_connections) * u64::from(limit))
    }

    /// The share of its limit open at the peak, if any sample had a limit.
    pub(crate) fn peak_occupancy(&self) -> Option<f64> {
        (self.peak_limit > 0).then(|| ratio(self.peak_connections.into(), self.peak_limit.into()))
    }
}

/// A relay's load over a period. Counts are weighted by milliseconds; each configured limit
/// covers only the milliseconds it was known, as the relay's inventory gave it then.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct RelayLoad {
    pub(crate) ms: u64,
    /// Jobs taken from GitLab and not yet settled, and its `concurrent`.
    pub(crate) jobs: u64,
    pub(crate) most_jobs: u32,
    pub(crate) concurrent: Gauge,
    /// Job requests in progress, including admission claims, and the sum of runner request limits.
    pub(crate) polls: u64,
    pub(crate) most_polls: u32,
    pub(crate) poll_limit: Gauge,
    /// Its requests waiting for room on the hub and its jobs queued there.
    pub(crate) waiting: u64,
    pub(crate) most_waiting: u32,
    pub(crate) queued: u64,
    pub(crate) most_queued: u32,
    /// The longest any of those had waited, in seconds.
    pub(crate) most_wait_secs: u64,
}

impl RelayLoad {
    fn absorb(&mut self, l: &RelayLoad) {
        plus(&mut self.ms, l.ms);
        plus(&mut self.jobs, l.jobs);
        plus(&mut self.polls, l.polls);
        plus(&mut self.waiting, l.waiting);
        plus(&mut self.queued, l.queued);
        self.concurrent.absorb(l.concurrent);
        self.poll_limit.absorb(l.poll_limit);
        self.most_jobs = self.most_jobs.max(l.most_jobs);
        self.most_polls = self.most_polls.max(l.most_polls);
        self.most_waiting = self.most_waiting.max(l.most_waiting);
        self.most_queued = self.most_queued.max(l.most_queued);
        self.most_wait_secs = self.most_wait_secs.max(l.most_wait_secs);
    }
}

/// Hub health over a period. Each gauge covers only the milliseconds with a known value.
/// Selected gauges also retain extrema. Event counts are summed.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Health {
    pub(crate) ms: u64,
    /// Its process's CPU time in milliseconds, over the milliseconds it was measured.
    pub(crate) cpu: Gauge,
    /// Resident memory and the limit on it, in whole MiB, and the most resident, in bytes.
    pub(crate) rss: Gauge,
    pub(crate) most_rss: u64,
    pub(crate) limit: Gauge,
    /// Database and usage history file sizes in whole KiB to retain sub-MiB sizes. Filesystem
    /// size and free space are in whole MiB. Minimum free space is in bytes, rounded down
    /// to a whole MiB.
    pub(crate) db: Gauge,
    pub(crate) history: Gauge,
    pub(crate) free: Gauge,
    pub(crate) least_free: u64,
    pub(crate) size: Gauge,
    /// Peer sessions by kind, weighted by milliseconds, and the most of each.
    pub(crate) sessions: [u64; 3],
    pub(crate) most_sessions: [u32; 3],
    /// Permits taken in each pool, weighted by milliseconds, the most taken, and the pool's
    /// limit as last sampled.
    pub(crate) permits: [u64; POOLS],
    pub(crate) most_permits: [u32; POOLS],
    pub(crate) limits: [u32; POOLS],
    /// Client API requests by route class and latency bucket, server errors by route class,
    /// and refusals by permit pool.
    pub(crate) requests: [[u64; LATENCY_MS.len() + 1]; ROUTES],
    pub(crate) errors: [u64; ROUTES],
    pub(crate) refused: [u64; POOLS],
    /// Placement passes by duration bucket, and their summed duration in microseconds.
    pub(crate) passes: [u64; PASS_MS.len() + 1],
    pub(crate) pass_us: u64,
    /// The most the usage history's writer was behind, in milliseconds, and the minutes it
    /// dropped.
    pub(crate) most_lag_ms: u64,
    pub(crate) dropped: u64,
}

impl Health {
    /// Merge a later period, taking its latest known permit limits.
    fn absorb(&mut self, l: &Health) {
        plus(&mut self.ms, l.ms);
        for (g, l) in [
            (&mut self.cpu, l.cpu),
            (&mut self.rss, l.rss),
            (&mut self.limit, l.limit),
            (&mut self.db, l.db),
            (&mut self.history, l.history),
            (&mut self.size, l.size),
        ] {
            g.absorb(l);
        }
        if l.free.ms > 0 && (self.free.ms == 0 || l.least_free < self.least_free) {
            self.least_free = l.least_free;
        }
        self.free.absorb(l.free);
        self.most_rss = self.most_rss.max(l.most_rss);
        add_all(&mut self.sessions, &l.sessions);
        max_all(&mut self.most_sessions, &l.most_sessions);
        add_all(&mut self.permits, &l.permits);
        max_all(&mut self.most_permits, &l.most_permits);
        if l.limits.iter().any(|&n| n > 0) {
            self.limits = l.limits;
        }
        for (r, l) in self.requests.iter_mut().zip(&l.requests) {
            add_all(r, l);
        }
        add_all(&mut self.errors, &l.errors);
        add_all(&mut self.refused, &l.refused);
        add_all(&mut self.passes, &l.passes);
        plus(&mut self.pass_us, l.pass_us);
        self.most_lag_ms = self.most_lag_ms.max(l.most_lag_ms);
        plus(&mut self.dropped, l.dropped);
    }
}

impl Gauge {
    fn absorb(&mut self, l: Gauge) {
        plus(&mut self.ms, l.ms);
        plus(&mut self.sum, l.sum);
    }

    /// Add `value` standing for `ms` milliseconds, if known.
    fn add(&mut self, value: Option<u64>, ms: u64) {
        if let Some(v) = value {
            plus(&mut self.ms, ms);
            plus(&mut self.sum, v.saturating_mul(ms));
        }
    }
}

/// Add each of `more` to `sums`, saturating.
fn add_all(sums: &mut [u64], more: &[u64]) {
    for (s, m) in sums.iter_mut().zip(more) {
        plus(s, *m);
    }
}

/// Raise each of `most` to `more`'s.
fn max_all(most: &mut [u32], more: &[u32]) {
    for (m, n) in most.iter_mut().zip(more) {
        *m = (*m).max(*n);
    }
}

/// The basis points `share` makes.
pub(crate) fn bp(share: f64) -> u16 {
    (share.clamp(0.0, 1.0) * 10_000.0).round() as u16
}

/// Add `n` to `sum`, saturating.
fn plus(sum: &mut u64, n: u64) {
    *sum = sum.saturating_add(n);
}

/// The part from millisecond `from` to `to` of `total` spread evenly over `span` ms: the
/// difference of the rounded running totals, so the parts of a span add up to its total.
fn part(total: f64, from: u64, to: u64, span: u64) -> u64 {
    let at = |ms: u64| (total * ms as f64 / span as f64).round() as u64;
    at(to).saturating_sub(at(from))
}

impl Bucket {
    /// Add the part from millisecond `from` to `to` of joined `sample`'s interval, the part
    /// that falls in this period.
    pub(crate) fn add(&mut self, sample: &Sample, from: u64, to: u64) {
        let span = sample.span_ms().max(1);
        let ms = to - from;
        let secs = span as f64 / 1000.0;
        let part = |total: f64| part(total, from, to, span);
        let measured = sample.cpu.is_some() && sample.cpus.is_some()
            || sample.stall.is_some()
            || sample.mem_available_mib.is_some() && sample.mem_total_mib.is_some()
            || sample.admission.is_some()
            || !sample.disks.is_empty()
            || !sample.nics.is_empty();
        if measured {
            plus(&mut self.ms, ms);
        }
        if let (Some(c), Some(cpus)) = (sample.cpu, sample.cpus) {
            let core_ms = span as f64 * f64::from(cpus);
            let b = self.cpu.get_or_insert_default();
            plus(&mut b.ms, ms);
            plus(&mut b.total, ms.saturating_mul(cpus.into()));
            plus(&mut b.busy, part(f64::from(c.busy) * core_ms));
            plus(&mut b.steal, part(f64::from(c.steal) * core_ms));
            plus(&mut b.iowait, part(f64::from(c.iowait) * core_ms));
            b.peak = b.peak.max(bp(c.busy.into()));
        }
        if let Some(p) = sample.stall {
            let b = self.stall.get_or_insert_default();
            plus(&mut b.ms, ms);
            let shares = [
                p.cpu_some,
                p.memory_some,
                p.memory_full,
                p.io_some,
                p.io_full,
            ];
            for (us, share) in b.us.iter_mut().zip(shares) {
                plus(us, part(f64::from(share) * span as f64 * 1000.0));
            }
        }
        if let (Some(available), Some(total)) = (sample.mem_available_mib, sample.mem_total_mib) {
            let first = self.mem.is_none();
            let b = self.mem.get_or_insert_default();
            plus(&mut b.ms, ms);
            plus(
                &mut b.used,
                total.saturating_sub(available).saturating_mul(ms),
            );
            b.least_available = if first {
                available
            } else {
                b.least_available.min(available)
            };
            b.most_used = b.most_used.max(total.saturating_sub(available));
            plus(&mut b.total, total.saturating_mul(ms));
        }
        if let Some(a) = &sample.admission {
            let b = self.admission.get_or_insert_default();
            plus(&mut b.ms, ms);
            plus(&mut b.committed, a.committed_mib.saturating_mul(ms));
            plus(&mut b.running, u64::from(a.running).saturating_mul(ms));
            plus(&mut b.waiting, u64::from(a.waiting).saturating_mul(ms));
            b.most_waiting = b.most_waiting.max(a.waiting);
            let gauge = |g: &mut Option<Gauge>, v: Option<u64>| {
                if let Some(v) = v {
                    let g = g.get_or_insert_default();
                    plus(&mut g.ms, ms);
                    plus(&mut g.sum, v.saturating_mul(ms));
                }
            };
            gauge(&mut b.budget, a.budget_mib);
            gauge(&mut b.cpus_committed, a.committed_cpus.map(u64::from));
            gauge(&mut b.cpu_budget, a.cpu_budget.map(u64::from));
            if let Some(vcpus) = a.committed_cpus {
                let p = b.per_core.get_or_insert_default();
                plus(&mut p.ms, ms);
                if let Some(cores) = sample.cpus {
                    plus(&mut p.vcpus, u64::from(vcpus).saturating_mul(ms));
                    plus(&mut p.core_ms, u64::from(cores).saturating_mul(ms));
                }
            }
            if a.budget_mib.is_some() {
                plus(
                    &mut b.committed_in_budget,
                    a.committed_mib.saturating_mul(ms),
                );
            }
            if let (Some(budget), Some(cpus)) = (a.cpu_budget, a.committed_cpus) {
                plus(&mut b.cpus_in_budget, u64::from(cpus).saturating_mul(ms));
                plus(
                    &mut b.cpu_budget_paired,
                    u64::from(budget).saturating_mul(ms),
                );
            }
        }
        if let Some(st) = &sample.storage {
            let b = self.storage.get_or_insert_default();
            plus(&mut b.ms, ms);
            if let Some(free) = st.free_bytes {
                let free_mib = free >> 20;
                if b.free.ms == 0 || free_mib << 20 < b.least_free {
                    b.least_free = free_mib << 20;
                    b.least_free_of = st.size_bytes;
                }
                plus(&mut b.free.ms, ms);
                plus(&mut b.free.sum, free_mib.saturating_mul(ms));
            }
            if st.size_bytes > 0 {
                plus(&mut b.size.ms, ms);
                plus(&mut b.size.sum, (st.size_bytes >> 20).saturating_mul(ms));
            }
            plus(
                &mut b.connections,
                u64::from(st.connections).saturating_mul(ms),
            );
            plus(
                &mut b.max_connections,
                u64::from(st.max_connections).saturating_mul(ms),
            );
            plus(&mut b.uploads, u64::from(st.uploads).saturating_mul(ms));
            plus(&mut b.locks, u64::from(st.locks).saturating_mul(ms));
            b.most_connections = b.most_connections.max(st.connections);
            b.most_uploads = b.most_uploads.max(st.uploads);
            b.most_locks = b.most_locks.max(st.locks);
            if b.above_peak(st.connections, st.max_connections) {
                b.peak_connections = st.connections;
                b.peak_limit = st.max_connections;
            }
        }
        if let Some(hl) = &sample.health {
            let b = self.health.get_or_insert_default();
            plus(&mut b.ms, ms);
            let count = |n: u64| part(n as f64);
            if let Some(cpu_ms) = hl.cpu_ms {
                plus(&mut b.cpu.ms, ms);
                plus(&mut b.cpu.sum, count(cpu_ms));
            }
            let mib = |v: Option<u64>| v.map(|v| v >> 20);
            b.rss.add(mib(hl.rss_bytes), ms);
            b.most_rss = b.most_rss.max(hl.rss_bytes.unwrap_or(0));
            b.limit.add(mib(hl.mem_limit_bytes), ms);
            if let Some(st) = &hl.storage {
                let kib = |v: Option<u64>| v.map(|v| v >> 10);
                b.db.add(kib(st.db_bytes), ms);
                b.history.add(kib(st.history_bytes), ms);
                if let Some(free) = mib(st.free_bytes)
                    && (b.free.ms == 0 || free << 20 < b.least_free)
                {
                    b.least_free = free << 20;
                }
                b.free.add(mib(st.free_bytes), ms);
                b.size.add(mib(st.size_bytes), ms);
            }
            for (i, n) in hl.sessions.iter().enumerate() {
                plus(&mut b.sessions[i], u64::from(*n).saturating_mul(ms));
                b.most_sessions[i] = b.most_sessions[i].max(*n);
            }
            for (i, p) in hl.permits.iter().enumerate() {
                plus(&mut b.permits[i], u64::from(p.used).saturating_mul(ms));
                b.most_permits[i] = b.most_permits[i].max(p.used);
                b.limits[i] = p.limit;
            }
            let c = &hl.counted;
            for (r, counts) in c.requests.iter().enumerate() {
                for (i, n) in counts.iter().enumerate() {
                    plus(&mut b.requests[r][i], count(*n));
                }
                plus(&mut b.errors[r], count(c.errors[r]));
            }
            for (i, n) in c.refused.iter().enumerate() {
                plus(&mut b.refused[i], count(*n));
            }
            for (i, n) in c.passes.iter().enumerate() {
                plus(&mut b.passes[i], count(*n));
            }
            plus(&mut b.pass_us, count(c.pass_us));
            b.most_lag_ms = b.most_lag_ms.max(hl.lag_ms);
            plus(&mut b.dropped, count(hl.dropped));
        }
        if let Some(r) = &sample.relay {
            let b = self.relay.get_or_insert_default();
            plus(&mut b.ms, ms);
            let weigh = |n: u32| u64::from(n).saturating_mul(ms);
            plus(&mut b.jobs, weigh(r.jobs));
            plus(&mut b.polls, weigh(r.polls));
            plus(&mut b.waiting, weigh(r.waiting));
            plus(&mut b.queued, weigh(r.queued));
            b.concurrent.add(r.concurrent.map(u64::from), ms);
            b.poll_limit.add(r.poll_limit.map(u64::from), ms);
            b.most_jobs = b.most_jobs.max(r.jobs);
            b.most_polls = b.most_polls.max(r.polls);
            b.most_waiting = b.most_waiting.max(r.waiting);
            b.most_queued = b.most_queued.max(r.queued);
            b.most_wait_secs = b.most_wait_secs.max(r.oldest_wait_secs.unwrap_or(0));
        }
        for d in &sample.disks {
            let b = entry(
                &mut self.disks,
                |b| b.device == *d.device,
                || Disk {
                    device: d.device.to_string(),
                    ..Disk::default()
                },
            );
            plus(&mut b.ms, ms);
            plus(
                &mut b.read_bytes,
                part(f64::from(d.read_bytes_per_s) * secs),
            );
            plus(
                &mut b.write_bytes,
                part(f64::from(d.write_bytes_per_s) * secs),
            );
            plus(&mut b.reads, part(f64::from(d.reads_per_s) * secs));
            plus(&mut b.writes, part(f64::from(d.writes_per_s) * secs));
            plus(&mut b.busy_ms, part(f64::from(d.busy) * span as f64));
        }
        for n in &sample.nics {
            let b = entry(
                &mut self.nics,
                |b| b.name == *n.name,
                || Nic {
                    name: n.name.to_string(),
                    ..Nic::default()
                },
            );
            plus(&mut b.ms, ms);
            plus(&mut b.rx_bytes, part(f64::from(n.rx_bytes_per_s) * secs));
            plus(&mut b.tx_bytes, part(f64::from(n.tx_bytes_per_s) * secs));
            plus(&mut b.drops, part(f64::from(n.drops_per_s) * secs));
            plus(&mut b.errors, part(f64::from(n.errors_per_s) * secs));
            b.speed_mbps = n.speed_mbps;
        }
        // A store sample says nothing of the host's size.
        self.cpus = sample.cpus.or(self.cpus);
        self.mem_total_mib = sample.mem_total_mib.or(self.mem_total_mib);
    }

    /// Whether any family was measured in the period, a registry's store and the hub's health
    /// included.
    pub(crate) fn measured(&self) -> bool {
        self.host_measured() || self.gauged()
    }

    /// Whether the period holds gauge samples: a registry's store, the hub's health, or a
    /// relay's load.
    pub(crate) fn gauged(&self) -> bool {
        self.storage.is_some() || self.health.is_some() || self.relay.is_some()
    }

    /// Whether the period contains host measurements. Store-only samples are excluded.
    pub(crate) fn host_measured(&self) -> bool {
        self.cpu.is_some()
            || self.stall.is_some()
            || self.mem.is_some()
            || self.admission.is_some()
            || !self.disks.is_empty()
            || !self.nics.is_empty()
    }

    /// Set the busiest minute of each family from this bucket's means: it is a minute's.
    pub(crate) fn close_minute(&mut self) {
        if let Some(c) = self.cpu.as_mut() {
            c.peak_minute = bp(ratio(c.busy, c.total));
        }
        if let Some(s) = self.stall.as_mut() {
            s.peak_minute = bp(ratio(s.us[0], s.ms.saturating_mul(1000)));
        }
        for d in &mut self.disks {
            d.peak_minute = bp(ratio(d.busy_ms, d.ms));
        }
        for n in &mut self.nics {
            n.peak_minute_rx = (ratio(n.rx_bytes, n.ms) * 1000.0).round() as u64;
            n.peak_minute_tx = (ratio(n.tx_bytes, n.ms) * 1000.0).round() as u64;
        }
    }

    /// Add `later`, the bucket of a period after this one's, into this one.
    pub(crate) fn absorb(&mut self, later: &Bucket) {
        plus(&mut self.ms, later.ms);
        if let Some(l) = later.cpu {
            let b = self.cpu.get_or_insert_default();
            plus(&mut b.ms, l.ms);
            plus(&mut b.total, l.total);
            plus(&mut b.busy, l.busy);
            plus(&mut b.steal, l.steal);
            plus(&mut b.iowait, l.iowait);
            b.peak = b.peak.max(l.peak);
            b.peak_minute = b.peak_minute.max(l.peak_minute);
        }
        if let Some(l) = later.stall {
            let b = self.stall.get_or_insert_default();
            plus(&mut b.ms, l.ms);
            for (us, l) in b.us.iter_mut().zip(l.us) {
                plus(us, l);
            }
            b.peak_minute = b.peak_minute.max(l.peak_minute);
        }
        if let Some(l) = later.mem {
            match self.mem.as_mut() {
                Some(b) => {
                    plus(&mut b.ms, l.ms);
                    plus(&mut b.used, l.used);
                    b.least_available = b.least_available.min(l.least_available);
                    b.most_used = b.most_used.max(l.most_used);
                    plus(&mut b.total, l.total);
                }
                None => self.mem = Some(l),
            }
        }
        if let Some(l) = later.admission {
            let b = self.admission.get_or_insert_default();
            plus(&mut b.ms, l.ms);
            plus(&mut b.committed, l.committed);
            plus(&mut b.running, l.running);
            plus(&mut b.waiting, l.waiting);
            b.most_waiting = b.most_waiting.max(l.most_waiting);
            let gauge = |g: &mut Option<Gauge>, l: Option<Gauge>| {
                if let Some(l) = l {
                    let g = g.get_or_insert_default();
                    plus(&mut g.ms, l.ms);
                    plus(&mut g.sum, l.sum);
                }
            };
            gauge(&mut b.budget, l.budget);
            gauge(&mut b.cpus_committed, l.cpus_committed);
            gauge(&mut b.cpu_budget, l.cpu_budget);
            plus(&mut b.committed_in_budget, l.committed_in_budget);
            plus(&mut b.cpus_in_budget, l.cpus_in_budget);
            plus(&mut b.cpu_budget_paired, l.cpu_budget_paired);
            if let Some(l) = l.per_core {
                let p = b.per_core.get_or_insert_default();
                plus(&mut p.ms, l.ms);
                plus(&mut p.vcpus, l.vcpus);
                plus(&mut p.core_ms, l.core_ms);
            }
        }
        for l in &later.disks {
            let b = entry(
                &mut self.disks,
                |b| b.device == l.device,
                || Disk {
                    device: l.device.clone(),
                    ..Disk::default()
                },
            );
            plus(&mut b.ms, l.ms);
            plus(&mut b.read_bytes, l.read_bytes);
            plus(&mut b.write_bytes, l.write_bytes);
            plus(&mut b.reads, l.reads);
            plus(&mut b.writes, l.writes);
            plus(&mut b.busy_ms, l.busy_ms);
            b.peak_minute = b.peak_minute.max(l.peak_minute);
        }
        for l in &later.nics {
            let b = entry(
                &mut self.nics,
                |b| b.name == l.name,
                || Nic {
                    name: l.name.clone(),
                    ..Nic::default()
                },
            );
            plus(&mut b.ms, l.ms);
            plus(&mut b.rx_bytes, l.rx_bytes);
            plus(&mut b.tx_bytes, l.tx_bytes);
            plus(&mut b.drops, l.drops);
            plus(&mut b.errors, l.errors);
            b.peak_minute_rx = b.peak_minute_rx.max(l.peak_minute_rx);
            b.peak_minute_tx = b.peak_minute_tx.max(l.peak_minute_tx);
            b.speed_mbps = l.speed_mbps;
        }
        if let Some(l) = &later.standing {
            match &mut self.standing {
                Some(b) => b.absorb(l),
                None => self.standing = Some(l.clone()),
            }
        }
        if let Some(l) = later.storage {
            match self.storage.as_mut() {
                Some(b) => {
                    plus(&mut b.ms, l.ms);
                    if l.free.ms > 0 && (b.free.ms == 0 || l.least_free < b.least_free) {
                        b.least_free = l.least_free;
                        b.least_free_of = l.least_free_of;
                    }
                    plus(&mut b.free.ms, l.free.ms);
                    plus(&mut b.free.sum, l.free.sum);
                    plus(&mut b.size.ms, l.size.ms);
                    plus(&mut b.size.sum, l.size.sum);
                    plus(&mut b.connections, l.connections);
                    plus(&mut b.max_connections, l.max_connections);
                    plus(&mut b.uploads, l.uploads);
                    plus(&mut b.locks, l.locks);
                    b.most_connections = b.most_connections.max(l.most_connections);
                    b.most_uploads = b.most_uploads.max(l.most_uploads);
                    b.most_locks = b.most_locks.max(l.most_locks);
                    if b.above_peak(l.peak_connections, l.peak_limit) {
                        b.peak_connections = l.peak_connections;
                        b.peak_limit = l.peak_limit;
                    }
                }
                None => self.storage = Some(l),
            }
        }
        if let Some(l) = &later.health {
            match self.health.as_mut() {
                Some(b) => b.absorb(l),
                None => self.health = Some(l.clone()),
            }
        }
        if let Some(l) = &later.relay {
            match self.relay.as_mut() {
                Some(b) => b.absorb(l),
                None => self.relay = Some(*l),
            }
        }
        // The latest known CPU count and memory total, each on its own.
        self.cpus = later.cpus.or(self.cpus);
        self.mem_total_mib = later.mem_total_mib.or(self.mem_total_mib);
    }
}

/// `n` over `of`; 0 over nothing.
pub(crate) fn ratio(n: u64, of: u64) -> f64 {
    if of == 0 { 0.0 } else { n as f64 / of as f64 }
}

/// The item of `items` that `is` picks, added by `new` if there is none.
fn entry<T>(items: &mut Vec<T>, is: impl Fn(&T) -> bool, new: impl FnOnce() -> T) -> &mut T {
    let i = match items.iter().position(is) {
        Some(i) => i,
        None => {
            items.push(new());
            items.len() - 1
        }
    };
    &mut items[i]
}

/// The version of the row a bucket is stored as.
const VERSION: u8 = 1;

/// The families a row holds, as bits.
const CPU: u64 = 1;
const STALL: u64 = 1 << 1;
const MEM: u64 = 1 << 2;
const ADMISSION: u64 = 1 << 3;
const BUDGET: u64 = 1 << 4;
const CPUS_COMMITTED: u64 = 1 << 5;
const CPU_BUDGET: u64 = 1 << 6;
const STANDING: u64 = 1 << 7;
const FLEET: u64 = 1 << 8;
const STORAGE: u64 = 1 << 9;
const HEALTH: u64 = 1 << 10;
const RELAY: u64 = 1 << 11;
const PER_CORE: u64 = 1 << 12;

impl Bucket {
    /// The row this bucket is stored as: a version byte, then LEB128 integers, an optional one
    /// stored plus one, a string as its length and bytes.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut w = Writer(vec![VERSION]);
        let admission = self.admission.as_ref();
        let flags = [
            (self.cpu.is_some(), CPU),
            (self.stall.is_some(), STALL),
            (self.mem.is_some(), MEM),
            (admission.is_some(), ADMISSION),
            (admission.is_some_and(|a| a.budget.is_some()), BUDGET),
            (
                admission.is_some_and(|a| a.cpus_committed.is_some()),
                CPUS_COMMITTED,
            ),
            (
                admission.is_some_and(|a| a.cpu_budget.is_some()),
                CPU_BUDGET,
            ),
            (self.standing.is_some(), STANDING),
            (true, FLEET),
            (self.storage.is_some(), STORAGE),
            (self.health.is_some(), HEALTH),
            (self.relay.is_some(), RELAY),
            (admission.is_some_and(|a| a.per_core.is_some()), PER_CORE),
        ]
        .into_iter()
        .filter(|(on, _)| *on)
        .fold(0, |f, (_, bit)| f | bit);
        w.int(flags);
        w.opt(self.cpus.map(u64::from));
        w.opt(self.mem_total_mib);
        if let Some(c) = &self.cpu {
            w.ints(&[c.ms, c.total, c.busy, c.steal, c.iowait]);
            w.ints(&[c.peak.into(), c.peak_minute.into()]);
        }
        if let Some(s) = &self.stall {
            w.int(s.ms);
            w.ints(&s.us);
            w.int(s.peak_minute.into());
        }
        if let Some(m) = &self.mem {
            w.ints(&[m.ms, m.used, m.least_available, m.most_used]);
        }
        if let Some(a) = admission {
            w.ints(&[
                a.ms,
                a.committed,
                a.running,
                a.waiting,
                a.most_waiting.into(),
            ]);
            for g in [a.budget, a.cpus_committed, a.cpu_budget]
                .into_iter()
                .flatten()
            {
                w.ints(&[g.ms, g.sum]);
            }
        }
        w.int(self.disks.len() as u64);
        for d in &self.disks {
            w.str(&d.device);
            w.ints(&[
                d.ms,
                d.read_bytes,
                d.write_bytes,
                d.reads,
                d.writes,
                d.busy_ms,
            ]);
            w.int(d.peak_minute.into());
        }
        w.int(self.nics.len() as u64);
        for n in &self.nics {
            w.str(&n.name);
            w.opt(n.speed_mbps.map(u64::from));
            w.ints(&[n.ms, n.rx_bytes, n.tx_bytes, n.drops, n.errors]);
            w.ints(&[n.peak_minute_rx, n.peak_minute_tx]);
        }
        // Flagged, so this reader takes rows without them, and last, so a reader before them
        // ignores them.
        if let Some(st) = &self.standing {
            w.ints(&[
                st.ms,
                st.known_ms,
                st.eligible_ms,
                st.core_ms,
                st.eligible_core_ms,
            ]);
            w.opt(st.pools.as_ref().map(|p| p.len() as u64));
            for p in st.pools.iter().flatten() {
                w.str(p);
            }
        }
        w.int(self.ms);
        if let Some(m) = &self.mem {
            w.int(m.total);
        }
        if let Some(a) = admission {
            w.ints(&[a.committed_in_budget, a.cpus_in_budget, a.cpu_budget_paired]);
        }
        // Append registry fields so older readers can skip them.
        if let Some(s) = &self.storage {
            w.ints(&[
                s.ms,
                s.free.ms,
                s.free.sum,
                s.size.ms,
                s.size.sum,
                s.least_free,
                s.least_free_of,
                s.connections,
                s.max_connections,
                s.uploads,
                s.locks,
                s.most_connections.into(),
                s.most_uploads.into(),
                s.most_locks.into(),
                s.peak_connections.into(),
                s.peak_limit.into(),
            ]);
        }
        // Hub health follows registry storage. Length prefixes let readers handle changes
        // in the number of routes, pools or histogram buckets.
        if let Some(h) = &self.health {
            w.int(h.ms);
            for g in [h.cpu, h.rss, h.limit, h.db, h.history, h.free, h.size] {
                w.ints(&[g.ms, g.sum]);
            }
            w.ints(&[
                h.most_rss,
                h.least_free,
                h.pass_us,
                h.most_lag_ms,
                h.dropped,
            ]);
            w.list(&h.sessions);
            w.list(&h.most_sessions.map(u64::from));
            w.list(&h.permits);
            w.list(&h.most_permits.map(u64::from));
            w.list(&h.limits.map(u64::from));
            w.int(h.requests.len() as u64);
            for r in &h.requests {
                w.list(r);
            }
            w.list(&h.errors);
            w.list(&h.refused);
            w.list(&h.passes);
        }
        // A relay's load follows the hub's health.
        if let Some(r) = &self.relay {
            w.ints(&[
                r.ms,
                r.jobs,
                r.most_jobs.into(),
                r.concurrent.ms,
                r.concurrent.sum,
                r.polls,
                r.most_polls.into(),
                r.poll_limit.ms,
                r.poll_limit.sum,
                r.waiting,
                r.most_waiting.into(),
                r.queued,
                r.most_queued.into(),
                r.most_wait_secs,
            ]);
        }
        // vCPUs per core follow a relay's load.
        if let Some(p) = admission.and_then(|a| a.per_core) {
            w.ints(&[p.ms, p.vcpus, p.core_ms]);
        }
        w.0
    }

    /// The bucket `row` holds; `None` for a row of another version or cut short.
    pub(crate) fn decode(row: &[u8]) -> Option<Bucket> {
        let (&VERSION, rest) = row.split_first()? else {
            return None;
        };
        let mut r = Reader(rest);
        let flags = r.int()?;
        let has = |bit| flags & bit != 0;
        let mut b = Bucket {
            cpus: r.opt()?.map(u32::try_from).transpose().ok()?,
            mem_total_mib: r.opt()?,
            ..Bucket::default()
        };
        if has(CPU) {
            let [ms, total, busy, steal, iowait] = r.ints()?;
            let [peak, peak_minute] = r.ints()?;
            b.cpu = Some(Cpu {
                ms,
                total,
                busy,
                steal,
                iowait,
                peak: u16::try_from(peak).ok()?,
                peak_minute: u16::try_from(peak_minute).ok()?,
            });
        }
        if has(STALL) {
            b.stall = Some(Stall {
                ms: r.int()?,
                us: r.ints()?,
                peak_minute: u16::try_from(r.int()?).ok()?,
            });
        }
        if has(MEM) {
            let [ms, used, least_available, most_used] = r.ints()?;
            b.mem = Some(Mem {
                ms,
                used,
                least_available,
                most_used,
                total: 0,
            });
        }
        if has(ADMISSION) {
            let [ms, committed, running, waiting, most_waiting] = r.ints()?;
            let mut gauge = |bit| -> Option<Option<Gauge>> {
                if !has(bit) {
                    return Some(None);
                }
                let [ms, sum] = r.ints()?;
                Some(Some(Gauge { ms, sum }))
            };
            b.admission = Some(Admission {
                ms,
                committed,
                running,
                waiting,
                most_waiting: u32::try_from(most_waiting).ok()?,
                budget: gauge(BUDGET)?,
                cpus_committed: gauge(CPUS_COMMITTED)?,
                cpu_budget: gauge(CPU_BUDGET)?,
                ..Admission::default()
            });
        }
        for _ in 0..r.count()? {
            let device = r.str()?;
            let [ms, read_bytes, write_bytes, reads, writes, busy_ms] = r.ints()?;
            b.disks.push(Disk {
                device,
                ms,
                read_bytes,
                write_bytes,
                reads,
                writes,
                busy_ms,
                peak_minute: u16::try_from(r.int()?).ok()?,
            });
        }
        for _ in 0..r.count()? {
            let name = r.str()?;
            let speed_mbps = r.opt()?.map(u32::try_from).transpose().ok()?;
            let [ms, rx_bytes, tx_bytes, drops, errors] = r.ints()?;
            let [peak_minute_rx, peak_minute_tx] = r.ints()?;
            b.nics.push(Nic {
                name,
                ms,
                rx_bytes,
                tx_bytes,
                drops,
                errors,
                peak_minute_rx,
                peak_minute_tx,
                speed_mbps,
            });
        }
        if has(STANDING) {
            let [ms, known_ms, eligible_ms, core_ms, eligible_core_ms] = r.ints()?;
            let pools = match r.opt()? {
                None => None,
                Some(n) if n > crate::store::MAX_NODE_POOLS as u64 => return None,
                Some(n) => Some(
                    (0..n)
                        .map(|_| r.str().filter(|p| crate::store::valid_name(p)))
                        .collect::<Option<Vec<String>>>()?,
                ),
            };
            b.standing = Some(Standing {
                pools,
                ms,
                known_ms,
                eligible_ms,
                core_ms,
                eligible_core_ms,
            });
        }
        if has(FLEET) {
            b.ms = r.int()?;
            if let Some(m) = b.mem.as_mut() {
                m.total = r.int()?;
            }
            if let Some(a) = b.admission.as_mut() {
                [a.committed_in_budget, a.cpus_in_budget, a.cpu_budget_paired] = r.ints()?;
            }
        } else {
            // Written before: the time any family covered.
            let families = [
                b.cpu.map(|c| c.ms),
                b.stall.map(|s| s.ms),
                b.mem.map(|m| m.ms),
                b.admission.map(|a| a.ms),
            ];
            b.ms = (families.into_iter().flatten())
                .chain(b.disks.iter().map(|d| d.ms))
                .chain(b.nics.iter().map(|n| n.ms))
                .max()
                .unwrap_or(0);
        }
        if has(STORAGE) {
            let [
                ms,
                free_ms,
                free_sum,
                size_ms,
                size_sum,
                least_free,
                least_free_of,
            ] = r.ints()?;
            let [connections, max_connections, uploads, locks] = r.ints()?;
            let [most_connections, most_uploads, most_locks] = r.ints()?;
            let [peak_connections, peak_limit] = r.ints()?;
            b.storage = Some(Storage {
                ms,
                free: Gauge {
                    ms: free_ms,
                    sum: free_sum,
                },
                size: Gauge {
                    ms: size_ms,
                    sum: size_sum,
                },
                least_free,
                least_free_of,
                connections,
                max_connections,
                uploads,
                locks,
                most_connections: u32::try_from(most_connections).ok()?,
                most_uploads: u32::try_from(most_uploads).ok()?,
                most_locks: u32::try_from(most_locks).ok()?,
                peak_connections: u32::try_from(peak_connections).ok()?,
                peak_limit: u32::try_from(peak_limit).ok()?,
            });
        }
        if has(HEALTH) {
            let mut h = Health {
                ms: r.int()?,
                ..Health::default()
            };
            for g in [
                &mut h.cpu,
                &mut h.rss,
                &mut h.limit,
                &mut h.db,
                &mut h.history,
                &mut h.free,
                &mut h.size,
            ] {
                let [ms, sum] = r.ints()?;
                *g = Gauge { ms, sum };
            }
            [
                h.most_rss,
                h.least_free,
                h.pass_us,
                h.most_lag_ms,
                h.dropped,
            ] = r.ints()?;
            h.sessions = r.list()?;
            h.most_sessions = small(r.list()?)?;
            h.permits = r.list()?;
            h.most_permits = small(r.list()?)?;
            h.limits = small(r.list()?)?;
            let routes = r.count()?;
            for i in 0..routes {
                let counts = r.list()?;
                if let Some(at) = h.requests.get_mut(i as usize) {
                    *at = counts;
                }
            }
            h.errors = r.list()?;
            h.refused = r.list()?;
            h.passes = r.list()?;
            b.health = Some(h);
        }
        if has(RELAY) {
            let [ms, jobs, most_jobs, concurrent_ms, concurrent] = r.ints()?;
            let [polls, most_polls, poll_limit_ms, poll_limit] = r.ints()?;
            let [waiting, most_waiting, queued, most_queued, most_wait_secs] = r.ints()?;
            b.relay = Some(RelayLoad {
                ms,
                jobs,
                most_jobs: u32::try_from(most_jobs).ok()?,
                concurrent: Gauge {
                    ms: concurrent_ms,
                    sum: concurrent,
                },
                polls,
                most_polls: u32::try_from(most_polls).ok()?,
                poll_limit: Gauge {
                    ms: poll_limit_ms,
                    sum: poll_limit,
                },
                waiting,
                most_waiting: u32::try_from(most_waiting).ok()?,
                queued,
                most_queued: u32::try_from(most_queued).ok()?,
                most_wait_secs,
            });
        }
        if has(PER_CORE) {
            let [ms, vcpus, core_ms] = r.ints()?;
            b.admission.as_mut()?.per_core = Some(PerCore { ms, vcpus, core_ms });
        }
        Some(b)
    }
}

/// The version of a row holding a node's period in parts, one for each set of pools it was in.
const PARTS: u8 = 2;

impl Bucket {
    /// The row a node's period in `parts` is stored as: one part's own row, or the parts'
    /// version byte, then each part's row as its length and bytes.
    pub(crate) fn encode_parts(parts: &[Bucket]) -> Vec<u8> {
        if let [one] = parts {
            return one.encode();
        }
        let mut w = Writer(vec![PARTS]);
        w.int(parts.len() as u64);
        for p in parts {
            let row = p.encode();
            w.int(row.len() as u64);
            w.0.extend_from_slice(&row);
        }
        w.0
    }

    /// The parts `row` holds; `None` for a row of another version or cut short.
    pub(crate) fn decode_parts(row: &[u8]) -> Option<Vec<Bucket>> {
        let Some((&PARTS, rest)) = row.split_first() else {
            return Bucket::decode(row).map(|b| vec![b]);
        };
        let mut r = Reader(rest);
        let count = r.count()?;
        if count > MAX_STANDINGS as u64 + 2 {
            return None;
        }
        let mut parts = Vec::new();
        for _ in 0..count {
            let len = usize::try_from(r.int()?).ok()?;
            let part = r.0.get(..len)?;
            r.0 = &r.0[len..];
            parts.push(Bucket::decode(part)?);
        }
        Some(parts)
    }
}

pub(super) struct Writer(pub(super) Vec<u8>);

impl Writer {
    pub(super) fn int(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.0.push(v as u8 | 0x80);
            v >>= 7;
        }
        self.0.push(v as u8);
    }

    pub(super) fn ints(&mut self, vs: &[u64]) {
        for &v in vs {
            self.int(v);
        }
    }

    pub(super) fn opt(&mut self, v: Option<u64>) {
        self.int(v.map_or(0, |v| v.saturating_add(1)));
    }

    pub(super) fn str(&mut self, s: &str) {
        self.int(s.len() as u64);
        self.0.extend_from_slice(s.as_bytes());
    }

    /// Write the length followed by the values.
    pub(super) fn list(&mut self, vs: &[u64]) {
        self.int(vs.len() as u64);
        self.ints(vs);
    }
}

/// Each of `vs` as a `u32`; `None` if one is larger.
fn small<const N: usize>(vs: [u64; N]) -> Option<[u32; N]> {
    let mut out = [0; N];
    for (o, v) in out.iter_mut().zip(vs) {
        *o = u32::try_from(v).ok()?;
    }
    Some(out)
}

pub(super) struct Reader<'a>(pub(super) &'a [u8]);

impl Reader<'_> {
    pub(super) fn int(&mut self) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let (&byte, rest) = self.0.split_first()?;
            self.0 = rest;
            v |= u64::from(byte & 0x7f).checked_shl(shift)?;
            if byte & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }

    pub(super) fn ints<const N: usize>(&mut self) -> Option<[u64; N]> {
        let mut out = [0; N];
        for o in &mut out {
            *o = self.int()?;
        }
        Some(out)
    }

    /// A count of items, each of at least a byte.
    pub(super) fn count(&mut self) -> Option<u64> {
        self.int().filter(|&n| n <= self.0.len() as u64)
    }

    pub(super) fn opt(&mut self) -> Option<Option<u64>> {
        Some(self.int()?.checked_sub(1))
    }

    /// Read a [`Writer::list`] into `N` slots. Skip excess values and zero-fill missing ones.
    pub(super) fn list<const N: usize>(&mut self) -> Option<[u64; N]> {
        let mut out = [0; N];
        for i in 0..self.count()? {
            let v = self.int()?;
            if let Some(o) = out.get_mut(i as usize) {
                *o = v;
            }
        }
        Some(out)
    }

    pub(super) fn str(&mut self) -> Option<String> {
        let len = usize::try_from(self.int()?).ok()?;
        let bytes = self.0.get(..len)?;
        self.0 = &self.0[len..];
        String::from_utf8(bytes.to_vec()).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_row_from_before_the_time_covered_was_recorded_reads_its_families() {
        let b = Bucket {
            cpu: Some(Cpu {
                ms: 40_000,
                total: 160_000,
                ..Cpu::default()
            }),
            nics: vec![Nic {
                name: "eno1".into(),
                ms: 50_000,
                ..Nic::default()
            }],
            ms: 50_000,
            ..Bucket::default()
        };
        // As such a hub wrote it: no flag of its own, nothing after the NICs.
        let mut w = Writer(vec![VERSION]);
        w.int(CPU);
        w.opt(None);
        w.opt(None);
        w.ints(&[40_000, 160_000, 0, 0, 0, 0, 0]);
        w.int(0);
        w.int(1);
        w.str("eno1");
        w.opt(None);
        w.ints(&[50_000, 0, 0, 0, 0, 0, 0]);
        assert_eq!(Bucket::decode(&w.0), Some(b.clone()));
        assert_eq!(&b.encode()[..1], &w.0[..1]);
    }

    #[test]
    fn only_a_sample_measuring_something_counts_as_covered_time() {
        let empty = Sample {
            at: std::time::Instant::now(),
            joined: true,
            span: std::time::Duration::from_secs(10),
            cpu: None,
            stall: None,
            disks: Box::default(),
            nics: Box::default(),
            mem_available_mib: None,
            mem_total_mib: Some(1024),
            cpus: Some(4),
            admission: None,
            storage: None,
            health: None,
            relay: None,
        };
        let mut b = Bucket::default();
        b.add(&empty, 0, 10_000);
        assert_eq!(b.ms, 0);
        b.add(
            &Sample {
                mem_available_mib: Some(512),
                ..empty
            },
            0,
            10_000,
        );
        assert_eq!(b.ms, 10_000);
    }
}
