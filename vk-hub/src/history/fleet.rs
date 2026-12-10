//! Node usage summed for the fleet or one pool: CPU busy as the share of the CPU time
//! reported, so a node weighs as much as its CPUs, and the fleet's peaks and percentiles from
//! its own aligned periods, never from node peaks added up.
//!
//! A bucket counts in a pool's sums when the node was in the pool; a longer period a node
//! spent in several sets of pools is kept in a part for each ([`super::store`]). A bucket
//! without a standing counts only in the whole fleet's. Work waiting to be placed counts in a
//! pool's when its placement or lane names the pool, otherwise only in the whole fleet's.

use std::collections::{BTreeMap, BTreeSet};

use super::bucket::{Bucket, ratio};
use super::waits::{Kinds, Waits};

/// What buckets add up to across nodes and periods: volumes, and gauges weighted by the
/// milliseconds they stood for, each beside the milliseconds it was measured for.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Sums {
    /// Node-milliseconds enrolled, and reported.
    pub(crate) enrolled_ms: u64,
    pub(crate) reported_ms: u64,
    /// Core-milliseconds enrolled, reported, reported while able to take placed work, and
    /// busy; node-milliseconds with CPU measured.
    pub(crate) enrolled_core_ms: u64,
    pub(crate) online_core_ms: u64,
    pub(crate) eligible_core_ms: u64,
    pub(crate) busy_core_ms: u64,
    pub(crate) cpu_ms: u64,
    /// Committed vCPU-milliseconds and the node-milliseconds they cover; the vCPU-milliseconds
    /// while the host's CPUs were known, and the core-milliseconds then. Budgeted totals
    /// count only periods with both a commitment and a budget.
    pub(crate) vcpus: u64,
    pub(crate) vcpus_ms: u64,
    pub(crate) vcpus_on_cores: u64,
    pub(crate) vcpus_core_ms: u64,
    pub(crate) vcpus_budgeted: u64,
    pub(crate) vcpu_budget: u64,
    /// MiB by milliseconds: of the hosts, in use, committed; committed and budgeted while a
    /// budget was known; node-milliseconds with memory measured.
    pub(crate) mem_total: u64,
    pub(crate) mem_used: u64,
    pub(crate) mem_committed: u64,
    pub(crate) mem_committed_budgeted: u64,
    pub(crate) mem_budget: u64,
    pub(crate) mem_ms: u64,
    /// Jobs by milliseconds, running and waiting; node-milliseconds with jobs measured.
    pub(crate) running: u64,
    pub(crate) waiting: u64,
    pub(crate) jobs_ms: u64,
    /// Bytes read and written on reported disks and bytes received and sent on NICs.
    /// Each bucket contributes the longest disk measurement to disk time and the longest
    /// NIC measurement to network time, both in node-milliseconds.
    pub(crate) read_bytes: u64,
    pub(crate) write_bytes: u64,
    pub(crate) disk_ms: u64,
    pub(crate) rx_bytes: u64,
    pub(crate) tx_bytes: u64,
    pub(crate) nic_ms: u64,
    /// Node-milliseconds with stall measured, and the microseconds some task stalled on CPU,
    /// memory and I/O.
    pub(crate) stall_ms: u64,
    pub(crate) stall_us: [u64; 3],
    /// The least MiB any node had available.
    pub(crate) least_available: Option<u64>,
}

fn plus(sum: &mut u64, n: u64) {
    *sum = sum.saturating_add(n);
}

impl Sums {
    /// Add `b`, one node's bucket.
    pub(crate) fn add(&mut self, b: &Bucket) {
        plus(&mut self.reported_ms, b.ms);
        match &b.standing {
            Some(s) => {
                plus(&mut self.enrolled_ms, s.ms);
                plus(&mut self.enrolled_core_ms, s.core_ms);
                plus(&mut self.eligible_core_ms, s.eligible_core_ms);
            }
            // Its standing unknown: enrolled while it reported.
            None => {
                plus(&mut self.enrolled_ms, b.ms);
                plus(&mut self.enrolled_core_ms, b.cpu.map_or(0, |c| c.total));
            }
        }
        if let Some(c) = b.cpu {
            plus(&mut self.online_core_ms, c.total);
            plus(&mut self.busy_core_ms, c.busy);
            plus(&mut self.cpu_ms, c.ms);
        }
        if let Some(m) = b.mem {
            plus(&mut self.mem_total, m.total);
            plus(&mut self.mem_used, m.used);
            plus(&mut self.mem_ms, m.ms);
            self.least_available = Some(
                self.least_available
                    .map_or(m.least_available, |l| l.min(m.least_available)),
            );
        }
        if let Some(a) = b.admission {
            plus(&mut self.mem_committed, a.committed);
            plus(&mut self.mem_committed_budgeted, a.committed_in_budget);
            plus(&mut self.mem_budget, a.budget.map_or(0, |g| g.sum));
            plus(&mut self.vcpus, a.cpus_committed.map_or(0, |g| g.sum));
            plus(&mut self.vcpus_ms, a.cpus_committed.map_or(0, |g| g.ms));
            if let Some(g) = a.cpus_committed {
                match a.per_core {
                    Some(p) if p.ms == g.ms => {
                        plus(&mut self.vcpus_on_cores, p.vcpus);
                        plus(&mut self.vcpus_core_ms, p.core_ms);
                    }
                    // Some of the period was written before the hub paired commitments
                    // with CPUs sample by sample: the period's mean CPUs, or else its
                    // latest inventory, stand for the CPUs throughout, so a CPU count that
                    // changed within it skews the ratio.
                    _ => {
                        let cores = match b.cpu {
                            Some(c) if c.ms > 0 => ratio(c.total, c.ms),
                            _ => b.cpus.map_or(0.0, f64::from),
                        };
                        if cores > 0.0 {
                            plus(&mut self.vcpus_on_cores, g.sum);
                            plus(
                                &mut self.vcpus_core_ms,
                                (cores * g.ms as f64).round() as u64,
                            );
                        }
                    }
                }
            }
            plus(&mut self.vcpus_budgeted, a.cpus_in_budget);
            plus(&mut self.vcpu_budget, a.cpu_budget_paired);
            plus(&mut self.running, a.running);
            plus(&mut self.waiting, a.waiting);
            plus(&mut self.jobs_ms, a.ms);
        }
        if let Some(s) = b.stall {
            plus(&mut self.stall_ms, s.ms);
            for (sum, us) in self.stall_us.iter_mut().zip([s.us[0], s.us[1], s.us[3]]) {
                plus(sum, us);
            }
        }
        for d in &b.disks {
            plus(&mut self.read_bytes, d.read_bytes);
            plus(&mut self.write_bytes, d.write_bytes);
        }
        plus(
            &mut self.disk_ms,
            b.disks.iter().map(|d| d.ms).max().unwrap_or(0),
        );
        for n in &b.nics {
            plus(&mut self.rx_bytes, n.rx_bytes);
            plus(&mut self.tx_bytes, n.tx_bytes);
        }
        plus(
            &mut self.nic_ms,
            b.nics.iter().map(|n| n.ms).max().unwrap_or(0),
        );
    }

    /// The share of the CPU time reported that was busy.
    pub(crate) fn busy(&self) -> Option<f64> {
        (self.online_core_ms > 0).then(|| ratio(self.busy_core_ms, self.online_core_ms))
    }

    /// Mean vCPUs committed per core over the time both were known.
    pub(crate) fn vcpus_per_core(&self) -> Option<f64> {
        (self.vcpus_core_ms > 0).then(|| ratio(self.vcpus_on_cores, self.vcpus_core_ms))
    }

    /// The share of the node time enrolled that was reported.
    pub(crate) fn coverage(&self) -> Option<f64> {
        (self.enrolled_ms > 0).then(|| ratio(self.reported_ms, self.enrolled_ms).min(1.0))
    }
}

/// Where a chart's points fall: from minute `from` before `to`, each point `width` minutes
/// on multiples of it; peaks and percentiles from periods of `period` minutes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Grid {
    pub(crate) from: u32,
    pub(crate) to: u32,
    pub(crate) width: u32,
    pub(crate) period: u32,
}

impl Grid {
    /// The first point's start.
    pub(crate) fn first(&self) -> u32 {
        self.from - self.from % self.width
    }

    pub(crate) fn count(&self) -> usize {
        self.to
            .saturating_sub(self.first())
            .div_ceil(self.width)
            .max(1) as usize
    }

    /// How long point `i` spans within the range from `from_ms` to `to_ms`.
    pub(crate) fn point_ms(&self, i: usize, from_ms: u64, to_ms: u64) -> u64 {
        let minute = super::MINUTE_MS;
        let start = u64::from(self.first() + i as u32 * self.width) * minute;
        let end = start + u64::from(self.width) * minute;
        end.min(to_ms).saturating_sub(start.max(from_ms))
    }
}

/// The fleet's usage, or a pool's, over a range.
#[derive(Clone, Debug, Default)]
pub(crate) struct Fleet {
    /// Each point's sums, and its rows' first start and last end in minutes.
    pub(crate) points: Vec<(Sums, Option<(u32, u32)>)>,
    /// Over the whole range.
    pub(crate) total: Sums,
    /// The first minute with a row: the range's averages are over the time from it.
    pub(crate) since: Option<u32>,
    /// By start, the sums of each whole period of the grid's.
    periods: BTreeMap<u32, Sums>,
    /// Every pool a bucket read stood in, counted or not.
    pub(crate) pools: BTreeSet<String>,
    /// Usage by node ID, of the buckets counted.
    pub(crate) nodes: BTreeMap<String, NodeUse>,
    /// Waits per point, with its wait rows' first start and last end in minutes.
    pub(crate) wait_points: Vec<(Kinds, Option<(u32, u32)>)>,
    /// Waits across the range.
    pub(crate) waits: Kinds,
    /// Waits by lane; `None` holds those summed together past the most kept apart.
    pub(crate) lanes: BTreeMap<Option<String>, Kinds>,
}

/// A node's usage over a range.
#[derive(Clone, Debug, Default)]
pub(crate) struct NodeUse {
    pub(crate) sums: Sums,
    /// The busiest minute's share of CPU time busy.
    pub(crate) peak_minute: Option<f64>,
    /// The 95th percentile of its periods' shares of CPU time busy, once
    /// [`Fleet::finish`]ed, over periods longer than a minute.
    pub(crate) p95: Option<f64>,
    /// The whole period being summed: its start, and its busy and reported core-milliseconds.
    period: Option<(u32, u64, u64)>,
    /// One share of CPU time busy per whole period with CPU measured.
    means: Vec<f64>,
}

impl NodeUse {
    /// End the period being summed.
    fn close_period(&mut self) {
        if let Some((_, busy, total)) = self.period.take()
            && total > 0
        {
            self.means.push(ratio(busy, total));
        }
    }
}

/// The 95th percentile of `values`, nearest rank.
pub(crate) fn p95(mut values: Vec<f64>) -> Option<f64> {
    values.sort_by(f64::total_cmp);
    let at = (values.len() * 95).div_ceil(100).checked_sub(1)?;
    values.get(at).copied()
}

impl Fleet {
    pub(crate) fn new(grid: Grid) -> Fleet {
        Fleet {
            points: vec![(Sums::default(), None); grid.count()],
            wait_points: vec![(Kinds::default(), None); grid.count()],
            ..Fleet::default()
        }
    }

    /// Add `waits`, of `len` minutes from `start`, on `grid`: those of the work its placement
    /// or lane assigns to `pool`, or all of it (`None`).
    pub(crate) fn add_waits(
        &mut self,
        grid: Grid,
        start: u32,
        len: u32,
        waits: &Waits,
        pool: Option<&str>,
    ) {
        let i = (start.saturating_sub(grid.first()) / grid.width) as usize;
        for l in &waits.lanes {
            for p in &l.pools {
                if !self.pools.contains(p) {
                    self.pools.insert(p.clone());
                }
            }
            if pool.is_some_and(|p| !l.pools.iter().any(|q| q == p)) {
                continue;
            }
            self.waits.absorb(&l.kinds);
            self.lanes
                .entry(l.lane.clone())
                .or_default()
                .absorb(&l.kinds);
            if let Some((point, _)) = self.wait_points.get_mut(i) {
                point.absorb(&l.kinds);
            }
        }
        if let Some((_, span)) = self.wait_points.get_mut(i) {
            let (from, to) = span.unwrap_or((start, start + len));
            *span = Some((from.min(start), to.max(start + len)));
        }
    }

    /// Add `b`, node `id`'s bucket of `len` minutes from `start`, on `grid`, if it counts in
    /// `pool`, or the whole fleet's (`None`).
    pub(crate) fn add(
        &mut self,
        grid: Grid,
        start: u32,
        len: u32,
        id: &str,
        b: &Bucket,
        pool: Option<&str>,
    ) {
        let pools = b.standing.as_ref().and_then(|s| s.pools.as_ref());
        for p in pools.into_iter().flatten() {
            if !self.pools.contains(p) {
                self.pools.insert(p.clone());
            }
        }
        if pool.is_some_and(|p| !pools.is_some_and(|ps| ps.iter().any(|q| q == p))) {
            return;
        }
        self.total.add(b);
        let node = match self.nodes.get_mut(id) {
            Some(n) => n,
            None => self.nodes.entry(id.to_string()).or_default(),
        };
        node.sums.add(b);
        if let Some(c) = b.cpu.filter(|c| c.ms > 0) {
            let peak = f64::from(c.peak_minute) / 10_000.0;
            node.peak_minute = Some(node.peak_minute.map_or(peak, |p| p.max(peak)));
        }
        self.since = Some(self.since.map_or(start, |s| s.min(start)));
        // A period of the grid's whole within the range, of rows as long or shorter. Rows
        // come by period, so a node's period ends with the first row of a later one.
        let period = start - start % grid.period;
        let whole = len <= grid.period && period >= grid.from && period + grid.period <= grid.to;
        if whole && grid.period > 1 {
            if node.period.is_some_and(|(p, ..)| p != period) {
                node.close_period();
            }
            let (_, busy, total) = node.period.get_or_insert((period, 0, 0));
            if let Some(c) = b.cpu {
                *busy = busy.saturating_add(c.busy);
                *total = total.saturating_add(c.total);
            }
        }
        if whole {
            self.periods.entry(period).or_default().add(b);
        }
        let i = (start.saturating_sub(grid.first()) / grid.width) as usize;
        if let Some((sums, span)) = self.points.get_mut(i) {
            sums.add(b);
            let (from, to) = span.unwrap_or((start, start + len));
            *span = Some((from.min(start), to.max(start + len)));
        }
    }

    /// Work out each node's 95th percentile, once every bucket is added.
    pub(crate) fn finish(&mut self) {
        for node in self.nodes.values_mut() {
            node.close_period();
            node.p95 = p95(std::mem::take(&mut node.means));
        }
    }

    /// The share of CPU time busy in the busiest period, and the 95th percentile of the
    /// periods'.
    pub(crate) fn busiest(&self) -> Option<f64> {
        self.periods
            .values()
            .filter_map(Sums::busy)
            .reduce(f64::max)
    }

    pub(crate) fn p95(&self) -> Option<f64> {
        p95(self.periods.values().filter_map(Sums::busy).collect())
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::history::MINUTE_MS;
    use crate::history::bucket::{Admission, Cpu, Gauge, Mem, Nic, Standing};

    /// A minute of a node with `cpus` CPUs, `busy` of them busy, enrolled in `pools`, able to
    /// take placed work if `eligible`.
    fn minute(cpus: u64, busy: u64, pools: &[&str], eligible: bool) -> Bucket {
        let ms = MINUTE_MS;
        Bucket {
            ms,
            cpu: Some(Cpu {
                ms,
                total: cpus * ms,
                busy: busy * ms,
                peak_minute: (busy * 10_000 / cpus) as u16,
                ..Cpu::default()
            }),
            mem: Some(Mem {
                ms,
                used: 1024 * cpus * ms,
                least_available: 1024 * cpus,
                most_used: 1024 * cpus,
                total: 4096 * cpus * ms,
            }),
            cpus: Some(cpus as u32),
            mem_total_mib: Some(4096 * cpus),
            standing: Some(silent(cpus, pools, eligible, cpus * ms)),
            ..Bucket::default()
        }
    }

    fn silent(cpus: u64, pools: &[&str], eligible: bool, eligible_core_ms: u64) -> Standing {
        Standing {
            pools: Some(pools.iter().map(|p| p.to_string()).collect()),
            ms: MINUTE_MS,
            known_ms: MINUTE_MS,
            eligible_ms: if eligible { MINUTE_MS } else { 0 },
            core_ms: cpus * MINUTE_MS,
            eligible_core_ms: if eligible { eligible_core_ms } else { 0 },
        }
    }

    const GRID: Grid = Grid {
        from: 0,
        to: 4,
        width: 2,
        period: 1,
    };

    /// `rows` of a minute each, by their start, summed in `pool` on `grid`.
    fn sum(rows: &[(u32, Bucket)], pool: Option<&str>, grid: Grid) -> Fleet {
        let mut f = Fleet::new(grid);
        for (m, b) in rows {
            f.add(grid, *m, 1, "n", b, pool);
        }
        f
    }

    #[test]
    fn a_big_node_weighs_as_much_as_its_cpus_and_memory() {
        let r = [(0, minute(4, 4, &[], true)), (0, minute(60, 0, &[], true))];
        let f = sum(&r, None, GRID);
        assert_eq!(f.total.busy(), Some(4.0 / 64.0));
        assert_eq!(f.total.online_core_ms, 64 * MINUTE_MS);
        assert_eq!(f.total.mem_used * 4, f.total.mem_total);
        assert_eq!(f.total.least_available, Some(4096));
        assert_eq!(f.total.coverage(), Some(1.0));
    }

    #[test]
    fn a_resized_host_counts_each_size_for_its_time() {
        let mut b = Bucket::default();
        let sample = |total| crate::usage::Sample {
            at: Instant::now(),
            joined: true,
            span: Duration::from_secs(30),
            cpu: None,
            stall: None,
            disks: Box::default(),
            nics: Box::default(),
            mem_available_mib: Some(0),
            mem_total_mib: Some(total),
            cpus: None,
            admission: None,
            storage: None,
            health: None,
            relay: None,
        };
        b.add(&sample(64 * 1024), 0, 30_000);
        b.add(&sample(16 * 1024), 0, 30_000);
        let t = sum(&[(0, b)], None, GRID).total;
        assert_eq!(t.mem_used, t.mem_total);
    }

    #[test]
    fn commitment_counts_only_while_a_budget_is_known() {
        let sample = |cpus, budget, mib, mem_budget| crate::usage::Sample {
            at: Instant::now(),
            joined: true,
            span: Duration::from_secs(30),
            cpu: None,
            stall: None,
            disks: Box::default(),
            nics: Box::default(),
            mem_available_mib: None,
            mem_total_mib: None,
            cpus: None,
            admission: Some(vk_hub_proto::Admission {
                committed_mib: mib,
                budget_mib: mem_budget,
                running: 2,
                waiting: 1,
                committed_cpus: Some(cpus),
                cpu_budget: budget,
            }),
            storage: None,
            health: None,
            relay: None,
        };
        // Committed alike for both halves of the minute, a budget known for one.
        let mut b = Bucket::default();
        b.add(&sample(8, Some(8), 1024, Some(1024)), 0, 30_000);
        b.add(&sample(8, None, 1024, None), 0, 30_000);
        let t = sum(&[(0, b)], None, GRID).total;
        assert_eq!((t.vcpus_budgeted, t.vcpu_budget), (8 * 30_000, 8 * 30_000));
        assert_eq!(t.vcpus, 8 * MINUTE_MS);
        assert_eq!(
            (t.mem_committed_budgeted, t.mem_budget, t.mem_committed),
            (1024 * 30_000, 1024 * 30_000, 1024 * MINUTE_MS)
        );
        // Jobs add up.
        assert_eq!((t.running, t.waiting), (2 * MINUTE_MS, MINUTE_MS));
    }

    #[test]
    fn vcpus_per_core_cover_only_the_time_they_were_reported() {
        let committed = |vcpus: u64| Admission {
            ms: MINUTE_MS,
            cpus_committed: Some(Gauge {
                ms: MINUTE_MS,
                sum: vcpus * MINUTE_MS,
            }),
            ..Admission::default()
        };
        // 4 vCPUs on 8 measured cores, then a silent minute.
        let reporting = Bucket {
            admission: Some(committed(4)),
            ..minute(8, 0, &[], true)
        };
        let quiet = Bucket {
            standing: Some(silent(8, &[], true, 0)),
            ..Bucket::default()
        };
        // Without CPU measurements, the 2 vCPUs use the inventory's 4 cores.
        let unmeasured = Bucket {
            ms: MINUTE_MS,
            admission: Some(committed(2)),
            cpus: Some(4),
            ..Bucket::default()
        };
        // Without any CPU count, the 4 vCPUs count in neither part of the ratio.
        let uncounted = Bucket {
            ms: MINUTE_MS,
            admission: Some(committed(4)),
            ..Bucket::default()
        };
        let rows = [(0, reporting), (1, quiet), (0, unmeasured), (0, uncounted)];
        let t = sum(&rows, None, GRID).total;
        assert_eq!(t.vcpus, 10 * MINUTE_MS);
        assert_eq!(t.vcpus_core_ms, 12 * MINUTE_MS);
        assert_eq!(t.vcpus_per_core(), Some(0.5));
        assert_eq!(Sums::default().vcpus_per_core(), None);
    }

    #[test]
    fn vcpus_per_core_pair_each_sample_with_its_own_cpus() {
        let sample = |cores: Option<u32>, vcpus: Option<u32>| crate::usage::Sample {
            at: Instant::now(),
            joined: true,
            span: Duration::from_secs(30),
            disks: Box::new([]),
            nics: Box::new([]),
            mem_available_mib: None,
            mem_total_mib: None,
            cpu: Some(crate::usage::Cpu::default()),
            stall: None,
            cpus: cores,
            admission: Some(vk_hub_proto::Admission {
                committed_cpus: vcpus,
                ..vk_hub_proto::Admission::default()
            }),
            storage: None,
            health: None,
            relay: None,
        };
        // Half the minute on 4 cores with nothing committed, half on 8 with 4 vCPUs, then
        // 4 vCPUs on an unknown CPU count: 0.5 per core, not 4 over the minute's mean 6.
        let mut b = Bucket::default();
        b.add(&sample(Some(4), None), 0, 30_000);
        b.add(&sample(Some(8), Some(4)), 0, 30_000);
        b.add(&sample(None, Some(4)), 0, 30_000);
        b.close_minute();
        let b = Bucket::decode(&b.encode()).unwrap();
        let mut t = Sums::default();
        t.add(&b);
        assert_eq!(t.vcpus_per_core(), Some(0.5));

        // A period partly written without the pairing falls back to its mean CPUs.
        let mut older = b.clone();
        older.admission.as_mut().unwrap().per_core = None;
        let mut mixed = b.clone();
        mixed.absorb(&older);
        let mut t = Sums::default();
        t.add(&mixed);
        assert_eq!(t.vcpus_per_core(), Some(4.0 / 6.0));
    }

    #[test]
    fn a_node_offline_lowers_the_coverage_not_the_busy_share() {
        let mut r = vec![];
        for m in 0..4 {
            r.push((m, minute(4, 2, &[], true)));
            r.push((
                m,
                if m < 2 {
                    minute(4, 2, &[], true)
                } else {
                    // Enrolled, silent.
                    Bucket {
                        standing: Some(silent(4, &[], true, 0)),
                        ..Bucket::default()
                    }
                },
            ));
        }
        let f = sum(&r, None, GRID);
        assert_eq!(f.total.busy(), Some(0.5));
        assert_eq!(f.total.coverage(), Some(0.75));
        let [(first, _), (second, _)] = &f.points[..] else {
            panic!("{:?}", f.points);
        };
        assert_eq!(
            (first.coverage(), second.coverage()),
            (Some(1.0), Some(0.5))
        );
        // Online capacity is what reported; enrolled, all of it.
        assert_eq!(second.online_core_ms, 2 * 4 * MINUTE_MS);
        assert_eq!(second.enrolled_core_ms, 2 * 8 * MINUTE_MS);
    }

    #[test]
    fn each_family_counts_the_time_it_was_measured() {
        // Network alone measured.
        let b = Bucket {
            ms: MINUTE_MS,
            nics: vec![Nic {
                name: "eno1".into(),
                ms: MINUTE_MS,
                rx_bytes: 60_000,
                ..Nic::default()
            }],
            ..Bucket::default()
        };
        let t = sum(&[(0, b)], None, GRID).total;
        assert_eq!(
            (t.reported_ms, t.nic_ms, t.rx_bytes),
            (MINUTE_MS, MINUTE_MS, 60_000)
        );
        assert_eq!((t.cpu_ms, t.mem_ms, t.jobs_ms, t.disk_ms), (0, 0, 0, 0));
    }

    #[test]
    fn a_drained_node_reports_its_load_but_offers_no_capacity() {
        let r = [(0, minute(4, 1, &[], true)), (0, minute(4, 3, &[], false))];
        let t = sum(&r, None, GRID).total;
        assert_eq!(t.busy(), Some(0.5));
        assert_eq!(t.eligible_core_ms, 4 * MINUTE_MS);
        assert_eq!(t.online_core_ms, 8 * MINUTE_MS);
    }

    #[test]
    fn a_pool_counts_a_node_for_the_time_it_was_in_it() {
        // `a` in both pools; `b` moved from y to z after the first minute; `c` stands nowhere
        // known, `d` in sets of pools no longer kept apart.
        let mut d = minute(2, 2, &[], true);
        d.standing.as_mut().unwrap().pools = None;
        let r = [
            (0, minute(4, 4, &["x", "y"], true)),
            (0, minute(8, 0, &["y"], true)),
            (1, minute(4, 4, &["x", "y"], true)),
            (1, minute(8, 8, &["z"], true)),
            (
                1,
                Bucket {
                    standing: None,
                    ..minute(2, 2, &[], true)
                },
            ),
            (1, d),
        ];
        let y = sum(&r, Some("y"), GRID);
        assert_eq!(y.total.online_core_ms, (4 + 8 + 4) * MINUTE_MS);
        assert_eq!(y.total.busy_core_ms, 8 * MINUTE_MS);
        let z = sum(&r, Some("z"), GRID).total;
        assert_eq!(
            (z.online_core_ms, z.busy_core_ms),
            (8 * MINUTE_MS, 8 * MINUTE_MS)
        );
        assert_eq!(sum(&r, Some("x"), GRID).total.busy(), Some(1.0));
        let all = sum(&r, None, GRID).total;
        assert_eq!(all.online_core_ms, (4 + 8 + 4 + 8 + 2 + 2) * MINUTE_MS);
        // Every pool read, whichever was shown.
        let pools: Vec<_> = y.pools.iter().map(String::as_str).collect();
        assert_eq!(pools, ["x", "y", "z"]);
    }

    #[test]
    fn fleet_peaks_come_from_its_own_periods_not_from_node_peaks_added_up() {
        // Each node fully busy in a different minute.
        let r = [
            (0, minute(4, 4, &[], true)),
            (0, minute(4, 0, &[], true)),
            (1, minute(4, 0, &[], true)),
            (1, minute(4, 4, &[], true)),
            (2, minute(4, 1, &[], true)),
            (2, minute(4, 1, &[], true)),
        ];
        let mut f = Fleet::new(GRID);
        for (i, (m, b)) in r.iter().enumerate() {
            f.add(GRID, *m, 1, ["a", "b"][i % 2], b, None);
        }
        assert_eq!(f.busiest(), Some(0.5));
        assert_eq!(f.p95(), Some(0.5));
        // Each node's own: fully busy in its busiest minute.
        let nodes: Vec<_> = (f.nodes.iter())
            .map(|(id, n)| (id.as_str(), n.peak_minute, n.sums.busy()))
            .collect();
        assert_eq!(
            nodes,
            [
                ("a", Some(1.0), Some(5.0 / 12.0)),
                ("b", Some(1.0), Some(5.0 / 12.0))
            ]
        );
        assert_eq!(p95((1..=100).map(f64::from).collect()), Some(95.0));
        assert_eq!(p95(vec![]), None);
        // Over quarter hours, minutes count in theirs only when it is whole in the range.
        let grid = Grid {
            from: 0,
            to: 20,
            width: 15,
            period: 15,
        };
        let mut f = Fleet::new(grid);
        for m in 0..20 {
            f.add(
                grid,
                m,
                1,
                "n",
                &minute(4, if m < 15 { 1 } else { 4 }, &[], true),
                None,
            );
        }
        f.finish();
        assert_eq!((f.busiest(), f.p95()), (Some(0.25), Some(0.25)));
        assert_eq!(f.nodes["n"].p95, Some(0.25));
        // A node's quarter in two parts, idle 14 minutes, busy one, is one quarter.
        let grid = Grid {
            from: 0,
            to: 30,
            width: 15,
            period: 15,
        };
        let mut idle = Bucket::default();
        for _ in 0..14 {
            idle.absorb(&minute(4, 0, &["p"], true));
        }
        let busy = minute(4, 4, &["p", "q"], true);
        let mut f = Fleet::new(grid);
        f.add(grid, 0, 15, "n", &idle, Some("p"));
        f.add(grid, 0, 15, "n", &busy, Some("p"));
        f.finish();
        assert_eq!(f.nodes["n"].p95, Some(1.0 / 15.0));
    }
}
