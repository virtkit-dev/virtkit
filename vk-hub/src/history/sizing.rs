//! Reserved and sampled host memory of CI jobs, by node, day, pools, project and job name.
//!
//! A node lists its CI jobs among its workloads, each with its reservation, and sends each
//! measurement of what each one's processes hold on the host once. The hub follows each run —
//! a workload ID with one supervisor process — from the first listing that names its project
//! and job until a listing of every CI job leaves it out. The run ends where the node last
//! showed it running: a heartbeat after a listing of it, a figure or a measurement of it; it
//! counts on that day. Each measurement covers the
//! time since the one before, or since the run started, up to a little over the node's
//! measuring interval; a run never measured is counted, with none of its time covered. A run
//! that started before the hub did counts from its own start, the time before uncovered.
//! The runs a hub stop catches are lost, as are those that ended in minutes not yet written.
//!
//! Each day keeps, for each node, a row of the jobs of each [`Class`] that ended on it in
//! one set of pools: sums and a histogram of peaks against reservations, each adding exactly
//! into those of a longer period. Past [`MAX_CLASSES`] rows of a node in a day, its jobs of
//! further classes are summed together in one more row, of no pool. Rows are kept for
//! [`KEEP_DAYS`].

use std::collections::{BTreeMap, HashMap, VecDeque};

use vk_hub_proto::{MAX_WORKLOADS, MemMeasured, Workload, WorkloadKind};

use super::bucket::{Reader, Writer};

/// Inclusive upper bounds of a job's peak, in percent of its reservation, of the classes of
/// the histogram. The last class holds larger peaks.
pub(crate) const PEAKS: [u64; 13] = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 125, 150, 200];

/// The most classes a node's day keeps apart.
pub(crate) const MAX_CLASSES: usize = 256;

/// How many days, today's included, the rows are kept.
pub(crate) const KEEP_DAYS: u32 = 30;

/// The most bytes of a GitLab's host, a project's path or a job's name kept.
const MAX_TEXT: usize = 255;

/// How much more than the node's measuring interval a measurement may cover, in
/// milliseconds: a measurement waits for the node's next look at its workloads.
const SLACK_MS: u64 = 10_000;

const MIB: u64 = 1 << 20;

/// Jobs compared with each other: a project's jobs of one name on one GitLab, as each
/// pipeline runs it again. All empty for the jobs of the classes past [`MAX_CLASSES`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Class {
    /// The GitLab's host, as the job's page names it; empty where the node does not know it.
    pub(crate) server: String,
    pub(crate) project: String,
    pub(crate) job: String,
}

impl Class {
    /// The class of `w`, if it is a CI job naming its project and job.
    fn of(w: &Workload) -> Option<Class> {
        if w.kind != WorkloadKind::CiJob {
            return None;
        }
        let text = |s: Option<&str>| {
            let s = vk_hub_proto::display_safe(s?);
            (!s.is_empty()).then(|| cut(s))
        };
        let host = (w.job_url.as_deref())
            .and_then(|u| u.split_once("://"))
            .and_then(|(_, rest)| rest.split('/').next());
        Some(Class {
            server: text(host).unwrap_or_default(),
            project: text(w.project.as_deref())?,
            job: text(w.job_name.as_deref())?,
        })
    }

    /// Whether it sums the jobs of the classes past [`MAX_CLASSES`].
    pub(crate) fn is_rest(&self) -> bool {
        self.server.is_empty() && self.project.is_empty() && self.job.is_empty()
    }
}

/// `s` cut to [`MAX_TEXT`] bytes, on a character's boundary.
fn cut(mut s: String) -> String {
    if s.len() > MAX_TEXT {
        let mut end = MAX_TEXT;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// A job that ended.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Finished {
    pub(crate) class: Class,
    /// The pools of its node when its end was seen.
    pub(crate) pools: Vec<String>,
    pub(crate) reserved_mib: u64,
    pub(crate) cpus: u32,
    /// How long it ran, and how much of that its measurements cover, in milliseconds.
    pub(crate) ms: u64,
    pub(crate) covered_ms: u64,
    /// `None` if it was never measured.
    pub(crate) peak: Option<Peak>,
    /// Where it was last seen running, on the hub's wall clock in milliseconds.
    pub(crate) end_ms: u64,
}

/// What a job's measurements found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Peak {
    /// The most it held, and the mean of its measurements, in MiB, rounded up.
    pub(crate) peak_mib: u64,
    pub(crate) mean_mib: u64,
    /// The peak in thousandths of the reservation, rounded up.
    pub(crate) ratio: u64,
    /// The class of [`PEAKS`] it falls in.
    pub(crate) class: usize,
}

/// What a class's jobs came to over a period.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Sizes {
    /// The jobs, and those of them measured.
    pub(crate) jobs: u64,
    pub(crate) measured: u64,
    /// Sums over the jobs: MiB reserved, vCPUs, and milliseconds run and covered by
    /// measurements.
    pub(crate) reserved_mib: u64,
    pub(crate) cpus: u64,
    pub(crate) ms: u64,
    pub(crate) covered_ms: u64,
    /// Sums over the jobs measured: MiB reserved, peak and mean MiB held, and peaks in
    /// thousandths of reservations.
    pub(crate) measured_reserved_mib: u64,
    pub(crate) peak_mib: u64,
    pub(crate) mean_mib: u64,
    pub(crate) ratio_sum: u64,
    /// The highest peak of a job, in MiB and in thousandths of its reservation.
    pub(crate) peak_max_mib: u64,
    pub(crate) ratio_max: u64,
    /// The jobs measured by class of [`PEAKS`] of their peak.
    pub(crate) peaks: [u64; PEAKS.len() + 1],
}

fn plus(sum: &mut u64, n: u64) {
    *sum = sum.saturating_add(n);
}

impl Sizes {
    pub(crate) fn add(&mut self, f: &Finished) {
        plus(&mut self.jobs, 1);
        plus(&mut self.reserved_mib, f.reserved_mib);
        plus(&mut self.cpus, u64::from(f.cpus));
        plus(&mut self.ms, f.ms);
        plus(&mut self.covered_ms, f.covered_ms);
        let Some(p) = &f.peak else {
            return;
        };
        plus(&mut self.measured, 1);
        plus(&mut self.measured_reserved_mib, f.reserved_mib);
        plus(&mut self.peak_mib, p.peak_mib);
        plus(&mut self.mean_mib, p.mean_mib);
        plus(&mut self.ratio_sum, p.ratio);
        self.peak_max_mib = self.peak_max_mib.max(p.peak_mib);
        self.ratio_max = self.ratio_max.max(p.ratio);
        plus(&mut self.peaks[p.class.min(PEAKS.len())], 1);
    }

    pub(crate) fn absorb(&mut self, other: &Sizes) {
        for (sum, n) in [
            (&mut self.jobs, other.jobs),
            (&mut self.measured, other.measured),
            (&mut self.reserved_mib, other.reserved_mib),
            (&mut self.cpus, other.cpus),
            (&mut self.ms, other.ms),
            (&mut self.covered_ms, other.covered_ms),
            (&mut self.measured_reserved_mib, other.measured_reserved_mib),
            (&mut self.peak_mib, other.peak_mib),
            (&mut self.mean_mib, other.mean_mib),
            (&mut self.ratio_sum, other.ratio_sum),
        ] {
            plus(sum, n);
        }
        self.peak_max_mib = self.peak_max_mib.max(other.peak_max_mib);
        self.ratio_max = self.ratio_max.max(other.ratio_max);
        for (sum, n) in self.peaks.iter_mut().zip(other.peaks) {
            plus(sum, n);
        }
    }

    /// The upper bound, in percent, of the nearest-rank p95 class of the peaks: `Some(None)`
    /// past the last bound, `None` with no job measured.
    pub(crate) fn p95(&self) -> Option<Option<u64>> {
        let rank = self.measured.saturating_mul(95).div_ceil(100);
        if rank == 0 {
            return None;
        }
        let mut seen = 0u64;
        for (i, n) in self.peaks.iter().enumerate() {
            seen = seen.saturating_add(*n);
            if seen >= rank {
                return Some(PEAKS.get(i).copied());
            }
        }
        Some(None)
    }

    /// The share of the jobs' run time their measurements cover; `None` with no time.
    pub(crate) fn coverage(&self) -> Option<f64> {
        (self.ms > 0).then_some(self.covered_ms as f64 / self.ms as f64)
    }
}

/// The version of the rows and keys sizes are stored as.
const VERSION: u8 = 1;

impl Sizes {
    /// The row these sizes are stored as: a version byte, then LEB128 integers, the peaks'
    /// classes as their count and each.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut w = Writer(vec![VERSION]);
        w.ints(&[
            self.jobs,
            self.measured,
            self.reserved_mib,
            self.cpus,
            self.ms,
            self.covered_ms,
            self.measured_reserved_mib,
            self.peak_mib,
            self.mean_mib,
            self.ratio_sum,
            self.peak_max_mib,
            self.ratio_max,
        ]);
        w.int(self.peaks.len() as u64);
        w.ints(&self.peaks);
        w.0
    }

    /// The sizes `row` holds; `None` for a row of another version or cut short.
    pub(crate) fn decode(row: &[u8]) -> Option<Sizes> {
        let (&VERSION, rest) = row.split_first()? else {
            return None;
        };
        let mut r = Reader(rest);
        let [
            jobs,
            measured,
            reserved_mib,
            cpus,
            ms,
            covered_ms,
            measured_reserved_mib,
            peak_mib,
            mean_mib,
            ratio_sum,
            peak_max_mib,
            ratio_max,
        ] = r.ints()?;
        let mut peaks = [0; PEAKS.len() + 1];
        let n = usize::try_from(r.count()?).ok()?;
        for p in peaks.get_mut(..n)? {
            *p = r.int()?;
        }
        Some(Sizes {
            jobs,
            measured,
            reserved_mib,
            cpus,
            ms,
            covered_ms,
            measured_reserved_mib,
            peak_mib,
            mean_mib,
            ratio_sum,
            peak_max_mib,
            ratio_max,
            peaks,
        })
    }
}

/// The key, after its day and node, of the row of `class`'s jobs in `pools`: a version byte,
/// the pools as their count and each, then the GitLab, the project and the job.
pub(crate) fn key(pools: &[String], class: &Class) -> Vec<u8> {
    let mut w = Writer(vec![VERSION]);
    w.int(pools.len() as u64);
    for p in pools {
        w.str(p);
    }
    w.str(&class.server);
    w.str(&class.project);
    w.str(&class.job);
    w.0
}

/// The pools and class `key` names; `None` for a key of another version or cut short.
pub(crate) fn decode_key(key: &[u8]) -> Option<(Vec<String>, Class)> {
    let (&VERSION, rest) = key.split_first()? else {
        return None;
    };
    let mut r = Reader(rest);
    let pools = (0..r.count()?)
        .map(|_| r.str())
        .collect::<Option<Vec<String>>>()?;
    let class = Class {
        server: r.str()?,
        project: r.str()?,
        job: r.str()?,
    };
    r.0.is_empty().then_some((pools, class))
}

/// What tells one run in a job dir from the next: its supervisor and when it started.
type Run = (Option<u32>, Option<u64>);

/// A CI job running on a node, as followed so far. Times are on the hub's wall clock, in
/// milliseconds.
#[derive(Debug)]
struct Running {
    run: Run,
    class: Class,
    reserved_mib: u64,
    cpus: u32,
    start_ms: u64,
    /// When the node last showed it running.
    confirmed_ms: u64,
    /// Whether the node's last listing had it.
    listed: bool,
    /// When it was last measured.
    measured_ms: Option<u64>,
    measurements: u64,
    peak_bytes: u64,
    sum_bytes: u64,
    covered_ms: u64,
}

impl Running {
    /// The run of `w` of `class`, first listed at `at_ms`. It started when its node's clock
    /// says, unless that is after it was listed.
    fn of(w: &Workload, class: Class, reserved_mib: u64, at_ms: u64) -> Running {
        let start_ms = (w.started_at)
            .filter(|&s| s > 0)
            .map_or(at_ms, |s| s.saturating_mul(1000).min(at_ms));
        Running {
            run: (w.pid, w.started_at),
            class,
            reserved_mib,
            cpus: w.cpus.unwrap_or(0),
            start_ms,
            confirmed_ms: at_ms,
            listed: true,
            measured_ms: None,
            measurements: 0,
            peak_bytes: 0,
            sum_bytes: 0,
            covered_ms: 0,
        }
    }

    /// What it came to, ended where it was last shown running.
    fn finish(self) -> Finished {
        let ms = self.confirmed_ms.saturating_sub(self.start_ms).max(1);
        let reserved = u128::from(self.reserved_mib) * u128::from(MIB);
        let peak = (self.measurements > 0).then(|| {
            let bytes = u128::from(self.peak_bytes);
            Peak {
                peak_mib: self.peak_bytes.div_ceil(MIB),
                mean_mib: (self.sum_bytes / self.measurements).div_ceil(MIB),
                ratio: u64::try_from((bytes * 1000).div_ceil(reserved.max(1))).unwrap_or(u64::MAX),
                class: PEAKS.partition_point(|&pct| bytes * 100 > reserved * u128::from(pct)),
            }
        });
        Finished {
            class: self.class,
            pools: Vec::new(),
            reserved_mib: self.reserved_mib,
            cpus: self.cpus,
            ms,
            covered_ms: self.covered_ms.min(ms),
            peak,
            end_ms: self.confirmed_ms,
        }
    }
}

/// A node's CI jobs: those running, and the runs that ended lately, so a run listed again
/// after its end is not counted twice.
#[derive(Debug, Default)]
struct Node {
    running: HashMap<String, Running>,
    ended: VecDeque<(String, Run)>,
}

impl Node {
    /// End job `id`, adding what it came to to `ended`.
    fn end(&mut self, id: &str, ended: &mut Vec<Finished>) {
        let Some(job) = self.running.remove(id) else {
            return;
        };
        if self.ended.len() >= MAX_WORKLOADS {
            self.ended.pop_front();
        }
        self.ended.push_back((id.to_string(), job.run));
        ended.push(job.finish());
    }
}

/// The CI jobs running on each node, by node ID, then by workload ID.
#[derive(Debug, Default)]
pub(crate) struct Jobs {
    nodes: HashMap<String, Node>,
}

impl Jobs {
    /// Note `workloads`, which node `node_id` listed at `at_ms` — every CI job it runs if
    /// `whole` — and return those of its jobs that ended: the runs a later one took the
    /// directory of, and if `whole`, those no longer listed. A run listed without its project,
    /// job or reservation runs on as first listed, and is not followed until it is listed
    /// with them. Past [`MAX_WORKLOADS`] runs, those not listed that were last shown running
    /// longest ago end.
    pub(crate) fn listed(
        &mut self,
        node_id: &str,
        workloads: &[Workload],
        whole: bool,
        at_ms: u64,
    ) -> Vec<Finished> {
        let whole = whole && workloads.len() <= MAX_WORKLOADS;
        let listed: HashMap<&str, &Workload> = (workloads.iter())
            .take(MAX_WORKLOADS)
            .filter(|w| w.kind == WorkloadKind::CiJob && vk_hub_proto::is_workload_id(&w.id))
            .map(|w| (w.id.as_str(), w))
            .collect();
        let node = self.nodes.entry(node_id.to_string()).or_default();
        let mut ended = Vec::new();
        let gone: Vec<String> = (node.running.iter())
            .filter(|(id, job)| match listed.get(id.as_str()) {
                Some(w) => job.run != (w.pid, w.started_at),
                None => whole,
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in gone {
            node.end(&id, &mut ended);
        }
        for (id, job) in node.running.iter_mut() {
            job.listed = listed.contains_key(id.as_str());
        }
        for (id, w) in &listed {
            if let Some(job) = node.running.get_mut(*id) {
                job.confirmed_ms = job.confirmed_ms.max(at_ms);
                // Its reservation as admission holds it now.
                if let Some(m) = w.mem_reserved_mib.filter(|&m| m > 0) {
                    job.reserved_mib = m;
                }
                continue;
            }
            let run = (w.pid, w.started_at);
            if node.ended.iter().any(|(i, r)| i == id && *r == run) {
                continue;
            }
            let reserved = w.mem_reserved_mib.filter(|&m| m > 0);
            if let (Some(class), Some(reserved)) = (Class::of(w), reserved) {
                let job = Running::of(w, class, reserved, at_ms);
                node.running.insert(id.to_string(), job);
            }
        }
        while node.running.len() > MAX_WORKLOADS {
            let oldest = (node.running.iter())
                .filter(|(id, _)| !listed.contains_key(id.as_str()))
                .min_by_key(|(_, j)| j.confirmed_ms)
                .map(|(id, _)| id.clone());
            let Some(id) = oldest else {
                break;
            };
            node.end(&id, &mut ended);
        }
        if node.running.is_empty() && node.ended.is_empty() {
            self.nodes.remove(node_id);
        }
        ended
    }

    /// Note what node `node_id`'s heartbeat at `at_ms` says of its jobs: each its last
    /// listing had — a node sends a changed listing before the heartbeat it is for — or with a
    /// figure in `figures` runs, and each in `measured` held so much, in bytes. A measurement
    /// covers the time since the one before, or since the run started, up to the node's
    /// measuring interval and [`SLACK_MS`].
    pub(crate) fn heartbeat(
        &mut self,
        node_id: &str,
        figures: &BTreeMap<String, u64>,
        measured: Option<&MemMeasured>,
        at_ms: u64,
    ) {
        let Some(node) = self.nodes.get_mut(node_id) else {
            return;
        };
        for job in node.running.values_mut().filter(|j| j.listed) {
            job.confirmed_ms = job.confirmed_ms.max(at_ms);
        }
        for id in figures.keys() {
            if let Some(job) = node.running.get_mut(id) {
                job.confirmed_ms = job.confirmed_ms.max(at_ms);
            }
        }
        let Some(measured) = measured else {
            return;
        };
        let most = u64::from(measured.every_secs)
            .saturating_mul(1000)
            .saturating_add(SLACK_MS);
        for (id, &bytes) in &measured.bytes {
            let Some(job) = node.running.get_mut(id) else {
                continue;
            };
            let since = at_ms.saturating_sub(job.measured_ms.unwrap_or(job.start_ms));
            job.covered_ms = job.covered_ms.saturating_add(since.min(most));
            job.measured_ms = Some(at_ms);
            job.confirmed_ms = job.confirmed_ms.max(at_ms);
            job.measurements += 1;
            job.peak_bytes = job.peak_bytes.max(bytes);
            job.sum_bytes = job.sum_bytes.saturating_add(bytes);
        }
    }

    /// Stop following node `node_id`'s jobs.
    pub(crate) fn forget(&mut self, node_id: &str) {
        self.nodes.remove(node_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;

    /// CI job `n` of project `acme/web`'s job `test` on gitlab.example.com, reserving 4 GiB
    /// on 2 vCPUs, its supervisor pid `100 + n` started at second 1000.
    fn job(n: u32) -> Workload {
        Workload {
            id: format!("{n:016x}"),
            kind: WorkloadKind::CiJob,
            state_dir: format!("/var/lib/vk/jobs/{n}"),
            label: Some("rust:1.90".into()),
            project: Some("acme/web".into()),
            job_name: Some("test".into()),
            job_id: Some(n.to_string()),
            workspace: None,
            environment: None,
            pid: Some(100 + n),
            cpus: Some(2),
            mem_reserved_mib: Some(4096),
            started_at: Some(1000),
            ssh_alias: None,
            guest_workspace: None,
            job_url: Some(format!("https://gitlab.example.com/acme/web/-/jobs/{n}")),
            name: None,
        }
    }

    fn ids(pairs: &[(u32, u64)]) -> BTreeMap<String, u64> {
        pairs
            .iter()
            .map(|(n, b)| (format!("{n:016x}"), *b))
            .collect()
    }

    /// A heartbeat at `at_ms` measuring `pairs`, of a node measuring every 30 s.
    fn measure(jobs: &mut Jobs, pairs: &[(u32, u64)], at_ms: u64) {
        let measured = MemMeasured {
            every_secs: 30,
            bytes: ids(pairs),
        };
        jobs.heartbeat("n", &ids(pairs), Some(&measured), at_ms);
    }

    const T: u64 = 1_000_000;

    #[test]
    fn a_job_s_peak_mean_and_coverage_come_from_its_measurements_and_it_ends_once() {
        let mut jobs = Jobs::default();
        let at = |s: u64| T + s * 1000;
        assert!(jobs.listed("n", &[job(1), job(2)], true, at(0)).is_empty());
        // Measured as it appears, then every 30 s but for a gap of 90 s that counts 40.
        for (s, gib) in [(1, 1), (31, 3), (61, 2), (151, 2)] {
            measure(&mut jobs, &[(1, gib * GIB)], at(s));
        }
        // Figures repeated between measurements count no measurement, only that it runs.
        jobs.heartbeat("n", &ids(&[(1, 2 * GIB), (2, GIB)]), None, at(156));
        let ended = jobs.listed("n", &[job(2)], true, at(200));
        assert_eq!(
            ended,
            [Finished {
                class: Class {
                    server: "gitlab.example.com".into(),
                    project: "acme/web".into(),
                    job: "test".into(),
                },
                pools: Vec::new(),
                reserved_mib: 4096,
                cpus: 2,
                // Ended at its last figure.
                ms: 156_000,
                covered_ms: 1000 + 30_000 + 30_000 + 40_000,
                peak: Some(Peak {
                    peak_mib: 3072,
                    mean_mib: 2048,
                    ratio: 750,
                    class: 7,
                }),
                end_ms: at(156),
            }]
        );
        // Ended once; one never measured is counted, uncovered, until the last heartbeat
        // after a listing of it.
        assert!(jobs.listed("n", &[job(2)], true, at(205)).is_empty());
        jobs.heartbeat("n", &BTreeMap::new(), None, at(208));
        let ended = jobs.listed("n", &[], true, at(210));
        assert_eq!((ended[0].peak.as_ref(), ended[0].covered_ms), (None, 0));
        assert_eq!(ended[0].ms, 208_000);
    }

    #[test]
    fn a_partial_list_or_missing_names_end_nothing_and_a_run_ends_once() {
        let mut jobs = Jobs::default();
        jobs.listed("n", &[job(1)], true, T);
        measure(&mut jobs, &[(1, GIB)], T + 5000);
        assert!(jobs.listed("n", &[], false, T + 6000).is_empty());
        // Listed without its name: the same run runs on.
        let nameless = Workload {
            job_name: None,
            ..job(1)
        };
        assert!(jobs.listed("n", &[nameless], true, T + 7000).is_empty());
        measure(&mut jobs, &[(1, 2 * GIB)], T + 35_000);
        // Another run in the same directory ends it.
        let later = Workload {
            pid: Some(999),
            ..job(1)
        };
        let ended = jobs.listed("n", std::slice::from_ref(&later), true, T + 40_000);
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].peak.as_ref().unwrap().peak_mib, 2048);
        // Ended, the first run listed again is not followed again.
        let ended = jobs.listed("n", &[job(1)], true, T + 45_000);
        assert_eq!(ended.len(), 1, "the later run ended");
        assert!(jobs.listed("n", &[], true, T + 50_000).is_empty());
    }

    #[test]
    fn a_job_first_listed_late_counts_from_its_own_start() {
        let mut jobs = Jobs::default();
        // Started at second 1000, first listed at 1060.
        jobs.listed("n", &[job(1)], true, 1_060_000);
        measure(&mut jobs, &[(1, GIB)], 1_065_000);
        let ended = jobs.listed("n", &[], true, 1_120_000);
        // Covered: the measuring interval and its slack before the one measurement.
        assert_eq!((ended[0].ms, ended[0].covered_ms), (65_000, 40_000));
        // A start after it was listed, off the node's clock, is not taken.
        let ahead = Workload {
            started_at: Some(2000),
            ..job(2)
        };
        jobs.listed("n", &[ahead], true, 1_200_000);
        measure(&mut jobs, &[(2, GIB)], 1_205_000);
        let ended = jobs.listed("n", &[], true, 1_210_000);
        assert_eq!(ended[0].ms, 5000);
    }

    #[test]
    fn only_ci_jobs_naming_their_project_job_and_reservation_are_followed() {
        let mut jobs = Jobs::default();
        let run = Workload {
            kind: WorkloadKind::Run,
            ..job(1)
        };
        let nameless = Workload {
            job_name: None,
            ..job(2)
        };
        let unreserved = Workload {
            mem_reserved_mib: None,
            ..job(3)
        };
        let bad_id = Workload {
            id: "nothex".into(),
            ..job(4)
        };
        jobs.listed("n", &[run, nameless, unreserved, bad_id], true, T);
        assert!(jobs.nodes.is_empty());
        let long = Workload {
            project: Some("é".repeat(200)),
            job_url: None,
            ..job(5)
        };
        jobs.listed("n", &[long], true, T);
        let ended = jobs.listed("n", &[], true, T + 1000);
        assert_eq!(ended[0].class.project, "é".repeat(127));
        assert_eq!(ended[0].class.server, "");
        jobs.listed("n", &[job(6)], true, T);
        jobs.forget("n");
        assert!(jobs.nodes.is_empty());
    }

    #[test]
    fn past_the_most_runs_those_last_seen_longest_ago_end() {
        let mut jobs = Jobs::default();
        let many: Vec<Workload> = (0..MAX_WORKLOADS as u32).map(job).collect();
        jobs.listed("n", &many, false, T);
        let newer: Vec<Workload> = (1000..1002).map(job).collect();
        let ended = jobs.listed("n", &newer, false, T + 1000);
        assert_eq!(ended.len(), 2);
        assert_eq!(jobs.nodes["n"].running.len(), MAX_WORKLOADS);
    }

    #[test]
    fn a_peak_just_past_a_bound_counts_past_it() {
        let mut jobs = Jobs::default();
        let one = Workload {
            mem_reserved_mib: Some(1024),
            ..job(1)
        };
        jobs.listed("n", std::slice::from_ref(&one), true, T);
        measure(&mut jobs, &[(1, 1025 << 20)], T + 1000);
        let ended = jobs.listed("n", &[], true, T + 2000);
        let peak = ended[0].peak.clone().unwrap();
        assert_eq!((peak.class, peak.ratio), (10, 1001));
        jobs.listed(
            "n",
            &[Workload {
                pid: Some(7),
                ..one
            }],
            true,
            T + 3000,
        );
        measure(&mut jobs, &[(1, 1024 << 20)], T + 4000);
        let ended = jobs.listed("n", &[], true, T + 5000);
        assert_eq!(ended[0].peak.as_ref().unwrap().class, 9);
    }

    fn finished(peak_pct: u64) -> Finished {
        Finished {
            class: Class::default(),
            pools: Vec::new(),
            reserved_mib: 1000,
            cpus: 2,
            ms: 60_000,
            covered_ms: 30_000,
            end_ms: 0,
            peak: Some(Peak {
                peak_mib: peak_pct * 10,
                mean_mib: peak_pct * 5,
                ratio: peak_pct * 10,
                class: PEAKS.partition_point(|&p| peak_pct > p),
            }),
        }
    }

    #[test]
    fn sizes_merge_exactly_in_any_order_and_round_trip_their_row() {
        let peaks = [5, 10, 11, 42, 60, 99, 100, 101, 130, 199, 250, 30, 30, 30];
        let mut all = Sizes::default();
        let (mut a, mut b) = (Sizes::default(), Sizes::default());
        for (i, p) in peaks.iter().enumerate() {
            all.add(&finished(*p));
            if i % 2 == 0 { &mut a } else { &mut b }.add(&finished(*p));
        }
        let unmeasured = Finished {
            peak: None,
            covered_ms: 0,
            ..finished(0)
        };
        all.add(&unmeasured);
        b.add(&unmeasured);
        let mut ab = a.clone();
        ab.absorb(&b);
        let mut ba = b.clone();
        ba.absorb(&a);
        assert_eq!(ab, all);
        assert_eq!(ba, all);
        assert_eq!(all.peaks[..3], [2, 1, 3]);
        assert_eq!(all.peaks[PEAKS.len()], 1);
        assert_eq!((all.jobs, all.measured), (15, 14));
        assert_eq!((all.peak_max_mib, all.ratio_max), (2500, 2500));
        assert_eq!(
            (all.reserved_mib, all.measured_reserved_mib),
            (15_000, 14_000)
        );
        assert_eq!(all.coverage(), Some(14.0 * 30.0 / (15.0 * 60.0)));
        assert_eq!(Sizes::decode(&all.encode()), Some(all.clone()));
        let row = all.encode();
        assert_eq!(Sizes::decode(&row[..row.len() - 1]), None);
        assert_eq!(Sizes::decode(&[2]), None);
        let pools = ["big".to_string(), "linux".to_string()];
        let class = Class {
            server: "gitlab.example.com".into(),
            project: "acme/web".into(),
            job: "test 1/2".into(),
        };
        let k = key(&pools, &class);
        assert_eq!(decode_key(&k), Some((pools.to_vec(), class)));
        assert_eq!(decode_key(&k[..k.len() - 1]), None);
    }

    #[test]
    fn the_p95_peak_is_its_class_s_bound_among_the_jobs_measured() {
        let mut s = Sizes::default();
        assert_eq!(s.p95(), None);
        for _ in 0..19 {
            s.add(&finished(45));
        }
        s.add(&finished(300));
        assert_eq!(s.p95(), Some(Some(50)));
        s.add(&Finished {
            peak: None,
            ..finished(0)
        });
        assert_eq!(s.p95(), Some(Some(50)));
        s.add(&finished(300));
        assert_eq!(s.p95(), Some(None));
    }
}
