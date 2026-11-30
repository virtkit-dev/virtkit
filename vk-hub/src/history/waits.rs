//! How long CI work waited to be placed, and why: per lane and the pools its work may go to,
//! the milliseconds work waited by [`Reason`], how much was placed or ran out of time, the
//! longest wait seen, and how long each wait that ended had lasted.
//!
//! Queued jobs and the requests runners make for room are counted apart: a runner may ask for
//! room before it knows of a job, so its requests wait whenever the fleet is full. Sums add
//! exactly into those of a longer period, as a node's usage does ([`super::bucket`]).

use super::bucket::{Reader, Writer};

/// Why work waits, as the history counts it: what the scheduler said, in a few stable classes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Reason {
    /// No node it may use had enough memory, vCPUs or job storage free.
    Memory,
    Cpus,
    Disk,
    /// No node it may use takes placed work now, or work this large.
    NoNode,
    /// Its lane, relay, runner or the nodes held their most work, or the room left is kept
    /// for production.
    Limit,
    /// Other work went first, or its runner waits for its turn to ask.
    Turn,
    Other,
}

impl Reason {
    /// In the order rows hold them.
    pub(crate) const ALL: [Reason; 7] = [
        Reason::Memory,
        Reason::Cpus,
        Reason::Disk,
        Reason::NoNode,
        Reason::Limit,
        Reason::Turn,
        Reason::Other,
    ];

    /// Whether work waiting for it waits for capacity the nodes lack.
    pub(crate) fn capacity(self) -> bool {
        matches!(
            self,
            Reason::Memory | Reason::Cpus | Reason::Disk | Reason::NoNode
        )
    }

    /// How a chart's legend names it.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Reason::Memory => "insufficient free memory",
            Reason::Cpus => "insufficient free vCPUs",
            Reason::Disk => "insufficient free job storage",
            Reason::NoNode => "no node available",
            Reason::Limit => "job limits",
            Reason::Turn => "waiting its turn",
            Reason::Other => "other",
        }
    }
}

/// Inclusive upper bounds in seconds of the classes ended waits are counted in; longer waits
/// count in one more.
pub(crate) const WAITED: [u64; 10] = [10, 30, 60, 120, 300, 600, 1200, 1800, 3600, 7200];

/// What one kind of work waiting came to over a period.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Kind {
    /// Milliseconds waited, summed over the work waiting, by [`Reason::ALL`].
    pub(crate) ms: [u64; Reason::ALL.len()],
    /// Waits ended by placing the work, and by its running out of time to be placed.
    pub(crate) placed: u64,
    pub(crate) timed_out: u64,
    /// The longest wait seen, ended or not.
    pub(crate) longest_ms: u64,
    /// Ended waits by class of [`WAITED`], the longer last.
    pub(crate) waited: [u64; WAITED.len() + 1],
    /// Count of ended waits with known durations, their total and their maximum (milliseconds).
    /// Legacy minutes and rollups count ended waits but omit these durations.
    pub(crate) exact: u64,
    pub(crate) exact_ms: u64,
    pub(crate) longest_ended_ms: u64,
}

fn plus(sum: &mut u64, n: u64) {
    *sum = sum.saturating_add(n);
}

impl Kind {
    pub(crate) fn absorb(&mut self, other: &Kind) {
        for (sum, n) in self.ms.iter_mut().zip(other.ms) {
            plus(sum, n);
        }
        plus(&mut self.placed, other.placed);
        plus(&mut self.timed_out, other.timed_out);
        self.longest_ms = self.longest_ms.max(other.longest_ms);
        for (sum, n) in self.waited.iter_mut().zip(other.waited) {
            plus(sum, n);
        }
        plus(&mut self.exact, other.exact);
        plus(&mut self.exact_ms, other.exact_ms);
        self.longest_ended_ms = self.longest_ended_ms.max(other.longest_ended_ms);
    }

    /// Count a wait of `ms` ended.
    pub(crate) fn ended(&mut self, ms: u64, placed: bool) {
        plus(
            if placed {
                &mut self.placed
            } else {
                &mut self.timed_out
            },
            1,
        );
        self.longest_ms = self.longest_ms.max(ms);
        let at = WAITED.partition_point(|&secs| secs * 1000 < ms);
        plus(&mut self.waited[at], 1);
        plus(&mut self.exact, 1);
        plus(&mut self.exact_ms, ms);
        self.longest_ended_ms = self.longest_ended_ms.max(ms);
    }

    /// Mean and maximum duration in milliseconds when at least one wait ended and all
    /// durations are known.
    #[cfg(test)]
    pub(crate) fn ended_ms(&self) -> Option<(f64, u64)> {
        let n = self.ended_count();
        (n > 0 && self.exact == n).then(|| (self.exact_ms as f64 / n as f64, self.longest_ended_ms))
    }

    /// Milliseconds waited for any reason.
    pub(crate) fn total_ms(&self) -> u64 {
        self.ms.iter().fold(0, |a, &n| a.saturating_add(n))
    }

    /// Milliseconds waited for capacity the nodes lack ([`Reason::capacity`]).
    pub(crate) fn capacity_ms(&self) -> u64 {
        (Reason::ALL.iter().zip(self.ms))
            .filter(|(r, _)| r.capacity())
            .fold(0, |a, (_, n)| a.saturating_add(n))
    }

    /// How many waits ended.
    pub(crate) fn ended_count(&self) -> u64 {
        self.waited.iter().fold(0, |a, &n| a.saturating_add(n))
    }

    /// The upper bound in seconds of the class of the 95th percentile of ended waits, nearest
    /// rank: `Some(None)` past the last bound, `None` with none ended.
    pub(crate) fn p95(&self) -> Option<Option<u64>> {
        let rank = self.ended_count().saturating_mul(95).div_ceil(100);
        if rank == 0 {
            return None;
        }
        let mut seen = 0u64;
        for (i, n) in self.waited.iter().enumerate() {
            seen = seen.saturating_add(*n);
            if seen >= rank {
                return Some(WAITED.get(i).copied());
            }
        }
        Some(None)
    }
}

/// Queued jobs' waits and runners' requests'.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Kinds {
    pub(crate) jobs: Kind,
    pub(crate) requests: Kind,
}

impl Kinds {
    pub(crate) fn absorb(&mut self, other: &Kinds) {
        self.jobs.absorb(&other.jobs);
        self.requests.absorb(&other.requests);
    }

    pub(crate) fn kind(&mut self, request: bool) -> &mut Kind {
        if request {
            &mut self.requests
        } else {
            &mut self.jobs
        }
    }
}

/// Where work may go.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) enum Scope {
    /// Any node.
    #[default]
    Any,
    /// The nodes of the pools listed.
    Pools,
    /// No node: its lane selects none.
    Nothing,
    /// Nodes selected otherwise: some by node, past [`MAX_POOLS`] pools, or by a lane gone. The
    /// pools listed are those named, if no more than [`MAX_POOLS`].
    Other,
}

/// What one lane's work waiting to go somewhere came to over a period.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Lane {
    /// The lane, as [`crate::policy::LaneId::param`] names it; `None` for the lanes and places
    /// past [`MAX_LANES`] in a period, summed together.
    pub(crate) lane: Option<String>,
    pub(crate) scope: Scope,
    /// Counted in each pool's waits.
    pub(crate) pools: Vec<String>,
    pub(crate) kinds: Kinds,
}

/// The most lanes and places a period keeps apart.
pub(crate) const MAX_LANES: usize = 32;

/// The most pools an entry names.
pub(crate) const MAX_POOLS: usize = 8;

/// Every lane's waits over a period.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Waits {
    pub(crate) lanes: Vec<Lane>,
}

impl Waits {
    pub(crate) fn is_empty(&self) -> bool {
        self.lanes.is_empty()
    }

    /// The entry of `lane`'s work that may go to `scope` and `pools`; past [`MAX_LANES`], the
    /// one of the lanes past it.
    pub(crate) fn entry(&mut self, lane: &str, scope: Scope, pools: &[String]) -> &mut Kinds {
        let at = self.slot(lane, scope, pools);
        &mut self.lanes[at].kinds
    }

    /// Where [`Waits::entry`] is, added if absent.
    fn slot(&mut self, lane: &str, scope: Scope, pools: &[String]) -> usize {
        match (self.lanes.iter())
            .position(|l| l.lane.as_deref() == Some(lane) && l.scope == scope && l.pools == pools)
        {
            Some(at) => at,
            None if self.lanes.iter().filter(|l| l.lane.is_some()).count() < MAX_LANES => {
                self.lanes.push(Lane {
                    lane: Some(lane.to_string()),
                    scope,
                    pools: pools.to_vec(),
                    kinds: Kinds::default(),
                });
                self.lanes.len() - 1
            }
            None => self.rest(),
        }
    }

    /// Where the entry of the lanes past [`MAX_LANES`] is, added if absent.
    fn rest(&mut self) -> usize {
        match self.lanes.iter().position(|l| l.lane.is_none()) {
            Some(at) => at,
            None => {
                self.lanes.push(Lane::default());
                self.lanes.len() - 1
            }
        }
    }

    /// Add `other`, a period's of the same or a later time.
    pub(crate) fn absorb(&mut self, other: &Waits) {
        for l in &other.lanes {
            let kinds = match &l.lane {
                Some(lane) => self.entry(lane, l.scope, &l.pools),
                None => {
                    let at = self.rest();
                    &mut self.lanes[at].kinds
                }
            };
            kinds.absorb(&l.kinds);
        }
    }
}

/// Every lane's waits since the hub started, for the metrics endpoint, each interval counted
/// whole, however many minutes the history drops. An entry keeps its place once it has one, so
/// each of its sums only grows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Totals {
    pub(crate) waits: Waits,
}

impl Totals {
    /// Wait totals for this lane, scope, pools and work kind.
    pub(crate) fn kind(&mut self, work: &super::Work) -> &mut Kind {
        let at = self.waits.slot(&work.lane, work.scope, &work.pools);
        self.waits.lanes[at].kinds.kind(work.request)
    }

    /// Count a wait of `work` of `ms` ended.
    pub(crate) fn ended(&mut self, work: &super::Work, ms: u64, placed: bool) {
        self.kind(work).ended(ms, placed);
    }
}

/// The version of the row waits are stored as.
const VERSION: u8 = 1;

#[cfg(test)]
thread_local! {
    /// Write rows without the [`ENDED`] extension.
    static LEGACY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Use the 0.122 row format for writes during `f`.
#[cfg(test)]
pub(crate) fn as_0_122<T>(f: impl FnOnce() -> T) -> T {
    LEGACY.set(true);
    let out = f();
    LEGACY.set(false);
    out
}

/// Extension tag for each kind's [`Kind::exact`], [`Kind::exact_ms`] and
/// [`Kind::longest_ended_ms`]. Older hubs stop after the lanes, so appending the extension
/// preserves the row version and lane encoding.
const ENDED: u64 = 1;

impl Waits {
    /// The row these waits are stored as: a version byte, then LEB128 integers, a string or
    /// list as its length and items; a lane as 0 for those past [`MAX_LANES`], or 1 and its
    /// name.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut w = Writer(vec![VERSION]);
        w.int(self.lanes.len() as u64);
        for l in &self.lanes {
            match &l.lane {
                Some(lane) => {
                    w.int(1);
                    w.str(lane);
                }
                None => w.int(0),
            }
            w.int(l.scope as u64);
            w.int(l.pools.len() as u64);
            for p in &l.pools {
                w.str(p);
            }
            for k in [&l.kinds.jobs, &l.kinds.requests] {
                w.int(k.ms.len() as u64);
                w.ints(&k.ms);
                w.ints(&[k.placed, k.timed_out, k.longest_ms]);
                w.int(k.waited.len() as u64);
                w.ints(&k.waited);
            }
        }
        // A tag and byte length let readers skip unknown extensions.
        #[cfg(test)]
        if LEGACY.get() {
            return w.0;
        }
        let mut ended = Writer(Vec::new());
        for l in &self.lanes {
            for k in [&l.kinds.jobs, &l.kinds.requests] {
                ended.ints(&[k.exact, k.exact_ms, k.longest_ended_ms]);
            }
        }
        w.int(ENDED);
        w.int(ended.0.len() as u64);
        w.0.extend_from_slice(&ended.0);
        w.0
    }

    /// The waits `row` holds; `None` for a row of another version or cut short.
    pub(crate) fn decode(row: &[u8]) -> Option<Waits> {
        let (&VERSION, rest) = row.split_first()? else {
            return None;
        };
        let mut r = Reader(rest);
        let mut waits = Waits::default();
        for _ in 0..r.count()? {
            let lane = match r.int()? {
                0 => None,
                1 => Some(r.str()?),
                _ => return None,
            };
            let scope = match r.int()? {
                0 => Scope::Any,
                1 => Scope::Pools,
                2 => Scope::Nothing,
                3 => Scope::Other,
                _ => return None,
            };
            let count = r.count()?;
            if count > MAX_POOLS as u64 {
                return None;
            }
            let pools = (0..count)
                .map(|_| r.str().filter(|p| crate::store::valid_name(p)))
                .collect::<Option<Vec<String>>>()?;
            let mut kinds = Kinds::default();
            for k in [&mut kinds.jobs, &mut kinds.requests] {
                // Fewer than this reader knows read as none of the rest.
                list(&mut r, &mut k.ms)?;
                [k.placed, k.timed_out, k.longest_ms] = r.ints()?;
                list(&mut r, &mut k.waited)?;
            }
            waits.lanes.push(Lane {
                lane,
                scope,
                pools,
                kinds,
            });
        }
        // Keep the base lanes and discard all exact durations if an extension fails to decode.
        if waits.extend(r).is_none() {
            for l in &mut waits.lanes {
                for k in [&mut l.kinds.jobs, &mut l.kinds.requests] {
                    (k.exact, k.exact_ms, k.longest_ended_ms) = (0, 0, 0);
                }
            }
        }
        Some(waits)
    }

    fn extend(&mut self, mut r: Reader<'_>) -> Option<()> {
        while !r.0.is_empty() {
            let tag = r.int()?;
            let len = usize::try_from(r.count()?).ok()?;
            let (body, rest) = r.0.split_at(len);
            r.0 = rest;
            if tag != ENDED {
                continue;
            }
            let mut e = Reader(body);
            for l in &mut self.lanes {
                for k in [&mut l.kinds.jobs, &mut l.kinds.requests] {
                    [k.exact, k.exact_ms, k.longest_ended_ms] = e.ints()?;
                }
            }
        }
        Some(())
    }
}

/// Read a list of integers into `out`, of at most its length.
fn list(r: &mut Reader<'_>, out: &mut [u64]) -> Option<()> {
    let n = usize::try_from(r.count()?).ok()?;
    for o in out.get_mut(..n)? {
        *o = r.int()?;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lane(i: usize) -> String {
        format!("key/{i}")
    }

    #[test]
    fn waits_round_trip_their_row() {
        let mut w = Waits::default();
        let k = w.entry("runner/gl/42", Scope::Pools, &["ci".to_string()]);
        k.jobs.ms = [1, 2, 3, 4, 5, 6, 7];
        k.jobs.ended(61_000, true);
        k.requests.ended(9_000_000, false);
        w.entry("default", Scope::Any, &[]).requests.ms[5] = 60_000;
        w.entry("default", Scope::Nothing, &[]).jobs.ms[3] = 1;
        assert_eq!(Waits::decode(&w.encode()), Some(w.clone()));
        assert_eq!(Waits::decode(&[2]), None);
        // Truncated lanes invalidate the row. A truncated extension still leaves usable lanes.
        let old = as_0_122(|| w.encode());
        assert_eq!(Waits::decode(&old[..old.len() - 1]), None);
        let row = w.encode();
        let cut = Waits::decode(&row[..row.len() - 1]).unwrap();
        assert_eq!(cut, Waits::decode(&old).unwrap());
    }

    /// The legacy row is the prefix older hubs read. It contains no exact durations.
    #[test]
    fn a_hub_that_predates_wait_lengths_reads_the_lanes_alone() {
        let mut w = Waits::default();
        let k = w.entry("default", Scope::Any, &[]);
        k.jobs.ended(90_000, true);
        k.jobs.ended(30_000, false);
        k.requests.ended(0, true);
        let row = w.encode();
        let old = as_0_122(|| w.encode());
        assert!(row.starts_with(&old) && row.len() > old.len());
        let read = Waits::decode(&old).unwrap();
        let jobs = &read.lanes[0].kinds.jobs;
        assert_eq!(
            (jobs.ended_count(), jobs.exact, jobs.ended_ms()),
            (2, 0, None)
        );
        let new = Waits::decode(&row).unwrap();
        assert_eq!(new.lanes[0].kinds.jobs.ended_ms(), Some((60_000.0, 90_000)));
        // Zero is a known duration.
        assert_eq!(new.lanes[0].kinds.requests.ended_ms(), Some((0.0, 0)));
        // A mixed period retains the newer waits' durations and both periods' counts.
        let mut both = read.clone();
        both.absorb(&new);
        let jobs = &both.lanes[0].kinds.jobs;
        assert_eq!(
            (jobs.ended_count(), jobs.exact, jobs.ended_ms()),
            (4, 2, None)
        );
        // Skip unknown tags. If an extension fails to decode, keep only the base lanes.
        let mut unknown = old.clone();
        unknown.extend_from_slice(&[9, 2, 0xff, 0xff]);
        unknown.extend_from_slice(&row[old.len()..]);
        assert_eq!(Waits::decode(&unknown), Some(w.clone()));
        let mut bad = old.clone();
        bad.extend_from_slice(&[ENDED as u8, 1, 0xff]);
        assert_eq!(Waits::decode(&bad), Some(read));
    }

    #[test]
    fn ended_waits_merge_exactly_and_give_their_p95_class() {
        let mut a = Kind::default();
        let mut b = Kind::default();
        // 19 short waits, one long: the 95th percentile is the short ones' class.
        for _ in 0..19 {
            a.ended(25_000, true);
        }
        b.ended(4_000_000, false);
        let mut sum = a.clone();
        sum.absorb(&b);
        assert_eq!((sum.placed, sum.timed_out, sum.ended_count()), (19, 1, 20));
        assert_eq!(sum.longest_ms, 4_000_000);
        assert_eq!(sum.p95(), Some(Some(30)));
        // In either order alike.
        let mut other = b.clone();
        other.absorb(&a);
        assert_eq!(other, sum);
        // One more long wait puts it past the short ones.
        sum.ended(4_000_000, true);
        assert_eq!(sum.p95(), Some(Some(7200)));
        sum.ended(9_000_000, true);
        sum.ended(9_000_000, true);
        assert_eq!(sum.p95(), Some(None));
        assert_eq!(Kind::default().p95(), None);
        // A wait on a class's bound counts in it.
        let mut k = Kind::default();
        k.ended(10_000, true);
        assert_eq!(k.waited[0], 1);
    }

    #[test]
    fn lanes_past_the_most_kept_apart_are_summed_together() {
        let mut w = Waits::default();
        for i in 0..MAX_LANES + 3 {
            w.entry(&lane(i), Scope::Any, &[]).jobs.ms[0] += 1000;
        }
        assert_eq!(w.lanes.len(), MAX_LANES + 1);
        let rest = w.lanes.iter().find(|l| l.lane.is_none()).unwrap();
        assert_eq!(rest.kinds.jobs.ms[0], 3000);
        // Summed into a period of other lanes, they stay counted.
        let mut sum = Waits::default();
        for i in 100..100 + MAX_LANES {
            sum.entry(&lane(i), Scope::Any, &[]).jobs.ms[0] += 1;
        }
        sum.absorb(&w);
        let total: u64 = sum.lanes.iter().map(|l| l.kinds.jobs.ms[0]).sum();
        assert_eq!(total, MAX_LANES as u64 + (MAX_LANES as u64 + 3) * 1000);
        assert_eq!(sum.lanes.len(), MAX_LANES + 1);
    }
}
