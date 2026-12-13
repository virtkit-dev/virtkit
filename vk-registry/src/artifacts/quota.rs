//! Quotas on logical bytes and entries: per pipeline (its space, its live exports, and the
//! chunks it staged and the files it completed lately), per project (all its live pipelines), and per top directory
//! of a publication root (its current tree and history, with subquotas inside it).
//!
//! Publication quota checks run under the top directory's lock. Maintenance removals
//! bypass these checks. A single lock protects pipeline and project counts in memory.
//! Uploads, completions and space batches reserve growth against both limits before
//! committing and settle it after commit.
//!
//! Under that lock, load a project's counts from the store on first use and reload after
//! gc or an uncertain write. Holds survive reloads until the writer settles or abandons
//! them. A crash discards all holds.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, MutexGuard};

use anyhow::Result;

use super::dirs::Directory;
use super::files::Staging;
use super::objects::{Retention, Usage};
use super::{Artifacts, gc_stamp};

/// How long a staged chunk or a completed file counts against its pipeline, and serves it: the
/// day a pipeline's jobs build and publish in. Counted by the hour: one made at 10:20 counts
/// until 11:00 the next day.
pub const STAGED_FOR: u64 = 24 * 3600;

const HOUR: u64 = 3600;

/// Whether a chunk staged, or a file completed, at `at` still counts at `now`
/// ([`STAGED_FOR`]).
pub(crate) fn recent(at: u64, now: u64) -> bool {
    at / HOUR >= now.saturating_sub(STAGED_FOR) / HOUR
}

/// How many holds between two sweeps of the projects nothing counts against any more.
const SWEEP_EVERY: u64 = 1024;

/// A limit on logical bytes, entries, or both.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Quota {
    pub bytes: Option<u64>,
    pub entries: Option<u64>,
}

impl Quota {
    pub fn is_none(&self) -> bool {
        self.bytes.is_none() && self.entries.is_none()
    }

    /// How `after` passes the quota, if it grew past it from `before`, as `41 bytes, limit
    /// 40`: a change that only shrinks, or stays within, is never refused, even over a quota
    /// lowered since.
    pub fn passed(&self, before: Usage, after: Usage) -> Option<String> {
        if let Some(limit) = self.bytes
            && after.bytes > limit
            && after.bytes > before.bytes
        {
            return Some(format!("{} bytes, limit {limit}", after.bytes));
        }
        if let Some(limit) = self.entries
            && after.entries > limit
            && after.entries > before.entries
        {
            return Some(format!("{} entries, limit {limit}", after.entries));
        }
        None
    }
}

/// Why a write was refused for the quota of `scope`, which it passed as `over`
/// ([`Quota::passed`]).
pub(crate) fn exceeded(scope: &str, over: &str) -> String {
    format!("quota exceeded for {scope}: {over}")
}

/// `[artifacts] quota`: what each pipeline and each project may hold.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PipelineQuotas {
    pub pipeline: Quota,
    pub project: Quota,
}

impl PipelineQuotas {
    fn is_none(&self) -> bool {
        self.pipeline.is_none() && self.project.is_none()
    }
}

/// `a` + `b`, dimension by dimension.
pub(crate) fn plus(mut a: Usage, b: Usage) -> Usage {
    a.add(b);
    a
}

/// A write's potential growth and, for a space batch, the space's initial usage.
/// Keep charging that usage until the batch ends, even if the space expires and
/// a recount sees it as expired.
struct Held {
    grow: Usage,
    keeps: Usage,
}

/// A hold to make, with what the space it rewrites holds; or one to grow, by its id.
enum Admit {
    New(Usage),
    More(u64),
}

/// What a pipeline holds, as counted.
#[derive(Default)]
struct Pipeline {
    /// Its space's current tree, while the space lives (until `space_until`).
    space: Usage,
    space_until: u64,
    /// Its exports, by ID: what each holds, and until when it lives.
    exports: BTreeMap<String, (Usage, u64)>,
    /// Logical bytes staged and completed, by the hour.
    recent: BTreeMap<u64, u64>,
    /// Writes under way, by their hold's id.
    held: BTreeMap<u64, Held>,
}

impl Pipeline {
    fn usage(&self, now: u64) -> Usage {
        let mut space = if self.space_until > now {
            self.space
        } else {
            Usage::default()
        };
        for h in self.held.values() {
            space.bytes = space.bytes.max(h.keeps.bytes);
            space.entries = space.entries.max(h.keeps.entries);
        }
        let mut u = space;
        for (held, until) in self.exports.values() {
            if *until > now {
                u.add(*held);
            }
        }
        let from = now.saturating_sub(STAGED_FOR) / HOUR;
        u.bytes = self
            .recent
            .range(from..)
            .fold(u.bytes, |b, (_, n)| b.saturating_add(*n));
        for h in self.held.values() {
            u.add(h.grow);
        }
        u
    }

    /// Drop what counts no more at `now`; whether anything still does, or a write is under
    /// way.
    fn prune(&mut self, now: u64) -> bool {
        let from = now.saturating_sub(STAGED_FOR) / HOUR;
        self.recent = self.recent.split_off(&from);
        if self.space_until <= now {
            self.space = Usage::default();
        }
        self.exports.retain(|_, (_, until)| *until > now);
        self.usage(now) != Usage::default() || !self.held.is_empty()
    }
}

/// A project's pipelines, and which reading of the store their counts come from.
#[derive(Default)]
struct Project {
    /// `None` when they must be read again; holds are kept meanwhile.
    reading: Option<u64>,
    pipelines: BTreeMap<u64, Pipeline>,
}

impl Project {
    /// Read again at next use, its holds kept.
    fn forget(&mut self) {
        self.reading = None;
        for p in self.pipelines.values_mut() {
            p.space = Usage::default();
            p.space_until = 0;
            p.exports.clear();
            p.recent.clear();
        }
    }
}

#[derive(Default)]
struct Counts {
    /// The gc stamp the counts were read under; a gc since makes them stale.
    stamp: Option<String>,
    projects: HashMap<(String, u64), Project>,
    /// The last hold's id, and the last reading's.
    next: u64,
}

/// The pipelines' and projects' counts.
#[derive(Default)]
pub(crate) struct Tracker {
    quotas: PipelineQuotas,
    counts: Mutex<Counts>,
}

impl Tracker {
    pub(crate) fn new(quotas: PipelineQuotas) -> Self {
        Tracker {
            quotas,
            counts: Mutex::default(),
        }
    }

    fn counts(&self) -> MutexGuard<'_, Counts> {
        self.counts.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Growth held against a pipeline and its project until settled; dropped, it is released.
pub(crate) struct Hold<'a> {
    artifacts: &'a Artifacts,
    /// `None` when no pipeline or project quota is set: nothing is counted. Else the project,
    /// the pipeline, the hold's id, and the reading it was taken against.
    key: Option<((String, u64), u64, u64, u64)>,
}

impl Hold<'_> {
    /// Replace the hold with actual usage. A recount since admission may already include
    /// the write, so reload the project's counts on next use in that case.
    fn settle(mut self, f: impl FnOnce(&mut Pipeline)) {
        if let Some((project, pipeline, id, reading)) = self.key.take() {
            let mut c = self.artifacts.quota.counts();
            if let Some(p) = c.projects.get_mut(&project) {
                if let Some(held) = p.pipelines.get_mut(&pipeline) {
                    held.held.remove(&id);
                }
                if p.reading == Some(reading) {
                    f(p.pipelines.entry(pipeline).or_default());
                } else {
                    p.forget();
                }
            }
        }
    }

    /// The write failed, but may have landed: release the hold, and read the project again at
    /// next use.
    pub(crate) fn recount(mut self) {
        if let Some((project, pipeline, id, _)) = self.key.take() {
            let mut c = self.artifacts.quota.counts();
            if let Some(p) = c.projects.get_mut(&project) {
                if let Some(held) = p.pipelines.get_mut(&pipeline) {
                    held.held.remove(&id);
                }
                p.forget();
            }
        }
    }

    /// The write staged a chunk, or completed a file, of `bytes` that did not count yet, at
    /// `now`.
    pub(crate) fn recent(self, bytes: u64, now: u64) {
        self.recent_all(&[(bytes, now)]);
    }

    /// Settle one hold for several writes, charging each byte count to its write's hour.
    pub(crate) fn recent_all(self, writes: &[(u64, u64)]) {
        self.settle(|p| {
            for &(bytes, at) in writes {
                *p.recent.entry(at / HOUR).or_default() += bytes;
            }
        });
    }

    /// The write sealed the export `id`, holding `held` and living until `until`.
    pub(crate) fn export(self, id: &str, held: Usage, until: u64) {
        self.settle(|p| {
            p.exports.insert(id.to_string(), (held, until));
        });
    }

    /// The write made the pipeline's space `space`, living until `until`.
    pub(crate) fn space(self, space: Usage, until: u64) {
        self.settle(|p| {
            p.space = space;
            p.space_until = until;
        });
    }
}

impl Drop for Hold<'_> {
    fn drop(&mut self) {
        if let Some((project, pipeline, id, _)) = self.key.take() {
            let mut c = self.artifacts.quota.counts();
            if let Some(p) = c
                .projects
                .get_mut(&project)
                .and_then(|p| p.pipelines.get_mut(&pipeline))
            {
                p.held.remove(&id);
            }
        }
    }
}

impl Artifacts {
    /// Hold `grow` against `staging`'s pipeline and its project at `now`, or say which quota
    /// it would pass. `keeps` is what the pipeline's space holds as a batch rewriting it read
    /// it, which counts until the hold is settled or dropped; nothing for any other write. A
    /// write that adds nothing is held all the same, so settling it records what it changed.
    pub(crate) fn hold(
        &self,
        staging: &Staging,
        grow: Usage,
        keeps: Usage,
        now: u64,
    ) -> Result<std::result::Result<Hold<'_>, String>> {
        if self.quota.quotas.is_none() {
            return Ok(Ok(Hold {
                artifacts: self,
                key: None,
            }));
        }
        let project = (staging.gitlab.clone(), staging.project_id);
        Ok(self
            .admit(&project, staging.pipeline, grow, Admit::New(keeps), now)?
            .map(|(id, reading)| Hold {
                artifacts: self,
                key: Some((project, staging.pipeline, id, reading)),
            }))
    }

    /// Hold `more` on top of what `hold` holds, at `now`, or say which quota it would pass.
    pub(crate) fn hold_more(
        &self,
        hold: &Hold<'_>,
        more: Usage,
        now: u64,
    ) -> Result<std::result::Result<(), String>> {
        let Some((project, pipeline, id, _)) = &hold.key else {
            return Ok(Ok(()));
        };
        Ok(self
            .admit(project, *pipeline, more, Admit::More(*id), now)?
            .map(|_| ()))
    }

    /// Admit `grow` for `pipeline` of `project` at `now`, as a new hold or more of one: its
    /// id, and the reading it was counted against.
    fn admit(
        &self,
        project: &(String, u64),
        pipeline: u64,
        grow: Usage,
        admit: Admit,
        now: u64,
    ) -> Result<std::result::Result<(u64, u64), String>> {
        let quotas = self.quota.quotas;
        let stamp = gc_stamp(self.root());
        let mut c = self.quota.counts();
        if c.stamp != stamp {
            c.projects.values_mut().for_each(Project::forget);
            c.stamp = stamp;
        }
        c.next += 1;
        let next = c.next;
        if next.is_multiple_of(SWEEP_EVERY) {
            c.projects.retain(|_, p| {
                p.pipelines.retain(|_, p| p.prune(now));
                !p.pipelines.is_empty()
            });
        }
        let counts = c.projects.entry(project.clone()).or_default();
        let reading = match counts.reading {
            Some(r) => r,
            None => {
                // Read under the lock, so no write settles between the reading and its use.
                for (n, read) in self.read_project(project, now)? {
                    let p = counts.pipelines.entry(n).or_default();
                    p.space = read.space;
                    p.space_until = read.space_until;
                    p.exports = read.exports;
                    p.recent = read.recent;
                }
                counts.reading = Some(next);
                next
            }
        };
        let pipelines = &mut counts.pipelines;
        pipelines.retain(|_, p| p.prune(now));
        let mut total = Usage::default();
        for p in pipelines.values() {
            total.add(p.usage(now));
        }
        let mine = pipelines
            .get(&pipeline)
            .map_or(Usage::default(), |p| p.usage(now));
        if let Some(over) = quotas.pipeline.passed(mine, plus(mine, grow)) {
            return Ok(Err(exceeded("the pipeline", &over)));
        }
        if let Some(over) = quotas.project.passed(total, plus(total, grow)) {
            return Ok(Err(exceeded("the project", &over)));
        }
        let held = &mut pipelines.entry(pipeline).or_default().held;
        let id = match admit {
            Admit::New(keeps) => {
                held.insert(next, Held { grow, keeps });
                next
            }
            Admit::More(id) => {
                held.get_mut(&id)
                    .expect("a hold lasts until its writer settles or drops it")
                    .grow
                    .add(grow);
                id
            }
        };
        Ok(Ok((id, reading)))
    }

    /// What `project`'s pipelines hold, read from the store: each live space's tree, each live
    /// export's, and the
    /// chunks each staged and the files each completed that still count ([`recent`]), by the
    /// hour their marker was made or last renewed in.
    fn read_project(&self, project: &(String, u64), now: u64) -> Result<BTreeMap<u64, Pipeline>> {
        let mut pipelines: BTreeMap<u64, Pipeline> = BTreeMap::new();
        for dir in self.spaces(Some((&project.0, project.1)))? {
            let Directory::Space { pipeline, .. } = dir else {
                continue;
            };
            if let Some((_, r)) = self.current(&dir)?
                && let Retention::Expires(until) = r.retention
                && until > now
            {
                let p = pipelines.entry(pipeline).or_default();
                p.space = r.totals.into();
                p.space_until = until;
            }
        }
        for dir in self.exports(Some((&project.0, project.1)))? {
            let Directory::Export { pipeline, id, .. } = &dir else {
                continue;
            };
            if let Some((_, r)) = self.current(&dir)?
                && let Retention::Expires(until) = r.retention
                && until > now
            {
                let p = pipelines.entry(*pipeline).or_default();
                p.exports.insert(id.clone(), (r.totals.into(), until));
            }
        }
        for (kind, completed) in [("staging", false), ("completed", true)] {
            let base = self
                .store
                .root
                .join("repos")
                .join(kind)
                .join(&project.0)
                .join(project.1.to_string());
            for pipeline in super::dirs::subdirs(&base)? {
                let Ok(id) = pipeline.parse::<u64>() else {
                    continue;
                };
                let markers = base.join(&pipeline).join("blobs");
                let entries = match std::fs::read_dir(&markers) {
                    Ok(e) => e,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(e.into()),
                };
                for e in entries {
                    let e = e?;
                    let at = super::files::mtime(&e.metadata()?);
                    if !recent(at, now) {
                        continue;
                    }
                    let Some(hex) = e.file_name().to_str().map(str::to_string) else {
                        continue;
                    };
                    let len = if completed {
                        self.completed_size(&hex)?
                    } else {
                        self.store.blob_len(&hex)?
                    };
                    if let Some(len) = len {
                        *pipelines
                            .entry(id)
                            .or_default()
                            .recent
                            .entry(at / HOUR)
                            .or_default() += len;
                    }
                }
            }
        }
        Ok(pipelines)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_quota_refuses_only_growth_past_it() {
        let q = Quota {
            bytes: Some(10),
            entries: Some(2),
        };
        let u = |bytes, entries| Usage { bytes, entries };
        assert_eq!(q.passed(u(0, 0), u(10, 2)), None);
        assert!(q.passed(u(0, 0), u(11, 0)).unwrap().contains("bytes"));
        assert!(q.passed(u(0, 0), u(1, 3)).unwrap().contains("entries"));
        // Over a lowered quota, shrinking or standing still passes; growing does not.
        assert_eq!(q.passed(u(20, 5), u(15, 5)), None);
        assert_eq!(q.passed(u(20, 5), u(20, 5)), None);
        assert!(q.passed(u(20, 5), u(21, 4)).is_some());
        assert_eq!(
            Quota::default().passed(u(0, 0), u(u64::MAX, u64::MAX)),
            None
        );
    }
}
