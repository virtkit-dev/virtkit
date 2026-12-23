//! Import missing entries from a host directory into a publication directory. Existing
//! entries from jobs and earlier imports stay intact. Read beneath the anchor opened at
//! startup ([`source`]), classify paths against the top's tree and store files before
//! locking the directory ([`ingest`]). Recheck the plan under the lock and commit once.
//! Imported entries are legacy, with no owner, order, origin or stamp.

use std::collections::{BTreeMap, HashMap};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use anyhow::{Context, Result, bail};
use serde::Serialize;

use super::dirs::{Directory, MAX_HOPS, MissingObject, Sets, Txn};
use super::edit::{self, Node};
use super::objects::{
    DirOwner, Entry, FileInfo, Kind, MANIFEST, ObjectRef, Provenance, Retention, Source, Stamp,
    TreeTotals,
};
use super::policy::{PathGlob, PublishRoot};
use super::{Artifacts, WriteRefused};
use vk_hub_proto::token::CiClaims;

mod identity;
pub(crate) mod ingest;
pub(crate) mod source;
pub(super) mod sums;

pub(crate) use identity::{Identity, MAX_IDENTITY, parse as parse_identity};
pub(crate) use ingest::{Control, Stop};
use ingest::{Got, Ingest, Ingested};
pub(crate) use source::Anchor;
use source::{ItemKind, Scan, ScanOptions, Skip};

/// The most threads one run reads and stores files with.
pub(crate) const MAX_JOBS: usize = 16;

/// What an operator asks of an import.
#[derive(Clone, Debug, Default)]
pub(crate) struct Request {
    /// The directory whose content is imported: absolute, at or below an anchor.
    pub source: PathBuf,
    pub root: String,
    pub top: String,
    /// The directory of the top its content becomes, as names from the top's root.
    pub path: Vec<String>,
    /// Paths of the top, from its root, that are as if the source had none.
    pub exclude: Vec<PathGlob>,
    /// Files modified less than this many seconds ago are left for a later run.
    pub min_age: u64,
    /// Bring what only its owner may read too.
    pub include_private: bool,
    /// Read a file the registry holds with the same size, and tell same from other bytes.
    pub compare: bool,
    /// How many files are read and stored at once.
    pub jobs: usize,
    /// Classify only: read no file, write nothing.
    pub plan: bool,
    /// Paths inside the top whose checksum lines are not checked.
    pub accept_mismatch: Vec<PathGlob>,
    /// Check no checksum file.
    pub no_verify: bool,
    /// The identity of the files it adds, from a mapping.
    pub identity: Option<Identity>,
}

impl Request {
    /// `<root>:<top>/[<path>/]`.
    pub fn to(&self) -> String {
        let mut s = format!("{}:{}/", self.root, self.top);
        for n in &self.path {
            s.push_str(n);
            s.push('/');
        }
        s
    }
}

/// `to`, `<root>:<top>/[<path>/]`, as a root, a top and names below it.
pub(crate) fn parse_to(to: &str) -> Result<(String, String, Vec<String>)> {
    let (root, rest) = to
        .split_once(':')
        .with_context(|| format!("{to:?}: not <root>:<top>/[<path>/]"))?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let mut names = rest.split('/');
    let top = names.next().unwrap_or_default().to_string();
    let path: Vec<String> = names.map(str::to_string).collect();
    let dir = Directory::Publish {
        root: root.into(),
        top: top.clone(),
    };
    if dir.repository().is_err() || path.iter().any(|n| !super::objects::valid_name(n)) {
        bail!("{to:?}: not <root>:<top>/[<path>/] of valid names");
    }
    Ok((root.to_string(), top, path))
}

/// One line of an import's report: a path of the top, from its root, and what became of it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub(crate) struct Line {
    pub path: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// For a conflict: who holds the path, `job`, `legacy` or `frozen`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub holder: Option<String>,
    /// For a conflict: what the registry has there, and what the source has.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub have: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Checksum file for a withheld path or orphan, with expected and actual values
    /// when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub want: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub got: Option<String>,
    /// For an added file: whether it carries an identity from the mapping.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<bool>,
}

impl Line {
    /// Whether this line marks the run or plan incomplete. Planned additions and files
    /// skipped only for their age do not count.
    pub fn incomplete(&self) -> bool {
        match self.action.as_str() {
            "added" | "add" | "present" | "dangling" | "sums-orphan" | "identity-unused" => false,
            "skipped" => self.reason.as_deref() != Some("young"),
            _ => true,
        }
    }
}

/// How a run ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    /// No report line marks the run or plan incomplete. Young files can wait.
    Complete,
    /// The report identifies skipped work, conflicts or an uncertain commit outcome.
    Incomplete,
    Failed(String),
    /// Nothing was committed: the request is not one the registry takes.
    Refused(String),
    Stopped(Stop),
}

/// What a run did.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub(crate) struct Summary {
    /// Lines by action.
    pub actions: BTreeMap<String, u64>,
    /// Total bytes reported for file additions.
    pub bytes: u64,
    /// Paths `exclude` left out.
    pub excluded: u64,
    /// The top's record and tree as the run leaves them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree: Option<String>,
    /// Whether this run committed that record: otherwise it found it current.
    pub committed: bool,
}

/// What a run reports as it goes.
pub(crate) enum Event<'l> {
    /// The source was read: how many paths it holds.
    Scanned {
        paths: usize,
    },
    /// Files stored so far, and their bytes.
    Progress {
        files: u64,
        bytes: u64,
    },
    Line(&'l Line),
}

/// The parts of a run that are its caller's: the anchors, what no import reads, how it is
/// stopped, and where its report goes.
pub(crate) struct Caller<'c> {
    pub anchors: &'c [Anchor],
    /// The identities of the stores, the configuration and the accounts directories.
    pub protected: &'c [(u64, u64)],
    pub control: &'c Control<'c>,
    pub emit: &'c (dyn Fn(Event<'_>) + Sync),
}

/// What a path is to become.
#[derive(Clone, Debug, PartialEq, Eq)]
enum PKind {
    File,
    Dir,
    Link(String),
}

/// Who holds a path the run cannot add.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Holder {
    /// An entry a job published.
    Job,
    /// An imported entry.
    Legacy,
    /// A copied subtree or a created-once path: nothing is added at or below it.
    Frozen,
}

impl Holder {
    fn name(self) -> &'static str {
        match self {
            Holder::Job => "job",
            Holder::Legacy => "legacy",
            Holder::Frozen => "frozen",
        }
    }
}

/// What the run makes of a path.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Class {
    Add,
    /// A directory onto one that is there: what it holds is classified on its own.
    Descend,
    Present,
    Conflict {
        holder: Holder,
        have: Option<String>,
    },
    Skipped(Skip),
    LinkOut,
    IncompleteUnit,
    /// A failed checksum withholds the bundle. Only the path on the failing line
    /// carries the expected and actual values.
    Withheld {
        file: String,
        want: Option<String>,
        got: Option<String>,
        /// The checksum file is not `sha256sum` output.
        unrecognized: bool,
    },
    /// Expected and actual SHA-256 for a file that fails the identity check.
    IdentityMismatch {
        want: String,
        got: String,
    },
}

impl Class {
    /// Whether the path is one the run brings, or would.
    fn adds(&self) -> bool {
        *self == Class::Add
    }

    /// Whether the run would have brought it, and does not.
    fn dropped(&self) -> bool {
        matches!(
            self,
            Class::Skipped(_)
                | Class::LinkOut
                | Class::IncompleteUnit
                | Class::Withheld { .. }
                | Class::IdentityMismatch { .. }
        )
    }
}

/// A path of the top the run classified.
#[derive(Clone, Debug)]
struct Planned {
    /// Its names from the top's root.
    dest: Vec<String>,
    /// Its path in the report.
    shown: String,
    /// The source item, `None` for a directory of `to` the run creates.
    item: Option<usize>,
    kind: PKind,
    mode: u32,
    mtime: u64,
    class: Class,
    /// The object of the entry the plan found there, if any.
    seen: Option<String>,
    /// What the run stored of the file.
    ingested: Option<Ingested>,
    /// With `compare`, the source file's sha256.
    compared: Option<String>,
    /// For a link the run adds: whether it names nothing, in the tree the run leaves.
    dangling: bool,
}

/// The top's tree as it is, read entry by entry, links not followed.
struct View<'a> {
    a: &'a Artifacts,
    root: Option<ObjectRef>,
    cache: HashMap<Vec<String>, Option<Entry>>,
    lists: HashMap<Vec<String>, Vec<Entry>>,
    owners: HashMap<String, Option<DirOwner>>,
}

impl<'a> View<'a> {
    fn new(a: &'a Artifacts, root: Option<ObjectRef>) -> Self {
        View {
            a,
            root,
            cache: HashMap::new(),
            lists: HashMap::new(),
            owners: HashMap::new(),
        }
    }

    /// The entry at `names`, none of them a link on the way.
    fn entry(&mut self, names: &[String]) -> Result<Option<Entry>> {
        if let Some(e) = self.cache.get(names) {
            return Ok(e.clone());
        }
        let Some((last, dirs)) = names.split_last() else {
            return Ok(None);
        };
        let parent = match dirs.is_empty() {
            true => self.root.clone(),
            false => match self.entry(dirs)? {
                Some(Entry {
                    kind: Kind::Dir(_),
                    object,
                    ..
                }) => Some(object),
                _ => None,
            },
        };
        let e = match parent {
            Some(t) => self.a.lookup(&t, last)?,
            None => None,
        };
        self.cache.insert(names.to_vec(), e.clone());
        Ok(e)
    }

    /// List the top directory for empty `names`. A non-directory yields an empty list.
    fn list(&mut self, names: &[String]) -> Result<Vec<Entry>> {
        if let Some(l) = self.lists.get(names) {
            return Ok(l.clone());
        }
        let tree = match names.is_empty() {
            true => self.root.clone(),
            false => match self.entry(names)? {
                Some(Entry {
                    kind: Kind::Dir(_),
                    object,
                    ..
                }) => Some(object),
                _ => None,
            },
        };
        let list = match tree {
            Some(t) => self.a.entries(&t)?,
            None => Vec::new(),
        };
        self.lists.insert(names.to_vec(), list.clone());
        Ok(list)
    }

    /// Who holds `e`: a job, when its set names a pipeline.
    fn holder(&mut self, e: &Entry) -> Result<Holder> {
        if !self.owners.contains_key(&e.set.digest) {
            let owner = self.a.set_owner(&e.set)?;
            self.owners.insert(e.set.digest.clone(), owner);
        }
        Ok(match self.owners[&e.set.digest] {
            Some(_) => Holder::Job,
            None => Holder::Legacy,
        })
    }
}

/// What a path of the top is, against the tree.
enum State {
    Absent,
    Exists(Box<Entry>),
    /// At or below a copied subtree or an existing created-once path.
    Frozen,
    /// Below a file or a link.
    Blocked(Holder),
}

/// One run: the request, the top's policies, and what it planned.
struct Run<'a, 'c> {
    a: &'a Artifacts,
    req: &'c Request,
    cx: &'c Caller<'c>,
    policy: &'a PublishRoot,
    dir: Directory,
    anchor: &'c Anchor,
    /// Names from the anchor to the source.
    to_source: Vec<String>,
    scan: Scan,
    planned: Vec<Planned>,
    /// Each planned path's index, by its names from the top's root.
    by_dest: HashMap<Vec<String>, usize>,
    /// Whether the run creates the top itself, at a created-once path: then it is a unit.
    top_unit: bool,
    /// Lines from the last check whose paths were absent from both source and tree.
    orphans: Vec<Line>,
    /// The checksum files read, by object digest.
    sums: HashMap<String, std::sync::Arc<sums::Sums>>,
}

/// Import as `req` asks, reporting through `cx`.
pub(crate) fn run(a: &Artifacts, req: &Request, cx: &Caller<'_>) -> Result<(Status, Summary)> {
    let mut summary = Summary::default();
    let refused = |why: String| Ok((Status::Refused(why), Summary::default()));
    let Some(policy) = a.publish_root(&req.root) else {
        return refused(format!("{:?} is no publication root", req.root));
    };
    let dir = Directory::Publish {
        root: req.root.clone(),
        top: req.top.clone(),
    };
    if let Err(e) = dir.repository() {
        return refused(format!("{e:#}"));
    }
    if req.path.iter().any(|n| !super::objects::valid_name(n)) {
        return refused(format!("{}: not a path of valid names", req.to()));
    }
    let Some((anchor, to_source)) = anchored(cx.anchors, &req.source) else {
        return refused(format!(
            "{} is not a directory imports may read (import_from)",
            req.source.display()
        ));
    };
    let young_after = (req.min_age > 0).then(|| vk_peer::now_secs().saturating_sub(req.min_age));
    let scan = match source::scan(
        anchor,
        &ScanOptions {
            to_source: &to_source,
            dest: &req.path,
            exclude: &req.exclude,
            include_private: req.include_private,
            young_after,
            protected: cx.protected,
            stopped: &|| cx.control.stop(a).is_some(),
        },
    ) {
        Ok(s) => s,
        Err(_) if let Some(stop) = cx.control.stop(a) => return Ok((stopped(stop), summary)),
        Err(e) => return refused(format!("{e:#}")),
    };
    (cx.emit)(Event::Scanned {
        paths: scan.items.len(),
    });
    summary.excluded = scan.excluded as u64;
    let mut run = Run {
        a,
        req,
        cx,
        policy,
        dir,
        anchor,
        to_source,
        scan,
        planned: Vec::new(),
        by_dest: HashMap::new(),
        top_unit: false,
        orphans: Vec::new(),
        sums: HashMap::new(),
    };
    // The plan reads the tree under the store lock, as the listener does, so no gc sweeps
    // a tree it is reading.
    let over = {
        let _shared = a.store.lock_shared()?;
        let record = a.current(&run.dir)?.map(|(_, r)| r);
        let mut view = View::new(a, record.as_ref().map(|r| r.current.clone()));
        if let Some(why) = run.unit_ancestor(&mut view)? {
            return refused(why);
        }
        run.plan(&mut view)?;
        if let Some(why) = run.settle(&mut view, None)? {
            return refused(why);
        }
        run.over_quota(record.as_ref())?
    };
    if let Some(stop) = cx.control.stop(a) {
        return Ok((stopped(stop), summary));
    }
    if req.plan {
        let (status, summary) = run.report(&mut summary, true);
        return Ok((over.map_or(status, Status::Failed), summary));
    }
    // Refused before it fills the store with what the commit would refuse.
    if let Some(over) = over {
        return Ok((Status::Failed(over), summary));
    }
    // Held until the run ends: its leases keep what it stored from every gc until the
    // commit references it.
    let ingest = Ingest::new(a, cx.control);
    if let Some(stop) = run.ingest(&ingest)? {
        return Ok((stopped(stop), summary));
    }
    if !req.no_verify {
        run.read_added_sums()?;
    }
    let mut retried = false;
    loop {
        (cx.control.before_commit)();
        if let Some(stop) = cx.control.stop(a) {
            return Ok((stopped(stop), summary));
        }
        match run.attempt()? {
            Attempted::Done {
                record,
                tree,
                committed,
                unknown,
                not_durable,
            } => {
                summary.record = record;
                summary.tree = tree;
                summary.committed = committed;
                let (status, mut summary) = run.report(&mut summary, false);
                if let Some(why) = not_durable {
                    // Readers see the new record, but a crash could lose it.
                    // A repeat import with nothing to add syncs the current record.
                    let line = Line {
                        action: "not-durable".into(),
                        reason: Some(why),
                        ..Line::default()
                    };
                    (cx.emit)(Event::Line(&line));
                    *summary.actions.entry(line.action).or_default() += 1;
                    return Ok((Status::Incomplete, summary));
                }
                if unknown {
                    let line = Line {
                        action: "stamp-unknown".into(),
                        ..Line::default()
                    };
                    (cx.emit)(Event::Line(&line));
                    *summary.actions.entry(line.action).or_default() += 1;
                    return Ok((Status::Incomplete, summary));
                }
                return Ok((status, summary));
            }
            Attempted::Stopped(stop) => return Ok((stopped(stop), summary)),
            Attempted::Refused(why) => return Ok((Status::Refused(why), summary)),
            Attempted::Quota(over) => return Ok((Status::Failed(over), summary)),
            Attempted::Full if !retried && a.recount_if_stale() => retried = true,
            Attempted::Full => {
                return Ok((Status::Failed(WriteRefused::Full.to_string()), summary));
            }
            Attempted::Missing(digest) if !retried => {
                retried = true;
                if let Some(stop) = run.ingest_again(&ingest, &digest)? {
                    return Ok((stopped(stop), summary));
                }
            }
            Attempted::Missing(digest) => {
                return Ok((Status::Failed(MissingObject(digest).to_string()), summary));
            }
        }
    }
}

/// How a run that stopped for `stop` ends: one the store refused for its cap failed.
fn stopped(stop: Stop) -> Status {
    match stop {
        Stop::Full => Status::Failed(WriteRefused::Full.to_string()),
        s => Status::Stopped(s),
    }
}

/// The anchor `source` is at or below, and the names from it: `source` absolute and
/// normalized, compared by its names, never resolved.
fn anchored<'c>(anchors: &'c [Anchor], source: &Path) -> Option<(&'c Anchor, Vec<String>)> {
    if !source.is_absolute()
        || source
            .components()
            .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return None;
    }
    anchors.iter().find_map(|anchor| {
        let rest = source.strip_prefix(&anchor.path).ok()?;
        let names: Option<Vec<String>> = rest
            .components()
            .map(|c| {
                c.as_os_str()
                    .to_str()
                    .filter(|n| super::objects::valid_name(n))
                    .map(str::to_string)
            })
            .collect();
        Some((anchor, names?))
    })
}

/// How a commit attempt ended.
enum Attempted {
    /// The final record and tree, whether this run committed them, whether the stamp is
    /// unknown and any error after rename that leaves durability uncertain.
    Done {
        record: Option<String>,
        tree: Option<String>,
        committed: bool,
        unknown: bool,
        not_durable: Option<String>,
    },
    Stopped(Stop),
    /// A created-once ancestor disappeared after planning, or the checksum file count
    /// or byte total exceeds the limit.
    Refused(String),
    Quota(String),
    Full,
    /// The new tree reaches an object the store lost since it was written.
    Missing(String),
}

/// An object no tree names yet.
fn placeholder() -> ObjectRef {
    ObjectRef {
        media_type: MANIFEST.to_string(),
        digest: String::new(),
        size: 0,
    }
}

impl Run<'_, '_> {
    fn full(&self, names: &[String]) -> Vec<String> {
        std::iter::once(self.req.top.clone())
            .chain(names.iter().cloned())
            .collect()
    }

    fn create_once(&self, names: &[String]) -> bool {
        self.policy.create_once(&self.full(names))
    }

    /// What `dest` is against `view`: every prefix walked from the top's root, the top
    /// itself included, no link followed.
    fn state(&self, view: &mut View<'_>, dest: &[String]) -> Result<State> {
        if view.root.is_some() && self.create_once(&[]) {
            return Ok(State::Frozen);
        }
        for k in 1..=dest.len() {
            let prefix = &dest[..k];
            let Some(e) = view.entry(prefix)? else {
                return Ok(State::Absent);
            };
            if e.origin.is_some() || self.create_once(prefix) {
                return Ok(State::Frozen);
            }
            if k == dest.len() {
                return Ok(State::Exists(Box::new(e)));
            }
            if !matches!(e.kind, Kind::Dir(_)) {
                return Ok(State::Blocked(view.holder(&e)?));
            }
        }
        Ok(State::Absent)
    }

    /// Reject a missing created-once ancestor, including the top. Creating it from a
    /// source that covers only the destination would leave it incomplete.
    fn unit_ancestor(&self, view: &mut View<'_>) -> Result<Option<String>> {
        for k in 0..self.req.path.len() {
            let prefix = &self.req.path[..k];
            let missing = match k {
                0 => view.root.is_none(),
                _ => matches!(self.state(view, prefix)?, State::Absent),
            };
            if missing && self.create_once(prefix) {
                return Ok(Some(format!(
                    "{}:{} is created once and missing: import into it whole, from its own \
                     directory",
                    self.req.root,
                    self.full(prefix).join("/")
                )));
            }
        }
        Ok(None)
    }

    /// Classify every path of the source, and the directories of `to` it lacks.
    fn plan(&mut self, view: &mut View<'_>) -> Result<()> {
        self.top_unit = view.root.is_none() && self.create_once(&[]);
        let path = self.req.path.clone();
        let root_mtime = self.scan.root.mtime();
        for k in 1..=path.len() {
            self.push(Planned {
                dest: path[..k].to_vec(),
                shown: path[..k].join("/"),
                item: None,
                kind: PKind::Dir,
                mode: 0o755,
                mtime: root_mtime,
                class: Class::Add,
                seen: None,
                ingested: None,
                compared: None,
                dangling: false,
            });
        }
        for (i, item) in self.scan.items.iter().enumerate() {
            let dest: Vec<String> = path.iter().chain(item.rel.iter()).cloned().collect();
            let mut shown = path.join("/");
            if !shown.is_empty() {
                shown.push('/');
            }
            shown.push_str(&item.shown);
            let kind = match &item.kind {
                ItemKind::File => PKind::File,
                ItemKind::Dir => PKind::Dir,
                ItemKind::Link(t) => PKind::Link(t.clone()),
            };
            let class = match &item.skip {
                Some(s) => Class::Skipped(s.clone()),
                None => Class::Add,
            };
            self.planned.push(Planned {
                dest: dest.clone(),
                shown,
                item: Some(i),
                kind,
                mode: item.mode(),
                mtime: item.stat.mtime(),
                class,
                seen: None,
                ingested: None,
                compared: None,
                dangling: false,
            });
            // A name the tree cannot hold, shown lossily, may be a valid sibling's.
            if !matches!(item.skip, Some(Skip::Name)) {
                self.by_dest.insert(dest, self.planned.len() - 1);
            }
        }
        for i in 0..self.planned.len() {
            if self.planned[i].class.adds() {
                let class = self.classify(view, i)?;
                self.planned[i].class = class;
            }
        }
        Ok(())
    }

    fn push(&mut self, p: Planned) {
        self.by_dest.insert(p.dest.clone(), self.planned.len());
        self.planned.push(p);
    }

    /// What planned path `i` is against `view`; it notes the object it finds there.
    fn classify(&mut self, view: &mut View<'_>, i: usize) -> Result<Class> {
        let dest = self.planned[i].dest.clone();
        let class = match self.state(view, &dest)? {
            State::Absent => Class::Add,
            State::Frozen => Class::Conflict {
                holder: Holder::Frozen,
                have: None,
            },
            State::Blocked(holder) => Class::Conflict { holder, have: None },
            State::Exists(e) => {
                self.planned[i].seen = Some(e.object.digest.clone());
                let p = &self.planned[i];
                let size = p.item.map(|i| self.scan.items[i].stat.size);
                match (&p.kind, &e.kind) {
                    (PKind::Dir, Kind::Dir(_)) => Class::Descend,
                    (PKind::File, Kind::File(info)) if Some(info.size) == size => Class::Present,
                    (PKind::Link(t), Kind::Link { target }) if t == target => Class::Present,
                    (_, kind) => Class::Conflict {
                        holder: view.holder(&e)?,
                        have: Some(describe(kind)),
                    },
                }
            }
        };
        Ok(class)
    }

    /// Drop, until none drops, every add the others cannot stand without: one whose parent
    /// is neither a directory of the tree nor a remaining add; the rest of a created-once
    /// unit a member of which is not added; a link whose target is a path the source has and
    /// the run does not bring, or that leads out of the top. With `revocations`, a file
    /// revoked, or holding a revoked file's chunks, first. Return any reason for refusal.
    fn settle(
        &mut self,
        view: &mut View<'_>,
        revocations: Option<&super::revoke::Revocations>,
    ) -> Result<Option<String>> {
        if let Some(r) = revocations {
            for p in &mut self.planned {
                let Some(ing) = &p.ingested else { continue };
                if p.class.adds()
                    && (r.revoked(&ing.info.sha256) || ing.chunks.iter().any(|c| r.blocked(c)))
                {
                    p.class = Class::Skipped(Skip::Revoked);
                }
            }
        }
        if let Some(id) = &self.req.identity {
            for p in &mut self.planned {
                let (Some(ing), Class::Add) = (&p.ingested, &p.class) else {
                    continue;
                };
                if let Some((want, _)) = id.by_path.get(&p.dest.join("/"))
                    && *want != ing.info.sha256
                {
                    p.class = Class::IdentityMismatch {
                        want: want.clone(),
                        got: ing.info.sha256.clone(),
                    };
                }
            }
        }
        let mut order: Vec<usize> = (0..self.planned.len()).collect();
        order.sort_by(|x, y| self.planned[*x].dest.cmp(&self.planned[*y].dest));
        loop {
            let mut changed = false;
            // Parents first: what drops takes what is below it in the same pass.
            for &i in &order {
                if !self.planned[i].class.adds() {
                    continue;
                }
                let dest = self.planned[i].dest.clone();
                for k in 1..dest.len() {
                    let prefix = &dest[..k];
                    let why = match self.by_dest.get(prefix).map(|&j| &self.planned[j].class) {
                        Some(Class::Add) => None,
                        Some(c) if c.dropped() => Some(c.clone()),
                        _ => match view.entry(prefix)? {
                            Some(Entry {
                                kind: Kind::Dir(_), ..
                            }) => None,
                            _ => Some(Class::Skipped(Skip::Changed)),
                        },
                    };
                    if let Some(why) = why {
                        self.planned[i].class = why;
                        changed = true;
                        break;
                    }
                }
            }
            changed |= self.drop_links(view)?;
            changed |= match self.drop_unverified(view)? {
                Ok(c) => c,
                Err(why) => return Ok(Some(why)),
            };
            changed |= self.drop_incomplete_units();
            if !changed {
                return Ok(None);
            }
        }
    }

    /// Drop every add of a created-once directory the run creates, should any path of the
    /// source below it not be added. Whether any dropped.
    fn drop_incomplete_units(&mut self) -> bool {
        let mut units: Vec<Vec<String>> = Vec::new();
        if self.top_unit {
            units.push(Vec::new());
        }
        units.extend(
            self.planned
                .iter()
                .filter(|p| p.kind == PKind::Dir && p.class.adds() && self.create_once(&p.dest))
                .map(|p| p.dest.clone()),
        );
        let mut changed = false;
        for unit in units {
            // A name the tree cannot hold is shown lossily: it is below where its parent is.
            let below = |p: &Planned| match p.class {
                Class::Skipped(Skip::Name) => p.dest[..p.dest.len() - 1].starts_with(&unit),
                _ => p.dest.starts_with(&unit),
            };
            if self
                .planned
                .iter()
                .any(|p| below(p) && !matches!(p.class, Class::Add | Class::IncompleteUnit))
            {
                for p in self.planned.iter_mut().filter(|p| below(p)) {
                    if p.class.adds() {
                        p.class = Class::IncompleteUnit;
                        changed = true;
                    }
                }
            }
        }
        changed
    }

    /// Drop every link the candidate tree — the tree and what remains to add — cannot keep:
    /// one leading out of the top, or to a path of the source the run does not bring.
    fn drop_links(&mut self, view: &mut View<'_>) -> Result<bool> {
        let mut changed = false;
        for i in 0..self.planned.len() {
            let PKind::Link(target) = self.planned[i].kind.clone() else {
                continue;
            };
            if !self.planned[i].class.adds() {
                continue;
            }
            let class = match self.link(view, i, &target)? {
                Link::Out => Class::LinkOut,
                Link::TargetMissing => Class::Skipped(Skip::TargetMissing),
                Link::Found | Link::Dangling => {
                    self.planned[i].dangling =
                        matches!(self.link(view, i, &target)?, Link::Dangling);
                    continue;
                }
            };
            self.planned[i].class = class;
            changed = true;
        }
        Ok(changed)
    }

    /// Where link `i`, to `target`, leads in the candidate tree, walked as a reader walks
    /// it from the link's directory.
    fn link(&self, view: &mut View<'_>, i: usize, target: &str) -> Result<Link> {
        let dest = &self.planned[i].dest;
        let from = &dest[..dest.len() - 1];
        // The batch's lexical check: never above the top's root, whatever exists.
        let mut at = from.to_vec();
        for c in target.split('/') {
            if c == ".." {
                if at.pop().is_none() {
                    return Ok(Link::Out);
                }
            } else {
                at.push(c.to_string());
            }
        }
        // The link itself is the first hop.
        Ok(match self.walk(view, from, target, 1, &mut Vec::new())? {
            Walked::Found(..) => Link::Found,
            Walked::Escapes => Link::Out,
            Walked::Missing(at) => match self.by_dest.get(&at) {
                Some(&j) if self.planned[j].class.dropped() => Link::TargetMissing,
                _ => Link::Dangling,
            },
        })
    }

    /// What `names` is in the candidate tree: what the run adds, else what the tree has.
    fn candidate(&self, view: &mut View<'_>, names: &[String]) -> Result<Option<PKind>> {
        if let Some(&j) = self.by_dest.get(names) {
            let p = &self.planned[j];
            if p.class.adds() {
                return Ok(Some(p.kind.clone()));
            }
        }
        Ok(view.entry(names)?.map(|e| match e.kind {
            Kind::Dir(_) => PKind::Dir,
            Kind::File(_) => PKind::File,
            Kind::Link { target } => PKind::Link(target),
        }))
    }

    /// Resolve `target` from the directory `from` of the candidate tree as
    /// [`Artifacts::walk`] resolves a link: `..` never above the root, at most [`MAX_HOPS`]
    /// links, including the initial link if any. Record existing paths in `touched`
    /// and return the stopping point for a missing target.
    fn walk(
        &self,
        view: &mut View<'_>,
        from: &[String],
        target: &str,
        hops: usize,
        touched: &mut Vec<Vec<String>>,
    ) -> Result<Walked> {
        let mut todo: std::collections::VecDeque<String> =
            target.split('/').map(str::to_string).collect();
        let mut at = from.to_vec();
        let mut hops = hops;
        while let Some(name) = todo.pop_front() {
            if name == ".." {
                if at.pop().is_none() {
                    return Ok(Walked::Escapes);
                }
                continue;
            }
            at.push(name);
            let here = self.candidate(view, &at)?;
            if here.is_some() {
                touched.push(at.clone());
            }
            match here {
                None => return Ok(Walked::Missing(at)),
                Some(PKind::Dir) => {}
                Some(PKind::File) if todo.is_empty() => return Ok(Walked::Found(at, PKind::File)),
                Some(PKind::File) => return Ok(Walked::Missing(at)),
                Some(PKind::Link(t)) => {
                    hops += 1;
                    if hops > MAX_HOPS {
                        return Ok(Walked::Escapes);
                    }
                    at.pop();
                    for c in t.split('/').rev() {
                        todo.push_front(c.to_string());
                    }
                }
            }
        }
        Ok(Walked::Found(at, PKind::Dir))
    }

    /// Store every file the run adds, `jobs` at a time, and with `compare` read every file
    /// the registry holds with the same size. The stop that ended it early, if one did.
    fn ingest(&mut self, ingest: &Ingest<'_, '_>) -> Result<Option<Stop>> {
        let reads: Vec<usize> = (0..self.planned.len())
            .filter(|&i| {
                let p = &self.planned[i];
                p.kind == PKind::File
                    && (p.class.adds() || (self.req.compare && p.class == Class::Present))
            })
            .collect();
        let next = AtomicUsize::new(0);
        let stopped = AtomicBool::new(false);
        let results: Mutex<Vec<(usize, Result<Read>)>> = Mutex::new(Vec::new());
        let (files, bytes) = (AtomicUsize::new(0), std::sync::atomic::AtomicU64::new(0));
        let jobs = self.req.jobs.clamp(1, MAX_JOBS);
        let this = &*self;
        std::thread::scope(|s| {
            for _ in 0..jobs {
                s.spawn(|| {
                    while !stopped.load(Ordering::Relaxed) {
                        let n = next.fetch_add(1, Ordering::Relaxed);
                        let Some(&i) = reads.get(n) else { break };
                        let p = &this.planned[i];
                        let item = &this.scan.items[p.item.expect("a file of the source")];
                        let read = if p.class.adds() {
                            ingest
                                .file(this.anchor, &this.to_source, item)
                                .map(Read::Got)
                        } else {
                            ingest::sha256_of(this.anchor, &this.to_source, item, &|| ingest.stop())
                                .map(|r| r.map_or_else(Read::Got, Read::Sha256))
                        };
                        let stop = matches!(read, Err(_) | Ok(Read::Got(Got::Stopped(_))));
                        if let Ok(Read::Got(Got::Stored(ing))) = &read {
                            let f = files.fetch_add(1, Ordering::Relaxed) as u64 + 1;
                            let b =
                                bytes.fetch_add(ing.info.size, Ordering::Relaxed) + ing.info.size;
                            (this.cx.emit)(Event::Progress { files: f, bytes: b });
                        }
                        results
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push((i, read));
                        if stop {
                            stopped.store(true, Ordering::Relaxed);
                        }
                    }
                });
            }
        });
        let mut stop = None;
        for (i, read) in results.into_inner().unwrap_or_else(|e| e.into_inner()) {
            let p = &mut self.planned[i];
            match read? {
                Read::Got(Got::Stored(ing)) => p.ingested = Some(ing),
                Read::Got(Got::Skipped(s)) => p.class = Class::Skipped(s),
                Read::Got(Got::Stopped(s)) => stop = Some(s),
                Read::Sha256(sha) => p.compared = Some(sha),
            }
        }
        Ok(stop)
    }

    /// Store again the files whose closure holds `digest`, which the store lost; the stop
    /// that ended it early, if one did.
    fn ingest_again(&mut self, ingest: &Ingest<'_, '_>, digest: &str) -> Result<Option<Stop>> {
        for i in 0..self.planned.len() {
            let Some(ing) = &self.planned[i].ingested else {
                continue;
            };
            if !ing.closure.iter().any(|d| d == digest) {
                continue;
            }
            let item = &self.scan.items[self.planned[i].item.context("a file of the source")?];
            match ingest.file(self.anchor, &self.to_source, item)? {
                Got::Stored(ing) => self.planned[i].ingested = Some(ing),
                Got::Skipped(s) => self.planned[i].class = Class::Skipped(s),
                Got::Stopped(s) => return Ok(Some(s)),
            }
        }
        Ok(None)
    }

    /// Under the directory lock, recheck the plan, discard invalid additions, build the
    /// tree, check quotas and commit.
    fn attempt(&mut self) -> Result<Attempted> {
        let a = self.a;
        let txn = match a.begin(&self.dir) {
            Ok(t) => t,
            Err(e) if WriteRefused::of(&e) == Some(WriteRefused::HandingOver) => {
                return Ok(Attempted::Stopped(Stop::HandingOver));
            }
            Err(e) => return Err(e),
        };
        if (self.cx.control.read_only)() {
            return Ok(Attempted::Stopped(Stop::ReadOnly));
        }
        let current = txn.current()?;
        let mut view = View::new(a, current.as_ref().map(|(_, r)| r.current.clone()));
        if let Some(why) = self.unit_ancestor(&mut view)? {
            return Ok(Attempted::Refused(why));
        }
        self.recheck(&mut view)?;
        let revocations = a.revocations()?;
        if let Some(why) = self.settle(&mut view, Some(&revocations))? {
            return Ok(Attempted::Refused(why));
        }
        let adds: Vec<usize> = {
            let mut v: Vec<usize> = (0..self.planned.len())
                .filter(|&i| self.planned[i].class.adds())
                .collect();
            v.sort_by(|x, y| self.planned[*x].dest.cmp(&self.planned[*y].dest));
            v
        };
        if adds.is_empty() {
            if current.is_some() {
                txn.sync_current()?;
            }
            return Ok(Attempted::Done {
                record: current.as_ref().map(|(d, _)| d.clone()),
                tree: current.map(|(_, r)| r.current.digest),
                committed: false,
                unknown: false,
                not_durable: None,
            });
        }
        match self.build_and_commit(&txn, current.as_ref().map(|(_, r)| r), &adds) {
            Ok(done) => Ok(done),
            Err(e) => {
                if WriteRefused::of(&e) == Some(WriteRefused::Full) {
                    return Ok(Attempted::Full);
                }
                if let Some(m) = MissingObject::of(&e) {
                    return Ok(Attempted::Missing(m.0.clone()));
                }
                Err(e)
            }
        }
    }

    /// Look every planned path up again: the report then describes the tree the run leaves.
    /// A path whose new class needs what the run did not read is skipped as changed.
    fn recheck(&mut self, view: &mut View<'_>) -> Result<()> {
        for i in 0..self.planned.len() {
            let before = self.planned[i].class.clone();
            if !matches!(
                before,
                Class::Add | Class::Present | Class::Conflict { .. } | Class::Descend
            ) {
                continue;
            }
            let seen = self.planned[i].seen.clone();
            let now = self.classify(view, i)?;
            let p = &self.planned[i];
            let class = match (&before, now) {
                // A path frozen since the plan conflicts, whatever it holds.
                (
                    Class::Add,
                    frozen @ Class::Conflict {
                        holder: Holder::Frozen,
                        ..
                    },
                ) => frozen,
                // An add found in place: the same bytes are there, however cut, or others.
                (Class::Add, Class::Present | Class::Conflict { .. }) if p.kind == PKind::File => {
                    let have = view.entry(&p.dest)?;
                    match (&p.ingested, have) {
                        (Some(ing), Some(e)) if e.kind == Kind::File(ing.info.clone()) => {
                            Class::Present
                        }
                        (_, Some(e)) => Class::Conflict {
                            holder: match self.state(view, &p.dest)? {
                                State::Frozen => Holder::Frozen,
                                State::Blocked(h) => h,
                                State::Exists(_) | State::Absent => view.holder(&e)?,
                            },
                            have: Some(describe(&e.kind)),
                        },
                        (_, None) => self.classify(view, i)?,
                    }
                }
                (Class::Add, now) => now,
                // Absent now, and never read: the next run brings it.
                (_, Class::Add) => Class::Skipped(Skip::Changed),
                (_, Class::Present)
                    if self.req.compare
                        && p.kind == PKind::File
                        && self.planned[i].seen != seen =>
                {
                    Class::Skipped(Skip::Changed)
                }
                (_, now) => now,
            };
            self.planned[i].class = class;
        }
        if self.req.compare {
            self.compare(view)?;
        }
        Ok(())
    }

    /// With `compare`, a file present by size is present only with the same sha256.
    fn compare(&mut self, view: &mut View<'_>) -> Result<()> {
        for i in 0..self.planned.len() {
            if self.planned[i].class != Class::Present || self.planned[i].kind != PKind::File {
                continue;
            }
            let Some(e) = view.entry(&self.planned[i].dest)? else {
                continue;
            };
            let Kind::File(info) = &e.kind else { continue };
            let p = &self.planned[i];
            let same = match (&p.ingested, &p.compared) {
                (Some(ing), _) => ing.info.sha256 == info.sha256,
                (None, Some(sha)) => *sha == info.sha256,
                (None, None) => false,
            };
            if !same {
                let holder = view.holder(&e)?;
                self.planned[i].class = Class::Conflict {
                    holder,
                    have: Some(describe(&e.kind)),
                };
            }
        }
        Ok(())
    }

    /// Build the tree of the adds `adds` onto `record`'s, hold it to the top's quotas and
    /// commit it, unstamped.
    fn build_and_commit(
        &self,
        txn: &Txn<'_>,
        record: Option<&super::objects::Record>,
        adds: &[usize],
    ) -> Result<Attempted> {
        let a = self.a;
        // Defer this transaction's objects until the quota check passes.
        // The run has already stored and leased the file data.
        txn.defer();
        // One provenance per job the mapping names, one for the rest.
        let mut groups: Vec<(Option<&CiClaims>, BTreeMap<String, Source>)> = Vec::new();
        for &i in adds {
            let path = self.planned[i].dest.join("/");
            let job = self.identity_of(&self.planned[i]);
            let at = match groups.iter().position(|(j, _)| *j == job) {
                Some(at) => at,
                None => {
                    groups.push((job, BTreeMap::new()));
                    groups.len() - 1
                }
            };
            groups[at].1.insert(path, Source::Legacy);
        }
        let mut sets = Sets::default();
        for (job, sources) in groups {
            sets.extend(txn.put_sets(&Provenance {
                published: job.cloned(),
                owner: None,
                sources,
            })?);
        }
        let mut root = match record {
            Some(r) => Node::open(a, &r.current)?,
            None => Node::default(),
        };
        for &i in adds {
            let p = &self.planned[i];
            let (name, dirs) = p.dest.split_last().context("a path names an entry")?;
            let mut node = &mut root;
            for d in dirs {
                node.get(a, d)?;
                node = node.child(a, d)?;
            }
            let (kind, object) = match &p.kind {
                PKind::Dir => (Kind::Dir(TreeTotals::default()), placeholder()),
                PKind::File => {
                    let ing = p.ingested.as_ref().context("an added file is stored")?;
                    (Kind::File(ing.info.clone()), ing.object.clone())
                }
                PKind::Link(t) => (Kind::Link { target: t.clone() }, txn.put_link(t)?),
            };
            node.set(
                a,
                name,
                Some(Entry {
                    name: name.clone(),
                    kind,
                    object,
                    mode: p.mode,
                    mtime: p.mtime,
                    set: placeholder(),
                    owner: None,
                    order: None,
                    origin: None,
                }),
            )?;
            node.fresh.insert(name.clone());
            if p.kind == PKind::Dir {
                node.children.insert(name.clone(), Node::new_dir());
            }
        }
        let (built, _) = edit::build(a, txn, &mut root, &mut Vec::new(), Some(&sets))?;
        let now = vk_peer::now_secs();
        let released =
            match a.publication_change(self.policy, &self.req.top, record, &built, now, true)? {
                Ok(r) => r,
                Err(over) => return Ok(Attempted::Quota(over)),
            };
        let owners = (
            record.and_then(|r| r.owner.clone()),
            record.and_then(|r| r.ref_owner.clone()),
        );
        let tree = built.root().digest.clone();
        (self.cx.control.in_commit)();
        let committed = txn.commit_locked(
            &built,
            Retention::Keep,
            owners,
            Some(released),
            now,
            Stamp::None,
        );
        let (digest, not_durable) = match committed {
            Ok(d) => (d, None),
            // Failed past its rename: the new record is what readers get.
            Err(e) => match txn.current() {
                Ok(Some((d, r))) if r.current.digest == tree => (d, Some(format!("{e:#}"))),
                _ => return Err(e),
            },
        };
        let unknown = txn
            .current()?
            .is_some_and(|(_, r)| r.published == Stamp::Unknown);
        Ok(Attempted::Done {
            record: Some(digest),
            tree: Some(tree),
            committed: true,
            unknown,
            not_durable,
        })
    }

    /// Estimate quota usage from the top's record and the sizes found during the scan.
    fn over_quota(&self, record: Option<&super::objects::Record>) -> Result<Option<String>> {
        let grow = |below: &[String]| {
            let mut u = super::objects::Usage::default();
            for p in self.planned.iter().filter(|p| p.class.adds()) {
                if p.dest.starts_with(below) {
                    let bytes = match (&p.kind, p.item) {
                        (PKind::File, Some(i)) => self.scan.items[i].stat.size,
                        _ => 0,
                    };
                    u.add(super::objects::Usage { bytes, entries: 1 });
                }
            }
            u
        };
        self.a.publication_growth(
            self.policy,
            &self.req.top,
            record,
            &grow,
            vk_peer::now_secs(),
        )
    }

    /// Report every path as the run leaves it, and the status that makes.
    fn report(&self, summary: &mut Summary, plan: bool) -> (Status, Summary) {
        let mut order: Vec<&Planned> = self.planned.iter().collect();
        order.sort_by(|x, y| x.shown.cmp(&y.shown));
        let mut incomplete = false;
        let orphans = self
            .orphans
            .iter()
            .cloned()
            .chain(self.unused_identities())
            .map(Some);
        let lines = order.into_iter().map(|p| self.line(p, plan)).chain(orphans);
        for line in lines {
            let Some(line) = line else {
                continue;
            };
            if matches!(line.action.as_str(), "added" | "add") {
                summary.bytes += line.size.unwrap_or(0);
            }
            incomplete |= line.incomplete();
            *summary.actions.entry(line.action.clone()).or_default() += 1;
            (self.cx.emit)(Event::Line(&line));
        }
        let status = match incomplete {
            true => Status::Incomplete,
            false => Status::Complete,
        };
        (status, summary.clone())
    }

    /// The mapped job if the file's path and SHA-256 match.
    fn identity_of(&self, p: &Planned) -> Option<&CiClaims> {
        let ing = p.ingested.as_ref()?;
        let (want, job) = self.req.identity.as_ref()?.by_path.get(&p.dest.join("/"))?;
        (p.kind == PKind::File && *want == ing.info.sha256).then_some(job)
    }

    /// Report mapped paths without a file to add. Mismatches have their own report.
    fn unused_identities(&self) -> Vec<Line> {
        let Some(id) = &self.req.identity else {
            return Vec::new();
        };
        id.by_path
            .iter()
            .filter(|(path, _)| {
                let names: Vec<String> = path.split('/').map(str::to_string).collect();
                !self.by_dest.get(&names).is_some_and(|&i| {
                    let p = &self.planned[i];
                    p.kind == PKind::File
                        && matches!(p.class, Class::Add | Class::IdentityMismatch { .. })
                })
            })
            .map(|(path, (want, _))| Line {
                path: path.clone(),
                action: "identity-unused".into(),
                want: Some(want.clone()),
                ..Line::default()
            })
            .collect()
    }

    fn line(&self, p: &Planned, plan: bool) -> Option<Line> {
        let kind = match p.kind {
            PKind::File => "file",
            PKind::Dir => "dir",
            PKind::Link(_) => "link",
        };
        let mut line = Line {
            path: p.shown.clone(),
            kind: Some(kind.into()),
            target: match &p.kind {
                PKind::Link(t) => Some(t.clone()),
                _ => None,
            },
            ..Line::default()
        };
        line.action = match &p.class {
            Class::Descend => return None,
            Class::Add => {
                if let Some(ing) = &p.ingested {
                    line.size = Some(ing.info.size);
                    line.sha256 = Some(ing.info.sha256.clone());
                    line.identity = self.identity_of(p).map(|_| true);
                } else if plan && p.kind == PKind::File {
                    // As scanned: what the run would read.
                    line.size = p.item.map(|i| self.scan.items[i].stat.size);
                }
                match (plan, p.dangling) {
                    (_, true) => "dangling",
                    (true, false) => "add",
                    (false, false) => "added",
                }
            }
            Class::Present => "present",
            Class::Conflict { holder, have } => {
                line.holder = Some(holder.name().into());
                line.have = have.clone();
                line.source = match &p.kind {
                    PKind::Link(t) => Some(format!("link to {t}")),
                    PKind::Dir => Some("directory".into()),
                    PKind::File => p
                        .item
                        .map(|i| format!("{} bytes", self.scan.items[i].stat.size)),
                };
                "conflict"
            }
            Class::Skipped(s) => {
                line.reason = Some(s.reason());
                "skipped"
            }
            Class::LinkOut => "link-out",
            Class::IncompleteUnit => "incomplete-unit",
            Class::IdentityMismatch { want, got } => {
                line.want = Some(want.clone());
                line.got = Some(got.clone());
                "identity-mismatch"
            }
            Class::Withheld {
                file,
                want,
                got,
                unrecognized,
            } => {
                line.reason = Some(
                    match unrecognized {
                        true => "sums-unrecognized",
                        false => "sha256sum",
                    }
                    .into(),
                );
                line.file = Some(file.clone());
                line.want = want.clone();
                line.got = got.clone();
                "withheld"
            }
        }
        .to_string();
        Some(line)
    }
}

/// What a worker read of a file: stored, or with `compare` its sha256.
enum Read {
    Got(Got),
    Sha256(String),
}

/// Where a link leads in the candidate tree.
enum Link {
    Found,
    Dangling,
    TargetMissing,
    Out,
}

enum Walked {
    /// What it names, and what that is: a file or a directory.
    Found(Vec<String>, PKind),
    Missing(Vec<String>),
    Escapes,
}

/// An existing entry, for a conflict's line.
fn describe(kind: &Kind) -> String {
    match kind {
        Kind::File(FileInfo { size, sha256 }) => format!("file of {size} bytes, sha256 {sha256}"),
        Kind::Link { target } => format!("link to {target}"),
        Kind::Dir(_) => "directory".into(),
    }
}

#[cfg(test)]
mod tests;
