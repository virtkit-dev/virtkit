//! Apply adds, replacements, links and removals together under the directory lock.
//! Grants determine where a job may write. Root policies and entry ownership determine
//! what it may change. A stale batch runs only adds, or nothing in an atomic directory.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use vk_hub_proto::token::{CiClaims, DirGrant, Trust};

use super::delegations::Delegation;
use super::dirs::{Directory, Resolved, StoredTree, Txn, Walk, names};
use super::exports::Export;
use super::files::Staging;
use super::handoffs::Handed;
use super::objects::{
    self, DirOwner, Entry, FileBody, INDEX, Kind, MANIFEST, MAX_DEPTH, ObjectRef, Origin,
    ParsedTree, Provenance, Published, RefOwner, Retention, ShardRef, Source, Stamp, TreeTotals,
    Usage,
};
use super::policy::PublishRoot;
use super::quota::{exceeded, plus};
use super::{Artifacts, WriteRefused};
use crate::digest_hex;

/// The most operations one batch holds.
pub const MAX_OPS: usize = 4096;

/// How long a space lasts after its pipeline's last write.
pub const SPACE_TTL: u64 = 7 * 24 * 3600;

/// One change of a batch, its path relative to the directory the batch names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// Add a file or subtree. An identical add can still claim ref ownership.
    Add { path: String, source: String },
    /// Replace a file or link, or add it.
    Replace { path: String, source: String },
    /// Create or move a link.
    Link { path: String, target: String },
    /// Remove a file, link or empty directory; one already gone changes nothing.
    Remove { path: String },
}

impl Op {
    pub fn path(&self) -> &str {
        match self {
            Op::Add { path, .. }
            | Op::Replace { path, .. }
            | Op::Link { path, .. }
            | Op::Remove { path } => path,
        }
    }
}

/// Who writes a batch.
pub enum Writer<'a> {
    /// A placed job, as its token says, with its directory grants, and the delegation it
    /// presents, if any: it then writes as the delegation's parent pipeline, where the
    /// delegation says ([`Delegation::writes`]), and reads its sources where the delegation
    /// reads. A redeemed handoff ticket also grants access to its export.
    Job {
        ci: &'a CiClaims,
        grants: &'a [DirGrant],
        delegation: Option<&'a Delegation>,
        handoff: Option<&'a Handed>,
    },
    /// Maintenance keys can only remove entries in writable publication roots.
    /// Ownership and path policies do not restrict these removals.
    Maintenance,
}

/// What became of one operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Applied,
    /// It was so already.
    Unchanged,
    /// A newer pipeline set its ordered path: skipped.
    Stale,
    /// Not applied, since the batch is stale.
    Withheld,
}

/// A batch that went through: the directory's record and tree after it, `None` for a
/// directory that still has none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Done {
    pub record: Option<String>,
    pub tree: Option<String>,
    /// A newer pipeline set an ordered path. Only adds run, or nothing in an atomic directory.
    pub stale: bool,
    pub ops: Vec<Outcome>,
}

/// Why a batch changed nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Malformed: an operation, by index, or the whole batch.
    Invalid {
        op: Option<usize>,
        reason: String,
    },
    /// Not the writer's to make.
    Denied {
        op: usize,
        reason: String,
    },
    /// Contradicts the directory as it is.
    Conflict {
        op: usize,
        reason: String,
    },
    /// Chunks of completed files the writer's pipeline has not staged, by digest.
    Missing(Vec<String>),
    /// Digests of files the writer's pipeline must complete before retrying the batch.
    /// A completion may be missing or expired.
    Incomplete(Vec<String>),
    /// The directory, or the provenance of what the batch adds, would pass what the store's
    /// objects can name.
    TooLarge(String),
    /// `If-Match` named another record: the current one.
    Changed {
        current: Option<String>,
    },
    /// It would pass a quota: which, and by what.
    Quota(String),
    Full,
    HandingOver,
}

impl From<WriteRefused> for Refused {
    fn from(r: WriteRefused) -> Self {
        match r {
            WriteRefused::Full => Refused::Full,
            WriteRefused::HandingOver => Refused::HandingOver,
        }
    }
}

/// What a batch puts at a path.
#[derive(Clone, Debug)]
enum Put {
    /// `file:<digest>`.
    File(String),
    /// `space:<path>`, in the writer's own space.
    Space(String),
    /// `export:<id>/<path>`, in an export the writer reads.
    Export { id: String, path: String },
    /// `delegated:<path>`, in the path of its parent's space the writer's delegation reaches.
    Delegated(String),
    /// `handoff:<path>`, in the export the handoff ticket the writer redeemed hands over.
    Handoff(String),
}

impl Put {
    /// Whether it names sealed content, which a grant with `trust` may take.
    fn sealed(&self) -> bool {
        matches!(self, Put::Export { .. } | Put::Handoff(_))
    }
}

/// Whether a grant trusting only `trust` takes an entry from `source`: an export a protected
/// pipeline sealed, or one a handoff promoted. Nothing else is trusted.
fn trusted(trust: &[Trust], source: &Source) -> bool {
    let Source::Export {
        sealer, promotion, ..
    } = source
    else {
        return false;
    };
    trust.iter().any(|t| match t {
        Trust::Protected => sealer.protected,
        Trust::Promoted => promotion.is_some(),
    })
}

#[derive(Clone, Debug)]
enum Planned {
    Put { replace: bool, source: Put },
    Link { target: String },
    Remove,
}

/// One operation, parsed and authorized.
struct Step {
    /// Its path from the directory's root.
    path: Vec<String>,
    planned: Planned,
    /// Depth of the entry the grant assigns to the writer's ref. Zero names the directory
    /// itself. `None` means the grant assigns no ownership.
    owned: Option<usize>,
}

/// A grant of the directory's root: its names from the top directory, and whether it covers
/// what is below them.
struct Granted<'a> {
    grant: &'a DirGrant,
    names: Vec<String>,
    below: bool,
}

impl Granted<'_> {
    fn covers(&self, full: &[String]) -> bool {
        (full.len() == self.names.len() || (self.below && full.len() > self.names.len()))
            && self.names.iter().zip(full).all(|(g, n)| g == "*" || g == n)
    }

    /// Whether it covers `full` and everything below it: a grant of the named entry alone
    /// takes a file or link there, never a subtree.
    fn covers_below(&self, full: &[String]) -> bool {
        self.below && full.len() >= self.names.len() && self.covers(full)
    }
}

/// `grants` on `root` the job writes through. On its own, those not held for delegations.
/// Presenting `delegation`, every one, each cut down to what of it lies in the directories
/// the delegation names.
fn granted<'a>(
    grants: &'a [DirGrant],
    root: &str,
    delegation: Option<&Delegation>,
) -> Vec<Granted<'a>> {
    let publish = delegation.map(|d| d.publish_paths(root));
    let mut out = Vec::new();
    for g in grants {
        if !(g.via.is_none() || delegation.is_some()) || !g.publishable() {
            continue;
        }
        let Some((groot, path)) = g.dir.split_once(':') else {
            continue;
        };
        if groot != root {
            continue;
        }
        let names: Vec<String> = (path.trim_end_matches('/').split('/'))
            .map(str::to_string)
            .collect();
        let whole = (names, path.ends_with('/'));
        let covered = match &publish {
            Some(publish) => super::delegations::narrowed(&whole, publish),
            None => vec![whole],
        };
        out.extend(covered.into_iter().map(|(names, below)| Granted {
            grant: g,
            names,
            below,
        }));
    }
    out
}

/// A new entry's content, before it has a name.
#[derive(Clone, Debug)]
pub(super) struct Content {
    pub(super) kind: Kind,
    pub(super) object: ObjectRef,
    pub(super) mode: u32,
}

/// A directory of the tree a batch changes: what of it has been read, and what changed.
#[derive(Default)]
struct Node {
    /// The shards of a sharded tree, by first name; `None` for a whole or new one.
    shards: Option<Vec<ShardRef>>,
    /// The shards read into `entries`.
    loaded: BTreeSet<usize>,
    /// Every entry of a whole tree; of a sharded one, those of the shards read.
    entries: BTreeMap<String, Entry>,
    /// The shards that changed.
    changed: BTreeSet<usize>,
    /// Whether anything of it changed.
    dirty: bool,
    /// Subdirectories descended into.
    children: BTreeMap<String, Node>,
    /// Names this batch set, whose entry takes the batch's set.
    fresh: BTreeSet<String>,
}

impl Node {
    fn open(a: &Artifacts, tree: &ObjectRef) -> Result<Node> {
        Ok(match objects::parse_tree(&a.object(tree)?)? {
            ParsedTree::Whole(entries, _) => Node {
                entries: entries.into_iter().map(|e| (e.name.clone(), e)).collect(),
                ..Node::default()
            },
            ParsedTree::Sharded(shards, _) => Node {
                shards: Some(shards),
                ..Node::default()
            },
        })
    }

    fn new_dir() -> Node {
        Node {
            dirty: true,
            ..Node::default()
        }
    }

    /// Read the shard that would hold `name`, if the tree is sharded; its index.
    fn load(&mut self, a: &Artifacts, name: &str) -> Result<Option<usize>> {
        let Some(shards) = &self.shards else {
            return Ok(None);
        };
        let i = objects::shard_for(shards, name);
        if self.loaded.insert(i) {
            for e in objects::parse_shard(&a.object(&shards[i].object)?)? {
                self.entries.insert(e.name.clone(), e);
            }
        }
        Ok(Some(i))
    }

    fn get(&mut self, a: &Artifacts, name: &str) -> Result<Option<Entry>> {
        self.load(a, name)?;
        Ok(self.entries.get(name).cloned())
    }

    /// Set `name` to `entry`, or remove it.
    fn set(&mut self, a: &Artifacts, name: &str, entry: Option<Entry>) -> Result<()> {
        if let Some(i) = self.load(a, name)? {
            self.changed.insert(i);
        }
        self.dirty = true;
        match entry {
            Some(e) => {
                self.entries.insert(name.to_string(), e);
            }
            None => {
                self.entries.remove(name);
                self.children.remove(name);
                self.fresh.remove(name);
            }
        }
        Ok(())
    }

    /// The subdirectory `name`, which must be a directory entry.
    fn child(&mut self, a: &Artifacts, name: &str) -> Result<&mut Node> {
        if !self.children.contains_key(name) {
            let e = self.entries.get(name).context("no such directory")?;
            let node = Node::open(a, &e.object)?;
            self.children.insert(name.to_string(), node);
        }
        Ok(self.children.get_mut(name).expect("just inserted"))
    }

    /// Whether it holds no entry, every shard read to tell.
    fn is_empty(&mut self, a: &Artifacts) -> Result<bool> {
        if let Some(shards) = &self.shards {
            let firsts: Vec<String> = shards.iter().map(|s| s.first.clone()).collect();
            for first in firsts {
                self.load(a, &first)?;
            }
        }
        Ok(self.entries.is_empty())
    }

    fn changed_below(&self) -> bool {
        self.dirty || self.children.values().any(Node::changed_below)
    }
}

/// A batch under way: its directory's tree as changed so far, and what it added.
struct Work<'a, 't> {
    a: &'a Artifacts,
    txn: &'t Txn<'a>,
    root: Node,
    /// The tree before the batch, `None` for a new directory.
    before: Option<ObjectRef>,
    /// The record's ref owner, as the batch leaves it.
    ref_owner: Option<RefOwner>,
    ref_owner_changed: bool,
    /// What the batch added, by path from the root.
    added: BTreeMap<String, Source>,
    /// The pipeline owning each set read, by its digest.
    set_owners: HashMap<String, Option<DirOwner>>,
    /// Whether each path from the root was there before the batch.
    existed_before: HashMap<Vec<String>, bool>,
    now: u64,
}

/// What a new entry names until the batch stores it: its set, or a new directory's tree.
fn placeholder() -> ObjectRef {
    ObjectRef {
        media_type: MANIFEST.to_string(),
        digest: String::new(),
        size: 0,
    }
}

impl Artifacts {
    /// Apply `writer`'s `ops` relative to `base` in `dir` if the record matches `if_match`
    /// when supplied. A refusal leaves the directory unchanged. A stale batch runs only
    /// adds, or nothing in an atomic directory. If the store appears full, retry once
    /// after a successful recount of stale usage.
    pub fn apply(
        &self,
        dir: &Directory,
        base: &str,
        ops: &[Op],
        writer: &Writer<'_>,
        if_match: Option<&str>,
    ) -> Result<std::result::Result<Done, Refused>> {
        let done = self.apply_once(dir, base, ops, writer, if_match)?;
        if done == Err(Refused::Full) && self.recount_if_stale() {
            return self.apply_once(dir, base, ops, writer, if_match);
        }
        Ok(done)
    }

    fn apply_once(
        &self,
        dir: &Directory,
        base: &str,
        ops: &[Op],
        writer: &Writer<'_>,
        if_match: Option<&str>,
    ) -> Result<std::result::Result<Done, Refused>> {
        let invalid = |op: Option<usize>, reason: String| Ok(Err(Refused::Invalid { op, reason }));
        if ops.is_empty() || ops.len() > MAX_OPS {
            return invalid(None, format!("a batch holds 1 to {MAX_OPS} operations"));
        }
        let (ci, job_grants, delegation, handed) = match writer {
            Writer::Job {
                ci,
                grants,
                delegation,
                handoff,
            } => (Some(*ci), *grants, *delegation, *handoff),
            Writer::Maintenance => (None, &[][..], None, None),
        };
        // The delegation the batch writes through, as its parent pipeline; one that names no
        // path of the directory's root lends the job its sources, and the job writes as itself.
        let lent = delegation;
        let delegation = delegation.filter(|d| d.writes(dir));
        let maintenance = ci.is_none();
        if maintenance && let Some(i) = ops.iter().position(|o| !matches!(o, Op::Remove { .. })) {
            return invalid(Some(i), "a maintenance key only removes".into());
        }
        let own = ci.map(|ci| DirOwner {
            gitlab: ci.gitlab.clone(),
            project_id: ci.project_id,
            pipeline: ci.pipeline,
        });
        let space_of = |p: &DirOwner| Directory::Space {
            gitlab: p.gitlab.clone(),
            project_id: p.project_id,
            pipeline: p.pipeline,
        };
        // The job's own space, which its `space:` sources read.
        let own_space = own.as_ref().map(space_of);
        // Delegated writes use the parent's ownership, order, space and quota.
        // A retried bridge's child can then replace the first child's entries.
        let pipeline = match delegation {
            Some(d) => Some(d.parent()),
            None => own.clone(),
        };
        let space = pipeline.as_ref().map(space_of);
        // A space is its pipeline's alone, with no policies; a publication directory is
        // written through grants, within its root's policies.
        let (policy, top) = match dir {
            Directory::Space { .. } if space.as_ref() == Some(dir) => (None, None),
            Directory::Space { .. } => {
                return Ok(Err(Refused::Denied {
                    op: 0,
                    reason: "a space is its own pipeline's".into(),
                }));
            }
            Directory::Export { .. } => {
                return Ok(Err(Refused::Denied {
                    op: 0,
                    reason: "an export is sealed: nothing writes it".into(),
                }));
            }
            Directory::Publish { root, top } => match self.publish_root(root) {
                Some(p) => (Some(p), Some(top.as_str())),
                None => {
                    return Ok(Err(Refused::Denied {
                        op: 0,
                        reason: format!("no publication root {root:?} takes writes"),
                    }));
                }
            },
        };
        if dir.repository().is_err() {
            return invalid(None, "no such directory".into());
        }
        let base = match names(base) {
            Ok(n) if !n.iter().any(|n| n == "..") => n,
            _ => return invalid(None, format!("{base:?} is not a path")),
        };
        // The path of its parent's space a delegation writes stands as the batch's one grant.
        let space_grant = DirGrant {
            dir: String::new(),
            owned: None,
            via: None,
            trust: Vec::new(),
        };
        let grants = match (dir, delegation) {
            (Directory::Publish { root, .. }, _) => granted(job_grants, root, delegation),
            (Directory::Space { .. } | Directory::Export { .. }, Some(d)) => match d.write_path() {
                Some((names, below)) => vec![Granted {
                    grant: &space_grant,
                    names,
                    below,
                }],
                None => {
                    return Ok(Err(Refused::Denied {
                        op: 0,
                        reason: "this delegation writes no path of its pipeline's space".into(),
                    }));
                }
            },
            (Directory::Space { .. } | Directory::Export { .. }, None) => Vec::new(),
        };
        // Whether grants say where the batch writes: in a publication directory, and in a
        // space written through a delegation.
        let confined = !maintenance && (policy.is_some() || delegation.is_some());
        let writer_ref = ci.and_then(RefOwner::of_job);
        let ctx = Shared {
            policy,
            top,
            pipeline: pipeline.as_ref(),
            writer_ref: writer_ref.as_ref(),
            order: pipeline.as_ref().map_or(0, |p| p.pipeline),
        };
        let full = |path: &[String]| ctx.full(path);
        let mut steps: Vec<Step> = Vec::with_capacity(ops.len());
        for (i, op) in ops.iter().enumerate() {
            let path = match names(op.path()) {
                Ok(n) if !n.is_empty() && !n.iter().any(|n| n == "..") => {
                    [base.clone(), n].concat()
                }
                _ => return invalid(Some(i), format!("{:?} is not a path", op.path())),
            };
            if path.len() > MAX_DEPTH as usize {
                return invalid(Some(i), format!("a path is at most {MAX_DEPTH} names"));
            }
            let planned = match op {
                Op::Add { source, .. } | Op::Replace { source, .. } => {
                    let source = match parse_source(source) {
                        Ok(s) => s,
                        Err(reason) => return invalid(Some(i), reason),
                    };
                    Planned::Put {
                        replace: matches!(op, Op::Replace { .. }),
                        source,
                    }
                }
                Op::Link { target, .. } => {
                    if !objects::valid_target(target) {
                        return invalid(Some(i), format!("{target:?} is not a link target"));
                    }
                    Planned::Link {
                        target: target.clone(),
                    }
                }
                Op::Remove { .. } => Planned::Remove,
            };
            let deny = |reason: String| Ok(Err(Refused::Denied { op: i, reason }));
            let mut owned = None;
            if confined {
                let full_path = full(&path);
                let covering: Vec<&Granted> =
                    grants.iter().filter(|g| g.covers(&full_path)).collect();
                if covering.is_empty() {
                    return deny(format!("no grant covers {}", full_path.join("/")));
                }
                // A grant with trust takes only sealed exports, and of those the ones it
                // trusts, which is checked once the source is read; removing adds nothing.
                let sealed = matches!(&planned, Planned::Put { source, .. } if source.sealed());
                let allowing: Vec<&&Granted> = covering
                    .iter()
                    .filter(|g| {
                        g.grant.trust.is_empty() || sealed || matches!(planned, Planned::Remove)
                    })
                    .collect();
                // Through a grant owning an entry, so the batch records its ref there.
                let Some(through) = allowing
                    .iter()
                    .find(|g| g.grant.owned.is_some())
                    .or(allowing.first())
                else {
                    return deny(format!(
                        "the grants covering {} take only sealed exports",
                        full_path.join("/")
                    ));
                };
                if let Some(n) = through.grant.owned {
                    if writer_ref.is_none() {
                        return deny("an owned grant needs a confirmed ref".into());
                    }
                    owned = Some(usize::from(n) - 1);
                }
            }
            if let Planned::Link { target } = &planned {
                // From the link's directory, never above the directory's root.
                let mut at: Vec<String> = path[..path.len() - 1].to_vec();
                for c in target.split('/') {
                    if c == ".." {
                        if at.pop().is_none() {
                            return deny(format!("{target:?} leads above the directory"));
                        }
                    } else {
                        at.push(c.to_string());
                    }
                }
                if confined && !grants.iter().any(|g| g.covers(&full(&at))) {
                    return deny(format!("{target:?} leads outside the grants"));
                }
            }
            steps.push(Step {
                path,
                planned,
                owned,
            });
        }

        let txn = match self.begin(dir) {
            Ok(t) => t,
            Err(e) => match WriteRefused::of(&e) {
                Some(r) => return Ok(Err(r.into())),
                None => return Err(e),
            },
        };
        // Nothing written before the batch is admitted, quotas included.
        txn.defer();
        // Sampled once the directory lock is held; a clock gone back cannot disorder the
        // history, which counts such a time as its newest tree's.
        let now = vk_peer::now_secs();
        let current = txn.current()?;
        let current_digest = current.as_ref().map(|(d, _)| d.clone());
        if let Some(want) = if_match
            && current_digest.as_deref() != Some(want)
        {
            return Ok(Err(Refused::Changed {
                current: current_digest,
            }));
        }
        let record = current.map(|(_, r)| r);
        // Keep the space charged throughout the batch. If it expires before renewal,
        // another pipeline could otherwise claim the freed capacity.
        let hold = match (&pipeline, policy) {
            (Some(p), None) => {
                let staging = Staging {
                    gitlab: p.gitlab.clone(),
                    project_id: p.project_id,
                    pipeline: p.pipeline,
                };
                let was = record
                    .as_ref()
                    .map_or(Usage::default(), |r| r.totals.into());
                match self.hold(&staging, Usage::default(), was, now)? {
                    Ok(h) => Some(h),
                    Err(over) => return Ok(Err(Refused::Quota(over))),
                }
            }
            _ => None,
        };

        // Each source resolved once, against one reading of the space. A maintenance key
        // puts nothing, so only a job's batch has sources: files its own pipeline staged and
        // completed, through a delegation too, which lends nothing of its parent's.
        let sources = match &own {
            Some(p) => {
                let staging = Staging {
                    gitlab: p.gitlab.clone(),
                    project_id: p.project_id,
                    pipeline: p.pipeline,
                };
                Some((staging.repository()?, staging.completed_repository()?))
            }
            None => None,
        };
        let space_tree = match &own_space {
            Some(space)
                if steps.iter().any(|s| {
                    matches!(
                        s.planned,
                        Planned::Put {
                            source: Put::Space(_),
                            ..
                        }
                    )
                }) =>
            {
                self.current(space)?.map(|(_, r)| r.current)
            }
            _ => None,
        };
        // The path of its parent's space the delegation reaches, read once too.
        let delegated = match lent {
            Some(d)
                if steps.iter().any(|s| {
                    matches!(
                        s.planned,
                        Planned::Put {
                            source: Put::Delegated(_),
                            ..
                        }
                    )
                }) =>
            {
                let tree = self.current(&d.space())?.map(|(_, r)| r.current);
                Some((d.write_path(), tree))
            }
            _ => None,
        };
        let revocations = self.revocations()?;
        let mut contents: Vec<Option<(Content, Source)>> = Vec::with_capacity(steps.len());
        let mut missing: BTreeSet<String> = BTreeSet::new();
        let mut incomplete: BTreeSet<String> = BTreeSet::new();
        // Each export read once, so every path of it comes from one tree.
        let mut exports: HashMap<String, Option<Export>> = HashMap::new();
        // Recheck the export. It may have expired or been collected since the ticket
        // was redeemed, before the batch arrived.
        let mut handed_over: Option<Option<Export>> = None;
        for (i, step) in steps.iter_mut().enumerate() {
            let Planned::Put { source, .. } = &step.planned else {
                contents.push(None);
                continue;
            };
            let (staged, completed) = sources.as_ref().context("a put by a job")?;
            let mut origin = Source::Writer;
            let content = match source {
                Put::File(digest) => {
                    match self.completed_file(digest, (staged, completed), &mut missing)? {
                        Some(c) => c,
                        None => {
                            incomplete.insert(digest.clone());
                            contents.push(None);
                            continue;
                        }
                    }
                }
                Put::Space(path) => match self.space_content(space_tree.as_ref(), path)? {
                    Ok(c) => c,
                    Err(reason) => return Ok(Err(Refused::Conflict { op: i, reason })),
                },
                Put::Delegated(path) => {
                    let Some((Some(reach), tree)) = &delegated else {
                        return Ok(Err(Refused::Denied {
                            op: i,
                            reason: "delegated: names a path a delegation presented with the \
                                     batch writes in its pipeline's space"
                                .into(),
                        }));
                    };
                    match self.delegated_content(tree.as_ref(), reach, path)? {
                        Ok(c) => c,
                        Err(Refusal::Denied(reason)) => {
                            return Ok(Err(Refused::Denied { op: i, reason }));
                        }
                        Err(Refusal::Conflict(reason)) => {
                            return Ok(Err(Refused::Conflict { op: i, reason }));
                        }
                    }
                }
                Put::Handoff(path) => {
                    let Some(handed) = handed else {
                        return Ok(Err(Refused::Denied {
                            op: i,
                            reason: "handoff: names what a handoff ticket presented with the \
                                     batch hands over"
                                .into(),
                        }));
                    };
                    let named = format!("handoff:{path}");
                    if handed_over.is_none() {
                        handed_over = Some(self.handed_export(handed, now)?);
                    }
                    let Some(Some(export)) = &handed_over else {
                        return Ok(Err(Refused::Conflict {
                            op: i,
                            reason: format!(
                                "{named}: the export the handoff ticket hands over has expired"
                            ),
                        }));
                    };
                    let content = match self.tree_content(Some(&export.tree), path, &named)? {
                        Ok(c) => c,
                        Err(reason) => return Ok(Err(Refused::Conflict { op: i, reason })),
                    };
                    origin = Source::Export {
                        id: export.id.clone(),
                        tree: export.tree.digest.clone(),
                        sealer: Box::new(export.sealer.clone()),
                        promotion: Some(handed.promotion.clone()),
                    };
                    content
                }
                Put::Export { id, path } => {
                    if !exports.contains_key(id) {
                        // The parent's, where the delegation reads it; else the job's own
                        // pipeline's.
                        let of = match lent.filter(|d| d.reads(id)) {
                            Some(d) => d.parent(),
                            None => own.clone().context("a put by a job")?,
                        };
                        let dir = Directory::Export {
                            gitlab: of.gitlab,
                            project_id: of.project_id,
                            pipeline: of.pipeline,
                            id: id.clone(),
                        };
                        exports.insert(id.clone(), self.export(&dir)?);
                    }
                    let Some(export) = &exports[id] else {
                        return Ok(Err(Refused::Conflict {
                            op: i,
                            reason: format!(
                                "export:{id} names no live export the job reads: one of its \
                                 pipeline, or one a delegation it presents reads"
                            ),
                        }));
                    };
                    let named = format!("export:{id}/{path}");
                    let content = match self.tree_content(Some(&export.tree), path, &named)? {
                        Ok(c) => c,
                        Err(reason) => return Ok(Err(Refused::Conflict { op: i, reason })),
                    };
                    origin = Source::Export {
                        id: id.clone(),
                        tree: export.tree.digest.clone(),
                        sealer: Box::new(export.sealer.clone()),
                        promotion: None,
                    };
                    content
                }
            };
            // Choose a grant with no `trust` restriction or one that trusts the sealer
            // or promotion. The writer's ref owns the entry the placeholder resolved to.
            if confined && source.sealed() {
                let full_path = full(&step.path);
                let below = matches!(content.kind, Kind::Dir(_));
                let taking: Vec<&Granted> = grants
                    .iter()
                    .filter(|g| {
                        (g.grant.trust.is_empty() || trusted(&g.grant.trust, &origin))
                            && match below {
                                true => g.covers_below(&full_path),
                                false => g.covers(&full_path),
                            }
                    })
                    .collect();
                let Some(through) = taking
                    .iter()
                    .find(|g| g.grant.owned.is_some())
                    .or(taking.first())
                else {
                    let what = match below {
                        true => "what is below ",
                        false => "",
                    };
                    return Ok(Err(Refused::Denied {
                        op: i,
                        reason: format!(
                            "no grant covering {what}{} trusts this export: one sealed by a \
                             protected pipeline, or promoted by a handoff, as the grant says",
                            full_path.join("/")
                        ),
                    }));
                };
                step.owned = match through.grant.owned {
                    Some(_) if writer_ref.is_none() => {
                        return Ok(Err(Refused::Denied {
                            op: i,
                            reason: "an owned grant needs a confirmed ref".into(),
                        }));
                    }
                    Some(n) => Some(usize::from(n) - 1),
                    None => None,
                };
            }
            // A file source that is revoked, or holds a chunk only revoked files held, publishes
            // nowhere; a subtree is left to reads, which refuse what in it is revoked.
            if let Some(reason) = self.revoked_content(&content, &revocations)? {
                return Ok(Err(Refused::Conflict { op: i, reason }));
            }
            if let Kind::Dir(t) = &content.kind {
                if matches!(step.planned, Planned::Put { replace: true, .. }) {
                    return invalid(Some(i), "replace takes a file; add a subtree".into());
                }
                if step.path.len() + t.depth as usize > MAX_DEPTH as usize {
                    return invalid(Some(i), format!("a tree nests at most {MAX_DEPTH} deep"));
                }
                let full_path = full(&step.path);
                if confined
                    && !source.sealed()
                    && !grants
                        .iter()
                        .any(|g| g.grant.trust.is_empty() && g.covers_below(&full_path))
                {
                    return Ok(Err(Refused::Denied {
                        op: i,
                        reason: format!("no grant covers what is below {}", full_path.join("/")),
                    }));
                }
            }
            contents.push(Some((content, origin)));
        }
        if !incomplete.is_empty() {
            return Ok(Err(Refused::Incomplete(incomplete.into_iter().collect())));
        }
        if !missing.is_empty() {
            return Ok(Err(Refused::Missing(missing.into_iter().collect())));
        }

        let before = record.as_ref().map(|r| r.current.clone());
        let mut work = Work {
            a: self,
            txn: &txn,
            root: match &before {
                Some(t) => Node::open(self, t)?,
                None => Node::default(),
            },
            before: before.clone(),
            ref_owner: record.as_ref().and_then(|r| r.ref_owner.clone()),
            ref_owner_changed: false,
            added: BTreeMap::new(),
            set_owners: HashMap::new(),
            existed_before: HashMap::new(),
            now,
        };

        // An ordered path an older pipeline sets is skipped, and makes the batch stale.
        let mut outcomes = vec![Outcome::Withheld; steps.len()];
        let mut stale = false;
        if let Some(policy) = policy {
            for (i, step) in steps.iter().enumerate() {
                if matches!(
                    step.planned,
                    Planned::Put { replace: false, .. } | Planned::Remove
                ) || !policy.ordered(&full(&step.path))
                {
                    continue;
                }
                if let Some(e) = work.entry_before(&step.path)?
                    && e.order.is_some_and(|o| o > ctx.order)
                {
                    outcomes[i] = Outcome::Stale;
                    stale = true;
                }
            }
            if stale && top.is_some_and(|t| policy.atomic(t)) {
                if current_digest.is_some() {
                    txn.sync_current()?;
                }
                return Ok(Ok(Done {
                    record: current_digest,
                    tree: before.map(|t| t.digest),
                    stale,
                    ops: outcomes,
                }));
            }
        }

        for (i, (step, content)) in steps.iter().zip(contents).enumerate() {
            if stale && !matches!(step.planned, Planned::Put { replace: false, .. }) {
                continue;
            }
            let stepped = match work.step(&ctx, step, content) {
                Ok(s) => s,
                Err(e) => return refusal(e),
            };
            outcomes[i] = match stepped {
                Ok(o) => o,
                Err(Refusal::Denied(reason)) => return Ok(Err(Refused::Denied { op: i, reason })),
                Err(Refusal::Conflict(reason)) => {
                    return Ok(Err(Refused::Conflict { op: i, reason }));
                }
            };
        }
        if !work.root.changed_below() && !work.ref_owner_changed {
            // A retry of a batch that landed: what it answers is durable.
            if current_digest.is_some() {
                txn.sync_current()?;
            }
            return Ok(Ok(Done {
                record: current_digest,
                tree: before.map(|t| t.digest),
                stale,
                ops: outcomes,
            }));
        }

        let built = match work.build(ci, pipeline.as_ref()) {
            Ok(t) => t,
            Err(e) => return refusal(e),
        };
        // Check each new link against the resulting tree. When it resolves, the grants
        // must cover the target and every intervening link. Later batches can redirect
        // those links, so reads repeat the check.
        let covered = |names: &[String]| grants.iter().any(|g| g.covers(&full(names)));
        for (i, step) in steps.iter().enumerate() {
            if !matches!(step.planned, Planned::Link { .. }) || outcomes[i] != Outcome::Applied {
                continue;
            }
            match self.walk_links(built.root(), &step.path.join("/"))? {
                (Walk::Escapes, _) => {
                    return Ok(Err(Refused::Denied {
                        op: i,
                        reason: "the link leads above the directory".into(),
                    }));
                }
                (Walk::Found(_, names), links)
                    if confined && (!covered(&names) || links.iter().any(|l| !covered(l))) =>
                {
                    return Ok(Err(Refused::Denied {
                        op: i,
                        reason: "the link leads outside the grants".into(),
                    }));
                }
                (Walk::Found(..) | Walk::Missing, _) => {}
            }
        }
        let tree = built.root().digest.clone();
        let ref_owner = work.ref_owner.clone();
        drop(work);
        let after = Usage::from(built.totals());
        let released = match (policy, top) {
            (Some(policy), Some(top)) => {
                // Charge history for content the new tree drops, overall and per subquota.
                let (quota, subs) = policy.quotas(top);
                let paths: Vec<Vec<String>> = subs.iter().map(|(p, _)| p.clone()).collect();
                let released = match &before {
                    Some(old) => self.released(old, built.root(), &paths)?,
                    None => objects::Released::new(),
                };
                if !maintenance {
                    let held = match &record {
                        Some(r) => objects::history_held_exact(
                            &r.history,
                            |s| objects::parse_history(&self.object(s)?),
                            now,
                        )?,
                        None => objects::Released::new(),
                    };
                    let of = |r: &objects::Released, path: &str| {
                        r.get(path).copied().unwrap_or_default()
                    };
                    let was = record
                        .as_ref()
                        .map_or(Usage::default(), |r| r.totals.into());
                    let before_all = plus(was, of(&held, ""));
                    let after_all = plus(plus(after, of(&held, "")), of(&released, ""));
                    if let Some(over) = quota.passed(before_all, after_all) {
                        let scope = format!("{}:{top}", policy.name);
                        return Ok(Err(Refused::Quota(exceeded(&scope, &over))));
                    }
                    for (names, quota) in &subs {
                        let path = names.join("/");
                        let at = |tree: Option<&ObjectRef>| -> Result<Usage> {
                            Ok(match tree {
                                Some(t) => self
                                    .entry_at(t, names)?
                                    .map_or(Usage::default(), |e| e.totals().into()),
                                None => Usage::default(),
                            })
                        };
                        let before_sub = plus(at(before.as_ref())?, of(&held, &path));
                        let after_sub = plus(
                            plus(at(Some(built.root()))?, of(&held, &path)),
                            of(&released, &path),
                        );
                        if let Some(over) = quota.passed(before_sub, after_sub) {
                            let scope = format!("{}:{top}/{path}", policy.name);
                            return Ok(Err(Refused::Quota(exceeded(&scope, &over))));
                        }
                    }
                }
                released
            }
            _ => {
                // A space: what it grows by, on top of what it held, counted from the start.
                let was = record
                    .as_ref()
                    .map_or(Usage::default(), |r| r.totals.into());
                let grow = Usage {
                    bytes: after.bytes.saturating_sub(was.bytes),
                    entries: after.entries.saturating_sub(was.entries),
                };
                let held = hold.as_ref().context("a space's hold")?;
                if let Err(over) = self.hold_more(held, grow, now)? {
                    return Ok(Err(Refused::Quota(over)));
                }
                objects::Released::new()
            }
        };
        let committed = match policy {
            Some(_) => txn.commit_locked(
                &built,
                Retention::Keep,
                (None, ref_owner),
                Some(released),
                now,
                stamp(ci, stale, &steps, now),
            ),
            None => txn.commit_locked(
                &built,
                Retention::Expires(now.saturating_add(SPACE_TTL)),
                (pipeline, None),
                None,
                now,
                Stamp::None,
            ),
        };
        // Settle under the directory lock to preserve commit order. A failed commit may
        // have taken effect, so recount the project on failure.
        if let Some(hold) = hold {
            match &committed {
                Ok(_) => hold.space(after, now.saturating_add(SPACE_TTL)),
                Err(_) => hold.recount(),
            }
        }
        drop(txn);
        match committed {
            Ok(record) => Ok(Ok(Done {
                record: Some(record),
                tree: Some(tree),
                stale,
                ops: outcomes,
            })),
            Err(e) => refusal(e),
        }
    }

    /// The file `digest` as entry content if the store still holds it and the pipeline's
    /// marker in `completed` is current. Markers expire [`super::quota::STAGED_FOR`]
    /// after the hour they were created or renewed. Add chunks absent from `staging`
    /// or with expired markers to `missing`. A file object the registry built
    /// that does not read is an error, not an absent file.
    fn completed_file(
        &self,
        digest: &str,
        (staging, completed): (&str, &str),
        missing: &mut BTreeSet<String>,
    ) -> Result<Option<Content>> {
        let Some(hex) = digest_hex(digest) else {
            return Ok(None);
        };
        // An expired completion must be repeated and charged again.
        let now = vk_peer::now_secs();
        if self.marked(completed, hex, now) != Some(true) {
            return Ok(None);
        }
        let Some(bytes) = self.store.read_blob_capped(hex, objects::MAX_OBJECT)? else {
            return Ok(None);
        };
        let (info, body) = objects::parse_file(&bytes)?;
        let (media_type, chunks) = match body {
            FileBody::Chunks(c) => (MANIFEST, c),
            FileBody::Parts(parts) => {
                let mut all = Vec::new();
                for (part, _) in parts {
                    let hex = digest_hex(&part.digest).context("a part's digest")?;
                    let Some(bytes) = self.store.read_blob_capped(hex, objects::MAX_OBJECT)? else {
                        return Ok(None);
                    };
                    all.extend(objects::parse_part(&bytes)?);
                }
                (INDEX, all)
            }
        };
        if chunks.iter().map(|c| c.size).sum::<u64>() != info.size {
            anyhow::bail!("the file {digest} does not add up to its size");
        }
        for c in chunks {
            let held = digest_hex(&c.digest).is_some_and(|h| {
                self.marked(staging, h, now) == Some(true) && self.store.has_blob(h)
            });
            if !held {
                missing.insert(c.digest);
            }
        }
        Ok(Some(Content {
            kind: Kind::File(info),
            object: ObjectRef {
                media_type: media_type.to_string(),
                digest: digest.to_string(),
                size: bytes.len() as u64,
            },
            mode: 0o644,
        }))
    }

    /// Reject revoked files and files with blocked chunks. Copied subtrees keep their
    /// entries, so reads enforce revocation there.
    fn revoked_content(
        &self,
        content: &Content,
        revocations: &super::revoke::Revocations,
    ) -> Result<Option<String>> {
        let Kind::File(info) = &content.kind else {
            return Ok(None);
        };
        if revocations.revoked(&info.sha256) {
            return Ok(Some(format!("the file sha256 {} is revoked", info.sha256)));
        }
        if revocations.generation() == 0 {
            return Ok(None);
        }
        let (_, chunks) = self.file(&content.object)?;
        Ok(chunks
            .iter()
            .find(|c| revocations.blocked(&c.digest))
            .map(|c| format!("the chunk {} only revoked files held", c.digest)))
    }

    /// What `path` of the space whose tree is `space` holds, as an entry's content: a file,
    /// or a subtree no link of which leads outside it. Why not, otherwise.
    fn space_content(
        &self,
        space: Option<&ObjectRef>,
        path: &str,
    ) -> Result<std::result::Result<Content, String>> {
        self.tree_content(space, path, &format!("space:{path}"))
    }

    /// What `path` of `tree` holds, as an entry's content: a file, or a subtree no link of
    /// which leads outside it. Why not, otherwise, of what a request names `named`.
    pub(super) fn tree_content(
        &self,
        tree: Option<&ObjectRef>,
        path: &str,
        named: &str,
    ) -> Result<std::result::Result<Content, String>> {
        let nothing = || Ok(Err(format!("{named} names nothing")));
        let Some(space) = tree else {
            return nothing();
        };
        let Walk::Found(found, _) = self.walk(space, path)? else {
            return nothing();
        };
        Ok(Ok(match found {
            Resolved::File(e) => Content {
                kind: e.kind,
                object: e.object,
                mode: e.mode,
            },
            Resolved::Dir(tree) => {
                let mut links = Vec::new();
                self.links_in(&tree, &mut Vec::new(), &mut links)?;
                for link in links {
                    if self.walk(&tree, &link)? == Walk::Escapes {
                        return Ok(Err(format!(
                            "{named} holds the link {link}, which leads outside it"
                        )));
                    }
                }
                let totals = match objects::parse_tree(&self.object(&tree)?)? {
                    ParsedTree::Whole(_, t) | ParsedTree::Sharded(_, t) => t,
                };
                Content {
                    kind: Kind::Dir(totals),
                    object: tree,
                    mode: 0o755,
                }
            }
        }))
    }

    /// Read a file or subtree from the parent's `space`. The requested path, every
    /// link followed and the resolved path must stay within `reach`. Links inside
    /// a copied subtree must stay within that subtree.
    fn delegated_content(
        &self,
        space: Option<&ObjectRef>,
        reach: &super::delegations::Covered,
        path: &str,
    ) -> Result<std::result::Result<Content, Refusal>> {
        let named = format!("delegated:{path}");
        let Some(tree) = space else {
            return Ok(Err(Refusal::Conflict(format!("{named} names nothing"))));
        };
        let (reach, below) = reach;
        let within =
            |names: &[String]| names.starts_with(reach) && (names.len() == reach.len() || *below);
        let (walk, links) = self.walk_links(tree, path)?;
        let outside =
            || Refusal::Denied(format!("{named} leads outside what the delegation reaches"));
        let asked = names(path)?;
        if !within(&asked) || links.iter().any(|l| !within(l)) {
            return Ok(Err(outside()));
        }
        let Walk::Found(found, resolved) = walk else {
            return Ok(Err(Refusal::Conflict(format!("{named} names nothing"))));
        };
        if !within(&resolved) || (matches!(found, Resolved::Dir(_)) && !below) {
            return Ok(Err(outside()));
        }
        Ok(self
            .tree_content(Some(tree), &resolved.join("/"), &named)?
            .map_err(Refusal::Conflict))
    }

    /// The path of every link below `tree`, whose own path is `at`, onto `out`.
    fn links_in(
        &self,
        tree: &ObjectRef,
        at: &mut Vec<String>,
        out: &mut Vec<String>,
    ) -> Result<()> {
        for e in self.entries(tree)? {
            at.push(e.name.clone());
            match &e.kind {
                Kind::Link { .. } => out.push(at.join("/")),
                Kind::Dir(_) => self.links_in(&e.object, at, out)?,
                Kind::File(_) => {}
            }
            at.pop();
        }
        Ok(())
    }

    /// The pipeline owning what the set `set` added; `None` for imported content.
    fn set_owner(&self, set: &ObjectRef) -> Result<Option<DirOwner>> {
        let config = objects::parse_set(&self.object(set)?)?;
        let config = ObjectRef {
            media_type: objects::SET_CONFIG.to_string(),
            digest: config,
            size: 0,
        };
        Ok(objects::parse_provenance(&self.object(&config)?)?.owner)
    }
}

/// Who makes the tree a publication batch builds current: the job `ci` that wrote it, when its
/// ref kind is confirmed, the batch is not `stale` and it does more than remove. A remove-only
/// batch is cleanup, and moves no ref's last publication onto a tree another ref filled.
fn stamp(ci: Option<&CiClaims>, stale: bool, steps: &[Step], now: u64) -> Stamp {
    let Some(ci) = ci else {
        return Stamp::None;
    };
    let publishes = steps.iter().any(|s| !matches!(s.planned, Planned::Remove));
    match RefOwner::of_job(ci) {
        Some(r) if !stale && publishes => Stamp::by(Published {
            gitlab: r.gitlab,
            project_id: r.project_id,
            git_ref: r.git_ref,
            sha: ci.sha.clone(),
            pipeline: ci.pipeline,
            job_id: ci.job_id,
            at: now,
        }),
        _ => Stamp::None,
    }
}

/// The refusal `e` carries, or `e`.
fn refusal<T>(e: anyhow::Error) -> Result<std::result::Result<T, Refused>> {
    if let Some(r) = WriteRefused::of(&e) {
        return Ok(Err(r.into()));
    }
    if let Some(t) = objects::TooLarge::of(&e) {
        return Ok(Err(Refused::TooLarge(t.0.clone())));
    }
    Err(e)
}

fn parse_source(source: &str) -> std::result::Result<Put, String> {
    if let Some(d) = source.strip_prefix("file:") {
        if digest_hex(d).is_none() {
            return Err(format!("{source:?}: file: names a completed file's digest"));
        }
        return Ok(Put::File(d.to_string()));
    }
    if let Some(p) = source.strip_prefix("space:") {
        if names(p).is_err() {
            return Err(format!("{source:?} is not a path"));
        }
        return Ok(Put::Space(p.to_string()));
    }
    if let Some(rest) = source.strip_prefix("export:") {
        let (id, path) = rest.split_once('/').unwrap_or((rest, ""));
        if !super::exports::valid_id(id) || names(path).is_err() {
            return Err(format!("{source:?}: an export is export:<id>/<path>"));
        }
        return Ok(Put::Export {
            id: id.to_string(),
            path: path.to_string(),
        });
    }
    if let Some(p) = source.strip_prefix("delegated:") {
        if !names(p).is_ok_and(|n| !n.iter().any(|n| n == "..")) {
            return Err(format!("{source:?} is not a path"));
        }
        return Ok(Put::Delegated(p.to_string()));
    }
    if let Some(p) = source.strip_prefix("handoff:") {
        if names(p).is_err() {
            return Err(format!("{source:?} is not a path"));
        }
        return Ok(Put::Handoff(p.to_string()));
    }
    Err(format!(
        "{source:?}: a source is file:<digest>, space:<path>, export:<id>/<path>, \
         delegated:<path> or handoff:<path>"
    ))
}

/// What the steps of one batch share.
struct Shared<'a> {
    policy: Option<&'a PublishRoot>,
    top: Option<&'a str>,
    /// The writing job's pipeline; `None` for a maintenance key, which no policy or owner
    /// stops.
    pipeline: Option<&'a DirOwner>,
    writer_ref: Option<&'a RefOwner>,
    order: u64,
}

impl Shared<'_> {
    fn full(&self, path: &[String]) -> Vec<String> {
        self.top
            .into_iter()
            .map(str::to_string)
            .chain(path.iter().cloned())
            .collect()
    }

    /// Whether any writer allowed there may change `path`: in a space, any.
    fn mutable(&self, path: &[String]) -> bool {
        self.policy.is_none_or(|p| p.mutable(&self.full(path)))
    }

    fn ordered(&self, path: &[String]) -> bool {
        self.policy.is_some_and(|p| p.ordered(&self.full(path)))
    }

    fn create_once(&self, path: &[String]) -> bool {
        self.policy.is_some_and(|p| p.create_once(&self.full(path)))
    }

    fn maintenance(&self) -> bool {
        self.pipeline.is_none()
    }
}

/// Why one step is refused.
enum Refusal {
    Denied(String),
    Conflict(String),
}

/// Check whether the writer's ref may write at or below depth `d`. If the grant assigns
/// this entry to the ref, record `d` in `claims` for an unowned entry or a protected ref
/// taking over an unprotected claim. `takes` is false when removing the entry.
fn judge(
    owner: Option<&RefOwner>,
    writer: Option<&RefOwner>,
    (d, owned, takes): (usize, Option<usize>, bool),
    claims: &mut Vec<usize>,
) -> bool {
    let here = owned == Some(d) && takes;
    let ok = match (owner, writer) {
        (None, _) => true,
        (Some(o), Some(w)) if w.same_ref(o) => true,
        // A protected ref takes over what an unprotected one created, through its own grant.
        (Some(o), Some(w)) => here && w.protected && !o.protected,
        (Some(_), None) => false,
    };
    let upgrade = match (owner, writer) {
        (None, _) => true,
        (Some(o), Some(w)) => w.protected && !o.protected,
        (Some(_), None) => false,
    };
    if ok && here && upgrade {
        claims.push(d);
    }
    ok
}

impl Work<'_, '_> {
    /// The entry at `path` before the batch, links not followed.
    fn entry_before(&mut self, path: &[String]) -> Result<Option<Entry>> {
        let Some(mut tree) = self.before.clone() else {
            return Ok(None);
        };
        let (last, dirs) = path.split_last().expect("a path names an entry");
        for name in dirs {
            match self.a.lookup(&tree, name)? {
                Some(Entry {
                    kind: Kind::Dir(_),
                    object,
                    ..
                }) => tree = object,
                _ => return Ok(None),
            }
        }
        self.a.lookup(&tree, last)
    }

    fn existed(&mut self, path: &[String]) -> Result<bool> {
        if path.is_empty() {
            return Ok(self.before.is_some());
        }
        if let Some(e) = self.existed_before.get(path) {
            return Ok(*e);
        }
        let e = self.entry_before(path)?.is_some();
        self.existed_before.insert(path.to_vec(), e);
        Ok(e)
    }

    /// Apply one step.
    fn step(
        &mut self,
        ctx: &Shared<'_>,
        step: &Step,
        content: Option<(Content, Source)>,
    ) -> Result<std::result::Result<Outcome, Refusal>> {
        let path = &step.path;
        let creates = !matches!(step.planned, Planned::Remove);
        // Created once: nothing at or under what was there before changes, but an add of
        // what is there already.
        let mut frozen = None;
        for d in 0..=path.len() {
            if !ctx.maintenance() && ctx.create_once(&path[..d]) && self.existed(&path[..d])? {
                frozen = Some(path[..d].join("/"));
                break;
            }
        }
        // The refs owning the directory or entries on the way.
        let mut claims: Vec<usize> = Vec::new();
        if !ctx.maintenance()
            && !judge(
                self.ref_owner.as_ref(),
                ctx.writer_ref,
                (0, step.owned, true),
                &mut claims,
            )
        {
            return Ok(Err(Refusal::Denied(
                "another ref owns the directory".into(),
            )));
        }

        let (name, dirs) = path.split_last().expect("a path names an entry");
        let a = self.a;
        let now = self.now;
        let mut node = &mut self.root;
        let mut new_dirs: Vec<String> = Vec::new();
        for (d, dname) in dirs.iter().enumerate() {
            let at = &path[..=d];
            match node.get(a, dname)? {
                Some(e) if matches!(e.kind, Kind::Dir(_)) => {
                    if !ctx.maintenance()
                        && !judge(
                            e.owner.as_ref(),
                            ctx.writer_ref,
                            (d + 1, step.owned, true),
                            &mut claims,
                        )
                    {
                        return Ok(Err(Refusal::Denied(format!(
                            "another ref owns {}",
                            at.join("/")
                        ))));
                    }
                }
                Some(_) => {
                    return Ok(Err(Refusal::Conflict(format!(
                        "{} is not a directory",
                        at.join("/")
                    ))));
                }
                None if !creates => return Ok(Ok(Outcome::Unchanged)),
                None => {
                    if let Some(f) = &frozen {
                        return Ok(Err(Refusal::Denied(format!("{f} is created once"))));
                    }
                    let entry = Entry {
                        name: dname.clone(),
                        kind: Kind::Dir(TreeTotals::default()),
                        object: placeholder(),
                        mode: 0o755,
                        mtime: now,
                        set: placeholder(),
                        owner: None,
                        order: None,
                        origin: None,
                    };
                    node.set(a, dname, Some(entry))?;
                    node.fresh.insert(dname.clone());
                    node.children.insert(dname.clone(), Node::new_dir());
                    new_dirs.push(at.join("/"));
                    if step.owned == Some(d + 1) {
                        claims.push(d + 1);
                    }
                }
            }
            node = node.child(a, dname)?;
        }
        let existing = node.get(a, name)?;
        let fresh = node.fresh.contains(name);
        if !ctx.maintenance()
            && !judge(
                existing.as_ref().and_then(|e| e.owner.as_ref()),
                ctx.writer_ref,
                (path.len(), step.owned, creates),
                &mut claims,
            )
        {
            return Ok(Err(Refusal::Denied(format!(
                "another ref owns {}",
                path.join("/")
            ))));
        }

        // Where what the step adds comes from: the writer, but for sealed content.
        let mut origin = Source::Writer;
        let new_content = match (&step.planned, content) {
            (Planned::Put { .. }, Some((c, from))) => {
                origin = from;
                Some(c)
            }
            (Planned::Link { target }, _) => Some(Content {
                kind: Kind::Link {
                    target: target.clone(),
                },
                object: self.txn.put_link(target)?,
                mode: 0o777,
            }),
            _ => None,
        };
        let joined = path.join("/");
        let outcome = match (&step.planned, existing, new_content) {
            (Planned::Remove, None, _) => Outcome::Unchanged,
            (Planned::Remove, Some(_), _) if ctx.maintenance() => {
                node.set(a, name, None)?;
                Outcome::Applied
            }
            (Planned::Remove, Some(e), _) => {
                if let Some(f) = &frozen {
                    return Ok(Err(Refusal::Denied(format!("{f} is created once"))));
                }
                if ctx.ordered(path) {
                    return Ok(Err(Refusal::Denied(format!(
                        "{joined} is ordered: only maintenance removes it"
                    ))));
                }
                if let Kind::Dir(totals) = &e.kind {
                    let empty = match node.children.get_mut(name) {
                        Some(child) => child.is_empty(a)?,
                        None => totals.entries == 0,
                    };
                    if !empty {
                        return Ok(Err(Refusal::Denied(format!(
                            "{joined} is not empty: only maintenance removes it"
                        ))));
                    }
                }
                if !ctx.mutable(path) && !owns(a, &mut self.set_owners, fresh, &e, ctx.pipeline)? {
                    return Ok(Err(Refusal::Denied(format!(
                        "{joined} belongs to another pipeline"
                    ))));
                }
                node.set(a, name, None)?;
                Outcome::Applied
            }
            (_, existing, Some(c)) => {
                let add = matches!(step.planned, Planned::Put { replace: false, .. });
                let changed_below = node.children.get(name).is_some_and(Node::changed_below);
                // The same content: a subtree copied from the same tree, which still holds what
                // the copy made of it, unless this batch changed it below; a file or link of the
                // same object, unless a replace or link takes an ordered path to a newer order.
                let same = existing.as_ref().is_some_and(|e| match (&c.kind, &e.kind) {
                    (Kind::Dir(_), Kind::Dir(_)) => e.origin.as_ref().is_some_and(|o| {
                        o.from == c.object.digest
                            && (fresh || (o.copy == e.object.digest && !changed_below))
                    }),
                    (Kind::Dir(_), _) | (_, Kind::Dir(_)) => false,
                    _ => {
                        e.object.digest == c.object.digest
                            && (add || !ctx.ordered(path) || e.order >= Some(ctx.order))
                    }
                });
                match existing {
                    // An add of what is there is a retry. A replace or link of it still needs
                    // the right to make it.
                    Some(e) if same => {
                        if !add {
                            if let Some(f) = &frozen {
                                return Ok(Err(Refusal::Denied(format!("{f} is created once"))));
                            }
                            if !ctx.mutable(path)
                                && !owns(a, &mut self.set_owners, fresh, &e, ctx.pipeline)?
                            {
                                return Ok(Err(Refusal::Denied(format!(
                                    "{joined} belongs to another pipeline"
                                ))));
                            }
                        }
                        Outcome::Unchanged
                    }
                    Some(_) if add => {
                        return Ok(Err(Refusal::Conflict(format!(
                            "{joined} is there already, with other content"
                        ))));
                    }
                    Some(Entry {
                        kind: Kind::Dir(_), ..
                    }) => {
                        return Ok(Err(Refusal::Conflict(format!("{joined} is a directory"))));
                    }
                    existing => {
                        if let Some(f) = &frozen {
                            return Ok(Err(Refusal::Denied(format!("{f} is created once"))));
                        }
                        if let Some(e) = &existing
                            && !ctx.mutable(path)
                            && !owns(a, &mut self.set_owners, fresh, e, ctx.pipeline)?
                        {
                            return Ok(Err(Refusal::Denied(format!(
                                "{joined} belongs to another pipeline"
                            ))));
                        }
                        let copied = matches!(c.kind, Kind::Dir(_));
                        let entry = Entry {
                            name: name.clone(),
                            origin: copied.then(|| Origin {
                                from: c.object.digest.clone(),
                                copy: String::new(),
                            }),
                            kind: c.kind,
                            object: c.object,
                            mode: c.mode,
                            mtime: now,
                            set: placeholder(),
                            owner: existing.and_then(|e| e.owner),
                            order: ctx.ordered(path).then_some(ctx.order),
                        };
                        node.set(a, name, Some(entry))?;
                        node.fresh.insert(name.clone());
                        node.children.remove(name);
                        // Everything in a copied subtree is the batch's: its provenance, and on
                        // ordered paths the writer's order, as if each were set on its own.
                        if copied {
                            adopt(
                                a,
                                (ctx, &origin),
                                node.child(a, name)?,
                                &mut path.clone(),
                                &mut self.added,
                            )?;
                        }
                        Outcome::Applied
                    }
                }
            }
            (_, _, None) => unreachable!("a put has its content"),
        };
        if outcome != Outcome::Applied {
            // What is there already is still the writer's ref's to claim, through its grant.
            if matches!(step.planned, Planned::Remove) || !self.claim(ctx, path, claims)? {
                return Ok(Ok(outcome));
            }
            return Ok(Ok(Outcome::Applied));
        }
        if matches!(step.planned, Planned::Remove) {
            let prefix = format!("{joined}/");
            self.added
                .retain(|p, _| p != &joined && !p.starts_with(&prefix));
        } else {
            for d in new_dirs {
                self.added.insert(d, Source::Writer);
            }
            self.added.insert(joined, origin);
        }
        let claims = match step.planned {
            Planned::Remove => claims.into_iter().filter(|d| *d < path.len()).collect(),
            _ => claims,
        };
        self.claim(ctx, path, claims)?;
        Ok(Ok(outcome))
    }

    /// Assign the entries in `claims` to the writer's ref and report any ownership change.
    /// Each claim is a depth in `path`, with zero naming the directory itself.
    fn claim(&mut self, ctx: &Shared<'_>, path: &[String], claims: Vec<usize>) -> Result<bool> {
        let Some(w) = ctx.writer_ref else {
            return Ok(false);
        };
        let a = self.a;
        let mut changed = false;
        for d in claims {
            if d == 0 {
                if self.ref_owner.as_ref() != Some(w) {
                    self.ref_owner = Some(w.clone());
                    self.ref_owner_changed = true;
                    changed = true;
                }
                continue;
            }
            let mut node = &mut self.root;
            for dname in &path[..d - 1] {
                node = node.child(a, dname)?;
            }
            let mut e = node
                .get(a, &path[d - 1])?
                .expect("on the path just written");
            if e.owner.as_ref() != Some(w) {
                e.owner = Some(w.clone());
                node.set(a, &path[d - 1], Some(e))?;
                changed = true;
            }
        }
        Ok(changed)
    }

    /// Store the sets of what the batch added and every tree it changed; the new root.
    fn build(&mut self, ci: Option<&CiClaims>, pipeline: Option<&DirOwner>) -> Result<StoredTree> {
        let sets = if self.added.is_empty() {
            None
        } else {
            Some(self.txn.put_sets(&Provenance {
                published: Some(ci.context("only a job's batch adds")?.clone()),
                owner: pipeline.cloned(),
                sources: std::mem::take(&mut self.added),
            })?)
        };
        let mut root = std::mem::take(&mut self.root);
        let (built, _) = self.build_node(&mut root, &mut Vec::new(), sets.as_ref())?;
        Ok(built)
    }

    fn build_node(
        &mut self,
        node: &mut Node,
        at: &mut Vec<String>,
        sets: Option<&super::dirs::Sets>,
    ) -> Result<(StoredTree, TreeTotals)> {
        let a = self.a;
        let names: Vec<String> = node.children.keys().cloned().collect();
        for name in names {
            let mut child = node.children.remove(&name).expect("listed");
            if !child.changed_below() {
                continue;
            }
            at.push(name.clone());
            let (stored, totals) = self.build_node(&mut child, at, sets)?;
            at.pop();
            let mut e = node.get(a, &name)?.expect("a subdirectory has its entry");
            e.kind = Kind::Dir(totals);
            e.object = stored.root().clone();
            // A copy changed since it was made is no longer one to retry.
            if !node.fresh.contains(&name) {
                e.origin = None;
            }
            node.set(a, &name, Some(e))?;
        }
        for name in std::mem::take(&mut node.fresh) {
            at.push(name.clone());
            let path = at.join("/");
            at.pop();
            let set = sets
                .and_then(|s| s.of(&path))
                .with_context(|| format!("no set holds {path:?}"))?
                .clone();
            let mut e = node.get(a, &name)?.expect("a fresh name has its entry");
            e.set = set;
            if let Some(o) = &mut e.origin {
                o.copy = e.object.digest.clone();
            }
            node.set(a, &name, Some(e))?;
        }
        let built = match &node.shards {
            None => objects::tree(node.entries.values().cloned().collect())?,
            Some(shards) => {
                let mut changed: BTreeMap<usize, Vec<Entry>> =
                    node.changed.iter().map(|i| (*i, Vec::new())).collect();
                for e in node.entries.values() {
                    let i = objects::shard_for(shards, &e.name);
                    if let Some(list) = changed.get_mut(&i) {
                        list.push(e.clone());
                    }
                }
                objects::update_tree(shards, changed)?
            }
        };
        let stored = self.txn.put_tree(&built)?;
        Ok((stored, built.totals))
    }
}

/// Make every entry below `node`, a subtree copied to `at`, the batch's: each takes the
/// batch's set, recorded as added from `origin`, and on an ordered path the writer's order.
fn adopt(
    a: &Artifacts,
    (ctx, origin): (&Shared<'_>, &Source),
    node: &mut Node,
    at: &mut Vec<String>,
    added: &mut BTreeMap<String, Source>,
) -> Result<()> {
    if let Some(shards) = &node.shards {
        let firsts: Vec<String> = shards.iter().map(|s| s.first.clone()).collect();
        for first in firsts {
            node.load(a, &first)?;
        }
    }
    let names: Vec<String> = node.entries.keys().cloned().collect();
    for name in names {
        at.push(name.clone());
        let mut e = node.entries[&name].clone();
        e.order = ctx.ordered(at).then_some(ctx.order);
        e.origin = None;
        let dir = matches!(e.kind, Kind::Dir(_));
        node.set(a, &name, Some(e))?;
        node.fresh.insert(name.clone());
        added.insert(at.join("/"), origin.clone());
        if dir {
            adopt(a, (ctx, origin), node.child(a, &name)?, at, added)?;
        }
        at.pop();
    }
    Ok(())
}

/// Whether `entry` is the pipeline `pipeline`'s to replace or remove: one the batch set
/// (`fresh`), or one whose set names it as the owner. `cache` holds each set's owner read.
fn owns(
    a: &Artifacts,
    cache: &mut HashMap<String, Option<DirOwner>>,
    fresh: bool,
    entry: &Entry,
    pipeline: Option<&DirOwner>,
) -> Result<bool> {
    if fresh {
        return Ok(true);
    }
    let Some(pipeline) = pipeline else {
        return Ok(false);
    };
    if !cache.contains_key(&entry.set.digest) {
        cache.insert(entry.set.digest.clone(), a.set_owner(&entry.set)?);
    }
    Ok(cache[&entry.set.digest].as_ref() == Some(pipeline))
}

#[cfg(test)]
pub(crate) mod tests {
    use vk_hub_proto::job::RefType;

    use super::super::ArtifactsSpec;
    use super::super::objects::Chunk;
    use super::super::policy::PathGlob;
    use super::*;

    pub(crate) const GITLAB: &str = "0123456789abcdef0123456789abcdef";

    pub(crate) fn open(tag: &str) -> Artifacts {
        open_capped(tag, 1 << 40)
    }

    fn open_capped(tag: &str, cap: u64) -> Artifacts {
        open_spec(tag, |s| s.cap = cap)
    }

    pub(crate) fn open_spec(tag: &str, f: impl FnOnce(&mut ArtifactsSpec)) -> Artifacts {
        let dir = crate::testtmp::root().join(format!("artifact-batch-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        crate::Store::new(dir.join("image")).unwrap();
        let mut spec = spec_at(&dir);
        f(&mut spec);
        Artifacts::open(&spec, &dir.join("image")).unwrap()
    }

    pub(crate) fn spec_at(dir: &std::path::Path) -> ArtifactsSpec {
        let globs = |l: &[&str]| l.iter().map(|g| PathGlob::parse(g).unwrap()).collect();
        ArtifactsSpec {
            root: dir.join("artifacts"),
            cap: 1 << 40,
            publish: vec![PublishRoot {
                name: "release".into(),
                mutable: globs(&[
                    "iso/*/latest*",
                    "repo/pool/**",
                    "repo/dists/**",
                    "scratch/*",
                    "qa/scratch/*",
                ]),
                ordered: globs(&["**/latest*", "repo/dists/**"]),
                create_once: globs(&["delivery/*"]),
                atomic: globs(&["repo"]),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    pub(crate) fn job(pipeline: u64, git_ref: &str, protected: bool) -> CiClaims {
        CiClaims {
            gitlab: GITLAB.into(),
            project_id: 7,
            ref_type: Some(RefType::Branch),
            git_ref: git_ref.into(),
            sha: Some("ab".repeat(20)),
            before_sha: None,
            protected,
            pipeline,
            job_id: pipeline * 10,
            job_name: "build".into(),
        }
    }

    pub(crate) fn grant(dir: &str) -> DirGrant {
        DirGrant {
            dir: dir.into(),
            owned: None,
            via: None,
            trust: Vec::new(),
        }
    }

    pub(crate) fn top(name: &str) -> Directory {
        Directory::Publish {
            root: "release".into(),
            top: name.into(),
        }
    }

    /// A file of `bytes` the job `ci`'s pipeline staged and completed: `file:<digest>`.
    pub(crate) fn upload(a: &Artifacts, ci: &CiClaims, bytes: &[u8]) -> String {
        let staging = Staging {
            gitlab: ci.gitlab.clone(),
            project_id: ci.project_id,
            pipeline: ci.pipeline,
        };
        let digests: Vec<String> = bytes
            .chunks(5)
            .map(|c| {
                let d = format!("sha256:{}", crate::sha256_hex_raw(c));
                a.put_chunk(&staging, &d, c).unwrap().unwrap();
                d
            })
            .collect();
        let done = a.complete_file(&staging, &digests, &[]).unwrap().unwrap();
        format!("file:{}", done.digest)
    }

    pub(crate) fn add(path: &str, source: &str) -> Op {
        Op::Add {
            path: path.into(),
            source: source.into(),
        }
    }

    pub(crate) fn replace(path: &str, source: &str) -> Op {
        Op::Replace {
            path: path.into(),
            source: source.into(),
        }
    }

    pub(crate) fn link(path: &str, target: &str) -> Op {
        Op::Link {
            path: path.into(),
            target: target.into(),
        }
    }

    pub(crate) fn remove(path: &str) -> Op {
        Op::Remove { path: path.into() }
    }

    pub(crate) fn run(
        a: &Artifacts,
        dir: &Directory,
        base: &str,
        ci: &CiClaims,
        grants: &[DirGrant],
        ops: &[Op],
    ) -> std::result::Result<Done, Refused> {
        let w = Writer::Job {
            ci,
            grants,
            delegation: None,
            handoff: None,
        };
        a.apply(dir, base, ops, &w, None).unwrap()
    }

    /// The names of `dir`'s tree at `path`, following links, as a listing gives them.
    pub(crate) fn listing(a: &Artifacts, dir: &Directory, path: &str) -> Vec<String> {
        let Some((_, r)) = a.current(dir).unwrap() else {
            return Vec::new();
        };
        match a.resolve(&r.current, path).unwrap() {
            Some((Resolved::Dir(t), _)) => {
                a.entries(&t).unwrap().into_iter().map(|e| e.name).collect()
            }
            other => panic!("{path}: {other:?}"),
        }
    }

    /// The sha256 of the file `path` of `dir` leads to.
    pub(crate) fn content(a: &Artifacts, dir: &Directory, path: &str) -> Option<String> {
        let (_, r) = a.current(dir).unwrap()?;
        match a.resolve(&r.current, path).unwrap()? {
            (Resolved::File(e), _) => match e.kind {
                Kind::File(info) => Some(info.sha256),
                _ => None,
            },
            _ => None,
        }
    }

    pub(crate) fn sha(bytes: &[u8]) -> Option<String> {
        Some(crate::sha256_hex_raw(bytes))
    }

    pub(crate) fn denied(r: std::result::Result<Done, Refused>) -> String {
        match r {
            Err(Refused::Denied { reason, .. }) => reason,
            other => panic!("not denied: {other:?}"),
        }
    }

    /// Batches from many jobs at once, each adding its own names to one directory, all land.
    #[test]
    fn concurrent_batches_never_lose_an_update() {
        let a = open("concurrent");
        let dir = top("iso");
        let grants = [grant("release:iso/")];
        std::thread::scope(|s| {
            for p in 1..=8u64 {
                let (a, dir, grants) = (&a, &dir, &grants);
                s.spawn(move || {
                    let ci = job(p, "main", false);
                    for n in 0..4 {
                        let f = upload(a, &ci, format!("build {p}.{n}").as_bytes());
                        let done = run(
                            a,
                            dir,
                            "",
                            &ci,
                            grants,
                            &[add(&format!("b{p}/{n}.iso"), &f)],
                        )
                        .unwrap();
                        assert_eq!(done.ops, [Outcome::Applied]);
                    }
                });
            }
        });
        let tops = listing(&a, &dir, "");
        assert_eq!(tops.len(), 8, "{tops:?}");
        for p in 1..=8 {
            assert_eq!(listing(&a, &dir, &format!("b{p}")).len(), 4);
            assert_eq!(
                content(&a, &dir, &format!("b{p}/3.iso")),
                sha(format!("build {p}.3").as_bytes())
            );
        }
    }

    /// Batches on two top directories at once, near the cap, never take the store past it
    /// together: some are refused as full, and what landed is whole.
    #[test]
    fn concurrent_batches_share_the_cap() {
        let cap = 400 * 4096;
        let a = open_capped("concurrent-cap", cap);
        let grants = [grant("release:iso/"), grant("release:scratch/")];
        let ci = job(1, "main", false);
        let f = upload(&a, &ci, b"one build");
        let full = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|s| {
            for t in ["iso", "scratch"] {
                for w in 0..4 {
                    let (a, grants, f, full) = (&a, &grants, &f, &full);
                    s.spawn(move || {
                        let ci = job(1, "main", false);
                        for n in 0..20 {
                            match run(a, &top(t), "", &ci, grants, &[add(&format!("w{w}/{n}"), f)])
                            {
                                Ok(_) => {}
                                Err(Refused::Full) => {
                                    full.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                }
                                Err(other) => panic!("{other:?}"),
                            }
                        }
                    });
                }
            }
        });
        assert!(full.into_inner() > 0, "the cap was reached");
        a.recount().unwrap();
        assert!(a.used() <= cap, "{} > {cap}", a.used());
        let mut landed = 0;
        for t in ["iso", "scratch"] {
            for w in listing(&a, &top(t), "") {
                for n in listing(&a, &top(t), &w) {
                    let path = format!("{w}/{n}");
                    assert_eq!(content(&a, &top(t), &path), sha(b"one build"), "{t}:{path}");
                    landed += 1;
                }
            }
        }
        assert!(landed > 0);
    }

    /// `If-Match` applies a batch only to the record it names.
    #[test]
    fn a_conditional_batch_applies_to_its_record_only() {
        let a = open("if-match");
        let dir = top("iso");
        let ci = job(1, "main", false);
        let grants = [grant("release:iso/")];
        let w = Writer::Job {
            ci: &ci,
            grants: &grants,
            delegation: None,
            handoff: None,
        };
        let f = upload(&a, &ci, b"one");
        let first = a
            .apply(&dir, "", &[add("a", &f)], &w, None)
            .unwrap()
            .unwrap();
        let g = upload(&a, &ci, b"two");
        let second = a
            .apply(&dir, "", &[add("b", &g)], &w, first.record.as_deref())
            .unwrap()
            .unwrap();
        assert_ne!(first.record, second.record);
        let r = a
            .apply(&dir, "", &[remove("a")], &w, first.record.as_deref())
            .unwrap();
        assert_eq!(
            r,
            Err(Refused::Changed {
                current: second.record
            })
        );
        assert_eq!(listing(&a, &dir, ""), ["a", "b"]);
    }

    /// A file or link only its pipeline replaces or removes, but on a mutable path; a
    /// directory is removed only empty; an add never overwrites.
    #[test]
    fn only_the_owning_pipeline_changes_what_it_added() {
        let a = open("owner");
        let dir = top("iso");
        let grants = [grant("release:iso/")];
        let (first, second) = (job(1, "main", false), job(2, "main", false));
        let v1 = upload(&a, &first, b"v1");
        run(
            &a,
            &dir,
            "main",
            &first,
            &grants,
            &[
                add("v1.iso", &v1),
                link("latest.iso", "v1.iso"),
                add("old/x", &v1),
            ],
        )
        .unwrap();
        let v2 = upload(&a, &second, b"v2");
        let r = run(
            &a,
            &dir,
            "main",
            &second,
            &grants,
            &[replace("v1.iso", &v2)],
        );
        assert!(denied(r).contains("another pipeline"));
        let r = run(&a, &dir, "main", &second, &grants, &[remove("v1.iso")]);
        assert!(denied(r).contains("another pipeline"));
        let r = run(&a, &dir, "main", &second, &grants, &[add("v1.iso", &v2)]);
        assert!(matches!(r, Err(Refused::Conflict { .. })), "{r:?}");
        // The same content again is no change.
        let same = upload(&a, &second, b"v1");
        assert_eq!(same, v1);
        let done = run(&a, &dir, "main", &second, &grants, &[add("v1.iso", &same)]).unwrap();
        assert_eq!(done.ops, [Outcome::Unchanged]);
        // `latest*` is mutable: any pipeline allowed there moves it.
        run(
            &a,
            &dir,
            "main",
            &second,
            &grants,
            &[add("v2.iso", &v2), link("latest.iso", "v2.iso")],
        )
        .unwrap();
        assert_eq!(content(&a, &dir, "main/latest.iso"), sha(b"v2"));
        // The owner replaces its own.
        let v1b = upload(&a, &first, b"v1, rebuilt");
        run(
            &a,
            &dir,
            "main",
            &first,
            &grants,
            &[replace("v1.iso", &v1b)],
        )
        .unwrap();
        assert_eq!(content(&a, &dir, "main/v1.iso"), sha(b"v1, rebuilt"));
        // A directory goes only once empty, and a missing name is already gone.
        let r = run(&a, &dir, "main", &first, &grants, &[remove("old")]);
        assert!(denied(r).contains("not empty"));
        let done = run(
            &a,
            &dir,
            "main",
            &first,
            &grants,
            &[remove("old/x"), remove("old"), remove("never")],
        )
        .unwrap();
        assert_eq!(
            done.ops,
            [Outcome::Applied, Outcome::Applied, Outcome::Unchanged]
        );
        assert_eq!(
            listing(&a, &dir, "main"),
            ["latest.iso", "v1.iso", "v2.iso"]
        );
        // An ordered path is removed by maintenance only.
        let r = run(&a, &dir, "main", &second, &grants, &[remove("latest.iso")]);
        assert!(denied(r).contains("ordered"));
    }

    /// Grants say where a job writes: not outside them, not through a delegation's, not in a
    /// root no config names, and with `trust` only from sealed exports.
    #[test]
    fn writes_stay_within_the_grants() {
        let a = open("grants");
        let ci = job(1, "main", false);
        let f = upload(&a, &ci, b"bytes");
        let dir = top("iso");
        let r = run(
            &a,
            &dir,
            "",
            &ci,
            &[grant("release:iso/main/")],
            &[add("x", &f)],
        );
        assert!(denied(r).contains("no grant covers"));
        let r = run(
            &a,
            &dir,
            "main",
            &ci,
            &[grant("release:iso/main")],
            &[add("x", &f)],
        );
        assert!(denied(r).contains("no grant covers"), "the entry alone");
        run(
            &a,
            &dir,
            "",
            &ci,
            &[grant("release:iso/*/")],
            &[add("main/x", &f)],
        )
        .unwrap();
        let delegated = DirGrant {
            via: Some(vk_hub_proto::token::Via::Delegation),
            ..grant("release:iso/")
        };
        let r = run(&a, &dir, "", &ci, &[delegated], &[add("y", &f)]);
        assert!(denied(r).contains("no grant covers"));
        let trusted = DirGrant {
            trust: vec![vk_hub_proto::token::Trust::Protected],
            ..grant("release:delivery/")
        };
        let r = run(
            &a,
            &top("delivery"),
            "",
            &ci,
            &[trusted],
            &[add("1.0/x", &f)],
        );
        assert!(denied(r).contains("sealed exports"));
        let other = Directory::Publish {
            root: "other".into(),
            top: "iso".into(),
        };
        let r = run(&a, &other, "", &ci, &[grant("other:iso/")], &[add("x", &f)]);
        assert!(denied(r).contains("no publication root"));
        // Another pipeline's space is not the job's.
        let space = Directory::Space {
            gitlab: GITLAB.into(),
            project_id: 7,
            pipeline: 2,
        };
        assert!(denied(run(&a, &space, "", &ci, &[], &[add("x", &f)])).contains("space"));
        for source in ["export:e/x", "s3:x", "file:nope"] {
            let r = run(
                &a,
                &dir,
                "",
                &ci,
                &[grant("release:iso/")],
                &[add("x", source)],
            );
            assert!(
                matches!(r, Err(Refused::Invalid { op: Some(0), .. })),
                "{source}"
            );
        }
    }

    /// A file is one the writer's pipeline completed, apart from the chunks it staged: not
    /// another pipeline's, nor a file object a client uploaded as a chunk. One completed whose
    /// chunk gc took since is listed missing.
    #[test]
    fn a_file_is_one_its_pipeline_completed() {
        let a = open("staged");
        let (mine, theirs) = (job(1, "main", false), job(2, "main", false));
        let grants = [grant("release:iso/")];
        let conflict = |r: std::result::Result<Done, Refused>| {
            assert!(
                matches!(&r, Err(Refused::Incomplete(files)) if files.len() == 1),
                "{r:?}"
            );
        };
        let f = upload(&a, &theirs, b"0123456789abcdef");
        conflict(run(&a, &top("iso"), "", &mine, &grants, &[add("x", &f)]));
        let unknown = format!("file:sha256:{}", "0".repeat(64));
        conflict(run(
            &a,
            &top("iso"),
            "",
            &mine,
            &grants,
            &[add("x", &unknown)],
        ));
        // A file object built by the client, its chunks staged, uploaded as one more chunk.
        let staging = Staging {
            gitlab: mine.gitlab.clone(),
            project_id: mine.project_id,
            pipeline: mine.pipeline,
        };
        let bytes = b"forged contents";
        let chunk = Chunk {
            digest: format!("sha256:{}", crate::sha256_hex_raw(bytes)),
            size: bytes.len() as u64,
        };
        a.put_chunk(&staging, &chunk.digest, bytes)
            .unwrap()
            .unwrap();
        let forged = objects::file(
            &[chunk],
            &objects::FileInfo {
                size: bytes.len() as u64,
                sha256: "0".repeat(64),
            },
        )
        .unwrap()
        .remove(0);
        a.put_chunk(&staging, &forged.digest, &forged.bytes)
            .unwrap()
            .unwrap();
        conflict(run(
            &a,
            &top("iso"),
            "",
            &mine,
            &grants,
            &[add("x", &format!("file:{}", forged.digest))],
        ));
        // Completed, then a chunk collected.
        let g = upload(&a, &mine, b"0123456789");
        let (_, chunks) = a
            .file(&ObjectRef {
                media_type: MANIFEST.into(),
                digest: g.strip_prefix("file:").unwrap().into(),
                size: 0,
            })
            .unwrap();
        let (path, _) = a
            .store
            .find_blob(digest_hex(&chunks[1].digest).unwrap())
            .unwrap();
        std::fs::remove_file(path).unwrap();
        let r = run(&a, &top("iso"), "", &mine, &grants, &[add("x", &g)]);
        assert_eq!(r, Err(Refused::Missing(vec![chunks[1].digest.clone()])));
        assert!(a.current(&top("iso")).unwrap().is_none());
    }

    /// The refusal lists every expired completion. Renewing them lets the batch publish.
    #[test]
    fn a_batch_names_the_files_to_complete_again() {
        use super::super::quota::STAGED_FOR;
        let a = open("incomplete");
        let mine = job(1, "main", false);
        let grants = [grant("release:iso/")];
        let staging = Staging {
            gitlab: mine.gitlab.clone(),
            project_id: mine.project_id,
            pipeline: mine.pipeline,
        };
        let contents: [&[u8]; 3] = [b"first file", b"second file", b"third file"];
        let files: Vec<String> = contents.iter().map(|c| upload(&a, &mine, c)).collect();
        let digest = |f: &String| f.strip_prefix("file:").unwrap().to_string();
        // Backdate the first two completions by more than a day.
        let completed = staging.completed_repository().unwrap();
        let long_ago =
            std::time::SystemTime::now() - std::time::Duration::from_secs(STAGED_FOR + 2 * 3600);
        for f in &files[..2] {
            let hex = digest_hex(f.strip_prefix("file:").unwrap()).unwrap();
            std::fs::File::options()
                .write(true)
                .open(a.store.repo_blob_path(&completed, hex))
                .unwrap()
                .set_modified(long_ago)
                .unwrap();
        }
        let ops = [
            add("a", &files[0]),
            add("b", &files[1]),
            add("c", &files[2]),
        ];
        let mut want: Vec<String> = files[..2].iter().map(digest).collect();
        want.sort();
        assert_eq!(
            run(&a, &top("iso"), "", &mine, &grants, &ops),
            Err(Refused::Incomplete(want))
        );
        assert!(a.current(&top("iso")).unwrap().is_none());
        for c in &contents[..2] {
            let chunks: Vec<String> = c
                .chunks(5)
                .map(|c| format!("sha256:{}", crate::sha256_hex_raw(c)))
                .collect();
            a.complete_file(&staging, &chunks, &[]).unwrap().unwrap();
        }
        run(&a, &top("iso"), "", &mine, &grants, &ops).unwrap();
        assert_eq!(listing(&a, &top("iso"), ""), ["a", "b", "c"]);
    }

    /// A grant owning the entry its ref placeholder resolved to records the ref there: two
    /// refs own sibling directories of one record, neither writes in the other's, and a
    /// protected ref takes over what an unprotected one created, not the other way round.
    #[test]
    fn refs_own_the_entries_their_grants_resolved_to() {
        let a = open("refs");
        let dir = top("docs");
        let owned = |r: &str| DirGrant {
            owned: Some(2),
            ..grant(&format!("release:docs/{r}/"))
        };
        let (a_job, b_job) = (job(1, "feature/a", false), job(2, "feature/b", false));
        let fa = upload(&a, &a_job, b"a's");
        let fb = upload(&a, &b_job, b"b's");
        run(
            &a,
            &dir,
            "",
            &a_job,
            &[owned("feature_a")],
            &[add("feature_a/x", &fa)],
        )
        .unwrap();
        run(
            &a,
            &dir,
            "",
            &b_job,
            &[owned("feature_b")],
            &[add("feature_b/x", &fb)],
        )
        .unwrap();
        let (_, r) = a.current(&dir).unwrap().unwrap();
        let entries = a.entries(&r.current).unwrap();
        let owner = |i: usize| entries[i].owner.as_ref().unwrap().git_ref.clone();
        assert_eq!(
            [owner(0), owner(1)],
            ["refs/heads/feature/a", "refs/heads/feature/b"]
        );
        // `feature_a` is `feature/a`'s whatever grant maps there.
        let b_into_a = [owned("feature_a"), grant("release:docs/")];
        let r = run(&a, &dir, "", &b_job, &b_into_a, &[add("feature_a/y", &fb)]);
        assert!(denied(r).contains("another ref"));
        let r = run(
            &a,
            &dir,
            "",
            &b_job,
            &[grant("release:docs/")],
            &[add("feature_a/y", &fb)],
        );
        assert!(denied(r).contains("another ref"));
        // Its own retried pipeline writes there again.
        let a_again = job(3, "feature/a", false);
        let fa2 = upload(&a, &a_again, b"a's again");
        run(
            &a,
            &dir,
            "",
            &a_again,
            &[owned("feature_a")],
            &[add("feature_a/y", &fa2)],
        )
        .unwrap();
        // A protected `feature_a` takes `feature/a`'s entry over; then `feature/a` is out.
        let protected = job(4, "feature_a", true);
        let fp = upload(&a, &protected, b"protected");
        run(
            &a,
            &dir,
            "",
            &protected,
            &[owned("feature_a")],
            &[add("feature_a/z", &fp)],
        )
        .unwrap();
        let r = run(
            &a,
            &dir,
            "",
            &a_again,
            &[owned("feature_a")],
            &[add("feature_a/w", &fa2)],
        );
        assert!(denied(r).contains("another ref"));
        // But not through a grant that does not resolve to it.
        let unprotected_b = job(5, "feature/b", false);
        let fb2 = upload(&a, &unprotected_b, b"b again");
        let late = job(6, "late", true);
        let fl = upload(&a, &late, b"late");
        let r = run(
            &a,
            &dir,
            "",
            &late,
            &[grant("release:docs/")],
            &[add("feature_b/z", &fl)],
        );
        assert!(denied(r).contains("another ref"));
        run(
            &a,
            &dir,
            "",
            &unprotected_b,
            &[owned("feature_b")],
            &[add("feature_b/z", &fb2)],
        )
        .unwrap();
        // A grant owning the whole top directory records its ref on the record.
        let whole = DirGrant {
            owned: Some(1),
            ..grant("release:main/")
        };
        let main = job(7, "main", true);
        let fm = upload(&a, &main, b"main");
        run(
            &a,
            &top("main"),
            "",
            &main,
            std::slice::from_ref(&whole),
            &[add("x", &fm)],
        )
        .unwrap();
        let (_, r) = a.current(&top("main")).unwrap().unwrap();
        assert_eq!(r.ref_owner.unwrap().git_ref, "refs/heads/main");
        let r = run(&a, &top("main"), "", &late, &[whole], &[add("y", &fl)]);
        assert!(denied(r).contains("another ref owns the directory"));
    }

    /// Links resolve through other directories of the record, never above it nor outside the
    /// grants; a subtree copied from the space holds no link leading out of it.
    #[test]
    fn links_resolve_across_directories_and_stay_contained() {
        let a = open("links");
        let repo = top("repo");
        let ci = job(1, "main", false);
        let grants = [
            grant("release:repo/dists/"),
            grant("release:repo/snapshots/"),
        ];
        let release = upload(&a, &ci, b"Release v1");
        run(
            &a,
            &repo,
            "",
            &ci,
            &grants,
            &[
                add("snapshots/stable/1/Release", &release),
                link("snapshots/stable/latest", "1"),
                link("dists/stable", "../snapshots/stable/latest"),
            ],
        )
        .unwrap();
        assert_eq!(
            content(&a, &repo, "dists/stable/Release"),
            sha(b"Release v1")
        );
        for (path, target) in [
            ("dists/up", "../.."),
            ("dists/deep", "../snapshots/../../x"),
        ] {
            let r = run(&a, &repo, "", &ci, &grants, &[link(path, target)]);
            assert!(denied(r).contains("above the directory"), "{path}");
        }
        // Lexically inside, but through `dists/stable/..`, which is `snapshots/stable`.
        let r = run(
            &a,
            &repo,
            "",
            &ci,
            &grants,
            &[link("dists/other", "stable/../../pool")],
        );
        assert!(denied(r).contains("outside the grants"));
        let r = run(
            &a,
            &repo,
            "",
            &ci,
            &grants,
            &[link("dists/pool", "../pool")],
        );
        assert!(denied(r).contains("outside the grants"));
        // Through a link to the record's root, `..` leads above it.
        let whole = [grant("release:repo/")];
        run(&a, &repo, "", &ci, &whole, &[link("dists/root", "..")]).unwrap();
        let r = run(
            &a,
            &repo,
            "",
            &ci,
            &whole,
            &[link("dists/escape", "root/..")],
        );
        assert!(denied(r).contains("above the directory"));

        // From the space: a subtree whose links stay inside it, not one whose link leads out.
        let space = Directory::Space {
            gitlab: GITLAB.into(),
            project_id: 7,
            pipeline: 1,
        };
        let pkg = upload(&a, &ci, b"package");
        run(
            &a,
            &space,
            "",
            &ci,
            &[],
            &[
                add("good/pkg.deb", &pkg),
                link("good/latest", "pkg.deb"),
                add("bad/pkg.deb", &pkg),
                link("bad/out", "../good/pkg.deb"),
            ],
        )
        .unwrap();
        run(
            &a,
            &repo,
            "",
            &ci,
            &grants,
            &[add("dists/good", "space:good")],
        )
        .unwrap();
        assert_eq!(content(&a, &repo, "dists/good/latest"), sha(b"package"));
        let r = run(
            &a,
            &repo,
            "",
            &ci,
            &grants,
            &[add("dists/bad", "space:bad")],
        );
        assert!(
            matches!(&r, Err(Refused::Conflict { reason, .. }) if reason.contains("leads outside")),
            "{r:?}"
        );
    }

    /// A pipeline older than the one that set an ordered path is skipped there: its batch
    /// adds its new names and replaces or removes nothing, and in an atomic directory lands
    /// nothing.
    #[test]
    fn a_stale_batch_adds_its_new_names_only() {
        let a = open("stale");
        let iso = top("iso");
        let grants = [grant("release:iso/"), grant("release:repo/")];
        let (old, new) = (job(10, "main", false), job(20, "main", false));
        let n = upload(&a, &new, b"new");
        run(
            &a,
            &iso,
            "main",
            &new,
            &grants,
            &[add("new.iso", &n), link("latest.iso", "new.iso")],
        )
        .unwrap();
        let o = upload(&a, &old, b"old");
        run(&a, &iso, "main", &old, &grants, &[add("mine.iso", &o)]).unwrap();
        let done = run(
            &a,
            &iso,
            "main",
            &old,
            &grants,
            &[
                add("old.iso", &o),
                link("latest.iso", "old.iso"),
                replace("latest.iso.sha256sum", &o),
                remove("mine.iso"),
            ],
        )
        .unwrap();
        assert!(done.stale);
        assert_eq!(
            done.ops,
            [
                Outcome::Applied,
                Outcome::Stale,
                Outcome::Withheld,
                Outcome::Withheld
            ]
        );
        assert_eq!(
            listing(&a, &iso, "main"),
            ["latest.iso", "mine.iso", "new.iso", "old.iso"]
        );
        assert_eq!(content(&a, &iso, "main/latest.iso"), sha(b"new"));
        // The same order again applies.
        let n2 = upload(&a, &new, b"new, again");
        let done = run(
            &a,
            &iso,
            "main",
            &new,
            &grants,
            &[add("new2.iso", &n2), link("latest.iso", "new2.iso")],
        )
        .unwrap();
        assert!(!done.stale);

        let repo = top("repo");
        let p = upload(&a, &new, b"pool v2");
        let before = run(
            &a,
            &repo,
            "",
            &new,
            &grants,
            &[
                replace("pool/p.deb", &p),
                add("snapshots/2/Packages", &p),
                link("dists/main", "../snapshots/2"),
            ],
        )
        .unwrap();
        let q = upload(&a, &old, b"pool v1");
        let done = run(
            &a,
            &repo,
            "",
            &old,
            &grants,
            &[
                replace("pool/p.deb", &q),
                add("snapshots/1/Packages", &q),
                link("dists/main", "../snapshots/1"),
            ],
        )
        .unwrap();
        assert!(done.stale);
        assert_eq!(done.record, before.record, "nothing lands");
        assert_eq!(listing(&a, &repo, "snapshots"), ["2"]);
        assert_eq!(content(&a, &repo, "pool/p.deb"), sha(b"pool v2"));
    }

    /// The stamp of a publication directory's current tree.
    fn stamp_of(a: &Artifacts, dir: &Directory) -> Stamp {
        a.current(dir).unwrap().unwrap().1.published
    }

    fn stamped(ci: &CiClaims, at: u64) -> Stamp {
        Stamp::By(Published {
            gitlab: ci.gitlab.clone(),
            project_id: ci.project_id,
            git_ref: format!("refs/heads/{}", ci.git_ref),
            sha: ci.sha.clone(),
            pipeline: ci.pipeline,
            job_id: ci.job_id,
            at,
        })
    }

    /// A job's batch that makes a tree current stamps it as that job's publication of its
    /// ref; a stale or remove-only batch, a maintenance key, and a job whose ref kind is not
    /// confirmed stamp it as no publication.
    #[test]
    fn a_batch_stamps_the_tree_it_makes() {
        let a = open("stamp");
        let iso = top("iso");
        let grants = [grant("release:iso/")];
        let (old, new) = (job(10, "main", false), job(20, "main", false));
        let f = upload(&a, &new, b"new");
        let before = vk_peer::now_secs();
        run(
            &a,
            &iso,
            "",
            &new,
            &grants,
            &[add("a", &f), link("x/latest", "../a")],
        )
        .unwrap();
        let Stamp::By(p) = stamp_of(&a, &iso) else {
            panic!("{:?}", stamp_of(&a, &iso));
        };
        assert!(p.at >= before);
        assert_eq!(Stamp::By(p.clone()), stamped(&new, p.at));
        // remove-only
        run(&a, &iso, "", &new, &grants, &[remove("a")]).unwrap();
        assert_eq!(stamp_of(&a, &iso), Stamp::None);
        // The stale batch adds a name but earns no publication stamp for its ref.
        let o = upload(&a, &old, b"old");
        let done = run(
            &a,
            &iso,
            "",
            &old,
            &grants,
            &[add("b", &o), link("x/latest", "../b")],
        )
        .unwrap();
        assert!(done.stale);
        assert_eq!(stamp_of(&a, &iso), Stamp::None);
        // a ref of unconfirmed kind
        let unconfirmed = CiClaims {
            ref_type: None,
            ..job(30, "main", false)
        };
        let u = upload(&a, &unconfirmed, b"unconfirmed");
        run(&a, &iso, "", &unconfirmed, &grants, &[add("c", &u)]).unwrap();
        assert_eq!(stamp_of(&a, &iso), Stamp::None);
        // a maintenance key
        run(&a, &iso, "", &new, &grants, &[add("d", &f)]).unwrap();
        assert!(matches!(stamp_of(&a, &iso), Stamp::By(_)));
        a.apply(&iso, "", &[remove("d")], &Writer::Maintenance, None)
            .unwrap()
            .unwrap();
        assert_eq!(stamp_of(&a, &iso), Stamp::None);
    }

    /// A batch that changes nothing writes nothing, a retry or another ref's identical batch:
    /// the record and its stamp stay as the batch that made the tree current left them.
    #[test]
    fn a_batch_that_changes_nothing_writes_nothing() {
        let a = open("stamp-retry");
        let repo = top("repo");
        let grants = [grant("release:repo/")];
        let (one, other) = (job(10, "main", false), job(20, "other", false));
        let pool = upload(&a, &one, b"pool");
        let ops = [
            replace("pool/p.deb", &pool),
            add("snapshots/1/Release", &pool),
        ];
        let first = run(&a, &repo, "", &one, &grants, &ops).unwrap();
        let stamp = stamp_of(&a, &repo);
        assert!(matches!(&stamp, Stamp::By(p) if p.git_ref == "refs/heads/main"));
        let retry = run(&a, &repo, "", &one, &grants, &ops).unwrap();
        assert_eq!(retry.record, first.record);
        let pool = upload(&a, &other, b"pool");
        let same = run(
            &a,
            &repo,
            "",
            &other,
            &grants,
            &[replace("pool/p.deb", &pool)],
        )
        .unwrap();
        assert_eq!(same.record, first.record);
        assert_eq!(stamp_of(&a, &repo), stamp);
    }

    /// What a create-once path holds is added in one batch; the identical add again is a
    /// retry, any other change is refused.
    #[test]
    fn a_create_once_path_is_added_whole_once() {
        let a = open("create-once");
        let dir = top("delivery");
        let ci = job(1, "main", true);
        let grants = [grant("release:delivery/")];
        let (x, y) = (upload(&a, &ci, b"x"), upload(&a, &ci, b"y"));
        let batch = [add("1.0/x", &x), add("1.0/y", &y)];
        run(&a, &dir, "", &ci, &grants, &batch).unwrap();
        let again = run(&a, &dir, "", &ci, &grants, &batch).unwrap();
        assert_eq!(again.ops, [Outcome::Unchanged, Outcome::Unchanged]);
        for op in [
            add("1.0/z", &x),
            replace("1.0/x", &y),
            remove("1.0/y"),
            remove("1.0"),
        ] {
            let r = run(&a, &dir, "", &ci, &grants, std::slice::from_ref(&op));
            assert!(denied(r).contains("created once"), "{op:?}");
        }
        run(&a, &dir, "", &ci, &grants, &[add("1.1/x", &x)]).unwrap();
    }

    /// A batch on a sharded tree rewrites only the shards whose names it changes.
    #[test]
    fn a_batch_rewrites_only_the_shards_it_touches() {
        let a = open("shards");
        let dir = top("repo");
        let ci = job(1, "main", false);
        let grants = [grant("release:repo/")];
        let f = upload(&a, &ci, b"a package");
        for half in 0..2 {
            let ops: Vec<Op> = (half * 3000..(half + 1) * 3000)
                .map(|i| add(&format!("pool/{i:0>100}"), &f))
                .collect();
            run(&a, &dir, "", &ci, &grants, &ops).unwrap();
        }
        let shards = |a: &Artifacts| {
            let (_, r) = a.current(&dir).unwrap().unwrap();
            let Some((Resolved::Dir(pool), _)) = a.resolve(&r.current, "pool").unwrap() else {
                panic!("no pool")
            };
            match objects::parse_tree(&a.object(&pool).unwrap()).unwrap() {
                ParsedTree::Sharded(s, totals) => (s, totals),
                ParsedTree::Whole(..) => panic!("not sharded"),
            }
        };
        let (before, totals) = shards(&a);
        assert!(before.len() > 2, "{}", before.len());
        assert_eq!(totals.entries, 6000);
        let g = upload(&a, &ci, b"another package");
        let middle = format!("pool/{:0>100}", 2999);
        run(
            &a,
            &dir,
            "",
            &ci,
            &grants,
            &[replace(&middle, &g), add(&format!("{middle}b"), &g)],
        )
        .unwrap();
        let (after, totals) = shards(&a);
        assert_eq!(totals.entries, 6001);
        assert_eq!(after.len(), before.len());
        let kept = before.iter().filter(|s| after.contains(s)).count();
        assert_eq!(kept, before.len() - 1);
        assert_eq!(content(&a, &dir, &middle), sha(b"another package"));
    }

    /// An ordered path set again to what it holds takes the newer order, and a subtree added
    /// gives what of it lies on ordered paths the writer's order: an older pipeline moves
    /// neither back.
    #[test]
    fn what_a_newer_pipeline_sets_carries_its_order() {
        let a = open("order");
        let iso = top("iso");
        let grants = [grant("release:iso/")];
        let (p10, p20, p30) = (
            job(10, "main", false),
            job(20, "main", false),
            job(30, "main", false),
        );
        let v = upload(&a, &p10, b"v");
        run(
            &a,
            &iso,
            "main",
            &p10,
            &grants,
            &[add("v.iso", &v), link("latest.iso", "v.iso")],
        )
        .unwrap();
        let done = run(
            &a,
            &iso,
            "main",
            &p30,
            &grants,
            &[link("latest.iso", "v.iso")],
        )
        .unwrap();
        assert_eq!(done.ops, [Outcome::Applied], "the order moves on");
        let w = upload(&a, &p20, b"w");
        let done = run(
            &a,
            &iso,
            "main",
            &p20,
            &grants,
            &[add("w.iso", &w), link("latest.iso", "w.iso")],
        )
        .unwrap();
        assert_eq!(done.ops, [Outcome::Applied, Outcome::Stale]);
        assert_eq!(content(&a, &iso, "main/latest.iso"), sha(b"v"));

        let space = Directory::Space {
            gitlab: GITLAB.into(),
            project_id: 7,
            pipeline: 30,
        };
        let x = upload(&a, &p30, b"x");
        run(
            &a,
            &space,
            "",
            &p30,
            &[],
            &[add("out/x.iso", &x), link("out/latest.iso", "x.iso")],
        )
        .unwrap();
        run(&a, &iso, "", &p30, &grants, &[add("next", "space:out")]).unwrap();
        let done = run(
            &a,
            &iso,
            "next",
            &p20,
            &grants,
            &[link("latest.iso", "../main/w.iso")],
        )
        .unwrap();
        assert!(done.stale);
        assert_eq!(content(&a, &iso, "next/latest.iso"), sha(b"x"));
        // A subtree replaces nothing; a remove of nothing leaves a directory without a record.
        let r = run(
            &a,
            &iso,
            "",
            &p30,
            &grants,
            &[replace("main/v.iso", "space:out")],
        );
        assert!(
            matches!(r, Err(Refused::Invalid { op: Some(0), .. })),
            "{r:?}"
        );
        let done = run(
            &a,
            &top("empty"),
            "",
            &p30,
            &[grant("release:empty/")],
            &[remove("x")],
        )
        .unwrap();
        assert_eq!((done.record, done.ops), (None, vec![Outcome::Unchanged]));
        assert!(a.current(&top("empty")).unwrap().is_none());
    }

    /// The provenance of the set `dir`'s entry at `path` names.
    fn provenance_at(a: &Artifacts, dir: &Directory, path: &str) -> (Provenance, Entry) {
        let (_, r) = a.current(dir).unwrap().unwrap();
        let (names, last) = {
            let mut n: Vec<&str> = path.split('/').collect();
            let last = n.pop().unwrap();
            (n.join("/"), last.to_string())
        };
        let Some((Resolved::Dir(t), _)) = a.resolve(&r.current, &names).unwrap() else {
            panic!("{names}")
        };
        let e = a
            .entries(&t)
            .unwrap()
            .into_iter()
            .find(|e| e.name == last)
            .unwrap();
        let config = objects::parse_set(&a.object(&e.set).unwrap()).unwrap();
        let config = ObjectRef {
            media_type: objects::SET_CONFIG.to_string(),
            digest: config,
            size: 0,
        };
        let p = objects::parse_provenance(&a.object(&config).unwrap()).unwrap();
        (p, e)
    }

    /// Each copied entry records its new path and the publishing job, even when another
    /// job built the subtree. Assigning order preserves retries of the same add until
    /// a later batch changes the copy.
    #[test]
    fn a_published_subtree_is_the_publisher_s() {
        let a = open("adopt");
        let iso = top("iso");
        let grants = [grant("release:iso/")];
        let builder = job(30, "main", false);
        let publisher = CiClaims {
            job_id: 301,
            job_name: "publish".into(),
            ..builder.clone()
        };
        let space = Directory::Space {
            gitlab: GITLAB.into(),
            project_id: 7,
            pipeline: 30,
        };
        let x = upload(&a, &builder, b"x");
        run(
            &a,
            &space,
            "",
            &builder,
            &[],
            &[
                add("out/sub/x.iso", &x),
                link("out/latest.iso", "sub/x.iso"),
            ],
        )
        .unwrap();
        let publish = [add("v1", "space:out")];
        run(&a, &iso, "", &publisher, &grants, &publish).unwrap();
        for path in ["v1", "v1/sub", "v1/sub/x.iso", "v1/latest.iso"] {
            let (p, e) = provenance_at(&a, &iso, path);
            assert_eq!(p.published.as_ref().unwrap().job_id, 301, "{path}");
            assert_eq!(p.sources.get(path), Some(&Source::Writer), "{path}");
            assert_eq!(e.origin.is_some(), path == "v1", "{path}");
        }
        let (_, latest) = provenance_at(&a, &iso, "v1/latest.iso");
        assert_eq!(latest.order, Some(30));
        // The source and copy still match their recorded digests.
        let again = run(&a, &iso, "", &publisher, &grants, &publish).unwrap();
        assert_eq!(again.ops, [Outcome::Unchanged]);
        // Changed below since, it is another directory.
        run(&a, &iso, "", &publisher, &grants, &[add("v1/y.iso", &x)]).unwrap();
        assert!(provenance_at(&a, &iso, "v1").1.origin.is_none());
        let r = run(&a, &iso, "", &publisher, &grants, &publish);
        assert!(matches!(r, Err(Refused::Conflict { .. })), "{r:?}");
    }

    /// Content equal to what is there spares no check: a replace or link of it by another
    /// pipeline, or on a path created once, is refused as any other; a claim through a
    /// placeholder grant of unchanged content takes it, and is a change.
    #[test]
    fn the_same_content_is_still_checked() {
        let a = open("same");
        let iso = top("iso");
        let grants = [grant("release:iso/")];
        let (first, second) = (job(1, "main", false), job(2, "main", false));
        let v = upload(&a, &first, b"v");
        run(
            &a,
            &iso,
            "",
            &first,
            &grants,
            &[add("v.iso", &v), link("old.iso", "v.iso")],
        )
        .unwrap();
        let same = upload(&a, &second, b"v");
        let r = run(&a, &iso, "", &second, &grants, &[replace("v.iso", &same)]);
        assert!(denied(r).contains("another pipeline"));
        let r = run(&a, &iso, "", &second, &grants, &[link("old.iso", "v.iso")]);
        assert!(denied(r).contains("another pipeline"));
        let done = run(&a, &iso, "", &first, &grants, &[replace("v.iso", &v)]).unwrap();
        assert_eq!(done.ops, [Outcome::Unchanged]);

        let delivery = top("delivery");
        let dgrants = [grant("release:delivery/")];
        run(&a, &delivery, "", &first, &dgrants, &[add("1.0/v", &v)]).unwrap();
        let r = run(&a, &delivery, "", &first, &dgrants, &[replace("1.0/v", &v)]);
        assert!(denied(r).contains("created once"));
        let r = run(&a, &delivery, "", &first, &dgrants, &[link("1.0/v", "x")]);
        assert!(denied(r).contains("created once"));

        // A ref's job adds what is there through its placeholder grant: its ref takes it.
        let scratch = top("scratch");
        let open_grant = [grant("release:scratch/")];
        run(
            &a,
            &scratch,
            "",
            &first,
            &open_grant,
            &[add("feature_a/v", &v)],
        )
        .unwrap();
        let mine = job(3, "feature/a", false);
        let owned = [DirGrant {
            owned: Some(2),
            ..grant("release:scratch/feature_a/")
        }];
        let w = upload(&a, &mine, b"v");
        let done = run(&a, &scratch, "", &mine, &owned, &[add("feature_a/v", &w)]).unwrap();
        assert_eq!(done.ops, [Outcome::Applied], "the claim is a change");
        let (_, e) = provenance_at(&a, &scratch, "feature_a");
        assert_eq!(e.owner.unwrap().git_ref, "refs/heads/feature/a");
        let done = run(&a, &scratch, "", &mine, &owned, &[add("feature_a/v", &w)]).unwrap();
        assert_eq!(done.ops, [Outcome::Unchanged]);
    }

    /// An expired space is gone before gc removes it: it reads as nothing, is no source, and
    /// a write starts it anew.
    #[test]
    fn an_expired_space_is_gone_at_once() {
        let a = open("expired");
        let iso = top("iso");
        let ci = job(5, "main", false);
        let space = Directory::Space {
            gitlab: GITLAB.into(),
            project_id: 7,
            pipeline: 5,
        };
        let x = upload(&a, &ci, b"x");
        run(&a, &space, "", &ci, &[], &[add("out/x", &x)]).unwrap();
        run(
            &a,
            &iso,
            "",
            &ci,
            &[grant("release:iso/")],
            &[add("a", "space:out")],
        )
        .unwrap();
        {
            let txn = a.begin(&space).unwrap();
            let (_, r) = txn.current().unwrap().unwrap();
            let tree = txn
                .put_tree(&objects::tree(a.entries(&r.current).unwrap()).unwrap())
                .unwrap();
            let now = vk_peer::now_secs();
            txn.commit(&tree, Retention::Expires(now - 1), r.owner, false, now)
                .unwrap();
        }
        assert!(a.current(&space).unwrap().is_none());
        let r = run(
            &a,
            &iso,
            "",
            &ci,
            &[grant("release:iso/")],
            &[add("b", "space:out")],
        );
        assert!(matches!(r, Err(Refused::Conflict { .. })), "{r:?}");
        run(&a, &space, "", &ci, &[], &[add("out/y", &x)]).unwrap();
        assert_eq!(listing(&a, &space, "out"), ["y"]);
    }

    /// Maintenance can remove non-empty directories, ordered paths, create-once entries
    /// and entries owned by other pipelines or refs. It cannot add entries or change spaces.
    #[test]
    fn a_maintenance_key_removes_what_no_job_may() {
        let a = open("maintenance");
        let main = job(1, "main", true);
        let f = upload(&a, &main, b"v1");
        let iso = top("iso");
        let owned = DirGrant {
            owned: Some(2),
            ..grant("release:iso/main/")
        };
        run(
            &a,
            &iso,
            "main",
            &main,
            std::slice::from_ref(&owned),
            &[
                add("v1.iso", &f),
                link("latest.iso", "v1.iso"),
                add("old/x", &f),
            ],
        )
        .unwrap();
        let delivery = top("delivery");
        let grants = [grant("release:delivery/")];
        run(&a, &delivery, "", &main, &grants, &[add("1.0/x", &f)]).unwrap();
        let m = Writer::Maintenance;
        let apply = |dir: &Directory, ops: &[Op]| a.apply(dir, "", ops, &m, None).unwrap();
        let done = apply(
            &iso,
            &[
                remove("main/old"),
                remove("main/latest.iso"),
                remove("main/v1.iso"),
                remove("main/never"),
            ],
        )
        .unwrap();
        assert_eq!(
            done.ops,
            [
                Outcome::Applied,
                Outcome::Applied,
                Outcome::Applied,
                Outcome::Unchanged
            ]
        );
        assert_eq!(listing(&a, &iso, "main"), Vec::<String>::new());
        // Removing the contents preserves the directory's ref owner.
        apply(&iso, &[remove("main")]).unwrap();
        assert_eq!(listing(&a, &iso, ""), Vec::<String>::new());
        apply(&delivery, &[remove("1.0/x")]).unwrap();
        apply(&delivery, &[remove("1.0")]).unwrap();
        assert_eq!(listing(&a, &delivery, ""), Vec::<String>::new());
        // What it took away is in the history.
        let (_, r) = a.current(&delivery).unwrap().unwrap();
        assert_eq!(r.history.len(), 1);
        for op in [add("y", &f), replace("y", &f), link("y", "x")] {
            let r = apply(&delivery, std::slice::from_ref(&op));
            assert!(matches!(r, Err(Refused::Invalid { .. })), "{op:?}: {r:?}");
        }
        let space = Directory::Space {
            gitlab: GITLAB.into(),
            project_id: 7,
            pipeline: 1,
        };
        run(&a, &space, "", &main, &[], &[add("x", &f)]).unwrap();
        assert!(denied(apply(&space, &[remove("x")])).contains("own pipeline"));
    }

    /// Publication history counts replaced files and removed subtrees. Changes to
    /// ownership or order alone release nothing.
    #[test]
    fn the_history_holds_what_each_change_released() {
        let a = open("released");
        let dir = top("iso");
        let ci = job(1, "main", false);
        let grants = [grant("release:iso/")];
        let (one, two) = (upload(&a, &ci, b"12345"), upload(&a, &ci, b"1234567"));
        run(
            &a,
            &dir,
            "",
            &ci,
            &grants,
            &[
                add("a", &one),
                add("d/x", &one),
                add("d/y", &two),
                link("latest", "a"),
            ],
        )
        .unwrap();
        let held = |a: &Artifacts| {
            let (_, r) = a.current(&dir).unwrap().unwrap();
            objects::history_held(&r.history, vk_peer::now_secs())
        };
        let usage = |bytes, entries| objects::Usage { bytes, entries };
        assert_eq!(
            held(&a),
            objects::Released::new(),
            "a first tree replaces none"
        );
        run(&a, &dir, "", &ci, &grants, &[replace("a", &two)]).unwrap();
        assert_eq!(held(&a)[""], usage(5, 1));
        // Moving a link releases one entry. Removing a subtree releases every entry in it.
        run(&a, &dir, "", &ci, &grants, &[link("latest", "d/x")]).unwrap();
        assert_eq!(held(&a)[""], usage(5, 2));
        a.apply(&dir, "", &[remove("d")], &Writer::Maintenance, None)
            .unwrap()
            .unwrap();
        assert_eq!(held(&a)[""], usage(17, 5));
        // A path inside the removed subtree accounts only for its own share.
        let (_, r) = a.current(&dir).unwrap().unwrap();
        let trees = objects::parse_history(&a.object(&r.history[0].shard).unwrap()).unwrap();
        let before_removal = &trees[trees.len() - 1].tree;
        let paths = [
            vec!["d".to_string(), "y".to_string()],
            vec!["a".to_string()],
        ];
        let released = a.released(before_removal, &r.current, &paths).unwrap();
        assert_eq!(released["d/y"], usage(7, 1));
        assert_eq!(released.get("a").copied().unwrap_or_default(), usage(0, 0));
    }

    pub(crate) fn quota(bytes: Option<u64>, entries: Option<u64>) -> super::super::quota::Quota {
        super::super::quota::Quota { bytes, entries }
    }

    fn quotas(root: &mut ArtifactsSpec) {
        root.publish[0].quota = BTreeMap::from([
            ("qa".to_string(), quota(Some(40), None)),
            ("qa/scratch".to_string(), quota(Some(15), None)),
            ("docs".to_string(), quota(None, Some(3))),
            ("*".to_string(), quota(Some(15), None)),
        ]);
    }

    fn over(r: std::result::Result<Done, Refused>, which: &str) {
        match r {
            Err(Refused::Quota(why)) => assert!(why.starts_with(which), "{why}"),
            other => panic!("{which}: {other:?}"),
        }
    }

    /// A top directory's quota counts its current tree and what its history holds; a
    /// subquota caps its path alone, history included, inside it; `*` gives each other top
    /// directory a quota of its own; a change that does not grow passes even over a quota.
    #[test]
    fn a_top_directory_s_quota_counts_its_history_and_subquotas() {
        let a = open_spec("quota-top", quotas);
        let ci = job(1, "main", false);
        let grants = ["qa", "iso", "repo", "docs"].map(|t| grant(&format!("release:{t}/")));
        let ten = |n: u8| upload(&a, &ci, &[n; 10]);
        let qa = top("qa");
        run(&a, &qa, "", &ci, &grants, &[add("scratch/a", &ten(1))]).unwrap();
        // The replaced file stays in the history, which the subquota counts.
        over(
            run(&a, &qa, "", &ci, &grants, &[replace("scratch/a", &ten(2))]),
            "quota exceeded for release:qa/scratch:",
        );
        for (name, n) in [("other/b", 3), ("other/c", 4), ("other/d", 5)] {
            run(&a, &qa, "", &ci, &grants, &[add(name, &ten(n))]).unwrap();
        }
        over(
            run(
                &a,
                &qa,
                "",
                &ci,
                &grants,
                &[add("other/e", &upload(&a, &ci, b"x"))],
            ),
            "quota exceeded for release:qa:",
        );
        // Removing passes; what it removed stays in the history, which the quota counts.
        run(&a, &qa, "", &ci, &grants, &[remove("other/d")]).unwrap();
        over(
            run(
                &a,
                &qa,
                "",
                &ci,
                &grants,
                &[add("other/e", &upload(&a, &ci, b"x"))],
            ),
            "quota exceeded for release:qa:",
        );
        // Every other top directory has a quota of its own: one full blocks none other.
        let iso = top("iso");
        run(&a, &iso, "", &ci, &grants, &[add("main/x", &ten(6))]).unwrap();
        over(
            run(&a, &iso, "", &ci, &grants, &[add("main/y", &ten(7))]),
            "quota exceeded for release:iso:",
        );
        run(
            &a,
            &top("repo"),
            "",
            &ci,
            &grants,
            &[add("pool/x", &ten(8))],
        )
        .unwrap();
        // Entries count too: a directory and each file and link in it.
        let docs = top("docs");
        run(
            &a,
            &docs,
            "",
            &ci,
            &grants,
            &[add("v1/a", &ten(9)), link("v1/b", "a")],
        )
        .unwrap();
        over(
            run(&a, &docs, "", &ci, &grants, &[add("v1/c", &ten(9))]),
            "quota exceeded for release:docs: 4 entries, limit 3",
        );
        // A maintenance key's removals pass every quota.
        a.apply(&qa, "", &[remove("other")], &Writer::Maintenance, None)
            .unwrap()
            .unwrap();
    }

    /// Batches on two top directories, each from two pipelines at once, never spend more
    /// than each one's quota between them.
    #[test]
    fn concurrent_batches_cannot_overspend() {
        let a = open_spec("quota-concurrent", quotas);
        let grants = [grant("release:iso/"), grant("release:repo/")];
        std::thread::scope(|s| {
            for (pipeline, dir) in [(1, "iso"), (2, "iso"), (3, "repo"), (4, "repo")] {
                let (a, grants) = (&a, &grants);
                s.spawn(move || {
                    let ci = job(pipeline, "main", false);
                    let files: Vec<String> = (0..8u8)
                        .map(|n| upload(a, &ci, &[pipeline as u8 * 16 + n; 5]))
                        .collect();
                    let dir = top(dir);
                    for (n, f) in files.iter().enumerate() {
                        match run(
                            a,
                            &dir,
                            "",
                            &ci,
                            grants,
                            &[add(&format!("{pipeline}-{n}"), f)],
                        ) {
                            Ok(_) | Err(Refused::Quota(_)) => {}
                            Err(e) => panic!("{e:?}"),
                        }
                    }
                });
            }
        });
        for dir in ["iso", "repo"] {
            let (_, r) = a.current(&top(dir)).unwrap().unwrap();
            assert_eq!(r.totals.size, 15, "{dir}");
        }
    }

    /// A pipeline's quota counts what it staged, what it completed and its space; its
    /// project's, every live pipeline of it. Staged chunks and completed files count from the
    /// store again once it is opened again.
    #[test]
    fn pipelines_and_projects_have_quotas() {
        let quotas = super::super::quota::PipelineQuotas {
            pipeline: quota(Some(70), None),
            project: quota(Some(100), None),
        };
        let a = open_spec("quota-pipeline", |s| s.quota = quotas);
        let stage = |a: &Artifacts, project_id: u64, pipeline: u64, bytes: &[u8]| {
            let staging = Staging {
                gitlab: GITLAB.into(),
                project_id,
                pipeline,
            };
            let d = format!("sha256:{}", crate::sha256_hex_raw(bytes));
            a.put_chunk(&staging, &d, bytes).unwrap()
        };
        let quota_refusal =
            |r: std::result::Result<(), super::super::files::Refused>, which| match r {
                Err(super::super::files::Refused::Quota(why)) => {
                    assert!(why.starts_with(which), "{why}");
                }
                other => panic!("{which}: {other:?}"),
            };
        // 30 bytes staged for a file and completed, and 10 more staged: the pipeline's 70.
        let ci = job(1, "main", false);
        let f = upload(&a, &ci, &(0..30).collect::<Vec<u8>>());
        stage(&a, 7, 1, &[100; 10]).unwrap();
        // Staged again, a chunk counts once.
        stage(&a, 7, 1, &[100; 10]).unwrap();
        quota_refusal(
            stage(&a, 7, 1, b"y"),
            "quota exceeded for the pipeline: 71 bytes, limit 70",
        );
        let space = Directory::Space {
            gitlab: GITLAB.into(),
            project_id: 7,
            pipeline: 1,
        };
        over(
            run(&a, &space, "", &ci, &[], &[add("f", &f)]),
            "quota exceeded for the pipeline: 100 bytes",
        );
        // Another pipeline of the project: the project's 100 between them.
        stage(&a, 7, 2, &[101; 25]).unwrap();
        quota_refusal(
            stage(&a, 7, 2, &[102; 10]),
            "quota exceeded for the project: 105 bytes, limit 100",
        );
        // Another project counts apart; its space counts what each batch grows it by.
        let other = CiClaims {
            project_id: 8,
            ..job(3, "main", false)
        };
        let space = Directory::Space {
            gitlab: GITLAB.into(),
            project_id: 8,
            pipeline: 3,
        };
        let (one, two) = (
            upload(&a, &other, &(110..125).collect::<Vec<u8>>()),
            upload(&a, &other, &(125..130).collect::<Vec<u8>>()),
        );
        run(&a, &space, "", &other, &[], &[add("one", &one)]).unwrap();
        stage(&a, 8, 3, &[106; 11]).unwrap();
        over(
            run(&a, &space, "", &other, &[], &[add("two", &two)]),
            "quota exceeded for the pipeline: 71 bytes",
        );
        // A batch that shrinks the space passes, and frees what it shrank by.
        run(&a, &space, "", &other, &[], &[remove("one")]).unwrap();
        run(&a, &space, "", &other, &[], &[add("two", &two)]).unwrap();
        // Counted again from the store, staged chunks and completed files still count.
        let dir = a.root().parent().unwrap().to_path_buf();
        drop(a);
        let mut spec = spec_at(&dir);
        spec.quota = quotas;
        let a = Artifacts::open(&spec, &dir.join("image")).unwrap();
        quota_refusal(
            stage(&a, 7, 2, &[102; 10]),
            "quota exceeded for the project: 105 bytes",
        );
        stage(&a, 7, 2, &[102; 5]).unwrap();
        quota_refusal(
            stage(&a, 8, 3, &[107; 15]),
            "quota exceeded for the pipeline: 71 bytes",
        );
    }

    /// Completing a file holds its length, every chunk as often as it occurs, before it is
    /// read, and charges it once: a completion refused or failed charges nothing, and one made
    /// again while it counts nothing more.
    #[test]
    fn completing_a_file_is_charged_to_its_pipeline() {
        use super::super::files::Refused as FileRefused;
        let quotas = super::super::quota::PipelineQuotas {
            pipeline: quota(Some(45), None),
            project: Default::default(),
        };
        let a = open_spec("quota-complete", |s| s.quota = quotas);
        let staging = Staging {
            gitlab: GITLAB.into(),
            project_id: 7,
            pipeline: 1,
        };
        let stage = |bytes: &[u8]| {
            let d = format!("sha256:{}", crate::sha256_hex_raw(bytes));
            a.put_chunk(&staging, &d, bytes).unwrap().unwrap();
            d
        };
        let complete = |digests: &[String]| a.complete_file(&staging, digests, &[]).unwrap();
        // 10 and 5 bytes staged, the first completed as a file of 20: 35 of 45.
        let (c, e) = (stage(&[1; 10]), stage(&[2; 5]));
        let twice = [c.clone(), c.clone()];
        complete(&twice).unwrap();
        // Completed again: nothing more.
        complete(&twice).unwrap();
        // A file of 3 × 10 would be 65 of 45, a refusal that charges nothing.
        match complete(&[c.clone(), c.clone(), c.clone()]) {
            Err(FileRefused::Quota(why)) => {
                assert!(
                    why.starts_with("quota exceeded for the pipeline: 65 bytes, limit 45"),
                    "{why}"
                );
            }
            other => panic!("{other:?}"),
        }
        // Missing a chunk, it charges nothing either.
        let gone = format!("sha256:{}", crate::sha256_hex_raw(b"never staged"));
        assert!(matches!(
            complete(&[c.clone(), gone]),
            Err(FileRefused::Missing(_))
        ));
        // Two completions at once, of two files of 10: the 10 left fit one only, whichever
        // comes first. Two of one file would both pass once the first had landed, the second
        // being a completion made again.
        let files = [vec![c.clone()], vec![e.clone(), e.clone()]];
        let done = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|s| {
            for file in &files {
                let done = &done;
                s.spawn(|| match a.complete_file(&staging, file, &[]).unwrap() {
                    Ok(_) => {
                        done.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    Err(FileRefused::Quota(_)) => {}
                    Err(e) => panic!("{e:?}"),
                });
            }
        });
        assert_eq!(done.into_inner(), 1);
    }

    /// Reserve the whole file plus one staging charge per distinct base chunk. A quota
    /// refusal stages and charges nothing. Both charges survive reopening the store,
    /// retries add nothing, and concurrent reservations must fit together.
    #[test]
    fn a_completion_holds_the_chunks_it_stages_from_a_base() {
        use super::super::bases::ChunkSet;
        use super::super::files::Refused as FileRefused;
        let quotas = super::super::quota::PipelineQuotas {
            pipeline: quota(Some(40), None),
            project: Default::default(),
        };
        let a = open_spec("quota-base", |s| s.quota = quotas);
        let staging = |pipeline| Staging {
            gitlab: GITLAB.into(),
            project_id: 7,
            pipeline,
        };
        // 15 bytes another pipeline staged, which a base of the next ones holds.
        let bytes = [5u8; 15];
        let c = format!("sha256:{}", crate::sha256_hex_raw(&bytes));
        a.put_chunk(&staging(9), &c, &bytes).unwrap().unwrap();
        let base = [std::sync::Arc::new(ChunkSet::of(std::slice::from_ref(&c)))];
        let complete = |a: &Artifacts, pipeline, digests: &[String]| {
            a.complete_file(&staging(pipeline), digests, &base).unwrap()
        };
        let holds = |a: &Artifacts, pipeline, bytes| {
            a.hold(
                &staging(pipeline),
                Usage { bytes, entries: 0 },
                Usage::default(),
                vk_peer::now_secs(),
            )
            .unwrap()
            .is_ok()
        };
        // Staging 15 and a file of 30: 45 of 40.
        match complete(&a, 1, &[c.clone(), c.clone()]) {
            Err(FileRefused::Quota(why)) => assert!(
                why.starts_with("quota exceeded for the pipeline: 45 bytes, limit 40"),
                "{why}"
            ),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            a.staged(&staging(1), std::slice::from_ref(&c)).unwrap(),
            [false]
        );
        assert!(holds(&a, 1, 40));
        // Staging 15 and a file of 15: 30 of 40.
        complete(&a, 1, std::slice::from_ref(&c)).unwrap();
        assert_eq!(
            a.staged(&staging(1), std::slice::from_ref(&c)).unwrap(),
            [true]
        );
        assert!(holds(&a, 1, 10) && !holds(&a, 1, 11));
        let dir = a.root().parent().unwrap().to_path_buf();
        let reopen = || {
            let mut spec = spec_at(&dir);
            spec.quota = quotas;
            Artifacts::open(&spec, &dir.join("image")).unwrap()
        };
        let fresh = reopen();
        assert!(holds(&fresh, 1, 10) && !holds(&fresh, 1, 11));
        complete(&a, 1, std::slice::from_ref(&c)).unwrap();
        assert!(holds(&a, 1, 10) && !holds(&a, 1, 11));
        // Two completions at once in another pipeline: 30 each, one fits.
        let done = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..2 {
                s.spawn(|| match complete(&a, 2, std::slice::from_ref(&c)) {
                    Ok(_) => {
                        done.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    Err(FileRefused::Quota(_)) => {}
                    Err(e) => panic!("{e:?}"),
                });
            }
        });
        assert_eq!(done.into_inner(), 1);
        assert!(holds(&a, 2, 10) && !holds(&a, 2, 11));
        assert!(holds(&reopen(), 2, 10) && !holds(&reopen(), 2, 11));
    }

    /// A chunk a base held when its set was computed, but gc swept since, is missing to a
    /// completion naming that base, which stages nothing of it.
    #[test]
    fn a_base_s_chunk_swept_since_is_missing() {
        use super::super::bases::ChunkSet;
        use super::super::files::Refused as FileRefused;
        let a = open("base-swept");
        let staging = |pipeline| Staging {
            gitlab: GITLAB.into(),
            project_id: 7,
            pipeline,
        };
        let bytes = b"a chunk of a base gc collects".to_vec();
        let c = format!("sha256:{}", crate::sha256_hex_raw(&bytes));
        a.put_chunk(&staging(9), &c, &bytes).unwrap().unwrap();
        let base = [std::sync::Arc::new(ChunkSet::of(std::slice::from_ref(&c)))];
        // Idle past every grace: its marker and its blob.
        let hex = digest_hex(&c).unwrap();
        let three_days = std::time::SystemTime::now() - std::time::Duration::from_secs(3 * 86_400);
        for path in [
            a.store
                .repo_blob_path(&staging(9).repository().unwrap(), hex),
            a.store.find_blob(hex).unwrap().0,
        ] {
            std::fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(three_days)
                .unwrap();
        }
        let day = std::time::Duration::from_secs(86_400);
        a.gc(day, day, false).unwrap();
        assert!(a.store.find_blob(hex).is_none(), "swept");
        assert_eq!(
            a.complete_file(&staging(1), std::slice::from_ref(&c), &base)
                .unwrap(),
            Err(FileRefused::Missing(vec![c.clone()]))
        );
        assert_eq!(
            a.staged(&staging(1), std::slice::from_ref(&c)).unwrap(),
            [false]
        );
        a.put_chunk(&staging(1), &c, &bytes).unwrap().unwrap();
        a.complete_file(&staging(1), std::slice::from_ref(&c), &base)
            .unwrap()
            .unwrap();
    }

    /// A chunk, or a completed file, counts for [`super::super::quota::STAGED_FOR`] after the
    /// hour it was staged in, and serves its pipeline as long: older, a probe reports it
    /// missing, and staging it again counts it anew, in this registry and one opening the
    /// store afresh.
    #[test]
    fn a_staged_chunk_counts_and_serves_for_a_day() {
        use super::super::quota::STAGED_FOR;
        let quotas = super::super::quota::PipelineQuotas {
            pipeline: quota(Some(20), None),
            project: Default::default(),
        };
        let a = open_spec("quota-staged-for", |s| s.quota = quotas);
        let staging = Staging {
            gitlab: GITLAB.into(),
            project_id: 7,
            pipeline: 1,
        };
        let bytes = [3u8; 10];
        let d = format!("sha256:{}", crate::sha256_hex_raw(&bytes));
        a.put_chunk(&staging, &d, &bytes).unwrap().unwrap();
        let marker = a
            .store
            .repo_blob_path(&staging.repository().unwrap(), digest_hex(&d).unwrap());
        let age = |secs: u64| {
            std::fs::File::options()
                .write(true)
                .open(&marker)
                .unwrap()
                .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(secs))
                .unwrap();
        };
        // Within the day and the hour it ends in, it still counts and serves.
        age(STAGED_FOR);
        assert_eq!(
            a.staged(&staging, std::slice::from_ref(&d)).unwrap(),
            [true]
        );
        let dir = a.root().parent().unwrap().to_path_buf();
        let reopen = || {
            let mut spec = spec_at(&dir);
            spec.quota = quotas;
            Artifacts::open(&spec, &dir.join("image")).unwrap()
        };
        let probe = |a: &Artifacts, grow| {
            a.hold(
                &staging,
                Usage {
                    bytes: grow,
                    entries: 0,
                },
                Usage::default(),
                vk_peer::now_secs(),
            )
            .unwrap()
            .is_ok()
        };
        assert!(!probe(&reopen(), 11));
        // Past it, it neither counts nor serves.
        age(STAGED_FOR + 3600);
        assert_eq!(
            a.staged(&staging, std::slice::from_ref(&d)).unwrap(),
            [false]
        );
        let fresh = reopen();
        assert!(probe(&fresh, 20));
        // Staged again, it counts anew, here and once the store is read again.
        fresh.put_chunk(&staging, &d, &bytes).unwrap().unwrap();
        assert!(!probe(&fresh, 11));
        assert_eq!(
            fresh.staged(&staging, std::slice::from_ref(&d)).unwrap(),
            [true]
        );
        assert!(!probe(&reopen(), 11));
    }

    /// A hold counts for as long as its writer is under way, however long, and its writer
    /// settles what it did; dropped, it counts no more.
    #[test]
    fn a_hold_lasts_as_long_as_its_writer() {
        use super::super::quota::STAGED_FOR;
        let quotas = super::super::quota::PipelineQuotas {
            pipeline: quota(Some(10), None),
            project: Default::default(),
        };
        let a = open_spec("quota-hold", |s| s.quota = quotas);
        let staging = Staging {
            gitlab: GITLAB.into(),
            project_id: 7,
            pipeline: 1,
        };
        let grow = |bytes| Usage { bytes, entries: 0 };
        let none = Usage::default();
        let now = vk_peer::now_secs();
        let week = 7 * 86_400;
        let h = a.hold(&staging, grow(10), none, now).unwrap().unwrap();
        assert!(
            a.hold(&staging, grow(1), none, now + week)
                .unwrap()
                .is_err()
        );
        // Settled late, it counts as staged then, for a day.
        h.recent(10, now + week);
        assert!(
            a.hold(&staging, grow(1), none, now + week + 1)
                .unwrap()
                .is_err()
        );
        drop(
            a.hold(&staging, grow(10), none, now + week + STAGED_FOR + 3600)
                .unwrap()
                .unwrap(),
        );
        // Dropped, a hold counts no more.
        drop(a.hold(&staging, grow(10), none, now).unwrap().unwrap());
        drop(a.hold(&staging, grow(10), none, now).unwrap().unwrap());
    }

    /// A space batch keeps what the space held counted while it is under way, though the
    /// space expire, or be read again as expired, meanwhile: no other pipeline takes that
    /// headroom before the batch renews the space or gives up.
    #[test]
    fn a_space_expiring_under_a_batch_stays_counted() {
        let quotas = super::super::quota::PipelineQuotas {
            pipeline: Default::default(),
            project: quota(Some(100), None),
        };
        let a = open_spec("quota-space-expiry", |s| s.quota = quotas);
        let staging = |pipeline| Staging {
            gitlab: GITLAB.into(),
            project_id: 7,
            pipeline,
        };
        let grow = |bytes| Usage { bytes, entries: 0 };
        let none = Usage::default();
        let now = vk_peer::now_secs();
        // Pipeline 1's space holds 100 until now + 10.
        a.hold(&staging(1), none, none, now)
            .unwrap()
            .unwrap()
            .space(grow(100), now + 10);
        // A batch rewriting it, size for size, begins before it expires...
        let batch = a
            .hold(&staging(1), none, grow(100), now + 5)
            .unwrap()
            .unwrap();
        // ...and is under way when it expires, and when a gc has the counts read again.
        assert!(
            a.hold(&staging(2), grow(1), none, now + 20)
                .unwrap()
                .is_err()
        );
        super::super::stamp_gc(a.root());
        assert!(
            a.hold(&staging(2), grow(1), none, now + 20)
                .unwrap()
                .is_err()
        );
        // Its writer gone, so is what it kept counted.
        drop(batch);
        drop(
            a.hold(&staging(2), grow(100), none, now + 21)
                .unwrap()
                .unwrap(),
        );
    }

    /// Pipelines of one project staging at once never pass the project's quota between them.
    #[test]
    fn concurrent_uploads_cannot_overspend_their_project() {
        let quotas = super::super::quota::PipelineQuotas {
            pipeline: Default::default(),
            project: quota(Some(60), None),
        };
        let a = open_spec("quota-uploads", |s| s.quota = quotas);
        let taken = std::sync::atomic::AtomicU64::new(0);
        std::thread::scope(|s| {
            for pipeline in 1..=4u8 {
                let (a, taken) = (&a, &taken);
                s.spawn(move || {
                    let staging = Staging {
                        gitlab: GITLAB.into(),
                        project_id: 7,
                        pipeline: pipeline.into(),
                    };
                    for n in 0..10u8 {
                        let bytes = [pipeline * 16 + n; 5];
                        let d = format!("sha256:{}", crate::sha256_hex_raw(&bytes));
                        match a.put_chunk(&staging, &d, &bytes).unwrap() {
                            Ok(()) => {
                                taken.fetch_add(5, std::sync::atomic::Ordering::Relaxed);
                            }
                            Err(super::super::files::Refused::Quota(_)) => {}
                            Err(e) => panic!("{e:?}"),
                        }
                    }
                });
            }
        });
        assert_eq!(taken.into_inner(), 60);
    }

    /// Uploads of one pipeline and space batches of another, at once, never pass their
    /// project's quota between them.
    #[test]
    fn uploads_and_space_batches_cannot_overspend_their_project() {
        let quotas = super::super::quota::PipelineQuotas {
            pipeline: Default::default(),
            project: quota(Some(150), None),
        };
        let a = open_spec("quota-race", |s| s.quota = quotas);
        // 8 files of 5 bytes, staged and completed: 80 of 150.
        let ci = job(1, "main", false);
        let files: Vec<String> = (0..8u8).map(|n| upload(&a, &ci, &[n; 5])).collect();
        let space = Directory::Space {
            gitlab: GITLAB.into(),
            project_id: 7,
            pipeline: 1,
        };
        let added = std::sync::atomic::AtomicU64::new(0);
        let staged = std::sync::atomic::AtomicU64::new(0);
        std::thread::scope(|s| {
            s.spawn(|| {
                for (n, f) in files.iter().enumerate() {
                    match run(&a, &space, "", &ci, &[], &[add(&n.to_string(), f)]) {
                        Ok(_) => {
                            added.fetch_add(5, std::sync::atomic::Ordering::Relaxed);
                        }
                        Err(Refused::Quota(_)) => {}
                        Err(e) => panic!("{e:?}"),
                    }
                }
            });
            s.spawn(|| {
                let staging = Staging {
                    gitlab: GITLAB.into(),
                    project_id: 7,
                    pipeline: 2,
                };
                for n in 0..10u8 {
                    let bytes = [100 + n; 5];
                    let d = format!("sha256:{}", crate::sha256_hex_raw(&bytes));
                    match a.put_chunk(&staging, &d, &bytes).unwrap() {
                        Ok(()) => {
                            staged.fetch_add(5, std::sync::atomic::Ordering::Relaxed);
                        }
                        Err(super::super::files::Refused::Quota(_)) => {}
                        Err(e) => panic!("{e:?}"),
                    }
                }
            });
        });
        let added = added.into_inner();
        assert_eq!(80 + added + staged.into_inner(), 150);
        let (_, r) = a.current(&space).unwrap().unwrap();
        assert_eq!(r.totals.size, added);
    }

    /// A chunk several uploads stage at once is charged once; holds outlive a gc, which makes
    /// the counts be read again.
    #[test]
    fn a_chunk_is_charged_once_and_holds_outlive_a_gc() {
        let quotas = super::super::quota::PipelineQuotas {
            pipeline: quota(Some(25), None),
            project: Default::default(),
        };
        let a = open_spec("quota-once", |s| s.quota = quotas);
        let staging = Staging {
            gitlab: GITLAB.into(),
            project_id: 7,
            pipeline: 1,
        };
        let put = |bytes: &[u8]| {
            let d = format!("sha256:{}", crate::sha256_hex_raw(bytes));
            a.put_chunk(&staging, &d, bytes).unwrap()
        };
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| match put(&[1; 10]) {
                    Ok(()) | Err(super::super::files::Refused::Quota(_)) => {}
                    Err(e) => panic!("{e:?}"),
                });
            }
        });
        // Charged twice, 15 more would pass the 25.
        put(&[2; 15]).unwrap();
        // A hold under way still counts once a gc made the counts be read again.
        let a2 = open_spec("quota-gc", |s| s.quota = quotas);
        let now = vk_peer::now_secs();
        let grow = |bytes| Usage { bytes, entries: 0 };
        let held = a2
            .hold(&staging, grow(25), Usage::default(), now)
            .unwrap()
            .unwrap();
        super::super::stamp_gc(a2.root());
        assert!(
            a2.hold(&staging, grow(1), Usage::default(), now)
                .unwrap()
                .is_err()
        );
        drop(held);
        a2.hold(&staging, grow(25), Usage::default(), now)
            .unwrap()
            .unwrap();
    }

    /// A space batch cut short anywhere, landed or not, leaves its pipeline counted as the
    /// store holds it.
    #[test]
    fn a_space_batch_cut_short_is_counted_as_it_landed() {
        use super::super::durable::log;
        let quotas = super::super::quota::PipelineQuotas {
            pipeline: quota(Some(100), None),
            project: Default::default(),
        };
        let ci = job(1, "main", false);
        let space = Directory::Space {
            gitlab: GITLAB.into(),
            project_id: 7,
            pipeline: 1,
        };
        let staging = Staging {
            gitlab: GITLAB.into(),
            project_id: 7,
            pipeline: 1,
        };
        let grow = |bytes| Usage { bytes, entries: 0 };
        let mut n = 1;
        loop {
            let a = open_spec("quota-cut", |s| s.quota = quotas);
            let f = upload(&a, &ci, &(0..10).collect::<Vec<u8>>());
            log::start();
            log::crash_after(n);
            let r = a.apply(
                &space,
                "",
                &[add("f", &f)],
                &Writer::Job {
                    ci: &ci,
                    grants: &[],
                    delegation: None,
                    handoff: None,
                },
                None,
            );
            let events = log::take().len();
            let landed = a.current(&space).unwrap().map_or(0, |(_, r)| r.totals.size);
            // 10 staged and completed, and what the space holds.
            let used = 20 + landed;
            let now = vk_peer::now_secs();
            assert!(
                a.hold(&staging, grow(100 - used), Usage::default(), now)
                    .unwrap()
                    .is_ok(),
                "{n}"
            );
            assert!(
                a.hold(&staging, grow(101 - used), Usage::default(), now)
                    .unwrap()
                    .is_err(),
                "{n}"
            );
            if r.is_ok() && events < n {
                break;
            }
            n += 1;
        }
        assert!(n > 3, "{n}");
    }

    fn via(dir: &str) -> DirGrant {
        DirGrant {
            via: Some(vk_hub_proto::token::Via::Delegation),
            ..grant(dir)
        }
    }

    pub(crate) fn run_through(
        a: &Artifacts,
        d: &Delegation,
        dir: &Directory,
        ci: &CiClaims,
        grants: &[DirGrant],
        ops: &[Op],
    ) -> std::result::Result<Done, Refused> {
        let w = Writer::Job {
            ci,
            grants,
            delegation: Some(d),
            handoff: None,
        };
        a.apply(dir, "", ops, &w, None).unwrap()
    }

    /// The delegation job `parent` with `grants` creates for `write` and `publish`, as a job
    /// of `child` reads it.
    fn delegated(
        a: &Artifacts,
        parent: &CiClaims,
        grants: &[DirGrant],
        (write, publish): (Option<&str>, &[&str]),
        child: &CiClaims,
    ) -> Delegation {
        let ask = super::super::delegations::Ask {
            write: write.map(str::to_string),
            publish: publish.iter().map(|p| p.to_string()).collect(),
            ..Default::default()
        };
        let now = vk_peer::now_secs();
        let created = a.delegate(parent, grants, &ask).unwrap().unwrap();
        a.delegation(&created.handle, child, now).unwrap().unwrap()
    }

    /// A child pipeline writes the path of its parent's space a delegation names, and nothing
    /// else of it: into the parent's space and quota, as the parent's, so the child of a
    /// retried bridge, another pipeline, goes on where the first stopped.
    #[test]
    fn a_delegation_writes_its_parent_s_space() {
        let a = open("delegated-space");
        let parent = job(100, "main", false);
        let (first, retried) = (job(205, "main", false), job(310, "main", false));
        let d = delegated(&a, &parent, &[], (Some("qa/"), &[]), &first);
        let space = d.space();
        assert_eq!(
            space,
            Directory::Space {
                gitlab: GITLAB.into(),
                project_id: 7,
                pipeline: 100
            }
        );
        // What the job adds is what its own pipeline uploaded.
        let report = upload(&a, &first, b"r1");
        let done = run_through(
            &a,
            &d,
            &space,
            &first,
            &[],
            &[add("qa/report.xml", &report)],
        )
        .unwrap();
        assert_eq!(done.ops, [Outcome::Applied]);
        assert_eq!(listing(&a, &space, "qa"), ["report.xml"]);
        let (_, record) = a.current(&space).unwrap().unwrap();
        assert_eq!(record.owner.unwrap().pipeline, 100);
        let (p, _) = provenance_at(&a, &space, "qa/report.xml");
        assert_eq!(p.published.unwrap().pipeline, 205, "the child is on record");
        assert_eq!(p.owner.unwrap().pipeline, 100);
        for own in [&first, &retried] {
            let theirs = Directory::Space {
                gitlab: GITLAB.into(),
                project_id: 7,
                pipeline: own.pipeline,
            };
            assert!(a.current(&theirs).unwrap().is_none(), "nothing of its own");
        }
        // The retried bridge's child replaces it, and the parent reads and removes it.
        let again = upload(&a, &retried, b"r2");
        run_through(
            &a,
            &d,
            &space,
            &retried,
            &[],
            &[replace("qa/report.xml", &again)],
        )
        .unwrap();
        assert_eq!(content(&a, &space, "qa/report.xml"), sha(b"r2"));
        // Nothing outside the path, by name, subtree or link.
        let out = upload(&a, &first, b"x");
        // The delegation lends nothing the parent staged or completed: a file of the
        // parent's, named by its digest, is not the child's to add, here or in its own space.
        let parents = upload(&a, &parent, b"the parent's alone");
        let refused = run_through(&a, &d, &space, &first, &[], &[add("qa/theirs", &parents)]);
        assert!(
            matches!(refused, Err(Refused::Incomplete(_))),
            "{refused:?}"
        );
        for ops in [
            vec![add("iso/x", &out)],
            vec![remove("iso")],
            vec![link("qa/up", "../iso")],
        ] {
            let why = denied(run_through(&a, &d, &space, &first, &[], &ops));
            assert!(
                why.contains("no grant covers") || why.contains("outside the grants"),
                "{ops:?}: {why}"
            );
        }
        // Not the child's own space, and not the parent's without the delegation.
        let theirs = Directory::Space {
            gitlab: GITLAB.into(),
            project_id: 7,
            pipeline: 205,
        };
        let why = denied(run_through(
            &a,
            &d,
            &theirs,
            &first,
            &[],
            &[add("qa/y", &out)],
        ));
        assert!(why.contains("its own pipeline's"), "{why}");
        let why = denied(run(&a, &space, "", &first, &[], &[add("qa/y", &out)]));
        assert!(why.contains("its own pipeline's"), "{why}");
        run(&a, &space, "", &parent, &[], &[remove("qa/report.xml")]).unwrap();
        assert!(listing(&a, &space, "qa").is_empty());
        // A delegation of publication directories alone writes no space.
        let grants = [grant("release:iso/main/")];
        let publishing = delegated(&a, &parent, &grants, (None, &["release:iso/main/"]), &first);
        let why = denied(run_through(
            &a,
            &publishing,
            &space,
            &first,
            &[],
            &[add("qa/y", &out)],
        ));
        assert!(why.contains("writes no path"), "{why}");
    }

    /// What children add through a delegation counts against their parent's quota, where it
    /// lands; what each uploads for it, against its own.
    #[test]
    fn a_delegated_write_counts_against_its_parent_s_quota() {
        let a = open_spec("delegated-quota", |s| {
            s.quota.pipeline = super::super::quota::Quota {
                bytes: Some(64),
                entries: None,
            };
        });
        let parent = job(100, "main", false);
        let d = delegated(
            &a,
            &parent,
            &[],
            (Some("qa/"), &[]),
            &job(200, "main", false),
        );
        // Each child uploads one file of 9 bytes, 18 of its own 64 staged and completed, and
        // adds it to the parent's space, which holds seven.
        let add_one = |n: u64| {
            let child = job(200 + n, "main", false);
            let file = upload(&a, &child, format!("report {n:02}").as_bytes());
            let op = add(&format!("qa/{n}"), &file);
            run_through(&a, &d, &d.space(), &child, &[], &[op])
        };
        for n in 0..7 {
            add_one(n).unwrap();
        }
        match add_one(7) {
            Err(Refused::Quota(why)) => {
                assert!(
                    why.starts_with("quota exceeded for the pipeline: 72 bytes, limit 64"),
                    "{why}"
                );
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(listing(&a, &d.space(), "qa").len(), 7);
        // The children's own pipelines have room still, the refused one's too.
        let child = job(207, "main", false);
        let own = upload(&a, &child, b"mine");
        let theirs = Directory::Space {
            gitlab: GITLAB.into(),
            project_id: 7,
            pipeline: 207,
        };
        run(&a, &theirs, "", &child, &[], &[add("mine", &own)]).unwrap();
    }

    /// A grant held for delegations publishes only through one, within the directories it
    /// names, as the parent pipeline: with its order, so a child run late for an old build
    /// moves no ordered path back, and its ownership, so a retried bridge's child replaces
    /// what the first published.
    #[test]
    fn a_delegation_publishes_in_its_parent_s_order() {
        let a = open("delegated-publish");
        let reports = top("iso");
        // What the hub grants every job of the branch: its builds through a delegation only.
        let grants = [via("release:iso/main/"), grant("release:scratch/")];
        let parent = job(100, "main", false);
        let (first, retried) = (job(205, "main", false), job(310, "main", false));
        let newer = job(150, "main", false);
        let d = delegated(&a, &parent, &grants, (None, &["release:iso/main/"]), &first);
        let r1 = upload(&a, &first, b"r1");
        // Directly, the grant is not there.
        let why = denied(run(
            &a,
            &reports,
            "",
            &first,
            &grants,
            &[add("main/r1.iso", &r1)],
        ));
        assert!(why.contains("no grant covers"), "{why}");
        let done = run_through(
            &a,
            &d,
            &reports,
            &first,
            &grants,
            &[add("main/r1.iso", &r1), link("main/latest.iso", "r1.iso")],
        )
        .unwrap();
        assert_eq!(done.ops, [Outcome::Applied, Outcome::Applied]);
        let (p, e) = provenance_at(&a, &reports, "main/latest.iso");
        assert_eq!(
            e.order,
            Some(100),
            "the parent's order, not the child's 205"
        );
        assert_eq!(p.published.unwrap().pipeline, 205);
        assert_eq!(p.owner.unwrap().pipeline, 100);
        // The retried bridge's child owns what the first added, as the parent does.
        let r2 = upload(&a, &retried, b"r2");
        run_through(
            &a,
            &d,
            &reports,
            &retried,
            &grants,
            &[replace("main/r1.iso", &r2)],
        )
        .unwrap();
        assert_eq!(content(&a, &reports, "main/latest.iso"), sha(b"r2"));
        // A newer build's children set the head; the old build's late child is stale.
        let newer_d = delegated(
            &a,
            &newer,
            &grants,
            (None, &["release:iso/main/"]),
            &job(400, "main", false),
        );
        let n = upload(&a, &job(400, "main", false), b"n");
        run_through(
            &a,
            &newer_d,
            &reports,
            &job(400, "main", false),
            &grants,
            &[add("main/n.iso", &n), link("main/latest.iso", "n.iso")],
        )
        .unwrap();
        let late = upload(&a, &retried, b"late");
        let done = run_through(
            &a,
            &d,
            &reports,
            &retried,
            &grants,
            &[
                add("main/late.iso", &late),
                link("main/latest.iso", "late.iso"),
            ],
        )
        .unwrap();
        assert!(done.stale);
        assert_eq!(done.ops, [Outcome::Applied, Outcome::Stale]);
        assert_eq!(content(&a, &reports, "main/latest.iso"), sha(b"n"));
        // Another pipeline's children do not replace what this one's added.
        let why = denied(run_through(
            &a,
            &newer_d,
            &reports,
            &job(400, "main", false),
            &grants,
            &[replace("main/late.iso", &n)],
        ));
        assert!(why.contains("pipeline"), "{why}");
        // Only the directories the delegation names, whatever the job's grants cover.
        let iso = top("scratch");
        let why = denied(run_through(
            &a,
            &d,
            &iso,
            &first,
            &grants,
            &[add("x.iso", &r1)],
        ));
        assert!(why.contains("no grant covers"), "{why}");
        // And only what the job's own grants cover, whatever the delegation names.
        let why = denied(run_through(
            &a,
            &d,
            &reports,
            &first,
            &[grant("release:scratch/")],
            &[add("main/y.iso", &r1)],
        ));
        assert!(why.contains("no grant covers"), "{why}");
    }
}
