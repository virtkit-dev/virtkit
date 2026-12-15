//! In-memory edits and storage for publication and space trees, plus publication
//! quota checks. Batches and imports can use the same operations.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result};

use super::Artifacts;
use super::dirs::{Sets, StoredTree, Txn};
use super::objects::{
    self, Entry, Kind, ObjectRef, ParsedTree, Record, Released, ShardRef, TreeTotals, Usage,
};
use super::policy::PublishRoot;
use super::quota::{exceeded, plus};

/// Tracks reads and changes in one directory.
#[derive(Default)]
pub(super) struct Node {
    /// The shards of a sharded tree, by first name; `None` for a whole or new one.
    pub(super) shards: Option<Vec<ShardRef>>,
    /// The shards read into `entries`.
    pub(super) loaded: BTreeSet<usize>,
    /// All entries for a whole tree, only loaded shards' entries otherwise.
    pub(super) entries: BTreeMap<String, Entry>,
    /// The shards that changed.
    pub(super) changed: BTreeSet<usize>,
    /// Whether anything of it changed.
    pub(super) dirty: bool,
    /// Subdirectories descended into.
    pub(super) children: BTreeMap<String, Node>,
    /// Entries that need a new provenance set.
    pub(super) fresh: BTreeSet<String>,
}

impl Node {
    pub(super) fn open(a: &Artifacts, tree: &ObjectRef) -> Result<Node> {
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

    pub(super) fn new_dir() -> Node {
        Node {
            dirty: true,
            ..Node::default()
        }
    }

    /// For a sharded tree, load the shard for `name` and return its index.
    pub(super) fn load(&mut self, a: &Artifacts, name: &str) -> Result<Option<usize>> {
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

    pub(super) fn get(&mut self, a: &Artifacts, name: &str) -> Result<Option<Entry>> {
        self.load(a, name)?;
        Ok(self.entries.get(name).cloned())
    }

    /// Set `name` to `entry`, or remove it.
    pub(super) fn set(&mut self, a: &Artifacts, name: &str, entry: Option<Entry>) -> Result<()> {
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
    pub(super) fn child(&mut self, a: &Artifacts, name: &str) -> Result<&mut Node> {
        if !self.children.contains_key(name) {
            let e = self.entries.get(name).context("no such directory")?;
            let node = Node::open(a, &e.object)?;
            self.children.insert(name.to_string(), node);
        }
        Ok(self.children.get_mut(name).expect("just inserted"))
    }

    /// Load every shard to check whether the directory is empty.
    pub(super) fn is_empty(&mut self, a: &Artifacts) -> Result<bool> {
        if let Some(shards) = &self.shards {
            let firsts: Vec<String> = shards.iter().map(|s| s.first.clone()).collect();
            for first in firsts {
                self.load(a, &first)?;
            }
        }
        Ok(self.entries.is_empty())
    }

    pub(super) fn changed_below(&self) -> bool {
        self.dirty || self.children.values().any(Node::changed_below)
    }
}

/// Store `node` at `at` and its changed subtrees. Assign fresh entries their
/// provenance sets by path from `sets`. Return the stored tree and its totals.
pub(super) fn build(
    a: &Artifacts,
    txn: &Txn<'_>,
    node: &mut Node,
    at: &mut Vec<String>,
    sets: Option<&Sets>,
) -> Result<(StoredTree, TreeTotals)> {
    let names: Vec<String> = node.children.keys().cloned().collect();
    for name in names {
        let mut child = node.children.remove(&name).expect("listed");
        if !child.changed_below() {
            continue;
        }
        at.push(name.clone());
        let (stored, totals) = build(a, txn, &mut child, at, sets)?;
        at.pop();
        let mut e = node.get(a, &name)?.expect("a subdirectory has its entry");
        e.kind = Kind::Dir(totals);
        e.object = stored.root().clone();
        // A modified copy no longer qualifies for retry.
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
    let stored = txn.put_tree(&built)?;
    Ok((stored, built.totals))
}

impl Artifacts {
    /// Return the usage that moves into history when `built` replaces `record`'s tree,
    /// for `top` and each subquota under `policy`. With `check`, count retained history
    /// against each limit and return a refusal reason only if usage grows past it.
    /// Usage already over the limit may stay flat or shrink.
    pub(super) fn publication_change(
        &self,
        policy: &PublishRoot,
        top: &str,
        record: Option<&Record>,
        built: &StoredTree,
        now: u64,
        check: bool,
    ) -> Result<std::result::Result<Released, String>> {
        let before = record.map(|r| r.current.clone());
        let after = Usage::from(built.totals());
        let (quota, subs) = policy.quotas(top);
        let paths: Vec<Vec<String>> = subs.iter().map(|(p, _)| p.clone()).collect();
        let released = match &before {
            Some(old) => self.released(old, built.root(), &paths)?,
            None => Released::new(),
        };
        if !check {
            return Ok(Ok(released));
        }
        let held = match record {
            Some(r) => objects::history_held_exact(
                &r.history,
                |s| objects::parse_history(&self.object(s)?),
                now,
            )?,
            None => Released::new(),
        };
        let of = |r: &Released, path: &str| r.get(path).copied().unwrap_or_default();
        let was = record.map_or(Usage::default(), |r| r.totals.into());
        let before_all = plus(was, of(&held, ""));
        let after_all = plus(plus(after, of(&held, "")), of(&released, ""));
        if let Some(over) = quota.passed(before_all, after_all) {
            let scope = format!("{}:{top}", policy.name);
            return Ok(Err(exceeded(&scope, &over)));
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
                return Ok(Err(exceeded(&scope, &over)));
            }
        }
        Ok(Ok(released))
    }

    /// Estimate which quota [`Artifacts::publication_change`] would reject before building
    /// an additive change. `grow` gives the increase below each quota path, with an empty
    /// path for the top itself.
    pub(super) fn publication_growth(
        &self,
        policy: &PublishRoot,
        top: &str,
        record: Option<&Record>,
        grow: &dyn Fn(&[String]) -> Usage,
        now: u64,
    ) -> Result<Option<String>> {
        let (quota, subs) = policy.quotas(top);
        if quota.is_none() && subs.is_empty() {
            return Ok(None);
        }
        let held = match record {
            Some(r) => objects::history_held_exact(
                &r.history,
                |s| objects::parse_history(&self.object(s)?),
                now,
            )?,
            None => Released::new(),
        };
        let of = |path: &str| held.get(path).copied().unwrap_or_default();
        let before = plus(record.map_or(Usage::default(), |r| r.totals.into()), of(""));
        if let Some(over) = quota.passed(before, plus(before, grow(&[]))) {
            return Ok(Some(exceeded(&format!("{}:{top}", policy.name), &over)));
        }
        for (names, quota) in &subs {
            let path = names.join("/");
            let at = match record {
                Some(r) => self
                    .entry_at(&r.current, names)?
                    .map_or(Usage::default(), |e| e.totals().into()),
                None => Usage::default(),
            };
            let before = plus(at, of(&path));
            if let Some(over) = quota.passed(before, plus(before, grow(names))) {
                let scope = format!("{}:{top}/{path}", policy.name);
                return Ok(Some(exceeded(&scope, &over)));
            }
        }
        Ok(None)
    }
}
