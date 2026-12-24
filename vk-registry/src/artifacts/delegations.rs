//! Delegations: what a pipeline hands the pipelines it triggers, which no token ties to it.
//!
//! A job creates one for its own pipeline, the parent: a path of the parent's space to
//! write, publication directories within the job's own directory grants, exports of the
//! parent to read, and an expiry. Its
//! handle goes to the child pipelines as a variable. A job of another pipeline presenting it
//! must have a token matching the parent's instance, project, ref kind, ref and commit.
//! Writes through the delegation use the parent's ownership and order. Writes to its
//! space count against its quota. The child's own pipeline stages and pays for uploads
//! even after a batch adds them to the parent's space.
//!
//! Handles are kept by their sha256 in one file per parent pipeline,
//! `delegations/<gitlab>/<project>/<pipeline>.json` under the store's root, replaced whole
//! and durably under that pipeline's lock. Nothing of the store's content hangs on them, so gc
//! only drops the expired ones.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use vk_hub_proto::job::RefType;
use vk_hub_proto::token::{CiClaims, DirGrant};

use super::batch::SPACE_TTL;
use super::dirs::{DIR_LOCKS, Directory, names};
use super::exports::MAX_EXPORT_TTL;
use super::objects::{DirOwner, MAX_DEPTH, Retention};
use super::{Artifacts, WriteRefused, durable};

/// The request header a job presents a delegation's handle in.
pub const HEADER: &str = "x-vk-delegation";

/// What a handle starts with.
pub const HANDLE_PREFIX: &str = "vkd_";

/// The most live delegations one pipeline holds.
pub const MAX_PER_PIPELINE: usize = 64;

/// The most publication directories one delegation names.
pub const MAX_PUBLISH: usize = 16;

/// The most exports one delegation reads.
pub const MAX_READ: usize = 16;

/// Where the delegations are kept, under the store's root.
const DIR: &str = "delegations";

/// What a job asks a delegation to allow.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ask {
    /// A path of the pipeline's space: with a trailing `/` a directory and all below it,
    /// else the one entry.
    #[serde(default)]
    pub write: Option<String>,
    /// Publication directories, `<root>:<top>/<path>`, each within the job's own grants.
    #[serde(default)]
    pub publish: Vec<String>,
    /// Exports of the pipeline to read, each `export:<id>`.
    #[serde(default)]
    pub read: Vec<String>,
    /// Lifetime in seconds. Defaults to and cannot exceed the remaining lifetime
    /// of the space, or of the last export to expire for a read-only delegation.
    #[serde(default)]
    pub ttl: Option<u64>,
}

/// A path a delegation covers: its names, and whether it covers what is below them.
pub type Covered = (Vec<String>, bool);

/// A delegation, as kept. A row holding a field this registry does not know is one a later
/// release wrote, perhaps to restrict it: it is not read as a delegation ([`Row::Foreign`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delegation {
    /// The sha256 of its handle, hex.
    key: String,
    /// The parent: the instance, project and pipeline whose space and order its writes take.
    pub gitlab: String,
    pub project_id: u64,
    pub pipeline: u64,
    /// The ref and commit a job presenting it must be of.
    pub ref_type: RefType,
    #[serde(rename = "ref")]
    pub git_ref: String,
    pub sha: String,
    /// The path of the parent's space it writes, as asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write: Option<String>,
    /// The publication directories it writes, as asked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub publish: Vec<String>,
    /// The exports of the parent it reads, by ID.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read: Vec<String>,
    /// The job that created it.
    pub job_id: u64,
    pub created: u64,
    pub expires: u64,
}

impl Delegation {
    /// The right that a share of pipeline `parent` gives to its child pipelines: to write the path
    /// `write` of its space. `key` is the sha256 of the share token.
    pub(super) fn of_share(
        (parent, key): (DirOwner, String),
        (ref_type, git_ref, sha): (RefType, String, String),
        write: String,
        (job_id, created, expires): (u64, u64, u64),
    ) -> Delegation {
        Delegation {
            key,
            gitlab: parent.gitlab,
            project_id: parent.project_id,
            pipeline: parent.pipeline,
            ref_type,
            git_ref,
            sha,
            write: Some(write),
            publish: Vec::new(),
            read: Vec::new(),
            job_id,
            created,
            expires,
        }
    }

    /// The parent pipeline, which owns what is written through it.
    pub fn parent(&self) -> DirOwner {
        DirOwner {
            gitlab: self.gitlab.clone(),
            project_id: self.project_id,
            pipeline: self.pipeline,
        }
    }

    /// The parent's space.
    pub fn space(&self) -> Directory {
        Directory::Space {
            gitlab: self.gitlab.clone(),
            project_id: self.project_id,
            pipeline: self.pipeline,
        }
    }

    /// The path of the parent's space it writes, if any.
    pub fn write_path(&self) -> Option<Covered> {
        let path = self.write.as_deref()?;
        Some((names(path).ok()?, path.ends_with('/')))
    }

    /// The paths of publication root `root` it writes, each from its top directory.
    pub fn publish_paths(&self, root: &str) -> Vec<Covered> {
        (self.publish.iter())
            .filter_map(|dir| {
                let (r, path) = dir.split_once(':')?;
                if r != root {
                    return None;
                }
                Some((names(path).ok()?, path.ends_with('/')))
            })
            .collect()
    }

    /// Whether it reads the parent's export `id`.
    pub fn reads(&self, id: &str) -> bool {
        self.read.iter().any(|r| r == id)
    }

    /// Whether a batch presenting it on `dir` writes as the parent: in the parent's space,
    /// and in a publication root it names a path of. Elsewhere the job writes as itself,
    /// through its own grants, and the delegation lends it only what it reads.
    pub fn writes(&self, dir: &Directory) -> bool {
        match dir {
            Directory::Publish { root, .. } => !self.publish_paths(root).is_empty(),
            Directory::Space { .. } | Directory::Export { .. } => true,
        }
    }

    /// The sha256 it is kept by.
    pub(super) fn key(&self) -> &str {
        &self.key
    }

    /// What names it in a log: the start of its handle's sha256, and the job that created it.
    pub fn named(&self) -> String {
        format!(
            "{} of job {}",
            self.key.get(..8).unwrap_or(&self.key),
            self.job_id
        )
    }

    /// Whether a job of `ci` is of the commit it serves: the same instance, project, ref and
    /// commit, in whichever pipeline.
    fn admits(&self, ci: &CiClaims) -> bool {
        ci.gitlab == self.gitlab
            && ci.project_id == self.project_id
            && ci.ref_type == Some(self.ref_type)
            && ci.git_ref == self.git_ref
            && ci.sha.as_deref() == Some(self.sha.as_str())
    }
}

/// A row of a pipeline's file.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Row {
    Known(Delegation),
    /// One this registry does not understand, as a later release wrote it: never honoured,
    /// kept as it is until it expires or is revoked, and counted among the pipeline's.
    Foreign {
        key: String,
        expires: u64,
        raw: serde_json::Value,
    },
}

impl Row {
    fn key(&self) -> &str {
        match self {
            Row::Known(d) => &d.key,
            Row::Foreign { key, .. } => key,
        }
    }

    fn expires(&self) -> u64 {
        match self {
            Row::Known(d) => d.expires,
            Row::Foreign { expires, .. } => *expires,
        }
    }
}

/// The rows the file `bytes` holds: an error for one that is no list of rows, each with at
/// least the sha256 it is kept by and its expiry.
fn parse_rows(bytes: &[u8]) -> Result<Vec<Row>> {
    let raw: Vec<serde_json::Value> = serde_json::from_slice(bytes)?;
    raw.into_iter()
        .map(|raw| {
            if let Ok(d) = serde_json::from_value::<Delegation>(raw.clone()) {
                return Ok(Row::Known(d));
            }
            match (raw["key"].as_str(), raw["expires"].as_u64()) {
                (Some(key), Some(expires)) => Ok(Row::Foreign {
                    key: key.to_string(),
                    expires,
                    raw,
                }),
                _ => bail!("a row with no key or expiry"),
            }
        })
        .collect()
}

/// What tells one version of a delegations file from the next: a file is replaced, never
/// rewritten, so another version is another inode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stamp {
    dev: u64,
    ino: u64,
}

impl Stamp {
    fn of(meta: &std::fs::Metadata) -> Stamp {
        use std::os::unix::fs::MetadataExt;
        Stamp {
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }
}

/// The delegation files read lately, by their name below the store's root, each as its
/// [`Stamp`] then was, so a job's requests do not each parse its parent's. Bounded: past
/// [`CACHED_FILES`] it starts over.
#[derive(Default)]
pub(super) struct Cache(std::sync::Mutex<std::collections::HashMap<PathBuf, Read>>);

/// A delegation file's rows, and the file they were read from, kept open: its inode then
/// names no later version, in this process or another's, for as long as the rows are kept.
struct Read {
    stamp: Stamp,
    rows: Arc<Vec<Row>>,
    _pinned: std::fs::File,
}

/// Few, as each is a file kept open.
const CACHED_FILES: usize = 32;

/// A delegation just created.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Created {
    /// The handle: a secret, given once.
    pub handle: String,
    pub expires: u64,
}

/// Why a delegation was not created, used or revoked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Malformed.
    Invalid(String),
    /// Not the job's to ask, or to use.
    Denied(String),
    /// The pipeline holds [`MAX_PER_PIPELINE`] already.
    TooMany,
    HandingOver,
}

/// Which delegations of a pipeline a job revokes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Revoking<'a> {
    /// The one a handle names.
    One(&'a str),
    /// Every one the job's pipeline holds.
    All,
}

/// The pipeline a handle names and the sha256 it is kept by, if it is one.
fn parse_handle(handle: &str) -> Option<(DirOwner, String)> {
    let mut parts = handle.strip_prefix(HANDLE_PREFIX)?.split('_');
    let (gitlab, project, pipeline, secret) =
        (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    let number = |s: &str| {
        (!s.is_empty() && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<u64>().ok())
            .flatten()
    };
    let owner = DirOwner {
        gitlab: gitlab.to_string(),
        project_id: number(project)?,
        pipeline: number(pipeline)?,
    };
    (parts.next().is_none() && vk_hub_proto::valid_id(gitlab) && vk_hub_proto::valid_sha256(secret))
        .then(|| (owner, crate::sha256_hex_raw(handle.as_bytes())))
}

/// Whether the grant path `granted` (`*` for any name) covers the path `wanted`, the latter
/// with everything below it when `below`.
fn within(granted: &Covered, (wanted, below): &Covered) -> bool {
    let (names, granted_below) = granted;
    names.len() <= wanted.len()
        && names.iter().zip(wanted).all(|(g, n)| g == "*" || g == n)
        && (*granted_below || (names.len() == wanted.len() && !below))
}

/// What both the grant path `granted` (`*` for any name) and one of `publish` cover, as
/// paths: for each of `publish`, itself where the grant reaches it, or what of the grant lies
/// below it.
pub fn narrowed(granted: &Covered, publish: &[Covered]) -> Vec<Covered> {
    let (names, below) = granted;
    publish
        .iter()
        .filter_map(|(wanted, wanted_below)| {
            if !names.iter().zip(wanted).all(|(g, n)| g == "*" || g == n) {
                return None;
            }
            match names.len().cmp(&wanted.len()) {
                std::cmp::Ordering::Equal => Some((wanted.clone(), *below && *wanted_below)),
                std::cmp::Ordering::Less => below.then(|| (wanted.clone(), *wanted_below)),
                std::cmp::Ordering::Greater => wanted_below.then(|| {
                    let mut both = wanted.clone();
                    both.extend(names[wanted.len()..].iter().cloned());
                    (both, *below)
                }),
            }
        })
        .collect()
}

impl Artifacts {
    /// The delegations file of `parent`, relative to the store's root.
    fn delegations_file(&self, parent: &DirOwner) -> PathBuf {
        Path::new(DIR)
            .join(&parent.gitlab)
            .join(parent.project_id.to_string())
            .join(format!("{}.json", parent.pipeline))
    }

    /// Return all rows for `parent`, including expired ones, or none if the file is absent.
    /// Reuse cached rows until the file is replaced or the entry is evicted.
    fn read_delegations(&self, parent: &DirOwner) -> Result<Arc<Vec<Row>>> {
        use std::io::Read as _;
        let path = self.delegations_file(parent);
        let at = self.store.root.at(&path);
        let reading = || format!("reading {at}");
        let open = || match at.open() {
            // Out of descriptors: those the cache holds are the first to go.
            Err(e) if matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) => {
                (self.delegations.0.lock().unwrap_or_else(|e| e.into_inner())).clear();
                at.open()
            }
            opened => opened,
        };
        let mut file = match open() {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Arc::default()),
            Err(e) => return Err(e).with_context(reading),
        };
        // The stamp and the bytes of one open file: a replacement meanwhile is another.
        let stamp = Stamp::of(&file.metadata().with_context(reading)?);
        {
            let cache = self.delegations.0.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(read) = cache.get(&path).filter(|read| read.stamp == stamp) {
                return Ok(Arc::clone(&read.rows));
            }
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).with_context(reading)?;
        let rows =
            Arc::new(parse_rows(&bytes).with_context(|| format!("the delegations in {at}"))?);
        let mut cache = self.delegations.0.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= CACHED_FILES {
            cache.clear();
        }
        let read = Read {
            stamp,
            rows: Arc::clone(&rows),
            _pinned: file,
        };
        cache.insert(path, read);
        Ok(rows)
    }

    /// [`Artifacts::read_delegations`] for a change, made under the file's lock: read from
    /// the file whatever was read before.
    fn delegations_to_change(&self, parent: &DirOwner) -> Result<Vec<Row>> {
        let path = self.delegations_file(parent);
        self.uncache_delegations(&path);
        Ok(self.read_delegations(parent)?.to_vec())
    }

    /// Forget the rows read of the delegations file `file`: it is about to change.
    fn uncache_delegations(&self, file: &Path) {
        (self.delegations.0.lock().unwrap_or_else(|e| e.into_inner())).remove(file);
    }

    /// Keep `rows` as `parent`'s delegations, durably; no file for none.
    fn write_delegations(&self, parent: &DirOwner, rows: &[Row]) -> Result<()> {
        let path = self.delegations_file(parent);
        let at = self.store.root.at(&path);
        if !rows.is_empty() {
            return self.write_delegations_file(&path, &durable::place(&at)?, rows);
        }
        match at.pin_parent() {
            Ok(held) => self.write_delegations_file(&path, &held, rows),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).with_context(|| format!("opening {at}")),
        }
    }

    /// Keep `rows` in the delegations file `file`, `at` in its directory, which is there; no
    /// file for none.
    fn write_delegations_file(&self, file: &Path, at: &vk_fs::Held, rows: &[Row]) -> Result<()> {
        // Whatever the write leaves is read afresh.
        self.uncache_delegations(file);
        if rows.is_empty() {
            return match at.unlink() {
                Ok(()) => durable::sync_dir(at.dir()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e).with_context(|| format!("removing {at}")),
            };
        }
        let raw: Vec<serde_json::Value> = rows
            .iter()
            .map(|row| match row {
                Row::Known(d) => Ok(serde_json::to_value(d)?),
                Row::Foreign { raw, .. } => Ok(raw.clone()),
            })
            .collect::<Result<_>>()?;
        durable::replace(at, &serde_json::to_vec(&raw)?, &self.store.uploads()?)
    }

    /// Remove the delegations file `file`, `at` in its directory, whatever it holds.
    fn forget_delegations(&self, file: &Path, at: &vk_fs::Held) -> Result<()> {
        self.uncache_delegations(file);
        match at.unlink() {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).with_context(|| format!("removing {at}")),
        }
    }

    /// The locks a change of the delegations in `file` is made under, in this process or
    /// another: the file's; and the store's shared, as a directory's transaction takes it, so
    /// a gc, which sweeps what a change stages, waits for it.
    fn lock_delegations(&self, rel: &Path) -> Result<[crate::LockGuard; 2]> {
        let own = format!(
            "{DIR_LOCKS}/{}",
            crate::sha256_hex_raw(rel.as_os_str().as_encoded_bytes())
        );
        let own = self.store.flock_at(&own, libc::LOCK_EX)?;
        Ok([own, self.store.lock_shared()?])
    }

    /// Create a delegation of the pipeline of job `ci`, whose directory grants are `grants`,
    /// allowing what `ask` names. It expires when asked, and no later than the pipeline's
    /// space does ([`SPACE_TTL`] from now if unwritten). For read-only delegations,
    /// the last export's expiry sets the limit instead.
    pub fn delegate(
        &self,
        ci: &CiClaims,
        grants: &[DirGrant],
        ask: &Ask,
    ) -> Result<std::result::Result<Created, Refused>> {
        self.delegate_at(ci, grants, ask, vk_peer::now_secs)
    }

    /// [`Artifacts::delegate`] at the time `clock` tells once the pipeline's lock is held: a
    /// delegation's life does not start while it waits for it.
    fn delegate_at(
        &self,
        ci: &CiClaims,
        grants: &[DirGrant],
        ask: &Ask,
        clock: impl FnOnce() -> u64,
    ) -> Result<std::result::Result<Created, Refused>> {
        let invalid = |why: String| Ok(Err(Refused::Invalid(why)));
        let (Some(ref_type), Some(sha)) = (ci.ref_type, ci.sha.as_deref()) else {
            return Ok(Err(Refused::Denied(
                "a delegation is a job's of a confirmed branch or tag, at a known commit".into(),
            )));
        };
        if ask.write.is_none() && ask.publish.is_empty() && ask.read.is_empty() {
            return invalid(
                "a delegation allows a write path, publication directories or exports to read"
                    .into(),
            );
        }
        if ask.read.len() > MAX_READ {
            return invalid(format!("at most {MAX_READ} exports to read"));
        }
        let mut read = Vec::with_capacity(ask.read.len());
        for export in &ask.read {
            match export.strip_prefix("export:") {
                Some(id) if super::exports::valid_id(id) => read.push(id.to_string()),
                _ => return invalid(format!("read {export:?}: expected export:<id>")),
            }
        }
        if let Some(path) = &ask.write {
            match names(path) {
                // Each name as it is: `*`, any name where a grant's path is matched, names
                // no entry here.
                Ok(n)
                    if !n.is_empty()
                        && n.len() <= MAX_DEPTH as usize
                        && !n.iter().any(|n| n == ".." || n == "*") => {}
                _ => return invalid(format!("write {path:?}: a path below the space")),
            }
        }
        if ask.publish.len() > MAX_PUBLISH {
            return invalid(format!("at most {MAX_PUBLISH} publication directories"));
        }
        for dir in &ask.publish {
            let named = DirGrant {
                dir: dir.clone(),
                owned: None,
                via: None,
                trust: Vec::new(),
            };
            let path = dir.split_once(':').map(|(_, path)| path);
            let wanted = match path.map(|p| (names(p), p.ends_with('/'))) {
                Some((Ok(n), below))
                    // As deep below its top directory as a batch goes.
                    if named.publishable()
                        && n.len() <= MAX_DEPTH as usize + 1
                        && !n.iter().any(|n| n == ".." || n == "*") =>
                {
                    (n, below)
                }
                _ => return invalid(format!("publish {dir:?}: expected <root>:<top>/<path>")),
            };
            // Within what the job itself is granted, directly or through a delegation.
            let root = dir.split_once(':').map_or("", |(root, _)| root);
            let granted = grants.iter().filter(|g| g.publishable()).any(|g| {
                g.dir.split_once(':').is_some_and(|(groot, gpath)| {
                    groot == root
                        && names(gpath).is_ok_and(|n| within(&(n, gpath.ends_with('/')), &wanted))
                })
            });
            if !granted {
                return Ok(Err(Refused::Denied(format!(
                    "publish {dir:?}: none of the job's directory grants covers it"
                ))));
            }
        }
        if ask.ttl == Some(0) {
            return invalid("ttl: at least a second".into());
        }
        let parent = DirOwner {
            gitlab: ci.gitlab.clone(),
            project_id: ci.project_id,
            pipeline: ci.pipeline,
        };
        let _writing = match self.writing() {
            Ok(w) => w,
            Err(WriteRefused::HandingOver) => return Ok(Err(Refused::HandingOver)),
            Err(e) => return Err(e.into()),
        };
        let mut secret = [0u8; 32];
        vk_peer::fill_random(&mut secret).context("making a delegation's handle")?;
        let handle = format!(
            "{HANDLE_PREFIX}{}_{}_{}_{}",
            parent.gitlab,
            parent.project_id,
            parent.pipeline,
            vk_hub_proto::to_hex(&secret)
        );
        let _lock = self.lock_delegations(&self.delegations_file(&parent))?;
        let now = clock();
        let space = Directory::Space {
            gitlab: parent.gitlab.clone(),
            project_id: parent.project_id,
            pipeline: parent.pipeline,
        };
        let space_ends = match self.current(&space)? {
            Some((_, record)) => match record.retention {
                Retention::Expires(at) => at,
                Retention::Keep => bail!("a space kept for good"),
            },
            None => now.saturating_add(SPACE_TTL),
        };
        // The exports it reads, each a live one of the pipeline.
        let mut exports_end = 0;
        for id in &read {
            let export = Directory::Export {
                gitlab: parent.gitlab.clone(),
                project_id: parent.project_id,
                pipeline: parent.pipeline,
                id: id.clone(),
            };
            match self.export(&export)? {
                Some(e) => exports_end = exports_end.max(e.expires),
                None => {
                    return Ok(Err(Refused::Denied(format!(
                        "read export:{id}: no live export of the pipeline"
                    ))));
                }
            }
        }
        // Read-only delegations need no space, so the last export sets their limit.
        let ends = match ask.write.is_none() && ask.publish.is_empty() {
            true => exports_end,
            false => space_ends,
        };
        let expires = match ask.ttl {
            Some(ttl) => now.saturating_add(ttl).min(ends),
            None => ends,
        };
        let mut rows = self.delegations_to_change(&parent)?;
        rows.retain(|d| d.expires() > now);
        if rows.len() >= MAX_PER_PIPELINE {
            return Ok(Err(Refused::TooMany));
        }
        rows.push(Row::Known(Delegation {
            key: crate::sha256_hex_raw(handle.as_bytes()),
            gitlab: parent.gitlab.clone(),
            project_id: parent.project_id,
            pipeline: parent.pipeline,
            ref_type,
            git_ref: ci.git_ref.clone(),
            sha: sha.to_string(),
            write: ask.write.clone(),
            publish: ask.publish.clone(),
            read,
            job_id: ci.job_id,
            created: now,
            expires,
        }));
        self.write_delegations(&parent, &rows)?;
        Ok(Ok(Created { handle, expires }))
    }

    /// The delegation `handle` names, for a job of `ci` to use at `now`: refused when
    /// unknown, revoked or expired, when the job is of another instance, project, ref or
    /// commit than its parent, and when it is of the parent pipeline itself, which writes
    /// what it may on its own: through its own delegation it would write what its grants
    /// hold for delegations, in its own order.
    pub fn delegation(
        &self,
        handle: &str,
        ci: &CiClaims,
        now: u64,
    ) -> Result<std::result::Result<Delegation, Refused>> {
        let gone = || Refused::Denied("this delegation is unknown, revoked or expired".into());
        let Some((parent, key)) = parse_handle(handle) else {
            return Ok(Err(Refused::Invalid("not a delegation's handle".into())));
        };
        let rows = self.read_delegations(&parent)?;
        let found = rows.iter().find_map(|row| match row {
            Row::Known(d) if d.key == key && d.parent() == parent && d.expires > now => Some(d),
            _ => None,
        });
        Ok(match found {
            None => Err(gone()),
            Some(d) if !d.admits(ci) => Err(Refused::Denied(
                "this delegation is for jobs of its pipeline's project, ref and commit".into(),
            )),
            Some(d) if d.pipeline == ci.pipeline => Err(Refused::Denied(
                "a delegation is for the pipelines its pipeline triggers, not for its own jobs"
                    .into(),
            )),
            Some(d) => Ok(d.clone()),
        })
    }

    /// Whether `parent`'s delegation kept by `key` stands at `now`: neither revoked nor
    /// expired.
    pub(super) fn delegation_stands(&self, parent: &DirOwner, key: &str, now: u64) -> Result<bool> {
        let rows = self.read_delegations(parent)?;
        Ok(rows
            .iter()
            .any(|row| matches!(row, Row::Known(d) if d.key == key && d.expires > now)))
    }

    /// Revoke the delegation a handle names, or all of them, for a job of `ci`, which must be
    /// of the pipeline that created them. How many were still live.
    pub fn undelegate(
        &self,
        which: Revoking<'_>,
        ci: &CiClaims,
    ) -> Result<std::result::Result<usize, Refused>> {
        self.undelegate_at(which, ci, vk_peer::now_secs)
    }

    /// [`Artifacts::undelegate`] at the time `clock` tells once the pipeline's lock is held.
    fn undelegate_at(
        &self,
        which: Revoking<'_>,
        ci: &CiClaims,
        clock: impl FnOnce() -> u64,
    ) -> Result<std::result::Result<usize, Refused>> {
        let own = DirOwner {
            gitlab: ci.gitlab.clone(),
            project_id: ci.project_id,
            pipeline: ci.pipeline,
        };
        let key = match which {
            Revoking::One(handle) => {
                let Some((parent, key)) = parse_handle(handle) else {
                    return Ok(Err(Refused::Invalid("not a delegation's handle".into())));
                };
                if parent != own {
                    return Ok(Err(Refused::Denied(
                        "only the pipeline that created a delegation revokes it".into(),
                    )));
                }
                Some(key)
            }
            Revoking::All => None,
        };
        let _writing = match self.writing() {
            Ok(w) => w,
            Err(WriteRefused::HandingOver) => return Ok(Err(Refused::HandingOver)),
            Err(e) => return Err(e.into()),
        };
        let file = self.delegations_file(&own);
        let _lock = self.lock_delegations(&file)?;
        let mut rows = match (self.delegations_to_change(&own), &key) {
            (Ok(rows), _) => rows,
            // Revoking all of them needs none read: a file that does not read goes whole.
            (Err(e), None) => {
                eprintln!("vk-registry: artifacts: revoking unread delegations: {e:#}");
                let at = self.store.root.at(&file);
                let at = (at.pin_parent()).with_context(|| format!("opening {at}"))?;
                self.forget_delegations(&file, &at)?;
                return Ok(Ok(0));
            }
            (Err(e), Some(_)) => return Err(e),
        };
        let (before, now) = (rows.len(), clock());
        let mut revoked = 0;
        rows.retain(|d| {
            let kept = key.as_deref().is_some_and(|key| d.key() != key);
            // One expired already goes too, and is none revoked.
            revoked += usize::from(!kept && d.expires() > now);
            kept
        });
        if rows.len() < before {
            self.write_delegations(&own, &rows)?;
        }
        Ok(Ok(revoked))
    }

    /// Drop every delegation expired at `now`, and a file that does not read once nothing in
    /// it can be live still. How many delegations went. A file that cannot be swept is left
    /// for the next gc, and the first such failure returned once the others are done. The
    /// directories stay, one per project that ever delegated: a change of a file then never
    /// finds its directory gone.
    pub(super) fn sweep_delegations(&self, now: u64) -> Result<usize> {
        self.sweep_projects(DIR, "delegations", |file, at| {
            self.sweep_file(file, at, now)
        })
    }

    /// Drop the delegations in `file`, `at` in its directory, expired at `now`, under its lock; and the file itself
    /// if unreadable and older than both [`MAX_EXPORT_TTL`] and [`SPACE_TTL`], so every
    /// delegation has expired. Return the number of delegations dropped.
    fn sweep_file(&self, file: &Path, at: &vk_fs::Held, now: u64) -> Result<usize> {
        let _lock = self.lock_delegations(file)?;
        let read = match at.read() {
            Ok(bytes) => parse_rows(&bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => Err(e.into()),
        };
        let rows = match read {
            Ok(rows) => rows,
            Err(e) => {
                let written = super::files::mtime_at(&at.stat()?);
                if written.saturating_add(MAX_EXPORT_TTL.max(SPACE_TTL)) >= now {
                    return Err(e.context("not readable"));
                }
                eprintln!(
                    "vk-registry: artifacts: removing the unreadable delegations in {}, all \
                     expired: {e:#}",
                    at
                );
                self.forget_delegations(file, at)?;
                return Ok(0);
            }
        };
        // Rows of a pipeline another file is for are not this file's to rewrite.
        let parent = rows.iter().find_map(|row| match row {
            Row::Known(d) => Some(d.parent()),
            Row::Foreign { .. } => None,
        });
        let live: Vec<Row> = (rows.iter())
            .filter(|d| d.expires() > now)
            .cloned()
            .collect();
        if live.len() == rows.len() {
            return Ok(0);
        }
        match parent {
            Some(parent) if self.delegations_file(&parent) == file => {
                self.write_delegations_file(file, at, &live)?;
            }
            // Foreign rows alone name no pipeline here: the file goes when all have expired.
            _ if live.is_empty() => self.forget_delegations(file, at)?,
            _ => return Ok(0),
        }
        Ok(rows.len() - live.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(p: &str) -> Covered {
        (names(p).unwrap(), p.ends_with('/'))
    }

    #[test]
    fn a_handle_names_its_pipeline() {
        let gitlab = "ab".repeat(16);
        let secret = "cd".repeat(32);
        let handle = format!("vkd_{gitlab}_42_7_{secret}");
        let (parent, key) = parse_handle(&handle).unwrap();
        assert_eq!(
            (parent.gitlab.as_str(), parent.project_id, parent.pipeline),
            (gitlab.as_str(), 42, 7)
        );
        assert_eq!(key, crate::sha256_hex_raw(handle.as_bytes()));
        for bad in [
            format!("vkt_{gitlab}_42_7_{secret}"),
            format!("vkd_{gitlab}_42_7"),
            format!("vkd_{gitlab}_042_7_{secret}"),
            format!("vkd_{gitlab}_42_+7_{secret}"),
            format!("vkd_{gitlab}_42_7_{secret}_x"),
            format!("vkd_../x_42_7_{secret}"),
            format!("vkd_{gitlab}_42_7_{}", &secret[2..]),
        ] {
            assert!(parse_handle(&bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_grant_covers_what_is_at_or_below_it() {
        for (granted, wanted, covered) in [
            ("reports/main/", "reports/main/", true),
            ("reports/main/", "reports/main/a/", true),
            ("reports/main/", "reports/main/a", true),
            ("reports/*/", "reports/main/", true),
            ("reports/main/", "reports/", false),
            ("reports/main/", "reports/other/", false),
            ("reports/main", "reports/main", true),
            ("reports/main", "reports/main/", false),
            ("reports/main", "reports/main/a", false),
            ("reports/main/", "reports/main", true),
        ] {
            assert_eq!(
                within(&path(granted), &path(wanted)),
                covered,
                "{granted} {wanted}"
            );
        }
    }

    #[test]
    fn a_grant_is_narrowed_to_the_delegated_directories() {
        let publish = [path("reports/main/"), path("iso/latest")];
        for (granted, want) in [
            ("reports/", vec!["reports/main/"]),
            ("reports/main/", vec!["reports/main/"]),
            ("reports/*/", vec!["reports/main/"]),
            ("reports/main/qa/", vec!["reports/main/qa/"]),
            ("reports/*/qa/x", vec!["reports/main/qa/x"]),
            ("reports/main", vec!["reports/main"]),
            ("reports/other/", vec![]),
            ("iso/", vec!["iso/latest"]),
            ("iso/latest", vec!["iso/latest"]),
            ("iso/latest/", vec!["iso/latest"]),
            ("iso/latest/x", vec![]),
        ] {
            let want: Vec<Covered> = want.into_iter().map(path).collect();
            assert_eq!(narrowed(&path(granted), &publish), want, "{granted}");
        }
    }

    use crate::artifacts::dirs::tests::{open, open_at};
    use vk_hub_proto::token::Via;

    fn job(pipeline: u64) -> CiClaims {
        CiClaims {
            gitlab: "ab".repeat(16),
            project_id: 7,
            ref_type: Some(RefType::Branch),
            git_ref: "main".into(),
            sha: Some("ab".repeat(20)),
            before_sha: None,
            protected: false,
            pipeline,
            source: None,
            job_id: pipeline * 10,
            job_name: "build".into(),
        }
    }

    fn ask(write: Option<&str>, publish: &[&str], ttl: Option<u64>) -> Ask {
        Ask {
            write: write.map(str::to_string),
            publish: publish.iter().map(|p| p.to_string()).collect(),
            read: Vec::new(),
            ttl,
        }
    }

    fn grant(dir: &str, via: Option<Via>) -> DirGrant {
        DirGrant {
            dir: dir.into(),
            owned: None,
            via,
            trust: Vec::new(),
        }
    }

    fn denied<T: std::fmt::Debug>(r: std::result::Result<T, Refused>) -> String {
        match r {
            Err(Refused::Denied(why)) => why,
            other => panic!("not denied: {other:?}"),
        }
    }

    /// Until expiry or revocation by the parent, any other pipeline with the same
    /// instance, project, ref kind, ref and commit can use the delegation.
    #[test]
    fn a_delegation_is_for_its_pipeline_s_project_ref_and_commit() {
        let a = open("delegation-use");
        let now = 1_000_000;
        let parent = job(100);
        let made = a
            .delegate_at(&parent, &[], &ask(Some("qa/"), &[], Some(3600)), || now)
            .unwrap()
            .unwrap();
        assert_eq!(made.expires, now + 3600);
        assert!(made.handle.starts_with(HANDLE_PREFIX));
        // The child of a retried bridge: another pipeline, the same ref and commit.
        let d = a.delegation(&made.handle, &job(205), now).unwrap().unwrap();
        assert_eq!((d.pipeline, d.write.as_deref()), (100, Some("qa/")));
        assert_eq!(d.parent().pipeline, 100);
        let other = |f: &dyn Fn(&mut CiClaims)| {
            let mut ci = job(205);
            f(&mut ci);
            denied(a.delegation(&made.handle, &ci, now).unwrap())
        };
        for why in [
            other(&|ci| ci.sha = Some("cd".repeat(20))),
            other(&|ci| ci.sha = None),
            other(&|ci| ci.git_ref = "feature".into()),
            other(&|ci| ci.ref_type = Some(RefType::Tag)),
            other(&|ci| ci.ref_type = None),
            other(&|ci| ci.project_id = 8),
            other(&|ci| ci.gitlab = "cd".repeat(16)),
        ] {
            assert!(why.contains("project, ref and commit"), "{why}");
        }
        // Expired.
        let gone = denied(a.delegation(&made.handle, &job(205), now + 3600).unwrap());
        assert!(gone.contains("unknown, revoked or expired"), "{gone}");
        // A handle of the right shape the registry never gave.
        let forged = format!(
            "{}{}",
            &made.handle[..made.handle.len() - 64],
            "0".repeat(64)
        );
        let gone = denied(a.delegation(&forged, &job(205), now).unwrap());
        assert!(gone.contains("unknown, revoked or expired"), "{gone}");
        assert!(matches!(
            a.delegation("vkd_nonsense", &job(205), now).unwrap(),
            Err(Refused::Invalid(_))
        ));
        // Not its own pipeline's jobs, which would write through it what their grants hold
        // for delegations, in their own order.
        let own = denied(a.delegation(&made.handle, &job(100), now).unwrap());
        assert!(own.contains("not for its own jobs"), "{own}");
        // Revoked, by its own pipeline only.
        let one = Revoking::One(&made.handle);
        let why = denied(a.undelegate_at(one, &job(205), || now).unwrap());
        assert!(why.contains("only the pipeline that created"), "{why}");
        assert_eq!(a.undelegate_at(one, &job(100), || now).unwrap(), Ok(1));
        let gone = denied(a.delegation(&made.handle, &job(205), now).unwrap());
        assert!(gone.contains("unknown, revoked or expired"), "{gone}");
        assert_eq!(a.undelegate_at(one, &job(100), || now).unwrap(), Ok(0));
        assert!(!a.root().join(a.delegations_file(&d.parent())).exists());
    }

    /// A delegation names a path of the space or publication directories its job is granted,
    /// lasts no longer than the space, and a pipeline holds only so many.
    #[test]
    fn a_delegation_stays_within_what_its_job_may_write() {
        let a = open("delegation-ask");
        let now = vk_peer::now_secs();
        let parent = job(100);
        let grants = [
            grant("release:reports/main/", Some(Via::Delegation)),
            grant("release:iso/*/", None),
            grant("release:docs/main/latest", None),
        ];
        let make = |ask: &Ask| a.delegate_at(&parent, &grants, ask, || now).unwrap();
        for publish in [
            "release:reports/main/",
            "release:reports/main/qa/",
            "release:iso/main/",
            "release:iso/main/x.iso",
            "release:docs/main/latest",
        ] {
            let made = make(&ask(None, &[publish], None)).unwrap();
            assert_eq!(made.expires, now + SPACE_TTL, "{publish}");
        }
        for publish in [
            "release:reports/",
            "release:reports/other/",
            "release:iso/",
            "release:docs/main/",
            "release:docs/main/latest/x",
            "other:reports/main/",
        ] {
            let why = denied(make(&ask(None, &[publish], None)));
            assert!(why.contains("none of the job's directory grants"), "{why}");
        }
        for bad in [
            ask(None, &[], None),
            ask(Some(""), &[], None),
            ask(Some("/"), &[], None),
            ask(Some("qa/../x"), &[], None),
            // No name stands for any other, as `*` does in a grant.
            ask(Some("*/"), &[], None),
            ask(Some("qa/*/x"), &[], None),
            ask(None, &["reports/main/"], None),
            ask(None, &["release:iso/*/"], None),
            ask(None, &["release:"], None),
            ask(Some("qa/"), &[], Some(0)),
            ask(None, &["release:iso/main/"; MAX_PUBLISH + 1], None),
        ] {
            assert!(matches!(make(&bad), Err(Refused::Invalid(_))), "{bad:?}");
        }
        // A job whose ref kind or commit its token does not vouch for delegates nothing.
        for f in [
            (|ci: &mut CiClaims| ci.ref_type = None) as fn(&mut CiClaims),
            |ci| ci.sha = None,
        ] {
            let mut ci = job(100);
            f(&mut ci);
            let why = denied(
                a.delegate_at(&ci, &grants, &ask(Some("qa/"), &[], None), || now)
                    .unwrap(),
            );
            assert!(why.contains("confirmed branch or tag"), "{why}");
        }
        // No longer than the space, as it stands.
        let space = Directory::Space {
            gitlab: parent.gitlab.clone(),
            project_id: 7,
            pipeline: 100,
        };
        let txn = a.begin(&space).unwrap();
        let tree = txn
            .put_tree(&crate::artifacts::objects::tree(Vec::new()).unwrap())
            .unwrap();
        txn.commit(&tree, Retention::Expires(now + 500), None, false, now)
            .unwrap();
        assert_eq!(
            make(&ask(Some("qa/"), &[], None)).unwrap().expires,
            now + 500
        );
        assert_eq!(
            make(&ask(Some("qa/"), &[], Some(9000))).unwrap().expires,
            now + 500
        );
        assert_eq!(
            make(&ask(Some("qa/"), &[], Some(60))).unwrap().expires,
            now + 60
        );
        // Only so many at once; expired ones make room, and a gc drops them.
        let held = a.read_delegations(&live_owner(&parent));
        for _ in held.unwrap().len()..MAX_PER_PIPELINE {
            make(&ask(Some("qa/"), &[], None)).unwrap();
        }
        assert_eq!(make(&ask(Some("qa/"), &[], None)), Err(Refused::TooMany));
        let other = a.delegate_at(&job(101), &grants, &ask(Some("qa/"), &[], Some(60)), || now);
        other.unwrap().unwrap();
        // All but the five made before the space had an end, and pipeline 101's.
        let dropped = a.sweep_delegations(now + 600).unwrap();
        assert_eq!(dropped, MAX_PER_PIPELINE - 5 + 1);
        make(&ask(Some("qa/"), &[], None)).unwrap();
        assert_eq!(a.sweep_delegations(now + 2 * SPACE_TTL).unwrap(), 6);
        assert!(
            !a.root()
                .join(a.delegations_file(&live_owner(&parent)))
                .exists()
        );
        // A pipeline at its limit revokes all of its own at once, and no other's.
        for _ in 0..MAX_PER_PIPELINE {
            make(&ask(Some("qa/"), &[], None)).unwrap();
        }
        let theirs = a.delegate_at(&job(101), &grants, &ask(Some("qa/"), &[], None), || now);
        let theirs = theirs.unwrap().unwrap();
        assert_eq!(make(&ask(Some("qa/"), &[], None)), Err(Refused::TooMany));
        assert_eq!(
            a.undelegate_at(Revoking::All, &parent, || now).unwrap(),
            Ok(MAX_PER_PIPELINE)
        );
        assert_eq!(
            a.undelegate_at(Revoking::All, &parent, || now).unwrap(),
            Ok(0)
        );
        // One expired already goes with them, and is none revoked.
        make(&ask(Some("qa/"), &[], Some(60))).unwrap();
        let late = a.undelegate_at(Revoking::All, &parent, || now + 61);
        assert_eq!(late.unwrap(), Ok(0));
        assert!(
            !a.root()
                .join(a.delegations_file(&live_owner(&parent)))
                .exists()
        );
        make(&ask(Some("qa/"), &[], None)).unwrap();
        (a.delegation(&theirs.handle, &job(300), now).unwrap()).unwrap();
    }

    /// A delegation's life starts once its pipeline's lock is held, not while it waits.
    #[test]
    fn a_delegation_s_life_starts_under_its_lock() {
        let a = open("delegation-clock");
        let parent = job(100);
        let file = a.delegations_file(&DirOwner {
            gitlab: parent.gitlab.clone(),
            project_id: 7,
            pipeline: 100,
        });
        let held = a.lock_delegations(&file).unwrap();
        let asked = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            let made = s.spawn(|| {
                let clock = || {
                    asked.store(true, std::sync::atomic::Ordering::SeqCst);
                    1_000_000
                };
                a.delegate_at(&parent, &[], &ask(Some("qa/"), &[], Some(60)), clock)
                    .unwrap()
                    .unwrap()
            });
            std::thread::sleep(std::time::Duration::from_millis(200));
            assert!(!asked.load(std::sync::atomic::Ordering::SeqCst));
            drop(held);
            assert_eq!(made.join().unwrap().expires, 1_000_060);
        });
    }

    /// A row a later release wrote, with a field this one does not know, is not honoured,
    /// and stays as it is, counted, until it expires or is revoked. A file that does not read
    /// refuses every use, and goes once nothing in it can be live.
    #[test]
    fn a_row_not_understood_grants_nothing() {
        let a = open("delegation-foreign");
        let now = 1_000_000;
        let parent = job(100);
        let owner = DirOwner {
            gitlab: parent.gitlab.clone(),
            project_id: 7,
            pipeline: 100,
        };
        let make = || {
            a.delegate_at(&parent, &[], &ask(Some("qa/"), &[], Some(3600)), || now)
                .unwrap()
                .unwrap()
        };
        let (kept, restricted) = (make(), make());
        let file = a.root().join(a.delegations_file(&owner));
        let rewrite = |f: &dyn Fn(&mut Vec<serde_json::Value>)| {
            let mut rows: Vec<serde_json::Value> =
                serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
            f(&mut rows);
            std::fs::write(&file, serde_json::to_vec(&rows).unwrap()).unwrap();
        };
        rewrite(&|rows| rows[1]["max_bytes"] = 5.into());
        (a.delegation(&kept.handle, &job(205), now).unwrap()).unwrap();
        let gone = denied(a.delegation(&restricted.handle, &job(205), now).unwrap());
        assert!(gone.contains("unknown, revoked or expired"), "{gone}");
        // Kept through a rewrite, with its field, and counted.
        make();
        let rows: Vec<serde_json::Value> =
            serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        assert_eq!(
            (rows.len(), &rows[1]["max_bytes"]),
            (3, &serde_json::json!(5))
        );
        assert_eq!(a.sweep_delegations(now + 60).unwrap(), 0);
        // Revoked by its handle, and dropped once expired, as any.
        let one = Revoking::One(&restricted.handle);
        assert_eq!(a.undelegate_at(one, &parent, || now).unwrap(), Ok(1));
        rewrite(&|rows| rows[0]["max_bytes"] = 5.into());
        assert_eq!(a.sweep_delegations(now + 3600).unwrap(), 2);
        assert!(!file.exists());
        // A file that does not read: no use, no new delegation, and no sweep while a
        // delegation in it could be live; its pipeline may still revoke them all.
        make();
        std::fs::write(&file, b"[{\"key\": 1}]").unwrap();
        assert!(a.delegation(&kept.handle, &job(205), now).is_err());
        assert!(
            a.delegate_at(&parent, &[], &ask(Some("qa/"), &[], None), || now)
                .is_err()
        );
        let written = vk_peer::now_secs();
        assert!(a.sweep_delegations(written + MAX_EXPORT_TTL - 60).is_err());
        assert!(file.exists());
        assert_eq!(
            a.sweep_delegations(written + MAX_EXPORT_TTL + 60).unwrap(),
            0
        );
        assert!(!file.exists());
        make();
        std::fs::write(&file, b"not json").unwrap();
        assert_eq!(
            a.undelegate_at(Revoking::All, &parent, || now).unwrap(),
            Ok(0)
        );
        assert!(!file.exists());
        make();
    }

    /// A read of a pipeline's delegations sees every change of them, made here or by another
    /// registry process on the store.
    #[test]
    fn a_change_of_the_delegations_is_read_at_once() {
        let dir = crate::testtmp::root().join("artifact-dirs-delegation-cache");
        let _ = std::fs::remove_dir_all(&dir);
        crate::Store::new(dir.join("image")).unwrap();
        let (a, b) = (open_at(&dir), open_at(&dir));
        let now = vk_peer::now_secs();
        let parent = job(100);
        let make = |a: &Artifacts| {
            a.delegate_at(&parent, &[], &ask(Some("qa/"), &[], None), || now)
                .unwrap()
                .unwrap()
                .handle
        };
        let live = |a: &Artifacts, h: &str| a.delegation(h, &job(205), now).unwrap().is_ok();
        for round in 0..50 {
            let (first, second) = (make(&a), make(&b));
            assert!(live(&a, &first) && live(&a, &second), "{round}");
            assert!(live(&b, &first) && live(&b, &second), "{round}");
            // Revoking through one store invalidates the other's cached view.
            assert_eq!(
                b.undelegate_at(Revoking::One(&first), &parent, || now)
                    .unwrap(),
                Ok(1)
            );
            assert!(!live(&a, &first) && live(&a, &second), "{round}");
            assert_eq!(
                a.undelegate_at(Revoking::All, &parent, || now).unwrap(),
                Ok(1)
            );
            assert!(!live(&b, &second), "{round}");
        }
    }

    /// Two writers using separate store handles lose no live delegations and respect
    /// the pipeline limit while a third handle sweeps expired rows.
    #[test]
    fn concurrent_delegations_and_sweeps_lose_nothing() {
        let dir = crate::testtmp::root().join("artifact-dirs-delegation-race");
        let _ = std::fs::remove_dir_all(&dir);
        crate::Store::new(dir.join("image")).unwrap();
        let stores = [open_at(&dir), open_at(&dir), open_at(&dir)];
        let now = vk_peer::now_secs();
        let made = std::sync::Mutex::new(Vec::new());
        std::thread::scope(|s| {
            for (t, a) in stores[..2].iter().enumerate() {
                let made = &made;
                s.spawn(move || {
                    for n in 0..MAX_PER_PIPELINE {
                        // Pipeline 100 from both, and one of its own each.
                        for pipeline in [100, 200 + t as u64] {
                            // Every other one made an hour ago and expired since, for the
                            // sweep to drop: it may find the pipeline full of its like.
                            let old = n % 2 == 0;
                            let at = if old { now - 3600 } else { now };
                            let ask = ask(Some("qa/"), &[], Some(if old { 60 } else { 3600 }));
                            match a.delegate_at(&job(pipeline), &[], &ask, || at).unwrap() {
                                Ok(c) if !old => made.lock().unwrap().push((pipeline, c)),
                                Ok(_) => {}
                                Err(Refused::TooMany) if old => {}
                                Err(other) => panic!("{other:?}"),
                            }
                        }
                    }
                });
            }
            s.spawn(|| {
                for _ in 0..40 {
                    stores[2].sweep_delegations(now).unwrap();
                }
            });
        });
        let made = made.into_inner().unwrap();
        // Live ones: 32 from each of two threads for pipeline 100, its limit exactly.
        assert_eq!(made.len(), 4 * MAX_PER_PIPELINE / 2);
        for (pipeline, c) in &made {
            let d = (stores[2].delegation(&c.handle, &job(999), now).unwrap()).unwrap();
            assert_eq!(d.pipeline, *pipeline);
        }
        let extra = stores[0].delegate_at(&job(100), &[], &ask(Some("qa/"), &[], None), || now);
        assert_eq!(extra.unwrap(), Err(Refused::TooMany));
        stores[2].sweep_delegations(now).unwrap();
        assert_eq!(stores[2].sweep_delegations(now + 3600).unwrap(), made.len());
        for pipeline in [100, 200, 201] {
            let owner = DirOwner {
                pipeline,
                ..live_owner(&job(100))
            };
            assert!(
                !stores[2]
                    .root()
                    .join(stores[2].delegations_file(&owner))
                    .exists()
            );
        }
    }

    /// A crash anywhere while a delegation is created leaves the pipeline's file whole, with
    /// or without it; and a power cut takes no delegation whose handle was given.
    #[test]
    fn a_crash_while_delegating_leaves_the_delegations_whole() {
        use crate::artifacts::dirs::tests::Durability;
        use crate::artifacts::durable::log;
        let base = crate::testtmp::root().join("artifact-dirs-delegation-crash");
        let _ = std::fs::remove_dir_all(&base);
        let now = vk_peer::now_secs();
        let parent = job(100);
        let fresh = |tag: String, first: bool| {
            let d = base.join(tag);
            crate::Store::new(d.join("image")).unwrap();
            let a = open_at(&d);
            let before = (!first).then(|| {
                a.delegate_at(&parent, &[], &ask(Some("old/"), &[], None), || now)
                    .unwrap()
                    .unwrap()
            });
            (a, d, before)
        };
        for first in [true, false] {
            let (a, _, _) = fresh(format!("{first}"), first);
            log::start();
            (a.delegate_at(&parent, &[], &ask(Some("qa/"), &[], None), || now)
                .unwrap())
            .unwrap();
            let points = log::take().len();
            assert!(points >= 3, "{points}");
            // A power cut is tried where no file was: there, losing an unsynced name loses
            // the file, as this model of it has it.
            for (n, power_cut) in (1..=points).flat_map(|n| [(n, false), (n, true)]) {
                if power_cut && !first {
                    continue;
                }
                let at = format!("{first} {n} {power_cut}");
                let (a, dir, before) = fresh(format!("{first}-{n}-{power_cut}"), first);
                log::start();
                log::crash_after(n);
                let made = a.delegate_at(&parent, &[], &ask(Some("qa/"), &[], None), || now);
                let events = log::take();
                let made = match made {
                    Ok(made) => Some(made.unwrap()),
                    Err(e) => {
                        assert!(format!("{e:#}").contains(log::CRASHED), "{at}: {e:#}");
                        None
                    }
                };
                drop(a);
                if power_cut {
                    for p in (Durability { events }).lost() {
                        if p.is_dir() {
                            std::fs::remove_dir_all(&p).unwrap();
                        } else {
                            let _ = std::fs::remove_file(&p);
                        }
                    }
                }
                let a = open_at(&dir);
                let live = |h: &str| a.delegation(h, &job(205), now).unwrap().is_ok();
                if let Some(before) = &before {
                    assert!(live(&before.handle), "{at}");
                }
                if let Some(made) = &made {
                    assert!(live(&made.handle), "{at}: acknowledged");
                }
                // And the next one is created as if nothing had happened.
                let next = a.delegate_at(&parent, &[], &ask(Some("qa/"), &[], None), || now);
                assert!(live(&next.unwrap().unwrap().handle), "{at}");
            }
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A gc that cannot rewrite a pipeline's delegations still collects the store's blobs,
    /// and drops the expired ones once it can.
    #[test]
    fn a_failed_sweep_does_not_stop_the_collection() {
        use crate::artifacts::durable::log;
        use std::time::Duration;
        let a = open("delegation-gc");
        let now = vk_peer::now_secs();
        let parent = job(100);
        let make = |ttl, at: u64| {
            a.delegate_at(&parent, &[], &ask(Some("qa/"), &[], Some(ttl)), || at)
                .unwrap()
                .unwrap()
        };
        // The live one first: creating one drops those expired by its clock.
        let live = make(3600, now);
        let expired = make(60, now - 3600);
        // A blob nothing reaches, idle past the grace.
        let hex = crate::sha256_hex_raw(b"left behind");
        let path = crate::path_of(a.store.blob_path(&hex));
        {
            let _shared = a.store.lock_shared().unwrap();
            let mut held = a.reserve(a.allocation(11), false).unwrap();
            a.put_blob(&hex, &a.store.blob_path(&hex), b"left behind", &mut held)
                .unwrap();
        }
        let past = std::time::SystemTime::now() - Duration::from_secs(86_400);
        let f = std::fs::File::options().write(true).open(&path).unwrap();
        f.set_modified(past).unwrap();
        let rows = || a.read_delegations(&live_owner(&parent)).unwrap().len();
        // Every durable write fails, as on a store with no room left.
        log::crash_after(0);
        let report = a.gc(Duration::ZERO, Duration::from_secs(60), false);
        log::take();
        report.unwrap();
        assert!(a.store.find_blob(&hex).is_none(), "collected all the same");
        assert_eq!(rows(), 2, "the delegations as they were");
        a.gc(Duration::ZERO, Duration::from_secs(60), false)
            .unwrap();
        assert_eq!(rows(), 1);
        assert!(a.delegation(&live.handle, &job(205), now).unwrap().is_ok());
        assert!(
            a.delegation(&expired.handle, &job(205), now)
                .unwrap()
                .is_err()
        );
    }

    fn live_owner(ci: &CiClaims) -> DirOwner {
        DirOwner {
            gitlab: ci.gitlab.clone(),
            project_id: ci.project_id,
            pipeline: ci.pipeline,
        }
    }
}
