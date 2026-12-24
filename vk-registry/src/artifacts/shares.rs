//! Shares: a pipeline pushes its commit to a protected branch, and shares files of its space with
//! the pipeline that this push starts. The new pipeline finds the files at the same paths in its
//! space.
//!
//! A job that a share rule of the hub names as `issuer` shares paths with a target branch listed
//! in its hub token ([`Shares`]). The registry seals the paths in an export and gives the job a
//! share token ([`super::handles`]). The push passes the share token as a pipeline variable, and
//! each job of the new pipeline presents it. The first request that presents it gives the share
//! to the pipeline and adds the paths to the pipeline's space. The space records where they came
//! from ([`Received`]), and no job can change them.
//!
//! A pipeline receives one share, and a share goes to one pipeline. The registry records the
//! pipeline's choice first, then the share's recipient, before it adds any path. What is
//! published from these paths records the [`Promotion`] beside the job that sealed the export.

use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{Mutex, MutexGuard};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use vk_hub_proto::job::RefType;
use vk_hub_proto::token::{CiClaims, Shares, real_commit};

use super::batch::{Op, Refused as BatchRefused, Writer};
use super::dirs::{Directory, names};
use super::exports::{self, Export, MAX_EXPORT_TTL};
use super::handles::{self, Kind};
use super::objects::{DirOwner, Promotion, Received};
use super::{Artifacts, WriteRefused};

/// The header that carries a share token.
pub const HEADER: &str = "x-vk-share";

/// Maximum number of live shares per pipeline.
pub const MAX_PER_PIPELINE: usize = 16;

/// Maximum number of paths per share.
pub const MAX_PATHS: usize = 64;

const KIND: Kind = Kind {
    dir: "shares",
    prefix: "vks_",
    longest: MAX_EXPORT_TTL,
};

/// One file for each receiving pipeline, with one row for the share it chose. The row's key is
/// the hash of the share token: no token is made for a receipt.
const RECEIPTS: Kind = Kind {
    dir: "receipts",
    prefix: "",
    longest: MAX_EXPORT_TTL,
};

/// The stored record of the share a pipeline chose.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    /// The sha256 of the share token.
    key: String,
    /// The pipeline that shared.
    source_pipeline: u64,
    created: u64,
    /// When the share expires.
    expires: u64,
}

/// Locks that make a pipeline share or receive one share at a time. Several pipelines may use the
/// same lock. Take it before any file lock. A lock of this process is enough: another process
/// writes only once this one has handed the store over ([`Artifacts::writing`]).
pub(super) struct Turns([Mutex<()>; 64]);

impl Default for Turns {
    fn default() -> Self {
        Turns(std::array::from_fn(|_| Mutex::new(())))
    }
}

impl Turns {
    fn take(&self, of: &DirOwner) -> MutexGuard<'_, ()> {
        let mut h = DefaultHasher::new();
        (&of.gitlab, of.project_id, of.pipeline).hash(&mut h);
        let at = h.finish() as usize % self.0.len();
        self.0[at].lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Space records that this process knows to be durable, by repository and digest. The set is
/// cleared when it reaches [`DURABLE_MAX`], which only costs extra syncs.
#[derive(Default)]
pub(super) struct Durable(Mutex<HashSet<(String, String)>>);

const DURABLE_MAX: usize = 1 << 16;

/// A stored share. A row with an unknown field is refused: the field may be a restriction added
/// by a later release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    /// The sha256 of the share token.
    key: String,
    /// The ref of the pipeline that shared, and the job that did.
    #[serde(rename = "ref")]
    git_ref: String,
    job_id: u64,
    job_name: String,
    /// The branch the files are shared with.
    target: String,
    /// The commit of the pipeline that shared, which the push makes the head of `target`.
    sha: String,
    /// The export that holds the paths, and the digest of its tree.
    export: String,
    tree: String,
    paths: Vec<String>,
    created: u64,
    expires: u64,
    /// The pipeline that receives the share, once there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    received: Option<Receiver>,
}

/// The pipeline a share was given to, and its job that presented the token first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receiver {
    pipeline: u64,
    job_id: u64,
    job_name: String,
    at: u64,
}

/// A new share.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shared {
    /// The share token. It is a secret, and this is the only time it is given.
    pub token: String,
    /// The branch the files are shared with.
    pub target: String,
    pub expires: u64,
}

/// A share that a pipeline is receiving: the export that holds its paths, and what the record of
/// the pipeline's space will say about them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handed {
    pub export: Export,
    pub received: Received,
}

/// Why nothing was shared or received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The request or the token is malformed.
    Invalid(String),
    /// The job may not share, or its pipeline may not receive the share.
    Denied(String),
    /// The sharing space does not have the paths, or the receiving space already has something
    /// at one of them.
    Conflict(String),
    /// The pipeline already has [`MAX_PER_PIPELINE`] live shares.
    TooMany,
    /// A quota would be exceeded. The text names the quota and gives the amount.
    Quota(String),
    Full,
    HandingOver,
    /// The registry is read-only, and the pipeline has not received the share yet.
    ReadOnly,
}

impl From<WriteRefused> for Refused {
    fn from(r: WriteRefused) -> Self {
        match r {
            WriteRefused::Full => Refused::Full,
            WriteRefused::HandingOver => Refused::HandingOver,
        }
    }
}

impl From<exports::Refused> for Refused {
    fn from(r: exports::Refused) -> Self {
        match r {
            exports::Refused::Invalid(why) => Refused::Invalid(why),
            exports::Refused::Denied(why) => Refused::Denied(why),
            exports::Refused::Conflict(why) => Refused::Conflict(why),
            exports::Refused::TooMany => Refused::Conflict(format!(
                "a share needs an export, and the pipeline already has {} live exports, the \
                 maximum",
                exports::MAX_PER_PIPELINE
            )),
            exports::Refused::Quota(why) => Refused::Quota(why),
            exports::Refused::Full => Refused::Full,
            exports::Refused::HandingOver => Refused::HandingOver,
        }
    }
}

fn denied<T>(why: impl Into<String>) -> Result<std::result::Result<T, Refused>> {
    Ok(Err(Refused::Denied(why.into())))
}

fn owner_of(ci: &CiClaims) -> DirOwner {
    DirOwner {
        gitlab: ci.gitlab.clone(),
        project_id: ci.project_id,
        pipeline: ci.pipeline,
    }
}

/// Sort and deduplicate `paths`. Return `None` if a path is malformed, contains `..` or is the
/// top of the space.
fn chosen(paths: &[String]) -> Option<Vec<Vec<String>>> {
    let mut chosen = Vec::with_capacity(paths.len());
    for path in paths {
        let names = names(path).ok()?;
        if names.is_empty() || names.iter().any(|n| n == "..") {
            return None;
        }
        chosen.push(names);
    }
    chosen.sort();
    chosen.dedup();
    Some(chosen)
}

impl Artifacts {
    /// Share `paths` of the space of job `ci`'s pipeline, as they are now, with `target`: a
    /// branch listed in `share`, from the job's token. `target` may be `None` if `share` lists
    /// one branch. The share lasts [`exports::EXPORT_TTL`].
    pub fn share(
        &self,
        ci: &CiClaims,
        share: Option<&Shares>,
        (paths, target): (&[String], Option<&str>),
    ) -> Result<std::result::Result<Shared, Refused>> {
        let invalid = |why: String| Ok(Err(Refused::Invalid(why)));
        let targets = share.map(|h| h.to.as_slice()).unwrap_or_default();
        if targets.is_empty() {
            return denied(
                "this job may not share files: the hub has no share rule whose `issuer` \
                 matches the job's name and whose `from` matches its branch",
            );
        }
        let target = match (target, targets) {
            (Some(target), _) if targets.iter().any(|t| t == target) => target,
            (Some(target), _) => {
                return denied(format!(
                    "the hub's share rules let this job share with {targets:?}, not with \
                     {target:?}"
                ));
            }
            (None, [only]) => only.as_str(),
            (None, _) => {
                return invalid(format!(
                    "name the branch to share with (`vk-agent share --to`): one of {targets:?}"
                ));
            }
        };
        let (Some(RefType::Branch), Some(sha)) = (ci.ref_type, ci.sha.as_deref()) else {
            return denied(
                "this job may not share files: the relay did not confirm that it runs on a \
                 branch, or did not report its commit",
            );
        };
        let mut paths = match chosen(paths) {
            Some(paths) if (1..=MAX_PATHS).contains(&paths.len()) => paths,
            Some(_) => return invalid(format!("name between 1 and {MAX_PATHS} paths to share")),
            None => {
                return invalid(format!(
                    "{paths:?}: share takes paths below pipeline/, without `..`, and not \
                     pipeline/ itself"
                ));
            }
        };
        let joined = |paths: &[Vec<String>]| -> Vec<String> {
            paths.iter().map(|names| names.join("/")).collect()
        };
        let owner = owner_of(ci);
        // Check the limit before sealing: a share refused later would leave its export in the
        // pipeline's quota.
        let _turn = self.sharing.take(&owner);
        let _writing = match self.writing() {
            Ok(w) => w,
            Err(r) => return Ok(Err(r.into())),
        };
        if self.live_shares(&owner)?.len() >= MAX_PER_PIPELINE {
            return Ok(Err(Refused::TooMany));
        }
        let sealed = match self.seal_paths(ci, &joined(&paths))? {
            Ok(sealed) => sealed,
            Err(r) => return Ok(Err(r.into())),
        };
        // Keep only the outermost paths: the others are below them.
        paths.dedup_by(|path, kept| path.starts_with(kept));
        let (token, key) = handles::mint(&KIND, &owner)?;
        let _lock = self.lock_handles(&KIND, &owner)?;
        let now = vk_peer::now_secs();
        let mut rows = self.live_shares(&owner)?;
        rows.push(serde_json::to_value(Row {
            key,
            git_ref: ci.git_ref.clone(),
            job_id: ci.job_id,
            job_name: ci.job_name.clone(),
            target: target.to_string(),
            sha: sha.to_string(),
            export: sealed.id,
            tree: sealed.tree,
            paths: joined(&paths),
            created: now,
            expires: sealed.expires,
            received: None,
        })?);
        self.write_handles(&KIND, &owner, &rows)?;
        Ok(Ok(Shared {
            token,
            target: target.to_string(),
            expires: sealed.expires,
        }))
    }

    /// The rows of the live shares made by `owner`'s pipeline.
    fn live_shares(&self, owner: &DirOwner) -> Result<Vec<handles::Row>> {
        let now = vk_peer::now_secs();
        let mut rows = self.read_handles(&KIND, owner)?;
        rows.retain(|r| handles::expires_of(r) > now);
        Ok(rows)
    }

    /// Receive the share of `token` in the space of job `ci`'s pipeline, which `source` started,
    /// if this pipeline may receive it. If it already did, there is nothing to do.
    ///
    /// This takes three durable steps, one request of the pipeline at a time:
    /// 1. The pipeline's receipt names the share, so the pipeline can receive no other share.
    /// 2. The share names the pipeline, so no other pipeline can receive the share.
    /// 3. The paths are added to the space, with the record of where they came from.
    ///
    /// If a request is interrupted, the next one that presents the token finishes the work. A
    /// share refused at step 1 can still go to another pipeline, and a pipeline refused at step 2
    /// can still receive another share.
    ///
    /// Without `writes`, only a share that the space already received is accepted.
    pub fn receive(
        &self,
        token: &str,
        (ci, source): (&CiClaims, Option<&str>),
        now: u64,
        writes: bool,
    ) -> Result<std::result::Result<(), Refused>> {
        let gone = || denied("the share is unknown or expired");
        let another = || {
            denied("this pipeline already received another share, and can receive only one share")
        };
        let Some((owner, key)) = handles::parse(&KIND, token) else {
            return Ok(Err(Refused::Invalid("the share token is malformed".into())));
        };
        let own = owner_of(ci);
        let space = Directory::Space {
            gitlab: own.gitlab.clone(),
            project_id: own.project_id,
            pipeline: own.pipeline,
        };
        // `Some(true)` if the space received this share, `Some(false)` if it received another
        // one, `None` if it received none.
        let held = || -> Result<Option<bool>> {
            let Some((digest, record)) = self.current(&space)? else {
                return Ok(None);
            };
            let ours = record.received.map(|r| r.promotion.ticket == key);
            if ours == Some(true) {
                self.settle_receipt(&space, digest)?;
            }
            Ok(ours)
        };
        match held()? {
            Some(true) => return Ok(Ok(())),
            Some(false) => return another(),
            None => {}
        }
        // Another request may have received a share while this one waited for the lock.
        let _turn = self.sharing.take(&own);
        match held()? {
            Some(true) => return Ok(Ok(())),
            Some(false) => return another(),
            None => {}
        }
        let Some((_, _, row)) = self.handle_row::<Row>(&KIND, token, now)? else {
            return gone();
        };
        if owner.gitlab != ci.gitlab || owner.project_id != ci.project_id {
            return denied("the share belongs to another project");
        }
        if ci.ref_type != Some(RefType::Branch) || !ci.protected || ci.git_ref != row.target {
            return denied(format!(
                "only a pipeline of the protected branch {:?} can receive this share",
                row.target
            ));
        }
        if !real_commit(&row.sha) || ci.sha.as_deref() != Some(&row.sha) {
            return denied(format!(
                "only a pipeline of commit {} can receive this share",
                row.sha
            ));
        }
        match source {
            Some("push") if owner != own => {}
            Some(source) => {
                return denied(format!(
                    "only the pipeline started by a push to {:?} can receive this share: \
                     GitLab says that {source:?} started this one",
                    row.target
                ));
            }
            None => {
                return denied(format!(
                    "only the pipeline started by a push to {:?} can receive this share, and the \
                     registry was not told what started this one: the relay or the hub may be too \
                     old, or GitLab did not answer the relay",
                    row.target
                ));
            }
        }
        if !writes {
            return Ok(Err(Refused::ReadOnly));
        }
        {
            let _writing = match self.writing() {
                Ok(w) => w,
                Err(r) => return Ok(Err(r.into())),
            };
            if !self.choose(&own, (&owner, &key), row.expires, now)? {
                return another();
            }
            if !self.give(&owner, &key, ci, now)? {
                self.forget_choice(&own, &key)?;
                return denied("another pipeline already received this share");
            }
        }
        let export = self
            .export(&export_of(&owner, &row.export))?
            .filter(|e| e.expires > now && e.tree.digest == row.tree);
        let Some(export) = export else {
            return gone();
        };
        let handed = Handed {
            received: Received {
                export: export.id.clone(),
                tree: export.tree.digest.clone(),
                sealer: Box::new(export.sealer.clone()),
                promotion: Promotion {
                    ticket: key,
                    source_pipeline: owner.pipeline,
                    redeeming_pipeline: ci.pipeline,
                },
                paths: row.paths.clone(),
            },
            export,
        };
        let ops: Vec<Op> = (row.paths.iter())
            .map(|path| Op::Add {
                path: path.clone(),
                source: format!("share:{path}"),
            })
            .collect();
        let writer = Writer::Job {
            ci,
            grants: &[],
            delegation: None,
            receiving: Some(&handed),
        };
        Ok(match self.apply(&space, "", &ops, &writer, None)? {
            Ok(_) => {
                eprintln!(
                    "vk-registry: artifacts: job {} of pipeline {} (project {}, ref {:?}) \
                     received {:?} from pipeline {} (ref {:?})",
                    ci.job_id,
                    ci.pipeline,
                    ci.project_id,
                    ci.git_ref,
                    row.paths,
                    owner.pipeline,
                    row.git_ref
                );
                Ok(())
            }
            Err(BatchRefused::Denied { reason, .. }) => Err(Refused::Denied(reason)),
            Err(BatchRefused::Conflict { reason, .. } | BatchRefused::TooLarge(reason)) => Err(
                Refused::Conflict(format!("the share cannot be received: {reason}")),
            ),
            Err(BatchRefused::Quota(why)) => Err(Refused::Quota(why)),
            Err(BatchRefused::Full) => Err(Refused::Full),
            Err(BatchRefused::HandingOver) => Err(Refused::HandingOver),
            Err(
                r @ (BatchRefused::Invalid { .. }
                | BatchRefused::Missing(_)
                | BatchRefused::Incomplete(_)
                | BatchRefused::Changed { .. }),
            ) => bail!("receiving a share: {r:?}"),
        })
    }

    /// Record durably that pipeline `own` chose the share `key` of pipeline `source`, until
    /// `expires`. Return `false`, and record nothing, if the pipeline already chose another live
    /// share and that share was given to it. An earlier choice whose share was not given to the
    /// pipeline, as an interrupted request leaves it, is replaced.
    /// Call this with `own`'s lock of [`Turns`] and [`Artifacts::writing`] held.
    fn choose(
        &self,
        own: &DirOwner,
        (source, key): (&DirOwner, &str),
        expires: u64,
        now: u64,
    ) -> Result<bool> {
        let _lock = self.lock_handles(&RECEIPTS, own)?;
        let mut rows = self.read_handles(&RECEIPTS, own)?;
        rows.retain(|r| handles::expires_of(r) > now);
        if let Some(chosen) = rows.first() {
            if handles::key_of(chosen) == key {
                // The write that recorded it may have failed before its sync.
                self.settle_handles(&RECEIPTS, own, true)?;
                return Ok(true);
            }
            let chosen: Receipt = serde_json::from_value(chosen.clone())?;
            let from = DirOwner {
                pipeline: chosen.source_pipeline,
                ..own.clone()
            };
            // No lock on the shares' file is needed: only the holder of `own`'s lock gives a
            // share to `own`.
            for row in self.read_handles(&KIND, &from)? {
                if handles::key_of(&row) == chosen.key {
                    let row: Row = serde_json::from_value(row)?;
                    if row.received.is_some_and(|r| r.pipeline == own.pipeline) {
                        return Ok(false);
                    }
                }
            }
        }
        let receipt = Receipt {
            key: key.to_string(),
            source_pipeline: source.pipeline,
            created: now,
            expires,
        };
        self.write_handles(&RECEIPTS, own, &[serde_json::to_value(receipt)?])?;
        Ok(true)
    }

    /// Forget that pipeline `own` chose the share `key`, which another pipeline received.
    fn forget_choice(&self, own: &DirOwner, key: &str) -> Result<()> {
        let _lock = self.lock_handles(&RECEIPTS, own)?;
        let mut rows = self.read_handles(&RECEIPTS, own)?;
        rows.retain(|r| handles::key_of(r) != key);
        self.write_handles(&RECEIPTS, own, &rows)
    }

    /// Make durable the record of `space` whose digest is `record`, which says what the space
    /// received: the write of this record may have failed before its sync. A process does this
    /// once for each record.
    fn settle_receipt(&self, space: &Directory, record: String) -> Result<()> {
        let known = (space.repository()?, record);
        let durable = || self.receipts.0.lock().unwrap_or_else(|e| e.into_inner());
        if durable().contains(&known) {
            return Ok(());
        }
        self.sync_tag(&known.0)?;
        let mut durable = durable();
        if durable.len() >= DURABLE_MAX {
            durable.clear();
        }
        durable.insert(known);
        Ok(())
    }

    /// Give the share `key` of pipeline `owner` to the pipeline of job `ci`, durably. Return
    /// `true` if that pipeline has the share, from this call or an earlier one, and `false` if
    /// another pipeline has it or the share no longer exists. Call this with
    /// [`Artifacts::writing`] held.
    fn give(&self, owner: &DirOwner, key: &str, ci: &CiClaims, now: u64) -> Result<bool> {
        let _lock = self.lock_handles(&KIND, owner)?;
        let mut rows = self.read_handles(&KIND, owner)?;
        let Some(kept) = rows.iter_mut().find(|r| handles::key_of(r) == key) else {
            return Ok(false);
        };
        let mut row: Row = serde_json::from_value(kept.clone())?;
        if let Some(r) = &row.received {
            let ours = r.pipeline == ci.pipeline;
            if ours {
                // The write that recorded it may have failed before its sync.
                self.settle_handles(&KIND, owner, true)?;
            }
            return Ok(ours);
        }
        row.received = Some(Receiver {
            pipeline: ci.pipeline,
            job_id: ci.job_id,
            job_name: ci.job_name.clone(),
            at: now,
        });
        *kept = serde_json::to_value(&row)?;
        self.write_handles(&KIND, owner, &rows)?;
        Ok(true)
    }

    /// Read the export of `handed` again, once the receiving space is locked. Return `None` if
    /// the export has expired at `now`.
    pub(super) fn handed_export(&self, handed: &Handed, now: u64) -> Result<Option<Export>> {
        let was = &handed.export;
        let found = self.export(&export_of(&was.owner, &was.id))?;
        Ok(found.filter(|e| {
            e.expires > now && e.tree.digest == was.tree.digest && e.owner == was.owner
        }))
    }

    /// Remove the shares and receipts expired at `now`, and return how many there were.
    pub(super) fn sweep_shares(&self, now: u64) -> Result<usize> {
        Ok(self.sweep_handles(&KIND, now)? + self.sweep_handles(&RECEIPTS, now)?)
    }
}

fn export_of(owner: &DirOwner, id: &str) -> Directory {
    Directory::Export {
        gitlab: owner.gitlab.clone(),
        project_id: owner.project_id,
        pipeline: owner.pipeline,
        id: id.to_string(),
    }
}

#[cfg(test)]
mod tests;
