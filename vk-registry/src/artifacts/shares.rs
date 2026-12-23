//! What a pipeline shares with the one its push starts on a protected branch: files of its
//! space, at the paths they have there.
//!
//! A job the hub's rule names ([`Handoff::issue`]) shares paths with a target branch. They are
//! frozen in an export identified by a token ([`super::handles`]). The push passes the
//! token as a pipeline variable. Each job presents it. The first request binds it to the
//! receiving pipeline and copies the paths into its space. The space records their origin
//! ([`Received`]) and makes them read-only for all its jobs.
//!
//! For a push, one pipeline receives one share. Record the pipeline's choice first,
//! then the share's recipient, before copying any paths. Publications from these paths
//! record the [`Promotion`] alongside the job that sealed the export.

use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{Mutex, MutexGuard};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use vk_hub_proto::job::RefType;
use vk_hub_proto::token::{CiClaims, Handoff, real_commit};

use super::batch::{Op, Refused as BatchRefused, Writer};
use super::dirs::{Directory, names};
use super::exports::{self, Export, MAX_EXPORT_TTL};
use super::handles::{self, Kind};
use super::objects::{DirOwner, Promotion, Received};
use super::{Artifacts, WriteRefused};

/// The header a job presents a share's token in.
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

/// One file per target pipeline with one row for its chosen share, keyed by the same
/// hash as the share itself. Receipts have no tokens of their own.
const RECEIPTS: Kind = Kind {
    dir: "receipts",
    prefix: "",
    longest: MAX_EXPORT_TTL,
};

/// A receipt, as kept.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    /// The sha256 of the share's token.
    key: String,
    /// The pipeline that shared.
    source_pipeline: u64,
    created: u64,
    /// When the share does.
    expires: u64,
}

/// Serialize sharing and receipt per pipeline. Pipelines may share a lock. Take it before
/// any file lock. A process-local lock suffices because the next writer waits for handover
/// ([`Artifacts::writing`]).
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

/// Space records known to be durable in this process, keyed by repository and digest.
/// Clearing the cache past [`DURABLE_MAX`] costs only extra syncs.
#[derive(Default)]
pub(super) struct Durable(Mutex<HashSet<(String, String)>>);

const DURABLE_MAX: usize = 1 << 16;

/// A stored share. An unknown field may restrict the share in a newer release,
/// so refuse to interpret that row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    /// The sha256 of its token.
    key: String,
    /// The ref of the pipeline that shares, and the job that did.
    #[serde(rename = "ref")]
    git_ref: String,
    job_id: u64,
    job_name: String,
    /// The branch it shares with.
    target: String,
    /// The pipeline's commit, which the push makes the target's head.
    sha: String,
    /// The export holding the paths, and the digest of its tree.
    export: String,
    tree: String,
    paths: Vec<String>,
    created: u64,
    expires: u64,
    /// The pipeline it is for, once one received it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    received: Option<Receiver>,
}

/// The first job to present a share's token: its pipeline keeps it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receiver {
    pipeline: u64,
    job_id: u64,
    job_name: String,
    at: u64,
}

/// A share just made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shared {
    /// The token: a secret, given once.
    pub token: String,
    /// The branch it shares with.
    pub target: String,
    pub expires: u64,
}

/// A share its pipeline is receiving: the export holding its paths, and what the space's
/// record is to say of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handed {
    pub export: Export,
    pub received: Received,
}

/// Why nothing was shared or received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Malformed.
    Invalid(String),
    /// Not the job's to ask, or to use.
    Denied(String),
    /// The space does not hold the paths, or the receiving one holds something there already.
    Conflict(String),
    /// The pipeline holds [`MAX_PER_PIPELINE`] already.
    TooMany,
    /// It would pass a quota: which, and by what.
    Quota(String),
    Full,
    HandingOver,
    /// The registry takes no writes for now.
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
                "the pipeline holds {} live exports, and a share is one more",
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

/// Sort and deduplicate `paths`. Return `None` if any path falls outside the space
/// or names its root.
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
    /// Snapshot `paths` in job `ci`'s pipeline for `target`, a branch listed in the
    /// token's `handoff` claim. With `None`, use the sole allowed branch. Keep the snapshot
    /// for [`exports::EXPORT_TTL`].
    pub fn share(
        &self,
        ci: &CiClaims,
        handoff: Option<&Handoff>,
        (paths, target): (&[String], Option<&str>),
    ) -> Result<std::result::Result<Shared, Refused>> {
        let invalid = |why: String| Ok(Err(Refused::Invalid(why)));
        let targets = handoff.map(|h| h.issue.as_slice()).unwrap_or_default();
        if targets.is_empty() {
            return denied(
                "no handoff rule of the hub names this job as the issuer for its ref: the job a \
                 rule names shares, in a pipeline of a ref it takes handoffs from",
            );
        }
        let target = match (target, targets) {
            (Some(target), _) if targets.iter().any(|t| t == target) => target,
            (Some(target), _) => {
                return denied(format!(
                    "the hub's handoff rules have this job share with {targets:?}, not with \
                     {target:?}"
                ));
            }
            (None, [only]) => only.as_str(),
            (None, _) => {
                return invalid(format!(
                    "target: the branch the push moves, one of {targets:?}"
                ));
            }
        };
        let (Some(RefType::Branch), Some(sha)) = (ci.ref_type, ci.sha.as_deref()) else {
            return denied("a job of a confirmed branch shares, at a known commit");
        };
        let mut paths = match chosen(paths) {
            Some(paths) if (1..=MAX_PATHS).contains(&paths.len()) => paths,
            Some(_) => return invalid(format!("paths: 1 to {MAX_PATHS}, below pipeline/")),
            None => return invalid(format!("{paths:?}: paths below pipeline/")),
        };
        let joined = |paths: &[Vec<String>]| -> Vec<String> {
            paths.iter().map(|names| names.join("/")).collect()
        };
        let owner = owner_of(ci);
        // Check the limit before sealing. A rejected share would otherwise leave an export
        // charged to the pipeline's quota.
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
        // Keep only outermost paths in the receipt.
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

    /// The rows of the live shares of `owner`'s pipeline.
    fn live_shares(&self, owner: &DirOwner) -> Result<Vec<handles::Row>> {
        let now = vk_peer::now_secs();
        let mut rows = self.read_handles(&KIND, owner)?;
        rows.retain(|r| handles::expires_of(r) > now);
        Ok(rows)
    }

    /// Receive `token` in the space of job `ci`'s pipeline if eligible, checking the pipeline
    /// source `source`. Repeated requests for a share already received need no further work.
    ///
    /// Three durable steps, in the pipeline's turn: its receipt names the share, so it takes no
    /// other; the share names the pipeline, so no other takes it; the paths go into the space,
    /// with the record of where they came from. A request cut between two of them is taken up by
    /// the next one presenting the token. A share refused at the first step stays free, and a
    /// pipeline refused at the second may receive another.
    ///
    /// Without `writes`, what the space received already is all it holds.
    pub fn receive(
        &self,
        token: &str,
        (ci, source): (&CiClaims, Option<&str>),
        now: u64,
        writes: bool,
    ) -> Result<std::result::Result<(), Refused>> {
        let gone = || denied("this share is unknown or expired");
        let another = || denied("the job's pipeline received another share already");
        let Some((owner, key)) = handles::parse(&KIND, token) else {
            return Ok(Err(Refused::Invalid("not a share's token".into())));
        };
        let own = owner_of(ci);
        let space = Directory::Space {
            gitlab: own.gitlab.clone(),
            project_id: own.project_id,
            pipeline: own.pipeline,
        };
        // Whether the space received this share, or `None` for none.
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
        // Another request of the pipeline may have received one before this one's turn.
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
            return denied("this share is another project's");
        }
        if ci.ref_type != Some(RefType::Branch) || !ci.protected || ci.git_ref != row.target {
            return denied(format!(
                "this share is for a pipeline of the protected branch {:?}",
                row.target
            ));
        }
        if !real_commit(&row.sha) || ci.sha.as_deref() != Some(&row.sha) {
            return denied("this share is for another commit than the job's");
        }
        match source {
            Some("push") if owner != own => {}
            Some(source) => {
                return denied(format!(
                    "this share is for the pipeline a push to {:?} starts: {source:?} started \
                     the job's",
                    row.target
                ));
            }
            None => {
                return denied(
                    "this share is for the pipeline a push starts, and neither GitLab nor the \
                     hub said what started the job's",
                );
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
                return denied("another pipeline received this share");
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
            Err(BatchRefused::Conflict { reason, .. } | BatchRefused::TooLarge(reason)) => {
                Err(Refused::Conflict(format!("receiving the share: {reason}")))
            }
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

    /// Record `own`'s choice of share `key` from `source` until `expires`, durably.
    /// Return true for a new or repeated choice. Another live share already assigned to
    /// this pipeline blocks the choice. Replace an unassigned choice left by an interrupted
    /// request. Hold `own`'s turn and [`Artifacts::writing`].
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
                // By a write that may have failed before its sync.
                self.settle_handles(&RECEIPTS, own, true)?;
                return Ok(true);
            }
            let chosen: Receipt = serde_json::from_value(chosen.clone())?;
            let from = DirOwner {
                pipeline: chosen.source_pipeline,
                ..own.clone()
            };
            // Read without the lock on it: only this turn's holder gives `own` one.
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

    /// Forget that `own`'s pipeline chose the share kept by `key`, another's.
    fn forget_choice(&self, own: &DirOwner, key: &str) -> Result<()> {
        let _lock = self.lock_handles(&RECEIPTS, own)?;
        let mut rows = self.read_handles(&RECEIPTS, own)?;
        rows.retain(|r| handles::key_of(r) != key);
        self.write_handles(&RECEIPTS, own, &rows)
    }

    /// Make durable `space`'s record of digest `record`, which says what it received: the write
    /// of it may have failed before its sync. Once per record and process.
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

    /// Give `owner`'s share kept by `key` to the pipeline of job `ci`, durably. Whether it is
    /// that pipeline's, now or already. Under [`Artifacts::writing`].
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
                // By a write that may have failed before its sync.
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

    /// Recheck the export for `handed` at `now` under the receiving space's lock.
    /// Return `None` if it has expired.
    pub(super) fn handed_export(&self, handed: &Handed, now: u64) -> Result<Option<Export>> {
        let was = &handed.export;
        let found = self.export(&export_of(&was.owner, &was.id))?;
        Ok(found.filter(|e| {
            e.expires > now && e.tree.digest == was.tree.digest && e.owner == was.owner
        }))
    }

    /// Remove shares and receipts expired at `now` and return the count.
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
