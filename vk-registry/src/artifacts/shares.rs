//! A pipeline can share files and images with its children or with the pipeline its push
//! starts on a protected branch. Files keep their paths and images keep their names.
//!
//! A job authorized by the hub ([`Shares`]) shares files with a target branch. The files are
//! frozen in an export identified by a token ([`super::handles`]). The push passes the
//! token as a pipeline variable. Each job presents it. The first request binds it to the
//! receiving pipeline and copies the paths into its space. The space records their origin
//! ([`Received`]) and makes them read-only for all its jobs.
//!
//! For a push, one pipeline receives one share. Record the pipeline's choice first,
//! then the share's recipient, before copying any paths. Publications from these paths
//! record the [`Promotion`] alongside the job that sealed the export.
//!
//! The image store keeps both shared and received images ([`crate::held`]).
//! The pipeline receives images first, even when the share also includes files.
//!
//! Any job can share with child pipelines on the same ref and commit without a hub rule.
//! Children inherit no promotion. GitLab's source identifies a trigger but omits the parent,
//! so the token distinguishes its children. Up to [`MAX_CHILDREN`] can receive a share because
//! retrying a trigger starts another child with the same variables. A share can also let
//! children write to a path in the parent's space ([`Artifacts::lent`]).

use std::collections::HashSet;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{Mutex, MutexGuard};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use vk_hub_proto::job::RefType;
use vk_hub_proto::token::{CiClaims, Shares, real_commit};

use super::batch::{Op, Refused as BatchRefused, SPACE_TTL, Writer};
use super::dirs::{Directory, names};
use super::exports::{self, Export, MAX_EXPORT_TTL};
use super::handles::{self, Kind};
use super::objects::{DirOwner, MAX_DEPTH, Promotion, Received, Retention};
use super::{Artifacts, WriteRefused};

/// The header a job presents a share's token in.
pub const HEADER: &str = "x-vk-share";

/// Receive a share without another operation. The 200 response lists the received
/// image names in `{"images"}`.
pub const RECEIVE_PATH: &str = "/artifacts/shares/receive";

/// Maximum number of live shares per pipeline.
pub const MAX_PER_PIPELINE: usize = 16;

/// Maximum number of paths per share.
pub const MAX_PATHS: usize = 64;

/// Maximum number of child pipelines per share.
pub const MAX_CHILDREN: usize = 16;

const KIND: Kind = Kind {
    dir: "shares",
    prefix: "vks_",
    longest: MAX_EXPORT_TTL,
};

/// A share holding images: its token says so, for a node to receive it before looking for one.
const IMAGES_KIND: Kind = Kind {
    prefix: vk_hub_proto::token::IMAGES_SHARE_PREFIX,
    ..KIND
};

/// Child shares with and without images.
const CHILD_KIND: Kind = Kind {
    prefix: vk_hub_proto::token::CHILD_SHARE_PREFIX,
    ..KIND
};
const CHILD_IMAGES_KIND: Kind = Kind {
    prefix: vk_hub_proto::token::CHILD_IMAGES_SHARE_PREFIX,
    ..KIND
};

fn kind_of(child: bool, of_images: bool) -> &'static Kind {
    match (child, of_images) {
        (false, false) => &KIND,
        (false, true) => &IMAGES_KIND,
        (true, false) => &CHILD_KIND,
        (true, true) => &CHILD_IMAGES_KIND,
    }
}

/// One file per target pipeline with one row for its chosen share, keyed by the same
/// hash as the share itself. Receipts have no tokens of their own.
const RECEIPTS: Kind = Kind {
    dir: "receipts",
    prefix: "",
    longest: MAX_EXPORT_TTL,
};

/// The job's image store and the pipeline prefix from its token
/// ([`vk_hub_proto::token::Claims::images`]).
#[derive(Clone, Copy)]
pub struct Images<'a> {
    pub store: &'a crate::Store,
    pub prefix: &'a str,
}

/// A receipt, as kept.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    /// The sha256 of the share's token.
    key: String,
    /// The pipeline that shared.
    source_pipeline: u64,
    created: u64,
    /// Expires with the share until `received`, then after [`SPACE_TTL`], renewed at most daily.
    expires: u64,
    /// For shares without files or images, only this receipt records success.
    /// Neither the pipeline space nor the image store has a record.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    received: bool,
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
    ref_type: RefType,
    #[serde(rename = "ref")]
    git_ref: String,
    job_id: u64,
    job_name: String,
    /// The branch it shares with: none when it is for child pipelines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    /// The path of the space child pipelines write, a directory with a trailing `/`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    write: Option<String>,
    /// The pipeline's commit, which the push makes the target's head.
    sha: String,
    /// The export holding the paths, and the digest of its tree: neither without a path.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    export: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    tree: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    paths: Vec<String>,
    /// Source pipeline's image prefix, if the share includes images.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    images: Option<String>,
    created: u64,
    expires: u64,
    /// The pipelines that received it: one, or up to [`MAX_CHILDREN`] children.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    received: Vec<Receiver>,
}

/// The first job of a pipeline to present a share's token: its pipeline keeps it.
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
    /// The branch it shares with, if not with child pipelines.
    pub target: Option<String>,
    pub expires: u64,
}

/// Whom a job shares with.
enum With<'a> {
    /// The pipeline a push to a branch starts.
    Pushed(&'a str),
    /// Child pipelines and the optional path they can write in the parent's space.
    Children { write: Option<&'a str> },
}

/// A share its pipeline is receiving: the export holding its paths, and what the space's
/// record is to say of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handed {
    pub export: Export,
    pub received: Received,
}

/// A path in the parent's space where a share lets a child job write as the parent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lent {
    /// The parent pipeline owns the space. Entries count against its quota.
    pub parent: DirOwner,
    /// The path's names, and whether what is below it is lent too.
    pub names: Vec<String>,
    pub below: bool,
    /// Log identifier combining the token's SHA-256 prefix and the issuing job.
    pub share: String,
}

impl Lent {
    /// The parent's space.
    pub fn space(&self) -> Directory {
        space_of(&self.parent)
    }
}

/// What a pipeline holds of a share.
enum Holds {
    /// All of it.
    All,
    /// Expiry of the receipt for a share with neither files nor images.
    Noted(u64),
    /// Not all of it yet, if anything.
    Nothing,
    /// Another share.
    Another,
    /// Its files, the images it came with being past their time.
    Expired,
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

impl Row {
    /// Whether a pipeline of `ci`, started by `source`, may receive it; `Err` says why not.
    fn admits(&self, ci: &CiClaims, source: Option<&str>) -> std::result::Result<(), String> {
        let (admitted, starts, by) = match &self.target {
            Some(branch) => {
                if ci.ref_type != Some(RefType::Branch) || !ci.protected || ci.git_ref != *branch {
                    return Err(format!(
                        "this share is for a pipeline of the protected branch {branch:?}"
                    ));
                }
                ("push", format!("a push to {branch:?} starts"), "a push")
            }
            None => {
                if ci.ref_type != Some(self.ref_type) || ci.git_ref != self.git_ref {
                    return Err(format!(
                        "this share is for the child pipelines of one of {:?}",
                        self.git_ref
                    ));
                }
                let starts = "a trigger job of the one it is of starts".to_string();
                ("parent_pipeline", starts, "a trigger job")
            }
        };
        if !real_commit(&self.sha) || ci.sha.as_deref() != Some(&self.sha) {
            return Err("this share is for another commit than the job's".into());
        }
        match source {
            Some(source) if source == admitted => Ok(()),
            Some(source) => Err(format!(
                "this share is for the pipeline {starts}: {source:?} started the job's"
            )),
            None => Err(format!(
                "this share is for the pipeline {by} starts, and neither GitLab nor the hub said \
                 what started the job's"
            )),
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

/// The names of the images the pipeline of `images` received.
pub(super) fn received(images: Option<Images<'_>>, now: u64) -> Result<Vec<String>> {
    let held = match images {
        Some(i) => i.store.received_images(i.prefix, now)?,
        None => None,
    };
    Ok(held.map_or(Vec::new(), |h| {
        h.images.into_iter().map(|i| i.name).collect()
    }))
}

/// The space of the pipeline of `owner`.
fn space_of(owner: &DirOwner) -> Directory {
    Directory::Space {
        gitlab: owner.gitlab.clone(),
        project_id: owner.project_id,
        pipeline: owner.pipeline,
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
    /// token. With `None`, use the sole allowed branch. Keep the snapshot
    /// for [`exports::EXPORT_TTL`]. A name in `images` shares that pipeline image.
    pub fn share(
        &self,
        ci: &CiClaims,
        share: Option<&Shares>,
        (paths, target): (&[String], Option<&str>),
        images: Option<Images<'_>>,
    ) -> Result<std::result::Result<Shared, Refused>> {
        let invalid = |why: String| Ok(Err(Refused::Invalid(why)));
        let targets = share.map(|h| h.to.as_slice()).unwrap_or_default();
        if targets.is_empty() {
            return denied(
                "no share rule of the hub names this job as the issuer for its ref: only the job a \
                 rule names shares, in a pipeline of a ref the rule is for",
            );
        }
        let target = match (target, targets) {
            (Some(target), _) if targets.iter().any(|t| t == target) => target,
            (Some(target), _) => {
                return denied(format!(
                    "the hub's share rules have this job share with {targets:?}, not with \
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
        if ci.ref_type != Some(RefType::Branch) {
            return denied("a job of a confirmed branch shares, at a known commit");
        }
        self.share_with(ci, &With::Pushed(target), paths, images)
    }

    /// Share `paths` as in [`Artifacts::share`], with the children of job `ci`'s pipeline.
    /// If `write` grants access to a parent path, cap the share's lifetime at the current
    /// expiry of the parent's space.
    pub fn share_with_children(
        &self,
        ci: &CiClaims,
        (paths, write): (&[String], Option<&str>),
        images: Option<Images<'_>>,
    ) -> Result<std::result::Result<Shared, Refused>> {
        if let Some(path) = write {
            // `*` names no entry here, and any where a grant's path is matched.
            let fits = |n: &[String]| {
                (1..=MAX_DEPTH as usize).contains(&n.len())
                    && !n.iter().any(|n| n == ".." || n == "*")
            };
            if !names(path).is_ok_and(|n| fits(&n)) {
                return Ok(Err(Refused::Invalid(format!(
                    "write {path:?}: a path below pipeline/"
                ))));
            }
        }
        self.share_with(ci, &With::Children { write }, paths, images)
    }

    fn share_with(
        &self,
        ci: &CiClaims,
        with: &With<'_>,
        paths: &[String],
        images: Option<Images<'_>>,
    ) -> Result<std::result::Result<Shared, Refused>> {
        let invalid = |why: String| Ok(Err(Refused::Invalid(why)));
        let (Some(ref_type), Some(sha)) = (ci.ref_type, ci.sha.as_deref()) else {
            return denied("a job of a confirmed branch or tag shares, at a known commit");
        };
        let (target, write) = match with {
            With::Pushed(target) => (Some(*target), None),
            With::Children { write } => (None, *write),
        };
        let fewest = usize::from(write.is_none());
        let mut paths = match chosen(paths) {
            Some(paths) if (fewest..=MAX_PATHS).contains(&paths.len()) => paths,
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
        let named = match self.images_among(&owner, &mut paths, images)? {
            Ok(named) => named,
            Err(why) => return invalid(why),
        };
        if let Some(i) = images.filter(|_| !named.is_empty())
            && let Err(why) = i.store.may_share_images(i.prefix, &named)?
        {
            return Ok(Err(Refused::Conflict(why)));
        }
        let sealed = match paths.is_empty() {
            true => None,
            false => match self.seal_paths(ci, &joined(&paths))? {
                Ok(sealed) => Some(sealed),
                Err(r) => return Ok(Err(r.into())),
            },
        };
        // Keep only outermost paths in the receipt.
        paths.dedup_by(|path, kept| path.starts_with(kept));
        let kind = kind_of(target.is_none(), !named.is_empty());
        let (token, key) = handles::mint(kind, &owner)?;
        let now = vk_peer::now_secs();
        let (export, tree, expires) = match sealed {
            Some(s) => (s.id, s.tree, s.expires),
            None => Default::default(),
        };
        let expires = match export.is_empty() {
            true => now.saturating_add(exports::EXPORT_TTL),
            false => expires,
        };
        let expires = match write {
            Some(_) => match self.current(&space_of(&owner))? {
                Some((_, record)) => match record.retention {
                    Retention::Expires(at) => expires.min(at),
                    Retention::Keep => bail!("a space kept for good"),
                },
                None => expires,
            },
            None => expires,
        };
        let images = images.filter(|_| !named.is_empty());
        if let Some(i) = images {
            let share = (key.as_str(), !paths.is_empty(), expires);
            if let Err(why) = i.store.share_images(i.prefix, &named, share)? {
                return Ok(Err(Refused::Conflict(why)));
            }
        }
        let _lock = self.lock_handles(&KIND, &owner)?;
        let mut rows = self.live_shares(&owner)?;
        rows.push(serde_json::to_value(Row {
            key,
            ref_type,
            git_ref: ci.git_ref.clone(),
            job_id: ci.job_id,
            job_name: ci.job_name.clone(),
            target: target.map(str::to_string),
            write: write.map(str::to_string),
            sha: sha.to_string(),
            export,
            tree,
            paths: joined(&paths),
            images: images.map(|i| i.prefix.to_string()),
            created: now,
            expires,
            received: Vec::new(),
        })?);
        self.write_handles(&KIND, &owner, &rows)?;
        Ok(Ok(Shared {
            token,
            target: target.map(str::to_string),
            expires,
        }))
    }

    /// Remove image names from `paths` and return them. Report any name that also
    /// identifies a file or directory in the pipeline's space.
    fn images_among(
        &self,
        owner: &DirOwner,
        paths: &mut Vec<Vec<String>>,
        images: Option<Images<'_>>,
    ) -> Result<std::result::Result<Vec<String>, String>> {
        let mut named = Vec::new();
        let Some(images) = images else {
            return Ok(Ok(named));
        };
        for path in paths.iter() {
            if let [name] = path.as_slice()
                && vk_hub_proto::token::valid_component(name)
                && images.store.has_image(images.prefix, name)?
            {
                named.push(name.clone());
            }
        }
        if let Some((_, space)) = self.current(&space_of(owner))? {
            for name in &named {
                if (self.entry_at(&space.current, std::slice::from_ref(name))?).is_some() {
                    return Ok(Err(format!(
                        "pipeline/{name} is both an image of the pipeline and a file or directory: \
                         name what is below the directory, or rename one"
                    )));
                }
            }
        }
        paths.retain(|p| !matches!(p.as_slice(), [name] if named.contains(name)));
        Ok(Ok(named))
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
    /// Serialize durable steps per pipeline. Record its choice of share, register the
    /// recipient, store the images in `images`, then commit the paths and their origin.
    /// The next request with the token resumes after an interruption. If the first step
    /// fails, the share stays available. If the second fails, the pipeline can choose
    /// another share. Roll back the images if the file batch is refused.
    ///
    /// Without `writes`, what the space received already is all it holds.
    pub fn receive(
        &self,
        token: &str,
        (ci, source): (&CiClaims, Option<&str>),
        images: Option<Images<'_>>,
        (now, writes): (u64, bool),
    ) -> Result<std::result::Result<(), Refused>> {
        let gone = || denied("this share is unknown or expired");
        let another = || denied("the job's pipeline received another share already");
        let child = vk_hub_proto::token::shared_with_children(token);
        let of_images = vk_hub_proto::token::shares_images(token);
        let kind = kind_of(child, of_images);
        let Some((owner, key)) = handles::parse(kind, token) else {
            return Ok(Err(Refused::Invalid("not a share's token".into())));
        };
        if of_images && images.is_none() {
            return denied(
                "this share holds images, and the job's token does not say where its pipeline has \
                 its own: the hub's ci-pipeline namespace is to be the pipeline's alone, in the \
                 registry that holds its files",
            );
        }
        let own = owner_of(ci);
        let space = space_of(&own);
        let state = || self.held_of(&own, images, (&key, of_images), now);
        match state()? {
            Holds::All => {
                if let Some(i) = images.filter(|_| of_images && writes)
                    && let Ok(_writing) = self.writing()
                {
                    i.store.renew_received(i.prefix, now)?;
                }
                return Ok(Ok(()));
            }
            Holds::Noted(until) => {
                // For as long again, once a day at most: its jobs present the share for as long
                // as the pipeline runs any.
                if writes
                    && until < now.saturating_add(SPACE_TTL - 24 * 3600)
                    && let Ok(_writing) = self.writing()
                {
                    self.note_received(&own, &key, now)?;
                }
                return Ok(Ok(()));
            }
            Holds::Another => return another(),
            Holds::Expired | Holds::Nothing => {}
        }
        // Another request of the pipeline may have received one before this one's turn, or
        // between the looks at its images and at its files.
        let _turn = self.sharing.take(&own);
        match state()? {
            Holds::All | Holds::Noted(_) => return Ok(Ok(())),
            Holds::Another => return another(),
            Holds::Expired => return denied("the images the job's pipeline received expired"),
            Holds::Nothing => {}
        }
        let Some((_, _, row)) = self.handle_row::<Row>(kind, token, now)? else {
            return gone();
        };
        if owner.gitlab != ci.gitlab || owner.project_id != ci.project_id {
            return denied("this share is another project's");
        }
        if let Err(why) = row.admits(ci, source) {
            return denied(why);
        }
        if owner == own {
            return denied("this share is for another pipeline than the one it is of");
        }
        if !writes {
            return Ok(Err(Refused::ReadOnly));
        }
        // What the stores are to hold, looked at before the pipeline chooses the share.
        let export = match row.paths.is_empty() {
            true => None,
            false => match (self.export(&export_of(&owner, &row.export))?)
                .filter(|e| e.expires > now && e.tree.digest == row.tree)
            {
                Some(export) => Some(export),
                None => return gone(),
            },
        };
        let held = match (&row.images, images) {
            (Some(prefix), Some(to)) => match to.store.shared_images(prefix, &key, now)? {
                Some(held) => Some((to, held)),
                None => return gone(),
            },
            _ => None,
        };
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
                return denied(match child {
                    true => format!("{MAX_CHILDREN} pipelines received this share already"),
                    false => "another pipeline received this share".to_string(),
                });
            }
            if let Some((to, held)) = &held
                && let Err(why) = to.store.receive_images(to.prefix, held, now)?
            {
                return Ok(Err(Refused::Conflict(format!(
                    "receiving the share: {why}"
                ))));
            }
            if export.is_none() && held.is_none() {
                self.note_received(&own, &key, now)?;
            }
        }
        let shared: Vec<&str> = (held.iter())
            .flat_map(|(_, h)| h.images.iter().map(|i| i.name.as_str()))
            .chain(row.paths.iter().map(String::as_str))
            .collect();
        let received = || {
            eprintln!(
                "vk-registry: artifacts: job {} of pipeline {} (project {}, ref {:?}) received \
                 {shared:?} from pipeline {} (ref {:?})",
                ci.job_id, ci.pipeline, ci.project_id, ci.git_ref, owner.pipeline, row.git_ref
            );
        };
        let Some(export) = export else {
            received();
            return Ok(Ok(()));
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
                from_parent: child,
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
            lent: None,
            receiving: Some(&handed),
        };
        let applied = self.apply(&space, "", &ops, &writer, None)?;
        if applied.is_err()
            && let Some((to, held)) = &held
            && let Ok(_writing) = self.writing()
        {
            to.store.forget_received(to.prefix, &held.key)?;
        }
        Ok(match applied {
            Ok(_) => {
                received();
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

    /// What `own`'s pipeline, whose images are `images`, holds of the share kept by `key`,
    /// `of_images` or not.
    fn held_of(
        &self,
        own: &DirOwner,
        images: Option<Images<'_>>,
        (key, of_images): (&str, bool),
        now: u64,
    ) -> Result<Holds> {
        let held = match images {
            Some(i) => (i.store.received_images(i.prefix, now)?).map(|held| (i, held)),
            None => None,
        };
        if (held.as_ref()).is_some_and(|(_, h)| h.key != key) {
            return Ok(Holds::Another);
        }
        let space = space_of(own);
        let files = match self.current(&space)? {
            Some((digest, record)) => {
                (record.received).map(|r| (digest, r.promotion.ticket == key))
            }
            None => None,
        };
        match (files, held) {
            (Some((_, false)), _) => Ok(Holds::Another),
            (Some(_), None) if of_images => Ok(Holds::Expired),
            (Some((digest, true)), held) => {
                self.settle_receipt((space.repository()?, digest), |a, repository| {
                    a.sync_tag(repository)
                })?;
                if let Some((i, _)) = held {
                    self.settle_images(i, key)?;
                }
                Ok(Holds::All)
            }
            (None, Some((i, held))) if !held.files => {
                self.settle_images(i, key)?;
                Ok(Holds::All)
            }
            (None, Some(_)) => Ok(Holds::Nothing),
            (None, None) => self.noted(own, key, now),
        }
    }

    /// Has `own` received share `key` with neither files nor images?
    fn noted(&self, own: &DirOwner, key: &str, now: u64) -> Result<Holds> {
        for row in self.read_handles(&RECEIPTS, own)? {
            let receipt: Receipt = serde_json::from_value(row)?;
            if !receipt.received || receipt.expires <= now {
                continue;
            }
            if receipt.key != key {
                return Ok(Holds::Another);
            }
            let of = format!(
                "receipts/{}/{}/{}",
                own.gitlab, own.project_id, own.pipeline
            );
            self.settle_receipt((of, receipt.key), |a, _| {
                let _lock = a.lock_handles(&RECEIPTS, own)?;
                a.settle_handles(&RECEIPTS, own, true)
            })?;
            return Ok(Holds::Noted(receipt.expires));
        }
        Ok(Holds::Nothing)
    }

    /// Note, durably, that `own`'s pipeline received the share kept by `key`, which it chose and
    /// was given, for as long as a space lasts. Under [`Artifacts::writing`].
    fn note_received(&self, own: &DirOwner, key: &str, now: u64) -> Result<()> {
        let _lock = self.lock_handles(&RECEIPTS, own)?;
        let mut rows = self.read_handles(&RECEIPTS, own)?;
        let row = rows.iter_mut().find(|r| handles::key_of(r) == key);
        let row = row.context("the pipeline's choice is gone")?;
        let mut receipt: Receipt = serde_json::from_value(row.clone())?;
        receipt.received = true;
        receipt.expires = now.saturating_add(SPACE_TTL);
        *row = serde_json::to_value(receipt)?;
        self.write_handles(&RECEIPTS, own, &rows)
    }

    fn settle_images(&self, images: Images<'_>, key: &str) -> Result<()> {
        let known = (format!("held/{}", images.prefix), key.to_string());
        self.settle_receipt(known, |_, _| images.store.sync_received(images.prefix))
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
                    if row.received.iter().any(|r| r.pipeline == own.pipeline) {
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
            received: false,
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

    /// Call `sync` once per process for each `known` receipt record, identified by repository
    /// and content. The original write may have failed before syncing.
    fn settle_receipt(
        &self,
        known: (String, String),
        sync: impl FnOnce(&Self, &str) -> Result<()>,
    ) -> Result<()> {
        let durable = || self.receipts.0.lock().unwrap_or_else(|e| e.into_inner());
        if durable().contains(&known) {
            return Ok(());
        }
        sync(self, &known.0)?;
        let mut durable = durable();
        if durable.len() >= DURABLE_MAX {
            durable.clear();
        }
        durable.insert(known);
        Ok(())
    }

    /// Give `owner`'s share kept by `key` to the pipeline of job `ci`, durably. Whether it is
    /// that pipeline's, now or already: not once as many received it as may. Under
    /// [`Artifacts::writing`].
    fn give(&self, owner: &DirOwner, key: &str, ci: &CiClaims, now: u64) -> Result<bool> {
        let _lock = self.lock_handles(&KIND, owner)?;
        let mut rows = self.read_handles(&KIND, owner)?;
        let Some(kept) = rows.iter_mut().find(|r| handles::key_of(r) == key) else {
            return Ok(false);
        };
        let mut row: Row = serde_json::from_value(kept.clone())?;
        if row.received.iter().any(|r| r.pipeline == ci.pipeline) {
            // By a write that may have failed before its sync.
            self.settle_handles(&KIND, owner, true)?;
            return Ok(true);
        }
        let most = if row.target.is_none() {
            MAX_CHILDREN
        } else {
            1
        };
        if row.received.len() >= most {
            return Ok(false);
        }
        row.received.push(Receiver {
            pipeline: ci.pipeline,
            job_id: ci.job_id,
            job_name: ci.job_name.clone(),
            at: now,
        });
        *kept = serde_json::to_value(&row)?;
        self.write_handles(&KIND, owner, &rows)?;
        Ok(true)
    }

    /// Look up the path that `token` lets job `ci` write as its parent at `now`.
    /// The job's pipeline must already have received the share.
    pub fn lent(
        &self,
        token: &str,
        ci: &CiClaims,
        now: u64,
    ) -> Result<std::result::Result<Lent, Refused>> {
        let kind = kind_of(true, vk_hub_proto::token::shares_images(token));
        let Some((owner, key, row)) = self.handle_row::<Row>(kind, token, now)? else {
            return denied(
                "parent/ is what the pipeline that triggered the job's lets it write: this share is \
                 unknown, expired, or not with child pipelines",
            );
        };
        let ours = owner.gitlab == ci.gitlab
            && owner.project_id == ci.project_id
            && row.received.iter().any(|r| r.pipeline == ci.pipeline);
        if !ours {
            return denied("the job's pipeline did not receive this share");
        }
        let Some(write) = row.write else {
            return denied("the pipeline that triggered the job's lets it write no path");
        };
        Ok(Ok(Lent {
            names: names(&write)?,
            below: write.ends_with('/'),
            share: format!("{} of job {}", key.get(..8).unwrap_or(&key), row.job_id),
            parent: owner,
        }))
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
