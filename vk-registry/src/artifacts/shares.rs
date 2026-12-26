//! Shares: a pipeline shares files of its space and images with its child pipelines, or with the
//! pipeline that it starts by pushing its commit to another branch. The new pipeline finds the
//! files at the same paths in its space, and the images under the same names.
//!
//! **With a pushed pipeline.** A job that a share rule of the hub names as `issuer` shares paths
//! with a target branch listed in its hub token ([`Shares`]). The registry seals the paths in an
//! export and gives the job a share token ([`super::handles`]). The push passes the share token as
//! a pipeline variable, and each job of the new pipeline presents it. The first request that
//! presents it gives the share to the pipeline and adds the paths to the pipeline's space. The
//! space records where the files came from ([`Received`]), and no job can change them.
//! By default, both branches must have the same protection. Anyone who can push to an unprotected
//! branch controls what its jobs build. The commit alone cannot prove that the jobs built the
//! files from that commit.
//! The hub can exempt specific targets from the protection check ([`Shares::any_protection`]).
//!
//! A pipeline receives one share, and this share goes to one pipeline. The registry records the
//! pipeline's choice first, then the share's recipient, before it adds any path. What is
//! published from these paths records the [`Promotion`] beside the job that sealed the export.
//!
//! **With child pipelines.** Any job on a branch or a tag can share with the child pipelines of its
//! own pipeline: this needs no rule of the hub. The trigger job passes the share token as a
//! variable. GitLab says that a trigger job started a pipeline, but not which pipeline this job
//! belongs to: any pipeline started by a trigger job on the same ref and commit can receive the
//! share if it has the token. Up to [`MAX_CHILDREN`] pipelines can receive it, because each retry
//! of a trigger job starts another child pipeline with the same variables. Nothing published from
//! the shared paths is promoted. A share can also let the child pipelines write one path of the
//! parent's space ([`Artifacts::lent`]).
//!
//! The image store keeps the shared images and the received ones ([`crate::held`]). A pipeline
//! receives the images of a share before its files.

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
use super::objects::{DirOwner, MAX_DEPTH, Promotion, Received, Retention};
use super::{Artifacts, WriteRefused};
use crate::held;

/// The header that carries a share token.
pub const HEADER: &str = "x-vk-share";

/// The path of a request that only receives a share. The 200 response lists the names of the
/// received images: `{"images": ["<name>"]}`.
pub const RECEIVE_PATH: &str = "/artifacts/shares/receive";

/// The error code of [`Refused::Expired`]. A node that gets it still builds and runs the pipeline's
/// own images. On any other refusal, the job, the build or the capture fails.
pub const EXPIRED: &str = "SHARE_EXPIRED";

/// Maximum number of live shares per pipeline.
pub const MAX_PER_PIPELINE: usize = 16;

/// Maximum number of paths per share.
pub const MAX_PATHS: usize = 64;

/// Maximum number of child pipelines that can receive one share.
pub const MAX_CHILDREN: usize = 16;

const KIND: Kind = Kind {
    dir: "shares",
    prefix: "vks_",
    longest: MAX_EXPORT_TTL,
};

/// Shares that contain images. The prefix tells a node, without a request to the registry, that the
/// share contains images. The node then receives the share before it looks for an image of the
/// pipeline.
const IMAGES_KIND: Kind = Kind {
    prefix: vk_hub_proto::token::IMAGES_SHARE_PREFIX,
    ..KIND
};

/// Shares with child pipelines, without images and with images. The prefix also tells a node that a
/// trigger job must have started the pipeline that receives the share.
const CHILD_KIND: Kind = Kind {
    prefix: vk_hub_proto::token::CHILD_SHARE_PREFIX,
    ..KIND
};
const CHILD_IMAGES_KIND: Kind = Kind {
    prefix: vk_hub_proto::token::CHILD_IMAGES_SHARE_PREFIX,
    ..KIND
};

/// The kind of a share: `child` if it is for child pipelines, `of_images` if it contains images.
fn kind_of(child: bool, of_images: bool) -> &'static Kind {
    match (child, of_images) {
        (false, false) => &KIND,
        (false, true) => &IMAGES_KIND,
        (true, false) => &CHILD_KIND,
        (true, true) => &CHILD_IMAGES_KIND,
    }
}

/// One file for each receiving pipeline, with one row for the share it chose. The row's key is
/// the hash of the share token: no token is made for a receipt.
const RECEIPTS: Kind = Kind {
    dir: "receipts",
    prefix: "",
    longest: RECEIPT_TTL,
};

/// How long the registry remembers that a pipeline received a share that contains images, or a
/// share that contains neither files nor images, in seconds. The images, the files and the share
/// itself expire long before.
const RECEIPT_TTL: u64 = 365 * 24 * 3600;

/// Where the images of a job's pipeline are: the image store, and the prefix from the job's token
/// ([`vk_hub_proto::token::Claims::images`]).
#[derive(Clone, Copy)]
pub struct Images<'a> {
    pub store: &'a crate::Store,
    pub prefix: &'a str,
}

/// Why a job's token may have no image prefix, and what to do about it.
const NO_IMAGES: &str = "this job's token does not say where the pipeline's images are stored. To \
    share or receive images, upgrade the hub, use the same registry for images and files, and give the hub's \
    `ci-pipeline` namespace a path that contains {gitlab}, {project_id} and {pipeline_id}, where \
    the job can read and write";

/// The stored record of the share a pipeline chose.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    /// The sha256 of the share token.
    key: String,
    /// The pipeline that shared.
    source_pipeline: u64,
    created: u64,
    /// When the share expires. If `received` is set, [`RECEIPT_TTL`] after `created`.
    expires: u64,
    /// Whether the pipeline received everything in the share. This is recorded only for a share
    /// that contains images, and for an `empty` one ([`Artifacts::note_received`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    received: bool,
    /// Whether the share contains neither files nor images, and only lets the pipeline write in its
    /// parent's space. No other record shows that the pipeline received such a share. Set only
    /// with `received`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    empty: bool,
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

/// Records of received shares that this process knows to be durable. The record of a space is
/// identified by its repository and digest. The index of received images is identified by its
/// repository and the key of the share. A receipt is identified by its file and the key of the
/// share. The set is cleared when it reaches [`DURABLE_MAX`], which only costs extra syncs.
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
    ref_type: RefType,
    #[serde(rename = "ref")]
    git_ref: String,
    job_id: u64,
    job_name: String,
    /// The branch the paths and the images are shared with. `None` for a share with child pipelines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    /// Whether the source branch was protected when the pipeline shared. Unless `any_protection`
    /// is set, `target` must have the same protection. Child pipelines run on the same ref, so
    /// their shares store `None`. Older releases also omitted the source protection status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    protected: Option<bool>,
    /// Whether `target` can receive the share even if only one of the two branches is protected.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    any_protection: bool,
    /// The path that the child pipelines can write, in the space of the pipeline that shared. A `/`
    /// at the end makes it a directory with everything below it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    write: Option<String>,
    /// The commit of the pipeline that shared. A push makes it the head of `target`.
    sha: String,
    /// The export that holds the paths, and the digest of its tree. Both are empty if the share
    /// contains no files.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    export: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    tree: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    paths: Vec<String>,
    /// The image prefix of the pipeline that shared, if the share contains images.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    images: Option<String>,
    created: u64,
    expires: u64,
    /// The pipelines the share was given to: at most one, or [`MAX_CHILDREN`] child pipelines.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    received: Vec<Receiver>,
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
    /// The branch the paths and the images are shared with. `None` for a share with child pipelines.
    pub target: Option<String>,
    pub expires: u64,
}

/// The pipelines that a job shares with.
enum With<'a> {
    /// The pipeline that a push to `branch` starts. With `any_protection`, `branch` can receive the
    /// share even if only one of the two branches is protected.
    Pushed {
        branch: &'a str,
        any_protection: bool,
    },
    /// The child pipelines, and the path of the space they can write, if any.
    Children { write: Option<&'a str> },
}

/// A share that a pipeline is receiving: the export that holds its paths, and what the record of
/// the pipeline's space will say about them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handed {
    pub export: Export,
    pub received: Received,
    /// When the share expires. The export can last longer.
    pub expires: u64,
}

/// The path of its parent's space that a share lets a child pipeline write
/// ([`Artifacts::lent`]). The child writes there as the parent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lent {
    /// The parent pipeline: it owns what is written, which counts against its quota.
    pub parent: DirOwner,
    /// The names of the path.
    pub names: Vec<String>,
    /// Whether everything below the path is included.
    pub below: bool,
    /// When the share expires.
    pub expires: u64,
    /// What names the share in a log: the start of its token's sha256, and the job that shared.
    pub share: String,
}

impl Lent {
    /// The parent's space.
    pub fn space(&self) -> Directory {
        space_of(&self.parent)
    }

    /// Why a job cannot use `path` of the parent's space.
    pub(super) fn outside(&self, path: &str) -> String {
        format!(
            "parent/{path}: the share lets this pipeline use only parent/{}{} in the parent \
             pipeline",
            self.names.join("/"),
            if self.below { "/" } else { "" }
        )
    }
}

/// What a pipeline has received, compared with the share whose token a job presents.
enum Holds {
    /// The whole share.
    All,
    /// Nothing, or only the images of a share that also contains files.
    Incomplete,
    /// Another share.
    Another,
    /// The whole share, but its images or its files have expired since.
    Expired,
}

/// Why nothing was shared or received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The request or the token is malformed.
    Invalid(String),
    /// The job may not share, or its pipeline may not receive the share.
    Denied(String),
    /// The pipeline received the share, but the images or the files have expired since.
    Expired(String),
    /// The pipeline that shares does not have the paths or the images, or the pipeline that
    /// receives already has its own file or image under one of these names.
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

impl From<held::Refused> for Refused {
    fn from(r: held::Refused) -> Self {
        match r {
            held::Refused::Conflict(why) => Refused::Conflict(why),
            held::Refused::HandingOver => Refused::HandingOver,
        }
    }
}

impl Row {
    /// Whether the pipeline of job `ci`, which `source` started, may receive the share. An error is
    /// the reason why not.
    fn admits(&self, ci: &CiClaims, source: Option<&str>) -> std::result::Result<(), String> {
        let (needed, who) = match &self.target {
            Some(branch) => {
                if ci.ref_type != Some(RefType::Branch) || ci.git_ref != *branch {
                    return Err(format!(
                        "only a pipeline of the branch {branch:?} can receive this share"
                    ));
                }
                let Some(protected) = self.protected else {
                    return Err(format!(
                        "an earlier release of the registry made this share, without recording \
                         whether the branch {:?} is protected: share the files again",
                        self.git_ref
                    ));
                };
                if protected != ci.protected && !self.any_protection {
                    let level = |protected| match protected {
                        true => "protected",
                        false => "not protected",
                    };
                    return Err(format!(
                        "both branches must be protected in GitLab, or neither: the branch {:?}, \
                         which shared, is {}, and {branch:?} is {}. Give both branches the same \
                         protection, or set `protection = \"any\"` in the hub's share rule. Then \
                         share the files again from a new pipeline",
                        self.git_ref,
                        level(protected),
                        level(ci.protected)
                    ));
                }
                (
                    "push",
                    format!("the pipeline started by a push to {branch:?}"),
                )
            }
            None => {
                if ci.ref_type != Some(self.ref_type) || ci.git_ref != self.git_ref {
                    let kind = match self.ref_type {
                        RefType::Branch => "branch",
                        RefType::Tag => "tag",
                    };
                    return Err(format!(
                        "only a child pipeline of the {kind} {:?} can receive this share",
                        self.git_ref
                    ));
                }
                (
                    "parent_pipeline",
                    "a child pipeline started by a trigger job".to_string(),
                )
            }
        };
        if !real_commit(&self.sha) || ci.sha.as_deref() != Some(&self.sha) {
            return Err(format!(
                "only a pipeline of commit {} can receive this share",
                self.sha
            ));
        }
        match source {
            Some(source) if source == needed => Ok(()),
            Some(source) => Err(format!(
                "only {who} can receive this share: GitLab says that {source:?} started this \
                 pipeline"
            )),
            None => Err(format!(
                "only {who} can receive this share, and the registry was not told what started \
                 this pipeline: the relay or the hub may be too old, or GitLab did not tell the \
                 relay what started the pipeline or whether its branch is protected"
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

/// The names of the images that the pipeline of `images` received.
pub(super) fn received(images: Option<Images<'_>>, now: u64) -> Result<Vec<String>> {
    let held = match images {
        Some(i) => i.store.received_images(i.prefix, now)?,
        None => None,
    };
    Ok(held.map_or(Vec::new(), |h| {
        h.images.into_iter().map(|i| i.name).collect()
    }))
}

/// The space of `owner`'s pipeline.
fn space_of(owner: &DirOwner) -> Directory {
    Directory::Space {
        gitlab: owner.gitlab.clone(),
        project_id: owner.project_id,
        pipeline: owner.pipeline,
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
    /// one branch. A path that is the name of one of the pipeline's `images` shares this image.
    /// The share lasts [`exports::EXPORT_TTL`].
    pub fn share(
        &self,
        ci: &CiClaims,
        share: Option<&Shares>,
        (paths, target): (&[String], Option<&str>),
        images: Option<Images<'_>>,
    ) -> Result<std::result::Result<Shared, Refused>> {
        let targets = share.map(|h| h.to.as_slice()).unwrap_or_default();
        if targets.is_empty() {
            return denied(
                "this job may not share files: no share rule of the hub allows it. The rule's \
                 `issuer` must match the job's name, and its `from` must match the job's branch. If \
                 the rule's subject or route sets `protected`, the branch must have this status in \
                 GitLab. The job cannot share either if GitLab did not say whether its branch is \
                 protected",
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
                return Ok(Err(Refused::Invalid(format!(
                    "name the branch to share with (`vk-agent share --to`): one of {targets:?}"
                ))));
            }
        };
        if ci.ref_type != Some(RefType::Branch) {
            return denied(
                "this job may not share files with the pipeline that a push starts: the relay did \
                 not confirm that the job runs on a branch",
            );
        }
        let with = With::Pushed {
            branch: target,
            any_protection: share.is_some_and(|s| s.any_protection.iter().any(|t| t == target)),
        };
        self.share_with(ci, &with, paths, images)
    }

    /// Share `paths` with the child pipelines of job `ci`'s pipeline, as [`Artifacts::share`] does.
    /// `write` is the path of the space that these pipelines can write. With `write`, `paths` may
    /// be empty, and the share expires no later than the space is due to expire when the job runs
    /// `share`.
    pub fn share_with_children(
        &self,
        ci: &CiClaims,
        (paths, write): (&[String], Option<&str>),
        images: Option<Images<'_>>,
    ) -> Result<std::result::Result<Shared, Refused>> {
        if let Some(path) = write {
            // `*` would match any name where the path of a grant is compared.
            let valid = |n: &[String]| {
                (1..=MAX_DEPTH as usize).contains(&n.len())
                    && !n.iter().any(|n| n == ".." || n == "*")
            };
            if !names(path).is_ok_and(|n| valid(&n)) {
                return Ok(Err(Refused::Invalid(format!(
                    "{path:?}: the path that child pipelines can write must be below pipeline/, \
                     at most {MAX_DEPTH} levels deep, without `..` or `*`, and not pipeline/ itself"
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
            return denied(
                "this job may not share files: the relay did not confirm the job's branch or tag, \
                 or did not report its commit",
            );
        };
        let (target, any_protection, write) = match with {
            With::Pushed {
                branch,
                any_protection,
            } => (Some(*branch), *any_protection, None),
            With::Children { write } => (None, false, *write),
        };
        let mut paths = match chosen(paths) {
            Some(paths) if paths.is_empty() && write.is_some() => paths,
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
        let named = match self.images_among(&owner, &mut paths, images)? {
            Ok(named) => named,
            Err(r) => return Ok(Err(r)),
        };
        // Images are checked and synced before sealing: a share refused or stopped here leaves
        // nothing behind, and a retry starts again.
        let images = match images.filter(|_| !named.is_empty()) {
            Some(i) => {
                let stop = || self.handing_over();
                match i.store.shareable_images(i.prefix, &named, &stop)? {
                    Ok(ready) => Some((i.prefix, ready)),
                    Err(r) => return Ok(Err(r.into())),
                }
            }
            None => None,
        };
        let sealed = match paths.is_empty() {
            true => None,
            false => match self.seal_paths(ci, &joined(&paths))? {
                Ok(sealed) => Some(sealed),
                Err(r) => return Ok(Err(r.into())),
            },
        };
        // Keep only the outermost paths: the others are below them.
        paths.dedup_by(|path, kept| path.starts_with(kept));
        let kind = kind_of(target.is_none(), images.is_some());
        let (token, key) = handles::mint(kind, &owner)?;
        let now = vk_peer::now_secs();
        let (export, tree, expires) = match sealed {
            Some(s) => (s.id, s.tree, s.expires),
            None => {
                let expires = now.saturating_add(exports::EXPORT_TTL);
                (String::new(), String::new(), expires)
            }
        };
        // A write extends the life of the space. A share that lets the child pipelines write
        // expires no later than the space is due to expire now: they cannot extend its life after
        // that.
        let expires = match write {
            Some(_) => match self.current(&space_of(&owner))? {
                Some((_, record)) => match record.retention {
                    Retention::Expires(at) => expires.min(at),
                    Retention::Keep => bail!("the space of a pipeline has no expiry"),
                },
                None => expires,
            },
            None => expires,
        };
        let images = match images {
            Some((prefix, ready)) => {
                ready.keep((&key, !paths.is_empty(), expires))?;
                Some(prefix.to_string())
            }
            None => None,
        };
        let _lock = self.lock_handles(&KIND, &owner)?;
        let mut rows = self.live_shares(&owner)?;
        rows.push(serde_json::to_value(Row {
            key,
            ref_type,
            git_ref: ci.git_ref.clone(),
            job_id: ci.job_id,
            job_name: ci.job_name.clone(),
            target: target.map(str::to_string),
            protected: target.map(|_| ci.protected),
            any_protection,
            write: write.map(str::to_string),
            sha: sha.to_string(),
            export,
            tree,
            paths: joined(&paths),
            images,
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

    /// Remove from `paths` the names of images of the pipeline, and return these names. Refused if
    /// one of them is also a file or a directory of the space. Without `images`, refused if a
    /// name that could be an image's is not in the space.
    fn images_among(
        &self,
        owner: &DirOwner,
        paths: &mut Vec<Vec<String>>,
        images: Option<Images<'_>>,
    ) -> Result<std::result::Result<Vec<String>, Refused>> {
        let space = self.current(&space_of(owner))?.map(|(_, r)| r.current);
        let mut named = Vec::new();
        for path in paths.iter() {
            let [name] = path.as_slice() else {
                continue;
            };
            if !vk_hub_proto::token::valid_component(name) {
                continue;
            }
            let is_image = match images {
                Some(i) => Some(i.store.has_image(i.prefix, name)?),
                None => None,
            };
            if is_image == Some(false) {
                continue;
            }
            let is_path = match &space {
                Some(space) => self.entry_at(space, path)?.is_some(),
                None => false,
            };
            match (is_image, is_path) {
                (Some(_), false) => named.push(name.clone()),
                (Some(_), true) => {
                    return Ok(Err(Refused::Invalid(format!(
                        "pipeline/{name} is both an image and a file or directory of the pipeline. \
                         To share the content of the directory, name the paths below it. To share \
                         the image, first remove the file or directory"
                    ))));
                }
                (None, false) => {
                    return Ok(Err(Refused::Conflict(format!(
                        "pipeline/{name} does not exist in the pipeline's files. If it is an \
                         image, it cannot be shared: {NO_IMAGES}"
                    ))));
                }
                (None, true) => {}
            }
        }
        paths.retain(|p| !matches!(p.as_slice(), [name] if named.contains(name)));
        Ok(Ok(named))
    }

    /// The rows of the live shares made by `owner`'s pipeline.
    fn live_shares(&self, owner: &DirOwner) -> Result<Vec<handles::Row>> {
        let now = vk_peer::now_secs();
        let mut rows = self.read_handles(&KIND, owner)?;
        rows.retain(|r| handles::expires_of(r) > now);
        Ok(rows)
    }

    /// Receive the share of `token` for job `ci`'s pipeline, which `source` started, if this
    /// pipeline may receive it. `images` says where the pipeline's images are. If the pipeline
    /// already received the share, there is nothing to do.
    ///
    /// This takes up to five durable steps, one request of the pipeline at a time:
    /// 1. The pipeline's receipt names the share, so the pipeline can receive no other share.
    /// 2. The share names the pipeline. No other pipeline can then receive the share, or, for a
    ///    share with child pipelines, at most [`MAX_CHILDREN`] can.
    /// 3. The images are recorded as the pipeline's, all at once.
    /// 4. The paths are added to the space, with the record of where they came from.
    /// 5. For a share that contains images, or neither images nor files, the pipeline's receipt
    ///    records that the pipeline received the whole share. If this write fails, the request
    ///    still succeeds, and the next one tries again.
    ///
    /// If a request is interrupted, or stops because the registry hands over to an update, the
    /// next one that presents the token finishes the work. A share refused at step 1 can still go
    /// to another pipeline, and a pipeline refused at step 2 can still receive another share. If
    /// step 4 is refused, step 3 is undone.
    ///
    /// Without `writes`, only a share that the pipeline already received is accepted.
    pub fn receive(
        &self,
        token: &str,
        (ci, source): (&CiClaims, Option<&str>),
        images: Option<Images<'_>>,
        (now, writes): (u64, bool),
    ) -> Result<std::result::Result<(), Refused>> {
        let gone = || denied("the share is unknown or expired");
        let another = || {
            denied("this pipeline already received another share, and can receive only one share")
        };
        let child = vk_hub_proto::token::shared_with_children(token);
        let of_images = vk_hub_proto::token::shares_images(token);
        let kind = kind_of(child, of_images);
        let Some((owner, key)) = handles::parse(kind, token) else {
            return Ok(Err(Refused::Invalid("the share token is malformed".into())));
        };
        if of_images && images.is_none() {
            return denied(format!(
                "this share contains images, and the pipeline cannot receive them: {NO_IMAGES}"
            ));
        }
        let own = owner_of(ci);
        let space = space_of(&own);
        let state = || self.held_of(&own, images, (&key, of_images), now);
        match state()? {
            Holds::All => {
                if let Some(i) = images.filter(|_| of_images && writes)
                    && let Ok(_writing) = self.writing()
                    && let Err(e) = i.store.renew_received(i.prefix, now)
                {
                    // The images can still be used until they expire. Later requests try again.
                    eprintln!(
                        "vk-registry: artifacts: the lifetime of the images received by pipeline \
                         {} (project {}) is not extended: {e:#}",
                        ci.pipeline, ci.project_id
                    );
                }
                if of_images && writes {
                    self.note_received(&own, (&owner, &key), false, now);
                }
                return Ok(Ok(()));
            }
            Holds::Another => return another(),
            Holds::Expired | Holds::Incomplete => {}
        }
        // Another request may have received a share while this one waited for the lock. It may also
        // have received the share after this request read the images and before it read the files,
        // which looks like [`Holds::Expired`].
        let _turn = self.sharing.take(&own);
        match state()? {
            Holds::All => return Ok(Ok(())),
            Holds::Another => return another(),
            Holds::Expired => {
                return Ok(Err(Refused::Expired(
                    "this pipeline received the share, but the shared images or files have expired \
                     since"
                        .into(),
                )));
            }
            Holds::Incomplete => {}
        }
        let Some((_, _, row)) = self.handle_row::<Row>(kind, token, now)? else {
            return gone();
        };
        if owner.gitlab != ci.gitlab || owner.project_id != ci.project_id {
            return denied("the share belongs to another project");
        }
        if owner == own {
            return denied("this pipeline made the share, so it cannot receive the share");
        }
        if let Err(why) = row.admits(ci, source) {
            return denied(why);
        }
        if !writes {
            return Ok(Err(Refused::ReadOnly));
        }
        // Read what the share contains before the pipeline chooses it.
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
                    true => format!(
                        "{MAX_CHILDREN} child pipelines already received this share, the maximum. \
                         Retry the job that shares, then the trigger job, to use a new share"
                    ),
                    false => "another pipeline already received this share".to_string(),
                });
            }
            if let Some((to, held)) = &held {
                let stop = || self.handing_over();
                match to.store.receive_images(to.prefix, held, now, &stop)? {
                    Ok(()) => {}
                    Err(held::Refused::Conflict(why)) => {
                        return Ok(Err(Refused::Conflict(format!(
                            "the share cannot be received: {why}"
                        ))));
                    }
                    Err(r) => return Ok(Err(r.into())),
                }
            }
        }
        let shared: Vec<&str> = (held.iter())
            .flat_map(|(_, h)| h.images.iter().map(|i| i.name.as_str()))
            .chain(row.paths.iter().map(String::as_str))
            .collect();
        let empty = export.is_none() && held.is_none();
        let received = || {
            eprintln!(
                "vk-registry: artifacts: job {} of pipeline {} (project {}, ref {:?}) received \
                 {shared:?} from pipeline {} (ref {:?})",
                ci.job_id, ci.pipeline, ci.project_id, ci.git_ref, owner.pipeline, row.git_ref
            );
            if of_images || empty {
                self.note_received(&own, (&owner, &key), empty, now);
            }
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
                    ticket: key.clone(),
                    source_pipeline: owner.pipeline,
                    redeeming_pipeline: ci.pipeline,
                },
                from_parent: child,
                paths: row.paths.clone(),
            },
            export,
            expires: row.expires,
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
        // During a hand-over the images stay: the next request adds the files.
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

    /// What pipeline `own`, whose images are in `images`, received, compared with the share `key`.
    /// `of_images` says whether this share contains images.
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
            (None, _) => match self.noted(own, now)? {
                Some(noted) if noted.empty && noted.key != key => Ok(Holds::Another),
                Some(noted) if noted.empty => {
                    let file = self.handles_file(&RECEIPTS, own).display().to_string();
                    self.settle_receipt((file, noted.key), |a, _| {
                        let _lock = a.lock_handles(&RECEIPTS, own)?;
                        a.settle_handles(&RECEIPTS, own, true)
                    })?;
                    Ok(Holds::All)
                }
                Some(noted) if of_images && noted.key == key => Ok(Holds::Expired),
                _ => Ok(Holds::Incomplete),
            },
        }
    }

    /// The receipt of pipeline `own`, if it says that the pipeline received everything in the share
    /// it names.
    fn noted(&self, own: &DirOwner, now: u64) -> Result<Option<Receipt>> {
        let rows = self.read_handles(&RECEIPTS, own)?;
        Ok((rows.into_iter())
            .filter(|r| handles::expires_of(r) > now)
            .filter_map(|r| serde_json::from_value::<Receipt>(r).ok())
            .find(|r| r.received))
    }

    /// Record in the receipt of pipeline `own` that it received everything in the share `key` of
    /// pipeline `source`. Once the files have expired, or the images of a share without files, only
    /// this receipt shows that the pipeline received the share. For an `empty` share, with neither
    /// files nor images, nothing else ever shows it. A process does this once for each receipt. If
    /// it fails, the pipeline can still use what it received, and the next request that presents
    /// the token tries again.
    fn note_received(
        &self,
        own: &DirOwner,
        (source, key): (&DirOwner, &str),
        empty: bool,
        now: u64,
    ) {
        let file = self.handles_file(&RECEIPTS, own).display().to_string();
        let note = |a: &Self, _: &str| {
            let _lock = a.lock_handles(&RECEIPTS, own)?;
            if a.noted(own, now)?.is_some_and(|r| r.key == key) {
                // The write that recorded it may have failed before its sync.
                return a.settle_handles(&RECEIPTS, own, true);
            }
            let receipt = Receipt {
                key: key.to_string(),
                source_pipeline: source.pipeline,
                created: now,
                expires: now.saturating_add(RECEIPT_TTL),
                received: true,
                empty,
            };
            a.write_handles(&RECEIPTS, own, &[serde_json::to_value(receipt)?])
        };
        let Ok(_writing) = self.writing() else {
            return;
        };
        if let Err(e) = self.settle_receipt((file, key.to_string()), note) {
            eprintln!(
                "vk-registry: artifacts: cannot record that pipeline {} (project {}) received a \
                 share: {e:#}",
                own.pipeline, own.project_id
            );
        }
    }

    /// [`Artifacts::settle_receipt`] for the images that a pipeline received from the share `key`.
    fn settle_images(&self, images: Images<'_>, key: &str) -> Result<()> {
        let repository = format!("{}/{}", vk_hub_proto::token::HELD_REPO, images.prefix);
        self.settle_receipt((repository, key.to_string()), |_, _| {
            images.store.sync_received(images.prefix)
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
            empty: false,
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

    /// Make durable, with `sync`, the record of what a pipeline received: the write of this record
    /// may have failed before its sync. `known` identifies the record in [`Durable`]. A process
    /// does this once for each record.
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

    /// Give the share `key` of pipeline `owner` to the pipeline of job `ci`, durably. Return
    /// `true` if that pipeline has the share, from this call or an earlier one, and `false` if
    /// another pipeline has it, if [`MAX_CHILDREN`] other pipelines have it for a share with child
    /// pipelines, or if the share no longer exists. Call this with [`Artifacts::writing`] held.
    fn give(&self, owner: &DirOwner, key: &str, ci: &CiClaims, now: u64) -> Result<bool> {
        let _lock = self.lock_handles(&KIND, owner)?;
        let mut rows = self.read_handles(&KIND, owner)?;
        let Some(kept) = rows.iter_mut().find(|r| handles::key_of(r) == key) else {
            return Ok(false);
        };
        let mut row: Row = serde_json::from_value(kept.clone())?;
        if row.received.iter().any(|r| r.pipeline == ci.pipeline) {
            // The write that recorded it may have failed before its sync.
            self.settle_handles(&KIND, owner, true)?;
            return Ok(true);
        }
        let most = match row.target {
            Some(_) => 1,
            None => MAX_CHILDREN,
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

    /// The path of its parent's space that the share of `token` lets job `ci` write at `now`. The
    /// job's pipeline must have received the share ([`Artifacts::receive`]). The caller checks the
    /// expiry again when it writes.
    pub fn lent(
        &self,
        token: &str,
        ci: &CiClaims,
        now: u64,
    ) -> Result<std::result::Result<Lent, Refused>> {
        let no_write = || {
            denied(
                "this share does not let the pipeline write in parent/. To allow it, the job that \
                 shares must run `vk-agent share --to child --write pipeline/<path>`",
            )
        };
        if !vk_hub_proto::token::shared_with_children(token) {
            return no_write();
        }
        let kind = kind_of(true, vk_hub_proto::token::shares_images(token));
        let Some((owner, key, row)) = self.handle_row::<Row>(kind, token, now)? else {
            return Ok(Err(Refused::Expired(
                "parent/ can no longer be used: the share of the parent pipeline has expired"
                    .into(),
            )));
        };
        let ours = owner.gitlab == ci.gitlab
            && owner.project_id == ci.project_id
            && row.received.iter().any(|r| r.pipeline == ci.pipeline);
        if !ours {
            return denied("this pipeline did not receive the share, so it cannot use parent/");
        }
        let Some(write) = row.write else {
            return no_write();
        };
        Ok(Ok(Lent {
            names: names(&write)?,
            below: write.ends_with('/'),
            expires: row.expires,
            share: format!("{} of job {}", key.get(..8).unwrap_or(&key), row.job_id),
            parent: owner,
        }))
    }

    /// Read the export of `handed` again, once the receiving space is locked. Return `None` if
    /// the share or the export has expired at `now`.
    pub(super) fn handed_export(&self, handed: &Handed, now: u64) -> Result<Option<Export>> {
        let was = &handed.export;
        let found = self.export(&export_of(&was.owner, &was.id))?;
        Ok(found.filter(|e| {
            handed.expires > now
                && e.expires > now
                && e.tree.digest == was.tree.digest
                && e.owner == was.owner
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
