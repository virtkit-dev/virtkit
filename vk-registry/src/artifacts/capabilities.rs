//! Capability URLs let machines without job tokens read files at `/c/<handle>/<path>`.
//!
//! The handle names the tree the job could read at mint time. Links stay within that tree.
//! Access lasts at most 24 hours, bounded by export expiry or publication history. Each
//! read requires a live export or a published directory ([`Origin`]) and any delegation
//! the job needed. The minting pipeline or a maintenance key can revoke the capability.
//! Only the handle's hash is stored ([`super::handles`]).

use anyhow::Result;
use serde::{Deserialize, Serialize};
use vk_hub_proto::token::CiClaims;

use super::dirs::{Directory, Resolved};
use super::handles::{self, Kind};
use super::objects::{DirOwner, ObjectRef};
use super::{Artifacts, WriteRefused};

/// Where a capability's holder reads: `/c/<handle>/<path>`.
pub const PREFIX: &str = "/c/";

/// The longest a capability lasts.
pub const MAX_TTL: u64 = 24 * 3600;

/// How long one lasts when its job does not say.
pub const DEFAULT_TTL: u64 = 3600;

/// The most live capabilities one pipeline holds.
pub const MAX_PER_PIPELINE: usize = 256;

/// The most reads through capabilities resolved at once: they take no credential, and each
/// holds a thread and the store's lock while its handle and path are looked up.
pub const MAX_READS: usize = 16;

const KIND: Kind = Kind {
    dir: "capabilities",
    prefix: "vkc_",
    longest: MAX_TTL,
};

/// A capability, as kept. A row holding a field this registry does not know is one a later
/// release wrote, perhaps to restrict it: it is not read as a capability.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    /// The sha256 of its handle.
    key: String,
    /// The tree it reads: its digest, size and media type.
    tree: String,
    size: u64,
    media_type: String,
    /// What the job named, for the record.
    source: String,
    /// Where the tree was read, and through whose delegation, if it took one.
    origin: Origin,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    delegation: Option<Lent>,
    /// The job that minted it.
    job_id: u64,
    created: u64,
    expires: u64,
}

/// Where a capability's tree was read: it reads only while that is still there.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum Origin {
    /// An export of pipeline `pipeline`, of the minting pipeline's project: while it lives.
    Export { pipeline: u64, id: String },
    /// `path` of the publication directory `<root>:<top>`: while it leads to a directory
    /// there. What the directory holds may change, files pruned or replaced, and the
    /// capability goes on reading the tree it names; once the directory itself is removed,
    /// as a maintenance key does to withdraw it, it reads nothing.
    Publish {
        root: String,
        top: String,
        path: String,
    },
}

/// The delegation a capability's job needed to read its source: of pipeline `pipeline`, kept
/// by `key`. Revoked or expired, the capability reads nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lent {
    pub pipeline: u64,
    pub key: String,
}

/// A capability just minted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Minted {
    /// The handle: a secret, given once.
    pub handle: String,
    pub expires: u64,
}

/// Why no capability was minted or revoked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Malformed.
    Invalid(String),
    /// Not the job's to ask.
    Denied(String),
    /// The pipeline holds [`MAX_PER_PIPELINE`] already.
    TooMany,
    HandingOver,
}

/// Whose capabilities a maintenance key revokes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Whose {
    /// The one a handle names.
    Handle(String),
    /// Every one of a pipeline, or of a whole project with no pipeline.
    Project {
        gitlab: String,
        project_id: u64,
        pipeline: Option<u64>,
    },
}

fn owner_of(ci: &CiClaims) -> DirOwner {
    DirOwner {
        gitlab: ci.gitlab.clone(),
        project_id: ci.project_id,
        pipeline: ci.pipeline,
    }
}

/// Whether a handle may be a capability's, by its shape alone: what is not takes no lookup.
pub fn well_formed(handle: &str) -> bool {
    handles::parse(&KIND, handle).is_some()
}

impl Artifacts {
    /// Mint a capability of job `ci`'s pipeline reading `tree`, which the job named as
    /// `source` and reads wholly at `origin`, through the delegation `lent` if it took one,
    /// for `ttl` seconds ([`DEFAULT_TTL`] when not given, at most [`MAX_TTL`]) from `now`,
    /// and no later than `until`, while its source keeps the tree.
    pub fn mint_capability(
        &self,
        ci: &CiClaims,
        (tree, source): (&ObjectRef, &str),
        (origin, lent): (Origin, Option<Lent>),
        ttl: Option<u64>,
        (now, until): (u64, u64),
    ) -> Result<std::result::Result<Minted, Refused>> {
        let ttl = match ttl {
            None => DEFAULT_TTL,
            Some(0) => return Ok(Err(Refused::Invalid("ttl: at least a second".into()))),
            Some(t) if t > MAX_TTL => {
                return Ok(Err(Refused::Invalid(format!(
                    "ttl: a capability lasts at most {} hours",
                    MAX_TTL / 3600
                ))));
            }
            Some(t) => t,
        };
        let expires = now.saturating_add(ttl).min(until);
        if expires <= now {
            return Ok(Err(Refused::Denied(format!("{source} is expiring"))));
        }
        let owner = owner_of(ci);
        let _writing = match self.writing() {
            Ok(w) => w,
            Err(WriteRefused::HandingOver) => return Ok(Err(Refused::HandingOver)),
            Err(e) => return Err(e.into()),
        };
        let (handle, key) = handles::mint(&KIND, &owner)?;
        let _lock = self.lock_handles(&KIND, &owner)?;
        let mut rows = self.read_handles(&KIND, &owner)?;
        rows.retain(|r| handles::expires_of(r) > now);
        if rows.len() >= MAX_PER_PIPELINE {
            return Ok(Err(Refused::TooMany));
        }
        rows.push(serde_json::to_value(Row {
            key,
            tree: tree.digest.clone(),
            size: tree.size,
            media_type: tree.media_type.clone(),
            source: source.to_string(),
            origin,
            delegation: lent,
            job_id: ci.job_id,
            created: now,
            expires,
        })?);
        self.write_handles(&KIND, &owner, &rows)?;
        Ok(Ok(Minted { handle, expires }))
    }

    /// The tree the capability `handle` reads at `now`: none for one unknown, revoked or
    /// expired, or whose source is no longer there ([`Origin`], [`Lent`]). The caller holds
    /// the store lock shared.
    pub fn capability(&self, handle: &str, now: u64) -> Result<Option<ObjectRef>> {
        let Some((owner, _, row)) = self.handle_row::<Row>(&KIND, handle, now)? else {
            return Ok(None);
        };
        let there = match &row.origin {
            Origin::Export { pipeline, id } => {
                let dir = Directory::Export {
                    gitlab: owner.gitlab.clone(),
                    project_id: owner.project_id,
                    pipeline: *pipeline,
                    id: id.clone(),
                };
                self.export(&dir)?.is_some_and(|e| e.expires > now)
            }
            Origin::Publish { root, top, path } => {
                let dir = Directory::Publish {
                    root: root.clone(),
                    top: top.clone(),
                };
                match self.current(&dir)? {
                    Some((_, record)) => matches!(
                        self.resolve(&record.current, path)?,
                        Some((Resolved::Dir(_), _))
                    ),
                    None => false,
                }
            }
        };
        let lent = match &row.delegation {
            Some(lent) => {
                let parent = DirOwner {
                    pipeline: lent.pipeline,
                    ..owner
                };
                self.delegation_stands(&parent, &lent.key, now)?
            }
            None => true,
        };
        Ok((there && lent).then_some(ObjectRef {
            media_type: row.media_type,
            digest: row.tree,
            size: row.size,
        }))
    }

    /// Revoke the capability `handle` names, or every one of the pipeline when `None`, for a
    /// job of `ci`, which must be of the pipeline that minted them. How many were live.
    pub fn revoke_capabilities(
        &self,
        handle: Option<&str>,
        ci: &CiClaims,
        now: u64,
    ) -> Result<std::result::Result<usize, Refused>> {
        let owner = owner_of(ci);
        let key = match handle.map(|h| handles::parse(&KIND, h)) {
            None => None,
            Some(None) => return Ok(Err(Refused::Invalid("not a capability's handle".into()))),
            Some(Some((of, _))) if of != owner => {
                return Ok(Err(Refused::Denied(
                    "only the pipeline that minted a capability revokes it".into(),
                )));
            }
            Some(Some((_, key))) => Some(key),
        };
        self.revoke_of(&owner, key.as_deref(), now)
    }

    /// Revoke the capabilities `whose` names, whichever pipeline minted them, for a
    /// maintenance key. How many were live.
    pub fn revoke_capabilities_of(
        &self,
        whose: &Whose,
        now: u64,
    ) -> Result<std::result::Result<usize, Refused>> {
        let invalid = |why: &str| Ok(Err(Refused::Invalid(why.into())));
        let (gitlab, project_id, pipeline) = match whose {
            Whose::Handle(handle) => {
                let Some((owner, key)) = handles::parse(&KIND, handle) else {
                    return invalid("not a capability's handle");
                };
                return self.revoke_of(&owner, Some(&key), now);
            }
            Whose::Project {
                gitlab,
                project_id,
                pipeline,
            } => (gitlab, *project_id, *pipeline),
        };
        if !vk_hub_proto::valid_id(gitlab) || project_id == 0 || pipeline == Some(0) {
            return invalid("not an instance's ID with a project's, and a pipeline's if any");
        }
        let pipelines = match pipeline {
            Some(pipeline) => vec![pipeline],
            None => self.handle_owners(&KIND, gitlab, project_id)?,
        };
        let mut revoked = 0;
        for pipeline in pipelines {
            let owner = DirOwner {
                gitlab: gitlab.clone(),
                project_id,
                pipeline,
            };
            match self.revoke_of(&owner, None, now)? {
                Ok(n) => revoked += n,
                Err(r) => return Ok(Err(r)),
            }
        }
        // A previous revocation may have removed a pipeline file without syncing the
        // directory. The project scan misses that file, so sync before acknowledging.
        if pipeline.is_none() {
            self.settle_handle_files(&KIND, gitlab, project_id)?;
        }
        Ok(Ok(revoked))
    }

    /// Revoke `owner`'s capability kept by `key`, or all of them with `None`. How many were
    /// live. What is gone already is made durably so before it is said to be: an earlier
    /// revocation may have failed before its sync.
    fn revoke_of(
        &self,
        owner: &DirOwner,
        key: Option<&str>,
        now: u64,
    ) -> Result<std::result::Result<usize, Refused>> {
        let _writing = match self.writing() {
            Ok(w) => w,
            Err(WriteRefused::HandingOver) => return Ok(Err(Refused::HandingOver)),
            Err(e) => return Err(e.into()),
        };
        let _lock = self.lock_handles(&KIND, owner)?;
        let mut rows = self.read_handles(&KIND, owner)?;
        let before = rows.len();
        let mut revoked = 0;
        rows.retain(|r| {
            let kept = key.is_some_and(|key| handles::key_of(r) != key);
            revoked += usize::from(!kept && handles::expires_of(r) > now);
            kept
        });
        match rows.len() < before {
            true => self.write_handles(&KIND, owner, &rows)?,
            false => self.settle_handles(&KIND, owner, !rows.is_empty())?,
        }
        Ok(Ok(revoked))
    }

    /// Drop the capabilities expired at `now`. How many went.
    pub(super) fn sweep_capabilities(&self, now: u64) -> Result<usize> {
        self.sweep_handles(&KIND, now)
    }
}

/// The answer headers that keep a capability's URL where it was sent: no referrer names it
/// and no cache keeps what it served.
pub fn private<B>(resp: &mut hyper::Response<B>) {
    let headers = resp.headers_mut();
    headers.insert(
        hyper::header::REFERRER_POLICY,
        hyper::header::HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        hyper::header::CACHE_CONTROL,
        hyper::header::HeaderValue::from_static("private, no-store"),
    );
}

/// Whether the raw request path `raw` is a capability URL's: it starts with [`PREFIX`]
/// itself, encoded in no way. Routing, logs and privacy headers all go by it.
pub fn is_path(raw: &str) -> bool {
    raw.starts_with(PREFIX)
}

/// Redact the capability handle from logs. The handle alone grants access.
/// Keep the suffix only after a well-formed handle so no segment the router
/// could treat as a handle reaches the log.
pub fn logged(path: &str) -> std::borrow::Cow<'_, str> {
    match path.strip_prefix(PREFIX) {
        Some(rest) => match rest.split_once('/') {
            Some((handle, below)) if well_formed(handle) => format!("{PREFIX}…/{below}").into(),
            _ => format!("{PREFIX}…").into(),
        },
        None => path.into(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::batch::tests::{add, grant, job, open, remove, run, spec_at, top, upload};
    use super::super::delegations::Ask;
    use super::super::durable::log;
    use super::super::exports::tests::put;
    use super::*;

    /// A handle of the right shape, `vkc_<instance>_1_2_<secret>`.
    pub(crate) fn a_handle() -> String {
        format!("vkc_{}_1_2_{}", "a".repeat(32), "b".repeat(64))
    }

    #[test]
    fn a_log_never_names_a_handle() {
        let h = a_handle();
        assert_eq!(logged(&format!("/c/{h}/a/b.iso")), "/c/…/a/b.iso");
        assert_eq!(logged(&format!("/c/{h}")), "/c/…");
        // Nothing after a segment routing would not take as a handle, nor the segment.
        assert_eq!(logged(&format!("/c//{h}/x")), "/c/…");
        assert_eq!(logged("/c/vkc_secret/a/b.iso"), "/c/…");
        assert_eq!(logged("/v2/"), "/v2/");
    }

    /// An export of `out/` of `ci`'s pipeline's space, lasting `ttl`: its tree, and where a
    /// capability reads it.
    fn sealed(a: &Artifacts, ci: &CiClaims, ttl: Option<u64>) -> (ObjectRef, Origin, u64) {
        put(a, ci, &[("out/a.iso", b"the image")]);
        let sealed = a.seal(ci, "out", ttl).unwrap().unwrap();
        let dir = Directory::Export {
            gitlab: ci.gitlab.clone(),
            project_id: ci.project_id,
            pipeline: ci.pipeline,
            id: sealed.id.clone(),
        };
        let export = a.export(&dir).unwrap().unwrap();
        let origin = Origin::Export {
            pipeline: ci.pipeline,
            id: sealed.id,
        };
        (export.tree, origin, export.expires)
    }

    /// A capability lasts as asked, a day at most and no longer than its source keeps the
    /// tree; it reads until then, or until its pipeline revokes it, or a maintenance key.
    #[test]
    fn a_capability_expires_with_its_source_and_is_revoked_by_its_pipeline() {
        let a = open("capabilities");
        let (ci, other) = (job(100, "main", true), job(200, "main", false));
        let now = vk_peer::now_secs();
        let (tree, origin, _) = sealed(&a, &ci, Some(30 * 86_400));
        let mint_at = |ttl, (now, until)| {
            a.mint_capability(
                &ci,
                (&tree, "export:x/"),
                (origin.clone(), None),
                ttl,
                (now, until),
            )
        };
        let mint = |ttl, until| mint_at(ttl, (now, until));
        let far = now + 30 * 86_400;
        assert_eq!(mint(None, far).unwrap().unwrap().expires, now + DEFAULT_TTL);
        assert_eq!(
            mint(Some(MAX_TTL), far).unwrap().unwrap().expires,
            now + MAX_TTL
        );
        assert_eq!(
            mint(Some(MAX_TTL), now + 60).unwrap().unwrap().expires,
            now + 60
        );
        for (ttl, until) in [(Some(0), far), (Some(MAX_TTL + 1), far)] {
            assert!(matches!(
                mint(ttl, until).unwrap(),
                Err(Refused::Invalid(_))
            ));
        }
        assert!(matches!(mint(None, now).unwrap(), Err(Refused::Denied(_))));
        let made = mint(Some(600), far).unwrap().unwrap();
        assert!(made.handle.starts_with("vkc_") && well_formed(&made.handle));
        assert!(!well_formed("vkc_x") && !well_formed(""));
        assert_eq!(
            a.capability(&made.handle, now + 599).unwrap(),
            Some(tree.clone())
        );
        assert_eq!(a.capability(&made.handle, now + 600).unwrap(), None);
        assert_eq!(a.capability("vkc_x", now).unwrap(), None);
        // Another pipeline revokes none of them; its own does, one or all.
        assert!(matches!(
            a.revoke_capabilities(Some(&made.handle), &other, now)
                .unwrap(),
            Err(Refused::Denied(_))
        ));
        assert_eq!(a.revoke_capabilities(None, &other, now).unwrap(), Ok(0));
        assert_eq!(
            a.revoke_capabilities(Some(&made.handle), &ci, now).unwrap(),
            Ok(1)
        );
        assert_eq!(a.capability(&made.handle, now).unwrap(), None);
        assert_eq!(
            a.revoke_capabilities(Some(&made.handle), &ci, now).unwrap(),
            Ok(0)
        );
        assert_eq!(a.revoke_capabilities(None, &ci, now + 61).unwrap(), Ok(2));
        // A maintenance key revokes whichever pipeline's: one by its handle, a pipeline's,
        // a project's.
        let whose = |pipeline| Whose::Project {
            gitlab: ci.gitlab.clone(),
            project_id: ci.project_id,
            pipeline,
        };
        let by_key = |whose: &Whose| a.revoke_capabilities_of(whose, now).unwrap();
        let [one, two, three] = [(); 3].map(|()| mint(None, far).unwrap().unwrap().handle);
        assert_eq!(by_key(&Whose::Handle(one.clone())), Ok(1));
        assert_eq!(a.capability(&one, now).unwrap(), None);
        assert_eq!(a.capability(&two, now).unwrap(), Some(tree.clone()));
        assert_eq!(by_key(&whose(Some(200))), Ok(0));
        assert_eq!(by_key(&whose(Some(100))), Ok(2));
        assert_eq!(a.capability(&two, now).unwrap(), None);
        let (other_tree, other_origin, _) = sealed(&a, &other, None);
        let of_other = a.mint_capability(
            &other,
            (&other_tree, "export:y/"),
            (other_origin, None),
            None,
            (now, far),
        );
        let of_other = of_other.unwrap().unwrap().handle;
        let again = mint(None, far).unwrap().unwrap().handle;
        assert_eq!(by_key(&whose(None)), Ok(2));
        for gone in [&three, &of_other, &again] {
            assert_eq!(a.capability(gone, now).unwrap(), None);
        }
        for bad in [
            Whose::Handle("vkc_x".into()),
            Whose::Project {
                gitlab: "../x".into(),
                project_id: 7,
                pipeline: None,
            },
        ] {
            assert!(matches!(by_key(&bad), Err(Refused::Invalid(_))), "{bad:?}");
        }
        // A pipeline holds so many live ones; expired ones make room.
        for _ in 0..MAX_PER_PIPELINE {
            mint(Some(60), far).unwrap().unwrap();
        }
        assert_eq!(mint(Some(60), far).unwrap(), Err(Refused::TooMany));
        let later = mint_at(None, (now + 60, far)).unwrap().unwrap();
        assert_eq!(a.capability(&later.handle, now + 60).unwrap(), Some(tree));
        assert_eq!(a.sweep_capabilities(now + 60 + DEFAULT_TTL).unwrap(), 1);
    }

    /// A capability reads while its source is there: an export until it expires, whatever
    /// the capability's own expiry says; a publication path while it is a directory, though
    /// what it holds changes, files removed, their blobs aged and collected elsewhere; what
    /// its job read through a delegation, until that is revoked. And across a restart.
    #[test]
    fn a_capability_reads_while_its_source_is_there() {
        let a = open("capability-source");
        let ci = job(100, "main", true);
        let now = vk_peer::now_secs();
        let far = now + 30 * 86_400;
        // An export that expires before the capability does.
        let mut ttl = 2;
        let (short, expires) = loop {
            let (tree, origin, expires) = sealed(&a, &ci, Some(ttl));
            let made = a.mint_capability(
                &ci,
                (&tree, "export:x/"),
                (origin, None),
                Some(600),
                (vk_peer::now_secs(), far),
            );
            let made = made.unwrap().unwrap().handle;
            if a.capability(&made, vk_peer::now_secs()).unwrap().is_some() {
                break (made, expires);
            }
            ttl *= 2;
            assert!(ttl < 120, "never read in time");
        };
        // A publication directory, and a path below it.
        let grants = [grant("release:scratch/")];
        let dir = top("scratch");
        let ops = [
            add("build/a.iso", &upload(&a, &ci, b"published, then removed")),
            add("build/b.iso", &upload(&a, &ci, b"another")),
        ];
        run(&a, &dir, "", &ci, &grants, &ops).unwrap();
        let (_, record) = a.current(&dir).unwrap().unwrap();
        let Some((Resolved::Dir(tree), _)) = a.resolve(&record.current, "build").unwrap() else {
            panic!("no directory");
        };
        let origin = Origin::Publish {
            root: "release".into(),
            top: "scratch".into(),
            path: "build".into(),
        };
        let published = a.mint_capability(
            &ci,
            (&tree, "release:scratch/build/"),
            (origin.clone(), None),
            None,
            (now, far),
        );
        let published = published.unwrap().unwrap().handle;
        // What a child read through a delegation of its parent.
        let (export_tree, export_origin, _) = sealed(&a, &ci, None);
        let Origin::Export { id, .. } = &export_origin else {
            panic!("not an export");
        };
        let ask = Ask {
            write: None,
            publish: Vec::new(),
            read: vec![format!("export:{id}")],
            ttl: None,
        };
        let lent = a.delegate(&ci, &[], &ask).unwrap().unwrap();
        let (child, parent_owner) = (job(205, "main", false), super::owner_of(&ci));
        let delegation = a.delegation(&lent.handle, &child, now).unwrap().unwrap();
        let through = a.mint_capability(
            &child,
            (&export_tree, "export:x/"),
            (
                export_origin,
                Some(Lent {
                    pipeline: parent_owner.pipeline,
                    key: delegation.key().to_string(),
                }),
            ),
            None,
            (now, far),
        );
        let through = through.unwrap().unwrap().handle;
        let reads = |a: &Artifacts, handle: &str| {
            let _shared = a.store.lock_shared().unwrap();
            a.capability(handle, vk_peer::now_secs()).unwrap()
        };
        assert_eq!(reads(&a, &published), Some(tree.clone()));
        assert_eq!(reads(&a, &through), Some(export_tree.clone()));

        // A file leaves the publication, which alone held its bytes: the capability reads
        // the tree it names all the same, every chunk of it, through a collection of what
        // has aged and a restart.
        run(&a, &dir, "", &ci, &grants, &[remove("build/a.iso")]).unwrap();
        let past = std::time::SystemTime::now() - std::time::Duration::from_secs(30 * 86_400);
        let mut aged = 0;
        for sub in ["blobs/sha256", "blobs/zstd"] {
            let Ok(entries) = std::fs::read_dir(a.root().join(sub)) else {
                continue;
            };
            for e in entries {
                let f = std::fs::File::options().write(true).open(e.unwrap().path());
                f.unwrap().set_modified(past).unwrap();
                aged += 1;
            }
        }
        assert!(aged > 0);
        a.gc(
            std::time::Duration::from_secs(86_400),
            std::time::Duration::from_secs(60),
            false,
        )
        .unwrap();
        let root = a.root().parent().unwrap().to_path_buf();
        drop(a);
        let a = Artifacts::open(&spec_at(&root), &root.join("image")).unwrap();
        assert_eq!(reads(&a, &published), Some(tree.clone()));
        let super::super::dirs::Walk::Found(Resolved::File(entry), _) =
            a.walk(&tree, "a.iso").unwrap()
        else {
            panic!("the tree no longer names the file");
        };
        let (_, chunks) = a.file(&entry.object).unwrap();
        assert!(!chunks.is_empty());
        for chunk in &chunks {
            let hex = crate::digest_hex(&chunk.digest).unwrap();
            assert!(a.store().find_blob(hex).is_some(), "{}", chunk.digest);
        }
        // Removing the directory blocks access while the path is absent. Recreating it
        // would expose the original tree again.
        run(&a, &dir, "", &ci, &grants, &[remove("build/b.iso")]).unwrap();
        let (_, record) = a.current(&dir).unwrap().unwrap();
        if a.resolve(&record.current, "build").unwrap().is_some() {
            run(&a, &dir, "", &ci, &grants, &[remove("build")]).unwrap();
        }
        assert_eq!(reads(&a, &published), None);
        // The delegation revoked, what was read through it is not.
        assert_eq!(reads(&a, &through), Some(export_tree));
        let all = super::super::delegations::Revoking::All;
        a.undelegate(all, &ci).unwrap().unwrap();
        assert_eq!(reads(&a, &through), None);
        // And the export expired.
        while vk_peer::now_secs() < expires {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert_eq!(reads(&a, &short), None);
    }

    /// A capability's row holding a field this registry does not know reads nothing, and is
    /// kept as it is through the pipeline's other mints and a sweep.
    #[test]
    fn a_capability_kept_in_another_shape_reads_nothing() {
        let a = open("capability-foreign");
        let ci = job(100, "main", true);
        let now = vk_peer::now_secs();
        let (tree, origin, until) = sealed(&a, &ci, None);
        let mint = || {
            let made = a.mint_capability(
                &ci,
                (&tree, "export:x/"),
                (origin.clone(), None),
                None,
                (now, until),
            );
            made.unwrap().unwrap().handle
        };
        let newer = mint();
        let owner = super::owner_of(&ci);
        let (_, key) = handles::parse(&KIND, &newer).unwrap();
        let kept = {
            let _lock = a.lock_handles(&KIND, &owner).unwrap();
            let mut rows = a.read_handles(&KIND, &owner).unwrap();
            rows[0]["only_from"] = serde_json::json!("10.0.0.0/8");
            a.write_handles(&KIND, &owner, &rows).unwrap();
            rows.remove(0)
        };
        assert_eq!(handles::key_of(&kept), key);
        assert_eq!(a.capability(&newer, now).unwrap(), None);
        let other = mint();
        assert_eq!(a.capability(&other, now).unwrap(), Some(tree.clone()));
        assert_eq!(a.sweep_capabilities(now).unwrap(), 0);
        let rows = a.read_handles(&KIND, &owner).unwrap();
        assert!(rows.contains(&kept) && rows.len() == 2, "{rows:?}");
        // Its pipeline revokes it by its handle all the same.
        assert_eq!(
            a.revoke_capabilities(Some(&newer), &ci, now).unwrap(),
            Ok(1)
        );
    }

    /// A revocation is durable before it is answered: one that failed between removing the
    /// pipeline's file and syncing its directory answers nothing, and the retry, finding
    /// nothing to revoke, syncs the directory before saying so, in this process or the next,
    /// for the pipeline or for its whole project.
    #[test]
    fn a_revocation_is_durable_before_it_is_answered() {
        use log::Event;
        let now = vk_peer::now_secs();
        let ci = job(100, "main", true);
        for (restart, power_cut, project) in [
            (false, false, false),
            (true, false, false),
            (true, false, true),
            (true, true, false),
        ] {
            let at = format!("restart {restart}, power cut {power_cut}, project {project}");
            let a = open(&format!("capability-crash-{restart}-{power_cut}-{project}"));
            let (tree, origin, until) = sealed(&a, &ci, None);
            let made = a.mint_capability(
                &ci,
                (&tree, "export:x/"),
                (origin, None),
                None,
                (now, until),
            );
            let handle = made.unwrap().unwrap().handle;
            let file = a.handles_file(&KIND, &super::owner_of(&ci));
            let before = std::fs::read(&file).unwrap();
            log::start();
            log::crash_after(1);
            let crashed = a.revoke_capabilities(Some(&handle), &ci, now);
            let events = log::take();
            let e = crashed.unwrap_err();
            assert!(format!("{e:#}").contains(log::CRASHED), "{at}: {e:#}");
            assert_eq!(events, [Event::Removed(file.clone())], "{at}");
            if power_cut {
                // The removal was never synced: the file is as it was.
                std::fs::write(&file, &before).unwrap();
            }
            let a = match restart {
                true => {
                    let root = a.root().parent().unwrap().to_path_buf();
                    drop(a);
                    Artifacts::open(&spec_at(&root), &root.join("image")).unwrap()
                }
                false => a,
            };
            if power_cut {
                // Nobody was told it was revoked, and it is not.
                assert_eq!(a.capability(&handle, now).unwrap(), Some(tree), "{at}");
                assert_eq!(
                    a.revoke_capabilities(Some(&handle), &ci, now).unwrap(),
                    Ok(1)
                );
                continue;
            }
            log::start();
            let retried = match project {
                true => {
                    let all = Whose::Project {
                        gitlab: ci.gitlab.clone(),
                        project_id: ci.project_id,
                        pipeline: None,
                    };
                    a.revoke_capabilities_of(&all, now)
                }
                false => a.revoke_capabilities(Some(&handle), &ci, now),
            };
            let events = log::take();
            assert_eq!(retried.unwrap(), Ok(0), "{at}");
            let dir = file.parent().unwrap().to_path_buf();
            assert_eq!(events, [Event::SyncedDir(dir)], "{at}");
            assert_eq!(a.capability(&handle, now).unwrap(), None, "{at}");
        }
    }
}
