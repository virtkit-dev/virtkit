//! A job seals a directory of its pipeline's space so later jobs can read and publish
//! the same tree even after the space changes.
//!
//! `export/<gitlab>/<project>/<pipeline>/<id>` references the original tree without
//! copying it. No batch can change it. Exports last 3 days by default. Only protected
//! refs can request longer, up to 30 days. Until expiry, the export counts against
//! its pipeline's quota and gc keeps everything it reaches. Publication grants check
//! the sealing job recorded on the export.

use anyhow::{Context, Result};
use vk_hub_proto::token::CiClaims;

use super::dirs::{Directory, Txn, names};
use super::edit::{self, Node};
use super::files::Staging;
use super::objects::{DirOwner, Kind, ObjectRef, Retention, TreeTotals, Usage};
use super::{Artifacts, WriteRefused};

/// How long an export lasts when its sealer does not say.
pub const EXPORT_TTL: u64 = 3 * 24 * 3600;

/// The longest a protected pipeline's export lasts.
pub const MAX_EXPORT_TTL: u64 = 30 * 24 * 3600;

/// The most live exports one pipeline holds.
pub const MAX_PER_PIPELINE: usize = 64;

/// Whether `id` may be an export's ID: 32 lowercase hex digits.
pub fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// An export just sealed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    pub id: String,
    /// The digest of the tree it holds.
    pub tree: String,
    pub expires: u64,
}

/// A live export, as its record tells it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Export {
    pub id: String,
    pub tree: ObjectRef,
    /// The pipeline it belongs to.
    pub owner: DirOwner,
    /// The job that sealed it.
    pub sealer: CiClaims,
    pub expires: u64,
}

/// Which part of a space to seal in an export.
#[derive(Clone, Copy)]
enum Chosen<'a> {
    /// The content of this directory.
    Dir(&'a str),
    /// These paths, kept at the place they have in the space.
    Paths(&'a [String]),
}

/// Why nothing was sealed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Malformed.
    Invalid(String),
    /// Not the job's to ask.
    Denied(String),
    /// The path names nothing in the space, or nothing an export can hold.
    Conflict(String),
    /// The pipeline holds [`MAX_PER_PIPELINE`] already.
    TooMany,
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

impl Artifacts {
    /// Seal `path` of the space of job `ci`'s pipeline, a directory, as an export lasting
    /// `ttl` seconds: [`EXPORT_TTL`] when not given, longer only for a protected pipeline, up
    /// to [`MAX_EXPORT_TTL`].
    pub fn seal(
        &self,
        ci: &CiClaims,
        path: &str,
        ttl: Option<u64>,
    ) -> Result<std::result::Result<Sealed, Refused>> {
        let sealed = self.seal_at(ci, path, ttl, vk_peer::now_secs)?;
        // As a batch: a full store whose count a gc elsewhere made stale is counted again.
        if matches!(sealed, Err(Refused::Full)) && self.recount_if_stale() {
            return self.seal_at(ci, path, ttl, vk_peer::now_secs);
        }
        Ok(sealed)
    }

    /// Seal `paths` of the space of job `ci`'s pipeline in an export that lasts [`EXPORT_TTL`].
    /// The export holds these paths alone, at the place they have in the space. `paths` must be
    /// sorted by their names.
    pub(super) fn seal_paths(
        &self,
        ci: &CiClaims,
        paths: &[String],
    ) -> Result<std::result::Result<Sealed, Refused>> {
        let seal = || self.seal_chosen(ci, Chosen::Paths(paths), None, vk_peer::now_secs);
        let sealed = seal()?;
        if matches!(sealed, Err(Refused::Full)) && self.recount_if_stale() {
            return seal();
        }
        Ok(sealed)
    }

    /// [`Artifacts::seal`] at the time `clock` tells once the export's locks are held.
    pub(super) fn seal_at(
        &self,
        ci: &CiClaims,
        path: &str,
        ttl: Option<u64>,
        clock: impl FnOnce() -> u64,
    ) -> Result<std::result::Result<Sealed, Refused>> {
        if !names(path).is_ok_and(|n| !n.iter().any(|n| n == "..")) {
            return Ok(Err(Refused::Invalid(format!(
                "{path:?} is not a path of the space"
            ))));
        }
        self.seal_chosen(ci, Chosen::Dir(path), ttl, clock)
    }

    fn seal_chosen(
        &self,
        ci: &CiClaims,
        chosen: Chosen<'_>,
        ttl: Option<u64>,
        clock: impl FnOnce() -> u64,
    ) -> Result<std::result::Result<Sealed, Refused>> {
        let invalid = |why: String| Ok(Err(Refused::Invalid(why)));
        let ttl = match ttl {
            None => EXPORT_TTL,
            Some(0) => return invalid("ttl: at least a second".into()),
            Some(t) if t > MAX_EXPORT_TTL => {
                return invalid(format!(
                    "ttl: an export lasts at most {} days",
                    MAX_EXPORT_TTL / 86_400
                ));
            }
            Some(t) if t > EXPORT_TTL && !ci.protected => {
                return Ok(Err(Refused::Denied(format!(
                    "only a protected pipeline's export lasts longer than {} days",
                    EXPORT_TTL / 86_400
                ))));
            }
            Some(t) => t,
        };
        let owner = DirOwner {
            gitlab: ci.gitlab.clone(),
            project_id: ci.project_id,
            pipeline: ci.pipeline,
        };
        let mut id = [0u8; 16];
        vk_peer::fill_random(&mut id).context("making an export's ID")?;
        let id = vk_hub_proto::to_hex(&id);
        let dir = Directory::Export {
            gitlab: owner.gitlab.clone(),
            project_id: owner.project_id,
            pipeline: owner.pipeline,
            id: id.clone(),
        };
        // One seal of a pipeline at a time, so that they count its exports in turn: an
        // export is written once, here, and has no lock of its own, nor its pipeline one.
        let all = format!(
            "export/{}/{}/{}",
            owner.gitlab, owner.project_id, owner.pipeline
        );
        let txn = match self.begin_within(&dir, &all) {
            Ok(txn) => txn,
            Err(e) => match WriteRefused::of(&e) {
                Some(r) => return Ok(Err(r.into())),
                None => return Err(e),
            },
        };
        let now = clock();
        let live = self
            .exports_of(&owner)?
            .into_iter()
            .filter(|e| e.expires > now)
            .count();
        if live >= MAX_PER_PIPELINE {
            return Ok(Err(Refused::TooMany));
        }
        let space = Directory::Space {
            gitlab: owner.gitlab.clone(),
            project_id: owner.project_id,
            pipeline: owner.pipeline,
        };
        let space = self.current(&space)?.map(|(_, r)| r.current);
        let tree = match chosen {
            Chosen::Dir(path) => self.sealed_dir(space.as_ref(), path)?,
            Chosen::Paths(paths) => match self.sealed_paths(&txn, space.as_ref(), paths) {
                Ok(tree) => tree,
                Err(e) => match WriteRefused::of(&e) {
                    Some(r) => return Ok(Err(r.into())),
                    None => return Err(e),
                },
            },
        };
        let (tree, totals) = match tree {
            Ok(tree) => tree,
            Err(why) => return Ok(Err(Refused::Conflict(why))),
        };
        let staging = Staging {
            gitlab: owner.gitlab.clone(),
            project_id: owner.project_id,
            pipeline: owner.pipeline,
        };
        let held = Usage::from(totals);
        let hold = match self.hold(&staging, held, Usage::default(), now)? {
            Ok(h) => h,
            Err(over) => return Ok(Err(Refused::Quota(over))),
        };
        let expires = now.saturating_add(ttl);
        match txn.commit_export((&tree, totals), expires, owner, ci) {
            Ok(_) => hold.export(&id, held, expires),
            Err(e) => {
                // It may have landed all the same.
                hold.recount();
                return match WriteRefused::of(&e) {
                    Some(r) => Ok(Err(r.into())),
                    None => Err(e),
                };
            }
        }
        Ok(Ok(Sealed {
            id,
            tree: tree.digest,
            expires,
        }))
    }

    /// The tree of the directory `path` of the space whose tree is `space`, or why it cannot be
    /// sealed.
    fn sealed_dir(
        &self,
        space: Option<&ObjectRef>,
        path: &str,
    ) -> Result<std::result::Result<(ObjectRef, TreeTotals), String>> {
        let named = format!("space:{path}");
        Ok(match self.tree_content(space, path, &named)? {
            Ok(content) => match content.kind {
                Kind::Dir(totals) => Ok((content.object, totals)),
                _ => Err(format!("{named} is a file: an export is of a directory")),
            },
            Err(why) => Err(why),
        })
    }

    /// Store in `txn` a tree that holds only `paths` of `space`, at the place they have there.
    /// Return the tree, or why a path cannot be sealed.
    fn sealed_paths(
        &self,
        txn: &Txn<'_>,
        space: Option<&ObjectRef>,
        paths: &[String],
    ) -> Result<std::result::Result<(ObjectRef, TreeTotals), String>> {
        let mut root = Node::new_dir();
        let mut whole: Option<Vec<String>> = None;
        for path in paths {
            let named = format!("pipeline/{path}");
            let asked = names(path)?;
            // The paths are sorted, so a path comes after its ancestors. If an ancestor is already
            // included, check only that the path exists: a link below it may lead anywhere in
            // that ancestor.
            let below = whole.as_ref().is_some_and(|w| asked.starts_with(w));
            if below {
                if let Some(space) = space
                    && self.entry_at(space, &asked)?.is_none()
                {
                    return Ok(Err(format!("{named} is not in the pipeline's files")));
                }
                continue;
            }
            // As for the source of a batch, refuse a directory with a link that leads outside it.
            if let Err(why) = self.tree_content(space, path, &named)? {
                return Ok(Err(why));
            }
            let space = space.context("a path was found in the space")?;
            let (Some((name, dirs)), Some(entry)) =
                (asked.split_last(), self.entry_at(space, &asked)?)
            else {
                return Ok(Err(format!(
                    "{named} goes through a symlink: name the target of the symlink instead"
                )));
            };
            if matches!(entry.kind, Kind::Link { .. }) {
                return Ok(Err(format!(
                    "{named} is a symlink: name its target instead"
                )));
            }
            let mut at = &mut root;
            for (depth, dir) in dirs.iter().enumerate() {
                if at.get(self, dir)?.is_none() {
                    let found = self.entry_at(space, &asked[..=depth])?;
                    at.set(self, dir, Some(found.context("a directory on the way")?))?;
                    at.children.insert(dir.clone(), Node::new_dir());
                }
                at = at.child(self, dir)?;
            }
            at.set(self, name, Some(entry))?;
            whole = Some(asked);
        }
        let (stored, totals) = edit::build(self, txn, &mut root, &mut Vec::new(), None)?;
        Ok(Ok((stored.root().clone(), totals)))
    }

    /// The live export `dir` names, `None` for one that never was, or expired.
    pub fn export(&self, dir: &Directory) -> Result<Option<Export>> {
        let Directory::Export { id, .. } = dir else {
            return Ok(None);
        };
        if dir.repository().is_err() {
            return Ok(None);
        }
        let Some((_, record)) = self.current(dir)? else {
            return Ok(None);
        };
        let (Some(owner), Some(sealer), Retention::Expires(expires)) =
            (record.owner, record.sealer, record.retention)
        else {
            anyhow::bail!("the export {id} names no pipeline, sealer or expiry");
        };
        Ok(Some(Export {
            id: id.clone(),
            tree: record.current,
            owner,
            sealer: *sealer,
            expires,
        }))
    }

    /// The live exports of pipeline `owner`.
    pub fn exports_of(&self, owner: &DirOwner) -> Result<Vec<Export>> {
        let sealed = (self.store.root.at("repos/export"))
            .join(&owner.gitlab)
            .join(owner.project_id.to_string())
            .join(owner.pipeline.to_string());
        let mut live = Vec::new();
        for id in super::dirs::subdirs(&sealed)? {
            let dir = Directory::Export {
                gitlab: owner.gitlab.clone(),
                project_id: owner.project_id,
                pipeline: owner.pipeline,
                id,
            };
            if let Some(e) = self.export(&dir)? {
                live.push(e);
            }
        }
        Ok(live)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Duration;

    use vk_hub_proto::token::{DirGrant, Trust};

    use super::super::batch::tests::{
        GITLAB, add, content, grant, job, link, listing, open, open_spec, quota, remove, replace,
        run, run_through, sha, top, upload,
    };
    use super::super::batch::{Op, Outcome, Refused as BatchRefused, SPACE_TTL, Writer};
    use super::super::objects::{self, Source};
    use super::*;

    pub(crate) fn space(ci: &CiClaims) -> Directory {
        Directory::Space {
            gitlab: ci.gitlab.clone(),
            project_id: ci.project_id,
            pipeline: ci.pipeline,
        }
    }

    pub(crate) fn export(ci: &CiClaims, id: &str) -> Directory {
        Directory::Export {
            gitlab: ci.gitlab.clone(),
            project_id: ci.project_id,
            pipeline: ci.pipeline,
            id: id.into(),
        }
    }

    /// Put `files` in the space of `ci`'s pipeline.
    pub(crate) fn put(a: &Artifacts, ci: &CiClaims, files: &[(&str, &[u8])]) {
        let ops: Vec<_> = files
            .iter()
            .map(|(path, bytes)| replace(path, &upload(a, ci, bytes)))
            .collect();
        run(a, &space(ci), "", ci, &[], &ops).unwrap();
    }

    /// An export holds the tree its path had when sealed, whatever the space becomes, and
    /// takes no write; its record names the job that sealed it.
    #[test]
    fn an_export_is_what_the_space_held_when_sealed() {
        let a = open("export-seal");
        let ci = job(1, "main", false);
        put(
            &a,
            &ci,
            &[("iso/a.iso", b"the image"), ("iso/sub/log", b"a log")],
        );
        let sealed = a.seal(&ci, "iso/", None).unwrap().unwrap();
        assert!(valid_id(&sealed.id), "{}", sealed.id);
        let dir = export(&ci, &sealed.id);
        // The space moves on.
        let ops = [
            replace("iso/a.iso", &upload(&a, &ci, b"another image")),
            remove("iso/sub/log"),
        ];
        run(&a, &space(&ci), "", &ci, &[], &ops).unwrap();
        assert_eq!(listing(&a, &dir, ""), ["a.iso", "sub"]);
        assert_eq!(content(&a, &dir, "a.iso"), sha(b"the image"));
        assert_eq!(content(&a, &dir, "sub/log"), sha(b"a log"));
        let read = a.export(&dir).unwrap().unwrap();
        assert_eq!(read.sealer, ci);
        assert_eq!(read.tree.digest, sealed.tree);
        assert!(read.expires >= vk_peer::now_secs() + EXPORT_TTL - 60);
        // Nothing writes it, not even its own pipeline.
        let w = Writer::Job {
            ci: &ci,
            grants: &[],
            delegation: None,
            receiving: None,
        };
        let refused = a
            .apply(&dir, "", &[remove("a.iso")], &w, None)
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(&refused, BatchRefused::Denied { reason, .. } if reason.contains("sealed")),
            "{refused:?}"
        );
        // Another pipeline's job finds nothing under the ID.
        let other = job(2, "main", false);
        assert_eq!(a.export(&export(&other, &sealed.id)).unwrap(), None);
        // The whole space seals too.
        let all = a.seal(&ci, "", None).unwrap().unwrap();
        assert_eq!(listing(&a, &export(&ci, &all.id), ""), ["iso"]);
    }

    /// A file, a path naming nothing and a subtree whose links lead out of it seal nothing.
    #[test]
    fn an_export_is_of_a_directory_that_stands_alone() {
        let a = open("export-refused");
        let ci = job(1, "main", false);
        put(&a, &ci, &[("iso/a.iso", b"the image"), ("top", b"beside")]);
        run(
            &a,
            &space(&ci),
            "",
            &ci,
            &[],
            &[link("iso/out", "../top"), link("iso/in", "a.iso")],
        )
        .unwrap();
        let conflict = |path: &str| match a.seal(&ci, path, None).unwrap() {
            Err(Refused::Conflict(why)) => why,
            other => panic!("{path}: {other:?}"),
        };
        assert!(conflict("iso/a.iso").contains("is a file"));
        assert!(conflict("none/").contains("does not exist"));
        assert!(conflict("iso/").contains("leads outside"));
        assert!(matches!(
            a.seal(&ci, "../x", None).unwrap(),
            Err(Refused::Invalid(_))
        ));
        run(&a, &space(&ci), "", &ci, &[], &[remove("iso/out")]).unwrap();
        a.seal(&ci, "iso", None).unwrap().unwrap();
    }

    /// Any pipeline can request less than 3 days. Only protected refs can request up to 30.
    #[test]
    fn only_a_protected_pipeline_seals_for_longer() {
        let a = open("export-ttl");
        let (plain, protected) = (job(1, "topic", false), job(2, "main", true));
        for ci in [&plain, &protected] {
            put(&a, ci, &[("out/f", b"bytes")]);
        }
        let day = 86_400;
        let now = vk_peer::now_secs();
        let short = a.seal(&plain, "out", Some(day)).unwrap().unwrap();
        assert!((now + day..=now + day + 60).contains(&short.expires));
        assert!(matches!(
            a.seal(&plain, "out", Some(4 * day)).unwrap(),
            Err(Refused::Denied(_))
        ));
        let long = a.seal(&protected, "out", Some(30 * day)).unwrap().unwrap();
        assert!(long.expires >= now + 30 * day);
        for bad in [0, 31 * day] {
            assert!(matches!(
                a.seal(&protected, "out", Some(bad)).unwrap(),
                Err(Refused::Invalid(_))
            ));
        }
    }

    /// A gc keeps what an export reaches though the space dropped it, and collects it once
    /// the export expired.
    #[test]
    fn gc_keeps_an_export_until_it_expires() {
        let a = open("export-gc");
        let ci = job(1, "main", false);
        put(&a, &ci, &[("out/f", b"sealed bytes, kept")]);
        let now = vk_peer::now_secs();
        // One sealed four days ago has expired; one sealed now has not.
        let expired = a
            .seal_at(&ci, "out", None, || now - 4 * 86_400)
            .unwrap()
            .unwrap();
        let live = a.seal(&ci, "out", None).unwrap().unwrap();
        assert_eq!(a.export(&export(&ci, &expired.id)).unwrap(), None);
        let (_, chunks) = {
            let r = a.export(&export(&ci, &live.id)).unwrap().unwrap();
            let Some((super::super::dirs::Resolved::File(e), _)) = a.resolve(&r.tree, "f").unwrap()
            else {
                panic!("no file");
            };
            a.file(&e.object).unwrap()
        };
        run(&a, &space(&ci), "", &ci, &[], &[remove("out/f")]).unwrap();
        let age = |a: &Artifacts| {
            let past = std::time::SystemTime::now() - Duration::from_secs(30 * 86_400);
            for blob in crate::pooled_files(a.root()) {
                let f = std::fs::File::options().write(true).open(blob).unwrap();
                f.set_modified(past).unwrap();
            }
        };
        let held = |a: &Artifacts| {
            chunks
                .iter()
                .filter(|c| {
                    a.store()
                        .find_blob(crate::digest_hex(&c.digest).unwrap())
                        .is_some()
                })
                .count()
        };
        age(&a);
        a.gc(Duration::from_secs(86_400), Duration::from_secs(60), false)
            .unwrap();
        assert_eq!(held(&a), chunks.len(), "the export keeps them");
        assert_eq!(
            content(&a, &export(&ci, &live.id), "f"),
            sha(b"sealed bytes, kept")
        );
        // Its record rewritten as expired, as time would have it.
        let dir = export(&ci, &live.id);
        let (_, record) = a.current(&dir).unwrap().unwrap();
        let txn = a.begin(&dir).unwrap();
        let gone = super::super::objects::record(&super::super::objects::Record {
            retention: Retention::Expires(now - 1),
            ..record
        })
        .unwrap();
        txn.put(std::slice::from_ref(&gone)).unwrap();
        a.store()
            .atomic_write(
                &a.store()
                    .tag_path(&dir.repository().unwrap(), super::super::dirs::CURRENT),
                gone.digest.as_bytes(),
            )
            .unwrap();
        drop(txn);
        age(&a);
        a.gc(Duration::from_secs(86_400), Duration::from_secs(60), false)
            .unwrap();
        assert_eq!(held(&a), 0, "nothing keeps them");
    }

    /// An export counts against its pipeline's quota for as long as it lives, each seal anew:
    /// putting, sealing and removing in a loop meets the quota.
    #[test]
    fn exports_count_against_the_pipeline_s_quota() {
        let quotas = super::super::quota::PipelineQuotas {
            pipeline: quota(Some(200), None),
            project: quota(None, None),
        };
        let a = open_spec("export-quota", |s| s.quota = quotas);
        let ci = job(1, "main", false);
        // 20 bytes staged and completed once; then in the space, sealed, and gone from the
        // space, over and over.
        let f = upload(&a, &ci, &[7; 20]);
        let mut sealed = 0;
        let refusal = loop {
            match run(&a, &space(&ci), "", &ci, &[], &[add("out/f", &f)]) {
                Ok(_) => {}
                Err(BatchRefused::Quota(why)) => break why,
                Err(other) => panic!("{other:?}"),
            }
            match a.seal(&ci, "out", None).unwrap() {
                Ok(_) => sealed += 1,
                Err(Refused::Quota(why)) => break why,
                Err(other) => panic!("{other:?}"),
            }
            run(&a, &space(&ci), "", &ci, &[], &[remove("out/f")]).unwrap();
            assert!(sealed < 10, "never refused");
        };
        assert!(
            refusal.starts_with("quota exceeded for the pipeline"),
            "{refusal}"
        );
        // 25 staged and completed (its chunks are one, repeated) and 20 in the space: seven
        // exports of 20 fit 200 with them.
        assert_eq!(sealed, 7);
        // Read again from the store, as after a restart, they count all the same.
        let root = a.root().parent().unwrap().to_path_buf();
        drop(a);
        let mut spec = super::super::batch::tests::spec_at(&root);
        spec.quota = quotas;
        let a = Artifacts::open(&spec, &root.join("image")).unwrap();
        let owner = DirOwner {
            gitlab: GITLAB.into(),
            project_id: 7,
            pipeline: 1,
        };
        assert_eq!(a.exports_of(&owner).unwrap().len(), sealed);
        match a.seal(&ci, "out", None).unwrap() {
            Err(Refused::Quota(why)) => assert!(why.contains("205 bytes, limit 200"), "{why}"),
            other => panic!("{other:?}"),
        }
        // Another pipeline's quota is its own.
        put(&a, &job(2, "main", false), &[("f", b"another pipeline's")]);
    }

    /// Seals of different pipelines of one project, at once, pass neither its byte quota nor
    /// its entry quota: exactly as many land as it has room for.
    #[test]
    fn concurrent_seals_of_a_project_keep_its_quotas() {
        use super::super::quota::{PipelineQuotas, Quota};
        let jobs: Vec<CiClaims> = (1..=8).map(|p| job(p, "main", false)).collect();
        for unit in ["bytes", "entries"] {
            let limit = |n: u64| -> Quota {
                match unit {
                    "bytes" => quota(Some(n), None),
                    _ => quota(None, Some(n)),
                }
            };
            let a = open(&format!("export-project-{unit}"));
            for ci in &jobs {
                put(&a, ci, &[("out/f", &[ci.pipeline as u8; 20])]);
            }
            let root = a.root().parent().unwrap().to_path_buf();
            // The store read again, as after a restart, the project held to `n` if any.
            let reopen = |a: Artifacts, n: Option<u64>| {
                drop(a);
                let mut spec = super::super::batch::tests::spec_at(&root);
                if let Some(n) = n {
                    spec.quota = PipelineQuotas {
                        pipeline: quota(None, None),
                        project: limit(n),
                    };
                }
                Artifacts::open(&spec, &root.join("image")).unwrap()
            };
            // What the project would hold with one export more, as a refusal tells it.
            let over = |a: &Artifacts, ci: &CiClaims| -> u64 {
                let why = match a.seal(ci, "out", None).unwrap() {
                    Err(Refused::Quota(why)) => why,
                    other => panic!("{unit}: {other:?}"),
                };
                assert!(why.starts_with("quota exceeded for the project"), "{why}");
                let held = why.split(&format!(" {unit}, limit")).next().unwrap();
                held.rsplit(' ').next().unwrap().parse().unwrap()
            };
            let a = reopen(a, Some(1));
            let one = over(&a, &jobs[0]);
            let a = reopen(a, None);
            a.seal(&jobs[0], "out", None).unwrap().unwrap();
            let a = reopen(a, Some(1));
            let each = over(&a, &jobs[1]) - one;
            assert!(each > 0, "{unit}");
            // Room for four more, and every pipeline asking twice at once.
            let room = one + 4 * each;
            let a = reopen(a, Some(room));
            let barrier = std::sync::Barrier::new(2 * jobs.len());
            let landed: usize = std::thread::scope(|s| {
                let asking: Vec<_> = (jobs.iter().chain(&jobs))
                    .map(|ci| {
                        let (a, barrier) = (&a, &barrier);
                        s.spawn(move || {
                            barrier.wait();
                            match a.seal(ci, "out", None).unwrap() {
                                Ok(_) => 1,
                                Err(Refused::Quota(_)) => 0,
                                Err(other) => panic!("{other:?}"),
                            }
                        })
                    })
                    .collect();
                asking.into_iter().map(|h| h.join().unwrap()).sum()
            });
            assert_eq!(landed, 4, "{unit}");
            let live = |a: &Artifacts| -> usize {
                let of = |ci: &CiClaims| DirOwner {
                    gitlab: ci.gitlab.clone(),
                    project_id: ci.project_id,
                    pipeline: ci.pipeline,
                };
                (jobs.iter())
                    .map(|ci| a.exports_of(&of(ci)).unwrap().len())
                    .sum()
            };
            assert_eq!(live(&a), 5, "{unit}");
            // And counted again from the store, it has room for none.
            let a = reopen(a, Some(room));
            assert_eq!(over(&a, &jobs[2]), one + 5 * each, "{unit}");
            assert_eq!(live(&a), 5, "{unit}");
        }
    }

    /// A pipeline holds 64 live exports; those expired make room.
    #[test]
    fn a_pipeline_holds_so_many_live_exports() {
        let a = open("export-many");
        let ci = job(1, "main", false);
        put(&a, &ci, &[("out/f", b"x")]);
        let now = vk_peer::now_secs();
        a.seal_at(&ci, "out", None, || now - 4 * 86_400)
            .unwrap()
            .unwrap();
        for _ in 0..MAX_PER_PIPELINE {
            a.seal(&ci, "out", None).unwrap().unwrap();
        }
        assert_eq!(a.seal(&ci, "out", None).unwrap(), Err(Refused::TooMany));
        // Another pipeline's count is its own.
        let other = job(2, "main", false);
        put(&a, &other, &[("out/f", b"x")]);
        a.seal(&other, "out", None).unwrap().unwrap();
    }

    /// Where the entry at `path` of `dir` came from, as its set tells it.
    pub(crate) fn source_of(a: &Artifacts, dir: &Directory, path: &str) -> Source {
        let (_, record) = a.current(dir).unwrap().unwrap();
        let names = names(path).unwrap();
        let entry = a.entry_at(&record.current, &names).unwrap().unwrap();
        let config = objects::parse_set(&a.object(&entry.set).unwrap()).unwrap();
        let config = ObjectRef {
            media_type: objects::SET_CONFIG.to_string(),
            digest: config,
            size: 0,
        };
        let provenance = objects::parse_provenance(&a.object(&config).unwrap()).unwrap();
        provenance.sources[path].clone()
    }

    pub(crate) fn trusting(dir: &str, trust: &[Trust]) -> DirGrant {
        DirGrant {
            trust: trust.to_vec(),
            ..grant(dir)
        }
    }

    /// A batch publishes from an export the tree that was sealed, whatever the space holds
    /// since, and records the export, its tree and its sealer on every entry it added.
    #[test]
    fn a_batch_publishes_what_was_sealed() {
        let a = open("export-publish");
        let ci = job(1, "main", false);
        put(
            &a,
            &ci,
            &[("iso/a.iso", b"the image"), ("iso/sub/log", b"a log")],
        );
        let sealed = a.seal(&ci, "iso/", None).unwrap().unwrap();
        put(&a, &ci, &[("iso/a.iso", b"rebuilt since")]);
        let publisher = CiClaims {
            job_id: 77,
            job_name: "publish".into(),
            ..ci.clone()
        };
        let (dir, grants) = (top("iso"), [grant("release:iso/main/")]);
        let id = &sealed.id;
        let ops = [
            add("a.iso", &format!("export:{id}/a.iso")),
            add("all", &format!("export:{id}")),
            add("logs", &format!("export:{id}/sub/")),
        ];
        run(&a, &dir, "main", &publisher, &grants, &ops).unwrap();
        assert_eq!(content(&a, &dir, "main/a.iso"), sha(b"the image"));
        assert_eq!(content(&a, &dir, "main/all/a.iso"), sha(b"the image"));
        assert_eq!(content(&a, &dir, "main/all/sub/log"), sha(b"a log"));
        assert_eq!(listing(&a, &dir, "main/logs"), ["log"]);
        let from_export = Source::Export {
            id: id.clone(),
            tree: sealed.tree.clone(),
            sealer: Box::new(ci.clone()),
            promotion: None,
        };
        for path in [
            "main/a.iso",
            "main/all",
            "main/all/sub/log",
            "main/logs/log",
        ] {
            assert_eq!(source_of(&a, &dir, path), from_export, "{path}");
        }
        assert_eq!(source_of(&a, &dir, "main"), Source::Writer);
        // The same again is a retry.
        let again = run(&a, &dir, "main", &publisher, &grants, &ops).unwrap();
        assert!(again.ops.iter().all(|o| *o == Outcome::Unchanged));
        // An export that is not the pipeline's, or lives no more, is none.
        let conflict = |ci: &CiClaims, source: &str| match run(
            &a,
            &dir,
            "main",
            ci,
            &grants,
            &[add("x", source)],
        ) {
            Err(BatchRefused::Conflict { reason, .. }) => reason,
            other => panic!("{source}: {other:?}"),
        };
        let other = job(2, "main", false);
        assert!(conflict(&other, &format!("export:{id}/a.iso")).contains("no live export"));
        assert!(conflict(&ci, &format!("export:{}/a.iso", "0".repeat(32))).contains("no live"));
        assert!(conflict(&ci, &format!("export:{id}/none")).contains("does not exist"));
        let now = vk_peer::now_secs();
        let expired = a
            .seal_at(&ci, "iso", None, || now - 4 * 86_400)
            .unwrap()
            .unwrap();
        assert!(conflict(&ci, &format!("export:{}/a.iso", expired.id)).contains("no live"));
        let invalid = run(&a, &dir, "main", &ci, &grants, &[add("x", "export:nope/a")]);
        assert!(
            matches!(invalid, Err(BatchRefused::Invalid { .. })),
            "{invalid:?}"
        );
    }

    /// A grant with `trust` takes only what an export it trusts holds: here one a protected
    /// pipeline sealed. The provenance it was trusted on stays in the set once the export
    /// is gone.
    #[test]
    fn a_trusting_grant_takes_only_exports_it_trusts() {
        let a = open("export-trust");
        let (plain, protected) = (job(1, "topic", false), job(2, "main", true));
        let mut ids = Vec::new();
        for ci in [&plain, &protected] {
            put(&a, ci, &[("out/f", b"bytes"), ("out/sub/g", b"more")]);
            ids.push(a.seal(ci, "out", None).unwrap().unwrap().id);
        }
        let dir = top("delivery");
        let grants = [trusting("release:delivery/", &[Trust::Protected])];
        let denied =
            |ci: &CiClaims, grants: &[DirGrant], op: Op| match run(&a, &dir, "", ci, grants, &[op])
            {
                Err(BatchRefused::Denied { reason, .. }) => reason,
                other => panic!("{other:?}"),
            };
        // Not what an unprotected pipeline sealed, file or subtree; nor anything unsealed.
        for path in ["f", ""] {
            let source = format!("export:{}/{path}", ids[0]);
            let why = denied(&plain, &grants, add("1.0", &source));
            assert!(why.contains("trusts this source"), "{why}");
        }
        let f = upload(&a, &protected, b"bytes");
        for op in [add("1.0", &f), add("1.0", "space:out"), link("1.0", "x")] {
            let why = denied(&protected, &grants, op);
            assert!(why.contains("only sealed exports"), "{why}");
        }
        // Nor through a grant trusting only files received from a share.
        let promoted = [trusting("release:delivery/", &[Trust::Promoted])];
        let source = format!("export:{}", ids[1]);
        let why = denied(&protected, &promoted, add("1.0", &source));
        assert!(why.contains("trusts this source"), "{why}");
        // A grant of the entry alone takes a file, never a subtree.
        let entry = [trusting("release:delivery/1.0", &[Trust::Protected])];
        let why = denied(&protected, &entry, add("1.0", &source));
        assert!(why.contains("below"), "{why}");
        run(&a, &dir, "", &protected, &grants, &[add("1.0", &source)]).unwrap();
        assert_eq!(content(&a, &dir, "1.0/sub/g"), sha(b"more"));
        // With a grant taking anything beside it, the unprotected export goes in too.
        let both = [grants[0].clone(), grant("release:delivery/others/")];
        let source = format!("export:{}/f", ids[0]);
        run(&a, &dir, "", &plain, &both, &[add("others/f", &source)]).unwrap();
        let why = denied(&plain, &both, add("2.0", &source));
        assert!(why.contains("trusts this source"), "{why}");
        // The export gone, what was published still tells its sealer.
        let export_dir = export(&protected, &ids[1]);
        std::fs::remove_dir_all(
            a.root()
                .join("repos")
                .join(export_dir.repository().unwrap()),
        )
        .unwrap();
        assert_eq!(a.export(&export_dir).unwrap(), None);
        let Source::Export { sealer, .. } = source_of(&a, &dir, "1.0/sub/g") else {
            panic!("not from an export");
        };
        assert!(sealer.protected);
        assert_eq!(sealer.pipeline, 2);
    }

    /// A delegation that only reads exports lasts as long as they do, past the space: a
    /// child pipeline presenting it, days later, reads the parent's export and publishes
    /// from it as itself, through its own grants. One that also writes ends with the space.
    #[test]
    fn a_reading_delegation_outlives_the_space() {
        use super::super::delegations::{Ask, Refused as DelegationRefused};
        let a = open("export-delegated");
        let day = 86_400;
        let parent = job(100, "main", true);
        let child = CiClaims {
            job_name: "release".into(),
            ..job(205, "main", true)
        };
        put(&a, &parent, &[("out/f", b"a candidate"), ("qa/x", b"x")]);
        let candidate = a.seal(&parent, "out", Some(30 * day)).unwrap().unwrap();
        let short = a.seal(&parent, "out", Some(day)).unwrap().unwrap();
        let read =
            |ids: &[&str]| -> Vec<String> { ids.iter().map(|id| format!("export:{id}")).collect() };
        let ask = Ask {
            read: read(&[&candidate.id, &short.id]),
            ..Default::default()
        };
        let now = vk_peer::now_secs();
        let reading = a.delegate(&parent, &[], &ask).unwrap().unwrap();
        assert_eq!(
            reading.expires, candidate.expires,
            "the last of its exports'"
        );
        let writing = Ask {
            write: Some("qa/".into()),
            ..ask.clone()
        };
        let writing = a.delegate(&parent, &[], &writing).unwrap().unwrap();
        assert!(writing.expires <= now + SPACE_TTL + 60, "the space's");
        // Only live exports of the pipeline itself.
        for (bad, denied) in [
            (format!("export:{}", "0".repeat(32)), true),
            (candidate.id.clone(), false),
            ("export:x".to_string(), false),
        ] {
            let ask = Ask {
                read: vec![bad.clone()],
                ..Default::default()
            };
            match a.delegate(&parent, &[], &ask).unwrap() {
                Err(DelegationRefused::Denied(_)) if denied => {}
                Err(DelegationRefused::Invalid(_)) if !denied => {}
                other => panic!("{bad}: {other:?}"),
            }
        }
        assert!(matches!(
            a.delegate(&child, &[], &ask).unwrap(),
            Err(DelegationRefused::Denied(_))
        ));
        // Day 8: the space is gone, as its expiry and a gc leave it.
        std::fs::remove_dir_all(
            a.root()
                .join("repos")
                .join(space(&parent).repository().unwrap()),
        )
        .unwrap();
        assert!(
            a.delegation(&writing.handle, &child, now + 8 * day)
                .unwrap()
                .is_err()
        );
        let d = a
            .delegation(&reading.handle, &child, now + 8 * day)
            .unwrap()
            .unwrap();
        assert!(d.reads(&candidate.id) && !d.reads(&"0".repeat(32)));
        // The child publishes the parent's export as itself, where only a protected
        // pipeline's export goes.
        let dir = top("delivery");
        let grants = [trusting("release:delivery/", &[Trust::Protected])];
        let source = format!("export:{}", candidate.id);
        let ops = [add("1.0", &source)];
        run_through(&a, &d, &dir, &child, &grants, &ops).unwrap();
        assert_eq!(content(&a, &dir, "1.0/f"), sha(b"a candidate"));
        let Source::Export { id, sealer, .. } = source_of(&a, &dir, "1.0/f") else {
            panic!("not from an export");
        };
        assert_eq!((id, sealer.pipeline), (candidate.id.clone(), 100));
        let (_, record) = a.current(&dir).unwrap().unwrap();
        let entry = a.entry_at(&record.current, &["1.0".to_string()]).unwrap();
        let set = entry.unwrap().set;
        let config = objects::parse_set(&a.object(&set).unwrap()).unwrap();
        let config = ObjectRef {
            media_type: objects::SET_CONFIG.to_string(),
            digest: config,
            size: 0,
        };
        let provenance = objects::parse_provenance(&a.object(&config).unwrap()).unwrap();
        assert_eq!(provenance.owner.unwrap().pipeline, 205, "the child's own");
        // Without the delegation, or for an export it does not read, the child has none.
        let alone = run(&a, &dir, "", &child, &grants, &[add("2.0", &source)]);
        assert!(
            matches!(alone, Err(BatchRefused::Conflict { .. })),
            "{alone:?}"
        );
        let mine = a.seal(&parent, "", None);
        assert!(matches!(mine, Ok(Err(Refused::Conflict(_)))), "{mine:?}");
    }

    /// A job presenting a delegation names what it reaches in its parent's space as a
    /// source: within the delegated path only, links included.
    #[test]
    fn a_batch_takes_what_a_delegation_reaches() {
        use super::super::delegations::Ask;
        let a = open("export-delegated-source");
        let parent = job(100, "main", false);
        let child = job(205, "main", false);
        put(
            &a,
            &parent,
            &[
                ("qa/report", b"1 failed"),
                ("qa/sub/log", b"a log"),
                ("out/secret", b"s"),
            ],
        );
        let links = [link("qa/out", "../out/secret"), link("qa/in", "report")];
        run(&a, &space(&parent), "", &parent, &[], &links).unwrap();
        let ask = Ask {
            write: Some("qa/".into()),
            ..Default::default()
        };
        let made = a.delegate(&parent, &[], &ask).unwrap().unwrap();
        let now = vk_peer::now_secs();
        let d = a.delegation(&made.handle, &child, now).unwrap().unwrap();
        let (dir, grants) = (top("reports"), [grant("release:reports/")]);
        let ops = [
            add("report", "delegated:qa/report"),
            add("linked", "delegated:qa/in"),
            add("logs", "delegated:qa/sub"),
        ];
        run_through(&a, &d, &dir, &child, &grants, &ops).unwrap();
        assert_eq!(content(&a, &dir, "report"), sha(b"1 failed"));
        assert_eq!(content(&a, &dir, "linked"), sha(b"1 failed"));
        assert_eq!(content(&a, &dir, "logs/log"), sha(b"a log"));
        assert_eq!(source_of(&a, &dir, "report"), Source::Writer);
        for (source, denied) in [
            ("delegated:out/secret", true),
            ("delegated:qa/out", true),
            ("delegated:qa", false),
            ("delegated:qa/none", false),
        ] {
            match run_through(&a, &d, &dir, &child, &grants, &[add("x", source)]) {
                Err(BatchRefused::Denied { .. }) if denied => {}
                Err(BatchRefused::Conflict { .. }) if !denied => {}
                other => panic!("{source}: {other:?}"),
            }
        }
        // Not without a delegation, nor under a grant that takes only sealed exports.
        let alone = run(
            &a,
            &dir,
            "",
            &child,
            &grants,
            &[add("x", "delegated:qa/report")],
        );
        assert!(
            matches!(alone, Err(BatchRefused::Denied { .. })),
            "{alone:?}"
        );
        let trusting = [trusting("release:reports/", &[Trust::Protected])];
        let unsealed = run_through(
            &a,
            &d,
            &dir,
            &child,
            &trusting,
            &[add("y", "delegated:qa/report")],
        );
        assert!(
            matches!(unsealed, Err(BatchRefused::Denied { .. })),
            "{unsealed:?}"
        );
    }
}
