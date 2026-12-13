//! A maintenance key revokes a file by its whole-file SHA-256 (hex) through
//! `POST /artifacts/revoke`. Reads check the list after resolving a file in any tree.
//! Chunks unshared with readable files at revocation cannot complete another file.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};

use super::dirs::{CURRENT, DIR_LOCKS};
use super::objects::{self, Chunk, FileInfo, INDEX, Kind, ObjectRef, RevocationList, Revoked};
use super::{Artifacts, WriteRefused, durable};
use crate::digest_hex;

/// The repository whose tag `current` names the revocation list.
pub const REPOSITORY: &str = "revocations";

/// The revocation list as read: what is revoked, and the chunks no new file completes from.
#[derive(Debug, Default)]
pub struct Revocations {
    /// The list object, `None` with none revoked yet.
    digest: Option<String>,
    list: RevocationList,
    sha256s: HashSet<String>,
    blocked: HashSet<String>,
}

impl Revocations {
    /// One more each time a file is revoked; 0 with none.
    pub fn generation(&self) -> u64 {
        self.list.generation
    }

    /// Whether the file whose sha256 (hex) is `sha256` is revoked.
    pub fn revoked(&self, sha256: &str) -> bool {
        self.sha256s.contains(sha256)
    }

    /// Whether the chunk `digest` completes no new file.
    pub fn blocked(&self, digest: &str) -> bool {
        self.blocked.contains(digest)
    }
}

/// A revocation made, or found made already.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revocation {
    pub generation: u64,
    /// How many chunks it took out of every new file: those only revoked files held.
    pub blocked: usize,
    /// Whether this call revoked it; false for a file revoked before.
    pub new: bool,
}

/// `s` as a whole-file sha256, hex: bare or after `sha256:`.
pub fn parse_sha256(s: &str) -> Option<&str> {
    let hex = s.strip_prefix("sha256:").unwrap_or(s);
    digest_hex(&format!("sha256:{hex}"))
        .is_some()
        .then_some(hex)
}

impl Artifacts {
    /// The size, sha256 and chunks of the file `object`, unless it is revoked: what every
    /// read of a file, by any path or from any tree, serves.
    pub fn readable_file(&self, object: &ObjectRef) -> Result<Option<(FileInfo, Vec<Chunk>)>> {
        let (info, chunks) = self.file(object)?;
        Ok((!self.revocations()?.revoked(&info.sha256)).then_some((info, chunks)))
    }

    /// The revocation list as it stands, read again whenever its tag moved.
    pub fn revocations(&self) -> Result<Arc<Revocations>> {
        let digest = self.revocations_tag()?;
        let mut cached = self.revocations.lock().unwrap_or_else(|e| e.into_inner());
        if cached.digest == digest {
            return Ok(Arc::clone(&cached));
        }
        let read = Arc::new(self.read_revocations(digest)?);
        *cached = Arc::clone(&read);
        Ok(read)
    }

    fn revocations_tag(&self) -> Result<Option<String>> {
        let tag = self.store.tag_path(REPOSITORY, CURRENT);
        match std::fs::read_to_string(&tag) {
            Ok(d) => Ok(Some(d.trim().to_string())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("reading {}", tag.display())),
        }
    }

    fn read_revocations(&self, digest: Option<String>) -> Result<Revocations> {
        let Some(digest) = digest else {
            return Ok(Revocations::default());
        };
        let list = objects::parse_revocation_list(&self.object(&ObjectRef {
            media_type: INDEX.to_string(),
            digest: digest.clone(),
            size: 0,
        })?)
        .context("reading the revocation list")?;
        let mut sha256s = HashSet::new();
        let mut blocked = HashSet::new();
        for (sha256, piece) in &list.pieces {
            let config = objects::parse_revocation(&self.object(piece)?)?;
            let revoked = objects::parse_revoked(&self.object(&ObjectRef {
                media_type: objects::REVOCATION_CONFIG.to_string(),
                digest: config,
                size: 0,
            })?)?;
            if revoked.sha256 != *sha256 {
                anyhow::bail!("the revocation list names {sha256} for {}", revoked.sha256);
            }
            sha256s.insert(sha256.clone());
            blocked.extend(revoked.chunks);
        }
        Ok(Revocations {
            digest: Some(digest),
            list,
            sha256s,
            blocked,
        })
    }

    /// Revoke the whole-file hex digest `sha256` for maintenance key `by`, even before
    /// the file arrives. All reads refuse it. Completion also refuses its chunks unless
    /// an unrevoked file in a current or retained tree shares them. Sync the list before
    /// publishing its tag. Retries leave the list unchanged. Revocation may exceed the
    /// cap to stop a leak in a full store.
    pub fn revoke(
        &self,
        sha256: &str,
        by: &str,
    ) -> Result<std::result::Result<Revocation, WriteRefused>> {
        let sha256 = parse_sha256(sha256).context("not a sha256")?;
        let _writing = match self.writing() {
            Ok(w) => w,
            Err(r) => return Ok(Err(r)),
        };
        let lock = format!(
            "{DIR_LOCKS}/{}",
            crate::sha256_hex_raw(REPOSITORY.as_bytes())
        );
        let _list_lock = self.store.flock_at(&lock, libc::LOCK_EX)?;
        let current = self.read_revocations(self.revocations_tag()?)?;
        if current.revoked(sha256) {
            // A retry of one that may have failed past its tag's rename: make it durable.
            self.sync_tag(REPOSITORY)?;
            let blocked = self.revoked_chunks(&current, sha256)?;
            return Ok(Ok(Revocation {
                generation: current.generation(),
                blocked,
                new: false,
            }));
        }
        // Hold the exclusive lock through the tag update so no batch, completion or gc
        // can invalidate the survey.
        let _exclusive = self.store.lock_exclusive()?;
        let Some((held, readable)) = self.survey(sha256, &current)? else {
            return Ok(Err(WriteRefused::HandingOver));
        };
        let mut chunks: Vec<String> = held.difference(&readable).cloned().collect();
        chunks.sort();
        let entry = Revoked {
            sha256: sha256.to_string(),
            at: vk_peer::now_secs(),
            by: by.to_string(),
            chunks,
        };
        let (mut written, pieces) = objects::revocation(&entry)?;
        let mut list = current.list.clone();
        list.generation += 1;
        list.pieces
            .extend(pieces.into_iter().map(|p| (sha256.to_string(), p)));
        let index = objects::revocation_list(&list)?;
        let digest = index.digest.clone();
        written.push(index);
        let mut held = self.past_cap();
        self.put_objects(&written, &mut held)?;
        let tags = Path::new("repos").join(REPOSITORY).join("tags");
        durable::mkdirs(&self.store.root, &tags)?;
        durable::replace(
            &self.store.tag_path(REPOSITORY, CURRENT),
            digest.as_bytes(),
            &self.store.uploads_dir(),
        )?;
        eprintln!(
            "vk-registry: artifacts maintenance {by:?}: revoked sha256 {sha256}, generation {}, \
             {} chunk(s) blocked",
            list.generation,
            entry.chunks.len()
        );
        Ok(Ok(Revocation {
            generation: list.generation,
            blocked: entry.chunks.len(),
            new: true,
        }))
    }

    /// How many chunks the revocation of `sha256` blocked.
    fn revoked_chunks(&self, current: &Revocations, sha256: &str) -> Result<usize> {
        let mut n = 0;
        for (sha, piece) in &current.list.pieces {
            if sha == sha256 {
                let config = objects::parse_revocation(&self.object(piece)?)?;
                n += objects::parse_revoked(&self.object(&ObjectRef {
                    media_type: objects::REVOCATION_CONFIG.to_string(),
                    digest: config,
                    size: 0,
                })?)?
                .chunks
                .len();
            }
        }
        Ok(n)
    }

    /// Under the exclusive store lock, collect chunks of `sha256` from directories,
    /// history and completions, and chunks of other readable files from directories
    /// and history. Preserve gc timestamps. Return `None` on detecting a hand-over
    /// so the survey can yield to the release.
    fn survey(
        &self,
        sha256: &str,
        current: &Revocations,
    ) -> Result<Option<(HashSet<String>, HashSet<String>)>> {
        let mut files: HashMap<String, (ObjectRef, String)> = HashMap::new();
        let mut seen = HashSet::new();
        for dir in self.directories()? {
            if self.handing_over() {
                return Ok(None);
            }
            let Some((_, record)) = self.current(&dir)? else {
                continue;
            };
            self.files_in(&record.current, &mut seen, &mut files)?;
            for h in &record.history {
                for t in objects::parse_history(&self.object(&h.shard)?)? {
                    self.files_in(&t.tree, &mut seen, &mut files)?;
                }
            }
        }
        let (mut held, mut readable) = (HashSet::new(), HashSet::new());
        for (object, sha) in files.values() {
            let into = if sha == sha256 {
                &mut held
            } else if current.revoked(sha) {
                continue;
            } else {
                &mut readable
            };
            into.extend(self.file(object)?.1.into_iter().map(|c| c.digest));
        }
        // Completed and not published, or published only in what expired.
        let completed = self.store.root.join("repos/completed");
        for gitlab in super::dirs::subdirs(&completed)? {
            for project in super::dirs::subdirs(&completed.join(&gitlab))? {
                if self.handing_over() {
                    return Ok(None);
                }
                for pipeline in super::dirs::subdirs(&completed.join(&gitlab).join(&project))? {
                    let markers = completed
                        .join(&gitlab)
                        .join(&project)
                        .join(&pipeline)
                        .join("blobs");
                    for hex in marker_names(&markers)? {
                        if files.contains_key(&format!("sha256:{hex}")) {
                            continue;
                        }
                        if let Some((info, chunks)) = self.completion(&hex)?
                            && info.sha256 == sha256
                        {
                            held.extend(chunks.into_iter().map(|c| c.digest));
                        }
                    }
                }
            }
        }
        Ok(Some((held, readable)))
    }

    /// The size, sha256 and chunks of the completed file whose object is `hex`, `None` if
    /// gc took its object or one of its parts: a completion nothing references, which is
    /// gc's to finish collecting, blocks nothing.
    fn completion(&self, hex: &str) -> Result<Option<(FileInfo, Vec<Chunk>)>> {
        let Some(bytes) = self.store.read_blob_capped(hex, objects::MAX_OBJECT)? else {
            return Ok(None);
        };
        let (info, body) = objects::parse_file(&bytes)?;
        let chunks = match body {
            objects::FileBody::Chunks(c) => c,
            objects::FileBody::Parts(parts) => {
                let mut all = Vec::new();
                for (part, _) in parts {
                    let hex = digest_hex(&part.digest).context("a part's digest")?;
                    let Some(bytes) = self.store.read_blob_capped(hex, objects::MAX_OBJECT)? else {
                        return Ok(None);
                    };
                    all.extend(objects::parse_part(&bytes)?);
                }
                all
            }
        };
        Ok(Some((info, chunks)))
    }

    /// Every file below `tree` onto `files`, by its object's digest with its sha256; each tree
    /// walked once.
    fn files_in(
        &self,
        tree: &ObjectRef,
        seen: &mut HashSet<String>,
        files: &mut HashMap<String, (ObjectRef, String)>,
    ) -> Result<()> {
        if !seen.insert(tree.digest.clone()) {
            return Ok(());
        }
        for e in self.entries(tree)? {
            match e.kind {
                Kind::File(info) => {
                    files
                        .entry(e.object.digest.clone())
                        .or_insert((e.object, info.sha256));
                }
                Kind::Dir(_) => self.files_in(&e.object, seen, files)?,
                Kind::Link { .. } => {}
            }
        }
        Ok(())
    }
}

/// The names of the markers in `dir`, none if it does not exist; a listing that fails is an
/// error, not a shorter list.
fn marker_names(dir: &Path) -> Result<Vec<String>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("listing {}", dir.display())),
    };
    let mut names = Vec::new();
    for e in entries {
        let e = e.with_context(|| format!("listing {}", dir.display()))?;
        if let Some(n) = e.file_name().to_str()
            && digest_hex(&format!("sha256:{n}")).is_some()
        {
            names.push(n.to_string());
        }
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use vk_hub_proto::job::RefType;
    use vk_hub_proto::token::{CiClaims, DirGrant};

    use super::super::ArtifactsSpec;
    use super::super::batch::{Op, Refused as BatchRefused, Writer};
    use super::super::dirs::{Directory, Resolved};
    use super::super::files::{Refused, Staging};
    use super::super::policy::{PathGlob, PublishRoot};
    use super::*;

    fn open_at(dir: &Path) -> Artifacts {
        let spec = ArtifactsSpec {
            root: dir.join("artifacts"),
            cap: 1 << 40,
            publish: vec![PublishRoot {
                name: "release".into(),
                mutable: vec![PathGlob::parse("iso/*/latest*").unwrap()],
                ..Default::default()
            }],
            ..Default::default()
        };
        Artifacts::open(&spec, &dir.join("image")).unwrap()
    }

    fn open(tag: &str) -> Artifacts {
        let dir = crate::testtmp::root().join(format!("artifact-revoke-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        crate::Store::new(dir.join("image")).unwrap();
        open_at(&dir)
    }

    fn job(pipeline: u64) -> CiClaims {
        CiClaims {
            gitlab: "ab".repeat(16),
            project_id: 7,
            ref_type: Some(RefType::Branch),
            git_ref: "main".into(),
            sha: Some("cd".repeat(20)),
            before_sha: None,
            protected: true,
            pipeline,
            job_id: pipeline * 10,
            job_name: "build".into(),
        }
    }

    fn staging(ci: &CiClaims) -> Staging {
        Staging {
            gitlab: ci.gitlab.clone(),
            project_id: ci.project_id,
            pipeline: ci.pipeline,
        }
    }

    fn digest(raw: &[u8]) -> String {
        format!("sha256:{}", crate::sha256_hex_raw(raw))
    }

    /// Stage `chunks` for `ci`'s pipeline and complete a file of them.
    fn complete(
        a: &Artifacts,
        ci: &CiClaims,
        chunks: &[&[u8]],
    ) -> std::result::Result<String, Refused> {
        let digests: Vec<String> = chunks
            .iter()
            .map(|c| {
                a.put_chunk(&staging(ci), &digest(c), c).unwrap().unwrap();
                digest(c)
            })
            .collect();
        a.complete_file(&staging(ci), &digests, &[])
            .unwrap()
            .map(|c| c.digest)
    }

    fn add(path: &str, file: &str) -> Op {
        Op::Add {
            path: path.into(),
            source: format!("file:{file}"),
        }
    }

    fn apply(
        a: &Artifacts,
        dir: &Directory,
        ci: &CiClaims,
        ops: &[Op],
    ) -> std::result::Result<super::super::batch::Done, BatchRefused> {
        let grants = [DirGrant {
            dir: "release:iso/".into(),
            owned: None,
            via: None,
            trust: Vec::new(),
        }];
        let w = Writer::Job {
            ci,
            grants: &grants,
            delegation: None,
            handoff: None,
        };
        a.apply(dir, "", ops, &w, None).unwrap()
    }

    fn iso() -> Directory {
        Directory::Publish {
            root: "release".into(),
            top: "iso".into(),
        }
    }

    /// What `path` of `tree` serves: its bytes' sha256, or `None` for nothing or a revoked
    /// file.
    fn served(a: &Artifacts, tree: &ObjectRef, path: &str) -> Option<String> {
        let Some((Resolved::File(e), _)) = a.resolve(tree, path).unwrap() else {
            return None;
        };
        a.readable_file(&e.object).unwrap().map(|(i, _)| i.sha256)
    }

    /// A revoked file is served by no path, link, space or superseded tree, while everything
    /// beside it still is; its chunks only it (or an unpublished file) held complete no new
    /// file, nor publish one, while a chunk it shares with a readable file still does.
    #[test]
    fn a_revoked_file_reads_nowhere_and_its_own_chunks_complete_nothing() {
        let a = open("reads");
        let ci = job(1);
        let secret: [&[u8]; 3] = [b"only-in-secret", b"also-unpublished", b"shared-chunk"];
        let s = complete(&a, &ci, &secret).unwrap();
        let other = complete(&a, &ci, &[b"shared-chunk", b"other-only"]).unwrap();
        let unpublished = complete(&a, &ci, &[b"also-unpublished", b"x"]).unwrap();
        let space = Directory::Space {
            gitlab: ci.gitlab.clone(),
            project_id: 7,
            pipeline: 1,
        };
        apply(&a, &space, &ci, &[add("out/s.iso", &s)]).unwrap();
        apply(
            &a,
            &iso(),
            &ci,
            &[
                add("main/s.iso", &s),
                add("other/s.iso", &s),
                add("main/other.iso", &other),
                Op::Link {
                    path: "main/latest.iso".into(),
                    target: "s.iso".into(),
                },
            ],
        )
        .unwrap();
        let (_, before) = a.current(&iso()).unwrap().unwrap();
        // A later change supersedes the tree holding it: the old tree is a pin on it.
        apply(
            &a,
            &iso(),
            &ci,
            &[Op::Remove {
                path: "other/s.iso".into(),
            }],
        )
        .unwrap();
        let sha = crate::sha256_hex_raw(&secret.concat());
        assert_eq!(
            served(&a, &before.current, "other/s.iso"),
            Some(sha.clone())
        );
        let r = a.revoke(&sha, "ops").unwrap().unwrap();
        assert_eq!((r.generation, r.blocked, r.new), (1, 2, true));
        let (_, now) = a.current(&iso()).unwrap().unwrap();
        let (_, in_space) = a.current(&space).unwrap().unwrap();
        for (tree, path) in [
            (&now.current, "main/s.iso"),
            (&now.current, "main/latest.iso"),
            (&before.current, "other/s.iso"),
            (&before.current, "main/s.iso"),
            (&in_space.current, "out/s.iso"),
        ] {
            assert_eq!(served(&a, tree, path), None, "{path}");
        }
        let other_sha = crate::sha256_hex_raw(b"shared-chunkother-only");
        assert_eq!(served(&a, &now.current, "main/other.iso"), Some(other_sha));
        // Chunks only it, or a file no directory reaches, held: no new file of them.
        for chunks in [
            &[b"only-in-secret".as_slice()][..],
            &[b"also-unpublished", b"y"],
        ] {
            let r = complete(&a, &job(2), chunks);
            assert!(
                matches!(&r, Err(Refused::Revoked(c)) if c.len() == 1),
                "{r:?}"
            );
        }
        // Nor the file itself again, though every chunk was staged anew.
        let mut blocked = vec![digest(b"also-unpublished"), digest(b"only-in-secret")];
        blocked.sort();
        assert_eq!(
            complete(&a, &job(2), &secret),
            Err(Refused::Revoked(blocked))
        );
        // A chunk a readable file shares still completes one.
        complete(&a, &job(2), &[b"shared-chunk", b"z"]).unwrap();
        // A file completed before holding such a chunk publishes nowhere, nor the revoked
        // one, by any source.
        for op in [
            add("main/u.iso", &unpublished),
            add("main/s2.iso", &s),
            Op::Add {
                path: "main/s3.iso".into(),
                source: "space:out/s.iso".into(),
            },
        ] {
            let r = apply(&a, &iso(), &ci, std::slice::from_ref(&op));
            assert!(
                matches!(r, Err(BatchRefused::Conflict { .. })),
                "{op:?}: {r:?}"
            );
        }
        // Revoking it again changes nothing.
        let again = a.revoke(&format!("sha256:{sha}"), "ops").unwrap().unwrap();
        assert_eq!((again.generation, again.blocked, again.new), (1, 2, false));
        // A sha256 the store has not seen is revoked before it arrives.
        let ahead = crate::sha256_hex_raw(b"not uploaded yet");
        assert_eq!(a.revoke(&ahead, "ops").unwrap().unwrap().generation, 2);
        assert_eq!(
            complete(&a, &job(3), &[b"not uploaded yet"]),
            Err(Refused::Revoked(Vec::new()))
        );
        assert!(a.revoke("sha256:nope", "ops").is_err());
    }

    /// A completed file nothing publishes, a multipart one, stays collectible through
    /// revocations: their survey leaves it untouched, and one whose part gc took meanwhile
    /// blocks nothing rather than failing the revocation.
    /// Completion checks cached base chunks against later revocations and refuses
    /// a blocked chunk before staging it.
    #[test]
    fn a_base_computed_before_a_revocation_stages_none_of_what_it_blocks() {
        let a = open("base-race");
        let ci = job(1);
        let secret: [&[u8]; 2] = [b"secret-only", b"secret-too"];
        let s = complete(&a, &ci, &secret).unwrap();
        apply(&a, &iso(), &ci, &[add("main/s.iso", &s)]).unwrap();
        let (_, record) = a.current(&iso()).unwrap().unwrap();
        let Some((resolved, _)) = a.resolve(&record.current, "main").unwrap() else {
            panic!("main is there");
        };
        let base = a.base_chunks(&resolved).unwrap().unwrap();
        let d = digest(secret[0]);
        assert!(base.holds(&d));
        a.revoke(&crate::sha256_hex_raw(&secret.concat()), "test")
            .unwrap()
            .unwrap();
        let next = job(2);
        assert_eq!(
            a.complete_file(&staging(&next), std::slice::from_ref(&d), &[base])
                .unwrap()
                .map(|c| c.digest),
            Err(Refused::Revoked(vec![d.clone()]))
        );
        assert_eq!(
            a.staged(&staging(&next), std::slice::from_ref(&d)).unwrap(),
            [false]
        );
    }

    #[test]
    fn a_revocation_leaves_abandoned_completions_to_gc() {
        let a = open("abandoned");
        let chunks: Vec<Chunk> = (0u16..9000)
            .map(|i| Chunk {
                digest: a.store.put_blob(&i.to_le_bytes()).unwrap(),
                size: 2,
            })
            .collect();
        let bytes: Vec<u8> = (0u16..9000).flat_map(u16::to_le_bytes).collect();
        let info = FileInfo {
            size: bytes.len() as u64,
            sha256: crate::sha256_hex_raw(&bytes),
        };
        let mut big = vec![objects::empty_config()];
        big.extend(objects::file(&chunks, &info).unwrap());
        assert!(big.len() > 3, "parts");
        a.put_objects(&big, &mut a.past_cap()).unwrap();
        let root = digest_hex(&big.last().unwrap().digest).unwrap().to_string();
        let completed = staging(&job(1)).completed_repository().unwrap();
        let markers = Path::new("repos").join(&completed).join("blobs");
        durable::mkdirs(&a.store.root, &markers).unwrap();
        durable::create(&a.store.root.join(&markers).join(&root)).unwrap();
        let day = std::time::Duration::from_secs(86_400);
        super::super::dirs::tests::age(&a.store.root.join("blobs"), 2 * day);

        // Its part gone, as a gc between two surveys may leave it: it blocks nothing.
        let part = digest_hex(&big[1].digest).unwrap().to_string();
        let (path, _) = a.store.find_blob(&part).unwrap();
        std::fs::rename(&path, path.with_extension("aside")).unwrap();
        a.revoke(&crate::sha256_hex_raw(b"one"), "ops")
            .unwrap()
            .unwrap();
        std::fs::rename(path.with_extension("aside"), &path).unwrap();

        // Whole, it is read, and left as old as it was: gc takes it.
        a.revoke(&crate::sha256_hex_raw(b"two"), "ops")
            .unwrap()
            .unwrap();
        a.gc(day, std::time::Duration::ZERO, false).unwrap();
        assert!(a.store.find_blob(&root).is_none(), "the root outlived gc");
        assert!(a.store.find_blob(&part).is_none(), "a part outlived gc");
        assert_eq!(
            a.revoke(&crate::sha256_hex_raw(b"three"), "ops")
                .unwrap()
                .unwrap()
                .generation,
            3
        );
    }

    /// The same bytes chunked two ways are one file to revoke: neither layout reads, and the
    /// chunks of both complete nothing.
    #[test]
    fn a_revocation_covers_every_layout_of_its_bytes() {
        let a = open("layouts");
        let ci = job(1);
        let split = complete(&a, &ci, &[b"lea", b"ked"]).unwrap();
        let whole = complete(&a, &ci, &[b"leaked"]).unwrap();
        assert_ne!(split, whole);
        apply(
            &a,
            &iso(),
            &ci,
            &[add("main/split", &split), add("main/whole", &whole)],
        )
        .unwrap();
        let r = a
            .revoke(&crate::sha256_hex_raw(b"leaked"), "ops")
            .unwrap()
            .unwrap();
        assert_eq!(r.blocked, 3);
        let (_, now) = a.current(&iso()).unwrap().unwrap();
        assert_eq!(served(&a, &now.current, "main/split"), None);
        assert_eq!(served(&a, &now.current, "main/whole"), None);
        for chunk in [b"lea".as_slice(), b"ked", b"leaked"] {
            assert!(
                matches!(
                    complete(&a, &job(2), &[chunk, b"!"]),
                    Err(Refused::Revoked(_))
                ),
                "{chunk:?}"
            );
        }
    }

    /// Revocation waits for a concurrent batch. Chunks shared with a file the batch
    /// publishes remain reusable.
    #[test]
    fn a_revocation_surveys_what_a_racing_batch_published() {
        let a = open("race");
        let ci = job(1);
        let secret = complete(&a, &ci, &[b"secret-only", b"shared"]).unwrap();
        let other = complete(&a, &ci, &[b"shared", b"other-only"]).unwrap();
        apply(&a, &iso(), &ci, &[add("main/s.iso", &secret)]).unwrap();
        let sha = crate::sha256_hex_raw(b"secret-onlyshared");
        std::thread::scope(|scope| {
            // A write under way holds the store lock shared.
            let under_way = a.store.lock_shared().unwrap();
            let revoking = scope.spawn(|| a.revoke(&sha, "ops").unwrap().unwrap());
            std::thread::sleep(std::time::Duration::from_millis(200));
            assert!(!revoking.is_finished(), "revoked under a write");
            apply(&a, &iso(), &ci, &[add("main/other.iso", &other)]).unwrap();
            drop(under_way);
            assert_eq!(revoking.join().unwrap().blocked, 1);
        });
        let r = a.revocations().unwrap();
        assert!(r.blocked(&digest(b"secret-only")));
        assert!(!r.blocked(&digest(b"shared")));
        complete(&a, &job(2), &[b"shared", b"new"]).unwrap();
    }

    /// Kept by gc for good, and read back by a registry opening the store afresh.
    #[test]
    fn the_revocation_list_outlives_gc_and_restarts() {
        let dir = crate::testtmp::root().join("artifact-revoke-gc");
        let _ = std::fs::remove_dir_all(&dir);
        crate::Store::new(dir.join("image")).unwrap();
        let a = open_at(&dir);
        let ci = job(1);
        let f = complete(&a, &ci, &[b"leaked"]).unwrap();
        apply(&a, &iso(), &ci, &[add("main/f", &f)]).unwrap();
        a.revoke(&crate::sha256_hex_raw(b"leaked"), "ops")
            .unwrap()
            .unwrap();
        let day = std::time::Duration::from_secs(86_400);
        a.gc(day, std::time::Duration::ZERO, false).unwrap();
        drop(a);
        let a = open_at(&dir);
        let r = a.revocations().unwrap();
        assert_eq!(r.generation(), 1);
        assert!(r.revoked(&crate::sha256_hex_raw(b"leaked")));
        assert!(r.blocked(&digest(b"leaked")));
    }

    /// A crash, or a power cut, at every point of a revocation, the first or one replacing a
    /// list, leaves the list as it was or with the file revoked, reaching every object it
    /// names. A retry in the same process then succeeds, and what it acknowledged survives
    /// a power cut after it.
    #[test]
    fn a_crash_anywhere_leaves_a_whole_list() {
        use super::super::dirs::tests::Durability;
        use super::super::durable::log;
        let base = crate::testtmp::root().join("artifact-revoke-crash");
        let sha = crate::sha256_hex_raw(b"leakedmore");
        let earlier = crate::sha256_hex_raw(b"revoked earlier");
        let fresh = |tag: String, replacing: bool| {
            let dir = base.join(tag);
            let _ = std::fs::remove_dir_all(&dir);
            crate::Store::new(dir.join("image")).unwrap();
            let a = open_at(&dir);
            let ci = job(1);
            let f = complete(&a, &ci, &[b"leaked", b"more"]).unwrap();
            apply(&a, &iso(), &ci, &[add("main/f", &f)]).unwrap();
            if replacing {
                a.revoke(&earlier, "ops").unwrap().unwrap();
            }
            (a, dir)
        };
        for replacing in [false, true] {
            let first = u64::from(replacing);
            let (a, _) = fresh(format!("{replacing}"), replacing);
            log::start();
            a.revoke(&sha, "ops").unwrap().unwrap();
            let points = log::take().len();
            assert!(points >= 8, "{points}");
            for (n, power_cut) in (1..=points).flat_map(|n| [(n, false), (n, true)]) {
                let at = format!("{replacing} {n} {power_cut}");
                let (a, dir) = fresh(format!("{replacing}-{n}-{power_cut}"), replacing);
                log::start();
                log::crash_after(n);
                if let Err(e) = a.revoke(&sha, "ops") {
                    assert!(format!("{e:#}").contains(log::CRASHED), "{at}: {e:#}");
                }
                let mut events = log::take();
                // Retried at once, by the same registry: acknowledged, so durable.
                log::start();
                let again = a.revoke(&sha, "ops").unwrap().unwrap();
                assert_eq!(again.generation, first + 1, "{at}");
                events.extend(log::take());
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
                let r = a.revocations().unwrap_or_else(|e| panic!("{at}: {e:#}"));
                assert_eq!(r.generation(), first + 1, "{at}");
                assert!(r.revoked(&sha), "{at}");
                assert_eq!(r.revoked(&earlier), replacing, "{at}");
                assert!(r.blocked(&digest(b"leaked")), "{at}");
            }
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
