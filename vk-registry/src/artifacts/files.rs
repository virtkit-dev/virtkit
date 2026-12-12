//! Chunks are staged per pipeline. Completion computes the file's size and SHA-256 outside
//! directory locks. Probes refresh staged chunks' gc grace period.

use std::path::Path;

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

use super::objects::{self, Chunk, FileInfo};
use super::{Artifacts, WriteRefused, durable};
use crate::digest_hex;

/// The largest chunk taken: FastCDC's maximum.
pub const MAX_CHUNK: usize = 16 << 20;

/// The pipeline whose staging area chunks go to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Staging {
    pub gitlab: String,
    pub project_id: u64,
    pub pipeline: u64,
}

impl Staging {
    /// Its repository: `staging/<gitlab>/<project>/<pipeline>`.
    pub fn repository(&self) -> Result<String> {
        if !vk_hub_proto::valid_id(&self.gitlab) {
            bail!("{:?} is not an instance ID", self.gitlab);
        }
        Ok(format!(
            "staging/{}/{}/{}",
            self.gitlab, self.project_id, self.pipeline
        ))
    }

    /// `completed/<gitlab>/<project>/<pipeline>` records files the registry built for this
    /// pipeline. A client can stage arbitrary bytes, including a file object, so staging
    /// alone cannot prove completion.
    pub fn completed_repository(&self) -> Result<String> {
        self.repository()
            .map(|r| r.replacen("staging/", "completed/", 1))
    }
}

/// Why a chunk or file was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// The bytes do not hash to the digest they came under.
    Digest,
    /// Larger than [`MAX_CHUNK`].
    TooLarge,
    /// The store is at its cap.
    Full,
    /// The registry is handing over: retry.
    HandingOver,
    /// Chunks the file names that the caller's staging lacks, by digest.
    Missing(Vec<String>),
    /// The file is revoked, or holds chunks only revoked files held, listed by digest.
    Revoked(Vec<String>),
}

impl From<WriteRefused> for Refused {
    fn from(r: WriteRefused) -> Self {
        match r {
            WriteRefused::Full => Refused::Full,
            WriteRefused::HandingOver => Refused::HandingOver,
        }
    }
}

/// `r`'s error as the refusal it carries, or the error.
fn refusal<T>(r: Result<T>) -> Result<std::result::Result<T, Refused>> {
    match r {
        Ok(v) => Ok(Ok(v)),
        Err(e) => match WriteRefused::of(&e) {
            Some(w) => Ok(Err(w.into())),
            None => Err(e),
        },
    }
}

/// A completed file: its object's digest, size and sha256.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Completed {
    pub digest: String,
    pub info: FileInfo,
}

impl Artifacts {
    /// Store the chunk `raw`, which must hash to `digest`, durably, and stage it for
    /// `staging`.
    pub fn put_chunk(
        &self,
        staging: &Staging,
        digest: &str,
        raw: &[u8],
    ) -> Result<std::result::Result<(), Refused>> {
        let repository = staging.repository()?;
        let Some(hex) = digest_hex(digest) else {
            return Ok(Err(Refused::Digest));
        };
        if raw.len() > MAX_CHUNK {
            return Ok(Err(Refused::TooLarge));
        }
        if crate::sha256_hex_raw(raw) != hex {
            return Ok(Err(Refused::Digest));
        }
        let _writing = match self.writing() {
            Ok(w) => w,
            Err(r) => return Ok(Err(r.into())),
        };
        let held = self.store.find_blob(hex).is_some();
        let stored = if held || crate::has_compressed_magic(raw) {
            None
        } else {
            Some(
                crate::zctx::compress_stored(raw, self.store.stored_frames)
                    .context("zstd-compressing")?,
            )
            .filter(|z| z.len() < raw.len())
        };
        let (path, bytes) = match &stored {
            Some(z) => (self.store.zstd_blob_path(hex), z.as_slice()),
            None => (self.store.blob_path(hex), raw),
        };
        // Reserved before the lock, where a refusal may count the store again.
        let need = if held {
            0
        } else {
            self.allocation(bytes.len() as u64)
        };
        let mut reservation = match self.reserve(need, true) {
            Ok(r) => r,
            Err(r) => return Ok(Err(r.into())),
        };
        let _shared = self.store.lock_shared()?;
        refusal(
            self.put_blob(hex, &path, bytes, &mut reservation)
                .and_then(|()| {
                    let marker = Path::new("repos").join(&repository).join("blobs");
                    durable::mkdirs(&self.store.root, &marker)?;
                    durable::create(&self.store.repo_blob_path(&repository, hex))
                }),
        )
    }

    /// Whether each of `digests` is staged for `staging`, in order; each that is has its
    /// grace window restarted. Under the store lock shared, so no gc sweep decides a chunk is
    /// idle between the lookup and the refresh: one reported present stays for the grace
    /// period. A chunk whose refresh fails is reported missing.
    pub fn staged(&self, staging: &Staging, digests: &[String]) -> Result<Vec<bool>> {
        let repository = staging.repository()?;
        let _shared = self.store.lock_shared()?;
        Ok(digests
            .iter()
            .map(|d| {
                digest_hex(d).is_some_and(|hex| {
                    self.store.repo_has_blob(&repository, hex)
                        && self.store.find_blob(hex).is_some_and(|(path, _)| {
                            std::fs::File::open(path)
                                .and_then(|f| f.set_modified(std::time::SystemTime::now()))
                                .is_ok()
                        })
                })
            })
            .collect())
    }

    /// Complete a file from `digests`, chunks staged for `staging`, in order: read them for
    /// its size and sha256, then store its object durably, and record the pipeline completed
    /// it ([`Staging::completed_repository`]) once it is. A hand-over stops it between
    /// chunks.
    pub fn complete_file(
        &self,
        staging: &Staging,
        digests: &[String],
    ) -> Result<std::result::Result<Completed, Refused>> {
        if digests.iter().any(|d| digest_hex(d).is_none()) {
            return Ok(Err(Refused::Digest));
        }
        let completed = staging.completed_repository()?;
        let _writing = match self.writing() {
            Ok(w) => w,
            Err(r) => return Ok(Err(r.into())),
        };
        let present = self.staged(staging, digests)?;
        let missing: Vec<String> = digests
            .iter()
            .zip(&present)
            .filter(|(_, p)| !**p)
            .map(|(d, _)| d.clone())
            .collect();
        if !missing.is_empty() {
            return Ok(Err(Refused::Missing(missing)));
        }
        // Read without a lock: each chunk was just touched, so gc leaves it for its grace.
        let mut hash = Sha256::new();
        let mut chunks = Vec::with_capacity(digests.len());
        for d in digests {
            if self.handing_over() {
                return Ok(Err(Refused::HandingOver));
            }
            let hex = digest_hex(d).expect("checked above");
            let Some(raw) = self.store.get_blob(hex)? else {
                return Ok(Err(Refused::Missing(vec![d.clone()])));
            };
            hash.update(&raw);
            chunks.push(Chunk {
                digest: d.clone(),
                size: raw.len() as u64,
            });
        }
        let info = FileInfo {
            size: chunks.iter().map(|c| c.size).sum(),
            sha256: crate::hex_of(&hash.finalize()),
        };
        let mut file = vec![objects::empty_config()];
        file.extend(objects::file(&chunks, &info)?);
        let mut reservation = match self.reserve(self.needed(&file), true) {
            Ok(r) => r,
            Err(r) => return Ok(Err(r.into())),
        };
        let _shared = self.store.lock_shared()?;
        // Checked again, and touched, under the lock: a publication checks them once more.
        if let Some(gone) = digests
            .iter()
            .find(|d| !self.store.has_blob(digest_hex(d).expect("checked above")))
        {
            return Ok(Err(Refused::Missing(vec![gone.clone()])));
        }
        // Against the revocation list as it is now: a revocation commits under the store
        // lock exclusive, so none lands between this check and the file's write.
        let revocations = self.revocations()?;
        let mut blocked: Vec<String> = digests
            .iter()
            .filter(|d| revocations.blocked(d))
            .cloned()
            .collect();
        if !blocked.is_empty() || revocations.revoked(&info.sha256) {
            blocked.sort_unstable();
            blocked.dedup();
            return Ok(Err(Refused::Revoked(blocked)));
        }
        let digest = file.last().expect("a file has a root").digest.clone();
        let hex = digest_hex(&digest).expect("an object's digest");
        Ok(
            refusal(self.put_objects(&file, &mut reservation).and_then(|()| {
                let marker = Path::new("repos").join(&completed).join("blobs");
                durable::mkdirs(&self.store.root, &marker)?;
                durable::create(&self.store.repo_blob_path(&completed, hex))
            }))?
            .map(|()| Completed { digest, info }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifacts::ArtifactsSpec;
    use crate::artifacts::objects::MANIFEST;

    fn staging(pipeline: u64) -> Staging {
        Staging {
            gitlab: "ab".repeat(16),
            project_id: 7,
            pipeline,
        }
    }

    fn digest(raw: &[u8]) -> String {
        format!("sha256:{}", crate::sha256_hex_raw(raw))
    }

    fn open(tag: &str, cap: u64) -> Artifacts {
        let dir = crate::testtmp::root().join(format!("artifact-files-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        crate::Store::new(dir.join("image")).unwrap();
        let spec = ArtifactsSpec {
            root: dir.join("artifacts"),
            cap,
            publish: Vec::new(),
            ..Default::default()
        };
        Artifacts::open(&spec, &dir.join("image")).unwrap()
    }

    #[test]
    fn a_chunk_is_staged_for_its_pipeline_only() {
        let a = open("staged", 1 << 30);
        let chunk = b"some chunk of a build".repeat(100);
        let d = digest(&chunk);
        assert_eq!(
            a.staged(&staging(1), std::slice::from_ref(&d)).unwrap(),
            [false]
        );
        a.put_chunk(&staging(1), &d, &chunk).unwrap().unwrap();
        assert_eq!(
            a.staged(&staging(1), std::slice::from_ref(&d)).unwrap(),
            [true]
        );
        assert_eq!(
            a.staged(&staging(2), std::slice::from_ref(&d)).unwrap(),
            [false]
        );
        // Stored compressed, it still reads back whole.
        let hex = digest_hex(&d).unwrap();
        assert!(a.store.find_blob(hex).unwrap().1);
        assert_eq!(a.store.get_blob(hex).unwrap().unwrap(), chunk);
        assert_eq!(
            a.put_chunk(&staging(1), &d, b"other bytes").unwrap(),
            Err(Refused::Digest)
        );
        assert_eq!(
            a.put_chunk(&staging(1), "sha256:nope", &chunk).unwrap(),
            Err(Refused::Digest)
        );
        let big = vec![7u8; MAX_CHUNK + 1];
        assert_eq!(
            a.put_chunk(&staging(1), &digest(&big), &big).unwrap(),
            Err(Refused::TooLarge)
        );
    }

    /// After a crash or power cut at any staging step, the pipeline can complete a file
    /// from a staged chunk or upload the missing chunk again.
    #[test]
    fn a_crash_while_staging_never_stages_a_missing_chunk() {
        use crate::artifacts::dirs::tests::{Durability, open_at};
        use crate::artifacts::durable::log;
        let chunk = b"a chunk staged through a crash".repeat(50);
        let d = digest(&chunk);
        let base = crate::testtmp::root().join("artifact-files-staging-crash");
        let fresh = |n: usize, cut: bool| {
            let dir = base.join(format!("{n}-{cut}"));
            let _ = std::fs::remove_dir_all(&dir);
            crate::Store::new(dir.join("image")).unwrap();
            (open_at(&dir), dir)
        };
        let (a, _) = fresh(0, false);
        log::start();
        a.put_chunk(&staging(1), &d, &chunk).unwrap().unwrap();
        let points = log::take().len();
        assert!(points >= 4, "{points}");
        for (n, power_cut) in (1..=points).flat_map(|n| [(n, false), (n, true)]) {
            let (a, dir) = fresh(n, power_cut);
            log::start();
            log::crash_after(n);
            let e = a.put_chunk(&staging(1), &d, &chunk).unwrap_err();
            assert!(format!("{e:#}").contains(log::CRASHED), "{n}: {e:#}");
            let events = log::take();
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
            let staged = a.staged(&staging(1), std::slice::from_ref(&d)).unwrap()[0];
            if !staged {
                a.put_chunk(&staging(1), &d, &chunk).unwrap().unwrap();
            }
            a.complete_file(&staging(1), std::slice::from_ref(&d))
                .unwrap()
                .unwrap_or_else(|r| panic!("{n} {power_cut}: {r:?}"));
            let hex = digest_hex(&d).unwrap();
            assert_eq!(a.store.get_blob(hex).unwrap().unwrap(), chunk);
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Incompressible, so stored as they are.
    fn noise(seed: u64) -> Vec<u8> {
        let mut x = seed;
        (0..4096)
            .map(|_| {
                x = x
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (x >> 56) as u8
            })
            .collect()
    }

    /// A chunk reserves its allocation, a block more than its 4096 bytes: one fits, a second
    /// does not.
    #[test]
    fn the_store_refuses_chunks_past_its_cap() {
        let a = open("cap", 2 * 4096 + 100);
        let (one, two) = (noise(1), noise(2));
        a.put_chunk(&staging(1), &digest(&one), &one)
            .unwrap()
            .unwrap();
        assert_eq!(
            a.put_chunk(&staging(1), &digest(&two), &two).unwrap(),
            Err(Refused::Full)
        );
        // At the cap, another pipeline can still stage an existing chunk.
        a.put_chunk(&staging(2), &digest(&one), &one)
            .unwrap()
            .unwrap();
    }

    /// Chunks stored at once never take the store past its cap together.
    #[test]
    fn concurrent_chunks_share_the_cap() {
        let a = open("concurrent", 10 * 4096);
        let chunks: Vec<Vec<u8>> = (1..=16).map(noise).collect();
        let taken = std::thread::scope(|s| {
            let all: Vec<_> = chunks
                .iter()
                .map(|c| {
                    let a = &a;
                    s.spawn(move || a.put_chunk(&staging(1), &digest(c), c).unwrap())
                })
                .collect();
            all.into_iter()
                .map(|t| t.join().unwrap())
                .filter(|r| match r {
                    Ok(()) => true,
                    Err(Refused::Full) => false,
                    Err(e) => panic!("{e:?}"),
                })
                .count()
        });
        assert!((1..16).contains(&taken), "{taken}");
        assert!(a.used() <= 10 * 4096, "{}", a.used());
    }

    /// A probe waits for gc's exclusive lock. Its refresh protects the chunk even if
    /// gc already scheduled it for removal.
    #[test]
    fn a_probe_never_races_a_sweep() {
        let a = open("probe-gc", 1 << 30);
        let chunk = noise(3);
        let d = digest(&chunk);
        a.put_chunk(&staging(1), &d, &chunk).unwrap().unwrap();
        let hex = digest_hex(&d).unwrap().to_string();
        let day = std::time::Duration::from_secs(86_400);
        let age = || {
            let (path, _) = a.store.find_blob(&hex).unwrap();
            std::fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(std::time::SystemTime::now() - 3 * day)
                .unwrap();
        };
        let probe = || a.staged(&staging(1), std::slice::from_ref(&d)).unwrap();
        let exclusive = a.store.lock_exclusive().unwrap();
        std::thread::scope(|s| {
            let probing = s.spawn(probe);
            std::thread::sleep(std::time::Duration::from_millis(100));
            assert!(!probing.is_finished(), "the probe waits for the spell");
            drop(exclusive);
            assert_eq!(probing.join().unwrap(), [true]);
        });
        // Probed after a gc planned to sweep it, before the sweep: it stays.
        age();
        let policy = crate::GcPolicy::new(day, day, false);
        let between = |phase: crate::Phase| {
            if phase == crate::Phase::Sweep {
                assert_eq!(probe(), [true]);
            }
        };
        a.store.gc_between(&policy, &between).unwrap();
        assert!(a.store.find_blob(&hex).is_some());
        // Left alone, it goes, and no probe finds it after.
        age();
        a.store.gc_between(&policy, &|_| {}).unwrap();
        assert!(a.store.find_blob(&hex).is_none());
        assert_eq!(probe(), [false]);
    }

    /// Hand-over refuses new chunk uploads and file completions until writes resume.
    #[test]
    fn a_hand_over_refuses_chunks_and_files() {
        let a = open("handover", 1 << 30);
        let chunk = b"staged before".to_vec();
        let d = digest(&chunk);
        a.put_chunk(&staging(1), &d, &chunk).unwrap().unwrap();
        assert!(a.stop_writes(std::time::Duration::from_secs(1)));
        assert_eq!(
            a.put_chunk(&staging(1), &digest(b"after"), b"after")
                .unwrap(),
            Err(Refused::HandingOver)
        );
        assert_eq!(
            a.complete_file(&staging(1), std::slice::from_ref(&d))
                .unwrap(),
            Err(Refused::HandingOver)
        );
        a.resume_writes();
        a.complete_file(&staging(1), std::slice::from_ref(&d))
            .unwrap()
            .unwrap();
    }

    #[test]
    fn a_file_is_completed_from_staged_chunks_only() {
        let a = open("complete", 1 << 30);
        let parts: [&[u8]; 3] = [b"first ", b"second ", b"third"];
        let digests: Vec<String> = parts.iter().map(|p| digest(p)).collect();
        for (p, d) in parts.iter().zip(&digests).take(2) {
            a.put_chunk(&staging(1), d, p).unwrap().unwrap();
        }
        // Staged elsewhere does not count.
        a.put_chunk(&staging(2), &digests[2], parts[2])
            .unwrap()
            .unwrap();
        assert_eq!(
            a.complete_file(&staging(1), &digests).unwrap(),
            Err(Refused::Missing(vec![digests[2].clone()]))
        );
        a.put_chunk(&staging(1), &digests[2], parts[2])
            .unwrap()
            .unwrap();
        let done = a.complete_file(&staging(1), &digests).unwrap().unwrap();
        // Recorded as completed by its pipeline alone.
        let hex = digest_hex(&done.digest).unwrap();
        let completed = |p: u64| staging(p).completed_repository().unwrap();
        assert!(a.store.repo_has_blob(&completed(1), hex));
        assert!(!a.store.repo_has_blob(&completed(2), hex));
        assert!(
            !a.store
                .repo_has_blob(&staging(1).repository().unwrap(), hex)
        );
        let whole = parts.concat();
        assert_eq!(done.info.size, whole.len() as u64);
        assert_eq!(done.info.sha256, crate::sha256_hex_raw(&whole));
        let (info, chunks) = a
            .file(&objects::ObjectRef {
                media_type: MANIFEST.into(),
                digest: done.digest.clone(),
                size: 0,
            })
            .unwrap();
        assert_eq!(info, done.info);
        assert_eq!(chunks.iter().map(|c| c.size).collect::<Vec<_>>(), [6, 7, 5]);
        assert_eq!(
            a.complete_file(&staging(1), &["sha256:x".to_string()])
                .unwrap(),
            Err(Refused::Digest)
        );
    }
}
