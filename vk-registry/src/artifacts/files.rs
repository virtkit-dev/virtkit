//! Chunks are staged per pipeline. Completion computes the file's size and SHA-256 outside
//! directory locks. Probes refresh staged chunks' gc grace period.

use std::borrow::Cow;
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

use super::bases::ChunkSet;
use super::objects::{self, Chunk, FileInfo, Usage};
use super::{Artifacts, WriteRefused, durable, quota};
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
    /// It would pass a quota: which, and by what.
    Quota(String),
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

/// When the file `meta` describes was last modified, in seconds since the epoch.
/// [`mtime`] of a file looked at below the store's root.
pub(crate) fn mtime_at(meta: &vk_fs::Stat) -> u64 {
    u64::try_from(meta.mtime_sec).unwrap_or(0)
}

/// Build the objects that accompany the chunks, in order, and how a tree names the file. The
/// shared empty config comes first, followed by any parts and finally the file object.
pub(crate) fn file_objects(
    chunks: &[Chunk],
    info: &FileInfo,
) -> Result<(Vec<objects::Object>, objects::ObjectRef)> {
    let built = objects::file(chunks, info)?;
    let root = objects::file_ref(&built)?;
    let mut file = vec![objects::empty_config()];
    file.extend(built);
    Ok((file, root))
}

/// A completed file: its object's digest, size and sha256.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Completed {
    pub digest: String,
    pub info: FileInfo,
}

impl Artifacts {
    /// How to store the blob `raw`, whose digest is `hex`: the path and the bytes to give
    /// [`Artifacts::put_blob`], and the space to reserve. The bytes are compressed if that saves
    /// space. The space is 0 if the blob is already stored.
    pub(super) fn stored_form<'r>(
        &self,
        hex: &str,
        raw: &'r [u8],
    ) -> Result<(vk_fs::At<'_>, Cow<'r, [u8]>, u64)> {
        if self.store.find_blob(hex).is_some() {
            return Ok((self.store.blob_path(hex), raw.into(), 0));
        }
        if !crate::has_compressed_magic(raw) {
            let z = crate::zctx::compress_stored_bounded(raw, self.store.stored_frames)
                .context("zstd-compressing")?;
            if z.len() < raw.len() {
                let need = self.allocation(z.len() as u64);
                return Ok((self.store.zstd_blob_path(hex), z.into(), need));
            }
        }
        let need = self.allocation(raw.len() as u64);
        Ok((self.store.blob_path(hex), raw.into(), need))
    }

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
        // Reserved before the lock, where a refusal may count the store again.
        let (path, bytes, need) = self.stored_form(hex, raw)?;
        let mut reservation = match self.reserve(need, true) {
            Ok(r) => r,
            Err(r) => return Ok(Err(r.into())),
        };
        let _shared = self.store.lock_shared()?;
        // Held against the pipeline and its project, unless staged there and still counted:
        // under the lock, so no gc takes the marker between this check and the write.
        let now = vk_peer::now_secs();
        let counted = self.marked(&repository, hex, now) == Some(true);
        let hold = match self.hold(
            staging,
            Usage {
                bytes: if counted { 0 } else { raw.len() as u64 },
                entries: 0,
            },
            Usage::default(),
            now,
        )? {
            Ok(h) => h,
            Err(over) => return Ok(Err(Refused::Quota(over))),
        };
        let put = refusal(
            self.put_blob(hex, &path, &bytes, &mut reservation)
                .and_then(|()| self.mark(&repository, hex)),
        );
        match &put {
            // Charged to the upload that made the marker count, once, from when it does.
            Ok(Ok(Some(at))) => hold.recent(raw.len() as u64, *at),
            Ok(Ok(None)) => drop(hold),
            // The marker may be there all the same: the project is counted again.
            Ok(Err(_)) | Err(_) => hold.recount(),
        }
        put.map(|r| r.map(|_| ()))
    }

    /// Report whether each chunk is staged for `staging`, in input order. Staging expires
    /// [`quota::STAGED_FOR`] after the staging hour ends. Uploading an expired chunk
    /// charges it again. Refresh each chunk's grace period under the shared store lock
    /// so gc cannot sweep it between lookup and refresh. Report failed refreshes as misses.
    pub fn staged(&self, staging: &Staging, digests: &[String]) -> Result<Vec<bool>> {
        self.present(staging, digests, &[])
    }

    /// [`Artifacts::staged`], a chunk one of `bases` holds counting as present too, its grace
    /// window restarted the same way: what a probe answers.
    pub fn present(
        &self,
        staging: &Staging,
        digests: &[String],
        bases: &[Arc<ChunkSet>],
    ) -> Result<Vec<bool>> {
        let repository = staging.repository()?;
        let _shared = self.store.lock_shared()?;
        let now = vk_peer::now_secs();
        Ok(digests
            .iter()
            .map(|d| {
                digest_hex(d).is_some_and(|hex| {
                    (self.marked(&repository, hex, now) == Some(true)
                        || bases.iter().any(|b| b.holds(d)))
                        && self.store.find_blob(hex).is_some_and(|(path, _)| {
                            path.open()
                                .and_then(|f| f.set_modified(std::time::SystemTime::now()))
                                .is_ok()
                        })
                })
            })
            .collect())
    }

    /// Stage a base chunk against the caller's hold and refresh its gc grace period.
    /// The shared store lock keeps gc and revocation out between validation and marking.
    /// Return the new marker's timestamp, or `None` if the marker already counted.
    fn stage_based(
        &self,
        staging: &Staging,
        digest: &str,
    ) -> Result<std::result::Result<Option<u64>, Refused>> {
        let repository = staging.repository()?;
        let hex = digest_hex(digest).context("a chunk's digest")?;
        let _shared = self.store.lock_shared()?;
        let Some((path, _)) = self.store.find_blob(hex) else {
            return Ok(Err(Refused::Missing(vec![digest.to_string()])));
        };
        // A base's set may predate a revocation that now blocks the chunk.
        if self.revocations()?.blocked(digest) {
            return Ok(Err(Refused::Revoked(vec![digest.to_string()])));
        }
        path.open()
            .and_then(|f| f.set_modified(std::time::SystemTime::now()))
            .with_context(|| format!("restarting the grace of {}", path.display()))?;
        Ok(Ok(self.mark(&repository, hex)?))
    }

    /// Complete a file from staged chunks and `bases` in `digests` order. Reserve pipeline
    /// and project quota for the file and for each chunk [`Artifacts::stage_based`] must
    /// stage. A quota refusal costs nothing. Later failures leave staged chunks charged.
    /// Compute the size and SHA-256, store the file durably, then record completion in
    /// [`Staging::completed_repository`]. A file that still counts incurs no second charge.
    /// Hand-over interrupts completion between chunks.
    pub fn complete_file(
        &self,
        staging: &Staging,
        digests: &[String],
        bases: &[Arc<ChunkSet>],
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
        let mut missing: Vec<String> = Vec::new();
        let mut based: Vec<&String> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for (d, p) in digests.iter().zip(&present) {
            if *p {
                continue;
            }
            match bases.iter().any(|b| b.holds(d)) {
                true if seen.insert(d.as_str()) => based.push(d),
                true => {}
                false => missing.push(d.clone()),
            }
        }
        if !missing.is_empty() {
            return Ok(Err(Refused::Missing(missing)));
        }
        // The file's length, and what staging the base's chunks adds, held against the
        // pipeline and its project before anything is staged or read; charged as it lands.
        let mut lens = std::collections::HashMap::new();
        let mut size = 0u64;
        for d in digests {
            match self.store.blob_len(digest_hex(d).expect("checked above"))? {
                Some(n) => {
                    size = size.saturating_add(n);
                    lens.insert(d.as_str(), n);
                }
                None => return Ok(Err(Refused::Missing(vec![d.clone()]))),
            }
        }
        let staged_len: u64 = based.iter().map(|d| lens[d.as_str()]).sum();
        let now = vk_peer::now_secs();
        let grow = |bytes| Usage { bytes, entries: 0 };
        let hold = match self.hold(staging, grow(staged_len + size), Usage::default(), now)? {
            Ok(h) => h,
            // A retry of a completion that still counts adds no file.
            Err(_) if self.completed_lately(&completed, digests, now)? => {
                match self.hold(staging, grow(staged_len), Usage::default(), now)? {
                    Ok(h) => h,
                    Err(over) => return Ok(Err(Refused::Quota(over))),
                }
            }
            Err(over) => return Ok(Err(Refused::Quota(over))),
        };
        let mut charges = Vec::new();
        for d in based {
            if self.handing_over() {
                hold.recount();
                return Ok(Err(Refused::HandingOver));
            }
            match self.stage_based(staging, d) {
                Ok(Ok(Some(at))) => charges.push((lens[d.as_str()], at)),
                Ok(Ok(None)) => {}
                Ok(Err(r)) => {
                    hold.recount();
                    return Ok(Err(r));
                }
                Err(e) => {
                    hold.recount();
                    return Err(e);
                }
            }
        }
        // Read without a lock: each chunk was just touched, so gc leaves it for its grace.
        let read = self.complete_staged(digests);
        let (file, info) = match read {
            Ok(Ok(read)) => read,
            Ok(Err(r)) => {
                hold.recount();
                return Ok(Err(r));
            }
            Err(e) => {
                hold.recount();
                return Err(e);
            }
        };
        let digest = file.last().expect("a file has a root").digest.clone();
        let put = self.store_completed(&file, &info, digests, &completed);
        match &put {
            // A file completed again while it still counts is charged once.
            Ok(Ok(Some(at))) => {
                charges.push((info.size, *at));
                hold.recent_all(&charges);
            }
            Ok(Ok(None)) => hold.recent_all(&charges),
            Ok(Err(_)) | Err(_) => hold.recount(),
        }
        Ok(put?.map(|_| Completed { digest, info }))
    }

    /// The objects of the file `digests` make, read from the store, and its size and sha256.
    #[allow(clippy::type_complexity)]
    fn complete_staged(
        &self,
        digests: &[String],
    ) -> Result<std::result::Result<(Vec<objects::Object>, FileInfo), Refused>> {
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
        Ok(Ok((file_objects(&chunks, &info)?.0, info)))
    }

    /// Store `file`, of `info` from `digests`, durably, and record it in `completed`: when
    /// the record counts from, `None` if one counted already.
    fn store_completed(
        &self,
        file: &[objects::Object],
        info: &FileInfo,
        digests: &[String],
        completed: &str,
    ) -> Result<std::result::Result<Option<u64>, Refused>> {
        let mut reservation = match self.reserve(self.needed(file), true) {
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
        let hex = digest_hex(&file.last().expect("a file has a root").digest)
            .expect("an object's digest")
            .to_string();
        refusal(
            self.put_objects(file, &mut reservation)
                .and_then(|()| self.mark(completed, &hex)),
        )
    }

    /// Whether `repository` has a current marker for `hex`. A marker expires
    /// [`quota::STAGED_FOR`] after its creation or renewal hour. An expired marker
    /// returns `Some(false)`, a current one `Some(true)`.
    pub(crate) fn marked(&self, repository: &str, hex: &str, now: u64) -> Option<bool> {
        let meta = self.store.repo_blob_path(repository, hex).metadata().ok()?;
        Some(quota::recent(mtime_at(&meta), now))
    }

    /// Record `hex` in `repository`, durably: mark it, or mark again what was marked too long
    /// ago to count. When the marker this call made counts from, to be charged by the hour of
    /// that time; `None` if it counted already. Renewals are serialized, so two never both
    /// charge one marker. A marker found counting is synced all the same: the writer that made
    /// or renewed it may not have synced it yet, or may have crashed before it did.
    pub(crate) fn mark(&self, repository: &str, hex: &str) -> Result<Option<u64>> {
        let path = self.store.repo_blob_path(repository, hex);
        let now = vk_peer::now_secs();
        let marked = |at: &vk_fs::Held| {
            let meta = at.metadata().ok()?;
            Some(quota::recent(mtime_at(&meta), now))
        };
        // Its directory, the shard of a sharded store included, is one from here on.
        let marker = durable::place(&path)?;
        let made = match marked(&marker) {
            Some(true) => {
                durable::sync_existing(&marker)?;
                false
            }
            Some(false) => {
                let _renewing = self.renewing.lock().unwrap_or_else(|e| e.into_inner());
                if marked(&marker) != Some(false) {
                    durable::sync_existing(&marker)?;
                    return Ok(None);
                }
                let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(now);
                marker
                    .open_with(vk_fs::Open::new().write())
                    .and_then(|f| f.set_modified(at))
                    .with_context(|| format!("marking {marker} again"))?;
                durable::log::event(durable::log::Event::Touched(durable::shown(&marker)))?;
                durable::sync_existing(&marker)?;
                true
            }
            None => durable::create(&marker)?,
        };
        if !made {
            return Ok(None);
        }
        let meta = marker
            .metadata()
            .with_context(|| format!("reading {marker}"))?;
        Ok(Some(mtime_at(&meta)))
    }

    /// Whether `completed` records a file of exactly the chunks `digests` that still counts at
    /// `now`: a retry of its completion, which charges nothing.
    fn completed_lately(&self, completed: &str, digests: &[String], now: u64) -> Result<bool> {
        let markers = Path::new("repos").join(completed).join("blobs");
        let mut found = false;
        self.store.each_marker(&markers, true, |hex, e| {
            if !quota::recent(mtime_at(&e.at().stat()?), now) {
                return Ok(ControlFlow::Continue(()));
            }
            let Some(bytes) = self.store.read_blob_capped(hex, objects::MAX_OBJECT)? else {
                return Ok(ControlFlow::Continue(()));
            };
            let chunks = match objects::parse_file(&bytes)?.1 {
                objects::FileBody::Chunks(c) => c,
                objects::FileBody::Parts(parts) => {
                    let mut all = Vec::new();
                    for (part, _) in parts {
                        let hex = digest_hex(&part.digest).context("a part's digest")?;
                        // A part gc took: not a file to complete again.
                        let Some(bytes) = self.store.read_blob_capped(hex, objects::MAX_OBJECT)?
                        else {
                            all.clear();
                            break;
                        };
                        all.extend(objects::parse_part(&bytes)?);
                    }
                    all
                }
            };
            found = chunks.len() == digests.len()
                && chunks.iter().zip(digests).all(|(c, d)| c.digest == *d);
            Ok(match found {
                true => ControlFlow::Break(()),
                false => ControlFlow::Continue(()),
            })
        })?;
        Ok(found)
    }

    /// The size of the file the registry completed as object `hex`, `None` if the store does
    /// not hold it.
    pub(crate) fn completed_size(&self, hex: &str) -> Result<Option<u64>> {
        let Some(bytes) = self.store.read_blob_capped(hex, objects::MAX_OBJECT)? else {
            return Ok(None);
        };
        Ok(Some(objects::parse_file(&bytes)?.0.size))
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
            a.complete_file(&staging(1), std::slice::from_ref(&d), &[])
                .unwrap()
                .unwrap_or_else(|r| panic!("{n} {power_cut}: {r:?}"));
            let hex = digest_hex(&d).unwrap();
            assert_eq!(a.store.get_blob(hex).unwrap().unwrap(), chunk);
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A chunk staged again is acknowledged only once its marker is durable: after a crash
    /// just past the marker's creation, the retry syncs the marker the crash left unsynced,
    /// and a marker renewed is synced with its new time.
    #[test]
    fn a_retry_acknowledges_only_a_durable_marker() {
        use crate::artifacts::dirs::tests::{Durability, open_at};
        use crate::artifacts::durable::log::{self, Event};
        let chunk = b"a chunk staged again".repeat(50);
        let d = digest(&chunk);
        let hex = digest_hex(&d).unwrap();
        let base = crate::testtmp::root().join("artifact-files-marker-retry");
        let fresh = |tag: &str| {
            let dir = base.join(tag);
            let _ = std::fs::remove_dir_all(&dir);
            crate::Store::new(dir.join("image")).unwrap();
            let a = open_at(&dir);
            let marker =
                crate::path_of((a.store).repo_blob_path(&staging(1).repository().unwrap(), hex));
            (a, dir, marker)
        };
        // Where staging the chunk creates its marker.
        let (a, _, marker) = fresh("steps");
        log::start();
        a.put_chunk(&staging(1), &d, &chunk).unwrap().unwrap();
        let made = (log::take().iter())
            .position(|e| *e == Event::Renamed(marker.clone()))
            .unwrap();
        let (a, dir, marker) = fresh("retried");
        log::start();
        log::crash_after(made + 1);
        let e = a.put_chunk(&staging(1), &d, &chunk).unwrap_err();
        assert!(format!("{e:#}").contains(log::CRASHED), "{e:#}");
        let mut events = log::take();
        assert_eq!(events.last(), Some(&Event::Renamed(marker.clone())));
        log::start();
        a.put_chunk(&staging(1), &d, &chunk).unwrap().unwrap();
        let retried = log::take();
        assert!(
            retried.contains(&Event::Synced(marker.clone())),
            "{retried:?}"
        );
        events.extend(retried);
        drop(a);
        for p in (Durability { events }).lost() {
            if p.is_dir() {
                std::fs::remove_dir_all(&p).unwrap();
            } else {
                std::fs::remove_file(&p).unwrap();
            }
        }
        let a = open_at(&dir);
        assert_eq!(
            a.staged(&staging(1), std::slice::from_ref(&d)).unwrap(),
            [true]
        );

        // Renewed: synced with its new time.
        let long_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(3 * 86_400);
        std::fs::File::options()
            .write(true)
            .open(&marker)
            .unwrap()
            .set_modified(long_ago)
            .unwrap();
        log::start();
        a.put_chunk(&staging(1), &d, &chunk).unwrap().unwrap();
        let events = log::take();
        let at = |e: Event| events.iter().position(|x| *x == e);
        let touched = at(Event::Touched(marker.clone())).unwrap();
        assert!(
            at(Event::Synced(marker.clone())) > Some(touched),
            "{events:?}"
        );
        let dir = marker.parent().unwrap().to_path_buf();
        assert!(at(Event::SyncedDir(dir)) > Some(touched), "{events:?}");
        assert_eq!(
            a.staged(&staging(1), std::slice::from_ref(&d)).unwrap(),
            [true]
        );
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
            let path = crate::path_of(a.store.find_blob(&hex).unwrap().0);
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
            a.complete_file(&staging(1), std::slice::from_ref(&d), &[])
                .unwrap(),
            Err(Refused::HandingOver)
        );
        a.resume_writes();
        a.complete_file(&staging(1), std::slice::from_ref(&d), &[])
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
            a.complete_file(&staging(1), &digests, &[]).unwrap(),
            Err(Refused::Missing(vec![digests[2].clone()]))
        );
        a.put_chunk(&staging(1), &digests[2], parts[2])
            .unwrap()
            .unwrap();
        let done = a
            .complete_file(&staging(1), &digests, &[])
            .unwrap()
            .unwrap();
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
            a.complete_file(&staging(1), &["sha256:x".to_string()], &[])
                .unwrap(),
            Err(Refused::Digest)
        );
    }
}
