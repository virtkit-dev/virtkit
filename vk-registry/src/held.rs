//! The images that pipelines share and receive, kept in the image store under [`HELD_REPO`].
//!
//! A pipeline publishes its image `<name>` in the repository `<prefix>/images/<name>`. The
//! repository `held/<prefix>` holds one OCI index for each share of images the pipeline made, and
//! one index, tagged [`RECEIVED`], for the images the pipeline received. An index lists image
//! manifests, and garbage collection keeps these images until the index expires, whatever the
//! retention windows say. The index of a share expires with the share. Only the registry writes
//! under `held/`: [`valid_prefix`] refuses this prefix in tokens and namespaces, and
//! [`Store::refuse_held`] refuses the writes of any client.
//!
//! The [`RECEIVED`] index is the only record that a pipeline received images: it alone resolves
//! their tags ([`Store::received_image`]), and [`Store::refuse_held`] also refuses writes to the
//! repositories of these images.
//!
//! Sharing or receiving a large image syncs thousands of files. These loops stop when the
//! registry hands over to an update ([`Refused::HandingOver`]). The index is written last, so an
//! operation that stopped has shared or added no image, and the next request does it again.
//!
//! [`valid_prefix`]: vk_hub_proto::token::valid_prefix

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use vk_hub_proto::token::HELD_REPO;

use crate::artifacts::durable::{self, SyncRun};
use crate::{
    EXPIRES_ANNOTATION, LockGuard, MANIFEST_WRITES_LOCK, Store, digest_hex, manifest_descriptors,
    manifest_media_type, sha256_hex_raw, valid_name, valid_tag,
};

/// The tag of the index that lists the images a pipeline received.
const RECEIVED: &str = "received";

/// How long received images last, in seconds. A job that presents the share token renews this
/// lifetime, at most once a day.
const RECEIVED_TTL: u64 = 7 * DAY;
const DAY: u64 = 24 * 3600;

/// What separates a pipeline's prefix from the name of an image in the image's repository.
const IMAGES: &str = "/images/";

/// The tag of the image last published under a name.
const CURRENT: &str = "current";

const INDEX_TYPE: &str = "application/vnd.oci.image.index.v1+json";
const KEY: &str = "org.virtkit.held.key";
const FILES: &str = "org.virtkit.held.files";
const NAME: &str = "org.virtkit.held.name";
const TAG: &str = "org.virtkit.held.tag";

/// The error of a write that would change an image a pipeline received, or anything under
/// [`HELD_REPO`].
#[derive(Debug)]
pub(crate) struct Reserved(String);

impl std::fmt::Display for Reserved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Reserved {}

/// Why images were not shared or received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// The images cannot be shared or received, for this reason.
    Conflict(String),
    /// The registry is handing over to an update. The same request can be sent again.
    HandingOver,
}

fn conflict<T>(why: String) -> Result<std::result::Result<T, Refused>> {
    Ok(Err(Refused::Conflict(why)))
}

/// An image listed in an index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HeldImage {
    /// The name its pipeline gives it.
    pub name: String,
    /// The tag of the job that made it, or [`CURRENT`] if no job's tag points to the image. The
    /// image also has the tag [`CURRENT`].
    pub tag: String,
    /// The digest, type and size of its manifest.
    pub digest: String,
    pub media_type: String,
    pub size: u64,
}

impl HeldImage {
    /// Whether `tag` is one of the image's two tags.
    pub(crate) fn answers(&self, tag: &str) -> bool {
        tag == CURRENT || tag == self.tag
    }
}

/// The content of an index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Held {
    /// The key of the share.
    pub key: String,
    /// Whether the share also contains files.
    pub files: bool,
    /// When the index expires, in seconds since the epoch.
    pub expires: u64,
    pub images: Vec<HeldImage>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Descriptor {
    media_type: String,
    digest: String,
    size: u64,
    annotations: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Index {
    schema_version: u32,
    media_type: String,
    manifests: Vec<Descriptor>,
    annotations: BTreeMap<String, String>,
}

impl Held {
    fn bytes(&self) -> Result<Vec<u8>> {
        let index = Index {
            schema_version: 2,
            media_type: INDEX_TYPE.into(),
            manifests: (self.images.iter())
                .map(|i| Descriptor {
                    media_type: i.media_type.clone(),
                    digest: i.digest.clone(),
                    size: i.size,
                    annotations: BTreeMap::from([
                        (NAME.to_string(), i.name.clone()),
                        (TAG.to_string(), i.tag.clone()),
                    ]),
                })
                .collect(),
            annotations: BTreeMap::from([
                (KEY.to_string(), self.key.clone()),
                (FILES.to_string(), self.files.to_string()),
                (EXPIRES_ANNOTATION.to_string(), self.expires.to_string()),
            ]),
        };
        Ok(serde_json::to_vec(&index)?)
    }

    fn parse(bytes: &[u8]) -> Result<Held> {
        let mut index: Index = serde_json::from_slice(bytes)?;
        let mut said =
            |key: &str| (index.annotations.remove(key)).with_context(|| format!("it has no {key}"));
        let (key, files) = (said(KEY)?, said(FILES)?.parse()?);
        let expires = said(EXPIRES_ANNOTATION)?.parse()?;
        let images = (index.manifests.into_iter())
            .map(|mut d| {
                let mut said = |key: &str| {
                    (d.annotations.remove(key)).with_context(|| format!("an image has no {key}"))
                };
                Ok(HeldImage {
                    name: said(NAME)?,
                    tag: said(TAG)?,
                    digest: d.digest,
                    media_type: d.media_type,
                    size: d.size,
                })
            })
            .collect::<Result<_>>()?;
        Ok(Held {
            key,
            files,
            expires,
            images,
        })
    }
}

/// Why the image `name` cannot be shared or received without the blob `hex`.
fn missing(name: &str, hex: &str) -> String {
    format!(
        "pipeline/{name}: the registry no longer has sha256:{hex}, which is part of the image. \
         Build the image again, then share it"
    )
}

/// The tag of the index that lists the images of the share `key`.
fn share_tag(key: &str) -> String {
    format!("share-{key}")
}

/// The repository of the image `name` of the pipeline whose prefix is `prefix`.
fn image_repository(prefix: &str, name: &str) -> String {
    format!("{prefix}{IMAGES}{name}")
}

/// The repository that holds the indexes of the pipeline whose prefix is `prefix`.
fn repository(prefix: &str) -> Result<String> {
    let name = format!("{HELD_REPO}/{prefix}");
    if !valid_name(&name) {
        bail!("{prefix:?} is not a valid pipeline prefix");
    }
    Ok(name)
}

/// Whether `name` is [`HELD_REPO`] or below it.
pub(crate) fn is_held(name: &str) -> bool {
    vk_hub_proto::token::under(HELD_REPO, name)
}

/// The digests, in hexadecimal, of the blobs that a manifest lists: its configuration and its
/// layers, each once. `None` for an index of several manifests.
fn closure(manifest: &[u8]) -> Option<BTreeSet<String>> {
    let v: serde_json::Value = serde_json::from_slice(manifest).ok()?;
    if v.get("manifests").is_some() {
        return None;
    }
    (manifest_descriptors(&v).into_iter())
        .map(|(_, d)| Some(digest_hex(d.get("digest")?.as_str()?)?.to_string()))
        .collect()
}

/// Images that a pipeline can share, whose blobs are durable. While this value exists, garbage
/// collection removes none of these blobs.
pub(crate) struct Shareable<'a> {
    store: &'a Store,
    prefix: &'a str,
    images: Vec<HeldImage>,
    _lock: LockGuard,
}

impl Shareable<'_> {
    /// Keep the images for the share `key` until `expires`, durably. `files` says whether the
    /// share also contains files.
    pub(crate) fn keep(self, (key, files, expires): (&str, bool, u64)) -> Result<()> {
        let _writes = (self.store).flock_at(MANIFEST_WRITES_LOCK, libc::LOCK_EX)?;
        let held = Held {
            key: key.to_string(),
            files,
            expires,
            images: self.images,
        };
        self.store.hold(self.prefix, &share_tag(key), &held)
    }
}

impl Store {
    /// Read the index `tag` of the pipeline whose prefix is `prefix`, unless it has expired. An
    /// index that cannot be read is an error: a write could otherwise change an image that the
    /// index protects.
    fn held(&self, prefix: &str, tag: &str, now: u64) -> Result<Option<Held>> {
        let at = self.tag_path(&repository(prefix)?, tag);
        let digest = match at.read_to_string() {
            Ok(d) => d.trim().to_string(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("reading {at}")),
        };
        let hex = digest_hex(&digest).with_context(|| format!("{at} does not contain a digest"))?;
        let bytes = (self.blob_path(hex).read())
            .with_context(|| format!("reading {digest}, the index that {at} points to"))?;
        let held = Held::parse(&bytes).with_context(|| format!("{at}: {digest}"))?;
        Ok(Some(held).filter(|h| h.expires > now))
    }

    /// Write `held` as the index `tag` of the pipeline whose prefix is `prefix`, durably. The
    /// blobs of its images must already be durable. Call this with the shared store lock and the
    /// lock on manifest writes held.
    fn hold(&self, prefix: &str, tag: &str, held: &Held) -> Result<()> {
        let name = repository(prefix)?;
        if !valid_tag(tag) {
            bail!("{tag:?} is not a valid tag");
        }
        let bytes = held.bytes()?;
        let hex = sha256_hex_raw(&bytes);
        let staging = self.uploads()?;
        durable::replace(&durable::place(&self.blob_path(&hex))?, &bytes, &staging)?;
        let sidecar = durable::place(&self.manifest_type_path(&name, &hex))?;
        durable::replace(&sidecar, INDEX_TYPE.as_bytes(), &staging)?;
        let tag = durable::place(&self.tag_path(&name, tag))?;
        durable::replace(&tag, format!("sha256:{hex}").as_bytes(), &staging)
    }

    /// Whether the pipeline whose prefix is `prefix` built or received an image called `name`.
    pub(crate) fn has_image(&self, prefix: &str, name: &str) -> Result<bool> {
        let repository = image_repository(prefix, name);
        Ok(!self.list_tags(&repository).is_empty() || self.received_image(&repository)?.is_some())
    }

    /// Get the images `names` of the pipeline whose prefix is `prefix` ready to be shared, as
    /// they were last published: check that they are complete, and make their blobs durable.
    /// Nothing is recorded before [`Shareable::keep`]. `stop` says whether the registry is
    /// handing over: it is asked before each blob.
    pub(crate) fn shareable_images<'a>(
        &'a self,
        prefix: &'a str,
        names: &[String],
        stop: &dyn Fn() -> bool,
    ) -> Result<std::result::Result<Shareable<'a>, Refused>> {
        let _lock = self.lock_shared()?;
        let mut images = Vec::with_capacity(names.len());
        // Images often have layers in common: each blob is synced once.
        let mut blobs = BTreeSet::new();
        for name in names {
            let repository = image_repository(prefix, name);
            let no = |why: &str| conflict(format!("pipeline/{name}: {why}"));
            if self.received_image(&repository)?.is_some() {
                return no(
                    "another pipeline shared this image with this pipeline. Only the pipeline \
                     that built the image can share it",
                );
            }
            let Some((digest, bytes, media_type)) = self.get_manifest(&repository, CURRENT)? else {
                return no(
                    "the image has expired, or its publication did not finish. Build the image \
                     again",
                );
            };
            // If several jobs tagged the same digest, use the highest matching job ID.
            let made = |tag: &String| {
                let id: u64 = tag.strip_prefix("job-")?.parse().ok()?;
                let of = self.tag_target(&repository, tag)?.0;
                (digest_hex(&digest) == Some(of.as_str())).then_some(id)
            };
            let by = self.list_tags(&repository).iter().filter_map(made).max();
            let Some(listed) = closure(&bytes) else {
                return no("this is an index of several images. Only a single image can be shared");
            };
            for hex in &listed {
                if stop() {
                    return Ok(Err(Refused::HandingOver));
                }
                if !self.repo_has_blob(&repository, hex) {
                    return no(&format!(
                        "the image's repository does not have sha256:{hex}, which is part of the \
                         image. Build the image again"
                    ));
                }
            }
            blobs.extend(listed.into_iter().map(|hex| (hex, name)));
            blobs.extend(digest_hex(&digest).map(|hex| (hex.to_string(), name)));
            images.push(HeldImage {
                name: name.clone(),
                tag: by.map_or(CURRENT.to_string(), |id| format!("job-{id}")),
                digest,
                media_type,
                size: bytes.len() as u64,
            });
        }
        // A push does not sync the blobs. In the order of their digests, the blobs of a directory
        // follow each other, both among the compressed blobs and among the uncompressed ones.
        let mut runs = [SyncRun::default(), SyncRun::default()];
        let mut synced = None;
        for (hex, name) in &blobs {
            if synced == Some(hex) {
                continue;
            }
            if stop() {
                return Ok(Err(Refused::HandingOver));
            }
            let Some((at, zstd)) = self.locate_blob(hex)? else {
                return conflict(missing(name, hex));
            };
            runs[usize::from(zstd)].file(at)?;
            synced = Some(hex);
        }
        for run in runs {
            run.end()?;
        }
        Ok(Ok(Shareable {
            store: self,
            prefix,
            images,
            _lock,
        }))
    }

    /// The images of the share `key` of the pipeline whose prefix is `prefix`, unless the share
    /// has expired.
    pub(crate) fn shared_images(&self, prefix: &str, key: &str, now: u64) -> Result<Option<Held>> {
        Ok(self
            .held(prefix, &share_tag(key), now)?
            .filter(|h| h.key == key))
    }

    /// The images that the pipeline whose prefix is `prefix` received.
    pub(crate) fn received_images(&self, prefix: &str, now: u64) -> Result<Option<Held>> {
        self.held(prefix, RECEIVED, now)
    }

    /// Give the images of `shared` to the pipeline whose prefix is `prefix`, under the same names,
    /// durably. The pipeline cannot change them. Refused if the pipeline received another share,
    /// if it already has its own image under one of these names, or if a blob is missing. `stop`
    /// says whether the registry is handing over: it is asked before each blob. After any
    /// refusal, a request can call this again with the same share.
    pub(crate) fn receive_images(
        &self,
        prefix: &str,
        shared: &Held,
        now: u64,
        stop: &dyn Fn() -> bool,
    ) -> Result<std::result::Result<(), Refused>> {
        let _lock = self.lock_shared()?;
        // Check for conflicts before recording any shared blobs in the repositories.
        if let Err(why) = self.may_receive(prefix, shared, now)? {
            return conflict(why);
        }
        let mut whole = Vec::with_capacity(shared.images.len());
        for image in &shared.images {
            // The share may have expired since it was read, and gc removed its blobs.
            let gone = |hex: &str| conflict(missing(&image.name, hex));
            let hex = digest_hex(&image.digest).context("an index lists a digest")?;
            let bytes = match self.blob_path(hex).read() {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return gone(hex),
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!("reading {}, the manifest of a shared image", image.digest)
                    });
                }
            };
            let blobs = closure(&bytes).context("a shared image is an index of several")?;
            for hex in &blobs {
                if stop() {
                    return Ok(Err(Refused::HandingOver));
                }
                if self.locate_blob(hex)?.is_none() {
                    return gone(hex);
                }
            }
            whole.push((image, hex, blobs));
        }
        // The names resolve once the index is written. No later request completes a repository, so
        // every blob record and manifest type must be durable before the index. A request that
        // stops before the index leaves records that have no effect. The next request syncs all
        // of them again: they may come from a write that failed before its sync.
        for (image, hex, blobs) in whole {
            let repository = image_repository(prefix, &image.name);
            // In the order of their digests, the records of a directory follow each other.
            let mut run = SyncRun::default();
            for hex in &blobs {
                if stop() {
                    return Ok(Err(Refused::HandingOver));
                }
                self.record_blob(&repository, hex)?;
                run.file(durable::place(&self.repo_blob_path(&repository, hex))?)?;
            }
            run.end()?;
            durable::replace(
                &durable::place(&self.manifest_type_path(&repository, hex))?,
                manifest_media_type(&image.media_type).as_bytes(),
                &self.uploads()?,
            )?;
        }
        let _writes = self.flock_at(MANIFEST_WRITES_LOCK, libc::LOCK_EX)?;
        if let Err(why) = self.may_receive(prefix, shared, now)? {
            return conflict(why);
        }
        let held = Held {
            expires: now.saturating_add(RECEIVED_TTL),
            ..shared.clone()
        };
        self.hold(prefix, RECEIVED, &held)?;
        Ok(Ok(()))
    }

    /// Whether the pipeline whose prefix is `prefix` can receive `shared`. `Err` says why not.
    fn may_receive(
        &self,
        prefix: &str,
        shared: &Held,
        now: u64,
    ) -> Result<std::result::Result<(), String>> {
        if let Some(held) = self.received_images(prefix, now)? {
            return Ok(match held.key == shared.key {
                true => Ok(()),
                false => Err(
                    "this pipeline already received another share, and can receive only one share"
                        .into(),
                ),
            });
        }
        let own = |image: &&HeldImage| {
            let repository = image_repository(prefix, &image.name);
            !self.list_tags(&repository).is_empty()
        };
        Ok(match shared.images.iter().find(own) {
            Some(image) => Err(format!(
                "this pipeline already has its own image pipeline/{}, which the shared image \
                 cannot replace",
                image.name
            )),
            None => Ok(()),
        })
    }

    /// Extend the lifetime of the images that the pipeline whose prefix is `prefix` received to
    /// [`RECEIVED_TTL`] from `now`, at most once a day.
    pub(crate) fn renew_received(&self, prefix: &str, now: u64) -> Result<()> {
        let old = |h: &Held| h.expires < now.saturating_add(RECEIVED_TTL - DAY);
        if !(self.received_images(prefix, now)?).is_some_and(|h| old(&h)) {
            return Ok(());
        }
        let _lock = self.lock_shared()?;
        let _writes = self.flock_at(MANIFEST_WRITES_LOCK, libc::LOCK_EX)?;
        if let Some(mut held) = self.received_images(prefix, now)?.filter(old) {
            held.expires = now.saturating_add(RECEIVED_TTL);
            self.hold(prefix, RECEIVED, &held)?;
        }
        Ok(())
    }

    /// Make durable the record of the images that the pipeline whose prefix is `prefix` received:
    /// the write of this record may have failed before its sync.
    pub(crate) fn sync_received(&self, prefix: &str) -> Result<()> {
        durable::sync_existing(&durable::place(
            &self.tag_path(&repository(prefix)?, RECEIVED),
        )?)
    }

    /// Forget that the pipeline whose prefix is `prefix` received the images of the share `key`,
    /// after the files of the same share were refused.
    pub(crate) fn forget_received(&self, prefix: &str, key: &str) -> Result<()> {
        let _lock = self.lock_shared()?;
        let _writes = self.flock_at(MANIFEST_WRITES_LOCK, libc::LOCK_EX)?;
        if (self.received_images(prefix, 0)?).is_none_or(|h| h.key != key) {
            return Ok(());
        }
        let at = durable::place(&self.tag_path(&repository(prefix)?, RECEIVED))?;
        at.at()
            .and_then(|at| at.unlink())
            .with_context(|| format!("removing {at}"))?;
        durable::sync_dir(at.dir())
    }

    /// The image of `repository`, if a pipeline received it from a share. `None` for any other
    /// repository.
    pub(crate) fn received_image(&self, repository: &str) -> Result<Option<HeldImage>> {
        let Some((prefix, name)) = repository.rsplit_once(IMAGES) else {
            return Ok(None);
        };
        // An image's name is a single component: `images/<name>/more` is not a pipeline's image.
        if prefix.is_empty() || name.contains('/') {
            return Ok(None);
        }
        let held = self.held(prefix, RECEIVED, vk_peer::now_secs())?;
        Ok(held.and_then(|h| h.images.into_iter().find(|i| i.name == name)))
    }

    /// The digest that `tag` of `repository` points to, if a pipeline received this image from a
    /// share.
    pub(crate) fn received_tag(&self, repository: &str, tag: &str) -> Result<Option<String>> {
        Ok(self
            .received_image(repository)?
            .filter(|i| i.answers(tag))
            .map(|i| i.digest))
    }

    /// Refuse a write to `repository` if a pipeline received its image from a share, or if it is
    /// under [`HELD_REPO`]. The error is [`Reserved`]. To protect a received image, call this with
    /// the lock on manifest writes or the exclusive store lock held, so that [`Store::hold`] cannot
    /// run at the same time.
    pub(crate) fn refuse_held(&self, repository: &str) -> Result<()> {
        if is_held(repository) {
            return Err(Reserved(format!(
                "{repository}: only the registry can write to repositories below {HELD_REPO}/"
            ))
            .into());
        }
        if self.received_image(repository)?.is_some() {
            return Err(Reserved(format!(
                "{repository}: another pipeline shared this image with this pipeline. This \
                 pipeline can use the image but cannot change it"
            ))
            .into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::backdate_all;
    use std::time::{Duration, SystemTime};

    const PREFIX: &str = "ci-pipeline/gl/42/7";
    const REPO: &str = "ci-pipeline/gl/42/7/images/box";
    const TYPE: &str = "application/vnd.oci.image.manifest.v1+json";

    fn store(name: &str) -> (std::path::PathBuf, Store) {
        let dir = std::env::temp_dir().join(format!("vk-held-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        (dir, store)
    }

    /// Publish an image with one layer as `tag` of `repo`.
    fn image(s: &Store, repo: &str, tag: &str, layer: &[u8]) -> HeldImage {
        let layer = s.put_blob(layer).unwrap();
        let body = format!(
            r#"{{"schemaVersion":2,"mediaType":"{TYPE}","layers":[{{"digest":"{layer}","size":1}}]}}"#
        );
        let digest = s.put_manifest(repo, tag, TYPE, body.as_bytes()).unwrap();
        HeldImage {
            name: "box".into(),
            tag: "job-3".into(),
            digest,
            media_type: TYPE.into(),
            size: body.len() as u64,
        }
    }

    fn held(image: &HeldImage, expires: u64) -> Held {
        Held {
            key: "ab".repeat(32),
            files: false,
            expires,
            images: vec![image.clone()],
        }
    }

    fn refused(r: Result<impl std::fmt::Debug>) {
        let e = r.unwrap_err();
        assert!(e.downcast_ref::<Reserved>().is_some(), "{e:#}");
    }

    #[test]
    fn a_received_image_answers_for_its_tags_and_is_never_changed() {
        let (dir, s) = store("reserved");
        let theirs = image(&s, "ci-pipeline/gl/42/3/images/box", "current", b"theirs");
        let ours = image(&s, REPO, "job-1", b"ours").digest;
        let hour = vk_peer::now_secs() + 3600;
        s.hold(PREFIX, RECEIVED, &held(&theirs, hour)).unwrap();
        assert_eq!(
            s.held(PREFIX, RECEIVED, hour - 1).unwrap().unwrap().expires,
            hour
        );
        assert_eq!(s.held(PREFIX, RECEIVED, hour).unwrap(), None);
        let read = |tag: &str| s.get_manifest(REPO, tag).unwrap().map(|(d, ..)| d);
        assert_eq!(read("current").as_ref(), Some(&theirs.digest));
        assert_eq!(read("job-3").as_ref(), Some(&theirs.digest));
        assert_eq!(
            read("job-1").as_ref(),
            Some(&ours),
            "the repository's own tag still resolves"
        );
        assert_eq!(read("job-2"), None);

        let body = br#"{"schemaVersion":2}"#;
        for tag in ["current", "job-3", "job-9"] {
            refused(s.put_manifest(REPO, tag, TYPE, body));
            refused(s.put_relayed_manifest(REPO, tag, TYPE, body));
            refused(s.delete_tag(REPO, tag));
        }
        refused(s.put_manifest(
            REPO,
            &format!("sha256:{}", sha256_hex_raw(body)),
            TYPE,
            body,
        ));
        refused(s.delete_manifest(REPO, &theirs.digest));
        refused(s.delete_manifest(REPO, "current"));
        refused(s.delete_repository(REPO, &mut 0));
        // The index itself is protected too. Repositories that the index does not list are not.
        let own = format!("{HELD_REPO}/{PREFIX}");
        refused(s.put_manifest(&own, RECEIVED, TYPE, body));
        refused(s.delete_tag(&own, RECEIVED));
        refused(s.delete_repository(&own, &mut 0));
        refused(s.record_blob(&own, &"ab".repeat(32)));
        for beside in [
            "ci-pipeline/gl/42/7/images/other",
            "ci-pipeline/gl/42/7/images/box/more",
            "ci-pipeline/gl/42/7/cache",
            "ci-pipeline/gl/42/70/images/box",
        ] {
            s.put_manifest(beside, "current", TYPE, body).unwrap();
            assert!(s.delete_tag(beside, "current").unwrap());
        }
        // Once expired, the index protects nothing.
        s.hold(PREFIX, RECEIVED, &held(&theirs, 1)).unwrap();
        assert_eq!(read("current"), None);
        s.put_manifest(REPO, "current", TYPE, body).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// gc keeps a held image until its index expires, and no longer, whatever the retention window
    /// of the pipelines' repositories.
    #[test]
    fn the_gc_keeps_what_an_index_holds_until_it_expires() {
        let (dir, s) = store("gc");
        let day = Duration::from_secs(86_400);
        let theirs = image(&s, "ci-pipeline/gl/42/3/images/box", "current", b"theirs");
        s.set_prefix_windows(vec![crate::PrefixWindow {
            prefix: "ci-pipeline".into(),
            window: day * 2,
            keep_holds: false,
        }]);
        let read = || s.get_manifest(REPO, "current").unwrap().map(|(d, ..)| d);
        let expires = vk_peer::now_secs() + 3600;
        s.hold(PREFIX, RECEIVED, &held(&theirs, expires)).unwrap();
        backdate_all(&dir, SystemTime::now() - day * 30);
        let report = s.gc(day * 7, day, false).unwrap();
        assert_eq!(
            report.tags_dropped, 1,
            "the tag of the pipeline that built the image"
        );
        assert_eq!(read().as_ref(), Some(&theirs.digest));
        s.hold(PREFIX, RECEIVED, &held(&theirs, 1)).unwrap();
        backdate_all(&dir, SystemTime::now() - day * 30);
        s.gc(day * 7, day, false).unwrap();
        assert!(s.find_blob(&theirs.digest[7..]).is_none());
        assert!(
            !dir.join("repos/held")
                .join(PREFIX)
                .join("tags/received")
                .exists()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A share that gc removed after it was read is not received without its blobs.
    #[test]
    fn images_whose_blobs_are_gone_are_not_received() {
        let (dir, s) = store("gone");
        let theirs = image(&s, "ci-pipeline/gl/42/3/images/box", "current", b"theirs");
        let shared = held(&theirs, vk_peer::now_secs() + 3600);
        let layer = sha256_hex_raw(b"theirs");
        let now = vk_peer::now_secs();
        for blob in [&layer, &theirs.digest[7..]] {
            std::fs::remove_file(crate::path_of(s.find_blob(blob).unwrap().0)).unwrap();
            let why = s.receive_images(PREFIX, &shared, now, &|| false).unwrap();
            let Err(Refused::Conflict(why)) = why else {
                panic!("{why:?}");
            };
            assert!(
                why.contains(&format!("no longer has sha256:{blob}")),
                "{why}"
            );
        }
        assert_eq!(s.received_images(PREFIX, now).unwrap(), None);
        assert!(!s.repo_has_blob(REPO, &layer));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_index_that_does_not_read_refuses_every_change() {
        let (dir, s) = store("torn");
        let own = image(&s, REPO, "current", b"ours");
        let at = crate::path_of(s.tag_path(&format!("{HELD_REPO}/{PREFIX}"), RECEIVED));
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        for torn in ["", own.digest.as_str()] {
            std::fs::write(&at, torn).unwrap();
            assert!(s.delete_tag(REPO, "current").is_err());
            assert!(s.get_manifest(REPO, "current").is_err());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn no_prefix_is_below_held() {
        use vk_hub_proto::token::valid_prefix;
        for bad in ["held", "held/ci-pipeline/gl/1/2"] {
            assert!(!valid_prefix(bad), "{bad}");
        }
        assert!(valid_prefix("ci/held") && valid_prefix("held-back"));
    }
}
