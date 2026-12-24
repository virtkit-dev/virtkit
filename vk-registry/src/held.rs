//! Keep shared and received images in the image store under [`HELD_REPO`].
//!
//! A pipeline publishes images to `<prefix>/images/<name>`. Under [`HELD_REPO`], the
//! repository for that prefix holds one tagged OCI index per share and one tagged
//! [`RECEIVED`] for the images it receives. Each index names the image manifests and
//! keeps them live through garbage collection until its fixed expiry. A share's index
//! expires with the share. No retention window can shorten that lifetime. [`valid_prefix`]
//! reserves `held` and only the registry writes there.
//!
//! The [`RECEIVED`] index alone resolves the received tags ([`Store::received_image`]).
//! [`Store::refuse_held`] blocks writes to every repository it names.
//!
//! [`valid_prefix`]: vk_hub_proto::token::valid_prefix

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use vk_hub_proto::token::HELD_REPO;

use crate::artifacts::durable;
use crate::{
    EXPIRES_ANNOTATION, MANIFEST_WRITES_LOCK, Store, digest_hex, manifest_descriptors,
    manifest_media_type, sha256_hex_raw, valid_name, valid_tag,
};

/// The tag of the index of what a pipeline received.
const RECEIVED: &str = "received";

/// Lifetime of received images, renewed on token presentation at most once a day.
const RECEIVED_TTL: u64 = 7 * DAY;
const DAY: u64 = 24 * 3600;

/// Below a pipeline's prefix, the repository its images are in.
const IMAGES: &str = "/images/";

/// The tag of the image last published under a name.
const CURRENT: &str = "current";

const INDEX_TYPE: &str = "application/vnd.oci.image.index.v1+json";
const KEY: &str = "org.virtkit.held.key";
const FILES: &str = "org.virtkit.held.files";
const NAME: &str = "org.virtkit.held.name";
const TAG: &str = "org.virtkit.held.tag";

/// A write refused as it would change what a pipeline received, or [`HELD_REPO`] itself.
#[derive(Debug)]
pub(crate) struct Reserved(String);

impl std::fmt::Display for Reserved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Reserved {}

/// An image an index holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HeldImage {
    /// The name its pipeline gives it.
    pub name: String,
    /// The tag of the job that made it, beside [`CURRENT`].
    pub tag: String,
    /// Its manifest: digest, type and size.
    pub digest: String,
    pub media_type: String,
    pub size: u64,
}

impl HeldImage {
    /// Whether `tag` of its repository leads to it.
    pub(crate) fn answers(&self, tag: &str) -> bool {
        tag == CURRENT || tag == self.tag
    }
}

/// An index, as kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Held {
    /// The share it is of.
    pub key: String,
    /// Whether the share holds files too.
    pub files: bool,
    /// In seconds since the epoch: it is nothing from then on.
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

/// The tag of the index of what the share kept by `key` holds.
fn share_tag(key: &str) -> String {
    format!("share-{key}")
}

/// Below `prefix`, the repository of its pipeline's image `name`.
fn image_repository(prefix: &str, name: &str) -> String {
    format!("{prefix}{IMAGES}{name}")
}

/// The repository of the indexes of the pipeline of `prefix`.
fn repository(prefix: &str) -> Result<String> {
    let name = format!("{HELD_REPO}/{prefix}");
    if !valid_name(&name) {
        bail!("{prefix:?} is no pipeline's prefix");
    }
    Ok(name)
}

/// Whether `name` is [`HELD_REPO`] or below it.
pub(crate) fn is_held(name: &str) -> bool {
    vk_hub_proto::token::under(HELD_REPO, name)
}

/// The blobs a manifest names, its configuration and layers; `None` for an index of others.
fn closure(manifest: &[u8]) -> Option<Vec<String>> {
    let v: serde_json::Value = serde_json::from_slice(manifest).ok()?;
    if v.get("manifests").is_some() {
        return None;
    }
    (manifest_descriptors(&v).into_iter())
        .map(|(_, d)| Some(digest_hex(d.get("digest")?.as_str()?)?.to_string()))
        .collect()
}

impl Store {
    /// Read live index `tag` for `prefix`. Propagate read errors because a write could
    /// otherwise change an image the index protects.
    fn held(&self, prefix: &str, tag: &str, now: u64) -> Result<Option<Held>> {
        let at = self.tag_path(&repository(prefix)?, tag);
        let digest = match at.read_to_string() {
            Ok(d) => d.trim().to_string(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("reading {at}")),
        };
        let hex = digest_hex(&digest).with_context(|| format!("{at} holds no digest"))?;
        let bytes = (self.blob_path(hex).read())
            .with_context(|| format!("reading {digest}, which {at} names"))?;
        let held = Held::parse(&bytes).with_context(|| format!("{at}: {digest}"))?;
        Ok(Some(held).filter(|h| h.expires > now))
    }

    /// Have the index `tag` of the pipeline of `prefix` be `held`, durably. The blobs of its
    /// images are durable already. Under the shared store lock and the one on manifest writes.
    fn hold(&self, prefix: &str, tag: &str, held: &Held) -> Result<()> {
        let name = repository(prefix)?;
        if !valid_tag(tag) {
            bail!("{tag:?} is no tag");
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

    /// Whether the pipeline of `prefix` made an image `name`, or received one.
    pub(crate) fn has_image(&self, prefix: &str, name: &str) -> Result<bool> {
        let repository = image_repository(prefix, name);
        Ok(!self.list_tags(&repository).is_empty() || self.received_image(&repository)?.is_some())
    }

    /// Whether the images `names` of the pipeline of `prefix` can be shared: `Err` says why not.
    pub(crate) fn may_share_images(
        &self,
        prefix: &str,
        names: &[String],
    ) -> Result<std::result::Result<(), String>> {
        let _lock = self.lock_shared()?;
        Ok(self.published(prefix, names)?.map(|_| ()))
    }

    /// The images `names` of the pipeline of `prefix`, as last published: durable and whole.
    /// `Err` says which is not to be shared, and why. Under the shared store lock.
    fn published(
        &self,
        prefix: &str,
        names: &[String],
    ) -> Result<std::result::Result<Vec<HeldImage>, String>> {
        let mut images = Vec::with_capacity(names.len());
        for name in names {
            let repository = image_repository(prefix, name);
            let no = |why: &str| Ok(Err(format!("pipeline/{name}: {why}")));
            if self.received_image(&repository)?.is_some() {
                return no("another pipeline shared it with this one, which shares it no further");
            }
            let Some((digest, bytes, media_type)) = self.get_manifest(&repository, CURRENT)? else {
                return no("the image was not published whole, or expired");
            };
            // If several jobs tagged the same digest, use the highest matching job ID.
            let made = |tag: &String| {
                let id: u64 = tag.strip_prefix("job-")?.parse().ok()?;
                let of = self.tag_target(&repository, tag)?.0;
                (digest_hex(&digest) == Some(of.as_str())).then_some(id)
            };
            let by = self.list_tags(&repository).iter().filter_map(made).max();
            let Some(blobs) = closure(&bytes) else {
                return no("an image of several is not shared");
            };
            for hex in blobs.iter().map(String::as_str).chain(digest_hex(&digest)) {
                match self.locate_blob(hex)? {
                    Some((at, _)) => durable::sync_existing(&at)?,
                    None => return no(&format!("its blob sha256:{hex} is gone")),
                }
            }
            if let Some(hex) = blobs
                .iter()
                .find(|hex| !self.repo_has_blob(&repository, hex))
            {
                return no(&format!("the pipeline does not hold its blob sha256:{hex}"));
            }
            images.push(HeldImage {
                name: name.clone(),
                tag: by.map_or(CURRENT.to_string(), |id| format!("job-{id}")),
                digest,
                media_type,
                size: bytes.len() as u64,
            });
        }
        Ok(Ok(images))
    }

    /// Have the images `names` of the pipeline of `prefix`, as last published, kept for the share
    /// `key` until `expires`. `files` says whether it holds files too. `Err` says why not.
    pub(crate) fn share_images(
        &self,
        prefix: &str,
        names: &[String],
        (key, files, expires): (&str, bool, u64),
    ) -> Result<std::result::Result<(), String>> {
        let _lock = self.lock_shared()?;
        let images = match self.published(prefix, names)? {
            Ok(images) => images,
            Err(why) => return Ok(Err(why)),
        };
        let _writes = self.flock_at(MANIFEST_WRITES_LOCK, libc::LOCK_EX)?;
        let held = Held {
            key: key.to_string(),
            files,
            expires,
            images,
        };
        self.hold(prefix, &share_tag(key), &held)?;
        Ok(Ok(()))
    }

    /// What the share `key` of the pipeline of `prefix` holds, while it lasts.
    pub(crate) fn shared_images(&self, prefix: &str, key: &str, now: u64) -> Result<Option<Held>> {
        Ok(self
            .held(prefix, &share_tag(key), now)?
            .filter(|h| h.key == key))
    }

    /// What the pipeline of `prefix` received.
    pub(crate) fn received_images(&self, prefix: &str, now: u64) -> Result<Option<Held>> {
        self.held(prefix, RECEIVED, now)
    }

    /// Durably bind the names in `shared` to read-only images under `prefix`.
    /// Return `Err` for a different share, a collision with the pipeline's own images
    /// or missing content.
    pub(crate) fn receive_images(
        &self,
        prefix: &str,
        shared: &Held,
        now: u64,
    ) -> Result<std::result::Result<(), String>> {
        let _lock = self.lock_shared()?;
        // Check for conflicts before recording any shared blobs in the repositories.
        if let Err(why) = self.may_receive(prefix, shared, now)? {
            return Ok(Err(why));
        }
        let mut whole = Vec::with_capacity(shared.images.len());
        for image in &shared.images {
            // The share may have expired since it was read, and the gc have passed.
            let gone = |hex: &str| {
                let name = &image.name;
                Ok(Err(format!(
                    "pipeline/{name}: its blob sha256:{hex} is gone"
                )))
            };
            let hex = digest_hex(&image.digest).context("an index names a digest")?;
            let bytes = match self.blob_path(hex).read() {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return gone(hex),
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("reading {}, which a share holds", image.digest));
                }
            };
            let blobs = closure(&bytes).context("a share holds an image of several")?;
            for hex in &blobs {
                if self.locate_blob(hex)?.is_none() {
                    return gone(hex);
                }
            }
            whole.push((image, hex, blobs));
        }
        // Persist all blob references and manifest types before exposing the names.
        // Nothing completes them afterwards.
        for (image, hex, blobs) in whole {
            let repository = image_repository(prefix, &image.name);
            for hex in &blobs {
                self.record_blob(&repository, hex)?;
                durable::sync_existing(&durable::place(&self.repo_blob_path(&repository, hex))?)?;
            }
            durable::replace(
                &durable::place(&self.manifest_type_path(&repository, hex))?,
                manifest_media_type(&image.media_type).as_bytes(),
                &self.uploads()?,
            )?;
        }
        let _writes = self.flock_at(MANIFEST_WRITES_LOCK, libc::LOCK_EX)?;
        if let Err(why) = self.may_receive(prefix, shared, now)? {
            return Ok(Err(why));
        }
        let held = Held {
            expires: now.saturating_add(RECEIVED_TTL),
            ..shared.clone()
        };
        self.hold(prefix, RECEIVED, &held)?;
        Ok(Ok(()))
    }

    /// Whether the pipeline of `prefix` can hold `shared`, as [`Store::receive_images`] says.
    fn may_receive(
        &self,
        prefix: &str,
        shared: &Held,
        now: u64,
    ) -> Result<std::result::Result<(), String>> {
        if let Some(held) = self.received_images(prefix, now)? {
            return Ok(match held.key == shared.key {
                true => Ok(()),
                false => Err("the pipeline received another share already".into()),
            });
        }
        let own = |image: &&HeldImage| {
            let repository = image_repository(prefix, &image.name);
            !self.list_tags(&repository).is_empty()
        };
        Ok(match shared.images.iter().find(own) {
            Some(image) => Err(format!(
                "the pipeline has an image pipeline/{} of its own already",
                image.name
            )),
            None => Ok(()),
        })
    }

    /// Keep what the pipeline of `prefix` received for as long again, once a day at most.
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

    /// Make durable that the pipeline of `prefix` received what it did: the write of it may have
    /// failed before its sync.
    pub(crate) fn sync_received(&self, prefix: &str) -> Result<()> {
        durable::sync_existing(&durable::place(
            &self.tag_path(&repository(prefix)?, RECEIVED),
        )?)
    }

    /// Remove the received index for `key` under `prefix` if the rest of the share failed.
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

    /// The image `repository` holds as its pipeline received it, `None` for any other.
    pub(crate) fn received_image(&self, repository: &str) -> Result<Option<HeldImage>> {
        let Some((prefix, name)) = repository.rsplit_once(IMAGES) else {
            return Ok(None);
        };
        // One name below: `images/<name>/more` is no pipeline's image.
        if prefix.is_empty() || name.contains('/') {
            return Ok(None);
        }
        let held = self.held(prefix, RECEIVED, vk_peer::now_secs())?;
        Ok(held.and_then(|h| h.images.into_iter().find(|i| i.name == name)))
    }

    /// The digest `tag` of `repository` leads to where its pipeline received the image.
    pub(crate) fn received_tag(&self, repository: &str, tag: &str) -> Result<Option<String>> {
        Ok(self
            .received_image(repository)?
            .filter(|i| i.answers(tag))
            .map(|i| i.digest))
    }

    /// Refuse to change `repository` where its pipeline received the image it holds, and any of
    /// [`HELD_REPO`]. Under the lock on manifest writes, which [`Store::hold`] is called under too.
    pub(crate) fn refuse_held(&self, repository: &str) -> Result<()> {
        if is_held(repository) {
            return Err(Reserved(format!(
                "{repository}: only the registry writes below {HELD_REPO}/"
            ))
            .into());
        }
        if self.received_image(repository)?.is_some() {
            return Err(Reserved(format!(
                "{repository}: another pipeline shared this image with this one, which uses it \
                 and never changes it"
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

    /// An image of one layer, tagged `tag` in `repo`.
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
            "a tag of its own is left"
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
        // The index itself, and nothing beside what it names.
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
        // Expired, it holds nothing.
        s.hold(PREFIX, RECEIVED, &held(&theirs, 1)).unwrap();
        assert_eq!(read("current"), None);
        s.put_manifest(REPO, "current", TYPE, body).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The gc keeps a held image to the index's expiry and no longer, whatever the window of the
    /// pipelines that made or received it.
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
            "the one of the pipeline that made it"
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

    /// A share read just before the gc dropped it is not received without its blobs.
    #[test]
    fn images_whose_blobs_are_gone_are_not_received() {
        let (dir, s) = store("gone");
        let theirs = image(&s, "ci-pipeline/gl/42/3/images/box", "current", b"theirs");
        let shared = held(&theirs, vk_peer::now_secs() + 3600);
        let layer = sha256_hex_raw(b"theirs");
        let now = vk_peer::now_secs();
        for blob in [&layer, &theirs.digest[7..]] {
            std::fs::remove_file(crate::path_of(s.find_blob(blob).unwrap().0)).unwrap();
            let why = s.receive_images(PREFIX, &shared, now).unwrap().unwrap_err();
            assert!(why.contains(&format!("{blob} is gone")), "{why}");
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
