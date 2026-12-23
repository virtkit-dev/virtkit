//! Registry-built artifact objects use OCI manifests and indexes so gc follows their
//! references (config, `layers`, an index's `manifests`). Each serialized object is bounded by
//! [`MAX_OBJECT`]; `DESIGN.md` describes their shapes. Building one here never takes a
//! client's manifest.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use vk_hub_proto::token::CiClaims;

use crate::{EXPIRES_ANNOTATION, RETENTION_ANNOTATION, RETENTION_KEEP, digest_hex};

pub mod fold;

/// The most bytes any serialized object takes, far under what gc follows; larger is refused.
pub const MAX_OBJECT: usize = 1 << 20;

/// What a tree aims its shards at, leaving room for a batch to grow one in place.
pub const SHARD_TARGET: usize = MAX_OBJECT / 2;

/// The longest entry name, in bytes.
pub const MAX_NAME: usize = 255;

/// The longest link target, in bytes.
pub const MAX_TARGET: usize = 4096;

/// The deepest a tree nests: a tree of files alone is 1 deep.
pub const MAX_DEPTH: u32 = 32;

/// How long a record keeps a superseded tree.
pub const HISTORY_WINDOW: Duration = Duration::from_secs(24 * 3600);

pub const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const INDEX: &str = "application/vnd.oci.image.index.v1+json";
const EMPTY: &str = "application/vnd.oci.empty.v1+json";
/// The config of every manifest but a set's.
pub const EMPTY_CONFIG: &[u8] = b"{}";

pub const CHUNK: &str = "application/vnd.virtkit.chunk.v1";
pub const FILE: &str = "application/vnd.virtkit.file.v1";
pub const FILE_PART: &str = "application/vnd.virtkit.file.part.v1";
pub const LINK: &str = "application/vnd.virtkit.link.v1";
pub const SET: &str = "application/vnd.virtkit.set.v1";
pub const SET_CONFIG: &str = "application/vnd.virtkit.set.config.v1+json";
pub const TREE: &str = "application/vnd.virtkit.tree.v1";
pub const TREE_SHARD: &str = "application/vnd.virtkit.tree.shard.v1";
pub const DIR: &str = "application/vnd.virtkit.dir.v1";
pub const HISTORY: &str = "application/vnd.virtkit.history.v1";
pub const REVOCATIONS: &str = "application/vnd.virtkit.revocations.v1";
pub const REVOCATION: &str = "application/vnd.virtkit.revocation.v1";
pub const REVOCATION_CONFIG: &str = "application/vnd.virtkit.revocation.config.v1+json";

const A_SIZE: &str = "org.virtkit.size";
const A_SHA256: &str = "org.virtkit.sha256";
const A_TARGET: &str = "org.virtkit.link.target";
const A_NAME: &str = "org.virtkit.name";
const A_MODE: &str = "org.virtkit.mode";
const A_MTIME: &str = "org.virtkit.mtime";
const A_SET: &str = "org.virtkit.set";
const A_OWNER: &str = "org.virtkit.owner";
const A_ORDER: &str = "org.virtkit.order";
const A_ENTRIES: &str = "org.virtkit.entries";
const A_DEPTH: &str = "org.virtkit.depth";
const A_FIRST: &str = "org.virtkit.first";
const A_SUPERSEDED: &str = "org.virtkit.superseded_at";
const A_OLDEST: &str = "org.virtkit.oldest_superseded_at";
const A_DIR_OWNER: &str = "org.virtkit.dir.owner";
const A_DIR_REF_OWNER: &str = "org.virtkit.dir.ref_owner";
const A_SEALER: &str = "org.virtkit.export.sealer";
const A_RECEIVED: &str = "org.virtkit.space.received";
const A_ORIGIN: &str = "org.virtkit.origin";
const A_COPY: &str = "org.virtkit.origin.copy";
const A_GENERATION: &str = "org.virtkit.generation";
const A_RELEASED: &str = "org.virtkit.released";
const A_PUBLISHED: &str = "org.virtkit.published";

/// The most bytes a [`Stamp::By`] takes as its annotation: a longer one is written as
/// [`Stamp::Unknown`].
pub const MAX_STAMP: usize = 512;

type Annotations = BTreeMap<String, String>;

/// An OCI descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Descriptor {
    media_type: String,
    digest: String,
    size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    artifact_type: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    annotations: Annotations,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    schema_version: u32,
    media_type: String,
    artifact_type: String,
    config: Descriptor,
    layers: Vec<Descriptor>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    annotations: Annotations,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Index {
    schema_version: u32,
    media_type: String,
    artifact_type: String,
    manifests: Vec<Descriptor>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    annotations: Annotations,
}

/// Why an object was not built: it would pass [`MAX_OBJECT`]. What a directory, a file or a
/// batch's provenance holds is past what the store's objects can name, whatever is retried.
#[derive(Debug)]
pub struct TooLarge(pub String);

impl std::fmt::Display for TooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TooLarge {}

impl TooLarge {
    /// The refusal `e` carries, if it is one.
    pub fn of(e: &anyhow::Error) -> Option<&TooLarge> {
        e.downcast_ref::<TooLarge>()
    }
}

/// A serialized object, ready to store under its digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Object {
    pub bytes: Vec<u8>,
    /// `sha256:<hex>` of the bytes.
    pub digest: String,
}

impl Object {
    /// `bytes` as an object, refused past [`MAX_OBJECT`].
    pub fn new(bytes: Vec<u8>) -> Result<Object> {
        if bytes.len() > MAX_OBJECT {
            return Err(TooLarge(format!(
                "an artifact object of {} bytes is over the {MAX_OBJECT}-byte limit",
                bytes.len()
            ))
            .into());
        }
        let digest = format!("sha256:{}", crate::sha256_hex_raw(&bytes));
        Ok(Object { bytes, digest })
    }

    fn of(value: &impl Serialize) -> Result<Object> {
        Object::new(serde_json::to_vec(value).context("serializing an artifact object")?)
    }

    /// How a parent names it.
    pub fn at(&self, media_type: &str) -> ObjectRef {
        ObjectRef {
            media_type: media_type.to_string(),
            digest: self.digest.clone(),
            size: self.bytes.len() as u64,
        }
    }
}

/// Another object, as a parent names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectRef {
    /// [`MANIFEST`] or [`INDEX`].
    pub media_type: String,
    pub digest: String,
    pub size: u64,
}

impl ObjectRef {
    fn descriptor(&self, artifact_type: &str, annotations: Annotations) -> Descriptor {
        Descriptor {
            media_type: self.media_type.clone(),
            digest: self.digest.clone(),
            size: self.size,
            artifact_type: Some(artifact_type.to_string()),
            annotations,
        }
    }

    fn of(d: &Descriptor) -> Result<ObjectRef> {
        if d.media_type != MANIFEST && d.media_type != INDEX {
            bail!(
                "{} names a {:?}, not an artifact object",
                d.digest,
                d.media_type
            );
        }
        checked_digest(&d.digest)?;
        Ok(ObjectRef {
            media_type: d.media_type.clone(),
            digest: d.digest.clone(),
            size: d.size,
        })
    }
}

fn checked_digest(d: &str) -> Result<&str> {
    digest_hex(d).with_context(|| format!("{d:?} is not a sha256 digest"))
}

/// The config every manifest but a set's names, stored before any of them.
pub fn empty_config() -> Object {
    Object::new(EMPTY_CONFIG.to_vec()).expect("two bytes")
}

fn empty_config_descriptor() -> Descriptor {
    Descriptor {
        media_type: EMPTY.to_string(),
        digest: format!("sha256:{}", crate::sha256_hex_raw(EMPTY_CONFIG)),
        size: EMPTY_CONFIG.len() as u64,
        artifact_type: None,
        annotations: Annotations::new(),
    }
}

fn manifest(
    artifact_type: &str,
    config: Descriptor,
    layers: Vec<Descriptor>,
    annotations: Annotations,
) -> Result<Object> {
    Object::of(&Manifest {
        schema_version: 2,
        media_type: MANIFEST.to_string(),
        artifact_type: artifact_type.to_string(),
        config,
        layers,
        annotations,
    })
}

fn index(
    artifact_type: &str,
    manifests: Vec<Descriptor>,
    annotations: Annotations,
) -> Result<Object> {
    Object::of(&Index {
        schema_version: 2,
        media_type: INDEX.to_string(),
        artifact_type: artifact_type.to_string(),
        manifests,
        annotations,
    })
}

fn parse_manifest(bytes: &[u8], artifact_type: &str) -> Result<Manifest> {
    let m: Manifest = serde_json::from_slice(bytes).context("not an artifact manifest")?;
    if m.media_type != MANIFEST || m.artifact_type != artifact_type {
        bail!(
            "a {} {:?} is not a {artifact_type}",
            m.media_type,
            m.artifact_type
        );
    }
    Ok(m)
}

fn parse_index(bytes: &[u8], artifact_type: &str) -> Result<Index> {
    let i: Index = serde_json::from_slice(bytes).context("not an artifact index")?;
    if i.media_type != INDEX || i.artifact_type != artifact_type {
        bail!(
            "a {} {:?} is not a {artifact_type}",
            i.media_type,
            i.artifact_type
        );
    }
    Ok(i)
}

fn annotation<'a>(a: &'a Annotations, key: &str) -> Result<&'a str> {
    a.get(key)
        .map(String::as_str)
        .with_context(|| format!("no {key} annotation"))
}

fn number<T: std::str::FromStr>(a: &Annotations, key: &str) -> Result<T> {
    let s = annotation(a, key)?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        bail!("{key} = {s:?} is not a number");
    }
    s.parse()
        .ok()
        .with_context(|| format!("{key} = {s:?} is out of range"))
}

/// A chunk of a file: a blob of the store, `size` bytes uncompressed.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Chunk {
    pub digest: String,
    pub size: u64,
}

impl Chunk {
    fn descriptor(&self) -> Descriptor {
        Descriptor {
            media_type: CHUNK.to_string(),
            digest: self.digest.clone(),
            size: self.size,
            artifact_type: None,
            annotations: Annotations::new(),
        }
    }
}

/// A file's whole size and sha256.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileInfo {
    pub size: u64,
    /// Lowercase hex.
    pub sha256: String,
}

impl FileInfo {
    fn annotations(&self) -> Annotations {
        Annotations::from([
            (A_SIZE.to_string(), self.size.to_string()),
            (A_SHA256.to_string(), self.sha256.clone()),
        ])
    }

    fn of(a: &Annotations) -> Result<FileInfo> {
        let sha256 = annotation(a, A_SHA256)?;
        if !crate::is_blob_hex(sha256) {
            bail!("{A_SHA256} = {sha256:?} is not a sha256");
        }
        Ok(FileInfo {
            size: number(a, A_SIZE)?,
            sha256: sha256.to_string(),
        })
    }
}

/// A file's objects: its parts, if any, then the file itself, last.
pub fn file(chunks: &[Chunk], info: &FileInfo) -> Result<Vec<Object>> {
    if chunks.iter().map(|c| c.size).sum::<u64>() != info.size {
        bail!("a file's chunks do not add up to its size");
    }
    let whole = manifest(
        FILE,
        empty_config_descriptor(),
        chunks.iter().map(Chunk::descriptor).collect(),
        info.annotations(),
    );
    if let Ok(whole) = whole {
        return Ok(vec![whole]);
    }
    // Parts as large as fit, each a manifest of its own.
    let mut parts: Vec<Object> = Vec::new();
    let mut descriptors = Vec::new();
    let mut rest = chunks;
    while !rest.is_empty() {
        let fit = most_that_fit(rest.len(), |n| {
            let size: u64 = rest[..n].iter().map(|c| c.size).sum();
            part(&rest[..n], size).is_ok()
        });
        if fit == 0 {
            bail!("a chunk descriptor does not fit an artifact object");
        }
        let size: u64 = rest[..fit].iter().map(|c| c.size).sum();
        let p = part(&rest[..fit], size)?;
        descriptors.push(p.at(MANIFEST).descriptor(
            FILE_PART,
            Annotations::from([(A_SIZE.to_string(), size.to_string())]),
        ));
        parts.push(p);
        rest = &rest[fit..];
    }
    let root = index(FILE, descriptors, info.annotations())
        .context("a file of this many chunks is too large")?;
    parts.push(root);
    Ok(parts)
}

/// How a tree names the file whose objects [`file`] built: an index of its parts when it has
/// any, else a manifest.
pub fn file_ref(built: &[Object]) -> Result<ObjectRef> {
    let root = built.last().context("a file has a root")?;
    Ok(root.at(if built.len() > 1 { INDEX } else { MANIFEST }))
}

fn part(chunks: &[Chunk], size: u64) -> Result<Object> {
    manifest(
        FILE_PART,
        empty_config_descriptor(),
        chunks.iter().map(Chunk::descriptor).collect(),
        Annotations::from([(A_SIZE.to_string(), size.to_string())]),
    )
}

/// The largest `n` in `1..=len` for which `fits(n)`, assuming `fits` holds up to some `n`
/// and not past it; 0 if not even 1 fits.
fn most_that_fit(len: usize, fits: impl Fn(usize) -> bool) -> usize {
    let (mut lo, mut hi) = (0, len);
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if fits(mid) { lo = mid } else { hi = mid - 1 }
    }
    lo
}

/// What a stored file is made of.
#[derive(Debug, PartialEq, Eq)]
pub enum FileBody {
    Chunks(Vec<Chunk>),
    /// Part manifests, to read in order, with their sizes.
    Parts(Vec<(ObjectRef, u64)>),
}

/// A file object's size, sha256 and body.
pub fn parse_file(bytes: &[u8]) -> Result<(FileInfo, FileBody)> {
    let v: serde_json::Value = serde_json::from_slice(bytes).context("not a file object")?;
    if v.get("mediaType").and_then(|m| m.as_str()) == Some(INDEX) {
        let i = parse_index(bytes, FILE)?;
        let parts = i
            .manifests
            .iter()
            .map(|d| Ok((ObjectRef::of(d)?, number(&d.annotations, A_SIZE)?)))
            .collect::<Result<_>>()?;
        return Ok((FileInfo::of(&i.annotations)?, FileBody::Parts(parts)));
    }
    let m = parse_manifest(bytes, FILE)?;
    Ok((
        FileInfo::of(&m.annotations)?,
        FileBody::Chunks(chunks_of(&m)?),
    ))
}

/// A file part's chunks.
pub fn parse_part(bytes: &[u8]) -> Result<Vec<Chunk>> {
    chunks_of(&parse_manifest(bytes, FILE_PART)?)
}

fn chunks_of(m: &Manifest) -> Result<Vec<Chunk>> {
    m.layers
        .iter()
        .map(|l| {
            if l.media_type != CHUNK {
                bail!("a file layer of type {:?}", l.media_type);
            }
            checked_digest(&l.digest)?;
            Ok(Chunk {
                digest: l.digest.clone(),
                size: l.size,
            })
        })
        .collect()
}

/// Whether `target` may be a link's: a relative path of entry names and `..`.
pub fn valid_target(target: &str) -> bool {
    !target.is_empty()
        && target.len() <= MAX_TARGET
        && target.split('/').all(|c| c == ".." || valid_name(c))
}

/// A link to `target`.
pub fn link(target: &str) -> Result<Object> {
    if !valid_target(target) {
        bail!("{target:?} is not a link target");
    }
    manifest(
        LINK,
        empty_config_descriptor(),
        Vec::new(),
        Annotations::from([(A_TARGET.to_string(), target.to_string())]),
    )
}

/// A link object's target.
pub fn parse_link(bytes: &[u8]) -> Result<String> {
    let m = parse_manifest(bytes, LINK)?;
    let target = annotation(&m.annotations, A_TARGET)?;
    if !valid_target(target) {
        bail!("{target:?} is not a link target");
    }
    Ok(target.to_string())
}

/// Where the entries one batch added came from, from tokens, never from the request. It
/// holds everything trust and ownership are decided on, so it outlives what it was derived
/// from. Imports use `legacy` sources. Their optional `published` identity comes
/// from the operator's mapping and is for display only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provenance {
    /// The job that published; for imported content, the job an identity mapping names, or
    /// `None`. Never an owner or a stamp: [`Provenance::owner`] decides who may change it.
    pub published: Option<CiClaims>,
    /// The pipeline that owns what the batch added: the publisher's own pipeline, or its parent
    /// pipeline for a write to `parent/`. `None` for imported content.
    pub owner: Option<DirOwner>,
    /// Where each path the batch added came from, by its path in the directory.
    pub sources: BTreeMap<String, Source>,
}

/// Where one added entry came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Source {
    /// The publishing job's own upload or space (`file:`, `space:`).
    Writer,
    /// A sealed export, as it was when published.
    Export {
        id: String,
        /// The export's tree.
        tree: String,
        sealer: Box<CiClaims>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        promotion: Option<Promotion>,
    },
    /// Imported from the server this store replaces.
    Legacy,
}

/// The share that promoted an export ([`super::shares`]): the sha256 of the share token, the
/// pipeline that shared and the pipeline that received. Do not rename the fields: existing stores
/// contain these names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Promotion {
    pub ticket: String,
    pub source_pipeline: u64,
    pub redeeming_pipeline: u64,
}

/// A set's config: its paths' provenance, each distinct source once.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    published: Option<CiClaims>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner: Option<DirOwner>,
    origins: Vec<Source>,
    /// Each path, by the index of its source in `origins`.
    paths: BTreeMap<String, usize>,
}

impl SetConfig {
    /// The config of `paths` of `p`.
    fn of<'a>(p: &Provenance, paths: impl IntoIterator<Item = (&'a String, &'a Source)>) -> Self {
        let mut origins: Vec<Source> = Vec::new();
        let paths = paths
            .into_iter()
            .map(|(path, source)| {
                let i = origins.iter().position(|o| o == source).unwrap_or_else(|| {
                    origins.push(source.clone());
                    origins.len() - 1
                });
                (path.clone(), i)
            })
            .collect();
        SetConfig {
            published: p.published.clone(),
            owner: p.owner.clone(),
            origins,
            paths,
        }
    }
}

/// One set of a batch: its config, its manifest, and the paths whose provenance it holds.
#[derive(Debug)]
pub struct SetObjects {
    pub config: Object,
    pub set: Object,
    pub paths: Vec<String>,
}

/// The sets holding `provenance`: one, or as many as its paths need, each within
/// [`MAX_OBJECT`] and holding each source it names once.
pub fn sets(provenance: &Provenance) -> Result<Vec<SetObjects>> {
    let all: Vec<(&String, &Source)> = provenance.sources.iter().collect();
    let config = |paths: &[(&String, &Source)]| {
        Object::of(&SetConfig::of(provenance, paths.iter().copied()))
    };
    let mut out = Vec::new();
    let mut rest = &all[..];
    while !rest.is_empty() || out.is_empty() {
        let fit = most_that_fit(rest.len(), |n| config(&rest[..n]).is_ok());
        if fit == 0 && !rest.is_empty() {
            return Err(TooLarge(format!(
                "the provenance of {:?} does not fit an artifact object",
                rest[0].0
            ))
            .into());
        }
        let config = config(&rest[..fit]).context("a set's provenance")?;
        let descriptor = Descriptor {
            media_type: SET_CONFIG.to_string(),
            digest: config.digest.clone(),
            size: config.bytes.len() as u64,
            artifact_type: None,
            annotations: Annotations::new(),
        };
        let set = manifest(SET, descriptor, Vec::new(), Annotations::new())?;
        out.push(SetObjects {
            config,
            set,
            paths: rest[..fit].iter().map(|(p, _)| (*p).clone()).collect(),
        });
        rest = &rest[fit..];
    }
    Ok(out)
}

/// The digest of a set manifest's config.
pub fn parse_set(bytes: &[u8]) -> Result<String> {
    let m = parse_manifest(bytes, SET)?;
    if m.config.media_type != SET_CONFIG {
        bail!("a set whose config is a {:?}", m.config.media_type);
    }
    checked_digest(&m.config.digest)?;
    Ok(m.config.digest)
}

/// A set's provenance, from its config's bytes.
pub fn parse_provenance(bytes: &[u8]) -> Result<Provenance> {
    let c: SetConfig = serde_json::from_slice(bytes).context("not a set's provenance")?;
    let sources = c
        .paths
        .into_iter()
        .map(|(path, i)| {
            let source = c
                .origins
                .get(i)
                .with_context(|| format!("{path:?} names no source of its set"))?;
            Ok((path, source.clone()))
        })
        .collect::<Result<_>>()?;
    Ok(Provenance {
        published: c.published,
        owner: c.owner,
        sources,
    })
}

/// Whether `name` may name an entry: at most [`MAX_NAME`] bytes of printable characters, no
/// `/`, and neither `.` nor `..`.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && name != "."
        && name != ".."
        && !name.chars().any(|c| c == '/' || c.is_control())
}

/// What an entry is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    File(FileInfo),
    Link {
        target: String,
    },
    /// A subtree, with what [`TreeTotals`] says of it.
    Dir(TreeTotals),
}

/// A tree's logical size, entry count and depth, all its subtrees included.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TreeTotals {
    pub size: u64,
    pub entries: u64,
    pub depth: u32,
}

impl TreeTotals {
    fn annotations(&self) -> Annotations {
        Annotations::from([
            (A_SIZE.to_string(), self.size.to_string()),
            (A_ENTRIES.to_string(), self.entries.to_string()),
            (A_DEPTH.to_string(), self.depth.to_string()),
        ])
    }

    fn of(a: &Annotations) -> Result<TreeTotals> {
        Ok(TreeTotals {
            size: number(a, A_SIZE)?,
            entries: number(a, A_ENTRIES)?,
            depth: number(a, A_DEPTH)?,
        })
    }
}

/// One name in a tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub kind: Kind,
    /// The file, link or tree object.
    pub object: ObjectRef,
    /// Permission bits, at most `0o7777`.
    pub mode: u32,
    /// Seconds since the epoch.
    pub mtime: u64,
    /// The set of the batch that added it.
    pub set: ObjectRef,
    /// The ref owning an entry created through a placeholder grant.
    pub owner: Option<RefOwner>,
    /// The order of the write that last set it, on an ordered path.
    pub order: Option<u64>,
    /// For a subtree a batch copied, what it was copied from.
    pub origin: Option<Origin>,
}

/// The source tree and the copy the batch made with its own provenance and order.
/// Adding the same source again is a retry while the entry still names that copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    pub from: String,
    pub copy: String,
}

impl Entry {
    fn descriptor(&self) -> Descriptor {
        let mut a = match &self.kind {
            Kind::File(info) => info.annotations(),
            Kind::Link { target } => Annotations::from([(A_TARGET.to_string(), target.clone())]),
            Kind::Dir(totals) => totals.annotations(),
        };
        a.insert(A_NAME.to_string(), self.name.clone());
        a.insert(A_MODE.to_string(), format!("{:o}", self.mode));
        a.insert(A_MTIME.to_string(), self.mtime.to_string());
        a.insert(A_SET.to_string(), self.set.digest.clone());
        if let Some(owner) = &self.owner {
            a.insert(A_OWNER.to_string(), owner.annotation());
        }
        if let Some(order) = self.order {
            a.insert(A_ORDER.to_string(), order.to_string());
        }
        if let Some(o) = &self.origin {
            a.insert(A_ORIGIN.to_string(), o.from.clone());
            a.insert(A_COPY.to_string(), o.copy.clone());
        }
        let artifact_type = match self.kind {
            Kind::File(_) => FILE,
            Kind::Link { .. } => LINK,
            Kind::Dir(_) => TREE,
        };
        self.object.descriptor(artifact_type, a)
    }

    fn of(d: &Descriptor, sets: &BTreeMap<&str, ObjectRef>) -> Result<Entry> {
        let a = &d.annotations;
        let name = annotation(a, A_NAME)?;
        let kind = match d.artifact_type.as_deref() {
            Some(FILE) => Kind::File(FileInfo::of(a)?),
            Some(LINK) => Kind::Link {
                target: annotation(a, A_TARGET)?.to_string(),
            },
            Some(TREE) => Kind::Dir(TreeTotals::of(a)?),
            other => bail!("an entry of type {other:?}"),
        };
        let set = annotation(a, A_SET)?;
        let mode = u32::from_str_radix(annotation(a, A_MODE)?, 8).context("an entry's mode")?;
        let entry = Entry {
            name: name.to_string(),
            kind,
            object: ObjectRef::of(d)?,
            mode,
            mtime: number(a, A_MTIME)?,
            set: sets
                .get(set)
                .cloned()
                .with_context(|| format!("{name:?} names the set {set}, which its tree omits"))?,
            owner: a.get(A_OWNER).map(|o| RefOwner::of(o)).transpose()?,
            order: a
                .contains_key(A_ORDER)
                .then(|| number(a, A_ORDER))
                .transpose()?,
            origin: match (a.get(A_ORIGIN), a.get(A_COPY)) {
                (None, None) => None,
                (Some(from), Some(copy)) => Some(Origin {
                    from: checked_digest(from).map(|_| from.clone())?,
                    copy: checked_digest(copy).map(|_| copy.clone())?,
                }),
                _ => bail!("{name:?} names half of where it was copied from"),
            },
        };
        entry.check()?;
        Ok(entry)
    }

    fn check(&self) -> Result<()> {
        if !valid_name(&self.name) {
            bail!("{:?} is not an entry name", self.name);
        }
        if self.mode > 0o7777 {
            bail!("{:?} has the mode {:o}", self.name, self.mode);
        }
        if let Kind::Link { target } = &self.kind
            && !valid_target(target)
        {
            bail!("{:?} links to {target:?}", self.name);
        }
        Ok(())
    }

    /// What it totals in its tree: itself, and for a subtree everything below.
    pub fn totals(&self) -> TreeTotals {
        match &self.kind {
            Kind::File(info) => TreeTotals {
                size: info.size,
                entries: 1,
                depth: 0,
            },
            Kind::Link { .. } => TreeTotals {
                size: 0,
                entries: 1,
                depth: 0,
            },
            Kind::Dir(t) => TreeTotals {
                entries: t.entries.saturating_add(1),
                ..*t
            },
        }
    }
}

/// A tree's objects: its shards, if any, then the tree itself, last.
#[derive(Debug)]
pub struct BuiltTree {
    pub objects: Vec<Object>,
    pub totals: TreeTotals,
}

impl BuiltTree {
    /// The tree, as its parent or record names it.
    pub fn root(&self) -> ObjectRef {
        self.objects.last().expect("a tree has a root").at(INDEX)
    }

    /// The tree as a subtree entry `name`.
    pub fn entry(&self, name: &str, mode: u32, mtime: u64, set: ObjectRef) -> Entry {
        Entry {
            name: name.to_string(),
            kind: Kind::Dir(self.totals),
            object: self.root(),
            mode,
            mtime,
            set,
            owner: None,
            order: None,
            origin: None,
        }
    }
}

/// What a tree holding `entries` totals: their sizes and counts summed, one deeper than the
/// deepest.
fn totals_of(entries: &[Entry]) -> TreeTotals {
    let mut totals = TreeTotals {
        size: 0,
        entries: 0,
        depth: 1,
    };
    for e in entries {
        let t = e.totals();
        totals.size = totals.size.saturating_add(t.size);
        totals.entries = totals.entries.saturating_add(t.entries);
        totals.depth = totals.depth.max(t.depth.saturating_add(1));
    }
    totals
}

/// `entries` checked, sorted by name, each name once.
fn sorted(mut entries: Vec<Entry>) -> Result<Vec<Entry>> {
    for e in &entries {
        e.check()?;
    }
    entries.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    if let Some(w) = entries.windows(2).find(|w| w[0].name == w[1].name) {
        bail!("{:?} is in the tree twice", w[0].name);
    }
    Ok(entries)
}

/// The tree of `entries`, sorted by name, each name once, sharded by name range when one
/// index cannot hold them all.
pub fn tree(entries: Vec<Entry>) -> Result<BuiltTree> {
    let entries = sorted(entries)?;
    let totals = totals_of(&entries);
    if totals.depth > MAX_DEPTH {
        bail!("a tree {} deep is deeper than {MAX_DEPTH}", totals.depth);
    }
    if let Ok(whole) = index(TREE, listing(&entries), totals.annotations()) {
        return Ok(BuiltTree {
            objects: vec![whole],
            totals,
        });
    }
    let mut objects = Vec::new();
    let mut shards = Vec::new();
    pack(&entries, &mut objects, &mut shards)?;
    root_of(shards, objects)
}

/// Shards of `entries`, each up to [`SHARD_TARGET`] so a batch can grow one without
/// splitting it: their objects onto `objects`, their references onto `shards`.
fn pack(entries: &[Entry], objects: &mut Vec<Object>, shards: &mut Vec<ShardRef>) -> Result<()> {
    let mut rest = entries;
    while !rest.is_empty() {
        let fit = most_that_fit(rest.len(), |n| {
            index(TREE_SHARD, listing(&rest[..n]), Annotations::new())
                .is_ok_and(|o| o.bytes.len() <= SHARD_TARGET)
        })
        .max(1);
        let shard = index(TREE_SHARD, listing(&rest[..fit]), Annotations::new())
            .with_context(|| format!("the entry {:?} does not fit a tree shard", rest[0].name))?;
        shards.push(ShardRef {
            first: rest[0].name.clone(),
            object: shard.at(INDEX),
            totals: totals_of(&rest[..fit]),
        });
        objects.push(shard);
        rest = &rest[fit..];
    }
    Ok(())
}

/// The sharded tree of `shards`, after `objects`, the shards it writes.
fn root_of(shards: Vec<ShardRef>, mut objects: Vec<Object>) -> Result<BuiltTree> {
    let mut totals = TreeTotals {
        size: 0,
        entries: 0,
        depth: 1,
    };
    for s in &shards {
        totals.size = totals.size.saturating_add(s.totals.size);
        totals.entries = totals.entries.saturating_add(s.totals.entries);
        totals.depth = totals.depth.max(s.totals.depth);
    }
    if totals.depth > MAX_DEPTH {
        bail!("a tree {} deep is deeper than {MAX_DEPTH}", totals.depth);
    }
    let descriptors = shards
        .iter()
        .map(|s| {
            let mut a = s.totals.annotations();
            a.insert(A_FIRST.to_string(), s.first.clone());
            s.object.descriptor(TREE_SHARD, a)
        })
        .collect();
    objects.push(
        index(TREE, descriptors, totals.annotations()).context("a tree of this many entries")?,
    );
    Ok(BuiltTree { objects, totals })
}

/// A shard of a tree: the first name it holds, the shard, and what its entries total.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardRef {
    pub first: String,
    pub object: ObjectRef,
    pub totals: TreeTotals,
}

/// The shard of `shards` whose name range holds `name`; the first for a name before them all.
pub fn shard_for(shards: &[ShardRef], name: &str) -> usize {
    shards
        .partition_point(|s| s.first.as_bytes() <= name.as_bytes())
        .saturating_sub(1)
}

/// Rewrite only the shards in `changed`. Each replacement's entries must map to that
/// shard under [`shard_for`]. Split shards that outgrow [`MAX_OBJECT`] and drop empty ones.
pub fn update_tree(shards: &[ShardRef], changed: BTreeMap<usize, Vec<Entry>>) -> Result<BuiltTree> {
    if let Some(i) = changed.keys().find(|i| **i >= shards.len()) {
        bail!("the tree has no shard {i}");
    }
    let mut objects = Vec::new();
    let mut out = Vec::new();
    for (i, shard) in shards.iter().enumerate() {
        let Some(entries) = changed.get(&i) else {
            out.push(shard.clone());
            continue;
        };
        let entries = sorted(entries.clone())?;
        let next = shards.get(i + 1).map(|s| s.first.as_bytes());
        if let Some(e) = entries.iter().find(|e| {
            (i > 0 && e.name.as_bytes() < shard.first.as_bytes())
                || next.is_some_and(|n| e.name.as_bytes() >= n)
        }) {
            bail!("{:?} is outside the name range of shard {i}", e.name);
        }
        let Some(first) = entries.first() else {
            continue;
        };
        match index(TREE_SHARD, listing(&entries), Annotations::new()) {
            Ok(o) => {
                out.push(ShardRef {
                    first: first.name.clone(),
                    object: o.at(INDEX),
                    totals: totals_of(&entries),
                });
                objects.push(o);
            }
            Err(_) => pack(&entries, &mut objects, &mut out)?,
        }
    }
    if out.is_empty() {
        return tree(Vec::new());
    }
    root_of(out, objects)
}

/// The descriptors of `entries`, then of the sets they name.
fn listing(entries: &[Entry]) -> Vec<Descriptor> {
    let mut sets: BTreeMap<&str, &ObjectRef> = BTreeMap::new();
    for e in entries {
        sets.insert(&e.set.digest, &e.set);
    }
    entries
        .iter()
        .map(Entry::descriptor)
        .chain(sets.values().map(|s| s.descriptor(SET, Annotations::new())))
        .collect()
}

/// A tree object, read.
#[derive(Debug, PartialEq, Eq)]
pub enum ParsedTree {
    /// Every entry, sorted.
    Whole(Vec<Entry>, TreeTotals),
    /// Shards by the first name each holds, sorted.
    Sharded(Vec<ShardRef>, TreeTotals),
}

/// A tree object's entries or shards.
pub fn parse_tree(bytes: &[u8]) -> Result<ParsedTree> {
    let i = parse_index(bytes, TREE)?;
    let totals = TreeTotals::of(&i.annotations)?;
    if i.manifests
        .iter()
        .any(|d| d.artifact_type.as_deref() == Some(TREE_SHARD))
    {
        let shards = i
            .manifests
            .iter()
            .map(|d| {
                if d.artifact_type.as_deref() != Some(TREE_SHARD) {
                    bail!("a sharded tree lists a {:?}", d.artifact_type);
                }
                Ok(ShardRef {
                    first: annotation(&d.annotations, A_FIRST)?.to_string(),
                    object: ObjectRef::of(d)?,
                    totals: TreeTotals::of(&d.annotations)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        return Ok(ParsedTree::Sharded(shards, totals));
    }
    Ok(ParsedTree::Whole(entries_of(&i)?, totals))
}

/// A tree shard's entries.
pub fn parse_shard(bytes: &[u8]) -> Result<Vec<Entry>> {
    entries_of(&parse_index(bytes, TREE_SHARD)?)
}

fn entries_of(i: &Index) -> Result<Vec<Entry>> {
    let mut sets = BTreeMap::new();
    for d in &i.manifests {
        if d.artifact_type.as_deref() == Some(SET) {
            sets.insert(d.digest.as_str(), ObjectRef::of(d)?);
        }
    }
    let entries = i
        .manifests
        .iter()
        .filter(|d| d.artifact_type.as_deref() != Some(SET))
        .map(|d| Entry::of(d, &sets))
        .collect::<Result<Vec<_>>>()?;
    if entries
        .windows(2)
        .any(|w| w[0].name.as_bytes() >= w[1].name.as_bytes())
    {
        bail!("a tree's entries are not sorted by name");
    }
    Ok(entries)
}

/// How long gc keeps a directory's record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retention {
    /// For good: a publication root's.
    Keep,
    /// Until this many seconds since the epoch: a space's or an export's.
    Expires(u64),
}

/// The pipeline a space belongs to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirOwner {
    pub gitlab: String,
    pub project_id: u64,
    pub pipeline: u64,
}

/// The ref owning an entry a placeholder grant resolved to: the instance and project, the full
/// ref, and whether the ref claimed it while protected, or upgraded its claim since.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefOwner {
    pub gitlab: String,
    pub project_id: u64,
    /// `refs/heads/<branch>` or `refs/tags/<tag>`.
    #[serde(rename = "ref")]
    pub git_ref: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub protected: bool,
}

impl RefOwner {
    /// The ref of job `ci`, if its kind is confirmed.
    pub fn of_job(ci: &CiClaims) -> Option<RefOwner> {
        let kind = match ci.ref_type? {
            vk_hub_proto::job::RefType::Branch => "heads",
            vk_hub_proto::job::RefType::Tag => "tags",
        };
        Some(RefOwner {
            gitlab: ci.gitlab.clone(),
            project_id: ci.project_id,
            git_ref: format!("refs/{kind}/{}", ci.git_ref),
            protected: ci.protected,
        })
    }

    /// Whether it is the same ref as `other`, protected or not.
    pub fn same_ref(&self, other: &RefOwner) -> bool {
        self.gitlab == other.gitlab
            && self.project_id == other.project_id
            && self.git_ref == other.git_ref
    }

    fn annotation(&self) -> String {
        serde_json::to_string(self).expect("a ref owner serializes")
    }

    fn of(a: &str) -> Result<RefOwner> {
        serde_json::from_str(a).context("an entry's owning ref")
    }
}

/// Logical bytes and entries, as a tree totals them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    pub bytes: u64,
    pub entries: u64,
}

impl Usage {
    pub fn add(&mut self, other: Usage) {
        self.bytes = self.bytes.saturating_add(other.bytes);
        self.entries = self.entries.saturating_add(other.entries);
    }
}

impl From<TreeTotals> for Usage {
    fn from(t: TreeTotals) -> Self {
        Usage {
            bytes: t.size,
            entries: t.entries,
        }
    }
}

/// Logical usage released by one tree change, by quota path within the directory.
/// `""` holds the directory total.
pub type Released = BTreeMap<String, Usage>;

/// `from` added into `into`, path by path.
pub fn add_released(into: &mut Released, from: &Released) {
    for (path, u) in from {
        into.entry(path.clone()).or_default().add(*u);
    }
}

fn released_annotation(r: &Released, a: &mut Annotations) {
    if !r.is_empty() {
        a.insert(
            A_RELEASED.to_string(),
            serde_json::to_string(r).expect("usage serializes"),
        );
    }
}

/// Older objects lack the annotation and contribute zero.
fn released_of(a: &Annotations) -> Result<Released> {
    a.get(A_RELEASED).map_or(Ok(Released::new()), |r| {
        serde_json::from_str(r).context("what a superseded tree released")
    })
}

/// The job whose batch made a tree its publication directory's current one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Published {
    pub gitlab: String,
    pub project_id: u64,
    /// `refs/heads/<branch>` or `refs/tags/<tag>`, as [`RefOwner::git_ref`].
    #[serde(rename = "ref")]
    pub git_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha: Option<String>,
    pub pipeline: u64,
    pub job_id: u64,
    /// Seconds since the epoch: the batch's clock.
    pub at: u64,
}

/// What a tree's descriptor in a record or a history says of who made it current.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Stamp {
    /// The stamp is missing or unreadable, for example after an older write or a size
    /// fallback. A lookup by ref must stop here to avoid returning an older publication.
    #[default]
    Unknown,
    /// Made current by something that is no publication of a ref.
    None,
    By(Published),
}

impl Stamp {
    /// `p`, or [`Stamp::Unknown`] when it is too long to annotate.
    pub fn by(p: Published) -> Stamp {
        let len = serde_json::to_string(&p).map_or(usize::MAX, |s| annotated_len(&s));
        if len > MAX_STAMP {
            eprintln!(
                "vk-registry: the publication of {} by job {} is too long to record ({len} \
                 bytes): its tree is stamped as of unknown origin",
                p.git_ref, p.job_id
            );
            return Stamp::Unknown;
        }
        Stamp::By(p)
    }

    fn annotate(&self, a: &mut Annotations) {
        let value = match self {
            Stamp::Unknown => return,
            Stamp::None => "null".to_string(),
            Stamp::By(p) => serde_json::to_string(p).expect("a stamp serializes"),
        };
        a.insert(A_PUBLISHED.to_string(), value);
    }

    /// What `a` says; anything unreadable is [`Stamp::Unknown`], as a later release may say
    /// more.
    fn of(a: &Annotations) -> Stamp {
        match a.get(A_PUBLISHED).map(String::as_str) {
            None => Stamp::Unknown,
            Some("null") => Stamp::None,
            Some(v) => serde_json::from_str(v).map_or(Stamp::Unknown, Stamp::By),
        }
    }
}

/// The bytes `value` takes as a JSON string, escaping included.
fn annotated_len(value: &str) -> usize {
    serde_json::to_string(value).map_or(usize::MAX, |s| s.len())
}

/// A tree a record superseded, when, what it released, and who had made it current.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Superseded {
    pub tree: ObjectRef,
    /// Seconds since the epoch.
    pub at: u64,
    pub released: Released,
    pub published: Stamp,
}

/// A history shard of a record: what it names, when its oldest and newest trees were
/// superseded, and what they released together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryRef {
    pub shard: ObjectRef,
    pub oldest: u64,
    pub newest: u64,
    pub released: Released,
}

/// Sum releases by path, skipping shards wholly outside the history window at `now`.
/// A shard crossing the cutoff counts in full until the next tree change or compaction.
pub fn history_held(history: &[HistoryRef], now: u64) -> Released {
    let horizon = now.saturating_sub(HISTORY_WINDOW.as_secs());
    let mut held = Released::new();
    for h in history.iter().filter(|h| h.newest >= horizon) {
        add_released(&mut held, &h.released);
    }
    held
}

/// Like [`history_held`], but use `read` on the shard crossing the retention window
/// to exclude the individual trees the next change will drop.
pub fn history_held_exact(
    history: &[HistoryRef],
    read: impl Fn(&ObjectRef) -> Result<Vec<Superseded>>,
    now: u64,
) -> Result<Released> {
    let horizon = now.saturating_sub(HISTORY_WINDOW.as_secs());
    let mut held = Released::new();
    for h in history.iter().filter(|h| h.newest >= horizon) {
        if h.oldest < horizon {
            for t in read(&h.shard)?.iter().filter(|t| t.at >= horizon) {
                add_released(&mut held, &t.released);
            }
        } else {
            add_released(&mut held, &h.released);
        }
    }
    Ok(held)
}

/// What `trees` released together.
fn released_by(trees: &[Superseded]) -> Released {
    let mut r = Released::new();
    for t in trees {
        add_released(&mut r, &t.released);
    }
    r
}

/// What a space received from the share of another pipeline ([`super::shares`]). The jobs of
/// the receiving pipeline can read these paths, and cannot change them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Received {
    /// The export the paths were shared from, its tree, and the job that sealed it.
    pub export: String,
    pub tree: String,
    pub sealer: Box<CiClaims>,
    pub promotion: Promotion,
    /// Whether the parent of this child pipeline shared the paths. What is published from them is
    /// then not promoted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub from_parent: bool,
    /// The paths from the top of the space. No path is below another.
    pub paths: Vec<String>,
}

impl Received {
    /// The received path that is `path` or one of its ancestors.
    pub fn holding(&self, path: &[String]) -> Option<&str> {
        (self.paths.iter())
            .find(|p| {
                let mut at = path.iter();
                p.split('/').all(|n| at.next().is_some_and(|a| a == n))
            })
            .map(String::as_str)
    }

    /// Whether `path` is a received path or is below one. Always false if `path` contains `..`,
    /// which could lead outside the received path. Links need no check: no link below a received
    /// path leads outside it.
    pub fn holds(&self, path: &str) -> bool {
        super::dirs::names(path)
            .is_ok_and(|n| !n.iter().any(|n| n == "..") && self.holding(&n).is_some())
    }

    /// The received path that a change of `path` would affect: `path` itself, one of its
    /// ancestors, or a path below it.
    pub fn touched(&self, path: &[String]) -> Option<&str> {
        self.holding(path).or_else(|| {
            (self.paths.iter())
                .find(|p| {
                    let mut at = p.split('/');
                    path.iter().all(|n| at.next() == Some(n))
                })
                .map(String::as_str)
        })
    }

    /// The source to record for what is published from these paths.
    pub fn source(&self) -> Source {
        Source::Export {
            id: self.export.clone(),
            tree: self.tree.clone(),
            sealer: self.sealer.clone(),
            promotion: (!self.from_parent).then(|| self.promotion.clone()),
        }
    }
}

/// A directory's state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub current: ObjectRef,
    pub totals: TreeTotals,
    /// Oldest first.
    pub history: Vec<HistoryRef>,
    pub retention: Retention,
    pub owner: Option<DirOwner>,
    /// The ref owning the whole directory, when a placeholder grant resolved to it.
    pub ref_owner: Option<RefOwner>,
    /// The job that sealed it, for an export.
    pub sealer: Option<Box<CiClaims>>,
    /// What it received from the share of another pipeline, for a space.
    pub received: Option<Box<Received>>,
    /// Who made the current tree current.
    pub published: Stamp,
}

/// A record object.
pub fn record(r: &Record) -> Result<Object> {
    let mut current = r.totals.annotations();
    r.published.annotate(&mut current);
    let mut manifests = vec![r.current.descriptor(TREE, current)];
    manifests.extend(r.history.iter().map(|h| {
        let mut a = Annotations::from([
            (A_SUPERSEDED.to_string(), h.newest.to_string()),
            (A_OLDEST.to_string(), h.oldest.to_string()),
        ]);
        released_annotation(&h.released, &mut a);
        h.shard.descriptor(HISTORY, a)
    }));
    let mut a = match r.retention {
        Retention::Keep => {
            Annotations::from([(RETENTION_ANNOTATION.to_string(), RETENTION_KEEP.to_string())])
        }
        Retention::Expires(at) => {
            Annotations::from([(EXPIRES_ANNOTATION.to_string(), at.to_string())])
        }
    };
    if let Some(owner) = &r.owner {
        a.insert(
            A_DIR_OWNER.to_string(),
            serde_json::to_string(owner).context("a record's owner")?,
        );
    }
    if let Some(owner) = &r.ref_owner {
        a.insert(A_DIR_REF_OWNER.to_string(), owner.annotation());
    }
    if let Some(sealer) = &r.sealer {
        a.insert(
            A_SEALER.to_string(),
            serde_json::to_string(sealer).context("an export's sealer")?,
        );
    }
    if let Some(received) = &r.received {
        a.insert(
            A_RECEIVED.to_string(),
            serde_json::to_string(received).context("what a space received")?,
        );
    }
    index(DIR, manifests, a)
}

/// A record object, read.
pub fn parse_record(bytes: &[u8]) -> Result<Record> {
    let i = parse_index(bytes, DIR)?;
    let Some((current, history)) = i.manifests.split_first() else {
        bail!("a record names no tree");
    };
    if current.artifact_type.as_deref() != Some(TREE) {
        bail!("a record's first entry is a {:?}", current.artifact_type);
    }
    let history = history
        .iter()
        .map(|d| {
            if d.artifact_type.as_deref() != Some(HISTORY) {
                bail!("a record's history lists a {:?}", d.artifact_type);
            }
            Ok(HistoryRef {
                shard: ObjectRef::of(d)?,
                oldest: number(&d.annotations, A_OLDEST)?,
                newest: number(&d.annotations, A_SUPERSEDED)?,
                released: released_of(&d.annotations)?,
            })
        })
        .collect::<Result<_>>()?;
    let a = &i.annotations;
    let retention = if a.get(RETENTION_ANNOTATION).map(String::as_str) == Some(RETENTION_KEEP) {
        Retention::Keep
    } else {
        Retention::Expires(number(a, EXPIRES_ANNOTATION).context("a record keeps no retention")?)
    };
    Ok(Record {
        current: ObjectRef::of(current)?,
        totals: TreeTotals::of(&current.annotations)?,
        history,
        retention,
        owner: a
            .get(A_DIR_OWNER)
            .map(|o| serde_json::from_str(o).context("a record's owner"))
            .transpose()?,
        ref_owner: a
            .get(A_DIR_REF_OWNER)
            .map(|o| RefOwner::of(o))
            .transpose()?,
        sealer: a
            .get(A_SEALER)
            .map(|s| serde_json::from_str(s).context("an export's sealer"))
            .transpose()?,
        received: a
            .get(A_RECEIVED)
            .map(|r| serde_json::from_str(r).context("what a space received"))
            .transpose()?,
        published: Stamp::of(&current.annotations),
    })
}

/// A history shard of `trees`.
pub fn history(trees: &[Superseded]) -> Result<Object> {
    history_stamped(trees, true)
}

/// [`history`], with each tree's stamp, or with none (so each reads as [`Stamp::Unknown`]):
/// the bytes a release that keeps no stamps writes.
pub fn history_stamped(trees: &[Superseded], stamped: bool) -> Result<Object> {
    index(
        HISTORY,
        trees
            .iter()
            .map(|t| {
                let mut a = Annotations::from([(A_SUPERSEDED.to_string(), t.at.to_string())]);
                released_annotation(&t.released, &mut a);
                if stamped {
                    t.published.annotate(&mut a);
                }
                t.tree.descriptor(TREE, a)
            })
            .collect(),
        Annotations::new(),
    )
}

/// A history shard's trees.
pub fn parse_history(bytes: &[u8]) -> Result<Vec<Superseded>> {
    parse_index(bytes, HISTORY)?
        .manifests
        .iter()
        .map(|d| {
            Ok(Superseded {
                tree: ObjectRef::of(d)?,
                at: number(&d.annotations, A_SUPERSEDED)?,
                released: released_of(&d.annotations)?,
                published: Stamp::of(&d.annotations),
            })
        })
        .collect()
}

/// Keep trees superseded at or after `horizon`. Drop older shards whole and leave newer
/// ones intact. Only the shard crossing the cutoff needs a read and rewrite. Return the
/// retained history and, for that shard, the new object and its surviving trees.
#[allow(clippy::type_complexity)]
fn prune(
    prev: &[HistoryRef],
    read: &impl Fn(&ObjectRef) -> Result<Vec<Superseded>>,
    horizon: u64,
    stamped: bool,
) -> Result<(Vec<HistoryRef>, Option<(Object, Vec<Superseded>)>)> {
    let mut kept: Vec<HistoryRef> = prev
        .iter()
        .filter(|h| h.newest >= horizon)
        .cloned()
        .collect();
    // Shards are oldest first: only the first kept can hold trees past the window.
    let mut rewritten = None;
    if let Some(first) = kept.first_mut()
        && first.oldest < horizon
    {
        let trees: Vec<Superseded> = read(&first.shard)?
            .into_iter()
            .filter(|t| t.at >= horizon)
            .collect();
        let shard = history_stamped(&trees, stamped)?;
        *first = HistoryRef {
            shard: shard.at(INDEX),
            oldest: trees.iter().map(|t| t.at).min().unwrap_or(first.newest),
            newest: first.newest,
            released: released_by(&trees),
        };
        rewritten = Some((shard, trees));
    }
    Ok((kept, rewritten))
}

/// The history `prev` without the trees superseded longer than [`HISTORY_WINDOW`] before
/// `now`, and the shard it wrote for it; `None` if it has none to drop. For an idle record,
/// which no change supersedes.
pub fn compact(
    prev: &[HistoryRef],
    read: impl Fn(&ObjectRef) -> Result<Vec<Superseded>>,
    now: u64,
) -> Result<Option<(Vec<HistoryRef>, Vec<Object>)>> {
    let horizon = now.saturating_sub(HISTORY_WINDOW.as_secs());
    if prev.iter().all(|h| h.oldest >= horizon) {
        return Ok(None);
    }
    let (kept, rewritten) = prune(prev, &read, horizon, true)?;
    Ok(Some((
        kept,
        rewritten.map(|(o, _)| vec![o]).unwrap_or_default(),
    )))
}

/// [`supersede_releasing`] of a tree that released nothing, stamps written.
pub fn supersede(
    prev: &[HistoryRef],
    read: impl Fn(&ObjectRef) -> Result<Vec<Superseded>>,
    old: (ObjectRef, Stamp),
    now: u64,
) -> Result<(Vec<HistoryRef>, Vec<Object>)> {
    supersede_releasing(prev, read, old, Released::new(), now, true)
}

/// Record `old` and the usage its successor released at `now`. Read shards with `read`
/// and prune as in [`compact`]. Append to the newest shard if it fits [`SHARD_TARGET`],
/// otherwise start a new one. Clamp `now` to at least the latest supersession time so the
/// history stays in order however the clock moves. Returns the history and the shards it
/// wrote, which the record names. `old` carries its stamp; the shards written carry every
/// tree's when `stamped`, none otherwise. Whether a shard fits is decided on its size
/// without stamps, so stamps never move a shard boundary.
pub fn supersede_releasing(
    prev: &[HistoryRef],
    read: impl Fn(&ObjectRef) -> Result<Vec<Superseded>>,
    (old, published): (ObjectRef, Stamp),
    released: Released,
    now: u64,
    stamped: bool,
) -> Result<(Vec<HistoryRef>, Vec<Object>)> {
    let now = now.max(prev.last().map_or(0, |h| h.newest));
    let horizon = now.saturating_sub(HISTORY_WINDOW.as_secs());
    let (mut kept, rewritten) = prune(prev, &read, horizon, stamped)?;
    let mut written = Vec::new();
    let mut newest_trees = None;
    if let Some((shard, trees)) = rewritten {
        written.push(shard);
        if kept.len() == 1 {
            newest_trees = Some(trees);
        }
    }
    if let Some(last) = kept.last() {
        let mut trees = match newest_trees {
            Some(t) => t,
            None => read(&last.shard)?,
        };
        trees.push(Superseded {
            tree: old.clone(),
            at: now,
            released: released.clone(),
            published: published.clone(),
        });
        if history_stamped(&trees, false)?.bytes.len() <= SHARD_TARGET {
            let shard = history_stamped(&trees, stamped)?;
            let oldest = last.oldest.min(now);
            kept.pop();
            if written.len() == 1 && kept.is_empty() {
                written.pop();
            }
            kept.push(HistoryRef {
                shard: shard.at(INDEX),
                oldest: trees.iter().map(|t| t.at).min().unwrap_or(oldest),
                newest: now,
                released: released_by(&trees),
            });
            written.push(shard);
            return Ok((kept, written));
        }
    }
    let shard = history_stamped(
        &[Superseded {
            tree: old,
            at: now,
            released: released.clone(),
            published,
        }],
        stamped,
    )?;
    kept.push(HistoryRef {
        shard: shard.at(INDEX),
        oldest: now,
        newest: now,
        released,
    });
    written.push(shard);
    Ok((kept, written))
}

/// A revoked file, as one piece of the revocation list holds it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revoked {
    /// The whole file's sha256, hex.
    pub sha256: String,
    /// Seconds since the epoch.
    pub at: u64,
    /// The name of the maintenance key that revoked it.
    pub by: String,
    /// Chunks no unrevoked readable file held when it was revoked, by digest: no file completes
    /// from them any more. In the config, which gc keeps but does not follow, so they go once
    /// nothing else holds them.
    pub chunks: Vec<String>,
}

/// The objects of revocation `r`, each piece's config before its manifest, and the manifests,
/// which the list names: one piece, or as many as its chunks need to fit [`MAX_OBJECT`].
pub fn revocation(r: &Revoked) -> Result<(Vec<Object>, Vec<ObjectRef>)> {
    let config = |chunks: &[String]| {
        Object::of(&Revoked {
            chunks: chunks.to_vec(),
            ..r.clone()
        })
    };
    let mut objects = Vec::new();
    let mut pieces = Vec::new();
    let mut rest = &r.chunks[..];
    while !rest.is_empty() || pieces.is_empty() {
        let fit = most_that_fit(rest.len(), |n| config(&rest[..n]).is_ok());
        if fit == 0 && !rest.is_empty() {
            bail!("a revocation's chunk does not fit an artifact object");
        }
        let c = config(&rest[..fit])?;
        let descriptor = Descriptor {
            media_type: REVOCATION_CONFIG.to_string(),
            digest: c.digest.clone(),
            size: c.bytes.len() as u64,
            artifact_type: None,
            annotations: Annotations::new(),
        };
        let m = manifest(REVOCATION, descriptor, Vec::new(), Annotations::new())?;
        pieces.push(m.at(MANIFEST));
        objects.push(c);
        objects.push(m);
        rest = &rest[fit..];
    }
    Ok((objects, pieces))
}

/// The digest of a revocation piece's config.
pub fn parse_revocation(bytes: &[u8]) -> Result<String> {
    let m = parse_manifest(bytes, REVOCATION)?;
    if m.config.media_type != REVOCATION_CONFIG {
        bail!("a revocation whose config is a {:?}", m.config.media_type);
    }
    checked_digest(&m.config.digest)?;
    Ok(m.config.digest)
}

/// A revocation piece's config, read.
pub fn parse_revoked(bytes: &[u8]) -> Result<Revoked> {
    let r: Revoked = serde_json::from_slice(bytes).context("not a revocation")?;
    if crate::digest_hex(&format!("sha256:{}", r.sha256)).is_none() {
        bail!("{:?} is not a file's sha256", r.sha256);
    }
    Ok(r)
}

/// The store's revocation list: its generation, one more each time a file is revoked, and
/// each revoked sha256 with the pieces holding it, oldest first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RevocationList {
    pub generation: u64,
    pub pieces: Vec<(String, ObjectRef)>,
}

/// A revocation list object, kept for good.
pub fn revocation_list(l: &RevocationList) -> Result<Object> {
    let manifests = l
        .pieces
        .iter()
        .map(|(sha256, piece)| {
            piece.descriptor(
                REVOCATION,
                Annotations::from([(A_SHA256.to_string(), sha256.clone())]),
            )
        })
        .collect();
    index(
        REVOCATIONS,
        manifests,
        Annotations::from([
            (RETENTION_ANNOTATION.to_string(), RETENTION_KEEP.to_string()),
            (A_GENERATION.to_string(), l.generation.to_string()),
        ]),
    )
    .map_err(|e| match TooLarge::of(&e) {
        Some(_) => TooLarge("the revocation list holds as many files as it can".into()).into(),
        None => e,
    })
}

/// A revocation list object, read.
pub fn parse_revocation_list(bytes: &[u8]) -> Result<RevocationList> {
    let i = parse_index(bytes, REVOCATIONS)?;
    let pieces = i
        .manifests
        .iter()
        .map(|d| {
            if d.artifact_type.as_deref() != Some(REVOCATION) {
                bail!("a revocation list names a {:?}", d.artifact_type);
            }
            Ok((
                annotation(&d.annotations, A_SHA256)?.to_string(),
                ObjectRef::of(d)?,
            ))
        })
        .collect::<Result<_>>()?;
    Ok(RevocationList {
        generation: number(&i.annotations, A_GENERATION)?,
        pieces,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn digest(n: u64) -> String {
        format!("sha256:{}", crate::sha256_hex_raw(&n.to_le_bytes()))
    }

    fn set_ref() -> ObjectRef {
        ObjectRef {
            media_type: MANIFEST.into(),
            digest: digest(u64::MAX),
            size: 300,
        }
    }

    fn file_entry(name: &str, size: u64) -> Entry {
        Entry {
            name: name.into(),
            kind: Kind::File(FileInfo {
                size,
                sha256: "ab".repeat(32),
            }),
            object: ObjectRef {
                media_type: MANIFEST.into(),
                digest: digest(size),
                size: 500,
            },
            mode: 0o644,
            mtime: 1_700_000_000,
            set: set_ref(),
            owner: Some(RefOwner {
                gitlab: "ab".repeat(16),
                project_id: 7,
                git_ref: "refs/heads/main".into(),
                protected: true,
            }),
            order: Some(42),
            origin: None,
        }
    }

    /// A copied subtree's origin reads back as written, and half of one is refused.
    #[test]
    fn a_copy_names_its_origin() {
        let sub = tree(vec![file_entry("f", 1)]).unwrap();
        let mut e = sub.entry("d", 0o755, 0, set_ref());
        e.origin = Some(Origin {
            from: digest(7),
            copy: sub.root().digest,
        });
        let t = tree(vec![e.clone()]).unwrap();
        let ParsedTree::Whole(entries, _) = parse_tree(&t.objects[0].bytes).unwrap() else {
            panic!("whole")
        };
        assert_eq!(entries, [e]);
        let half = String::from_utf8(t.objects[0].bytes.clone())
            .unwrap()
            .replace(A_COPY, "org.virtkit.other");
        assert!(parse_tree(half.as_bytes()).is_err());
    }

    #[test]
    fn no_object_is_larger_than_the_limit() {
        assert!(Object::new(vec![b' '; MAX_OBJECT]).is_ok());
        assert!(Object::new(vec![b' '; MAX_OBJECT + 1]).is_err());
        let (config, m) = {
            let mut s = sets(&Provenance {
                published: None,
                owner: None,
                sources: BTreeMap::from([("a".into(), Source::Writer)]),
            })
            .unwrap();
            assert_eq!(s.len(), 1);
            let s = s.remove(0);
            (s.config, s.set)
        };
        assert_eq!(parse_set(&m.bytes).unwrap(), config.digest);
        assert_eq!(
            parse_provenance(&config.bytes).unwrap().sources["a"],
            Source::Writer
        );
        let long = Provenance {
            published: None,
            owner: None,
            sources: BTreeMap::from([("n".repeat(MAX_OBJECT), Source::Legacy)]),
        };
        assert!(sets(&long).is_err());
    }

    fn ci(job_id: u64) -> CiClaims {
        CiClaims {
            gitlab: "ab".repeat(16),
            project_id: 7,
            ref_type: None,
            git_ref: "\"".repeat(255),
            sha: Some("cd".repeat(20)),
            before_sha: Some("ef".repeat(20)),
            protected: true,
            pipeline: 100,
            source: None,
            job_id,
            job_name: "\\".repeat(255),
        }
    }

    /// The 4096 paths span several sets. Each set stores each export once, even with
    /// maximum-length refs and job names in the sealers' claims. The owning pipeline
    /// stays distinct from the publishing job.
    #[test]
    fn a_whole_batch_s_provenance_fits_its_sets() {
        let export = |n: u64| Source::Export {
            id: format!("export-{n}"),
            tree: digest(n),
            sealer: Box::new(ci(n)),
            promotion: Some(Promotion {
                ticket: "t".repeat(64),
                source_pipeline: 99,
                redeeming_pipeline: 100,
            }),
        };
        let owner = DirOwner {
            gitlab: "ab".repeat(16),
            project_id: 7,
            pipeline: 42,
        };
        let p = Provenance {
            published: Some(ci(1)),
            owner: Some(owner.clone()),
            sources: (0..4096)
                .map(|i| (format!("{}/{i:0>200}", "d".repeat(50)), export(i % 3)))
                .collect(),
        };
        let all = sets(&p).unwrap();
        assert!(all.len() > 1, "{}", all.len());
        let mut back = BTreeMap::new();
        for s in &all {
            assert!(s.config.bytes.len() <= MAX_OBJECT && s.set.bytes.len() <= MAX_OBJECT);
            assert_eq!(parse_set(&s.set.bytes).unwrap(), s.config.digest);
            let v: serde_json::Value = serde_json::from_slice(&s.config.bytes).unwrap();
            assert!(v["origins"].as_array().unwrap().len() <= 3);
            let got = parse_provenance(&s.config.bytes).unwrap();
            assert_eq!(got.published, p.published);
            assert_eq!(got.owner, Some(owner.clone()));
            assert_eq!(got.sources.keys().cloned().collect::<Vec<_>>(), s.paths);
            back.extend(got.sources);
        }
        assert_eq!(back, p.sources);
        // Each source alone would not have fit: 4096 copies of a sealer.
        let one = serde_json::to_vec(&export(0)).unwrap().len();
        assert!(one * 4096 > MAX_OBJECT * all.len(), "{one}");
    }

    /// A file's chunks fit one manifest, or parts of at most the limit each.
    #[test]
    fn a_file_splits_into_parts_past_one_object() {
        let small: Vec<Chunk> = (0..3)
            .map(|i| Chunk {
                digest: digest(i),
                size: 1 << 20,
            })
            .collect();
        let info = FileInfo {
            size: 3 << 20,
            sha256: "cd".repeat(32),
        };
        let objects = file(&small, &info).unwrap();
        assert_eq!(objects.len(), 1);
        let (built, root) = crate::artifacts::files::file_objects(&small, &info).unwrap();
        assert_eq!(built[1..], objects);
        assert_eq!(root, objects[0].at(MANIFEST));
        let (got, body) = parse_file(&objects[0].bytes).unwrap();
        assert_eq!((got, body), (info.clone(), FileBody::Chunks(small.clone())));
        assert!(file(&small, &FileInfo { size: 1, ..info }).is_err());

        let many: Vec<Chunk> = (0..20_000)
            .map(|i| Chunk {
                digest: digest(i),
                size: 4 << 20,
            })
            .collect();
        let info = FileInfo {
            size: 20_000 * (4 << 20),
            sha256: "ef".repeat(32),
        };
        let objects = file(&many, &info).unwrap();
        assert!(objects.len() > 2, "{}", objects.len());
        let (built, root) = crate::artifacts::files::file_objects(&many, &info).unwrap();
        assert_eq!(built[1..], objects);
        assert_eq!(root, objects.last().unwrap().at(INDEX));
        assert!(objects.iter().all(|o| o.bytes.len() <= MAX_OBJECT));
        let (got, body) = parse_file(&objects.last().unwrap().bytes).unwrap();
        assert_eq!(got, info);
        let FileBody::Parts(parts) = body else {
            panic!("not parts")
        };
        let mut chunks = Vec::new();
        for ((r, size), o) in parts.iter().zip(&objects) {
            assert_eq!(r.digest, o.digest);
            let c = parse_part(&o.bytes).unwrap();
            assert_eq!(*size, c.iter().map(|c| c.size).sum::<u64>());
            chunks.extend(c);
        }
        assert_eq!(chunks, many);
    }

    #[test]
    fn links_name_relative_paths() {
        for ok in ["a", "../a", "a/b", "..", "dists/x y"] {
            assert_eq!(parse_link(&link(ok).unwrap().bytes).unwrap(), ok);
        }
        let long = "a/".repeat(MAX_TARGET / 2) + "a";
        for bad in ["", "/a", "a/", "a//b", "./a", "a\nb", long.as_str()] {
            assert!(link(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_tree_is_sorted_once_per_name_and_totals_its_children() {
        let sub = tree(vec![file_entry("x", 5), file_entry("y", 6)]).unwrap();
        let entries = vec![
            file_entry("b", 3),
            sub.entry("a", 0o755, 0, set_ref()),
            file_entry("c", 4),
        ];
        let t = tree(entries.clone()).unwrap();
        assert_eq!(t.objects.len(), 1);
        assert_eq!(
            t.totals,
            TreeTotals {
                size: 18,
                entries: 5,
                depth: 2
            }
        );
        let ParsedTree::Whole(got, totals) = parse_tree(&t.objects[0].bytes).unwrap() else {
            panic!("sharded")
        };
        assert_eq!(totals, t.totals);
        let names: Vec<&str> = got.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["a", "b", "c"]);
        assert_eq!(got[1], entries[0]);
        // The set is listed once, after the entries, for gc to keep.
        let v: serde_json::Value = serde_json::from_slice(&t.objects[0].bytes).unwrap();
        let listed = v["manifests"].as_array().unwrap();
        assert_eq!(listed.len(), 4);
        assert_eq!(listed[3]["digest"], set_ref().digest);
        assert!(tree(vec![file_entry("a", 1), file_entry("a", 2)]).is_err());
        for bad in [".", "..", "a/b", "", &"n".repeat(MAX_NAME + 1)] {
            assert!(tree(vec![file_entry(bad, 1)]).is_err(), "{bad:?}");
        }
        assert!(
            tree(vec![Entry {
                mode: 0o10000,
                ..file_entry("a", 1)
            }])
            .is_err()
        );
    }

    #[test]
    fn trees_nest_at_most_so_deep() {
        let mut t = tree(vec![file_entry("f", 1)]).unwrap();
        for _ in 1..MAX_DEPTH {
            t = tree(vec![t.entry("d", 0o755, 0, set_ref())]).unwrap();
        }
        assert_eq!(t.totals.depth, MAX_DEPTH);
        assert!(tree(vec![t.entry("d", 0o755, 0, set_ref())]).is_err());
    }

    /// What would pass the object limit says so, as a refusal of its own, even when the tree
    /// it is part of says more.
    #[test]
    fn past_the_object_limit_is_a_refusal_of_its_own() {
        let e = Object::new(vec![b' '; MAX_OBJECT + 1]).unwrap_err();
        assert!(TooLarge::of(&e).is_some(), "{e:#}");
        let shards: Vec<ShardRef> = (0..4000u64)
            .map(|i| ShardRef {
                first: format!("{i:0>8}-{}", "n".repeat(200)),
                object: ObjectRef {
                    media_type: INDEX.into(),
                    digest: digest(i),
                    size: 1,
                },
                totals: TreeTotals::default(),
            })
            .collect();
        let e = root_of(shards, Vec::new()).unwrap_err();
        assert!(TooLarge::of(&e).is_some(), "{e:#}");
    }

    /// A tree past one object is sharded by name range, each shard under its target with the
    /// sets its entries name, and reads back whole.
    #[test]
    fn a_large_tree_is_sharded_by_name_range() {
        let entries: Vec<Entry> = (0..6000)
            .map(|i| {
                let mut e = file_entry(&format!("{i:0>8}-{}", "n".repeat(100)), i);
                e.set.digest = digest(1_000_000 + i % 3);
                e
            })
            .collect();
        let t = tree(entries.clone()).unwrap();
        let (shards, root) = t.objects.split_at(t.objects.len() - 1);
        assert!(shards.len() >= 2, "{}", shards.len());
        let ParsedTree::Sharded(index, totals) = parse_tree(&root[0].bytes).unwrap() else {
            panic!("not sharded")
        };
        assert_eq!(totals.entries, 6000);
        let mut all = Vec::new();
        for (r, shard) in index.iter().zip(shards) {
            assert!(shard.bytes.len() <= SHARD_TARGET, "{}", shard.bytes.len());
            assert_eq!(r.object.digest, shard.digest);
            let got = parse_shard(&shard.bytes).unwrap();
            assert_eq!(got[0].name, r.first);
            assert_eq!(r.totals, totals_of(&got));
            let v: serde_json::Value = serde_json::from_slice(&shard.bytes).unwrap();
            let sets = v["manifests"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|d| d["artifactType"] == SET)
                .count();
            assert_eq!(sets, 3);
            all.extend(got);
        }
        assert_eq!(all, entries);
    }

    /// A change rewrites only the shards it touches: an early insertion shifts no other
    /// shard's range, a shard past one object splits in place, and an emptied one goes.
    #[test]
    fn a_change_rewrites_only_the_shards_it_touches() {
        let name = |i: u64| format!("{i:0>8}-{}", "n".repeat(100));
        let entries: Vec<Entry> = (0..6000).map(|i| file_entry(&name(i * 2), i)).collect();
        let t = tree(entries).unwrap();
        let ParsedTree::Sharded(shards, totals) =
            parse_tree(&t.objects.last().unwrap().bytes).unwrap()
        else {
            panic!("not sharded")
        };
        let read = |s: &ShardRef| {
            let o = t
                .objects
                .iter()
                .find(|o| o.digest == s.object.digest)
                .unwrap();
            parse_shard(&o.bytes).unwrap()
        };
        // A name before every other goes to the first shard, which alone changes.
        let mut first = read(&shards[0]);
        assert_eq!(shard_for(&shards, "0"), 0);
        first.push(file_entry("0", 7));
        let u = update_tree(&shards, BTreeMap::from([(0, first)])).unwrap();
        let ParsedTree::Sharded(after, t2) = parse_tree(&u.objects.last().unwrap().bytes).unwrap()
        else {
            panic!("not sharded")
        };
        assert_eq!(u.objects.len(), 2, "one shard and the root");
        assert_eq!(after.len(), shards.len());
        assert_eq!(after[0].first, "0");
        assert_eq!(after[1..], shards[1..]);
        assert_eq!(t2.entries, totals.entries + 1);
        assert_eq!(t2.size, totals.size + 7);
        // A shard grown past one object splits; its neighbours stay.
        let at = shards.len() / 2;
        let mut grown = read(&shards[at]);
        let lo = grown[0].name.clone();
        let hi = shards[at + 1].first.clone();
        let mut i = 0;
        while index(TREE_SHARD, listing(&grown), Annotations::new()).is_ok() {
            for _ in 0..500 {
                let n = format!("{lo}-{i:0>6}");
                assert!(n < hi);
                grown.push(file_entry(&n, 1));
                i += 1;
            }
        }
        let u = update_tree(&shards, BTreeMap::from([(at, grown)])).unwrap();
        let ParsedTree::Sharded(after, _) = parse_tree(&u.objects.last().unwrap().bytes).unwrap()
        else {
            panic!("not sharded")
        };
        let split = after.len() - shards.len() + 1;
        assert!(split >= 2, "{split}");
        assert_eq!(after[..at], shards[..at]);
        assert_eq!(after[at + split..], shards[at + 1..]);
        // An emptied shard goes; an entry outside a shard's range is refused.
        let u = update_tree(&shards, BTreeMap::from([(at, Vec::new())])).unwrap();
        let ParsedTree::Sharded(after, _) = parse_tree(&u.objects.last().unwrap().bytes).unwrap()
        else {
            panic!("not sharded")
        };
        assert_eq!(after.len(), shards.len() - 1);
        assert!(update_tree(&shards, BTreeMap::from([(1, vec![file_entry("0", 1)])])).is_err());
    }

    #[test]
    fn a_record_reads_back_with_its_retention_and_owner() {
        let tree_ref = ObjectRef {
            media_type: INDEX.into(),
            digest: digest(1),
            size: 10,
        };
        let released = Released::from([
            (
                String::new(),
                Usage {
                    bytes: 3,
                    entries: 2,
                },
            ),
            (
                "qa/scratch".to_string(),
                Usage {
                    bytes: 1,
                    entries: 1,
                },
            ),
        ]);
        let shard = history(&[Superseded {
            tree: tree_ref.clone(),
            at: 5,
            released: released.clone(),
            published: Stamp::None,
        }])
        .unwrap();
        let ref_owner = RefOwner {
            gitlab: "ab".repeat(16),
            project_id: 7,
            git_ref: "refs/heads/a/b".into(),
            protected: false,
        };
        for (retention, owner, ref_owner) in [
            (Retention::Keep, None, Some(ref_owner)),
            (
                Retention::Expires(1_800_000_000),
                Some(DirOwner {
                    gitlab: "ab".repeat(16),
                    project_id: 7,
                    pipeline: 9,
                }),
                None,
            ),
        ] {
            let r = Record {
                current: tree_ref.clone(),
                totals: TreeTotals {
                    size: 1,
                    entries: 1,
                    depth: 1,
                },
                history: vec![HistoryRef {
                    shard: shard.at(INDEX),
                    oldest: 5,
                    newest: 5,
                    released: released.clone(),
                }],
                retention,
                owner,
                ref_owner,
                sealer: None,
                received: None,
                published: Stamp::None,
            };
            let o = record(&r).unwrap();
            assert_eq!(parse_record(&o.bytes).unwrap(), r);
            // As the gc reads it.
            let asked = crate::Retention::of_manifest(&o.bytes);
            match retention {
                Retention::Keep => assert_eq!(asked, crate::Retention::Keep),
                Retention::Expires(_) => assert!(matches!(asked, crate::Retention::Until(_))),
            }
        }
        assert_eq!(
            parse_history(&shard.bytes).unwrap(),
            [Superseded {
                tree: tree_ref,
                at: 5,
                released,
                published: Stamp::None,
            }]
        );
    }

    /// What each superseded tree released is summed per history shard, and the history holds
    /// it until the window drops the tree, compaction included.
    #[test]
    fn the_history_holds_what_its_trees_released() {
        let day = HISTORY_WINDOW.as_secs();
        let tree_ref = |n: u64| ObjectRef {
            media_type: INDEX.into(),
            digest: digest(n),
            size: 10,
        };
        let stored = std::cell::RefCell::new(BTreeMap::<String, Vec<u8>>::new());
        let keep = |written: &[Object]| {
            for o in written {
                stored
                    .borrow_mut()
                    .insert(o.digest.clone(), o.bytes.clone());
            }
        };
        let read = |r: &ObjectRef| parse_history(&stored.borrow()[&r.digest]);
        let released = |bytes: u64, sub: u64| {
            Released::from([
                (String::new(), Usage { bytes, entries: 1 }),
                (
                    "qa/scratch".to_string(),
                    Usage {
                        bytes: sub,
                        entries: 1,
                    },
                ),
            ])
        };
        let now = 10 * day;
        let (h, w) = supersede_releasing(
            &[],
            read,
            (tree_ref(1), Stamp::None),
            released(5, 0),
            now - day,
            true,
        )
        .unwrap();
        keep(&w);
        let (h, w) = supersede_releasing(
            &h,
            read,
            (tree_ref(2), Stamp::None),
            released(7, 7),
            now - 10,
            true,
        )
        .unwrap();
        keep(&w);
        let (h, w) = supersede_releasing(
            &h,
            read,
            (tree_ref(3), Stamp::None),
            released(1, 0),
            now,
            true,
        )
        .unwrap();
        keep(&w);
        assert_eq!(h.len(), 1);
        assert_eq!(
            history_held(&h, now),
            Released::from([
                (
                    String::new(),
                    Usage {
                        bytes: 13,
                        entries: 3
                    }
                ),
                (
                    "qa/scratch".to_string(),
                    Usage {
                        bytes: 7,
                        entries: 3
                    }
                ),
            ])
        );
        // An hour on, the first tree is past the window: the next change drops what it held,
        // as compaction does.
        let later = now + 3600;
        assert_eq!(
            history_held(&h, later)[""],
            Usage {
                bytes: 13,
                entries: 3
            }
        );
        assert_eq!(
            history_held_exact(&h, read, later).unwrap()[""],
            Usage {
                bytes: 8,
                entries: 2
            }
        );
        let (h, w) = compact(&h, read, later).unwrap().unwrap();
        keep(&w);
        assert_eq!(
            history_held(&h, later)[""],
            Usage {
                bytes: 8,
                entries: 2
            }
        );
        // A day on, nothing is left to hold, compacted or not.
        assert_eq!(history_held(&h, later + day), Released::new());
    }

    /// Superseding drops what is past the window, a shard crossing it rewritten and whole
    /// ones kept as they are, grows the newest shard and starts another once it would pass
    /// its target.
    #[test]
    fn history_keeps_a_day_of_superseded_trees() {
        let day = HISTORY_WINDOW.as_secs();
        let tree_ref = |n: u64| ObjectRef {
            media_type: INDEX.into(),
            digest: digest(n),
            size: 10,
        };
        let stored = std::cell::RefCell::new(BTreeMap::<String, Vec<u8>>::new());
        let keep = |written: &[Object]| {
            for o in written {
                stored
                    .borrow_mut()
                    .insert(o.digest.clone(), o.bytes.clone());
            }
        };
        let read = |r: &ObjectRef| parse_history(&stored.borrow()[&r.digest]);
        let now = 10 * day;
        let (h, w) = supersede(&[], read, (tree_ref(1), Stamp::None), now - 2 * day).unwrap();
        keep(&w);
        assert_eq!(h.len(), 1);
        // Past the window: the old shard goes, unread.
        let (h, w) = supersede(&h, |_| panic!("read"), (tree_ref(2), Stamp::None), now).unwrap();
        keep(&w);
        assert_eq!((h.len(), w.len()), (1, 1));
        assert_eq!(parse_history(&w[0].bytes).unwrap().len(), 1);
        // A newest shard at its target: the next tree starts another, the full one kept.
        let trees = |n: u64, at: u64| -> Vec<Superseded> {
            (0..n)
                .map(|i| Superseded {
                    tree: tree_ref(100 + i),
                    at: at + i,
                    released: Released::new(),
                    published: Stamp::Unknown,
                })
                .collect()
        };
        let len = |n: u64| history(&trees(n, now)).unwrap().bytes.len() as u64;
        let per = (len(200) - len(100)) / 100;
        let most = (SHARD_TARGET as u64 - (len(100) - 100 * per)) / per;
        let full = trees(most, now - day / 2);
        assert!(len(most) <= SHARD_TARGET as u64 && len(most + 1) > SHARD_TARGET as u64);
        let shard = history(&full).unwrap();
        keep(std::slice::from_ref(&shard));
        let prev = vec![HistoryRef {
            shard: shard.at(INDEX),
            oldest: now - day / 2,
            newest: now - day / 2 + most - 1,
            released: Released::new(),
        }];
        let (h, w) = supersede(&prev, read, (tree_ref(3999), Stamp::None), now).unwrap();
        keep(&w);
        assert_eq!(h.len(), 2);
        assert_eq!(h[0], prev[0]);
        assert_eq!(w.len(), 1);
        assert_eq!(h[1].newest, now);
        // Half a day on, the full shard crosses the window: rewritten with only what is
        // within it, the newest grown.
        let later = now + day / 2 + most / 2;
        let (h2, w) = supersede(&h, read, (tree_ref(4000), Stamp::None), later).unwrap();
        keep(&w);
        assert_eq!(h2.len(), 2);
        assert_eq!(w.len(), 2);
        let crossing = parse_history(&w[0].bytes).unwrap();
        assert!(!crossing.is_empty() && (crossing.len() as u64) < most);
        assert!(crossing.iter().all(|t| t.at >= later - day));
        assert_eq!(h2[0].oldest, crossing[0].at);
        assert_eq!(h2[0].newest, h[0].newest);
        assert_eq!(parse_history(&w[1].bytes).unwrap().len(), 2);
        // Idle a day more, compacting drops all but the newest tree; then nothing is left to.
        let idle = later + day - 1;
        let (h3, w) = compact(&h2, read, idle).unwrap().unwrap();
        keep(&w);
        assert_eq!(h3.len(), 1);
        assert_eq!(parse_history(&w[0].bytes).unwrap().len(), 1);
        assert_eq!((h3[0].oldest, h3[0].newest), (later, later));
        assert!(compact(&h3, read, idle).unwrap().is_none());
        assert_eq!(
            compact(&h3, read, later + day + 1).unwrap(),
            Some((Vec::new(), Vec::new()))
        );
        // A clock gone back keeps the history in order.
        let (h4, _) = supersede(&h3, read, (tree_ref(5000), Stamp::None), later - 100).unwrap();
        assert_eq!(h4.last().unwrap().newest, later);
    }

    pub(crate) fn published(git_ref: &str, pipeline: u64) -> Published {
        Published {
            gitlab: "ab".repeat(16),
            project_id: 7,
            git_ref: git_ref.into(),
            sha: Some("cd".repeat(20)),
            pipeline,
            job_id: pipeline * 10,
            at: 1_800_000_000,
        }
    }

    /// A tree's stamp goes with it from the record into the history, as an append to the
    /// newest shard and into a shard of its own, and reads back as written: a job's, none,
    /// or unknown.
    #[test]
    fn a_stamp_follows_its_tree_into_history() {
        let tree_ref = |n: u64| ObjectRef {
            media_type: INDEX.into(),
            digest: digest(n),
            size: 10,
        };
        let stored = std::cell::RefCell::new(BTreeMap::<String, Vec<u8>>::new());
        let keep = |written: &[Object]| {
            for o in written {
                stored
                    .borrow_mut()
                    .insert(o.digest.clone(), o.bytes.clone());
            }
        };
        let read = |r: &ObjectRef| parse_history(&stored.borrow()[&r.digest]);
        let now = 10 * HISTORY_WINDOW.as_secs();
        let stamps = [
            Stamp::By(published("refs/heads/main", 1)),
            Stamp::None,
            Stamp::Unknown,
            Stamp::By(published("refs/tags/v1", 2)),
        ];
        let mut h = Vec::new();
        for (i, stamp) in stamps.iter().enumerate() {
            let (next, w) = supersede(&h, read, (tree_ref(i as u64), stamp.clone()), now).unwrap();
            keep(&w);
            h = next;
        }
        assert_eq!(h.len(), 1);
        let trees = read(&h[0].shard).unwrap();
        assert_eq!(
            trees
                .iter()
                .map(|t| t.published.clone())
                .collect::<Vec<_>>(),
            stamps
        );
        // A full newest shard: the next tree starts another, its stamp with it.
        let full: Vec<Superseded> = (0..3000)
            .map(|i| Superseded {
                tree: tree_ref(100 + i),
                at: now,
                released: Released::new(),
                published: Stamp::Unknown,
            })
            .collect();
        let shard = history(&full).unwrap();
        assert!(shard.bytes.len() > SHARD_TARGET);
        keep(std::slice::from_ref(&shard));
        let prev = vec![HistoryRef {
            shard: shard.at(INDEX),
            oldest: now,
            newest: now,
            released: Released::new(),
        }];
        let stamp = Stamp::By(published("refs/heads/main", 3));
        let (h, w) = supersede(&prev, read, (tree_ref(9), stamp.clone()), now).unwrap();
        keep(&w);
        assert_eq!(h.len(), 2);
        assert_eq!(read(&h[1].shard).unwrap()[0].published, stamp);
        // And a record says its current tree's.
        for published in stamps {
            let r = Record {
                current: tree_ref(1),
                totals: TreeTotals::default(),
                history: h.clone(),
                retention: Retention::Keep,
                owner: None,
                ref_owner: None,
                sealer: None,
                received: None,
                published,
            };
            assert_eq!(parse_record(&record(&r).unwrap().bytes).unwrap(), r);
        }
    }

    /// Bytes written without the annotation, as a release that keeps no stamps writes them,
    /// read as unknown; so does an annotation this release cannot read, which a later one
    /// may write.
    #[test]
    fn a_record_without_stamps_reads_as_unknown() {
        let tree = ObjectRef {
            media_type: INDEX.into(),
            digest: digest(1),
            size: 10,
        };
        let r = Record {
            current: tree.clone(),
            totals: TreeTotals::default(),
            history: Vec::new(),
            retention: Retention::Keep,
            owner: None,
            ref_owner: None,
            sealer: None,
            received: None,
            published: Stamp::By(published("refs/heads/main", 1)),
        };
        let bytes = record(&r).unwrap().bytes;
        let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let annotations = v["manifests"][0]["annotations"].as_object_mut().unwrap();
        assert!(annotations.remove(A_PUBLISHED).is_some());
        let older = serde_json::to_vec(&v).unwrap();
        assert_eq!(parse_record(&older).unwrap().published, Stamp::Unknown);
        for unreadable in ["", "{}", "1", "\"x\"", "[null]", "{\"gitlab\":1}"] {
            v["manifests"][0]["annotations"][A_PUBLISHED] = unreadable.into();
            let bytes = serde_json::to_vec(&v).unwrap();
            assert_eq!(
                parse_record(&bytes).unwrap().published,
                Stamp::Unknown,
                "{unreadable}"
            );
        }
        // A field this release does not know is ignored, not a reason to read none.
        let mut p = serde_json::to_value(published("refs/heads/main", 1)).unwrap();
        p["later"] = 1.into();
        v["manifests"][0]["annotations"][A_PUBLISHED] = p.to_string().into();
        assert_eq!(
            parse_record(&serde_json::to_vec(&v).unwrap())
                .unwrap()
                .published,
            Stamp::By(published("refs/heads/main", 1))
        );
        // Unknown round-trips as absence: rewriting keeps it unknown, never none.
        let unknown = Record {
            published: Stamp::Unknown,
            ..r
        };
        let bytes = record(&unknown).unwrap().bytes;
        assert!(!String::from_utf8_lossy(&bytes).contains(A_PUBLISHED));
        assert_eq!(parse_record(&bytes).unwrap(), unknown);
    }

    /// An oversized stamp must leave the origin unknown so a lookup cannot safely
    /// skip this tree and return an older publication.
    #[test]
    fn a_stamp_too_long_is_unknown() {
        let fits = published("refs/heads/main", 1);
        assert_eq!(Stamp::by(fits.clone()), Stamp::By(fits));
        let mut long = published(&format!("refs/heads/{}", "b".repeat(MAX_STAMP)), 1);
        assert_eq!(Stamp::by(long.clone()), Stamp::Unknown);
        // Quotes are escaped twice, first in the stamp and then in its annotation.
        long.git_ref = format!("refs/heads/{}", "\"".repeat(MAX_STAMP / 3));
        assert!(serde_json::to_string(&long).unwrap().len() < MAX_STAMP);
        assert_eq!(Stamp::by(long), Stamp::Unknown);
    }

    /// Pruning and compaction carry every tree's stamp as it was: a job's, none and unknown.
    #[test]
    fn compaction_keeps_stamps() {
        let day = HISTORY_WINDOW.as_secs();
        let tree_ref = |n: u64| ObjectRef {
            media_type: INDEX.into(),
            digest: digest(n),
            size: 10,
        };
        let stored = std::cell::RefCell::new(BTreeMap::<String, Vec<u8>>::new());
        let keep = |written: &[Object]| {
            for o in written {
                stored
                    .borrow_mut()
                    .insert(o.digest.clone(), o.bytes.clone());
            }
        };
        let read = |r: &ObjectRef| parse_history(&stored.borrow()[&r.digest]);
        let now = 10 * day;
        let stamps = [
            Stamp::By(published("refs/heads/main", 1)),
            Stamp::None,
            Stamp::Unknown,
        ];
        let mut h = Vec::new();
        // A tree the window drops, then the three in the same shard, then a compaction that
        // rewrites that shard as it crosses the window.
        let (next, w) = supersede(&h, read, (tree_ref(99), Stamp::None), now - day - 10).unwrap();
        keep(&w);
        h = next;
        for (i, stamp) in stamps.iter().enumerate() {
            let at = now - day / 2 + i as u64;
            let (next, w) = supersede(&h, read, (tree_ref(i as u64), stamp.clone()), at).unwrap();
            keep(&w);
            h = next;
        }
        let (h, w) = compact(&h, read, now).unwrap().unwrap();
        keep(&w);
        let trees = read(&h[0].shard).unwrap();
        assert_eq!(
            trees
                .iter()
                .map(|t| t.published.clone())
                .collect::<Vec<_>>(),
            stamps
        );
    }
}
