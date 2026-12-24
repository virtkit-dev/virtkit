//! A fold: a second form of a file, stored beside the file object it leaves as it is. Its
//! spans, in the file's order, make up the file: each is a run of the file's own chunks, or a
//! recipe with the decompressed bytes, cut into leaves, that it rebuilds the span from.
//!
//! The layers of its manifest, or of its parts in order, are the spans' blobs, one span after
//! another; the first layer of each says what the span is, in annotations. Whatever a rebuild
//! needs is thus a layer or a child, which any gc that follows OCI manifests keeps.

use anyhow::{Context, Result, bail, ensure};

use super::{
    A_SIZE, Annotations, CHUNK, Chunk, Descriptor, FileInfo, MANIFEST, MAX_OBJECT, Object,
    ObjectRef, annotation, checked_digest, empty_config_descriptor, index, manifest, most_that_fit,
    number, parse_index, parse_manifest,
};
use crate::{RETENTION_ANNOTATION, RETENTION_KEEP, digest_hex};

pub const FOLD: &str = "application/vnd.virtkit.fold.v1";
pub const FOLD_PART: &str = "application/vnd.virtkit.fold.part.v1";
/// Engine-specific instructions for rebuilding a span from its leaves: see [`recipe_blob`].
pub const RECIPE: &str = "application/vnd.virtkit.fold.recipe.v1";
/// A piece of the decompressed bytes of a folded span.
pub const LEAF: &str = "application/vnd.virtkit.fold.leaf.v1";

/// The largest leaf: a rebuild holds one whole, as a read holds a chunk.
pub const MAX_LEAF: u64 = crate::artifacts::files::MAX_CHUNK as u64;

// What every reader accepts, and so all that a writer may make. These only ever grow: a store
// may hold a fold at any of them, and a release that reads less would lose the file.
/// The largest recipe blob, of which a fold has one per folded span.
pub const MAX_RECIPE: u64 = 64 << 20;
/// The most bytes the leaves of a fold may have, over all its spans.
pub const MAX_LEAVES: u64 = 1 << 30;
/// The largest file with a fold.
pub const MAX_FILE: u64 = 1 << 30;

/// The top component of the folds' repositories, which no directory, staging area or list of
/// the store shares: a user names only what comes below another.
pub const REPOSITORIES: &str = "folds";

const A_FILE: &str = "org.virtkit.fold.file";
/// On the first layer of each span: [`RAW`] or [`FOLDED`].
const A_SPAN: &str = "org.virtkit.fold.span";
const A_SKIP: &str = "org.virtkit.fold.skip";
const A_ENGINE: &str = "org.virtkit.fold.engine";
const A_VERSION: &str = "org.virtkit.fold.recipe_version";
const RAW: &str = "raw";
const FOLDED: &str = "folded";

/// Fewer bytes than any layer descriptor takes, which bounds how many an object may hold.
const LEAST_LAYER: usize = 128;

/// The recipe blob of a folded span: the length of each of the engine's leaves in order, then
/// `recipe`, the engine's own bytes. The engine names its leaves by index and they may be of any
/// length, while the span's leaf blobs only cut up what the leaves make end to end.
///
/// The count of leaves, then each length, are 64 bits, little endian. A leaf may be empty: the
/// engine makes such a leaf when set to keep no bytes in its recipe, and counts it.
pub fn recipe_blob(leaves: &[u64], recipe: &[u8]) -> Result<Vec<u8>> {
    let size = (leaves.len() as u64 + 1)
        .saturating_mul(8)
        .saturating_add(recipe.len() as u64);
    ensure!(
        size <= MAX_RECIPE,
        "a recipe blob of {size} bytes, over {MAX_RECIPE}"
    );
    let mut blob = Vec::with_capacity(size as usize);
    blob.extend((leaves.len() as u64).to_le_bytes());
    blob.extend(leaves.iter().flat_map(|l| l.to_le_bytes()));
    blob.extend(recipe);
    Ok(blob)
}

/// The lengths of the engine's leaves and the engine's recipe that `blob` holds
/// ([`recipe_blob`]), for a span of the leaf blobs `leaves`, whose bytes the lengths must add up
/// to. Takes no more memory than `blob`.
pub fn parse_recipe<'b>(blob: &'b [u8], leaves: &[Chunk]) -> Result<(Vec<u64>, &'b [u8])> {
    let (lengths, recipe) = split_recipe(blob)?;
    let sum = lengths.iter().try_fold(0u64, |t, l| t.checked_add(*l));
    let held = total(leaves)?;
    ensure!(
        sum == Some(held),
        "a recipe blob for other leaves than the {held} bytes of its span's"
    );
    Ok((lengths, recipe))
}

/// Like [`parse_recipe`], for a reader that does not know the span's leaf blobs, and so cannot
/// check the lengths against them.
pub(crate) fn split_recipe(blob: &[u8]) -> Result<(Vec<u64>, &[u8])> {
    ensure!(
        blob.len() as u64 <= MAX_RECIPE,
        "a recipe blob of {} bytes, over {MAX_RECIPE}",
        blob.len()
    );
    let (count, rest) = blob
        .split_first_chunk()
        .context("a recipe blob cut short")?;
    let count = u64::from_le_bytes(*count);
    let (lengths, recipe) = usize::try_from(count)
        .ok()
        .and_then(|n| rest.split_at_checked(n.checked_mul(8)?))
        .with_context(|| format!("a recipe blob too short for {count} leaves"))?;
    let (lengths, _) = lengths.as_chunks();
    let lengths = lengths.iter().map(|l| u64::from_le_bytes(*l)).collect();
    Ok((lengths, recipe))
}

/// The repository whose tag `current` names the fold of the file object `file`.
pub fn repository(file: &str) -> Result<String> {
    let hex = digest_hex(file).with_context(|| format!("{file:?} is not a sha256 digest"))?;
    Ok(format!("{REPOSITORIES}/{hex}"))
}

/// The hex of the file object whose fold `repository` holds, `None` for any other repository.
pub fn file_of(repository: &str) -> Option<&str> {
    let (top, hex) = repository.split_once('/')?;
    (top == REPOSITORIES && crate::is_blob_hex(hex)).then_some(hex)
}

/// What wrote a recipe, and the version of its format. The fold says it, so a reader refuses one
/// it does not know without reading the recipe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Engine {
    pub name: String,
    pub version: u32,
}

/// The recipe version this release writes and reads. The linked engine must have the same recipe
/// version: an engine with another version could not rebuild the files folded so far.
const RECIPE_VERSION: u32 = 5;
const _: () = assert!(RECIPE_VERSION == vk_bitfold::recipe::VERSION);

impl Engine {
    /// The engine and recipe version this release knows.
    pub fn current() -> Engine {
        Engine {
            name: "bitfold".to_string(),
            version: RECIPE_VERSION,
        }
    }

    pub fn known(&self) -> bool {
        *self == Engine::current()
    }
}

impl std::fmt::Display for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} version {}", self.name, self.version)
    }
}

/// A run of the file's bytes, and what holds them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Span {
    /// `len` bytes from `skip` bytes into the first of `chunks`, consecutive chunks of the file
    /// object. The last byte is in the last of them.
    Raw {
        chunks: Vec<Chunk>,
        skip: u64,
        len: u64,
    },
    /// `output`, rebuilt from the bytes of `leaves` by `recipe`.
    Folded {
        recipe: Chunk,
        engine: Engine,
        leaves: Vec<Chunk>,
        output: FileInfo,
    },
}

impl Span {
    /// How many bytes of the file it makes.
    pub fn len(&self) -> u64 {
        match self {
            Span::Raw { len, .. } => *len,
            Span::Folded { output, .. } => output.size,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Every blob it needs, in the order its layers name them.
    pub fn blobs(&self) -> impl Iterator<Item = &Chunk> {
        let (recipe, rest) = match self {
            Span::Raw { chunks, .. } => (None, chunks),
            Span::Folded { recipe, leaves, .. } => (Some(recipe), leaves),
        };
        recipe.into_iter().chain(rest)
    }

    fn check(&self) -> Result<()> {
        ensure!(!self.is_empty(), "an empty span");
        for b in self.blobs() {
            checked_digest(&b.digest)?;
        }
        match self {
            Span::Raw { chunks, skip, len } => {
                let (Some(first), Some(last)) = (chunks.first(), chunks.last()) else {
                    bail!("a raw span without chunks");
                };
                let held = total(chunks)?;
                let end = skip
                    .checked_add(*len)
                    .context("a raw span ends past 64 bits")?;
                ensure!(
                    *skip < first.size && end <= held && end > held - last.size,
                    "a raw span of {len} bytes from {skip} does not start in its first chunk and end in its last"
                );
            }
            Span::Folded {
                recipe,
                leaves,
                output,
                ..
            } => {
                ensure!(
                    recipe.size <= MAX_RECIPE,
                    "a recipe blob of {} bytes, over {MAX_RECIPE}",
                    recipe.size
                );
                ensure!(
                    leaves.iter().all(|l| (1..=MAX_LEAF).contains(&l.size)),
                    "a leaf is empty or over {MAX_LEAF} bytes"
                );
                ensure!(
                    crate::is_blob_hex(&output.sha256),
                    "{:?} is not a sha256",
                    output.sha256
                );
            }
        }
        Ok(())
    }

    fn layers(&self) -> Vec<Descriptor> {
        let layer = |media_type: &str, c: &Chunk| Descriptor {
            media_type: media_type.to_string(),
            ..c.descriptor()
        };
        let (mut layers, said) = match self {
            Span::Raw { chunks, skip, len } => (
                chunks.iter().map(|c| layer(CHUNK, c)).collect::<Vec<_>>(),
                Annotations::from([
                    (A_SPAN.to_string(), RAW.to_string()),
                    (A_SKIP.to_string(), skip.to_string()),
                    (A_SIZE.to_string(), len.to_string()),
                ]),
            ),
            Span::Folded {
                recipe,
                engine,
                leaves,
                output,
            } => {
                let mut layers = vec![layer(RECIPE, recipe)];
                layers.extend(leaves.iter().map(|l| layer(LEAF, l)));
                let mut said = output.annotations();
                said.insert(A_SPAN.to_string(), FOLDED.to_string());
                said.insert(A_ENGINE.to_string(), engine.name.clone());
                said.insert(A_VERSION.to_string(), engine.version.to_string());
                (layers, said)
            }
        };
        if let Some(first) = layers.first_mut() {
            first.annotations = said;
        }
        layers
    }

    fn of(first: &Descriptor, rest: &[Descriptor]) -> Result<Span> {
        let blobs = |layers: &[Descriptor], media_type: &str| -> Result<Vec<Chunk>> {
            let blob = |d: &Descriptor| {
                ensure!(
                    d.media_type == media_type,
                    "a layer of type {:?}, not {media_type}",
                    d.media_type
                );
                Ok(Chunk {
                    digest: d.digest.clone(),
                    size: d.size,
                })
            };
            layers.iter().map(blob).collect()
        };
        let one = std::slice::from_ref(first);
        let said = &first.annotations;
        let span = match annotation(said, A_SPAN)? {
            RAW => {
                let mut chunks = blobs(one, CHUNK)?;
                chunks.extend(blobs(rest, CHUNK)?);
                Span::Raw {
                    chunks,
                    skip: number(said, A_SKIP)?,
                    len: number(said, A_SIZE)?,
                }
            }
            FOLDED => Span::Folded {
                recipe: blobs(one, RECIPE)?.remove(0),
                engine: Engine {
                    name: annotation(said, A_ENGINE)?.to_string(),
                    version: number(said, A_VERSION)?,
                },
                leaves: blobs(rest, LEAF)?,
                output: FileInfo::of(said)?,
            },
            kind => bail!("a span of unknown kind {kind:?}"),
        };
        span.check()?;
        Ok(span)
    }
}

fn total(chunks: &[Chunk]) -> Result<u64> {
    chunks
        .iter()
        .try_fold(0u64, |t, c| t.checked_add(c.size))
        .context("more bytes than a file may have")
}

/// The fold of a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fold {
    /// The digest of the file object.
    pub file: String,
    /// The file's own size and sha256.
    pub info: FileInfo,
    /// What makes up the file, in its order.
    pub spans: Vec<Span>,
}

impl Fold {
    /// Every blob a rebuild reads, in order: with the fold's own objects, all it needs.
    pub fn blobs(&self) -> impl Iterator<Item = &Chunk> {
        self.spans.iter().flat_map(Span::blobs)
    }

    /// An engine it needs that this release does not have.
    pub fn unknown_engine(&self) -> Option<&Engine> {
        self.spans.iter().find_map(|s| match s {
            Span::Folded { engine, .. } if !engine.known() => Some(engine),
            _ => None,
        })
    }

    /// That its spans are well formed and cover the file exactly.
    fn check(&self) -> Result<()> {
        checked_digest(&self.file)?;
        ensure!(!self.spans.is_empty(), "a fold without spans");
        ensure!(
            self.info.size <= MAX_FILE,
            "a fold of a file of {} bytes, over {MAX_FILE}",
            self.info.size
        );
        let (mut covered, mut held) = (0u64, 0u64);
        for s in &self.spans {
            s.check()?;
            if let Span::Folded { leaves, .. } = s {
                held = held.saturating_add(total(leaves)?);
            }
            covered = covered
                .checked_add(s.len())
                .context("more bytes than a file may have")?;
        }
        ensure!(
            held <= MAX_LEAVES,
            "a fold of {held} bytes of leaves, over {MAX_LEAVES}"
        );
        ensure!(
            covered == self.info.size,
            "a fold covers {covered} bytes of a file of {}",
            self.info.size
        );
        if let [Span::Folded { output, .. }] = &self.spans[..] {
            ensure!(
                *output == self.info,
                "a fold rebuilds sha256 {}, not its file",
                output.sha256
            );
        }
        Ok(())
    }

    /// Check that it is a fold of the file of `info` cut into `chunks`, each raw span naming the
    /// chunks at its place in the file, at the right offset.
    pub fn check_against(&self, info: &FileInfo, chunks: &[Chunk]) -> Result<()> {
        ensure!(
            self.info == *info && total(chunks)? == info.size,
            "a fold does not match the file {}",
            self.file
        );
        // `at` is the span's offset in the file, `from` that of chunk `i`.
        let (mut at, mut from, mut i) = (0u64, 0u64, 0usize);
        for s in &self.spans {
            while let Some(c) = chunks.get(i)
                && from + c.size <= at
            {
                from += c.size;
                i += 1;
            }
            if let Span::Raw {
                chunks: own, skip, ..
            } = s
            {
                ensure!(
                    at.checked_sub(from) == Some(*skip)
                        && chunks.get(i..).is_some_and(|c| c.starts_with(own)),
                    "the raw span at {at} does not match the file's chunks there"
                );
            }
            at += s.len();
        }
        Ok(())
    }

    /// Its objects: the parts, if any, then the fold itself, which asks gc to keep it.
    pub fn build(&self) -> Result<Vec<Object>> {
        self.check()?;
        let mut said = self.info.annotations();
        said.insert(A_FILE.to_string(), self.file.clone());
        said.insert(RETENTION_ANNOTATION.to_string(), RETENTION_KEEP.to_string());
        let layers: Vec<Descriptor> = self.spans.iter().flat_map(Span::layers).collect();
        let most = MAX_OBJECT / LEAST_LAYER;
        if layers.len() <= most
            && let Ok(whole) = manifest(
                FOLD,
                empty_config_descriptor(),
                layers.clone(),
                said.clone(),
            )
        {
            return Ok(vec![whole]);
        }
        let part = |layers: &[Descriptor]| {
            manifest(
                FOLD_PART,
                empty_config_descriptor(),
                layers.to_vec(),
                Annotations::new(),
            )
        };
        let (mut parts, mut named) = (Vec::new(), Vec::new());
        let mut rest = &layers[..];
        while !rest.is_empty() {
            let fit = most_that_fit(rest.len().min(most), |n| part(&rest[..n]).is_ok());
            ensure!(fit > 0, "a layer of a fold does not fit an artifact object");
            let p = part(&rest[..fit])?;
            named.push(p.at(MANIFEST).descriptor(FOLD_PART, Annotations::new()));
            parts.push(p);
            rest = &rest[fit..];
        }
        parts.push(index(FOLD, named, said).context("a fold of too many blobs")?);
        Ok(parts)
    }
}

/// A fold object as read, before its parts are.
#[derive(Debug)]
pub struct FoldRoot {
    file: String,
    info: FileInfo,
    body: Body,
}

#[derive(Debug)]
enum Body {
    Layers(Vec<Descriptor>),
    Parts(Vec<ObjectRef>),
}

/// Whether `bytes` is a JSON object that does not say it is a fold.
pub fn is_another(bytes: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(bytes).is_ok_and(|v| {
        v.is_object() && v.get("artifactType").and_then(|t| t.as_str()) != Some(FOLD)
    })
}

/// The fold object `bytes`.
pub fn parse(bytes: &[u8]) -> Result<FoldRoot> {
    let v: serde_json::Value = serde_json::from_slice(bytes).context("not a fold object")?;
    let (said, body) = if v.get("mediaType").and_then(|m| m.as_str()) == Some(super::INDEX) {
        let i = parse_index(bytes, FOLD)?;
        let parts = i.manifests.iter().map(ObjectRef::of);
        (i.annotations, Body::Parts(parts.collect::<Result<_>>()?))
    } else {
        let m = parse_manifest(bytes, FOLD)?;
        (m.annotations, Body::Layers(m.layers))
    };
    // Without it, a release that knows nothing of folds would collect one the registry reads
    // the file from.
    ensure!(
        said.get(RETENTION_ANNOTATION).map(String::as_str) == Some(RETENTION_KEEP),
        "a fold does not ask to be kept"
    );
    let file = annotation(&said, A_FILE)?;
    checked_digest(file)?;
    Ok(FoldRoot {
        file: file.to_string(),
        info: FileInfo::of(&said)?,
        body,
    })
}

impl FoldRoot {
    /// The parts to read, in order, for [`FoldRoot::with_parts`].
    pub fn parts(&self) -> &[ObjectRef] {
        match &self.body {
            Body::Layers(_) => &[],
            Body::Parts(parts) => parts,
        }
    }

    /// The fold, `parts` the bytes of each of its [`FoldRoot::parts`].
    pub fn with_parts(self, parts: &[Vec<u8>]) -> Result<Fold> {
        ensure!(
            parts.len() == self.parts().len(),
            "a fold read with another number of parts than it has"
        );
        let layers = match self.body {
            Body::Layers(layers) => layers,
            Body::Parts(_) => {
                let mut all = Vec::new();
                for p in parts {
                    all.extend(parse_manifest(p, FOLD_PART)?.layers);
                }
                all
            }
        };
        let mut spans = Vec::new();
        let mut rest = &layers[..];
        while let Some((first, after)) = rest.split_first() {
            let own = after
                .iter()
                .position(|l| l.annotations.contains_key(A_SPAN))
                .unwrap_or(after.len());
            let (own, next) = after.split_at(own);
            spans.push(Span::of(first, own).with_context(|| format!("span {}", spans.len()))?);
            rest = next;
        }
        let fold = Fold {
            file: self.file,
            info: self.info,
            spans,
        };
        fold.check()?;
        Ok(fold)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{file, parse_file};
    use super::*;
    use crate::artifacts::dirs::Directory;
    use crate::artifacts::files::Staging;

    fn blob(seed: u64, size: u64) -> Chunk {
        Chunk {
            digest: format!(
                "sha256:{}",
                crate::sha256_hex_raw(format!("{seed}/{size}").as_bytes())
            ),
            size,
        }
    }

    fn info(size: u64) -> FileInfo {
        FileInfo {
            size,
            sha256: crate::sha256_hex_raw(b"the file"),
        }
    }

    fn folded(seed: u64, leaves: &[u64], size: u64) -> Span {
        Span::Folded {
            recipe: blob(seed, 77),
            engine: Engine::current(),
            leaves: (1..).zip(leaves).map(|(i, l)| blob(seed + i, *l)).collect(),
            output: info(size),
        }
    }

    /// A file of ten chunks of 100 bytes.
    fn cut() -> Vec<Chunk> {
        (0..10).map(|i| blob(i, 100)).collect()
    }

    fn raw(chunks: std::ops::Range<usize>, skip: u64, len: u64) -> Span {
        Span::Raw {
            chunks: cut()[chunks].to_vec(),
            skip,
            len,
        }
    }

    fn fold(spans: Vec<Span>) -> Fold {
        Fold {
            file: file(&cut(), &info(1000)).unwrap()[0].digest.clone(),
            info: info(1000),
            spans,
        }
    }

    fn read(objects: &[Object]) -> Result<Fold> {
        let (root, parts) = objects.split_last().unwrap();
        let parsed = parse(&root.bytes)?;
        let named: Vec<&str> = parsed.parts().iter().map(|p| p.digest.as_str()).collect();
        let stored: Vec<&str> = parts.iter().map(|p| p.digest.as_str()).collect();
        assert_eq!(named, stored);
        parsed.with_parts(&parts.iter().map(|p| p.bytes.clone()).collect::<Vec<_>>())
    }

    /// Any list of spans covering the file reads back as built: raw and folded in any order,
    /// two of them meeting inside a chunk, a recipe that needs no leaf.
    #[test]
    fn every_list_of_spans_reads_back() {
        for spans in [
            vec![folded(100, &[4000, 900], 1000)],
            vec![folded(100, &[], 1000)],
            vec![raw(0..10, 0, 1000)],
            vec![
                raw(0..3, 0, 250),
                folded(100, &[1], 600),
                raw(8..10, 50, 150),
            ],
            vec![folded(100, &[9], 150), raw(1..10, 50, 850)],
            vec![raw(0..1, 0, 30), raw(0..1, 30, 20), raw(0..10, 50, 950)],
            vec![
                folded(100, &[1, 2], 1),
                folded(200, &[3], 2),
                raw(0..1, 3, 90),
                folded(300, &[4], 7),
                raw(1..10, 0, 900),
            ],
        ] {
            let f = fold(spans);
            f.check_against(&info(1000), &cut()).unwrap();
            let built = f.build().unwrap();
            assert_eq!(built.len(), 1);
            assert_eq!(read(&built).unwrap(), f);
        }
    }

    /// The object as stores hold it: another shape is another media type.
    #[test]
    fn the_object_is_as_stored() {
        let f = fold(vec![raw(0..2, 0, 150), folded(100, &[4000], 850)]);
        let (chunks, Span::Folded { recipe, leaves, .. }) = (cut(), &f.spans[1]) else {
            unreachable!()
        };
        let layer = |kind: &str, c: &Chunk| serde_json::json!({"mediaType": kind, "digest": c.digest, "size": c.size});
        let mut layers = [
            layer("application/vnd.virtkit.chunk.v1", &chunks[0]),
            layer("application/vnd.virtkit.chunk.v1", &chunks[1]),
            layer("application/vnd.virtkit.fold.recipe.v1", recipe),
            layer("application/vnd.virtkit.fold.leaf.v1", &leaves[0]),
        ];
        let sha256 = crate::sha256_hex_raw(b"the file");
        layers[0]["annotations"] = serde_json::json!({
            "org.virtkit.fold.span": "raw",
            "org.virtkit.fold.skip": "0",
            "org.virtkit.size": "150",
        });
        layers[2]["annotations"] = serde_json::json!({
            "org.virtkit.fold.span": "folded",
            "org.virtkit.fold.engine": "bitfold",
            "org.virtkit.fold.recipe_version": "5",
            "org.virtkit.size": "850",
            "org.virtkit.sha256": sha256,
        });
        let want = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "artifactType": "application/vnd.virtkit.fold.v1",
            "config": {
                "mediaType": "application/vnd.oci.empty.v1+json",
                "digest": super::super::empty_config().digest,
                "size": 2,
            },
            "layers": layers,
            "annotations": {
                "org.virtkit.fold.file": f.file,
                "org.virtkit.retention": "keep",
                "org.virtkit.size": "1000",
                "org.virtkit.sha256": sha256,
            },
        });
        let built = f.build().unwrap();
        let got: serde_json::Value = serde_json::from_slice(&built[0].bytes).unwrap();
        assert_eq!(got, want);
        assert!(!is_another(&built[0].bytes) && parse(&built[0].bytes).is_ok());

        // One that an older release could collect is refused.
        let mut idle = want.clone();
        idle["annotations"]["org.virtkit.retention"] = "idle".into();
        assert!(parse(idle.to_string().as_bytes()).is_err());
        let mut image = want;
        image.as_object_mut().unwrap().remove("artifactType");
        assert!(is_another(image.to_string().as_bytes()) && !is_another(b"no manifest"));
    }

    /// Spans that do not make up the file, or that name chunks it does not have there, are no
    /// fold of it.
    #[test]
    fn spans_that_do_not_make_the_file_are_refused() {
        for (why, spans) in [
            ("none", vec![]),
            ("short", vec![folded(100, &[1], 999)]),
            ("long", vec![folded(100, &[1], 1001)]),
            ("empty", vec![folded(100, &[1], 1000), folded(200, &[1], 0)]),
            ("no chunk", vec![raw(0..0, 0, 1000)]),
            ("past its chunks", vec![raw(0..9, 0, 1000)]),
            (
                "a chunk too many before",
                vec![raw(0..10, 100, 900), folded(1, &[1], 100)],
            ),
            (
                "a chunk too many after",
                vec![raw(0..10, 0, 900), folded(1, &[1], 100)],
            ),
            (
                "overflow",
                vec![raw(0..1, 1, u64::MAX), folded(1, &[1], 1000)],
            ),
            ("an empty leaf", vec![folded(100, &[0], 1000)]),
            ("a large leaf", vec![folded(100, &[MAX_LEAF + 1], 1000)]),
        ] {
            assert!(fold(spans).build().is_err(), "{why}");
        }
        for (why, spans) in [
            (
                "a chunk from elsewhere",
                vec![folded(1, &[1], 100), raw(0..9, 0, 900)],
            ),
            (
                "an offset off",
                vec![folded(1, &[1], 90), raw(1..10, 0, 900), folded(2, &[1], 10)],
            ),
            (
                "another order",
                vec![raw(0..1, 0, 100), raw(2..3, 0, 100), folded(1, &[1], 800)],
            ),
        ] {
            let f = fold(spans);
            assert_eq!(read(&f.build().unwrap()).unwrap(), f, "{why}");
            assert!(f.check_against(&info(1000), &cut()).is_err(), "{why}");
        }
        let whole = fold(vec![raw(0..10, 0, 1000)]);
        let other = FileInfo {
            sha256: crate::sha256_hex_raw(b"another"),
            ..info(1000)
        };
        assert!(whole.check_against(&other, &cut()).is_err());
        // A single folded span makes the whole file, so it has the file's sha256.
        let one = |output: FileInfo| {
            let mut span = folded(1, &[1], 1000);
            let Span::Folded { output: said, .. } = &mut span else {
                unreachable!()
            };
            *said = output;
            fold(vec![span]).build()
        };
        assert!(one(info(1000)).is_ok() && one(other.clone()).is_err());
        assert!(whole.check_against(&info(1000), &cut()[..9]).is_err());
    }

    /// The recipe blob gives back the engine's leaves, however the span's blobs cut them up, the
    /// empty ones included. One of other leaves, cut short or over its limit is refused.
    #[test]
    fn a_recipe_blob_tells_the_engines_leaves() {
        let blobs = |sizes: &[u64]| -> Vec<Chunk> { sizes.iter().map(|s| blob(1, *s)).collect() };
        for (leaves, sizes) in [
            (&[][..], &[][..]),
            (&[0], &[]),
            (&[7000], &[4000, 3000]),
            (&[10, 0, 5000, 20, 0], &[4000, 1030]),
        ] {
            let made = recipe_blob(leaves, b"engine").unwrap();
            let read = parse_recipe(&made, &blobs(sizes)).unwrap();
            assert_eq!(read, (leaves.to_vec(), &b"engine"[..]));
            assert!(parse_recipe(&made, &blobs(&[sizes, &[1]].concat())).is_err());
        }
        let made = recipe_blob(&[3, 4], b"").unwrap();
        assert_eq!(made, [[2u64, 3, 4].map(u64::to_le_bytes)].concat().concat());
        assert!(parse_recipe(&made, &blobs(&[7])).is_ok());
        for short in 0..made.len() {
            assert!(parse_recipe(&made[..short], &blobs(&[7])).is_err());
        }
        for lengths in [[u64::MAX, 8], [u64::MAX, u64::MAX]] {
            let made = recipe_blob(&lengths, b"").unwrap();
            assert!(parse_recipe(&made, &blobs(&[7])).is_err(), "past 64 bits");
        }
        assert!(parse_recipe(&[0xff; 64], &blobs(&[7])).is_err());

        let most = MAX_RECIPE as usize - 16;
        let made = recipe_blob(&[7], &vec![1; most]).unwrap();
        assert_eq!(made.len() as u64, MAX_RECIPE);
        assert!(parse_recipe(&made, &blobs(&[7])).is_ok());
        assert!(recipe_blob(&[7], &vec![1; most + 1]).is_err());
        let over = [&made[..], b"1"].concat();
        assert!(parse_recipe(&over, &blobs(&[7])).is_err());
    }

    /// A fold at each limit is made and read, and one past it neither: older readers could not
    /// rebuild its file.
    #[test]
    fn a_fold_past_a_limit_is_refused() {
        let whole = |size: u64, recipe: u64, leaves: &[u64]| {
            let mut span = folded(1, leaves, size);
            let Span::Folded { recipe: r, .. } = &mut span else {
                unreachable!()
            };
            r.size = recipe;
            Fold {
                file: blob(0, 1).digest,
                info: info(size),
                spans: vec![span],
            }
        };
        let most = vec![MAX_LEAF; (MAX_LEAVES / MAX_LEAF) as usize];
        let at = whole(MAX_FILE, MAX_RECIPE, &most);
        let built = at.build().unwrap();
        assert_eq!(read(&built).unwrap(), at);
        let text = String::from_utf8(built[0].bytes.clone()).unwrap();
        let more = [&most[..], &[1]].concat();
        for (past, limit) in [
            (whole(MAX_FILE + 1, 77, &[1]), MAX_FILE),
            (whole(1000, MAX_RECIPE + 1, &[1]), MAX_RECIPE),
            (whole(1000, 77, &more), MAX_LEAVES),
        ] {
            let why = format!("{:#}", past.build().unwrap_err());
            assert!(why.ends_with(&format!("over {limit}")), "{why}");
        }
        // As another release might store them.
        for (from, to) in [
            (
                format!("\"size\":{MAX_RECIPE}"),
                format!("\"size\":{}", MAX_RECIPE + 1),
            ),
            (
                format!("\"org.virtkit.size\":\"{MAX_FILE}\""),
                format!("\"org.virtkit.size\":\"{}\"", MAX_FILE + 1),
            ),
        ] {
            let past = text.replace(&from, &to);
            assert_ne!(past, text, "{from}");
            let read = parse(past.as_bytes()).and_then(|r| r.with_parts(&[]));
            let why = format!("{:#}", read.unwrap_err());
            assert!(why.contains(", over "), "{why}");
        }
    }

    /// A fold of more blobs than an object can name is split into parts, even within a span.
    #[test]
    fn a_fold_past_one_object_has_parts() {
        let leaves: Vec<u64> = (0..12_000).map(|i| 1 + i % 7).collect();
        let f = fold(vec![
            raw(0..3, 0, 250),
            folded(1000, &leaves, 600),
            folded(50_000, &leaves, 50),
            raw(9..10, 0, 100),
        ]);
        let built = f.build().unwrap();
        assert!(built.len() > 4, "{}", built.len());
        assert!(built.iter().all(|o| o.bytes.len() <= MAX_OBJECT));
        assert_eq!(read(&built).unwrap(), f);
        // Without one of them, it is not read as a shorter fold.
        let (root, parts) = built.split_last().unwrap();
        let some: Vec<Vec<u8>> = parts[1..].iter().map(|p| p.bytes.clone()).collect();
        assert!(parse(&root.bytes).unwrap().with_parts(&some).is_err());
    }

    /// A collector that knows nothing of folds keeps all of one: its manifest asks for it, and
    /// names each blob a rebuild needs as a layer or a config, its own or that of a part.
    #[test]
    fn a_fold_is_kept_whole_by_a_plain_gc() {
        let leaves: Vec<u64> = vec![5; 9000];
        for f in [
            fold(vec![raw(0..5, 0, 500), folded(100, &[1, 2], 500)]),
            fold(vec![raw(0..5, 0, 500), folded(100, &leaves, 500)]),
        ] {
            let built = f.build().unwrap();
            let (root, parts) = built.split_last().unwrap();
            assert_eq!(
                crate::Retention::of_manifest(&root.bytes),
                crate::Retention::Keep
            );
            let mut kept = std::collections::HashSet::new();
            for o in &built {
                let refs = crate::manifest_references(&o.bytes).unwrap();
                kept.extend(refs.blobs.into_iter().map(|(h, _)| h));
                kept.extend(refs.manifests);
            }
            let config = super::super::empty_config().digest;
            let needed = f
                .blobs()
                .map(|b| &b.digest)
                .chain(parts.iter().map(|p| &p.digest))
                .chain([&config]);
            for d in needed {
                assert!(kept.contains(digest_hex(d).unwrap()), "{d}");
            }
        }
    }

    /// An engine this release does not have is told without reading the recipe. File objects and
    /// malformed folds do not parse as folds.
    #[test]
    fn an_unknown_engine_or_object_is_told_apart() {
        let mut f = fold(vec![folded(100, &[1], 400), folded(200, &[1], 600)]);
        assert_eq!(f.unknown_engine(), None);
        let newer = Engine {
            version: Engine::current().version + 1,
            ..Engine::current()
        };
        let Span::Folded { engine, .. } = &mut f.spans[1] else {
            unreachable!()
        };
        *engine = newer.clone();
        let f = read(&f.build().unwrap()).unwrap();
        assert_eq!(f.unknown_engine(), Some(&newer));

        let built = f.build().unwrap();
        assert!(parse_file(&built[0].bytes).is_err());
        assert!(parse(&file(&cut(), &info(1000)).unwrap()[0].bytes).is_err());
        assert!(parse(b"{}").is_err() && parse(b"not JSON").is_err());
        let text = String::from_utf8(built[0].bytes.clone()).unwrap();
        for (from, to) in [
            (FOLDED, "melted"),
            (RECIPE, LEAF),
            (A_VERSION, "org.virtkit.other"),
            (A_FILE, "org.virtkit.other"),
        ] {
            let broken = text.replace(from, to);
            assert_ne!(broken, text);
            let read = parse(broken.as_bytes()).and_then(|r| r.with_parts(&[]));
            assert!(read.is_err(), "{from}");
        }
    }

    /// Nothing a user names, however named, is a fold's repository.
    #[test]
    fn no_other_repository_is_a_folds() {
        let file = format!("sha256:{}", "ab".repeat(32));
        let own = repository(&file).unwrap();
        assert!(crate::valid_name(&own));
        assert_eq!(file_of(&own), Some("ab".repeat(32).as_str()));
        assert!(repository("ab").is_err());
        assert_eq!(file_of("folds/ab"), None);
        assert_eq!(file_of(&format!("{own}/x")), None);

        let (gitlab, hex) = ("ab".repeat(16), "ab".repeat(32));
        let (project_id, pipeline) = (7, 100);
        let staging = Staging {
            gitlab: gitlab.clone(),
            project_id,
            pipeline,
        };
        let id = vk_hub_proto::valid_id(&gitlab)
            .then(|| gitlab.clone())
            .unwrap();
        let taken = [
            Directory::Space {
                gitlab: gitlab.clone(),
                project_id,
                pipeline,
            }
            .repository(),
            Directory::Export {
                gitlab,
                project_id,
                pipeline,
                id,
            }
            .repository(),
            Directory::Publish {
                root: "folds".into(),
                top: hex.clone(),
            }
            .repository(),
            staging.repository(),
            staging.completed_repository(),
            Ok(crate::artifacts::revoke::REPOSITORY.to_string()),
        ];
        for r in taken {
            let r = r.unwrap();
            assert_ne!(r.split('/').next(), Some(REPOSITORIES), "{r}");
            assert_eq!(file_of(&r), None, "{r}");
        }
        for (root, top) in [
            ("..", "folds"),
            ("../folds", hex.as_str()),
            ("folds", "../x"),
        ] {
            let d = Directory::Publish {
                root: root.into(),
                top: top.into(),
            };
            assert!(d.repository().is_err(), "{root}:{top}");
        }
    }
}
