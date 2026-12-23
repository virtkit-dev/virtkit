//! A fold is a second form of a file. It is stored beside the file object, which does not change.
//! A fold is a list of spans, which make up the file in order. A span is either a run of the
//! file's own chunks, or a range of the file that a recipe rebuilds from decompressed bytes. These
//! bytes are cut into leaf blobs.
//!
//! The layers of the fold's manifest are the blobs of the spans, one span after another. A large
//! fold is an index of parts, and the layers are then those of the parts in order. The
//! annotations of a span's first layer say what the span is. Everything a rebuild needs is thus a
//! layer or a child manifest, which any gc that follows OCI manifests keeps.

use anyhow::{Context, Result, bail, ensure};

use super::{
    A_SIZE, Annotations, CHUNK, Chunk, Descriptor, FileInfo, MANIFEST, MAX_OBJECT, Object,
    ObjectRef, annotation, checked_digest, empty_config_descriptor, index, manifest, most_that_fit,
    number, parse_index, parse_manifest,
};
use crate::{RETENTION_ANNOTATION, RETENTION_KEEP, digest_hex};

pub const FOLD: &str = "application/vnd.virtkit.fold.v1";
pub const FOLD_PART: &str = "application/vnd.virtkit.fold.part.v1";
/// The lengths of a span's leaves, then the engine's instructions for rebuilding the span from
/// them: see [`recipe_blob`].
pub const RECIPE: &str = "application/vnd.virtkit.fold.recipe.v1";
/// A piece of the decompressed bytes of a folded span.
pub const LEAF: &str = "application/vnd.virtkit.fold.leaf.v1";

// This release reads every fold within these `MAX_` limits and never writes a fold over them. A
// limit may be raised but never lowered: a store may hold a fold of that size, and its file would
// become unreadable.

/// The largest leaf blob, and the largest chunk of a raw span: a rebuild holds a whole leaf blob in
/// memory, as a read holds a whole chunk.
pub const MAX_LEAF_BLOB: u64 = 16 << 20;
// A raw span names whole chunks, so every chunk that can be uploaded must fit.
const _: () = assert!(crate::artifacts::files::MAX_CHUNK as u64 <= MAX_LEAF_BLOB);
/// The smallest recipe blob: the count of the leaves alone.
const LEAST_RECIPE: u64 = 8;
/// The largest recipe blob. A fold has one recipe blob per folded span.
pub const MAX_RECIPE: u64 = 64 << 20;
/// The most bytes that the recipe blobs of a fold may have in total.
pub const MAX_RECIPES: u64 = 1 << 30;
/// The most bytes that the leaf blobs of a fold may have in total.
pub const MAX_LEAVES: u64 = 1 << 30;
/// The largest file with a fold.
pub const MAX_FILE: u64 = 1 << 30;
/// The most blobs that the spans of a fold may name in total. A blob counts each time it is named.
pub const MAX_BLOBS: usize = 1 << 19;
/// The most parts of a fold. A reader holds all the parts in memory, each of up to [`MAX_OBJECT`]
/// bytes.
pub const MAX_PARTS: usize = 256;

/// The top component of the folds' repositories. No directory or staging area uses this top
/// component, and neither does the revocation list. Users only choose names below other top
/// components, such as `publish/`.
pub(crate) const REPOSITORIES: &str = "folds";

const A_FILE: &str = "org.virtkit.fold.file";
/// On the first layer of each span: [`RAW`] or [`FOLDED`].
const A_SPAN: &str = "org.virtkit.fold.span";
const A_SKIP: &str = "org.virtkit.fold.skip";
const A_ENGINE: &str = "org.virtkit.fold.engine";
const A_VERSION: &str = "org.virtkit.fold.recipe_version";
const RAW: &str = "raw";
const FOLDED: &str = "folded";

/// Every layer descriptor takes more bytes than this, which bounds the number of layers that an
/// object can hold.
const LEAST_LAYER: usize = 128;

/// The recipe blob of a folded span: the length of each of the engine's leaves in order, then
/// `recipe`, the engine's own bytes. The engine names its leaves by index, and a leaf may have any
/// length. The leaves are joined end to end, then cut into the span's leaf blobs, so a leaf blob
/// may hold part of a leaf or several leaves.
///
/// The count of leaves, then each length, are 64 bits, little endian. A leaf may be empty. An
/// empty leaf is counted and has an index like any other leaf.
pub fn recipe_blob(leaves: &[u64], recipe: &[u8]) -> Result<Vec<u8>> {
    let size = (leaves.len() as u64 + 1)
        .saturating_mul(8)
        .saturating_add(recipe.len() as u64);
    ensure!(
        size <= MAX_RECIPE,
        "a recipe blob has {size} bytes, over the limit of {MAX_RECIPE}"
    );
    let mut blob = Vec::with_capacity(size as usize);
    blob.extend((leaves.len() as u64).to_le_bytes());
    blob.extend(leaves.iter().flat_map(|l| l.to_le_bytes()));
    blob.extend(recipe);
    Ok(blob)
}

/// Splits `blob`, a recipe blob made by [`recipe_blob`], into the lengths of the engine's leaves
/// and the engine's recipe. `leaves` are the leaf blobs of the span: the lengths must add up to
/// the total size of these blobs. The returned lengths take no more memory than `blob`.
pub fn parse_recipe<'b>(blob: &'b [u8], leaves: &[Chunk]) -> Result<(Vec<u64>, &'b [u8])> {
    let (lengths, recipe) = split_recipe(blob)?;
    let sum = lengths.iter().try_fold(0u64, |t, l| t.checked_add(*l));
    let held = total(leaves)?;
    ensure!(
        sum == Some(held),
        "the leaf lengths in a recipe blob do not add up to the {held} bytes of the \
         span's leaf blobs"
    );
    Ok((lengths, recipe))
}

/// Like [`parse_recipe`], for a reader that does not know the span's leaf blobs, and so cannot
/// check the lengths against them.
pub(crate) fn split_recipe(blob: &[u8]) -> Result<(Vec<u64>, &[u8])> {
    ensure!(
        blob.len() as u64 <= MAX_RECIPE,
        "a recipe blob has {} bytes, over the limit of {MAX_RECIPE}",
        blob.len()
    );
    let (count, rest) = blob
        .split_first_chunk()
        .context("a recipe blob is too short to hold the count of its leaves")?;
    let count = u64::from_le_bytes(*count);
    let (lengths, recipe) = usize::try_from(count)
        .ok()
        .and_then(|n| rest.split_at_checked(n.checked_mul(8)?))
        .with_context(|| format!("a recipe blob is too short for {count} leaf lengths"))?;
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

/// The engine that wrote a recipe, and the version of the recipe's format. The fold names both, so
/// a reader can refuse an engine or a version it does not know without reading the recipe.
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
    /// The only engine and recipe version that [`Engine::known`] accepts.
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

/// A contiguous range of the file's bytes, and the blobs that the range is read or rebuilt from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Span {
    /// `len` bytes of the file, read from `chunks`, which are consecutive chunks of the file
    /// object. The span starts `skip` bytes into the first chunk and ends in the last chunk.
    Raw {
        chunks: Vec<Chunk>,
        skip: u64,
        len: u64,
    },
    /// A range with the size and sha256 of `output`. `engine` rebuilds this range from the recipe
    /// blob `recipe` and the leaf blobs `leaves`.
    Folded {
        recipe: Chunk,
        engine: Engine,
        leaves: Vec<Chunk>,
        output: FileInfo,
    },
}

impl Span {
    /// The number of bytes of the file that the span covers.
    pub fn len(&self) -> u64 {
        match self {
            Span::Raw { len, .. } => *len,
            Span::Folded { output, .. } => output.size,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Every blob that the span needs, in the order of the span's layers.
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
                    "a raw span of {len} bytes from {skip} does not start in its first chunk and \
                     end in its last chunk"
                );
                ensure!(
                    chunks.iter().all(|c| c.size <= MAX_LEAF_BLOB),
                    "a chunk of a raw span is over the limit of {MAX_LEAF_BLOB} bytes"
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
                    "a recipe blob has {} bytes, over the limit of {MAX_RECIPE}",
                    recipe.size
                );
                ensure!(
                    recipe.size >= LEAST_RECIPE,
                    "a recipe blob has {} bytes, too few to hold the count of its leaves",
                    recipe.size
                );
                ensure!(
                    leaves.iter().all(|l| (1..=MAX_LEAF_BLOB).contains(&l.size)),
                    "a leaf blob is empty or over the limit of {MAX_LEAF_BLOB} bytes"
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
        .context("the sizes of the blobs add up to more than 64 bits can hold")
}

/// The fold of a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fold {
    /// The digest of the file object.
    pub file: String,
    /// The file's own size and sha256.
    pub info: FileInfo,
    /// The spans that make up the file, in the file's order.
    pub spans: Vec<Span>,
}

impl Fold {
    /// Every blob that a rebuild reads, in order. A rebuild needs only these blobs and the fold's
    /// own objects.
    pub fn blobs(&self) -> impl Iterator<Item = &Chunk> {
        self.spans.iter().flat_map(Span::blobs)
    }

    /// The first engine that the fold needs and that this release does not have, if any.
    pub fn unknown_engine(&self) -> Option<&Engine> {
        self.spans.iter().find_map(|s| match s {
            Span::Folded { engine, .. } if !engine.known() => Some(engine),
            _ => None,
        })
    }

    /// Check that the fold is within the limits, and that its spans are well formed and cover the
    /// file exactly.
    fn check(&self) -> Result<()> {
        checked_digest(&self.file)?;
        ensure!(!self.spans.is_empty(), "a fold without spans");
        ensure!(
            self.info.size <= MAX_FILE,
            "the file of a fold has {} bytes, over the limit of {MAX_FILE}",
            self.info.size
        );
        ensure!(
            crate::is_blob_hex(&self.info.sha256),
            "{:?} is not a sha256",
            self.info.sha256
        );
        let blobs = self.blobs().count();
        ensure!(
            blobs <= MAX_BLOBS,
            "a fold names {blobs} blobs, over the limit of {MAX_BLOBS}"
        );
        let (mut covered, mut held, mut recipes) = (0u64, 0u64, 0u64);
        for s in &self.spans {
            s.check()?;
            if let Span::Folded { recipe, leaves, .. } = s {
                held = held.saturating_add(total(leaves)?);
                recipes = recipes.saturating_add(recipe.size);
            }
            covered = covered
                .checked_add(s.len())
                .context("the sizes of the spans add up to more than 64 bits can hold")?;
        }
        ensure!(
            held <= MAX_LEAVES,
            "the leaf blobs of a fold have {held} bytes in total, over the limit of {MAX_LEAVES}"
        );
        ensure!(
            recipes <= MAX_RECIPES,
            "the recipe blobs of a fold have {recipes} bytes in total, over the limit of \
             {MAX_RECIPES}"
        );
        ensure!(
            covered == self.info.size,
            "a fold covers {covered} bytes of a file of {} bytes",
            self.info.size
        );
        if let [Span::Folded { output, .. }] = &self.spans[..] {
            ensure!(
                *output == self.info,
                "the only span of a fold has sha256 {}, not the sha256 of the file",
                output.sha256
            );
        }
        Ok(())
    }

    /// Check that this is a fold of the file that `info` describes and that `chunks` make up. Each
    /// raw span must name the chunks that the file has at the span's position, and `skip` must be
    /// the span's offset in the first of these chunks.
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

    /// The objects to store: the parts, if any, then the fold object, whose retention annotation
    /// asks gc to keep the fold. All of them name [`super::empty_config`], which the caller stores
    /// too.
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
        check_parts(named.len())?;
        parts.push(index(FOLD, named, said)?);
        Ok(parts)
    }
}

fn check_parts(parts: usize) -> Result<()> {
    ensure!(
        parts <= MAX_PARTS,
        "a fold has {parts} parts, over the limit of {MAX_PARTS}"
    );
    Ok(())
}

/// A fold object whose parts, if any, are still to be read.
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

/// Whether `bytes` is a JSON object whose `artifactType` is not that of a fold.
pub(crate) fn is_another(bytes: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(bytes).is_ok_and(|v| {
        v.is_object() && v.get("artifactType").and_then(|t| t.as_str()) != Some(FOLD)
    })
}

/// Parses `bytes`, the manifest or index of a fold.
pub fn parse(bytes: &[u8]) -> Result<FoldRoot> {
    let v: serde_json::Value = serde_json::from_slice(bytes).context("not a fold object")?;
    let (said, body) = if v.get("mediaType").and_then(|m| m.as_str()) == Some(super::INDEX) {
        let i = parse_index(bytes, FOLD)?;
        check_parts(i.manifests.len())?;
        let parts = i.manifests.iter().map(ObjectRef::of);
        (i.annotations, Body::Parts(parts.collect::<Result<_>>()?))
    } else {
        let m = parse_manifest(bytes, FOLD)?;
        (m.annotations, Body::Layers(m.layers))
    };
    // Without this annotation, the gc of a release that does not know folds would delete the fold,
    // which may be the only form left of the file.
    ensure!(
        said.get(RETENTION_ANNOTATION).map(String::as_str) == Some(RETENTION_KEEP),
        "a fold lacks the annotation {RETENTION_ANNOTATION}={RETENTION_KEEP}"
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

    /// The fold, given the bytes of each of its [`FoldRoot::parts`] in order. The caller has
    /// checked these bytes against the parts' digests.
    pub fn with_parts(self, parts: &[Vec<u8>]) -> Result<Fold> {
        ensure!(
            parts.len() == self.parts().len(),
            "a fold has {} parts, but {} were read",
            self.parts().len(),
            parts.len()
        );
        let layers = match self.body {
            Body::Layers(layers) => layers,
            Body::Parts(_) => {
                let mut all = Vec::new();
                for p in parts {
                    all.extend(parse_manifest(p, FOLD_PART)?.layers);
                    ensure!(
                        all.len() <= MAX_BLOBS,
                        "the first parts of a fold already name {} blobs, over the limit of \
                         {MAX_BLOBS}",
                        all.len()
                    );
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

    /// Any list of spans that covers the file reads back as built: raw and folded spans in any
    /// order, two spans that meet inside a chunk, a recipe that needs no leaf.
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

    /// Stores hold fold objects of exactly this shape. An incompatible change needs a new span
    /// kind, a new engine or recipe version, or a new media type.
    #[test]
    fn the_object_is_as_stored() {
        let f = fold(vec![raw(0..2, 0, 150), folded(100, &[4000], 850)]);
        let (chunks, Span::Folded { recipe, leaves, .. }) = (cut(), &f.spans[1]) else {
            unreachable!()
        };
        let layer = |kind: &str, c: &Chunk| {
            serde_json::json!({
                "mediaType": kind, "digest": c.digest, "size": c.size,
            })
        };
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

        // A fold that the gc of an older release could delete is refused.
        let mut idle = want.clone();
        idle["annotations"]["org.virtkit.retention"] = "idle".into();
        assert!(parse(idle.to_string().as_bytes()).is_err());
        let mut image = want;
        image.as_object_mut().unwrap().remove("artifactType");
        assert!(is_another(image.to_string().as_bytes()) && !is_another(b"no manifest"));
    }

    /// A fold is refused when its spans do not make up the file, or when a raw span names chunks
    /// that the file does not have at that position.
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
            ("an empty leaf blob", vec![folded(100, &[0], 1000)]),
            (
                "a leaf blob over the limit",
                vec![folded(100, &[MAX_LEAF_BLOB + 1], 1000)],
            ),
            ("a recipe blob too short for the count of leaves", {
                let mut span = folded(100, &[1], 1000);
                let Span::Folded { recipe, .. } = &mut span else {
                    unreachable!()
                };
                recipe.size = LEAST_RECIPE - 1;
                vec![span]
            }),
            (
                "a chunk over the limit",
                vec![Span::Raw {
                    chunks: vec![blob(0, MAX_LEAF_BLOB + 1)],
                    skip: 0,
                    len: 1000,
                }],
            ),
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
        let mut unnamed = whole.clone();
        unnamed.info.sha256 = "no sha256".into();
        assert!(unnamed.build().is_err());
        // A fold's only span, when folded, rebuilds the whole file: it must have the file's sha256.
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

    /// A recipe blob gives back the lengths of the engine's leaves, empty leaves included, however
    /// the leaves are cut into leaf blobs. A recipe blob is refused when it is cut short or over
    /// the limit, or when its lengths do not add up to the size of the span's leaf blobs.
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

    /// A fold at the limits can be built and read. A fold past a limit can be neither built nor
    /// read: an older release could not rebuild its file.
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
        let most = vec![MAX_LEAF_BLOB; (MAX_LEAVES / MAX_LEAF_BLOB) as usize];
        let at = whole(MAX_FILE, MAX_RECIPE, &most);
        let built = at.build().unwrap();
        assert_eq!(read(&built).unwrap(), at);
        let text = String::from_utf8(built[0].bytes.clone()).unwrap();
        let more = [&most[..], &[1]].concat();
        let named = |blobs: usize| {
            fold(vec![Span::Raw {
                chunks: vec![blob(0, 1); blobs],
                skip: 0,
                len: blobs as u64,
            }])
        };
        let recipes = (0..=MAX_RECIPES / MAX_RECIPE).map(|i| {
            let mut span = folded(i, &[], 1);
            let Span::Folded { recipe, .. } = &mut span else {
                unreachable!()
            };
            recipe.size = MAX_RECIPE;
            span
        });
        for (past, limit) in [
            (whole(MAX_FILE + 1, 77, &[1]), MAX_FILE),
            (whole(1000, MAX_RECIPE + 1, &[1]), MAX_RECIPE),
            (whole(1000, 77, &more), MAX_LEAVES),
            (fold(recipes.collect()), MAX_RECIPES),
            (named(MAX_BLOBS + 1), MAX_BLOBS as u64),
        ] {
            let why = format!("{:#}", past.build().unwrap_err());
            assert!(
                why.ends_with(&format!("over the limit of {limit}")),
                "{why}"
            );
        }
        // Folds past a limit, as another release might store them.
        for (from, to) in [
            (
                format!("\"size\":{MAX_LEAF_BLOB}"),
                format!("\"size\":{}", MAX_LEAF_BLOB + 1),
            ),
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
            assert!(why.contains(" over the limit of "), "{why}");
        }
        // Parts that name too many blobs are refused before all of them are parsed, and an index
        // that names too many parts before any of them is read.
        let part = |layers: Vec<Descriptor>| {
            let config = empty_config_descriptor();
            manifest(FOLD_PART, config, layers, Annotations::new()).unwrap()
        };
        let index = |part: &Object, times: usize| {
            let part = part.at(MANIFEST).descriptor(FOLD_PART, Annotations::new());
            let v: serde_json::Value = serde_json::from_str(&text).unwrap();
            let said = serde_json::from_value(v["annotations"].clone()).unwrap();
            index(FOLD, vec![part; times], said).unwrap()
        };
        let layers = blob(0, 1).descriptor();
        let full = part(vec![layers; 5000]);
        let times = MAX_BLOBS / 5000 + 1;
        let parts = [vec![full.bytes.clone(); times], vec![b"no JSON".to_vec()]].concat();
        let root = parse(&index(&full, parts.len()).bytes).unwrap();
        let why = format!("{:#}", root.with_parts(&parts).unwrap_err());
        assert!(
            why.ends_with(&format!("over the limit of {MAX_BLOBS}")),
            "{why}"
        );
        assert!(parse(&index(&full, MAX_PARTS).bytes).is_ok());
        let why = format!(
            "{:#}",
            parse(&index(&full, MAX_PARTS + 1).bytes).unwrap_err()
        );
        assert!(
            why.ends_with(&format!("over the limit of {MAX_PARTS}")),
            "{why}"
        );
    }

    /// A file may have empty chunks. A raw span names those between its first and last chunks, and
    /// an empty chunk where two spans meet belongs to neither span.
    #[test]
    fn a_file_may_have_empty_chunks() {
        let chunks: Vec<Chunk> = [400, 0, 100, 0, 500]
            .into_iter()
            .enumerate()
            .map(|(i, size)| blob(i as u64, size))
            .collect();
        let raw = |chunks: &[Chunk], len| Span::Raw {
            chunks: chunks.to_vec(),
            skip: 0,
            len,
        };
        let f = fold(vec![raw(&chunks[..3], 500), raw(&chunks[4..], 500)]);
        assert_eq!(read(&f.build().unwrap()).unwrap(), f);
        f.check_against(&info(1000), &chunks).unwrap();
        for own in [&chunks[..4], &chunks[1..3]] {
            let len = own.iter().map(|c| c.size).sum();
            let f = fold(vec![raw(own, len), folded(1, &[1], 1000 - len)]);
            assert!(f.build().is_err());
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
        // When a part is missing, the other parts are not read as a shorter fold.
        let (root, parts) = built.split_last().unwrap();
        let some: Vec<Vec<u8>> = parts[1..].iter().map(|p| p.bytes.clone()).collect();
        assert!(parse(&root.bytes).unwrap().with_parts(&some).is_err());
    }

    /// A gc that does not know folds keeps everything a rebuild needs. The fold object asks gc to
    /// keep the fold. The fold object and its parts name each blob that a rebuild needs as a layer
    /// or a config.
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

    /// An engine this release does not have is reported without reading the recipe. File
    /// objects and malformed folds do not parse as folds.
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

    /// No other repository of the store is taken for the repository of a fold, whatever names users
    /// choose.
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
        let taken = [
            Directory::Space {
                gitlab: gitlab.clone(),
                project_id,
                pipeline,
            }
            .repository(),
            Directory::Export {
                gitlab: gitlab.clone(),
                project_id,
                pipeline,
                id: gitlab,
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
