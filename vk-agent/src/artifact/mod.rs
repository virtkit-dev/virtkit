//! `vk-agent cp`, `ls`, `rm`, `share` and `artifact`: a CI job's files in its pipeline's space
//! on the registry, through the guest's registry proxy. `cp` uploads with `put` and downloads with
//! `get`.
//! `put` cuts a file into content-defined chunks (FastCDC, at a size
//! class chosen by its length), asks which chunks the pipeline's staging and the bases it
//! names lack, uploads only those, in packs where the registry takes them, completes the file
//! and adds it to the space in a batch; `get` streams a file, or a
//! directory's files, out; `ls` lists; `rm` removes through a batch. `delegate` hands the
//! pipelines this one triggers a path of its space, which they name `delegated:<path>`.

use std::collections::{HashMap, HashSet};
use std::ffi::{CString, OsStr};
use std::io::Read;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::{Method, StatusCode};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

pub mod http;

use http::{Answer, Client, Retry};

/// The FastCDC sizes a file is cut at.
pub use vk_core::cdc::Class;

/// The variable naming the job's space: set only where the node routes `/artifacts/` for it.
pub const SPACE_VAR: &str = "VK_ARTIFACTS";

/// The parent pipeline's handle for `delegated:<path>` requests.
pub const DELEGATION_VAR: &str = "VK_ARTIFACT_DELEGATION";

/// The request header a delegation's handle goes in.
const DELEGATION_HEADER: &str = "x-vk-delegation";

/// The variable that holds the token of the share this pipeline receives. The push that started
/// the pipeline set it (`git push -o ci.variable=VK_SHARE_TOKEN=…`), or the trigger job did in its
/// `variables:`.
pub const SHARE_VAR: &str = "VK_SHARE_TOKEN";

/// The request header that carries the share token.
const SHARE_HEADER: &str = "x-vk-share";

/// The directory of the API a job's own space is, and the one a delegation's path is in.
const SPACE: &str = "space";
const DELEGATED: &str = "delegated";

/// The first name of the path that the share in [`SHARE_VAR`] lets this pipeline write in its
/// parent pipeline, on the command line and in the API.
const PARENT: &str = "parent";

/// The most chunks one probe names; the registry takes up to four times that.
const PROBE_CHUNKS: usize = 1 << 16;

/// The most chunks one file holds, as the registry completes it.
const MAX_FILE_CHUNKS: usize = 1 << 18;

/// The most operations of one batch.
pub const MAX_OPS: usize = 4096;

/// The largest body of one batch, as the registry takes it.
pub const MAX_BATCH_BODY: usize = 16 << 20;

/// The most bases one probe or completion names.
pub const MAX_BASES: usize = 16;

/// The deepest a directory is walked, by `get` and `rm -r`.
const MAX_DEPTH: usize = 32;

/// Chunk uploads, or packs of them, in flight at once.
const UPLOADS: usize = 4;

/// What a pack carries at most, unless one chunk alone is longer, below what the registry
/// takes.
const PACK_TARGET: usize = 16 << 20;

/// A pack frame's big-endian length and raw SHA-256, before the chunk's bytes.
const FRAME_HEAD: usize = 4 + 32;

/// How often a completion or a batch is repaired, by uploading missing chunks or completing
/// files again, each repair followed by another attempt, before it gives up.
const ROUNDS: usize = 3;

/// CLI prefix for paths in the job's pipeline, as in `pipeline/<path>`.
const PIPELINE: &str = "pipeline";

/// The guest's registry, as the node names it, with its fallback.
const REGISTRY_VAR: &str = "VK_REGISTRY";

/// The header naming the record of the directory a read resolved in.
const RECORD_HEADER: &str = "x-vk-record";
const DEFAULT_REGISTRY: &str = "http://registry.vk";

/// A path of the artifact store, as the API names it: `space/<path>` in the job's space,
/// `parent/<path>` in the space of the parent pipeline, which shared with this child pipeline,
/// `delegated/<path>` in that of the pipeline that handed this one a delegation,
/// `export:<id>/<path>` in an export, or `<root>:<top>/<path>` in a publication root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// `space`, `parent`, `delegated`, `export:<id>` or `<root>:<top>`.
    dir: String,
    /// The names below it.
    names: Vec<String>,
}

impl Target {
    /// Whether `arg` names a path of the store on a command line that takes local files too:
    /// `pipeline/…`, `parent/…`, or a first name holding a `:`. A local file so named is `./…`.
    pub fn named(arg: &str) -> bool {
        let first = arg.split('/').next().unwrap_or_default();
        first == PIPELINE || first == PARENT || first.contains(':')
    }

    /// `arg` as the command line gives it: `pipeline/<path>` for a path of the job's pipeline,
    /// `parent/<path>` for a path of the parent pipeline,
    /// `delegated:<path>` for a path a delegation reaches, else `export:<id>/<path>` or
    /// `<root>:<top>/<path>`.
    pub fn parse(arg: &str) -> Result<Target> {
        if !Target::named(arg) {
            bail!("{arg:?}: name a file of the pipeline {PIPELINE}/<path>");
        }
        let (dir, path) = match arg.strip_prefix("delegated:") {
            Some(path) => (DELEGATED, path),
            None => match arg.split_once('/').unwrap_or((arg, "")) {
                (PIPELINE, path) => (SPACE, path),
                (PARENT, path) => (PARENT, path),
                (dir, path) => {
                    if dir
                        .split_once(':')
                        .is_none_or(|(r, t)| r.is_empty() || t.is_empty())
                    {
                        bail!("{arg:?}: want <root>:<top>/<path>");
                    }
                    (dir, path)
                }
            },
        };
        let names = path.split('/').filter(|n| !n.is_empty() && *n != ".");
        let names: Vec<String> = names.map(str::to_string).collect();
        if names.iter().any(|n| n == "..") {
            bail!("{arg:?}: a path does not climb with ..");
        }
        Ok(Target {
            dir: dir.to_string(),
            names,
        })
    }

    pub fn in_space(&self) -> bool {
        self.dir == SPACE
    }

    /// Whether it is a path a delegation reaches, in its parent pipeline's space.
    pub fn delegated(&self) -> bool {
        self.dir == DELEGATED
    }

    /// Whether it is a path of the parent pipeline, which a share lets this pipeline write.
    pub fn parent(&self) -> bool {
        self.dir == PARENT
    }

    /// Whether it is a path of an export.
    pub fn exported(&self) -> bool {
        self.dir.starts_with("export:")
    }

    /// As a batch names it for a source: `space:<path>`, `delegated:<path>` or
    /// `export:<id>/<path>`. `None` for a publication path or a path of the parent pipeline: a
    /// batch cannot use them as a source.
    fn source(&self) -> Option<String> {
        let path = self.space_path();
        match &self.dir {
            d if d == SPACE || d == DELEGATED => Some(format!("{d}:{path}")),
            d if self.exported() => Some(format!("{d}/{path}")),
            _ => None,
        }
    }

    /// The path below the space, `/`-joined: what a batch on `space/` or `delegated/` names.
    fn space_path(&self) -> String {
        self.names.join("/")
    }

    fn child(&self, name: &str) -> Target {
        let mut names = self.names.clone();
        names.push(name.to_string());
        Target {
            dir: self.dir.clone(),
            names,
        }
    }

    /// The last name, if any.
    fn leaf(&self) -> Option<&str> {
        self.names.last().map(String::as_str)
    }

    /// As a base or a read names it.
    pub fn api(&self) -> String {
        let mut s = self.dir.clone();
        for n in &self.names {
            s.push('/');
            s.push_str(n);
        }
        if self.names.is_empty() {
            s.push('/');
        }
        s
    }

    /// `/artifacts/dir/…` for it, each name percent-encoded.
    fn route(&self) -> String {
        let mut s = format!("/artifacts/dir/{}/", encode(&self.dir));
        s.push_str(
            &self
                .names
                .iter()
                .map(|n| encode(n))
                .collect::<Vec<_>>()
                .join("/"),
        );
        s
    }
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.in_space(), self.delegated()) {
            (true, _) => write!(f, "{PIPELINE}/{}", self.space_path()),
            (_, true) => write!(f, "{}:{}", self.dir, self.space_path()),
            _ => write!(f, "{}", self.api()),
        }
    }
}

/// `s` with every byte but unreserved ones and `:` percent-encoded.
fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b':' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// A chunk of a local file: where it is, how long, and its digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chunk {
    pub offset: u64,
    pub len: usize,
    pub digest: String,
}

/// Chunk `reader` at `class` ([`vk_core::cdc`]).
pub fn chunks(reader: impl Read, class: Class) -> Result<Vec<Chunk>> {
    let mut out = Vec::new();
    vk_core::cdc::cut(reader, class, |c| {
        out.push(Chunk {
            offset: c.offset,
            len: c.data.len(),
            digest: c.digest,
        });
        Ok(())
    })?;
    Ok(out)
}

/// The regular file at `path`, opened without waiting: what was put there may be a FIFO.
fn open_regular(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let what = || path.display().to_string();
    let file = std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .with_context(what)?;
    if !file.metadata().with_context(what)?.is_file() {
        bail!("{}: not a regular file", path.display());
    }
    Ok(file)
}

/// A file read from an offset of its own through a descriptor others read too.
struct ReadAt<'a> {
    file: &'a std::fs::File,
    at: u64,
}

impl Read for ReadAt<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::os::unix::fs::FileExt;
        let n = self.file.read_at(buf, self.at)?;
        self.at += n as u64;
        Ok(n)
    }
}

/// Which file a descriptor reads, and what its metadata says of its contents: they changed
/// if this did. A write within the clock tick of the last one that keeps the size escapes it;
/// a chunk read again is checked against its digest besides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stamp {
    file: (u64, u64),
    size: u64,
    mtime: (i64, i64),
}

impl Stamp {
    fn of(file: &std::fs::File) -> std::io::Result<Stamp> {
        use std::os::unix::fs::MetadataExt;
        let m = file.metadata()?;
        Ok(Stamp {
            file: (m.dev(), m.ino()),
            size: m.size(),
            mtime: (m.mtime(), m.mtime_nsec()),
        })
    }
}

/// Of `cuts`, each of a whole file, the one leaving the fewest bytes to upload when the
/// registry lacks `missing`, each distinct chunk counted once: the first, the file's own
/// class, unless another leaves strictly fewer.
fn fewest_missing(cuts: &[Vec<Chunk>], missing: &HashSet<String>) -> usize {
    let lacking = |cut: &Vec<Chunk>| -> u64 {
        let mut seen = HashSet::new();
        cut.iter()
            .filter(|c| missing.contains(&c.digest) && seen.insert(&c.digest))
            .map(|c| c.len as u64)
            .sum()
    };
    let mut best = (0, cuts.first().map_or(0, lacking));
    for (i, cut) in cuts.iter().enumerate().skip(1) {
        let n = lacking(cut);
        if n < best.1 {
            best = (i, n);
        }
    }
    best.0
}

/// Read `c` of `file` into `buf`, refusing bytes that no longer match its digest.
fn read_chunk(file: &std::fs::File, path: &Path, c: &Chunk, buf: &mut [u8]) -> Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, c.offset)
        .with_context(|| path.display().to_string())?;
    if format!("sha256:{}", hex(&Sha256::digest(&*buf))) != c.digest {
        bail!("{} changed while it was put", path.display());
    }
    Ok(())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// What a `put` sent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sent {
    pub files: usize,
    pub chunks: usize,
    /// The chunks uploaded, and their bytes; the others the registry had.
    pub uploaded: usize,
    pub uploaded_bytes: u64,
    pub bytes: u64,
}

/// A refusal from the registry, its answer kept.
#[derive(Debug)]
pub struct Refused {
    pub status: StatusCode,
    pub reason: String,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.status {
            StatusCode::INSUFFICIENT_STORAGE => {
                write!(f, "the registry is out of room: {}", self.reason)
            }
            StatusCode::FORBIDDEN => write!(f, "refused: {}", self.reason),
            StatusCode::NOT_FOUND => write!(f, "no such artifact path"),
            StatusCode::GONE => write!(f, "revoked: {}", self.reason),
            _ => write!(f, "{}", self.reason),
        }
    }
}

impl std::error::Error for Refused {}

fn refused(what: &str, a: &Answer) -> anyhow::Error {
    anyhow::Error::new(Refused {
        status: a.status,
        reason: a.reason(),
    })
    .context(what.to_string())
}

/// A refusal of a probe or completion naming `bases`, which a registry predating bases
/// answers with 400.
fn refused_bases(what: &str, a: &Answer, bases: &[String]) -> anyhow::Error {
    let e = refused(what, a);
    match a.status == StatusCode::BAD_REQUEST && !bases.is_empty() {
        true => e.context(
            "the registry refused a request naming bases; one predating --base refuses them \
             all: copy without --base",
        ),
        false => e,
    }
}

/// What a path is, as a `HEAD` of it says.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Node {
    Dir,
    File {
        size: Option<u64>,
        sha256: Option<String>,
    },
}

/// What a `GET` of a path found.
enum Found {
    /// A directory, and its entries.
    Dir(Vec<Listed>),
    /// A file, its body left unread.
    File,
    Missing,
}

/// One change of a publication batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// A new entry at `path`, from the file or directory `from`.
    Add {
        path: String,
        from: String,
    },
    /// The entry at `path`, new or not, from `from`.
    Replace {
        path: String,
        from: String,
    },
    /// A link at `path`, to `target`, relative to it.
    Link {
        path: String,
        target: String,
    },
    Remove {
        path: String,
    },
}

impl Change {
    /// The changes the words of a command line spell: `add <path> <source>`,
    /// `replace <path> <source>`, `link <path> <target>` and `remove <path>`, in any number.
    pub fn parse(words: &[String]) -> Result<Vec<Change>> {
        let mut changes = Vec::new();
        let mut words = words.iter();
        while let Some(op) = words.next() {
            let mut arg = |what: &str| {
                (words.next().cloned()).with_context(|| format!("{op} takes a path and {what}"))
            };
            changes.push(match op.as_str() {
                "add" => Change::Add {
                    path: arg("a source")?,
                    from: arg("a source")?,
                },
                "replace" => Change::Replace {
                    path: arg("a source")?,
                    from: arg("a source")?,
                },
                "link" => Change::Link {
                    path: arg("a target")?,
                    target: arg("a target")?,
                },
                "remove" => Change::Remove {
                    path: (words.next().cloned()).context("remove takes a path")?,
                },
                other => bail!("{other:?}: a change is add, replace, link or remove"),
            });
        }
        if changes.is_empty() {
            bail!("publish takes at least one change");
        }
        Ok(changes)
    }
}

/// What a publication batch did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Published {
    pub applied: usize,
    /// So already.
    pub unchanged: usize,
    /// Left out: a newer pipeline set the path.
    pub skipped: usize,
}

/// A file to put: where it is, its chunks as they were cut, and where it goes.
struct Plan {
    src: PathBuf,
    /// `src`, opened once: the cuts and the uploads up to the file's completion read it
    /// through this; [`Plan::close`] lets it go, for a batch holds thousands of plans.
    file: std::sync::Mutex<Option<Arc<std::fs::File>>>,
    /// What `file` was when it was opened; the put fails if it changes before the file
    /// completes, and a repair after that reads only the same file, unchanged.
    stamp: Stamp,
    at: Target,
    chunks: Vec<Chunk>,
    /// What the registry lacked of `chunks` when the class was chosen, until the first
    /// completion takes it.
    missing: std::sync::Mutex<Option<HashSet<String>>>,
}

impl Plan {
    /// The file the chunks were cut from: as opened, or opened again for the caller alone if
    /// it was let go, then only if it is the same file, unchanged.
    fn file(&self) -> Result<Arc<std::fs::File>> {
        let held = self.file.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let file = match held {
            Some(f) => f,
            None => Arc::new(open_regular(&self.src)?),
        };
        self.unchanged(&file)?;
        Ok(file)
    }

    /// Let the file go until [`Plan::file`] asks for it again.
    fn close(&self) {
        *self.file.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Fail if `file` is not what the chunks were cut from.
    fn unchanged(&self, file: &std::fs::File) -> Result<()> {
        let now = Stamp::of(file).with_context(|| self.src.display().to_string())?;
        if now != self.stamp {
            bail!("{} changed while it was put", self.src.display());
        }
        Ok(())
    }
}

/// Whether the registry compares files by their bytes, however cut ([`vk_core::cdc`]), as its
/// last probe answered: in [`Artifacts::any_cut`].
const UNASKED: u8 = 0;
const OBJECTS: u8 = 1;
const BYTES: u8 = 2;

/// Where a test stops a put ([`Hooks::reach`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Point {
    /// Cut `n` of a file is about to read it.
    Cutting(usize),
    /// Cut `n` of a file has read it.
    Cut(usize),
    /// A file's chunks are uploaded, its completion not asked for yet.
    Complete,
    /// A pack of `n` chunks is about to be sent.
    Pack(usize),
    /// A chunk is about to be put alone.
    Put,
}

/// What packs the registry takes, as its last probe answered.
#[derive(Default)]
struct Packs {
    /// The longest, 0 for none.
    bytes: AtomicUsize,
    /// The most chunks one carries.
    frames: AtomicUsize,
    /// The registry answered it had no pack route after all: no pack is sent again, by the
    /// job or any view of it.
    gone: Arc<AtomicBool>,
}

impl Packs {
    fn copy(&self) -> Packs {
        Packs {
            bytes: AtomicUsize::new(self.bytes.load(Ordering::Relaxed)),
            frames: AtomicUsize::new(self.frames.load(Ordering::Relaxed)),
            gone: Arc::clone(&self.gone),
        }
    }

    /// The longest pack and its most chunks, if packs are to be sent.
    fn limits(&self) -> Option<(usize, usize)> {
        let bytes = self.bytes.load(Ordering::Relaxed);
        let frames = self.frames.load(Ordering::Relaxed);
        (!self.gone.load(Ordering::Relaxed) && bytes > FRAME_HEAD && frames > 0)
            .then_some((bytes, frames))
    }
}

/// What became of a pack sent.
enum Packed {
    /// Its chunks and their bytes, stored.
    Stored(usize, u64),
    /// The registry answered that it has no pack route.
    Gone,
    /// It did not reach the registry, or no answer came back from it.
    Lost(anyhow::Error),
}

/// What the packs sent so far came to.
#[derive(Default)]
struct Settled {
    /// The first error that is neither of the others.
    failed: Option<anyhow::Error>,
    /// Whether the registry answered that it has no pack route.
    gone: bool,
    /// The first pack lost on the way.
    lost: Option<anyhow::Error>,
}

impl Settled {
    /// Note what became of a pack, counting what it stored in `sent`.
    fn note(&mut self, done: Result<Packed>, sent: &mut Sent) {
        match done {
            Ok(Packed::Stored(count, len)) => {
                sent.uploaded += count;
                sent.uploaded_bytes += len;
            }
            Ok(Packed::Gone) => self.gone = true,
            Ok(Packed::Lost(e)) => {
                self.lost.get_or_insert(e);
            }
            Err(e) => {
                self.failed.get_or_insert(e);
            }
        }
    }

    /// Whether no more pack is to be sent.
    fn stopped(&self) -> bool {
        self.failed.is_some() || self.gone || self.lost.is_some()
    }

    /// The first error that is neither a pack lost nor the route gone; else [`PacksGone`],
    /// which stands for the packs lost on the way too; else the first pack lost.
    fn answer(self) -> Result<()> {
        match self {
            Settled {
                failed: Some(e), ..
            } => Err(e),
            Settled { gone: true, .. } => Err(anyhow::Error::new(PacksGone)),
            Settled { lost: Some(e), .. } => Err(e),
            _ => Ok(()),
        }
    }
}

/// The registry answered that it has no pack route.
#[derive(Debug)]
struct PacksGone;

impl std::fmt::Display for PacksGone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the registry takes no pack")
    }
}

impl std::error::Error for PacksGone {}

/// What a test changes of a put; nothing outside tests.
#[derive(Clone, Default)]
struct Hooks {
    #[cfg(test)]
    at: Option<Arc<dyn Fn(Point) + Send + Sync>>,
    /// The classes a file of a size is cut at, for one far smaller than a boundary.
    #[cfg(test)]
    classes: Option<fn(u64) -> Vec<Class>>,
}

impl Hooks {
    /// The put reached `_p`.
    fn reach(&self, _p: Point) {
        #[cfg(test)]
        if let Some(at) = &self.at {
            at(_p);
        }
    }

    /// [`vk_core::cdc::candidates`].
    fn candidates(&self, size: u64) -> Vec<Class> {
        #[cfg(test)]
        if let Some(classes) = self.classes {
            return classes(size);
        }
        vk_core::cdc::candidates(size)
    }
}

/// The job's artifact space through its registry proxy.
pub struct Artifacts {
    client: Arc<Client>,
    /// The delegation the job was handed ([`DELEGATION_VAR`]), which a view presents
    /// ([`Artifacts::through`]).
    delegation: Option<String>,
    /// Whether this is such a view already.
    view: bool,
    /// The directory its batches change: [`SPACE`], or [`PARENT`] or [`DELEGATED`] for the view
    /// [`Artifacts::through`] gives of `parent/` or `delegated:` paths.
    writes: &'static str,
    /// [`UNASKED`], [`OBJECTS`] or [`BYTES`].
    any_cut: AtomicU8,
    packs: Packs,
    hooks: Hooks,
}

/// What a command names that the job reaches only by presenting something.
#[derive(Clone, Copy, Default)]
struct Needs {
    /// A `parent/` path: only through the share.
    parent: bool,
    /// A `delegated:` path: through the delegation, or not at all.
    delegated: bool,
    /// An `export:` path: the parent pipeline's through a delegation, when the job has one.
    export: bool,
}

impl Needs {
    fn of<'t>(targets: impl IntoIterator<Item = &'t Target>) -> Needs {
        let mut needs = Needs::default();
        for t in targets {
            needs.parent |= t.parent();
            needs.delegated |= t.delegated();
            needs.export |= t.exported();
        }
        needs
    }
}

/// A job's capability path, `/c/<handle>/`, and the full URL if `[dist] url` is set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityUrl {
    pub path: String,
    pub url: Option<String>,
}

impl CapabilityUrl {
    /// Prefix the path with `--origin` or `VK_ARTIFACT_ORIGIN`, in that order.
    /// Otherwise use the registry's full URL or fall back to the path alone.
    pub fn printed(&self, flag: Option<&str>, env: Option<&str>) -> String {
        match (flag.or(env), &self.url) {
            (Some(origin), _) => format!("{}{}", origin.trim_end_matches('/'), self.path),
            (None, Some(url)) => url.clone(),
            (None, None) => self.path.clone(),
        }
    }
}

/// The paths to share, as the API names them. Each must be below `pipeline/`.
fn shared_paths(paths: &[Target]) -> Result<Vec<String>> {
    if let Some(t) = paths.iter().find(|t| !t.in_space() || t.names.is_empty()) {
        bail!("{t}: share takes a path below {PIPELINE}/, not {PIPELINE}/ itself");
    }
    Ok(paths.iter().map(Target::space_path).collect())
}

/// How long a delegation lasts, from `<n>`, `<n>s`, `<n>m`, `<n>h` or `<n>d`, in seconds.
pub fn parse_ttl(s: &str) -> Result<u64> {
    let (digits, unit) = match s.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
        Some((i, _)) => s.split_at(i),
        None => (s, "s"),
    };
    let scale = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => bail!("{s:?}: a duration is <n>s, <n>m, <n>h or <n>d"),
    };
    (digits.parse::<u64>().ok())
        .and_then(|n| n.checked_mul(scale))
        .filter(|n| *n > 0)
        .with_context(|| format!("{s:?}: a duration is <n>s, <n>m, <n>h or <n>d"))
}

/// What a request that creates something says when no answer came: it is not sent again.
const UNSEEN: &str = "the registry gave no answer, and may have done it all the same: nothing \
                      is sent again that would do it twice";

impl Artifacts {
    /// From the job's environment: refused where the node gives the job no space.
    pub fn from_env() -> Result<Artifacts> {
        if std::env::var_os(SPACE_VAR).is_none_or(|v| v.is_empty()) {
            bail!("no artifact space on this node");
        }
        let base = std::env::var(REGISTRY_VAR)
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_REGISTRY.to_string());
        let mut artifacts = Artifacts::new(&base)?;
        if let Some(handle) = std::env::var(DELEGATION_VAR).ok().filter(|v| !v.is_empty()) {
            artifacts = artifacts.with_delegation(&handle)?;
        }
        if let Some(token) = std::env::var(SHARE_VAR).ok().filter(|v| !v.is_empty()) {
            artifacts = artifacts.with_share(&token)?;
        }
        Ok(artifacts)
    }

    /// Through the registry proxy at `base`.
    pub fn new(base: &str) -> Result<Artifacts> {
        Ok(Artifacts {
            client: Arc::new(Client::new(base)?),
            delegation: None,
            view: false,
            writes: SPACE,
            any_cut: AtomicU8::new(UNASKED),
            packs: Packs::default(),
            hooks: Hooks::default(),
        })
    }

    /// With the delegation `handle`, presented for `delegated:` and `export:` paths.
    pub fn with_delegation(mut self, handle: &str) -> Result<Artifacts> {
        if handle.bytes().any(|b| !b.is_ascii_graphic()) {
            bail!("{DELEGATION_VAR} does not hold a delegation");
        }
        self.delegation = Some(handle.to_string());
        Ok(self)
    }

    /// Send the share token `token` with every request. At the first request, the registry
    /// gives the shared files and images to the job's pipeline.
    pub fn with_share(mut self, token: &str) -> Result<Artifacts> {
        if token.bytes().any(|b| !b.is_ascii_graphic()) {
            bail!("{SHARE_VAR} does not hold a share token");
        }
        let client = Arc::get_mut(&mut self.client).context("a client in use already")?;
        client.share = Some(token.to_string());
        Ok(self)
    }

    /// Select a view for `targets`. A `delegated:` path requires a delegation and directs
    /// space writes to the parent pipeline. An `export:` path uses a delegation if present.
    fn through<'t>(&self, targets: impl IntoIterator<Item = &'t Target>) -> Result<Option<Self>> {
        self.presenting(Needs::of(targets))
    }

    /// [`Artifacts::through`], for what a command `needs`.
    fn presenting(&self, needs: Needs) -> Result<Option<Self>> {
        if self.view {
            return Ok(None);
        }
        if needs.parent {
            if needs.delegated {
                bail!("use separate commands for parent/ paths and delegated: paths");
            }
            if self.client.share.is_none() {
                bail!(
                    "a parent/ path needs a share token in {SHARE_VAR}: a job of the parent \
                     pipeline must run `vk-agent share --to child --write pipeline/<path>`, and \
                     the trigger job must pass the token"
                );
            }
            return Ok(Some(Artifacts {
                client: Arc::clone(&self.client),
                delegation: None,
                view: true,
                writes: PARENT,
                any_cut: AtomicU8::new(self.any_cut.load(Ordering::Relaxed)),
                packs: self.packs.copy(),
                hooks: self.hooks.clone(),
            }));
        }
        let delegation = match &self.delegation {
            None if needs.delegated => bail!(
                "a delegated: path needs the delegation its pipeline was handed, in {DELEGATION_VAR}"
            ),
            Some(handle) if needs.delegated || needs.export => Some(handle.as_str()),
            _ => None,
        };
        let Some(delegation) = delegation else {
            return Ok(None);
        };
        Ok(Some(Artifacts {
            client: Arc::new(self.client.presenting(delegation)),
            delegation: None,
            view: true,
            writes: match needs.delegated {
                true => DELEGATED,
                false => SPACE,
            },
            any_cut: AtomicU8::new(self.any_cut.load(Ordering::Relaxed)),
            packs: self.packs.copy(),
            hooks: self.hooks.clone(),
        }))
    }

    /// `/artifacts/dir/…/` for the directory batches change.
    fn batch_route(&self) -> String {
        format!("/artifacts/dir/{}/", self.writes)
    }

    /// For delegations allowing writes or publication, the space's expiry at creation
    /// caps the delegation's lifetime even if later writes extend the space.
    /// Hand the pipelines this one triggers `write`, a path of its space (a trailing `/` for
    /// a directory and all below it), `publish`, publication directories within the job's
    /// own grants, and `read`, exports of this pipeline (`export:<id>`), for `ttl` seconds or
    /// as long as the space lasts, or the exports when it only reads. The handle to pass
    /// them, as [`DELEGATION_VAR`].
    pub async fn delegate(
        &self,
        write: Option<&str>,
        (publish, read): (&[String], &[String]),
        ttl: Option<u64>,
    ) -> Result<String> {
        let write = match write {
            Some(arg) => {
                let t = Target::parse(arg)?;
                if !t.in_space() || t.names.is_empty() {
                    bail!("{arg:?}: --write takes a path below pipeline/");
                }
                let below = if arg.ends_with('/') { "/" } else { "" };
                Some(format!("{}{below}", t.space_path()))
            }
            None => None,
        };
        if write.is_none() && publish.is_empty() && read.is_empty() {
            bail!("a delegation allows --write, --publish or --read");
        }
        let mut ask = serde_json::json!({ "publish": publish });
        if !read.is_empty() {
            // Omit an empty `read` field for older registries.
            ask["read"] = read.into();
        }
        if let Some(write) = write {
            ask["write"] = write.into();
        }
        if let Some(ttl) = ttl {
            ask["ttl"] = ttl.into();
        }
        let a = self
            .client
            .post_json("/artifacts/delegations", &ask, Retry::Refused)
            .await?;
        if a.status != StatusCode::CREATED {
            return Err(refused("creating a delegation", &a));
        }
        match a.json()["delegation"].as_str() {
            Some(handle) => Ok(handle.to_string()),
            None => bail!("the registry's answer names no delegation"),
        }
    }

    /// Revoke `handle` or, for `None`, all delegations this pipeline created.
    /// Return the number still active when revoked.
    pub async fn undelegate(&self, handle: Option<&str>) -> Result<u64> {
        let body = match handle {
            Some(handle) => serde_json::json!({ "delegation": handle }),
            None => serde_json::json!({ "all": true }),
        };
        // Revoking one handle twice is harmless. Retrying a successful bulk revocation
        // after losing its reply could revoke delegations created since.
        let retry = match handle {
            Some(_) => Retry::Always,
            None => Retry::Refused,
        };
        let a = self
            .client
            .post_json("/artifacts/delegations/revoke", &body, retry)
            .await?;
        if a.status != StatusCode::OK {
            return Err(refused("revoking the delegation", &a));
        }
        // A registry predating the count says whether the one named was there.
        let revoked = &a.json()["revoked"];
        Ok(revoked
            .as_u64()
            .unwrap_or_else(|| u64::from(revoked.as_bool() == Some(true))))
    }

    /// Seal `path`, a directory of the pipeline's space, as an export lasting `ttl` seconds,
    /// or 3 days: its ID, which later jobs name `export:<id>/<path>`.
    pub async fn seal(&self, path: &str, ttl: Option<u64>) -> Result<String> {
        let t = Target::parse(path)?;
        if !t.in_space() {
            bail!("{path:?}: seal takes a directory of pipeline/");
        }
        let mut ask = serde_json::json!({ "path": t.space_path() });
        if let Some(ttl) = ttl {
            ask["ttl"] = ttl.into();
        }
        // Never sent again once it may have landed: each one that lands seals an export,
        // which counts against the pipeline's quota until it expires.
        let a = self
            .client
            .post_json("/artifacts/exports", &ask, Retry::Refused)
            .await
            .context(UNSEEN)?;
        if a.status != StatusCode::CREATED {
            return Err(refused("sealing an export", &a));
        }
        match a.json()["export"].as_str() {
            Some(id) => Ok(id.to_string()),
            None => bail!("the registry's answer names no export"),
        }
    }

    /// Publish readable sources to the granted directory `dir` in one batch. The registry
    /// can skip changes if a newer pipeline set an ordered path. A child presents its
    /// delegation to read the parent's exports and publish as the parent where delegated.
    pub async fn publish(&self, dir: &str, changes: &[Change]) -> Result<Published> {
        let to = Target::parse(dir)?;
        if to.in_space() || to.parent() || to.delegated() || to.exported() {
            bail!("{dir:?}: publish takes a publication directory, <root>:<top>/<path>");
        }
        let mut needs = Needs {
            export: true,
            ..Needs::default()
        };
        let mut ops = Vec::with_capacity(changes.len());
        for change in changes {
            let source = |arg: &str| -> Result<String> {
                let t = Target::parse(arg)?;
                (t.source()).with_context(|| {
                    format!(
                        "{arg:?}: a source is pipeline/<path>, export:<id>/<path> or \
                         delegated:<path>"
                    )
                })
            };
            ops.push(match change {
                Change::Add { path, from } | Change::Replace { path, from } => {
                    let t = Target::parse(from)?;
                    needs.delegated |= t.delegated();
                    let op = match change {
                        Change::Add { .. } => "add",
                        _ => "replace",
                    };
                    serde_json::json!({ "op": op, "path": path, "source": source(from)? })
                }
                Change::Link { path, target } => {
                    serde_json::json!({ "op": "link", "path": path, "target": target })
                }
                Change::Remove { path } => serde_json::json!({ "op": "remove", "path": path }),
            });
        }
        fits_one_batch(&ops, MAX_OPS, MAX_BATCH_BODY)?;
        // A `delegated:` source alone has the view write as the parent; a publication batch
        // names its directory itself.
        let view = self.presenting(needs)?;
        let client = &view.as_ref().unwrap_or(self).client;
        let a = client
            .post_json(
                &to.route(),
                &serde_json::json!({ "ops": ops }),
                Retry::Refused,
            )
            .await?;
        if a.status != StatusCode::OK {
            return Err(refused(&format!("publishing to {to}"), &a));
        }
        let json = a.json();
        let outcomes: Vec<&str> = (json["ops"].as_array())
            .map(|ops| ops.iter().filter_map(|o| o.as_str()).collect())
            .unwrap_or_default();
        let count = |what: &[&str]| outcomes.iter().filter(|o| what.contains(o)).count();
        let done = Published {
            applied: count(&["applied"]),
            unchanged: count(&["unchanged"]),
            skipped: count(&["stale", "withheld"]),
        };
        if outcomes.len() != changes.len()
            || done.applied + done.unchanged + done.skipped != changes.len()
        {
            bail!("publishing to {to}: the registry's answer does not say what each change did");
        }
        Ok(done)
    }

    /// Mint a capability URL for `source`, an export or publication directory the job
    /// can read. `ttl` is in seconds and defaults to one hour. A machine without a token
    /// appends the file's path to the full URL or to `/c/<handle>/` under the registry's
    /// address.
    pub async fn url(&self, source: &str, ttl: Option<u64>) -> Result<CapabilityUrl> {
        let t = Target::parse(source)?;
        if t.in_space() || t.parent() || t.delegated() {
            bail!(
                "{source:?}: a URL reads an export or a publication directory: seal the space's \
                 path first"
            );
        }
        if let Some(view) = self.through([&t])? {
            return Box::pin(view.url(source, ttl)).await;
        }
        let mut ask = serde_json::json!({ "source": t.api() });
        if let Some(ttl) = ttl {
            ask["ttl"] = ttl.into();
        }
        // Never sent again once it may have landed: each one that lands mints a URL nobody
        // holds, which reads until it expires.
        let a = self
            .client
            .post_json("/artifacts/capabilities", &ask, Retry::Refused)
            .await
            .context(UNSEEN)?;
        if a.status != StatusCode::CREATED {
            return Err(refused("minting a URL", &a));
        }
        let answer = a.json();
        let Some(path) = answer["path"].as_str() else {
            bail!("the registry's answer names no URL");
        };
        // An earlier registry names the path alone.
        let url = answer["url"].as_str().map(str::to_string);
        Ok(CapabilityUrl {
            path: path.to_string(),
            url,
        })
    }

    /// Revoke the capability URL `url` names, which this job's pipeline minted, or with
    /// `None` every one it minted. How many were still live.
    pub async fn revoke_url(&self, url: Option<&str>) -> Result<u64> {
        let body = match url {
            Some(url) => {
                let handle = (url.split('/'))
                    .find(|part| part.starts_with("vkc_"))
                    .with_context(|| format!("{url:?} holds no capability"))?;
                serde_json::json!({ "capability": handle })
            }
            None => serde_json::json!({ "all": true }),
        };
        // Retrying a single revocation is harmless. Repeating a bulk revocation after
        // a lost reply could revoke URLs minted since.
        let retry = match url {
            Some(_) => Retry::Always,
            None => Retry::Refused,
        };
        let a = self
            .client
            .post_json("/artifacts/capabilities/revoke", &body, retry)
            .await?;
        if a.status != StatusCode::OK {
            return Err(refused("revoking the URL", &a));
        }
        Ok(a.json()["revoked"].as_u64().unwrap_or(0))
    }

    /// Share `paths`, as they are now, with the pipeline that a push of this commit to the
    /// branch `target` starts. Return the token to pass with the push as [`SHARE_VAR`]. `target`
    /// may be `None` if the hub's rules let this job share with one branch only.
    pub async fn share(&self, paths: &[Target], target: Option<&str>) -> Result<String> {
        let mut ask = serde_json::json!({ "paths": shared_paths(paths)? });
        if let Some(target) = target {
            ask["target"] = target.into();
        }
        self.ask_share(&ask).await
    }

    /// Share `paths`, as they are now, with the child pipelines of this pipeline, and let them
    /// write the path `write` of this pipeline, if any. A `/` at the end of `write` makes it a
    /// directory with everything below it. Return the token that the trigger jobs must pass as
    /// [`SHARE_VAR`].
    pub async fn share_with_children(
        &self,
        paths: &[Target],
        write: Option<&str>,
    ) -> Result<String> {
        let mut ask = serde_json::json!({ "paths": shared_paths(paths)?, "children": true });
        if let Some(arg) = write {
            let t = Target::parse(arg)?;
            if !t.in_space() || t.names.is_empty() {
                bail!("{arg:?}: --write takes a path below {PIPELINE}/, not {PIPELINE}/ itself");
            }
            let below = if arg.ends_with('/') { "/" } else { "" };
            ask["write"] = format!("{}{below}", t.space_path()).into();
        }
        self.ask_share(&ask).await
    }

    async fn ask_share(&self, ask: &serde_json::Value) -> Result<String> {
        // Never retry a request that may have succeeded: a retry would make a second share.
        // Nobody could use the first one, whose token was lost, but it would keep its export
        // until it expires.
        let a = self
            .client
            .post_json("/artifacts/shares", ask, Retry::Refused)
            .await
            .context(UNSEEN)?;
        if a.status != StatusCode::CREATED {
            return Err(refused("sharing", &a));
        }
        match a.json()["token"].as_str() {
            Some(token) => Ok(token.to_string()),
            None => bail!("the registry's answer contains no share token"),
        }
    }

    /// Talking to a registry directly with `token`, as tests do.
    #[cfg(test)]
    pub(crate) fn with_token(base: &str, token: &str) -> Result<Artifacts> {
        let mut client = Client::new(base)?;
        client.bearer = Some(token.to_string());
        Ok(Artifacts {
            client: Arc::new(client),
            delegation: None,
            view: false,
            writes: SPACE,
            any_cut: AtomicU8::new(UNASKED),
            packs: Packs::default(),
            hooks: Hooks::default(),
        })
    }

    /// Put a single file at `dest` unless `dest` is a directory or ends in `/`.
    /// Otherwise put each source under its own name inside `dest`. Only files go up.
    /// Empty directories leave no entry, and nested symlinks or special files fail the
    /// upload. Each file replaces its own path and leaves unrelated entries intact.
    ///
    /// Upload and complete files just before each atomic batch of up to [`MAX_OPS`]
    /// operations and [`MAX_BATCH_BODY`] bytes. Upload only chunks missing from both
    /// the pipeline's staging and `bases`.
    pub async fn put(&self, sources: &[PathBuf], dest: &str, bases: &[Target]) -> Result<Sent> {
        let to = Target::parse(dest)?;
        if !to.in_space() && !to.parent() && !to.delegated() {
            bail!(
                "{dest:?}: cp writes only to pipeline/, parent/ and delegated: paths. To write to a \
                 publication directory, use `vk-agent artifact publish`"
            );
        }
        if bases.iter().any(Target::parent) {
            bail!("--base does not take a parent/ path");
        }
        if !to.delegated() && bases.iter().any(Target::delegated) {
            bail!("a delegated: base goes with a delegated: destination");
        }
        // The delegation goes with a delegated: destination only: presented, it would have
        // the job's own space refuse the put.
        let needs = Needs {
            parent: to.parent(),
            delegated: to.delegated(),
            export: false,
        };
        if let Some(view) = self.presenting(needs)? {
            return Box::pin(view.put(sources, dest, bases)).await;
        }
        if bases.len() > MAX_BASES {
            bail!("at most {MAX_BASES} bases");
        }
        let into = dest.ends_with('/')
            || sources.len() > 1
            || to.names.is_empty()
            || sources.iter().any(|s| s.is_dir())
            || self.stat(&to, &mut None).await? == Some(Node::Dir);
        let mut files = Vec::new();
        let mut named: HashMap<String, (&PathBuf, bool)> = HashMap::new();
        for src in sources {
            // Follow symlinks named on the command line. The directory walk rejects them.
            let meta = std::fs::metadata(src).with_context(|| src.display().to_string())?;
            let name = || -> Result<String> {
                let name = src
                    .file_name()
                    .and_then(|n| n.to_str())
                    .with_context(|| format!("{}: no name to put it under", src.display()))?;
                Ok(name.to_string())
            };
            let at = match into {
                true => {
                    let name = name()?;
                    let at = to.child(&name);
                    if let Some((first, dir)) = named.insert(name, (src, meta.is_dir()))
                        && !(dir && meta.is_dir())
                    {
                        return Err(same_name(first.display(), src.display()));
                    }
                    at
                }
                false => to.clone(),
            };
            if meta.is_dir() {
                walk(src, &at, 0, &mut files)?;
            } else if meta.is_file() {
                files.push((src.clone(), at));
            } else {
                bail!("{}: neither a file nor a directory", src.display());
            }
        }
        for (src, at) in &files {
            if at.names.iter().any(|n| n.contains('\\')) {
                bail!(
                    "{}: put as {at}: artifact names cannot contain backslashes",
                    src.display()
                );
            }
        }
        let bases: Vec<String> = bases.iter().map(Target::api).collect();
        let mut sent = Sent::default();
        let paths: Vec<String> = files.iter().map(|(_, at)| at.space_path()).collect();
        let mut files = files.into_iter();
        for size in batches(&paths, MAX_OPS, MAX_BATCH_BODY)? {
            let mut plans = Vec::with_capacity(size);
            let mut ops = Vec::with_capacity(size);
            for (src, at) in files.by_ref().take(size) {
                let plan = self.cut(src, at, &bases).await?;
                let (digest, len) = self.complete(&plan, &bases, &mut sent).await?;
                plan.close();
                ops.push(put_op(&plan.at.space_path(), &digest));
                sent.files += 1;
                sent.chunks += plan.chunks.len();
                sent.bytes += len;
                plans.push((digest, plan));
            }
            self.batch(&ops, &plans, &bases, &mut sent).await?;
        }
        Ok(sent)
    }

    /// `src`'s chunks, to put at `at`. Near a class boundary the file is cut at both
    /// classes, and the cut leaving fewer bytes to upload, given the pipeline's staging and
    /// `bases`, wins: an earlier version on the other side of the boundary still deduplicates.
    /// A registry comparing file objects gets the one cut older agents made ([`cdc::LEGACY`]).
    ///
    /// [`cdc::LEGACY`]: vk_core::cdc::LEGACY
    async fn cut(&self, src: PathBuf, at: Target, bases: &[String]) -> Result<Plan> {
        let any_cut = self.any_cut().await?;
        let hooks = self.hooks.clone();
        let path = src.clone();
        let (file, stamp, cuts) = tokio::task::spawn_blocking(move || {
            let what = || path.display().to_string();
            let file = open_regular(&path)?;
            let stamp = Stamp::of(&file).with_context(what)?;
            let classes = match any_cut {
                true => hooks.candidates(stamp.size),
                false => vec![vk_core::cdc::LEGACY],
            };
            // Each class on a thread of its own, reading the file through the one descriptor
            // from an offset of its own.
            let cuts = std::thread::scope(|s| {
                let cuts: Vec<_> = (classes.into_iter().enumerate())
                    .map(|(n, class)| {
                        let (file, what, hooks) = (&file, &what, &hooks);
                        s.spawn(move || -> Result<Vec<Chunk>> {
                            hooks.reach(Point::Cutting(n));
                            // A byte past the size it had, or one short of it, fails the cut.
                            let from = ReadAt { file, at: 0 }.take(stamp.size.saturating_add(1));
                            let cut =
                                chunks(std::io::BufReader::with_capacity(1 << 20, from), class)
                                    .with_context(what)?;
                            hooks.reach(Point::Cut(n));
                            let len: u64 = cut.iter().map(|c| c.len as u64).sum();
                            if len != stamp.size {
                                bail!("{} changed while it was put", what());
                            }
                            Ok(cut)
                        })
                    })
                    .collect();
                cuts.into_iter()
                    .map(|t| {
                        t.join()
                            .unwrap_or_else(|_| bail!("cutting {} failed", what()))
                    })
                    .collect::<Result<Vec<_>>>()
            })?;
            anyhow::Ok((file, stamp, cuts))
        })
        .await??;
        let (chunks, missing) = match <[_; 1]>::try_from(cuts) {
            Ok([chunks]) => (chunks, None),
            Err(cuts) => {
                let digests: Vec<String> =
                    cuts.iter().flatten().map(|c| c.digest.clone()).collect();
                let missing = self.probe(&digests, bases).await?;
                let best = fewest_missing(&cuts, &missing);
                let chunks = cuts.into_iter().nth(best).unwrap_or_default();
                let own: HashSet<&String> = chunks.iter().map(|c| &c.digest).collect();
                let missing = missing.into_iter().filter(|d| own.contains(d)).collect();
                (chunks, Some(missing))
            }
        };
        if chunks.len() > MAX_FILE_CHUNKS {
            bail!(
                "{}: more than {MAX_FILE_CHUNKS} chunks, larger than the registry takes",
                src.display()
            );
        }
        let plan = Plan {
            src,
            file: std::sync::Mutex::new(Some(Arc::new(file))),
            stamp,
            at,
            chunks,
            missing: std::sync::Mutex::new(missing),
        };
        plan.file()?;
        Ok(plan)
    }

    /// Whether the registry compares files by their bytes, however cut: as its last probe
    /// answered, or a probe of nothing asks.
    async fn any_cut(&self) -> Result<bool> {
        if self.any_cut.load(Ordering::Relaxed) == UNASKED {
            self.probe_part(&[], &[]).await?;
        }
        Ok(self.any_cut.load(Ordering::Relaxed) == BYTES)
    }

    /// Upload what the registry lacks of `plan` and complete it: the file's digest and size.
    /// The first completion takes what the probe that chose the cut found lacking, if one did;
    /// a later one probes again.
    async fn complete(
        &self,
        plan: &Plan,
        bases: &[String],
        sent: &mut Sent,
    ) -> Result<(String, u64)> {
        let digests: Vec<String> = plan.chunks.iter().map(|c| c.digest.clone()).collect();
        let probed = plan
            .missing
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let missing = match probed {
            Some(m) => m,
            None => self.probe(&digests, bases).await?,
        };
        self.send_chunks(plan, &missing, bases, sent).await?;
        self.hooks.reach(Point::Complete);
        let body = chunk_list(&digests, bases);
        let what = || format!("completing {}", plan.src.display());
        for round in 0..=ROUNDS {
            let a = self
                .client
                .post_json("/artifacts/file", &body, Retry::Always)
                .await?;
            match a.status {
                StatusCode::CREATED => {
                    let json = a.json();
                    let digest = json["digest"]
                        .as_str()
                        .context("the registry named no file")?
                        .to_string();
                    // What the chunks were cut from must still be the file, though none
                    // was read again.
                    plan.file()?;
                    return Ok((digest, json["size"].as_u64().unwrap_or_default()));
                }
                StatusCode::CONFLICT if a.json()["missing"].is_array() && round < ROUNDS => {
                    let missing = digest_set(&a.json()["missing"]);
                    self.send_chunks(plan, &missing, bases, sent).await?;
                }
                StatusCode::CONFLICT if a.json()["missing"].is_array() => break,
                _ => return Err(refused_bases(&what(), &a, bases)),
            }
        }
        bail!("{}: chunks kept going missing", plan.src.display())
    }

    /// Which of `digests` neither the pipeline's staging nor `bases` hold.
    async fn probe(&self, digests: &[String], bases: &[String]) -> Result<HashSet<String>> {
        let mut unique: Vec<&String> = Vec::new();
        let mut seen = HashSet::new();
        for d in digests {
            if seen.insert(d) {
                unique.push(d);
            }
        }
        let mut missing = HashSet::new();
        for part in unique.chunks(PROBE_CHUNKS) {
            let present = self.probe_part(part, bases).await?;
            for (d, p) in part.iter().zip(present) {
                if p != serde_json::Value::Bool(true) {
                    missing.insert((*d).clone());
                }
            }
        }
        Ok(missing)
    }

    /// What the registry answers a probe of `part`, one answer for each, noting what it
    /// advertises.
    async fn probe_part(
        &self,
        part: &[&String],
        bases: &[String],
    ) -> Result<Vec<serde_json::Value>> {
        let body = chunk_list(part, bases);
        let a = self
            .client
            .post_json("/artifacts/chunks", &body, Retry::Always)
            .await?;
        if a.status != StatusCode::OK {
            return Err(refused_bases(
                "asking which chunks the registry lacks",
                &a,
                bases,
            ));
        }
        let json = a.json();
        let any_cut = match json["any_cut"] == serde_json::Value::Bool(true) {
            true => BYTES,
            false => OBJECTS,
        };
        self.any_cut.store(any_cut, Ordering::Relaxed);
        let limit = |key: &str| {
            json[key]
                .as_u64()
                .map_or(0, |n| usize::try_from(n).unwrap_or(usize::MAX))
        };
        self.packs.bytes.store(limit("pack"), Ordering::Relaxed);
        self.packs
            .frames
            .store(limit("pack_frames"), Ordering::Relaxed);
        let present = json["present"].as_array().cloned().unwrap_or_default();
        if present.len() != part.len() {
            bail!(
                "the registry answered a probe of {} chunks with {}",
                part.len(),
                present.len()
            );
        }
        Ok(present)
    }

    /// Upload the chunks of `plan` that `missing` names, each once, each checked against its
    /// digest as it is read again: in packs where the registry takes them, alone otherwise
    /// and for a chunk too long for its packs. A registry that turns out to have no pack route
    /// is asked again, with `bases`, which chunks it lacks, and gets those alone.
    async fn send_chunks(
        &self,
        plan: &Plan,
        missing: &HashSet<String>,
        bases: &[String],
        sent: &mut Sent,
    ) -> Result<()> {
        let mut todo = Vec::new();
        let mut seen = HashSet::new();
        for c in &plan.chunks {
            if missing.contains(&c.digest) && seen.insert(&c.digest) {
                todo.push(c.clone());
            }
        }
        if todo.len() < missing.len() {
            bail!(
                "the registry requested chunks absent from {}",
                plan.src.display()
            );
        }
        if todo.is_empty() {
            return Ok(());
        }
        let file = &plan.file()?;
        let limits = self.packs.limits();
        let (packed, mut alone): (Vec<Chunk>, Vec<Chunk>) = todo
            .into_iter()
            .partition(|c| limits.is_some_and(|(max, _)| FRAME_HEAD + c.len <= max));
        if let Some((max, frames)) = limits.filter(|_| !packed.is_empty()) {
            match self
                .send_packs(plan, file, &packed, max, frames, sent)
                .await
            {
                Ok(()) => {}
                Err(e) if e.is::<PacksGone>() => {
                    let digests: Vec<String> = packed.iter().map(|c| c.digest.clone()).collect();
                    let missing = self.probe(&digests, bases).await?;
                    alone.extend(packed.into_iter().filter(|c| missing.contains(&c.digest)));
                }
                Err(e) => return Err(e),
            }
        }
        self.put_chunks(plan, file, alone, sent).await
    }

    /// Send `chunks` of `plan`, read from `file`, in packs of at most `max` bytes and `frames`
    /// chunks, aiming at [`PACK_TARGET`]. Once one fails, those under way finish. The first
    /// error that is neither a pack lost on the way nor the route gone answers; else, if the
    /// registry answered that it has no pack route, [`PacksGone`], which stands for the packs
    /// lost on the way too; else the first pack lost. A route gone is noted for the job and
    /// its views whatever answers.
    async fn send_packs(
        &self,
        plan: &Plan,
        file: &Arc<std::fs::File>,
        chunks: &[Chunk],
        max: usize,
        frames: usize,
        sent: &mut Sent,
    ) -> Result<()> {
        let target = PACK_TARGET.min(max);
        let mut packs: Vec<Vec<Chunk>> = Vec::new();
        let mut len = 0;
        for c in chunks {
            let n = FRAME_HEAD + c.len;
            match packs.last_mut() {
                Some(p) if len + n <= target && p.len() < frames => p.push(c.clone()),
                _ => {
                    len = 0;
                    packs.push(vec![c.clone()]);
                }
            }
            len += n;
        }
        let mut set = tokio::task::JoinSet::new();
        let mut packs = packs.into_iter();
        let mut settled = Settled::default();
        loop {
            while !settled.stopped()
                && !self.packs.gone.load(Ordering::Relaxed)
                && set.len() < UPLOADS
            {
                let Some(pack) = packs.next() else { break };
                self.hooks.reach(Point::Pack(pack.len()));
                let (client, file, path) =
                    (Arc::clone(&self.client), Arc::clone(file), plan.src.clone());
                let gone_now = Arc::clone(&self.packs.gone);
                set.spawn(async move {
                    let count = pack.len();
                    let bytes = tokio::task::spawn_blocking(move || -> Result<Bytes> {
                        let total = pack.iter().map(|c| FRAME_HEAD + c.len).sum();
                        let mut buf = vec![0u8; total];
                        let mut at = 0;
                        for c in &pack {
                            let frame = &mut buf[at..at + FRAME_HEAD + c.len];
                            frame[..4].copy_from_slice(&u32::try_from(c.len)?.to_be_bytes());
                            let raw = c.digest.strip_prefix("sha256:").unwrap_or_default();
                            for (i, b) in frame[4..FRAME_HEAD].iter_mut().enumerate() {
                                let pair = raw.get(2 * i..2 * i + 2).unwrap_or_default();
                                *b = u8::from_str_radix(pair, 16).context("a chunk's digest")?;
                            }
                            read_chunk(&file, &path, c, &mut frame[FRAME_HEAD..])?;
                            at += FRAME_HEAD + c.len;
                        }
                        Ok(Bytes::from(buf))
                    })
                    .await??;
                    let len = (bytes.len() - count * FRAME_HEAD) as u64;
                    // Another pack, or a view of the job, found the route gone meanwhile.
                    if gone_now.load(Ordering::Relaxed) {
                        return Ok(Packed::Gone);
                    }
                    let gone = |s: StatusCode| {
                        matches!(s, StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED)
                    };
                    // Sent again only while no pack has found the route gone.
                    let wanted = Arc::clone(&gone_now);
                    let go = move || !wanted.load(Ordering::Relaxed);
                    let a = client
                        .fetch_while(
                            Method::POST,
                            "/artifacts/pack",
                            Some("application/vnd.virtkit.pack.v1"),
                            None,
                            bytes,
                            Retry::Always,
                            |s, _| !gone(s),
                            &go,
                        )
                        .await;
                    let a = match a {
                        Ok(a) => a,
                        Err(e) if e.is::<http::Stopped>() => return Ok(Packed::Gone),
                        // Lost on the way, unlike an answer the client would not take.
                        Err(e)
                            if e.chain().any(|c| {
                                c.is::<hyper::Error>()
                                    || c.is::<std::io::Error>()
                                    || c.is::<tokio::time::error::Elapsed>()
                            }) =>
                        {
                            return Ok(Packed::Lost(e));
                        }
                        Err(e) => return Err(e),
                    };
                    if gone(a.status) {
                        gone_now.store(true, Ordering::Relaxed);
                        return Ok(Packed::Gone);
                    }
                    // What the guest's proxy answers for a registry it could not reach.
                    let lost = matches!(
                        a.status,
                        StatusCode::BAD_GATEWAY
                            | StatusCode::SERVICE_UNAVAILABLE
                            | StatusCode::GATEWAY_TIMEOUT
                    );
                    if a.status != StatusCode::CREATED {
                        let e = refused("uploading chunks", &a);
                        return if lost { Ok(Packed::Lost(e)) } else { Err(e) };
                    }
                    if a.json()["stored"].as_u64() != Some(count as u64) {
                        bail!("the registry stored a pack of {count} chunks only in part");
                    }
                    anyhow::Ok(Packed::Stored(count, len))
                });
            }
            let Some(done) = set.join_next().await else {
                break;
            };
            settled.note(done.context("a pack upload").and_then(|r| r), sent);
        }
        // Gone for any of them, as another view of the job may have found it: the packs not
        // sent go alone too.
        settled.gone |= self.packs.gone.load(Ordering::Relaxed);
        // Packs lost on the way, and nothing else: a registry without the route may have cut
        // them short rather than answer. A pack of no frame, which it reads whole, tells.
        if settled.failed.is_none() && !settled.gone && settled.lost.is_some() {
            if self.packs_gone().await {
                self.packs.gone.store(true, Ordering::Relaxed);
            }
            settled.gone = self.packs.gone.load(Ordering::Relaxed);
        }
        settled.answer()
    }

    /// Whether the registry answers a pack of no frame that it has no pack route, or another
    /// view of the job found so meanwhile.
    async fn packs_gone(&self) -> bool {
        let gone = Arc::clone(&self.packs.gone);
        let go = move || !gone.load(Ordering::Relaxed);
        let a = self
            .client
            .fetch_while(
                Method::POST,
                "/artifacts/pack",
                Some("application/vnd.virtkit.pack.v1"),
                None,
                Bytes::new(),
                Retry::Always,
                |_, _| false,
                &go,
            )
            .await;
        match a {
            Ok(a) => matches!(
                a.status,
                StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
            ),
            Err(e) => e.is::<http::Stopped>(),
        }
    }

    /// Put each of `chunks` of `plan`, read from `file`, alone.
    async fn put_chunks(
        &self,
        plan: &Plan,
        file: &Arc<std::fs::File>,
        chunks: Vec<Chunk>,
        sent: &mut Sent,
    ) -> Result<()> {
        let src = &plan.src;
        let mut set = tokio::task::JoinSet::new();
        let mut todo = chunks.into_iter();
        loop {
            while set.len() < UPLOADS {
                let Some(c) = todo.next() else { break };
                self.hooks.reach(Point::Put);
                let (client, file, path) = (
                    Arc::clone(&self.client),
                    Arc::clone(file),
                    src.to_path_buf(),
                );
                set.spawn(async move {
                    let digest = c.digest.clone();
                    let bytes = tokio::task::spawn_blocking(move || -> Result<Bytes> {
                        let mut buf = vec![0u8; c.len];
                        read_chunk(&file, &path, &c, &mut buf)?;
                        Ok(Bytes::from(buf))
                    })
                    .await??;
                    let len = bytes.len() as u64;
                    let a = client
                        .call(
                            Method::PUT,
                            &format!("/artifacts/chunks/{digest}"),
                            Some("application/octet-stream"),
                            bytes,
                            Retry::Always,
                        )
                        .await?;
                    if a.status != StatusCode::CREATED {
                        return Err(refused("uploading a chunk", &a));
                    }
                    anyhow::Ok(len)
                });
            }
            let Some(done) = set.join_next().await else {
                break;
            };
            let len = done.context("a chunk upload")??;
            sent.uploaded += 1;
            sent.uploaded_bytes += len;
        }
        Ok(())
    }

    /// Apply `ops` to the space. Before retrying, use `plans` to find the source
    /// files by digest, reupload missing chunks and renew expired completions.
    async fn batch(
        &self,
        ops: &[serde_json::Value],
        plans: &[(String, Plan)],
        bases: &[String],
        sent: &mut Sent,
    ) -> Result<()> {
        let body = serde_json::json!({ "ops": ops });
        for round in 0..=ROUNDS {
            let a = self
                .client
                .post_json(&self.batch_route(), &body, Retry::Refused)
                .await?;
            let json = a.json();
            let repair = a.status == StatusCode::CONFLICT
                && (json["missing"].is_array() || json["incomplete"].is_array());
            match a.status {
                StatusCode::OK => return Ok(()),
                _ if repair && round == ROUNDS => break,
                // A chunk staged long enough ago no longer counts: staged again, from the
                // files it is in.
                _ if repair && json["missing"].is_array() => {
                    let mut left = digest_set(&json["missing"]);
                    for (_, plan) in plans {
                        let here: HashSet<String> = plan
                            .chunks
                            .iter()
                            .filter(|c| left.contains(&c.digest))
                            .map(|c| c.digest.clone())
                            .collect();
                        if here.is_empty() {
                            continue;
                        }
                        // A batch takes only what is staged: bases do not count.
                        self.send_chunks(plan, &here, &[], sent).await?;
                        left.retain(|d| !here.contains(d));
                    }
                    if !left.is_empty() {
                        bail!("the registry requested chunks absent from the source files");
                    }
                }
                // A file completed long enough ago no longer counts: completed again.
                _ if repair => {
                    for digest in digest_set(&json["incomplete"]) {
                        let Some((_, plan)) = plans.iter().find(|(d, _)| *d == digest) else {
                            bail!("the registry named a file {digest} this put did not complete");
                        };
                        let (again, _) = self.complete(plan, bases, sent).await?;
                        if again != digest {
                            bail!("{} changed while it was put", plan.src.display());
                        }
                    }
                }
                _ => return Err(refused("adding to the space", &a)),
            }
        }
        bail!("chunks or completed files kept going missing")
    }

    /// What `t` is, read in the record `pinned` names (pinned to the one it is read in, if
    /// first): `None` when nothing is there.
    async fn stat(&self, t: &Target, pinned: &mut Option<String>) -> Result<Option<Node>> {
        let a = self
            .client
            .call(Method::HEAD, &t.route(), None, Bytes::new(), Retry::Always)
            .await?;
        match a.status {
            StatusCode::NOT_FOUND => return Ok(None),
            StatusCode::OK => {}
            _ => return Err(refused(&t.to_string(), &self.explained(t, a).await)),
        }
        same_record(t, pinned, record(&a.headers).as_deref())?;
        if is_listing(&a.headers) {
            return Ok(Some(Node::Dir));
        }
        let header = |k: &str| {
            a.headers
                .get(k)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        Ok(Some(Node::File {
            size: header("content-length").and_then(|v| v.parse().ok()),
            sha256: header("x-vk-sha256"),
        }))
    }

    /// The answer to a `HEAD` has no body: send a `GET` to read why the registry refused `t`.
    /// Return `a` unless the `GET` fails with the same client error.
    async fn explained(&self, t: &Target, a: Answer) -> Answer {
        if !a.status.is_client_error() {
            return a;
        }
        let status = a.status;
        let again = self
            .client
            .fetch(
                Method::GET,
                &t.route(),
                None,
                None,
                Bytes::new(),
                Retry::Refused,
                |got, _| got == status,
            )
            .await;
        match again {
            Ok(b) if b.status == status => b,
            _ => a,
        }
    }

    /// What a `GET` of `t` finds, read in the record `pinned` names: a directory's entries,
    /// checked to be a listing before any of it is read, or a file, left unread.
    async fn find(&self, t: &Target, pinned: &mut Option<String>) -> Result<Found> {
        let a = self
            .client
            .fetch(
                Method::GET,
                &t.route(),
                None,
                None,
                Bytes::new(),
                Retry::Always,
                |status, headers| status != StatusCode::OK || is_listing(headers),
            )
            .await?;
        match a.status {
            StatusCode::NOT_FOUND => return Ok(Found::Missing),
            StatusCode::OK => {}
            _ => return Err(refused(&t.to_string(), &a)),
        }
        same_record(t, pinned, record(&a.headers).as_deref())?;
        if !is_listing(&a.headers) {
            return Ok(Found::File);
        }
        Ok(Found::Dir(listing(t, &a.body)?))
    }

    /// What `t` holds: a directory's entries, or the file itself as one entry.
    pub async fn ls(&self, t: &Target) -> Result<Vec<Listed>> {
        if let Some(view) = self.through([t])? {
            return Box::pin(view.ls(t)).await;
        }
        let mut pinned = None;
        match self.stat(t, &mut pinned).await? {
            None => bail!("{t}: no such artifact path"),
            Some(Node::Dir) => match self.find(t, &mut pinned).await? {
                Found::Dir(entries) => Ok(entries),
                _ => bail!("{t}: changed while it was read"),
            },
            Some(Node::File { size, sha256 }) => Ok(vec![Listed {
                name: t.leaf().unwrap_or_default().to_string(),
                kind: "file".into(),
                size,
                sha256,
                target: None,
                revoked: false,
            }]),
        }
    }

    /// Copy `sources` to `dest` between the local filesystem and the store ([`Target::named`]).
    /// Return what the upload sent, or `None` for a download. As with Unix `cp`, two sources
    /// with the same last name are refused, unless both are directories, which merge.
    pub async fn cp(
        &self,
        sources: &[String],
        dest: &str,
        bases: &[Target],
    ) -> Result<Option<Sent>> {
        let stored = sources.iter().filter(|s| Target::named(s)).count();
        if Target::named(dest) {
            if stored > 0 {
                bail!(
                    "cp copies local files to pipeline/ or parent/, or files of pipeline/ or parent/ \
                     here: one side must be local. For a local path that starts with pipeline or \
                     parent, write ./pipeline or ./parent"
                );
            }
            let sources: Vec<PathBuf> = sources.iter().map(PathBuf::from).collect();
            return self.put(&sources, dest, bases).await.map(Some);
        }
        if let Some(local) = sources.iter().find(|s| !Target::named(s)) {
            bail!(
                "cp copies local files to pipeline/, or files of pipeline/ here: {local:?} is local, as {dest:?} is"
            );
        }
        if !bases.is_empty() {
            bail!("--base goes with files copied to pipeline/ or parent/");
        }
        let to = Path::new(dest);
        if sources.len() > 1 && !dest.ends_with('/') && !to.is_dir() {
            bail!(
                "{dest}: not a directory, to copy {} sources into",
                sources.len()
            );
        }
        let sources: Vec<Target> =
            (sources.iter().map(|s| Target::parse(s))).collect::<Result<_>>()?;
        let mut named: HashMap<&str, &Target> = HashMap::new();
        for src in &sources {
            let Some(name) = src.leaf() else {
                if sources.len() > 1 {
                    bail!(
                        "{src}: copy {src} with a separate command, not together with other sources"
                    );
                }
                continue;
            };
            if let Some(first) = named.insert(name, src)
                && !(self.is_dir(first).await? && self.is_dir(src).await?)
            {
                return Err(same_name(first, src));
            }
        }
        for src in &sources {
            self.get(src, to).await?;
        }
        Ok(None)
    }

    /// Whether `t` is a directory, or a link to one.
    async fn is_dir(&self, t: &Target) -> Result<bool> {
        if let Some(view) = self.through([t])? {
            return Box::pin(view.is_dir(t)).await;
        }
        Ok(self.stat(t, &mut None).await? == Some(Node::Dir))
    }

    /// The raw listing of the directory `t`, as the registry gives it.
    pub async fn ls_json(&self, t: &Target) -> Result<serde_json::Value> {
        if let Some(view) = self.through([t])? {
            return Box::pin(view.ls_json(t)).await;
        }
        let a = self
            .client
            .fetch(
                Method::GET,
                &t.route(),
                None,
                None,
                Bytes::new(),
                Retry::Always,
                |status, headers| status != StatusCode::OK || is_listing(headers),
            )
            .await?;
        if a.status != StatusCode::OK {
            return Err(refused(&t.to_string(), &a));
        }
        if !is_listing(&a.headers) {
            bail!("{t}: not a directory");
        }
        serde_json::from_slice(&a.body).with_context(|| format!("{t}: the registry's listing"))
    }

    /// Copy `src` into `dest` if it is a directory or ends in `/` (create it then).
    /// Otherwise copy to `dest` itself. Return the number of files written.
    /// The registry resolves links. Skip revoked entries in directory listings.
    /// Never follow local symlinks below `dest`. A symlink in place of a directory
    /// fails the copy. All reads must name the same record or the copy fails,
    /// leaving files already installed in place.
    ///
    /// Stream each file to a sibling scratch file, restarting interrupted transfers.
    /// Sync it and verify its SHA-256 before renaming it into place. Directories
    /// are unsynced, so a guest crash can leave a name absent or pointing to the
    /// old file, never a partial file.
    pub async fn get(&self, src: &Target, dest: &Path) -> Result<usize> {
        if let Some(view) = self.through([src])? {
            return Box::pin(view.get(src, dest)).await;
        }
        let mut pinned = None;
        let Some(node) = self.stat(src, &mut pinned).await? else {
            bail!("{src}: no such artifact path");
        };
        if dest.as_os_str().as_bytes().ends_with(b"/") {
            std::fs::create_dir_all(dest).with_context(|| dest.display().to_string())?;
        }
        // `dest` is the caller's to name, and followed; what goes below it is not.
        let (parent, name): (&Path, Option<&OsStr>) = match dest.is_dir() {
            true => (dest, src.leaf().map(OsStr::new)),
            false => (
                dest.parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new(".")),
                Some(
                    dest.file_name()
                        .with_context(|| format!("{}: names no file to write", dest.display()))?,
                ),
            ),
        };
        let parent = vk_fs::open_dir(parent)?;
        let mut written = 0;
        match (node, name) {
            (Node::Dir, None) => {
                self.get_dir(src, parent, 0, &mut written, &mut pinned)
                    .await?
            }
            (Node::Dir, Some(name)) => {
                let dir = dir_in(parent.as_fd(), name)?;
                self.get_dir(src, dir, 0, &mut written, &mut pinned).await?
            }
            (Node::File { .. }, Some(name)) => {
                self.download(src, parent.as_fd(), name, &mut pinned)
                    .await?;
                written += 1;
            }
            (Node::File { .. }, None) => bail!("{src}: a file, not a directory"),
        }
        Ok(written)
    }

    /// Write the directory `src`'s files into `dir`.
    async fn get_dir(
        &self,
        src: &Target,
        dir: OwnedFd,
        depth: usize,
        written: &mut usize,
        pinned: &mut Option<String>,
    ) -> Result<()> {
        if depth > MAX_DEPTH {
            bail!("{src}: deeper than {MAX_DEPTH} directories, or a link cycle");
        }
        let Found::Dir(entries) = self.find(src, pinned).await? else {
            bail!("{src}: changed while it was read");
        };
        for e in entries {
            if e.revoked {
                eprintln!("vk-agent: skipping {}/{}: revoked", src, e.name);
                continue;
            }
            let child = src.child(&e.name);
            let name = OsStr::new(&e.name);
            // A link may lead to a directory or a file: what a read of it finds says which.
            let is_dir = match e.kind.as_str() {
                "file" => false,
                "dir" => true,
                _ => match self.find(&child, pinned).await? {
                    Found::Dir(_) => true,
                    Found::File => false,
                    Found::Missing => bail!("{child}: a link leading nowhere"),
                },
            };
            if is_dir {
                let sub = dir_in(dir.as_fd(), name)?;
                Box::pin(self.get_dir(&child, sub, depth + 1, written, pinned)).await?;
            } else {
                self.download(&child, dir.as_fd(), name, pinned).await?;
                *written += 1;
            }
        }
        Ok(())
    }

    /// Stream the file `src` to `name` in `dir`, through a scratch name beside it, read in the
    /// record `pinned` names; started over, a few times, when the transfer breaks off.
    async fn download(
        &self,
        src: &Target,
        dir: BorrowedFd<'_>,
        name: &OsStr,
        pinned: &mut Option<String>,
    ) -> Result<()> {
        let mut want: Option<String> = None;
        let mut attempt = 0;
        loop {
            attempt += 1;
            let (resp, _) = self
                .client
                .send(Method::GET, &src.route(), None, Bytes::new(), Retry::Always)
                .await?;
            let (parts, mut body) = resp.into_parts();
            if parts.status != StatusCode::OK || is_listing(&parts.headers) {
                if parts.status == StatusCode::OK {
                    bail!("{src}: changed while it was read: now a directory");
                }
                let b = http_body_util::Limited::new(body, 1 << 20)
                    .collect()
                    .await
                    .map(|b| b.to_bytes())
                    .unwrap_or_default();
                let a = Answer {
                    status: parts.status,
                    headers: parts.headers,
                    body: b,
                };
                return Err(refused(&src.to_string(), &a));
            }
            same_record(src, pinned, record(&parts.headers).as_deref())?;
            let sha = parts
                .headers
                .get("x-vk-sha256")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
                .with_context(|| format!("{src}: the registry named no sha256"))?;
            if want.get_or_insert_with(|| sha.clone()) != &sha {
                bail!("{src}: changed while it was read");
            }
            let (part, file) = scratch(dir, name)?;
            let mut out = tokio::fs::File::from_std(file);
            let mut hash = Sha256::new();
            // Armed only once the scratch file is this call's own.
            let remove = || {
                let _ = vk_fs::remove_file_in(dir, &part);
            };
            let mut broke = None;
            while let Some(frame) = body.frame().await {
                let frame = match frame {
                    Ok(f) => f,
                    Err(e) => {
                        broke = Some(e);
                        break;
                    }
                };
                if let Ok(data) = frame.into_data() {
                    hash.update(&data);
                    // A write's failure surfaces at the flush, if not here.
                    if let Err(e) = out.write_all(&data).await {
                        remove();
                        return Err(e).with_context(|| format!("writing {src}"));
                    }
                }
            }
            if let Some(e) = broke {
                remove();
                if attempt >= http::ATTEMPTS {
                    return Err(e).with_context(|| format!("reading {src}"));
                }
                tokio::time::sleep(std::time::Duration::from_millis(500) * attempt).await;
                continue;
            }
            let installed = async {
                out.flush().await?;
                out.sync_all().await?;
                let got = hex(&hash.finalize());
                if &got != want.as_ref().expect("set above") {
                    bail!(
                        "{src}: received sha256 {got}, the registry names {}",
                        want.as_deref().unwrap_or_default()
                    );
                }
                rename_in(dir, &part, name).with_context(|| format!("installing {src}"))
            }
            .await;
            if installed.is_err() {
                remove();
            }
            return installed;
        }
    }

    /// Remove `paths` from the space in one batch: each a file, a link or an empty
    /// directory, or with `recursive`, a directory and all it holds, read from one version of
    /// the space, the batch landing only if the space is still that version. One already gone
    /// is no error. The operations sent.
    pub async fn rm(&self, paths: &[Target], recursive: bool) -> Result<usize> {
        if let Some(view) = self.through(paths)? {
            return Box::pin(view.rm(paths, recursive)).await;
        }
        let (ops, pinned) = self.rm_ops(paths, recursive).await?;
        self.rm_apply(&ops, pinned.as_deref()).await
    }

    /// The operations of `rm`, and the version of the space they were read from, if any was.
    async fn rm_ops(
        &self,
        paths: &[Target],
        recursive: bool,
    ) -> Result<(Vec<serde_json::Value>, Option<String>)> {
        let mut ops = Vec::new();
        let mut pinned = None;
        for t in paths {
            if t.dir != self.writes {
                bail!(
                    "{t}: use separate rm commands for pipeline/, parent/ and delegated: paths. rm \
                     removes nothing elsewhere"
                );
            }
            if t.names.is_empty() {
                bail!(
                    "rm takes a path below pipeline/, parent/ or delegated:, not pipeline/, parent/ \
                     or delegated: itself"
                );
            }
            if recursive && self.kind(t, &mut pinned).await?.as_deref() == Some("dir") {
                self.below(t, 0, &mut ops, &mut pinned).await?;
            }
            ops.push(serde_json::json!({ "op": "remove", "path": t.space_path() }));
        }
        Ok((ops, pinned))
    }

    /// Send the batch of [`Artifacts::rm_ops`], conditional on `pinned`.
    async fn rm_apply(&self, ops: &[serde_json::Value], pinned: Option<&str>) -> Result<usize> {
        fits_one_batch(ops, MAX_OPS, MAX_BATCH_BODY)?;
        let a = self
            .client
            .post_json_if(
                &self.batch_route(),
                &serde_json::json!({ "ops": ops }),
                pinned,
                Retry::Refused,
            )
            .await?;
        match a.status {
            StatusCode::OK => Ok(ops.len()),
            StatusCode::PRECONDITION_FAILED => {
                bail!("the space changed while rm read it; nothing removed: run it again")
            }
            _ => Err(refused("removing from the space", &a)),
        }
    }

    /// The kind of `t`, a path below the space, as its parent lists it, so a link is a link:
    /// `None` when gone.
    async fn kind(&self, t: &Target, pinned: &mut Option<String>) -> Result<Option<String>> {
        let mut parent = t.clone();
        let Some(leaf) = parent.names.pop() else {
            return Ok(Some("dir".into()));
        };
        let found = match self.find(&parent, pinned).await {
            // If the share or the delegation does not cover the directory above the path, stat the
            // path itself.
            // A link to a directory reads as a directory, but batches refuse removals
            // below a link. Use `rm` without `-r` to remove the link itself.
            Err(e)
                if self.writes != SPACE
                    && (e.downcast_ref::<Refused>())
                        .is_some_and(|r| r.status == StatusCode::FORBIDDEN) =>
            {
                let kind = self.stat(t, pinned).await?.map(|node| match node {
                    Node::Dir => "dir".to_string(),
                    Node::File { .. } => "file".to_string(),
                });
                return Ok(kind);
            }
            found => found?,
        };
        match found {
            Found::Dir(entries) => Ok(entries.into_iter().find(|e| e.name == leaf).map(|e| e.kind)),
            Found::File | Found::Missing => Ok(None),
        }
    }

    /// Remove operations for everything below the directory `t`, deepest first.
    async fn below(
        &self,
        t: &Target,
        depth: usize,
        ops: &mut Vec<serde_json::Value>,
        pinned: &mut Option<String>,
    ) -> Result<()> {
        if depth > MAX_DEPTH {
            bail!("{t}: deeper than {MAX_DEPTH} directories");
        }
        let Found::Dir(entries) = self.find(t, pinned).await? else {
            bail!("{t}: changed while it was read");
        };
        for e in entries {
            let child = t.child(&e.name);
            if e.kind == "dir" {
                Box::pin(self.below(&child, depth + 1, ops, pinned)).await?;
            }
            ops.push(serde_json::json!({ "op": "remove", "path": child.space_path() }));
        }
        Ok(())
    }
}

/// A batch operation replacing `path` in the space with the completed file `digest`.
fn put_op(path: &str, digest: &str) -> serde_json::Value {
    serde_json::json!({ "op": "replace", "path": path, "source": format!("file:{digest}") })
}

/// How many of the files at `paths`, in order, go in each batch: at most `max_ops`, in a
/// body of at most `max_body` bytes.
fn batches(paths: &[String], max_ops: usize, max_body: usize) -> Result<Vec<usize>> {
    // A completed file's digest is as long as any other.
    let digest = format!("sha256:{}", "0".repeat(64));
    let frame = br#"{"ops":[]}"#.len();
    let mut out = Vec::new();
    let (mut count, mut size) = (0, frame);
    for path in paths {
        let op = serde_json::to_vec(&put_op(path, &digest))?.len() + 1;
        if frame + op > max_body {
            bail!("{path}: a name too long for a batch");
        }
        if count == max_ops || size + op > max_body {
            out.push(count);
            (count, size) = (0, frame);
        }
        count += 1;
        size += op;
    }
    if count > 0 {
        out.push(count);
    }
    Ok(out)
}

/// That `ops` fit one batch: at most `max_ops`, in a body of at most `max_body` bytes.
fn fits_one_batch(ops: &[serde_json::Value], max_ops: usize, max_body: usize) -> Result<()> {
    if ops.len() > max_ops {
        bail!(
            "removing {} entries, more than one batch holds ({max_ops}): remove some of what \
             they hold first",
            ops.len()
        );
    }
    let size = serde_json::to_vec(&serde_json::json!({ "ops": ops }))?.len();
    if size > max_body {
        bail!(
            "removing these entries takes a batch of {size} bytes, more than the registry takes \
             ({max_body}): remove some of what they hold first"
        );
    }
    Ok(())
}

/// A probe's or a completion's body; `bases` left out when there are none, as a registry
/// predating them takes no such field.
fn chunk_list<S: AsRef<str>>(chunks: &[S], bases: &[String]) -> serde_json::Value {
    let chunks: Vec<&str> = chunks.iter().map(AsRef::as_ref).collect();
    match bases.is_empty() {
        true => serde_json::json!({ "chunks": chunks }),
        false => serde_json::json!({ "chunks": chunks, "bases": bases }),
    }
}

/// The record a response says it read.
fn record(headers: &hyper::HeaderMap) -> Option<String> {
    headers
        .get(RECORD_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

fn is_listing(headers: &hyper::HeaderMap) -> bool {
    headers
        .get(hyper::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"))
}

fn digest_set(v: &serde_json::Value) -> HashSet<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|d| d.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// The entries of the listing `body` of `t`: an object whose `entries` each have a name that
/// is one name and a kind the registry lists.
fn listing(t: &Target, body: &[u8]) -> Result<Vec<Listed>> {
    let json: serde_json::Value =
        serde_json::from_slice(body).with_context(|| format!("{t}: a listing that is no JSON"))?;
    let Some(entries) = json["entries"].as_array() else {
        bail!("{t}: a listing without entries");
    };
    let mut out = Vec::with_capacity(entries.len());
    let mut names = HashMap::new();
    for e in entries {
        let e = Listed::of(e);
        if e.name.is_empty()
            || e.name == "."
            || e.name == ".."
            || e.name.contains(['/', '\0'])
            || !matches!(e.kind.as_str(), "file" | "dir" | "link")
            || names.insert(e.name.clone(), ()).is_some()
        {
            bail!("{t}: the registry listed {:?} ({:?})", e.name, e.kind);
        }
        out.push(e);
    }
    Ok(out)
}

/// A listed entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    pub name: String,
    pub kind: String,
    pub size: Option<u64>,
    pub sha256: Option<String>,
    pub target: Option<String>,
    pub revoked: bool,
}

impl Listed {
    fn of(e: &serde_json::Value) -> Listed {
        let s = |k: &str| e[k].as_str().map(str::to_string);
        Listed {
            name: s("name").unwrap_or_default(),
            kind: s("kind").unwrap_or_default(),
            size: e["size"].as_u64(),
            sha256: s("sha256"),
            target: s("target"),
            revoked: e["revoked"].as_bool().unwrap_or(false),
        }
    }

    /// One line of `ls`: kind, size, name, and a link's target.
    pub fn line(&self) -> String {
        let size = self.size.map_or("-".to_string(), |s| s.to_string());
        let mut line = format!("{:<4} {:>14} {}", self.kind, size, self.name);
        if self.kind == "dir" {
            line.push('/');
        }
        if let Some(t) = &self.target {
            line.push_str(&format!(" -> {t}"));
        }
        if self.revoked {
            line.push_str(" (revoked)");
        }
        line
    }
}

/// Pin the first record read for `src`. Reject a missing or different record
/// because the reads must all refer to the same version.
fn same_record(src: &Target, pinned: &mut Option<String>, read_in: Option<&str>) -> Result<()> {
    let Some(r) = read_in else {
        bail!("{src}: the registry named no record it was read in");
    };
    match pinned.as_deref() {
        None => {
            *pinned = Some(r.to_string());
            Ok(())
        }
        Some(p) if p == r => Ok(()),
        Some(_) => bail!("{src}: changed while it was read"),
    }
}

/// The refusal of a second source with the first's last name.
fn same_name(first: impl std::fmt::Display, second: impl std::fmt::Display) -> anyhow::Error {
    anyhow::anyhow!(
        "{first} and {second} have the same name, and one would overwrite the other: copy them \
         to separate directories"
    )
}

/// The files below `dir`, each with where it goes under `at`, sorted. Nothing is followed: a
/// symlink or a special file refuses the walk.
fn walk(dir: &Path, at: &Target, depth: usize, out: &mut Vec<(PathBuf, Target)>) -> Result<()> {
    if depth > MAX_DEPTH {
        bail!("{}: deeper than {MAX_DEPTH} directories", dir.display());
    }
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .with_context(|| dir.display().to_string())?
        .collect::<std::io::Result<_>>()
        .with_context(|| dir.display().to_string())?;
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let name = e.file_name();
        let Some(name) = name.to_str() else {
            bail!("{}: a name that is not UTF-8", e.path().display());
        };
        let path = e.path();
        let kind = e.file_type().with_context(|| path.display().to_string())?;
        if kind.is_dir() {
            walk(&path, &at.child(name), depth + 1, out)?;
        } else if kind.is_file() {
            out.push((path, at.child(name)));
        } else if kind.is_symlink() {
            bail!(
                "{}: a symlink; cp takes the files and directories below a directory, not \
                 links",
                path.display()
            );
        } else {
            bail!("{}: neither a file nor a directory", path.display());
        }
    }
    Ok(())
}

/// The directory `name` in `dir`, created if absent; a symlink there is refused, not followed.
fn dir_in(dir: BorrowedFd<'_>, name: &OsStr) -> Result<OwnedFd> {
    match vk_fs::open_dir_in(dir, name) {
        Ok(fd) => Ok(fd),
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            vk_fs::create_dir_in(dir, name, 0o755)
        }
        Err(e) => Err(e.context(format!(
            "{}: not a directory to write into, or a symlink",
            name.to_string_lossy()
        ))),
    }
}

/// A scratch file beside `name` in `dir`, made by this call (`O_EXCL`), never `name` itself:
/// its name, and the file open for writing. A name taken is skipped, left as it is.
fn scratch(dir: BorrowedFd<'_>, name: &OsStr) -> Result<(std::ffi::OsString, std::fs::File)> {
    for n in 0..1024u32 {
        let part = std::ffi::OsString::from(format!(".vk-part-{}-{n}", std::process::id()));
        if part == name {
            continue;
        }
        match vk_fs::create_file_in(dir, &part, 0o644) {
            Ok(f) => return Ok((part, f)),
            Err(e)
                if e.downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::AlreadyExists) => {}
            Err(e) => return Err(e),
        }
    }
    bail!("no free scratch name beside {}", name.to_string_lossy())
}

/// Rename `from` to `to` within `dir`, replacing what `to` names, never following it.
fn rename_in(dir: BorrowedFd<'_>, from: &OsStr, to: &OsStr) -> Result<()> {
    let from = CString::new(from.as_bytes())?;
    let to = CString::new(to.as_bytes())?;
    // SAFETY: the descriptor is live for the borrow and both names are NUL-terminated and
    // outlive the call.
    let rc =
        unsafe { libc::renameat(dir.as_raw_fd(), from.as_ptr(), dir.as_raw_fd(), to.as_ptr()) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
