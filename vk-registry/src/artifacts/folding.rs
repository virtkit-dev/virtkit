//! Folding a file, and unfolding it. This module does the whole change from one form to the other.
//! It builds on [`super::folds`], which changes folds in the store, and on [`super::rebuild`],
//! which runs the engine. Each call works on one file and may be stopped at any point. What a
//! stopped call has stored is reused by the next call, or freed by a gc.

pub(crate) mod background;
pub mod run;

use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::FileExt;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use sha2::{Digest, Sha256};
use vk_core::cdc;

use super::dirs::CURRENT;
use super::files::MAX_CHUNK;
use super::folds::{
    FoldChange, FoldRefused, NotDurable, damaged_chunk, smallest, sync_absence, tag_at,
    unread_chunk,
};
use super::objects::fold::{self, Engine, Span};
use super::objects::{Chunk, FileInfo, MANIFEST, ObjectRef};
use super::rebuild::copies::{NoRoom, Room, is_full};
use super::rebuild::decompose::{self, Sizes};
use super::rebuild::worker::{Failed, Limits, OverLimit, Stopped, TooLong, Until};
use super::rebuild::{self, sound_blob};
use super::{Artifacts, BLOCK, NoSpare, durable};
use crate::digest_hex;

/// The size class at which leaves are cut. The class does not depend on the length of the file, so
/// that two versions on either side of a class boundary still share their blobs.
const LEAVES: cdc::Class = cdc::CLASSES[0];

/// The largest file that is folded, in bytes. The child process that takes a file apart holds the
/// whole file and its decompressed content in memory, which [`TAKING_APART`] limits.
pub const LARGEST: u64 = 256 << 20;

/// What the child that takes a file apart may use.
const TAKING_APART: Limits = Limits {
    wall: Duration::from_secs(600),
    cpu: 600,
    memory: 4 << 30,
};

/// A fold may add to the store at most this percentage of what it lets a gc free.
const WORTH: u64 = 80;

/// What folding a file changes, in bytes allocated on disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gain {
    /// What the fold adds to the store. Blobs that are already stored do not count, even if only
    /// the next gc would have freed them, such as those of an earlier try.
    pub added: u64,
    /// The most a gc may free: the file's chunks that the fold does not use. The gc frees less if
    /// other files need some of these chunks. A chunk that two folded files share counts for both.
    pub frees: u64,
}

impl Gain {
    fn is_worth(&self) -> bool {
        self.added.saturating_mul(100) <= self.frees.saturating_mul(WORTH)
    }
}

/// Why a file was left as it was.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Left {
    // Reasons that another try with this release is not expected to change.
    Folded,
    Revoked,
    Small,
    Large,
    /// Neither a ZIP nor a gzip file.
    Format,
    /// The file holds no compressed stream that can be opened.
    Nothing,
    /// The engine cannot take the file apart, or cannot rebuild it within the limits.
    Unfit(String),
    /// Taking the file apart, or rebuilding it, takes more time than allowed. A busy machine may be
    /// the cause, but another try is likely to fail in the same way.
    Slow,
    NotWorth(Gain),
    // Temporary reasons.
    Busy,
    Full,
    /// Folding the file in the background would take room that is kept for others.
    NoSpare(NoSpare),
    /// The disk has too little free space for a temporary file.
    NoRoom,
    /// Readers need the room that is kept for the temporary copies of files.
    Readers,
    HandingOver,
    Stopped,
    /// The time given by the caller is up.
    TooLong,
    /// Something killed the child process, as a machine short of memory may do. A child that runs
    /// out of CPU time is [`Left::Slow`] instead, and one that runs out of address space is
    /// [`Left::Unfit`].
    Killed,
}

impl Left {
    /// Whether the caller should try again: the reason is temporary, and nothing in the file
    /// prevents the work.
    pub fn may_pass(&self) -> bool {
        match self {
            Left::Folded
            | Left::Revoked
            | Left::Small
            | Left::Large
            | Left::Format
            | Left::Nothing
            | Left::Unfit(_)
            | Left::Slow
            | Left::NotWorth(_) => false,
            Left::Busy
            | Left::Full
            | Left::NoSpare(_)
            | Left::NoRoom
            | Left::Readers
            | Left::HandingOver
            | Left::Stopped
            | Left::TooLong
            | Left::Killed => true,
        }
    }
}

impl std::fmt::Display for Left {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Left::Folded => "the file is already folded",
            Left::Revoked => "the file is revoked",
            Left::Small => "the file is too small to be folded: only files over 1 MiB are folded",
            Left::Large => "the file is too large to be folded: the limit is 256 MiB",
            Left::Format => "the file does not start like a ZIP or a gzip file",
            Left::Nothing => "nothing in the file can be decompressed",
            Left::Unfit(why) => {
                return write!(f, "the file cannot be taken apart or rebuilt: {why}");
            }
            Left::Slow => "the file takes too long to take apart or to rebuild",
            Left::NotWorth(_) => "folding the file would not save enough space",
            Left::Busy => "the store is busy",
            Left::Full => "the store has too little room left under its cap",
            Left::NoSpare(why) => return why.fmt(f),
            Left::NoRoom => "there is too little disk space to work on the file now",
            Left::Readers => "readers need all the room for temporary files now",
            Left::HandingOver => "the registry is restarting",
            Left::Stopped => "the work on the file was stopped",
            Left::TooLong => "the work on the file did not end in the time allowed",
            Left::Killed => {
                "a process that worked on the file was killed, perhaps because the machine is \
                 short of memory"
            }
        })
    }
}

impl std::error::Error for Left {}

/// The error for the refusal `r`.
fn refused(r: FoldRefused) -> anyhow::Error {
    let left = match r {
        FoldRefused::Busy => Left::Busy,
        FoldRefused::Full => Left::Full,
        FoldRefused::NoSpare(why) => Left::NoSpare(why),
        FoldRefused::HandingOver => Left::HandingOver,
        FoldRefused::Revoked => Left::Revoked,
        FoldRefused::Small => Left::Small,
        FoldRefused::Folded => Left::Folded,
        FoldRefused::Missing(digest) => {
            return anyhow!(
                "the blob {digest}, which this change needs, is missing from the store, or damaged"
            );
        }
    };
    left.into()
}

/// The parts of a file taken apart. The temporary file `file` holds the recipe blob, which says how
/// to make the original file again, then the leaves, which are its decompressed content.
struct Apart {
    sizes: Sizes,
    file: File,
    _room: Arc<Room>,
}

/// A blob to store, and its position in the file it is read from: [`Apart::file`] when folding, the
/// rebuilt file when unfolding.
struct Planned {
    chunk: Chunk,
    at: u64,
}

impl Planned {
    fn hex(&self) -> Result<&str> {
        digest_hex(&self.chunk.digest).context("a blob's digest")
    }

    fn read(&self, from: &File) -> Result<Vec<u8>> {
        let mut raw = vec![0; usize::try_from(self.chunk.size)?];
        let read = from.read_exact_at(&mut raw, self.at);
        read.context("reading back a temporary file")?;
        Ok(raw)
    }
}

/// The lengths of the pieces that are cut into blobs separately. Each leaf at least as long as the
/// smallest blob is a piece, and so are the smaller leaves between two such leaves, taken together.
/// So two versions of an archive share their members of at least that length, even if the members
/// are in another order. Small members that follow each other are cut together, so that they do not
/// take one blob each.
fn pieces(leaves: &[u64]) -> Vec<u64> {
    let mut pieces = Vec::new();
    let mut small = 0u64;
    for &leaf in leaves {
        if leaf < LEAVES.min as u64 {
            small = small.saturating_add(leaf);
            continue;
        }
        pieces.extend((small > 0).then_some(small));
        pieces.push(leaf);
        small = 0;
    }
    pieces.extend((small > 0).then_some(small));
    pieces
}

/// Plan a fold that makes the whole file `info` from a single span. Returns that span and the blobs
/// it needs, each listed once.
fn plan(apart: &Apart, info: &FileInfo, until: &Until<'_>) -> Result<(Span, Vec<Planned>)> {
    let unfit = |e: anyhow::Error| Left::Unfit(format!("{e:#}"));
    let of_recipe = usize::try_from(apart.sizes.recipe)?;
    let mut blob = vec![0; of_recipe];
    (apart.file.read_exact_at(&mut blob, 0)).context("reading the parts of a file taken apart")?;
    let recipe = Chunk {
        digest: format!("sha256:{}", crate::sha256_hex_raw(&blob)),
        size: apart.sizes.recipe,
    };
    let mut blobs = vec![Planned {
        chunk: recipe.clone(),
        at: 0,
    }];
    let (lengths, _) = fold::split_recipe(&blob).map_err(unfit)?;
    // Checked before the lengths are used, because the child may announce millions of leaves.
    let total = lengths.iter().try_fold(0u64, |sum, l| sum.checked_add(*l));
    if total != Some(apart.sizes.leaves) {
        return Err(unfit(anyhow!(
            "the lengths of the leaves do not add up to {} bytes, the size that the child \
             announced",
            apart.sizes.leaves
        ))
        .into());
    }
    let mut from = &apart.file;
    let mut at = apart.sizes.recipe;
    from.seek(SeekFrom::Start(at))?;
    let mut leaves = Vec::new();
    for length in pieces(&lengths) {
        cdc::cut(from.take(length), LEAVES, |c| {
            until.left()?;
            let chunk = Chunk {
                digest: c.digest,
                size: c.data.len() as u64,
            };
            leaves.push(chunk.clone());
            blobs.push(Planned {
                chunk,
                at: at + c.offset,
            });
            Ok(())
        })?;
        at = at.saturating_add(length);
    }
    fold::parse_recipe(&blob, &leaves).map_err(unfit)?;
    let mut seen = HashSet::new();
    blobs.retain(|b| seen.insert(b.chunk.digest.clone()));
    let span = Span::Folded {
        recipe,
        engine: Engine::current(),
        leaves,
        output: info.clone(),
    };
    Ok((span, blobs))
}

/// For whom a file is folded.
enum For<'a> {
    /// Somebody asked for the fold.
    Asker,
    /// Somebody asked what the fold would change: nothing is stored. The set holds the hex digests
    /// of the blobs that the folds planned before this one would have stored. This fold adds the
    /// digests of its own blobs to the set.
    Plan(&'a mut HashSet<String>),
    /// Nobody asked for the fold: it leaves others more room. The function is called right before
    /// the first child starts.
    Background(&'a mut dyn FnMut() -> Result<()>),
}

impl Artifacts {
    /// Fold the file object `file`. Returns what changed, or why the file was left as it was. The
    /// fold is published only after the file has been rebuilt from the stored blobs and checked.
    /// The file's own chunks stay in the store until a gc.
    pub fn fold_file(
        &self,
        file: &str,
        until: &Until<'_>,
    ) -> Result<std::result::Result<Gain, Left>> {
        self.told(until, |until| self.try_fold(file, until, For::Asker))
    }

    /// [`Artifacts::fold_file`] as background work, with nobody waiting for the fold. The fold
    /// leaves a margin of the store's cap and of the disk to others. Background folds add a limited
    /// amount between two gcs, and evict no rebuilt file that was asked for recently. `begins` is
    /// called right before the first child starts. If `begins` fails, no child starts. `begins` is
    /// not called for a file that is refused before a child is needed.
    pub fn fold_in_background(
        &self,
        file: &str,
        until: &Until<'_>,
        begins: &mut dyn FnMut() -> Result<()>,
    ) -> Result<std::result::Result<Gain, Left>> {
        self.told(until, |until| {
            self.try_fold(file, until, For::Background(begins))
        })
    }

    /// What [`Artifacts::fold_file`] would change, without storing any blob. `planned` holds the
    /// hex digests of the blobs that the folds planned earlier would have stored, which count as
    /// stored. The blobs that this fold would store are added to `planned`.
    pub fn plan_fold(
        &self,
        file: &str,
        until: &Until<'_>,
        planned: &mut HashSet<String>,
    ) -> Result<std::result::Result<Gain, Left>> {
        self.told(until, |until| {
            self.try_fold(file, until, For::Plan(planned))
        })
    }

    /// Remove the fold of the file object `file`, whether the file is revoked or not. If a gc freed
    /// some of the file's chunks, they are put back first. Returns how many bytes that added to the
    /// store, or why the fold was not removed. Returns `None` if the file had no fold.
    pub fn unfold_file(
        &self,
        file: &str,
        until: &Until<'_>,
    ) -> Result<std::result::Result<Option<u64>, Left>> {
        self.told(until, |until| self.try_unfold(file, until))
    }

    /// Call `work` with an `until` that also ends when the registry hands over. An error that says
    /// why the file was left becomes a [`Left`]. Any other error is returned unchanged.
    fn told<T>(
        &self,
        until: &Until<'_>,
        work: impl FnOnce(&Until<'_>) -> Result<T>,
    ) -> Result<std::result::Result<T, Left>> {
        let e = match work(&Until {
            deadline: until.deadline,
            stop: &|| (until.stop)() || self.handing_over(),
        }) {
            Ok(done) => return Ok(Ok(done)),
            Err(e) => e,
        };
        Ok(Err(if let Some(left) = e.downcast_ref::<Left>() {
            left.clone()
        } else if e.is::<Stopped>() {
            // Only the caller or a hand-over stops the work. Ask the caller, because the hand-over
            // may have been given up by now.
            match (until.stop)() {
                true => Left::Stopped,
                false => Left::HandingOver,
            }
        } else if e.is::<TooLong>() {
            Left::TooLong
        } else if e.is::<OverLimit>() {
            Left::Slow
        } else if let Some(lack) = e.downcast_ref::<NoRoom>() {
            match lack {
                NoRoom::Copies => Left::Readers,
                NoRoom::Filesystem => Left::NoRoom,
            }
        } else if is_full(&e) && !e.is::<NotDurable>() {
            eprintln!("vk-registry: artifacts: no disk space to fold or unfold a file: {e:#}");
            Left::NoRoom
        } else if let Some(failed) = e.downcast_ref::<Failed>() {
            match failed.killed {
                true => Left::Killed,
                false => Left::Unfit(failed.why.clone()),
            }
        } else {
            return Err(e);
        }))
    }

    fn try_fold(&self, file: &str, until: &Until<'_>, whom: For<'_>) -> Result<Gain> {
        self.may_fold(file)?;
        let change = self.change_fold(file)?;
        let mut change = change.context("the file is missing from the store, or damaged")?;
        // Checked again now that the file's chunks are leased: a file without a fold has all its
        // chunks in the store, and the lease keeps them there.
        if self.settle_fold(file)? {
            return Err(Left::Folded.into());
        }
        let (planned, begins) = match whom {
            For::Asker => (None, None),
            For::Plan(planned) => (Some(planned), None),
            For::Background(begins) => (None, Some(begins)),
        };
        change.background = begins.is_some();
        let apart = self.take_apart(&change, until, begins)?;
        let (span, blobs) = plan(&apart, change.info(), until)?;
        let spans = vec![span];

        let lacks = self.lacking(&mut change, &blobs, planned.as_deref())?;
        let (mut added, mut need) = (0, 0);
        for b in &lacks {
            until.left()?;
            let raw = b.read(&apart.file)?;
            let (_, bytes, held) = self.stored_form(b.hex()?, &raw)?;
            added += Self::blocks(bytes.len() as u64);
            need += held;
        }
        let (_, objects) = change.fold_of_spans(spans.clone())?;
        need += self.needed(&objects);
        for o in &objects {
            let hex = digest_hex(&o.digest).context("an object's digest")?;
            if self.store.locate_blob(hex)?.is_none() {
                added += Self::blocks(o.bytes.len() as u64);
            }
        }
        let frees = self.freed_by(change.chunks(), &blobs)?;
        let gain = Gain { added, frees };
        if !gain.is_worth() {
            return Err(Left::NotWorth(gain).into());
        }
        if let Some(planned) = planned {
            for b in lacks {
                planned.insert(b.hex()?.to_string());
            }
            return Ok(gain);
        }

        change.reserve(need)?.map_err(refused)?;
        for b in lacks {
            until.left()?;
            let stored = change.put(&b.read(&apart.file)?)?.map_err(refused)?;
            ensure!(
                stored == b.chunk,
                "the parts of a file taken apart changed on disk"
            );
        }
        // Dropping the parts gives their disk room back, for the rebuild to use.
        drop(apart);
        change.check_rebuild(&spans, until)?;
        let published = change.publish(spans, &|| until.left().is_ok())?;
        published.map_err(|r| waited(r, until))?;
        Ok(gain)
    }

    /// Refuse the file `file` if that can be decided without reading the whole file.
    fn may_fold(&self, file: &str) -> Result<()> {
        let hex = digest_hex(file).with_context(|| format!("{file:?} is not a sha256 digest"))?;
        if self.settle_fold(file)? {
            return Err(Left::Folded.into());
        }
        let stored = {
            let _shared = self.store.lock_shared()?;
            self.store.stored_file(hex)?
        };
        let stored = stored.map_err(|why| anyhow!("the file cannot be read: {why}"))?;
        if self.revocations()?.revoked(&stored.info.sha256) {
            return Err(Left::Revoked.into());
        }
        if stored.info.size <= smallest() {
            return Err(Left::Small.into());
        }
        if stored.info.size > LARGEST {
            return Err(Left::Large.into());
        }
        let first = stored.chunks.first().context("a file with no chunk")?;
        // If the first chunk is gone, the caller either finds the fold that let a gc free the
        // chunk, or fails to read the chunk.
        let hex = digest_hex(&first.digest).context("a chunk's digest")?;
        match self.store.read_blob_capped(hex, MAX_CHUNK)? {
            Some(b) if !b.starts_with(b"PK\x03\x04") && !b.starts_with(b"\x1f\x8b") => {
                Err(Left::Format.into())
            }
            _ => Ok(()),
        }
    }

    /// Whether the file object `file` has a fold. If there is a fold, its tag is made durable:
    /// whoever published the fold may have stopped before the tag was synced.
    fn settle_fold(&self, file: &str) -> Result<bool> {
        let tag = (self.store).tag_path(&fold::repository(file)?, CURRENT);
        let there = tag_at(&tag)?.is_some();
        if !there {
            return Ok(false);
        }
        match durable::place(&tag).and_then(|at| durable::sync_existing(&at)) {
            Ok(()) => Ok(true),
            // The file was unfolded meanwhile.
            Err(_) if tag_at(&tag)?.is_none() => Ok(false),
            Err(e) => Err(e.context(NotDurable)),
        }
    }

    /// Have a child take the file of `change` apart, and check that the bytes sent to the child are
    /// those of that file. `begins` is called right before the child starts. If `begins` fails, the
    /// child does not start.
    fn take_apart(
        &self,
        change: &FoldChange<'_>,
        until: &Until<'_>,
        begins: Option<&mut dyn FnMut() -> Result<()>>,
    ) -> Result<Apart> {
        let turn = self.copies.turn(until)?;
        if let Some(begins) = begins {
            begins()?;
        }
        let mut chunks = change.chunks().iter();
        let mut whole = Some(Sha256::new());
        let mut next = || -> Result<Option<Vec<u8>>> {
            if let Some(c) = chunks.next() {
                let bytes = sound_blob(&self.store, c, MAX_CHUNK as u64)?;
                if let Some(whole) = &mut whole {
                    whole.update(&bytes);
                }
                return Ok(Some(bytes));
            }
            if let Some(whole) = whole.take() {
                let sha256 = crate::hex_of(&whole.finalize());
                ensure!(
                    sha256 == change.info().sha256,
                    "the file's chunks make a file of sha256 {sha256}, \
                     which is not the file's sha256"
                );
            }
            Ok(None)
        };
        let mut made = None;
        let mut open = |sizes: Sizes| -> Result<File> {
            let room = turn.room(sizes.total(), self.store.root.as_ref(), change.background)?;
            let file = rebuild::private_file(&self.store)?;
            let to = file.try_clone()?;
            made = Some((file, room));
            Ok(to)
        };
        let sizes = turn.bounded(&TAKING_APART, until, |until| {
            let size = change.info().size;
            decompose::run(
                turn.taker(),
                &TAKING_APART,
                until,
                size,
                &mut next,
                &mut open,
            )
        })?;
        match (sizes, made) {
            (Some(sizes), Some((file, room))) => {
                room.made();
                Ok(Apart {
                    sizes,
                    file,
                    _room: room,
                })
            }
            _ => Err(Left::Nothing.into()),
        }
    }

    /// Lease `blobs` for `change`, and return the blobs that the store does not hold. The blobs in
    /// `planned` are left out of the result.
    fn lacking<'b>(
        &self,
        change: &mut FoldChange<'_>,
        blobs: &'b [Planned],
        planned: Option<&HashSet<String>>,
    ) -> Result<Vec<&'b Planned>> {
        let mut hexes = Vec::with_capacity(blobs.len());
        for b in blobs {
            hexes.push(b.hex()?.to_string());
        }
        let shared = self.store.lock_shared()?;
        change.hold(&shared, &hexes)?;
        let mut lacks = Vec::new();
        for (b, hex) in blobs.iter().zip(&hexes) {
            if planned.is_none_or(|p| !p.contains(hex)) && self.store.locate_blob(hex)?.is_none() {
                lacks.push(b);
            }
        }
        Ok(lacks)
    }

    /// The disk space that `chunks` take, without the chunks that are also in `blobs`. A chunk
    /// listed several times counts once.
    fn freed_by(&self, chunks: &[Chunk], blobs: &[Planned]) -> Result<u64> {
        let mut kept: HashSet<&str> = blobs.iter().map(|b| b.chunk.digest.as_str()).collect();
        let mut bytes = 0;
        for c in chunks {
            if kept.insert(&c.digest) {
                let hex = digest_hex(&c.digest).context("a chunk's digest")?;
                if let Some((blob, _)) = self.store.locate_blob(hex)? {
                    bytes += crate::disk_bytes(&blob.at()?);
                }
            }
        }
        Ok(bytes)
    }

    /// About what a blob stored in `len` bytes takes on disk. A filesystem may announce blocks that
    /// are much larger than what it allocates, so its block size is not used here.
    fn blocks(len: u64) -> u64 {
        len.next_multiple_of(BLOCK)
    }

    /// Whether the file object `file` has no fold. If there is no fold, its absence is made
    /// durable: a crash may have come after the fold's tag was removed and before that was synced.
    fn settle_unfolded(&self, file: &str) -> Result<bool> {
        let tag = (self.store).tag_path(&fold::repository(file)?, CURRENT);
        if tag_at(&tag)?.is_some() {
            return Ok(false);
        }
        sync_absence(&tag)?;
        Ok(true)
    }

    fn try_unfold(&self, file: &str, until: &Until<'_>) -> Result<Option<u64>> {
        // Checked before the file is read, because the file may be large, or damaged.
        if self.settle_unfolded(file)? {
            return Ok(None);
        }
        // The gc of an older release removes a file that nothing refers to any more, but leaves
        // the fold of that file.
        let change = self.change_fold(file)?;
        let mut change = change.context(
            "the file is missing from the store, or damaged; if the file is no longer published, \
             run a gc: the gc removes the fold",
        )?;
        let patient = || until.left().is_ok();
        // `remove` checks every chunk of the file. If all the chunks are there, the fold is not
        // needed, so it does not matter if the fold is damaged.
        match change.remove(&patient)? {
            Ok(removed) => return Ok(removed.then_some(0)),
            Err(FoldRefused::Missing(_)) => {}
            Err(r) => return Err(waited(r, until)),
        }
        let mut lacks = HashSet::new();
        let mut need = 0;
        for c in change.chunks() {
            let hex = digest_hex(&c.digest).context("a chunk's digest")?;
            match (self.store.blob_len(hex)).map_err(|e| unread_chunk(e, &c.digest))? {
                Some(len) if len == c.size => {}
                // Storing the chunk again would keep the damaged blob, which has the same name.
                Some(_) => return Err(damaged_chunk(&c.digest)),
                None if lacks.insert(c.digest.clone()) => need += self.allocation(c.size),
                None => {}
            }
        }
        // Reserved before the rebuild, so that a full store is reported at once.
        change.reserve(need)?.map_err(refused)?;
        let object = ObjectRef {
            media_type: MANIFEST.into(),
            digest: file.into(),
            size: 0,
        };
        let fold = self.fold_of(&object)?;
        let fold = fold.map_err(|why| anyhow!("the file cannot be rebuilt: {why}"))?;
        let Some(fold) = fold else {
            // Somebody else unfolded the file meanwhile, so its chunks are stored.
            let removed = change.remove(&patient)?.map_err(|r| waited(r, until))?;
            return Ok(removed.then_some(0));
        };
        let (to, _room) = {
            let turn = self.copies.turn(until)?;
            let room = turn.room(fold.info.size, self.store.root.as_ref(), false)?;
            let to = rebuild::private_file(&self.store)?;
            let limits = *turn.limits();
            turn.bounded(&limits, until, |until| {
                rebuild::rebuild(&self.store, &fold, &to, turn.program(), &limits, until)
            })?;
            room.made();
            (to, room)
        };
        let (mut at, mut added) = (0, 0);
        for c in change.chunks().to_vec() {
            until.left()?;
            let from = at;
            at += c.size;
            if !lacks.remove(&c.digest) {
                continue;
            }
            let chunk = Planned { chunk: c, at: from };
            let raw = chunk.read(&to)?;
            // The rebuilt file was checked as a whole. If a chunk differs here, the file object is
            // wrong.
            ensure!(
                format!("sha256:{}", crate::sha256_hex_raw(&raw)) == chunk.chunk.digest,
                "the rebuilt file does not contain the chunk {} that the file object lists",
                chunk.chunk.digest
            );
            change.put(&raw)?.map_err(refused)?;
            if let Some((blob, _)) = self.store.locate_blob(chunk.hex()?)? {
                added += crate::disk_bytes(&blob.at()?);
            }
        }
        let removed = change.remove(&patient)?;
        removed.map_err(|r| waited(r, until))?;
        Ok(Some(added))
    }
}

/// The error for the refusal `r`. If `r` is [`FoldRefused::Busy`] because `until` ended the wait,
/// the error says why `until` ended: the work was stopped, or its time is up.
fn waited(r: FoldRefused, until: &Until<'_>) -> anyhow::Error {
    match until.left() {
        Err(e) if r == FoldRefused::Busy => e,
        _ => refused(r),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::time::Instant;

    use super::super::dirs::tests::open;
    use super::super::durable::log;
    use super::super::folds::tests::{
        BEFORE_FOLD, FOLD_SMALL, blobs_of_fold, chunks_of, fold, gc, has, published_as, store_cut,
        tag,
    };
    use super::super::import::sums::MAX_SUMS;
    use super::super::objects;
    use super::super::rebuild::tests::{gzip, words, zip};
    use super::super::rebuild::worker::tests::{patiently, program};
    use super::*;
    use crate::GC_LOCK;

    /// The largest chunk of the test files, in bytes.
    const CHUNK: usize = 60_000;

    /// A ZIP file that holds the same content four times. Compression hides that repetition and
    /// folding reveals it: once folded, the file takes about a third of the space.
    fn a_zip(seed: u64) -> Vec<u8> {
        zip_of(&words(seed, 300_000))
    }

    fn zip_of(content: &[u8]) -> Vec<u8> {
        zip(&["a", "b", "c", "d"].map(|name| (name, content)))
    }

    fn a_gzip(seed: u64) -> Vec<u8> {
        gzip(&words(seed, 300_000).repeat(4))
    }

    /// The file object `file`, as a reader gets it.
    fn read(a: &Artifacts, file: &str) -> Vec<u8> {
        let chunks = chunks_of(a, file);
        if chunks.iter().all(|c| has(a, c)) {
            let blob = |c: &String| a.store.get_blob(digest_hex(c).unwrap()).unwrap().unwrap();
            return chunks.iter().flat_map(blob).collect();
        }
        let object = ObjectRef {
            media_type: MANIFEST.into(),
            digest: file.into(),
            size: 0,
        };
        let fold = a.fold_of(&object).unwrap().unwrap().unwrap();
        let to = rebuild::private_file(&a.store).unwrap();
        let (program, limits) = (program("rebuild"), Limits::default());
        rebuild::rebuild(&a.store, &fold, &to, &program, &limits, &patiently()).unwrap();
        let mut bytes = vec![0; fold.info.size as usize];
        to.read_exact_at(&mut bytes, 0).unwrap();
        bytes
    }

    /// The names of all the blobs in the store.
    fn blobs(a: &Artifacts) -> Vec<String> {
        let mut all = Vec::new();
        let mut dirs = vec![a.root().join("blobs")];
        while let Some(dir) = dirs.pop() {
            for e in std::fs::read_dir(dir).unwrap() {
                let e = e.unwrap();
                match e.file_type().unwrap().is_dir() {
                    true => dirs.push(e.path()),
                    false => all.push(e.file_name().into_string().unwrap()),
                }
            }
        }
        all.sort();
        all
    }

    fn fold_it(a: &Artifacts, file: &str) -> std::result::Result<Gain, Left> {
        a.fold_file(file, &patiently()).unwrap()
    }

    fn unfold_it(a: &Artifacts, file: &str) -> std::result::Result<Option<u64>, Left> {
        a.unfold_file(file, &patiently()).unwrap()
    }

    in_both_layouts! {
    /// A ZIP file and a gzip file are folded, collected by a gc, unfolded and collected again. They
    /// read back the same throughout. Folding or unfolding a second time changes nothing.
    fn a_file_is_folded_and_unfolded() {
        let a = open("folding");
        for (top, bytes) in [("zip", a_zip(1)), ("gzip", a_gzip(2))] {
            let file = published_as(&a, top, &bytes, CHUNK);
            assert_eq!(unfold_it(&a, &file), Ok(None));
            let before = blobs(&a);
            let gain = fold_it(&a, &file).unwrap();
            assert!(gain.added * 100 <= gain.frees * 80, "{gain:?}");
            assert_eq!(fold_it(&a, &file), Err(Left::Folded));
            gc(&a);
            assert!(chunks_of(&a, &file).iter().all(|c| !has(&a, c)));
            assert!(read(&a, &file) == bytes);
            assert_eq!(fold_it(&a, &file), Err(Left::Folded));

            assert!(unfold_it(&a, &file).unwrap() > Some(0));
            assert!(!tag(&a, &file).exists());
            assert!(read(&a, &file) == bytes);
            assert_eq!(unfold_it(&a, &file), Ok(None));
            gc(&a);
            assert!(read(&a, &file) == bytes);
            assert_eq!(blobs(&a), before);
            assert_eq!(a.usage().reserved, 0);
        }
    }
    }

    /// Folding a file that cannot be folded, or that would not save enough space, says why and
    /// stores nothing.
    #[test]
    fn a_file_left_as_it_is_is_told_why() {
        let mut a = open("folding-left");
        let noise = |len: usize| -> Vec<u8> {
            let mut x = 7u64;
            let mut next = || {
                x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
                (x >> 56) as u8
            };
            (0..len).map(|_| next()).collect()
        };
        let small = a_zip(3);
        assert!(small.len() as u64 <= MAX_SUMS);
        let revoked = a_zip(4);
        let sha256 = crate::sha256_hex_raw(&revoked);
        a.revoke(&sha256, "test").unwrap().unwrap();
        let cases = [
            ("small", small, Left::Small),
            ("revoked", revoked, Left::Revoked),
            ("plain", words(5, 100_000), Left::Format),
            (
                "gzip",
                [b"\x1f\x8b", &noise(100_000)[..]].concat(),
                Left::Nothing,
            ),
        ];
        for (top, bytes, why) in cases {
            FOLD_SMALL.set(why != Left::Small);
            let (_, file) = store_cut(&a, &bytes, CHUNK);
            let before = blobs(&a);
            assert_eq!(fold_it(&a, &file.digest), Err(why), "{top}");
            assert_eq!(blobs(&a), before, "{top}");
            assert!(!tag(&a, &file.digest).exists());
        }
        // The header is that of a compressed member, but the content is not compressed.
        let broken = [b"PK\x03\x04", &noise(100_000)[..]].concat();
        let (_, file) = store_cut(&a, &broken, CHUNK);
        let Err(Left::Unfit(why)) = fold_it(&a, &file.digest) else {
            panic!("a broken ZIP file is folded");
        };
        assert!(why.starts_with("none of the compressed streams"), "{why}");
        // This file is compressed, but storing its decompressed content saves no space.
        let (_, file) = store_cut(&a, &gzip(&noise(300_000)), CHUNK);
        let before = blobs(&a);
        assert!(matches!(fold_it(&a, &file.digest), Err(Left::NotWorth(_))));
        assert_eq!(blobs(&a), before);
        let object = |chunks: &[Chunk], size: u64| {
            let info = FileInfo {
                size,
                sha256: "0".repeat(64),
            };
            let mut built = vec![objects::empty_config()];
            built.extend(objects::file(chunks, &info).unwrap());
            let _shared = a.store.lock_shared().unwrap();
            let mut held = a.reserve(a.needed(&built), false).unwrap();
            a.put_objects(&built, &mut held).unwrap();
            objects::file_ref(&built).unwrap().digest
        };
        let one = |bytes: &[u8]| Chunk {
            digest: a.store.put_blob(bytes).unwrap(),
            size: bytes.len() as u64,
        };
        // The same chunk, over and over.
        let chunks = vec![one(&vec![0; MAX_CHUNK]); LARGEST as usize / MAX_CHUNK + 1];
        let large = object(&chunks, LARGEST + MAX_CHUNK as u64);
        assert_eq!(fold_it(&a, &large), Err(Left::Large));
        // If the chunks do not make the file that the object describes, the call fails with an
        // error instead of a reason to leave the file.
        let bytes = a_zip(15);
        let wrong = object(&[one(&bytes)], bytes.len() as u64);
        let e = a.fold_file(&wrong, &patiently()).unwrap_err();
        assert!(format!("{e:#}").contains("make a file of sha256"), "{e:#}");

        let (_, file) = store_cut(&a, &a_zip(6), CHUNK);
        assert!(a.stop_writes(Duration::ZERO));
        assert_eq!(fold_it(&a, &file.digest), Err(Left::HandingOver));
        a.resume_writes();
        let used = a.usage().used;
        a.cap = used + 10_000;
        let before = blobs(&a);
        assert_eq!(fold_it(&a, &file.digest), Err(Left::Full));
        assert_eq!(blobs(&a), before);

        // If a chunk of the file or its object is missing, the call also fails with an error.
        let chunk = a
            .store
            .find_blob(digest_hex(&chunks_of(&a, &file.digest)[1]).unwrap());
        std::fs::remove_file(crate::path_of(chunk.unwrap().0)).unwrap();
        assert!(a.fold_file(&file.digest, &patiently()).is_err());
        let absent = format!("sha256:{}", "0".repeat(64));
        assert!(a.fold_file(&absent, &patiently()).is_err());
        assert_eq!(unfold_it(&a, &absent), Ok(None));
    }

    /// A background fold calls `begins` once, before any child starts, and only if a child is
    /// needed. Without room to spare, the background fold is refused and stores nothing. A fold of
    /// the same file that somebody asked for succeeds with the same room.
    #[test]
    fn a_fold_in_the_background_leaves_room() {
        let mut a = open("folding-background");
        let file = published_as(&a, "dir", &a_zip(18), CHUNK);
        let plain = published_as(&a, "plain", &words(19, 100_000), CHUNK);
        let begun = Cell::new(0);
        let fold = |a: &Artifacts, file: &str| {
            let mut begins = || {
                begun.set(begun.get() + 1);
                Ok(())
            };
            a.fold_in_background(file, &patiently(), &mut begins)
                .unwrap()
        };
        assert_eq!((fold(&a, &plain), begun.get()), (Err(Left::Format), 0));
        // No child starts when `begins` fails: a child would crash, and give another error.
        a.copies.taker = program("crash");
        let mut refuses = || Err(anyhow!("not now"));
        let e = a.fold_in_background(&file, &patiently(), &mut refuses);
        assert_eq!(e.unwrap_err().to_string(), "not now");
        assert_eq!(a.copies.taken(), (0, 0, 0));
        assert!(matches!(fold(&a, &file), Err(Left::Unfit(_))));
        assert_eq!(begun.get(), 1);
        a.copies.taker = program("decompose");

        let before = blobs(&a);
        let used = a.usage().used;
        let cap = std::mem::replace(&mut a.cap, used + (used >> 3));
        let left = fold(&a, &file).unwrap_err();
        assert_eq!(left, Left::NoSpare(NoSpare::TooMuch));
        a.cap = 10 << 20;
        a.usage().used = 9 << 20;
        let left = fold(&a, &file).unwrap_err();
        assert_eq!(left, Left::NoSpare(NoSpare::Cap));
        assert!(left.may_pass());
        assert_eq!(blobs(&a), before);
        assert_eq!(fold_it(&a, &file).unwrap(), {
            assert_eq!(unfold_it(&a, &file), Ok(Some(0)));
            a.cap = cap;
            gc(&a);
            fold(&a, &file).unwrap()
        });
        assert_eq!(a.usage().reserved, 0);
    }

    /// Leaves at least as long as the smallest blob are cut separately. The shorter leaves between
    /// them are cut together.
    #[test]
    fn small_leaves_are_cut_together() {
        let big = LEAVES.min as u64;
        for (leaves, cut) in [
            (&[big, 10, big][..], &[big, 10, big][..]),
            (&[10, 20, big], &[30, big]),
            (&[big, 10, 0, 20], &[big, 30]),
            (&[0, big, 0], &[big]),
            (&[big - 1, big - 1], &[2 * big - 2]),
            (&[], &[]),
        ] {
            assert_eq!(pieces(leaves), cut, "{leaves:?}");
        }
    }

    /// Two versions of an archive that have the same members in another order share all these
    /// members, if each member is at least as long as the smallest blob.
    #[test]
    fn members_in_another_order_are_shared() {
        let a = open("folding-order");
        let members: Vec<Vec<u8>> = (0..40)
            .map(|n| words(n + 1, 20_000 + 999 * n as usize))
            .collect();
        // Each member is there twice, to make folding worth it.
        let members = members.iter().chain(&members);
        let mut members: Vec<(&str, &[u8])> = members.map(|m| ("m", &m[..])).collect();
        let (_, one) = store_cut(&a, &zip(&members), CHUNK);
        members.reverse();
        let (_, two) = store_cut(&a, &zip(&members), CHUNK);
        fold_it(&a, &one.digest).unwrap();
        let kept: HashSet<String> = blobs_of_fold(&a, &one.digest).into_iter().collect();
        fold_it(&a, &two.digest).unwrap();
        let new = blobs_of_fold(&a, &two.digest);
        let new = new.iter().filter(|b| !kept.contains(*b)).count();
        // The only new blobs are the recipe and the blob that holds the headers.
        assert!(new <= 2, "{new} blobs of its own");
    }

    /// Two files that hold the same content share what their folds store. A plan stores nothing and
    /// gives the same figures as the fold that follows. It counts as stored what the files planned
    /// earlier would have added.
    #[test]
    fn files_that_share_content_share_their_folds() {
        let a = open("folding-shared");
        let content = words(7, 300_000);
        let more = words(8, 1000);
        let more = [&more, &content, &content, &content, &content].map(|m| ("m", &m[..]));
        let one = published_as(&a, "one", &zip_of(&content), CHUNK);
        let two = published_as(&a, "two", &zip(&more), CHUNK);
        let before = blobs(&a);
        let mut planned = HashSet::new();
        let mut plan = |file: &str| a.plan_fold(file, &patiently(), &mut planned).unwrap();
        let (first, second) = (plan(&one).unwrap(), plan(&two).unwrap());
        assert!(second.added * 2 < first.added, "{first:?} {second:?}");
        let alone = a.plan_fold(&two, &patiently(), &mut HashSet::new());
        assert!(!alone.unwrap().is_ok_and(|g| g.added <= second.added));
        assert_eq!(blobs(&a), before);
        assert_eq!(fold_it(&a, &one), Ok(first));
        assert_eq!(fold_it(&a, &two), Ok(second));
    }

    /// Unfolding a file without a fold does not read the file, but makes the absence of a fold
    /// durable. Unfolding a folded file stops between two chunks when the caller says so.
    #[test]
    fn an_unfold_reads_no_more_than_it_must() {
        let a = open("unfolding-bounds");
        let bytes = a_zip(15);
        let file = published_as(&a, "dir", &bytes, CHUNK);
        let chunk = a
            .store
            .find_blob(digest_hex(&chunks_of(&a, &file)[0]).unwrap());
        let chunk = crate::path_of(chunk.unwrap().0);
        let sound = std::fs::read(&chunk).unwrap();
        std::fs::write(&chunk, b"damaged").unwrap();
        assert_eq!(unfold_it(&a, &file), Ok(None));
        std::fs::write(&chunk, sound).unwrap();

        fold_it(&a, &file).unwrap();
        let tag = tag(&a, &file);
        for n in 0..3 {
            let asked = Cell::new(0);
            let stop = || asked.replace(asked.get() + 1) >= n;
            let until = Until {
                stop: &stop,
                ..patiently()
            };
            assert_eq!(a.unfold_file(&file, &until).unwrap(), Err(Left::Stopped));
        }
        let late = Until {
            deadline: Instant::now(),
            ..patiently()
        };
        assert_eq!(a.unfold_file(&file, &late).unwrap(), Err(Left::TooLong));
        assert!(tag.exists());

        // A crash, or a gc, may leave the store without the tag, or without its directories too.
        let synced = || {
            log::start();
            assert_eq!(unfold_it(&a, &file), Ok(None));
            log::take()
        };
        std::fs::remove_file(&tag).unwrap();
        let tags = tag.parent().unwrap();
        assert_eq!(synced(), [log::Event::SyncedDir(tags.to_path_buf())]);
        std::fs::remove_dir_all(tags.parent().unwrap()).unwrap();
        let folds = tags.parent().unwrap().parent().unwrap();
        assert_eq!(synced(), [log::Event::SyncedDir(folds.to_path_buf())]);
    }

    /// While a temporary file is being written, disk space is kept free for it. Once the file is
    /// written, that space is no longer kept free, even though the file still exists while the
    /// blobs cut from it are stored.
    #[test]
    fn a_file_written_is_counted_once() {
        let a = open("folding-room");
        let file = published_as(&a, "dir", &a_zip(16), CHUNK);
        for folds in [true, false] {
            let written = Cell::new(false);
            let stop = || {
                let (bytes, _, making) = a.copies.taken();
                written.set(written.get() || (bytes > 0 && making == 0));
                false
            };
            let until = Until {
                stop: &stop,
                ..patiently()
            };
            match folds {
                true => assert!(a.fold_file(&file, &until).unwrap().is_ok()),
                false => assert!(a.unfold_file(&file, &until).unwrap().unwrap() > Some(0)),
            }
            assert!(written.get(), "{folds}");
            gc(&a);
        }
    }

    /// The gc of a release that does not know folds may remove a file that nothing refers to any
    /// more, and leave its fold. Unfolding that file then fails and says to run a gc, because the
    /// gc of this release removes the fold.
    #[test]
    fn a_fold_left_without_its_file_takes_a_gc() {
        let a = open("unfolding-orphan");
        let file = published_as(&a, "dir", &a_zip(17), CHUNK);
        fold_it(&a, &file).unwrap();
        gc(&a);
        published_as(&a, "dir", b"another", CHUNK);
        let object = a.store.find_blob(digest_hex(&file).unwrap()).unwrap().0;
        std::fs::remove_file(crate::path_of(object)).unwrap();
        let why = a.unfold_file(&file, &patiently()).unwrap_err().to_string();
        assert!(why.contains("run a gc"), "{why}");
        gc(&a);
        assert_eq!(unfold_it(&a, &file), Ok(None));
    }

    /// The child that takes a file apart is not trusted. Whatever the child answers, and even if it
    /// answers nothing, the file is left as it was, and a gc frees anything that was stored.
    #[test]
    fn a_child_that_misbehaves_changes_nothing() {
        let mut a = open("folding-child");
        let bytes = a_zip(9);
        let file = published_as(&a, "dir", &bytes, CHUNK);
        let before = blobs(&a);
        let unfit = [
            "crash",
            // No answer, sizes over the limits of a fold, leaves without a recipe.
            "says:-,-,0",
            "says:67108865,0,0",
            "says:100,1073741825,0",
            "says:0,100,100",
            // Fewer bytes than the child announced.
            "says:100,100,150",
            // As many bytes as the child announced, but no valid recipe in them.
            "says:100,100,200",
            // Leaves of more bytes than the child announced.
            "lengths",
            // The parts of another file.
            "another",
        ];
        for mode in unfit {
            a.copies.taker = program(mode);
            let left = fold_it(&a, &file).unwrap_err();
            assert!(matches!(left, Left::Unfit(_)), "{mode}: {left:?}");
            assert!(!left.may_pass());
            assert!(!tag(&a, &file).exists(), "{mode}");
            if mode != "another" {
                assert_eq!(blobs(&a), before, "{mode}");
            }
            assert_eq!(a.copies.taken(), (0, 0, 0), "{mode}");
        }
        // A child that writes more bytes than it announced is refused at once.
        for mode in ["says:100,100,201", "says:0,0,1"] {
            a.copies.taker = program(mode);
            match fold_it(&a, &file) {
                Err(Left::Unfit(why)) => assert!(why.contains("than it announced"), "{why}"),
                other => panic!("{mode}: {other:?}"),
            }
            assert_eq!(a.copies.taken(), (0, 0, 0), "{mode}");
        }
        gc(&a);
        assert_eq!(blobs(&a), before);
        a.copies.taker = program("kill");
        assert_eq!(fold_it(&a, &file), Err(Left::Killed));
        a.copies.taker = program("overtime");
        assert_eq!(fold_it(&a, &file), Err(Left::Slow));
        a.copies.taker = program("hang");
        let soon = Until {
            deadline: Instant::now() + Duration::from_millis(300),
            ..patiently()
        };
        assert_eq!(a.fold_file(&file, &soon).unwrap(), Err(Left::TooLong));
        assert_eq!(blobs(&a), before);

        // The child that rebuilds the file from its fold is not trusted either.
        a.copies.taker = program("decompose");
        assert!(fold_it(&a, &file).is_ok());
        gc(&a);
        a.copies.program = program("crash");
        assert!(matches!(unfold_it(&a, &file), Err(Left::Unfit(_))));
        assert!(tag(&a, &file).exists());
        a.copies.program = program("rebuild");
        assert!(unfold_it(&a, &file).unwrap().is_some());
        assert!(read(&a, &file) == bytes);
        // Nothing is published if that child fails before the fold is published.
        for (mode, why) in [
            ("crash", None),
            ("kill", Some(Left::Killed)),
            ("overtime", Some(Left::Slow)),
        ] {
            a.copies.program = program(mode);
            let left = fold_it(&a, &file).unwrap_err();
            match why {
                Some(why) => assert_eq!(left, why),
                None => assert!(matches!(left, Left::Unfit(_)), "{left:?}"),
            }
            assert!(!tag(&a, &file).exists(), "{mode}");
            assert_eq!(a.usage().reserved, 0, "{mode}");
        }
    }

    /// Wherever the work is stopped or crashes, the file stays whole through the gcs that follow,
    /// no room stays reserved, and the next try completes the work.
    #[test]
    fn work_cut_short_leaves_the_file_whole() {
        let a = open("folding-cut");
        let bytes = a_zip(10);
        let file = published_as(&a, "dir", &bytes, CHUNK);
        let whole = |case: &str| {
            assert_eq!(a.usage().reserved, 0, "{case}");
            assert_eq!(a.copies.taken(), (0, 0, 0), "{case}");
            assert!(read(&a, &file) == bytes, "{case}");
            gc(&a);
            assert!(read(&a, &file) == bytes, "{case}, collected");
        };
        for folds in [true, false] {
            let work = |until: &Until<'_>| match folds {
                true => a.fold_file(&file, until).map(|r| r.err()),
                false => a.unfold_file(&file, until).map(|r| r.err()),
            };
            let undo = || match folds {
                true => assert!(unfold_it(&a, &file).is_ok()),
                false => {
                    assert!(fold_it(&a, &file).is_ok());
                    gc(&a);
                }
            };
            for n in 0.. {
                let case = format!("{folds} stopped at {n}");
                let asked = Cell::new(0);
                let stop = || asked.replace(asked.get() + 1) >= 1 << n;
                let until = Until {
                    stop: &stop,
                    ..patiently()
                };
                let ended = work(&until).unwrap();
                whole(&case);
                if ended.is_none() {
                    undo();
                    break;
                }
                assert_eq!(ended, Some(Left::Stopped), "{case}");
            }
            log::start();
            work(&patiently()).unwrap();
            let points = log::take().len();
            undo();
            for n in (1..points).step_by(points / 6) {
                let case = format!("{folds} crashed at {n}/{points}");
                log::start();
                log::crash_after(n);
                let ended = work(&patiently());
                log::take();
                assert!(ended.is_err(), "{case}");
                whole(&case);
                // This try does the work, or finds that only the last sync was missing.
                assert!(matches!(
                    work(&patiently()).unwrap(),
                    None | Some(Left::Folded)
                ));
                whole(&case);
                undo();
            }
        }
    }

    /// If somebody else folds or revokes the file while it is being folded, the call notices before
    /// it publishes its fold. If a gc is running at that point, the call waits for the gc to end.
    #[test]
    fn what_changes_meanwhile_is_seen() {
        let a = open("folding-meanwhile");
        let once = |file: &str, change: &dyn Fn()| {
            let changed = Cell::new(false);
            let stop = || {
                if !changed.replace(true) {
                    change();
                }
                false
            };
            let until = Until {
                stop: &stop,
                ..patiently()
            };
            a.fold_file(file, &until).unwrap()
        };
        let bytes = a_zip(11);
        let file = published_as(&a, "folded", &bytes, CHUNK);
        let theirs = Cell::new(String::new());
        let left = once(&file, &|| theirs.set(fold(&a, &file, &bytes)));
        assert_eq!(left, Err(Left::Folded));
        let current = std::fs::read_to_string(tag(&a, &file)).unwrap();
        assert_eq!(current, theirs.take());

        let bytes = a_zip(12);
        let file = published_as(&a, "revoked", &bytes, CHUNK);
        let sha256 = crate::sha256_hex_raw(&bytes);
        let left = once(&file, &|| {
            a.revoke(&sha256, "test").unwrap().unwrap();
        });
        assert_eq!(left, Err(Left::Revoked));
        assert!(!tag(&a, &file).exists());

        let file = published_as(&a, "collected", &a_zip(13), CHUNK);
        std::thread::scope(|s| {
            let gc = a.store.flock_at(GC_LOCK, libc::LOCK_EX).unwrap();
            let folding = s.spawn(|| fold_it(&a, &file));
            // The first turn takes the file apart and the second rebuilds it. After both, only the
            // publication of the fold is left.
            while a.copies.turns() < 2 || a.copies.counts().2 > 0 {
                assert!(!folding.is_finished());
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(!tag(&a, &file).exists());
            drop(gc);
            assert!(folding.join().unwrap().is_ok());
        });
        assert!(tag(&a, &file).exists());

        // The caller's time may be up while a gc runs.
        let _gc = a.store.flock_at(GC_LOCK, libc::LOCK_EX).unwrap();
        let soon = Until {
            deadline: Instant::now() + Duration::from_millis(500),
            ..patiently()
        };
        assert_eq!(a.unfold_file(&file, &soon).unwrap(), Err(Left::TooLong));
        assert!(tag(&a, &file).exists());
    }

    /// If somebody else unfolds the file while it is being unfolded, the call succeeds.
    #[test]
    fn a_file_unfolded_by_two_callers_is_unfolded() {
        let a = Arc::new(open("unfolding-twice"));
        let bytes = a_zip(20);
        let file = published_as(&a, "dir", &bytes, CHUNK);
        fold_it(&a, &file).unwrap();
        gc(&a);
        let (other, theirs) = (Arc::clone(&a), file.clone());
        BEFORE_FOLD.set(Some(Box::new(move || {
            assert!(unfold_it(&other, &theirs).unwrap() > Some(0));
        })));
        assert_eq!(unfold_it(&a, &file), Ok(None));
        assert!(!tag(&a, &file).exists());
        assert!(read(&a, &file) == bytes);
    }

    /// If the disk is full, the caller is told that the reason is temporary. The next try uses the
    /// blobs that were stored.
    #[test]
    fn without_disk_space_the_work_is_done_later() {
        let a = open("folding-no-space");
        let file = published_as(&a, "dir", &a_zip(21), CHUNK);
        let before = blobs(&a);
        let free = |bytes| *a.copies.beside.lock().unwrap() = bytes;
        let plan = a.plan_fold(&file, &patiently(), &mut HashSet::new());
        let plan = plan.unwrap().unwrap();
        free(Some(0));
        assert_eq!(fold_it(&a, &file), Err(Left::NoRoom));
        assert!(Left::NoRoom.may_pass());
        assert_eq!(blobs(&a), before);
        // The disk has space, but the readers' copies take all the room that copies may take.
        free(None);
        let turn = a.copies.turn(&patiently()).unwrap();
        let held = turn.room(64 << 20, a.store.root.as_ref(), false).unwrap();
        drop(turn);
        assert_eq!(fold_it(&a, &file), Err(Left::Readers));
        assert!(Left::Readers.may_pass());
        assert_eq!(blobs(&a), before);
        drop(held);

        // The disk fills up once the parts of the file are stored, before the file is rebuilt.
        free(None);
        let apart = Cell::new(false);
        let stop = || {
            let taken = a.copies.taken().0 > 0;
            if apart.replace(apart.get() || taken) && !taken {
                free(Some(0));
            }
            false
        };
        let until = Until {
            stop: &stop,
            ..patiently()
        };
        assert_eq!(a.fold_file(&file, &until).unwrap(), Err(Left::NoRoom));
        assert!(blobs(&a).len() > before.len());
        assert!(!tag(&a, &file).exists());
        free(None);
        assert!(fold_it(&a, &file).unwrap().added < plan.added);

        // A write may also find the disk full.
        let full = |_: &Until<'_>| -> Result<()> {
            let e = std::io::Error::from(std::io::ErrorKind::StorageFull);
            Err(e).context("writing a blob")
        };
        assert_eq!(a.told(&patiently(), full).unwrap(), Err(Left::NoRoom));
        // If the change was made and only a sync found the disk full, the caller is told so.
        let made = |until: &Until<'_>| full(until).context(NotDurable);
        assert!(a.told(&patiently(), made).unwrap_err().is::<NotDurable>());
    }

    /// A damaged chunk is not stored again, because the damaged blob has the same name. The error
    /// says how to get rid of that blob.
    #[test]
    fn a_damaged_chunk_takes_a_gc() {
        let a = open("unfolding-damaged");
        let bytes = a_zip(22);
        let file = published_as(&a, "dir", &bytes, CHUNK);
        fold_it(&a, &file).unwrap();
        let chunk = chunks_of(&a, &file)[1].clone();
        let blob = a.store.find_blob(digest_hex(&chunk).unwrap()).unwrap().0;
        let blob = crate::path_of(blob);
        let sound = std::fs::read(&blob).unwrap();
        for damaged in [vec![0; sound.len()], sound[1..].to_vec()] {
            std::fs::write(&blob, damaged).unwrap();
            let e = a.unfold_file(&file, &patiently()).unwrap_err();
            assert!(e.to_string().contains("Run a gc"), "{e:#}");
            assert!(tag(&a, &file).exists());
        }
        // The same chunk, compressed and cut short.
        std::fs::remove_file(&blob).unwrap();
        let blob = a.store.zstd_blob_path(digest_hex(&chunk).unwrap());
        let blob = std::path::PathBuf::from(blob.to_string());
        std::fs::create_dir_all(blob.parent().unwrap()).unwrap();
        let frame = crate::zctx::compress_stored(&sound, crate::StoredFrames::Served).unwrap();
        for damaged in [&frame[..frame.len() / 2], b"no frame"] {
            std::fs::write(&blob, damaged).unwrap();
            let e = a.unfold_file(&file, &patiently()).unwrap_err();
            assert!(e.to_string().contains("Run a gc"), "{e:#}");
        }
        gc(&a);
        assert!(unfold_it(&a, &file).unwrap() > Some(0));
        assert!(read(&a, &file) == bytes);
    }

    /// A revoked file can be unfolded too, because an older release may have to read the store. If
    /// all the chunks of the file are stored, a damaged fold does not prevent unfolding. A full
    /// store is reported before the file is rebuilt.
    #[test]
    fn a_file_is_unfolded_whatever_happened() {
        let mut a = open("unfolding");
        let bytes = a_gzip(14);
        let file = published_as(&a, "dir", &bytes, CHUNK);
        fold_it(&a, &file).unwrap();
        let leaf = blobs_of_fold(&a, &file)[1].clone();
        let leaf = a.store.find_blob(digest_hex(&leaf).unwrap()).unwrap().0;
        let leaf = crate::path_of(leaf);
        let sound = std::fs::read(&leaf).unwrap();
        std::fs::write(&leaf, b"damaged").unwrap();
        assert_eq!(unfold_it(&a, &file), Ok(Some(0)));
        std::fs::write(&leaf, sound).unwrap();
        gc(&a);

        fold_it(&a, &file).unwrap();
        gc(&a);
        let before = blobs(&a);
        let used = a.usage().used;
        let cap = std::mem::replace(&mut a.cap, used + 100_000);
        a.copies.program = program("crash");
        assert_eq!(unfold_it(&a, &file), Err(Left::Full));
        assert_eq!(blobs(&a), before);
        a.cap = cap;
        a.copies.program = program("rebuild");
        let sha256 = crate::sha256_hex_raw(&bytes);
        a.revoke(&sha256, "test").unwrap().unwrap();
        assert!(unfold_it(&a, &file).unwrap().is_some());
        assert!(chunks_of(&a, &file).iter().all(|c| has(&a, c)));
        assert!(!tag(&a, &file).exists());
    }
}
