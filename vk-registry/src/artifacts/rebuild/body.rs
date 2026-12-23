//! The bytes of a file as a reader gets them. They come from the file's chunks or, if a chunk is
//! not stored, from a copy rebuilt from the file's fold.

use std::io::Read;
use std::os::unix::fs::FileExt;
use std::sync::Arc;

use anyhow::{Result, bail, ensure};

use super::copies::{self, Asked, Asker, Pending, Reading, Refused};
use crate::artifacts::Artifacts;
use crate::artifacts::objects::fold::{Fold, MAX_FILE};
use crate::artifacts::objects::{Chunk, FileInfo, ObjectRef};
use crate::artifacts::routes::ChunkReader;
use crate::{Lease, LockGuard, MAX_LEASE_BYTES, digest_hex};

const NO_FOLD: &str = "the file has no fold";

/// What a read costs the reader, such as body slots. It is held while the read lasts.
pub(crate) type Charge = Arc<dyn Send + Sync>;

/// Bytes of a file, and what is held for as long as they are read.
pub(crate) struct FileReader {
    from: Source,
    _held: Vec<Box<dyn Send + Sync>>,
}

enum Source {
    Chunks(ChunkReader),
    Copy { copy: Reading, at: u64, left: u64 },
}

impl FileReader {
    /// Whether the bytes come from a rebuilt copy, which takes room for as long as it is read.
    pub(crate) fn is_copy(&self) -> bool {
        matches!(self.from, Source::Copy { .. })
    }

    /// Keep `held` until the last byte is read.
    pub(crate) fn holding(mut self, held: impl Send + Sync + 'static) -> Self {
        self._held.push(Box::new(held));
        self
    }
}

impl Read for FileReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match &mut self.from {
            Source::Chunks(chunks) => chunks.read(buf),
            Source::Copy { copy, at, left } => {
                let most = usize::try_from(*left).unwrap_or(usize::MAX).min(buf.len());
                let n = copy.copy.file.read_at(&mut buf[..most], *at)?;
                if n == 0 && most > 0 {
                    return Err(std::io::Error::other("a rebuilt file is cut short"));
                }
                *at += n as u64;
                *left -= n as u64;
                Ok(n)
            }
        }
    }
}

/// A file object to read, and the range of the file to read.
pub(crate) struct Wanted<'a> {
    pub(crate) object: &'a ObjectRef,
    pub(crate) info: &'a FileInfo,
    pub(crate) chunks: Vec<Chunk>,
    pub(crate) start: u64,
    pub(crate) len: u64,
}

/// What [`open`] found.
pub(crate) enum Opened {
    Ready(FileReader),
    /// The file is being rebuilt.
    Waiting(Waiting),
    /// The reader could not pay for the read, or the rebuild was refused.
    Refused(Refused),
}

/// A read of a file being rebuilt.
pub(crate) struct Waiting {
    pending: Pending,
    start: u64,
    len: u64,
    charge: Charge,
}

impl Waiting {
    /// Wait until the whole file is rebuilt and checked, then return the bytes asked for. This may
    /// take minutes, so the caller must hold no lock, read slot or blocking thread meanwhile.
    pub(crate) async fn reader(self) -> std::result::Result<FileReader, Refused> {
        let copy = self.pending.copy().await?;
        Ok(of_copy(copy, self.start, self.len, self.charge))
    }
}

fn of_copy(copy: Reading, at: u64, left: u64, charge: Charge) -> FileReader {
    FileReader {
        from: Source::Copy { copy, at, left },
        _held: vec![Box::new(charge)],
    }
}

/// Open the bytes that `wanted` asks for, for the reader `by`. The caller found the file, and
/// checked that it is not revoked, under the shared store lock `shared`.
///
/// `charge` is given a number of chunks. It takes from the reader what it costs to read that many
/// chunks, or refuses. The number is that of the chunks the range touches or, if the file has to be
/// rebuilt, that of all the file's chunks.
pub(crate) fn open(
    a: &Arc<Artifacts>,
    shared: &LockGuard,
    wanted: Wanted<'_>,
    by: Asker,
    charge: &dyn Fn(usize) -> Option<Charge>,
) -> Result<Opened> {
    let Wanted {
        object,
        info,
        chunks,
        start,
        len,
    } = wanted;
    let (range, _) = touched(&chunks, start, len);
    let from_chunks = || ChunkReader::open_range(a, shared, &chunks, start, len);
    let ready = |reader, charge: Charge| {
        Ok(Opened::Ready(FileReader {
            from: Source::Chunks(reader),
            _held: vec![Box::new(charge)],
        }))
    };
    let unpaid = || Ok(Opened::Refused(Refused::Unpaid));
    let Some(paid) = charge(range.len()) else {
        return unpaid();
    };
    let gone = match from_chunks()? {
        Ok(reader) => return ready(reader, paid),
        Err(gone) => gone,
    };
    if let Some(Asked::Copy(copy)) = a.copies.find(&info.sha256, by) {
        return Ok(Opened::Ready(of_copy(copy, start, len, paid)));
    }
    let missing =
        |why| format!("the chunk sha256:{gone} of a published file is missing, and {why}");
    // If nothing can rebuild the file, fail at once. The reader must not wait for a turn, nor be
    // told to try again.
    if info.size > MAX_FILE || !a.has_fold(object)? {
        // The file may have been unfolded since its chunks were looked for. Unfolding stores the
        // chunks again before it removes the fold, and can run now because it also takes the store
        // lock shared.
        return match from_chunks()? {
            Ok(reader) => ready(reader, paid),
            Err(_) => bail!(missing(NO_FOLD.into())),
        };
    }
    // Charge for the whole file before asking for a turn: a reader that cannot pay for the rebuild
    // takes no turn.
    drop(paid);
    let Some(charge) = charge(chunks.len()) else {
        return unpaid();
    };
    let waiting = |pending, charge| {
        Ok(Opened::Waiting(Waiting {
            pending,
            start,
            len,
            charge,
        }))
    };
    let ticket = match a.copies.ask(a, &info.sha256, info.size, by)? {
        Asked::Copy(copy) => return Ok(Opened::Ready(of_copy(copy, start, len, charge))),
        Asked::Pending(pending) => return waiting(pending, charge),
        Asked::Refused(why) => return Ok(Opened::Refused(why)),
        Asked::Begin(ticket) => ticket,
    };
    let why = match a.fold_of(object)? {
        Ok(Some(fold)) => {
            let lease = match lease_of(a, shared, &fold) {
                Ok(lease) => lease,
                Err(e) => {
                    let why = copies::refusal(&object.digest, &e);
                    ticket.end(Err(why.clone()));
                    return Ok(Opened::Refused(why));
                }
            };
            return waiting(ticket.start(fold, lease, Arc::clone(&charge)), charge);
        }
        Ok(None) => NO_FOLD.into(),
        Err(why) => why,
    };
    // The fold may have been removed after `has_fold` found it. The chunks are then back in the
    // store.
    if let Ok(reader) = from_chunks()? {
        return ready(reader, charge);
    }
    let why = missing(why);
    ticket.end(Err(Refused::Failed(why.as_str().into())));
    bail!(why)
}

/// A lease of every blob that `fold` is rebuilt from. Each blob is named once.
fn lease_of(a: &Artifacts, shared: &LockGuard, fold: &Fold) -> Result<Lease> {
    let hexes: std::collections::HashSet<&str> =
        fold.blobs().filter_map(|b| digest_hex(&b.digest)).collect();
    // The lease file starts with a line break, then has one line per blob. A gc refuses a lease
    // file longer than `MAX_LEASE_BYTES`.
    let bytes = hexes.iter().map(|h| h.len() as u64 + 1).sum::<u64>() + 1;
    ensure!(
        bytes <= MAX_LEASE_BYTES,
        "the fold of the file {} takes more blobs than a lease may name",
        fold.file
    );
    let mut lease = a.store.lease(shared)?;
    lease.add(shared, hexes)?;
    Ok(lease)
}

/// The chunks that overlap the byte range `start..start + len`, and the offset in the file where
/// the first of these chunks begins.
pub(crate) fn touched(chunks: &[Chunk], start: u64, len: u64) -> (&[Chunk], u64) {
    let end = start.saturating_add(len);
    let mut at = 0u64;
    let (mut range, mut from) = (0..0, 0);
    for (i, c) in chunks.iter().enumerate() {
        let next = at.saturating_add(c.size);
        if next > start && at < end {
            if range.is_empty() {
                (range.start, from) = (i, at);
            }
            range.end = i + 1;
        }
        at = next;
    }
    (&chunks[range], from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunks_touched_by_a_range() {
        let c = |digest: &str| Chunk {
            digest: digest.into(),
            size: 4,
        };
        let chunks = [c("a"), c("b"), c("c")];
        let touched = |start, len| {
            let (chunks, from) = touched(&chunks, start, len);
            let digests: Vec<_> = chunks.iter().map(|c| c.digest.as_str()).collect();
            (digests.concat(), from)
        };
        assert_eq!(touched(0, 12), ("abc".into(), 0));
        assert_eq!(touched(1, 2), ("a".into(), 0));
        assert_eq!(touched(3, 2), ("ab".into(), 0));
        assert_eq!(touched(5, 7), ("bc".into(), 4));
        assert_eq!(touched(11, 1), ("c".into(), 8));
        assert_eq!(touched(0, 0), (String::new(), 0));
    }
}
