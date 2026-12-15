//! Store chunks and file objects before the import commits. Each guarded write reserves
//! space against the cap and refuses writes during hand-over or when the hub makes the
//! registry read-only. Leases protect the objects from gc in every process until commit.

use std::sync::Mutex;

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

use super::super::objects::{Chunk, FileInfo, MANIFEST, ObjectRef};
use super::super::{Artifacts, Reservation, WriteRefused, files};
use super::source::{Anchor, Item, Opened, Skip};
use crate::{LockGuard, digest_hex};

/// Why a run stops before its commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    /// The registry is handing over to a release.
    HandingOver,
    /// A hub made the registry read-only.
    ReadOnly,
    /// The client is gone, or stopped reading.
    Cancelled,
    /// The store is at its cap.
    Full,
}

/// What the run's writes and reads ask of whoever runs it.
pub(crate) struct Control<'c> {
    /// Whether a hub made the registry read-only.
    pub read_only: &'c (dyn Fn() -> bool + Sync),
    /// Whether the run should give up: its client is gone.
    pub cancelled: &'c (dyn Fn() -> bool + Sync),
    /// Called between two chunks of a file, for a test to hold the run there.
    pub between_chunks: &'c (dyn Fn() + Sync),
    /// Called once the files are stored, before each commit attempt: for a test to change
    /// the store meanwhile.
    pub before_commit: &'c (dyn Fn() + Sync),
    /// Called under the directory's lock, right before the commit: for a test to hold the
    /// run there.
    pub in_commit: &'c (dyn Fn() + Sync),
}

impl Control<'_> {
    /// Why the run stops now, if it does: checked between chunks and before the commit.
    pub fn stop(&self, a: &Artifacts) -> Option<Stop> {
        if (self.cancelled)() {
            Some(Stop::Cancelled)
        } else if a.handing_over() {
            Some(Stop::HandingOver)
        } else {
            None
        }
    }
}

/// Start a new lease file before the next write exceeds the size gc reads.
struct Leases {
    held: Vec<crate::Lease>,
    /// Bytes written into the last.
    bytes: u64,
}

/// The writes of one run.
pub(crate) struct Ingest<'a, 'c> {
    pub a: &'a Artifacts,
    pub ctl: &'c Control<'c>,
    leases: Mutex<Leases>,
    /// The most bytes one lease file takes.
    lease_limit: u64,
}

/// A file the run stored: its object, size and sha256, and every blob it reaches.
#[derive(Clone, Debug)]
pub(crate) struct Ingested {
    pub object: ObjectRef,
    pub info: FileInfo,
    /// Its chunks' digests, in order.
    pub chunks: Vec<String>,
    /// Every blob the file reaches, by digest: chunks, parts, the file object and the empty
    /// config.
    pub closure: Vec<String>,
}

/// What became of a file the run read.
pub(crate) enum Got {
    Stored(Ingested),
    Skipped(Skip),
    Stopped(Stop),
}

impl<'a, 'c> Ingest<'a, 'c> {
    pub fn new(a: &'a Artifacts, ctl: &'c Control<'c>) -> Self {
        Ingest {
            a,
            ctl,
            leases: Mutex::new(Leases {
                held: Vec::new(),
                bytes: 0,
            }),
            lease_limit: crate::MAX_LEASE_BYTES,
        }
    }

    /// [`Ingest::new`], each lease file taking at most `limit` bytes.
    #[cfg(test)]
    pub fn with_lease_limit(a: &'a Artifacts, ctl: &'c Control<'c>, limit: u64) -> Self {
        Ingest {
            lease_limit: limit,
            ..Ingest::new(a, ctl)
        }
    }

    /// Reserve `need` bytes before taking locks so a refusal can trigger a recount.
    /// Hold the hand-over guard and shared store lock through the read-only check,
    /// `write` and the lease of `blobs` (hex digests).
    fn guarded(
        &self,
        need: u64,
        blobs: &[&str],
        write: impl FnOnce(&mut Reservation<'_>) -> Result<()>,
    ) -> Result<std::result::Result<(), Stop>> {
        let mut held = match self.a.reserve(need, true) {
            Ok(r) => r,
            Err(r) => return Ok(Err(stop_of(r))),
        };
        let _writing = match self.a.writing() {
            Ok(w) => w,
            Err(r) => return Ok(Err(stop_of(r))),
        };
        let shared = self.a.store.lock_shared()?;
        if (self.ctl.read_only)() {
            return Ok(Err(Stop::ReadOnly));
        }
        if let Err(e) = write(&mut held) {
            return match WriteRefused::of(&e) {
                Some(r) => Ok(Err(stop_of(r))),
                None => Err(e),
            };
        }
        self.lease(&shared, blobs)?;
        Ok(Ok(()))
    }

    /// Add `blobs` to the run's leases, under the store lock they were written under.
    fn lease(&self, shared: &LockGuard, blobs: &[&str]) -> Result<()> {
        let mut l = self.leases.lock().unwrap_or_else(|e| e.into_inner());
        // A newline opens each add, and each digest takes 65 bytes with its own.
        let more = 1 + 65 * blobs.len() as u64;
        if l.held.is_empty() || l.bytes.saturating_add(more) > self.lease_limit {
            let lease = self.a.store.lease(shared)?;
            l.held.push(lease);
            l.bytes = 0;
        }
        l.held
            .last_mut()
            .context("a lease just opened")?
            .add(shared, blobs.iter().copied())?;
        l.bytes = l.bytes.saturating_add(more);
        Ok(())
    }

    /// How many lease files the run holds.
    #[cfg(test)]
    pub fn lease_files(&self) -> usize {
        self.leases
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .held
            .len()
    }

    /// Store chunk `raw`, of digest `hex`, as a job's upload stores it: compressed when that
    /// saves room.
    fn put_chunk(&self, hex: &str, raw: &[u8]) -> Result<std::result::Result<(), Stop>> {
        let store = &self.a.store;
        let held = store.find_blob(hex).is_some();
        let stored = if held || crate::has_compressed_magic(raw) {
            None
        } else {
            Some(
                crate::zctx::compress_stored(raw, store.stored_frames)
                    .context("zstd-compressing")?,
            )
            .filter(|z| z.len() < raw.len())
        };
        let (path, bytes) = match &stored {
            Some(z) => (store.zstd_blob_path(hex), z.as_slice()),
            None => (store.blob_path(hex), raw),
        };
        let need = if held {
            0
        } else {
            self.a.allocation(bytes.len() as u64)
        };
        self.guarded(need, &[hex], |r| self.a.put_blob(hex, &path, bytes, r))
    }

    /// Why the run must stop now, if it must.
    pub fn stop(&self) -> Option<Stop> {
        self.ctl.stop(self.a)
    }

    /// Read the file `item` below the source, cut it as a job's upload is cut, store each
    /// chunk and then its objects. A hand-over or a cancellation stops it between chunks.
    pub fn file(&self, anchor: &Anchor, to_source: &[String], item: &Item) -> Result<Got> {
        let mut src = match Opened::open(anchor, to_source, &item.rel, &item.stat) {
            Ok(o) => o,
            Err(skip) => return Ok(Got::Skipped(skip)),
        };
        let mut hash = Sha256::new();
        let mut chunks: Vec<Chunk> = Vec::new();
        let mut outcome: Option<Got> = None;
        // A failure of the store, not of the source: it fails the run.
        let mut failed: Option<anyhow::Error> = None;
        let cut = vk_core::cdc::cut(&mut src, |c| {
            if !chunks.is_empty() {
                (self.ctl.between_chunks)();
            }
            if let Some(stop) = self.ctl.stop(self.a) {
                outcome = Some(Got::Stopped(stop));
                anyhow::bail!("stopped");
            }
            if chunks.len() >= super::super::routes::MAX_CHUNKS {
                outcome = Some(Got::Skipped(Skip::TooLarge));
                anyhow::bail!("too large");
            }
            let stored = digest_hex(&c.digest)
                .context("a chunk's digest")
                .and_then(|hex| self.put_chunk(hex, c.data));
            match stored {
                Ok(Ok(())) => {}
                Ok(Err(stop)) => {
                    outcome = Some(Got::Stopped(stop));
                    anyhow::bail!("stopped");
                }
                Err(e) => {
                    failed = Some(e);
                    anyhow::bail!("failed");
                }
            }
            hash.update(c.data);
            chunks.push(Chunk {
                digest: c.digest,
                size: c.data.len() as u64,
            });
            Ok(())
        });
        if let Some(e) = failed {
            return Err(e);
        }
        if let Some(o) = outcome {
            return Ok(o);
        }
        if let Err(e) = cut {
            return Ok(Got::Skipped(Skip::Unreadable(format!("{e:#}"))));
        }
        if !src.unchanged() {
            return Ok(Got::Skipped(Skip::Changed));
        }
        let info = FileInfo {
            size: chunks.iter().map(|c| c.size).sum(),
            sha256: crate::hex_of(&hash.finalize()),
        };
        let objects = files::file_objects(&chunks, &info)?;
        let mut closure: Vec<String> = chunks.iter().map(|c| c.digest.clone()).collect();
        closure.extend(objects.iter().map(|o| o.digest.clone()));
        let hexes: Vec<&str> = objects
            .iter()
            .filter_map(|o| digest_hex(&o.digest))
            .collect();
        if let Err(stop) = self.guarded(self.a.needed(&objects), &hexes, |r| {
            self.a.put_objects(&objects, r)
        })? {
            return Ok(Got::Stopped(stop));
        }
        let object = objects.last().context("a file has a root")?.at(MANIFEST);
        Ok(Got::Stored(Ingested {
            object,
            info,
            chunks: chunks.into_iter().map(|c| c.digest).collect(),
            closure,
        }))
    }
}

fn stop_of(r: WriteRefused) -> Stop {
    match r {
        WriteRefused::Full => Stop::Full,
        WriteRefused::HandingOver => Stop::HandingOver,
    }
}

/// The sha256 of the file `item` below the source, read and not stored: what `compare`
/// checks a file the registry already holds against. Otherwise why it was skipped, or the
/// `stop` that ended the read.
pub(crate) fn sha256_of(
    anchor: &Anchor,
    to_source: &[String],
    item: &Item,
    stop: &dyn Fn() -> Option<Stop>,
) -> Result<std::result::Result<String, Got>> {
    use std::io::Read;
    let mut src = match Opened::open(anchor, to_source, &item.rel, &item.stat) {
        Ok(o) => o,
        Err(skip) => return Ok(Err(Got::Skipped(skip))),
    };
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        if let Some(s) = stop() {
            return Ok(Err(Got::Stopped(s)));
        }
        match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hash.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Ok(Err(Got::Skipped(Skip::Unreadable(e.to_string())))),
        }
    }
    if !src.unchanged() {
        return Ok(Err(Got::Skipped(Skip::Changed)));
    }
    Ok(Ok(crate::hex_of(&hash.finalize())))
}
