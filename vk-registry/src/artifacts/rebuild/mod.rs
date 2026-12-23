//! Rebuilds a file from its fold ([`super::objects::fold`]). Once gc has freed the file's chunks,
//! this is the only way to get the file back.
//!
//! [`decompose`] does the reverse: it takes a file apart, which is the first step of making a fold.

pub(crate) mod body;
pub(crate) mod copies;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "a later change folds files with this module")
)]
pub mod decompose;
pub mod worker;

use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::FileExt;

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};

use super::objects::Chunk;
use super::objects::fold::{self, Fold, MAX_LEAF_BLOB, MAX_RECIPE, Span};
use crate::{Store, digest_hex};
use worker::{Limits, Program, Until};

/// What a reader is told when a file is not rebuilt for now. `BUSY`: there is no turn or no room.
/// `CHANGED`: the way the store holds the file changed meanwhile, or the registry is being
/// replaced.
pub(super) const BUSY: &str = "no capacity to rebuild this file now: try again";
pub(super) const CHANGED: &str = "this file is temporarily unavailable: try again";

/// Rebuild the whole file of `fold` into `to`, and check that the result is that file. `to` must be
/// empty, and nothing else may use it. The digest of every blob is checked, and a child process
/// rebuilds each folded span. After an error, `to` may hold anything.
pub(crate) fn rebuild(
    store: &Store,
    fold: &Fold,
    to: &File,
    program: &Program,
    limits: &Limits,
    until: &Until<'_>,
) -> Result<()> {
    let mut out = Output {
        to,
        at: 0,
        whole: Sha256::new(),
        span: Sha256::new(),
    };
    for (i, span) in fold.spans.iter().enumerate() {
        let from = out.at;
        match span {
            Span::Raw { chunks, skip, len } => {
                let (mut skip, mut left) = (*skip as usize, *len as usize);
                for c in chunks {
                    until.left()?;
                    let bytes = sound_blob(store, c, MAX_LEAF_BLOB)?;
                    let bytes = bytes.get(skip..).unwrap_or_default();
                    let bytes = &bytes[..bytes.len().min(left)];
                    out.write(bytes)?;
                    left -= bytes.len();
                    skip = 0;
                }
            }
            Span::Folded {
                recipe,
                leaves,
                output,
                ..
            } => {
                let recipe = sound_blob(store, recipe, MAX_RECIPE)?;
                fold::parse_recipe(&recipe, leaves).with_context(|| format!("span {i}"))?;
                let mut leaves = leaves.iter();
                out.span = Sha256::new();
                worker::run(
                    program,
                    limits,
                    until,
                    output.size,
                    recipe,
                    &mut || {
                        let leaf = leaves.next();
                        leaf.map(|l| sound_blob(store, l, MAX_LEAF_BLOB))
                            .transpose()
                    },
                    &mut |bytes| out.write(bytes),
                )
                .with_context(|| format!("rebuilding span {i}"))?;
                let sha256 = crate::hex_of(&std::mem::take(&mut out.span).finalize());
                ensure!(
                    sha256 == output.sha256,
                    "span {i} rebuilds to sha256 {sha256}, not {}",
                    output.sha256
                );
            }
        }
        ensure!(
            out.at - from == span.len(),
            "span {i} rebuilds to {} bytes, not {}",
            out.at - from,
            span.len()
        );
    }
    let sha256 = crate::hex_of(&out.whole.finalize());
    ensure!(
        out.at == fold.info.size && sha256 == fold.info.sha256,
        "the fold rebuilds {} bytes with sha256 {sha256}, but the file has {} bytes with sha256 {}",
        out.at,
        fold.info.size,
        fold.info.sha256
    );
    // The sync may take long. Do not start it if the rebuild must end.
    until.left()?;
    // The checks above cover the bytes given to the kernel. If the kernel failed to write some of
    // them, this sync reports the failure. Without the sync, later reads could return other bytes.
    to.sync_data().context("writing the rebuilt file")
}

/// Read the blob `c`, which may have at most `most` bytes, and check its size and digest.
fn sound_blob(store: &Store, c: &Chunk, most: u64) -> Result<Vec<u8>> {
    let hex = digest_hex(&c.digest).context("a blob has an invalid digest")?;
    let cap = usize::try_from(c.size.min(most))?;
    let bytes = store
        .read_blob_capped(hex, cap)?
        .with_context(|| format!("the blob {} is missing, or too large", c.digest))?;
    ensure!(
        bytes.len() as u64 == c.size && crate::sha256_hex_raw(&bytes) == hex,
        "the blob {} is damaged",
        c.digest
    );
    Ok(bytes)
}

/// The file being written, with the digest so far of the whole file and of the current span.
struct Output<'a> {
    to: &'a File,
    at: u64,
    whole: Sha256,
    span: Sha256,
}

impl Output<'_> {
    fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.to
            .write_all_at(bytes, self.at)
            .context("writing the rebuilt file")?;
        self.at += bytes.len() as u64;
        self.whole.update(bytes);
        self.span.update(bytes);
        Ok(())
    }
}

/// Create an empty file on the store's filesystem that only this process can reach. The file has no
/// name, so nothing else can open it. It disappears when its last descriptor is closed, however the
/// process ends.
pub(crate) fn private_file(store: &Store) -> Result<File> {
    let dir = store.uploads()?;
    // SAFETY: the path is NUL-terminated, and `dir` stays open for the call.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c".".as_ptr(),
            libc::O_TMPFILE | libc::O_EXCL | libc::O_RDWR | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd >= 0 {
        // SAFETY: just opened, and nothing else owns it.
        return Ok(unsafe { File::from_raw_fd(fd) });
    }
    let e = std::io::Error::last_os_error();
    // The filesystem does not support files without a name, or the kernel does not know `O_TMPFILE`
    // and took the call for an attempt to open the directory itself.
    match e.raw_os_error() {
        Some(libc::EOPNOTSUPP | libc::EISDIR | libc::ENOENT | libc::EINVAL) => unnamed(&dir),
        _ => Err(e).with_context(|| format!("making a file in {}", dir.shown().display())),
    }
}

/// Like [`private_file`], where files without a name are not supported: create the file with a
/// name, then remove the name at once. A crash in between leaves an empty file, which gc removes
/// like any abandoned upload.
fn unnamed(dir: &std::sync::Arc<vk_fs::Dir>) -> Result<File> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let name = dir.hold(std::ffi::OsStr::new(&format!(
        "rebuilt-{}-{nanos}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    )));
    let how = vk_fs::Open::new().read().write().create_new(0o600);
    let file = name
        .open_with(how)
        .with_context(|| format!("creating {name}"))?;
    name.unlink().with_context(|| format!("removing {name}"))?;
    Ok(file)
}

#[cfg(test)]
mod reads;

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Write;

    use vk_bitfold::{Formats, Outcome};

    use super::super::dirs::tests::open;
    use super::super::folds::FoldChange;
    use super::super::folds::tests::store_cut;
    use super::super::objects::FileInfo;
    use super::super::objects::fold::Engine;
    use super::*;

    /// `len` bytes of words, which compress well. The same `seed` always gives the same bytes.
    pub(super) fn words(seed: u64, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len + 16);
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        while out.len() < len {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            write!(out, "word{} ", x % 5000).unwrap();
        }
        out.truncate(len);
        out
    }

    pub(super) fn gzip(content: &[u8]) -> Vec<u8> {
        let mut w = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(6));
        w.write_all(content).unwrap();
        w.finish().unwrap()
    }

    /// A ZIP of `files`, each deflated.
    pub(super) fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let (mut out, mut directory) = (Vec::new(), Vec::new());
        for (name, content) in files {
            let mut w = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::new(6));
            w.write_all(content).unwrap();
            let packed = w.finish().unwrap();
            let mut crc = flate2::Crc::new();
            crc.update(content);
            // The header fields from the version needed to extract to the length of the extra
            // field.
            let mut entry = Vec::new();
            entry.extend([20u16, 0, 8, 0, 0x21].map(u16::to_le_bytes).concat());
            let sizes = [crc.sum(), packed.len() as u32, content.len() as u32];
            entry.extend(sizes.map(u32::to_le_bytes).concat());
            entry.extend([name.len() as u16, 0].map(u16::to_le_bytes).concat());
            let at = out.len() as u32;
            out.extend(b"PK\x03\x04");
            out.extend(&entry);
            out.extend(name.as_bytes());
            out.extend(&packed);
            directory.extend(b"PK\x01\x02\x14\x00");
            directory.extend(&entry);
            directory.extend([0u8; 10]);
            directory.extend(at.to_le_bytes());
            directory.extend(name.as_bytes());
        }
        let (at, n) = (out.len() as u32, files.len() as u16);
        out.extend(&directory);
        out.extend(b"PK\x05\x06\0\0\0\0");
        out.extend([n, n].map(u16::to_le_bytes).concat());
        out.extend([directory.len() as u32, at].map(u32::to_le_bytes).concat());
        out.extend([0, 0]);
        out
    }

    /// Fold `bytes`, a ZIP or a gzip file, with the engine itself, and return the folded span. The
    /// recipe and the leaves are stored through `change`, the leaves in blobs of `cut` bytes.
    pub(super) fn span_of(change: &mut FoldChange<'_>, bytes: &[u8], cut: usize) -> Span {
        let limits = vk_bitfold::Limits {
            formats: Formats {
                gzip: true,
                zip: true,
                ..Formats::NONE
            },
            ..Default::default()
        };
        let d = vk_bitfold::decompose(bytes, &limits);
        let unfolded = |s: &vk_bitfold::Stream| s.outcome == Outcome::Decomposed;
        assert!(!d.streams.is_empty() && d.streams.iter().all(unfolded));
        let lengths: Vec<u64> = d.leaves.iter().map(|l| l.len() as u64).collect();
        let recipe = d.recipe.to_bytes().unwrap();
        let mut put = |b: &[u8]| change.put(b).unwrap().unwrap();
        Span::Folded {
            recipe: put(&fold::recipe_blob(&lengths, &recipe).unwrap()),
            engine: Engine::current(),
            leaves: d.leaves.concat().chunks(cut).map(put).collect(),
            output: info(bytes),
        }
    }

    fn info(bytes: &[u8]) -> FileInfo {
        FileInfo {
            size: bytes.len() as u64,
            sha256: crate::sha256_hex_raw(bytes),
        }
    }

    /// The bytes a child in `mode` rebuilds from `fold`.
    fn rebuilt_as(store: &Store, fold: &Fold, mode: &str) -> Result<Vec<u8>> {
        let to = private_file(store)?;
        let until = worker::tests::patiently();
        let limits = Limits::default();
        rebuild(
            store,
            fold,
            &to,
            &worker::tests::program(mode),
            &limits,
            &until,
        )?;
        let mut bytes = vec![0; to.metadata()?.len() as usize];
        to.read_exact_at(&mut bytes, 0)?;
        Ok(bytes)
    }

    fn rebuilt(store: &Store, fold: &Fold) -> Result<Vec<u8>> {
        rebuilt_as(store, fold, "rebuild")
    }

    fn why(r: Result<Vec<u8>>) -> String {
        format!("{:#}", r.unwrap_err())
    }

    /// A ZIP and a gzip file are rebuilt exactly, both when each is a whole file and when they are
    /// folded spans of a larger file whose other spans are raw. The engine's leaves may be larger
    /// or smaller than the leaf blobs.
    #[test]
    fn a_file_is_rebuilt_from_any_list_of_spans() {
        let a = open("rebuild");
        let zip = zip(&[
            ("a", &words(1, 300_000)),
            ("b", &words(2, 20)),
            ("c", &words(3, 90_000)),
        ]);
        let gzip = gzip(&words(4, 200_000));
        // The edges of the spans fall within chunks.
        const CHUNK: usize = 1000;
        let (head, gap) = (b"before it", b"between".as_slice());
        let whole = [head, &zip[..], gap, &gzip[..], b"."].concat();
        let file = store_cut(&a, &whole, CHUNK).1.digest;
        let mut change = a.change_fold(&file).unwrap().unwrap();
        for cut in [1000, 64 << 10, 1 << 20] {
            for one in [&zip, &gzip] {
                let fold = Fold {
                    file: file.clone(),
                    info: info(one),
                    spans: vec![span_of(&mut change, one, cut)],
                };
                assert!(rebuilt(&a.store, &fold).unwrap() == *one);
            }
        }
        let raw = |from: usize, len: usize| Span::Raw {
            chunks: change.chunks()[from / CHUNK..(from + len).div_ceil(CHUNK)].to_vec(),
            skip: (from % CHUNK) as u64,
            len: len as u64,
        };
        let raws = [
            raw(0, head.len()),
            raw(head.len() + zip.len(), gap.len()),
            raw(whole.len() - 1, 1),
        ];
        let [first, middle, last] = raws;
        let spans = vec![
            first,
            span_of(&mut change, &zip, 5000),
            middle,
            span_of(&mut change, &gzip, 5000),
            last,
        ];
        let fold = Fold {
            file: file.clone(),
            info: info(&whole),
            spans,
        };
        fold.check_against(&info(&whole), change.chunks()).unwrap();
        assert!(rebuilt(&a.store, &fold).unwrap() == whole);
        let until = worker::tests::patiently();
        change.check_rebuild(&fold.spans, &until).unwrap();
        let refused = change.check_rebuild(&fold.spans[1..], &until).unwrap_err();
        assert!(
            format!("{refused:#}").contains("a fold covers"),
            "{refused:#}"
        );
        let mut newer = fold.spans.clone();
        let Span::Folded { engine, .. } = &mut newer[1] else {
            unreachable!()
        };
        engine.version += 1;
        let refused = change.check_rebuild(&newer, &until).unwrap_err();
        assert!(refused.to_string().contains("this release does not have"));
        // These spans have the right lengths, but one of them gives a wrong sha256 for its output.
        let mut wrong = fold.spans.clone();
        let Span::Folded { output, .. } = &mut wrong[1] else {
            unreachable!()
        };
        output.sha256 = "0".repeat(64);
        let refused = change.check_rebuild(&wrong, &until).unwrap_err();
        assert!(format!("{refused:#}").contains("rebuilds to sha256"));

        // The whole file is checked too: every span may be right in a file that is not the expected
        // one.
        let mut other = fold.clone();
        other.info.sha256 = "0".repeat(64);
        assert!(why(rebuilt(&a.store, &other)).contains("the fold rebuilds"));
    }

    /// The rebuild fails if a blob is missing or damaged, or if the child writes the wrong bytes.
    #[test]
    fn no_wrong_byte_is_rebuilt() {
        let a = open("rebuild-wrong");
        let bytes = gzip(&words(5, 100_000));
        let file = store_cut(&a, &bytes, 1000).1.digest;
        let mut change = a.change_fold(&file).unwrap().unwrap();
        let span = span_of(&mut change, &bytes, 10_000);
        let fold = Fold {
            file,
            info: info(&bytes),
            spans: vec![span],
        };
        assert!(why(rebuilt_as(&a.store, &fold, "wrong")).contains("span 0 rebuilds to sha256"));
        for blob in fold.blobs() {
            let hex = digest_hex(&blob.digest).unwrap();
            let (held, zstd) = a.store.find_blob(hex).unwrap();
            let path = crate::path_of(held);
            let stored = std::fs::read(&path).unwrap();
            std::fs::remove_file(&path).unwrap();
            assert!(why(rebuilt(&a.store, &fold)).contains("is missing"));
            let mut raw = a_blob(&stored, zstd);
            raw[0] ^= 1;
            let damaged = match zstd {
                true => zstd::encode_all(&raw[..], 3).unwrap(),
                false => raw,
            };
            std::fs::write(&path, damaged).unwrap();
            assert!(why(rebuilt(&a.store, &fold)).contains("is damaged"));
            std::fs::write(&path, stored).unwrap();
        }
        assert!(rebuilt(&a.store, &fold).unwrap() == bytes);
    }

    /// The rebuild fails if the kernel cannot write the rebuilt file to the disk.
    #[test]
    fn a_rebuilt_file_is_written_to_the_disk() {
        let a = open("rebuild-disk");
        let bytes = gzip(&words(6, 20_000));
        let file = store_cut(&a, &bytes, 1000).1.digest;
        let mut change = a.change_fold(&file).unwrap().unwrap();
        let fold = Fold {
            file,
            info: info(&bytes),
            spans: vec![span_of(&mut change, &bytes, 10_000)],
        };
        // `/dev/null` accepts any bytes, but syncing it fails.
        let null = File::options().write(true).open("/dev/null").unwrap();
        let ran = rebuild(
            &a.store,
            &fold,
            &null,
            &worker::tests::program("rebuild"),
            &Limits::default(),
            &worker::tests::patiently(),
        );
        assert!(why(ran.map(|()| Vec::new())).contains("writing the rebuilt file"));
    }

    fn a_blob(stored: &[u8], zstd: bool) -> Vec<u8> {
        match zstd {
            true => zstd::decode_all(stored).unwrap(),
            false => stored.to_vec(),
        }
    }

    /// A rebuilt file has no name, whichever way the file is created.
    #[test]
    fn a_rebuilt_file_has_no_name() {
        let a = open("rebuild-private");
        let uploads = a.store.uploads().unwrap();
        for file in [private_file(&a.store).unwrap(), unnamed(&uploads).unwrap()] {
            file.write_all_at(b"bytes", 0).unwrap();
            let mut read = [0; 5];
            file.read_exact_at(&mut read, 0).unwrap();
            assert_eq!(&read, b"bytes");
            use std::os::unix::fs::MetadataExt;
            let meta = file.metadata().unwrap();
            assert_eq!((meta.nlink(), meta.mode() & 0o777), (0, 0o600));
        }
        let names = uploads.entries().unwrap();
        let mut names = names.map(|e| e.unwrap().into_name().into_string().unwrap());
        assert!(!names.any(|n| n.starts_with("rebuilt-")));
    }
}
