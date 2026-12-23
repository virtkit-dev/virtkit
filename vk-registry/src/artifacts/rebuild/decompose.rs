//! Takes a file apart: finds the compressed streams in it, that is, the gzip streams and the
//! compressed ZIP entries. Returns their decompressed content and the recipe that turns this
//! content back into the exact file. The engine that does this runs in a child process, for the
//! same reasons as the engine that rebuilds a file ([`super::worker`]). The registry calls [`run`],
//! and the child runs [`serve`].
//!
//! The registry and the child share one socket. The registry sends the length of the file, then the
//! bytes of the file. The child answers with the length of the recipe blob, the total length of the
//! leaves, the recipe blob, then the leaves end to end. Each length is 64 bits, little endian. If
//! the file holds no compressed stream, the child answers with two zero lengths. If the child
//! fails, or can open none of the compressed streams that it finds, it answers nothing and says why
//! on its standard error.

use std::fs::File;
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::process::ExitCode;

use anyhow::{Context, Result, bail, ensure};
use vk_bitfold::{Formats, Limits as Scan, Outcome, Stream};

use super::worker::{Limits, Program, Until, converse, long, serve_with, take, unfit};
use crate::artifacts::objects::fold::{MAX_FILE, MAX_LEAVES, MAX_RECIPE, recipe_blob};

/// The subcommand of `vk-registry` that runs [`serve`].
pub const SUBCOMMAND: &str = "decompose-file";

/// The lengths that start the child's answer: that of the recipe blob, and that of all the leaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Sizes {
    pub(crate) recipe: u64,
    pub(crate) leaves: u64,
}

impl Sizes {
    const LEN: usize = 16;

    fn of(head: &[u8]) -> Result<Sizes> {
        let (recipe, leaves) = head.split_first_chunk().context("a length")?;
        let leaves = leaves.first_chunk().context("a length")?;
        let (recipe, leaves) = (u64::from_le_bytes(*recipe), u64::from_le_bytes(*leaves));
        if recipe > MAX_RECIPE || leaves > MAX_LEAVES || (recipe == 0 && leaves > 0) {
            return Err(unfit(format!(
                "the child announced a recipe of {recipe} bytes and {leaves} bytes of leaves, \
                 which no fold may have"
            )));
        }
        Ok(Sizes { recipe, leaves })
    }

    /// The length of the answer after these two lengths: the recipe blob and all the leaves.
    pub(crate) fn total(&self) -> u64 {
        self.recipe + self.leaves
    }
}

/// Have a child take apart the file of `size` bytes that `next` gives piece by piece. Once the
/// child has announced the sizes of the recipe blob and of the leaves, `open` makes an empty file,
/// and the recipe blob, then the leaves, are written to that file. Returns `None` if the child
/// found no compressed stream. This function checks that the answer has the announced sizes, and
/// that these sizes are within the limits of a fold. It checks nothing else about the answer.
pub(crate) fn run(
    program: &Program,
    limits: &Limits,
    until: &Until<'_>,
    size: u64,
    next: &mut dyn FnMut() -> Result<Option<Vec<u8>>>,
    open: &mut dyn FnMut(Sizes) -> Result<File>,
) -> Result<Option<Sizes>> {
    let mut head = Vec::new();
    let mut to = None;
    let mut got = 0u64;
    let ended = converse(
        program,
        limits,
        until,
        size.to_le_bytes().to_vec(),
        next,
        &mut |mut bytes| {
            if to.is_none() {
                let (lengths, rest) = bytes.split_at(bytes.len().min(Sizes::LEN - head.len()));
                head.extend(lengths);
                bytes = rest;
                if head.len() < Sizes::LEN {
                    return Ok(());
                }
                let sizes = Sizes::of(&head)?;
                let file = match sizes.recipe {
                    0 => None,
                    _ => Some(open(sizes)?),
                };
                to = Some((sizes, file));
            }
            let Some((sizes, file)) = &to else {
                return Ok(());
            };
            if bytes.len() as u64 > sizes.total() - got {
                return Err(unfit("the child wrote more bytes than it announced".into()));
            }
            if let Some(file) = file {
                let written = file.write_all_at(bytes, got);
                written.context("writing the parts of a file taken apart")?;
            }
            got += bytes.len() as u64;
            Ok(())
        },
    )?;
    match to {
        Some((sizes, file)) if got == sizes.total() => Ok(file.map(|_| sizes)),
        Some((sizes, _)) => {
            let total = sizes.total();
            Err(ended.failure(
                until,
                &format!("wrote {got} of the {total} bytes it announced"),
            )?)
        }
        None => Err(ended.failure(until, "did not announce the size of its answer")?),
    }
}

/// Run the child's side, and return the exit status of the child.
pub fn serve() -> ExitCode {
    serve_with(answer)
}

pub(super) fn answer(mut socket: File) -> Result<()> {
    let size = long(&mut socket)?;
    ensure!(
        size <= MAX_FILE,
        "the file to take apart has {size} bytes, over the limit of {MAX_FILE}"
    );
    let file = take(&mut socket, size).context("reading the file")?;
    // The content of a gzip stream or of a ZIP entry is not scanned for more compressed streams,
    // even if the entry is stored without compression. Scanning this content takes longer, and it
    // saved no space on the files measured.
    let scan = Scan {
        max_depth: 0,
        // This limits each stream. The total over all the streams is checked below.
        max_plain: MAX_LEAVES,
        formats: Formats {
            gzip: true,
            zip: true,
            ..Formats::NONE
        },
        ..Scan::default()
    };
    let d = vk_bitfold::decompose(&file, &scan);
    drop(file);
    // If the recipe needs no engine, no stream was decompressed. `d.streams` does not tell this: it
    // also reports as decomposed the ZIP entries that are stored without compression.
    if d.recipe.engines().is_empty() {
        if let Some((offset, why)) = d.streams.iter().find_map(failure) {
            bail!(
                "none of the compressed streams in the file can be opened. The one at byte \
                 {offset} cannot be opened because of this: {why}"
            );
        }
        return (socket.write_all(&[0; Sizes::LEN])).context("writing the answer");
    }
    let lengths: Vec<u64> = d.leaves.iter().map(|l| l.len() as u64).collect();
    let leaves = lengths.iter().sum::<u64>();
    if leaves > MAX_LEAVES {
        bail!("the file holds {leaves} bytes once decompressed, over the limit of {MAX_LEAVES}");
    }
    let recipe = recipe_blob(&lengths, &d.recipe.to_bytes()?)?;
    let head = [recipe.len() as u64, leaves].map(u64::to_le_bytes).concat();
    for part in [&head, &recipe].into_iter().chain(&d.leaves) {
        socket.write_all(part).context("writing the answer")?;
    }
    Ok(())
}

/// The offset of the stream `s` in the file and the reason why it could not be opened. `None` if it
/// was opened, or if its format is not one that the child opens.
fn failure(s: &Stream) -> Option<(usize, &str)> {
    match &s.outcome {
        Outcome::Failed(why) => Some((s.offset, why)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::super::rebuild;
    use super::super::tests::{gzip, words, zip};
    use super::super::worker::tests::{patiently, program};
    use super::*;
    use crate::artifacts::Artifacts;
    use crate::artifacts::dirs::tests::open;
    use crate::artifacts::objects::fold::{Engine, Fold, Span, parse_recipe};
    use crate::artifacts::objects::{Chunk, FileInfo};

    /// Have a child in `mode` take `bytes` apart, and write its answer to a file of the store `a`.
    /// Returns the recipe blob and the leaves, or `None` if the child found nothing to open.
    fn taken_apart(a: &Artifacts, mode: &str, bytes: &[u8]) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let to = super::super::private_file(&a.store)?;
        let mut pieces = bytes.chunks(10_000).map(|c| c.to_vec());
        let sizes = run(
            &program(mode),
            &Limits::default(),
            &patiently(),
            bytes.len() as u64,
            &mut || Ok(pieces.next()),
            &mut |_| Ok(to.try_clone()?),
        )?;
        let Some(sizes) = sizes else {
            assert_eq!(to.metadata()?.len(), 0);
            return Ok(None);
        };
        assert_eq!(to.metadata()?.len(), sizes.total());
        let mut recipe = vec![0; sizes.recipe as usize];
        let mut leaves = vec![0; sizes.leaves as usize];
        to.read_exact_at(&mut recipe, 0)?;
        to.read_exact_at(&mut leaves, sizes.recipe)?;
        Ok(Some((recipe, leaves)))
    }

    /// The leaves of a ZIP file and of a gzip file hold their content, and the file can be rebuilt
    /// from the recipe and the leaves.
    #[test]
    fn a_file_is_taken_apart_and_rebuilt() {
        let content = words(1, 200_000);
        let a = open("decompose-rebuild");
        for bytes in [zip(&[("a", &content), ("b", b"b")]), gzip(&content)] {
            let apart = taken_apart(&a, "decompose", &bytes).unwrap();
            let (recipe, leaves) = apart.unwrap();
            assert!(leaves.windows(content.len()).any(|w| w == content));

            let put = |b: &[u8]| Chunk {
                digest: a.store.put_blob(b).unwrap(),
                size: b.len() as u64,
            };
            let info = FileInfo {
                size: bytes.len() as u64,
                sha256: crate::sha256_hex_raw(&bytes),
            };
            let leaves = [put(&leaves)];
            parse_recipe(&recipe, &leaves).unwrap();
            let fold = Fold {
                file: format!("sha256:{}", info.sha256),
                info: info.clone(),
                spans: vec![Span::Folded {
                    recipe: put(&recipe),
                    engine: Engine::current(),
                    leaves: leaves.to_vec(),
                    output: info,
                }],
            };
            let to = super::super::private_file(&a.store).unwrap();
            let (program, limits) = (program("rebuild"), Limits::default());
            rebuild(&a.store, &fold, &to, &program, &limits, &patiently()).unwrap();
            let mut rebuilt = vec![0; bytes.len()];
            to.read_exact_at(&mut rebuilt, 0).unwrap();
            assert!(rebuilt == bytes);
        }
    }

    /// If the file holds no compressed stream, no output file is made. If the child finds
    /// compressed streams but can open none of them, the error gives the reason for the first one.
    #[test]
    fn a_file_with_nothing_to_open_makes_no_output() {
        let a = open("decompose-nothing");
        for bytes in [
            words(2, 50_000),
            // A ZIP entry that is stored without compression.
            [
                &b"PK\x03\x04"[..],
                &[20u16, 0, 0, 0, 0x21].map(u16::to_le_bytes).concat(),
                &[0, 50_000u32, 50_000].map(u32::to_le_bytes).concat(),
                &[1u16, 0].map(u16::to_le_bytes).concat(),
                b"a",
                &words(3, 50_000),
            ]
            .concat(),
            Vec::new(),
        ] {
            assert!(taken_apart(&a, "decompose", &bytes).unwrap().is_none());
        }
        // `w`, the first byte after the magic number, sets flags that no gzip file may have.
        let bytes = [b"\x1f\x8b\x08", &words(4, 50_000)[..]].concat();
        let why = format!("{:#}", taken_apart(&a, "decompose", &bytes).unwrap_err());
        assert!(why.contains("at byte 0 cannot be opened"), "{why}");
        assert!(why.contains("gzip reserved flags"), "{why}");
    }

    /// The answer of the child is not trusted. An answer that is not what the child announced, or
    /// that is over the limits of a fold, is an error.
    #[test]
    fn a_child_that_misbehaves_is_an_error() {
        let a = open("decompose-misbehaves");
        let why = |mode: &str| format!("{:#}", taken_apart(&a, mode, b"a file").unwrap_err());
        let over = "which no fold may have";
        let long = "more bytes than it announced";
        for (mode, says) in [
            ("crash", "the last words"),
            ("says:-,-,0", "did not announce the size of its answer"),
            ("says:67108865,0,0", over),
            ("says:100,1073741825,0", over),
            ("says:0,100,100", over),
            (
                "says:100,100,150",
                "wrote 150 of the 200 bytes it announced",
            ),
            ("says:100,100,201", long),
            ("says:0,0,1", long),
        ] {
            let why = why(mode);
            assert!(why.contains(says), "{mode}: {why}");
        }
    }
}
