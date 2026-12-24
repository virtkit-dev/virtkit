//! Runs the engine that takes a file apart in a child process, for the same reasons as the engine
//! that rebuilds a file ([`super::worker`]). [`run`] is the registry's side, [`serve`] the child's.
//!
//! The registry and the child share one socket. The registry sends the length of the file, then the
//! bytes of the file. The child answers with the length of the recipe blob, the total length of the
//! leaves, the recipe blob, then the leaves end to end. Each length is 64 bits, little endian. If
//! the child opened no compressed stream, it answers with two zero lengths. If the child fails, it
//! answers nothing and says why on its standard error.

use std::fs::File;
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::process::ExitCode;

use anyhow::{Context, Result, bail, ensure};
use vk_bitfold::{Formats, Limits as Scan, Outcome};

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
/// found no compressed stream to open. This function checks that the answer has the announced sizes
/// and that these are within the limits of a fold. It checks nothing else about the answer.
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
        _ => Err(ended.failure(until, &format!("wrote {got} bytes, not a complete answer"))?),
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
    // A compressed stream inside another compressed stream is left compressed. Opening these inner
    // streams costs more, and gained nothing on the files this was measured on.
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
    if !d.streams.iter().any(|s| s.outcome == Outcome::Decomposed) {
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
