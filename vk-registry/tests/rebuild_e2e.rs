//! The child process that rebuilds files, run from the `vk-registry` binary itself.

use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};

use vk_registry::artifacts::objects::fold;
use vk_registry::artifacts::rebuild::worker::SUBCOMMAND;

/// The hidden subcommand reads a recipe and its leaves from standard input, which is a socket. It
/// writes the rebuilt bytes to the same socket, closes the socket and exits with success.
#[test]
fn the_binary_rebuilds_a_span() {
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(6));
    for n in 0..20_000 {
        write!(gzip, "line {n}, ").unwrap();
    }
    let gzip = gzip.finish().unwrap();
    let d = vk_bitfold::decompose(&gzip, &Default::default());
    assert!(!d.leaves.is_empty());
    let lengths: Vec<u64> = d.leaves.iter().map(|l| l.len() as u64).collect();
    let recipe = fold::recipe_blob(&lengths, &d.recipe.to_bytes().unwrap()).unwrap();

    let (mut ours, theirs) = UnixStream::pair().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_vk-registry"))
        .arg(SUBCOMMAND)
        .env_clear()
        .stdin(OwnedFd::from(theirs))
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    for n in [gzip.len(), recipe.len()] {
        ours.write_all(&(n as u64).to_le_bytes()).unwrap();
    }
    ours.write_all(&recipe).unwrap();
    ours.write_all(&d.leaves.concat()).unwrap();
    ours.shutdown(std::net::Shutdown::Write).unwrap();
    let mut out = Vec::new();
    ours.read_to_end(&mut out).unwrap();
    assert!(child.wait().unwrap().success());
    assert!(out == gzip);
}
