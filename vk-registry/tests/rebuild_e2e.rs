//! Files taken apart and rebuilt by the `vk-registry` binary itself. One test runs only the child
//! processes that do this. The other runs a registry that serves a file whose chunks are gone.

use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use vk_registry::artifacts::rebuild::{decompose, worker};

mod folded;

/// Run the hidden `subcommand`, which reads its standard input, a socket, and answers on the same
/// socket. Send it the numbers `head`, then `parts`. Returns its answer. The child must close the
/// socket and exit with success.
fn answer(subcommand: &str, head: &[usize], parts: &[&[u8]]) -> Vec<u8> {
    let (mut ours, theirs) = UnixStream::pair().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_vk-registry"))
        .arg(subcommand)
        .env_clear()
        .stdin(OwnedFd::from(theirs))
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    for n in head {
        ours.write_all(&(*n as u64).to_le_bytes()).unwrap();
    }
    for part in parts {
        ours.write_all(part).unwrap();
    }
    ours.shutdown(std::net::Shutdown::Write).unwrap();
    let mut out = Vec::new();
    ours.read_to_end(&mut out).unwrap();
    assert!(child.wait().unwrap().success());
    out
}

/// One hidden subcommand takes a file apart into a recipe and its leaves. The other rebuilds the
/// file from them.
#[test]
fn the_binary_takes_a_file_apart_and_rebuilds_it() {
    let gzip = folded::gzip();
    let apart = answer(decompose::SUBCOMMAND, &[gzip.len()], &[&gzip]);
    let (head, rest) = apart.split_at(16);
    let [recipe, leaves] =
        [&head[..8], &head[8..]].map(|n| u64::from_le_bytes(n.try_into().unwrap()) as usize);
    assert!(recipe > 0 && leaves > gzip.len());
    assert_eq!(rest.len(), recipe + leaves);
    let rebuilt = answer(worker::SUBCOMMAND, &[gzip.len(), recipe], &[rest]);
    assert!(rebuilt == gzip);
}

/// A process that is killed when the test ends, whether the test passes or fails.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A registry serves a published file whose chunks are gone. A child process of the registry
/// rebuilds the file.
#[test]
fn a_registry_serves_a_folded_file() {
    let dir = std::env::temp_dir().join(format!("vk-registry-rebuild-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let bytes = folded::publish_folded(&dir.join("image"), &dir.join("artifacts"));

    // With a maintenance key, the read needs free disk space for the file, plus 1 GiB. A public
    // reader would need 2 GiB more, which stay free for CI jobs.
    let key = format!("vkm_{}", "1".repeat(64));
    let keys = dir.join("keys");
    let line = format!("sha256:{} test\n", folded::sha256(key.as_bytes()));
    std::fs::write(&keys, line).unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = port.local_addr().unwrap();
    drop(port);
    let config = dir.join("config.toml");
    std::fs::write(
        &config,
        format!(
            "addr = \"{addr}\"\nroot = {:?}\n[artifacts]\nroot = {:?}\ncap = \"1G\"\n\
             maintenance_keys = {keys:?}\n[[publish.root]]\nname = \"product\"\n",
            dir.join("image"),
            dir.join("artifacts"),
        ),
    )
    .unwrap();
    let registry = Command::new(env!("CARGO_BIN_EXE_vk-registry"))
        .args(["serve", "--config"])
        .arg(&config)
        .env_remove("NOTIFY_SOCKET")
        .spawn()
        .unwrap();
    let _registry = Running(registry);
    let patience = Instant::now() + Duration::from_secs(60);
    let mut stream = loop {
        match std::net::TcpStream::connect(addr) {
            Ok(stream) => break stream,
            Err(e) => assert!(Instant::now() < patience, "{e}"),
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    write!(
        stream,
        "GET /artifacts/dir/product:top/f.gz HTTP/1.1\r\nHost: localhost\r\n\
         Authorization: Bearer {key}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).unwrap();
    let head = answer.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let status = String::from_utf8_lossy(&answer[..head]);
    assert!(status.starts_with("HTTP/1.1 200 "), "{status}");
    assert!(answer[head..] == bytes);
    let _ = std::fs::remove_dir_all(&dir);
}
