//! `vk cp` with a Linux guest: one file in or out through its vk-agent, as root.
//! Windows guests copy through qemu-ga ([`crate::winexec`]).

use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use tokio_util::sync::CancellationToken;
use vk_core::addr::SocketAddr;
use vk_core::messages::Fd;

use crate::guestexec::{GUEST_ROOT, OutputSink, exec_in};

/// How much of a file is held in memory at once.
const PIECE: u64 = 16 << 20;

/// How much of a guest command's error message is kept.
const SAID: usize = 4 << 10;

/// How often a copy out of the guest is tried when its end is lost.
const TRIES: u32 = 3;

/// Empty the file `$1`, or create it with mode `$2`. A device would take each [`APPEND`] at its
/// start, and a FIFO would block.
const START: &str = r#"if [ ! -e "$1" ]; then umask 077 && : >"$1" && chmod "$2" "$1"
elif [ -f "$1" ]; then : >"$1"
else echo "it is not a regular file" >&2; exit 1; fi"#;

const APPEND: &str = r#"cat >>"$1""#;

/// Check that the file `$1` can be read, and print its mode where there is a `stat`.
const READABLE: &str = r#"if [ -e "$1" ] && [ ! -f "$1" ]; then
	echo "it is not a regular file" >&2; exit 1
fi
: <"$1" || exit 1
stat -L -c %a "$1" 2>/dev/null || :"#;

/// Print the file `$1`, then `$2`, whose absence tells that the end was lost: agents up to
/// 0.142.0 drop what is not read soon after a program ends.
const PRINT: &str = r#"cat <"$1" && printf %s "$2""#;

/// Check that `remote` can name a file in the guest. The agent would resolve a relative path
/// against a directory of its own.
pub fn check_path(remote: &str) -> Result<()> {
    if !remote.starts_with('/') || remote.ends_with('/') {
        bail!(
            "the guest side must be a file's absolute path, not a directory: vk cp copies one file"
        );
    }
    Ok(())
}

/// Copy the host file `local` to `remote` ([`check_path`]) in the guest whose vk-agent is at
/// `addr`. As with `cp`, an existing file keeps its mode and owner; a new one takes the mode
/// of `local`. The directory must exist.
pub async fn copy_in(addr: &SocketAddr, local: &Path, remote: &str) -> Result<()> {
    copy_in_as(addr, local, remote, Some(GUEST_ROOT)).await
}

/// Copy the file `remote` ([`check_path`]) in the guest whose vk-agent is at `addr` to the host
/// file `local`, which is left alone if the guest's cannot be opened. Modes are as in [`copy_in`].
pub async fn copy_out(addr: &SocketAddr, remote: &str, local: &Path) -> Result<()> {
    copy_out_as(addr, remote, local, Some(GUEST_ROOT)).await
}

async fn copy_in_as(
    addr: &SocketAddr,
    local: &Path,
    remote: &str,
    user: Option<&str>,
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let reading = || format!("reading {}", local.display());
    let mut file = std::fs::File::open(local).with_context(reading)?;
    let meta = file.metadata().with_context(reading)?;
    if meta.is_dir() {
        bail!("{} is a directory: vk cp copies one file", local.display());
    }
    let mode = format!("{:o}", meta.permissions().mode() & 0o777);
    let writing = || format!("writing {remote} in the guest");
    let nothing: fn(&[u8]) -> std::io::Result<()> = |_| Ok(());
    sh(addr, START, &[remote, &mode], Vec::new(), user, nothing)
        .await
        .with_context(writing)?;
    loop {
        let mut piece = Vec::new();
        (&mut file)
            .take(PIECE)
            .read_to_end(&mut piece)
            .with_context(reading)?;
        if piece.is_empty() {
            return Ok(());
        }
        sh(addr, APPEND, &[remote], piece, user, nothing)
            .await
            .with_context(writing)?;
    }
}

async fn copy_out_as(
    addr: &SocketAddr,
    remote: &str,
    local: &Path,
    user: Option<&str>,
) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    let reading = || format!("reading {remote} in the guest");
    let mode = Arc::new(Mutex::new(Vec::new()));
    let said = mode.clone();
    let keep = move |bytes: &[u8]| {
        said.lock().unwrap().extend_from_slice(bytes);
        Ok(())
    };
    sh(addr, READABLE, &[remote], Vec::new(), user, keep)
        .await
        .with_context(reading)?;
    let mode = String::from_utf8_lossy(&mode.lock().unwrap())
        .trim()
        .to_string();
    let mode = u32::from_str_radix(&mode, 8).map_or(0o666, |mode| mode & 0o777);
    for _ in 0..TRIES {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(local)
            .with_context(|| format!("creating {}", local.display()))?;
        if print(addr, PRINT, remote, file, user)
            .await
            .with_context(reading)?
        {
            return Ok(());
        }
    }
    bail!("reading {remote} in the guest: the end of the file did not arrive")
}

/// Write what `script` ([`PRINT`]) prints of `remote` to `file`. Return whether all of it came.
async fn print(
    addr: &SocketAddr,
    script: &str,
    remote: &str,
    file: std::fs::File,
    user: Option<&str>,
) -> Result<bool> {
    let end = format!("vk-end-{:016x}", crate::qga::sync_id());
    let held = Arc::new(Mutex::new(Held {
        file,
        keep: end.len(),
        tail: Vec::new(),
    }));
    let out = held.clone();
    let write = move |bytes: &[u8]| out.lock().unwrap().write(bytes);
    sh(addr, script, &[remote, &end], Vec::new(), user, write).await?;
    Ok(held.lock().unwrap().tail == end.as_bytes())
}

/// Writes what it is given to `file`, but for the last `keep` bytes, which it holds in `tail`.
struct Held {
    file: std::fs::File,
    keep: usize,
    tail: Vec<u8>,
}

impl Held {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.tail.extend_from_slice(bytes);
        let past = self.tail.len().saturating_sub(self.keep);
        self.file.write_all(&self.tail[..past])?;
        self.tail.drain(..past);
        Ok(())
    }
}

/// Run the `/bin/sh` program `script` with `args` and `stdin`, handing its stdout to `out`.
/// Fail with its stderr if it does, and end it if `out` fails.
async fn sh(
    addr: &SocketAddr,
    script: &str,
    args: &[&str],
    stdin: Vec<u8>,
    user: Option<&str>,
    out: impl FnMut(&[u8]) -> std::io::Result<()> + Send + 'static,
) -> Result<()> {
    let mut command = ["/bin/sh", "-c", script, "vk"].map(String::from).to_vec();
    command.extend(args.iter().map(|a| a.to_string()));
    let said = Arc::new(Mutex::new(Vec::new()));
    let failed = Arc::new(Mutex::new(None));
    let cancel = CancellationToken::new();
    let sink = {
        let (said, failed, cancel) = (said.clone(), failed.clone(), cancel.clone());
        let out = Mutex::new(out);
        OutputSink::Routed(Arc::new(move |fd, bytes| {
            if matches!(fd, Fd::Stderr) {
                let mut said = said.lock().unwrap();
                let room = SAID.saturating_sub(said.len());
                said.extend_from_slice(&bytes[..bytes.len().min(room)]);
                return;
            }
            let mut failed = failed.lock().unwrap();
            if failed.is_none()
                && let Err(e) = (out.lock().unwrap())(bytes)
            {
                *failed = Some(e);
                cancel.cancel();
            }
        }))
    };
    let user = user.map(str::to_string);
    let ended = exec_in(
        addr,
        &command,
        vec![],
        None,
        stdin,
        user,
        &sink,
        Some(&cancel),
    )
    .await;
    if let Some(e) = failed.lock().unwrap().take() {
        return Err(e).context("writing it on the host");
    }
    let ended = ended?;
    if ended.code == Some(0) {
        return Ok(());
    }
    let said = said.lock().unwrap();
    match (String::from_utf8_lossy(&said).trim(), ended.signal) {
        ("", Some(signal)) => bail!("the guest's command was killed by signal {signal}"),
        ("", None) => bail!("the guest's command failed ({:?})", ended.code),
        (said, _) => bail!("{said}"),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    use super::*;

    /// The agent's own user: without one named, `VIRTKIT_DEFAULT_RUN_USER` would apply.
    const ME: Option<&str> = Some("");

    /// The exec server of a guest's agent, on this host, and a directory for the files.
    fn agent(name: &str) -> (crate::testtmp::Scratch, SocketAddr) {
        let dir = crate::testtmp::Scratch::path(format!("vk-cp-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&*dir).unwrap();
        let addr = SocketAddr::Unix(dir.join("agent.socket"));
        let listener = vk_core::net::listen(&addr).unwrap();
        let served = addr.clone();
        tokio::spawn(async move {
            vk_core::exec::server::serve_routed(
                listener,
                &served,
                Some(Duration::from_secs(60)),
                None,
                vec![],
                vec![],
                None,
                vk_core::exec::server::Limits::default(),
            )
            .await
            .unwrap();
        });
        (dir, addr)
    }

    fn mode(path: &Path) -> u32 {
        path.metadata().unwrap().permissions().mode() & 0o777
    }

    #[tokio::test]
    async fn a_file_larger_than_a_piece_copies_both_ways() {
        let (dir, addr) = agent("both");
        let bytes: Vec<u8> = (0..PIECE as u32 + 70_001)
            .map(|i| (i % 251) as u8)
            .collect();
        let (local, back) = (dir.join("local"), dir.join("back"));
        std::fs::write(&local, &bytes).unwrap();
        std::fs::set_permissions(&local, PermissionsExt::from_mode(0o750)).unwrap();
        // A name the shell must not read as anything else.
        let guest = dir.join("-a 'b\" $(c)");
        let remote = guest.to_str().unwrap();
        copy_in_as(&addr, &local, remote, ME).await.unwrap();
        assert!(std::fs::read(&guest).unwrap() == bytes);
        assert_eq!(mode(&guest), 0o750);
        copy_out_as(&addr, remote, &back, ME).await.unwrap();
        assert!(std::fs::read(&back).unwrap() == bytes);
        // As `File::create`, less the umask.
        assert_eq!(mode(&back) & 0o700, 0o700);
    }

    #[tokio::test]
    async fn an_existing_file_is_replaced_and_keeps_its_mode() {
        let (dir, addr) = agent("mode");
        let (local, guest) = (dir.join("local"), dir.join("guest"));
        std::fs::write(&local, b"").unwrap();
        std::fs::write(&guest, b"longer than nothing").unwrap();
        std::fs::set_permissions(&guest, PermissionsExt::from_mode(0o600)).unwrap();
        let remote = guest.to_str().unwrap();
        copy_in_as(&addr, &local, remote, ME).await.unwrap();
        assert_eq!(std::fs::read(&guest).unwrap(), b"");
        assert_eq!(mode(&guest), 0o600);
    }

    #[tokio::test]
    async fn a_failure_says_why_and_leaves_the_host_file() {
        let (dir, addr) = agent("fails");
        let local = dir.join("local");
        std::fs::write(&local, b"kept").unwrap();
        let missing = dir.join("no/such");
        let missing = missing.to_str().unwrap();
        let err = copy_out_as(&addr, missing, &local, ME).await.unwrap_err();
        assert!(format!("{err:#}").contains(missing), "{err:#}");
        assert_eq!(std::fs::read(&local).unwrap(), b"kept");
        let err = copy_in_as(&addr, &local, missing, ME).await.unwrap_err();
        assert!(format!("{err:#}").contains("writing "), "{err:#}");
        let here = dir.to_str().unwrap();
        let fifo = dir.join("fifo");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        assert!(made.unwrap().success());
        let fifo = fifo.to_str().unwrap();
        for err in [
            copy_in_as(&addr, &local, here, ME).await.unwrap_err(),
            copy_out_as(&addr, here, &local, ME).await.unwrap_err(),
            // Neither may wait for the other end of a FIFO.
            copy_in_as(&addr, &local, fifo, ME).await.unwrap_err(),
            copy_out_as(&addr, fifo, &local, ME).await.unwrap_err(),
        ] {
            assert!(format!("{err:#}").contains("not a regular file"), "{err:#}");
        }
        let err = copy_in_as(&addr, &dir, missing, ME).await.unwrap_err();
        assert!(format!("{err:#}").contains("is a directory"), "{err:#}");
        assert_eq!(std::fs::read(&local).unwrap(), b"kept");
    }

    #[test]
    fn the_guest_side_is_a_files_absolute_path() {
        assert!(check_path("/etc/app.conf").is_ok());
        assert!(check_path(r"/etc/a\x2db\").is_ok());
        for path in ["", "etc/app.conf", "/etc/", "/"] {
            assert!(check_path(path).is_err(), "{path}");
        }
    }

    #[test]
    fn the_last_bytes_are_held_back() {
        let dir = crate::testtmp::Scratch::path(format!("vk-cp-held-{}", std::process::id()));
        std::fs::create_dir_all(&*dir).unwrap();
        let local = dir.join("local");
        let mut held = Held {
            file: std::fs::File::create(&local).unwrap(),
            keep: 3,
            tail: Vec::new(),
        };
        for bytes in [&b"ab"[..], b"", b"cde", b"f"] {
            held.write(bytes).unwrap();
        }
        assert_eq!(std::fs::read(&local).unwrap(), b"abc");
        assert_eq!(held.tail, b"def");
    }

    #[tokio::test]
    async fn a_lost_end_is_noticed() {
        let (dir, addr) = agent("lost");
        let (guest, local) = (dir.join("guest"), dir.join("local"));
        std::fs::write(&guest, vec![b'x'; 100_000]).unwrap();
        let remote = guest.to_str().unwrap();
        for (script, whole) in [(PRINT, true), (r#"cat <"$1""#, false), (":", false)] {
            let file = std::fs::File::create(&local).unwrap();
            let came = print(&addr, script, remote, file, ME).await.unwrap();
            assert_eq!(came, whole, "{script}");
        }
    }

    #[tokio::test]
    async fn a_full_host_disk_ends_the_copy() {
        let (dir, addr) = agent("full");
        let guest = dir.join("guest");
        std::fs::write(&guest, vec![0; 1 << 20]).unwrap();
        let remote = guest.to_str().unwrap();
        let err = copy_out_as(&addr, remote, Path::new("/dev/full"), ME).await;
        let err = format!("{:#}", err.unwrap_err());
        assert!(err.contains("on the host"), "{err}");
    }
}
