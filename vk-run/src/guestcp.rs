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
use crate::hostfile::{Destination, Output};

/// Maximum bytes read per guest append.
const PIECE: u64 = 16 << 20;

/// Maximum stderr bytes kept per guest command.
const SAID: usize = 4 << 10;

/// Limit the untrusted mode reply from [`READABLE`] to this many bytes.
const MODE: usize = 16;

/// Maximum attempts to copy out a file if its end marker is missing.
const TRIES: u32 = 3;

/// Empty the file `$1`, or create it with mode `$2`. A device would take each [`APPEND`] at its
/// start, and a FIFO would block.
const START: &str = r#"if [ ! -e "$1" ]; then umask 077 && : >"$1" && chmod "$2" "$1"
elif [ -f "$1" ]; then : >"$1"
else echo "it is not a regular file" >&2; exit 1; fi"#;

const APPEND: &str = r#"cat >>"$1""#;

/// Check that `$1` is readable and print its mode if `stat` is available.
const READABLE: &str = r#"if [ -e "$1" ] && [ ! -f "$1" ]; then
	echo "it is not a regular file" >&2; exit 1
fi
: <"$1" || exit 1
stat -L -c %a "$1" 2>/dev/null || :"#;

/// Print `$1` followed by the marker `$2` to detect truncated output. Agents through
/// 0.142.1 can drop unread output shortly after the command exits.
const PRINT: &str = r#"cat <"$1" && printf %s "$2""#;

/// Require an absolute guest file path. The agent resolves relative paths against
/// its own working directory.
pub fn check_path(remote: &str) -> Result<()> {
    if !remote.starts_with('/') || remote.ends_with('/') {
        bail!(
            "the guest side must be a file's absolute path, not a directory: vk cp copies one file"
        );
    }
    Ok(())
}

/// Copy `local` to `remote` ([`check_path`]) through vk-agent at `addr`.
/// The guest directory must exist. Existing files keep their mode and owner.
/// New files take the low nine permission bits of `local`.
pub async fn copy_in(addr: &SocketAddr, local: &Path, remote: &str) -> Result<()> {
    copy_in_as(addr, local, remote, Some(GUEST_ROOT)).await
}

/// Copy `remote` ([`check_path`]) to `local` through vk-agent at `addr`.
/// Check readability before touching `local`. Existing files keep their mode and owner.
/// New files use the guest's permission bits or 0600 if unavailable, less the host umask.
pub async fn copy_out(addr: &SocketAddr, remote: &str, local: &Destination) -> Result<()> {
    copy_out_as(addr, PRINT, remote, local, Some(GUEST_ROOT)).await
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
    let nothing: fn(&[u8]) -> Result<()> = |_| Ok(());
    sh(addr, START, &[remote, &mode], Vec::new(), user, nothing)
        .await
        .with_context(writing)?;
    // START has already created or truncated the guest file.
    let incomplete = || format!("{remote} in the guest is incomplete");
    loop {
        let mut piece = Vec::new();
        (&mut file)
            .take(PIECE)
            .read_to_end(&mut piece)
            .with_context(reading)
            .with_context(incomplete)?;
        if piece.is_empty() {
            return Ok(());
        }
        sh(addr, APPEND, &[remote], piece, user, nothing)
            .await
            .with_context(writing)
            .with_context(incomplete)?;
    }
}

/// [`copy_out`] through `script` ([`PRINT`]).
async fn copy_out_as(
    addr: &SocketAddr,
    script: &str,
    remote: &str,
    local: &Destination,
    user: Option<&str>,
) -> Result<()> {
    let reading = || format!("reading {remote} in the guest");
    let mode = new_mode(addr, READABLE, remote, user)
        .await
        .with_context(reading)?;
    let mut out = local.create(mode)?;
    let copied = fetch(addr, script, remote, &mut out, user).await;
    out.settle(copied.with_context(reading))
}

/// Read the mode of `remote` through `script` ([`READABLE`]) for a new host file.
async fn new_mode(
    addr: &SocketAddr,
    script: &str,
    remote: &str,
    user: Option<&str>,
) -> Result<u32> {
    let said = Arc::new(Mutex::new(Vec::new()));
    let kept = said.clone();
    let keep = move |bytes: &[u8]| {
        let mut kept = kept.lock().unwrap();
        if kept.len() + bytes.len() > MODE {
            bail!("the guest did not answer with a file mode");
        }
        kept.extend_from_slice(bytes);
        Ok(())
    };
    sh(addr, script, &[remote], Vec::new(), user, keep).await?;
    let said = String::from_utf8_lossy(&said.lock().unwrap()).into_owned();
    Ok(u32::from_str_radix(said.trim(), 8).map_or(0o600, |mode| mode & 0o777))
}

/// Copy `remote` to `out` through `script` ([`PRINT`]). Retry a missing end marker
/// only if `out` can be truncated and rewound.
async fn fetch(
    addr: &SocketAddr,
    script: &str,
    remote: &str,
    out: &mut Output,
    user: Option<&str>,
) -> Result<()> {
    for tried in 0..TRIES {
        if tried > 0 && !out.restart()? {
            break;
        }
        if print(addr, script, remote, out.file.try_clone()?, user).await? {
            return Ok(());
        }
    }
    bail!("the end of the file did not arrive")
}

/// Stream `remote` to `file` through `script` ([`PRINT`]). Return whether the end marker arrived.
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
    let write = move |bytes: &[u8]| {
        let written = out.lock().unwrap().write(bytes);
        written.context("writing it on the host")
    };
    sh(addr, script, &[remote, &end], Vec::new(), user, write).await?;
    Ok(held.lock().unwrap().tail == end.as_bytes())
}

/// Write to `file` but retain the last `keep` bytes in `tail` for the end marker check.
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

/// Run `script` under `/bin/sh` with `args` and `stdin`. Route stdout to `out` and
/// cancel the command if `out` fails. Report stderr on command failure.
async fn sh(
    addr: &SocketAddr,
    script: &str,
    args: &[&str],
    stdin: Vec<u8>,
    user: Option<&str>,
    out: impl FnMut(&[u8]) -> Result<()> + Send + 'static,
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
        return Err(e);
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

    /// An empty user keeps the agent's identity and bypasses `VIRTKIT_DEFAULT_RUN_USER`.
    const ME: Option<&str> = Some("");

    /// Start the agent's exec server locally and return a scratch directory and its address.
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

    /// `local` as a user types it.
    fn typed(local: &Path) -> Destination {
        Destination::new(local, "unused")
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
        // The shell must treat the whole name literally.
        let guest = dir.join("-a 'b\" $(c)");
        let remote = guest.to_str().unwrap();
        copy_in_as(&addr, &local, remote, ME).await.unwrap();
        assert!(std::fs::read(&guest).unwrap() == bytes);
        assert_eq!(mode(&guest), 0o750);
        let to = Destination::new(&dir, "back");
        copy_out_as(&addr, PRINT, remote, &to, ME).await.unwrap();
        assert!(std::fs::read(&back).unwrap() == bytes);
        // The host umask can strip group permissions.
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
        let to = typed(&local);
        let err = copy_out_as(&addr, PRINT, missing, &to, ME).await;
        let err = err.unwrap_err();
        assert!(format!("{err:#}").contains(missing), "{err:#}");
        assert!(!format!("{err:#}").contains("incomplete"), "{err:#}");
        assert_eq!(std::fs::read(&local).unwrap(), b"kept");
        let err = copy_in_as(&addr, &local, missing, ME).await.unwrap_err();
        assert!(format!("{err:#}").contains("writing "), "{err:#}");
        assert!(!format!("{err:#}").contains("incomplete"), "{err:#}");
        let here = dir.to_str().unwrap();
        let fifo = dir.join("fifo");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        assert!(made.unwrap().success());
        let fifo = fifo.to_str().unwrap();
        for err in [
            copy_in_as(&addr, &local, here, ME).await.unwrap_err(),
            copy_out_as(&addr, PRINT, here, &to, ME).await.unwrap_err(),
            // Neither may wait for the other end of a FIFO.
            copy_in_as(&addr, &local, fifo, ME).await.unwrap_err(),
            copy_out_as(&addr, PRINT, fifo, &to, ME).await.unwrap_err(),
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
    async fn a_lost_end_is_fetched_again_where_the_start_can_be_dropped() {
        let (dir, addr) = agent("again");
        let (guest, local) = (dir.join("guest"), dir.join("local"));
        std::fs::write(&guest, b"content").unwrap();
        let remote = guest.to_str().unwrap();
        let tries = dir.join("guest.tries");
        let tried = || std::fs::read(&tries).unwrap().len();
        // `once` omits the first end marker. `never` omits them all.
        let once =
            r#"printf x >>"$1.tries"; cat <"$1"; [ "$(cat "$1.tries")" = x ] || printf %s "$2""#;
        let never = r#"printf x >>"$1.tries"; cat <"$1""#;
        copy_out_as(&addr, once, remote, &typed(&local), ME)
            .await
            .unwrap();
        assert_eq!(tried(), 2);
        assert_eq!(std::fs::read(&local).unwrap(), b"content");

        for (to, incomplete, tries_made) in [
            (Path::new("/dev/null"), true, 1),
            (&local, true, TRIES as usize),
            (&dir.join("new"), false, TRIES as usize),
        ] {
            std::fs::remove_file(&tries).unwrap();
            let err = copy_out_as(&addr, never, remote, &typed(to), ME).await;
            let err = format!("{:#}", err.unwrap_err());
            assert!(err.contains("did not arrive"), "{err}");
            assert_eq!(err.contains("is incomplete"), incomplete, "{err}");
            assert_eq!(tried(), tries_made, "{err}");
        }
        assert!(local.exists() && !dir.join("new").exists());
    }

    #[tokio::test]
    async fn a_guest_file_is_said_to_be_incomplete() {
        let (dir, addr) = agent("half");
        let guest = dir.join("guest");
        // It opens, but its first page cannot be read.
        let local = Path::new("/proc/self/mem");
        let err = copy_in_as(&addr, local, guest.to_str().unwrap(), ME).await;
        let err = format!("{:#}", err.unwrap_err());
        assert!(err.contains("guest in the guest is incomplete: "), "{err}");
    }

    #[tokio::test]
    async fn a_new_host_file_is_private_unless_the_guest_tells_its_mode() {
        let (dir, addr) = agent("private");
        let guest = dir.join("guest");
        std::fs::write(&guest, b"").unwrap();
        std::fs::set_permissions(&guest, PermissionsExt::from_mode(0o4751)).unwrap();
        let remote = guest.to_str().unwrap();
        for (script, mode) in [
            (READABLE, 0o751),
            (":", 0o600),
            ("echo what", 0o600),
            ("echo 888", 0o600),
        ] {
            let told = new_mode(&addr, script, remote, ME).await.unwrap();
            assert_eq!(told, mode, "{script}");
        }
        let endless = "while :; do echo 0000; done";
        let err = new_mode(&addr, endless, remote, ME).await.unwrap_err();
        assert!(err.to_string().contains("a file mode"), "{err:#}");
    }

    #[tokio::test]
    async fn a_full_host_disk_ends_the_copy() {
        let (dir, addr) = agent("full");
        let guest = dir.join("guest");
        std::fs::write(&guest, vec![0; 1 << 20]).unwrap();
        let remote = guest.to_str().unwrap();
        let to = typed(Path::new("/dev/full"));
        let err = copy_out_as(&addr, PRINT, remote, &to, ME).await;
        let err = format!("{:#}", err.unwrap_err());
        assert!(err.contains("on the host"), "{err}");
    }
}
