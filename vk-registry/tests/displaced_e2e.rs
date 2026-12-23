//! A store's path replaced under the built `vk-registry serve`: it ends with a failure naming
//! the path, having finished what was under way in the directory it was started on, and one
//! started again serves the directory there now. A release handed that directory serves it.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

/// How long anything waited for may take before the test fails, rather than hangs.
const LIMIT: Duration = Duration::from_secs(120);

/// What `ready` returns once it returns something.
fn wait_for<T>(what: &str, mut ready: impl FnMut() -> Option<T>) -> T {
    let since = Instant::now();
    loop {
        if let Some(t) = ready() {
            return t;
        }
        assert!(since.elapsed() < LIMIT, "{what}: not within {LIMIT:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn sha256(bytes: &[u8]) -> String {
    vk_hub_proto::to_hex(&Sha256::digest(bytes))
}

/// The files below `dir`, by path, with their bytes.
fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    let mut left = vec![dir.to_path_buf()];
    while let Some(d) = left.pop() {
        for e in std::fs::read_dir(d).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_dir() {
                left.push(e.path());
            } else {
                found.push((e.path(), std::fs::read(e.path()).unwrap()));
            }
        }
    }
    found.sort();
    found
}

/// A registry's directories, and the built binary serving them once started, at `addr`.
struct Registry {
    dir: PathBuf,
    addr: String,
    child: Option<Child>,
}

impl Drop for Registry {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Registry {
    fn new(tag: &str) -> Registry {
        let dir = std::env::temp_dir().join(format!("vk-displaced-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("import")).unwrap();
        std::fs::create_dir_all(dir.join("etc")).unwrap();
        let shown = |name: &str| dir.join(name).display().to_string();
        std::fs::write(
            dir.join("etc/config.toml"),
            format!(
                "addr = \"127.0.0.1:0\"\nroot = {:?}\n[artifacts]\nroot = {:?}\ncap = \"1G\"\n\
                 import_from = [{:?}]\n",
                shown("image"),
                shown("artifacts"),
                shown("import"),
            ),
        )
        .unwrap();
        Registry {
            dir,
            addr: String::new(),
            child: None,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vk-registry"));
        cmd.args(["serve", "--config"])
            .arg(self.path("etc/config.toml"))
            .env_remove("NOTIFY_SOCKET")
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(self.path("log")).unwrap());
        cmd
    }

    fn start(&mut self, mut cmd: Command) {
        let mut child = cmd.spawn().unwrap();
        // The port it was given, which it names once it listens.
        self.addr = wait_for("serving", || {
            if let Some(status) = child.try_wait().unwrap() {
                panic!("it ended, {status}: {}", self.log());
            }
            let log = self.log();
            let (_, rest) = log.split_once(" on http://")?;
            Some(rest.split_once('\n')?.0.to_string())
        });
        self.child = Some(child);
    }

    fn connect(&self) -> TcpStream {
        let s = TcpStream::connect(&self.addr).unwrap();
        s.set_read_timeout(Some(LIMIT)).unwrap();
        s.set_write_timeout(Some(LIMIT)).unwrap();
        s
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.path("log")).unwrap_or_default()
    }

    fn ended(&mut self) -> ExitStatus {
        let ended = wait_for("ending", || {
            self.child.as_mut().unwrap().try_wait().unwrap()
        });
        self.child = None;
        ended
    }

    /// Move `name` to `name.moved` and make a store of nothing but a decoy there.
    fn displace(&self, name: &str) {
        std::fs::rename(self.path(name), self.path(&format!("{name}.moved"))).unwrap();
        std::fs::create_dir_all(self.path(name)).unwrap();
        std::fs::write(self.path(name).join("decoy"), b"decoy").unwrap();
    }

    fn assert_decoy_untouched(&self, name: &str) {
        let decoy = self.path(name).join("decoy");
        assert_eq!(files(&self.path(name)), [(decoy, b"decoy".to_vec())]);
    }

    /// One request on a connection of its own: its answer's status and body.
    fn ask(&self, request: &str, body: &[u8]) -> (u16, Vec<u8>) {
        let mut s = self.connect();
        s.write_all(
            format!(
                "{request} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .unwrap();
        s.write_all(body).unwrap();
        let (head, body) = answer(&mut s);
        (status(&head), body)
    }

    fn upload(&self) -> String {
        let mut s = self.connect();
        s.write_all(
            b"POST /v2/r/blobs/uploads/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\
              Content-Length: 0\r\n\r\n",
        )
        .unwrap();
        let (head, _) = answer(&mut s);
        assert_eq!(status(&head), 202, "{head}");
        let line = |l: &str| Some(l.split_once(": ")?.1.to_string());
        head.lines()
            .find(|l| l.to_ascii_lowercase().starts_with("location:"))
            .and_then(line)
            .unwrap()
    }

    fn put(&self, blob: &[u8]) -> String {
        let digest = format!("sha256:{}", sha256(blob));
        let at = self.upload();
        let (status, _) = self.ask(&format!("PUT {at}?digest={digest}"), blob);
        assert_eq!(status, 201, "{}", self.log());
        digest
    }

    /// That it ended failing, its log naming `name`'s path, and not another store's.
    fn assert_ended_for(&mut self, name: &str) {
        let status = self.ended();
        assert_eq!(status.code(), Some(1), "{}", self.log());
        let log = self.log();
        let last = log.lines().last().unwrap_or_default();
        let path = self.path(name).display().to_string();
        assert!(
            last.contains(&format!("{path} is not the directory served any more")),
            "{log}"
        );
        assert!(last.contains("ending"), "{log}");
    }
}

fn answer(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut all = Vec::new();
    s.read_to_end(&mut all).unwrap();
    let at = all.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&all[..at]).into_owned();
    (head, all[at + 4..].to_vec())
}

fn status(head: &str) -> u16 {
    head.split(' ').nth(1).unwrap().parse().unwrap()
}

/// Either store displaced, a write is refused, an upload under way ends in the directory it
/// began in, acknowledged unless that is the one displaced, and the registry ends; started
/// again, it serves the directory there now.
#[test]
fn a_registry_ends_once_a_store_is_displaced() {
    for name in ["image", "artifacts"] {
        let mut r = Registry::new(name);
        r.start(r.command());
        let kept = r.put(b"before");
        // Bytes that do not compress to nothing.
        let blob: Vec<u8> = (0..1u32 << 15)
            .flat_map(|i| Sha256::digest(i.to_le_bytes()))
            .collect();
        let digest = format!("sha256:{}", sha256(&blob));
        let at = r.upload();
        let mut s = r.connect();
        s.write_all(
            format!(
                "PUT {at}?digest={digest} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\
                 Content-Length: {}\r\n\r\n",
                blob.len()
            )
            .as_bytes(),
        )
        .unwrap();
        let (first, rest) = blob.split_at(blob.len() / 2);
        s.write_all(first).unwrap();
        // Under way once some of it is in the store.
        let uploads = r.path("image/uploads");
        wait_for("the upload", || {
            (files(&uploads).iter().any(|(_, b)| b.len() >= 1000)).then_some(())
        });

        r.displace(name);
        let (code, body) = r.ask("POST /v2/r/blobs/uploads/", b"");
        assert_eq!(code, 503, "{}", String::from_utf8_lossy(&body));
        s.write_all(rest).unwrap();
        let (head, _) = answer(&mut s);
        let there = name == "artifacts";
        if there {
            assert_eq!(status(&head), 201, "{head}");
        } else {
            assert_eq!(status(&head), 503, "{head}");
            assert!(
                head.to_ascii_lowercase().contains("retry-after: 1"),
                "{head}"
            );
        }
        r.assert_ended_for(name);
        r.assert_decoy_untouched(name);

        r.start(r.command());
        for d in [&kept, &digest] {
            let (code, _) = r.ask(&format!("HEAD /v2/r/blobs/{d}"), b"");
            assert_eq!(code, if there { 200 } else { 404 }, "{name}: {}", r.log());
        }
    }
}

/// A lock asked of a registry that finds a store displaced is not granted: the one started next
/// would grant it too.
#[test]
fn no_lock_is_granted_once_a_store_is_displaced() {
    let mut r = Registry::new("lock");
    r.start(r.command());
    assert_eq!(r.ask("POST /lock/acquire?name=before", b"").0, 200);
    r.displace("image");
    let (code, body) = r.ask("POST /lock/acquire?name=after", b"");
    assert_eq!(code, 503, "{}", String::from_utf8_lossy(&body));
    r.assert_ended_for("image");
}

/// A read finds it out as a write does, and is answered from the directory served.
#[test]
fn a_read_of_a_displaced_store_is_the_last_answered() {
    let mut r = Registry::new("read");
    r.start(r.command());
    let digest = r.put(b"kept");
    r.displace("image");
    let (code, body) = r.ask(&format!("GET /v2/r/blobs/{digest}"), b"");
    assert_eq!((code, body.as_slice()), (200, &b"kept"[..]), "{}", r.log());
    r.assert_ended_for("image");
    r.assert_decoy_untouched("image");
}

/// A read that would receive a share is refused, as a write is: the registry started next would
/// not know that the pipeline received the share.
#[test]
fn no_share_is_received_once_a_store_is_displaced() {
    let mut r = Registry::new("share");
    r.start(r.command());
    r.displace("artifacts");
    let mut s = r.connect();
    s.write_all(
        b"GET /artifacts/own/a HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\
          X-VK-Share: t\r\n\r\n",
    )
    .unwrap();
    let (head, _) = answer(&mut s);
    assert_eq!(status(&head), 503, "{head}");
    r.assert_ended_for("artifacts");
    r.assert_decoy_untouched("artifacts");
}

/// A path that cannot be looked at for a while is no displacement, and a directory put back
/// before anything looked is none either.
#[test]
fn a_path_that_cannot_be_looked_at_ends_nothing() {
    let mut r = Registry::new("unknown");
    // The image store below a directory of its own, for its path to loop.
    let config = r.path("etc/config.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, text.replace("/image\"", "/up/image\"")).unwrap();
    r.start(r.command());
    let digest = r.put(b"kept");
    let (up, aside) = (r.path("up"), r.path("aside"));
    std::fs::rename(&up, &aside).unwrap();
    std::os::unix::fs::symlink("up", &up).unwrap();
    let during = r.put(b"during");
    std::fs::remove_file(&up).unwrap();
    std::fs::rename(&aside, &up).unwrap();
    for d in [&digest, &during] {
        assert_eq!(r.ask(&format!("GET /v2/r/blobs/{d}"), b"").0, 200);
    }
    assert!(r.child.as_mut().unwrap().try_wait().unwrap().is_none());
}

/// An import asked once the artifact store is displaced does not start.
#[test]
fn an_import_into_a_displaced_store_is_refused() {
    let mut r = Registry::new("import");
    r.start(r.command());
    // Answered, it serves its import socket too.
    assert_eq!(r.ask("GET /v2/", b"").0, 200);
    let socket = r
        .path("artifacts")
        .join(vk_registry::import_socket::SOCKET_NAME);
    let mut s = std::os::unix::net::UnixStream::connect(socket).unwrap();
    s.set_read_timeout(Some(LIMIT)).unwrap();
    r.displace("artifacts");
    let v = vk_registry::import_socket::PROTOCOL_VERSION;
    s.write_all(format!("{{\"v\":{v},\"op\":\"import\"}}\n").as_bytes())
        .unwrap();
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line).unwrap();
    assert!(
        line.contains("refused") && line.contains("is ending"),
        "{line}"
    );
    r.assert_ended_for("artifacts");
    r.assert_decoy_untouched("artifacts");
}

/// A directory handed over that is not the one named ends the release there, rather than have it
/// serve what the path names.
#[test]
fn a_release_handed_no_such_directory_does_not_start() {
    let mut r = Registry::new("mishanded");
    let mut release = r.command();
    let path = vk_hub_proto::to_hex(r.path("image").as_os_str().as_encoded_bytes());
    release.env(
        vk_peer::handoff_dirs::ENV,
        format!("image=99999:1:1:{path}"),
    );
    r.child = Some(release.spawn().unwrap());
    assert_eq!(r.ended().code(), Some(1), "{}", r.log());
    assert!(r.log().contains("handed over"), "{}", r.log());
    assert!(!r.path("image").exists());
}

/// A release handed the directories serves those, whatever is at their paths by the time it
/// starts; one handed none opens the paths.
#[test]
fn a_release_serves_the_directories_handed_over() {
    use std::os::unix::process::CommandExt;
    let mut r = Registry::new("handed");
    r.start(r.command());
    let digest = r.put(b"handed");
    let mut old = r.child.take().unwrap();
    old.kill().unwrap();
    old.wait().unwrap();

    let mut passing = vk_peer::handoff_dirs::Passing::default();
    for name in ["image", "artifacts"] {
        let dir = std::sync::Arc::new(vk_fs::Dir::open(&r.path(name)).unwrap());
        passing.add(name, dir).unwrap();
        r.displace(name);
    }
    let get = format!("GET /v2/r/blobs/{digest}");
    let mut release = r.command();
    let (var, value) = passing.env().unwrap();
    release.env(var, value);
    let fds = passing.fds();
    // SAFETY: only fcntl runs between fork and exec, which is async-signal-safe.
    unsafe {
        release.pre_exec(move || {
            for &fd in &fds {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    r.start(release);
    let (code, body) = r.ask(&get, b"");
    assert_eq!(
        (code, body.as_slice()),
        (200, &b"handed"[..]),
        "{}",
        r.log()
    );
    r.ended();
    r.assert_decoy_untouched("image");
    r.assert_decoy_untouched("artifacts");

    r.start(r.command());
    assert_eq!(r.ask(&get, b"").0, 404);
}
