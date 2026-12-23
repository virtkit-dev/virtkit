//! An update of the built `vk-registry` under a service manager, end to end: the registry runs
//! from an installed copy with `$NOTIFY_SOCKET` set, a fake hub sends it an update to a release
//! of its own, and the registry starts the release beside itself. A blob upload and a blob
//! download under way when it hands over finish whole, on the process they started on; a new
//! connection every few milliseconds is answered throughout; and once the transfers are done
//! the registry names the release the main process and exits, the release in session with the
//! hub, installed over the installed copy and the update reported done. While the old process
//! finishes its transfers, it keeps none of the files that it rebuilt from their folds.

use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc};

use tokio_tungstenite::tungstenite::Message;
use vk_hub_proto::registry::{
    Command, HubRegistryMsg, Operation, PROTOCOL, RELEASE_PATH, RegistryMsg,
};
use vk_hub_proto::{CommandAck, HubMsg, NodeMsg, Outcome};
use vk_peer::identity::Identity;

mod folded;

const REGISTRY_ID: &str = "fedcba9876543210fedcba9876543210";
const KEY: &str = "vkm_1111111111111111111111111111111111111111111111111111111111111111";
const COMMAND_ID: &str = "0123456789abcdef0123456789abcdef";

/// The size of the blob downloaded and of the one uploaded.
const BLOB: usize = 8 << 20;

/// What the transfers move at a time, and how often, until the release serves.
const STEP: usize = 64 << 10;
const PACE: Duration = Duration::from_millis(20);

fn temp_dir(tag: &str) -> PathBuf {
    dir_in(&std::env::temp_dir(), tag)
}

fn dir_in(parent: &std::path::Path, tag: &str) -> PathBuf {
    let dir = parent.join(format!("vk-registry-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn sha256(bytes: &[u8]) -> String {
    vk_hub_proto::to_hex(&Sha256::digest(bytes))
}

/// The test's go-ahead for the update, which a session opened after it was given still sees:
/// under load the registry may reconnect at any time.
#[derive(Default)]
struct Go {
    given: AtomicBool,
    notify: Notify,
}

impl Go {
    fn notify_waiters(&self) {
        self.given.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    async fn given(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.given.load(Ordering::SeqCst) {
                return;
            }
            notified.await;
        }
    }
}

/// What the fake hub saw.
#[derive(Debug)]
enum Seen {
    /// A session opened by the registry's process of this incarnation.
    Session(String),
    Msg(Box<RegistryMsg>),
}

/// The hub's side: a session per connection, which sends the update once `go` is notified;
/// and the release, to whoever asks.
async fn hub(
    listener: TcpListener,
    release: Arc<Vec<u8>>,
    command: Command,
    go: Arc<Go>,
    seen: mpsc::UnboundedSender<Seen>,
) {
    let sent = Arc::new(Mutex::new(false));
    loop {
        let (stream, _) = listener.accept().await.unwrap();
        let (release, command, go, seen, sent) = (
            Arc::clone(&release),
            command.clone(),
            Arc::clone(&go),
            seen.clone(),
            Arc::clone(&sent),
        );
        tokio::spawn(async move {
            let mut head = [0u8; 256];
            let n = stream.peek(&mut head).await.unwrap_or(0);
            if head[..n].starts_with(format!("GET {RELEASE_PATH}").as_bytes()) {
                serve_release(stream, &release).await;
            } else {
                session(stream, command, go, seen, sent).await;
            }
        });
    }
}

async fn serve_release(mut stream: TcpStream, release: &[u8]) {
    let mut request = Vec::new();
    let mut buf = [0u8; 1024];
    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = stream.read(&mut buf).await.unwrap();
        if n == 0 {
            return;
        }
        request.extend_from_slice(&buf[..n]);
    }
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        release.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(release).await.unwrap();
    let _ = stream.shutdown().await;
}

async fn session(
    stream: TcpStream,
    command: Command,
    go: Arc<Go>,
    seen: mpsc::UnboundedSender<Seen>,
    sent: Arc<Mutex<bool>>,
) {
    let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
        return;
    };
    let text = |m: Option<Result<Message, _>>| match m {
        Some(Ok(Message::Text(t))) => Some(t.as_str().to_owned()),
        _ => None,
    };
    let Some(Ok(NodeMsg::Hello { incarnation, .. })) =
        text(ws.next().await).map(|t| serde_json::from_str(&t))
    else {
        return;
    };
    let challenge = HubMsg::Challenge {
        version: PROTOCOL.max,
        versions: PROTOCOL,
        nonce: vk_hub_proto::to_hex(&[7u8; vk_hub_proto::CHALLENGE_LEN]),
    };
    let send = |msg: String| Message::text(msg);
    ws.send(send(serde_json::to_string(&challenge).unwrap()))
        .await
        .unwrap();
    // The auth is not checked: the registry is the one under test.
    let _ = ws.next().await;
    let welcome = HubMsg::Welcome { heartbeat_secs: 1 };
    ws.send(send(serde_json::to_string(&welcome).unwrap()))
        .await
        .unwrap();
    // The go-ahead, given before or after the test hears of the session.
    let told = go.given();
    tokio::pin!(told);
    let _ = seen.send(Seen::Session(incarnation));
    let first = !*sent.lock().unwrap();
    let mut ping = tokio::time::interval(Duration::from_millis(300));
    let mut told_done = !first;
    loop {
        tokio::select! {
            () = &mut told, if !told_done => {
                told_done = true;
                if !std::mem::replace(&mut *sent.lock().unwrap(), true) {
                    let msg = HubRegistryMsg::Command(command.clone());
                    if ws.send(send(serde_json::to_string(&msg).unwrap())).await.is_err() {
                        return;
                    }
                }
            }
            _ = ping.tick() => {
                if ws.send(Message::Ping(Vec::new().into())).await.is_err() {
                    return;
                }
            }
            frame = ws.next() => {
                let t = match frame {
                    Some(Ok(Message::Text(t))) => t.as_str().to_owned(),
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                    _ => return,
                };
                let Ok(msg) = serde_json::from_str::<RegistryMsg>(&t) else {
                    continue;
                };
                let reply = match &msg {
                    RegistryMsg::Ack(ack) => Some(HubRegistryMsg::Recorded(ack.clone())),
                    _ => None,
                };
                let _ = seen.send(Seen::Msg(Box::new(msg)));
                if let Some(reply) = reply
                    && ws.send(send(serde_json::to_string(&reply).unwrap())).await.is_err()
                {
                    return;
                }
            }
        }
    }
}

/// The next ack the hub saw, past every other message.
async fn ack(seen: &mut mpsc::UnboundedReceiver<Seen>) -> CommandAck {
    loop {
        if let Seen::Msg(msg) = seen.recv().await.unwrap()
            && let RegistryMsg::Ack(ack) = *msg
        {
            return ack;
        }
    }
}

async fn next_session(seen: &mut mpsc::UnboundedReceiver<Seen>) -> String {
    loop {
        if let Seen::Session(i) = seen.recv().await.unwrap() {
            return i;
        }
    }
}

/// The next session of an incarnation other than `first`'s: a loaded registry may reconnect
/// the session it had.
async fn session_after(seen: &mut mpsc::UnboundedReceiver<Seen>, first: &str) -> String {
    loop {
        let i = next_session(seen).await;
        if i != first {
            return i;
        }
    }
}

/// The head of an HTTP response read off `stream`, and what of its body came with it.
async fn response_head(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&got[..end]).into_owned();
            return (head, got[end + 4..].to_vec());
        }
        let n = stream.read(&mut buf).await.unwrap();
        assert!(n > 0, "the connection closed before a response: {got:?}");
        got.extend_from_slice(&buf[..n]);
    }
}

/// Put `blob` into repository `r` in one request, and its digest.
async fn put_blob(addr: &str, blob: &[u8]) -> String {
    let digest = format!("sha256:{}", sha256(blob));
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"POST /v2/r/blobs/uploads/ HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let (head, _) = response_head(&mut s).await;
    let location = location(&head);
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(
        format!(
            "PUT {location}?digest={digest} HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n",
            blob.len()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    s.write_all(blob).await.unwrap();
    let (head, _) = response_head(&mut s).await;
    assert!(head.starts_with("HTTP/1.1 201"), "{head}");
    digest
}

fn location(head: &str) -> String {
    head.lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("location")
                .then(|| v.trim().to_string())
        })
        .unwrap_or_else(|| panic!("no Location: {head}"))
}

/// Ask for `/v2/` on a connection of its own until `stop`, counting the answers, and panic on
/// any connection refused or closed unanswered.
async fn ask_constantly(addr: String, stop: Arc<AtomicBool>, answered: Arc<AtomicUsize>) {
    ask_constantly_for("/v2/", addr, stop, answered).await
}

/// [`ask_constantly`] for `path`.
async fn ask_constantly_for(
    path: &str,
    addr: String,
    stop: Arc<AtomicBool>,
    answered: Arc<AtomicUsize>,
) {
    let ask = format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    while !stop.load(Ordering::SeqCst) {
        let mut s = match TcpStream::connect(&addr).await {
            Ok(s) => s,
            Err(e) => panic!("a connection to {addr} was refused: {e}"),
        };
        s.write_all(ask.as_bytes()).await.unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        let text = String::from_utf8_lossy(&got);
        assert!(text.starts_with("HTTP/1.1 200"), "answered {text:?}");
        answered.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Whether process `pid` is alive.
fn alive(pid: i32) -> bool {
    // SAFETY: signal 0 checks the process exists and sends nothing.
    unsafe { libc::kill(pid, 0) == 0 }
}

/// Read the service manager's messages off `socket` until one names a main process, then the
/// barrier after it, as systemd does: its pid. The barrier's descriptor, received with it and
/// dropped, is what ends the registry's wait.
fn main_pid(socket: &UnixDatagram) -> i32 {
    let mut buf = [0u8; 512];
    let mut pid = None;
    loop {
        let n = socket
            .recv(&mut buf)
            .expect("a message to the service manager");
        let msg = String::from_utf8_lossy(&buf[..n]).into_owned();
        if let Some(p) = msg.lines().find_map(|l| l.strip_prefix("MAINPID=")) {
            pid = Some(p.parse().unwrap());
        }
        if let Some(pid) = pid
            && msg.lines().any(|l| l == "BARRIER=1")
        {
            return pid;
        }
    }
}

/// The registry's process group, killed whole when dropped, the release started beside it
/// included: a test that fails leaves neither running.
struct Group(i32);

impl Drop for Group {
    fn drop(&mut self) {
        // SAFETY: kill takes a process group and a signal; a group already gone fails, as
        // intended.
        unsafe { libc::kill(-self.0, libc::SIGKILL) };
    }
}

/// A registry running from an installed copy, enrolled with a fake hub that sends it an update
/// to a release of its own once `go` is notified; under a service manager listening on
/// `notify` when given.
struct Setup {
    dir: PathBuf,
    installed: PathBuf,
    /// The release's sha256.
    sha: String,
    addr: String,
    /// The distribution listener's plain HTTP address.
    dist: String,
    go: Arc<Go>,
    seen: mpsc::UnboundedReceiver<Seen>,
    served: tokio::task::JoinHandle<()>,
    log: PathBuf,
    registry: std::process::Child,
    _group: Group,
}

/// The version of the release: that of this build with the minor number raised by one. An update to
/// this build's own version could be refused, because a store with folded files needs 0.144.0.
fn next_version() -> String {
    let parts: Vec<u64> = (env!("CARGO_PKG_VERSION").split('.'))
        .map(|n| n.parse().unwrap())
        .collect();
    format!("{}.{}.{}", parts[0], parts[1] + 1, parts[2])
}

/// The program `built` with [`next_version`] in place of its own version.
fn with_next_version(mut built: Vec<u8>) -> Vec<u8> {
    let (own, next) = (env!("CARGO_PKG_VERSION").as_bytes(), next_version());
    assert_eq!(own.len(), next.len());
    for at in 0..built.len() - own.len() {
        if built[at] == own[0] && built[at..].starts_with(own) {
            built[at..at + own.len()].copy_from_slice(next.as_bytes());
        }
    }
    built
}

async fn setup(tag: &str, notify: Option<&std::path::Path>) -> Setup {
    setup_in(temp_dir(tag), notify, "").await
}

/// [`setup`] in `dir`, with `more` at the end of the configuration.
async fn setup_in(dir: PathBuf, notify: Option<&std::path::Path>, more: &str) -> Setup {
    let root = dir.join("store");
    // Stores from before shards: one sharded keeps out a release older than 0.142.0, this
    // one too while it is not the running binary.
    for store in [&root, &dir.join("artifacts")] {
        std::fs::create_dir_all(store.join("blobs/sha256")).unwrap();
    }
    // The installed binary, and the release: the same program with a later version.
    let built = std::fs::read(env!("CARGO_BIN_EXE_vk-registry")).unwrap();
    let installed = dir.join("vk-registry");
    vk_fs::write_executable(&installed, &built, 0o755).unwrap();
    let release = with_next_version(built);
    let sha = sha256(&release);

    let hub_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", hub_listener.local_addr().unwrap());
    let hub_dir = root.join("hub");
    vk_peer::net::create_dir(&hub_dir).unwrap();
    Identity::load_or_create(&hub_dir).unwrap();
    std::fs::write(
        hub_dir.join("enrollment.json"),
        format!(r#"{{"hub":"{url}","registry_id":"{REGISTRY_ID}"}}"#),
    )
    .unwrap();
    // Both bound at once, so that they are two ports.
    let (held, held_dist) = (
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
    );
    let addr = held.local_addr().unwrap().to_string();
    let dist = held_dist.local_addr().unwrap().to_string();
    drop((held, held_dist));
    let keys = dir.join("keys");
    std::fs::write(&keys, format!("sha256:{} test\n", sha256(KEY.as_bytes()))).unwrap();
    let config = dir.join("config.toml");
    // The distribution listener's socket is handed over beside the registry's.
    std::fs::write(
        &config,
        format!(
            "addr = \"{addr}\"\nroot = \"{}\"\n[hub]\nallow = [\"update\"]\n\
             [artifacts]\nroot = \"{}\"\ncap = \"1G\"\nmaintenance_keys = {keys:?}\n\
             [[publish.root]]\nname = \"product\"\naccess = \"anonymous\"\nhttp = true\n\
             [dist]\nhttp_addr = \"{dist}\"\n{more}",
            root.display(),
            dir.join("artifacts").display()
        ),
    )
    .unwrap();

    let command = Command {
        id: COMMAND_ID.into(),
        expires_at: vk_peer::now_secs() + 3600,
        op: Operation::Update {
            version: next_version(),
            sha256: sha.clone(),
            size: release.len() as u64,
            signature: None,
        },
    };
    let go = Arc::new(Go::default());
    let (tx, seen) = mpsc::unbounded_channel();
    let served = tokio::spawn(hub(
        hub_listener,
        Arc::new(release),
        command,
        Arc::clone(&go),
        tx,
    ));
    let log = dir.join("registry.log");
    let mut registry = std::process::Command::new(&installed);
    registry
        .args(["serve", "--config"])
        .arg(&config)
        .env_remove("NOTIFY_SOCKET")
        .stdout(std::process::Stdio::null())
        .stderr(std::fs::File::create(&log).unwrap());
    if let Some(notify) = notify {
        registry.env("NOTIFY_SOCKET", notify);
    }
    let registry = {
        use std::os::unix::process::CommandExt;
        registry.process_group(0).spawn().unwrap()
    };
    let group = Group(i32::try_from(registry.id()).unwrap());
    Setup {
        dir,
        installed,
        sha,
        addr,
        dist,
        go,
        seen,
        served,
        log,
        registry,
        _group: group,
    }
}

/// The number of files without a name that process `pid` has open below `dir`.
fn unnamed_below(dir: &std::path::Path, pid: u32) -> usize {
    let open = std::fs::read_dir(format!("/proc/{pid}/fd")).unwrap();
    // A descriptor may be closed before its link is read: skip it.
    open.filter_map(|fd| std::fs::read_link(fd.unwrap().path()).ok())
        .filter(|to| to.starts_with(dir) && to.to_string_lossy().ends_with(" (deleted)"))
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_update_under_a_service_manager_cuts_no_transfer_and_refuses_no_connection() {
    let manager_dir = temp_dir("update-e2e-manager");
    let notify_path = manager_dir.join("notify");
    let manager = UnixDatagram::bind(&notify_path).unwrap();
    manager
        .set_read_timeout(Some(Duration::from_secs(120)))
        .unwrap();
    let Setup {
        dir,
        installed,
        sha,
        addr,
        dist,
        go,
        mut seen,
        served,
        log,
        mut registry,
        _group,
    } = setup("update-e2e", Some(&notify_path)).await;
    let shown = |what: &str| {
        format!(
            "{what}; the registry logged:\n{}",
            std::fs::read_to_string(&log).unwrap_or_default()
        )
    };
    macro_rules! wait {
        ($secs:expr, $what:expr, $fut:expr) => {
            tokio::time::timeout(Duration::from_secs($secs), $fut)
                .await
                .unwrap_or_else(|_| panic!("{}", shown($what)))
        };
    }

    let first = wait!(60, "no session", next_session(&mut seen));
    // A blob to download, and one to upload: bytes that differ from one place to the next.
    let blob: Vec<u8> = (0..BLOB).map(|i| (i * 7 % 251) as u8).collect();
    let digest = put_blob(&addr, &blob).await;
    let upload: Vec<u8> = (0..BLOB).map(|i| (i * 13 % 241) as u8).collect();

    // Both transfers start on the registry, and move a step at a time until the release
    // serves; then they finish.
    let serving = Arc::new(AtomicBool::new(false));
    let mut down = TcpStream::connect(&addr).await.unwrap();
    down.write_all(format!("GET /v2/r/blobs/{digest} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let (head, mut downloaded) = response_head(&mut down).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let download = {
        let serving = Arc::clone(&serving);
        tokio::spawn(async move {
            let mut buf = vec![0u8; STEP];
            while downloaded.len() < BLOB {
                // Its last step waits for the release: the download spans the hand-over.
                while !serving.load(Ordering::SeqCst) {
                    tokio::time::sleep(PACE).await;
                    if downloaded.len() + STEP < BLOB {
                        break;
                    }
                }
                let n = down.read(&mut buf).await.unwrap();
                assert!(n > 0, "the download was cut at {} bytes", downloaded.len());
                downloaded.extend_from_slice(&buf[..n]);
            }
            downloaded
        })
    };
    let mut up = TcpStream::connect(&addr).await.unwrap();
    up.write_all(b"POST /v2/r/blobs/uploads/ HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")
        .await
        .unwrap();
    let (head, _) = response_head(&mut up).await;
    let location = location(&head);
    let upload_digest = format!("sha256:{}", sha256(&upload));
    up.write_all(
        format!(
            "PUT {location}?digest={upload_digest} HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
            upload.len()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let uploaded = {
        let serving = Arc::clone(&serving);
        tokio::spawn(async move {
            let chunks = upload.chunks(STEP).count();
            for (i, chunk) in upload.chunks(STEP).enumerate() {
                // Its last step waits for the release: the upload spans the hand-over.
                while !serving.load(Ordering::SeqCst) {
                    tokio::time::sleep(PACE).await;
                    if i + 1 < chunks {
                        break;
                    }
                }
                up.write_all(chunk).await.unwrap();
            }
            response_head(&mut up).await.0
        })
    };

    // Read a file that the registry has to rebuild. The registry keeps the copy for later reads.
    let artifacts = dir.join("artifacts");
    let bytes = folded::publish_folded(&dir.join("store"), &artifacts);
    // For a read with a maintenance key, the disk must have room for the file plus 1 GiB. For a
    // public reader, it must have 2 GiB more, which are left for CI jobs.
    let mut s = TcpStream::connect(&addr).await.unwrap();
    let get = format!(
        "GET /artifacts/dir/product:top/f.gz HTTP/1.1\r\nHost: x\r\n\
         Authorization: Bearer {KEY}\r\nConnection: close\r\n\r\n"
    );
    s.write_all(get.as_bytes()).await.unwrap();
    let (head, mut read) = response_head(&mut s).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{}", shown(&head));
    s.read_to_end(&mut read).await.unwrap();
    assert!(read == bytes);
    assert_eq!(unnamed_below(&artifacts, registry.id()), 1);
    let folds = artifacts.join(vk_registry::fold_socket::SOCKET_NAME);
    let folds_ino = std::fs::metadata(&folds).unwrap().ino();

    let stop = Arc::new(AtomicBool::new(false));
    let answered = Arc::new(AtomicUsize::new(0));
    let asking = tokio::spawn(ask_constantly(
        addr.clone(),
        Arc::clone(&stop),
        Arc::clone(&answered),
    ));
    let dist_answered = Arc::new(AtomicUsize::new(0));
    let dist_asking = tokio::spawn(ask_constantly_for(
        "/icons/folder.gif",
        dist.clone(),
        Arc::clone(&stop),
        Arc::clone(&dist_answered),
    ));

    go.notify_waiters();
    let accepted = wait!(60, "the update not acked", ack(&mut seen));
    assert_eq!(accepted.outcome, Outcome::Accepted, "{}", shown("refused"));
    // The release serves: a session of another incarnation.
    wait!(
        120,
        "no session from the release",
        session_after(&mut seen, &first)
    );
    assert!(
        registry.try_wait().unwrap().is_none(),
        "{}",
        shown("the registry ended before its transfers did")
    );
    wait!(30, "the registry keeps the file it rebuilt", async {
        while unnamed_below(&artifacts, registry.id()) > 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    serving.store(true, Ordering::SeqCst);

    let downloaded = wait!(60, "the download did not finish", download).unwrap();
    assert!(downloaded == blob, "the download is not the blob");
    let head = wait!(60, "the upload did not finish", uploaded).unwrap();
    assert!(head.starts_with("HTTP/1.1 201"), "{}", shown(&head));

    // Its transfers done, the registry names the release the main process, and ends.
    let pid = tokio::task::spawn_blocking(move || main_pid(&manager))
        .await
        .unwrap();
    let status = wait!(30, "the registry did not end", async {
        loop {
            if let Some(status) = registry.try_wait().unwrap() {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    assert!(status.success(), "{}", shown(&format!("it ended {status}")));
    assert_ne!(pid, registry.id() as i32);
    assert!(alive(pid), "{}", shown("the release is not running"));

    // The release reports the update done, and installed itself over the installed copy.
    let done = wait!(60, "no ack of the update done", async {
        loop {
            let a = ack(&mut seen).await;
            if a.outcome != Outcome::Accepted {
                return a;
            }
        }
    });
    assert_eq!(
        (done.id.as_str(), &done.outcome),
        (COMMAND_ID, &Outcome::Done),
        "{}",
        shown("not done")
    );
    assert_eq!(sha256(&std::fs::read(&installed).unwrap()), sha);
    // The new release has the same fold socket as the old registry, and serves it.
    assert_eq!(std::fs::metadata(&folds).unwrap().ino(), folds_ino);
    let asked = tokio::process::Command::new(env!("CARGO_BIN_EXE_vk-registry"))
        .args(["fold", "--all", "--socket"])
        .arg(&folds)
        .output();
    let asked = wait!(30, "no answer on the fold socket", asked).unwrap();
    assert!(asked.status.success(), "{}", shown(&format!("{asked:?}")));
    // What was uploaded across the update is served, by the release.
    let mut s = TcpStream::connect(&addr).await.unwrap();
    s.write_all(
        format!(
            "HEAD /v2/r/blobs/{upload_digest} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let (head, _) = response_head(&mut s).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");

    let dist_before = dist_answered.load(Ordering::SeqCst);
    wait!(30, "no connection answered on the listener after", async {
        while dist_answered.load(Ordering::SeqCst) < dist_before + 5 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    stop.store(true, Ordering::SeqCst);
    wait!(30, "the asking did not stop", asking).unwrap();
    wait!(30, "the asking of the listener did not stop", dist_asking).unwrap();
    assert!(answered.load(Ordering::SeqCst) > 0);
    // SAFETY: kill takes a pid and a signal.
    unsafe { libc::kill(pid, libc::SIGKILL) };
    served.abort();
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&manager_dir);
}

/// Without a service manager listening, the registry executes the release in its place with
/// its listening socket: the same process, a session of another incarnation, and a new
/// connection every few milliseconds answered throughout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_update_elsewhere_executes_the_release_refusing_no_connection() {
    let Setup {
        dir,
        installed,
        sha,
        addr,
        dist,
        go,
        mut seen,
        served,
        log,
        mut registry,
        _group,
    } = setup("update-e2e-exec", None).await;
    let shown = |what: &str| {
        format!(
            "{what}; the registry logged:\n{}",
            std::fs::read_to_string(&log).unwrap_or_default()
        )
    };
    macro_rules! wait {
        ($secs:expr, $what:expr, $fut:expr) => {
            tokio::time::timeout(Duration::from_secs($secs), $fut)
                .await
                .unwrap_or_else(|_| panic!("{}", shown($what)))
        };
    }
    let first = wait!(60, "no session", next_session(&mut seen));
    let folds = dir.join("artifacts");
    let folds = folds.join(vk_registry::fold_socket::SOCKET_NAME);
    let folds_ino = std::fs::metadata(&folds).unwrap().ino();
    let stop = Arc::new(AtomicBool::new(false));
    let answered = Arc::new(AtomicUsize::new(0));
    let asking = tokio::spawn(ask_constantly(
        addr.clone(),
        Arc::clone(&stop),
        Arc::clone(&answered),
    ));
    let dist_answered = Arc::new(AtomicUsize::new(0));
    let dist_asking = tokio::spawn(ask_constantly_for(
        "/icons/folder.gif",
        dist.clone(),
        Arc::clone(&stop),
        Arc::clone(&dist_answered),
    ));
    go.notify_waiters();
    let accepted = wait!(60, "the update not acked", ack(&mut seen));
    assert_eq!(accepted.outcome, Outcome::Accepted, "{}", shown("refused"));
    wait!(
        120,
        "no session from the release",
        session_after(&mut seen, &first)
    );
    let done = wait!(60, "no ack of the update done", async {
        loop {
            let a = ack(&mut seen).await;
            if a.outcome != Outcome::Accepted {
                return a;
            }
        }
    });
    assert_eq!(done.outcome, Outcome::Done, "{}", shown("not done"));
    // The same process, now the release, installed over the installed copy.
    assert!(
        registry.try_wait().unwrap().is_none(),
        "{}",
        shown("the registry exited")
    );
    assert_eq!(sha256(&std::fs::read(&installed).unwrap()), sha);
    // The release serves the fold socket that was handed over.
    assert_eq!(std::fs::metadata(&folds).unwrap().ino(), folds_ino);
    let asked = tokio::process::Command::new(env!("CARGO_BIN_EXE_vk-registry"))
        .args(["fold", "--all", "--socket"])
        .arg(&folds)
        .output();
    let asked = wait!(30, "no answer on the fold socket", asked).unwrap();
    assert!(asked.status.success(), "{}", shown(&format!("{asked:?}")));
    let before = answered.load(Ordering::SeqCst);
    wait!(30, "no connection answered by the release", async {
        while answered.load(Ordering::SeqCst) < before + 5 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    let dist_before = dist_answered.load(Ordering::SeqCst);
    wait!(30, "no connection answered on the listener after", async {
        while dist_answered.load(Ordering::SeqCst) < dist_before + 5 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    stop.store(true, Ordering::SeqCst);
    wait!(30, "the asking did not stop", asking).unwrap();
    wait!(30, "the asking of the listener did not stop", dist_asking).unwrap();
    assert!(
        std::fs::read_to_string(&log)
            .unwrap_or_default()
            .contains("with the listening sockets"),
        "{}",
        shown("not executed with its sockets")
    );
    registry.kill().unwrap();
    registry.wait().unwrap();
    served.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Wait for a child of process `pid` that works on a file, stop it with SIGSTOP, and return its
/// pid. The child runs under the name `vk-registry`, whatever name the registry was started by.
async fn stopped_child_of(pid: u32) -> i32 {
    let state = |child: i32| {
        let stat = std::fs::read_to_string(format!("/proc/{child}/stat")).unwrap_or_default();
        let after_name = stat.rsplit(')').next().unwrap_or_default();
        after_name.trim_start().chars().next()
    };
    loop {
        let child = child_of(pid).await;
        // SAFETY: kill takes a pid and a signal.
        unsafe { libc::kill(child, libc::SIGSTOP) };
        // The child may have ended before the signal reached it. Then take the next one.
        for _ in 0..200 {
            match state(child) {
                Some('T') => return child,
                None | Some('Z') => break,
                _ => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    }
}

/// Wait for a child of process `pid` that works on a file, and return the child's pid.
async fn child_of(pid: u32) -> i32 {
    loop {
        for of in std::fs::read_dir("/proc").unwrap() {
            let of = of.unwrap().path();
            let read = |name: &str| std::fs::read(of.join(name)).unwrap_or_default();
            // The parent's pid is the second field after the process name, which is in parentheses.
            let stat = String::from_utf8_lossy(&read("stat")).into_owned();
            let parent = (stat.rsplit(')').next()).and_then(|s| s.split_whitespace().nth(1));
            if parent == Some(&pid.to_string()) && read("cmdline").starts_with(b"vk-registry\0") {
                return of.file_name().unwrap().to_str().unwrap().parse().unwrap();
            }
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// An update arrives while the registry folds a file by itself, in either shape of update. The
/// hand-over ends the fold, which does not count as a try. The new release folds the file later.
/// The file reads the same throughout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_update_stops_a_fold_that_the_release_does_later() {
    tokio::join!(
        an_update_during_a_fold(false),
        an_update_during_a_fold(true)
    );
}

async fn an_update_during_a_fold(beside: bool) {
    let tag = format!("update-e2e-fold-{beside}");
    let manager_dir = temp_dir(&format!("{tag}-manager"));
    let notify_path = manager_dir.join("notify");
    let manager = UnixDatagram::bind(&notify_path).unwrap();
    manager
        .set_read_timeout(Some(Duration::from_secs(120)))
        .unwrap();
    // With this age, the registry looks for files to fold every 10 seconds.
    let fold = "[artifacts.fold]\nafter = \"1s\"\n";
    let dir = dir_in(folded::roomy_dir(), &tag);
    let Setup {
        dir,
        dist,
        go,
        mut seen,
        served,
        log,
        mut registry,
        _group,
        ..
    } = setup_in(dir, beside.then_some(&notify_path), fold).await;
    let logged = || std::fs::read_to_string(&log).unwrap_or_default();
    macro_rules! wait {
        ($secs:expr, $what:expr, $fut:expr) => {
            tokio::time::timeout(Duration::from_secs($secs), $fut)
                .await
                .unwrap_or_else(|_| panic!("{}; the registry logged:\n{}", $what, logged()))
        };
    }
    let first = wait!(60, "no session", next_session(&mut seen));

    let artifacts = dir.join("artifacts");
    let mut x = 1u64;
    let mut content = Vec::new();
    while content.len() < 1 << 20 {
        x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
        content.extend(format!("{:08x} ", x >> 32).into_bytes());
    }
    let mut file = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(6));
    for _ in 0..4 {
        std::io::Write::write_all(&mut file, &content).unwrap();
    }
    let bytes = Arc::new(file.finish().unwrap());
    let (store, objects) = folded::publish(&dir.join("store"), &artifacts, &[("f.gz", &bytes)]);
    drop(store);
    let hex = objects[0]
        .digest
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();

    let stop = Arc::new(AtomicBool::new(false));
    let read = Arc::new(AtomicUsize::new(0));
    let reading = {
        let (dist, bytes) = (dist.clone(), Arc::clone(&bytes));
        let (stop, read) = (Arc::clone(&stop), Arc::clone(&read));
        tokio::spawn(async move {
            while !stop.load(Ordering::SeqCst) {
                let mut s = TcpStream::connect(&dist).await.unwrap();
                s.write_all(
                    b"GET /product/top/f.gz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
                let (head, mut body) = response_head(&mut s).await;
                assert!(head.starts_with("HTTP/1.1 200"), "{head}");
                s.read_to_end(&mut body).await.unwrap();
                assert!(body == *bytes);
                read.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
    };

    // When the file's last try began, and how many tries the file had.
    let tried = || {
        let tried = std::fs::read(artifacts.join(".fold-tried")).ok()?;
        let tried: serde_json::Value = serde_json::from_slice(&tried).unwrap();
        let of = tried["files"].get(&hex)?;
        Some((of["at"].as_u64().unwrap(), of["tries"].as_u64().unwrap()))
    };
    // A stopped child does not end by itself.
    let child = wait!(120, "nothing is folded", stopped_child_of(registry.id()));
    let begun = tried().expect("a try under way");
    assert_eq!(begun.1, 1);

    go.notify_waiters();
    let accepted = wait!(60, "the update not acked", ack(&mut seen));
    assert_eq!(accepted.outcome, Outcome::Accepted, "{}", logged());
    let next = session_after(&mut seen, &first);
    wait!(120, "no session from the release", next);
    // The new release may have begun a try since. That try is also counted as the first.
    let now = tried();
    assert!(
        now.is_none_or(|(at, tries)| at != begun.0 && tries == 1),
        "{begun:?}, then {now:?}: {}",
        logged()
    );
    assert!(!alive(child), "{}", logged());
    let stopped = "fold: round ended: stopped: the registry is restarting";
    assert_eq!(logged().matches(stopped).count(), 1, "{}", logged());
    let tag = (artifacts.join("repos/folds").join(&hex)).join("tags/current");
    assert!(!tag.exists());

    if beside {
        tokio::task::spawn_blocking(move || main_pid(&manager))
            .await
            .unwrap();
        wait!(60, "the registry did not end", async {
            while registry.try_wait().unwrap().is_none() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
    }
    wait!(120, "the release does not fold it", async {
        while !(tag.exists() && logged().contains("): folded: ")) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    let before = read.load(Ordering::SeqCst);
    assert!(before > 0);
    wait!(60, "it is not read once folded", async {
        while read.load(Ordering::SeqCst) < before + 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    // The registry logs the fold before it removes the file from the list of tries.
    wait!(30, "its try is still listed", async {
        while tried().is_some() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    stop.store(true, Ordering::SeqCst);
    wait!(30, "the reading did not stop", reading).unwrap();
    let _ = registry.kill();
    let _ = registry.wait();
    served.abort();
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&manager_dir);
}

/// A store moved away, and another made at its path, between the hand-over and the release's
/// start: the release serves the one handed over, in either shape, the update recorded there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_serves_the_stores_handed_over_whatever_their_paths_name() {
    for beside in [false, true] {
        let manager_dir = temp_dir("update-e2e-moved-manager");
        let notify_path = manager_dir.join("notify");
        let _manager = UnixDatagram::bind(&notify_path).unwrap();
        let Setup {
            dir,
            sha,
            addr,
            go,
            mut seen,
            served,
            log,
            mut registry,
            _group,
            ..
        } = setup("update-e2e-moved", beside.then_some(notify_path.as_path())).await;
        let shown = |what: &str| {
            format!(
                "{what}, beside: {beside}; the registry logged:\n{}",
                std::fs::read_to_string(&log).unwrap_or_default()
            )
        };
        macro_rules! wait {
            ($secs:expr, $what:expr, $fut:expr) => {
                tokio::time::timeout(Duration::from_secs($secs), $fut)
                    .await
                    .unwrap_or_else(|_| panic!("{}", shown($what)))
            };
        }
        let first = wait!(60, "no session", next_session(&mut seen));
        let digest = put_blob(&addr, b"handed over").await;

        // The config a pipe from here on: who opens it waits until it is written. The registry
        // reads it before it says it starts the release, and the release after.
        let config = dir.join("config.toml");
        let text = std::fs::read(&config).unwrap();
        std::fs::remove_file(&config).unwrap();
        // Each read has a pipe of its own, so none reads two copies: the next is in place
        // before the end of one is told.
        let next = dir.join("config.next");
        let place = {
            let config = config.clone();
            move || {
                let name = std::ffi::CString::new(next.as_os_str().as_encoded_bytes()).unwrap();
                // SAFETY: NUL-terminated and outlives the call.
                assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
                std::fs::rename(&next, &config).unwrap();
            }
        };
        place();
        let writer = {
            let (dir, log) = (dir.clone(), log.clone());
            std::thread::spawn(move || {
                loop {
                    use std::io::Write;
                    let mut pipe = std::fs::OpenOptions::new()
                        .write(true)
                        .open(&config)
                        .unwrap();
                    let starting = std::fs::read_to_string(&log).unwrap().contains("on trial");
                    if starting {
                        // Read by the release: a file again for whoever comes next.
                        std::fs::remove_file(&config).unwrap();
                        std::fs::write(&config, &text).unwrap();
                        for store in ["store", "artifacts"] {
                            let at = dir.join(store);
                            std::fs::rename(&at, dir.join(format!("{store}.moved"))).unwrap();
                            std::fs::create_dir(&at).unwrap();
                            std::fs::write(at.join("decoy"), b"decoy").unwrap();
                        }
                    } else {
                        place();
                    }
                    pipe.write_all(&text).unwrap();
                    drop(pipe);
                    if starting {
                        return;
                    }
                }
            })
        };
        go.notify_waiters();
        let accepted = wait!(60, "the update not acked", ack(&mut seen));
        assert_eq!(accepted.outcome, Outcome::Accepted, "{}", shown("refused"));
        wait!(
            120,
            "no session from the release",
            session_after(&mut seen, &first)
        );
        writer.join().unwrap();
        let done = wait!(60, "no ack of the update done", async {
            loop {
                let a = ack(&mut seen).await;
                if a.outcome != Outcome::Accepted {
                    return a;
                }
            }
        });
        assert_eq!(done.outcome, Outcome::Done, "{}", shown("not done"));

        let mut s = TcpStream::connect(&addr).await.unwrap();
        s.write_all(
            format!("GET /v2/r/blobs/{digest} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let (head, mut body) = response_head(&mut s).await;
        s.read_to_end(&mut body).await.unwrap();
        assert!(head.starts_with("HTTP/1.1 200"), "{}", shown(&head));
        assert!(body.ends_with(b"handed over"), "{}", shown("another blob"));
        let kept = dir.join("store.moved/hub/releases");
        assert!(kept.join(&sha).exists(), "{}", shown("no release kept"));
        for store in ["store", "artifacts"] {
            let left: Vec<_> = std::fs::read_dir(dir.join(store))
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(left, ["decoy"], "{}", shown(store));
        }
        let _ = registry.kill();
        registry.wait().unwrap();
        served.abort();
        drop(_group);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&manager_dir);
    }
}

/// A release that cannot take over — here, one that cannot read the config the registry was
/// started with, changed since — leaves the registry serving as it was: the same process, its
/// locks still held by their owners, no connection refused, and the update reported failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_that_cannot_take_over_leaves_the_registry_serving() {
    let manager_dir = temp_dir("update-e2e-untaken-manager");
    let notify_path = manager_dir.join("notify");
    let _manager = UnixDatagram::bind(&notify_path).unwrap();
    let Setup {
        dir,
        installed,
        sha,
        addr,
        dist,
        go,
        mut seen,
        served,
        log,
        mut registry,
        _group,
    } = setup("update-e2e-untaken", Some(&notify_path)).await;
    let shown = |what: &str| {
        format!(
            "{what}; the registry logged:\n{}",
            std::fs::read_to_string(&log).unwrap_or_default()
        )
    };
    macro_rules! wait {
        ($secs:expr, $what:expr, $fut:expr) => {
            tokio::time::timeout(Duration::from_secs($secs), $fut)
                .await
                .unwrap_or_else(|_| panic!("{}", shown($what)))
        };
    }
    wait!(60, "no session", next_session(&mut seen));
    let lock = |action: &str, owner: Option<&str>| {
        let addr = addr.clone();
        let request = match owner {
            Some(o) => format!(
                "POST /lock/{action}?name=k&ttl=300 HTTP/1.1\r\nHost: x\r\nX-Vk-Lock-Owner: {o}\r\n\
                 Content-Length: 0\r\nConnection: close\r\n\r\n"
            ),
            None => format!(
                "POST /lock/{action}?name=k&ttl=300 HTTP/1.1\r\nHost: x\r\nX-Vk-Lock-Holder: me\r\n\
                 Content-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        };
        async move {
            let mut s = TcpStream::connect(&addr).await.unwrap();
            s.write_all(request.as_bytes()).await.unwrap();
            let mut got = Vec::new();
            s.read_to_end(&mut got).await.unwrap();
            String::from_utf8_lossy(&got).into_owned()
        }
    };
    let acquired = lock("acquire", None).await;
    assert!(acquired.starts_with("HTTP/1.1 200"), "{acquired}");
    let owner = acquired
        .split("\"owner\":\"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .unwrap()
        .to_string();
    // The release reads the config afresh, and refuses its address, which nothing reads
    // before the release does.
    let config = dir.join("config.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    let text = text.replace(&format!("addr = \"{addr}\""), "addr = \"no address\"");
    std::fs::write(&config, text).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let answered = Arc::new(AtomicUsize::new(0));
    let asking = tokio::spawn(ask_constantly(
        addr.clone(),
        Arc::clone(&stop),
        Arc::clone(&answered),
    ));
    let dist_answered = Arc::new(AtomicUsize::new(0));
    let dist_asking = tokio::spawn(ask_constantly_for(
        "/icons/folder.gif",
        dist.clone(),
        Arc::clone(&stop),
        Arc::clone(&dist_answered),
    ));
    go.notify_waiters();
    let accepted = wait!(60, "the update not acked", ack(&mut seen));
    assert_eq!(accepted.outcome, Outcome::Accepted, "{}", shown("refused"));
    let failed = wait!(120, "no ack of the update failed", async {
        loop {
            let a = ack(&mut seen).await;
            if a.outcome != Outcome::Accepted {
                return a;
            }
        }
    });
    assert!(
        matches!(failed.outcome, Outcome::Failed { .. }),
        "{}",
        shown(&format!("{:?}", failed.outcome))
    );
    assert!(
        registry.try_wait().unwrap().is_none(),
        "{}",
        shown("the registry exited")
    );
    assert_ne!(sha256(&std::fs::read(&installed).unwrap()), sha);
    // The lock table came back whole: its owner renews the lease.
    let renewed = lock("renew", Some(&owner)).await;
    assert!(
        renewed.starts_with("HTTP/1.1 200") && renewed.contains("\"renewed\":1"),
        "{renewed}"
    );
    let before = answered.load(Ordering::SeqCst);
    wait!(30, "no connection answered after", async {
        while answered.load(Ordering::SeqCst) < before + 5 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    let dist_before = dist_answered.load(Ordering::SeqCst);
    wait!(30, "no connection answered on the listener after", async {
        while dist_answered.load(Ordering::SeqCst) < dist_before + 5 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    stop.store(true, Ordering::SeqCst);
    wait!(30, "the asking did not stop", asking).unwrap();
    wait!(30, "the asking of the listener did not stop", dist_asking).unwrap();
    registry.kill().unwrap();
    registry.wait().unwrap();
    served.abort();
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&manager_dir);
}
