//! `vk-registry artifact-import` asks the running registry to import a host directory
//! into a publication directory (`artifacts::import`) over `<artifacts root>/.import.sock`.
//!
//! Only `[artifacts] import_from` enables this local socket. Like [`crate::admin`], it
//! starts at `0600` and checks each peer's `SO_PEERCRED` UID against the registry's UID
//! and root. A registry running as root refuses imports because root can bypass file
//! permissions beneath an anchor, especially when the world-readable filter is off.
//!
//! Each connection carries one JSON line. Status returns a single `status` event.
//! Imports and plans return one JSON line per event, ending with `{"event":"end",…}`.
//! The registry reads the entire request, including the identity mapping, before taking
//! the single import or plan slot. A disconnect or a 30 s stall writing or queueing an
//! event requests cancellation during the scan, between chunks or before commit.
//! Cancellation cannot interrupt a commit.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::mpsc;

use crate::artifacts::import::{self, Anchor, Caller, Control, Event, Status, Stop};
use crate::artifacts::policy::PathGlob;

/// The envelope version; a peer of another one is told so.
pub const PROTOCOL_VERSION: u32 = 1;

/// The socket's name in the artifact store's root.
pub const SOCKET_NAME: &str = ".import.sock";

/// The most a request takes: its identity mapping, each byte of which JSON escapes into at
/// most two (a valid mapping holds no other control character than a tab, `\r` or `\n`),
/// and the rest. The mapping's own limit is checked once decoded.
const MAX_REQUEST: usize = 2 * import::MAX_IDENTITY + (1 << 20);

/// Timeout for reading a request, writing an event or waiting for queue space.
const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Events waiting for a client that does not read.
const QUEUE: usize = 1024;

/// Between two failed accepts, as the admin socket waits.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

/// Where the import socket of the artifact store at `root` is.
pub fn socket_path(artifacts_root: &Path) -> PathBuf {
    artifacts_root.join(SOCKET_NAME)
}

/// What an import or a plan is asked to do.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Params {
    pub source: PathBuf,
    /// `<root>:<top>/[<path>/]`.
    pub to: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Seconds.
    #[serde(default)]
    pub min_age: u64,
    #[serde(default)]
    pub include_private: bool,
    #[serde(default)]
    pub compare: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accept_mismatch: Vec<String>,
    #[serde(default)]
    pub no_verify: bool,
    /// The identity mapping, JSON lines, and the GitLab instance its jobs ran on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gitlab: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jobs: Option<usize>,
}

impl Params {
    /// As logged and shown to a client finding the registry busy: the mapping by its size.
    fn shown(&self) -> Value {
        let mut v = serde_json::to_value(self).unwrap_or(Value::Null);
        if let (Some(id), Some(o)) = (&self.identity, v.as_object_mut()) {
            o.insert("identity".into(), json!(format!("{} bytes", id.len())));
        }
        v
    }

    /// The import it asks for.
    fn request(&self, plan: bool) -> Result<import::Request> {
        let (root, top, path) = import::parse_to(&self.to)?;
        let globs = |key: &str, list: &[String]| {
            list.iter()
                .map(|g| PathGlob::parse(g).with_context(|| format!("{key} {g:?}")))
                .collect::<Result<Vec<_>>>()
        };
        if plan && self.compare {
            bail!("a plan reads no file: it cannot compare");
        }
        let identity = match (&self.identity, &self.gitlab) {
            (Some(m), Some(g)) => Some(import::parse_identity(g, &top, m.as_bytes())?),
            (None, None) => None,
            _ => bail!("an identity mapping goes with the GitLab instance its jobs ran on"),
        };
        Ok(import::Request {
            source: self.source.clone(),
            root,
            top,
            path,
            exclude: globs("exclude", &self.exclude)?,
            min_age: self.min_age,
            include_private: self.include_private,
            compare: self.compare,
            jobs: self.jobs.unwrap_or(4).clamp(1, import::MAX_JOBS),
            plan,
            accept_mismatch: globs("accept_mismatch", &self.accept_mismatch)?,
            no_verify: self.no_verify,
            identity,
        })
    }
}

/// One request.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wire {
    pub v: u32,
    /// `import`, `plan` or `status`.
    pub op: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Params>,
}

/// The imports a registry runs: its anchors, opened once, and the one under way.
pub(crate) struct Importer {
    store: Arc<crate::Store>,
    anchors: Vec<Anchor>,
    protected: Vec<(u64, u64)>,
    /// Set once the registry serves, a hub's read-only mode restored.
    ready: AtomicBool,
    running: Mutex<Option<Value>>,
}

impl Importer {
    /// Open every directory of `from` once, as the anchor of every import; refuse one that is
    /// or holds a store's, the config file's or `accounts`, the accounts db's, by identity on
    /// the directories open, wherever they are by now.
    pub(crate) fn open(
        store: Arc<crate::Store>,
        accounts: Option<&vk_fs::Dir>,
        from: &crate::config::ImportFrom,
    ) -> Result<Self> {
        let mut protected = Vec::new();
        let mut above = Vec::new();
        let mut protect = |dir: &vk_fs::Dir| -> std::io::Result<()> {
            let id = |dir: &vk_fs::Dir| dir.stat().map(|st| (st.dev, st.ino));
            protected.push(id(dir)?);
            let mut at = dir.try_clone()?;
            loop {
                above.push(id(&at)?);
                match at.above()? {
                    Some(up) => at = up,
                    None => return Ok(()),
                }
            }
        };
        let config = vk_fs::Dir::open(&from.config_dir)
            .with_context(|| format!("opening {}", from.config_dir.display()))?;
        let artifacts = store.artifacts().map(|a| &*a.store().root);
        let dirs = [Some(&*store.root), artifacts, accounts, Some(&config)];
        for dir in dirs.into_iter().flatten() {
            protect(dir).with_context(|| {
                format!("looking at the directories {} is in", dir.shown().display())
            })?;
        }
        let mut anchors = Vec::new();
        for dir in &from.dirs {
            let anchor = Anchor::open(dir)?;
            if above.contains(&anchor.identity()) {
                bail!(
                    "[artifacts] import_from {} is, or holds, a store or a configuration \
                     directory",
                    dir.display()
                );
            }
            anchors.push(anchor);
        }
        Ok(Importer {
            store,
            anchors,
            protected,
            ready: AtomicBool::new(false),
            running: Mutex::new(None),
        })
    }

    /// Take requests: the registry serves.
    pub(crate) fn serving(&self) {
        self.ready.store(true, Ordering::SeqCst);
    }
}

/// Who is on the other end, from `SO_PEERCRED`.
#[derive(Clone, Copy)]
struct Peer {
    uid: u32,
    pid: Option<i32>,
}

impl std::fmt::Display for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "uid {}", self.uid)?;
        match self.pid {
            Some(pid) => write!(f, " pid {pid}"),
            None => Ok(()),
        }
    }
}

/// Serve the import socket until the process ends, accepting through `gate`, which the
/// registry closes when it hands over; `displaced` says why it is ending, if it is, and no
/// import starts then; `lost` whether what an import just wrote went to a directory displaced
/// meanwhile.
pub(crate) async fn serve(
    listener: std::os::unix::net::UnixListener,
    importer: Arc<Importer>,
    gate: vk_peer::handoff::Gate,
    displaced: impl Fn() -> Option<String> + Clone + Send + 'static,
    lost: impl Fn() -> bool + Clone + Send + 'static,
) {
    let listener = match tokio::net::UnixListener::from_std(listener) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("vk-registry: cannot serve the import socket: {e}");
            return;
        }
    };
    // SAFETY: `geteuid` takes no arguments, touches no memory and cannot fail.
    let own_uid = unsafe { libc::geteuid() };
    let mut refused = std::collections::HashSet::new();
    loop {
        let (accepted, live) = gate.accept(|| listener.accept()).await;
        let stream = match accepted {
            Ok((s, _)) => s,
            Err(e) => {
                eprintln!("vk-registry: import socket accept error: {e}");
                tokio::time::sleep(ACCEPT_BACKOFF).await;
                continue;
            }
        };
        let peer = match stream.peer_cred() {
            Ok(c) => Peer {
                uid: c.uid(),
                pid: c.pid(),
            },
            Err(e) => {
                eprintln!(
                    "vk-registry: import socket: refusing a peer whose credentials could not be read: {e}"
                );
                continue;
            }
        };
        if !admitted(peer.uid, own_uid) {
            if refused.insert(peer.uid) {
                eprintln!(
                    "vk-registry: import socket: refusing uid {} — only uid {own_uid} and root \
                     may import; further attempts by it are silent",
                    peer.uid
                );
            }
            continue;
        }
        let importer = importer.clone();
        let (displaced, lost) = (displaced.clone(), lost.clone());
        tokio::spawn(async move {
            let _live = live;
            if let Err(e) = serve_one(stream, importer, peer, own_uid, displaced, lost).await {
                eprintln!("vk-registry: import socket: {e:#}");
            }
        });
    }
}

/// Whether a peer of uid `peer` may ask a registry running as `own`: its own user or root.
fn admitted(peer: u32, own: u32) -> bool {
    peer == own || peer == 0
}

fn line(v: &Value) -> Vec<u8> {
    let mut l = serde_json::to_vec(v).unwrap_or_default();
    l.push(b'\n');
    l
}

fn end(status: &str, more: Value) -> Value {
    let mut v = json!({"event": "end", "status": status});
    if let (Some(o), Value::Object(m)) = (v.as_object_mut(), more) {
        o.extend(m);
    }
    v
}

/// Frees the import slot when the run ends, whatever ends it.
struct Slot<'i>(&'i Mutex<Option<Value>>);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

async fn serve_one(
    stream: UnixStream,
    importer: Arc<Importer>,
    peer: Peer,
    own_uid: u32,
    displaced: impl Fn() -> Option<String>,
    lost: impl Fn() -> bool,
) -> Result<()> {
    let (rd, mut wr) = stream.into_split();
    let mut rd = BufReader::new(rd);
    let mut body = Vec::new();
    tokio::time::timeout(
        IO_TIMEOUT,
        (&mut rd)
            .take(MAX_REQUEST as u64 + 1)
            .read_until(b'\n', &mut body),
    )
    .await
    .map_err(|_| anyhow!("a peer took longer than {IO_TIMEOUT:?} to send its request"))?
    .context("reading an import request")?;
    if body.is_empty() {
        return Ok(());
    }
    let answer = |v: Value| line(&v);
    let refuse = |why: String| answer(end("refused", json!({ "reason": why })));
    if body.len() > MAX_REQUEST {
        wr.write_all(&refuse(format!(
            "a request may not exceed {MAX_REQUEST} bytes"
        )))
        .await?;
        return Ok(());
    }
    let v = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|v| v.get("v")?.as_u64());
    if v != Some(u64::from(PROTOCOL_VERSION)) {
        let why = format!(
            "the running vk-registry speaks import protocol v{PROTOCOL_VERSION}, the caller {}: \
             use the CLI of the running build",
            v.map_or("none".into(), |v| format!("v{v}"))
        );
        wr.write_all(&refuse(why)).await?;
        return Ok(());
    }
    let wire: Wire = match serde_json::from_slice(&body) {
        Ok(w) => w,
        Err(e) => {
            wr.write_all(&refuse(format!("not an import request: {e}")))
                .await?;
            return Ok(());
        }
    };
    let running = || {
        importer
            .running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    };
    let plan = match wire.op.as_str() {
        "status" => {
            let ready = importer.ready.load(Ordering::SeqCst);
            let v = json!({"event": "status", "serving": ready, "running": running()});
            wr.write_all(&answer(v)).await?;
            return Ok(());
        }
        "import" => false,
        "plan" => true,
        other => {
            wr.write_all(&refuse(format!("no operation {other:?}")))
                .await?;
            return Ok(());
        }
    };
    if !importer.ready.load(Ordering::SeqCst) {
        wr.write_all(&answer(end("starting", json!({})))).await?;
        return Ok(());
    }
    if let Some(why) = displaced() {
        wr.write_all(&refuse(format!("the registry is ending: {why}")))
            .await?;
        return Ok(());
    }
    if own_uid == 0 {
        let why = "the registry runs as root, which may read anything: run it as its service \
                   account to import";
        wr.write_all(&refuse(why.into())).await?;
        return Ok(());
    }
    if importer.store.read_only() {
        wr.write_all(&answer(end("read-only", json!({})))).await?;
        return Ok(());
    }
    let Some(a) = importer.store.artifacts().cloned() else {
        wr.write_all(&refuse("no artifact store".into())).await?;
        return Ok(());
    };
    let Some(params) = wire.params else {
        wr.write_all(&refuse("no params".into())).await?;
        return Ok(());
    };
    let req = match params.request(plan) {
        Ok(r) => r,
        Err(e) => {
            wr.write_all(&refuse(format!("{e:#}"))).await?;
            return Ok(());
        }
    };
    let shown = json!({"op": wire.op, "params": params.shown(), "peer": peer.to_string()});
    let busy = {
        let mut slot = importer.running.lock().unwrap_or_else(|e| e.into_inner());
        match &*slot {
            Some(r) => Some(answer(end("busy", json!({ "running": r })))),
            None => {
                *slot = Some(shown.clone());
                None
            }
        }
    };
    if let Some(busy) = busy {
        wr.write_all(&busy).await?;
        return Ok(());
    }
    eprintln!(
        "vk-registry: import: {peer}: {} {}",
        shown["op"], shown["params"]
    );
    let cancel = Arc::new(AtomicBool::new(false));
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(QUEUE);
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    {
        let worker = importer.clone();
        let cancel = cancel.clone();
        let tx = tx.clone();
        let started = std::thread::Builder::new()
            .name("vk-import".into())
            .spawn(move || {
                let _slot = Slot(&worker.running);
                let r = run(&worker, &a, &req, &cancel, &tx);
                let _ = done_tx.send(r);
            });
        if let Err(e) = started {
            // The closure, and its slot guard, never ran.
            *importer.running.lock().unwrap_or_else(|e| e.into_inner()) = None;
            return Err(e).context("starting an import");
        }
    }
    drop(tx);
    // A disconnect requests cancellation. A commit already under way can finish.
    let watcher = {
        let cancel = cancel.clone();
        tokio::spawn(async move {
            let mut sink = [0u8; 256];
            loop {
                match rd.read(&mut sink).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            cancel.store(true, Ordering::SeqCst);
        })
    };
    let mut writable = true;
    let started = answer(json!({"event": "started", "op": shown["op"], "params": shown["params"]}));
    if tokio::time::timeout(IO_TIMEOUT, wr.write_all(&started))
        .await
        .map_or(true, |r| r.is_err())
    {
        cancel.store(true, Ordering::SeqCst);
        writable = false;
    }
    while let Some(ev) = rx.recv().await {
        if !writable {
            continue;
        }
        if tokio::time::timeout(IO_TIMEOUT, wr.write_all(&ev))
            .await
            .map_or(true, |r| r.is_err())
        {
            cancel.store(true, Ordering::SeqCst);
            writable = false;
        }
    }
    let ended = match done_rx.await {
        // A plan changes nothing.
        Ok(Ok(_)) if !plan && lost() => end(
            "failed",
            json!({ "reason": "the registry is ending: the artifact store was displaced \
                               during the import" }),
        ),
        Ok(Ok(v)) => v,
        Ok(Err(e)) => end("failed", json!({ "reason": format!("{e:#}") })),
        Err(_) => end(
            "failed",
            json!({ "reason": "the import stopped unexpectedly" }),
        ),
    };
    watcher.abort();
    eprintln!(
        "vk-registry: import: {peer}: {} ended {}",
        params.to,
        serde_json::to_string(&ended).unwrap_or_default()
    );
    if writable {
        tokio::time::timeout(IO_TIMEOUT, async {
            wr.write_all(&answer(ended)).await?;
            wr.shutdown().await
        })
        .await
        .map_err(|_| anyhow!("a peer took longer than {IO_TIMEOUT:?} to read the end"))?
        .context("writing the end of an import")?;
    }
    Ok(())
}

/// Cancel the run if the event queue closes or stays full for [`IO_TIMEOUT`].
fn send(tx: &mpsc::Sender<Vec<u8>>, cancel: &AtomicBool, event: Value) {
    let mut ev = line(&event);
    let since = Instant::now();
    loop {
        match tx.try_send(ev) {
            Ok(()) => return,
            Err(mpsc::error::TrySendError::Closed(_)) => break,
            Err(mpsc::error::TrySendError::Full(back)) => {
                if cancel.load(Ordering::SeqCst) || since.elapsed() > IO_TIMEOUT {
                    break;
                }
                ev = back;
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
    cancel.store(true, Ordering::SeqCst);
}

/// Run one import on this thread; the `end` event it makes.
fn run(
    importer: &Importer,
    a: &crate::artifacts::Artifacts,
    req: &import::Request,
    cancel: &AtomicBool,
    tx: &mpsc::Sender<Vec<u8>>,
) -> Result<Value> {
    let store = &importer.store;
    let read_only = || store.read_only();
    let cancelled = || cancel.load(Ordering::SeqCst);
    let between_chunks = || hold(cancel, "ingest");
    let in_commit = || hold(cancel, "commit");
    let nothing = || {};
    let control = Control {
        read_only: &read_only,
        cancelled: &cancelled,
        between_chunks: &between_chunks,
        before_commit: &nothing,
        in_commit: &in_commit,
    };
    let last = Mutex::new(Instant::now());
    let emit = |e: Event<'_>| {
        let v = match e {
            Event::Scanned { paths } => json!({"event": "scanned", "paths": paths}),
            Event::Progress { files, bytes } => {
                let mut last = last.lock().unwrap_or_else(|e| e.into_inner());
                if last.elapsed() < Duration::from_secs(1) {
                    return;
                }
                *last = Instant::now();
                json!({"event": "progress", "files": files, "bytes": bytes})
            }
            Event::Line(l) => {
                let mut v = serde_json::to_value(l).unwrap_or(Value::Null);
                if let Some(o) = v.as_object_mut() {
                    o.insert("event".into(), json!("entry"));
                }
                v
            }
        };
        send(tx, cancel, v);
    };
    let caller = Caller {
        anchors: &importer.anchors,
        protected: &importer.protected,
        control: &control,
        emit: &emit,
    };
    let (status, summary) = import::run(a, req, &caller)?;
    let summary = serde_json::to_value(&summary)?;
    Ok(match status {
        Status::Complete => end("complete", json!({ "summary": summary })),
        Status::Incomplete => end("incomplete", json!({ "summary": summary })),
        Status::Failed(why) => end("failed", json!({ "reason": why, "summary": summary })),
        Status::Refused(why) => end("refused", json!({ "reason": why })),
        Status::Stopped(stop) => {
            let status = match stop {
                Stop::HandingOver => "handing-over",
                Stop::ReadOnly => "read-only",
                Stop::Cancelled => "cancelled",
                Stop::Full => "failed",
            };
            end(status, json!({ "summary": summary }))
        }
    })
}

/// In a debug build, hold the run between two chunks, and inside its commit, while the file
/// `VK_REGISTRY_IMPORT_HOLD` names exists, writing where (`phase`) in `<that file>.held`: for
/// a test to act on an import mid-ingest or holding the directory's lock.
fn hold(cancel: &AtomicBool, phase: &str) {
    #[cfg(debug_assertions)]
    if let Some(p) = std::env::var_os("VK_REGISTRY_IMPORT_HOLD") {
        let p = PathBuf::from(p);
        let mut held = p.clone().into_os_string();
        held.push(".held");
        while p.exists() && !cancel.load(Ordering::SeqCst) {
            let _ = std::fs::write(&held, phase);
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    #[cfg(not(debug_assertions))]
    let _ = (cancel, phase);
}

/// Exit statuses of `vk-registry artifact-import`.
pub mod exit {
    /// Complete, including runs that defer young files or add dangling links.
    pub const COMPLETE: u8 = 0;
    /// Failed or refused.
    pub const FAILED: u8 = 1;
    pub const USAGE: u8 = 2;
    /// Incomplete, including a commit with unknown stamp or uncertain durability.
    pub const INCOMPLETE: u8 = 3;
    /// Not now, or interrupted: run it again.
    pub const AGAIN: u8 = 4;
}

/// The exit status an `end` event's status makes.
pub fn exit_of(status: &str) -> u8 {
    match status {
        "complete" => exit::COMPLETE,
        "incomplete" => exit::INCOMPLETE,
        "busy" | "starting" | "read-only" | "handing-over" | "cancelled" => exit::AGAIN,
        _ => exit::FAILED,
    }
}

/// Create the report file: `0600`, never over an existing file or through a symlink.
pub fn create_report(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("creating the report {}", path.display()))
}

/// Send `wire` to `socket` and return the CLI exit status. Write progress and outcome
/// to stderr, entries and the final outcome to `report` if requested, and all entries
/// except `added`, `add` and `present` to stdout.
pub async fn request(socket: &Path, wire: &Wire, mut report: Option<std::fs::File>) -> u8 {
    match exchange(socket, wire, &mut report).await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("vk-registry: artifact-import: {e:#}");
            exit::AGAIN
        }
    }
}

async fn exchange(socket: &Path, wire: &Wire, report: &mut Option<std::fs::File>) -> Result<u8> {
    let mut stream = UnixStream::connect(socket)
        .await
        .with_context(|| format!("connecting to {}", socket.display()))?;
    let mut body = serde_json::to_vec(wire)?;
    body.push(b'\n');
    stream
        .write_all(&body)
        .await
        .context("sending the request")?;
    let mut lines = BufReader::new(stream).lines();
    while let Some(l) = lines.next_line().await.context("reading the registry")? {
        let v: Value = serde_json::from_str(&l).context("an event that is not JSON")?;
        match v["event"].as_str() {
            Some("status") => {
                println!("{l}");
                return Ok(exit::COMPLETE);
            }
            Some("started") => eprintln!("vk-registry: artifact-import: started {}", v["params"]),
            Some("scanned") => eprintln!("vk-registry: artifact-import: {} paths", v["paths"]),
            Some("progress") => eprintln!(
                "vk-registry: artifact-import: {} files, {} bytes stored",
                v["files"], v["bytes"]
            ),
            Some("entry") => {
                let mut entry = v.clone();
                if let Some(o) = entry.as_object_mut() {
                    o.remove("event");
                }
                let entry = serde_json::to_string(&entry)?;
                if let Some(f) = report {
                    writeln!(f, "{entry}").context("writing the report")?;
                }
                if !matches!(v["action"].as_str(), Some("added" | "add" | "present")) {
                    println!("{entry}");
                }
            }
            Some("end") => {
                let status = v["status"].as_str().unwrap_or_default();
                let mut said = format!("vk-registry: artifact-import: {status}");
                if let Some(r) = v["reason"].as_str() {
                    said.push_str(&format!(": {r}"));
                }
                if !v["summary"].is_null() {
                    said.push_str(&format!(" {}", v["summary"]));
                }
                if !v["running"].is_null() {
                    said.push_str(&format!(" (running: {})", v["running"]));
                }
                eprintln!("{said}");
                if let Some(f) = report {
                    // If the import committed, the final line supplies the record for `If-Match`.
                    let mut end = v.clone();
                    if let Some(o) = end.as_object_mut() {
                        o.remove("event");
                    }
                    writeln!(f, "{}", serde_json::to_string(&end)?)
                        .context("writing the report")?;
                    f.sync_all().context("writing the report")?;
                }
                return Ok(exit_of(status));
            }
            _ => {}
        }
    }
    eprintln!(
        "vk-registry: artifact-import: the connection ended before the import did; run it again"
    );
    Ok(exit::AGAIN)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_its_own_user_and_root_reach_the_socket() {
        assert!(admitted(1000, 1000) && admitted(0, 1000) && admitted(0, 0));
        assert!(!admitted(1001, 1000) && !admitted(1000, 0));
    }

    /// The stores and the accounts db protected are those open, wherever they were moved since,
    /// not what their paths name; one that cannot be looked at lets no import run.
    #[test]
    fn the_directories_open_are_protected() {
        let base = crate::testtmp::root().join("import-protected");
        let _ = std::fs::remove_dir_all(&base);
        let store = Arc::new(crate::Store::new(base.join("store")).unwrap());
        let (config_dir, import) = (base.join("etc"), base.join("import"));
        let accounts = base.join("accounts");
        for d in [&config_dir, &import, &accounts] {
            std::fs::create_dir(d).unwrap();
        }
        let accounts_dir = vk_fs::Dir::open(&accounts).unwrap();
        let from = crate::config::ImportFrom {
            dirs: vec![import.clone()],
            config_dir: config_dir.clone(),
        };
        let open = || Importer::open(store.clone(), Some(&accounts_dir), &from).map(|_| ());
        open().unwrap();
        for dir in [&base.join("store"), &accounts, &config_dir] {
            let moved = import.join("moved");
            std::fs::rename(dir, &moved).unwrap();
            let e = format!("{:#}", open().unwrap_err());
            let config = dir == &config_dir;
            assert!(e.contains("opening") == config, "{e}");
            assert!(e.contains("is, or holds") != config, "{e}");
            std::fs::rename(&moved, dir).unwrap();
        }
        open().unwrap();
    }

    /// Check `starting` and `read-only` after decoding the request but before validating
    /// import parameters. The registry restores the hub's read-only setting before serving.
    #[tokio::test]
    async fn starting_and_read_only_registries_take_no_import() {
        let root = crate::testtmp::root().join("import-socket-states");
        let _ = std::fs::remove_dir_all(&root);
        let store = Arc::new(crate::Store::new(root.join("store")).unwrap());
        let importer = Arc::new(Importer {
            store: Arc::clone(&store),
            anchors: Vec::new(),
            protected: Vec::new(),
            ready: AtomicBool::new(false),
            running: Mutex::new(None),
        });
        // Not root, so that the root refusal does not answer first.
        let own = 1000;
        let ask = || async {
            let (client, server) = UnixStream::pair().unwrap();
            let peer = Peer {
                uid: own,
                pid: None,
            };
            let importer = Arc::clone(&importer);
            let served = tokio::spawn(serve_one(server, importer, peer, own, || None, || false));
            let (rd, mut wr) = client.into_split();
            wr.write_all(b"{\"v\":1,\"op\":\"import\"}\n")
                .await
                .unwrap();
            let mut answer = String::new();
            BufReader::new(rd).read_line(&mut answer).await.unwrap();
            served.await.unwrap().unwrap();
            let v: Value = serde_json::from_str(&answer).unwrap();
            v["status"].as_str().unwrap_or_default().to_string()
        };
        assert_eq!(ask().await, "starting");
        importer.serving();
        store.set_read_only(true);
        assert_eq!(ask().await, "read-only");
        store.set_read_only(false);
        assert_eq!(ask().await, "refused", "past both: no artifact store");
        assert_eq!(exit_of("starting"), exit::AGAIN);
        assert_eq!(exit_of("read-only"), exit::AGAIN);
    }
}
