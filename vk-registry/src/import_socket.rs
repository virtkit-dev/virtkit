//! `vk-registry artifact-import` asks the running registry to import a host directory
//! into a publication directory (`artifacts::import`) over `<artifacts root>/.import.sock`.
//!
//! Only `[artifacts] import_from` enables this local socket ([`crate::local`]). A registry
//! running as root refuses imports because root can bypass file permissions beneath an
//! anchor, especially when the world-readable filter is off.
//!
//! A status request returns a single `status` event. An import or a plan that starts returns a
//! `started` event, then progress events, then an `entry` event for each line of its report, then
//! the `end` event. A request that is refused returns only the `end` event.
//! The registry reads the entire request, including the identity mapping, before taking
//! the single import or plan slot. A disconnect or a 30 s stall writing or queueing an
//! event requests cancellation during the scan, between chunks or before commit.
//! Cancellation cannot interrupt a commit.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use crate::artifacts::import::{self, Anchor, Caller, Control, Event, Status, Stop};
use crate::artifacts::policy::PathGlob;
use crate::local::{self, Events, Peer, Running, end, line, refused};

/// The envelope version; a peer of another one is told so.
pub const PROTOCOL_VERSION: u32 = 1;

/// The socket's name in the artifact store's root.
pub const SOCKET_NAME: &str = ".import.sock";

/// The most a request takes: its identity mapping, each byte of which JSON escapes into at
/// most two (a valid mapping holds no other control character than a tab, `\r` or `\n`),
/// and the rest. The mapping's own limit is checked once decoded.
const MAX_REQUEST: usize = 2 * import::MAX_IDENTITY + (1 << 20);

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
    running: Running,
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
            running: Running::default(),
        })
    }

    /// Take requests: the registry serves.
    pub(crate) fn serving(&self) {
        self.ready.store(true, Ordering::SeqCst);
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
    local::accept(listener, "import", gate, |stream, peer, own_uid| {
        let (displaced, lost) = (displaced.clone(), lost.clone());
        serve_one(stream, importer.clone(), peer, own_uid, displaced, lost)
    })
    .await;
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
    let read = local::read::<Wire>(&mut rd, MAX_REQUEST, "import", PROTOCOL_VERSION);
    let Some(asked) = read.await? else {
        return Ok(());
    };
    let admitted = asked.map_err(|why| refused(&why)).and_then(|wire| {
        let plan = match wire.op.as_str() {
            "status" => {
                let ready = importer.ready.load(Ordering::SeqCst);
                let running = importer.running.shown();
                return Err(json!({"event": "status", "serving": ready, "running": running}));
            }
            "import" => false,
            "plan" => true,
            other => return Err(refused(&format!("no operation {other:?}"))),
        };
        if !importer.ready.load(Ordering::SeqCst) {
            return Err(end("starting", json!({})));
        }
        if let Some(why) = displaced() {
            return Err(refused(&format!("the registry is ending: {why}")));
        }
        if own_uid == 0 {
            return Err(refused(
                "the registry runs as root, which may read anything: run it as its service \
                 account to import",
            ));
        }
        if importer.store.read_only() {
            return Err(end("read-only", json!({})));
        }
        let artifacts = importer.store.artifacts().cloned();
        let artifacts = artifacts.ok_or_else(|| refused("no artifact store"))?;
        let params = wire.params.ok_or_else(|| refused("no params"))?;
        let req = params.request(plan);
        let req = req.map_err(|e| refused(&format!("{e:#}")))?;
        let shown = json!({"op": wire.op, "params": params.shown(), "peer": peer.to_string()});
        let slot = importer.running.take(shown.clone())?;
        Ok((plan, artifacts, params.to, req, shown, slot))
    });
    let (plan, a, to, req, shown, slot) = match admitted {
        Ok(admitted) => admitted,
        Err(answer) => {
            wr.write_all(&line(&answer)).await?;
            return Ok(());
        }
    };
    eprintln!(
        "vk-registry: import: {peer}: {} {}",
        shown["op"], shown["params"]
    );
    let started = json!({"event": "started", "op": shown["op"], "params": shown["params"]});
    let work = move |events: &Events| {
        let _slot = slot;
        run(&importer, &a, &req, events)
    };
    // A cancelled run may still finish a commit that is already under way.
    local::relay(rd, wr, "import", started, work, move |ended| {
        let ended = match ended {
            // A plan changes nothing.
            Ok(_) if !plan && lost() => end(
                "failed",
                json!({ "reason": "the registry is ending: the artifact store was displaced \
                                   during the import" }),
            ),
            Ok(v) => v,
            Err(e) => end("failed", json!({ "reason": format!("{e:#}") })),
        };
        eprintln!("vk-registry: import: {peer}: {to} ended {ended}");
        ended
    })
    .await
}

/// Run one import on this thread; the `end` event it makes.
fn run(
    importer: &Importer,
    a: &crate::artifacts::Artifacts,
    req: &import::Request,
    events: &Events,
) -> Result<Value> {
    let store = &importer.store;
    let read_only = || store.read_only();
    let cancelled = || events.cancelled();
    let between_chunks = || hold(events, "ingest");
    let in_commit = || hold(events, "commit");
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
        events.send(&v);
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
fn hold(events: &Events, phase: &str) {
    #[cfg(debug_assertions)]
    if let Some(p) = std::env::var_os("VK_REGISTRY_IMPORT_HOLD") {
        let p = PathBuf::from(p);
        let mut held = p.clone().into_os_string();
        held.push(".held");
        while p.exists() && !events.cancelled() {
            let _ = std::fs::write(&held, phase);
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    #[cfg(not(debug_assertions))]
    let _ = (events, phase);
}

pub use crate::local::{exit, exit_of};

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
            running: Running::default(),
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
