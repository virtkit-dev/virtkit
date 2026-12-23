//! `vk-registry fold` and `unfold`. The command asks the running registry to do the work, over
//! `<artifacts root>/.fold.sock` ([`crate::local`]), because the registry holds the count of the
//! store's bytes and gives the rebuilds their turns. If no registry runs, the command does the work
//! itself, alone on the store.
//!
//! A socket that does not answer does not prove that no registry runs. So, before it works alone,
//! the command takes the store's layout lock exclusive. This fails while a registry runs, because
//! every process that has the store open holds the lock shared.

use std::cell::Cell;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use crate::artifacts::folding::run::{self, Params};
use crate::artifacts::{Artifacts, ArtifactsSpec};
use crate::layout::Busy;
use crate::local::{self, IO_TIMEOUT, Peer, Running, exit, exit_of, line, refused};

/// The version of the protocol. A peer that uses another version is refused and told why.
const PROTOCOL_VERSION: u32 = 1;

/// The socket's name in the artifact store's root.
pub const SOCKET_NAME: &str = ".fold.sock";

/// The most bytes a request may have, enough for a few thousand targets.
const MAX_REQUEST: usize = 1 << 20;

/// One request.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    v: u32,
    params: Params,
}

/// The runs that commands ask of a registry, one at a time.
pub(crate) struct Folder {
    store: Arc<crate::Store>,
    /// Set once the registry serves, after it has restored a hub's read-only mode.
    ready: AtomicBool,
    running: Running,
}

impl Folder {
    pub(crate) fn new(store: Arc<crate::Store>) -> Self {
        Folder {
            store,
            ready: AtomicBool::new(false),
            running: Running::default(),
        }
    }

    /// Accept requests from now on, because the registry serves.
    pub(crate) fn serving(&self) {
        self.ready.store(true, Ordering::SeqCst);
    }
}

/// Serve the fold socket until the process ends. `gate` and `displaced` have the same meaning as in
/// [`crate::import_socket::serve`].
pub(crate) async fn serve(
    listener: std::os::unix::net::UnixListener,
    folder: Arc<Folder>,
    gate: vk_peer::handoff::Gate,
    displaced: impl Fn() -> Option<String> + Clone + Send + 'static,
) {
    local::accept(listener, "fold", gate, |stream, peer, _| {
        serve_one(stream, folder.clone(), peer, displaced.clone())
    })
    .await;
}

async fn serve_one(
    stream: UnixStream,
    folder: Arc<Folder>,
    peer: Peer,
    displaced: impl Fn() -> Option<String> + Send + 'static,
) -> Result<()> {
    let (rd, mut wr) = stream.into_split();
    let mut rd = BufReader::new(rd);
    let Some(asked) = local::read::<Wire>(&mut rd, MAX_REQUEST, "fold", PROTOCOL_VERSION).await?
    else {
        return Ok(());
    };
    let admitted = asked.map_err(|why| refused(&why)).and_then(|wire| {
        if !folder.ready.load(Ordering::SeqCst) {
            return Err(local::end("starting", json!({})));
        }
        if let Some(why) = displaced() {
            return Err(refused(&format!("the registry is ending: {why}")));
        }
        if folder.store.read_only() {
            return Err(local::end("read-only", json!({})));
        }
        let artifacts = folder.store.artifacts().cloned();
        let artifacts = artifacts.ok_or_else(|| refused("the registry has no artifact store"))?;
        if let Err(e) = wire.params.check() {
            return Err(refused(&format!("{e:#}")));
        }
        let shown = json!({"params": wire.params, "peer": peer.to_string()});
        let slot = folder.running.take(shown)?;
        Ok((wire.params, artifacts, slot))
    });
    let (params, artifacts, slot) = match admitted {
        Ok(admitted) => admitted,
        Err(answer) => {
            wr.write_all(&line(&answer)).await?;
            return Ok(());
        }
    };
    let shown = serde_json::to_string(&params).unwrap_or_default();
    eprintln!("vk-registry: fold: {peer}: {shown}");
    let started = json!({"event": "started", "params": params});
    let work = move |events: &local::Events| {
        let _slot = slot;
        let stopped = || {
            if events.cancelled() {
                Some("cancelled")
            } else if folder.store.read_only() {
                Some("read-only")
            } else if displaced().is_some() {
                Some("handing-over")
            } else {
                None
            }
        };
        let ended = run::run(&artifacts, &params, &stopped, &|e| events.send(e))?;
        // The run checks before each file, so check once more after the last one: the work must not
        // be reported as complete if it was done in a store that its path no longer names.
        Ok(
            match ended["status"] == "complete" && displaced().is_some() {
                true => local::end(
                    "handing-over",
                    json!({"op": params.op, "summary": ended["summary"]}),
                ),
                false => ended,
            },
        )
    };
    local::relay(rd, wr, "fold", started, work, move |ended| {
        let ended =
            ended.unwrap_or_else(|e| local::end("failed", json!({"reason": format!("{e:#}")})));
        eprintln!("vk-registry: fold: {peer}: ended {ended}");
        ended
    })
    .await
}

/// Refuse `params` that no command can carry out, and say why.
pub fn check(params: &Params) -> Result<()> {
    params.check()?;
    if request(params)?.len() > MAX_REQUEST {
        bail!("too many targets: name the directories that hold the files instead, or use --all");
    }
    Ok(())
}

/// The request for a run with `params`, as it is sent.
fn request(params: &Params) -> Result<Vec<u8>> {
    let wire = Wire {
        v: PROTOCOL_VERSION,
        params: params.clone(),
    };
    Ok(line(&serde_json::to_value(&wire)?))
}

/// Where a command finds the store.
pub enum At {
    /// The socket of the registry that serves the store.
    Socket(PathBuf),
    /// The `serve` config file that names the store.
    Config(PathBuf),
}

/// Have the running registry do what `params` ask or, if no registry runs, do it in this process.
/// Prints a line per file or, with `json`, every event as it is, the last one always being an `end`
/// event. Returns the exit status of the command.
pub async fn command(at: At, params: Params, json: bool) -> u8 {
    match by_any(at, params, json).await {
        Ok(status) => status,
        Err(e) => {
            let again = e.is::<Busy>() || e.is::<NoAnswer>() || e.is::<Cut>();
            let status = if again { "again" } else { "failed" };
            let ended = local::end(status, json!({ "reason": format!("{e:#}") }));
            if !json || show(&ended, json).is_err() {
                eprintln!("vk-registry: {e:#}");
            }
            status_of(&ended)
        }
    }
}

/// The error for a registry that stopped answering before the end of the work.
#[derive(Debug)]
struct Cut;

impl std::fmt::Display for Cut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "the connection to the registry ended before the work was done: run the command again",
        )
    }
}

impl std::error::Error for Cut {}

/// The error for a socket on which no registry answers.
#[derive(Debug)]
struct NoAnswer(PathBuf);

impl std::fmt::Display for NoAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "no registry answers on {} (start the registry, or use --config instead of --socket)",
            self.0.display()
        )
    }
}

impl std::error::Error for NoAnswer {}

async fn by_any(at: At, params: Params, json: bool) -> Result<u8> {
    let (socket, store) = match at {
        At::Socket(socket) => (socket, None),
        At::Config(file) => {
            let (image, spec) = crate::ServerConfig::fold_store_of(&file)?;
            (spec.root.join(SOCKET_NAME), Some((image, spec)))
        }
    };
    let asked = ask(&socket, &params).await;
    let why = match asked {
        Ok((first, events)) => return follow(first, events, json).await,
        Err(why) => why,
    };
    let Some((image, spec)) = store else {
        let kind = why.downcast_ref().map(std::io::Error::kind);
        return Err(match kind {
            Some(std::io::ErrorKind::PermissionDenied) => why.context(format!(
                "cannot connect to {}: run the command as root or as the user that the registry \
                 runs as",
                socket.display()
            )),
            _ => why.context(NoAnswer(socket)),
        });
    };
    tokio::task::spawn_blocking(move || {
        let a = alone(&spec, &image).map_err(|e| match e.downcast::<Busy>() {
            Ok(busy) => anyhow::Error::new(busy).context(format!(
                "{} is in use: a gc, another command, or a registry that does not answer on {} has \
                 the store open. Run the command again once the gc or the other command is done. \
                 If a registry of release 0.143 or older is running, restart it with this release \
                 first",
                spec.root.display(),
                socket.display()
            )),
            Err(e) => e,
        })?;
        // Set once standard output fails. The run then stops, as a registry stops a run whose
        // client has left.
        let gone = Cell::new(None);
        let stopped = || {
            let left = gone.take();
            let ends = left.is_some().then_some("cancelled");
            gone.set(left);
            ends
        };
        let ended = run::run(&a, &params, &stopped, &|e| {
            if let Err(e) = show(e, json) {
                gone.set(Some(e));
            }
        });
        let mut ended =
            ended.unwrap_or_else(|e| local::end("failed", json!({ "reason": format!("{e:#}") })));
        let named = a.store().root.names(&spec.root);
        if ended["status"] == "complete" && !matches!(named, vk_fs::Named::Here) {
            ended["status"] = json!("again");
            ended["reason"] = json!(format!(
                "the directory {} was replaced during the work",
                spec.root.display()
            ));
        }
        match gone.take() {
            Some(e) => lost(e)?,
            None => show(&ended, json).or_else(lost)?,
        }
        Ok(status_of(&ended))
    })
    .await?
}

/// Open the artifact store that `spec` names, which nobody else can open until the result is
/// dropped. The store must exist, and its blobs must belong to this user: the registry could not
/// change the files that another user, even root, adds to the store. The owner of the store's own
/// directory does not matter, because that directory may be a mount point that belongs to root.
fn alone(spec: &ArtifactsSpec, image: &Path) -> Result<Artifacts> {
    let at = spec.root.display();
    let root = vk_fs::Dir::open(&spec.root).with_context(|| format!("opening {at}"))?;
    let owner = match root.at("blobs/sha256").stat() {
        Ok(blobs) => blobs.uid,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => bail!("{at} is no artifact store"),
        Err(e) => return Err(e).with_context(|| format!("looking for a store at {at}")),
    };
    // SAFETY: `geteuid` takes no arguments, touches no memory and cannot fail.
    let us = unsafe { libc::geteuid() };
    if us != owner {
        bail!(
            "the store at {at} belongs to uid {owner}, but this command runs as uid {us}: run the \
             command as the user that the registry runs as"
        );
    }
    Artifacts::open_alone(spec, root, image)?.with_context(|| format!("{at} is no artifact store"))
}

type Events = tokio::io::Lines<BufReader<UnixStream>>;

/// Send `params` to the registry behind `socket`. Returns the first event, then the other events.
async fn ask(socket: &Path, params: &Params) -> Result<(Value, Events)> {
    let mut stream = UnixStream::connect(socket).await?;
    let request = request(params)?;
    let answered = tokio::time::timeout(IO_TIMEOUT, async {
        stream.write_all(&request).await?;
        let mut events = BufReader::new(stream).lines();
        let first = events
            .next_line()
            .await?
            .context("the connection was closed without an answer")?;
        Ok((serde_json::from_str(&first)?, events))
    });
    answered.await.map_err(|_| anyhow!("no answer in time"))?
}

async fn follow(first: Value, mut events: Events, json: bool) -> Result<u8> {
    let mut event = first;
    loop {
        let shown = show(&event, json);
        if event["event"] == "end" {
            shown.or_else(lost)?;
            return Ok(status_of(&event));
        }
        // Returning closes the connection, and the registry then stops the run.
        if let Err(e) = shown {
            lost(e)?;
            return Ok(exit::AGAIN);
        }
        let next = events.next_line().await.ok().flatten().ok_or(Cut)?;
        event = serde_json::from_str(&next).context("the registry sent a line that is not JSON")?;
    }
}

fn status_of(end: &Value) -> u8 {
    exit_of(end["status"].as_str().unwrap_or_default())
}

/// Print `event` on standard output.
fn show(event: &Value, json: bool) -> std::io::Result<()> {
    let said = match json {
        true => Some(event.to_string()),
        false => run::in_words(event),
    };
    match said {
        Some(said) => writeln!(std::io::stdout(), "{said}"),
        None => Ok(()),
    }
}

/// Handle the error `e` of writing to standard output. A closed pipe is not a failure: whoever read
/// the output has read enough.
fn lost(e: std::io::Error) -> Result<()> {
    match e.kind() {
        std::io::ErrorKind::BrokenPipe => Ok(()),
        _ => Err(e).context("printing what was done"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stores(tag: &str) -> (PathBuf, ArtifactsSpec) {
        let root = crate::testtmp::root().join(tag);
        let _ = std::fs::remove_dir_all(&root);
        let spec = ArtifactsSpec {
            root: root.join("artifacts"),
            cap: 1 << 30,
            ..Default::default()
        };
        (root.join("image"), spec)
    }

    /// A registry does one run at a time. It refuses a run before it serves, while it is read-only,
    /// and once it is displaced. A run is not complete if the registry is displaced before its end.
    #[tokio::test]
    async fn a_registry_that_cannot_fold_says_why() {
        let (image, spec) = stores("fold-socket-states");
        let store = Arc::new(crate::Store::new(image.clone()).unwrap());
        let artifacts = Artifacts::open(&spec, &image).unwrap();
        store.bind_artifacts(Arc::new(artifacts)).unwrap();
        let folder = Arc::new(Folder::new(Arc::clone(&store)));
        // The registry counts as displaced once this has been checked `checks` times.
        let ask_after = |request: &'static str, checks: usize| {
            let folder = Arc::clone(&folder);
            async move {
                let (client, server) = UnixStream::pair().unwrap();
                let peer = Peer { uid: 0, pid: None };
                let checked = std::sync::atomic::AtomicUsize::new(0);
                let why = move || {
                    let displaced = checked.fetch_add(1, Ordering::SeqCst) >= checks;
                    displaced.then(|| "displaced".to_string())
                };
                let served = tokio::spawn(serve_one(server, folder, peer, why));
                let (rd, mut wr) = client.into_split();
                wr.write_all(request.as_bytes()).await.unwrap();
                let mut events = BufReader::new(rd).lines();
                let mut last = Value::Null;
                while let Some(event) = events.next_line().await.unwrap() {
                    last = serde_json::from_str(&event).unwrap();
                }
                served.await.unwrap().unwrap();
                last["status"].as_str().unwrap_or_default().to_string()
            }
        };
        let ask = |request, displaced| ask_after(request, if displaced { 0 } else { usize::MAX });
        let all = "{\"v\":1,\"params\":{\"op\":\"unfold\",\"all\":true}}\n";
        assert_eq!(ask(all, false).await, "starting");
        folder.serving();
        store.set_read_only(true);
        assert_eq!(ask(all, false).await, "read-only");
        store.set_read_only(false);
        assert_eq!(ask(all, true).await, "refused");
        for bad in [
            "{\"v\":2,\"params\":{\"op\":\"unfold\",\"all\":true}}\n",
            "{\"v\":1,\"params\":{\"op\":\"unfold\"}}\n",
        ] {
            assert_eq!(ask(bad, false).await, "refused", "{bad}");
        }
        let slot = folder.running.take(json!({})).ok().unwrap();
        assert_eq!(ask(all, false).await, "busy");
        assert_eq!(exit_of("busy"), exit::AGAIN);
        drop(slot);
        assert_eq!(ask(all, false).await, "complete");
        assert_eq!(ask_after(all, 1).await, "handing-over");
    }

    /// The command does not create a store, refuses a store that is not an artifact store, and
    /// keeps every other process out of the store that it opens.
    #[test]
    fn a_command_is_alone_on_an_artifact_store() {
        let (image, spec) = stores("fold-alone");
        crate::Store::new(image.clone()).unwrap();
        assert!(alone(&spec, &image).is_err());
        assert!(!spec.root.exists());
        drop(crate::Store::new(spec.root.clone()).unwrap());
        let why = alone(&spec, &image).err().unwrap().to_string();
        assert!(why.contains("is no artifact store"), "{why}");
        drop(Artifacts::open(&spec, &image).unwrap());
        let held = alone(&spec, &image).unwrap();
        assert!(crate::Store::open(&spec.root).is_err());
        assert!(alone(&spec, &image).err().unwrap().is::<Busy>());
        drop(held);
        // SAFETY: `geteuid` takes no arguments, touches no memory and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            // The store may be a mount point that belongs to somebody else.
            std::os::unix::fs::chown(&spec.root, Some(1), None).unwrap();
            drop(alone(&spec, &image).unwrap());
            let blobs = spec.root.join("blobs/sha256");
            std::os::unix::fs::chown(blobs, Some(1), None).unwrap();
            let why = alone(&spec, &image).err().unwrap().to_string();
            assert!(why.contains("belongs to uid 1"), "{why}");
        }
    }

    /// The command refuses a request that the registry would find too long.
    #[test]
    fn a_request_has_a_limited_length() {
        let params = |n: usize| Params {
            op: run::Op::Fold,
            targets: vec!["release:x/".into(); n],
            all: false,
        };
        check(&params(1000)).unwrap();
        let why = check(&params(100_000)).unwrap_err().to_string();
        assert!(why.contains("too many targets"), "{why}");
    }
}
