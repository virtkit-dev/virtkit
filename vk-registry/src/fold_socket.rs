//! `vk-registry fold` and `unfold`. The command asks the running registry to do the work, over
//! `<artifacts root>/.fold.sock` ([`crate::local`]), because the registry holds the count of the
//! store's bytes and gives the rebuilds their turns. If no registry runs, the command does the work
//! itself, alone on the store.
//!
//! A socket that does not answer does not prove that no registry runs. The store's layout lock
//! does: every open handle holds the lock shared, and the command takes the lock exclusive.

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
use crate::layout;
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

/// Does the runs that a registry is asked for, one at a time.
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
        run::run(&artifacts, &params, &stopped, &|e| events.send(e))
    };
    local::relay(rd, wr, "fold", started, work, move |ended| {
        let ended =
            ended.unwrap_or_else(|e| local::end("failed", json!({"reason": format!("{e:#}")})));
        eprintln!("vk-registry: fold: {peer}: ended {ended}");
        ended
    })
    .await
}

/// Where a command finds the store.
pub enum At {
    /// The socket of the registry that serves the store.
    Socket(PathBuf),
    /// The `serve` config file that names the store.
    Config(PathBuf),
}

/// Have the running registry do what `params` ask or, if no registry runs, do it in this process.
/// Prints a line per file or, with `json`, every event as it is. Returns the exit status of the
/// command.
pub async fn command(at: At, params: Params, json: bool) -> u8 {
    match by_any(at, params, json).await {
        Ok(status) => status,
        Err(e) => {
            eprintln!("vk-registry: {e:#}");
            match e.is::<layout::Busy>() || e.is::<NoAnswer>() {
                true => exit::AGAIN,
                false => exit::FAILED,
            }
        }
    }
}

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
        return Err(why.context(NoAnswer(socket)));
    };
    tokio::task::spawn_blocking(move || {
        let a = alone(&spec, &image).map_err(|e| match e.is::<layout::Busy>() {
            true => e.context(format!(
                "{} is in use: a gc, another command, or a registry that does not answer on {} has \
                 the store open. Try again once the gc or the command is done, or once the \
                 registry answers",
                spec.root.display(),
                socket.display()
            )),
            false => e,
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
        let ended =
            ended.unwrap_or_else(|e| local::end("failed", json!({ "reason": format!("{e:#}") })));
        match gone.take() {
            Some(e) => lost(e)?,
            None => show(&ended, json).or_else(lost)?,
        }
        Ok(status_of(&ended))
    })
    .await?
}

/// Open the artifact store that `spec` names, which nobody else can open until the result is
/// dropped. The store must exist and belong to this user: the registry could not change the files
/// that another user, even root, adds to the store.
fn alone(spec: &ArtifactsSpec, image: &Path) -> Result<Artifacts> {
    use std::os::unix::fs::MetadataExt;
    let at = spec.root.display();
    let owner = std::fs::metadata(&spec.root)
        .with_context(|| format!("looking at {at}"))?
        .uid();
    // SAFETY: `geteuid` takes no arguments, touches no memory and cannot fail.
    let us = unsafe { libc::geteuid() };
    if us != owner {
        bail!(
            "{at} belongs to uid {owner}, but this command runs as uid {us}: run the command as \
             the user that the registry runs as"
        );
    }
    Artifacts::open_alone(spec, image)?.with_context(|| format!("{at} is no artifact store"))
}

type Events = tokio::io::Lines<BufReader<UnixStream>>;

/// Send `params` to the registry behind `socket`. Returns the first event, then the other events.
async fn ask(socket: &Path, params: &Params) -> Result<(Value, Events)> {
    let mut stream = UnixStream::connect(socket).await?;
    let wire = Wire {
        v: PROTOCOL_VERSION,
        params: params.clone(),
    };
    let answered = tokio::time::timeout(IO_TIMEOUT, async {
        stream
            .write_all(&line(&serde_json::to_value(&wire)?))
            .await?;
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
        let next = events.next_line().await.ok().flatten();
        let Some(next) = next else {
            eprintln!(
                "vk-registry: the connection to the registry ended before the work was done: run \
                 the command again"
            );
            return Ok(exit::AGAIN);
        };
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
    /// and once it is displaced.
    #[tokio::test]
    async fn a_registry_that_cannot_fold_says_why() {
        let (image, spec) = stores("fold-socket-states");
        let store = Arc::new(crate::Store::new(image.clone()).unwrap());
        let artifacts = Artifacts::open(&spec, &image).unwrap();
        store.bind_artifacts(Arc::new(artifacts)).unwrap();
        let folder = Arc::new(Folder::new(Arc::clone(&store)));
        let ask = |request: &'static str, displaced: bool| {
            let folder = Arc::clone(&folder);
            async move {
                let (client, server) = UnixStream::pair().unwrap();
                let peer = Peer { uid: 0, pid: None };
                let why = move || displaced.then(|| "displaced".to_string());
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
        assert!(alone(&spec, &image).err().unwrap().is::<layout::Busy>());
        drop(held);
        // SAFETY: `geteuid` takes no arguments, touches no memory and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            std::os::unix::fs::chown(&spec.root, Some(1), None).unwrap();
            let why = alone(&spec, &image).err().unwrap().to_string();
            assert!(why.contains("belongs to uid 1"), "{why}");
        }
    }
}
