//! The code for a local socket in the root of an artifact store: who may send a request, how a
//! request is read, and how the events of a run are sent. Each connection carries one request,
//! which is one JSON line. The answer is one JSON line per event, and the last event of a run is
//! `{"event":"end",…}`.
//!
//! As for [`crate::admin`], the socket file has the mode `0600`, and only the registry's own user
//! and root may send a request: the `SO_PEERCRED` UID of each peer is checked.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::mpsc;

/// Timeout for reading a request, writing an event or waiting for queue space.
pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// The most events that wait for a client that does not read them.
const QUEUE: usize = 1024;

/// The wait after a failed accept, the same as for the admin socket.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

/// Who is on the other end, from `SO_PEERCRED`.
#[derive(Clone, Copy)]
pub(crate) struct Peer {
    pub(crate) uid: u32,
    pub(crate) pid: Option<i32>,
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

/// Whether a peer of uid `peer` may send requests to a registry that runs as uid `own`: only the
/// registry's own user and root may.
fn admitted(peer: u32, own: u32) -> bool {
    peer == own || peer == 0
}

/// Accept the connections of `listener` until the process ends, through `gate`, which the registry
/// closes when it hands over. `what` names the socket in the log. Each connection is given to
/// `serve`, with the peer on the other end and the uid of this process, and served in its own task.
pub(crate) async fn accept<F>(
    listener: std::os::unix::net::UnixListener,
    what: &'static str,
    gate: vk_peer::handoff::Gate,
    serve: impl Fn(UnixStream, Peer, u32) -> F,
) where
    F: Future<Output = Result<()>> + Send + 'static,
{
    let listener = match tokio::net::UnixListener::from_std(listener) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("vk-registry: cannot serve the {what} socket: {e}");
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
                eprintln!("vk-registry: {what} socket accept error: {e}");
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
                    "vk-registry: {what} socket: refusing a peer whose credentials could not be \
                     read: {e}"
                );
                continue;
            }
        };
        if !admitted(peer.uid, own_uid) {
            if refused.insert(peer.uid) {
                eprintln!(
                    "vk-registry: {what} socket: refusing uid {}: only uid {own_uid} and root \
                     may use this socket; further attempts by this uid are not logged",
                    peer.uid
                );
            }
            continue;
        }
        let served = serve(stream, peer, own_uid);
        tokio::spawn(async move {
            let _live = live;
            if let Err(e) = served.await {
                eprintln!("vk-registry: {what} socket: {e:#}");
            }
        });
    }
}

/// Read the request that a peer sends on `rd` to the `what` socket. Returns `None` if the peer sent
/// nothing, and an inner `Err` with the reason if the request is refused: it is over `most` bytes,
/// it uses another protocol version than `version`, or it does not parse. The version is checked
/// before the request is parsed as a `T`, because a request of another version may not parse.
pub(crate) async fn read<T: DeserializeOwned>(
    rd: &mut BufReader<OwnedReadHalf>,
    most: usize,
    what: &str,
    version: u32,
) -> Result<Option<std::result::Result<T, String>>> {
    let mut body = Vec::new();
    let mut limited = rd.take(most as u64 + 1);
    tokio::time::timeout(IO_TIMEOUT, limited.read_until(b'\n', &mut body))
        .await
        .map_err(|_| anyhow!("a peer took longer than {IO_TIMEOUT:?} to send its request"))?
        .with_context(|| format!("reading the {what} request"))?;
    if body.is_empty() {
        return Ok(None);
    }
    if body.len() > most {
        return Ok(Some(Err(format!("a request may not exceed {most} bytes"))));
    }
    let v = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|v| v.get("v")?.as_u64());
    if v != Some(u64::from(version)) {
        return Ok(Some(Err(format!(
            "the running vk-registry speaks {what} protocol v{version}, but the request {}: run \
             the command with the same vk-registry release as the running registry",
            v.map_or("names no protocol version".into(), |v| format!("uses v{v}"))
        ))));
    }
    let request = serde_json::from_slice(&body);
    Ok(Some(
        request.map_err(|e| format!("not a valid {what} request: {e}")),
    ))
}

pub(crate) fn line(v: &Value) -> Vec<u8> {
    let mut l = serde_json::to_vec(v).unwrap_or_default();
    l.push(b'\n');
    l
}

/// The last event of a run, with the status `status` and the fields of `more`.
pub(crate) fn end(status: &str, more: Value) -> Value {
    let mut v = json!({"event": "end", "status": status});
    if let (Some(o), Value::Object(m)) = (v.as_object_mut(), more) {
        o.extend(m);
    }
    v
}

pub(crate) fn refused(why: &str) -> Value {
    end("refused", json!({ "reason": why }))
}

/// The run that a socket is doing, if any: a socket does one run at a time. The value describes the
/// run to a peer that asks for another run.
#[derive(Clone, Default)]
pub(crate) struct Running(Arc<Mutex<Option<Value>>>);

impl Running {
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Value>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn shown(&self) -> Option<Value> {
        self.lock().clone()
    }

    /// Take the slot for the run `shown`. If another run has the slot, returns the `end` event that
    /// says which run it is.
    pub(crate) fn take(&self, shown: Value) -> std::result::Result<Slot, Value> {
        let mut slot = self.lock();
        if let Some(r) = &*slot {
            return Err(end("busy", json!({ "running": r })));
        }
        *slot = Some(shown);
        Ok(Slot(self.clone()))
    }
}

/// Holds the only slot of a [`Running`], and frees it when dropped.
pub(crate) struct Slot(Running);

impl Drop for Slot {
    fn drop(&mut self) {
        *self.0.lock() = None;
    }
}

/// Sends the events of a run to the client, and tells the run when to stop.
pub(crate) struct Events {
    tx: mpsc::Sender<Vec<u8>>,
    cancel: Arc<AtomicBool>,
}

impl Events {
    pub(crate) fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    /// Queue `event` for the client. If the queue is closed or stays full for [`IO_TIMEOUT`], the
    /// event is lost and the run is cancelled.
    pub(crate) fn send(&self, event: &Value) {
        let mut ev = line(event);
        let since = Instant::now();
        loop {
            match self.tx.try_send(ev) {
                Ok(()) => return,
                Err(mpsc::error::TrySendError::Closed(_)) => break,
                Err(mpsc::error::TrySendError::Full(back)) => {
                    if self.cancelled() || since.elapsed() > IO_TIMEOUT {
                        break;
                    }
                    ev = back;
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
        self.cancel.store(true, Ordering::SeqCst);
    }
}

/// Run `work` on its own thread. Send the client the event `started`, then the events that `work`
/// sends, then the `end` event, which `ended` makes from the result of `work`. If the client
/// disconnects, or reads nothing for [`IO_TIMEOUT`], `work` is asked to stop. The name `what` is
/// used in errors and for the thread.
pub(crate) async fn relay(
    mut rd: BufReader<OwnedReadHalf>,
    mut wr: OwnedWriteHalf,
    what: &str,
    started: Value,
    work: impl FnOnce(&Events) -> Result<Value> + Send + 'static,
    ended: impl FnOnce(Result<Value>) -> Value,
) -> Result<()> {
    let cancel = Arc::new(AtomicBool::new(false));
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(QUEUE);
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    let events = Events {
        tx,
        cancel: cancel.clone(),
    };
    std::thread::Builder::new()
        .name(format!("vk-{what}"))
        .spawn(move || {
            let r = work(&events);
            let _ = done_tx.send(r);
        })
        .with_context(|| format!("starting the {what} run"))?;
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
    let mut next = Some(line(&started));
    while let Some(ev) = next {
        if writable
            && tokio::time::timeout(IO_TIMEOUT, wr.write_all(&ev))
                .await
                .map_or(true, |r| r.is_err())
        {
            cancel.store(true, Ordering::SeqCst);
            writable = false;
        }
        next = rx.recv().await;
    }
    let done = done_rx.await;
    let ended = ended(done.unwrap_or_else(|_| Err(anyhow!("the run stopped unexpectedly"))));
    watcher.abort();
    if writable {
        tokio::time::timeout(IO_TIMEOUT, async {
            wr.write_all(&line(&ended)).await?;
            wr.shutdown().await
        })
        .await
        .map_err(|_| anyhow!("a peer took longer than {IO_TIMEOUT:?} to read the last event"))?
        .with_context(|| format!("writing the last event of the {what} run"))?;
    }
    Ok(())
}

/// Exit statuses of the commands that send a request to a local socket.
pub mod exit {
    /// Complete, including imports that defer young files or add dangling links.
    pub const COMPLETE: u8 = 0;
    /// Failed or refused.
    pub const FAILED: u8 = 1;
    pub const USAGE: u8 = 2;
    /// Incomplete, including a commit with unknown stamp or uncertain durability.
    pub const INCOMPLETE: u8 = 3;
    /// Not possible now, or interrupted: run the command again.
    pub const AGAIN: u8 = 4;
}

/// The exit status of a command whose `end` event has the status `status`.
pub fn exit_of(status: &str) -> u8 {
    match status {
        "complete" => exit::COMPLETE,
        "incomplete" => exit::INCOMPLETE,
        "busy" | "starting" | "read-only" | "handing-over" | "cancelled" | "again" => exit::AGAIN,
        _ => exit::FAILED,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_its_own_user_and_root_reach_the_socket() {
        assert!(admitted(1000, 1000) && admitted(0, 1000) && admitted(0, 0));
        assert!(!admitted(1001, 1000) && !admitted(1000, 0));
    }

    /// A run that panics ends as failed for the client, and frees the slot for the next run.
    #[tokio::test]
    async fn a_run_that_panics_ends_and_frees_the_slot() {
        let running = Running::default();
        let slot = running.take(json!("the run")).unwrap();
        let busy = running.take(json!("another run")).err().unwrap();
        assert_eq!(busy, end("busy", json!({ "running": "the run" })));
        let (mut client, server) = UnixStream::pair().unwrap();
        let (rd, wr) = server.into_split();
        let work = move |_: &Events| {
            let _slot = slot;
            panic!("the run of this test")
        };
        let ended =
            |r: Result<Value>| end("failed", json!({ "reason": r.unwrap_err().to_string() }));
        let started = json!({"event": "started"});
        relay(BufReader::new(rd), wr, "test", started.clone(), work, ended)
            .await
            .unwrap();
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        let failed = end("failed", json!({"reason": "the run stopped unexpectedly"}));
        assert_eq!(got, [line(&started), line(&failed)].concat());
        assert_eq!(running.shown(), None);
    }
}
