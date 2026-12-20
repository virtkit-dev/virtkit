//! Generic byte forwarder.
//!
//! Accepts on a local listener and splices each connection to a target. The
//! payload is opaque (no virtkit-agent framing), so the same primitive serves both
//! ends of a host-mediated tunnel:
//!   - guest side: a guest-local TCP port -> the host over vsock
//!     (`forward --listen tcp://127.0.0.1:5000  --socket vsock://5000`)
//!   - host side:  the VMM's per-port unix socket -> an upstream TCP service
//!     (`forward --listen <vsock.sock>_5000      --socket tcp://127.0.0.1:<port>`)
//!
//! Pairing the two lets the host inject credentials at its edge (e.g. a registry
//! pull-through proxy), so the secret never crosses into the guest or the job.

use std::sync::Arc;

use anyhow::{Context, Result};
use log::{debug, info, warn};
use tokio::sync::Semaphore;

use crate::addr::SocketAddr;
use crate::net::{raw_connect, raw_listen};

/// Splice this process's stdin/stdout to `target`, returning once either side
/// closes. The stdio analogue of [`run_forward`]: the same opaque-bytes splice,
/// but the local end is the process's own stdin/stdout instead of a listener —
/// the shape an SSH `ProxyCommand` needs. ssh hands us its protocol stream on
/// stdio and we relay it to `target` (e.g. the guest sshd reached over the
/// VMM's per-port vsock socket), so VS Code Remote-SSH attaches to the microVM
/// with no guest network. Nothing may log to stdout while this runs — it is the
/// SSH byte stream.
pub async fn run_connect(target: &SocketAddr) -> Result<()> {
    let mut conn = raw_connect(target)
        .await
        .with_context(|| format!("connect: dialing {target}"))?;
    // stdin (read half) + stdout (write half) presented as one duplex stream.
    let mut stdio = tokio::io::join(tokio::io::stdin(), tokio::io::stdout());
    let (up, down) = tokio::io::copy_bidirectional(&mut stdio, &mut conn).await?;
    debug!("connect: closed ({up} up, {down} down)");
    Ok(())
}

/// Accept on `local` and splice every connection to `target` until cancelled.
/// Per-connection errors are logged and do not stop the listener.
///
/// `chown` (a resolved `uid:gid`) is applied to the bound unix socket before the
/// accept loop, so a non-root client can open it — the forwarder runs as root but
/// its socket may need to belong to the guest's run user. Ignored for tcp/vsock.
///
/// `max_conns` limits concurrent connections; excess connections are closed immediately.
pub async fn run_forward(
    local: &SocketAddr,
    target: &SocketAddr,
    chown: Option<(u32, u32)>,
    max_conns: Option<usize>,
) -> Result<()> {
    let listener = raw_listen(local)
        .await
        .with_context(|| format!("forward: binding {local}"))?;
    if let (SocketAddr::Unix(path), Some((uid, gid))) = (local, chown) {
        std::os::unix::fs::chown(path, Some(uid), Some(gid))
            .with_context(|| format!("forward: chown {} to {uid}:{gid}", path.display()))?;
    }
    info!("forward: {local} -> {target}");
    let slots = max_conns.map(|n| (n, Arc::new(Semaphore::new(n.min(Semaphore::MAX_PERMITS)))));
    let mut rejection_logged = false;
    loop {
        let mut inbound = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                warn!("forward: accept on {local}: {e}");
                continue;
            }
        };
        let slot = match &slots {
            Some((max, slots)) => match Arc::clone(slots).try_acquire_owned() {
                Ok(slot) => Some(slot),
                Err(_) => {
                    if !rejection_logged {
                        rejection_logged = true;
                        // eprintln!, not warn!: the host's `vk forward` installs no log backend.
                        eprintln!(
                            "virtkit: forward: {max} connections open on {local}, closing new ones"
                        );
                    }
                    continue;
                }
            },
            None => None,
        };
        let target = target.clone();
        tokio::spawn(async move {
            let _slot = slot;
            match raw_connect(&target).await {
                Ok(mut outbound) => {
                    match tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await {
                        Ok((up, down)) => debug!("forward: closed ({up} up, {down} down)"),
                        Err(e) => debug!("forward: stream ended: {e}"),
                    }
                }
                Err(e) => warn!("forward: connecting to {target}: {e:#}"),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UnixStream};

    /// How long a test waits for a state before it fails.
    const DEADLINE: Duration = Duration::from_secs(30);

    /// Start `run_forward` from a unix socket in `dir` to `target`, and return a client
    /// connection once it listens. A private socket path, unlike a TCP port, cannot be
    /// taken by another process between the test choosing it and the forward binding it.
    async fn forward(
        dir: &std::path::Path,
        target: std::net::SocketAddr,
        max_conns: Option<usize>,
    ) -> (std::path::PathBuf, UnixStream) {
        let front = dir.join("front.sock");
        let listen = SocketAddr::Unix(front.clone());
        let target: SocketAddr = format!("tcp://{target}").parse().unwrap();
        tokio::spawn(async move {
            let _ = run_forward(&listen, &target, None, max_conns).await;
        });
        let client = tokio::time::timeout(DEADLINE, async {
            loop {
                if let Ok(c) = UnixStream::connect(&front).await {
                    break c;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the forward never listened");
        (front, client)
    }

    /// End to end: client -> forward -> echo backend over loopback TCP. Proves the
    /// accept/connect/splice path is wired correctly and bytes flow both ways; every
    /// address kind reuses the same RawConn splice.
    #[tokio::test]
    async fn forwards_bytes_both_ways() {
        // echo backend
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = backend.accept().await.unwrap();
            let mut buf = [0u8; 64];
            loop {
                let n = s.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                s.write_all(&buf[..n]).await.unwrap();
            }
        });

        let dir = vk_testtmp::Scratch::dir("forward-both-ways");
        let (_front, mut client) = forward(&dir, backend_addr, None).await;
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        tokio::time::timeout(DEADLINE, client.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"ping");
    }

    /// `max_conns` closes excess connections immediately, keeps existing connections
    /// spliced, and frees each slot when its connection closes.
    #[tokio::test]
    async fn closes_connections_beyond_max_conns() {
        // echo backend serving every connection
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = backend.accept().await.unwrap();
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        let dir = vk_testtmp::Scratch::dir("forward-max-conns");
        let (front, first) = forward(&dir, backend_addr, Some(2)).await;

        /// Echo a ping through `c`: `None` once the forward closed it. A connection
        /// beyond the bound sees EOF at once, so the deadline only bounds a served one.
        async fn echoed(mut c: UnixStream) -> Option<UnixStream> {
            c.write_all(b"ping").await.ok()?;
            let mut buf = [0u8; 4];
            tokio::time::timeout(DEADLINE, c.read_exact(&mut buf))
                .await
                .expect("a served connection never echoed")
                .ok()?;
            (&buf == b"ping").then_some(c)
        }
        let served = async || echoed(UnixStream::connect(&front).await.unwrap()).await;
        let first = echoed(first).await.expect("within the bound: served");
        let _second = served().await.expect("within the bound: served");
        assert!(served().await.is_none(), "beyond the bound: closed");
        drop(first);
        // The slot frees once the forward sees the close, which it does on its own time.
        let freed = tokio::time::timeout(DEADLINE, async {
            loop {
                if let Some(c) = served().await {
                    break c;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(freed.is_ok(), "a closed connection frees its slot");
    }
}
