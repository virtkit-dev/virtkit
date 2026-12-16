use super::{CLIENT_CHUNK, Chunks, read_chunk, read_chunk_blocking};
use crate::messages::{CmdExec, Message};
use std::io::Write;
use std::process;
use std::thread;

use crate::messages;
use crate::messages::CmdResult;
use anyhow::anyhow;
use bytes::{Bytes, BytesMut};
use futures::{Sink, SinkExt, Stream, StreamExt};
use log::{debug, error, info};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

/// Where a guest command's standard input comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stdin {
    /// Forward this process's stdin so `vk exec … -- cat` receives piped input.
    ///
    /// Use only in a process that exits after one command. The detached reader thread blocks
    /// in `read(0)` while holding std's stdin lock. [`client_run_cmd`] frees fd 0 when the
    /// command ends, but `close` does not interrupt an in-flight read, so the thread outlives
    /// the command. A subsequently opened file can reuse fd 0 and be read by that thread.
    Forward,
    /// Immediately send the guest end-of-input without touching fd 0. Use for callers that
    /// run multiple commands or commands with nothing to read, such as lifecycle hooks and
    /// probes.
    Closed,
}

/// Run a guest command, streaming this process's stdio according to `stdin`.
pub async fn client_run_cmd(
    mut stream: impl Stream<Item = Result<Message, std::io::Error>> + Unpin,
    mut sink: impl Sink<Message, Error = std::io::Error> + Unpin + Send + 'static,
    cmd: CmdExec,
    stdin: Stdin,
) -> Result<CmdResult, anyhow::Error> {
    let background = cmd.mode == messages::RunMode::Background;
    let chunks = Chunks::of(cmd.raw, CLIENT_CHUNK);
    sink.send(Message::CmdExec(cmd)).await?;
    debug!("Wrote payload");

    let srv_msg = stream
        .next()
        .await
        .ok_or(RunCmdError::StreamUnexpectedInterrupt)??;
    match srv_msg {
        Message::StartOK => {
            if background {
                // nothing more flows on this connection for a background command
                return Ok(CmdResult {
                    code: Some(0),
                    signal: None,
                });
            }
            // foreground task started
        }
        // the caller prints this on stderr and exits non-zero
        Message::StartErr { msg } => return Err(RunCmdError::StartFailed(msg).into()),
        _ => return Err(RunCmdError::InvalidMessage(srv_msg).into()),
    }

    let (stdin_tx, mut stdin_rx) = mpsc::channel::<Bytes>(chunks.capacity);

    match stdin {
        Stdin::Forward => {
            thread::spawn(move || {
                read_stdin(&stdin_tx, chunks.size);
            });
        }
        Stdin::Closed => {
            // The server holds the child's stdin pipe open until it receives Close. Without
            // a reader thread, send Close directly or a guest stdin reader blocks forever;
            // the forwarding task below only relays end-of-input from that thread.
            sink.send(Message::Close {
                fd: messages::Fd::Stdin,
                error: None,
            })
            .await?;
            drop(stdin_tx);
        }
    }

    // async task to write stdin
    let stdin_handle = tokio::spawn(async move {
        while let Some(msg) = stdin_rx.recv().await {
            if msg.is_empty() {
                let _ = sink
                    .send(Message::Close {
                        fd: messages::Fd::Stdin,
                        error: None,
                    })
                    .await;
                break;
            }
            let m = Message::Data {
                fd: messages::Fd::Stdin,
                msg,
            };
            if (sink.send(m).await).is_err() {
                drop(stdin_rx);
                break;
            }
        }
    });

    // stdout writing thread
    let (stdout_tx, mut stdout_rx) = mpsc::channel::<Bytes>(chunks.capacity);

    let mut stdout_tx = Some(stdout_tx);

    let th_copy_stdout = thread::spawn(move || {
        let mut stdout = std::io::stdout();
        while let Some(data) = stdout_rx.blocking_recv() {
            debug!("copy_stdout_thread, writing {} bytes", data.len());
            // Flush line-buffered stdout when the queue drains so prompts need no newline.
            if stdout
                .write_all(&data)
                .and_then(|()| {
                    if stdout_rx.is_empty() {
                        stdout.flush()
                    } else {
                        Ok(())
                    }
                })
                .is_err()
            {
                // downstream is gone (e.g. `... | head`): draining forever would let
                // the remote command run unattended; disconnect instead — the server
                // kills the remote process group on EOF. 141 = 128 + SIGPIPE.
                process::exit(141);
            }
            debug!("copy_stdout_thread, wrote {} bytes", data.len());
        }
        info!("copy_stdout_thread done");
        stdout.flush()
    });

    // stderr writing thread
    let (stderr_tx, mut stderr_rx) = mpsc::channel::<Bytes>(chunks.capacity);

    let mut stderr_tx = Some(stderr_tx);

    let th_copy_stderr = thread::spawn(move || {
        let mut stderr = std::io::stderr();
        while let Some(data) = stderr_rx.blocking_recv() {
            debug!("copy_stderr_thread, writing {} bytes", data.len());
            if std::io::Write::write_all(&mut stderr, &data).is_err() {
                // see the stdout thread: a closed stderr must disconnect too
                process::exit(141);
            }
            debug!("copy_stderr_thread, wrote {} bytes", data.len());
        }
        info!("copy_stderr_thread done");
        stderr.flush()
    });

    let exit_code: CmdResult;
    let (mut stdout_recv, mut stderr_recv) = (0, 0);
    loop {
        let srv_msg = stream
            .next()
            .await
            .ok_or(RunCmdError::StreamUnexpectedInterrupt)??;
        match srv_msg {
            Message::Data { fd, msg } => match fd {
                messages::Fd::Stdout => {
                    stdout_recv += &msg.len();
                    if let Some(ref tx) = stdout_tx {
                        let _ = tx.send(msg).await;
                    } else {
                        error!("attempt to write to stdout after it is closed");
                    }
                }
                messages::Fd::Stderr => {
                    stderr_recv += &msg.len();
                    if let Some(ref tx) = stderr_tx {
                        let _ = tx.send(msg).await;
                    } else {
                        error!("attempt to write to stderr after it is closed");
                    }
                }
                messages::Fd::Stdin => return Err(anyhow!("cannot write to stdin")),
            },
            Message::Close { fd, error } => {
                if let Some(err) = error {
                    info!("got close message on {fd:?} with error {err}");
                }
                match fd {
                    messages::Fd::Stdout => {
                        info!("closing stdout from msg");
                        stdout_tx = None;
                    }
                    messages::Fd::Stderr => {
                        info!("closing stderr from msg");
                        stderr_tx = None;
                    }
                    messages::Fd::Stdin => {
                        stdin_handle.abort();
                    }
                }
            }
            Message::ExecDone(cr) => {
                info!(
                    "Process exit status: code={:?} signal={:?} (stdout: {}, stderr: {})",
                    cr.code, cr.signal, stdout_recv, stderr_recv
                );
                drop(stdout_tx);
                drop(stderr_tx);
                stdin_handle.abort();
                if stdin == Stdin::Forward {
                    // Aborting the task above cannot stop the detached OS thread blocked in
                    // read(0). Freeing fd 0 is sound only because a forwarding process exits
                    // after this command (see [`Stdin::Forward`]).
                    unsafe {
                        libc::close(0);
                    }
                }
                exit_code = cr;
                break;
            }
            _ => return Err(RunCmdError::InvalidMessage(srv_msg).into()),
        }
    }

    info!("waiting stdout...");
    let _ = th_copy_stdout.join();
    info!("waiting stderr...");
    let _ = th_copy_stderr.join();
    Ok(exit_code)
}

/// `exec --tty`: drive a remote pty from the local terminal. The local terminal is
/// switched to raw mode for the whole session (restored on drop), terminal output
/// arrives as a single Fd::Stdout stream, and SIGWINCH is relayed as Resize.
///
/// This always reads the local terminal and, like [`Stdin::Forward`], requires the
/// process to exit after one command.
pub async fn client_run_tty(
    mut stream: impl Stream<Item = Result<Message, std::io::Error>> + Unpin,
    mut sink: impl Sink<Message, Error = std::io::Error> + Unpin + Send + 'static,
    cmd: CmdExec,
) -> Result<CmdResult, anyhow::Error> {
    let chunks = Chunks::of(cmd.raw, CLIENT_CHUNK);
    sink.send(Message::CmdExec(cmd)).await?;

    let srv_msg = stream
        .next()
        .await
        .ok_or(RunCmdError::StreamUnexpectedInterrupt)??;
    match srv_msg {
        Message::StartOK => {}
        Message::StartErr { msg } => return Err(RunCmdError::StartFailed(msg).into()),
        _ => return Err(RunCmdError::InvalidMessage(srv_msg).into()),
    }

    let _raw = crate::pty::RawModeGuard::enable(0)?;

    // single owner of the sink: stdin bytes and resize events funnel through it
    let (msg_tx, mut msg_rx) = mpsc::channel::<Message>(chunks.capacity);
    let sink_writer = tokio::spawn(async move {
        while let Some(msg) = msg_rx.recv().await {
            if sink.send(msg).await.is_err() {
                break;
            }
        }
    });

    let stdin_tx = msg_tx.clone();
    let _stdin_pump = thread::spawn(move || {
        let mut buf = BytesMut::new();
        let mut stdin = std::io::stdin();
        while let Ok(Some(msg)) = read_chunk_blocking(&mut stdin, &mut buf, chunks.size) {
            let data = Message::Data {
                fd: messages::Fd::Stdin,
                msg,
            };
            if stdin_tx.blocking_send(data).is_err() {
                break;
            }
        }
    });

    let winch_tx = msg_tx.clone();
    let winch = tokio::spawn(async move {
        use tokio::signal::unix::{SignalKind, signal};
        let Ok(mut winch) = signal(SignalKind::window_change()) else {
            return;
        };
        while winch.recv().await.is_some() {
            if let Ok((rows, cols)) = crate::pty::get_winsize(0)
                && winch_tx.send(Message::Resize { rows, cols }).await.is_err()
            {
                break;
            }
        }
    });
    drop(msg_tx);

    let mut stdout = std::io::stdout();
    let exit_code = loop {
        let srv_msg = stream
            .next()
            .await
            .ok_or(RunCmdError::StreamUnexpectedInterrupt)??;
        match srv_msg {
            Message::Data {
                fd: messages::Fd::Stdout,
                msg,
            } => {
                if stdout
                    .write_all(&msg)
                    .and_then(|()| stdout.flush())
                    .is_err()
                {
                    // local terminal gone: returning drops the connection and the
                    // server kills the remote process group
                    break CmdResult {
                        code: Some(141),
                        signal: None,
                    };
                }
            }
            Message::Close { .. } => {}
            Message::ExecDone(cr) => break cr,
            _ => return Err(RunCmdError::InvalidMessage(srv_msg).into()),
        }
    };
    winch.abort();
    sink_writer.abort();
    Ok(exit_code)
}

/// `CmdConnect`: ask the agent to dial `target` and splice `local`'s bytes to it.
/// `local` is the host's own already-accepted end of the connection being published
/// (see `vk publish`); this is the client-side counterpart of the agent's
/// `srv_run_connect`, using the same `Data{Fd::Stdin/Stdout}` framing
/// `client_run_cmd` uses for a command's stdio. Relay EOF in either direction as a
/// half-close. End the session when both sides finish, either fails or the agent times
/// out an idle upload after target EOF (see `srv_run_connect`).
///
/// Set `raw` to request raw frames only for agents running [`messages::RAW_DATA_PROTOCOL`]
/// or later.
pub async fn client_run_connect(
    mut stream: impl Stream<Item = Result<Message, std::io::Error>> + Unpin,
    mut sink: impl Sink<Message, Error = std::io::Error> + Unpin,
    target: String,
    local: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    raw: bool,
) -> Result<(), anyhow::Error> {
    info!("connect: {target}");
    sink.send(Message::CmdConnect { target, raw }).await?;

    let srv_msg = stream
        .next()
        .await
        .ok_or(RunCmdError::StreamUnexpectedInterrupt)??;
    match srv_msg {
        Message::StartOK => {}
        Message::StartErr { msg } => return Err(RunCmdError::ConnectFailed(msg).into()),
        _ => return Err(RunCmdError::InvalidMessage(srv_msg).into()),
    }

    let (mut local_read, mut local_write) = tokio::io::split(local);
    let chunk = Chunks::of(raw, CLIENT_CHUNK).size;
    // Return true only after local EOF and a successful close notification.
    let upload = async {
        let mut buf = BytesMut::new();
        // A read error ends the session rather than half-closing the target.
        let error = loop {
            match read_chunk(&mut local_read, &mut buf, chunk).await {
                Ok(Some(msg)) => {
                    let msg = Message::Data {
                        fd: messages::Fd::Stdin,
                        msg,
                    };
                    if sink.send(msg).await.is_err() {
                        return false;
                    }
                }
                Ok(None) => break None,
                Err(e) => break Some(e.to_string()),
            }
        };
        let clean = error.is_none();
        let close = Message::Close {
            fd: messages::Fd::Stdin,
            error,
        };
        sink.send(close).await.is_ok() && clean
    };

    let download = async {
        loop {
            match stream.next().await {
                Some(Ok(Message::Data {
                    fd: messages::Fd::Stdout,
                    msg,
                })) => {
                    if local_write.write_all(&msg).await.is_err() {
                        return false;
                    }
                }
                // the target's end of output: pass it on, keep uploading
                Some(Ok(Message::Close {
                    fd: messages::Fd::Stdout,
                    error: None,
                })) => {
                    // A failed shutdown need not interrupt the upload. The agent bounds idle time.
                    let _ = local_write.shutdown().await;
                    return true;
                }
                // the agent failed reading the target: end the session, no half-close
                Some(Ok(Message::Close {
                    fd: messages::Fd::Stdout,
                    error: Some(e),
                })) => {
                    debug!("connect: target read error: {e}");
                    return false;
                }
                None | Some(Err(_)) => return false,
                Some(Ok(_)) => {}
            }
        }
    };
    // Both directions run in this future, so dropping it releases `local`.
    let mut upload = std::pin::pin!(upload);
    let target_done = {
        let download = std::pin::pin!(download);
        match futures::future::select(download, upload.as_mut()).await {
            futures::future::Either::Left((target_done, _)) => target_done,
            // After local EOF, wait for the reply. A failed upload ends the session.
            futures::future::Either::Right((local_done, download)) => {
                if local_done {
                    download.await;
                }
                false
            }
        }
    };
    // After target EOF, upload until local EOF or the agent disconnects.
    if target_done {
        let ended = async { while let Some(Ok(_)) = stream.next().await {} };
        tokio::select! {
            _ = upload => {}
            () = ended => {}
        }
    }
    debug!("connect: closed");
    Ok(())
}

fn read_stdin(stdin_tx: &mpsc::Sender<Bytes>, size: usize) {
    let mut buf = BytesMut::new();
    let mut stdin = std::io::stdin();
    loop {
        // an empty chunk is the end of input
        let data = match read_chunk_blocking(&mut stdin, &mut buf, size) {
            Ok(data) => data.unwrap_or_default(),
            Err(e) => {
                debug!("stdin thread, read done: {e}");
                break;
            }
        };
        let end = data.is_empty();
        if let Err(e) = stdin_tx.blocking_send(data) {
            error!("error writing stdin to channel {e}");
            break;
        }
        if end {
            break;
        }
    }
}

#[derive(thiserror::Error, Debug)]
pub enum RunCmdError {
    #[error("stream interrupted unexpectedly")]
    StreamUnexpectedInterrupt,
    #[error("Invalid message {0:?}")]
    InvalidMessage(Message),
    #[error("error starting remote process: {0}")]
    StartFailed(String),
    #[error("error connecting: {0}")]
    ConnectFailed(String),
}
