//! Commands the host runs in a guest through its vk-agent's exec channel: a script piped to
//! the command's stdin, its output relayed to the host's own or routed to a callback, and the
//! agent's native subcommands it reaches as [`GUEST_AGENT`]. This is the vk-agent client
//! protocol with a buffer (not the terminal) as the stdin source, hence a local pump instead
//! of `vk_core::exec::client`.

use std::io::Write;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use futures::{SinkExt, StreamExt};
use tokio_util::sync::CancellationToken;
use vk_core::addr::SocketAddr;
use vk_core::exec::client::RunCmdError;
use vk_core::messages::{CmdExec, CmdResult, Fd, Message, RunMode};

use crate::task::AbortOnDrop;

const STDIN_CHUNK: usize = 4096;

/// Where a guest command's stdout/stderr go. `Inherit` relays them straight to the
/// process stdout/stderr (the default — `vk run`, the gitlab-runner stages, internal
/// quiesce commands). `Routed` hands each chunk to a callback tagged by fd — the `vk
/// build` progress reporter uses this to line-buffer and stage-prefix RUN output so
/// concurrent stages stay legible instead of interleaving unattributed.
/// The callback a [`OutputSink::Routed`] hands each output chunk to, tagged by fd.
pub type OutputFn = Arc<dyn Fn(Fd, &[u8]) + Send + Sync>;

#[derive(Clone)]
pub enum OutputSink {
    Inherit,
    Routed(OutputFn),
}

impl OutputSink {
    fn relay(&self, fd: Fd, msg: &[u8]) -> std::io::Result<()> {
        match self {
            OutputSink::Inherit => {
                if matches!(fd, Fd::Stderr) {
                    let mut err = std::io::stderr();
                    err.write_all(msg)?;
                    err.flush()
                } else {
                    let mut out = std::io::stdout();
                    out.write_all(msg)?;
                    out.flush()
                }
            }
            OutputSink::Routed(f) => {
                f(fd, msg);
                Ok(())
            }
        }
    }
}

/// The most of a guest command's stdout [`stdout_capture`] keeps. Every caller asks the agent
/// for a few lines of figures; the guest decides what answers, so past this it is not one.
const MAX_CAPTURE: usize = 1 << 20;

/// Capture a guest command's stdout into a shared buffer, discarding its stderr. At most
/// `MAX_CAPTURE + 1` bytes are kept; [`capture_overran`] reports a buffer that hit the bound.
///
/// Agent mark commands return figures on stdout and diagnostics on stderr.
pub fn stdout_capture() -> (Arc<std::sync::Mutex<Vec<u8>>>, OutputSink) {
    let out = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = {
        let out = Arc::clone(&out);
        OutputSink::Routed(Arc::new(move |fd, bytes: &[u8]| {
            if matches!(fd, Fd::Stdout)
                && let Ok(mut buf) = out.lock()
            {
                let room = (MAX_CAPTURE + 1).saturating_sub(buf.len());
                buf.extend_from_slice(&bytes[..bytes.len().min(room)]);
            }
        }))
    };
    (out, sink)
}

/// Whether a [`stdout_capture`] buffer exceeded its limit and holds truncated output
/// rather than a complete answer.
pub fn capture_overran(buf: &[u8]) -> bool {
    buf.len() > MAX_CAPTURE
}

/// Parse the exact `<used> <total>` byte pair printed by `vk-agent fsmark` and `memmark`.
/// Anything else is not a measurement, preventing partial lines from understating demand.
pub fn parse_mark(out: &[u8]) -> Option<(u64, u64)> {
    let text = std::str::from_utf8(out).ok()?;
    let mut figures = text.split_whitespace();
    let used = figures.next()?.parse().ok()?;
    let total = figures.next()?.parse().ok()?;
    if figures.next().is_some() {
        return None;
    }
    Some((used, total))
}

/// How the host re-invokes the agent's native subcommands (`fsfreeze`, `mount`, `copy`,
/// `fsmark`) inside the guest. `/proc/self/exe` resolves, in the forked child, to the
/// running agent binary — so this works whether the agent was injected into the rootfs
/// (legacy) or booted from an initramfs and pivoted in (its on-disk path then gone).
pub const GUEST_AGENT: &str = "/proc/self/exe";

/// Run guest commands as root regardless of the image's USER.
/// Numeric uid 0 also works without a `root` passwd entry.
pub const GUEST_ROOT: &str = "0";

/// Run `script` (piped to `command`, e.g. bash) as `user` and relay its output,
/// returning the command result.
///
/// `cancel`, when set, aborts the running command promptly (the caller tears the guest
/// down afterwards): the parallel build passes the shared build-cancellation token so a
/// stage failure stops the RUN steps still executing in sibling stages' guests.
pub async fn exec_script(
    addr: &SocketAddr,
    command: &[String],
    script: Vec<u8>,
    user: Option<String>,
    output: &OutputSink,
    cancel: Option<&CancellationToken>,
) -> Result<CmdResult> {
    exec_script_env(addr, command, Vec::new(), script, user, output, cancel).await
}

/// Run `command` with empty stdin and relay its output. Add `env` (`NAME=value` entries)
/// to its environment and use `dir` or the agent's default when `None`.
pub async fn exec_command(
    addr: &SocketAddr,
    command: &[String],
    env: Vec<String>,
    dir: Option<String>,
    output: &OutputSink,
) -> Result<CmdResult> {
    exec_in(addr, command, env, dir, Vec::new(), None, output, None).await
}

/// The agent refused or failed to start the command, e.g. for an unknown user,
/// a missing program or a missing working directory.
#[derive(Debug)]
pub struct StartFailure {
    /// the program asked for
    name: String,
    /// the agent's reason
    msg: String,
}

impl std::fmt::Display for StartFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "starting {} in the VM: {}", self.name, self.msg)
    }
}

impl std::error::Error for StartFailure {}

impl StartFailure {
    /// Convert the exec client's start error to a `StartFailure` for `name`.
    pub fn from_client(e: anyhow::Error, name: &str) -> anyhow::Error {
        match e.downcast_ref::<RunCmdError>() {
            Some(RunCmdError::StartFailed(msg)) => Self {
                name: name.to_string(),
                msg: msg.clone(),
            }
            .into(),
            _ => e,
        }
    }
}

/// Whether the agent replied that it could not start the command.
pub fn is_start_failure(e: &anyhow::Error) -> bool {
    e.downcast_ref::<StartFailure>().is_some()
}

/// [`exec_script`], with `env` (`NAME=value` entries) added to the command's environment.
pub async fn exec_script_env(
    addr: &SocketAddr,
    command: &[String],
    env: Vec<String>,
    script: Vec<u8>,
    user: Option<String>,
    output: &OutputSink,
    cancel: Option<&CancellationToken>,
) -> Result<CmdResult> {
    exec_in(addr, command, env, None, script, user, output, cancel).await
}

/// Shared by [`exec_script_env`] and [`exec_command`]. Run `command` as `user` in `dir`
/// with `env` added. Feed `script` to stdin and relay output until exit or cancellation.
#[allow(clippy::too_many_arguments)]
async fn exec_in(
    addr: &SocketAddr,
    command: &[String],
    env: Vec<String>,
    dir: Option<String>,
    script: Vec<u8>,
    user: Option<String>,
    output: &OutputSink,
    cancel: Option<&CancellationToken>,
) -> Result<CmdResult> {
    let raw = vk_core::status::raw_data(addr).await;
    let (mut stream, mut sink) = vk_core::net::connect(addr)
        .await
        .context("connecting to the VM's vk-agent")?;

    let (name, args) = command
        .split_first()
        .ok_or_else(|| anyhow!("run command is empty"))?;
    sink.send(Message::CmdExec(CmdExec {
        name: name.clone(),
        args: args.to_vec(),
        env,
        clear_env: false,
        mode: RunMode::Interactive,
        dir,
        tty: None,
        user,
        raw,
    }))
    .await?;

    match next(&mut stream).await? {
        Message::StartOK => {}
        Message::StartErr { msg } => {
            return Err(StartFailure {
                name: name.clone(),
                msg,
            }
            .into());
        }
        other => bail!("unexpected reply to exec: {other:?}"),
    }

    // The guest interleaves stdin consumption with output: pump the script in
    // concurrently with the output loop, or a chatty script would deadlock both
    // sides on full buffers. The feeder owns the connection's write half, so an early `?`
    // that merely dropped its handle would leave it pumping into a socket nobody closes:
    // the guest never sees stdin EOF, the remote process keeps running, and the fd plus
    // the whole script buffer leak. Hence abort on drop.
    let feed_stdin = AbortOnDrop(tokio::spawn(async move {
        let chunk_size = if raw {
            vk_core::exec::CLIENT_CHUNK
        } else {
            STDIN_CHUNK
        };
        let script = bytes::Bytes::from(script);
        for start in (0..script.len()).step_by(chunk_size) {
            let msg = script.slice(start..script.len().min(start + chunk_size));
            sink.send(Message::Data { fd: Fd::Stdin, msg }).await?;
        }
        sink.send(Message::Close {
            fd: Fd::Stdin,
            error: None,
        })
        .await?;
        Ok::<_, std::io::Error>(())
    }));

    let result = loop {
        let msg = match cancel {
            // Race the next guest message against cancellation so a build-wide abort
            // interrupts a long RUN mid-flight instead of waiting for it to finish.
            Some(c) => tokio::select! {
                biased;
                () = c.cancelled() => {
                    bail!("guest command aborted: build stopped after an earlier stage failed");
                }
                m = next(&mut stream) => m?,
            },
            None => next(&mut stream).await?,
        };
        match msg {
            Message::Data {
                fd: Fd::Stdout,
                msg,
            } => output.relay(Fd::Stdout, &msg)?,
            Message::Data {
                fd: Fd::Stderr,
                msg,
            } => output.relay(Fd::Stderr, &msg)?,
            // the shell exited without draining the script: stop feeding it
            Message::Close { fd: Fd::Stdin, .. } => feed_stdin.abort(),
            Message::Close { .. } => {}
            Message::ExecDone(result) => break result,
            other => bail!("unexpected message: {other:?}"),
        }
    };
    Ok(result)
}

/// The next message from the guest, with the connection falling silent reported as the
/// error it is. Shared with the other exec-channel drivers (`atop_attach`).
pub async fn next(
    stream: &mut (impl futures::Stream<Item = Result<Message, std::io::Error>> + Unpin),
) -> Result<Message> {
    Ok(stream
        .next()
        .await
        .ok_or_else(|| anyhow!("connection to the VM lost"))??)
}

#[cfg(test)]
mod tests {
    use super::{
        Fd, MAX_CAPTURE, OutputSink, RunCmdError, StartFailure, is_start_failure, parse_mark,
        stdout_capture,
    };

    #[test]
    fn a_start_failure_is_told_from_a_lost_connection() {
        let refused = anyhow::Error::new(StartFailure {
            name: "no-such-program".into(),
            msg: "No such file or directory".into(),
        });
        assert_eq!(
            refused.to_string(),
            "starting no-such-program in the VM: No such file or directory"
        );
        assert!(is_start_failure(&refused));
        assert!(is_start_failure(
            &refused.context("interactive guest shell")
        ));
        assert!(!is_start_failure(&anyhow::anyhow!(
            "connection to the VM lost"
        )));
    }

    /// Only the exec client's start error becomes a `StartFailure`.
    #[test]
    fn a_client_start_error_names_the_program() {
        let e = StartFailure::from_client(RunCmdError::StartFailed("no tty".into()).into(), "sh");
        assert_eq!(e.to_string(), "starting sh in the VM: no tty");
        assert!(is_start_failure(&e));
        let e = StartFailure::from_client(RunCmdError::StreamUnexpectedInterrupt.into(), "sh");
        assert!(!is_start_failure(&e));
        assert!(e.downcast_ref::<RunCmdError>().is_some());
    }

    /// A guest answering a mark with far more than a mark is kept to the bound.
    #[test]
    fn a_capture_holds_no_more_than_its_bound() {
        let (out, sink) = stdout_capture();
        let OutputSink::Routed(route) = &sink else {
            panic!("a capture routes its output");
        };
        let chunk = vec![b'7'; 64 << 10];
        for _ in 0..(2 * MAX_CAPTURE / chunk.len()) {
            route(Fd::Stdout, &chunk);
        }
        assert_eq!(out.lock().unwrap().len(), MAX_CAPTURE + 1);
        assert_eq!(parse_mark(&out.lock().unwrap()), None);
    }

    #[test]
    fn the_writable_layer_mark_is_the_two_figures_the_agent_prints() {
        assert_eq!(
            parse_mark(b"10431037440 10737418240\n"),
            Some((10_431_037_440, 10_737_418_240))
        );
    }

    #[test]
    fn anything_but_two_figures_is_no_mark() {
        // The guest is asked over the same channel that runs job scripts, so the reply has to
        // be checked rather than trusted: an agent too old for the subcommand, a shell that
        // wrote a diagnostic to stdout, or a reply cut short all mean "unmeasured" — and half a
        // pair reported as a whole one would understate the layer a job was working in.
        for out in [
            &b""[..],
            b"10431037440",
            b"10431037440 \n",
            b"nine 10737418240",
            b"/proc/self/exe: not found\n",
            b"-1 10737418240",
            b"10431037440 10737418240 trailing",
        ] {
            assert_eq!(
                parse_mark(out),
                None,
                "accepted {:?}",
                String::from_utf8_lossy(out)
            );
        }
    }

    #[test]
    fn a_mark_that_is_not_utf8_is_no_mark() {
        assert_eq!(parse_mark(&[0xff, 0xfe]), None);
    }
}
