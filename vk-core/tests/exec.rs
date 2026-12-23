//! End-to-end tests over a unix socket. Real AF_VSOCK needs a VM (or the vsock_loopback
//! module), so the vsock:// transport itself is not covered here.

use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use vk_core::addr::SocketAddr;
use vk_core::exec::client::{Stdin, client_run_connect};
use vk_core::exec::server::{Limits, VkRoute, serve_routed};
use vk_core::framing::{DeSink, SerStream};
use vk_core::messages::{CmdExec, Fd, Message, RunMode, Tty};
use vk_core::net::{connect, listen};
use vk_core::status::get_status;

/// How long a test waits for a state before it fails.
const DEADLINE: Duration = Duration::from_secs(30);

/// A blocking task keeps Tokio from advancing paused time while real processes and
/// sockets run. Otherwise an idle runtime can fire timers ahead of pending socket
/// events. The hold expires after [`DEADLINE`] of real time so stuck tests fail.
struct HeldClock {
    release: std::sync::mpsc::Sender<()>,
    held: tokio::task::JoinHandle<bool>,
}

fn hold_clock() -> HeldClock {
    let (release, rx) = std::sync::mpsc::channel::<()>();
    let held = tokio::task::spawn_blocking(move || {
        rx.recv_timeout(DEADLINE) != Err(std::sync::mpsc::RecvTimeoutError::Timeout)
    });
    HeldClock { release, held }
}

impl HeldClock {
    /// Let time move again. Panics if the hold ran out first, naming what it waited for.
    async fn release(self, waited_for: &str) {
        drop(self.release);
        assert!(
            self.held.await.unwrap(),
            "{waited_for}: still waiting after {DEADLINE:?}"
        );
    }
}

/// The directory every test here keeps its sockets and files in.
static SCRATCH: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

/// Create a private directory with mkdtemp(3) on first use to avoid PID-reuse collisions.
/// Clean it up on normal process exit, including after test failures.
fn scratch() -> &'static std::path::Path {
    extern "C" fn remove_scratch() {
        use std::io::Write as _;
        if let Some(dir) = SCRATCH.get()
            && let Err(err) = std::fs::remove_dir_all(dir)
        {
            // Not eprintln!: a panic cannot unwind out of this callback.
            let _ = writeln!(std::io::stderr(), "cannot remove {}: {err}", dir.display());
        }
    }
    SCRATCH.get_or_init(|| {
        use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
        let template = std::env::temp_dir().join("vk-core-test-XXXXXX");
        let mut template = std::ffi::CString::new(template.as_os_str().as_bytes())
            .unwrap()
            .into_bytes_with_nul();
        // SAFETY: `template` is a NUL-terminated buffer mkdtemp rewrites in place.
        let made = unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) };
        assert!(
            !made.is_null(),
            "mkdtemp: {}",
            std::io::Error::last_os_error()
        );
        template.pop();
        let dir = std::path::PathBuf::from(std::ffi::OsString::from_vec(template));
        // SAFETY: atexit(3) only records the function, which takes no arguments.
        if unsafe { libc::atexit(remove_scratch) } != 0 {
            let _ = std::fs::remove_dir(&dir); // just made, still empty
            panic!("atexit: cannot register the removal of {}", dir.display());
        }
        dir
    })
}

fn tmp_socket_path(tag: &str) -> std::path::PathBuf {
    scratch().join(format!("{tag}.socket"))
}

/// Bind `tag`'s socket before spawning [`serve_routed`] with a one-minute inactivity timeout.
/// Bind errors fail the test here, and clients can connect immediately.
fn serve(
    tag: &str,
    exec_wrapper: Option<std::path::PathBuf>,
    exec_wrapper_env: Vec<String>,
    exec_wrapper_args: Vec<String>,
    vk_route: Option<VkRoute>,
    limits: Limits,
) -> SocketAddr {
    let addr = SocketAddr::Unix(tmp_socket_path(tag));
    let listener = listen(&addr).unwrap();
    let server_addr = addr.clone();
    tokio::spawn(async move {
        serve_routed(
            listener,
            &server_addr,
            Some(Duration::from_secs(60)),
            exec_wrapper,
            exec_wrapper_env,
            exec_wrapper_args,
            vk_route,
            limits,
        )
        .await
        .unwrap();
    });
    addr
}

async fn start_server(tag: &str) -> SocketAddr {
    serve(tag, None, vec![], vec![], None, Limits::default())
}

/// Run the command as whoever the test process is. `build_command` falls back to
/// `VIRTKIT_DEFAULT_RUN_USER` when a request names no user, and these tests run inside a
/// microVM whose agent exports it — so an unset user would make every spawn try to drop
/// privileges and fail with EPERM. An empty one is already `Some`, so it wins over the
/// fallback and is then dropped as empty, pinning the tests to the ambient user wherever
/// they run.
const AMBIENT_USER: Option<String> = Some(String::new());

/// A TCP echo server, standing in for an arbitrary "target on the guest's LAN" — the
/// thing `CmdConnect` dials on the caller's behalf.
async fn echo_server() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) if conn.write_all(&buf[..n]).await.is_err() => break,
                        Ok(_) => {}
                    }
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn unix_exec_roundtrip() {
    let addr = start_server("exec").await;

    let (mut stream, mut sink) = connect(&addr).await.unwrap();
    sink.send(Message::CmdExec(CmdExec {
        name: "sh".into(),
        args: vec!["-c".into(), "echo hi".into()],
        env: vec![],
        clear_env: false,
        mode: RunMode::Interactive,
        tty: None,
        dir: None,
        user: AMBIENT_USER,
        raw: false,
    }))
    .await
    .unwrap();

    let mut stdout = Vec::new();
    let code = timeout(DEADLINE, async {
        assert!(matches!(
            stream.next().await.unwrap().unwrap(),
            Message::StartOK
        ));
        loop {
            match stream.next().await.unwrap().unwrap() {
                Message::Data {
                    fd: Fd::Stdout,
                    msg,
                } => stdout.extend(msg),
                Message::ExecDone(result) => return result.code,
                _ => {}
            }
        }
    })
    .await
    .unwrap();

    assert_eq!(code, Some(0));
    assert_eq!(stdout, b"hi\n");
}

/// Run `name` with `env` in `dir`. Return stdout and the exit code or the agent's
/// startup error.
async fn exec_in(
    addr: &SocketAddr,
    name: &str,
    env: Vec<String>,
    dir: &std::path::Path,
) -> Result<(String, Option<i32>), String> {
    let (mut stream, mut sink) = connect(addr).await.unwrap();
    sink.send(Message::CmdExec(CmdExec {
        name: name.into(),
        args: vec![],
        env,
        clear_env: false,
        mode: RunMode::Interactive,
        tty: None,
        dir: Some(dir.to_str().unwrap().into()),
        user: AMBIENT_USER,
        raw: false,
    }))
    .await
    .unwrap();
    let mut stdout = Vec::new();
    timeout(DEADLINE, async {
        loop {
            match stream.next().await.unwrap().unwrap() {
                Message::StartErr { msg } => return Err(msg),
                Message::Data {
                    fd: Fd::Stdout,
                    msg,
                } => stdout.extend(msg),
                Message::ExecDone(result) => {
                    return Ok((String::from_utf8(stdout).unwrap(), result.code));
                }
                _ => {}
            }
        }
    })
    .await
    .unwrap()
}

/// Direct exec reproduces `cd DIR && export PATH=… && prog`. The request's PATH
/// resolves bare names. Its working directory resolves relative paths and sets
/// the starting directory for both programs.
#[tokio::test]
async fn exec_resolves_the_program_on_the_request_path_and_in_its_dir() {
    let addr = start_server("exec-path-dir").await;
    let bin = scratch().join("exec-path-dir-bin");
    let cwd = scratch().join("exec-path-dir-cwd");
    for (dir, prog) in [(&bin, "vk-test-on-path"), (&cwd, "vk-test-in-dir")] {
        std::fs::create_dir(dir).unwrap();
        let path = dir.join(prog);
        // Write in a child so a concurrent fork can't inherit the write descriptor
        // and make exec fail with ETXTBSY.
        let script = format!("#!/bin/sh\necho \"{prog} $(pwd -P)\"\n");
        vk_fs::write_executable(&path, script.as_bytes(), 0o755).unwrap();
    }
    let cwd = std::fs::canonicalize(&cwd).unwrap();
    let path = format!("PATH={}:/usr/bin:/bin", bin.display());

    let out = exec_in(&addr, "vk-test-on-path", vec![path], &cwd).await;
    assert_eq!(
        out,
        Ok((format!("vk-test-on-path {}\n", cwd.display()), Some(0)))
    );
    let out = exec_in(&addr, "./vk-test-in-dir", vec![], &cwd).await;
    assert_eq!(
        out,
        Ok((format!("vk-test-in-dir {}\n", cwd.display()), Some(0)))
    );
    // The agent's own PATH doesn't include the test program.
    let err = exec_in(&addr, "vk-test-on-path", vec![], &cwd)
        .await
        .unwrap_err();
    assert!(!err.contains("working directory"), "got: {err}");
}

/// The startup error identifies a missing working directory.
#[tokio::test]
async fn exec_in_a_missing_dir_names_the_dir() {
    let addr = start_server("exec-missing-dir").await;
    let dir = scratch().join("exec-missing-dir");
    let err = exec_in(&addr, "sh", vec![], &dir).await.unwrap_err();
    assert!(
        err.starts_with(&format!("working directory {}: ", dir.display())),
        "got: {err}"
    );
}

/// Round-trip 4 MiB through stdin and stdout in both modes. Only raw stdout
/// should include chunks larger than 4 KiB.
#[tokio::test]
async fn exec_relays_bulk_stdio_in_either_framing() {
    let addr = start_server("exec-bulk").await;
    let sent: Vec<u8> = (0..4u32 << 20).map(|i| (i * 7 + i / 4093) as u8).collect();
    for raw in [false, true] {
        let (mut stream, mut sink) = connect(&addr).await.unwrap();
        sink.send(Message::CmdExec(CmdExec {
            name: "cat".into(),
            args: vec![],
            env: vec![],
            clear_env: false,
            mode: RunMode::Interactive,
            tty: None,
            dir: None,
            user: AMBIENT_USER,
            raw,
        }))
        .await
        .unwrap();
        let upload = sent.clone();
        let feed = tokio::spawn(async move {
            for chunk in upload.chunks(64 * 1024) {
                let msg = Message::Data {
                    fd: Fd::Stdin,
                    msg: Bytes::copy_from_slice(chunk),
                };
                sink.send(msg).await.unwrap();
            }
            let close = Message::Close {
                fd: Fd::Stdin,
                error: None,
            };
            sink.send(close).await.unwrap();
            sink
        });
        let (mut back, mut largest) = (Vec::new(), 0);
        let code = timeout(Duration::from_secs(60), async {
            loop {
                match stream.next().await.unwrap().unwrap() {
                    Message::Data {
                        fd: Fd::Stdout,
                        msg,
                    } => {
                        largest = largest.max(msg.len());
                        back.extend(msg);
                    }
                    Message::ExecDone(result) => return result.code,
                    _ => {}
                }
            }
        })
        .await
        .unwrap();
        drop(feed.await.unwrap());
        assert_eq!(code, Some(0));
        assert!(
            back == sent,
            "raw={raw}: {} of {} bytes",
            back.len(),
            sent.len()
        );
        assert_eq!(largest > 4096, raw, "largest chunk {largest}");
    }
}

/// A process outliving the command inherits its stdout and stderr pipes, so the
/// readers never see end-of-file. The session must still end on the command's own exit.
#[tokio::test]
async fn exec_ends_when_a_leftover_process_holds_the_pipes() {
    let addr = start_server("exec-leftover").await;
    // keep the leftover blocked on the FIFO until the client gets ExecDone
    let release = fifo("exec-leftover-fifo");

    let (mut stream, mut sink) = connect(&addr).await.unwrap();
    sink.send(Message::CmdExec(CmdExec {
        name: "sh".into(),
        args: vec![
            "-c".into(),
            format!("{{ {HOLD_FIFO}; }} & echo bye"),
            "sh".into(),
            release.path.to_str().unwrap().into(),
        ],
        env: vec![],
        clear_env: false,
        mode: RunMode::Interactive,
        tty: None,
        dir: None,
        user: AMBIENT_USER,
        raw: false,
    }))
    .await
    .unwrap();

    let mut stdout = Vec::new();
    let code = timeout(DEADLINE, async {
        assert!(matches!(
            stream.next().await.unwrap().unwrap(),
            Message::StartOK
        ));
        loop {
            match stream.next().await.unwrap().unwrap() {
                Message::Data {
                    fd: Fd::Stdout,
                    msg,
                } => stdout.extend(msg),
                Message::ExecDone(result) => return result.code,
                _ => {}
            }
        }
    })
    .await
    .expect("the session waited for the leftover");

    assert_eq!(code, Some(0));
    assert_eq!(stdout, b"bye\n");
}

/// Let `dd` fill the pipe or pty without reading its output, then kill it.
/// Return the session and the last sampled write count, or `None` without `/proc/<pid>/io`.
async fn kill_blocked_writer(
    addr: &SocketAddr,
    tag: &str,
    tty: Option<Tty>,
) -> Option<(SerStream, DeSink, usize)> {
    /// Bytes from completed writes, including the shell's PID file write.
    fn written(pid: i32) -> usize {
        let io = std::fs::read_to_string(format!("/proc/{pid}/io")).unwrap();
        let count = io.lines().find_map(|line| line.strip_prefix("wchar: "));
        count.unwrap().parse().unwrap()
    }

    if !std::path::Path::new("/proc/self/io").exists() {
        eprintln!("skipping {tag}: no /proc/<pid>/io");
        return None;
    }
    let pid_file = scratch().join(format!("{tag}.pid"));
    let script = r#"echo $$ >"$1"; exec dd if=/dev/zero bs=4096"#;
    let args = [pid_file.to_str().unwrap()];
    let (stream, sink) = start_exec_args(addr, script, &args, tty).await;

    let mut wrote = 0;
    timeout(DEADLINE, async {
        // Once the count exceeds what the shell wrote to the PID file, two equal
        // samples suggest that `dd` has filled the pipe or pty.
        let pid: i32 = loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let pid = std::fs::read_to_string(&pid_file).unwrap_or_default();
            let Ok(pid) = pid.trim().parse() else {
                continue;
            };
            let before = std::mem::replace(&mut wrote, written(pid));
            if wrote == before && wrote > 4096 {
                break pid;
            }
        };
        // SAFETY: `kill` takes an integer PID and signal, with no pointer arguments.
        assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
        // The agent has seen the exit once it has reaped the command.
        while std::path::Path::new(&format!("/proc/{pid}")).exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    Some((stream, sink, wrote))
}

/// The client gets the command's output over pipes and a pty even if it starts
/// reading output only after SIGKILL.
#[tokio::test]
async fn a_killed_commands_output_is_delivered() {
    let addr = start_server("exec-killed").await;
    let tty = Tty {
        term: None,
        rows: 24,
        cols: 80,
        modes: vec![],
    };
    for (tag, tty) in [("exec-killed-pipes", None), ("exec-killed-pty", Some(tty))] {
        let Some((mut stream, _sink, wrote)) = kill_blocked_writer(&addr, tag, tty).await else {
            return;
        };
        let mut received = 0;
        let ended = timeout(DEADLINE, async {
            loop {
                match stream.next().await.unwrap().unwrap() {
                    Message::Data { msg, .. } => received += msg.len(),
                    Message::ExecDone(result) => return result,
                    _ => {}
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(ended.signal, Some(libc::SIGKILL), "{tag}");
        assert!(received + 16 >= wrote, "{tag}: {received} of {wrote} bytes");
    }
}

/// Disconnecting after exit frees the slot even with unread output.
#[tokio::test]
async fn a_client_gone_with_output_left_frees_its_slot() {
    let tty = Tty {
        term: None,
        rows: 24,
        cols: 80,
        modes: vec![],
    };
    for (tag, tty) in [("exec-gone-pipes", None), ("exec-gone-pty", Some(tty))] {
        let addr = serve(
            tag,
            None,
            vec![],
            vec![],
            None,
            Limits {
                max_concurrent: std::num::NonZeroUsize::new(1),
                ..Limits::default()
            },
        );
        let Some(session) = kill_blocked_writer(&addr, tag, tty).await else {
            return;
        };
        drop(session);
        timeout(DEADLINE, async {
            while let Message::StartErr { .. } = first_reply(&addr, "true", false).await {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{tag}: the session still holds its slot"));
    }
}

/// `CmdConnect` end to end at the protocol level: dial an echo server through the
/// agent and get bytes back framed as an exec session's Stdout would be.
#[tokio::test]
async fn connect_roundtrip_echoes_bytes() {
    let addr = start_server("connect").await;
    let echo_addr = echo_server().await;

    let (mut stream, mut sink) = connect(&addr).await.unwrap();
    sink.send(Message::CmdConnect {
        target: format!("tcp://{echo_addr}"),
        raw: false,
    })
    .await
    .unwrap();
    assert!(matches!(
        stream.next().await.unwrap().unwrap(),
        Message::StartOK
    ));

    sink.send(Message::Data {
        fd: Fd::Stdin,
        msg: Bytes::from_static(b"ping"),
    })
    .await
    .unwrap();

    let echoed = timeout(DEADLINE, async {
        loop {
            if let Message::Data {
                fd: Fd::Stdout,
                msg,
            } = stream.next().await.unwrap().unwrap()
            {
                return msg;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(echoed, &b"ping"[..]);

    sink.send(Message::Close {
        fd: Fd::Stdin,
        error: None,
    })
    .await
    .unwrap();
}

/// A target string that fails to parse as a `SocketAddr` (unlike a bare path, which
/// always parses as `unix:`) is refused before ever dialing anything.
#[tokio::test]
async fn connect_with_unparseable_target_gets_start_err() {
    let addr = start_server("connect-badaddr").await;
    let (mut stream, mut sink) = connect(&addr).await.unwrap();
    sink.send(Message::CmdConnect {
        target: "vsock://not-a-port".into(),
        raw: false,
    })
    .await
    .unwrap();
    match stream.next().await.unwrap().unwrap() {
        Message::StartErr { msg } => assert!(msg.contains("invalid connect target"), "got: {msg}"),
        other => panic!("expected StartErr, got {other:?}"),
    }
}

/// A well-formed target nothing answers on fails at dial time, not parse time.
#[tokio::test]
async fn connect_to_missing_target_gets_start_err() {
    let addr = start_server("connect-missing").await;
    let (mut stream, mut sink) = connect(&addr).await.unwrap();
    sink.send(Message::CmdConnect {
        target: "/nonexistent/vk-connect-test.sock".into(),
        raw: false,
    })
    .await
    .unwrap();
    match stream.next().await.unwrap().unwrap() {
        Message::StartErr { msg } => assert!(msg.contains("nonexistent"), "got: {msg}"),
        other => panic!("expected StartErr, got {other:?}"),
    }
}

/// A wrapped channel (the host-exec allowlist a guest's requests are forced through)
/// has no notion of wrapping an arbitrary dial, so it must refuse CmdConnect outright
/// rather than let it bypass the allowlist.
#[tokio::test]
async fn connect_refused_on_wrapped_channel() {
    let addr = serve(
        "connect-wrapped",
        Some(std::path::PathBuf::from("/bin/true")),
        vec![],
        vec![],
        None,
        Limits::default(),
    );

    let (mut stream, mut sink) = connect(&addr).await.unwrap();
    sink.send(Message::CmdConnect {
        target: "tcp://127.0.0.1:1".into(),
        raw: false,
    })
    .await
    .unwrap();
    match stream.next().await.unwrap().unwrap() {
        Message::StartErr { msg } => assert!(msg.contains("wrapped"), "got: {msg}"),
        other => panic!("expected StartErr, got {other:?}"),
    }
}

/// A wrapped command runs as the server's user and in its directory, whatever the client
/// names; the requested directory only reaches the wrapper, in `VK_EXEC_DIR`. Run in a
/// microVM, the server inherits a VIRTKIT_DEFAULT_RUN_USER it cannot switch to, which a
/// wrapper falling back to it would fail on.
#[tokio::test]
async fn a_wrapped_exec_ignores_the_client_user_and_dir() {
    // /bin/sh as the wrapper: the request's name and args become `sh -c SCRIPT ls -l`.
    let addr = serve(
        "wrapped-user-dir",
        Some(std::path::PathBuf::from("/bin/sh")),
        vec![],
        vec![],
        None,
        Limits::default(),
    );

    let (mut stream, mut sink) = connect(&addr).await.unwrap();
    sink.send(Message::CmdExec(CmdExec {
        name: "-c".into(),
        args: vec![
            "echo \"$(id -u) $(pwd -P) [$VK_EXEC_DIR] $0 $*\"".into(),
            "ls".into(),
            "-l".into(),
        ],
        env: vec![],
        clear_env: false,
        mode: RunMode::Interactive,
        tty: None,
        dir: Some("/nonexistent/vk-test".into()),
        user: Some("root".into()),
        raw: false,
    }))
    .await
    .unwrap();
    let mut stdout = Vec::new();
    let code = timeout(DEADLINE, async {
        loop {
            match stream.next().await.unwrap().unwrap() {
                Message::Data {
                    fd: Fd::Stdout,
                    msg,
                } => stdout.extend(msg),
                Message::ExecDone(result) => return result.code,
                Message::StartErr { msg } => panic!("the wrapper did not start: {msg}"),
                _ => {}
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(code, Some(0));
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let cwd = std::fs::canonicalize(std::env::current_dir().unwrap()).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&stdout),
        format!("{uid} {} [/nonexistent/vk-test] ls -l\n", cwd.display())
    );
}

/// On a routed channel a command named `vk` runs through the `vk` route, its arguments first,
/// in the foreground only and within the route's own cap; any other name runs through the main
/// wrapper, in the background too and outside that cap.
#[tokio::test]
async fn a_routed_channel_sends_only_vk_to_the_vk_route() {
    // Each wrapper echoes its tag and command line. `hold` waits for a line from the test.
    let echo = |tag: &str| {
        let script = format!("echo {tag} \"$@\"; [ \"$2\" != hold ] || read _");
        vec!["-c".into(), script, "sh".into()]
    };
    let addr = serve(
        "vk-route",
        Some(std::path::PathBuf::from("/bin/sh")),
        vec![],
        echo("MAIN"),
        Some(VkRoute {
            path: std::path::PathBuf::from("/bin/sh"),
            args: echo("VKROUTE"),
            max_concurrent: std::num::NonZeroUsize::new(1),
        }),
        Limits::default(),
    );

    let request = |name: &str, arg: &str, mode| {
        Message::CmdExec(CmdExec {
            name: name.into(),
            args: vec![arg.into()],
            env: vec![],
            clear_env: false,
            mode,
            tty: None,
            dir: None,
            user: AMBIENT_USER,
            raw: false,
        })
    };
    for (name, expected) in [("vk", "VKROUTE vk exec\n"), ("git", "MAIN git exec\n")] {
        let (mut stream, mut sink) = connect(&addr).await.unwrap();
        sink.send(request(name, "exec", RunMode::Interactive))
            .await
            .unwrap();
        let mut stdout = Vec::new();
        let code = timeout(DEADLINE, async {
            loop {
                match stream.next().await.unwrap().unwrap() {
                    Message::Data {
                        fd: Fd::Stdout,
                        msg,
                    } => stdout.extend(msg),
                    Message::ExecDone(result) => return result.code,
                    Message::StartErr { msg } => panic!("{name} did not start: {msg}"),
                    _ => {}
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(code, Some(0), "{name}");
        assert_eq!(String::from_utf8_lossy(&stdout), expected);
    }

    let first = |name: &'static str, mode| {
        let addr = addr.clone();
        async move {
            let (mut stream, mut sink) = connect(&addr).await.unwrap();
            sink.send(request(name, "exec", mode)).await.unwrap();
            timeout(DEADLINE, stream.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
        }
    };
    match first("vk", RunMode::Background).await {
        Message::StartErr { msg } => assert!(msg.contains("`vk`"), "got: {msg}"),
        other => panic!("expected StartErr, got {other:?}"),
    }
    assert!(matches!(
        first("git", RunMode::Background).await,
        Message::StartOK
    ));

    // One `vk` running fills the route's cap of one; other names still run.
    let (mut held, mut held_sink) = connect(&addr).await.unwrap();
    held_sink
        .send(request("vk", "hold", RunMode::Interactive))
        .await
        .unwrap();
    timeout(DEADLINE, async {
        while !matches!(
            held.next().await.unwrap().unwrap(),
            Message::Data { fd: Fd::Stdout, .. }
        ) {}
    })
    .await
    .unwrap();
    match first("vk", RunMode::Interactive).await {
        Message::StartErr { msg } => {
            assert!(
                msg.contains("`vk` commands") && msg.contains("at most 1"),
                "got: {msg}"
            )
        }
        other => panic!("expected StartErr, got {other:?}"),
    }
    assert!(matches!(
        first("git", RunMode::Interactive).await,
        Message::StartOK
    ));

    // The refused request consumes no slot. The held `vk` releases its slot by ExecDone,
    // while its session is still open.
    held_sink
        .send(Message::Data {
            fd: Fd::Stdin,
            msg: Bytes::from_static(b"\n"),
        })
        .await
        .unwrap();
    let code = timeout(DEADLINE, exec_done(&mut held)).await.unwrap();
    assert_eq!(code, Some(0));
    assert!(matches!(
        first("vk", RunMode::Interactive).await,
        Message::StartOK
    ));
}

/// The channel's cap counts both routes: a `git` filling it refuses a `vk` too.
#[tokio::test]
async fn a_routed_channel_counts_vk_within_the_channel_cap() {
    // Each command runs until the test sends it a line.
    let hold = || vec!["-c".into(), "echo up; read _".into(), "sh".into()];
    let addr = serve(
        "vk-route-cap",
        Some(std::path::PathBuf::from("/bin/sh")),
        vec![],
        hold(),
        Some(VkRoute {
            path: std::path::PathBuf::from("/bin/sh"),
            args: hold(),
            max_concurrent: std::num::NonZeroUsize::new(1),
        }),
        Limits {
            max_concurrent: std::num::NonZeroUsize::new(1),
            ..Limits::default()
        },
    );
    let request = |name: &str| {
        Message::CmdExec(CmdExec {
            name: name.into(),
            args: vec![],
            env: vec![],
            clear_env: false,
            mode: RunMode::Interactive,
            tty: None,
            dir: None,
            user: AMBIENT_USER,
            raw: false,
        })
    };

    let (mut held, mut held_sink) = connect(&addr).await.unwrap();
    held_sink.send(request("git")).await.unwrap();
    timeout(DEADLINE, async {
        while !matches!(
            held.next().await.unwrap().unwrap(),
            Message::Data { fd: Fd::Stdout, .. }
        ) {}
    })
    .await
    .unwrap();
    let (mut stream, mut sink) = connect(&addr).await.unwrap();
    sink.send(request("vk")).await.unwrap();
    match timeout(DEADLINE, stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
    {
        Message::StartErr { msg } => assert!(
            msg.contains("too many requests") && msg.contains("at most 1"),
            "got: {msg}"
        ),
        other => panic!("expected StartErr, got {other:?}"),
    }

    // After `git` exits, `vk` fits both caps while the `git` session remains open.
    held_sink
        .send(Message::Data {
            fd: Fd::Stdin,
            msg: Bytes::from_static(b"\n"),
        })
        .await
        .unwrap();
    let code = timeout(DEADLINE, exec_done(&mut held)).await.unwrap();
    assert_eq!(code, Some(0));
    let (mut stream, mut sink) = connect(&addr).await.unwrap();
    sink.send(request("vk")).await.unwrap();
    assert!(matches!(
        timeout(DEADLINE, stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        Message::StartOK
    ));
}

/// `client_run_connect` end to end: a real local TCP connection (standing in for
/// `vk publish`'s already-accepted host side) relayed through the agent to a real
/// TCP target, exercising the same path `vk publish` will use.
#[tokio::test]
async fn client_run_connect_relays_between_local_and_target() {
    let addr = start_server("connect-client").await;
    let echo_addr = echo_server().await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let accept = tokio::spawn(async move { listener.accept().await.unwrap().0 });
    let mut caller = TcpStream::connect(listener_addr).await.unwrap();
    let local = accept.await.unwrap();

    let (stream, sink) = connect(&addr).await.unwrap();
    let relay = tokio::spawn(async move {
        client_run_connect(stream, sink, format!("tcp://{echo_addr}"), local, false)
            .await
            .unwrap();
    });

    caller.write_all(b"hello").await.unwrap();
    let mut buf = [0u8; 5];
    timeout(DEADLINE, caller.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"hello");

    drop(caller);
    timeout(DEADLINE, relay).await.unwrap().unwrap();
}

/// A connect session carries megabytes both ways intact in either framing, and a client's
/// half-close reaches the target while the reply still flows back.
#[tokio::test]
async fn client_run_connect_relays_bulk_through_a_half_close() {
    let addr = start_server("connect-bulk").await;
    let echo_addr = echo_server().await;
    let sent: Vec<u8> = (0..4u32 << 20).map(|i| (i * 7 + i / 4093) as u8).collect();

    for raw in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listener_addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap().0 });
        let caller = TcpStream::connect(listener_addr).await.unwrap();
        let local = accept.await.unwrap();

        let (stream, sink) = connect(&addr).await.unwrap();
        let target = format!("tcp://{echo_addr}");
        let relay = tokio::spawn(client_run_connect(stream, sink, target, local, raw));

        let (mut read, mut write) = caller.into_split();
        let upload = sent.clone();
        let writer = tokio::spawn(async move {
            write.write_all(&upload).await.unwrap();
            write.shutdown().await.unwrap();
        });
        let mut back = Vec::new();
        timeout(Duration::from_secs(60), read.read_to_end(&mut back))
            .await
            .unwrap()
            .unwrap();
        writer.await.unwrap();
        assert!(
            back == sent,
            "raw={raw}: {} of {} bytes",
            back.len(),
            sent.len()
        );
        timeout(DEADLINE, relay).await.unwrap().unwrap().unwrap();
    }
}

/// The target still receives the full upload after it half-closes.
#[tokio::test]
async fn client_run_connect_uploads_past_the_target_end() {
    let addr = start_server("connect-target-end").await;
    for raw in [false, true] {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let served = tokio::spawn(async move {
            let (mut conn, _) = target.accept().await.unwrap();
            conn.write_all(b"hello").await.unwrap();
            conn.shutdown().await.unwrap();
            let mut got = Vec::new();
            conn.read_to_end(&mut got).await.unwrap();
            got.len()
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listener_addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap().0 });
        let caller = TcpStream::connect(listener_addr).await.unwrap();
        let local = accept.await.unwrap();
        let (stream, sink) = connect(&addr).await.unwrap();
        let target = format!("tcp://{target_addr}");
        let relay = tokio::spawn(client_run_connect(stream, sink, target, local, raw));

        let (mut read, mut write) = caller.into_split();
        let mut greeting = Vec::new();
        timeout(DEADLINE, read.read_to_end(&mut greeting))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(greeting, b"hello");
        write.write_all(&vec![7; 1 << 20]).await.unwrap();
        write.shutdown().await.unwrap();
        let got = timeout(DEADLINE, served).await.unwrap().unwrap();
        assert_eq!(got, 1 << 20, "raw={raw}");
        timeout(DEADLINE, relay).await.unwrap().unwrap().unwrap();
    }
}

/// The fake agent sends `StartOK` and no further replies.
/// Read the relay's requests and keep the reply channel open.
type FakeAgent = (
    futures::channel::mpsc::Receiver<Message>,
    futures::channel::mpsc::Sender<std::io::Result<Message>>,
);

/// Start `client_run_connect` on `local` and wait for the fake agent to receive `CmdConnect`.
async fn fake_connect(
    local: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
) -> (tokio::task::JoinHandle<anyhow::Result<()>>, FakeAgent) {
    let (sink, mut requests) = futures::channel::mpsc::channel(16);
    let (mut replies, stream) = futures::channel::mpsc::channel(16);
    replies.send(Ok(Message::StartOK)).await.unwrap();
    let sink = sink.sink_map_err(|_| std::io::Error::other("agent gone"));
    let relay = tokio::spawn(client_run_connect(
        stream,
        sink,
        "tcp://target".into(),
        local,
        false,
    ));
    let connect = timeout(DEADLINE, requests.next()).await;
    assert!(matches!(connect.unwrap(), Some(Message::CmdConnect { .. })));
    (relay, (requests, replies))
}

/// A local TCP connection: the caller's end and the relay's.
async fn local_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let caller = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    (caller, listener.accept().await.unwrap().0)
}

/// A failed upload ends the relay even while a reply is pending.
#[tokio::test]
async fn client_run_connect_ends_when_the_upload_fails() {
    let (mut caller, local) = local_pair().await;
    let (relay, (requests, _replies)) = fake_connect(local).await;
    drop(requests);
    caller.write_all(b"hello").await.unwrap();
    timeout(DEADLINE, relay).await.unwrap().unwrap().unwrap();
}

/// The relay ends if it cannot notify the agent of local EOF.
#[tokio::test]
async fn client_run_connect_ends_when_the_close_fails() {
    let (mut caller, local) = local_pair().await;
    let (relay, (requests, _replies)) = fake_connect(local).await;
    drop(requests);
    caller.shutdown().await.unwrap();
    timeout(DEADLINE, relay).await.unwrap().unwrap().unwrap();
}

/// Cancelling the relay closes the local connection.
#[tokio::test]
async fn client_run_connect_cancelled_releases_the_local_connection() {
    let (mut caller, local) = local_pair().await;
    let (relay, (mut requests, _replies)) = fake_connect(local).await;
    caller.write_all(b"hello").await.unwrap();
    let data = timeout(DEADLINE, requests.next()).await;
    assert!(matches!(
        data.unwrap(),
        Some(Message::Data { fd: Fd::Stdin, .. })
    ));
    relay.abort();
    assert!(relay.await.unwrap_err().is_cancelled());
    let mut buf = [0u8; 1];
    let n = timeout(DEADLINE, caller.read(&mut buf))
        .await
        .expect("the local connection outlived the relay")
        .unwrap();
    assert_eq!(n, 0);
}

/// A local connection that fails every read.
struct FailingRead;

impl tokio::io::AsyncRead for FailingRead {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Err(std::io::Error::other("read failed")))
    }
}

impl tokio::io::AsyncWrite for FailingRead {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// A local read error reaches the agent and ends the relay.
#[tokio::test]
async fn client_run_connect_reports_a_local_read_error() {
    let (relay, (mut requests, _replies)) = fake_connect(FailingRead).await;
    let close = timeout(DEADLINE, requests.next()).await;
    assert!(matches!(
        close.unwrap(),
        Some(Message::Close {
            fd: Fd::Stdin,
            error: Some(_),
        })
    ));
    timeout(DEADLINE, relay).await.unwrap().unwrap().unwrap();
}

#[tokio::test]
async fn exec_drops_to_user() {
    // setgroups/setgid/setuid need root; most dev/CI runs are not, so skip then.
    let euid = std::process::Command::new("id").arg("-u").output().unwrap();
    if String::from_utf8_lossy(&euid.stdout).trim() != "0" {
        eprintln!("skipping exec_drops_to_user: not running as root");
        return;
    }

    let addr = start_server("user").await;
    let (mut stream, mut sink) = connect(&addr).await.unwrap();
    sink.send(Message::CmdExec(CmdExec {
        name: "id".into(),
        args: vec!["-un".into()],
        env: vec![],
        clear_env: false,
        mode: RunMode::Interactive,
        tty: None,
        dir: None,
        user: Some("nobody".into()),
        raw: false,
    }))
    .await
    .unwrap();

    let mut stdout = Vec::new();
    let code = timeout(DEADLINE, async {
        assert!(matches!(
            stream.next().await.unwrap().unwrap(),
            Message::StartOK
        ));
        loop {
            match stream.next().await.unwrap().unwrap() {
                Message::Data {
                    fd: Fd::Stdout,
                    msg,
                } => stdout.extend(msg),
                Message::ExecDone(result) => return result.code,
                _ => {}
            }
        }
    })
    .await
    .unwrap();

    assert_eq!(code, Some(0));
    assert_eq!(String::from_utf8_lossy(&stdout).trim(), "nobody");
}

#[tokio::test]
async fn large_output_roundtrip() {
    // 8 MiB > the bounded channels' ~1 MiB buffering: exercises the backpressure
    // path end to end without losing or reordering data
    const SIZE: usize = 8 * 1024 * 1024;
    let addr = start_server("large").await;

    let (mut stream, mut sink) = connect(&addr).await.unwrap();
    sink.send(Message::CmdExec(CmdExec {
        name: "sh".into(),
        args: vec!["-c".into(), format!("head -c {SIZE} /dev/zero")],
        env: vec![],
        clear_env: false,
        mode: RunMode::Interactive,
        tty: None,
        dir: None,
        user: AMBIENT_USER,
        raw: false,
    }))
    .await
    .unwrap();

    let (mut received, mut code) = (0usize, None);
    timeout(Duration::from_secs(30), async {
        assert!(matches!(
            stream.next().await.unwrap().unwrap(),
            Message::StartOK
        ));
        loop {
            match stream.next().await.unwrap().unwrap() {
                Message::Data {
                    fd: Fd::Stdout,
                    msg,
                } => {
                    assert!(msg.iter().all(|&b| b == 0));
                    received += msg.len();
                }
                Message::ExecDone(result) => {
                    code = result.code;
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .unwrap();

    assert_eq!(code, Some(0));
    assert_eq!(received, SIZE);
}

/// The fields of `/proc/<pid>/stat` after the comm field, which is parenthesised and may
/// itself contain ')' and spaces. `None` once the process is reaped.
fn proc_stat(pid: i32) -> Option<String> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    Some(stat.rsplit_once(") ")?.1.to_owned())
}

/// A running process, told apart from a later one that reuses its PID by its start time.
struct Watched {
    pid: i32,
    start: String,
}

impl Watched {
    /// Watch `pid`, which must be running.
    fn new(pid: i32) -> Watched {
        let stat = proc_stat(pid).unwrap_or_else(|| panic!("process {pid} is gone"));
        // starttime is field 22 of the whole line, 20th after the comm field
        let start = stat.split_whitespace().nth(19).unwrap().to_owned();
        Watched { pid, start }
    }

    /// A zombie counts as stopped. When `sh` dies, PID 1 normally reaps the orphaned
    /// grandchild. In `docker run` without `--init`, the test suite itself may be PID 1
    /// and leave the zombie in place.
    fn stopped(&self) -> bool {
        proc_stat(self.pid).is_none_or(|stat| {
            stat.starts_with('Z') || stat.split_whitespace().nth(19) != Some(&self.start)
        })
    }
}

#[tokio::test]
async fn disconnect_kills_remote_process() {
    let addr = start_server("kill").await;
    let pid_file = scratch().join("kill.pid");

    let (mut stream, sink) = connect(&addr).await.unwrap();
    let mut sink = sink;
    // track the pid of the GRANDCHILD (the sleep, not the sh): the disconnect must
    // take down the whole process group, not just the direct child
    sink.send(Message::CmdExec(CmdExec {
        name: "sh".into(),
        args: vec![
            "-c".into(),
            format!("sleep 30 & echo $! > {}; wait", pid_file.display()),
        ],
        env: vec![],
        clear_env: false,
        mode: RunMode::Interactive,
        tty: None,
        dir: None,
        user: AMBIENT_USER,
        raw: false,
    }))
    .await
    .unwrap();
    assert!(matches!(
        stream.next().await.unwrap().unwrap(),
        Message::StartOK
    ));

    let job = timeout(DEADLINE, async {
        loop {
            if let Ok(content) = std::fs::read_to_string(&pid_file)
                && let Ok(pid) = content.trim().parse()
            {
                return Watched::new(pid);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // disconnect mid-run: the server must kill the command instead of letting the
    // 30s sleep finish unattended
    drop(stream);
    drop(sink);
    timeout(DEADLINE, async {
        while !job.stopped() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("remote process still alive after client disconnect");
}

/// Disconnecting a tty exec sends SIGHUP rather than SIGKILL: the shell records its
/// trap and the job's exit status. If the job survives until the grace period ends,
/// SIGKILL takes the shell with it before the trap can record that status.
#[tokio::test]
async fn disconnect_hangs_up_a_tty_exec() {
    let addr = start_server("tty-hangup").await;
    let pid_file = scratch().join("hangup.pid");
    let hup_file = pid_file.with_extension("hup");
    let status_file = pid_file.with_extension("status");
    let (mut stream, mut sink) = connect(&addr).await.unwrap();
    sink.send(Message::CmdExec(CmdExec {
        name: "sh".into(),
        args: vec![
            "-c".into(),
            r#"trap 'echo hup > "$2"; wait $job; echo $? > "$3"; exit' HUP
                sleep 30 & job=$!; echo $job > "$1"; wait"#
                .into(),
            "sh".into(),
            pid_file.to_str().unwrap().into(),
            hup_file.to_str().unwrap().into(),
            status_file.to_str().unwrap().into(),
        ],
        env: vec![],
        clear_env: false,
        mode: RunMode::Interactive,
        tty: Some(Tty {
            term: Some("xterm".into()),
            rows: 24,
            cols: 80,
            modes: vec![],
        }),
        dir: None,
        user: AMBIENT_USER,
        raw: false,
    }))
    .await
    .unwrap();
    assert!(matches!(
        stream.next().await.unwrap().unwrap(),
        Message::StartOK
    ));
    // Once the job runs `sleep`: until it execs, the forked shell still has the trap, and
    // a hang-up arriving then is caught and lost at the exec, leaving `sleep` running on.
    let job = timeout(DEADLINE, async {
        loop {
            if let Ok(content) = std::fs::read_to_string(&pid_file)
                && let Ok(pid) = content.trim().parse::<i32>()
                && std::fs::read(format!("/proc/{pid}/cmdline"))
                    .is_ok_and(|cmdline| cmdline.starts_with(b"sleep\0"))
            {
                return Watched::new(pid);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    drop(stream);
    drop(sink);
    timeout(DEADLINE, async {
        while !job.stopped() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("remote process still alive after client disconnect");
    // The hang-up reaches the job and shell together, so the job can be reaped before
    // the shell's trap writes its files. A shell that got no SIGHUP is killed after the
    // grace period without writing them; the deadline outlasts that period.
    let written = |file: &std::path::Path| {
        let file = file.to_owned();
        async move {
            timeout(DEADLINE, async {
                loop {
                    match std::fs::read_to_string(&file) {
                        Ok(text) if text.ends_with('\n') => return text,
                        _ => tokio::time::sleep(Duration::from_millis(20)).await,
                    }
                }
            })
            .await
            .unwrap_or_default()
        }
    };
    assert_eq!(
        written(&hup_file).await.trim(),
        "hup",
        "the shell got no SIGHUP"
    );
    // 128 + SIGHUP: the job died of the hang-up, not of the kill that ends the grace
    assert_eq!(
        written(&status_file).await.trim(),
        "129",
        "the job got no SIGHUP"
    );
}

/// Drive a tty exec and return (stdout, exit code).
async fn run_tty(addr: &SocketAddr, script: &str, rows: u16, cols: u16) -> (String, Option<i32>) {
    run_tty_as(addr, script, &[], rows, cols, AMBIENT_USER, vec![]).await
}

/// Runs [`run_tty`] as `user` with `args` starting at shell argument `$1`.
async fn run_tty_as(
    addr: &SocketAddr,
    script: &str,
    args: &[&str],
    rows: u16,
    cols: u16,
    user: Option<String>,
    modes: Vec<(u8, u32)>,
) -> (String, Option<i32>) {
    let (mut stream, mut sink) = connect(addr).await.unwrap();
    sink.send(Message::CmdExec(CmdExec {
        name: "sh".into(),
        args: ["-c", script, "sh"]
            .iter()
            .chain(args)
            .map(|arg| (*arg).into())
            .collect(),
        env: vec![],
        clear_env: false,
        mode: RunMode::Interactive,
        tty: Some(Tty {
            term: Some("xterm".into()),
            rows,
            cols,
            modes,
        }),
        dir: None,
        user,
        raw: false,
    }))
    .await
    .unwrap();

    timeout(DEADLINE, async {
        assert!(matches!(
            stream.next().await.unwrap().unwrap(),
            Message::StartOK
        ));
        let mut stdout = Vec::new();
        loop {
            match stream.next().await.unwrap().unwrap() {
                Message::Data {
                    fd: Fd::Stdout,
                    msg,
                } => stdout.extend(msg),
                Message::ExecDone(result) => {
                    return (String::from_utf8_lossy(&stdout).into_owned(), result.code);
                }
                _ => {}
            }
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn tty_exec() {
    let addr = start_server("tty").await;
    let (stdout, code) = run_tty(
        &addr,
        "test -t 0 && test -t 1 && test -t 2 && stty size && echo TERM=$TERM",
        33,
        117,
    )
    .await;
    assert_eq!(code, Some(0), "stdout: {stdout}");
    // the pty translates \n to \r\n (ONLCR)
    assert!(stdout.contains("33 117\r\n"), "stdout: {stdout}");
    assert!(stdout.contains("TERM=xterm\r\n"), "stdout: {stdout}");
}

/// A raw tty session carries keystrokes in and terminal output back, bulk output included.
#[tokio::test]
async fn tty_exec_in_raw_frames() {
    let addr = start_server("tty-raw").await;
    let (mut stream, mut sink) = connect(&addr).await.unwrap();
    sink.send(Message::CmdExec(CmdExec {
        name: "sh".into(),
        args: vec![
            "-c".into(),
            "read line; echo \"got $line\"; head -c 200000 /dev/zero | tr '\\0' a; echo".into(),
        ],
        env: vec![],
        clear_env: false,
        mode: RunMode::Interactive,
        tty: Some(Tty {
            term: Some("xterm".into()),
            rows: 24,
            cols: 80,
            modes: vec![],
        }),
        dir: None,
        user: AMBIENT_USER,
        raw: true,
    }))
    .await
    .unwrap();
    sink.send(Message::Data {
        fd: Fd::Stdin,
        msg: Bytes::from_static(b"ping\n"),
    })
    .await
    .unwrap();

    let (stdout, code) = timeout(DEADLINE, async {
        assert!(matches!(
            stream.next().await.unwrap().unwrap(),
            Message::StartOK
        ));
        let mut stdout = Vec::new();
        loop {
            match stream.next().await.unwrap().unwrap() {
                Message::Data {
                    fd: Fd::Stdout,
                    msg,
                } => stdout.extend(msg),
                Message::ExecDone(result) => return (stdout, result.code),
                _ => {}
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(code, Some(0));
    let text = String::from_utf8_lossy(&stdout);
    assert!(text.contains("got ping\r\n"), "stdout: {text}");
    assert_eq!(stdout.iter().filter(|&&b| b == b'a').count(), 200_000);
}

/// The probe detects raw support on a current agent and returns false if no agent replies.
#[tokio::test]
async fn raw_data_probe_reads_the_agent_protocol() {
    let addr = start_server("raw-probe").await;
    assert!(vk_core::status::raw_data(&addr).await);
    let gone = SocketAddr::Unix(tmp_socket_path("raw-probe-nobody"));
    assert!(!vk_core::status::raw_data(&gone).await);
}

/// A raw session still accepts data from a peer that uses protocol 4 MessagePack framing
/// for every message.
#[tokio::test]
async fn a_raw_session_still_reads_msgpack_data_frames() {
    use tokio_util::codec::{Framed, LengthDelimitedCodec};
    let path = tmp_socket_path("raw-skew");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let agent = tokio::spawn(async move {
        let (conn, _) = listener.accept().await.unwrap();
        let mut framed = Framed::new(conn, LengthDelimitedCodec::new());
        let request = framed.next().await.unwrap().unwrap();
        let request: Message = rmp_serde::from_slice(&request).unwrap();
        assert!(request.asks_raw(), "{request:?}");
        for msg in [
            Message::StartOK,
            Message::Data {
                fd: Fd::Stdout,
                msg: Bytes::from_static(b"old"),
            },
            Message::Close {
                fd: Fd::Stdout,
                error: None,
            },
        ] {
            let wire = rmp_serde::to_vec(&msg).unwrap();
            framed.send(Bytes::from(wire)).await.unwrap();
        }
        framed
    });

    let (mut stream, mut sink) = connect(&SocketAddr::Unix(path)).await.unwrap();
    sink.send(Message::CmdConnect {
        target: "tcp://127.0.0.1:1".into(),
        raw: true,
    })
    .await
    .unwrap();
    let got = timeout(DEADLINE, async {
        let mut got = Vec::new();
        loop {
            match stream.next().await.unwrap().unwrap() {
                Message::Data {
                    fd: Fd::Stdout,
                    msg,
                } => got.extend(msg),
                Message::Close { .. } => return got,
                _ => {}
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(got, b"old");
    drop(agent.await.unwrap());
}

/// The terminal of a tty exec belongs to the user it runs as, who can reopen it by name
/// (`GPG_TTY=$(tty)` pinentry, screen, script).
#[tokio::test]
async fn tty_exec_terminal_reopens_as_its_user() {
    // Handing the terminal over needs root; most dev/CI runs are not, so skip then.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipping tty_exec_terminal_reopens_as_its_user: not running as root");
        return;
    }
    let addr = start_server("tty-owner").await;
    let script = r#"t=$(tty) && exec 3<>"$t" && echo OK"#;
    let (stdout, code) = run_tty_as(&addr, script, &[], 24, 80, Some("65534".into()), vec![]).await;
    assert_eq!(code, Some(0), "stdout: {stdout}");
    assert!(stdout.contains("OK\r\n"), "stdout: {stdout}");
}

/// Apply the client's RFC 4254 modes to the pty: change ^C to ^B, disable echo
/// and enable IUTF8.
#[tokio::test]
async fn tty_exec_takes_the_client_terminal_modes() {
    let addr = start_server("tty-modes").await;
    let modes = vec![(1, 2), (53, 0), (42, 1)];
    let (stdout, code) = run_tty_as(&addr, "stty -a", &[], 24, 80, AMBIENT_USER, modes).await;
    assert_eq!(code, Some(0), "stdout: {stdout}");
    assert!(stdout.contains("intr = ^B;"), "stdout: {stdout}");
    let words: Vec<&str> = stdout.split_whitespace().collect();
    for want in ["-echo", "iutf8"] {
        assert!(words.contains(&want), "no {want:?} in {stdout}");
    }
}

/// A process outliving the command keeps a pty slave handle open, so the master
/// never reports EIO. The session must still end on the command's own exit.
#[tokio::test]
async fn tty_exec_ends_when_a_leftover_process_holds_the_pty() {
    let addr = start_server("tty-leftover").await;
    // keep the leftover blocked on the FIFO until the client gets ExecDone
    let release = fifo("tty-leftover-fifo");
    // the trap has to be installed before the fork, not inside the background job: the
    // kernel hangs up the pty's process group when the session leader exits, and a
    // leftover that takes the SIGHUP closes the pty, hiding the case under test
    let script = format!("trap '' HUP; {{ {HOLD_FIFO}; }} & echo bye");
    let path = release.path.to_str().unwrap();
    let (stdout, code) = run_tty_as(&addr, &script, &[path], 24, 80, AMBIENT_USER, vec![]).await;
    assert_eq!(code, Some(0), "stdout: {stdout}");
    assert!(stdout.contains("bye\r\n"), "stdout: {stdout}");
}

#[tokio::test]
async fn tty_stderr_merges_into_the_terminal() {
    let addr = start_server("tty-stderr").await;
    let (stdout, code) = run_tty(&addr, "echo on-stderr >&2", 24, 80).await;
    assert_eq!(code, Some(0));
    assert!(stdout.contains("on-stderr\r\n"), "stdout: {stdout}");
}

#[tokio::test]
async fn unix_status() {
    let addr = start_server("status").await;
    timeout(DEADLINE, get_status(&addr)).await.unwrap().unwrap();
}

/// A request to `addr` for `script` (in the background when `background`): its first reply.
async fn first_reply(addr: &SocketAddr, script: &str, background: bool) -> Message {
    first_reply_args(addr, script, &[], background).await
}

/// [`first_reply`], with `args` as the script's `$1`...
async fn first_reply_args(
    addr: &SocketAddr,
    script: &str,
    args: &[&str],
    background: bool,
) -> Message {
    let (mut stream, mut sink) = connect(addr).await.unwrap();
    let mut argv = vec!["-c".into(), script.into(), "sh".into()];
    argv.extend(args.iter().map(|arg| (*arg).into()));
    sink.send(Message::CmdExec(CmdExec {
        name: "sh".into(),
        args: argv,
        env: vec![],
        clear_env: false,
        mode: if background {
            RunMode::Background
        } else {
            RunMode::Interactive
        },
        tty: None,
        dir: None,
        user: AMBIENT_USER,
        raw: false,
    }))
    .await
    .unwrap();
    let reply = timeout(DEADLINE, stream.next()).await.unwrap();
    reply.unwrap().unwrap()
}

/// A one-slot channel answers status probes but refuses new commands while a foreground or
/// background command runs. After ExecDone a new command can start on another session.
#[tokio::test]
async fn a_capped_channel_refuses_a_request_past_its_cap() {
    let addr = serve(
        "capped",
        None,
        vec![],
        vec![],
        None,
        Limits {
            max_concurrent: std::num::NonZeroUsize::new(1),
            ..Limits::default()
        },
    );

    let refused = |reply: Message| match reply {
        Message::StartErr { msg } => assert!(msg.contains("at most 1"), "got: {msg}"),
        other => panic!("expected StartErr, got {other:?}"),
    };
    let tty = Tty {
        term: Some("xterm".into()),
        rows: 24,
        cols: 80,
        modes: vec![],
    };
    for tty in [None, Some(tty)] {
        // The first command runs until the test sends it a line.
        let (mut first, mut first_sink) = start_exec(&addr, "read _", tty).await;
        refused(first_reply(&addr, "true", false).await);
        timeout(DEADLINE, get_status(&addr)).await.unwrap().unwrap();
        first_sink
            .send(Message::Data {
                fd: Fd::Stdin,
                msg: Bytes::from_static(b"\n"),
            })
            .await
            .unwrap();
        let code = timeout(DEADLINE, exec_done(&mut first)).await.unwrap();
        assert_eq!(code, Some(0));
        // The permit went back before the ExecDone: the next request starts while the first
        // session is still open, and so does the one after it.
        let (mut next, _next_sink) = start_exec(&addr, "true", None).await;
        let code = timeout(DEADLINE, exec_done(&mut next)).await.unwrap();
        assert_eq!(code, Some(0));
    }

    // Keep the background command in the only available slot.
    let release = fifo("capped-fifo");
    assert!(matches!(
        first_reply_args(&addr, HOLD_FIFO, &[release.path.to_str().unwrap()], true).await,
        Message::StartOK
    ));
    refused(first_reply(&addr, "true", false).await);
}

/// Wait for EOF on the FIFO at `$1`. A read-only open would block forever if the test
/// died before the shell opened the FIFO. Open it read-write to avoid that wait, reopen
/// it read-only through `/proc`, then close the shell's writer. A late reader sees EOF
/// immediately when no writer remains.
const HOLD_FIFO: &str = r#"exec 3<>"$1" 4</proc/self/fd/3 3<&- || exit; read _ <&4"#;

/// Create a FIFO in [`scratch`] and keep its writer open for [`HOLD_FIFO`].
fn fifo(name: &str) -> ReleaseFifoReader {
    use std::os::unix::ffi::OsStrExt as _;
    let path = scratch().join(name);
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: `c_path` is a NUL-terminated path.
    let made = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
    assert_eq!(made, 0, "mkfifo: {}", std::io::Error::last_os_error());
    // Opening read-write needs no reader. A forked child keeps a copy of the writer
    // until exec closes its CLOEXEC descriptor.
    let writer = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    ReleaseFifoReader {
        path,
        _writer: writer,
    }
}

/// Holds the writer until guard drop or process exit. Cleanup never waits for [`HOLD_FIFO`].
struct ReleaseFifoReader {
    path: std::path::PathBuf,
    _writer: std::fs::File,
}

impl Drop for ReleaseFifoReader {
    fn drop(&mut self) {
        if let Err(err) = std::fs::remove_file(&self.path) {
            eprintln!("cannot remove {}: {err}", self.path.display());
        }
    }
}

/// A late [`HOLD_FIFO`] exits even when SIGKILL leaves the FIFO name in place.
#[test]
fn a_fifo_holder_late_to_its_fifo_ends_once_the_writer_is_gone() {
    use std::io::BufRead;
    use std::process::{Command, Stdio};
    let path = scratch().join("late-fifo");
    let c_path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: `c_path` is a NUL-terminated path.
    let made = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
    assert_eq!(made, 0, "mkfifo: {}", std::io::Error::last_os_error());
    // Parent-owned stdin pipes release both helpers if the test exits.
    let mut writer = Command::new("sh")
        .args(["-c", r#"exec 5<>"$1"; echo held; read _"#, "sh"])
        .arg(&path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut held = String::new();
    std::io::BufReader::new(writer.stdout.take().unwrap())
        .read_line(&mut held)
        .unwrap();
    assert_eq!(held, "held\n");
    let mut holder = Command::new("sh")
        .args(["-c", &format!("read _; {HOLD_FIFO}"), "sh"])
        .arg(&path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    writer.kill().unwrap();
    writer.wait().unwrap();
    // Release the reader only after the writer exits.
    drop(holder.stdin.take());
    let (done, ended) = std::sync::mpsc::channel();
    let pid = holder.id();
    std::thread::spawn(move || done.send(holder.wait()));
    let status = ended
        .recv_timeout(Duration::from_secs(30))
        .unwrap_or_else(|_| {
            // SAFETY: `kill` takes an integer PID and signal, with no pointer arguments.
            unsafe { libc::kill(i32::try_from(pid).unwrap(), libc::SIGKILL) };
            panic!("the holder blocked on a FIFO with no writer left")
        })
        .unwrap();
    // The shell exits with the status of `read` at EOF.
    assert_eq!(status.code(), Some(1), "{status}");
    std::fs::remove_file(&path).unwrap();
}

/// A server that does not allow background commands refuses one, before running anything.
#[tokio::test]
async fn background_commands_can_be_refused() {
    let addr = serve(
        "no-background",
        None,
        vec![],
        vec![],
        None,
        Limits {
            background: false,
            ..Limits::default()
        },
    );
    let marker = tmp_socket_path("no-background-marker");
    let _ = std::fs::remove_file(&marker);
    match first_reply(&addr, &format!("touch {}", marker.display()), true).await {
        Message::StartErr { msg } => assert!(msg.contains("background"), "got: {msg}"),
        other => panic!("expected StartErr, got {other:?}"),
    }
    assert!(matches!(
        first_reply(&addr, "true", false).await,
        Message::StartOK
    ));
    assert!(!marker.exists());
}

/// A connection that sends no request is closed after its first-message timeout, so idle
/// connections hold nothing open for long.
#[tokio::test]
async fn an_idle_connection_is_closed() {
    let wait = Duration::from_millis(300);
    let addr = serve(
        "idle",
        None,
        vec![],
        vec![],
        None,
        Limits {
            first_message_timeout: wait,
            ..Limits::default()
        },
    );
    // The server's clock starts no sooner than the connection does.
    let started = Instant::now();
    let (mut stream, _sink) = connect(&addr).await.unwrap();
    let end = timeout(DEADLINE, stream.next()).await.unwrap();
    assert!(matches!(end, None | Some(Err(_))), "got: {end:?}");
    assert!(started.elapsed() >= wait - Duration::from_millis(50));
}

/// Exercise [`Stdin::Closed`] across multiple commands. The client must signal end-of-input
/// and leave fd 0 open for later commands and files. [`Stdin::Forward`] closes fd 0 and is
/// limited to an exiting process, so it cannot be covered by an in-process test.
#[tokio::test]
async fn commands_run_back_to_back_without_forwarding_stdin() {
    let addr = start_server("exec-twice").await;
    let run = async |script: &str| {
        let (stream, sink) = connect(&addr).await.unwrap();
        timeout(
            DEADLINE,
            vk_core::exec::client::client_run_cmd(
                stream,
                sink,
                CmdExec {
                    name: "sh".into(),
                    args: vec!["-c".into(), script.into()],
                    env: vec![],
                    clear_env: false,
                    mode: RunMode::Interactive,
                    tty: None,
                    dir: None,
                    user: AMBIENT_USER,
                    raw: false,
                },
                Stdin::Closed,
            ),
        )
        .await
        .expect("command never finished")
        .unwrap()
    };

    // With no writer, `cat` hangs unless the client tells the guest to close stdin.
    assert_eq!(run("cat").await.code, Some(0));
    assert_eq!(run("exit 7").await.code, Some(7));
    // A new file must not reuse fd 0.
    let opened = std::fs::File::open("/dev/null").unwrap();
    assert_ne!(opened.as_raw_fd(), 0, "a run freed fd 0");
    drop(opened);
    assert_eq!(run("exit 0").await.code, Some(0));
}

/// Start `script` as an interactive exec on `tty` (or pipes) and wait for its StartOK.
async fn start_exec(addr: &SocketAddr, script: &str, tty: Option<Tty>) -> (SerStream, DeSink) {
    start_exec_args(addr, script, &[], tty).await
}

/// Runs [`start_exec`] with `args` starting at shell argument `$1`.
async fn start_exec_args(
    addr: &SocketAddr,
    script: &str,
    args: &[&str],
    tty: Option<Tty>,
) -> (SerStream, DeSink) {
    let (mut stream, mut sink) = connect(addr).await.unwrap();
    sink.send(Message::CmdExec(CmdExec {
        name: "sh".into(),
        args: ["-c", script, "sh"]
            .iter()
            .chain(args)
            .map(|arg| (*arg).into())
            .collect(),
        env: vec![],
        clear_env: false,
        mode: RunMode::Interactive,
        tty,
        dir: None,
        user: AMBIENT_USER,
        raw: false,
    }))
    .await
    .unwrap();
    let first = timeout(DEADLINE, stream.next()).await.unwrap();
    assert!(matches!(first.unwrap().unwrap(), Message::StartOK));
    (stream, sink)
}

/// Read the session up to its ExecDone; return its exit code.
async fn exec_done(stream: &mut SerStream) -> Option<i32> {
    loop {
        if let Message::ExecDone(result) = stream.next().await.unwrap().unwrap() {
            return result.code;
        }
    }
}

/// The server waits for the client to close after its last message. Hold the paused
/// clock until that message arrives so the checks below start at the same instant
/// as the server's 2 s grace period. [`HeldClock`] bounds the real wait.
async fn assert_lingers_until_client_closes(
    clock: HeldClock,
    mut stream: SerStream,
    mut sink: DeSink,
) {
    clock.release("the server's last message").await;
    // The server, lingering, has nothing to do until the client closes or the grace ends.
    let early = timeout(Duration::from_millis(200), stream.next()).await;
    assert!(
        early.is_err(),
        "the server did not wait for the client: {early:?}"
    );
    // Hold the clock again, short of the 2s grace, while the server handles the close: it
    // can only close because the client did, not on its own.
    let clock = hold_clock();
    sink.close().await.unwrap();
    let end = stream.next().await;
    clock.release("the server's close").await;
    assert!(end.is_none(), "the server answered the close: {end:?}");
}

#[tokio::test(start_paused = true)]
async fn exec_holds_the_connection_until_the_client_closes_it() {
    let clock = hold_clock();
    let addr = start_server("exec-linger").await;
    let (mut stream, sink) = start_exec(&addr, "exit 3", None).await;
    let code = timeout(DEADLINE, exec_done(&mut stream)).await.unwrap();
    assert_eq!(code, Some(3));
    assert_lingers_until_client_closes(clock, stream, sink).await;
}

#[tokio::test(start_paused = true)]
async fn tty_exec_holds_the_connection_until_the_client_closes_it() {
    let clock = hold_clock();
    let addr = start_server("tty-linger").await;
    let tty = Tty {
        term: Some("xterm".into()),
        rows: 24,
        cols: 80,
        modes: vec![],
    };
    let (mut stream, sink) = start_exec(&addr, "exit 3", Some(tty)).await;
    let code = timeout(DEADLINE, exec_done(&mut stream)).await.unwrap();
    assert_eq!(code, Some(3));
    assert_lingers_until_client_closes(clock, stream, sink).await;
}

#[tokio::test(start_paused = true)]
async fn background_start_ok_holds_the_connection_until_the_client_closes_it() {
    let clock = hold_clock();
    let addr = start_server("background-linger").await;
    let (mut stream, mut sink) = connect(&addr).await.unwrap();
    sink.send(Message::CmdExec(CmdExec {
        name: "true".into(),
        args: vec![],
        env: vec![],
        clear_env: false,
        mode: RunMode::Background,
        tty: None,
        dir: None,
        user: AMBIENT_USER,
        raw: false,
    }))
    .await
    .unwrap();
    let reply = timeout(DEADLINE, stream.next()).await.unwrap();
    assert!(matches!(reply.unwrap().unwrap(), Message::StartOK));
    assert_lingers_until_client_closes(clock, stream, sink).await;
}

#[tokio::test(start_paused = true)]
async fn start_err_holds_the_connection_until_the_client_closes_it() {
    let clock = hold_clock();
    let addr = start_server("connect-badaddr-linger").await;
    let (mut stream, mut sink) = connect(&addr).await.unwrap();
    sink.send(Message::CmdConnect {
        target: "vsock://not-a-port".into(),
        raw: false,
    })
    .await
    .unwrap();
    let reply = timeout(DEADLINE, stream.next()).await.unwrap();
    assert!(matches!(reply.unwrap().unwrap(), Message::StartErr { .. }));
    assert_lingers_until_client_closes(clock, stream, sink).await;
}

/// A client that never closes the connection does not hold the session past the 2s grace.
#[tokio::test]
async fn exec_closes_a_connection_the_client_never_closes() {
    let addr = start_server("exec-linger-cut").await;
    // The server's grace starts no sooner than the request does.
    let started = Instant::now();
    let (mut stream, _sink) = start_exec(&addr, "exit 0", None).await;
    let code = timeout(DEADLINE, exec_done(&mut stream)).await.unwrap();
    assert_eq!(code, Some(0));
    let end = timeout(DEADLINE, stream.next()).await;
    assert!(
        matches!(end, Ok(None)),
        "the server kept the connection: {end:?}"
    );
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(1500),
        "closed after {elapsed:?}"
    );
}

/// A leftover process holds stdin unread while the client floods the pipe or pty
/// and the session's stdin buffer. The session must still report the exit after
/// the drain grace period. `script` gets a [`fifo`] at `$1` for the leftover to
/// [`HOLD_FIFO`] on: it outlives the session for as long as the test runs.
async fn exec_done_despite_unread_stdin(tag: &str, script: &str, tty: Option<Tty>) {
    let addr = start_server(tag).await;
    let release = fifo(&format!("{tag}-fifo"));
    let args = [release.path.to_str().unwrap()];
    let (mut stream, mut sink) = start_exec_args(&addr, script, &args, tty).await;
    let flood = tokio::spawn(async move {
        // short lines, so a canonical-mode pty queues them rather than discarding
        let chunk = b"yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy\n".repeat(64);
        while sink
            .send(Message::Data {
                fd: Fd::Stdin,
                msg: chunk.clone().into(),
            })
            .await
            .is_ok()
        {}
    });
    // the command runs 1s, so the flood fills what it can, then 500ms of drain grace
    let code = timeout(DEADLINE, exec_done(&mut stream))
        .await
        .expect("no exit status while the client floods stdin");
    assert_eq!(code, Some(0));
    flood.abort();
}

/// Guards the reader's stop cancelling it mid-send, not only between messages.
#[tokio::test]
async fn exec_ends_when_a_leftover_process_holds_stdin_unread() {
    exec_done_despite_unread_stdin(
        "exec-stdin-flood",
        &format!(r#"exec 3<&0; sh -c '{HOLD_FIFO}' sh "$1" <&3 & sleep 1"#),
        None,
    )
    .await;
}

/// Guards the reader's stop cancelling it mid-write, not only between messages.
#[tokio::test]
async fn tty_exec_ends_when_a_leftover_process_holds_the_pty_unread() {
    exec_done_despite_unread_stdin(
        "tty-stdin-flood",
        &format!(r#"trap '' HUP; sh -c '{HOLD_FIFO}' sh "$1" & sleep 1"#),
        Some(Tty {
            term: Some("xterm".into()),
            rows: 24,
            cols: 80,
            modes: vec![],
        }),
    )
    .await;
}
