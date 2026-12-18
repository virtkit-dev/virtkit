//! `vk vnc` relays a UEFI display to stdin and stdout or to a local TCP port, so clients can
//! connect locally or through `ssh -L`. The VMM serves RFB 3.8 on `vnc.sock` without
//! authentication. Access depends on the permissions of the socket and its parent directories.

use std::fs::File;
use std::io::{self, ErrorKind, IsTerminal, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

use anyhow::{Context, Result, bail};

/// Limit concurrent TCP clients so unfinished connections cannot exhaust the host's threads.
const MAX_CLIENTS: usize = 16;

/// How often [`listen`] checks that the VM's run has not ended.
const RUN_CHECK: Duration = Duration::from_secs(1);

/// How long a write to a TCP client can block before the relay disconnects the client.
const STALLED: Duration = Duration::from_secs(60);

/// The VM's VNC socket. The run directory stays open while the relay runs.
#[derive(Clone)]
pub struct Display(vk_fs::Held);

impl Display {
    /// The display of the VM whose run directory is `dir`.
    pub fn of(dir: &Path) -> Result<Display> {
        let held = vk_fs::Dir::open(dir)
            .map(Arc::new)
            .with_context(|| format!("opening {}", dir.display()))?
            .hold(vk_vmm::display::VNC_SOCKET.as_ref());
        match held.stat() {
            Ok(found) if found.mode & libc::S_IFMT == libc::S_IFSOCK => Ok(Display(held)),
            Ok(_) => bail!("{held} is not a socket"),
            Err(e) if e.kind() == ErrorKind::NotFound => bail!(
                "no VNC socket found at {held}. If the VM is starting, try again shortly. Only \
                 UEFI bundles support displays. Set `x-virtkit.display: true` and restart the \
                 compose project, or set `\"display\": true` in vm.json and restart the VM"
            ),
            Err(e) => Err(e).with_context(|| format!("looking for the VNC socket {held}")),
        }
    }

    /// Look up `vnc.sock` for each connection because the VMM replaces the socket on reboot.
    /// Reject symlinks and any other file that is not a socket.
    fn connect(&self) -> Result<UnixStream> {
        vk_fs::connect_at(&self.0)
            .with_context(|| format!("connecting to the VNC socket {}", self.0))
    }
}

/// Relay one TCP connection until the VM or the client disconnects.
fn relay(display: &Display, client: &TcpStream) -> Result<()> {
    let vm = display.connect()?;
    client.set_nodelay(true)?;
    let (mut vm_in, mut client_out) = (vm.try_clone()?, client.try_clone()?);
    let down = std::thread::Builder::new()
        .name("vk-vnc-down".into())
        .spawn(move || {
            let copied = copy(&mut vm_in, &mut client_out);
            // Shut down both directions to unblock the thread reading from the client.
            let _ = client_out.shutdown(Shutdown::Both);
            copied
        })
        .context("starting a VNC relay thread")?;
    let up = copy(&mut &*client, &mut &vm);
    // The VM closes the connection once it has read everything the client sent.
    let _ = vm.shutdown(if up.is_ok() {
        Shutdown::Write
    } else {
        Shutdown::Both
    });
    let down = down
        .join()
        .map_err(|_| anyhow::anyhow!("a VNC relay thread panicked"))?;
    for copied in [up, down] {
        match copied {
            // One end disconnected while the other was still sending.
            Err(e) if is_disconnect(&e) => {}
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                bail!("disconnected a VNC client that stopped reading")
            }
            copied => {
                copied.context("relaying VNC")?;
            }
        }
    }
    Ok(())
}

/// Copy `from` to `to` until EOF. `std::io::copy` can use splice(2), which can lock
/// the pipe while waiting for more socket data. The client then cannot read the bytes
/// already in the pipe, and the server waits forever for the client's reply.
fn copy(from: &mut impl Read, to: &mut impl Write) -> io::Result<()> {
    let mut buffer = vec![0; 1 << 16];
    loop {
        match from.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(n) => to.write_all(&buffer[..n])?,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

fn is_disconnect(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::BrokenPipe | ErrorKind::ConnectionReset | ErrorKind::NotConnected
    )
}

/// Print a diagnostic. If stderr is closed, ignore the error so that the relay continues.
fn note(message: std::fmt::Arguments<'_>) {
    let _ = writeln!(io::stderr(), "virtkit: {message}");
}

/// Serve `display` on the TCP address `listen` (`[ADDR:]PORT`) until `running` says that the
/// VM's run has ended.
pub fn listen(display: &Display, listen: &str, running: impl Fn() -> bool) -> Result<()> {
    let listener = match listen.parse::<u16>() {
        Ok(port) => TcpListener::bind(("127.0.0.1", port)),
        Err(_) => TcpListener::bind(listen),
    }
    .with_context(|| {
        format!(
            "cannot listen for VNC connections on {listen}: use a free port, optionally preceded \
             by an address, as in 127.0.0.1:5901"
        )
    })?;
    let addr = listener.local_addr()?;
    writeln!(io::stderr(), "virtkit: VNC of {} on {addr}", display.0)
        .context("printing the VNC address")?;
    serve(display, &listener, running)
}

fn serve(display: &Display, listener: &TcpListener, running: impl Fn() -> bool) -> Result<()> {
    listener.set_nonblocking(true)?;
    // The listener holds one reference and each active relay holds another.
    let clients = Arc::new(());
    while running() {
        if !readable(listener)? {
            continue;
        }
        let client = match listener.accept() {
            Ok((client, _)) => client,
            Err(e) if is_transient(&e) => continue,
            Err(e) if is_exhaustion(&e) => {
                note(format_args!("cannot accept a VNC client yet: {e}"));
                std::thread::sleep(RUN_CHECK);
                continue;
            }
            Err(e) => return Err(e).context("accepting a VNC client"),
        };
        if Arc::strong_count(&clients) > MAX_CLIENTS {
            note(format_args!(
                "refused a VNC client: {MAX_CLIENTS} are already connected"
            ));
            continue;
        }
        let (display, slot) = (display.clone(), clients.clone());
        let started = std::thread::Builder::new()
            .name("vk-vnc-client".into())
            .spawn(move || {
                let served = client
                    .set_nonblocking(false)
                    .and_then(|()| client.set_write_timeout(Some(STALLED)))
                    .map_err(Into::into)
                    .and_then(|()| relay(&display, &client));
                if let Err(e) = served {
                    note(format_args!("{e:#}"));
                }
                drop(slot);
            });
        if let Err(e) = started {
            note(format_args!("cannot serve a VNC client: {e}"));
        }
    }
    note(format_args!("the VM's run has ended"));
    Ok(())
}

/// Whether a client is waiting on `listener`, after at most [`RUN_CHECK`].
fn readable(listener: &TcpListener) -> Result<bool> {
    let mut fd = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd, on a descriptor borrowed for the call.
    let ready = unsafe { libc::poll(&mut fd, 1, RUN_CHECK.as_millis() as libc::c_int) };
    if ready < 0 {
        let e = io::Error::last_os_error();
        if e.kind() == ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(e).context("waiting for a VNC client");
    }
    Ok(ready > 0)
}

/// Whether the listener can retry `accept` immediately.
fn is_transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::ConnectionAborted | ErrorKind::Interrupted | ErrorKind::WouldBlock
    )
}

/// Whether the host temporarily lacks file descriptors or memory.
fn is_exhaustion(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    )
}

/// Relay `display` over stdin and stdout for a VNC client that runs a command such as
/// `ssh host vk vnc REF`. Refuse to write VNC data to a terminal.
pub fn stdio(display: &Display) -> Result<()> {
    if io::stdout().is_terminal() {
        bail!(
            "cannot write VNC data to a terminal. Run `vk vnc REF --listen 5901` and connect your \
             VNC client to 127.0.0.1:5901. For a client that runs a command to connect, use \
             `ssh HOST vk vnc REF`"
        );
    }
    let vm = display.connect()?;
    // Write directly to the descriptor. Line buffering in `std::io::stdout` can delay
    // a VNC message that has no newline.
    let input = File::from(io::stdin().as_fd().try_clone_to_owned()?);
    let output = File::from(io::stdout().as_fd().try_clone_to_owned()?);
    relay_pipes(vm, input, output)
}

/// Relay `vm` through `input` and `output` until the VM disconnects. Return without
/// joining the input thread, which can remain blocked until the process exits.
fn relay_pipes(
    vm: UnixStream,
    mut input: impl Read + Send + 'static,
    mut output: impl Write,
) -> Result<()> {
    let to_vm = vm.try_clone()?;
    let (failed, failure) = mpsc::channel();
    std::thread::Builder::new()
        .name("vk-vnc-up".into())
        .spawn(move || match copy(&mut input, &mut &to_vm) {
            // The VM closes the connection once it has read everything the client sent.
            Ok(()) => {
                let _ = to_vm.shutdown(Shutdown::Write);
            }
            Err(e) => {
                if !is_disconnect(&e) {
                    let _ = failed.send(e);
                }
                let _ = to_vm.shutdown(Shutdown::Both);
            }
        })
        .context("starting the VNC relay thread")?;
    copy(&mut &vm, &mut output)
        .and_then(|()| output.flush())
        .context("relaying VNC to stdout")?;
    match failure.try_recv() {
        Ok(e) => Err(e).context("relaying stdin to the VM"),
        Err(_) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    const LIMIT: Duration = Duration::from_secs(20);

    /// A run directory with a VNC socket.
    fn run(name: &str) -> (vk_testtmp::Scratch, UnixListener, Display) {
        let dir = vk_testtmp::Scratch::dir(name);
        let vm = UnixListener::bind(dir.join(vk_vmm::display::VNC_SOCKET)).unwrap();
        let display = Display::of(&dir).unwrap();
        (dir, vm, display)
    }

    #[test]
    fn a_missing_socket_says_how_to_enable_the_display() {
        let dir = vk_testtmp::Scratch::dir("vnc-none");
        let err = Display::of(&dir).err().unwrap().to_string();
        assert!(err.contains("x-virtkit.display"), "{err}");
    }

    #[test]
    fn a_symlink_in_place_of_the_socket_is_never_followed() {
        let (dir, _vm, display) = run("vnc-symlink");
        let path = dir.join(vk_vmm::display::VNC_SOCKET);
        display.connect().unwrap();
        std::fs::rename(&path, dir.join("other.sock")).unwrap();
        std::os::unix::fs::symlink(dir.join("other.sock"), &path).unwrap();
        assert!(display.connect().is_err());
        assert!(Display::of(&dir).is_err());
    }

    #[test]
    fn a_file_in_place_of_the_socket_is_refused() {
        let dir = vk_testtmp::Scratch::dir("vnc-file");
        std::fs::write(dir.join(vk_vmm::display::VNC_SOCKET), "").unwrap();
        let err = Display::of(&dir).err().unwrap().to_string();
        assert!(err.contains("is not a socket"), "{err}");
    }

    /// The server's two-byte security offer has no newline. The client must receive
    /// the offer and reply before the server sends more data.
    #[test]
    fn bytes_reach_the_client_while_its_input_is_still_open() {
        let (mut vm, relayed) = UnixStream::pair().unwrap();
        let (input, mut to_input) = io::pipe().unwrap();
        let (mut from_output, output) = io::pipe().unwrap();
        let relay = std::thread::spawn(move || relay_pipes(relayed, input, output));
        vm.set_read_timeout(Some(LIMIT)).unwrap();
        let mut bytes = [0; 2];
        vm.write_all(&[1, 1]).unwrap();
        from_output.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, [1, 1]);
        to_input.write_all(&[7, 8]).unwrap();
        vm.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, [7, 8]);
        // The relay ends when the VM closes its socket, even while the client's input is open.
        drop(vm);
        relay.join().unwrap().unwrap();
        drop(to_input);
    }

    #[test]
    fn a_closed_output_is_an_error() {
        struct Closed;
        impl Write for Closed {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let (mut vm, relayed) = UnixStream::pair().unwrap();
        let (input, _to_input) = io::pipe().unwrap();
        vm.write_all(&[1, 1]).unwrap();
        assert!(relay_pipes(relayed, input, Closed).is_err());
    }

    #[test]
    fn a_client_that_stops_reading_is_disconnected() {
        let (_dir, vm, display) = run("vnc-stalled");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        accepted
            .set_write_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let (done, ended) = mpsc::channel();
        std::thread::spawn(move || done.send(relay(&display, &accepted)));
        let (mut served, _) = vm.accept().unwrap();
        served.set_write_timeout(Some(LIMIT)).unwrap();
        // Fill the TCP buffers so the relay's next write blocks and times out.
        let sent = std::iter::repeat_with(|| served.write_all(&[0; 1 << 16]))
            .find_map(Result::err)
            .unwrap();
        assert!(is_disconnect(&sent), "{sent}");
        let err = ended.recv_timeout(LIMIT).unwrap().unwrap_err().to_string();
        assert!(err.contains("stopped reading"), "{err}");
    }

    #[test]
    fn a_vm_that_disconnects_ends_the_clients_connection() {
        let (_dir, vm, display) = run("vnc-disconnect");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client.set_read_timeout(Some(LIMIT)).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        let (done, ended) = mpsc::channel();
        std::thread::spawn(move || done.send(relay(&display, &accepted).is_ok()));
        let (mut served, _) = vm.accept().unwrap();
        served.write_all(&[3]).unwrap();
        let mut byte = [0];
        client.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [3]);
        // The client keeps its write half open.
        drop(served);
        assert!(ended.recv_timeout(LIMIT).unwrap());
        assert_eq!(client.read(&mut byte).unwrap(), 0);
    }

    #[test]
    fn the_listener_limits_its_clients_and_ends_with_the_run() {
        let (_dir, vm, display) = run("vnc-limit");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let running = Arc::new(AtomicBool::new(true));
        let (done, ended) = mpsc::channel();
        let still = running.clone();
        std::thread::spawn(move || {
            done.send(serve(&display, &listener, || still.load(Ordering::SeqCst)).is_ok())
        });
        let mut clients = Vec::new();
        for _ in 0..MAX_CLIENTS {
            clients.push((TcpStream::connect(addr).unwrap(), vm.accept().unwrap()));
        }
        let mut refused = TcpStream::connect(addr).unwrap();
        refused.set_read_timeout(Some(LIMIT)).unwrap();
        assert_eq!(refused.read(&mut [0]).unwrap(), 0);
        running.store(false, Ordering::SeqCst);
        assert!(ended.recv_timeout(LIMIT).unwrap());
        drop(clients);
    }
}
