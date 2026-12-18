//! `vk vnc` relays a UEFI display to stdin and stdout or a local TCP port. Clients can
//! connect locally or through `ssh -L`. The VMM serves RFB 3.8 without authentication on
//! `vnc.sock`. The private run directory restricts socket access to its owner.

use std::io::{self, IsTerminal, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

/// Return the path to `vnc.sock` if it exists in the VM or service run directory.
pub fn socket(dir: &Path) -> Result<PathBuf> {
    let socket = dir.join(vk_vmm::display::VNC_SOCKET);
    if !socket.exists() {
        bail!(
            "{} has no display: set `x-virtkit.display: true` on its compose service, or \
             `\"display\": true` in its bundle's vm.json, and restart it",
            dir.display()
        );
    }
    Ok(socket)
}

/// Copy until EOF or an error, flush the output and call `end`.
fn pump(mut from: impl Read, mut to: impl Write, end: impl FnOnce()) {
    let _ = io::copy(&mut from, &mut to);
    let _ = to.flush();
    end();
}

/// Relay one TCP connection to `socket`. Each direction closes its write half
/// independently. Wait for both copies to finish.
fn relay(socket: &Path, client: TcpStream) -> Result<()> {
    let vm = vk_core::unixpath::connect(socket)
        .with_context(|| format!("connecting to {}", socket.display()))?;
    client.set_nodelay(true)?;
    let (vm_in, client_out) = (vm.try_clone()?, client.try_clone()?);
    let down = std::thread::spawn(move || {
        pump(vm_in, &client_out, || {
            let _ = client_out.shutdown(Shutdown::Write);
        });
    });
    pump(&client, &vm, || {
        let _ = vm.shutdown(Shutdown::Write);
    });
    let _ = down.join();
    Ok(())
}

/// Serve the display at `socket` on `addr`, a TCP address on this host, until killed.
pub fn listen(socket: &Path, addr: &str) -> Result<()> {
    let listener = TcpListener::bind(addr).with_context(|| format!("listening on {addr}"))?;
    eprintln!(
        "virtkit: VNC of {} on {}",
        socket.display(),
        listener.local_addr()?
    );
    for client in listener.incoming() {
        let client = client.context("accepting a VNC client")?;
        let socket = socket.to_path_buf();
        std::thread::spawn(move || {
            if let Err(e) = relay(&socket, client) {
                eprintln!("virtkit: {e:#}");
            }
        });
    }
    Ok(())
}

/// Relay `socket` over stdin and stdout for a VNC client that runs a command such as
/// `ssh host vk vnc REF`. Refuse to write VNC data to a terminal.
pub fn stdio(socket: &Path) -> Result<()> {
    if io::stdout().is_terminal() {
        bail!(
            "vk vnc speaks VNC on stdout: give a VNC client `--listen PORT`, or run it from one \
             (`ssh HOST vk vnc REF`)"
        );
    }
    let vm: UnixStream = vk_core::unixpath::connect(socket)
        .with_context(|| format!("connecting to {}", socket.display()))?;
    let vm_in = vm.try_clone()?;
    std::thread::spawn(move || {
        pump(vm_in, io::stdout().lock(), || {});
        // Exit when the VM's output ends, even if stdin is still open.
        std::process::exit(0);
    });
    pump(io::stdin().lock(), &vm, || {
        let _ = vm.shutdown(Shutdown::Write);
    });
    // After EOF on stdin, wait for the VM's output thread to exit the process.
    loop {
        std::thread::park();
    }
}
