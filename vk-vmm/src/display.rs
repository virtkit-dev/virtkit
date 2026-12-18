//! The boot child serves libkrun's bochs-display over VNC on a Unix socket in the run
//! directory and forwards client input to the USB keyboard and tablet ([`serve`]).

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use krun::{DisplayHandle, UsbInput};

/// VNC socket in the run directory for console clients such as vk-nas and relays like `vk vnc`.
pub const VNC_SOCKET: &str = "vnc.sock";

/// A display in a [`crate::vmm::VmSpec`].
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct DisplaySpec {
    /// The resolution the display's EDID prefers.
    pub width: u32,
    pub height: u32,
    /// Where VNC clients connect.
    pub socket: PathBuf,
    /// The listening TCP socket for [`Display::listen`]. The VMM inherits this descriptor
    /// ([`crate::vmm::VmSpec::pass_fds`]) and keeps it across guest resets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_fd: Option<RawFd>,
}

/// Use OVMF's default resolution when none is specified.
pub const DEFAULT_RESOLUTION: Display = Display {
    width: 1280,
    height: 800,
    listen: None,
};

/// A machine's display.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Display {
    /// The resolution the firmware sets.
    pub width: u32,
    pub height: u32,
    /// Optional TCP address for passwordless VNC (compose `x-virtkit.display.listen`).
    pub listen: Option<SocketAddr>,
}

impl std::str::FromStr for Display {
    type Err = anyhow::Error;

    /// Parse and validate `WIDTHxHEIGHT`.
    fn from_str(s: &str) -> Result<Display> {
        let size = s
            .split_once('x')
            .and_then(|(w, h)| Some((w.parse().ok()?, h.parse().ok()?)));
        let Some((width, height)) = size else {
            anyhow::bail!(
                "invalid resolution {s:?}: use integer pixel dimensions in WIDTHxHEIGHT format, \
                 for example 1920x1080"
            );
        };
        check_resolution(width, height)?;
        Ok(Display {
            width,
            height,
            listen: None,
        })
    }
}

/// Check that the display supports the requested dimensions.
pub fn check_resolution(width: u32, height: u32) -> Result<()> {
    if krun::DisplayDevice::framebuffer_size(width, height).is_none() {
        anyhow::bail!(
            "unsupported resolution {width}x{height}: choose a width from 640 to {0} and a height \
             from 480 to {0}",
            krun::DisplayDevice::MAX_DIMENSION
        );
    }
    Ok(())
}

/// Parse `[ADDR:]PORT`. A port alone selects 127.0.0.1.
pub fn parse_listen(s: &str) -> Result<SocketAddr> {
    let addr = match s.parse::<u16>() {
        Ok(port) => Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)),
        Err(_) => s.parse::<SocketAddr>(),
    };
    match addr {
        Ok(addr) if addr.port() != 0 => Ok(addr),
        _ => anyhow::bail!(
            "invalid VNC address {s:?}: use a port from 1 to 65535, optionally preceded by an IP \
             address, as in 10.0.0.5:5901"
        ),
    }
}

/// Bind the VNC listener before the VM starts. If the address is already in use, the VM must
/// not start. Keep the listener open until the VMM has inherited it
/// ([`DisplaySpec::listen_fd`]).
pub fn bind_listener(addr: SocketAddr) -> Result<TcpListener> {
    TcpListener::bind(addr).with_context(|| {
        format!(
            "cannot listen for VNC connections on {addr}: check that the address belongs to this \
             host and that the port is available"
        )
    })
}

/// Whether two listeners on `a` and `b` conflict under Linux's default socket settings.
/// `0.0.0.0` covers all IPv4 addresses. `::` covers all IPv4 and IPv6 addresses.
pub fn listens_conflict(a: SocketAddr, b: SocketAddr) -> bool {
    let (x, y) = (a.ip().to_canonical(), b.ip().to_canonical());
    let covers = |wide: IpAddr, other: IpAddr| match wide {
        IpAddr::V4(v4) => v4.is_unspecified() && other.is_ipv4(),
        IpAddr::V6(v6) => v6.is_unspecified(),
    };
    a.port() == b.port() && (x == y || covers(x, y) || covers(y, x))
}

/// A copy of the TCP listener that this process inherited as descriptor `fd`.
fn inherited_listener(fd: RawFd) -> Result<TcpListener> {
    // SAFETY: F_DUPFD_CLOEXEC accepts any number and returns a new descriptor or -1.
    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if copy < 0 {
        return Err(std::io::Error::last_os_error()).context("duplicating the VNC listener");
    }
    // SAFETY: `fcntl` just returned `copy`, and nothing else owns it.
    let listener = TcpListener::from(unsafe { OwnedFd::from_raw_fd(copy) });
    listener
        .local_addr()
        .context("the inherited VNC listener is not a TCP socket")?;
    Ok(listener)
}

struct Screen(DisplayHandle);

impl vk_vnc::Screen for Screen {
    fn mode(&self) -> Option<vk_vnc::ScreenMode> {
        self.0.mode().map(|m| vk_vnc::ScreenMode {
            width: m.width,
            height: m.height,
            stride: m.stride,
            bytes_per_pixel: m.bytes_per_pixel,
            offset: m.offset,
            big_endian: m.big_endian,
        })
    }

    fn read(&self, offset: usize, out: &mut [u8]) -> usize {
        self.0.read(offset, out)
    }

    fn written(&self, pages: &mut Vec<u64>) -> bool {
        self.0.written(pages)
    }
}

struct Input(UsbInput);

impl vk_vnc::Input for Input {
    fn key(&self, usage: u8, down: bool) {
        self.0.keyboard.key(usage, down);
    }

    fn pointer(&self, x: u16, y: u16, buttons: u8, wheel: i8) {
        self.0.tablet.pointer(x, y, buttons, wheel);
    }
}

/// Return `true` for a socket and `false` for a missing path.
/// Reject any other file type, including a symlink.
fn is_socket(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(found) if found.file_type().is_socket() => Ok(true),
        Ok(_) => anyhow::bail!(
            "{} is not a socket: move it away, since vk serves VNC at this path",
            path.display()
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("inspecting {}", path.display())),
    }
}

/// Remove a stale display socket at `path` if present. Reject other file types.
pub fn remove_stale_socket(path: &Path) -> Result<()> {
    if is_socket(path)? {
        std::fs::remove_file(path)
            .with_context(|| format!("removing the stale {}", path.display()))?;
    }
    Ok(())
}

/// Serve `display` on the Unix socket and any inherited TCP listener.
/// Replace a stale socket from an earlier boot. Forward client events to `input`.
/// The server threads run for the lifetime of the process.
pub fn serve(
    display: DisplayHandle,
    input: UsbInput,
    spec: &DisplaySpec,
    name: &str,
) -> Result<()> {
    let socket = &spec.socket;
    let tcp = spec.listen_fd.map(inherited_listener).transpose()?;
    is_socket(socket)?;
    let listener = vk_fs::bind_private_any_length(socket)
        .with_context(|| format!("binding the VNC socket {}", socket.display()))?;
    let server = vk_vnc::Server::start(Arc::new(Screen(display)), Arc::new(Input(input)), name)
        .context("starting the VNC server")?;
    server
        .listen(listener)
        .context("starting the VNC listener")?;
    if let Some(tcp) = tcp {
        server
            .listen_tcp(tcp)
            .context("starting the VNC listener")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_taken_address_is_refused() {
        let held = bind_listener("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = held.local_addr().unwrap();
        let err = format!("{:#}", bind_listener(addr).unwrap_err());
        assert!(err.contains(&addr.to_string()), "{err}");
    }

    #[test]
    fn only_a_tcp_socket_is_inherited_as_the_listener() {
        use std::os::fd::AsRawFd;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let inherited = inherited_listener(listener.as_raw_fd()).unwrap();
        assert_eq!(
            inherited.local_addr().unwrap(),
            listener.local_addr().unwrap()
        );
        let file = std::fs::File::open("/dev/null").unwrap();
        inherited_listener(file.as_raw_fd()).unwrap_err();
        inherited_listener(-1).unwrap_err();
    }

    #[test]
    fn a_wildcard_conflicts_with_the_addresses_it_covers() {
        let conflict = |a: &str, b: &str| {
            let (a, b) = (a.parse().unwrap(), b.parse().unwrap());
            assert_eq!(listens_conflict(a, b), listens_conflict(b, a));
            listens_conflict(a, b)
        };
        for (a, b) in [
            ("127.0.0.1:5901", "127.0.0.1:5901"),
            ("0.0.0.0:5901", "127.0.0.1:5901"),
            ("[::]:5901", "127.0.0.1:5901"),
            ("[::]:5901", "0.0.0.0:5901"),
            ("[::]:5901", "[::1]:5901"),
            ("[::ffff:127.0.0.1]:5901", "127.0.0.1:5901"),
        ] {
            assert!(conflict(a, b), "{a} and {b}");
        }
        for (a, b) in [
            ("127.0.0.1:5901", "127.0.0.1:5902"),
            ("127.0.0.1:5901", "127.0.0.2:5901"),
            ("0.0.0.0:5901", "[::1]:5901"),
            ("127.0.0.1:5901", "[::1]:5901"),
        ] {
            assert!(!conflict(a, b), "{a} and {b}");
        }
    }

    #[test]
    fn only_a_socket_is_removed_as_stale() {
        let dir = vk_testtmp::Scratch::dir("vnc-stale");
        let path = dir.join(VNC_SOCKET);
        remove_stale_socket(&path).unwrap();
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        remove_stale_socket(&path).unwrap();
        assert!(!path.exists());
        std::fs::write(&path, "mine").unwrap();
        let err = remove_stale_socket(&path).unwrap_err().to_string();
        assert!(err.contains("is not a socket"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), b"mine");
        // Leave both the symlink and its target socket intact.
        std::fs::remove_file(&path).unwrap();
        let other = dir.join("other.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&other).unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
        remove_stale_socket(&path).unwrap_err();
        assert!(path.is_symlink() && other.exists());
    }
}
