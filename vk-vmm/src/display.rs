//! The boot child serves libkrun's bochs-display over VNC on a Unix socket in the run
//! directory and forwards client input to the USB keyboard and tablet ([`serve`]).

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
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
    /// Where they connect over TCP ([`Display::listen`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<SocketAddr>,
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
        let (w, h) = s
            .split_once('x')
            .context("a resolution is WIDTHxHEIGHT, e.g. 1920x1080")?;
        let parse = |v: &str| {
            v.parse::<u32>()
                .with_context(|| format!("{s:?}: {v:?} is not a number of pixels"))
        };
        let display = Display {
            width: parse(w)?,
            height: parse(h)?,
            listen: None,
        };
        check_resolution(display.width, display.height)?;
        Ok(display)
    }
}

/// Check that the display supports the requested dimensions.
pub fn check_resolution(width: u32, height: u32) -> Result<()> {
    if krun::DisplayDevice::framebuffer_size(width, height).is_none() {
        anyhow::bail!(
            "{width}x{height}: a display is at least 640x480 and at most {0}x{0}",
            krun::DisplayDevice::MAX_DIMENSION
        );
    }
    Ok(())
}

/// The address of `[ADDR:]PORT`: 127.0.0.1 without ADDR.
pub fn parse_listen(s: &str) -> Result<SocketAddr> {
    let addr = match s.parse::<u16>() {
        Ok(port) => Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)),
        Err(_) => s.parse::<SocketAddr>(),
    };
    match addr {
        Ok(addr) if addr.port() != 0 => Ok(addr),
        _ => anyhow::bail!(
            "expected a port such as 5901, or an IP address and a port such as 10.0.0.5:5901, \
             got {s:?}"
        ),
    }
}

/// Probe `addr` before starting the VM. A bind failure in [`serve`] ends the boot child.
pub fn check_listen(addr: SocketAddr) -> Result<()> {
    TcpListener::bind(addr)
        .map(drop)
        .with_context(|| format!("x-virtkit.display.listen: serving the display on {addr}"))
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

/// Remove a stale display socket at `path` and leave other file types alone.
pub fn remove_stale_socket(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(found) if found.file_type().is_socket() => std::fs::remove_file(path)
            .with_context(|| format!("removing the stale {}", path.display())),
        _ => Ok(()),
    }
}

/// Replace any stale socket and serve `display` there and on the optional TCP address.
/// Forward client events to `input`. The server threads live for the process's lifetime.
pub fn serve(
    display: DisplayHandle,
    input: UsbInput,
    spec: &DisplaySpec,
    name: &str,
) -> Result<()> {
    let socket = &spec.socket;
    let tcp = spec
        .listen
        .map(|addr| {
            TcpListener::bind(addr).with_context(|| format!("serving the display on {addr}"))
        })
        .transpose()?;
    remove_stale_socket(socket)?;
    let listener = vk_core::unixpath::bind(socket)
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
        let taken = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = taken.local_addr().unwrap();
        let err = format!("{:#}", check_listen(addr).unwrap_err());
        assert!(err.contains(&addr.to_string()), "{err}");
        check_listen("127.0.0.1:0".parse().unwrap()).unwrap();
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
        remove_stale_socket(&path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"mine");
    }
}
