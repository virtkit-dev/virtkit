//! An RFB 3.8 (VNC) server for a VM's display, run in its VMM process.
//!
//! [`Server`] reads the guest framebuffer through [`Screen`] and forwards each client's
//! keyboard and pointer events to [`Input`]. Anyone who can reach the socket can use the
//! console without authentication.
//!
//! Clients can request Raw, ZRLE or Tight encoding. With a quality level, Tight can use
//! JPEG for photo-like areas. DesktopSize and ExtendedDesktopSize let clients follow the
//! guest's resolution. QEMU extended key events carry scancodes so the guest can apply
//! its keyboard layout. The server also supports TigerVNC fences and continuous updates.

mod encode;
mod frame;
mod keymap;
mod pixel;
mod server;

pub use server::{Input, Screen, ScreenMode, Server};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) mod tests {
    use crate::pixel::PixelFormat;

    /// noVNC's pixel format: 32 bits, depth 24, little-endian, red in the low byte.
    pub(crate) const NOVNC: PixelFormat = PixelFormat {
        bits_per_pixel: 32,
        depth: 24,
        big_endian: false,
        red_max: 255,
        green_max: 255,
        blue_max: 255,
        red_shift: 0,
        green_shift: 8,
        blue_shift: 16,
    };
}
