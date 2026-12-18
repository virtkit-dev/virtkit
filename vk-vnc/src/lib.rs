//! An RFB 3.8 (VNC) server for a VM's display. The server runs in the VMM process.
//!
//! [`Server`] reads the guest framebuffer through [`Screen`] and forwards each client's
//! keyboard and pointer events to [`Input`]. Anyone who can reach the socket can use the
//! console without authentication.
//!
//! Clients can request Raw, ZRLE or Tight encoding. If a client specifies a quality
//! level, Tight can use JPEG for rectangles with more than 256 colours. DesktopSize
//! and ExtendedDesktopSize report changes in the guest's screen resolution. QEMU
//! extended key events carry scancodes so the guest can apply its keyboard layout.
//! The server also supports TigerVNC fences and continuous updates.

mod capture;
mod client;
mod encode;
mod frame;
mod input;
mod keymap;
mod pixel;
mod server;

pub use capture::{Screen, ScreenMode};
pub use input::Input;
pub use server::Server;

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
pub(crate) mod tests {
    use std::time::{Duration, Instant};

    use crate::pixel::PixelFormat;

    /// Fails a stalled test. No test waits this long when it passes.
    pub(crate) const DEADLINE: Duration = Duration::from_secs(60);

    pub(crate) fn wait_until(condition: impl Fn() -> bool) {
        let started = Instant::now();
        while !condition() {
            assert!(started.elapsed() < DEADLINE, "the condition is still false");
            std::thread::yield_now();
        }
    }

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
