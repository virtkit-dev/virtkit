//! Copy the guest screen into the server's frame, reading only rows that may have changed.

use std::num::NonZeroUsize;
use std::sync::{PoisonError, RwLock};
use std::time::Instant;

use crate::frame::{Frame, TILE, TileSet};

/// [`Screen::written`] reports changes in 4 KiB pages of video memory.
const PAGE: usize = 4096;

/// The display dimensions, pixel format and framebuffer layout selected by the guest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScreenMode {
    pub width: u32,
    pub height: u32,
    /// Bytes from one line to the next.
    pub stride: u32,
    /// 2 (RGB565) or 4 (XRGB8888).
    pub bytes_per_pixel: u32,
    /// Where the picture starts in video memory.
    pub offset: u64,
    /// XRGB8888 stored big-endian.
    pub big_endian: bool,
}

/// Read the guest display.
pub trait Screen: Send + Sync {
    /// Return the current display mode, or None when the display is off.
    fn mode(&self) -> Option<ScreenMode>;
    /// Copy video memory starting at `offset` into `out` and return the number of bytes copied.
    fn read(&self, offset: usize, out: &mut [u8]) -> usize;
    /// Report the 4 KiB pages written since the last call. Page `n` sets bit `n % 64` in
    /// `pages[n / 64]`. Return false if the caller must assume every page changed.
    fn written(&self, pages: &mut Vec<u64>) -> bool;
}

/// Where the rows of a display mode are in video memory, in bytes.
#[derive(Clone, Copy)]
struct Rows {
    start: usize,
    stride: NonZeroUsize,
    /// The length of a row's pixels.
    len: usize,
    end: usize,
}

impl Rows {
    /// Return None for a mode that RFB cannot represent or whose layout is invalid.
    fn new(mode: &ScreenMode) -> Option<Rows> {
        let dimensions = 1..=u32::from(u16::MAX);
        if !dimensions.contains(&mode.width)
            || !dimensions.contains(&mode.height)
            || !matches!(mode.bytes_per_pixel, 2 | 4)
        {
            return None;
        }
        let len = mode.width.checked_mul(mode.bytes_per_pixel)? as usize;
        let stride = NonZeroUsize::new(mode.stride as usize).filter(|s| s.get() >= len)?;
        let start = usize::try_from(mode.offset).ok()?;
        let size = stride.get().checked_mul(mode.height as usize)?;
        Some(Rows {
            start,
            stride,
            len,
            end: start.checked_add(size)?,
        })
    }

    /// The offset of row `y`.
    fn at(&self, y: u32) -> usize {
        self.start
            .saturating_add(self.stride.get().saturating_mul(y as usize))
    }
}

/// What a capture changed in the frame.
pub enum Change {
    /// The entire frame may have changed, including its dimensions.
    All,
    Tiles(TileSet),
}

#[derive(Default)]
pub struct Capture {
    /// When the last capture started.
    pub started: Option<Instant>,
    mode: Option<ScreenMode>,
    pages: Vec<u64>,
    line: Vec<u8>,
    pixels: Vec<u32>,
}

impl Capture {
    /// Read row `y` of the screen into `self.pixels` as `0x00RRGGBB`.
    fn read_row(&mut self, screen: &dyn Screen, mode: &ScreenMode, rows: &Rows, y: u32) {
        self.line.resize(rows.len, 0);
        let read = screen.read(rows.at(y), &mut self.line);
        if let Some(missing) = self.line.get_mut(read..) {
            missing.fill(0);
        }
        self.pixels.clear();
        if mode.bytes_per_pixel == 2 {
            self.pixels
                .extend(self.line.as_chunks::<2>().0.iter().map(|p| {
                    let v = u32::from(u16::from_le_bytes(*p));
                    let (r, g, b) = ((v >> 11) & 0x1f, (v >> 5) & 0x3f, v & 0x1f);
                    ((r << 3 | r >> 2) << 16) | ((g << 2 | g >> 4) << 8) | (b << 3 | b >> 2)
                }));
        } else if mode.big_endian {
            self.pixels.extend(
                self.line
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|[_, r, g, b]| u32::from_be_bytes([0, *r, *g, *b])),
            );
        } else {
            self.pixels.extend(
                self.line
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|[b, g, r, _]| u32::from_le_bytes([*b, *g, *r, 0])),
            );
        }
    }

    /// Return the screen rows that overlap modified video memory pages.
    fn written_rows(&mut self, screen: &dyn Screen, mode: &ScreenMode, rows: &Rows) -> Vec<bool> {
        let height = mode.height as usize;
        if !screen.written(&mut self.pages) {
            return vec![true; height];
        }
        let mut written = vec![false; height];
        for (index, &word) in self.pages.iter().enumerate() {
            let mut bits = word;
            while bits != 0 {
                let page = index
                    .saturating_mul(64)
                    .saturating_add(bits.trailing_zeros() as usize);
                // Clear the lowest bit that is set.
                bits &= bits.wrapping_sub(1);
                let from = page.saturating_mul(PAGE).max(rows.start);
                let last = page.saturating_mul(PAGE).saturating_add(PAGE).min(rows.end);
                if from >= last {
                    continue;
                }
                let row = |offset: usize| offset.saturating_sub(rows.start) / rows.stride;
                let touched = row(from)..=row(last.saturating_sub(1));
                if let Some(touched) = written.get_mut(touched) {
                    touched.fill(true);
                }
            }
        }
        written
    }

    /// Update `frame` from `screen`. If nothing changed or the display is off, return
    /// `None` and leave the last picture on the clients' screens.
    pub fn capture(&mut self, screen: &dyn Screen, frame: &RwLock<Frame>) -> Option<Change> {
        let mode = screen.mode()?;
        let rows = Rows::new(&mode)?;
        if self.mode != Some(mode) {
            self.mode = Some(mode);
            // Clear the dirty log before reading the whole frame so later writes are tracked.
            // This capture reads every row, so the reported pages do not matter.
            screen.written(&mut self.pages);
            let mut new = Frame::new(mode.width, mode.height);
            for y in 0..mode.height {
                self.read_row(screen, &mode, &rows, y);
                for (new, pixel) in new.row_mut(y).iter_mut().zip(&self.pixels) {
                    *new = *pixel;
                }
            }
            *frame.write().unwrap_or_else(PoisonError::into_inner) = new;
            return Some(Change::All);
        }
        let written = self.written_rows(screen, &mode, &rows);
        let mut changed = TileSet::new(mode.width, mode.height);
        let mut any = false;
        let mut frame = frame.write().unwrap_or_else(PoisonError::into_inner);
        for (y, _) in (0..mode.height).zip(&written).filter(|(_, w)| **w) {
            self.read_row(screen, &mode, &rows, y);
            for (column, (new, old)) in (0..).zip(
                self.pixels
                    .chunks(TILE as usize)
                    .zip(frame.row_mut(y).chunks_mut(TILE as usize)),
            ) {
                if new != old {
                    old.copy_from_slice(new);
                    changed.set(column, y / TILE);
                    any = true;
                }
            }
        }
        any.then_some(Change::Tiles(changed))
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::frame::Rect;
    use crate::server::lock;

    /// A test framebuffer. The test records which pages each draw operation modifies.
    pub(crate) struct FakeScreen {
        memory: Mutex<Vec<u8>>,
        mode: Mutex<Option<ScreenMode>>,
        written: Mutex<Vec<u64>>,
        /// Whether [`Screen::written`] can tell which pages changed.
        tracked: AtomicBool,
    }

    impl FakeScreen {
        /// A tightly packed little-endian XRGB8888 screen at the start of video memory.
        pub(crate) fn new(width: u32, height: u32) -> Arc<FakeScreen> {
            let screen = Arc::new(FakeScreen {
                memory: Mutex::new(vec![0; 16 << 20]),
                mode: Mutex::new(None),
                written: Mutex::new(Vec::new()),
                tracked: AtomicBool::new(true),
            });
            screen.resize(width, height);
            screen
        }

        pub(crate) fn resize(&self, width: u32, height: u32) {
            self.set_mode(Some(ScreenMode {
                width,
                height,
                stride: width * 4,
                bytes_per_pixel: 4,
                offset: 0,
                big_endian: false,
            }));
        }

        pub(crate) fn set_mode(&self, mode: Option<ScreenMode>) {
            *lock(&self.mode) = mode;
        }

        /// Fill a rectangle with `rgb` in the current pixel format.
        pub(crate) fn draw(&self, x: u32, y: u32, w: u32, h: u32, rgb: u32) {
            let mode = lock(&self.mode).unwrap();
            let bytes = match (mode.bytes_per_pixel, mode.big_endian) {
                (2, _) => {
                    let (r, g, b) = ((rgb >> 19) & 0x1f, (rgb >> 10) & 0x3f, (rgb >> 3) & 0x1f);
                    ((r << 11 | g << 5 | b) as u16).to_le_bytes().to_vec()
                }
                (_, true) => rgb.to_be_bytes().to_vec(),
                (_, false) => rgb.to_le_bytes().to_vec(),
            };
            let mut memory = lock(&self.memory);
            let mut written = lock(&self.written);
            for py in y..y + h {
                for px in x..x + w {
                    let at = mode.offset as usize
                        + (py * mode.stride + px * mode.bytes_per_pixel) as usize;
                    memory[at..at + bytes.len()].copy_from_slice(&bytes);
                    let page = at / PAGE;
                    if written.len() <= page / 64 {
                        written.resize(page / 64 + 1, 0);
                    }
                    written[page / 64] |= 1 << (page % 64);
                }
            }
        }

        /// The pixels of a screen in the layout of [`FakeScreen::resize`].
        pub(crate) fn pixels(&self) -> Vec<u32> {
            let mode = self.mode().unwrap();
            let memory = lock(&self.memory);
            let len = (mode.stride * mode.height) as usize;
            memory[..len]
                .as_chunks::<4>()
                .0
                .iter()
                .map(|p| u32::from_le_bytes([p[0], p[1], p[2], 0]))
                .collect()
        }
    }

    impl Screen for FakeScreen {
        fn mode(&self) -> Option<ScreenMode> {
            *lock(&self.mode)
        }

        fn read(&self, offset: usize, out: &mut [u8]) -> usize {
            let memory = lock(&self.memory);
            let len = out.len().min(memory.len() - offset);
            out[..len].copy_from_slice(&memory[offset..offset + len]);
            len
        }

        fn written(&self, pages: &mut Vec<u64>) -> bool {
            *pages = std::mem::take(&mut *lock(&self.written));
            self.tracked.load(Ordering::Relaxed)
        }
    }

    /// Rows of 1000 pixels, so that pages and rows do not start at the same offsets.
    const MODE: ScreenMode = ScreenMode {
        width: 1000,
        height: 100,
        stride: 4000,
        bytes_per_pixel: 4,
        offset: 0,
        big_endian: false,
    };

    /// Capture a screen in `mode` twice to check that an unchanged screen produces no update.
    /// Draw a rectangle, then verify the changed tiles and pixels.
    fn check(mode: ScreenMode, tracked: bool) {
        let screen = FakeScreen::new(64, 64);
        screen.tracked.store(tracked, Ordering::Relaxed);
        screen.set_mode(Some(mode));
        screen.draw(0, 0, mode.width, mode.height, 0x00_10_20_30);
        let frame = RwLock::new(Frame::new(64, 64));
        let mut capture = Capture::default();
        let first = capture.capture(&*screen, &frame);
        assert!(matches!(first, Some(Change::All)));
        assert!(capture.capture(&*screen, &frame).is_none());
        // The rectangle colour survives conversion to RGB565 and back without rounding.
        screen.draw(130, 70, 3, 2, 0x00_ff_00_84);
        let Some(Change::Tiles(mut tiles)) = capture.capture(&*screen, &frame) else {
            panic!("the capture after drawing found no changed tiles");
        };
        let all = Rect::new(0, 0, mode.width, mode.height);
        assert_eq!(
            tiles.take(all, usize::MAX),
            [Rect::new(128, 64, 64, mode.height - 64)]
        );
        let frame = frame.read().unwrap();
        let background = if mode.bytes_per_pixel == 2 {
            0x00_10_20_31
        } else {
            0x00_10_20_30
        };
        for y in 0..mode.height {
            for x in 0..mode.width {
                let drawn = (130..133).contains(&x) && (70..72).contains(&y);
                let expected = if drawn { 0x00_ff_00_84 } else { background };
                assert_eq!(frame.row(y)[x as usize], expected, "pixel {x},{y}");
            }
        }
    }

    #[test]
    fn captures_follow_the_pixel_format_and_layout() {
        check(MODE, true);
        check(MODE, false);
        check(
            ScreenMode {
                big_endian: true,
                ..MODE
            },
            true,
        );
        check(
            ScreenMode {
                bytes_per_pixel: 2,
                stride: 2000,
                ..MODE
            },
            true,
        );
        // Padding after each row, and a picture that starts inside a page.
        check(
            ScreenMode {
                stride: 4444,
                offset: 5000,
                ..MODE
            },
            true,
        );
    }

    #[test]
    fn written_pages_map_to_the_rows_they_overlap() {
        let rows_of = |mode: ScreenMode, pages: Vec<u64>| -> Vec<usize> {
            let screen = FakeScreen::new(64, 64);
            *lock(&screen.written) = pages;
            let rows = Rows::new(&mode).unwrap();
            let written = Capture::default().written_rows(&*screen, &mode, &rows);
            (0..written.len()).filter(|y| written[*y]).collect()
        };
        let aligned = ScreenMode {
            width: 1024,
            height: 16,
            stride: 4096,
            ..MODE
        };
        assert_eq!(rows_of(aligned, vec![0b10_1000]), [3, 5]);
        // Page 1 holds bytes 4096 to 8191. Rows are 1000 bytes long and start at byte 5000.
        let small = ScreenMode {
            width: 250,
            height: 10,
            stride: 1000,
            offset: 5000,
            ..MODE
        };
        assert_eq!(rows_of(small, vec![0b10]), [0, 1, 2, 3]);
        assert_eq!(rows_of(small, vec![0b100]), [3, 4, 5, 6, 7]);
        // Pages before and after the picture.
        assert!(rows_of(small, vec![0b1_0001, 1]).is_empty());
    }

    #[test]
    fn invalid_modes_are_treated_as_a_display_that_is_off() {
        let screen = FakeScreen::new(64, 64);
        let frame = RwLock::new(Frame::new(640, 480));
        for mode in [
            None,
            Some(ScreenMode { width: 0, ..MODE }),
            Some(ScreenMode { height: 0, ..MODE }),
            Some(ScreenMode {
                height: 0x1_0000,
                ..MODE
            }),
            Some(ScreenMode { stride: 0, ..MODE }),
            Some(ScreenMode {
                stride: 3999,
                ..MODE
            }),
            Some(ScreenMode {
                bytes_per_pixel: 3,
                ..MODE
            }),
            Some(ScreenMode {
                offset: u64::MAX,
                ..MODE
            }),
        ] {
            screen.set_mode(mode);
            assert!(Capture::default().capture(&*screen, &frame).is_none());
            assert_eq!(frame.read().unwrap().width, 640);
        }
    }
}
