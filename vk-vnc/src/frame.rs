//! The server's screen buffer and the 64x64 tiles each client still needs.

use std::ops::Range;

/// ZRLE tile width and height in pixels.
pub const TILE: u32 = 64;
/// Maximum number of adjacent tiles in one update rectangle.
pub const MAX_RUN: u32 = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl Rect {
    pub fn new(x: u32, y: u32, w: u32, h: u32) -> Rect {
        Rect { x, y, w, h }
    }

    /// The first column to the right of the rectangle.
    pub fn right(&self) -> u32 {
        self.x.saturating_add(self.w)
    }

    /// The first row below the rectangle.
    pub fn bottom(&self) -> u32 {
        self.y.saturating_add(self.h)
    }

    /// The part of `self` inside `width` x `height`.
    pub fn clip(self, width: u32, height: u32) -> Rect {
        let x = self.x.min(width);
        let y = self.y.min(height);
        Rect {
            x,
            y,
            w: self.w.min(width.saturating_sub(x)),
            h: self.h.min(height.saturating_sub(y)),
        }
    }

    /// The smallest rectangle that contains both `self` and `other`.
    pub fn union(self, other: Rect) -> Rect {
        let x = self.x.min(other.x);
        let y = self.y.min(other.y);
        Rect {
            x,
            y,
            w: self.right().max(other.right()).saturating_sub(x),
            h: self.bottom().max(other.bottom()).saturating_sub(y),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.w == 0 || self.h == 0
    }

    /// The columns and rows of the tiles that a non-empty rectangle overlaps.
    fn tiles(&self) -> (Range<u32>, Range<u32>) {
        (
            self.x / TILE..self.right().div_ceil(TILE),
            self.y / TILE..self.bottom().div_ceil(TILE),
        )
    }
}

/// A screen copy: `0x00RRGGBB` pixels, row after row.
pub struct Frame {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u32>,
}

impl Frame {
    pub fn new(width: u32, height: u32) -> Frame {
        Frame {
            width,
            height,
            pixels: vec![0; (width as usize).saturating_mul(height as usize)],
        }
    }

    fn row_range(&self, y: u32) -> Range<usize> {
        let width = self.width as usize;
        let start = (y as usize).saturating_mul(width);
        start..start.saturating_add(width)
    }

    /// The pixels of row `y`. A row below the frame is empty.
    pub fn row(&self, y: u32) -> &[u32] {
        self.pixels.get(self.row_range(y)).unwrap_or(&[])
    }

    /// The pixels of row `y`. A row below the frame is empty.
    pub fn row_mut(&mut self, y: u32) -> &mut [u32] {
        let range = self.row_range(y);
        self.pixels.get_mut(range).unwrap_or(&mut [])
    }

    /// Copy the pixels of `rect`, row after row. Pixels outside the frame are black.
    pub fn copy(&self, rect: Rect) -> Vec<u32> {
        let width = rect.w as usize;
        let mut out = Vec::with_capacity(width.saturating_mul(rect.h as usize));
        for y in rect.y..rect.bottom() {
            let end = out.len().saturating_add(width);
            let row = self.row(y).get(rect.x as usize..).unwrap_or(&[]);
            out.extend_from_slice(row.get(..width).unwrap_or(row));
            out.resize(end, 0);
        }
        out
    }
}

/// The tiles of a `width` x `height` screen that changed.
#[derive(Clone, Debug)]
pub struct TileSet {
    width: u32,
    height: u32,
    columns: u32,
    rows: u32,
    tiles: Vec<bool>,
}

impl TileSet {
    pub fn new(width: u32, height: u32) -> TileSet {
        let columns = width.div_ceil(TILE);
        let rows = height.div_ceil(TILE);
        TileSet {
            width,
            height,
            columns,
            rows,
            tiles: vec![false; (columns as usize).saturating_mul(rows as usize)],
        }
    }

    pub fn full(width: u32, height: u32) -> TileSet {
        let mut set = TileSet::new(width, height);
        set.tiles.fill(true);
        set
    }

    fn index(&self, column: u32, row: u32) -> Option<usize> {
        (column < self.columns && row < self.rows).then(|| {
            (row as usize)
                .saturating_mul(self.columns as usize)
                .saturating_add(column as usize)
        })
    }

    fn put(&mut self, column: u32, row: u32, value: bool) {
        if let Some(index) = self.index(column, row)
            && let Some(tile) = self.tiles.get_mut(index)
        {
            *tile = value;
        }
    }

    pub fn set(&mut self, column: u32, row: u32) {
        self.put(column, row, true);
    }

    fn get(&self, column: u32, row: u32) -> bool {
        self.index(column, row)
            .and_then(|index| self.tiles.get(index))
            .is_some_and(|tile| *tile)
    }

    /// Mark every tile `rect` touches.
    pub fn mark(&mut self, rect: Rect) {
        let rect = rect.clip(self.width, self.height);
        if rect.is_empty() {
            return;
        }
        let (columns, rows) = rect.tiles();
        for row in rows {
            for column in columns.clone() {
                self.set(column, row);
            }
        }
    }

    /// Add the marked tiles from `other`. The sets may differ in size. Ignore tiles
    /// outside this set's bounds.
    pub fn merge(&mut self, other: &TileSet) {
        // A set without columns has no tiles, so its row length does not matter.
        let columns = self.columns.max(1) as usize;
        let other_columns = other.columns.max(1) as usize;
        for (row, changed) in self
            .tiles
            .chunks_mut(columns)
            .zip(other.tiles.chunks(other_columns))
        {
            for (tile, changed) in row.iter_mut().zip(changed) {
                *tile |= *changed;
            }
        }
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        !self.tiles.contains(&true)
    }

    /// Whether any marked tile overlaps `area`.
    pub fn touches(&self, area: Rect) -> bool {
        let area = area.clip(self.width, self.height);
        if area.is_empty() {
            return false;
        }
        let (columns, mut rows) = area.tiles();
        rows.any(|row| columns.clone().any(|column| self.get(column, row)))
    }

    /// Clear and return the marked tiles that intersect `area`, as at most `limit`
    /// rectangles. Tiles beyond the limit stay marked. Each rectangle spans at most
    /// [`MAX_RUN`] adjacent tiles in one row. Clip whole tiles only at the screen edges,
    /// even when they extend beyond `area`.
    pub fn take(&mut self, area: Rect, limit: usize) -> Vec<Rect> {
        let area = area.clip(self.width, self.height);
        let mut rects = Vec::new();
        if area.is_empty() {
            return rects;
        }
        let (columns, rows) = area.tiles();
        for row in rows {
            let mut column = columns.start;
            while column < columns.end {
                let start = column;
                let end = columns.end.min(start.saturating_add(MAX_RUN));
                while column < end && self.get(column, row) {
                    column = column.saturating_add(1);
                }
                if column == start {
                    column = column.saturating_add(1);
                    continue;
                }
                if rects.len() >= limit {
                    return rects;
                }
                for taken in start..column {
                    self.put(taken, row, false);
                }
                let run = Rect::new(
                    start.saturating_mul(TILE),
                    row.saturating_mul(TILE),
                    column.saturating_sub(start).saturating_mul(TILE),
                    TILE,
                );
                rects.push(run.clip(self.width, self.height));
            }
        }
        rects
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
mod tests {
    use super::*;

    #[test]
    fn marked_tiles_form_runs_clipped_to_the_screen_edges() {
        let mut set = TileSet::new(1000, 200);
        set.mark(Rect::new(10, 10, 100, 5));
        set.mark(Rect::new(900, 150, 200, 200));
        assert!(set.touches(Rect::new(0, 0, 64, 64)));
        assert!(!set.touches(Rect::new(200, 0, 64, 64)));
        let rects = set.take(Rect::new(0, 0, 1000, 200), usize::MAX);
        assert_eq!(
            rects,
            [
                Rect::new(0, 0, 128, 64),
                Rect::new(896, 128, 104, 64),
                Rect::new(896, 192, 104, 8)
            ]
        );
        assert!(set.is_empty());
    }

    #[test]
    fn a_run_stops_at_max_run_tiles_and_takes_only_tiles_the_area_touches() {
        let mut set = TileSet::full(64 * 20, 128);
        let rects = set.take(Rect::new(70, 0, 64 * 20, 10), usize::MAX);
        assert_eq!(
            rects,
            [
                Rect::new(64, 0, 64 * 16, 64),
                Rect::new(64 * 17, 0, 64 * 3, 64)
            ]
        );
        assert!(set.touches(Rect::new(0, 0, 64, 64)));
        assert!(set.touches(Rect::new(0, 64, 64, 64)));
        assert!(!set.touches(Rect::new(64, 0, 64, 64)));
    }

    #[test]
    fn tiles_beyond_the_rectangle_limit_stay_marked() {
        let mut set = TileSet::new(64 * 5, 64);
        for column in [0, 2, 4] {
            set.set(column, 0);
        }
        let all = Rect::new(0, 0, 64 * 5, 64);
        assert_eq!(
            set.take(all, 2),
            [Rect::new(0, 0, 64, 64), Rect::new(128, 0, 64, 64)]
        );
        assert_eq!(set.take(all, 2), [Rect::new(256, 0, 64, 64)]);
        assert!(set.is_empty());
    }

    #[test]
    fn sets_of_different_dimensions_merge_by_position() {
        let mut large = TileSet::new(64 * 4, 64 * 3);
        large.set(1, 1);
        large.set(3, 1);
        large.set(0, 2);
        let mut small = TileSet::new(64 * 2, 64 * 2);
        small.merge(&large);
        assert_eq!(
            small.take(Rect::new(0, 0, 128, 128), usize::MAX),
            [Rect::new(64, 64, 64, 64)]
        );
        small.set(1, 0);
        let mut other = TileSet::new(64 * 4, 64 * 3);
        other.merge(&small);
        assert_eq!(
            other.take(Rect::new(0, 0, 256, 192), usize::MAX),
            [Rect::new(64, 0, 64, 64)]
        );
        TileSet::new(0, 0).merge(&large);
    }

    #[test]
    fn pixels_outside_the_frame_are_black() {
        let mut frame = Frame::new(2, 2);
        frame.pixels = vec![1, 2, 3, 4];
        assert_eq!(frame.copy(Rect::new(1, 0, 2, 3)), [2, 0, 4, 0, 0, 0]);
        assert_eq!(frame.copy(Rect::new(5, 0, 1, 1)), [0]);
    }
}
