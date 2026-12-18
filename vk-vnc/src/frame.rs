//! The server's screen buffer and the 64x64 tiles each client still needs.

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

    /// The part of `self` inside `width` x `height`.
    pub fn clip(self, width: u32, height: u32) -> Rect {
        let x = self.x.min(width);
        let y = self.y.min(height);
        Rect {
            x,
            y,
            w: self.w.min(width - x),
            h: self.h.min(height - y),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.w == 0 || self.h == 0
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
            pixels: vec![0; width as usize * height as usize],
        }
    }

    /// Return `w` pixels starting at column `x` of row `y`.
    pub fn row(&self, x: u32, y: u32, w: u32) -> &[u32] {
        let start = y as usize * self.width as usize + x as usize;
        self.pixels.get(start..start + w as usize).unwrap_or(&[])
    }

    /// The pixels of `rect`, row after row.
    pub fn pixels_of(&self, rect: Rect) -> Vec<u32> {
        let mut out = Vec::with_capacity(rect.w as usize * rect.h as usize);
        for y in rect.y..rect.y + rect.h {
            out.extend_from_slice(self.row(rect.x, y, rect.w));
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
            tiles: vec![false; columns as usize * rows as usize],
        }
    }

    pub fn full(width: u32, height: u32) -> TileSet {
        let mut set = TileSet::new(width, height);
        set.tiles.fill(true);
        set
    }

    pub fn set(&mut self, column: u32, row: u32) {
        if column < self.columns && row < self.rows {
            self.tiles[(row * self.columns + column) as usize] = true;
        }
    }

    fn get(&self, column: u32, row: u32) -> bool {
        column < self.columns
            && row < self.rows
            && self.tiles[(row * self.columns + column) as usize]
    }

    /// Mark every tile `rect` touches.
    pub fn mark(&mut self, rect: Rect) {
        let rect = rect.clip(self.width, self.height);
        if rect.is_empty() {
            return;
        }
        for row in rect.y / TILE..(rect.y + rect.h).div_ceil(TILE) {
            for column in rect.x / TILE..(rect.x + rect.w).div_ceil(TILE) {
                self.set(column, row);
            }
        }
    }

    /// Merge the tiles marked in `other` for the same screen.
    pub fn merge(&mut self, other: &TileSet) {
        if other.tiles.len() == self.tiles.len() {
            for (tile, changed) in self.tiles.iter_mut().zip(&other.tiles) {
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
        (area.y / TILE..(area.y + area.h).div_ceil(TILE)).any(|row| {
            (area.x / TILE..(area.x + area.w).div_ceil(TILE)).any(|column| self.get(column, row))
        })
    }

    /// Clear and return the marked tiles that intersect `area`. Each rectangle spans at
    /// most [`MAX_RUN`] adjacent tiles in one row. Clip whole tiles only at the screen
    /// edges, even when they extend beyond `area`.
    pub fn take(&mut self, area: Rect) -> Vec<Rect> {
        let area = area.clip(self.width, self.height);
        let mut rects = Vec::new();
        if area.is_empty() {
            return rects;
        }
        let (first_column, end_column) = (area.x / TILE, (area.x + area.w).div_ceil(TILE));
        for row in area.y / TILE..(area.y + area.h).div_ceil(TILE) {
            let mut column = first_column;
            while column < end_column {
                if !self.get(column, row) {
                    column += 1;
                    continue;
                }
                let start = column;
                while column < end_column && column - start < MAX_RUN && self.get(column, row) {
                    self.tiles[(row * self.columns + column) as usize] = false;
                    column += 1;
                }
                let x0 = start * TILE;
                let x1 = (column * TILE).min(self.width);
                let y0 = row * TILE;
                let y1 = ((row + 1) * TILE).min(self.height);
                rects.push(Rect::new(x0, y0, x1 - x0, y1 - y0));
            }
        }
        rects
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn marked_tiles_come_back_as_runs_clipped_to_the_area() {
        let mut set = TileSet::new(1000, 200);
        set.mark(Rect::new(10, 10, 100, 5));
        set.mark(Rect::new(900, 150, 200, 200));
        assert!(set.touches(Rect::new(0, 0, 64, 64)));
        assert!(!set.touches(Rect::new(200, 0, 64, 64)));
        let rects = set.take(Rect::new(0, 0, 1000, 200));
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
        let rects = set.take(Rect::new(70, 0, 64 * 20, 10));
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
}
