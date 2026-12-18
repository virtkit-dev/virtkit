//! Rectangle encodings: Raw, ZRLE and Tight (fill, palette, zlib and JPEG), as noVNC and
//! TigerVNC decode them.

use std::collections::HashMap;

use flate2::{Compress, Compression, FlushCompress};

use crate::frame::{Frame, Rect, TILE};
use crate::pixel::PixelFormat;

pub const RAW: i32 = 0;
pub const TIGHT: i32 = 7;
pub const ZRLE: i32 = 16;

/// TigerVNC's JPEG quality values for Tight levels 0 through 9.
const JPEG_QUALITY: [u8; 10] = [15, 29, 41, 42, 62, 77, 79, 86, 92, 100];
/// Tight sends smaller payloads uncompressed.
const TIGHT_MIN_TO_COMPRESS: usize = 12;
const TIGHT_FILL: u8 = 0x80;
const TIGHT_JPEG: u8 = 0x90;
const TIGHT_EXPLICIT_FILTER: u8 = 0x40;
const TIGHT_FILTER_PALETTE: u8 = 1;
const TIGHT_STREAM_COPY: usize = 0;
const TIGHT_STREAM_MONO: usize = 1;
const TIGHT_STREAM_PALETTE: usize = 2;

/// Up to `limit` distinct colours of `pixels`, in the order they first appear.
fn palette(pixels: &[u32], limit: usize) -> Vec<u32> {
    let mut colours: Vec<u32> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for &pixel in pixels {
        if colours.last() == Some(&pixel) {
            continue;
        }
        if seen.insert(pixel) {
            colours.push(pixel);
            if colours.len() >= limit {
                break;
            }
        }
    }
    colours
}

/// Compress `input` onto `out` with a sync flush, so the client can decode it whole.
fn deflate(stream: &mut Compress, input: &[u8], out: &mut Vec<u8>) {
    let base = stream.total_in();
    loop {
        if out.capacity() - out.len() < 64 {
            out.reserve(input.len() / 2 + 1024);
        }
        let consumed = (stream.total_in() - base) as usize;
        let rest = input.get(consumed..).unwrap_or(&[]);
        if stream.compress_vec(rest, out, FlushCompress::Sync).is_err() {
            // A stream error cannot happen with a valid stream; a client then fails to
            // decode the rectangle and disconnects.
            return;
        }
        let consumed = (stream.total_in() - base) as usize;
        if consumed >= input.len() && out.len() < out.capacity() {
            return;
        }
    }
}

/// Tight encodes lengths low bits first in one to three bytes. The first two bytes
/// each carry 7 bits of the length and the third carries 8.
fn compact_len(len: usize, out: &mut Vec<u8>) {
    let len = len.min((1 << 22) - 1);
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x4000 {
        out.extend_from_slice(&[(len as u8) | 0x80, (len >> 7) as u8]);
    } else {
        out.extend_from_slice(&[
            (len as u8) | 0x80,
            ((len >> 7) as u8) | 0x80,
            (len >> 14) as u8,
        ]);
    }
}

pub fn rect_header(rect: Rect, encoding: i32, out: &mut Vec<u8>) {
    for v in [rect.x, rect.y, rect.w, rect.h] {
        out.extend_from_slice(&(v as u16).to_be_bytes());
    }
    out.extend_from_slice(&encoding.to_be_bytes());
}

/// Each client selects an encoding and pixel format. Its zlib streams last for the connection.
pub struct Encoder {
    pub encoding: i32,
    pub format: PixelFormat,
    /// Tight's JPEG quality level (0-9) when the client asked for JPEG.
    pub quality: Option<u8>,
    pub compression: u32,
    zrle: Option<Compress>,
    tight: [Option<Compress>; 4],
}

impl Encoder {
    pub fn new() -> Encoder {
        Encoder {
            encoding: RAW,
            format: PixelFormat::SERVER,
            quality: None,
            compression: 1,
            zrle: None,
            tight: [None, None, None, None],
        }
    }

    fn stream(slot: &mut Option<Compress>, level: u32) -> &mut Compress {
        slot.get_or_insert_with(|| Compress::new(Compression::new(level), true))
    }

    /// Append the encoded rectangle and its header to the update.
    pub fn encode(&mut self, frame: &Frame, rect: Rect, out: &mut Vec<u8>) {
        rect_header(rect, self.encoding, out);
        match self.encoding {
            ZRLE => self.zrle(frame, rect, out),
            TIGHT => self.tight(frame, rect, out),
            _ => self.raw(frame, rect, out),
        }
    }

    fn raw(&self, frame: &Frame, rect: Rect, out: &mut Vec<u8>) {
        out.reserve(rect.w as usize * rect.h as usize * self.format.bytes_per_pixel());
        for y in rect.y..rect.y + rect.h {
            for &pixel in frame.row(rect.x, y, rect.w) {
                self.format.put(pixel, out);
            }
        }
    }

    fn zrle(&mut self, frame: &Frame, rect: Rect, out: &mut Vec<u8>) {
        let mut data = Vec::new();
        let mut y = rect.y;
        while y < rect.y + rect.h {
            let h = TILE.min(rect.y + rect.h - y);
            let mut x = rect.x;
            while x < rect.x + rect.w {
                let w = TILE.min(rect.x + rect.w - x);
                let pixels = frame.pixels_of(Rect::new(x, y, w, h));
                self.zrle_tile(&pixels, w, &mut data);
                x += w;
            }
            y += h;
        }
        let mut compressed = Vec::with_capacity(data.len() / 4 + 64);
        deflate(
            Self::stream(&mut self.zrle, self.compression),
            &data,
            &mut compressed,
        );
        out.extend_from_slice(&(compressed.len() as u32).to_be_bytes());
        out.extend_from_slice(&compressed);
    }

    fn zrle_tile(&self, pixels: &[u32], w: u32, out: &mut Vec<u8>) {
        let format = &self.format;
        let colours = palette(pixels, 17);
        if let [colour] = colours[..] {
            out.push(1);
            format.put_cpixel(colour, out);
            return;
        }
        if colours.len() <= 16 {
            out.push(colours.len() as u8);
            for &colour in &colours {
                format.put_cpixel(colour, out);
            }
            let bits = match colours.len() {
                2 => 1,
                3..=4 => 2,
                _ => 4,
            };
            let index: HashMap<u32, u8> = colours
                .iter()
                .enumerate()
                .map(|(i, c)| (*c, i as u8))
                .collect();
            for row in pixels.chunks(w as usize) {
                pack_row(row, bits, &index, out);
            }
            return;
        }
        let cpixel = format.cpixel_len();
        let mut runs = Vec::new();
        for &pixel in pixels {
            match runs.last_mut() {
                Some((colour, len)) if *colour == pixel => *len += 1,
                _ => runs.push((pixel, 1usize)),
            }
        }
        let rle_len: usize = runs
            .iter()
            .map(|(_, len)| cpixel + (len - 1) / 255 + 1)
            .sum();
        if rle_len < pixels.len() * cpixel {
            out.push(128);
            for (colour, len) in runs {
                format.put_cpixel(colour, out);
                let mut rest = len - 1;
                while rest >= 255 {
                    out.push(255);
                    rest -= 255;
                }
                out.push(rest as u8);
            }
        } else {
            out.push(0);
            for &pixel in pixels {
                format.put_cpixel(pixel, out);
            }
        }
    }

    fn tight(&mut self, frame: &Frame, rect: Rect, out: &mut Vec<u8>) {
        let pixels = frame.pixels_of(rect);
        let format = self.format;
        let colours = palette(&pixels, 257);
        if let [colour] = colours[..] {
            out.push(TIGHT_FILL);
            format.put_tpixel(colour, out);
            return;
        }
        if colours.len() > 256
            && let Some(level) = self.quality
            && format.is_rgb888()
            && self.tight_jpeg(&pixels, rect, level, out)
        {
            return;
        }
        let (stream, data) = if colours.len() <= 256 {
            let index: HashMap<u32, u8> = colours
                .iter()
                .enumerate()
                .map(|(i, c)| (*c, i as u8))
                .collect();
            let (stream, bits) = if colours.len() == 2 {
                (TIGHT_STREAM_MONO, 1)
            } else {
                (TIGHT_STREAM_PALETTE, 8)
            };
            out.push(((stream as u8) << 4) | TIGHT_EXPLICIT_FILTER);
            out.push(TIGHT_FILTER_PALETTE);
            out.push((colours.len() - 1) as u8);
            for &colour in &colours {
                format.put_tpixel(colour, out);
            }
            let mut data = Vec::with_capacity(pixels.len());
            for row in pixels.chunks(rect.w as usize) {
                pack_row(row, bits, &index, &mut data);
            }
            (stream, data)
        } else {
            out.push((TIGHT_STREAM_COPY as u8) << 4);
            let mut data = Vec::with_capacity(pixels.len() * format.tpixel_len());
            for &pixel in &pixels {
                format.put_tpixel(pixel, &mut data);
            }
            (TIGHT_STREAM_COPY, data)
        };
        if data.len() < TIGHT_MIN_TO_COMPRESS {
            out.extend_from_slice(&data);
            return;
        }
        let mut compressed = Vec::with_capacity(data.len() / 4 + 64);
        let level = self.compression;
        deflate(
            Self::stream(&mut self.tight[stream], level),
            &data,
            &mut compressed,
        );
        compact_len(compressed.len(), out);
        out.extend_from_slice(&compressed);
    }

    /// Append a Tight JPEG rectangle. Return false if the encoder rejects the pixels.
    fn tight_jpeg(&self, pixels: &[u32], rect: Rect, level: u8, out: &mut Vec<u8>) -> bool {
        let mut rgb = Vec::with_capacity(pixels.len() * 3);
        for &pixel in pixels {
            rgb.extend_from_slice(&[(pixel >> 16) as u8, (pixel >> 8) as u8, pixel as u8]);
        }
        let quality = JPEG_QUALITY
            .get(usize::from(level))
            .copied()
            .unwrap_or(JPEG_QUALITY[6]);
        let mut jpeg = Vec::new();
        let encoder = jpeg_encoder::Encoder::new(&mut jpeg, quality);
        if encoder
            .encode(
                &rgb,
                rect.w as u16,
                rect.h as u16,
                jpeg_encoder::ColorType::Rgb,
            )
            .is_err()
        {
            return false;
        }
        out.push(TIGHT_JPEG);
        compact_len(jpeg.len(), out);
        out.extend_from_slice(&jpeg);
        true
    }
}

/// Pack a row of palette indices, `bits` each, most significant first, padded to a byte.
fn pack_row(row: &[u32], bits: u8, index: &HashMap<u32, u8>, out: &mut Vec<u8>) {
    if bits == 8 {
        out.extend(row.iter().map(|p| index.get(p).copied().unwrap_or(0)));
        return;
    }
    let mut byte = 0u8;
    let mut used = 0u8;
    for pixel in row {
        let i = index.get(pixel).copied().unwrap_or(0);
        byte |= i << (8 - bits - used);
        used += bits;
        if used == 8 {
            out.push(byte);
            byte = 0;
            used = 0;
        }
    }
    if used > 0 {
        out.push(byte);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) mod tests {
    use flate2::{Decompress, FlushDecompress};

    use super::*;
    use crate::tests::NOVNC;

    /// Decode [`Encoder`] output in noVNC's pixel format.
    pub(crate) struct Decoder {
        zrle: Decompress,
        tight: [Decompress; 4],
    }

    fn inflate(stream: &mut Decompress, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len() * 8 + 1024);
        loop {
            let before = stream.total_in();
            stream
                .decompress_vec(input, &mut out, FlushDecompress::Sync)
                .unwrap();
            if out.len() < out.capacity() {
                break;
            }
            out.reserve(out.len());
            assert_ne!(before, stream.total_in());
        }
        out
    }

    fn rgb(bytes: &[u8]) -> u32 {
        u32::from(bytes[0]) << 16 | u32::from(bytes[1]) << 8 | u32::from(bytes[2])
    }

    fn compact(data: &[u8], at: &mut usize) -> usize {
        let mut len = 0;
        for i in 0..3 {
            let byte = data[*at];
            *at += 1;
            len |= usize::from(byte & 0x7f) << (7 * i);
            if byte & 0x80 == 0 || i == 2 {
                break;
            }
        }
        len
    }

    impl Decoder {
        pub(crate) fn new() -> Decoder {
            Decoder {
                zrle: Decompress::new(true),
                tight: std::array::from_fn(|_| Decompress::new(true)),
            }
        }

        /// Decode the first rectangle in `data` into `frame` and return the byte count.
        pub(crate) fn decode(&mut self, data: &[u8], frame: &mut Frame) -> usize {
            let be16 = |at: usize| u32::from(u16::from_be_bytes([data[at], data[at + 1]]));
            let (x, y, w, h) = (be16(0), be16(2), be16(4), be16(6));
            let encoding = i32::from_be_bytes([data[8], data[9], data[10], data[11]]);
            let mut at = 12;
            let mut put = |px: u32, py: u32, colour: u32| {
                frame.pixels[((y + py) * frame.width + x + px) as usize] = colour;
            };
            match encoding {
                RAW => {
                    for py in 0..h {
                        for px in 0..w {
                            // noVNC's layout: R, G, B, unused.
                            put(px, py, rgb(&data[at..at + 3]));
                            at += 4;
                        }
                    }
                }
                ZRLE => {
                    let len =
                        u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
                            as usize;
                    at += 4;
                    let raw = inflate(&mut self.zrle, &data[at..at + len]);
                    at += len;
                    let mut r = 0;
                    for ty in (0..h).step_by(TILE as usize) {
                        for tx in (0..w).step_by(TILE as usize) {
                            let (tw, th) = (TILE.min(w - tx), TILE.min(h - ty));
                            let sub = raw[r];
                            r += 1;
                            let cpixel = |r: &mut usize| {
                                let c = rgb(&raw[*r..*r + 3]);
                                *r += 3;
                                c
                            };
                            match sub {
                                0 => {
                                    for py in 0..th {
                                        for px in 0..tw {
                                            put(tx + px, ty + py, cpixel(&mut r));
                                        }
                                    }
                                }
                                1 => {
                                    let c = cpixel(&mut r);
                                    for py in 0..th {
                                        for px in 0..tw {
                                            put(tx + px, ty + py, c);
                                        }
                                    }
                                }
                                2..=16 => {
                                    let colours: Vec<u32> =
                                        (0..sub).map(|_| cpixel(&mut r)).collect();
                                    let bits = match sub {
                                        2 => 1,
                                        3..=4 => 2,
                                        _ => 4,
                                    };
                                    for py in 0..th {
                                        let mut bit = 0;
                                        for px in 0..tw {
                                            let byte = raw[r + bit / 8];
                                            let i = (byte >> (8 - bits - (bit % 8) as u8))
                                                & ((1 << bits) - 1);
                                            put(tx + px, ty + py, colours[usize::from(i)]);
                                            bit += usize::from(bits);
                                        }
                                        r += bit.div_ceil(8);
                                    }
                                }
                                128 => {
                                    let mut i = 0;
                                    while i < tw * th {
                                        let c = cpixel(&mut r);
                                        let mut len = 1;
                                        loop {
                                            let b = raw[r];
                                            r += 1;
                                            len += u32::from(b);
                                            if b != 255 {
                                                break;
                                            }
                                        }
                                        for _ in 0..len {
                                            put(tx + i % tw, ty + i / tw, c);
                                            i += 1;
                                        }
                                    }
                                }
                                other => panic!("ZRLE subencoding {other}"),
                            }
                        }
                    }
                    assert_eq!(r, raw.len());
                }
                TIGHT => {
                    let control = data[at];
                    at += 1;
                    for (stream, decompress) in self.tight.iter_mut().enumerate() {
                        if control & (1 << stream) != 0 {
                            *decompress = Decompress::new(true);
                        }
                    }
                    match control >> 4 {
                        0x8 => {
                            let c = rgb(&data[at..at + 3]);
                            at += 3;
                            for py in 0..h {
                                for px in 0..w {
                                    put(px, py, c);
                                }
                            }
                        }
                        0x9 => {
                            let len = compact(data, &mut at);
                            assert_eq!(&data[at..at + 2], &[0xff, 0xd8], "a JPEG");
                            at += len;
                        }
                        basic => {
                            assert_eq!(basic & 0x8, 0);
                            let stream = usize::from(basic & 0x3);
                            let colours: Vec<u32> = if basic & 0x4 != 0 {
                                assert_eq!(data[at], TIGHT_FILTER_PALETTE);
                                let n = usize::from(data[at + 1]) + 1;
                                at += 2;
                                let colours = (0..n).map(|i| rgb(&data[at + 3 * i..])).collect();
                                at += 3 * n;
                                colours
                            } else {
                                Vec::new()
                            };
                            let bits = match colours.len() {
                                0 => 24,
                                2 => 1,
                                _ => 8,
                            };
                            let row_len = if bits == 24 {
                                w as usize * 3
                            } else {
                                (w as usize * bits).div_ceil(8)
                            };
                            let len = row_len * h as usize;
                            let raw = if len < TIGHT_MIN_TO_COMPRESS {
                                at += len;
                                data[at - len..at].to_vec()
                            } else {
                                let clen = compact(data, &mut at);
                                at += clen;
                                inflate(&mut self.tight[stream], &data[at - clen..at])
                            };
                            assert_eq!(raw.len(), len);
                            for py in 0..h {
                                let row = &raw[py as usize * row_len..];
                                for px in 0..w {
                                    let c = match bits {
                                        24 => rgb(&row[px as usize * 3..]),
                                        8 => colours[usize::from(row[px as usize])],
                                        _ => {
                                            let byte = row[px as usize / 8];
                                            colours[usize::from((byte >> (7 - px % 8)) & 1)]
                                        }
                                    };
                                    put(px, py, c);
                                }
                            }
                        }
                    }
                }
                other => panic!("encoding {other}"),
            }
            at
        }
    }

    /// A frame with flat areas, a two-colour pattern and a gradient no palette holds.
    pub(crate) fn test_frame(width: u32, height: u32) -> Frame {
        let mut frame = Frame::new(width, height);
        for y in 0..height {
            for x in 0..width {
                frame.pixels[(y * width + x) as usize] = match (x / 64, y / 64) {
                    (0, _) => 0x00_20_40_60,
                    (1, _) => {
                        if (x + y) % 3 == 0 {
                            0x00_ff_ff_ff
                        } else {
                            0
                        }
                    }
                    (2, _) => (x * 7 + y * 13) % 12 * 0x0a_0a_0a,
                    _ => (x * 1031 + y * 7919) & 0xff_ff_ff,
                };
            }
        }
        frame
    }

    fn round_trip(encoding: i32, quality: Option<u8>) -> (Frame, Frame) {
        let frame = test_frame(300, 150);
        let mut encoder = Encoder::new();
        encoder.encoding = encoding;
        encoder.format = NOVNC;
        encoder.quality = quality;
        let mut decoder = Decoder::new();
        let mut decoded = Frame::new(300, 150);
        // A second pass checks that both sides reuse the same compression streams.
        for _ in 0..2 {
            for rect in [
                Rect::new(0, 0, 64, 150),
                Rect::new(64, 0, 64, 150),
                Rect::new(128, 0, 64, 64),
                Rect::new(128, 64, 172, 86),
                Rect::new(192, 0, 108, 64),
            ] {
                let mut out = Vec::new();
                encoder.encode(&frame, rect, &mut out);
                assert_eq!(decoder.decode(&out, &mut decoded), out.len());
            }
        }
        (frame, decoded)
    }

    #[test]
    fn raw_zrle_and_tight_decode_to_the_frame() {
        for encoding in [RAW, ZRLE, TIGHT] {
            let (frame, decoded) = round_trip(encoding, None);
            assert!(
                frame.pixels == decoded.pixels,
                "encoding {encoding} decodes to another picture"
            );
        }
    }

    #[test]
    fn tight_sends_photo_like_rectangles_as_jpeg_when_asked() {
        let frame = test_frame(300, 150);
        let mut encoder = Encoder::new();
        encoder.encoding = TIGHT;
        encoder.format = NOVNC;
        encoder.quality = Some(6);
        let mut out = Vec::new();
        encoder.encode(&frame, Rect::new(192, 0, 108, 64), &mut out);
        assert_eq!(out[12], TIGHT_JPEG);
        let mut at = 13;
        let len = compact(&out, &mut at);
        assert_eq!(at + len, out.len());
        let jpeg = &out[at..];
        assert_eq!(&jpeg[..2], &[0xff, 0xd8]);
        assert_eq!(&jpeg[len - 2..], &[0xff, 0xd9]);
        // Flat and few-colour rectangles stay lossless.
        let mut flat = Vec::new();
        encoder.encode(&frame, Rect::new(0, 0, 64, 64), &mut flat);
        assert_eq!(flat[12], TIGHT_FILL);
    }

    #[test]
    fn compact_lengths_take_one_to_three_bytes() {
        for (len, bytes) in [
            (5, vec![5]),
            (200, vec![0xc8, 0x01]),
            (100_000, vec![0xa0, 0x8d, 0x06]),
        ] {
            let mut out = Vec::new();
            compact_len(len, &mut out);
            assert_eq!(out, bytes);
            let mut at = 0;
            assert_eq!(compact(&out, &mut at), len);
        }
    }
}
