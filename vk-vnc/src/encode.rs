//! Rectangle encodings: Raw, ZRLE and Tight (fill, palette, zlib and JPEG), as noVNC and
//! TigerVNC decode them.

use std::collections::HashMap;
use std::io;

use flate2::{Compress, Compression, FlushCompress};

use crate::frame::{Rect, TILE};
use crate::pixel::PixelFormat;

pub const RAW: i32 = 0;
pub const TIGHT: i32 = 7;
pub const ZRLE: i32 = 16;

/// The zlib level for clients that do not request a compression level.
pub const DEFAULT_COMPRESSION: u32 = 1;

/// TigerVNC's JPEG quality values for Tight levels 0 through 9.
const JPEG_QUALITY: [u8; 10] = [15, 29, 41, 42, 62, 77, 79, 86, 92, 100];
/// The JPEG quality value for a level that is not in [`JPEG_QUALITY`].
const DEFAULT_JPEG_QUALITY: u8 = 79;
/// Tight sends payloads shorter than 12 bytes without compression.
const TIGHT_MIN_TO_COMPRESS: usize = 12;
/// The largest length that Tight can represent.
const TIGHT_MAX_LEN: usize = (1 << 22) - 1;
const TIGHT_FILL: u8 = 0x80;
const TIGHT_JPEG: u8 = 0x90;
const TIGHT_EXPLICIT_FILTER: u8 = 0x40;
const TIGHT_FILTER_PALETTE: u8 = 1;
/// The numbers of Tight's zlib streams. A rectangle's control byte names the stream.
const TIGHT_STREAM_COPY: u8 = 0;
const TIGHT_STREAM_MONO: u8 = 1;
const TIGHT_STREAM_PALETTE: u8 = 2;

/// Return up to `limit` distinct colours in the order they first appear in `pixels`.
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

/// Map each colour of a palette of at most 256 colours to its position.
fn palette_index(colours: &[u32]) -> HashMap<u32, u8> {
    colours.iter().copied().zip(0..=u8::MAX).collect()
}

/// One of the zlib streams that the client decodes for the whole connection.
struct Stream {
    compress: Compress,
    level: u32,
}

impl Stream {
    /// Return the stream in `slot`, compressing at `level` from now on.
    fn at(slot: &mut Option<Stream>, level: u32) -> &mut Stream {
        if slot.as_ref().is_some_and(|stream| stream.level != level) {
            // A sync flush ends each compressed rectangle on a byte boundary. The new
            // compressor can continue the same stream without a second zlib header.
            *slot = Some(Stream {
                compress: Compress::new(Compression::new(level), false),
                level,
            });
        }
        slot.get_or_insert_with(|| Stream {
            compress: Compress::new(Compression::new(level), true),
            level,
        })
    }

    /// Append the compressed `input` to `out`. Flush the stream so the client can decode this
    /// rectangle immediately. After an error, the stream and `out` are unusable.
    fn deflate(&mut self, input: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let mut rest = input;
        loop {
            if out.capacity().saturating_sub(out.len()) < 64 {
                out.reserve((rest.len() / 2).saturating_add(1024));
            }
            let (consumed_before, len_before) = (self.compress.total_in(), out.len());
            self.compress
                .compress_vec(rest, out, FlushCompress::Sync)
                .map_err(|e| io::Error::other(format!("Could not compress a rectangle: {e}")))?;
            let consumed = self.compress.total_in().saturating_sub(consumed_before) as usize;
            rest = rest.get(consumed..).unwrap_or(&[]);
            // The flush is complete once the compressor leaves free space in `out`.
            if rest.is_empty() && out.len() < out.capacity() {
                return Ok(());
            }
            if consumed == 0 && out.len() == len_before {
                return Err(io::Error::other(
                    "Could not compress a rectangle: the compressor stopped.",
                ));
            }
        }
    }
}

/// Tight encodes lengths low bits first in one to three bytes. The first two bytes
/// each carry 7 bits of the length and the third carries 8.
fn compact_len(len: usize, out: &mut Vec<u8>) -> io::Result<()> {
    if len > TIGHT_MAX_LEN {
        return Err(io::Error::other(format!(
            "A Tight rectangle of {len} bytes exceeds the {TIGHT_MAX_LEN}-byte limit."
        )));
    }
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
    Ok(())
}

pub fn rect_header(rect: Rect, encoding: i32, out: &mut Vec<u8>) {
    for v in [rect.x, rect.y, rect.w, rect.h] {
        out.extend_from_slice(&(v as u16).to_be_bytes());
    }
    out.extend_from_slice(&encoding.to_be_bytes());
}

/// The encoding and pixel format that a client selected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Settings {
    pub encoding: i32,
    pub format: PixelFormat,
    /// Tight's JPEG quality level (0-9) when the client asked for JPEG.
    pub quality: Option<u8>,
    /// The zlib compression level (0-9).
    pub compression: u32,
}

impl Settings {
    pub const DEFAULT: Settings = Settings {
        encoding: RAW,
        format: PixelFormat::SERVER,
        quality: None,
        compression: DEFAULT_COMPRESSION,
    };
}

/// Encodes one client's rectangles. Its zlib streams last for the connection.
pub struct Encoder {
    pub settings: Settings,
    zrle: Option<Stream>,
    tight_copy: Option<Stream>,
    tight_mono: Option<Stream>,
    tight_palette: Option<Stream>,
}

impl Encoder {
    /// Make the next ZRLE rectangle fail.
    #[cfg(test)]
    pub fn fail(&mut self) {
        // A finished stream rejects more input.
        Stream::at(&mut self.zrle, self.settings.compression)
            .compress
            .compress_vec(&[], &mut Vec::with_capacity(64), FlushCompress::Finish)
            .map(drop)
            .unwrap_or_else(|e| unreachable!("{e}"));
    }

    pub fn new() -> Encoder {
        Encoder {
            settings: Settings::DEFAULT,
            zrle: None,
            tight_copy: None,
            tight_mono: None,
            tight_palette: None,
        }
    }

    /// Append the rectangle's header and its encoded `pixels` (row after row) to `out`.
    ///
    /// Close the connection on error. `out` contains an incomplete rectangle, so the
    /// client can no longer reliably decode the compressed streams.
    pub fn encode(&mut self, pixels: &[u32], rect: Rect, out: &mut Vec<u8>) -> io::Result<()> {
        rect_header(rect, self.settings.encoding, out);
        match self.settings.encoding {
            ZRLE => self.zrle(pixels, rect, out),
            TIGHT => self.tight(pixels, rect, out),
            _ => {
                self.raw(pixels, out);
                Ok(())
            }
        }
    }

    fn raw(&self, pixels: &[u32], out: &mut Vec<u8>) {
        let format = self.settings.format;
        out.reserve(pixels.len().saturating_mul(format.bytes_per_pixel()));
        for &pixel in pixels {
            format.put(pixel, out);
        }
    }

    fn zrle(&mut self, pixels: &[u32], rect: Rect, out: &mut Vec<u8>) -> io::Result<()> {
        let mut data = Vec::new();
        let width = rect.w.max(1) as usize;
        let tile = TILE as usize;
        for tile_rows in pixels.chunks(width.saturating_mul(tile)) {
            for start in (0..width).step_by(tile) {
                let end = width.min(start.saturating_add(tile));
                let tile_pixels: Vec<u32> = tile_rows
                    .chunks(width)
                    .filter_map(|row| row.get(start..end))
                    .flatten()
                    .copied()
                    .collect();
                self.zrle_tile(&tile_pixels, end.saturating_sub(start), &mut data);
            }
        }
        let mut compressed = Vec::with_capacity((data.len() / 4).saturating_add(64));
        Stream::at(&mut self.zrle, self.settings.compression).deflate(&data, &mut compressed)?;
        out.extend_from_slice(&(compressed.len() as u32).to_be_bytes());
        out.extend_from_slice(&compressed);
        Ok(())
    }

    fn zrle_tile(&self, pixels: &[u32], width: usize, out: &mut Vec<u8>) {
        let format = &self.settings.format;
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
            let index = palette_index(&colours);
            for row in pixels.chunks(width.max(1)) {
                pack_row(row, bits, &index, out);
            }
            return;
        }
        let cpixel = format.cpixel_len();
        // Each run is a colour and the number of times it repeats after its first pixel.
        let mut runs: Vec<(u32, usize)> = Vec::new();
        for &pixel in pixels {
            match runs.last_mut() {
                Some((colour, repeats)) if *colour == pixel => {
                    *repeats = repeats.saturating_add(1);
                }
                _ => runs.push((pixel, 0)),
            }
        }
        let rle_len = runs.iter().fold(0usize, |len, (_, repeats)| {
            len.saturating_add(cpixel)
                .saturating_add(repeats / 255)
                .saturating_add(1)
        });
        if rle_len < pixels.len().saturating_mul(cpixel) {
            out.push(128);
            for (colour, repeats) in runs {
                format.put_cpixel(colour, out);
                out.extend(std::iter::repeat_n(255, repeats / 255));
                out.push((repeats % 255) as u8);
            }
        } else {
            out.push(0);
            for &pixel in pixels {
                format.put_cpixel(pixel, out);
            }
        }
    }

    fn tight(&mut self, pixels: &[u32], rect: Rect, out: &mut Vec<u8>) -> io::Result<()> {
        let format = self.settings.format;
        let colours = palette(pixels, 257);
        if let [colour] = colours[..] {
            out.push(TIGHT_FILL);
            format.put_tpixel(colour, out);
            return Ok(());
        }
        if colours.len() > 256
            && let Some(level) = self.settings.quality
            && format.is_rgb888()
            && let Some(jpeg) = jpeg(pixels, rect, level)
        {
            out.push(TIGHT_JPEG);
            compact_len(jpeg.len(), out)?;
            out.extend_from_slice(&jpeg);
            return Ok(());
        }
        let (stream, data) = if colours.len() <= 256 {
            let (number, stream, bits) = if colours.len() == 2 {
                (TIGHT_STREAM_MONO, &mut self.tight_mono, 1)
            } else {
                (TIGHT_STREAM_PALETTE, &mut self.tight_palette, 8)
            };
            out.push((number << 4) | TIGHT_EXPLICIT_FILTER);
            out.push(TIGHT_FILTER_PALETTE);
            out.push(colours.len().saturating_sub(1) as u8);
            for &colour in &colours {
                format.put_tpixel(colour, out);
            }
            let index = palette_index(&colours);
            let mut data = Vec::with_capacity(pixels.len());
            for row in pixels.chunks(rect.w.max(1) as usize) {
                pack_row(row, bits, &index, &mut data);
            }
            (stream, data)
        } else {
            out.push(TIGHT_STREAM_COPY << 4);
            let mut data = Vec::with_capacity(pixels.len().saturating_mul(format.tpixel_len()));
            for &pixel in pixels {
                format.put_tpixel(pixel, &mut data);
            }
            (&mut self.tight_copy, data)
        };
        if data.len() < TIGHT_MIN_TO_COMPRESS {
            out.extend_from_slice(&data);
            return Ok(());
        }
        let mut compressed = Vec::with_capacity((data.len() / 4).saturating_add(64));
        Stream::at(stream, self.settings.compression).deflate(&data, &mut compressed)?;
        compact_len(compressed.len(), out)?;
        out.extend_from_slice(&compressed);
        Ok(())
    }
}

/// Encode `pixels` as JPEG at Tight's quality `level`. Return None if the JPEG encoder
/// rejects the pixels.
fn jpeg(pixels: &[u32], rect: Rect, level: u8) -> Option<Vec<u8>> {
    let mut rgb = Vec::with_capacity(pixels.len().saturating_mul(3));
    for &pixel in pixels {
        rgb.extend_from_slice(&[(pixel >> 16) as u8, (pixel >> 8) as u8, pixel as u8]);
    }
    let quality = JPEG_QUALITY
        .get(usize::from(level))
        .copied()
        .unwrap_or(DEFAULT_JPEG_QUALITY);
    let mut jpeg = Vec::new();
    jpeg_encoder::Encoder::new(&mut jpeg, quality)
        .encode(
            &rgb,
            rect.w as u16,
            rect.h as u16,
            jpeg_encoder::ColorType::Rgb,
        )
        // If JPEG encoding fails, `tight` encodes the same pixels losslessly instead.
        .ok()?;
    Some(jpeg)
}

/// Pack each palette index into 1, 2, 4 or 8 bits. Fill each byte from the most
/// significant bit down and pad the last byte of the row with zeros.
fn pack_row(row: &[u32], bits: u8, index: &HashMap<u32, u8>, out: &mut Vec<u8>) {
    let per_byte: usize = match bits {
        1 => 8,
        2 => 4,
        4 => 2,
        _ => 1,
    };
    for pixels in row.chunks(per_byte) {
        let mut byte = 0u8;
        for slot in 0..per_byte {
            let i = pixels.get(slot).and_then(|pixel| index.get(pixel));
            byte = byte.unbounded_shl(u32::from(bits)) | i.copied().unwrap_or(0);
        }
        out.push(byte);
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
    use flate2::{Decompress, FlushDecompress};

    use super::*;
    use crate::frame::Frame;
    use crate::tests::NOVNC;

    /// Decode [`Encoder`] output in noVNC's pixel format.
    pub(crate) struct Decoder {
        zrle: Decompress,
        tight: [Decompress; 4],
    }

    fn inflate(stream: &mut Decompress, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len() * 8 + 1024);
        let start = stream.total_in();
        loop {
            let consumed = (stream.total_in() - start) as usize;
            let before = (consumed, out.len());
            stream
                .decompress_vec(&input[consumed..], &mut out, FlushDecompress::Sync)
                .unwrap();
            let consumed = (stream.total_in() - start) as usize;
            if consumed == input.len() && out.len() < out.capacity() {
                return out;
            }
            assert_ne!(before, (consumed, out.len()), "the stream is truncated");
            out.reserve(out.len());
        }
    }

    fn rgb(bytes: &[u8]) -> u32 {
        u32::from(bytes[0]) << 16 | u32::from(bytes[1]) << 8 | u32::from(bytes[2])
    }

    fn compact(data: &[u8], at: &mut usize) -> usize {
        let mut len = 0;
        for i in 0..3 {
            let byte = data[*at];
            *at += 1;
            if i == 2 {
                len |= usize::from(byte) << 14;
                break;
            }
            len |= usize::from(byte & 0x7f) << (7 * i);
            if byte & 0x80 == 0 {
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

        /// Read the first rectangle in `data` and return the byte count. Draw the pixels
        /// into `frame` unless the rectangle is JPEG. For JPEG, check the signature only.
        pub(crate) fn decode(&mut self, data: &[u8], frame: &mut Frame) -> usize {
            let be16 = |at: usize| u32::from(u16::from_be_bytes([data[at], data[at + 1]]));
            let (x, y, w, h) = (be16(0), be16(2), be16(4), be16(6));
            let encoding = i32::from_be_bytes([data[8], data[9], data[10], data[11]]);
            assert!(
                x + w <= frame.width && y + h <= frame.height,
                "a rectangle outside the desktop"
            );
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

    /// Build a test frame with solid colours, repeating patterns and a gradient containing
    /// more than 256 colours.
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

    fn round_trip(encoding: i32) -> (Frame, Frame) {
        let frame = test_frame(300, 150);
        let mut encoder = Encoder::new();
        encoder.settings = Settings {
            encoding,
            format: NOVNC,
            quality: None,
            compression: DEFAULT_COMPRESSION,
        };
        let mut decoder = Decoder::new();
        let mut decoded = Frame::new(300, 150);
        // Check that the encoder and decoder reuse their streams even when the client
        // changes the compression level.
        for compression in [1, 1, 9, 0, 1] {
            encoder.settings.compression = compression;
            for rect in [
                Rect::new(0, 0, 64, 150),
                Rect::new(64, 0, 64, 150),
                Rect::new(128, 0, 64, 64),
                Rect::new(128, 64, 172, 86),
                Rect::new(192, 0, 108, 64),
            ] {
                let mut out = Vec::new();
                encoder.encode(&frame.copy(rect), rect, &mut out).unwrap();
                assert_eq!(decoder.decode(&out, &mut decoded), out.len());
            }
        }
        (frame, decoded)
    }

    #[test]
    fn raw_zrle_and_tight_decode_to_the_frame() {
        for encoding in [RAW, ZRLE, TIGHT] {
            let (frame, decoded) = round_trip(encoding);
            assert!(
                frame.pixels == decoded.pixels,
                "encoding {encoding} changed the decoded pixels"
            );
        }
    }

    #[test]
    fn tight_sends_photo_like_rectangles_as_jpeg_when_asked() {
        let frame = test_frame(300, 150);
        let mut encoder = Encoder::new();
        encoder.settings.encoding = TIGHT;
        encoder.settings.format = NOVNC;
        encoder.settings.quality = Some(6);
        let mut out = Vec::new();
        let gradient = Rect::new(192, 0, 108, 64);
        encoder
            .encode(&frame.copy(gradient), gradient, &mut out)
            .unwrap();
        assert_eq!(out[12], TIGHT_JPEG);
        let mut at = 13;
        let len = compact(&out, &mut at);
        assert_eq!(at + len, out.len());
        let jpeg = &out[at..];
        assert_eq!(&jpeg[..2], &[0xff, 0xd8]);
        assert_eq!(&jpeg[len - 2..], &[0xff, 0xd9]);
        // Solid rectangles and rectangles with at most 256 colours use lossless encoding.
        for (rect, control) in [
            (Rect::new(0, 0, 64, 64), TIGHT_FILL),
            (Rect::new(128, 0, 64, 64), 0x60),
        ] {
            let mut lossless = Vec::new();
            encoder
                .encode(&frame.copy(rect), rect, &mut lossless)
                .unwrap();
            assert_eq!(lossless[12], control);
        }
    }

    #[test]
    fn compact_lengths_take_one_to_three_bytes() {
        for (len, bytes) in [
            (5, vec![5]),
            (200, vec![0xc8, 0x01]),
            (100_000, vec![0xa0, 0x8d, 0x06]),
            (0x20_0000, vec![0x80, 0x80, 0x80]),
            (0x3f_ffff, vec![0xff, 0xff, 0xff]),
        ] {
            let mut out = Vec::new();
            compact_len(len, &mut out).unwrap();
            assert_eq!(out, bytes);
            let mut at = 0;
            assert_eq!(compact(&out, &mut at), len);
        }
        compact_len(0x40_0000, &mut Vec::new()).unwrap_err();
    }

    #[test]
    fn a_large_repetitive_rectangle_leaves_the_stream_usable() {
        let rect = Rect::new(0, 0, 1024, 64);
        // Each row repeats 17 colours, so ZRLE cannot use a palette and the data compresses
        // to a small fraction of the decoded size.
        let pixels: Vec<u32> = (0..rect.w * rect.h).map(|i| i % 1024 % 17).collect();
        for encoding in [ZRLE, TIGHT] {
            let mut encoder = Encoder::new();
            encoder.settings.encoding = encoding;
            encoder.settings.format = NOVNC;
            let mut decoder = Decoder::new();
            let mut decoded = Frame::new(rect.w, rect.h);
            for pixels in [&pixels, &test_frame(rect.w, rect.h).pixels, &pixels] {
                let mut out = Vec::new();
                encoder.encode(pixels, rect, &mut out).unwrap();
                assert_eq!(decoder.decode(&out, &mut decoded), out.len());
                assert!(
                    decoded.pixels == *pixels,
                    "encoding {encoding} changed the decoded pixels"
                );
            }
        }
    }

    #[test]
    fn zrle_sends_long_runs_of_many_colours_as_run_lengths() {
        let rect = Rect::new(0, 0, 64, 64);
        // More than 16 colours, so ZRLE cannot use a palette. The run lengths are around the
        // multiples of 255, where a run needs one more byte.
        let mut lengths = vec![1, 255, 256, 257, 510, 511, 512];
        lengths.extend([100; 17]);
        lengths.push(4096 - lengths.iter().sum::<usize>());
        let pixels: Vec<u32> = lengths
            .iter()
            .zip(1u32..)
            .flat_map(|(&length, i)| std::iter::repeat_n(i * 0x01_02_03, length))
            .collect();
        let mut encoder = Encoder::new();
        encoder.settings.encoding = ZRLE;
        encoder.settings.format = NOVNC;
        let mut tile = Vec::new();
        encoder.zrle_tile(&pixels, 64, &mut tile);
        assert_eq!(tile[0], 128, "the plain run-length subencoding");
        let mut out = Vec::new();
        encoder.encode(&pixels, rect, &mut out).unwrap();
        let mut decoded = Frame::new(64, 64);
        assert_eq!(Decoder::new().decode(&out, &mut decoded), out.len());
        assert!(decoded.pixels == pixels);
    }

    #[test]
    fn a_compression_error_is_reported() {
        let mut encoder = Encoder::new();
        encoder.settings.encoding = ZRLE;
        encoder.fail();
        let rect = Rect::new(0, 0, 8, 8);
        encoder.encode(&[0; 64], rect, &mut Vec::new()).unwrap_err();
    }
}
