//! RFB pixel formats: the screen's pixels are kept as `0x00RRGGBB` and translated into the
//! true-colour format a client asks for.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PixelFormat {
    pub bits_per_pixel: u8,
    pub depth: u8,
    pub big_endian: bool,
    pub red_max: u16,
    pub green_max: u16,
    pub blue_max: u16,
    pub red_shift: u8,
    pub green_shift: u8,
    pub blue_shift: u8,
}

impl PixelFormat {
    /// What the server offers: 32 bits, little-endian `0x00RRGGBB`.
    pub const SERVER: PixelFormat = PixelFormat {
        bits_per_pixel: 32,
        depth: 24,
        big_endian: false,
        red_max: 255,
        green_max: 255,
        blue_max: 255,
        red_shift: 16,
        green_shift: 8,
        blue_shift: 0,
    };

    /// Accept 8-, 16- or 32-bit true colour only. Reject colour maps and channels
    /// that extend past the pixel.
    pub fn parse(raw: &[u8; 16]) -> Option<PixelFormat> {
        let format = PixelFormat {
            bits_per_pixel: raw[0],
            depth: raw[1],
            big_endian: raw[2] != 0,
            red_max: u16::from_be_bytes([raw[4], raw[5]]),
            green_max: u16::from_be_bytes([raw[6], raw[7]]),
            blue_max: u16::from_be_bytes([raw[8], raw[9]]),
            red_shift: raw[10],
            green_shift: raw[11],
            blue_shift: raw[12],
        };
        let true_color = raw[3] != 0;
        let fits = |max: u16, shift: u8| {
            u32::from(shift) < u32::from(format.bits_per_pixel)
                && (u64::from(max) << shift) < (1u64 << format.bits_per_pixel)
        };
        (true_color
            && matches!(format.bits_per_pixel, 8 | 16 | 32)
            && fits(format.red_max, format.red_shift)
            && fits(format.green_max, format.green_shift)
            && fits(format.blue_max, format.blue_shift))
        .then_some(format)
    }

    pub fn encode(&self) -> [u8; 16] {
        let mut raw = [0u8; 16];
        raw[0] = self.bits_per_pixel;
        raw[1] = self.depth;
        raw[2] = u8::from(self.big_endian);
        raw[3] = 1;
        raw[4..6].copy_from_slice(&self.red_max.to_be_bytes());
        raw[6..8].copy_from_slice(&self.green_max.to_be_bytes());
        raw[8..10].copy_from_slice(&self.blue_max.to_be_bytes());
        raw[10] = self.red_shift;
        raw[11] = self.green_shift;
        raw[12] = self.blue_shift;
        raw
    }

    pub fn bytes_per_pixel(&self) -> usize {
        usize::from(self.bits_per_pixel / 8)
    }

    /// The client's pixel value of `rgb`.
    pub fn value(&self, rgb: u32) -> u32 {
        let scale = |channel: u32, max: u16| (channel * u32::from(max) + 127) / 255;
        let (r, g, b) = ((rgb >> 16) & 0xff, (rgb >> 8) & 0xff, rgb & 0xff);
        (scale(r, self.red_max) << self.red_shift)
            | (scale(g, self.green_max) << self.green_shift)
            | (scale(b, self.blue_max) << self.blue_shift)
    }

    fn bytes(&self, value: u32) -> [u8; 4] {
        match (self.bits_per_pixel, self.big_endian) {
            (32, false) => value.to_le_bytes(),
            (32, true) => value.to_be_bytes(),
            (16, false) => {
                let [a, b] = (value as u16).to_le_bytes();
                [a, b, 0, 0]
            }
            (16, true) => {
                let [a, b] = (value as u16).to_be_bytes();
                [a, b, 0, 0]
            }
            _ => [value as u8, 0, 0, 0],
        }
    }

    /// Append `rgb` as a PIXEL.
    pub fn put(&self, rgb: u32, out: &mut Vec<u8>) {
        let bytes = self.bytes(self.value(rgb));
        out.extend_from_slice(&bytes[..self.bytes_per_pixel()]);
    }

    /// Red, green and blue in a byte each: Tight's TPIXEL and its JPEG.
    pub fn is_rgb888(&self) -> bool {
        self.bits_per_pixel == 32
            && self.depth == 24
            && self.red_max == 255
            && self.green_max == 255
            && self.blue_max == 255
    }

    /// Tight's TPIXEL: three bytes R, G, B when [`Self::is_rgb888`], else a PIXEL.
    pub fn put_tpixel(&self, rgb: u32, out: &mut Vec<u8>) {
        if self.is_rgb888() {
            out.extend_from_slice(&[(rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8]);
        } else {
            self.put(rgb, out);
        }
    }

    pub fn tpixel_len(&self) -> usize {
        if self.is_rgb888() {
            3
        } else {
            self.bytes_per_pixel()
        }
    }

    /// For a 32-bit PIXEL of depth at most 24, ZRLE drops the high byte if the colours
    /// fit in the low three bytes, or the low byte if they fit in the high three.
    /// Otherwise CPIXEL keeps every byte.
    fn cpixel_drop(&self) -> Option<usize> {
        if self.bits_per_pixel != 32 || self.depth > 24 {
            return None;
        }
        let top = |max: u16, shift: u8| u32::from(shift) + (16 - max.leading_zeros());
        let bottom = [self.red_shift, self.green_shift, self.blue_shift]
            .into_iter()
            .min()
            .unwrap_or(0);
        let highest = top(self.red_max, self.red_shift)
            .max(top(self.green_max, self.green_shift))
            .max(top(self.blue_max, self.blue_shift));
        let most_significant = if self.big_endian { 0 } else { 3 };
        if highest <= 24 {
            Some(most_significant)
        } else if bottom >= 8 {
            Some(3 - most_significant)
        } else {
            None
        }
    }

    pub fn cpixel_len(&self) -> usize {
        match self.cpixel_drop() {
            Some(_) => 3,
            None => self.bytes_per_pixel(),
        }
    }

    /// ZRLE's CPIXEL.
    pub fn put_cpixel(&self, rgb: u32, out: &mut Vec<u8>) {
        let bytes = self.bytes(self.value(rgb));
        match self.cpixel_drop() {
            Some(drop) => {
                for (i, byte) in bytes.iter().enumerate() {
                    if i != drop {
                        out.push(*byte);
                    }
                }
            }
            None => out.extend_from_slice(&bytes[..self.bytes_per_pixel()]),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::tests::NOVNC;

    #[test]
    fn a_format_round_trips_and_colour_maps_are_refused() {
        let raw = NOVNC.encode();
        assert_eq!(PixelFormat::parse(&raw), Some(NOVNC));
        let mut colour_map = raw;
        colour_map[3] = 0;
        assert_eq!(PixelFormat::parse(&colour_map), None);
        let mut outside = raw;
        outside[10] = 30;
        assert_eq!(PixelFormat::parse(&outside), None);
    }

    #[test]
    fn pixels_follow_the_client_layout() {
        let mut out = Vec::new();
        NOVNC.put(0x00_11_22_33, &mut out);
        assert_eq!(out, [0x11, 0x22, 0x33, 0]);
        let rgb565 = PixelFormat {
            bits_per_pixel: 16,
            depth: 16,
            big_endian: true,
            red_max: 31,
            green_max: 63,
            blue_max: 31,
            red_shift: 11,
            green_shift: 5,
            blue_shift: 0,
        };
        out.clear();
        rgb565.put(0x00_ff_00_ff, &mut out);
        assert_eq!(out, [0xf8, 0x1f]);
    }

    #[test]
    fn cpixels_drop_the_unused_byte() {
        let mut out = Vec::new();
        NOVNC.put_cpixel(0x00_11_22_33, &mut out);
        assert_eq!(out, [0x11, 0x22, 0x33]);
        out.clear();
        let high = PixelFormat {
            red_shift: 24,
            green_shift: 16,
            blue_shift: 8,
            depth: 24,
            ..PixelFormat::SERVER
        };
        high.put_cpixel(0x00_11_22_33, &mut out);
        assert_eq!(
            out,
            [0x33, 0x22, 0x11],
            "little-endian, lowest byte dropped"
        );
        let mut tpixel = Vec::new();
        NOVNC.put_tpixel(0x00_11_22_33, &mut tpixel);
        assert_eq!(tpixel, [0x11, 0x22, 0x33], "R, G, B");
    }
}
