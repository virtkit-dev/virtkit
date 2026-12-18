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

    /// Parse the pixel format from a SetPixelFormat message. Accept only 8-, 16- or
    /// 32-bit true colour. Each channel must use at least one bit. Channels cannot
    /// overlap, and the depth must cover all channel bits. Return `None` for an invalid
    /// format.
    pub fn parse(raw: &[u8; 16]) -> Option<PixelFormat> {
        let [
            bits_per_pixel,
            depth,
            big_endian,
            true_colour,
            max @ ..,
            red_shift,
            green_shift,
            blue_shift,
            _,
            _,
            _,
        ] = *raw;
        let [
            red_high,
            red_low,
            green_high,
            green_low,
            blue_high,
            blue_low,
        ] = max;
        let format = PixelFormat {
            bits_per_pixel,
            depth,
            big_endian: big_endian != 0,
            red_max: u16::from_be_bytes([red_high, red_low]),
            green_max: u16::from_be_bytes([green_high, green_low]),
            blue_max: u16::from_be_bytes([blue_high, blue_low]),
            red_shift,
            green_shift,
            blue_shift,
        };
        if true_colour == 0 || !matches!(bits_per_pixel, 8 | 16 | 32) {
            return None;
        }
        // Track the bits already used by earlier channels.
        let mut used = 0u64;
        for (max, shift) in format.channels() {
            // The maximum of a channel of n bits is 2^n - 1.
            let contiguous = max != 0 && max.checked_add(1).is_none_or(u16::is_power_of_two);
            if !contiguous || shift >= bits_per_pixel {
                return None;
            }
            let mask = u64::from(max) << shift;
            if mask >> bits_per_pixel != 0 || used & mask != 0 {
                return None;
            }
            used |= mask;
        }
        (used.count_ones() <= u32::from(depth) && depth <= bits_per_pixel).then_some(format)
    }

    /// The maximum and the shift of red, green and blue.
    fn channels(&self) -> [(u16, u8); 3] {
        [
            (self.red_max, self.red_shift),
            (self.green_max, self.green_shift),
            (self.blue_max, self.blue_shift),
        ]
    }

    pub fn encode(&self) -> [u8; 16] {
        let [red_high, red_low] = self.red_max.to_be_bytes();
        let [green_high, green_low] = self.green_max.to_be_bytes();
        let [blue_high, blue_low] = self.blue_max.to_be_bytes();
        [
            self.bits_per_pixel,
            self.depth,
            u8::from(self.big_endian),
            1,
            red_high,
            red_low,
            green_high,
            green_low,
            blue_high,
            blue_low,
            self.red_shift,
            self.green_shift,
            self.blue_shift,
            0,
            0,
            0,
        ]
    }

    pub fn bytes_per_pixel(&self) -> usize {
        usize::from(self.bits_per_pixel / 8)
    }

    /// Convert `rgb` to the client's pixel format.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "`parse` bounds the shifts, and 255 * 65535 + 127 fits in 32 bits"
    )]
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
        out.extend(bytes.iter().take(self.bytes_per_pixel()));
    }

    /// Return true when Tight can represent each colour channel with one byte and use JPEG
    /// encoding.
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
        // The first bit above the channel, and the channel's lowest bit.
        let top = |(max, shift): (u16, u8)| u32::from(shift).saturating_add(max.count_ones());
        let highest = self.channels().into_iter().map(top).max().unwrap_or(0);
        let bottom = self.red_shift.min(self.green_shift).min(self.blue_shift);
        let (most_significant, least_significant) = if self.big_endian { (0, 3) } else { (3, 0) };
        if highest <= 24 {
            Some(most_significant)
        } else if bottom >= 8 {
            Some(least_significant)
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
            None => out.extend(bytes.iter().take(self.bytes_per_pixel())),
        }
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
    use crate::tests::NOVNC;

    #[test]
    fn a_format_round_trips_and_invalid_formats_are_refused() {
        let raw = NOVNC.encode();
        assert_eq!(PixelFormat::parse(&raw), Some(NOVNC));
        let mut colour_map = raw;
        colour_map[3] = 0;
        assert_eq!(PixelFormat::parse(&colour_map), None);
        for (invalid, why) in [
            (
                PixelFormat {
                    red_shift: 30,
                    ..NOVNC
                },
                "red extends past the pixel",
            ),
            (
                PixelFormat {
                    red_shift: 40,
                    ..NOVNC
                },
                "red starts past the pixel",
            ),
            (
                PixelFormat {
                    green_shift: 0,
                    blue_shift: 0,
                    ..NOVNC
                },
                "all channels use the same bits",
            ),
            (
                PixelFormat {
                    green_shift: 7,
                    ..NOVNC
                },
                "red and green share one bit",
            ),
            (
                PixelFormat {
                    blue_max: 0,
                    ..NOVNC
                },
                "blue has no bits",
            ),
            (
                PixelFormat {
                    red_max: 0b101,
                    ..NOVNC
                },
                "red skips a bit",
            ),
            (PixelFormat { depth: 23, ..NOVNC }, "24 bits in depth 23"),
            (PixelFormat { depth: 33, ..NOVNC }, "depth 33 in 32 bits"),
            (
                PixelFormat {
                    bits_per_pixel: 24,
                    ..NOVNC
                },
                "24-bit pixels",
            ),
        ] {
            assert_eq!(PixelFormat::parse(&invalid.encode()), None, "{why}");
        }
        for valid in [
            PixelFormat { depth: 32, ..NOVNC },
            // BGR233, the smallest format that viewers offer.
            PixelFormat {
                bits_per_pixel: 8,
                depth: 8,
                red_max: 7,
                green_max: 7,
                blue_max: 3,
                red_shift: 0,
                green_shift: 3,
                blue_shift: 6,
                ..NOVNC
            },
            // A 16-bit channel, whose maximum is the largest value of the field.
            PixelFormat {
                depth: 32,
                red_max: u16::MAX,
                green_shift: 16,
                blue_shift: 24,
                ..NOVNC
            },
        ] {
            assert_eq!(PixelFormat::parse(&valid.encode()), Some(valid));
        }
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
