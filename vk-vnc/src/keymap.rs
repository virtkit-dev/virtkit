//! Map key events to USB HID usages on page 7. QEMU extended key events identify physical
//! keys by XT scancode (qnum, set 1 with bit 7 set for the 0xE0 prefix). The guest applies
//! its own keyboard layout. Without a recognised scancode, map the keysym to a US key.

/// The HID usage of the key at XT scancode `qnum`.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "each match arm bounds the operands"
)]
pub fn qnum_to_usage(qnum: u32) -> Option<u8> {
    let usage = match qnum {
        0x01 => 0x29,                              // Escape
        0x02..=0x0a => 0x1e + (qnum - 0x02) as u8, // 1-9
        0x0b => 0x27,                              // 0
        0x0c => 0x2d,                              // -
        0x0d => 0x2e,                              // =
        0x0e => 0x2a,                              // Backspace
        0x0f => 0x2b,                              // Tab
        0x10 => 0x14,                              // Q
        0x11 => 0x1a,                              // W
        0x12 => 0x08,                              // E
        0x13 => 0x15,                              // R
        0x14 => 0x17,                              // T
        0x15 => 0x1c,                              // Y
        0x16 => 0x18,                              // U
        0x17 => 0x0c,                              // I
        0x18 => 0x12,                              // O
        0x19 => 0x13,                              // P
        0x1a => 0x2f,                              // [
        0x1b => 0x30,                              // ]
        0x1c => 0x28,                              // Enter
        0x1d => 0xe0,                              // Left Control
        0x1e => 0x04,                              // A
        0x1f => 0x16,                              // S
        0x20 => 0x07,                              // D
        0x21 => 0x09,                              // F
        0x22 => 0x0a,                              // G
        0x23 => 0x0b,                              // H
        0x24 => 0x0d,                              // J
        0x25 => 0x0e,                              // K
        0x26 => 0x0f,                              // L
        0x27 => 0x33,                              // ;
        0x28 => 0x34,                              // '
        0x29 => 0x35,                              // `
        0x2a => 0xe1,                              // Left Shift
        0x2b => 0x31, // backslash (the key left of Enter on ISO keyboards)
        0x2c => 0x1d, // Z
        0x2d => 0x1b, // X
        0x2e => 0x06, // C
        0x2f => 0x19, // V
        0x30 => 0x05, // B
        0x31 => 0x11, // N
        0x32 => 0x10, // M
        0x33 => 0x36, // ,
        0x34 => 0x37, // .
        0x35 => 0x38, // /
        0x36 => 0xe5, // Right Shift
        0x37 => 0x55, // Keypad *
        0x38 => 0xe2, // Left Alt
        0x39 => 0x2c, // Space
        0x3a => 0x39, // Caps Lock
        0x3b..=0x44 => 0x3a + (qnum - 0x3b) as u8, // F1-F10
        0x45 => 0x53, // Num Lock
        0x46 => 0x47, // Scroll Lock
        0x47 => 0x5f, // Keypad 7
        0x48 => 0x60, // Keypad 8
        0x49 => 0x61, // Keypad 9
        0x4a => 0x56, // Keypad -
        0x4b => 0x5c, // Keypad 4
        0x4c => 0x5d, // Keypad 5
        0x4d => 0x5e, // Keypad 6
        0x4e => 0x57, // Keypad +
        0x4f => 0x59, // Keypad 1
        0x50 => 0x5a, // Keypad 2
        0x51 => 0x5b, // Keypad 3
        0x52 => 0x62, // Keypad 0
        0x53 => 0x63, // Keypad .
        0x54 => 0x46, // SysRq (Alt+Print Screen)
        0x56 => 0x64, // the ISO key left of Z (< >)
        0x57 => 0x44, // F11
        0x58 => 0x45, // F12
        0x59 => 0x67, // Keypad =
        0x5d => 0x68, // F13
        0x5e => 0x69, // F14
        0x5f => 0x6a, // F15
        0x70 => 0x88, // Katakana/Hiragana
        0x73 => 0x87, // Ro
        0x79 => 0x8a, // Henkan
        0x7b => 0x8b, // Muhenkan
        0x7d => 0x89, // Yen
        0x7e => 0x85, // Keypad ,
        0x9c => 0x58, // Keypad Enter
        0x9d => 0xe4, // Right Control
        0xa0 => 0x7f, // Mute
        0xae => 0x81, // Volume Down
        0xb0 => 0x80, // Volume Up
        0xb5 => 0x54, // Keypad /
        0xb7 => 0x46, // Print Screen
        0xb8 => 0xe6, // Right Alt (AltGr)
        0xc6 => 0x48, // Pause
        0xc7 => 0x4a, // Home
        0xc8 => 0x52, // Up
        0xc9 => 0x4b, // Page Up
        0xcb => 0x50, // Left
        0xcd => 0x4f, // Right
        0xcf => 0x4d, // End
        0xd0 => 0x51, // Down
        0xd1 => 0x4e, // Page Down
        0xd2 => 0x49, // Insert
        0xd3 => 0x4c, // Delete
        0xdb => 0xe3, // Left GUI (Windows)
        0xdc => 0xe7, // Right GUI
        0xdd => 0x65, // Menu
        0xde => 0x66, // Power
        _ => return None,
    };
    Some(usage)
}

/// Map an X11 keysym to a US key. Shifted and unshifted symbols share a usage because
/// the client sends Shift events separately.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "each match arm bounds the operands"
)]
pub fn keysym_to_usage(keysym: u32) -> Option<u8> {
    let usage = match keysym {
        0x61..=0x7a => 0x04 + (keysym - 0x61) as u8, // a-z
        0x41..=0x5a => 0x04 + (keysym - 0x41) as u8, // A-Z
        0x31..=0x39 => 0x1e + (keysym - 0x31) as u8, // 1-9
        0x30 => 0x27,
        0x21 => 0x1e, // !
        0x40 => 0x1f, // @
        0x23 => 0x20, // #
        0x24 => 0x21, // $
        0x25 => 0x22, // %
        0x5e => 0x23, // ^
        0x26 => 0x24, // &
        0x2a => 0x25, // *
        0x28 => 0x26, // (
        0x29 => 0x27, // )
        0x20 => 0x2c,
        0x2d | 0x5f => 0x2d,
        0x3d | 0x2b => 0x2e,
        0x5b | 0x7b => 0x2f,
        0x5d | 0x7d => 0x30,
        0x5c | 0x7c => 0x31,
        0x3b | 0x3a => 0x33,
        0x27 | 0x22 => 0x34,
        0x60 | 0x7e => 0x35,
        0x2c | 0x3c => 0x36,
        0x2e | 0x3e => 0x37,
        0x2f | 0x3f => 0x38,
        0xff08 => 0x2a,                                    // BackSpace
        0xff09 | 0xfe20 => 0x2b,                           // Tab, ISO_Left_Tab
        0xff0d => 0x28,                                    // Return
        0xff13 => 0x48,                                    // Pause
        0xff14 => 0x47,                                    // Scroll_Lock
        0xff1b => 0x29,                                    // Escape
        0xff50 => 0x4a,                                    // Home
        0xff51 => 0x50,                                    // Left
        0xff52 => 0x52,                                    // Up
        0xff53 => 0x4f,                                    // Right
        0xff54 => 0x51,                                    // Down
        0xff55 => 0x4b,                                    // Page_Up
        0xff56 => 0x4e,                                    // Page_Down
        0xff57 => 0x4d,                                    // End
        0xff61 => 0x46,                                    // Print
        0xff63 => 0x49,                                    // Insert
        0xff67 => 0x65,                                    // Menu
        0xff7f => 0x53,                                    // Num_Lock
        0xff8d => 0x58,                                    // KP_Enter
        0xffaa => 0x55,                                    // KP_Multiply
        0xffab => 0x57,                                    // KP_Add
        0xffad => 0x56,                                    // KP_Subtract
        0xffae => 0x63,                                    // KP_Decimal
        0xffaf => 0x54,                                    // KP_Divide
        0xffb0 => 0x62,                                    // KP_0
        0xffb1..=0xffb9 => 0x59 + (keysym - 0xffb1) as u8, // KP_1-KP_9
        0xffbe..=0xffc9 => 0x3a + (keysym - 0xffbe) as u8, // F1-F12
        0xffe1 => 0xe1,                                    // Shift_L
        0xffe2 => 0xe5,                                    // Shift_R
        0xffe3 => 0xe0,                                    // Control_L
        0xffe4 => 0xe4,                                    // Control_R
        0xffe5 => 0x39,                                    // Caps_Lock
        0xffe9 | 0xffe7 => 0xe2,                           // Alt_L, Meta_L
        0xffea | 0xffe8 | 0xfe03 => 0xe6,                  // Alt_R, Meta_R, ISO_Level3_Shift
        0xffeb => 0xe3,                                    // Super_L
        0xffec => 0xe7,                                    // Super_R
        0xffff => 0x4c,                                    // Delete
        _ => return None,
    };
    Some(usage)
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
    fn scancodes_name_physical_keys() {
        // French A and US Q share scancode 0x10 regardless of the keysym.
        assert_eq!(qnum_to_usage(0x10), Some(0x14));
        assert_eq!(qnum_to_usage(0x02), Some(0x1e));
        assert_eq!(qnum_to_usage(0x0b), Some(0x27));
        assert_eq!(qnum_to_usage(0x44), Some(0x43), "F10");
        assert_eq!(qnum_to_usage(0xb8), Some(0xe6), "AltGr");
        assert_eq!(qnum_to_usage(0x56), Some(0x64), "< >");
        assert_eq!(qnum_to_usage(0x00), None);
    }

    #[test]
    fn keysyms_map_to_us_keys() {
        assert_eq!(keysym_to_usage(u32::from(b'a')), Some(0x04));
        assert_eq!(keysym_to_usage(u32::from(b'Z')), Some(0x1d));
        assert_eq!(keysym_to_usage(u32::from(b'!')), Some(0x1e));
        assert_eq!(keysym_to_usage(0xffc9), Some(0x45), "F12");
        assert_eq!(keysym_to_usage(0xffb9), Some(0x61), "KP_9");
        assert_eq!(keysym_to_usage(0x20ac), None, "the euro sign has no US key");
    }
}
