// Copyright 2026 The virtkit Authors.
// SPDX-License-Identifier: Apache-2.0

//! QEMU's `bochs-display` (local patch, see VENDOR.md): a PCI display function without legacy
//! VGA. Its ID is `1234:1111` and its class is 03/80/00. BAR0 is a linear framebuffer that the
//! VMM maps into guest memory ([`FramebufferWindow`]). BAR2 holds the EDID at 0, the DISPI (VBE)
//! registers at 0x500 and QEMU's extended registers at 0x600. The guest drivers are edk2's
//! QemuVideoDxe and Linux's bochs-drm.

use std::sync::{Arc, Mutex};

use crate::pci::{PCI_CONVENTIONAL_CONFIG_SPACE_SIZE, PciBarAccess, PciFunction};

pub const VENDOR_ID: u16 = 0x1234;
pub const DEVICE_ID: u16 = 0x1111;
const SUBSYSTEM_VENDOR_ID: u16 = 0x1af4;
const SUBSYSTEM_DEVICE_ID: u16 = 0x1100;

/// The size of BAR2, which holds the EDID, the DISPI registers and the extended registers.
pub const MMIO_BAR_SIZE: u64 = 0x1000;
/// QEMU allows framebuffer sizes from 4 MiB to 256 MiB.
pub const MIN_FRAMEBUFFER_SIZE: u64 = 4 << 20;
pub const MAX_FRAMEBUFFER_SIZE: u64 = 256 << 20;

const COMMAND: usize = 0x04;
const BAR0: usize = 0x10;
const BAR2: usize = 0x18;
const COMMAND_MEMORY: u16 = 1 << 1;
const COMMAND_WRITABLE: u16 = 0x0547;
const BAR_PREFETCHABLE: u32 = 1 << 3;

const EDID_SIZE: u64 = 0x400;
const DISPI_OFFSET: u64 = 0x500;
const QEXT_OFFSET: u64 = 0x600;
const QEXT_SIZE: u32 = 8;
const QEXT_LITTLE_ENDIAN: u32 = 0x1e1e_1e1e;
const QEXT_BIG_ENDIAN: u32 = 0xbebe_bebe;

pub const DISPI_INDEX_ID: usize = 0;
pub const DISPI_INDEX_XRES: usize = 1;
pub const DISPI_INDEX_YRES: usize = 2;
pub const DISPI_INDEX_BPP: usize = 3;
pub const DISPI_INDEX_ENABLE: usize = 4;
pub const DISPI_INDEX_BANK: usize = 5;
pub const DISPI_INDEX_VIRT_WIDTH: usize = 6;
pub const DISPI_INDEX_VIRT_HEIGHT: usize = 7;
pub const DISPI_INDEX_X_OFFSET: usize = 8;
pub const DISPI_INDEX_Y_OFFSET: usize = 9;
pub const DISPI_INDEX_VIDEO_MEMORY_64K: usize = 10;
const DISPI_REGISTERS: usize = 11;
/// The newest interface revision, which QEMU reports.
const DISPI_ID5: u16 = 0xb0c5;
const DISPI_ENABLED: u16 = 0x01;

/// The VMM implements this interface to map the framebuffer into guest memory.
pub trait FramebufferWindow: Send {
    /// Map the framebuffer at guest physical address `at`. Pass `None` to remove the mapping.
    /// The display calls `place` after every PCI configuration write. The VMM retries failed
    /// mappings and skips requests that match the current mapping.
    fn place(&mut self, at: Option<u64>);
}

/// The display mode selected by the guest, following QEMU's `bochs_display_get_mode`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mode {
    pub width: u32,
    pub height: u32,
    /// Bytes per pixel: 2 (RGB565) or 4 (XRGB8888).
    pub bytes_per_pixel: u32,
    /// Bytes from one line to the next.
    pub stride: u32,
    /// Where the visible picture starts in the framebuffer.
    pub offset: u64,
    /// XRGB8888 stored big-endian (QEMU's extended byte-order register).
    pub big_endian: bool,
}

impl Mode {
    /// The video memory that the picture needs, counted in full lines as QEMU does.
    pub fn size(&self) -> u64 {
        u64::from(self.stride) * u64::from(self.height)
    }
}

/// The guest writes these registers. The host reads them to determine the display mode.
#[derive(Debug)]
pub struct Registers {
    dispi: [u16; DISPI_REGISTERS],
    big_endian: bool,
    framebuffer_size: u64,
}

impl Registers {
    fn new(framebuffer_size: u64) -> Self {
        Self {
            dispi: [0; DISPI_REGISTERS],
            big_endian: false,
            framebuffer_size,
        }
    }

    fn read(&self, index: usize) -> u16 {
        match index {
            DISPI_INDEX_ID => DISPI_ID5,
            DISPI_INDEX_VIDEO_MEMORY_64K => (self.framebuffer_size >> 16) as u16,
            _ => self.dispi.get(index).copied().unwrap_or(u16::MAX),
        }
    }

    fn write(&mut self, index: usize, value: u16) {
        if let Some(register) = self.dispi.get_mut(index) {
            *register = value;
        }
    }

    /// Return the current mode, or `None` if the display is disabled, the mode is unsupported
    /// or the picture exceeds video memory.
    pub fn mode(&self) -> Option<Mode> {
        let regs = &self.dispi;
        if regs[DISPI_INDEX_ENABLE] & DISPI_ENABLED == 0 {
            return None;
        }
        let bytes_per_pixel = match regs[DISPI_INDEX_BPP] {
            16 => 2,
            32 => 4,
            _ => return None,
        };
        let width = u32::from(regs[DISPI_INDEX_XRES]);
        let height = u32::from(regs[DISPI_INDEX_YRES]);
        if width < 64 || height < 64 {
            return None;
        }
        let stride = u32::from(regs[DISPI_INDEX_VIRT_WIDTH]).max(width) * bytes_per_pixel;
        let offset = u64::from(regs[DISPI_INDEX_X_OFFSET]) * u64::from(bytes_per_pixel)
            + u64::from(regs[DISPI_INDEX_Y_OFFSET]) * u64::from(stride);
        let mode = Mode {
            width,
            height,
            bytes_per_pixel,
            stride,
            offset,
            big_endian: self.big_endian && bytes_per_pixel == 4,
        };
        (offset + mode.size() <= self.framebuffer_size).then_some(mode)
    }
}

pub struct BochsDisplay {
    config: [u8; PCI_CONVENTIONAL_CONFIG_SPACE_SIZE],
    framebuffer_size: u64,
    framebuffer_bar: u32,
    framebuffer_probe: bool,
    mmio_bar: u32,
    mmio_probe: bool,
    edid: Box<[u8]>,
    registers: Arc<Mutex<Registers>>,
    window: Box<dyn FramebufferWindow>,
}

impl BochsDisplay {
    /// Create a display with `framebuffer_size` bytes of video memory. The size must be a power
    /// of two between [`MIN_FRAMEBUFFER_SIZE`] and [`MAX_FRAMEBUFFER_SIZE`]. BAR0 starts at
    /// `framebuffer_bar` and BAR2 starts at `mmio_bar`. The monitor's EDID occupies up to 1 KiB.
    pub fn new(
        framebuffer_size: u64,
        framebuffer_bar: u32,
        mmio_bar: u32,
        edid: &[u8],
        window: Box<dyn FramebufferWindow>,
    ) -> Self {
        assert!(
            framebuffer_size.is_power_of_two()
                && (MIN_FRAMEBUFFER_SIZE..=MAX_FRAMEBUFFER_SIZE).contains(&framebuffer_size),
            "Invalid framebuffer size of {framebuffer_size} bytes. Use a power of two between \
             4 MiB and 256 MiB."
        );
        let mut config = [0u8; PCI_CONVENTIONAL_CONFIG_SPACE_SIZE];
        config[0x00..0x02].copy_from_slice(&VENDOR_ID.to_le_bytes());
        config[0x02..0x04].copy_from_slice(&DEVICE_ID.to_le_bytes());
        config[0x08] = 2;
        // Class: display (0x03), other (0x80).
        config[0x0a] = 0x80;
        config[0x0b] = 0x03;
        config[0x2c..0x2e].copy_from_slice(&SUBSYSTEM_VENDOR_ID.to_le_bytes());
        config[0x2e..0x30].copy_from_slice(&SUBSYSTEM_DEVICE_ID.to_le_bytes());
        // No interrupt.
        config[0x3c] = 0xff;
        let edid = edid[..edid.len().min(EDID_SIZE as usize)].into();
        Self {
            config,
            framebuffer_size,
            framebuffer_bar: framebuffer_bar & Self::framebuffer_mask(framebuffer_size),
            framebuffer_probe: false,
            mmio_bar: mmio_bar & Self::mmio_mask(),
            mmio_probe: false,
            edid,
            registers: Arc::new(Mutex::new(Registers::new(framebuffer_size))),
            window,
        }
    }

    /// Return the shared registers so the host can read the display mode.
    pub fn registers(&self) -> Arc<Mutex<Registers>> {
        self.registers.clone()
    }

    fn framebuffer_mask(size: u64) -> u32 {
        !(size as u32 - 1)
    }

    fn mmio_mask() -> u32 {
        !(MMIO_BAR_SIZE as u32 - 1)
    }

    fn command(&self) -> u16 {
        u16::from_le_bytes([self.config[COMMAND], self.config[COMMAND + 1]])
    }

    fn memory_enabled(&self) -> bool {
        self.command() & COMMAND_MEMORY != 0
    }

    /// Update the framebuffer mapping after a change to BAR0 or the PCI command register.
    fn update_window(&mut self) {
        let at = (self.memory_enabled() && self.framebuffer_bar != 0 && !self.framebuffer_probe)
            .then_some(u64::from(self.framebuffer_bar));
        self.window.place(at);
    }

    fn mmio_offset(&self, address: u64, len: usize) -> Option<u64> {
        if !self.memory_enabled() || self.mmio_bar == 0 || self.mmio_probe {
            return None;
        }
        let offset = address.checked_sub(u64::from(self.mmio_bar))?;
        (offset.checked_add(len as u64)? <= MMIO_BAR_SIZE).then_some(offset)
    }

    fn read_mmio(&self, offset: u64, data: &mut [u8]) {
        for (i, byte) in data.iter_mut().enumerate() {
            let at = offset + i as u64;
            *byte = if at < EDID_SIZE {
                self.edid.get(at as usize).copied().unwrap_or(0)
            } else if (DISPI_OFFSET..DISPI_OFFSET + 2 * DISPI_REGISTERS as u64).contains(&at) {
                let index = ((at - DISPI_OFFSET) / 2) as usize;
                let value = self.registers.lock().unwrap().read(index);
                value.to_le_bytes()[((at - DISPI_OFFSET) % 2) as usize]
            } else if (QEXT_OFFSET..QEXT_OFFSET + u64::from(QEXT_SIZE)).contains(&at) {
                let value = if at < QEXT_OFFSET + 4 {
                    QEXT_SIZE
                } else if self.registers.lock().unwrap().big_endian {
                    QEXT_BIG_ENDIAN
                } else {
                    QEXT_LITTLE_ENDIAN
                };
                value.to_le_bytes()[((at - QEXT_OFFSET) % 4) as usize]
            } else {
                0
            };
        }
    }

    fn write_mmio(&mut self, offset: u64, data: &[u8]) {
        if (DISPI_OFFSET..DISPI_OFFSET + 2 * DISPI_REGISTERS as u64).contains(&offset) {
            let mut registers = self.registers.lock().unwrap();
            for (i, value) in data.iter().copied().enumerate() {
                let at = offset - DISPI_OFFSET + i as u64;
                let index = (at / 2) as usize;
                if index >= DISPI_REGISTERS {
                    break;
                }
                let mut bytes = registers.dispi[index].to_le_bytes();
                bytes[(at % 2) as usize] = value;
                registers.write(index, u16::from_le_bytes(bytes));
            }
        } else if offset == QEXT_OFFSET + 4 && data.len() == 4 {
            let value = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
            let mut registers = self.registers.lock().unwrap();
            match value {
                QEXT_BIG_ENDIAN => registers.big_endian = true,
                QEXT_LITTLE_ENDIAN => registers.big_endian = false,
                _ => {}
            }
        }
    }
}

impl PciFunction for BochsDisplay {
    fn read_config(&mut self, offset: u16, data: &mut [u8]) {
        let start = usize::from(offset);
        for (i, byte) in data.iter_mut().enumerate() {
            let at = start + i;
            *byte = match at {
                BAR0..=0x13 => {
                    let bar = if self.framebuffer_probe {
                        Self::framebuffer_mask(self.framebuffer_size)
                    } else {
                        self.framebuffer_bar
                    };
                    (bar | BAR_PREFETCHABLE).to_le_bytes()[at - BAR0]
                }
                BAR2..=0x1b => {
                    let bar = if self.mmio_probe {
                        Self::mmio_mask()
                    } else {
                        self.mmio_bar
                    };
                    bar.to_le_bytes()[at - BAR2]
                }
                _ => self.config.get(at).copied().unwrap_or(0xff),
            };
        }
    }

    fn write_config(&mut self, offset: u16, data: &[u8]) {
        let start = usize::from(offset);
        if data == u32::MAX.to_le_bytes() && (start == BAR0 || start == BAR2) {
            if start == BAR0 {
                self.framebuffer_probe = true;
            } else {
                self.mmio_probe = true;
            }
            self.update_window();
            return;
        }
        for (i, value) in data.iter().copied().enumerate() {
            let at = start + i;
            match at {
                COMMAND | 0x05 => {
                    let mask = COMMAND_WRITABLE.to_le_bytes()[at - COMMAND];
                    self.config[at] = value & mask;
                }
                BAR0..=0x13 => {
                    self.framebuffer_probe = false;
                    let mut bytes = self.framebuffer_bar.to_le_bytes();
                    bytes[at - BAR0] = value;
                    self.framebuffer_bar =
                        u32::from_le_bytes(bytes) & Self::framebuffer_mask(self.framebuffer_size);
                }
                BAR2..=0x1b => {
                    self.mmio_probe = false;
                    let mut bytes = self.mmio_bar.to_le_bytes();
                    bytes[at - BAR2] = value;
                    self.mmio_bar = u32::from_le_bytes(bytes) & Self::mmio_mask();
                }
                0x3c => self.config[at] = value,
                _ => {}
            }
        }
        self.update_window();
    }

    fn read_bar(&mut self, address: u64, data: &mut [u8]) -> PciBarAccess {
        let Some(offset) = self.mmio_offset(address, data.len()) else {
            return PciBarAccess::Unhandled;
        };
        self.read_mmio(offset, data);
        PciBarAccess::Handled
    }

    fn write_bar(&mut self, address: u64, data: &[u8]) -> PciBarAccess {
        let Some(offset) = self.mmio_offset(address, data.len()) else {
            return PciBarAccess::Unhandled;
        };
        self.write_mmio(offset, data);
        PciBarAccess::Handled
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FB_BAR: u32 = 0xc000_0000;
    const MMIO_BAR: u32 = 0xe010_8000;
    const FB_SIZE: u64 = 16 << 20;

    /// Records the calls that change the mapping.
    #[derive(Clone, Default)]
    struct Window(Arc<Mutex<Vec<Option<u64>>>>);

    impl FramebufferWindow for Window {
        fn place(&mut self, at: Option<u64>) {
            let mut placed = self.0.lock().unwrap();
            if placed.last().copied().flatten() != at {
                placed.push(at);
            }
        }
    }

    fn display() -> (BochsDisplay, Window) {
        let window = Window::default();
        let display = BochsDisplay::new(
            FB_SIZE,
            FB_BAR,
            MMIO_BAR,
            &[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00],
            Box::new(window.clone()),
        );
        (display, window)
    }

    fn config32(display: &mut BochsDisplay, offset: u16) -> u32 {
        let mut raw = [0; 4];
        display.read_config(offset, &mut raw);
        u32::from_le_bytes(raw)
    }

    fn enable(display: &mut BochsDisplay) {
        display.write_config(COMMAND as u16, &COMMAND_MEMORY.to_le_bytes());
    }

    fn dispi_write(display: &mut BochsDisplay, index: usize, value: u16) {
        let address = u64::from(MMIO_BAR) + DISPI_OFFSET + 2 * index as u64;
        assert_eq!(
            display.write_bar(address, &value.to_le_bytes()),
            PciBarAccess::Handled
        );
    }

    fn dispi_read(display: &mut BochsDisplay, index: usize) -> u16 {
        let mut raw = [0; 2];
        let address = u64::from(MMIO_BAR) + DISPI_OFFSET + 2 * index as u64;
        assert_eq!(display.read_bar(address, &mut raw), PciBarAccess::Handled);
        u16::from_le_bytes(raw)
    }

    #[test]
    fn the_function_is_a_bochs_display_without_vga() {
        let (mut display, _) = display();
        assert_eq!(config32(&mut display, 0), 0x1111_1234);
        assert_eq!(
            config32(&mut display, 8),
            0x0380_0002,
            "display, other; rev 2"
        );
        assert_eq!(config32(&mut display, 0x2c), 0x1100_1af4);
        assert_eq!(
            config32(&mut display, 0x3c) >> 8 & 0xff,
            0,
            "no interrupt pin"
        );
        assert_eq!(config32(&mut display, 0x10), FB_BAR | BAR_PREFETCHABLE);
        assert_eq!(config32(&mut display, 0x14), 0, "BAR1 is absent");
        assert_eq!(config32(&mut display, 0x18), MMIO_BAR);
    }

    #[test]
    fn bars_report_their_size_when_probed() {
        let (mut display, _) = display();
        display.write_config(0x10, &u32::MAX.to_le_bytes());
        assert_eq!(
            config32(&mut display, 0x10),
            !(FB_SIZE as u32 - 1) | BAR_PREFETCHABLE
        );
        display.write_config(0x18, &u32::MAX.to_le_bytes());
        assert_eq!(config32(&mut display, 0x18), !(MMIO_BAR_SIZE as u32 - 1));
        display.write_config(0x10, &0xd100_0000u32.to_le_bytes());
        assert_eq!(config32(&mut display, 0x10), 0xd100_0000 | BAR_PREFETCHABLE);
    }

    #[test]
    fn the_framebuffer_is_placed_while_memory_decodes() {
        let (mut display, window) = display();
        enable(&mut display);
        // Probing BAR0 removes the framebuffer mapping. Writing the new address restores the
        // mapping.
        display.write_config(0x10, &u32::MAX.to_le_bytes());
        display.write_config(0x10, &0xc100_0000u32.to_le_bytes());
        display.write_config(COMMAND as u16, &0u16.to_le_bytes());
        assert_eq!(
            *window.0.lock().unwrap(),
            [Some(u64::from(FB_BAR)), None, Some(0xc100_0000), None]
        );
    }

    #[test]
    fn registers_decode_only_while_memory_is_enabled() {
        let (mut display, _) = display();
        let mut raw = [0; 2];
        let id = u64::from(MMIO_BAR) + DISPI_OFFSET;
        assert_eq!(display.read_bar(id, &mut raw), PciBarAccess::Unhandled);
        enable(&mut display);
        assert_eq!(dispi_read(&mut display, DISPI_INDEX_ID), DISPI_ID5);
        assert_eq!(
            display.read_bar(u64::from(MMIO_BAR) + MMIO_BAR_SIZE, &mut raw),
            PciBarAccess::Unhandled
        );
    }

    #[test]
    fn dispi_reports_video_memory_and_keeps_the_mode() {
        let (mut display, _) = display();
        enable(&mut display);
        assert_eq!(
            dispi_read(&mut display, DISPI_INDEX_VIDEO_MEMORY_64K),
            (FB_SIZE >> 16) as u16
        );
        let registers = display.registers();
        assert_eq!(registers.lock().unwrap().mode(), None);
        // Program 1280x800 using the register sequence from QemuVideoDxe's
        // InitializeBochsGraphicsMode.
        dispi_write(&mut display, DISPI_INDEX_ENABLE, 0);
        dispi_write(&mut display, DISPI_INDEX_BPP, 32);
        dispi_write(&mut display, DISPI_INDEX_XRES, 1280);
        dispi_write(&mut display, DISPI_INDEX_VIRT_WIDTH, 1280);
        dispi_write(&mut display, DISPI_INDEX_YRES, 800);
        dispi_write(&mut display, DISPI_INDEX_VIRT_HEIGHT, 800);
        dispi_write(&mut display, DISPI_INDEX_ENABLE, 0x41);
        assert_eq!(dispi_read(&mut display, DISPI_INDEX_XRES), 1280);
        let mode = registers.lock().unwrap().mode().unwrap();
        assert_eq!(
            mode,
            Mode {
                width: 1280,
                height: 800,
                bytes_per_pixel: 4,
                stride: 5120,
                offset: 0,
                big_endian: false,
            }
        );
        // Reject a vertical offset that moves the picture beyond video memory.
        dispi_write(&mut display, DISPI_INDEX_Y_OFFSET, 4000);
        assert_eq!(registers.lock().unwrap().mode(), None);
    }

    #[test]
    fn a_byte_write_changes_half_a_register() {
        let (mut display, _) = display();
        enable(&mut display);
        dispi_write(&mut display, DISPI_INDEX_XRES, 0x1234);
        let high = u64::from(MMIO_BAR) + DISPI_OFFSET + 2 * DISPI_INDEX_XRES as u64 + 1;
        display.write_bar(high, &[0x05]);
        assert_eq!(dispi_read(&mut display, DISPI_INDEX_XRES), 0x0534);
    }

    #[test]
    fn edid_and_extended_registers_read_back() {
        let (mut display, _) = display();
        enable(&mut display);
        let mut edid = [0; 8];
        display.read_bar(u64::from(MMIO_BAR), &mut edid);
        assert_eq!(edid, [0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00]);
        let mut raw = [0; 4];
        display.read_bar(u64::from(MMIO_BAR) + QEXT_OFFSET, &mut raw);
        assert_eq!(u32::from_le_bytes(raw), QEXT_SIZE);
        display.read_bar(u64::from(MMIO_BAR) + QEXT_OFFSET + 4, &mut raw);
        assert_eq!(u32::from_le_bytes(raw), QEXT_LITTLE_ENDIAN);
        display.write_bar(
            u64::from(MMIO_BAR) + QEXT_OFFSET + 4,
            &QEXT_BIG_ENDIAN.to_le_bytes(),
        );
        display.read_bar(u64::from(MMIO_BAR) + QEXT_OFFSET + 4, &mut raw);
        assert_eq!(u32::from_le_bytes(raw), QEXT_BIG_ENDIAN);
    }
}
