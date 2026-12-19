// SPDX-License-Identifier: Apache-2.0
//
// The VGA's I/O registers, without a display (local patch, see VENDOR.md). Windows before
// Vista starts its display through vga.sys, which looks for a VGA by reading back its graphics
// controller's and sequencer's registers; text-mode setup without one stops ("Setup
// encountered an error while initializing your computer's video"). Each register keeps what
// the guest writes, input status 1 toggles retrace so loops waiting for it end, and video
// memory stays plain RAM, as the paravirtual BIOS leaves it. Only BIOS guests that ask for it
// get it (`Payload::with_vga`).

use crate::bus::BusDevice;

/// The VGA's ports: 3B0h–3DFh, monochrome and color CRTC aliases included.
pub const VGA_PORT: u64 = 0x3b0;
pub const VGA_PORT_LEN: u64 = 0x30;

// Offsets from VGA_PORT.
const CRTC_INDEX_MONO: u64 = 0x04;
const CRTC_DATA_MONO: u64 = 0x05;
const STATUS_1_MONO: u64 = 0x0a;
const ATC: u64 = 0x10;
const ATC_DATA: u64 = 0x11;
const MISC_WRITE: u64 = 0x12; // reads input status 0
const ENABLE: u64 = 0x13;
const SEQ_INDEX: u64 = 0x14;
const SEQ_DATA: u64 = 0x15;
const PEL_MASK: u64 = 0x16;
const DAC_READ_INDEX: u64 = 0x17; // reads the DAC state
const DAC_WRITE_INDEX: u64 = 0x18;
const DAC_DATA: u64 = 0x19;
const FEATURE_READ: u64 = 0x1a;
const MISC_READ: u64 = 0x1c;
const GC_INDEX: u64 = 0x1e;
const GC_DATA: u64 = 0x1f;
const CRTC_INDEX: u64 = 0x24;
const CRTC_DATA: u64 = 0x25;
const STATUS_1: u64 = 0x2a; // writes feature control

/// Input status 1: display disabled and vertical retrace.
const RETRACE: u8 = 0x09;

pub struct VgaRegisters {
    misc: u8,
    feature: u8,
    seq_index: u8,
    seq: [u8; 8],
    gc_index: u8,
    gc: [u8; 16],
    crtc_index: u8,
    crtc: [u8; 32],
    atc_index: u8,
    /// Whether the next write to ATC is data rather than an index.
    atc_data: bool,
    atc: [u8; 32],
    pel_mask: u8,
    dac_read: u8,
    dac_write: u8,
    /// Which of the red, green and blue components the next DAC data access is.
    dac_step: usize,
    /// Whether the DAC was last given a read index rather than a write one.
    dac_reading: bool,
    dac: [[u8; 3]; 256],
    retrace: bool,
}

impl Default for VgaRegisters {
    fn default() -> Self {
        Self::new()
    }
}

impl VgaRegisters {
    /// A VGA whose miscellaneous output, sequencer and graphics controller are as a BIOS leaves
    /// them in 80x25 color text mode: color I/O addresses, RAM enabled. The CRTC and attribute
    /// controller start zeroed: nothing reads them before setting them.
    pub fn new() -> Self {
        VgaRegisters {
            misc: 0x67,
            feature: 0,
            seq_index: 0,
            seq: [0x03, 0x00, 0x03, 0x00, 0x02, 0, 0, 0],
            gc_index: 0,
            gc: [0, 0, 0, 0, 0, 0x10, 0x0e, 0, 0xff, 0, 0, 0, 0, 0, 0, 0],
            crtc_index: 0,
            crtc: [0; 32],
            atc_index: 0,
            atc_data: false,
            atc: [0; 32],
            pel_mask: 0xff,
            dac_read: 0,
            dac_write: 0,
            dac_step: 0,
            dac_reading: false,
            dac: [[0; 3]; 256],
            retrace: false,
        }
    }

    /// Whether `offset` is a CRTC or input status 1 port of the other address set than the one
    /// the miscellaneous output's bit 0 selects (color at 3Dxh, monochrome at 3Bxh): the VGA
    /// does not decode it.
    fn undecoded(&self, offset: u64) -> bool {
        let color = self.misc & 1 != 0;
        match offset {
            CRTC_INDEX_MONO | CRTC_DATA_MONO | STATUS_1_MONO => color,
            CRTC_INDEX | CRTC_DATA | STATUS_1 => !color,
            _ => false,
        }
    }

    fn read_byte(&mut self, offset: u64) -> u8 {
        if self.undecoded(offset) {
            return 0xff;
        }
        match offset {
            CRTC_INDEX | CRTC_INDEX_MONO => self.crtc_index,
            CRTC_DATA | CRTC_DATA_MONO => self.crtc[usize::from(self.crtc_index & 0x1f)],
            STATUS_1 | STATUS_1_MONO => {
                self.atc_data = false;
                self.retrace = !self.retrace;
                if self.retrace { RETRACE } else { 0 }
            }
            ATC => self.atc_index,
            ATC_DATA => self.atc[usize::from(self.atc_index & 0x1f)],
            MISC_WRITE => 0x10,
            ENABLE => 1,
            SEQ_INDEX => self.seq_index,
            SEQ_DATA => self.seq[usize::from(self.seq_index & 0x07)],
            PEL_MASK => self.pel_mask,
            // The DAC state: 3 after a read index, 0 after a write one.
            DAC_READ_INDEX => {
                if self.dac_reading {
                    3
                } else {
                    0
                }
            }
            DAC_WRITE_INDEX => self.dac_write,
            DAC_DATA => {
                let v = self.dac[usize::from(self.dac_read)][self.dac_step];
                self.dac_advance(false);
                v
            }
            FEATURE_READ => self.feature,
            MISC_READ => self.misc,
            GC_INDEX => self.gc_index,
            GC_DATA => self.gc[usize::from(self.gc_index & 0x0f)],
            _ => 0xff,
        }
    }

    fn write_byte(&mut self, offset: u64, v: u8) {
        if self.undecoded(offset) {
            return;
        }
        match offset {
            CRTC_INDEX | CRTC_INDEX_MONO => self.crtc_index = v,
            CRTC_DATA | CRTC_DATA_MONO => self.crtc[usize::from(self.crtc_index & 0x1f)] = v,
            STATUS_1 | STATUS_1_MONO => self.feature = v,
            ATC => {
                if self.atc_data {
                    self.atc[usize::from(self.atc_index & 0x1f)] = v;
                } else {
                    self.atc_index = v;
                }
                self.atc_data = !self.atc_data;
            }
            MISC_WRITE => self.misc = v,
            SEQ_INDEX => self.seq_index = v,
            SEQ_DATA => self.seq[usize::from(self.seq_index & 0x07)] = v,
            PEL_MASK => self.pel_mask = v,
            DAC_READ_INDEX => {
                self.dac_read = v;
                self.dac_step = 0;
                self.dac_reading = true;
            }
            DAC_WRITE_INDEX => {
                self.dac_write = v;
                self.dac_step = 0;
                self.dac_reading = false;
            }
            DAC_DATA => {
                self.dac[usize::from(self.dac_write)][self.dac_step] = v & 0x3f;
                self.dac_advance(true);
            }
            GC_INDEX => self.gc_index = v,
            GC_DATA => self.gc[usize::from(self.gc_index & 0x0f)] = v,
            _ => {}
        }
    }

    /// The next DAC component, then the next entry after blue.
    fn dac_advance(&mut self, write: bool) {
        self.dac_step += 1;
        if self.dac_step == 3 {
            self.dac_step = 0;
            let index = if write {
                &mut self.dac_write
            } else {
                &mut self.dac_read
            };
            *index = index.wrapping_add(1);
        }
    }
}

impl BusDevice for VgaRegisters {
    /// A word or dword access is that many byte accesses at consecutive ports, as on a PC's
    /// 8-bit VGA: `out dx, ax` on an index port writes the index, then the data.
    fn read(&mut self, _vcpuid: u64, offset: u64, data: &mut [u8]) {
        for (i, b) in data.iter_mut().enumerate() {
            *b = self.read_byte(offset + i as u64);
        }
    }

    fn write(&mut self, _vcpuid: u64, offset: u64, data: &[u8]) {
        for (i, &b) in data.iter().enumerate() {
            self.write_byte(offset + i as u64, b);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outb(vga: &mut VgaRegisters, port: u64, v: u8) {
        vga.write(0, port - VGA_PORT, &[v]);
    }

    fn inb(vga: &mut VgaRegisters, port: u64) -> u8 {
        let mut b = [0];
        vga.read(0, port - VGA_PORT, &mut b);
        b[0]
    }

    /// vga.sys's `VgaIsPresent`: the graphics controller's read map and bit mask, then the
    /// sequencer's chain-4 bit, each read back.
    #[test]
    fn vga_sys_finds_a_vga() {
        let mut vga = VgaRegisters::new();
        outb(&mut vga, 0x3ce, 4);
        outb(&mut vga, 0x3cf, 3);
        outb(&mut vga, 0x3ce, 4);
        assert_eq!(inb(&mut vga, 0x3ce) & 0x0f, 4);
        assert_eq!(inb(&mut vga, 0x3cf) & 0x03, 3);
        outb(&mut vga, 0x3ce, 8);
        outb(&mut vga, 0x3cf, 0xbb);
        assert_eq!(inb(&mut vga, 0x3ce) & 0x0f, 8);
        assert_eq!(inb(&mut vga, 0x3cf), 0xbb);
        outb(&mut vga, 0x3ce, 4);
        assert_eq!(inb(&mut vga, 0x3cf) & 0x03, 3);

        outb(&mut vga, 0x3c4, 4);
        assert_eq!(inb(&mut vga, 0x3c4) & 0x07, 4);
        let mode = inb(&mut vga, 0x3c5);
        outb(&mut vga, 0x3c5, mode ^ 0x08);
        assert_eq!(inb(&mut vga, 0x3c5), mode ^ 0x08);
        // Color I/O addresses, as text mode 3 leaves them.
        assert_eq!(inb(&mut vga, 0x3cc) & 1, 1);
    }

    #[test]
    fn a_word_write_sets_the_index_then_the_data() {
        let mut vga = VgaRegisters::new();
        vga.write(0, 0x3d4 - VGA_PORT, &[0x0e, 0x12]);
        outb(&mut vga, 0x3d4, 0x0e);
        assert_eq!(inb(&mut vga, 0x3d5), 0x12);
    }

    #[test]
    fn retrace_toggles_and_resets_the_attribute_flip_flop() {
        let mut vga = VgaRegisters::new();
        let a = inb(&mut vga, 0x3da);
        let b = inb(&mut vga, 0x3da);
        assert_ne!(a & 0x08, b & 0x08);
        outb(&mut vga, 0x3c0, 0x10);
        inb(&mut vga, 0x3da);
        // Index again after the reset, then data.
        outb(&mut vga, 0x3c0, 0x12);
        outb(&mut vga, 0x3c0, 0x0f);
        assert_eq!(inb(&mut vga, 0x3c0), 0x12);
        assert_eq!(inb(&mut vga, 0x3c1), 0x0f);
    }

    #[test]
    fn the_dac_cycles_through_red_green_blue() {
        let mut vga = VgaRegisters::new();
        outb(&mut vga, 0x3c8, 0xff);
        for v in [1, 2, 3, 4] {
            outb(&mut vga, 0x3c9, v);
        }
        assert_eq!(inb(&mut vga, 0x3c8), 0);
        assert_eq!(inb(&mut vga, 0x3c7), 0, "writing");
        outb(&mut vga, 0x3c7, 0xff);
        assert_eq!(inb(&mut vga, 0x3c7), 3, "reading");
        assert_eq!([0; 3].map(|_| inb(&mut vga, 0x3c9)), [1, 2, 3], "entry 255");
        assert_eq!(inb(&mut vga, 0x3c9), 4, "entry 0 after it");
    }

    /// Only the CRTC and input status 1 of the address set miscellaneous output selects
    /// decode: a probe of the other leaves the attribute flip-flop alone.
    #[test]
    fn only_the_selected_crtc_addresses_decode() {
        let mut vga = VgaRegisters::new();
        outb(&mut vga, 0x3c0, 0x10);
        assert_eq!(inb(&mut vga, 0x3ba), 0xff);
        outb(&mut vga, 0x3b4, 0x0e);
        outb(&mut vga, 0x3c0, 0x0c);
        assert_eq!(
            inb(&mut vga, 0x3c1),
            0x0c,
            "still data after the mono probe"
        );
        outb(&mut vga, 0x3d4, 0x0a);
        assert_eq!(inb(&mut vga, 0x3d4), 0x0a);
        // Monochrome: the 3Bxh set decodes instead.
        outb(&mut vga, 0x3c2, 0x66);
        assert_eq!(inb(&mut vga, 0x3d4), 0xff);
        assert_eq!(inb(&mut vga, 0x3b4), 0x0a);
    }
}
