// Copyright 2026 The virtkit Authors.
// SPDX-License-Identifier: Apache-2.0

//! An ATAPI CD-ROM drive holding an ISO image, read-only (local patch, see VENDOR.md): the
//! SCSI commands (MMC) a Windows installer's CD driver sends to read the disc, whatever
//! carries them. Everything else, writes included, fails with ILLEGAL REQUEST.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

pub const CD_SECTOR: u64 = 2048;
/// The most sectors a CD holds; a bigger image is a DVD.
const CD_MAX_SECTORS: u64 = 359_847;

/// A packet command's end: data in for the host, or CHECK CONDITION with this sense key, ASC
/// and ASCQ.
pub enum Outcome {
    Data(Vec<u8>),
    Check(u8, u8, u8),
}

pub const ILLEGAL_REQUEST: u8 = 0x05;
const INVALID_OPCODE: (u8, u8, u8) = (ILLEGAL_REQUEST, 0x20, 0x00);
const INVALID_FIELD: (u8, u8, u8) = (ILLEGAL_REQUEST, 0x24, 0x00);
const OUT_OF_RANGE: (u8, u8, u8) = (ILLEGAL_REQUEST, 0x21, 0x00);

/// The CD-ROM drive: the image and the sense data of its last failed command.
pub struct Cdrom {
    image: File,
    sectors: u64,
    sense: (u8, u8, u8),
}

impl Cdrom {
    /// A drive holding `image`, an ISO opened read-only.
    pub fn new(image: File) -> io::Result<Cdrom> {
        let sectors = image.metadata()?.len() / CD_SECTOR;
        Ok(Cdrom {
            image,
            sectors,
            sense: (0, 0, 0),
        })
    }

    /// Record `key` as the sense of a command that failed outside [`Cdrom::packet`], such as a
    /// bus-master transfer.
    pub fn fail(&mut self, key: u8) {
        self.sense = (key, 0, 0);
    }

    fn dvd(&self) -> bool {
        self.sectors > CD_MAX_SECTORS
    }

    /// Run the SCSI command `cdb`, whose data in may be up to `room` bytes.
    pub fn packet(&mut self, cdb: &[u8; 16], room: usize) -> Outcome {
        debug!("atapi: packet {:02x?} into {room} bytes", &cdb[..12]);
        let be16 = |i: usize| usize::from(u16::from_be_bytes([cdb[i], cdb[i + 1]]));
        let be32 = |i: usize| u32::from_be_bytes(cdb[i..i + 4].try_into().unwrap());
        let reply = |mut data: Vec<u8>, alloc: usize| {
            data.truncate(alloc);
            Outcome::Data(data)
        };
        let outcome = match cdb[0] {
            // TEST UNIT READY, START STOP UNIT, PREVENT ALLOW MEDIUM REMOVAL, SEEK(10),
            // SYNCHRONIZE CACHE, SET CD SPEED: nothing to do for a loaded, read-only disc.
            0x00 | 0x1b | 0x1e | 0x2b | 0x35 | 0xbb => Outcome::Data(Vec::new()),
            0x03 => {
                let (key, asc, ascq) = std::mem::take(&mut self.sense);
                let mut s = vec![0u8; 18];
                s[0] = 0x70;
                s[2] = key;
                s[7] = 10;
                s[12] = asc;
                s[13] = ascq;
                return reply(s, usize::from(cdb[4]));
            }
            0x12 => {
                let alloc = be16(3);
                if cdb[1] & 1 != 0 {
                    if cdb[2] != 0 {
                        Outcome::Check(INVALID_FIELD.0, INVALID_FIELD.1, INVALID_FIELD.2)
                    } else {
                        reply(vec![0x05, 0x00, 0x00, 0x01, 0x00], alloc)
                    }
                } else {
                    let mut d = vec![0x05, 0x80, 0x05, 0x02, 31, 0, 0, 0];
                    d.extend_from_slice(b"VIRTKIT VIRTUAL CD-ROM  1.0 ");
                    reply(d, alloc)
                }
            }
            0x25 => {
                let mut d = (self.sectors.saturating_sub(1).min(u64::from(u32::MAX)) as u32)
                    .to_be_bytes()
                    .to_vec();
                d.extend_from_slice(&(CD_SECTOR as u32).to_be_bytes());
                Outcome::Data(d)
            }
            0x28 => self.read(u64::from(be32(2)), be16(7) as u64, room),
            0xa8 => self.read(u64::from(be32(2)), u64::from(be32(6)), room),
            0x43 => self.toc(cdb, be16(7)),
            0x46 => reply(self.configuration(), be16(7)),
            0x4a => {
                if cdb[1] & 1 == 0 {
                    Outcome::Check(INVALID_FIELD.0, INVALID_FIELD.1, INVALID_FIELD.2)
                } else if cdb[4] & 0x10 != 0 {
                    // Media class: no change, a disc present.
                    reply(vec![0, 6, 0x04, 0x10, 0, 0x02, 0, 0], be16(7))
                } else {
                    reply(vec![0, 2, 0x80, 0x10], be16(7))
                }
            }
            0x51 if cdb[1] & 7 == 0 => {
                let mut d = vec![0u8; 34];
                d[1] = 32;
                // A complete disc and session, track 1 alone, unrestricted use.
                d[2] = 0x0e;
                d[3] = 1;
                d[4] = 1;
                d[5] = 1;
                d[6] = 1;
                d[7] = 0x20;
                reply(d, be16(7))
            }
            0x5a => self.mode_sense(cdb[2], be16(7)),
            0xbd => reply(vec![0, 0, 0, 0, 0, 1, 0, 0], be16(8)),
            _ => Outcome::Check(INVALID_OPCODE.0, INVALID_OPCODE.1, INVALID_OPCODE.2),
        };
        if let Outcome::Check(key, asc, ascq) = outcome {
            self.sense = (key, asc, ascq);
        } else {
            self.sense = (0, 0, 0);
        }
        outcome
    }

    fn read(&self, lba: u64, count: u64, room: usize) -> Outcome {
        if lba.checked_add(count).is_none_or(|end| end > self.sectors) {
            return Outcome::Check(OUT_OF_RANGE.0, OUT_OF_RANGE.1, OUT_OF_RANGE.2);
        }
        // More than one command moves: refused rather than cut short with a good status.
        if count > room as u64 / CD_SECTOR {
            return Outcome::Check(INVALID_FIELD.0, INVALID_FIELD.1, INVALID_FIELD.2);
        }
        let mut data = vec![0u8; (count * CD_SECTOR) as usize];
        match self.image.read_exact_at(&mut data, lba * CD_SECTOR) {
            Ok(()) => Outcome::Data(data),
            Err(e) => {
                warn!("atapi: reading the CD's sectors {lba}+{count}: {e}");
                // MEDIUM ERROR, unrecovered read error.
                Outcome::Check(0x03, 0x11, 0x00)
            }
        }
    }

    /// READ TOC/PMA/ATIP: the TOC (format 0) or the session info (format 1) of a one-track
    /// data disc.
    fn toc(&self, cdb: &[u8; 16], alloc: usize) -> Outcome {
        let msf = cdb[1] & 2 != 0;
        let address = |lba: u64| -> [u8; 4] {
            if msf {
                let f = lba + 150;
                [
                    0,
                    (f / 75 / 60).min(255) as u8,
                    (f / 75 % 60) as u8,
                    (f % 75) as u8,
                ]
            } else {
                (lba as u32).to_be_bytes()
            }
        };
        let mut d = match cdb[2] & 0x0f {
            // From track 1 (0 reads as 1), or from the lead-out (AAh) alone.
            0 if cdb[6] > 1 && cdb[6] != 0xaa => {
                return Outcome::Check(INVALID_FIELD.0, INVALID_FIELD.1, INVALID_FIELD.2);
            }
            0 => {
                let mut d = vec![0, 0, 1, 1];
                if cdb[6] <= 1 {
                    d.extend_from_slice(&[0, 0x14, 1, 0]);
                    d.extend_from_slice(&address(0));
                }
                d.extend_from_slice(&[0, 0x14, 0xaa, 0]);
                d.extend_from_slice(&address(self.sectors));
                d
            }
            1 => {
                let mut d = vec![0, 0, 1, 1, 0, 0x14, 1, 0];
                d.extend_from_slice(&address(0));
                d
            }
            _ => return Outcome::Check(INVALID_FIELD.0, INVALID_FIELD.1, INVALID_FIELD.2),
        };
        let len = (d.len() - 2) as u16;
        d[..2].copy_from_slice(&len.to_be_bytes());
        d.truncate(alloc);
        Outcome::Data(d)
    }

    /// GET CONFIGURATION: the current profile (DVD-ROM or CD-ROM), then the profile list,
    /// core and removable medium features.
    fn configuration(&self) -> Vec<u8> {
        let current: u16 = if self.dvd() { 0x0010 } else { 0x0008 };
        let mut d = vec![0u8; 8];
        d[6..8].copy_from_slice(&current.to_be_bytes());
        // Profile list: DVD-ROM, CD-ROM.
        d.extend_from_slice(&[0, 0, 0x03, 8]);
        d.extend_from_slice(&[0, 0x10, u8::from(self.dvd()), 0]);
        d.extend_from_slice(&[0, 0x08, u8::from(!self.dvd()), 0]);
        // Core: ATAPI, data block error reporting.
        d.extend_from_slice(&[0, 1, 0x0b, 8, 0, 0, 0, 2, 1, 0, 0, 0]);
        // Removable medium: a tray that ejects and locks.
        d.extend_from_slice(&[0, 3, 0x03, 4, 0x29, 0, 0, 0]);
        let len = (d.len() - 4) as u32;
        d[..4].copy_from_slice(&len.to_be_bytes());
        d
    }

    /// MODE SENSE(10): the error recovery (01h) and capabilities (2Ah) pages.
    fn mode_sense(&self, page: u8, alloc: usize) -> Outcome {
        let recovery: &[u8] = &[0x01, 0x06, 0x00, 0x05, 0, 0, 0, 0];
        let capabilities: &[u8] = &[
            0x2a, 0x12, 0x3b, 0x00, 0x71, 0x60, 0x29, 0x00, 0x02, 0xc0, 0x00, 0x02, 0x02, 0x00,
            0x02, 0xc0, 0x00, 0x00, 0x00, 0x00,
        ];
        let mut d = vec![0u8; 8];
        match page & 0x3f {
            0x01 => d.extend_from_slice(recovery),
            0x2a => d.extend_from_slice(capabilities),
            0x3f => {
                d.extend_from_slice(recovery);
                d.extend_from_slice(capabilities);
            }
            _ => return Outcome::Check(INVALID_FIELD.0, INVALID_FIELD.1, INVALID_FIELD.2),
        }
        let len = (d.len() - 2) as u16;
        d[..2].copy_from_slice(&len.to_be_bytes());
        d[2] = 0x70; // medium type: door closed, no disc type
        d.truncate(alloc);
        Outcome::Data(d)
    }
}

/// IDENTIFY PACKET DEVICE's data: a removable CD-ROM taking 12-byte packets, PIO only.
pub fn identify_packet() -> Vec<u8> {
    let mut w = [0u16; 256];
    let mut text = |at: usize, words: usize, s: &str| {
        let mut b = s.as_bytes().to_vec();
        b.resize(words * 2, b' ');
        for i in 0..words {
            w[at + i] = u16::from_be_bytes([b[2 * i], b[2 * i + 1]]);
        }
    };
    text(10, 10, "VK00000001");
    text(23, 4, "1.0");
    text(27, 20, "VIRTKIT VIRTUAL CD-ROM");
    w[0] = 0x85c0;
    // LBA and DMA; multiword DMA modes 0 to 2, mode 2 reported selected whatever SET
    // FEATURES chose: the mode changes nothing here.
    w[49] = 0x0300;
    w[53] = 0x0002;
    w[63] = 0x0407;
    w[64] = 0x0003;
    w[65..69].fill(120);
    w[71] = 30;
    w[72] = 30;
    w[80] = 0x007e;
    w[82] = 0x0014;
    w[83] = 0x4000;
    w[84] = 0x4000;
    w[85] = 0x0014;
    w[87] = 0x4000;
    w.iter().flat_map(|w| w.to_le_bytes()).collect()
}
