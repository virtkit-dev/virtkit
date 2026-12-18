// Copyright 2026 The virtkit Authors.
// SPDX-License-Identifier: Apache-2.0

//! A legacy-mode IDE controller with ATAPI CD-ROM drives as its channels' masters (local
//! patch, see VENDOR.md): the CDs a Windows installer reads, the primary's the one the
//! paravirtual BIOS started it from (El Torito). Every Windows from XP on drives it in-box
//! (`atapi.sys`).
//!
//! It is only there when a VM boots an ISO and keeps to what reading a CD takes: PIO alone (no
//! bus-master DMA), the ATAPI subset of ATA, and the two channels' fixed ports and IRQs 14 and
//! 15; a channel without a drive reads as empty. The guest's driver identifying or using a
//! drive turns the paravirtual BIOS off.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use utils::eventfd::EventFd;

use crate::BusDevice;
use crate::atapi::{Cdrom, Outcome, identify_packet};
use crate::pci::{PCI_CONVENTIONAL_CONFIG_SPACE_SIZE, PCI_UNIMPLEMENTED_READ_BYTE, PciBarAccess};

/// The primary channel's command block (1F0h–1F7h), control register (3F6h) and IRQ.
pub const IDE_PRIMARY: u64 = 0x1f0;
pub const IDE_PRIMARY_CONTROL: u64 = 0x3f6;
pub const IDE_IRQ: u32 = arch::x86_64::layout::IDE_GSIS[0];
/// The secondary channel's.
pub const IDE_SECONDARY: u64 = 0x170;
pub const IDE_SECONDARY_CONTROL: u64 = 0x376;
pub const IDE_SECONDARY_IRQ: u32 = arch::x86_64::layout::IDE_GSIS[1];
pub const IDE_COMMAND_LEN: u64 = 8;

// The command block's registers.
const DATA: u64 = 0;
const FEATURES: u64 = 1;
const COUNT: u64 = 2;
const LBA_LOW: u64 = 3;
const LBA_MID: u64 = 4;
const LBA_HIGH: u64 = 5;
const DEVICE: u64 = 6;
const STATUS: u64 = 7;

const BSY: u8 = 0x80;
const DRDY: u8 = 0x40;
const DSC: u8 = 0x10;
const DRQ: u8 = 0x08;
const ERR: u8 = 0x01;
const ABRT: u8 = 0x04;
const READY: u8 = DRDY | DSC;
/// Device control: interrupts off, software reset.
const NIEN: u8 = 0x02;
const SRST: u8 = 0x04;
/// The interrupt reason, in the sector count: command packet wanted, data in, completion.
const REASON_PACKET: u8 = 0x01;
const REASON_DATA_IN: u8 = 0x02;
const REASON_DONE: u8 = 0x03;
/// The most a single packet command reads, whatever it asks for.
const MAX_TRANSFER: usize = 16 << 20;

#[derive(Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    /// Taking the 12-byte command packet through the data port.
    Packet,
    /// Giving data through the data port, a chunk at a time: then more, or the end.
    DataIn {
        packet: bool,
    },
}

/// A channel and its master drive.
pub struct IdeCdrom {
    cd: Cdrom,
    irq: EventFd,
    features: u8,
    count: u8,
    lba: [u8; 3],
    device: u8,
    status: u8,
    error: u8,
    control: u8,
    phase: Phase,
    /// What the data port is giving or taking: a packet command's whole data, given in chunks.
    buf: Vec<u8>,
    pos: usize,
    /// Where the chunk being given ends in `buf`.
    chunk_end: usize,
    /// The paravirtual BIOS's switch, which the guest's driver taking the drive turns off.
    bios_handover: Option<Arc<AtomicBool>>,
}

impl IdeCdrom {
    pub fn new(cd: Cdrom, irq: EventFd, bios_handover: Option<Arc<AtomicBool>>) -> Self {
        let mut ide = IdeCdrom {
            cd,
            irq,
            features: 0,
            count: 0,
            lba: [0; 3],
            device: 0,
            status: 0,
            error: 0,
            control: 0,
            phase: Phase::Idle,
            buf: Vec::new(),
            pos: 0,
            chunk_end: 0,
            bios_handover,
        };
        ide.reset();
        ide
    }

    /// After a reset: the ATAPI signature, diagnostics passed, and DRDY clear, as a packet
    /// device leaves it.
    fn reset(&mut self) {
        self.phase = Phase::Idle;
        self.buf.clear();
        self.signature();
        self.status = 0;
        self.error = 0x01;
    }

    fn signature(&mut self) {
        self.count = 0x01;
        self.lba = [0x01, 0x14, 0xeb];
        self.device &= 0xf0;
    }

    /// The slave is selected: nobody answers.
    fn slave(&self) -> bool {
        self.device & 0x10 != 0
    }

    fn interrupt(&self) {
        if self.control & NIEN == 0
            && let Err(e) = self.irq.write(1)
        {
            warn!("ide: raising the CD drive's IRQ: {e}");
        }
    }

    fn abort(&mut self) {
        self.phase = Phase::Idle;
        self.error = ABRT;
        self.status = DRDY | ERR;
        self.interrupt();
    }

    /// The guest's driver took the drive: the paravirtual BIOS is no longer needed.
    fn taken(&self) {
        if let Some(handover) = &self.bios_handover
            && !handover.swap(true, Ordering::AcqRel)
        {
            info!("ide: the guest's driver took the CD drive, paravirtual BIOS off");
        }
    }

    fn command(&mut self, command: u8) {
        if self.slave() {
            return;
        }
        debug!("ide: command {command:#04x}");
        self.error = 0;
        match command {
            // IDENTIFY PACKET DEVICE
            0xa1 => {
                self.taken();
                self.give(identify_packet(), false);
            }
            // PACKET, by PIO only.
            0xa0 if self.features & 1 == 0 => {
                self.taken();
                self.phase = Phase::Packet;
                self.buf.clear();
                self.count = REASON_PACKET;
                self.status = READY | DRQ;
            }
            // IDENTIFY DEVICE: not an ATA device.
            0xec => {
                self.abort();
                self.signature();
            }
            // DEVICE RESET, EXECUTE DEVICE DIAGNOSTIC
            0x08 | 0x90 => {
                self.reset();
                if command == 0x90 {
                    self.interrupt();
                }
            }
            // SET FEATURES, IDLE (IMMEDIATE), STANDBY IMMEDIATE, FLUSH CACHE
            0xef | 0xe1 | 0xe3 | 0xe0 | 0xe7 => {
                self.status = READY;
                self.interrupt();
            }
            // CHECK POWER MODE: active.
            0xe5 => {
                self.count = 0xff;
                self.status = READY;
                self.interrupt();
            }
            _ => self.abort(),
        }
    }

    /// Give `data` through the data port: a packet command's in chunks of its byte count
    /// limit, each with an interrupt, IDENTIFY's in one block.
    fn give(&mut self, data: Vec<u8>, packet: bool) {
        if packet && data.is_empty() {
            return self.done();
        }
        self.chunk_end = data.len();
        self.buf = data;
        self.pos = 0;
        self.phase = Phase::DataIn { packet };
        if packet {
            self.next_chunk();
        } else {
            self.status = READY | DRQ;
            self.interrupt();
        }
    }

    /// Offer a packet command's next chunk from `pos`, as long as the byte count limit the
    /// guest set (the LBA mid and high registers), which then hold the chunk's length.
    fn next_chunk(&mut self) {
        let limit = match u16::from_le_bytes([self.lba[1], self.lba[2]]) & !1 {
            0 => 0xfffe,
            n => usize::from(n),
        };
        let len = limit.min(self.buf.len() - self.pos);
        self.chunk_end = self.pos + len;
        self.lba[1..].copy_from_slice(&(len as u16).to_le_bytes());
        self.count = REASON_DATA_IN;
        self.status = READY | DRQ;
        self.interrupt();
    }

    /// A packet command's successful end.
    fn done(&mut self) {
        self.phase = Phase::Idle;
        self.count = REASON_DONE;
        self.status = READY;
        self.interrupt();
    }

    fn run_packet(&mut self) {
        let cdb: [u8; 16] = {
            let mut cdb = [0u8; 16];
            cdb[..12].copy_from_slice(&self.buf[..12]);
            cdb
        };
        match self.cd.packet(&cdb, MAX_TRANSFER) {
            Outcome::Data(data) => self.give(data, true),
            Outcome::Check(key, _, _) => {
                self.phase = Phase::Idle;
                self.count = REASON_DONE;
                self.error = key << 4;
                self.status = DRDY | ERR;
                self.interrupt();
            }
        }
    }

    fn read_data(&mut self, data: &mut [u8]) {
        let Phase::DataIn { packet } = self.phase else {
            data.fill(0);
            return;
        };
        // Past the chunk (a 4-byte read of an odd-sized one), zeros, and the next chunk whole.
        for byte in data.iter_mut() {
            *byte = if self.pos < self.chunk_end {
                self.pos += 1;
                self.buf[self.pos - 1]
            } else {
                0
            };
        }
        if self.pos < self.chunk_end {
            return;
        }
        if !packet {
            self.phase = Phase::Idle;
            self.status = READY;
        } else if self.pos >= self.buf.len() {
            self.done();
        } else {
            self.next_chunk();
        }
    }

    fn write_data(&mut self, data: &[u8]) {
        if self.phase != Phase::Packet {
            return;
        }
        self.buf.extend_from_slice(data);
        if self.buf.len() >= 12 {
            self.status = BSY;
            self.run_packet();
        }
    }

    fn read_command_block(&mut self, offset: u64, data: &mut [u8]) {
        if offset == DATA {
            if !self.slave() {
                self.read_data(data);
            } else {
                data.fill(0);
            }
            return;
        }
        let value = if self.slave() && offset != DEVICE {
            0
        } else {
            match offset {
                FEATURES => self.error,
                COUNT => self.count,
                LBA_LOW => self.lba[0],
                LBA_MID => self.lba[1],
                LBA_HIGH => self.lba[2],
                DEVICE => self.device | 0xa0,
                _ => self.status,
            }
        };
        data.fill(0);
        data[0] = value;
    }

    fn write_command_block(&mut self, offset: u64, data: &[u8]) {
        if offset == DATA {
            if !self.slave() {
                self.write_data(data);
            }
            return;
        }
        let value = data[0];
        match offset {
            FEATURES => self.features = value,
            COUNT => self.count = value,
            LBA_LOW => self.lba[0] = value,
            LBA_MID => self.lba[1] = value,
            LBA_HIGH => self.lba[2] = value,
            DEVICE => self.device = value & 0x5f,
            STATUS => self.command(value),
            _ => {}
        }
    }

    fn write_control(&mut self, value: u8) {
        let releasing = self.control & SRST != 0 && value & SRST == 0;
        if value & SRST != 0 {
            self.taken();
            self.status = BSY;
        }
        self.control = value;
        if releasing {
            self.reset();
        }
    }

    fn alternate_status(&self) -> u8 {
        if self.slave() { 0 } else { self.status }
    }
}

/// A channel's register block on the I/O bus: the command block or the control register.
pub struct IdePorts {
    ide: Option<Arc<Mutex<IdeCdrom>>>,
    control: bool,
}

impl IdePorts {
    /// The command block (`control` false) or control register of `ide`'s channel, or of an
    /// empty channel (`ide` none), whose registers read 0.
    pub fn new(ide: Option<Arc<Mutex<IdeCdrom>>>, control: bool) -> Self {
        IdePorts { ide, control }
    }
}

impl BusDevice for IdePorts {
    fn read(&mut self, _vcpuid: u64, offset: u64, data: &mut [u8]) {
        let Some(ide) = &self.ide else {
            data.fill(0);
            return;
        };
        let mut ide = ide.lock().unwrap();
        if self.control {
            data.fill(0);
            if let Some(byte) = data.first_mut() {
                *byte = ide.alternate_status();
            }
        } else if !data.is_empty() {
            ide.read_command_block(offset, data);
        }
    }

    fn write(&mut self, _vcpuid: u64, offset: u64, data: &[u8]) {
        let Some(ide) = &self.ide else {
            return;
        };
        if data.is_empty() {
            return;
        }
        let mut ide = ide.lock().unwrap();
        if self.control {
            ide.write_control(data[0]);
        } else {
            ide.write_command_block(offset, data);
        }
    }
}

/// The controller's PCI function: Intel PIIX3's IDE (as QEMU's `piix3-ide`), both channels in
/// legacy mode, without bus mastering. Configuration space alone: the channels decode their
/// fixed ports.
pub struct PiixIde {
    config: [u8; PCI_CONVENTIONAL_CONFIG_SPACE_SIZE],
}

impl Default for PiixIde {
    fn default() -> Self {
        let mut config = [0u8; PCI_CONVENTIONAL_CONFIG_SPACE_SIZE];
        config[0x00..0x02].copy_from_slice(&0x8086u16.to_le_bytes());
        config[0x02..0x04].copy_from_slice(&0x7010u16.to_le_bytes());
        // I/O space on.
        config[0x04] = 0x01;
        // Medium DEVSEL timing.
        config[0x07] = 0x02;
        // Class: mass storage (01), IDE (01), both channels in compatibility mode, fixed.
        config[0x0a] = 0x01;
        config[0x0b] = 0x01;
        // IDETIM: both channels decode, as a BIOS leaves them (drivers, Windows' `intelide.sys`
        // among them, skip a channel that does not); an empty one reads as no device.
        config[0x41] = 0x80;
        config[0x43] = 0x80;
        PiixIde { config }
    }
}

impl crate::pci::PciFunction for PiixIde {
    fn read_config(&mut self, offset: u16, data: &mut [u8]) {
        for (i, byte) in data.iter_mut().enumerate() {
            *byte = self
                .config
                .get(usize::from(offset) + i)
                .copied()
                .unwrap_or(PCI_UNIMPLEMENTED_READ_BYTE);
        }
    }

    fn write_config(&mut self, offset: u16, data: &[u8]) {
        // The IDE timing registers (40h–47h) keep what the driver sets; nothing else changes.
        for (i, value) in data.iter().copied().enumerate() {
            let at = usize::from(offset) + i;
            if (0x40..0x48).contains(&at) {
                self.config[at] = value;
            }
        }
    }

    fn read_bar(&mut self, _address: u64, _data: &mut [u8]) -> PciBarAccess {
        PciBarAccess::Unhandled
    }

    fn write_bar(&mut self, _address: u64, _data: &[u8]) -> PciBarAccess {
        PciBarAccess::Unhandled
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;
    use crate::atapi::CD_SECTOR;

    /// A drive whose CD holds `sectors` sectors, each starting with its number.
    fn ide(sectors: u64) -> (IdeCdrom, Arc<AtomicBool>) {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "ide-test-{}-{}.iso",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut image = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        std::fs::remove_file(&path).unwrap();
        for s in 0..sectors {
            let mut sector = vec![0u8; CD_SECTOR as usize];
            sector[0] = s as u8;
            image.write_all(&sector).unwrap();
        }
        let handover = Arc::new(AtomicBool::new(false));
        let ide = IdeCdrom::new(
            Cdrom::new(image).unwrap(),
            EventFd::new(utils::eventfd::EFD_NONBLOCK).unwrap(),
            Some(handover.clone()),
        );
        (ide, handover)
    }

    fn reg(ide: &mut IdeCdrom, offset: u64) -> u8 {
        let mut b = [0u8];
        ide.read_command_block(offset, &mut b);
        b[0]
    }

    fn interrupts(ide: &IdeCdrom) -> u64 {
        ide.irq.read().unwrap_or(0)
    }

    /// Send `cdb` with a byte count limit of `limit`; the data given, chunk by chunk.
    fn packet(ide: &mut IdeCdrom, cdb: &[u8], limit: u16) -> Vec<Vec<u8>> {
        ide.write_command_block(LBA_MID, &[limit as u8]);
        ide.write_command_block(LBA_HIGH, &[(limit >> 8) as u8]);
        ide.write_command_block(FEATURES, &[0]);
        ide.write_command_block(STATUS, &[0xa0]);
        assert_eq!(reg(ide, STATUS) & DRQ, DRQ);
        assert_eq!(reg(ide, COUNT), REASON_PACKET);
        let mut packet = [0u8; 12];
        packet[..cdb.len()].copy_from_slice(cdb);
        for word in packet.chunks(2) {
            ide.write_command_block(DATA, word);
        }
        let mut chunks = Vec::new();
        while reg(ide, STATUS) & DRQ != 0 {
            assert_eq!(reg(ide, COUNT), REASON_DATA_IN);
            let len = usize::from(u16::from_le_bytes([reg(ide, LBA_MID), reg(ide, LBA_HIGH)]));
            let mut chunk = vec![0u8; len];
            for word in chunk.chunks_mut(2) {
                ide.read_command_block(DATA, word);
            }
            chunks.push(chunk);
        }
        assert_eq!(reg(ide, COUNT), REASON_DONE);
        chunks
    }

    #[test]
    fn a_reset_drive_shows_the_atapi_signature() {
        let (mut ide, handover) = ide(4);
        assert_eq!(
            [
                reg(&mut ide, COUNT),
                reg(&mut ide, LBA_LOW),
                reg(&mut ide, LBA_MID)
            ],
            [1, 1, 0x14]
        );
        assert_eq!(reg(&mut ide, LBA_HIGH), 0xeb);
        assert_eq!(reg(&mut ide, STATUS), 0);
        // IDENTIFY DEVICE is refused, the signature kept.
        ide.write_command_block(STATUS, &[0xec]);
        assert_eq!(reg(&mut ide, STATUS), DRDY | ERR);
        assert_eq!(reg(&mut ide, FEATURES), ABRT);
        assert_eq!(reg(&mut ide, LBA_HIGH), 0xeb);
        assert!(!handover.load(Ordering::Acquire));

        // A software reset puts it back.
        ide.write_control(SRST);
        assert_eq!(reg(&mut ide, STATUS), BSY);
        ide.write_control(0);
        assert_eq!(reg(&mut ide, STATUS), 0);
        assert_eq!(reg(&mut ide, LBA_MID), 0x14);
    }

    #[test]
    fn identify_packet_device_gives_one_block_and_turns_the_bios_off() {
        let (mut ide, handover) = ide(4);
        interrupts(&ide);
        ide.write_command_block(STATUS, &[0xa1]);
        assert!(handover.load(Ordering::Acquire));
        assert_eq!(interrupts(&ide), 1);
        assert_eq!(reg(&mut ide, STATUS), READY | DRQ);
        let mut word = [0u8; 2];
        ide.read_command_block(DATA, &mut word);
        assert_eq!(u16::from_le_bytes(word), 0x85c0);
        for _ in 1..256 {
            ide.read_command_block(DATA, &mut word);
        }
        assert_eq!(reg(&mut ide, STATUS), READY);
    }

    #[test]
    fn the_slave_does_not_answer() {
        let (mut ide, _) = ide(4);
        ide.write_command_block(DEVICE, &[0xb0]);
        assert_eq!(reg(&mut ide, STATUS), 0);
        assert_eq!(reg(&mut ide, LBA_HIGH), 0);
        ide.write_command_block(STATUS, &[0xa1]);
        ide.write_command_block(DEVICE, &[0xa0]);
        assert_eq!(reg(&mut ide, STATUS) & DRQ, 0);
    }

    #[test]
    fn reads_come_in_chunks_of_the_byte_count_limit() {
        let (mut ide, _) = ide(8);
        // READ(10): three sectors from 2, 4 KiB at a time.
        let chunks = packet(&mut ide, &[0x28, 0, 0, 0, 0, 2, 0, 0, 3], 4096);
        let sizes: Vec<_> = chunks.iter().map(Vec::len).collect();
        assert_eq!(sizes, [4096, 2048]);
        assert_eq!((chunks[0][0], chunks[0][2048], chunks[1][0]), (2, 3, 4));
        assert_eq!(reg(&mut ide, STATUS), READY);

        let capacity = packet(&mut ide, &[0x25], 0xfffe);
        assert_eq!(capacity, [vec![0, 0, 0, 7, 0, 0, 8, 0]]);
    }

    #[test]
    fn a_tiny_byte_count_limit_still_gives_every_byte_in_order() {
        let (mut ide, _) = ide(8);
        // READ(10): two sectors from 5, 2 bytes at a time.
        let chunks = packet(&mut ide, &[0x28, 0, 0, 0, 0, 5, 0, 0, 2], 2);
        assert_eq!(chunks.len(), 2048);
        assert!(chunks.iter().all(|c| c.len() == 2));
        let data = chunks.concat();
        assert_eq!((data[0], data[2048], data.len()), (5, 6, 4096));
        assert_eq!(reg(&mut ide, STATUS), READY);
    }

    #[test]
    fn a_dword_read_past_a_chunk_skips_none_of_the_next() {
        let (mut ide, _) = ide(8);
        // READ(10): one sector from 3, 6 bytes at a time, read 4 bytes at a time.
        ide.write_command_block(LBA_MID, &[6]);
        ide.write_command_block(LBA_HIGH, &[0]);
        ide.write_command_block(FEATURES, &[0]);
        ide.write_command_block(STATUS, &[0xa0]);
        for word in [0x28u8, 0, 0, 0, 0, 3, 0, 0, 1, 0, 0, 0].chunks(2) {
            ide.write_command_block(DATA, word);
        }
        let mut dword = [0u8; 4];
        ide.read_command_block(DATA, &mut dword);
        assert_eq!(dword, [3, 0, 0, 0]);
        ide.read_command_block(DATA, &mut dword);
        assert_eq!(dword, [0; 4], "the chunk's last two bytes, then zeros");
        // The next chunk starts at byte 6, not 8.
        assert_eq!(reg(&mut ide, LBA_MID), 6);
        let mut read = 6;
        while reg(&mut ide, STATUS) & DRQ != 0 {
            let len = usize::from(reg(&mut ide, LBA_MID));
            let mut chunk = vec![0u8; len];
            for word in chunk.chunks_mut(2) {
                ide.read_command_block(DATA, word);
            }
            read += len;
        }
        assert_eq!(read, 2048);
    }

    #[test]
    fn a_read_larger_than_one_transfer_is_refused() {
        let (mut small, _) = ide(8);
        // READ(12) of 8193 sectors, past the 16 MiB a command moves: INVALID FIELD, not short.
        let count = (MAX_TRANSFER as u32 / 2048 + 1).to_be_bytes();
        let mut cdb = [0xa8, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        cdb[6..10].copy_from_slice(&count);
        let (mut big, _) = ide(8193);
        assert!(packet(&mut big, &cdb, 0xfffe).is_empty());
        assert_eq!(reg(&mut big, STATUS), DRDY | ERR);
        let sense = packet(&mut big, &[0x03, 0, 0, 0, 18], 0xfffe);
        assert_eq!((sense[0][2], sense[0][12]), (5, 0x24));
        // Within it, served whole.
        assert_eq!(
            packet(&mut small, &[0xa8, 0, 0, 0, 0, 0, 0, 0, 0, 8], 0xfffe)
                .concat()
                .len(),
            8 * 2048
        );
    }

    #[test]
    fn a_failed_packet_command_reports_its_sense() {
        let (mut ide, _) = ide(8);
        assert!(packet(&mut ide, &[0x28, 0, 0, 0, 0, 7, 0, 0, 2], 0xfffe).is_empty());
        assert_eq!(reg(&mut ide, STATUS), DRDY | ERR);
        assert_eq!(reg(&mut ide, FEATURES), 0x50);
        let sense = packet(&mut ide, &[0x03, 0, 0, 0, 18], 0xfffe);
        assert_eq!((sense[0][2], sense[0][12]), (5, 0x21));
        // No writes.
        assert!(packet(&mut ide, &[0x2a, 0, 0, 0, 0, 0, 0, 0, 1], 0xfffe).is_empty());
        assert_eq!(reg(&mut ide, FEATURES), 0x50);
    }

    #[test]
    fn dma_is_refused() {
        let (mut ide, _) = ide(4);
        ide.write_command_block(FEATURES, &[1]);
        ide.write_command_block(STATUS, &[0xa0]);
        assert_eq!(reg(&mut ide, STATUS), DRDY | ERR);
    }

    #[test]
    fn the_toc_holds_one_data_track() {
        let (mut ide, _) = ide(8);
        let toc = packet(&mut ide, &[0x43, 0, 0, 0, 0, 0, 0, 0, 100], 0xfffe);
        let toc = &toc[0];
        assert_eq!(toc[..4], [0, 18, 1, 1]);
        assert_eq!((toc[6], toc[14]), (1, 0xaa));
        assert_eq!(toc[16..20], 8u32.to_be_bytes());
        // From the lead-out: that entry alone; from a track the disc lacks: refused.
        let lead_out = packet(&mut ide, &[0x43, 0, 0, 0, 0, 0, 0xaa, 0, 100], 0xfffe);
        assert_eq!((lead_out[0][1], lead_out[0][6]), (10, 0xaa));
        assert!(packet(&mut ide, &[0x43, 0, 0, 0, 0, 0, 2, 0, 100], 0xfffe).is_empty());
        assert_eq!(reg(&mut ide, STATUS), DRDY | ERR);
    }

    #[test]
    fn nien_keeps_interrupts_off() {
        let (mut ide, _) = ide(4);
        interrupts(&ide);
        ide.write_control(NIEN);
        ide.write_command_block(STATUS, &[0xef]);
        assert_eq!(interrupts(&ide), 0);
        ide.write_control(0);
        ide.write_command_block(STATUS, &[0xef]);
        assert_eq!(interrupts(&ide), 1);
    }

    #[test]
    fn the_empty_channel_and_the_pci_function_read_as_expected() {
        let mut empty = IdePorts::new(None, false);
        let mut b = [0xffu8];
        empty.read(0, STATUS, &mut b);
        assert_eq!(b, [0]);
        let mut piix = PiixIde::default();
        let mut class = [0u8; 4];
        crate::pci::PciFunction::read_config(&mut piix, 0x08, &mut class);
        assert_eq!(class, [0, 0, 0x01, 0x01]);
        let mut idetim = [0u8; 4];
        crate::pci::PciFunction::read_config(&mut piix, 0x40, &mut idetim);
        assert_eq!(idetim, [0, 0x80, 0, 0x80]);
    }
}
