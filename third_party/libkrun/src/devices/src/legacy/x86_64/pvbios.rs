// A paravirtual PC BIOS (local patch, see VENDOR.md): what a legacy (MBR or El Torito) boot
// loader and the boot code of NT 6 (bootmgr, winload) call through software interrupts, served
// by the VMM.
//
// The stub is a few hundred bytes of real-mode code at C0000h. Each vector the VMM serves
// pushes its number and saves the registers on the caller's stack, then writes that frame's
// linear address to `PVBIOS_PORT`; the VMM reads the frame, does the service (disk reads and
// writes through the virtio-blk disks' own images, the e820 map, the time) and writes the
// registers and flags back before the stub returns with `iret`. There is no POST. Before the
// first vCPU runs, the VMM installs the IVT, BDA and option ROM and loads the boot sector or
// CD boot image. The reset vector jumps to the stub, which starts the loaded code.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use log::{debug, warn};
use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

use crate::bus::BusDevice;

/// The port the stub writes a frame's linear address to (32 bits).
pub const PVBIOS_PORT: u64 = 0x0b00;
pub const PVBIOS_PORT_LEN: u64 = 4;

/// Segment C000h places the stub at C0000h, the PC video BIOS address. NT 5's
/// `Ke386CallBios` runs int 10h in virtual-8086 mode with the IVT, BDA, system BIOS and
/// detected option ROMs mapped. A stub in conventional memory would be unreachable.
const ROM_SEG: u16 = 0xc000;
/// Option ROM size in 512-byte blocks. The last byte makes the 8-bit checksum zero.
const ROM_BLOCKS: u8 = 2;
/// Entry offset past the option ROM header (55h AAh and the size byte).
const START_OFF: u16 = 3;
const ROM_BASE: u64 = (ROM_SEG as u64) << 4;
/// The e820 map reserves memory from here to 1 MiB. The BIOS tables and EBDA share
/// the first page.
const RESERVED_START: u64 = 0x9_f000;
/// The extended BIOS data area: the last KiB below 640 KiB.
const EBDA_SEG: u16 = 0x9fc0;
/// Conventional memory the guest may use: up to the reserved window.
const BASE_MEM_KB: u16 = (RESERVED_START / 1024) as u16;
const RESERVED_END: u64 = 0x10_0000;
/// Where the generated ACPI tables start: the RSDP, in the window a BIOS scans for it.
const RSDP_ADDR: u64 = 0xe_0000;
/// The RSDT added by [`bios_acpi_tables`] sits below the EBDA in the same page.
const RSDT_ADDR: u64 = RESERVED_START + 0x800;
/// Where the BIOS rewrites the MADT, grown by its source overrides (see [`madt_pc_compat`]),
/// up to the EBDA.
const MADT_ADDR: u64 = RESERVED_START + 0x900;
const MADT_MAX: usize = ((EBDA_SEG as u64) << 4) as usize - MADT_ADDR as usize;

const IRET_OFF: u16 = 0x80;
const ENTRY_OFF: u16 = 0x90;
const ENTRY_LEN: u16 = 9;
/// What an entry pushes above the vector number, so a frame the stub did not push (an x86
/// emulator running the stub on memory of its own, say) is not taken for a call.
const TAG: u32 = 0x424b_5600;
const COMMON_OFF: u16 = 0x180;
/// A `cli; hlt` loop: where int 18h and 19h return to, as a BIOS with nothing to boot stops.
const HALT_OFF: u16 = 0x1c0;
/// Int 08h (IRQ 0 at 18.2 Hz) increments the BDA tick count, then calls int 1Ch.
/// NT 5's loader waits for these ticks with interrupts enabled to calibrate its delays.
const TIMER_OFF: u16 = 0x1d0;

/// Where a boot sector is loaded and run.
const BOOT_SECTOR: u64 = 0x7c00;

/// The vectors the VMM serves; every other one points at a bare `iret`.
const SERVICED: [u8; 11] = [
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a,
];

const SECTOR: u64 = 512;
/// The CHS geometry every disk reports (the LBA calls do not depend on it).
const HEADS: u64 = 255;
const SPT: u64 = 63;

const CF: u16 = 1 << 0;
const ZF: u16 = 1 << 6;

const E820_RAM: u32 = 1;
const E820_RESERVED: u32 = 2;
const SMAP: u32 = 0x534d_4150;

/// A disk the BIOS reads and writes: a virtio-blk disk's image, shared with its device so both
/// see the same (cached) contents.
pub trait BiosDisk: Send {
    fn sectors(&self) -> u64;
    /// Writes get "write protected" without reaching the disk.
    fn read_only(&self) -> bool;
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()>;
    fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<()>;
}

/// An ISO image on the host, opened read-only: the BIOS's CD.
pub struct IsoImage {
    file: std::fs::File,
    len: u64,
}

impl IsoImage {
    /// The ISO image `file`, opened read-only.
    pub fn new(file: std::fs::File) -> io::Result<IsoImage> {
        let len = file.metadata()?.len();
        Ok(IsoImage { file, len })
    }
}

impl BiosDisk for IsoImage {
    fn sectors(&self) -> u64 {
        self.len / SECTOR
    }
    fn read_only(&self) -> bool {
        true
    }
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        std::os::unix::fs::FileExt::read_exact_at(&self.file, buf, offset)
    }
    fn write_at(&self, _buf: &[u8], _offset: u64) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    }
}

/// The CD-ROM's drive number, as SeaBIOS numbers its first CD drive.
pub const CDROM_DRIVE: u8 = 0xe0;
/// A CD's sector: El Torito's RBAs and the CD-ROM's int 13h LBAs count these.
const CD_SECTOR: u64 = 2048;

/// The boot image the BIOS started from the CD, for int 13h 4Bh's specification packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ElTorito {
    load_seg: u16,
    /// in 512-byte virtual sectors
    count: u16,
    /// in CD sectors
    rba: u32,
}

/// Where the guest starts: CS:IP and the boot drive in DL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootTarget {
    pub cs: u16,
    pub ip: u16,
    pub drive: u8,
}

/// The registers of one call, as the stub saved them.
#[derive(Debug, Default, Clone, Copy)]
struct Frame {
    es: u16,
    ds: u16,
    edi: u32,
    esi: u32,
    ebp: u32,
    esp: u32,
    ebx: u32,
    edx: u32,
    ecx: u32,
    eax: u32,
    tag: u32,
    ip: u16,
    cs: u16,
    flags: u16,
}

const FRAME_LEN: usize = 46;

impl Frame {
    fn parse(b: &[u8; FRAME_LEN]) -> Frame {
        let w = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
        let d = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        Frame {
            es: w(0),
            ds: w(2),
            edi: d(4),
            esi: d(8),
            ebp: d(12),
            esp: d(16),
            ebx: d(20),
            edx: d(24),
            ecx: d(28),
            eax: d(32),
            tag: d(36),
            ip: w(40),
            cs: w(42),
            flags: w(44),
        }
    }

    fn encode(&self) -> [u8; FRAME_LEN] {
        let mut b = [0u8; FRAME_LEN];
        let mut w = |o: usize, v: u16| b[o..o + 2].copy_from_slice(&v.to_le_bytes());
        w(0, self.es);
        w(2, self.ds);
        w(40, self.ip);
        w(42, self.cs);
        w(44, self.flags);
        for (o, v) in [
            (36, self.tag),
            (4, self.edi),
            (8, self.esi),
            (12, self.ebp),
            (16, self.esp),
            (20, self.ebx),
            (24, self.edx),
            (28, self.ecx),
            (32, self.eax),
        ] {
            b[o..o + 4].copy_from_slice(&v.to_le_bytes());
        }
        b
    }

    fn ah(&self) -> u8 {
        (self.eax >> 8) as u8
    }
    fn al(&self) -> u8 {
        self.eax as u8
    }
    fn ax(&self) -> u16 {
        self.eax as u16
    }
    fn bx(&self) -> u16 {
        self.ebx as u16
    }
    fn cx(&self) -> u16 {
        self.ecx as u16
    }
    fn dx(&self) -> u16 {
        self.edx as u16
    }
    fn dl(&self) -> u8 {
        self.edx as u8
    }
    fn set_ax(&mut self, v: u16) {
        self.eax = (self.eax & !0xffff) | u32::from(v);
    }
    fn set_ah(&mut self, v: u8) {
        self.eax = (self.eax & !0xff00) | (u32::from(v) << 8);
    }
    fn set_al(&mut self, v: u8) {
        self.eax = (self.eax & !0xff) | u32::from(v);
    }
    fn set_bx(&mut self, v: u16) {
        self.ebx = (self.ebx & !0xffff) | u32::from(v);
    }
    fn set_cx(&mut self, v: u16) {
        self.ecx = (self.ecx & !0xffff) | u32::from(v);
    }
    fn set_dx(&mut self, v: u16) {
        self.edx = (self.edx & !0xffff) | u32::from(v);
    }
    fn flag(&mut self, bit: u16, on: bool) {
        if on {
            self.flags |= bit;
        } else {
            self.flags &= !bit;
        }
    }
    /// Success (CF clear, AH 0) or failure with status `ah` (CF set).
    fn status(&mut self, ah: u8) {
        self.set_ah(ah);
        self.flag(CF, ah != 0);
    }
}

fn linear(seg: u16, off: u16) -> u64 {
    (u64::from(seg) << 4) + u64::from(off)
}

pub struct PvBios {
    mem: Option<GuestMemoryMmap>,
    disks: Vec<Box<dyn BiosDisk>>,
    /// The CD the guest boots from, as drive [`CDROM_DRIVE`]: an ISO image, read-only.
    cdrom: Option<Box<dyn BiosDisk>>,
    el_torito: Option<ElTorito>,
    e820: Vec<(u64, u64, u32)>,
    console: Option<Arc<Mutex<dyn BusDevice>>>,
    /// Set once the guest's own driver took a disk (see [`PvBios::handover`]): the BIOS then
    /// serves nothing again, and drops its disks and memory at the next call, if one comes.
    off: Arc<AtomicBool>,
    /// The text screen's rows as last told on COM1 ([`PvBios::mirror_screen`]).
    screen: Vec<Vec<u8>>,
}

impl PvBios {
    /// The device, before its memory and disks are known: it must be on the I/O bus the vCPUs
    /// are created with. `console` takes int 10h's teletype output (COM1).
    pub fn new(console: Option<Arc<Mutex<dyn BusDevice>>>) -> PvBios {
        PvBios {
            mem: None,
            disks: Vec::new(),
            cdrom: None,
            el_torito: None,
            e820: Vec::new(),
            console,
            off: Arc::new(AtomicBool::new(false)),
            screen: vec![Vec::new(); VGA_ROWS],
        }
    }

    /// The switch that turns the BIOS off for good, set when the OS's driver activates a disk
    /// the BIOS serves: the boot code is done with it by then, and the port serves the boot
    /// code alone.
    pub fn handover(&self) -> Arc<AtomicBool> {
        self.off.clone()
    }

    /// Set the machine up for its first instruction: the IVT, the BDA, the stub and the reset
    /// vector in `mem`, whose RAM is `0..ram_below_gap` and `4 GiB..ram_last_addr`; boot
    /// `cdrom`'s El Torito image when there is one ([`el_torito`]), else the first of `disks`
    /// that holds boot code ([`boot_target`]).
    pub fn install(
        &mut self,
        mem: GuestMemoryMmap,
        disks: Vec<Box<dyn BiosDisk>>,
        cdrom: Option<Box<dyn BiosDisk>>,
        ram_below_gap: u64,
        ram_last_addr: u64,
    ) -> io::Result<BootTarget> {
        let above_1m = ram_below_gap
            .checked_sub(RESERVED_END)
            .filter(|&len| len > 0)
            .ok_or_else(|| io::Error::other("the BIOS needs more than 1 MiB of RAM"))?;
        let disk_count = u8::try_from(disks.len())
            .ok()
            .filter(|&n| n <= 0x7f)
            .ok_or_else(|| io::Error::other("the BIOS serves at most 127 disks"))?;
        let mut e820 = vec![
            (0, RESERVED_START, E820_RAM),
            (RESERVED_START, RESERVED_END - RESERVED_START, E820_RESERVED),
            (RESERVED_END, above_1m, E820_RAM),
        ];
        const FOUR_GIB: u64 = 1 << 32;
        if ram_last_addr > FOUR_GIB {
            e820.push((FOUR_GIB, ram_last_addr - FOUR_GIB, E820_RAM));
        }
        let target = match &cdrom {
            Some(cd) => {
                let image = el_torito(&mem, cd.as_ref())?;
                self.el_torito = Some(image);
                BootTarget {
                    cs: image.load_seg,
                    ip: 0,
                    drive: CDROM_DRIVE,
                }
            }
            None => boot_target(&mem, &disks)?,
        };
        write_low_memory(&mem, disk_count, target).map_err(io::Error::other)?;
        bios_acpi_tables(&mem).map_err(io::Error::other)?;
        self.mem = Some(mem);
        self.disks = disks;
        self.cdrom = cdrom;
        self.e820 = e820;
        Ok(target)
    }

    fn service(&mut self, frame_addr: u64) {
        let Some(mem) = self.mem.clone() else {
            return;
        };
        let mut raw = [0u8; FRAME_LEN];
        if mem.read_slice(&mut raw, GuestAddress(frame_addr)).is_err() {
            warn!("pvbios: frame at {frame_addr:#x} out of guest memory");
            return;
        }
        let mut f = Frame::parse(&raw);
        if f.tag & !0xff != TAG {
            warn!("pvbios: no call at {frame_addr:#x}");
            return;
        }
        let vector = f.tag as u8;
        debug!(
            "pvbios: int {vector:#04x} ax={:#06x} bx={:#06x} cx={:#06x} dx={:#06x} from {:04x}:{:04x}",
            f.ax(),
            f.bx(),
            f.cx(),
            f.dx(),
            f.cs,
            f.ip
        );
        match vector {
            0x10 => self.video(&mem, &mut f),
            0x11 => f.set_ax(EQUIPMENT),
            0x12 => f.set_ax(BASE_MEM_KB),
            0x13 => self.disk(&mem, &mut f),
            0x14 => f.set_ax(0x6000),
            0x15 => self.system(&mem, &mut f),
            0x16 => keyboard(&mut f),
            0x17 => f.set_ah(0x90),
            0x18 | 0x19 => {
                self.print(b"pvbios: no bootable disk\r\n");
                f.cs = ROM_SEG;
                f.ip = HALT_OFF;
            }
            0x1a => clock(&mut f),
            _ => {}
        }
        let _ = mem.write_slice(&f.encode(), GuestAddress(frame_addr));
        self.mirror_screen(&mem);
    }

    /// Tell on COM1, as `vga: <text>`, each row of the text screen that changed since the
    /// last call and is not blank. Done on every BIOS call, the keyboard polls of a menu or an
    /// error waiting for a key among them, so only while the BIOS serves: nothing reads guest
    /// memory after the handover.
    fn mirror_screen(&mut self, mem: &GuestMemoryMmap) {
        let mut cells = [0u8; VGA_COLS * VGA_ROWS * 2];
        if mem.read_slice(&mut cells, GuestAddress(VGA_TEXT)).is_err() {
            return;
        }
        let mut told = Vec::new();
        for (cells, last) in cells
            .as_chunks::<{ VGA_COLS * 2 }>()
            .0
            .iter()
            .zip(&mut self.screen)
        {
            let row = screen_row(cells);
            if row != *last {
                if !row.is_empty() {
                    told.extend_from_slice(b"vga: ");
                    told.extend_from_slice(&row);
                    told.extend_from_slice(b"\r\n");
                }
                *last = row;
            }
        }
        self.print(&told);
    }

    fn print(&self, bytes: &[u8]) {
        if let Some(console) = &self.console {
            let mut console = console.lock().unwrap();
            for b in bytes {
                console.write(0, 0, std::slice::from_ref(b));
            }
        }
    }

    fn video(&self, mem: &GuestMemoryMmap, f: &mut Frame) {
        match f.ah() {
            0x0e => self.print(&[f.al()]),
            0x13 => {
                // Write string ES:BP, CX characters (with attributes when AL bit 1 is set).
                let step = if f.al() & 2 != 0 { 2 } else { 1 };
                let mut buf = vec![0u8; usize::from(f.cx()) * step];
                if mem
                    .read_slice(&mut buf, GuestAddress(linear(f.es, f.ebp as u16)))
                    .is_ok()
                {
                    let text: Vec<u8> = buf.iter().step_by(step).copied().collect();
                    self.print(&text);
                }
            }
            0x03 => {
                f.set_cx(0x0607);
                f.set_dx(0);
            }
            0x08 => f.set_ax(0x0720),
            0x0f => {
                f.set_ax(0x5003);
                f.ebx &= !0xff00;
            }
            0x12 if f.bx() as u8 == 0x10 => {
                f.set_bx(0x0003);
                f.set_cx(0);
            }
            0x1a if f.al() == 0 => {
                f.set_ax(0x001a);
                f.set_bx(0x0008);
            }
            // VBE: no linear framebuffer (AL 4Fh: supported, AH 01h: the call failed).
            0x4f => f.set_ax(0x014f),
            _ => {}
        }
    }

    fn disk(&self, mem: &GuestMemoryMmap, f: &mut Frame) {
        let drive = f.dl();
        if drive == CDROM_DRIVE {
            self.cd(mem, f);
            return;
        }
        if drive < 0x80 {
            // No floppy drive.
            match f.ah() {
                0x15 => f.status(0),
                _ => f.status(0x80),
            }
            return;
        }
        let Some(disk) = self.disks.get(usize::from(drive - 0x80)) else {
            f.status(0x01);
            return;
        };
        let sectors = disk.sectors();
        let cylinders = (sectors / (HEADS * SPT)).clamp(1, 1024);
        match f.ah() {
            0x00 | 0x01 | 0x04 | 0x0c | 0x0d | 0x10 | 0x11 | 0x14 | 0x44 | 0x47 => f.status(0),
            0x02 | 0x03 => {
                let count = u64::from(f.al());
                let cl = u64::from(f.cx() as u8);
                let cylinder = u64::from(f.cx() >> 8) | ((cl & 0xc0) << 2);
                let sector = cl & 0x3f;
                let head = u64::from(f.dx() >> 8);
                if sector == 0 || head >= HEADS {
                    f.status(0x01);
                    return;
                }
                if f.ah() == 0x03 && disk.read_only() {
                    f.set_al(0);
                    f.status(0x03);
                    return;
                }
                let lba = (cylinder * HEADS + head) * SPT + sector - 1;
                let buf = linear(f.es, f.bx());
                match transfer(mem, disk.as_ref(), f.ah() == 0x03, lba, count, buf) {
                    Ok(()) => f.status(0),
                    Err(e) => {
                        warn!("pvbios: int 13h {:#04x} on {drive:#04x}: {e}", f.ah());
                        f.set_al(0);
                        f.status(0x04);
                    }
                }
            }
            0x08 => {
                let max = cylinders - 1;
                f.set_cx((((max & 0xff) as u16) << 8) | (((max >> 2) & 0xc0) as u16) | SPT as u16);
                // At most 127 disks ([`PvBios::install`]).
                f.set_dx((((HEADS - 1) as u16) << 8) | self.disks.len() as u16);
                f.status(0);
            }
            0x15 => {
                let n = sectors.min(u64::from(u32::MAX)) as u32;
                f.set_cx((n >> 16) as u16);
                f.set_dx(n as u16);
                f.set_ah(0x03);
                f.flag(CF, false);
            }
            0x41 if f.bx() == 0x55aa => {
                f.set_bx(0xaa55);
                f.set_cx(0x0001);
                f.status(0x30);
                f.flag(CF, false);
            }
            0x42 | 0x43 => {
                let dap = linear(f.ds, f.esi as u16);
                let Some(Dap { count, lba, buf }) = read_dap(mem, dap) else {
                    f.status(0x01);
                    return;
                };
                if f.ah() == 0x43 && disk.read_only() {
                    let _ = mem.write_slice(&[0, 0], GuestAddress(dap + 2));
                    f.status(0x03);
                    return;
                }
                match transfer(mem, disk.as_ref(), f.ah() == 0x43, lba, count, buf) {
                    Ok(()) => f.status(0),
                    Err(e) => {
                        warn!("pvbios: int 13h {:#04x} on {drive:#04x}: {e}", f.ah());
                        let _ = mem.write_slice(&[0, 0], GuestAddress(dap + 2));
                        f.status(0x04);
                    }
                }
            }
            0x48 => {
                let at = GuestAddress(linear(f.ds, f.esi as u16));
                let mut size = [0u8; 2];
                if mem.read_slice(&mut size, at).is_err() {
                    f.status(0x01);
                    return;
                }
                let size = u16::from_le_bytes(size);
                if size < 0x1a {
                    f.status(0x01);
                    return;
                }
                let len: u16 = if size >= 0x1e { 0x1e } else { 0x1a };
                let mut p = Vec::with_capacity(0x1e);
                p.extend_from_slice(&len.to_le_bytes());
                p.extend_from_slice(&0u16.to_le_bytes());
                p.extend_from_slice(&(cylinders as u32).to_le_bytes());
                p.extend_from_slice(&(HEADS as u32).to_le_bytes());
                p.extend_from_slice(&(SPT as u32).to_le_bytes());
                p.extend_from_slice(&sectors.to_le_bytes());
                p.extend_from_slice(&(SECTOR as u16).to_le_bytes());
                p.extend_from_slice(&u32::MAX.to_le_bytes());
                p.truncate(usize::from(len));
                let ok = mem.write_slice(&p, at).is_ok();
                f.status(if ok { 0 } else { 0x01 });
            }
            _ => f.status(0x01),
        }
    }

    /// int 13h on the CD-ROM: the EDD calls with 2048-byte sectors and El Torito's status
    /// (4Bh), as a no-emulation boot's code uses them. The CD is read-only.
    fn cd(&self, mem: &GuestMemoryMmap, f: &mut Frame) {
        let Some(cd) = &self.cdrom else {
            f.status(0x01);
            return;
        };
        let sectors = cd.sectors() * SECTOR / CD_SECTOR;
        match f.ah() {
            0x00 | 0x01 | 0x0d | 0x10 | 0x44 | 0x47 => f.status(0),
            0x03 | 0x43 => f.status(0x03),
            0x41 if f.bx() == 0x55aa => {
                f.set_bx(0xaa55);
                f.set_cx(0x0001);
                f.status(0x30);
                f.flag(CF, false);
            }
            0x42 => {
                let dap = linear(f.ds, f.esi as u16);
                let Some(Dap { count, lba, buf }) = read_dap(mem, dap) else {
                    f.status(0x01);
                    return;
                };
                let read = || -> io::Result<()> {
                    if lba.checked_add(count).is_none_or(|end| end > sectors) {
                        return Err(io::Error::other(format!(
                            "CD sectors {lba}+{count} past its {sectors}"
                        )));
                    }
                    let mut data = vec![0u8; (count * CD_SECTOR) as usize];
                    cd.read_at(&mut data, lba * CD_SECTOR)?;
                    mem.write_slice(&data, GuestAddress(buf))
                        .map_err(io::Error::other)
                };
                match read() {
                    Ok(()) => f.status(0),
                    Err(e) => {
                        warn!("pvbios: int 13h 42h on the CD: {e}");
                        let _ = mem.write_slice(&[0, 0], GuestAddress(dap + 2));
                        f.status(0x04);
                    }
                }
            }
            0x48 => {
                let at = GuestAddress(linear(f.ds, f.esi as u16));
                let mut size = [0u8; 2];
                if mem.read_slice(&mut size, at).is_err() || u16::from_le_bytes(size) < 0x1a {
                    f.status(0x01);
                    return;
                }
                let mut p = Vec::with_capacity(0x1a);
                p.extend_from_slice(&0x1au16.to_le_bytes());
                // Removable, no CHS geometry.
                p.extend_from_slice(&0x0004u16.to_le_bytes());
                p.extend_from_slice(&[0u8; 12]);
                p.extend_from_slice(&sectors.to_le_bytes());
                p.extend_from_slice(&(CD_SECTOR as u16).to_le_bytes());
                let ok = mem.write_slice(&p, at).is_ok();
                f.status(if ok { 0 } else { 0x01 });
            }
            // El Torito's terminate (AL 00h) or status (AL 01h): the specification packet.
            0x4b if f.al() <= 1 => {
                let Some(image) = self.el_torito else {
                    f.status(0x01);
                    return;
                };
                let mut p = [0u8; 0x13];
                p[0] = 0x13;
                p[2] = CDROM_DRIVE;
                p[4..8].copy_from_slice(&image.rba.to_le_bytes());
                p[12..14].copy_from_slice(&image.load_seg.to_le_bytes());
                p[14..16].copy_from_slice(&image.count.to_le_bytes());
                let at = GuestAddress(linear(f.ds, f.esi as u16));
                let ok = mem.write_slice(&p, at).is_ok();
                f.status(if ok { 0 } else { 0x01 });
            }
            _ => f.status(0x01),
        }
    }

    fn system(&self, mem: &GuestMemoryMmap, f: &mut Frame) {
        match f.ax() {
            0xe820 if f.edx == SMAP && f.ecx >= 20 => {
                let Some(&(addr, len, kind)) = self.e820.get(f.ebx as usize) else {
                    f.status(0x86);
                    return;
                };
                let mut entry = Vec::with_capacity(24);
                entry.extend_from_slice(&addr.to_le_bytes());
                entry.extend_from_slice(&len.to_le_bytes());
                entry.extend_from_slice(&kind.to_le_bytes());
                if f.ecx >= 24 {
                    // ACPI 3.0 extended attributes: enabled.
                    entry.extend_from_slice(&1u32.to_le_bytes());
                }
                if mem
                    .write_slice(&entry, GuestAddress(linear(f.es, f.edi as u16)))
                    .is_err()
                {
                    f.status(0x86);
                    return;
                }
                let next = f.ebx as usize + 1;
                f.ebx = if next < self.e820.len() {
                    next as u32
                } else {
                    0
                };
                f.eax = SMAP;
                f.ecx = entry.len() as u32;
                f.flag(CF, false);
            }
            0xe801 => {
                let (low, high) = self.extended_memory();
                f.set_ax(low);
                f.set_cx(low);
                f.set_bx(high);
                f.set_dx(high);
                f.flag(CF, false);
            }
            0x2400 | 0x2401 => f.status(0),
            0x2402 => {
                f.set_al(1);
                f.status(0);
            }
            0x2403 => {
                f.set_bx(0x0003);
                f.status(0);
            }
            _ => match f.ah() {
                0x88 => {
                    let kb = self.below_gap().saturating_sub(RESERVED_END) / 1024;
                    f.set_ax(kb.min(0xfc00) as u16);
                    f.flag(CF, false);
                }
                0x86 => f.status(0),
                // Keyboard intercept: let the key through.
                0x4f => f.flag(CF, true),
                _ => f.status(0x86),
            },
        }
    }

    fn below_gap(&self) -> u64 {
        self.e820
            .iter()
            .filter(|(a, _, k)| *k == E820_RAM && *a == RESERVED_END)
            .map(|(a, l, _)| a + l)
            .next()
            .unwrap_or(RESERVED_END)
    }

    /// int 15h E801h: KiB between 1 and 16 MiB, then 64 KiB blocks from 16 MiB to the gap.
    fn extended_memory(&self) -> (u16, u16) {
        const SIXTEEN_MIB: u64 = 16 << 20;
        let top = self.below_gap();
        let low = (top.min(SIXTEEN_MIB) - RESERVED_END) / 1024;
        let high = top.saturating_sub(SIXTEEN_MIB) / (64 << 10);
        (low as u16, high.min(u64::from(u16::MAX)) as u16)
    }
}

/// Equipment word (int 11h): 80x25 colour video, one serial port, no floppy.
const EQUIPMENT: u16 = 0x0220;

/// VGA text mode's buffer: 80x25 cells of a character and its attribute, in plain RAM (at most
/// the VGA's I/O registers are emulated). Boot code that writes there instead of calling
/// int 10h (bootmgr's menus and errors) is told on COM1 by [`PvBios::mirror_screen`].
const VGA_TEXT: u64 = 0xb_8000;
const VGA_COLS: usize = 80;
const VGA_ROWS: usize = 25;

/// A screen row as text: code page 437 beyond ASCII and control characters become blanks,
/// trailing blanks go.
fn screen_row(cells: &[u8]) -> Vec<u8> {
    let mut row: Vec<u8> = cells
        .iter()
        .step_by(2)
        .map(|&c| if (0x20..0x7f).contains(&c) { c } else { b' ' })
        .collect();
    while row.last() == Some(&b' ') {
        row.pop();
    }
    row
}

fn keyboard(f: &mut Frame) {
    match f.ah() {
        // No key, ever.
        0x00 | 0x10 => f.set_ax(0),
        0x01 | 0x11 => f.flag(ZF, true),
        0x02 => f.set_al(0),
        0x12 => f.set_ax(0),
        _ => {}
    }
}

fn bcd(v: u64) -> u8 {
    (((v / 10) % 10) << 4 | (v % 10)) as u8
}

/// The proleptic Gregorian date of day `days` since 1970-01-01.
fn civil(days: i64) -> (i64, u64, u64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u64;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u64;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// The timer's ticks in a day, where the BDA's count wraps.
const TICKS_PER_DAY: u32 = 0x18_00b0;

/// The timer's ticks since midnight (UTC): 1193182 / 65536 a second.
fn ticks_of_day() -> u32 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let ms = (now.as_secs() % 86_400) * 1000 + u64::from(now.subsec_millis());
    (ms * 1_193_182 / 65_536 / 1000) as u32
}

/// int 1Ah: the time of day (in UTC, as the CMOS clock keeps it) and the date.
fn clock(f: &mut Frame) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs();
    let of_day = secs % 86_400;
    match f.ah() {
        0x00 => {
            let ticks = ticks_of_day();
            f.set_cx((ticks >> 16) as u16);
            f.set_dx(ticks as u16);
            f.set_al(0);
            f.flag(CF, false);
        }
        0x02 => {
            f.set_cx(u16::from(bcd(of_day / 3600)) << 8 | u16::from(bcd(of_day / 60 % 60)));
            f.set_dx(u16::from(bcd(of_day % 60)) << 8);
            f.flag(CF, false);
        }
        0x04 => {
            let (year, month, day) = civil((secs / 86_400) as i64);
            let year = year as u64;
            f.set_cx(u16::from(bcd(year / 100)) << 8 | u16::from(bcd(year % 100)));
            f.set_dx(u16::from(bcd(month)) << 8 | u16::from(bcd(day)));
            f.flag(CF, false);
        }
        0x01 | 0x03 | 0x05 => f.status(0),
        0xb1 => pci_bios(f),
        _ => f.flag(CF, true),
    }
}

/// The PCI BIOS installation check returns "PCI " in EDX.
const PCI_SIGNATURE: u32 = u32::from_le_bytes(*b"PCI ");

/// NTDETECT needs the PCI BIOS installation check (int 1Ah B101h) to detect PCI.
/// Without it, Windows Server 2003's HAL returns no PCI configuration through
/// HalGetBusData, so scsiport finds no adapters. The OS uses ACPI and the
/// configuration ports for the rest.
fn pci_bios(f: &mut Frame) {
    const FUNC_NOT_SUPPORTED: u8 = 0x81;
    if f.al() != 0x01 {
        f.status(FUNC_NOT_SUPPORTED);
        return;
    }
    // Mechanism #1, version 2.10, last bus 0.
    f.set_al(0x01);
    f.set_bx(0x0210);
    f.set_cx(f.cx() & 0xff00);
    f.edx = PCI_SIGNATURE;
    f.status(0);
}

/// The most blocks one EDD call moves, as EDD 1.1 and SeaBIOS allow: it bounds what a call
/// allocates on the host.
const EDD_MAX_BLOCKS: u64 = 127;

/// An EDD disk address packet (int 13h 42h, 43h).
struct Dap {
    count: u64,
    lba: u64,
    /// the buffer's linear address: from its segment:offset, or the 64-bit flat address the
    /// packet carries after them (offset and segment FFFFh)
    buf: u64,
}

/// The disk address packet at `dap`; `None` when it cannot be read, is shorter than 10h bytes
/// or asks for more than [`EDD_MAX_BLOCKS`].
fn read_dap(mem: &GuestMemoryMmap, dap: u64) -> Option<Dap> {
    let mut packet = [0u8; 16];
    mem.read_slice(&mut packet, GuestAddress(dap)).ok()?;
    let count = u64::from(u16::from_le_bytes([packet[2], packet[3]]));
    if packet[0] < 0x10 || count > EDD_MAX_BLOCKS {
        return None;
    }
    let off = u16::from_le_bytes([packet[4], packet[5]]);
    let seg = u16::from_le_bytes([packet[6], packet[7]]);
    let lba = u64::from_le_bytes(packet[8..16].try_into().unwrap());
    let buf = if packet[0] >= 0x18 && off == 0xffff && seg == 0xffff {
        let mut flat = [0u8; 8];
        mem.read_slice(&mut flat, GuestAddress(dap + 16)).ok()?;
        u64::from_le_bytes(flat)
    } else {
        linear(seg, off)
    };
    Some(Dap { count, lba, buf })
}

/// Move `count` sectors at `lba` between `disk` and guest memory at `buf`.
fn transfer(
    mem: &GuestMemoryMmap,
    disk: &dyn BiosDisk,
    write: bool,
    lba: u64,
    count: u64,
    buf: u64,
) -> io::Result<()> {
    if lba
        .checked_add(count)
        .is_none_or(|end| end > disk.sectors())
    {
        return Err(io::Error::other(format!(
            "sectors {lba}+{count} past the disk's {}",
            disk.sectors()
        )));
    }
    let mut data = vec![0u8; (count * SECTOR) as usize];
    if write {
        mem.read_slice(&mut data, GuestAddress(buf))
            .map_err(io::Error::other)?;
        disk.write_at(&data, lba * SECTOR)
    } else {
        disk.read_at(&mut data, lba * SECTOR)?;
        mem.write_slice(&data, GuestAddress(buf))
            .map_err(io::Error::other)
    }
}

/// Load the El Torito boot image of the CD `cd` (an ISO image), as a BIOS booting from CD
/// does: the boot record volume descriptor at sector 17 names the boot catalog, whose
/// initial entry, bootable and without emulation, gives the image's load segment (07C0h for
/// 0), its length in 512-byte sectors and its first CD sector.
fn el_torito(mem: &GuestMemoryMmap, cd: &dyn BiosDisk) -> io::Result<ElTorito> {
    let not = |why: &str| io::Error::other(format!("the CD does not boot: {why}"));
    let mut record = [0u8; CD_SECTOR as usize];
    cd.read_at(&mut record, 17 * CD_SECTOR)?;
    if record[..7] != *b"\0CD001\x01" || !record[7..].starts_with(b"EL TORITO SPECIFICATION") {
        return Err(not("no El Torito boot record"));
    }
    let catalog = u64::from(u32::from_le_bytes(record[0x47..0x4b].try_into().unwrap()));
    let mut entries = [0u8; 64];
    cd.read_at(&mut entries, catalog * CD_SECTOR)?;
    let validation = &entries[..32];
    let sum = validation
        .as_chunks::<2>()
        .0
        .iter()
        .fold(0u16, |sum, w| sum.wrapping_add(u16::from_le_bytes(*w)));
    if validation[0] != 1 || validation[30..32] != [0x55, 0xaa] || sum != 0 {
        return Err(not("no valid boot catalog"));
    }
    let initial = &entries[32..];
    if initial[0] != 0x88 {
        return Err(not("its initial entry is not bootable"));
    }
    if initial[1] & 0x0f != 0 {
        return Err(not("its boot image emulates a floppy or a hard disk"));
    }
    let load_seg = match u16::from_le_bytes([initial[2], initial[3]]) {
        0 => (BOOT_SECTOR >> 4) as u16,
        seg => seg,
    };
    let count = u16::from_le_bytes([initial[6], initial[7]]);
    let rba = u32::from_le_bytes(initial[8..12].try_into().unwrap());
    let len = u64::from(count) * SECTOR;
    let load = u64::from(load_seg) << 4;
    if count == 0 || load < 0x500 || load + len > RESERVED_START {
        return Err(not("its boot image does not fit in base memory"));
    }
    let mut image = vec![0u8; len as usize];
    cd.read_at(&mut image, u64::from(rba) * CD_SECTOR)?;
    mem.write_slice(&image, GuestAddress(load))
        .map_err(io::Error::other)?;
    Ok(ElTorito {
        load_seg,
        count,
        rba,
    })
}

/// Where the first bootable disk starts: its boot sector, the first whose MBR holds boot code.
fn boot_target(mem: &GuestMemoryMmap, disks: &[Box<dyn BiosDisk>]) -> io::Result<BootTarget> {
    for (i, disk) in disks.iter().enumerate() {
        let drive = 0x80 + i as u8;
        let mut mbr = [0u8; 512];
        if disk.sectors() == 0 || disk.read_at(&mut mbr, 0).is_err() {
            continue;
        }
        if mbr[510..] == [0x55, 0xaa] && mbr[..440].iter().any(|&b| b != 0) {
            mem.write_slice(&mbr, GuestAddress(BOOT_SECTOR))
                .map_err(io::Error::other)?;
            return Ok(BootTarget {
                cs: 0,
                ip: BOOT_SECTOR as u16,
                drive,
            });
        }
    }
    Err(io::Error::other("no bootable disk"))
}

/// Turns the generated ACPI tables into what a BIOS hands an OS that reads them in place.
///
/// The VMM lists the FACS in the XSDT for UEFI firmware, which rebuilds the tables from the
/// XSDT alone; an OS reading the XSDT itself takes every entry for a checksummed SDT and stops
/// at the FACS. The FADT already points at the FACS, so the entry goes. The FADT gets the
/// 32-bit FIRMWARE_CTRL and DSDT that firmware fills when the tables sit below 4 GiB (edk2
/// does), which Windows needs where it otherwise fails to load the tables (ACPI_BIOS_ERROR
/// 0xA5, 0x11, 0x3); FIRMWARE_CTRL then replaces X_FIRMWARE_CTRL, the two being exclusive.
/// The MADT says what a PC BIOS's does (see [`madt_pc_compat`]). The RSDP also gets an RSDT,
/// which pre-XSDT systems read.
fn bios_acpi_tables(mem: &GuestMemoryMmap) -> Result<(), vm_memory::GuestMemoryError> {
    let mut rsdp = [0u8; 36];
    mem.read_slice(&mut rsdp, GuestAddress(RSDP_ADDR))?;
    if &rsdp[..8] != b"RSD PTR " {
        return Ok(());
    }
    let xsdt_addr = u64::from_le_bytes(rsdp[24..32].try_into().unwrap());
    let mut header = [0u8; 36];
    mem.read_slice(&mut header, GuestAddress(xsdt_addr))?;
    let len = u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize;
    let mut xsdt = vec![0u8; len];
    mem.read_slice(&mut xsdt, GuestAddress(xsdt_addr))?;
    let mut tables = Vec::new();
    let mut madt = None;
    let mut fadt = None;
    for entry in xsdt[36..].as_chunks::<8>().0 {
        let addr = u64::from_le_bytes(*entry);
        let mut sig = [0u8; 4];
        mem.read_slice(&mut sig, GuestAddress(addr))?;
        match &sig {
            b"FACS" => continue,
            b"FACP" => fadt = fadt_32bit_pointers(mem, addr)?,
            b"APIC" => madt = Some(tables.len()),
            _ => {}
        }
        tables.push(addr);
    }
    if let Some(i) = madt {
        let (sci, pci_gsis) = match fadt {
            Some((sci, dsdt)) => (Some(sci), prt_gsis(&read_table(mem, dsdt)?)),
            None => (None, Vec::new()),
        };
        if let Some(moved) = madt_pc_compat(mem, tables[i], sci, &pci_gsis)? {
            tables[i] = moved;
        }
    }

    let sdt = |sig: &[u8; 4], entries: Vec<u8>| {
        let mut t = header.to_vec();
        t[..4].copy_from_slice(sig);
        t[4..8].copy_from_slice(&(36 + entries.len() as u32).to_le_bytes());
        t.extend_from_slice(&entries);
        t[9] = 0;
        t[9] = checksum(&t);
        t
    };
    let xsdt = sdt(
        b"XSDT",
        tables.iter().flat_map(|a| a.to_le_bytes()).collect(),
    );
    let rsdt = sdt(
        b"RSDT",
        tables
            .iter()
            .flat_map(|&a| (a as u32).to_le_bytes())
            .collect(),
    );
    mem.write_slice(&xsdt, GuestAddress(xsdt_addr))?;
    mem.write_slice(&rsdt, GuestAddress(RSDT_ADDR))?;
    rsdp[16..20].copy_from_slice(&(RSDT_ADDR as u32).to_le_bytes());
    rsdp[8] = 0;
    rsdp[8] = checksum(&rsdp[..20]);
    rsdp[32] = 0;
    rsdp[32] = checksum(&rsdp);
    mem.write_slice(&rsdp, GuestAddress(RSDP_ADDR))
}

/// An ACPI table, by the length in its header.
fn read_table(mem: &GuestMemoryMmap, addr: u64) -> Result<Vec<u8>, vm_memory::GuestMemoryError> {
    let mut len = [0u8; 4];
    mem.read_slice(&mut len, GuestAddress(addr + 4))?;
    let mut t = vec![0u8; (u32::from_le_bytes(len) as usize).min(1 << 20)];
    mem.read_slice(&mut t, GuestAddress(addr))?;
    Ok(t)
}

/// Sets the FADT's FIRMWARE_CTRL (clearing X_FIRMWARE_CTRL) and DSDT from their 64-bit
/// fields when those are below 4 GiB. Returns its SCI_INT and DSDT.
fn fadt_32bit_pointers(
    mem: &GuestMemoryMmap,
    addr: u64,
) -> Result<Option<(u16, u64)>, vm_memory::GuestMemoryError> {
    const FIRMWARE_CTRL: usize = 36;
    const DSDT: usize = 40;
    const SCI_INT: usize = 46;
    const X_FIRMWARE_CTRL: usize = 132;
    const X_DSDT: usize = 140;
    let mut len = [0u8; 4];
    mem.read_slice(&mut len, GuestAddress(addr + 4))?;
    let mut fadt = vec![0u8; u32::from_le_bytes(len) as usize];
    if fadt.len() < X_DSDT + 8 {
        return Ok(None);
    }
    mem.read_slice(&mut fadt, GuestAddress(addr))?;
    let sci = u16::from_le_bytes([fadt[SCI_INT], fadt[SCI_INT + 1]]);
    let field = |f: &[u8], at: usize| u64::from_le_bytes(f[at..at + 8].try_into().unwrap());
    if let Ok(facs) = u32::try_from(field(&fadt, X_FIRMWARE_CTRL))
        && facs != 0
    {
        fadt[FIRMWARE_CTRL..FIRMWARE_CTRL + 4].copy_from_slice(&facs.to_le_bytes());
        fadt[X_FIRMWARE_CTRL..X_FIRMWARE_CTRL + 8].fill(0);
    }
    let dsdt = field(&fadt, X_DSDT);
    if let Ok(dsdt) = u32::try_from(dsdt) {
        fadt[DSDT..DSDT + 4].copy_from_slice(&dsdt.to_le_bytes());
    }
    fadt[9] = 0;
    fadt[9] = checksum(&fadt);
    mem.write_slice(&fadt, GuestAddress(addr))?;
    Ok(Some((sci, dsdt)))
}

/// The ISA-range GSIs (below 16) the DSDT's `_PRT` routes PCI interrupts to statically (a
/// zero source), as the VMM writes it: `Name(_PRT, Package { Package { addr, pin, 0, gsi },
/// ... })`. Not a general AML parser: anything else yields fewer or no GSIs.
fn prt_gsis(dsdt: &[u8]) -> Vec<u8> {
    fn pkg_length(b: &[u8], at: &mut usize) -> Option<usize> {
        let lead = *b.get(*at)?;
        let extra = usize::from(lead >> 6);
        let mut len = if extra == 0 {
            usize::from(lead & 0x3f)
        } else {
            usize::from(lead & 0x0f)
        };
        for i in 0..extra {
            len |= usize::from(*b.get(*at + 1 + i)?) << (4 + 8 * i);
        }
        let start = *at;
        *at += 1 + extra;
        Some(start + len)
    }
    fn integer(b: &[u8], at: &mut usize) -> Option<u64> {
        let (n, v) = match *b.get(*at)? {
            0x00 => (0, 0),
            0x01 => (0, 1),
            0xff => (0, u64::MAX),
            0x0a => (1, 0),
            0x0b => (2, 0),
            0x0c => (4, 0),
            0x0e => (8, 0),
            _ => return None,
        };
        let bytes = b.get(*at + 1..*at + 1 + n)?;
        *at += 1 + n;
        Some(if n == 0 {
            v
        } else {
            bytes.iter().rev().fold(0, |a, &x| a << 8 | u64::from(x))
        })
    }
    let mut gsis = Vec::new();
    let Some(name) = dsdt.windows(5).position(|w| w == b"_PRT\x12") else {
        return gsis;
    };
    let mut at = name + 5;
    let parse = |at: &mut usize, gsis: &mut Vec<u8>| -> Option<()> {
        pkg_length(dsdt, at)?;
        let count = *dsdt.get(*at)?;
        *at += 1;
        for _ in 0..count {
            if *dsdt.get(*at)? != 0x12 {
                return None;
            }
            *at += 1;
            let end = pkg_length(dsdt, at)?;
            *at += 1; // its element count
            let _address = integer(dsdt, at)?;
            let _pin = integer(dsdt, at)?;
            let source = integer(dsdt, at)?;
            let gsi = integer(dsdt, at)?;
            if source == 0 && gsi < 16 && !gsis.contains(&(gsi as u8)) {
                gsis.push(gsi as u8);
            }
            *at = end;
        }
        Some(())
    };
    let _ = parse(&mut at, &mut gsis);
    gsis
}

/// Gives the MADT what a PC BIOS's has and Windows 7's HAL requires: PCAT_COMPAT (the 8259s
/// are there; without it, MISMATCHED_HAL 0x79, 6), and level-triggered source overrides for
/// the SCI, as ACPI makes it (an edge-triggered one is ACPI_BIOS_ERROR 0xA5, 0x10008), and for
/// the PCI interrupts `_PRT` routes to ISA-range GSIs, which an OS otherwise takes for
/// edge-triggered ISA lines and loses (Windows 7, without MSI there, then finds no disk:
/// INACCESSIBLE_BOOT_DEVICE). Active high, as the VMM raises them (QEMU's flags). The MADT,
/// grown, moves to [`MADT_ADDR`]: returns its new address then.
fn madt_pc_compat(
    mem: &GuestMemoryMmap,
    addr: u64,
    sci: Option<u16>,
    pci_gsis: &[u8],
) -> Result<Option<u64>, vm_memory::GuestMemoryError> {
    const FLAGS: usize = 40;
    const PCAT_COMPAT: u8 = 1;
    const SOURCE_OVERRIDE: u8 = 2;
    const LEVEL_ACTIVE_HIGH: u16 = 0b1101;
    /// The ISA lines the VMM always wires: timer, keyboard, cascade, COM2, COM1, RTC. The IDE
    /// channels' 14 and 15 exist only with the controller, which then keeps PCI off them; 12
    /// has no mouse behind it, so PCI can have it.
    const ISA_LINES: [u8; 6] = [0, 1, 2, 3, 4, 8];
    let mut madt = read_table(mem, addr)?;
    if madt.len() < 44 {
        return Ok(None);
    }
    madt[FLAGS] |= PCAT_COMPAT;
    let mut level: Vec<u8> = pci_gsis
        .iter()
        .copied()
        .filter(|g| !ISA_LINES.contains(g))
        .collect();
    if let Some(sci) = sci.and_then(|s| u8::try_from(s).ok()) {
        level.push(sci);
    }
    let mut at = 44;
    while at + 2 <= madt.len() && madt[at + 1] >= 2 {
        let entry_len = usize::from(madt[at + 1]);
        if madt[at] == SOURCE_OVERRIDE && entry_len >= 10 && at + entry_len <= madt.len() {
            let gsi = u32::from_le_bytes(madt[at + 4..at + 8].try_into().unwrap());
            if let Some(i) = level.iter().position(|&g| u32::from(g) == gsi) {
                madt[at + 8..at + 10].copy_from_slice(&LEVEL_ACTIVE_HIGH.to_le_bytes());
                level.remove(i);
            }
        }
        at += entry_len;
    }
    let grows = !level.is_empty() && madt.len() + 10 * level.len() <= MADT_MAX;
    if !level.is_empty() && !grows {
        warn!(
            "pvbios: no room below the EBDA for the MADT's {} level-triggered overrides: \
             an OS without MSI may lose those interrupts",
            level.len()
        );
    }
    if grows {
        for gsi in level {
            // ISA bus 0, source IRQ `gsi` to GSI `gsi`.
            madt.extend_from_slice(&[SOURCE_OVERRIDE, 10, 0, gsi]);
            madt.extend_from_slice(&u32::from(gsi).to_le_bytes());
            madt.extend_from_slice(&LEVEL_ACTIVE_HIGH.to_le_bytes());
        }
        let len = madt.len() as u32;
        madt[4..8].copy_from_slice(&len.to_le_bytes());
    }
    madt[9] = 0;
    madt[9] = checksum(&madt);
    let at = if grows { MADT_ADDR } else { addr };
    mem.write_slice(&madt, GuestAddress(at))?;
    Ok(grows.then_some(at))
}

/// The byte that makes `bytes` sum to zero.
fn checksum(bytes: &[u8]) -> u8 {
    0u8.wrapping_sub(bytes.iter().fold(0u8, |sum, b| sum.wrapping_add(*b)))
}

/// The real-mode stub: the code the reset vector jumps to, the bare `iret`, the entries of the
/// serviced vectors and the handler they share (see the module comment).
fn rom(target: BootTarget) -> Vec<u8> {
    let mut rom = vec![0x55, 0xaa, ROM_BLOCKS];
    // Start: interrupts off, a stack below the boot sector, the 8259s at vectors 08h and 70h
    // with only IRQ 0 unmasked until the OS takes over. Start the PIT at 18.2 Hz and enter
    // the boot code with interrupts enabled and the drive in DL, as on a PC BIOS.
    rom.extend_from_slice(&[
        0xfa, // cli
        0xfc, // cld
        0x31, 0xc0, // xor ax,ax
        0x8e, 0xd0, // mov ss,ax
        0xbc, 0x00, 0x7c, // mov sp,7c00h
        0x8e, 0xd8, // mov ds,ax
        0x8e, 0xc0, // mov es,ax
        0xb0, 0x11, 0xe6, 0x20, 0xe6, 0xa0, // ICW1
        0xb0, 0x08, 0xe6, 0x21, // ICW2 master
        0xb0, 0x70, 0xe6, 0xa1, // ICW2 slave
        0xb0, 0x04, 0xe6, 0x21, // ICW3 master
        0xb0, 0x02, 0xe6, 0xa1, // ICW3 slave
        0xb0, 0x01, 0xe6, 0x21, 0xe6, 0xa1, // ICW4
        0xb0, 0xfe, 0xe6, 0x21, // mask all but IRQ 0
        0xb0, 0xff, 0xe6, 0xa1, // mask the slave
        0xb0, 0x36, 0xe6, 0x43, // PIT channel 0: mode 3, binary, low then high byte
        0x30, 0xc0, 0xe6, 0x40, 0xe6, 0x40, // divisor 65536: 18.2 Hz
        0xfb, // sti
        0x66, 0xba, // mov edx, imm32
    ]);
    rom.extend_from_slice(&u32::from(target.drive).to_le_bytes());
    rom.push(0xea); // jmp far
    rom.extend_from_slice(&target.ip.to_le_bytes());
    rom.extend_from_slice(&target.cs.to_le_bytes());
    assert!(rom.len() <= usize::from(IRET_OFF));
    rom.resize(usize::from(IRET_OFF), 0xcc);
    rom.push(0xcf); // iret
    rom.resize(usize::from(ENTRY_OFF), 0xcc);
    for (i, &v) in SERVICED.iter().enumerate() {
        let at = ENTRY_OFF + i as u16 * ENTRY_LEN;
        let rel = COMMON_OFF.wrapping_sub(at + ENTRY_LEN);
        rom.extend_from_slice(&[0x66, 0x68]); // push dword
        rom.extend_from_slice(&(TAG | u32::from(v)).to_le_bytes());
        rom.push(0xe9); // jmp near
        rom.extend_from_slice(&rel.to_le_bytes());
    }
    assert!(rom.len() <= usize::from(COMMON_OFF));
    rom.resize(usize::from(COMMON_OFF), 0xcc);
    rom.extend_from_slice(&[
        0x66, 0x60, // pushad
        0x1e, // push ds
        0x06, // push es
        0x66, 0x31, 0xc0, // xor eax,eax
        0x8c, 0xd0, // mov ax,ss
        0x66, 0xc1, 0xe0, 0x04, // shl eax,4
        0x66, 0x0f, 0xb7, 0xdc, // movzx ebx,sp
        0x66, 0x01, 0xd8, // add eax,ebx
        0xba, // mov dx, imm16
    ]);
    rom.extend_from_slice(&(PVBIOS_PORT as u16).to_le_bytes());
    rom.extend_from_slice(&[
        0x66, 0xef, // out dx,eax
        0x07, // pop es
        0x1f, // pop ds
        0x66, 0x61, // popad
        0x83, 0xc4, 0x04, // add sp,4
        0xcf, // iret
    ]);
    assert!(rom.len() <= usize::from(HALT_OFF));
    rom.resize(usize::from(HALT_OFF), 0xcc);
    rom.extend_from_slice(&[
        0xfa, // cli
        0xf4, // hlt
        0xeb, 0xfd, // jmp short to the hlt
    ]);
    assert!(rom.len() <= usize::from(TIMER_OFF));
    rom.resize(usize::from(TIMER_OFF), 0xcc);
    let [day_lo, day_lo_hi, day_hi, _] = TICKS_PER_DAY.to_le_bytes();
    rom.extend_from_slice(&[
        0x50, // push ax
        0x1e, // push ds
        0x31, 0xc0, // xor ax,ax
        0x8e, 0xd8, // mov ds,ax
        0x83, 0x06, 0x6c, 0x04, 0x01, // add word [46ch],1
        0x83, 0x16, 0x6e, 0x04, 0x00, // adc word [46eh],0
        0x83, 0x3e, 0x6e, 0x04, day_hi, // cmp word [46eh],18h
        0x72, 0x14, // jb .tick
        // imm16: an imm8 would be sign-extended to FFB0h.
        0x81, 0x3e, 0x6c, 0x04, day_lo, day_lo_hi, // cmp word [46ch],00b0h
        0x72, 0x0c, // jb .tick
        // Midnight: TICKS_PER_DAY.
        0x31, 0xc0, // xor ax,ax
        0xa3, 0x6c, 0x04, // mov [46ch],ax
        0xa3, 0x6e, 0x04, // mov [46eh],ax
        0xfe, 0x06, 0x70, 0x04, // inc byte [470h]
        // .tick:
        0xcd, 0x1c, // int 1ch
        0xb0, 0x20, 0xe6, 0x20, // EOI
        0x1f, // pop ds
        0x58, // pop ax
        0xcf, // iret
    ]);
    let size = usize::from(ROM_BLOCKS) * 512;
    assert!(rom.len() < size);
    rom.resize(size - 1, 0xcc);
    let sum = rom.iter().fold(0u8, |a, &b| a.wrapping_add(b));
    rom.push(sum.wrapping_neg());
    rom
}

fn write_low_memory(
    mem: &GuestMemoryMmap,
    disks: u8,
    target: BootTarget,
) -> Result<(), vm_memory::GuestMemoryError> {
    let code = rom(target);
    mem.write_slice(&code, GuestAddress(ROM_BASE))?;
    // The reset vector (F000:FFF0 reads 0xfffffff0): jmp far C000:0003.
    let mut reset = vec![0xea];
    reset.extend_from_slice(&START_OFF.to_le_bytes());
    reset.extend_from_slice(&ROM_SEG.to_le_bytes());
    mem.write_slice(&reset, GuestAddress(0xffff_fff0))?;

    let mut ivt = Vec::with_capacity(1024);
    for v in 0..=255u8 {
        let off = match SERVICED.iter().position(|&s| s == v) {
            Some(i) => ENTRY_OFF + i as u16 * ENTRY_LEN,
            None if v == 0x08 => TIMER_OFF,
            None => IRET_OFF,
        };
        ivt.extend_from_slice(&off.to_le_bytes());
        ivt.extend_from_slice(&ROM_SEG.to_le_bytes());
    }
    mem.write_slice(&ivt, GuestAddress(0))?;

    let mut bda = [0u8; 256];
    let mut w = |o: usize, v: u16| bda[o..o + 2].copy_from_slice(&v.to_le_bytes());
    w(0x00, 0x3f8); // COM1
    w(0x02, 0x2f8); // COM2
    w(0x0e, EBDA_SEG);
    w(0x10, EQUIPMENT);
    w(0x13, BASE_MEM_KB);
    w(0x4a, 80); // columns
    w(0x4c, 4096); // page size
    w(0x60, 0x0607); // cursor shape
    w(0x63, 0x3d4); // CRTC
    // Int 08h increments this count from the ticks since midnight UTC.
    bda[0x6c..0x70].copy_from_slice(&ticks_of_day().to_le_bytes());
    bda[0x49] = 3; // video mode
    bda[0x75] = disks;
    bda[0x84] = 24; // rows - 1
    bda[0x85] = 16; // character height
    mem.write_slice(&bda, GuestAddress(0x400))?;
    let mut ebda = [0u8; 1024];
    ebda[0] = 1; // its size in KiB
    mem.write_slice(&ebda, GuestAddress(u64::from(EBDA_SEG) << 4))
}

impl BusDevice for PvBios {
    fn write(&mut self, _vcpuid: u64, offset: u64, data: &[u8]) {
        if self.off.load(Ordering::Acquire) {
            if self.mem.take().is_some() {
                self.disks.clear();
                self.cdrom = None;
                debug!("pvbios: call after the handover ignored");
            }
            return;
        }
        if offset == 0 && data.len() == 4 {
            let addr = u32::from_le_bytes(data.try_into().unwrap());
            self.service(u64::from(addr));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A disk in memory, read-only when its flag says so.
    struct MemDisk(bool, Mutex<Vec<u8>>);

    impl BiosDisk for MemDisk {
        fn sectors(&self) -> u64 {
            self.1.lock().unwrap().len() as u64 / SECTOR
        }
        fn read_only(&self) -> bool {
            self.0
        }
        fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
            let d = self.1.lock().unwrap();
            let o = offset as usize;
            buf.copy_from_slice(&d[o..o + buf.len()]);
            Ok(())
        }
        fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<()> {
            let mut d = self.1.lock().unwrap();
            let o = offset as usize;
            d[o..o + buf.len()].copy_from_slice(buf);
            Ok(())
        }
    }

    fn mem() -> GuestMemoryMmap {
        GuestMemoryMmap::from_ranges(&[
            (GuestAddress(0), 0x10_0000),
            (GuestAddress(0xffff_0000), 0x1_0000),
        ])
        .unwrap()
    }

    fn disk_with_code(sectors: usize) -> Box<dyn BiosDisk> {
        let mut d = vec![0u8; sectors * 512];
        d[0] = 0xeb;
        d[510] = 0x55;
        d[511] = 0xaa;
        for s in 1..sectors {
            d[s * 512] = s as u8;
        }
        Box::new(MemDisk(false, Mutex::new(d)))
    }

    /// Run one call: put `f` on a stack at 0x7000 as the stub would and serve it.
    fn call(bios: &mut PvBios, mut f: Frame) -> Frame {
        let mem = bios.mem.clone().unwrap();
        f.flags = 0x0202;
        mem.write_slice(&f.encode(), GuestAddress(0x7000)).unwrap();
        bios.write(0, 0, &0x7000u32.to_le_bytes());
        let mut raw = [0u8; FRAME_LEN];
        mem.read_slice(&mut raw, GuestAddress(0x7000)).unwrap();
        Frame::parse(&raw)
    }

    /// COM1 as a test sees it.
    struct Console(Arc<Mutex<Vec<u8>>>);

    impl BusDevice for Console {
        fn write(&mut self, _vcpuid: u64, _offset: u64, data: &[u8]) {
            self.0.lock().unwrap().extend_from_slice(data);
        }
    }

    #[test]
    fn text_written_to_the_screen_is_told_on_com1_once_per_change() {
        let out = Arc::new(Mutex::new(Vec::new()));
        let mut bios = PvBios::new(Some(Arc::new(Mutex::new(Console(out.clone())))));
        bios.install(
            mem(),
            vec![disk_with_code(8)],
            None,
            0x4000_0000,
            0x4000_0000,
        )
        .unwrap();
        let mem = bios.mem.clone().unwrap();
        let put = |row: u64, text: &[u8]| {
            let cells: Vec<u8> = text.iter().flat_map(|&c| [c, 0x07]).collect();
            mem.write_slice(&cells, GuestAddress(VGA_TEXT + row * 160))
                .unwrap();
        };
        let poll = Frame {
            tag: TAG | 0x16,
            eax: 0x0100,
            ..Frame::default()
        };
        put(2, b"Windows failed to start.  \xcd\xcd");
        put(5, b"Status: 0xc000000e");
        call(&mut bios, poll);
        call(&mut bios, poll);
        assert_eq!(
            String::from_utf8_lossy(&out.lock().unwrap()),
            "vga: Windows failed to start.\r\nvga: Status: 0xc000000e\r\n"
        );
        out.lock().unwrap().clear();
        put(5, b"Status: 0xc0000001");
        call(&mut bios, poll);
        assert_eq!(
            String::from_utf8_lossy(&out.lock().unwrap()),
            "vga: Status: 0xc0000001\r\n"
        );
        // Nothing is read once the OS's driver has the disk.
        out.lock().unwrap().clear();
        bios.handover().store(true, Ordering::Release);
        put(5, b"later");
        call(&mut bios, poll);
        assert!(out.lock().unwrap().is_empty());
    }

    fn bios(disks: Vec<Box<dyn BiosDisk>>) -> (PvBios, BootTarget) {
        let mut bios = PvBios::new(None);
        let target = bios
            .install(mem(), disks, None, 0x4000_0000, 0x4000_0000)
            .unwrap();
        (bios, target)
    }

    #[test]
    fn boots_the_first_disk_with_boot_code_and_skips_blank_ones() {
        let blank: Box<dyn BiosDisk> = Box::new(MemDisk(false, Mutex::new(vec![0; 4096])));
        let (bios, target) = bios(vec![blank, disk_with_code(8)]);
        assert_eq!(
            target,
            BootTarget {
                cs: 0,
                ip: 0x7c00,
                drive: 0x81
            }
        );
        let mem = bios.mem.unwrap();
        assert_eq!(mem.read_obj::<u8>(GuestAddress(0x7c00)).unwrap(), 0xeb);
        // int 13h points into the stub's entries; the reset vector jumps to the stub.
        let vec13: u32 = mem.read_obj(GuestAddress(0x13 * 4)).unwrap();
        assert_eq!(vec13 >> 16, u32::from(ROM_SEG));
        assert_eq!(mem.read_obj::<u8>(GuestAddress(0xffff_fff0)).unwrap(), 0xea);
        assert_eq!(mem.read_obj::<u8>(GuestAddress(0x475)).unwrap(), 2);
    }

    #[test]
    fn the_handover_turns_the_bios_off_for_good() {
        let (mut bios, _) = bios(vec![disk_with_code(16)]);
        let mem = bios.mem.clone().unwrap();
        let int12 = Frame {
            tag: TAG | 0x12,
            ..Default::default()
        };
        assert_eq!(call(&mut bios, int12).eax & 0xffff, u32::from(BASE_MEM_KB));

        bios.handover().store(true, Ordering::Release);
        let mut f = int12;
        f.flags = 0x0202;
        mem.write_slice(&f.encode(), GuestAddress(0x7000)).unwrap();
        bios.write(0, 0, &0x7000u32.to_le_bytes());
        let mut raw = [0u8; FRAME_LEN];
        mem.read_slice(&mut raw, GuestAddress(0x7000)).unwrap();
        assert_eq!(
            Frame::parse(&raw).eax,
            0,
            "a call after the handover is not served"
        );
        assert!(
            bios.mem.is_none() && bios.disks.is_empty(),
            "nor can it reach the disks"
        );
    }

    /// A 40-sector ISO image: an El Torito boot record at sector 17, its catalog at 20 and a
    /// four-sector (2 KiB) no-emulation boot image at 30; each sector starts with its number.
    fn cd_image(mutate: impl FnOnce(&mut [u8])) -> Box<dyn BiosDisk> {
        let at = |s: usize| s * CD_SECTOR as usize;
        let mut d = vec![0u8; at(40)];
        for s in 0..40 {
            d[at(s)] = s as u8;
        }
        let record = &mut d[at(17)..at(18)];
        record[..7].copy_from_slice(b"\0CD001\x01");
        record[7..30].copy_from_slice(b"EL TORITO SPECIFICATION");
        record[0x47..0x4b].copy_from_slice(&20u32.to_le_bytes());
        let catalog = &mut d[at(20)..at(20) + 64];
        catalog.fill(0);
        catalog[0] = 1;
        catalog[30] = 0x55;
        catalog[31] = 0xaa;
        let sum = catalog[..32]
            .as_chunks::<2>()
            .0
            .iter()
            .fold(0u16, |a, w| a.wrapping_add(u16::from_le_bytes(*w)));
        catalog[28..30].copy_from_slice(&0u16.wrapping_sub(sum).to_le_bytes());
        catalog[32] = 0x88;
        catalog[38..40].copy_from_slice(&4u16.to_le_bytes());
        catalog[40..44].copy_from_slice(&30u32.to_le_bytes());
        d[at(30) + 1] = 0xcd;
        mutate(&mut d);
        Box::new(MemDisk(false, Mutex::new(d)))
    }

    fn cd_call(bios: &mut PvBios, ax: u32, esi: u32) -> Frame {
        call(
            bios,
            Frame {
                tag: TAG | 0x13,
                eax: ax,
                ebx: 0x55aa,
                edx: u32::from(CDROM_DRIVE),
                esi,
                ..Default::default()
            },
        )
    }

    #[test]
    fn boots_a_cds_el_torito_image_and_reads_it_by_2048_byte_sectors() {
        let mut bios = PvBios::new(None);
        let target = bios
            .install(
                mem(),
                vec![disk_with_code(8)],
                Some(cd_image(|_| {})),
                0x4000_0000,
                0x4000_0000,
            )
            .unwrap();
        assert_eq!(
            target,
            BootTarget {
                cs: 0x07c0,
                ip: 0,
                drive: CDROM_DRIVE
            }
        );
        let mem = bios.mem.clone().unwrap();
        let mut image = [0u8; 2];
        mem.read_slice(&mut image, GuestAddress(0x7c00)).unwrap();
        assert_eq!(image, [30, 0xcd]);

        let f = cd_call(&mut bios, 0x4100, 0);
        assert_eq!((f.flags & CF, f.bx()), (0, 0xaa55));
        // Two CD sectors from 31 into 0x1000:0.
        let mut dap = [0u8; 16];
        dap[0] = 16;
        dap[2] = 2;
        dap[6..8].copy_from_slice(&0x1000u16.to_le_bytes());
        dap[8] = 31;
        mem.write_slice(&dap, GuestAddress(0x600)).unwrap();
        let f = cd_call(&mut bios, 0x4200, 0x600);
        assert_eq!((f.flags & CF, f.ah()), (0, 0));
        assert_eq!(mem.read_obj::<u8>(GuestAddress(0x10000)).unwrap(), 31);
        assert_eq!(mem.read_obj::<u8>(GuestAddress(0x10800)).unwrap(), 32);
        // Read-only, and nothing past its end.
        let f = cd_call(&mut bios, 0x4300, 0x600);
        assert_eq!((f.flags & CF, f.ah()), (CF, 0x03));
        dap[8] = 39;
        mem.write_slice(&dap, GuestAddress(0x600)).unwrap();
        let f = cd_call(&mut bios, 0x4200, 0x600);
        assert_eq!(f.flags & CF, CF);

        mem.write_slice(&0x1eu16.to_le_bytes(), GuestAddress(0x700))
            .unwrap();
        let f = cd_call(&mut bios, 0x4800, 0x700);
        assert_eq!(f.flags & CF, 0);
        assert_eq!(mem.read_obj::<u64>(GuestAddress(0x710)).unwrap(), 40);
        assert_eq!(mem.read_obj::<u16>(GuestAddress(0x718)).unwrap(), 2048);

        let f = cd_call(&mut bios, 0x4b01, 0x800);
        assert_eq!(f.flags & CF, 0);
        let mut packet = [0u8; 0x13];
        mem.read_slice(&mut packet, GuestAddress(0x800)).unwrap();
        assert_eq!((packet[0], packet[1], packet[2]), (0x13, 0, CDROM_DRIVE));
        assert_eq!(packet[4..8], 30u32.to_le_bytes());
        assert_eq!(packet[12..14], 0x07c0u16.to_le_bytes());
        assert_eq!(packet[14..16], 4u16.to_le_bytes());
        // The hard disks keep their numbers.
        assert_eq!(bios.disks.len(), 1);

        bios.handover().store(true, Ordering::Release);
        cd_call(&mut bios, 0x4100, 0);
        assert!(bios.cdrom.is_none());
    }

    #[test]
    fn a_cd_without_a_no_emulation_boot_image_does_not_boot() {
        let at = |s: usize| s * CD_SECTOR as usize;
        for (why, mutate) in [
            (
                "no El Torito boot record",
                Box::new(move |d: &mut [u8]| d[at(17) + 7] = b'X') as Box<dyn FnOnce(&mut [u8])>,
            ),
            (
                "no valid boot catalog",
                Box::new(move |d: &mut [u8]| d[at(20) + 4] ^= 1),
            ),
            (
                "not bootable",
                Box::new(move |d: &mut [u8]| d[at(20) + 32] = 0),
            ),
            (
                "emulates a floppy",
                Box::new(move |d: &mut [u8]| d[at(20) + 33] = 2),
            ),
        ] {
            let err = PvBios::new(None)
                .install(
                    mem(),
                    Vec::new(),
                    Some(cd_image(mutate)),
                    0x4000_0000,
                    0x4000_0000,
                )
                .unwrap_err();
            assert!(err.to_string().contains(why), "{why}: {err}");
        }
    }

    #[test]
    fn extended_reads_and_writes_go_through_the_disk() {
        let (mut bios, _) = bios(vec![disk_with_code(16)]);
        let mem = bios.mem.clone().unwrap();
        // DAP at 0:0x600: 2 sectors from LBA 3 into 0x1000:0.
        let mut dap = [0u8; 16];
        dap[0] = 16;
        dap[2] = 2;
        dap[6..8].copy_from_slice(&0x1000u16.to_le_bytes());
        dap[8] = 3;
        mem.write_slice(&dap, GuestAddress(0x600)).unwrap();
        let f = call(
            &mut bios,
            Frame {
                tag: TAG | 0x13,
                eax: 0x4200,
                edx: 0x80,
                esi: 0x600,
                ..Default::default()
            },
        );
        assert_eq!(f.flags & CF, 0);
        assert_eq!(f.ah(), 0);
        assert_eq!(mem.read_obj::<u8>(GuestAddress(0x10000)).unwrap(), 3);
        assert_eq!(mem.read_obj::<u8>(GuestAddress(0x10200)).unwrap(), 4);

        mem.write_obj(0x99u8, GuestAddress(0x10000)).unwrap();
        let f = call(
            &mut bios,
            Frame {
                tag: TAG | 0x13,
                eax: 0x4300,
                edx: 0x80,
                esi: 0x600,
                ..Default::default()
            },
        );
        assert_eq!(f.flags & CF, 0);
        let mut b = [0u8; 1];
        bios.disks[0].read_at(&mut b, 3 * 512).unwrap();
        assert_eq!(b[0], 0x99);

        // Past the end: an error, CF set.
        dap[8] = 15;
        mem.write_slice(&dap, GuestAddress(0x600)).unwrap();
        let f = call(
            &mut bios,
            Frame {
                tag: TAG | 0x13,
                eax: 0x4200,
                edx: 0x80,
                esi: 0x600,
                ..Default::default()
            },
        );
        assert_ne!(f.flags & CF, 0);
    }

    #[test]
    fn a_read_only_disk_refuses_writes_and_a_call_is_bounded() {
        let mut d = vec![0u8; 16 * 512];
        d[0] = 0xeb;
        d[510] = 0x55;
        d[511] = 0xaa;
        let (mut bios, _) = bios(vec![Box::new(MemDisk(true, Mutex::new(d)))]);
        let mem = bios.mem.clone().unwrap();
        mem.write_obj(0x99u8, GuestAddress(0x10000)).unwrap();
        let mut dap = [0u8; 16];
        dap[0] = 16;
        dap[2] = 1;
        dap[6..8].copy_from_slice(&0x1000u16.to_le_bytes());
        dap[8] = 3;
        mem.write_slice(&dap, GuestAddress(0x600)).unwrap();
        let ext = |bios: &mut PvBios, ah: u32| {
            call(
                bios,
                Frame {
                    tag: TAG | 0x13,
                    eax: ah << 8,
                    edx: 0x80,
                    esi: 0x600,
                    ..Default::default()
                },
            )
        };
        let f = ext(&mut bios, 0x43);
        assert_ne!(f.flags & CF, 0);
        assert_eq!(f.ah(), 0x03, "write protected");
        let mut b = [0u8; 1];
        bios.disks[0].read_at(&mut b, 3 * 512).unwrap();
        assert_eq!(b[0], 0);
        // CHS write: the same.
        let f = call(
            &mut bios,
            Frame {
                tag: TAG | 0x13,
                eax: 0x0301,
                ecx: 0x0001,
                edx: 0x0080,
                ebx: 0,
                es: 0x1000,
                ..Default::default()
            },
        );
        assert_eq!((f.flags & CF != 0, f.ah()), (true, 0x03));

        // More than 127 blocks in one call, or a short packet: invalid.
        dap[2] = 128;
        mem.write_slice(&dap, GuestAddress(0x600)).unwrap();
        assert_eq!(ext(&mut bios, 0x42).ah(), 0x01);
        dap[2] = 1;
        dap[0] = 8;
        mem.write_slice(&dap, GuestAddress(0x600)).unwrap();
        assert_eq!(ext(&mut bios, 0x42).ah(), 0x01);
    }

    #[test]
    fn nothing_to_boot_halts_rather_than_returns() {
        let (mut bios, _) = bios(vec![disk_with_code(4)]);
        for vector in [0x18, 0x19] {
            let f = call(
                &mut bios,
                Frame {
                    tag: TAG | vector,
                    ..Default::default()
                },
            );
            assert_eq!((f.cs, f.ip), (ROM_SEG, HALT_OFF));
        }
        let rom = rom(BootTarget {
            cs: 0,
            ip: 0x7c00,
            drive: 0x80,
        });
        let halt = usize::from(HALT_OFF);
        assert_eq!(rom[halt..halt + 4], [0xfa, 0xf4, 0xeb, 0xfd]);
    }

    /// NT 5's loader waits for the BDA tick count to advance with interrupts enabled.
    #[test]
    fn the_timer_ticks_through_the_bda() {
        let (bios, target) = bios(vec![disk_with_code(4)]);
        let mem = bios.mem.unwrap();
        let vector: u32 = mem.read_obj(GuestAddress(4 * 0x08)).unwrap();
        assert_eq!(vector, u32::from(ROM_SEG) << 16 | u32::from(TIMER_OFF));
        let ticks: u32 = mem.read_obj(GuestAddress(0x46c)).unwrap();
        // Midnight may have passed since the VMM initialized the count.
        let since = (ticks_of_day() + TICKS_PER_DAY - ticks) % TICKS_PER_DAY;
        assert!(since < 100, "{ticks}");
        let rom = rom(target);
        let has = |code: &[u8]| rom.windows(code.len()).any(|w| w == code);
        assert!(has(&[0xb0, 0xfe, 0xe6, 0x21]), "IRQ 0 unmasked");
        assert!(has(&[0xb0, 0x36, 0xe6, 0x43]), "PIT channel 0 programmed");
        let timer = &rom[usize::from(TIMER_OFF)..];
        assert_eq!(tick(timer, 5, 0), (6, 0, true));
        assert_eq!(tick(timer, 0xffff, 0), (0x1_0000, 0, true));
        assert_eq!(tick(timer, 0x18_0000, 0), (0x18_0001, 0, true));
        assert_eq!(
            tick(timer, TICKS_PER_DAY - 2, 0),
            (TICKS_PER_DAY - 1, 0, true)
        );
        assert_eq!(tick(timer, TICKS_PER_DAY - 1, 0), (0, 1, true));
        // The loader identifies option ROMs by signature, size and checksum.
        assert_eq!(rom[..3], [0x55, 0xaa, ROM_BLOCKS]);
        assert_eq!(rom.len(), usize::from(ROM_BLOCKS) * 512);
        assert_eq!(rom.iter().fold(0u8, |a, &b| a.wrapping_add(b)), 0);
    }

    /// Emulate only the instructions int 08h uses. Return the updated BDA tick count,
    /// midnight flag and whether the handler sent an EOI to the PIC.
    fn tick(code: &[u8], ticks: u32, midnight: u8) -> (u32, u8, bool) {
        let mut mem = [0u8; 0x480];
        mem[0x46c..0x470].copy_from_slice(&ticks.to_le_bytes());
        mem[0x470] = midnight;
        let word = |mem: &[u8], at: usize| u16::from_le_bytes([mem[at], mem[at + 1]]);
        let (mut ip, mut ax, mut carry, mut eoi) = (0usize, 0u16, false, false);
        loop {
            let at = |ip: usize| usize::from(word(code, ip + 2));
            match code[ip] {
                0x50 | 0x1e | 0x1f | 0x58 => ip += 1,
                0x31 => (ax, ip) = (0, ip + 2),
                0x8e => ip += 2,
                op @ (0x81 | 0x83) => {
                    let (imm, len) = match op {
                        0x81 => (word(code, ip + 4), 6),
                        // Sign-extended, as the CPU does.
                        _ => (code[ip + 4] as i8 as u16, 5),
                    };
                    let m = at(ip);
                    let old = word(&mem, m);
                    match code[ip + 1] {
                        0x06 => {
                            let (v, c) = old.overflowing_add(imm);
                            mem[m..m + 2].copy_from_slice(&v.to_le_bytes());
                            carry = c;
                        }
                        0x16 => {
                            let (v, c1) = old.overflowing_add(imm);
                            let (v, c2) = v.overflowing_add(u16::from(carry));
                            mem[m..m + 2].copy_from_slice(&v.to_le_bytes());
                            carry = c1 || c2;
                        }
                        0x3e => carry = old < imm,
                        modrm => panic!("modrm {modrm:#x}"),
                    }
                    ip += len;
                }
                0x72 => {
                    let rel = code[ip + 1] as i8 as isize;
                    ip = (ip as isize + 2 + if carry { rel } else { 0 }) as usize;
                }
                0xa3 => {
                    let m = usize::from(word(code, ip + 1));
                    mem[m..m + 2].copy_from_slice(&ax.to_le_bytes());
                    ip += 3;
                }
                0xfe => {
                    let m = at(ip);
                    mem[m] = mem[m].wrapping_add(1);
                    ip += 4;
                }
                0xcd => ip += 2,
                0xb0 => (ax, ip) = ((ax & 0xff00) | u16::from(code[ip + 1]), ip + 2),
                0xe6 => {
                    eoi |= code[ip + 1] == 0x20 && ax as u8 == 0x20;
                    ip += 2;
                }
                0xcf => break,
                op => panic!("opcode {op:#x} at {ip}"),
            }
        }
        let ticks = u32::from_le_bytes(mem[0x46c..0x470].try_into().unwrap());
        (ticks, mem[0x470], eoi)
    }

    #[test]
    fn chs_reads_and_drive_parameters() {
        let (mut bios, _) = bios(vec![disk_with_code(64)]);
        let mem = bios.mem.clone().unwrap();
        // Cylinder 0, head 0, sector 2 (LBA 1), one sector to 0x800:0.
        let f = call(
            &mut bios,
            Frame {
                tag: TAG | 0x13,
                eax: 0x0201,
                ecx: 0x0002,
                edx: 0x0080,
                es: 0x800,
                ..Default::default()
            },
        );
        assert_eq!(f.flags & CF, 0);
        assert_eq!(mem.read_obj::<u8>(GuestAddress(0x8000)).unwrap(), 1);
        let f = call(
            &mut bios,
            Frame {
                tag: TAG | 0x13,
                eax: 0x0800,
                edx: 0x80,
                ..Default::default()
            },
        );
        assert_eq!(f.dx(), 0xfe01);
        assert_eq!(f.cx() & 0x3f, 63);
        let f = call(
            &mut bios,
            Frame {
                tag: TAG | 0x13,
                eax: 0x4100,
                ebx: 0x55aa,
                edx: 0x80,
                ..Default::default()
            },
        );
        assert_eq!(f.bx(), 0xaa55);
        assert_eq!(f.flags & CF, 0);
    }

    #[test]
    fn the_acpi_tables_are_handed_over_as_a_pc_bios_does() {
        let mem = mem();
        let table = |addr: u64, sig: &[u8; 4]| {
            let mut t = [0u8; 36];
            t[..4].copy_from_slice(sig);
            t[4..8].copy_from_slice(&36u32.to_le_bytes());
            mem.write_slice(&t, GuestAddress(addr)).unwrap();
        };
        table(0xe0600, b"FACS");
        let mut fadt = [0u8; 276];
        fadt[..4].copy_from_slice(b"FACP");
        fadt[4..8].copy_from_slice(&276u32.to_le_bytes());
        fadt[132..140].copy_from_slice(&0xe0600u64.to_le_bytes());
        fadt[140..148].copy_from_slice(&0xe0500u64.to_le_bytes());
        fadt[46] = 9;
        mem.write_slice(&fadt, GuestAddress(0xe0200)).unwrap();
        // A DSDT with the VMM's _PRT: 00:01.0 to GSI 5, 00:02.0 to GSI 4 (an ISA line, kept
        // edge), 00:03.0 to GSI 12 and 00:04.0 to GSI 14 (no mouse, no IDE: PCI lines).
        let mut dsdt = vec![0u8; 36];
        dsdt[..4].copy_from_slice(b"DSDT");
        dsdt.extend_from_slice(b"\x08_PRT\x12\x32\x04");
        for (dev, gsi) in [(1u8, 5u8), (2, 4), (3, 12), (4, 14)] {
            dsdt.extend_from_slice(&[
                0x12, 0x0b, 0x04, 0x0c, 0xff, 0xff, dev, 0, 0x00, 0x00, 0x0a, gsi,
            ]);
        }
        let dsdt_len = dsdt.len() as u32;
        dsdt[4..8].copy_from_slice(&dsdt_len.to_le_bytes());
        mem.write_slice(&dsdt, GuestAddress(0xe0500)).unwrap();
        let mut madt = vec![0u8; 44];
        madt[..4].copy_from_slice(b"APIC");
        madt.extend_from_slice(&[0, 8, 0, 0, 1, 0, 0, 0]); // local APIC
        madt.extend_from_slice(&[2, 10, 0, 4, 4, 0, 0, 0, 5, 0]); // IRQ 4, not the SCI
        madt.extend_from_slice(&[2, 10, 0, 9, 9, 0, 0, 0, 5, 0]); // the SCI, edge
        let madt_len = madt.len() as u32;
        madt[4..8].copy_from_slice(&madt_len.to_le_bytes());
        mem.write_slice(&madt, GuestAddress(0xe0400)).unwrap();
        let mut xsdt = vec![0u8; 36];
        xsdt[..4].copy_from_slice(b"XSDT");
        xsdt[4..8].copy_from_slice(&60u32.to_le_bytes());
        xsdt[10..16].copy_from_slice(b"LIBKRN");
        for a in [0xe0200u64, 0xe0600, 0xe0400] {
            xsdt.extend_from_slice(&a.to_le_bytes());
        }
        mem.write_slice(&xsdt, GuestAddress(0xe0100)).unwrap();
        let mut rsdp = [0u8; 36];
        rsdp[..8].copy_from_slice(b"RSD PTR ");
        rsdp[15] = 2;
        rsdp[20..24].copy_from_slice(&36u32.to_le_bytes());
        rsdp[24..32].copy_from_slice(&0xe0100u64.to_le_bytes());
        mem.write_slice(&rsdp, GuestAddress(RSDP_ADDR)).unwrap();

        let mut bios = PvBios::new(None);
        bios.install(
            mem.clone(),
            vec![disk_with_code(2)],
            None,
            0x20_0000,
            0x20_0000,
        )
        .unwrap();

        let read = |addr: u64, len: usize| {
            let mut b = vec![0u8; len];
            mem.read_slice(&mut b, GuestAddress(addr)).unwrap();
            b
        };
        let sum = |b: &[u8]| b.iter().fold(0u8, |s, x| s.wrapping_add(*x));
        let rsdp = read(RSDP_ADDR, 36);
        assert_eq!(sum(&rsdp[..20]), 0);
        assert_eq!(sum(&rsdp), 0);
        assert_eq!(
            u32::from_le_bytes(rsdp[16..20].try_into().unwrap()) as u64,
            RSDT_ADDR
        );
        let xsdt = read(0xe0100, 52);
        assert_eq!(u32::from_le_bytes(xsdt[4..8].try_into().unwrap()), 52);
        assert_eq!(sum(&xsdt), 0);
        assert_eq!(&xsdt[10..16], b"LIBKRN");
        let entries: Vec<u64> = xsdt[36..]
            .as_chunks::<8>()
            .0
            .iter()
            .map(|e| u64::from_le_bytes(*e))
            .collect();
        assert_eq!(entries, [0xe0200, MADT_ADDR]);
        let rsdt = read(RSDT_ADDR, 44);
        assert_eq!(&rsdt[..4], b"RSDT");
        assert_eq!(u32::from_le_bytes(rsdt[4..8].try_into().unwrap()), 44);
        assert_eq!(sum(&rsdt), 0);
        assert_eq!(rsdt[36..40], 0xe0200u32.to_le_bytes());
        assert_eq!(rsdt[40..44], (MADT_ADDR as u32).to_le_bytes());
        let fadt = read(0xe0200, 276);
        assert_eq!(sum(&fadt), 0);
        assert_eq!(fadt[36..40], 0xe0600u32.to_le_bytes());
        assert_eq!(fadt[40..44], 0xe0500u32.to_le_bytes());
        assert_eq!(fadt[132..140], [0; 8]);
        assert_eq!(fadt[140..148], 0xe0500u64.to_le_bytes());
        let madt = read(MADT_ADDR, madt_len as usize + 30);
        assert_eq!(
            u32::from_le_bytes(madt[4..8].try_into().unwrap()),
            madt_len + 30
        );
        assert_eq!(sum(&madt), 0);
        assert_eq!(madt[40] & 1, 1, "PCAT_COMPAT");
        assert_eq!(madt[52 + 8..52 + 10], [5, 0], "IRQ 4 left alone");
        assert_eq!(
            madt[62 + 8..62 + 10],
            [0x0d, 0],
            "the SCI level-triggered, active high"
        );
        assert_eq!(
            madt[72..82],
            [2, 10, 0, 5, 5, 0, 0, 0, 0x0d, 0],
            "PCI GSI 5 level"
        );
        assert_eq!(
            madt[82..92],
            [2, 10, 0, 12, 12, 0, 0, 0, 0x0d, 0],
            "PCI GSI 12 level"
        );
        assert_eq!(
            madt[92..102],
            [2, 10, 0, 14, 14, 0, 0, 0, 0x0d, 0],
            "PCI GSI 14 level"
        );
    }

    #[test]
    fn the_pci_bios_answers_its_installation_check_alone() {
        let mut bios = PvBios::new(None);
        bios.install(
            mem(),
            vec![disk_with_code(2)],
            None,
            0xc000_0000,
            0x1_4000_0000,
        )
        .unwrap();
        let check = call(
            &mut bios,
            Frame {
                tag: TAG | 0x1a,
                eax: 0xb101,
                ecx: 0xffff,
                ..Default::default()
            },
        );
        assert_eq!(check.flags & CF, 0);
        assert_eq!(check.ax(), 0x0001);
        assert_eq!(check.bx(), 0x0210);
        assert_eq!(check.cx(), 0xff00);
        assert_eq!(check.edx, PCI_SIGNATURE);
        let find = call(
            &mut bios,
            Frame {
                tag: TAG | 0x1a,
                eax: 0xb102,
                ..Default::default()
            },
        );
        assert_eq!(find.flags & CF, CF);
        assert_eq!(find.ah(), 0x81);
    }

    #[test]
    fn the_e820_map_reserves_the_bios_window() {
        let mut bios = PvBios::new(None);
        bios.install(
            mem(),
            vec![disk_with_code(2)],
            None,
            0xc000_0000,
            0x1_4000_0000,
        )
        .unwrap();
        let mem = bios.mem.clone().unwrap();
        let mut entries = Vec::new();
        let mut ebx = 0;
        loop {
            let f = call(
                &mut bios,
                Frame {
                    tag: TAG | 0x15,
                    eax: 0xe820,
                    edx: SMAP,
                    ecx: 24,
                    ebx,
                    es: 0,
                    edi: 0x500,
                    ..Default::default()
                },
            );
            assert_eq!(f.flags & CF, 0);
            assert_eq!(f.eax, SMAP);
            let mut e = [0u8; 20];
            mem.read_slice(&mut e, GuestAddress(0x500)).unwrap();
            entries.push((
                u64::from_le_bytes(e[0..8].try_into().unwrap()),
                u64::from_le_bytes(e[8..16].try_into().unwrap()),
                u32::from_le_bytes(e[16..20].try_into().unwrap()),
            ));
            ebx = f.ebx;
            if ebx == 0 {
                break;
            }
        }
        assert_eq!(
            entries,
            vec![
                (0, 0x9f000, 1),
                (0x9f000, 0x61000, 2),
                (0x10_0000, 0xc000_0000 - 0x10_0000, 1),
                (1 << 32, 0x4000_0000, 1),
            ]
        );
    }

    #[test]
    fn a_disk_with_partitions_but_no_boot_code_does_not_boot() {
        let mut d = vec![0u8; 64 * 512];
        d[510] = 0x55;
        d[511] = 0xaa;
        d[446 + 4] = 0x0c;
        d[446 + 8..446 + 12].copy_from_slice(&8u32.to_le_bytes());
        d[446 + 12..446 + 16].copy_from_slice(&56u32.to_le_bytes());
        let err = PvBios::new(None)
            .install(
                mem(),
                vec![Box::new(MemDisk(false, Mutex::new(d)))],
                None,
                0x4000_0000,
                0x4000_0000,
            )
            .unwrap_err();
        assert!(err.to_string().contains("no bootable disk"), "{err}");
    }

    #[test]
    fn the_date_of_a_day() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(20_801), (2026, 12, 14));
        assert_eq!(bcd(59), 0x59);
    }
}
