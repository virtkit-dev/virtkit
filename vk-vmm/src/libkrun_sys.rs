//! libkrun backend: the boot child builds a [`VmSpec`] into a VM through libkrun's Rust API
//! (`VmmBuilder`, a `Payload` and typed devices) and runs it in this process. libkrun is the
//! vendored `krun` rlib crate (third_party/libkrun), so it shares virtkit's std.
//!
//! libkrun runs as a per-VM subprocess (the [`crate::vmm::Libkrun`] impl re-execs this
//! binary with the spec in `VIRTKIT_BOOT_SPEC`), so the orchestrator manages it like any
//! other child — held `Child` / `spawn_tied`, no in-process VMM in the orchestrator. We
//! always supply our own kernel, so libkrun never loads libkrunfw.
//!
//! Boots a disk/initramfs guest with our kernel + cmdline-`init=` (PID 1): virtio-blk disks
//! (qcow2 backing chains), built-in virtio-fs shares, per-port vsock, switch NICs as
//! unixstream-backed virtio-net devices, optional tap networking, and the console on the
//! serial-log file. Devices sit on virtio-pci with MSI-X behind an ACPI host bridge.
//!
//! [`boot`] never returns once the guest runs: libkrun `_exit`s with its code. A host SIGTERM
//! presses the guest's ACPI power button: SIGTERM is blocked before any thread exists and a
//! dedicated thread waits for it and calls `VmmHandle::shutdown`, so nothing runs in a signal
//! handler. When the spec allows reboot, [`keep`] wraps the boot in a relaunch loop so a guest
//! reset (`KRUN_EXIT_GUEST_RESET`) reboots the VM in place — same pid and vsock socket for the
//! supervisor — afresh from its disks, a restored VM's snapshot used on its first boot only.

use std::fs::{File, OpenOptions};
use std::os::fd::{AsFd, BorrowedFd, IntoRawFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use krun::{
    AttachDevice, BalloonDevice, BlockDevice, ConsoleDevice, DiskFormat, DisplayDevice,
    FsCachePolicy, FsDevice, KRUN_EXIT_GUEST_RESET, KernelFormat, LogLevel, LogOptions, LogStyle,
    MmioDeviceManager, NetDevice, NetFlags, Payload, PciDeviceManager, RngDevice, SyncMode,
    TsiFlags, UsbController, VmmBuilder, VmmError, VmmHandle, VsockDevice, port_io,
};
use vk_core::unixpath::SocketPath;
use vk_ro_img::ChunkDirs;

use crate::vmm::{Disk, DiskSync, FsShare, Net, VmSpec};

/// The `KernelFormat` libkrun should load `data` (a kernel image) as. A raw ELF `vmlinux` is
/// `Elf`; anything else is treated as an "Image" whose payload libkrun decompresses then
/// ELF-loads — so we return the format of the compression whose magic appears EARLIEST,
/// mirroring libkrun's own first-occurrence scan (a stock `bzImage` carries its real payload
/// after the boot setup, and the earliest magic is that payload). Returns `None` for a format
/// libkrun can't load (e.g. xz/lz4, or a raw uncompressed non-ELF), so the caller can point the
/// user at `scripts/extract-vmlinux`.
fn detect_kernel_format(data: &[u8]) -> Option<KernelFormat> {
    if data.starts_with(b"\x7fELF") {
        return Some(KernelFormat::Elf);
    }
    let first = |needle: &[u8]| data.windows(needle.len()).position(|w| w == needle);
    [
        (first(&[0x28, 0xb5, 0x2f, 0xfd]), KernelFormat::ImageZstd), // zstd
        (first(&[0x1f, 0x8b, 0x08]), KernelFormat::ImageGz),         // gzip
        (first(b"BZh"), KernelFormat::ImageBz2),                     // bzip2
    ]
    .into_iter()
    .filter_map(|(pos, fmt)| pos.map(|p| (p, fmt)))
    .min_by_key(|&(p, _)| p)
    .map(|(_, fmt)| fmt)
}

/// Normalise the guest cmdline's console token. The embedded kernel has virtio_console built
/// in (hvc0) from early boot, so by default the cmdline's `console=ttyS0` is rewritten to
/// `console=hvc0` (the safe, pre-patch behaviour). A BYO/stock distro kernel has
/// virtio_console as a module and only emits early output on the legacy serial, so
/// `keep_serial` (`vk run --console-serial`) leaves `console=ttyS0` in place, served by the
/// legacy COM1 serial `boot` adds.
fn console_cmdline(cmdline: &str, keep_serial: bool) -> String {
    if keep_serial {
        cmdline.to_string()
    } else {
        // Only vk's own, which leads the line: a user's argument may hold the same text.
        cmdline.replacen("console=ttyS0", "console=hvc0", 1)
    }
}

/// The format of the kernel at `path`, or a clear error if libkrun cannot
/// load it. Reads the file to sniff its magic (the same bytes libkrun itself scans).
fn kernel_format(path: &Path) -> Result<KernelFormat> {
    let data = std::fs::read(path).with_context(|| format!("reading kernel {}", path.display()))?;
    detect_kernel_format(&data).with_context(|| {
        format!(
            "unsupported kernel {}: libkrun boots an ELF vmlinux or a gzip/zstd/bzip2-compressed \
             bzImage. For an xz/lz4-compressed or otherwise unrecognized image, supply the ELF \
             vmlinux (e.g. via the kernel tree's `scripts/extract-vmlinux`).",
            path.display()
        )
    })
}

/// Parse a memory size token into MiB for `VmmBuilder::ram_mib`, accepting the same
/// forms as the CLI (`<n>G`, `<n>M`, plain MiB — see
/// `vmm::parse_mem_mib`).
fn mem_mib(mem: &str) -> Result<u32> {
    crate::vmm::parse_mem_mib(mem)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| anyhow::anyhow!("memory size {mem:?} is not <n>G, <n>M or a MiB count"))
}

/// The guest's vsock CID: 3, the one vk's guests have always had.
const GUEST_CID: u64 = 3;

/// PCI device number of the IDE controller on bus 0, used in the firmware's CD boot path.
pub const CDROM_PCI_DEVICE: u8 = krun::CDROM_PCI_DEVICE;

/// How long the guest gets to act on the power button before the boot child ends the VM
/// itself, disks flushed: a backstop for a guest that ignores it after `vk` is gone. Each
/// outlasts the longest grace `vk` gives that kind of guest, so that `vk` ends the VM itself
/// whenever it is there to: a Linux guest's stop (`shutdown::STOP_GRACE`), and for a UEFI
/// (Windows) guest a build step's ten minutes (`uefi::BUILD_STOP_GRACE`, held under it
/// there).
const POWER_BUTTON_GRACE: Duration = Duration::from_secs(70);
pub const UEFI_POWER_BUTTON_GRACE: Duration = Duration::from_secs(11 * 60);
const _: () = assert!(POWER_BUTTON_GRACE.as_secs() > crate::shutdown::STOP_GRACE.as_secs());

/// How long the VM has to flush its disks and exit once the backstop ends it, before the boot
/// child exits anyway. The keeper allows the same time before killing the child on a
/// forced stop. Matches `uefi::QUIT_GRACE`.
pub const QUIT_BACKSTOP: Duration = Duration::from_secs(10);

/// The drive letter of the `index`th disk (`a` for vda), refused past `z`.
fn disk_letter(index: usize) -> Result<char> {
    u8::try_from(index)
        .ok()
        .and_then(|i| b'a'.checked_add(i))
        .filter(u8::is_ascii_lowercase)
        .map(char::from)
        .with_context(|| format!("too many disks: no virtio-blk letter for disk {index}"))
}

/// The transport the devices sit on: virtio-pci with MSI-X, or virtio-mmio under
/// `VIRTKIT_KRUN_MMIO=1` (to rule the transport out when debugging).
enum Devices<'a> {
    Mmio(MmioDeviceManager<'a>),
    Pci(PciDeviceManager<'a>),
}

impl<'a> Devices<'a> {
    fn new() -> Self {
        if std::env::var("VIRTKIT_KRUN_MMIO").as_deref() == Ok("1") {
            Devices::Mmio(MmioDeviceManager::new())
        } else {
            Devices::Pci(PciDeviceManager::new())
        }
    }

    fn add(&mut self, device: impl AttachDevice<'a>) {
        match self {
            Devices::Mmio(m) => {
                m.add(device);
            }
            Devices::Pci(p) => {
                p.add(device);
            }
        }
    }

    fn attach(self, builder: VmmBuilder<'a>) -> VmmBuilder<'a> {
        match self {
            Devices::Mmio(m) => builder.devices(m),
            Devices::Pci(p) => builder.devices(p),
        }
    }
}

/// A libkrun error as an `anyhow` one, naming what was being set up.
fn krun(what: &'static str) -> impl FnOnce(VmmError) -> anyhow::Error {
    move |e| anyhow!("libkrun: {what}: {e}")
}

/// `path` as the `&str` libkrun's builders take.
fn path_str(path: &Path) -> Result<&str> {
    path.to_str()
        .with_context(|| format!("{} is not valid UTF-8", path.display()))
}

/// The agent's exec socket is the first listening port in every spec that has one.
/// Other listeners, such as `--ssh`, follow it.
fn agent_socket(ports: &[crate::vmm::VsockPort]) -> Option<&Path> {
    ports
        .iter()
        .find(|vp| vp.listen)
        .map(|vp| vp.socket.as_path())
}

/// Boot `spec` under libkrun in this process, resuming `spec.restore_from` only when `restore`.
/// Returns only if setup fails; once the guest runs, libkrun ends the process with its exit
/// code.
fn boot(
    spec: &VmSpec,
    chunk_dirs: &ChunkDirs,
    tap_fd: Option<&OwnedFd>,
    restore: bool,
) -> Result<()> {
    // Before any thread exists, so every thread libkrun spawns inherits the mask and the
    // signal stays pending for the power-button thread.
    block_sigterm();
    set_process_name(&spec.proc_name);

    // libkrun logs to stderr (captured to the VMM log). Debug fires on the block and
    // virtio-fs I/O paths and slows a build, so only under VIRTKIT_DEBUG=1. RUST_LOG and
    // RUST_LOG_STYLE are ignored: the job's events are read from this log's WARN lines.
    let level = if std::env::var("VIRTKIT_DEBUG").as_deref() == Ok("1") {
        LogLevel::Debug
    } else {
        LogLevel::Warn
    };
    krun::init_log(None, level, LogStyle::Auto, LogOptions::NO_ENV).map_err(krun("logging"))?;

    // qemu-ga's port for an agent-less guest: libkrun dups one socketpair end; the other
    // is relayed to the spec's socket. Created before the devices, which borrow it.
    let guest_agent = match &spec.guest_agent {
        Some(socket) => {
            let (port, host) =
                std::os::unix::net::UnixStream::pair().context("guest agent socketpair")?;
            crate::relay::serve_agent_socket(socket, host, "vk-qga")?;
            Some(port)
        }
        None => None,
    };
    // COM1's input for `vk console`: one socketpair end goes to libkrun, which takes
    // ownership of a serial console's fd when the VM is built; the other is relayed to the
    // spec's socket.
    let serial_input = match &spec.serial_input {
        Some(socket) => {
            let (port, host) =
                std::os::unix::net::UnixStream::pair().context("serial input socketpair")?;
            crate::relay::serve_socket(socket, host, "vk-console")?;
            // SAFETY: the fd is open and, once released here, owned by libkrun alone.
            Some(unsafe { BorrowedFd::borrow_raw(port.into_raw_fd()) })
        }
        None => None,
    };
    // libkrun binds and dials these sockets once the VM runs, a vsock port's peer only on
    // the guest's first connect, so they are held until the process ends.
    let mut sockets = Vec::new();
    let mut devices = Devices::new();

    // Send hvc0 and legacy COM1 to the serial log for orchestrator diagnostics.
    // COM1 covers modular virtio_console (`vk run --console-serial`, an image kernel).
    // Leak the file: libkrun borrows it for COM1 throughout the VM's lifetime.
    let log: &'static File = Box::leak(Box::new(
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&spec.serial_log)
            .with_context(|| format!("opening serial log {}", spec.serial_log.display()))?,
    ));
    let mut console = ConsoleDevice::builder();
    console.add_console_port(
        "",
        port_io::output_file(log.try_clone().context("duplicating the serial log")?)
            .map_err(|e| anyhow!("libkrun: console output: {e}"))?,
    );
    if let Some(port) = &guest_agent {
        console
            .add_inout_port(
                crate::qga::PORT_NAME,
                Some(port.as_fd()),
                Some(port.as_fd()),
            )
            .map_err(krun("guest agent port"))?;
    }
    devices.add(console.build().map_err(krun("console"))?);

    for (i, disk) in spec.disks.iter().enumerate() {
        devices.add(block_device(i, disk, chunk_dirs, &mut sockets)?);
    }
    for share in &spec.shares {
        devices.add(fs_device(share)?);
    }
    match &spec.net {
        Net::None => {}
        Net::Tap { mac, .. } => {
            let mac =
                crate::switch::parse_mac(mac).ok_or_else(|| anyhow!("invalid MAC {mac:?}"))?;
            let fd = tap_fd
                .context("tap not attached before boot")?
                .try_clone()
                .context("duplicating the tap descriptor")?;
            devices.add(NetDevice::new_tap_fd("eth0", fd, &mac, 0).map_err(krun("tap NIC"))?);
        }
    }
    // Switch NICs: one virtio-net device per switch port, dialing the socket the switch
    // listens on and speaking its 4-byte-length framing, with no offloads (the switch
    // terminates TCP and wants complete checksums) and the switch LAN's MTU, so the guest
    // link comes up at it unconfigured. Attach order is interface order (eth0, eth1, …),
    // after a tap's eth0 when there is one; the ids follow it, libkrun keying devices by id.
    let first = usize::from(matches!(spec.net, Net::Tap { .. }));
    for (i, nic) in spec.nics.iter().enumerate() {
        let socket = SocketPath::new(&nic.socket)
            .with_context(|| format!("switch nic {i}: socket {}", nic.socket.display()))?;
        let mac = crate::switch::parse_mac(&nic.mac)
            .ok_or_else(|| anyhow!("switch nic {i}: invalid MAC {:?}", nic.mac))?;
        let mut net = NetDevice::new_unixstream_path(
            &format!("eth{}", i + first),
            path_str(socket.as_path())?,
            &mac,
            0,
            NetFlags::empty(),
        )
        .map_err(krun("switch NIC"))?;
        net.set_mtu(crate::switch::MTU)
            .map_err(krun("switch NIC MTU"))?;
        devices.add(net);
        sockets.push(socket);
    }
    // vsock ports, each on its own `<base>_<port>` host socket: libkrun listens there and
    // forwards host connections to the guest port (listen), or forwards the guest's
    // connections to a host listener (the switch and ssh-agent bridges).
    // Attached only when there are ports; the agent's exec channel always is one. No TSI: a
    // job-supplied TSI-patched kernel could otherwise open, connect and listen on host
    // sockets, bypassing the switch and egress policy.
    if !spec.vsock_ports.is_empty() {
        let mut vsock = VsockDevice::new(GUEST_CID, TsiFlags::empty()).map_err(krun("vsock"))?;
        for vp in &spec.vsock_ports {
            let socket = SocketPath::new(&vp.socket).with_context(|| {
                format!("vsock port {}: socket {}", vp.port, vp.socket.display())
            })?;
            vsock.add_unix_port(vp.port, path_str(socket.as_path())?, vp.listen);
            sockets.push(socket);
        }
        devices.add(vsock);
    }
    // virtio-rng: the guest's /dev/hwrng and early entropy. Off only for a guest restored from
    // a snapshot taken without one (its later boots too, after a reset).
    if spec.rng {
        devices.add(RngDevice::new().map_err(krun("rng"))?);
    }
    // libkrun 2.0 requires explicit balloon attachment. The device supports free-page
    // reporting and inflation. `balloon_sizing` uses guest memory statistics.
    if spec.balloon {
        let mut balloon = BalloonDevice::new().map_err(krun("balloon"))?;
        if spec.balloon_sizing {
            balloon = balloon.size_from_guest_stats().map_err(krun("balloon"))?;
        }
        devices.add(balloon);
    }

    // Add xHCI and then the display last to preserve the other PCI addresses.
    // The keyboard and tablet share the controller with host USB devices.
    let mut display = None;
    if !spec.usb.is_empty() || spec.display.is_some() {
        if !spec.usb.is_empty() {
            crate::kmods::check_usb_drivers(spec)?;
        }
        let mut usb = UsbController::new();
        let input = spec.display.as_ref().map(|_| usb.add_input());
        for name in &spec.usb {
            let node = crate::usb::node(name)?;
            usb.add_host_device(&node)
                .with_context(|| format!("USB device {name} ({})", node.display()))?;
        }
        devices.add(usb);
        if let (Some(spec), Some(input)) = (&spec.display, input) {
            let device = DisplayDevice::new(spec.width, spec.height).map_err(krun("display"))?;
            display = Some((device.handle(), input, spec.clone()));
            devices.add(device);
        }
    }

    // Our own kernel and cmdline; PID 1 is chosen by `init=`. An image kernel
    // (VIRTKIT_KERNEL=image) is a stock modular one whose hvc0 is not up early, so it keeps
    // the legacy console, as `--console-serial` asks.
    let keep_serial = spec.console_serial
        || spec
            .cmdline
            .split_whitespace()
            .any(|t| t == "VIRTKIT_KERNEL=image");
    let cmdline = console_cmdline(&spec.cmdline, keep_serial);
    let initramfs = spec.initramfs.as_deref().map(path_str).transpose()?;
    if !spec.bios && !spec.bios_cdroms.is_empty() {
        bail!("`bios_cdroms` requires `bios`. For a UEFI guest, use `cdroms`");
    }
    if !spec.bios && spec.bios_nt5 {
        bail!("Windows NT 5's platform needs the paravirtual BIOS (`bios`)");
    }
    // A BIOS CD boot supplies its own drive list and cannot take additional drives.
    if !spec.bios_cdroms.is_empty() && !spec.cdroms.is_empty() {
        bail!("cannot combine `bios_cdroms` and `cdroms`: specify the ISO images in only one list");
    }
    if spec.cdroms.len() > 2 {
        bail!("too many CD drives: specify at most two ISO images in `cdroms`");
    }
    let payload = if spec.bios && !spec.bios_cdroms.is_empty() {
        let cdroms = spec
            .bios_cdroms
            .iter()
            .map(|cd| path_str(cd))
            .collect::<Result<Vec<_>>>()?;
        Payload::pv_bios_cdroms(&cdroms)
    } else if spec.bios {
        Payload::pv_bios()
    } else {
        Payload::load_external(
            path_str(&spec.kernel)?,
            kernel_format(&spec.kernel)?,
            initramfs,
            &cmdline,
        )
        .map_err(krun("kernel"))?
    };
    let payload = if spec.bios_nt5 {
        payload
            .with_vga()
            .and_then(Payload::with_legacy_isa)
            .map_err(krun("Windows NT 5's platform"))?
    } else {
        payload
    };

    // libkrun takes a u8 vCPU count; refuse rather than wrap (`--cpus host` on a 256-core
    // machine would truncate to 0).
    let cpus: u8 = spec
        .cpus
        .try_into()
        .map_err(|_| anyhow!("libkrun supports at most 255 vCPUs (got {})", spec.cpus))?;
    let builder = VmmBuilder::new()
        .vcpus(cpus)
        .map_err(krun("vCPUs"))?
        .ram_mib(mem_mib(&spec.mem)?)
        .map_err(krun("memory"))?
        .payload(payload)
        .cdroms(&spec.cdroms)
        // `vk run --pmu` (trusted guests only) and `--nested`; the host was checked for
        // nesting before this spec was handed over.
        .pmu(spec.pmu)
        .nested_virt(spec.nested)
        .hyperv(spec.hyperv)
        .map_err(krun("Hyper-V"))?
        .acpi(true)
        .map_err(krun("ACPI"))?
        .shutdown_support(true)
        .add_serial_console(serial_input, Some(log.as_fd()))
        .map_err(krun("serial console"))?
        .vm_generation_id(spec.vm_generation_id)
        .map_err(krun("VM generation ID"))?;
    let builder = match spec.restore_from.as_ref().filter(|_| restore) {
        Some(dir) => builder.restore_from(dir.clone()),
        None => builder,
    };
    let builder = match spec.system_uuid {
        Some(uuid) => builder.system_uuid(uuid),
        None => builder,
    };
    let builder = match &spec.system_serial {
        Some(serial) => builder
            .system_serial(serial)
            .map_err(krun("system serial number"))?,
        None => builder,
    };
    let builder = match &spec.uefi_vars {
        Some(path) => builder.uefi_vars(path.clone()),
        None => builder,
    };
    let builder = match &spec.tpm_state {
        Some(path) => builder.tpm_state(path.clone()),
        None => builder,
    };
    let vmm = devices
        .attach(builder)
        .build()
        .map_err(krun("building the VM"))?;
    let handle = vmm.handle().map_err(krun("VM handle"))?;
    let controlled = Controlled {
        handle: handle.clone(),
        no_snapshot: no_snapshot(spec),
    };
    crate::vmmctl::serve(&spec.control, controlled)?;
    if let Some((handle, input, display)) = display {
        crate::display::serve(handle, input, &display, &spec.proc_name)?;
    }
    // `hyperv` stands for "a Windows guest" here; no other spec sets it.
    let grace = if spec.hyperv {
        UEFI_POWER_BUTTON_GRACE
    } else {
        POWER_BUTTON_GRACE
    };
    press_power_button_on_sigterm(handle, grace)?;
    // UEFI (Windows) guests have neither vk-agent nor Linux's caches.
    // Watcher failure must not prevent boot; it only leaves descriptor pressure unhandled.
    if !spec.shares.is_empty()
        && !spec.hyperv
        && let Some(agent) = agent_socket(&spec.vsock_ports)
        && let Err(e) = crate::fdpressure::watch(agent)
    {
        eprintln!("virtkit: not watching the descriptors the guest's shares hold: {e:#}");
    }

    // Blocks until the guest powers off or resets; libkrun `_exit`s with its code. It returns
    // only when the event loop fails, which must not read as a clean power-off.
    vmm.run();
    drop(sockets);
    bail!("libkrun: the VM event loop ended before the guest exited")
}

/// The device of `disk`, the guest's `index`th. The chunks of the views it stands on are read
/// from `chunk_dirs`.
fn block_device(
    index: usize,
    disk: &Disk,
    chunk_dirs: &ChunkDirs,
    sockets: &mut Vec<SocketPath>,
) -> Result<BlockDevice> {
    let id = format!("vd{}", disk_letter(index)?);
    let format = match disk.format {
        crate::vmm::DiskFormat::Raw => DiskFormat::Raw,
        crate::vmm::DiskFormat::Qcow2 => DiskFormat::Qcow2,
        crate::vmm::DiskFormat::VkLazyChunks => DiskFormat::VkLazyChunks,
    };
    let mut block =
        BlockDevice::new(&id, path_str(&disk.path)?, format).map_err(krun("block device"))?;
    block.set_read_only(disk.readonly);
    // The host page cache (no direct I/O), and the disk's FLUSH handling: a throwaway
    // overlay offers the guest none.
    block.set_sync_mode(match disk.sync {
        DiskSync::Full => SyncMode::Full,
        DiskSync::None => SyncMode::None,
    });
    // Dirty-cluster tracking (build stages): a checkpoint drains only its delta.
    if let Some(path) = &disk.dirty_control_socket {
        let socket = SocketPath::new(path)
            .with_context(|| format!("{id}: dirty-control socket {}", path.display()))?;
        block.set_dirty_control_socket(path_str(socket.as_path())?);
        sockets.push(socket);
    }
    block.set_chunk_dirs(chunk_dirs.clone());
    Ok(block)
}

fn fs_device(share: &FsShare) -> Result<FsDevice<'static>> {
    let dir = path_str(&share.host_dir)?;
    let mut fs = if share.read_only {
        FsDevice::new_read_only(&share.tag, dir)
    } else {
        FsDevice::new(&share.tag, dir)
    }
    .map_err(krun("virtio-fs share"))?;
    fs.set_id_maps(share.uid_map.clone(), share.gid_map.clone());
    fs.set_hidden_mode(share.hidden_mode);
    if !share.ignore.is_empty() {
        let view = vk_core::dockerignore::View::new(share.ignore.clone());
        fs.set_entry_filter(move |path, is_dir| view.shows(path, is_dir));
    }
    // The DAX window is guest address space reserved above RAM; `vmm::apply_dax_budget`
    // already sized it to the guest's RAM and span. With a floor, the guest
    // mounts `dax=inode` and maps only regular files at least that large.
    if let Some(dax) = share.dax {
        fs.set_dax_window_size(dax.window);
        fs.set_dax_inode_min(dax.inode_min)
            .map_err(krun("virtio-fs DAX"))?;
    }
    let (entry, attr, negative) = share.cache.timeouts_ms();
    let ms = |ms: u32| Duration::from_millis(ms.into());
    fs.set_cache(
        if share.cache.caches_always() {
            FsCachePolicy::Always
        } else {
            FsCachePolicy::Auto
        },
        ms(entry),
        ms(attr),
        ms(negative),
    )
    .map_err(krun("virtio-fs cache"))?;
    fs.set_xattr(share.cache.xattr())
        .map_err(krun("virtio-fs xattr"))?;
    fs.set_writeback(share.cache.writeback())
        .map_err(krun("virtio-fs writeback"))?;
    fs.set_no_sync(share.cache.no_sync())
        .map_err(krun("virtio-fs no_sync"))?;
    Ok(fs)
}

/// Name the process after its VM (`vk:<unit>`, see [`crate::vmm::resolve_proc_name`]) for
/// `ps`, `top` and the tests that find a VM's VMM by its `comm`, which the kernel caps at 15
/// bytes.
fn set_process_name(name: &str) {
    let Ok(name) = std::ffi::CString::new(name) else {
        return;
    };
    // SAFETY: PR_SET_NAME reads a NUL-terminated string, truncated to 15 bytes.
    unsafe { libc::prctl(libc::PR_SET_NAME, name.as_ptr()) };
}

/// The signals the boot child's power-button thread takes: SIGTERM (the power button) and
/// SIGUSR2 (quit via [`end_vm`] for a hard reset, [`keeper_sigusr1`], or a forced stop).
fn sigterm_set() -> libc::sigset_t {
    // SAFETY: sigemptyset initializes the set before sigaddset reads it.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGUSR2);
        set
    }
}

fn block_sigterm() {
    // Both of [`sigterm_set`]'s signals, SIGUSR2 too. An inherited SIG_IGN would discard them
    // even while blocked, so sigwait never woke.
    // SAFETY: resetting a disposition to its default has no preconditions.
    unsafe {
        libc::signal(libc::SIGTERM, libc::SIG_DFL);
        libc::signal(libc::SIGUSR2, libc::SIG_DFL);
        // The power button's last resort (SIGALRM) must end the process, whoever spawned it.
        libc::signal(libc::SIGALRM, libc::SIG_DFL);
    }
    let set = sigterm_set();
    // SAFETY: a valid set; only the calling thread's mask changes.
    unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) };
}

/// The VMM, as the control socket drives it.
struct Controlled {
    handle: VmmHandle,
    /// Why this VM's memory cannot be saved, or `None` if it can.
    no_snapshot: Option<&'static str>,
}

/// Why the memory of the VM `spec` cannot be saved, or `None` if it can.
fn no_snapshot(spec: &VmSpec) -> Option<&'static str> {
    // The shared directories and vsock connections of a vk-agent guest cannot be restored.
    if spec.guest_agent.is_none() || !spec.vsock_ports.is_empty() {
        Some("only a bundle VM can be snapshotted")
    } else if spec.display.is_some() {
        Some(
            "the memory of a VM with a display cannot be saved. To save its memory, start the VM \
             without a display",
        )
    } else if !spec.cdroms.is_empty() || !spec.bios_cdroms.is_empty() {
        Some(
            "the memory of a VM with CD drives cannot be saved. To save its memory, start the VM \
             without `cdroms` and `boot`",
        )
    } else if !spec.usb.is_empty() {
        Some(
            "the memory of a VM with host USB devices cannot be saved. To save its memory, start \
             the VM without these devices",
        )
    } else {
        None
    }
}

impl crate::vmmctl::Control for Controlled {
    fn pause(&self) -> Result<()> {
        VmmHandle::pause(&self.handle).map_err(|e| anyhow::anyhow!("pausing the VM: {e}"))
    }

    fn resume(&self) -> Result<()> {
        VmmHandle::resume(&self.handle).map_err(|e| anyhow::anyhow!("resuming the VM: {e}"))
    }

    fn can_snapshot(&self) -> Result<()> {
        match self.no_snapshot {
            Some(why) => bail!(why),
            None => Ok(()),
        }
    }

    fn snapshot(&self, dir: &std::path::Path) -> Result<()> {
        self.can_snapshot()?;
        VmmHandle::snapshot(&self.handle, dir)
            .map_err(|e| anyhow::anyhow!("snapshotting the VM: {e}"))
    }

    fn quit(&self) -> Result<()> {
        VmmHandle::quit(&self.handle).map_err(|e| anyhow::anyhow!("ending the VM: {e}"))
    }
}

/// Handle SIGTERM on a dedicated thread: resume a paused guest and press its ACPI power button.
/// `grace` ([`POWER_BUTTON_GRACE`], [`UEFI_POWER_BUTTON_GRACE`]) after the first SIGTERM, a
/// guest still up is ended as `vk`'s `force_off` ends it, through the VMM's own quit, which
/// flushes every disk before the process exits: the boot child must not outlive its parent,
/// and a plain kill would leave a qcow2 overlay's cached metadata unwritten.
fn press_power_button_on_sigterm(handle: VmmHandle, grace: Duration) -> Result<()> {
    std::thread::Builder::new()
        .name("vk-power-button".into())
        .spawn(move || {
            let set = sigterm_set();
            let mut deadline: Option<Instant> = None;
            loop {
                let sig = match deadline {
                    None => {
                        let mut sig = 0;
                        // SAFETY: a valid set, blocked in every thread; sigwait only reports
                        // which.
                        if unsafe { libc::sigwait(&set, &mut sig) } != 0 {
                            continue;
                        }
                        sig
                    }
                    Some(deadline) => {
                        let left = deadline.saturating_duration_since(Instant::now());
                        if left.is_zero() {
                            eprintln!(
                                "virtkit: the guest is still up {}s after the power button; \
                                 ending the VM",
                                grace.as_secs()
                            );
                            if let Err(e) = handle.quit() {
                                eprintln!("virtkit: ending the VM: {e}");
                            }
                            std::thread::sleep(QUIT_BACKSTOP);
                            // SAFETY: _exit(2) has no memory-safety preconditions.
                            unsafe { libc::_exit(1) };
                        }
                        let timeout = libc::timespec {
                            tv_sec: left.as_secs() as _,
                            tv_nsec: left.subsec_nanos() as _,
                        };
                        // SAFETY: a valid set and timespec; a null siginfo is allowed.
                        let sig =
                            unsafe { libc::sigtimedwait(&set, std::ptr::null_mut(), &timeout) };
                        if sig < 0 {
                            continue;
                        }
                        sig
                    }
                };
                if sig == libc::SIGUSR2 {
                    // Quit flushes the disks. The keeper kills a stuck VM and relaunches
                    // it after a hard reset.
                    if let Err(e) = handle.quit() {
                        eprintln!("virtkit: ending the VM: {e}");
                    }
                    continue;
                }
                if sig != libc::SIGTERM {
                    continue;
                }
                if deadline.is_none() {
                    deadline = Some(Instant::now() + grace);
                    // The last resort, armed before anything that waits on the event loop
                    // (resuming does): should the loop be stuck, neither the deadline above nor
                    // the quit can end the VM, and SIGALRM (its default action, set in
                    // block_sigterm) still ends the boot child once both have had their time.
                    let last_resort = grace + QUIT_BACKSTOP + Duration::from_secs(1);
                    // SAFETY: alarm(2) has no memory-safety preconditions.
                    unsafe { libc::alarm(last_resort.as_secs() as libc::c_uint) };
                }
                // A paused guest (`vk pause`) would not see the button; a running one is
                // left as it is.
                if let Err(e) = handle.resume() {
                    eprintln!("virtkit: resuming the VM to power it off: {e}");
                }
                if let Err(e) = handle.shutdown() {
                    eprintln!("virtkit: pressing the power button: {e}");
                }
            }
        })
        .context("spawning the power-button thread")?;
    Ok(())
}

/// Refresh the kernel and initramfs from the newest complete pair in `/boot` before a
/// relaunch. `vk run` validates and writes the first pair before starting the VM.
fn refresh_boot_disk(spec: &VmSpec) -> Result<()> {
    let Some(bd) = &spec.boot_disk else {
        return Ok(());
    };
    let initramfs = spec
        .initramfs
        .as_deref()
        .context("a --boot-disk VM has no initramfs to write")?;
    let resolved = crate::bootdisk::resolve(bd, &spec.kernel, initramfs)
        .with_context(|| format!("reading the kernel in {}'s /boot", bd.disk.display()))?;
    eprintln!("virtkit: booting {} from its /boot", resolved.release);
    Ok(())
}

/// The VMM returns this code when the guest resets with [`VmSpec::reboot`] disabled or a
/// stop arrives between boots. If a stop interrupts a hard reset, the keeper maps only a
/// zero exit to this code.
pub const GUEST_RESET: i32 = KRUN_EXIT_GUEST_RESET as i32;

/// Boot `spec`, relaunching the VM in place on a guest reset when `spec.reboot` is set.
///
/// Runs in the libkrun boot process (before any Tokio runtime, so `fork` is safe). The
/// forked child runs [`boot`], which execs into libkrun and never returns; this parent
/// waits for it and, on a guest reset ([`KRUN_EXIT_GUEST_RESET`]) or a host-driven hard
/// reset (SIGUSR1), boots it again, afresh: a snapshot it was restored from serves the first
/// boot only. A host SIGTERM is forwarded to the child (its ACPI power button) and stops the
/// loop. SIGUSR2 stops the loop and asks the child to quit. SIGPWR kills the child and exits
/// immediately. SIGKILL ends only the keeper, so the child receives SIGTERM and can keep
/// running until the guest powers off or its grace expires. Returns the process exit code.
pub fn keep(spec: &VmSpec) -> Result<i32> {
    // Every boot's, whose process inherits them by the fork.
    let chunk_dirs = crate::vmm::take_chunk_dirs(&spec.chunk_fds)?;
    // Claim the actual queue before any guest boots. Keep it across resets too: each boot
    // inherits this open description, so another VMM cannot take the tap in between.
    let tap_fd = match &spec.net {
        Net::None => None,
        Net::Tap { tap, .. } => Some(crate::net::attach_tap(tap)?),
    };
    if !spec.reboot {
        // No in-place reboot: boot once. `boot` execs libkrun and never returns on a
        // normal end (libkrun `_exit`s with the guest's code), so this is effectively
        // the whole process; a return here means setup failed before the guest ran.
        boot(spec, &chunk_dirs, tap_fd.as_ref(), true)?;
        return Ok(0);
    }

    install_keeper_signals();
    let after_reset = spec.after_reset();
    let mut spec = spec;
    let mut short_boots = 0u32;
    // A restored VM resumes from its snapshot once; a reset boots it afresh, from its disks,
    // which have moved on from the snapshot's memory since.
    let mut restore = true;
    // The first launch boots the media `vk run` wrote; each later one reads /boot again.
    let mut first = true;
    loop {
        // Stale listen sockets from the previous boot make libkrun's vsock bind fail
        // (EEXIST). Remove exactly the ones libkrun rebinds (listen=true) — never the
        // host-owned sockets it only dials (the switch, ssh-agent bridges).
        for vp in &spec.vsock_ports {
            if vp.listen {
                // A missing socket (first boot) is the normal case, so ignore the error;
                // if it survives, the bind below fails loudly.
                let _ = std::fs::remove_file(&vp.socket);
            }
        }
        if !std::mem::replace(&mut first, false)
            && let Err(e) = refresh_boot_disk(spec)
        {
            eprintln!("virtkit: {e:#}");
            return Ok(1);
        }
        let started = Instant::now();

        // Block the keeper's signals across the fork so the child never runs the keeper's
        // handlers and the parent records the child pid before any signal is delivered.
        let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGTERM);
            libc::sigaddset(&mut set, libc::SIGUSR1);
            libc::sigaddset(&mut set, libc::SIGUSR2);
            libc::sigaddset(&mut set, libc::SIGPWR);
            libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        }
        // A stop received while refreshing /boot had no child to signal. Handle it before forking.
        if STOP_REQUESTED.load(Ordering::SeqCst) {
            // SAFETY: `set` is the initialized set blocked above.
            unsafe { libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut()) };
            // After the first boot, a stop here interrupts a pending restart.
            return Ok(if restore { 0 } else { GUEST_RESET });
        }

        // This boot serves a hard reset that arrived between two boots.
        HARD_RESET.store(false, Ordering::SeqCst);
        let keeper = std::process::id();
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            let e = std::io::Error::last_os_error();
            unsafe { libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut()) };
            bail!("fork for VM boot: {e}");
        }
        if pid == 0 {
            // Child: drop the keeper's handlers, tie our life to the keeper, unblock, boot.
            unsafe {
                libc::signal(libc::SIGTERM, libc::SIG_DFL);
                libc::signal(libc::SIGUSR1, libc::SIG_DFL);
                libc::signal(libc::SIGUSR2, libc::SIG_DFL);
                libc::signal(libc::SIGPWR, libc::SIG_DFL);
                libc::signal(libc::SIGALRM, libc::SIG_DFL);
                if let Err(e) = crate::spawn::die_with_parent(keeper) {
                    eprintln!("virtkit: cannot tie the VM to the process that started it: {e}");
                    libc::_exit(1);
                }
                libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
            }
            let code = match boot(spec, &chunk_dirs, tap_fd.as_ref(), restore) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("virtkit: libkrun boot: {e:#}");
                    1
                }
            };
            unsafe { libc::_exit(code) };
        }

        CHILD_PID.store(pid, Ordering::SeqCst);
        unsafe { libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut()) };

        let status = wait_for(pid);
        CHILD_PID.store(0, Ordering::SeqCst);
        // SAFETY: alarm(2) has no memory-safety preconditions. Cancels a hard reset's backstop.
        unsafe { libc::alarm(0) };

        // A stop always ends the loop, whatever the child reported.
        if STOP_REQUESTED.load(Ordering::SeqCst) {
            return Ok(stopped_code(&status, HARD_RESET.load(Ordering::SeqCst)));
        }

        if !reboots(&status, HARD_RESET.swap(false, Ordering::SeqCst)) {
            return Ok(status.code().unwrap_or(1));
        }

        // Storm guard: a guest wedged in a reboot loop must not spin forever.
        if started.elapsed() < Duration::from_secs(10) {
            short_boots += 1;
            if short_boots >= 3 {
                bail!("guest reset 3 times in under 10s — not rebooting again");
            }
        } else {
            short_boots = 0;
        }
        restore = false;
        spec = &after_reset;
        crate::quiet::enote!("virtkit: guest reset — rebooting");
    }
}

/// The current boot child's pid, for the keeper's signal handlers. 0 = none.
static CHILD_PID: AtomicI32 = AtomicI32::new(0);
/// SIGTERM or SIGUSR2 stops the relaunch loop once the child exits.
static STOP_REQUESTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Set by SIGUSR1 (hard reset): the child was ended on purpose, so relaunch it.
static HARD_RESET: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// SIGTERM to the keeper: forward it to the child (its ACPI power button) and stop looping.
extern "C" fn keeper_sigterm(_sig: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
    let pid = CHILD_PID.load(Ordering::SeqCst);
    if pid > 0 {
        // SAFETY: kill(2) is async-signal-safe.
        unsafe { libc::kill(pid, libc::SIGTERM) };
    }
}

/// SIGUSR1 to the keeper: hard-reset — have the child end the VM through its own quit, which
/// flushes the disks the relaunch boots again (a kill would leave a qcow2 overlay's cached
/// metadata unwritten, and the next boot would corrupt it), and let the loop relaunch it. SIGALRM
/// kills the child if it is still there [`QUIT_BACKSTOP`] later.
extern "C" fn keeper_sigusr1(_sig: libc::c_int) {
    HARD_RESET.store(true, Ordering::SeqCst);
    end_vm();
}

/// SIGUSR2 (`shutdown::kill_and_reap`) ends the VM as a hard reset does, without relaunching it.
extern "C" fn keeper_sigusr2(_sig: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
    end_vm();
}

/// Ask the boot child to quit and arm SIGALRM in case it stalls. Called from signal handlers.
fn end_vm() {
    let pid = CHILD_PID.load(Ordering::SeqCst);
    if pid > 0 {
        // SAFETY: kill(2) and alarm(2) are async-signal-safe.
        unsafe {
            libc::kill(pid, libc::SIGUSR2);
            libc::alarm(QUIT_BACKSTOP.as_secs() as libc::c_uint);
        }
    }
}

/// SIGPWR (`shutdown::cut_power`) kills the child without flushing disposable disks.
/// Exit without waiting for the kernel to free guest memory.
extern "C" fn keeper_sigpwr(_sig: libc::c_int) {
    kill_child();
    // SAFETY: _exit(2) is async-signal-safe.
    unsafe { libc::_exit(0) };
}

/// SIGALRM kills a boot child that missed the quit deadline.
extern "C" fn keeper_sigalrm(_sig: libc::c_int) {
    kill_child();
}

/// Called from signal handlers.
fn kill_child() {
    let pid = CHILD_PID.load(Ordering::SeqCst);
    if pid > 0 {
        // SAFETY: kill(2) is async-signal-safe.
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
}

fn install_keeper_signals() {
    // SAFETY: the handlers only touch atomics and call kill(2) and alarm(2), all
    // async-signal-safe.
    unsafe {
        libc::signal(
            libc::SIGTERM,
            keeper_sigterm as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGUSR1,
            keeper_sigusr1 as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGUSR2,
            keeper_sigusr2 as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGPWR,
            keeper_sigpwr as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGALRM,
            keeper_sigalrm as *const () as libc::sighandler_t,
        );
    }
}

/// The outcome of waiting on the boot child.
enum Wait {
    Exited(i32),
    Signaled(i32),
}

/// Whether the keeper boots the VM again after its child ended with `status`: on a guest reset,
/// and on a host-driven hard reset however the child went (its own quit, or the kill backing
/// it up), even a guest that powered off by itself as the reset arrived.
fn reboots(status: &Wait, hard_reset: bool) -> bool {
    match status {
        Wait::Exited(code) => hard_reset || *code == i32::from(KRUN_EXIT_GUEST_RESET),
        Wait::Signaled(_) => hard_reset,
    }
}

/// The keeper's exit code when a stop prevents relaunch. A hard reset asks the child to
/// quit, which returns 0 just like a guest power-off.
fn stopped_code(status: &Wait, hard_reset: bool) -> i32 {
    match status.code() {
        Some(0) if hard_reset => GUEST_RESET,
        code => code.unwrap_or(0),
    }
}

impl Wait {
    /// The process exit code to propagate: the child's own, or 128+signal.
    fn code(&self) -> Option<i32> {
        match self {
            Wait::Exited(c) => Some(*c),
            Wait::Signaled(s) => Some(128 + s),
        }
    }
}

/// `waitpid` the child, retrying across EINTR (our own signal handlers interrupt it).
fn wait_for(pid: i32) -> Wait {
    loop {
        let mut status: libc::c_int = 0;
        let r = unsafe { libc::waitpid(pid, &mut status, 0) };
        if r < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            // Unwaitable child: treat as a generic failure, don't relaunch.
            return Wait::Exited(1);
        }
        if libc::WIFEXITED(status) {
            return Wait::Exited(libc::WEXITSTATUS(status));
        }
        if libc::WIFSIGNALED(status) {
            return Wait::Signaled(libc::WTERMSIG(status));
        }
        // Stopped/continued: keep waiting.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vmm::{ChunkFd, VsockPort};
    use std::sync::Arc;
    use vk_fs::Dir;

    /// A VM's disks read the chunks of the views they stand on, at any depth, from the
    /// directories their producer held, though the paths the views give were taken by others
    /// since: chunks of the same names and lengths, other bytes. The VMM is this test, run
    /// again as its command. It is handed what its disks need alone, each directory once, and
    /// leaves nothing of it to what it may run.
    #[test]
    fn the_vmm_reads_the_producers_chunk_directories() {
        const TEST: &str = "libkrun_sys::tests::the_vmm_reads_the_producers_chunk_directories";
        const SIZE: u64 = 64 << 10;
        let digest = [0xab; 32];
        if let Ok(json) = std::env::var(crate::vmm::BOOT_SPEC_ENV) {
            let spec: VmSpec = serde_json::from_str(&json).unwrap();
            let mut fds: Vec<_> = spec.chunk_fds.iter().map(|c| c.fd).collect();
            assert_eq!(fds.len(), 3, "the views of the three disks held for");
            fds.sort_unstable();
            fds.dedup();
            assert_eq!(fds.len(), 2, "two of them in one directory");
            let dirs = crate::vmm::take_chunk_dirs(&spec.chunk_fds).unwrap();
            for fd in fds {
                // SAFETY: fcntl on a descriptor number.
                let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
                assert_eq!(flags & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
            }
            // As the keeper boots a guest that resets: the directories serve every boot.
            for _ in 0..2 {
                for (i, disk) in spec.disks.iter().enumerate() {
                    let block = block_device(i, disk, &dirs, &mut Vec::new()).unwrap();
                    let view = vk_disk::qcow2::chain_end(&disk.path).unwrap();
                    let manifest = vk_disk::qcow2::ViewManifest::read(&view).unwrap();
                    let dir = (block.chunk_dirs().open(&view, manifest.cache_dir())).unwrap();
                    let chunks = vk_ro_img::Chunks::new(dir, vk_ro_img::LAYOUT_FLAT);
                    let mut file = chunks.open(vk_ro_img::CODEC_RAW, &digest).1.unwrap();
                    let mut read = String::new();
                    std::io::Read::read_to_string(&mut file, &mut read).unwrap();
                    println!("{} reads {read}", disk.path.file_stem().unwrap().display());
                }
            }
            // The device opens on them alone: a view over a directory that is missing does not.
            for (i, disk) in spec.disks.iter().enumerate() {
                let view = vk_disk::qcow2::chain_end(&disk.path).unwrap();
                let manifest = vk_disk::qcow2::ViewManifest::read(&view).unwrap();
                let _ = std::fs::remove_dir_all(manifest.cache_dir());
                let opened = |dirs| {
                    let block = block_device(i, disk, dirs, &mut Vec::new()).unwrap();
                    block.open().is_ok()
                };
                assert_eq!(
                    opened(&dirs),
                    dirs.get(&view).is_some(),
                    "{}",
                    disk.path.display()
                );
                assert!(!opened(&ChunkDirs::default()));
            }
            return;
        }

        let tmp = vk_testtmp::Scratch::dir("chunk-dirs-handed-over");
        let fill = |cache: &Path, text: &str| {
            std::fs::create_dir(cache).unwrap();
            std::fs::write(cache.join(vk_ro_img::hex(&digest)), text).unwrap();
        };
        let mut spec = bare_spec();
        for name in ["one", "two", "path", "undisked"] {
            fill(&tmp.join(format!("{name}.cache")), name);
        }
        let open = |cache: &str| Arc::new(Dir::open(&tmp.join(cache)).unwrap());
        for (disk, cache, held) in [
            ("one", "one.cache", true),
            ("two", "two.cache", true),
            // Another view in the first's directory.
            ("shared", "one.cache", true),
            ("path", "path.cache", false),
            // Another stage's of the build, which this VM has no disk on.
            ("undisked", "undisked.cache", true),
        ] {
            let view = tmp.join(format!("{disk}.vk_ro_img"));
            let layout = vk_ro_img::LAYOUT_FLAT;
            vk_disk::vk_ro_img::write_vk_ro_img(&view, SIZE, layout, &tmp.join(cache), &[])
                .unwrap();
            if held {
                spec.chunk_dirs.insert(&view, open(cache));
            }
            let mut top = view;
            // One of them two overlays deep.
            let lower = (disk == "two").then_some("lower");
            for name in lower.into_iter().chain([disk]) {
                let overlay = tmp.join(format!("{name}.qcow2"));
                vk_disk::qcow2::create_overlay(&overlay, &top).unwrap();
                top = overlay;
            }
            if disk != "undisked" {
                spec.disks.push(Disk::for_image(top, true).unwrap());
            }
        }

        let mut cmd = crate::vmm::Vmm::command(&crate::vmm::Libkrun, &spec).unwrap();
        // The command alone holds the directories now.
        drop(spec);
        for name in ["one", "two", "path"] {
            let cache = tmp.join(format!("{name}.cache"));
            std::fs::rename(&cache, tmp.join(format!("{name}.away"))).unwrap();
            fill(&cache, "decoy");
        }
        let out = cmd.args(["--exact", TEST, "--nocapture"]).output().unwrap();
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{said}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        // What is not handed over is read by path.
        for line in [
            "one reads one",
            "two reads two",
            "shared reads one",
            "path reads decoy",
        ] {
            assert_eq!(said.matches(line).count(), 2, "{line}: {said}");
        }
    }

    /// A raw disk has no backing chain, whatever a guest wrote into it, and a chain that cannot
    /// be read is an error.
    #[test]
    fn only_a_qcow2_disk_is_followed_to_its_view() {
        let tmp = vk_testtmp::Scratch::dir("vmm-chains");
        let view = tmp.join("disk.vk_ro_img");
        vk_disk::vk_ro_img::write_vk_ro_img(&view, 1 << 16, 0, &tmp, &[]).unwrap();
        let overlay = |name: &str| {
            let at = tmp.join(name);
            vk_disk::qcow2::create_overlay(&at, &view).unwrap();
            at
        };
        let mut spec = bare_spec();
        spec.chunk_dirs
            .insert(&view, Arc::new(Dir::open(&tmp).unwrap()));
        spec.disks = vec![Disk::raw(overlay("artifact.img"), false)];
        assert!(crate::vmm::spec_chunk_dirs(&spec).unwrap().is_empty());
        spec.disks
            .push(Disk::for_image(overlay("os.qcow2"), true).unwrap());
        assert!(!crate::vmm::spec_chunk_dirs(&spec).unwrap().is_empty());
        std::fs::remove_file(&view).unwrap();
        assert!(crate::vmm::spec_chunk_dirs(&spec).is_err());
        assert!(crate::vmm::Vmm::command(&crate::vmm::Libkrun, &spec).is_err());
        // With nothing held, the VMM is left to say it.
        spec.chunk_dirs = ChunkDirs::default();
        assert!(crate::vmm::Vmm::command(&crate::vmm::Libkrun, &spec).is_ok());
    }

    /// Only the directories handed over are taken, and once: a descriptor that is not open, was
    /// opened since, or is of something else fails the boot rather than read another cache, and
    /// is left to whoever has it.
    #[test]
    fn a_chunk_directory_is_taken_only_if_it_is_the_one_handed_over() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::MetadataExt;
        let take = |fds: &[ChunkFd]| crate::vmm::take_chunk_dirs(fds);
        let open = |fd: i32| {
            // SAFETY: fcntl on a descriptor number.
            unsafe { libc::fcntl(fd, libc::F_GETFD) >= 0 }
        };
        assert!(
            take(&bare_spec().chunk_fds).unwrap().is_empty(),
            "an older spec"
        );

        let tmp = vk_testtmp::Scratch::dir("chunk-dirs-taken");
        let (own, other) = (tmp.join("own"), tmp.join("other"));
        for dir in [&own, &other] {
            std::fs::create_dir(dir).unwrap();
        }
        let dir = Dir::open(&own).unwrap();
        // As a child inherits it.
        let inherited = |file: &dyn AsRawFd| {
            let fd = file.as_raw_fd();
            crate::kmods::inherit(fd).unwrap();
            fd
        };
        let mut dirs = ChunkDirs::default();
        dirs.insert(
            &tmp.join("view.vk_ro_img"),
            Arc::new(dir.try_clone().unwrap()),
        );
        let [good] = &crate::vmm::chunk_fds(&dirs).unwrap()[..] else {
            panic!("one directory")
        };
        let of = |fd| ChunkFd { fd, ..good.clone() };
        let refused = |fds: &[ChunkFd]| {
            let err = format!("{:#}", take(fds).unwrap_err());
            assert!(err.contains("own handed over"), "{err}");
        };
        refused(&[of(-1)]);
        // Opened here: close-on-exec.
        refused(std::slice::from_ref(good));
        let other = Dir::open(&other).unwrap();
        let file = std::fs::File::open("/dev/null").unwrap();
        for fd in [inherited(&other), inherited(&file)] {
            refused(&[of(fd)]);
            assert!(open(fd), "not ours to close");
        }
        // Handed over as what it is, but no directory.
        let id = file.metadata().unwrap();
        refused(&[ChunkFd {
            dev: id.dev(),
            ino: id.ino(),
            ..of(file.as_raw_fd())
        }]);
        assert!(open(file.as_raw_fd()));
        // None is taken with one that is wrong beside it.
        inherited(&dir);
        refused(&[of(dir.as_raw_fd()), of(other.as_raw_fd())]);
        assert!(open(dir.as_raw_fd()));
        // Two directories for one view, under two spellings.
        let id = std::fs::metadata(tmp.join("other")).unwrap();
        let second = ChunkFd {
            view: tmp.join("./view.vk_ro_img"),
            dev: id.dev(),
            ino: id.ino(),
            ..of(other.as_raw_fd())
        };
        refused(&[of(dir.as_raw_fd()), second]);
        assert!(open(dir.as_raw_fd()) && open(other.as_raw_fd()));
        let fd = dir.as_fd().try_clone_to_owned().unwrap().into_raw_fd();
        crate::kmods::inherit(fd).unwrap();
        let _taken = take(&[of(fd)]).unwrap();
        refused(&[of(fd)]);
    }

    /// A spec as an older `vk` would write it, with no disk.
    fn bare_spec() -> VmSpec {
        serde_json::from_value(serde_json::json!({
            "kernel": "",
            "cmdline": "",
            "disks": [],
            "initramfs": null,
            "shares": [],
            "vsock_ports": [],
            "cpus": 1,
            "mem": "1G",
            "net": "None",
            "balloon": false,
            "serial_log": "/dev/null",
            "control": "/dev/null",
        }))
        .unwrap()
    }

    #[test]
    fn the_agent_is_behind_the_first_listening_port() {
        let base = std::path::Path::new("/run/vm/vsock.sock");
        assert_eq!(agent_socket(&[]), None);
        assert_eq!(agent_socket(&[VsockPort::bridge(base, 1024)]), None);
        let ports = [
            VsockPort::bridge(base, 1024),
            VsockPort::exec(base, 4444),
            VsockPort::exec(base, 2222),
        ];
        assert_eq!(
            agent_socket(&ports),
            Some(std::path::Path::new("/run/vm/vsock.sock_4444"))
        );
    }

    #[test]
    fn the_keeper_reboots_on_a_guest_or_a_hard_reset_only() {
        let reset = i32::from(KRUN_EXIT_GUEST_RESET);
        assert!(reboots(&Wait::Exited(reset), false));
        assert!(!reboots(&Wait::Exited(0), false));
        assert!(!reboots(&Wait::Signaled(libc::SIGKILL), false));
        // A hard reset reboots however the child ended: its own quit, the backstop's kill, or a
        // power-off that raced it.
        assert!(reboots(&Wait::Exited(0), true));
        assert!(reboots(&Wait::Exited(1), true));
        assert!(reboots(&Wait::Signaled(libc::SIGKILL), true));
    }

    #[test]
    fn a_stop_during_a_hard_reset_is_no_power_off() {
        assert_eq!(stopped_code(&Wait::Exited(0), false), 0);
        assert_eq!(stopped_code(&Wait::Exited(0), true), GUEST_RESET);
        assert_eq!(stopped_code(&Wait::Exited(GUEST_RESET), false), GUEST_RESET);
        assert_eq!(stopped_code(&Wait::Exited(1), true), 1);
        let killed = Wait::Signaled(libc::SIGKILL);
        assert_eq!(stopped_code(&killed, true), 128 + libc::SIGKILL);
    }

    #[test]
    fn disks_are_lettered_up_to_z() {
        assert_eq!(disk_letter(0).unwrap(), 'a');
        assert_eq!(disk_letter(25).unwrap(), 'z');
        assert!(disk_letter(26).is_err());
        assert!(disk_letter(usize::MAX).is_err());
    }

    #[test]
    fn kernel_format_detection() {
        // A raw ELF vmlinux (our embedded kernel) → ELF.
        assert_eq!(
            detect_kernel_format(b"\x7fELF\x02\x01\x01"),
            Some(KernelFormat::Elf)
        );
        // A bzImage: an `MZ` PE header + boot setup, then the real compressed payload. The
        // earliest compression magic is the payload; pick its format (matching libkrun's scan).
        let mut zst = b"MZ".to_vec();
        zst.extend(std::iter::repeat_n(0u8, 4096)); // stand-in for the boot setup
        zst.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd]); // zstd payload
        assert_eq!(detect_kernel_format(&zst), Some(KernelFormat::ImageZstd));
        let mut gz = b"MZ\x00\x00".to_vec();
        gz.extend_from_slice(&[0x1f, 0x8b, 0x08]);
        assert_eq!(detect_kernel_format(&gz), Some(KernelFormat::ImageGz));
        assert_eq!(
            detect_kernel_format(b"MZ....BZh9"),
            Some(KernelFormat::ImageBz2)
        );
        // Earliest magic wins: a real zstd payload before a spurious later gzip byte-sequence.
        let mut mixed = vec![0u8; 200];
        mixed.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd]); // zstd first
        mixed.extend_from_slice(&[0x1f, 0x8b, 0x08]); // spurious gzip later
        assert_eq!(detect_kernel_format(&mixed), Some(KernelFormat::ImageZstd));
        // Unsupported: xz-compressed or an unrecognized blob → None (caller errors with guidance).
        assert_eq!(
            detect_kernel_format(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]),
            None
        );
        assert_eq!(detect_kernel_format(b"not a kernel"), None);
    }

    #[test]
    fn console_cmdline_toggle() {
        let cmdline = "init=/vk-agent console=ttyS0 root=/dev/vda";
        // Default (embedded kernel): rewrite ttyS0 -> hvc0.
        assert_eq!(
            console_cmdline(cmdline, false),
            "init=/vk-agent console=hvc0 root=/dev/vda"
        );
        // --console-serial (BYO kernel): keep ttyS0 untouched.
        assert_eq!(console_cmdline(cmdline, true), cmdline);
        // No console token present: unchanged either way.
        assert_eq!(console_cmdline("init=/vk-agent", false), "init=/vk-agent");
        // Only vk's own, leading token: a user's argument holding the same text is kept.
        assert_eq!(
            console_cmdline("console=ttyS0 x.y=console=ttyS0", false),
            "console=hvc0 x.y=console=ttyS0"
        );
    }

    #[test]
    fn mem_tokens() {
        assert_eq!(mem_mib("8G").unwrap(), 8192);
        assert_eq!(mem_mib("1G").unwrap(), 1024);
        assert_eq!(mem_mib("512M").unwrap(), 512);
        assert_eq!(mem_mib("8").unwrap(), 8);
        assert!(mem_mib("lots").is_err());
    }
}
