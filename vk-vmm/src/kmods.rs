//! On-demand modules for vk's guest kernel.
//!
//! A vk kernel file can include a cramfs image of its modules and indexes.
//! When it fits, [`attach`] adds the image as the guest's last disk, read-only.
//! Before guest workloads start, vk-agent mounts the disk and pins LoadPin
//! to it so the kernel can load modules on demand only from that filesystem.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::os::fd::{AsRawFd as _, FromRawFd as _, RawFd};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result, bail};

use crate::vmm::{Disk, Net, VmSpec};

/// The footer starts with this marker, followed by the image offset and length
/// (16 hex digits each, separated by a space) and a newline.
const MARKER: &[u8] = b"VKMODULES2 ";
const FOOTER_LEN: u64 = (MARKER.len() + 16 + 1 + 16 + 1) as u64;

/// Tells the agent which disk holds the kernel's modules.
pub const DISK_TOKEN: &str = "VIRTKIT_MODULES";
/// Ask the agent to load USB drivers at boot for guests with USB devices.
/// For nested guests, `kvm-intel` or `kvm-amd` makes `/dev/kvm` available from
/// the first command if the driver registers the device.
pub const LOAD_TOKEN: &str = "VIRTKIT_MODPROBE";
/// Ask the agent to mount modules at `/lib/modules/<release>` for the guest's
/// `modprobe`. Omit this during builds to keep the mount point out of the image.
pub const TREE_TOKEN: &str = "VIRTKIT_MODULES_TREE";

/// A nested guest shares the host's CPU vendor. Select the matching boot set
/// only if [`crate::vmm::nesting_module_in`] finds a host module that allows nesting.
fn boot_sets(usb: bool, host_module: Option<&str>) -> Vec<&'static str> {
    let mut sets = Vec::new();
    if usb {
        sets.push("usb");
    }
    match host_module {
        Some("kvm_amd") => sets.push("kvm-amd"),
        Some("kvm_intel") => sets.push("kvm-intel"),
        _ => {}
    }
    sets
}

/// Return the module image's `(offset, length)`, or `None` if the kernel file
/// has no module footer.
pub fn image_span(kernel: &Path) -> Result<Option<(u64, u64)>> {
    let context = || format!("reading the kernel {}", kernel.display());
    let mut file = File::open(kernel).with_context(context)?;
    span_in(&mut file, kernel)
}

/// [`image_span`] of the open kernel file `file`, read from `kernel`.
fn span_in(file: &mut File, kernel: &Path) -> Result<Option<(u64, u64)>> {
    let context = || format!("reading the kernel {}", kernel.display());
    let size = file.metadata().with_context(context)?.len();
    if size < FOOTER_LEN {
        return Ok(None);
    }
    let mut footer = [0; FOOTER_LEN as usize];
    file.seek(SeekFrom::Start(size - FOOTER_LEN))
        .with_context(context)?;
    file.read_exact(&mut footer).with_context(context)?;
    let Some(fields) = footer.strip_prefix(MARKER) else {
        return Ok(None);
    };
    let field = |at: usize| {
        std::str::from_utf8(&fields[at..at + 16])
            .ok()
            .and_then(|hex| u64::from_str_radix(hex, 16).ok())
    };
    match (field(0), field(17)) {
        (Some(offset), Some(length))
            if fields[16] == b' '
                && fields[33] == b'\n'
                && offset.checked_add(length) == Some(size - FOOTER_LEN)
                // The guest's disk has whole sectors only.
                && length % 512 == 0 =>
        {
            Ok(Some((offset, length)))
        }
        _ => bail!("{}: damaged module image footer", kernel.display()),
    }
}

/// Cache one sealed memfd per kernel file for the life of this process.
/// All VMs using that file share the image. Replacing or rewriting the file
/// gets a fresh copy when the identity below changes. After [`inherit`], the
/// VMM opens the image via `/proc/self/fd/<n>`.
fn image(kernel: &Path) -> Result<Option<RawFd>> {
    use std::os::unix::fs::MetadataExt as _;
    /// A kernel file as it is now: device, inode, size and modification time.
    type Identity = (u64, u64, u64, i64, i64);
    static IMAGES: Mutex<Option<HashMap<Identity, Option<File>>>> = Mutex::new(None);
    let context = || format!("reading the kernel {}", kernel.display());
    let mut source = File::open(kernel).with_context(context)?;
    let meta = source.metadata().with_context(context)?;
    let identity = (
        meta.dev(),
        meta.ino(),
        meta.size(),
        meta.mtime(),
        meta.mtime_nsec(),
    );
    let mut images = IMAGES.lock().unwrap_or_else(|e| e.into_inner());
    let images = images.get_or_insert_with(HashMap::new);
    if let Some(known) = images.get(&identity) {
        return Ok(known.as_ref().map(|file| file.as_raw_fd()));
    }
    let memfd = match span_in(&mut source, kernel)? {
        None => None,
        Some((offset, length)) => {
            // SAFETY: a NUL-terminated name; the descriptor returned is owned here.
            let fd = unsafe {
                libc::memfd_create(
                    c"vk-modules".as_ptr(),
                    libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
                )
            };
            if fd < 0 {
                return Err(std::io::Error::last_os_error()).context("memfd for the module image");
            }
            // SAFETY: `fd` was just returned to this process and nothing else holds it.
            let mut memfd = unsafe { File::from_raw_fd(fd) };
            source.seek(SeekFrom::Start(offset)).with_context(context)?;
            let copied = std::io::copy(&mut source.take(length), &mut memfd)
                .with_context(|| format!("copying the module image of {}", kernel.display()))?;
            if copied != length {
                bail!("{}: the module image is cut short", kernel.display());
            }
            let seals =
                libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
            // SAFETY: fcntl on a descriptor this function owns.
            if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } != 0 {
                return Err(std::io::Error::last_os_error()).context("sealing the module image");
            }
            Some(memfd)
        }
    };
    let fd = memfd.as_ref().map(|file| file.as_raw_fd());
    images.insert(identity, memfd);
    Ok(fd)
}

/// Append the read-only module disk last to preserve existing disk names.
/// Return the updated spec with `VIRTKIT_MODULES=<device>` on the command line
/// and the image descriptor for [`inherit`].
///
/// Keep the original spec if the image is absent or unreadable, no PCI slot
/// or disk name remains, or the token would exceed the command line limit.
/// Without the disk, the agent disables module loading on vk's kernel.
pub fn attach(spec: &VmSpec) -> Option<(VmSpec, RawFd)> {
    attach_in(spec, Path::new("/sys/module"))
}

/// [`attach`], with the host's module parameters under `sys_module`.
fn attach_in(spec: &VmSpec, sys_module: &Path) -> Option<(VmSpec, RawFd)> {
    // The paravirtual BIOS boots the guest's own system, with no kernel of vk's.
    if spec.bios {
        return None;
    }
    let fd = match image(&spec.kernel) {
        Ok(fd) => fd?,
        Err(e) => {
            eprintln!("virtkit: warning: no kernel modules for this guest: {e:#}");
            return None;
        }
    };
    if !has_room(spec) {
        eprintln!(
            "virtkit: warning: no device slot left for the kernel's modules: this guest loads none"
        );
        return None;
    }
    // `has_room` keeps the index under 26.
    let letter = char::from(b'a' + u8::try_from(spec.disks.len()).ok()?);
    let mut spec = spec.clone();
    spec.disks.push(Disk::raw(
        PathBuf::from(format!("/proc/self/fd/{fd}")),
        true,
    ));
    // User arguments already end the command line and must stay last.
    let mut prefix = format!("{DISK_TOKEN}=/dev/vd{letter} ");
    let host_module = spec
        .nested
        .then(|| crate::vmm::nesting_module_in(sys_module))
        .flatten();
    let sets = boot_sets(!spec.usb.is_empty(), host_module);
    if spec.nested && host_module.is_none() {
        eprintln!("virtkit: warning: the host allows no nesting: the guest gets no /dev/kvm");
    }
    if !sets.is_empty() {
        prefix.push_str(&format!("{LOAD_TOKEN}={} ", sets.join(",")));
    }
    if spec
        .disks
        .iter()
        .all(|disk| disk.dirty_control_socket.is_none())
    {
        prefix.push_str(&format!("{TREE_TOKEN}=1 "));
    }
    spec.cmdline.insert_str(0, &prefix);
    // Skip the module disk if its arguments would truncate the original command line.
    if let Err(e) = crate::fullvm::check_kernel_cmdline_len(&spec.cmdline) {
        eprintln!("virtkit: warning: no kernel modules for this guest: {e:#}");
        return None;
    }
    Some((spec, fd))
}

/// Check the final boot command line before taking USB devices from the host.
/// A kernel without a module image supplies its own drivers.
pub(crate) fn check_usb_drivers(spec: &VmSpec) -> Result<()> {
    let loads_usb = spec.cmdline.split_whitespace().any(|token| {
        token
            .strip_prefix(LOAD_TOKEN)
            .and_then(|value| value.strip_prefix('='))
            .is_some_and(|sets| sets.split(',').any(|set| set == "usb"))
    });
    if !loads_usb && image_span(&spec.kernel)?.is_some() {
        bail!("--usb requires the kernel module disk, but it could not be attached");
    }
    Ok(())
}

/// Usable device slots on the VMM's PCI bus 0.
const DEVICE_SLOTS: usize = 31;

/// The device slots the VMM gives `spec`'s guest, as `libkrun_sys` attaches its devices:
/// console, disks, shares, a tap NIC, switch NICs, vsock, rng, balloon and xHCI.
fn devices(spec: &VmSpec) -> usize {
    1 + spec.disks.len()
        + spec.shares.len()
        + usize::from(matches!(spec.net, Net::Tap { .. }))
        + spec.nics.len()
        + usize::from(!spec.usb.is_empty())
        + usize::from(!spec.vsock_ports.is_empty())
        + usize::from(spec.rng)
        + usize::from(spec.balloon)
}

/// An extra disk needs both a PCI slot and a name from `vda` through `vdz`.
fn has_room(spec: &VmSpec) -> bool {
    devices(spec) < DEVICE_SLOTS && spec.disks.len() < 26
}

/// In a child about to exec the VMM: let it inherit `fd`, the module image [`attach`] returned
/// or another descriptor the boot spec names.
pub fn inherit(fd: RawFd) -> std::io::Result<()> {
    // SAFETY: fcntl on a descriptor number; async-signal-safe, as a pre-exec hook needs.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kernel_with(test: &str, tail: &[u8]) -> (vk_testtmp::Scratch, PathBuf) {
        let dir = vk_testtmp::Scratch::dir(format!("kmods-{test}"));
        let kernel = dir.join("vmlinux");
        let mut bytes = vec![0x7f; 4096];
        bytes.extend_from_slice(tail);
        std::fs::write(&kernel, bytes).unwrap();
        (dir, kernel)
    }

    /// `text` padded with zeros to `len` bytes: an image of whole sectors.
    fn sectors(text: &[u8], len: usize) -> Vec<u8> {
        let mut image = text.to_vec();
        image.resize(len, 0);
        image
    }

    /// The tail of a kernel file with the module image `image`.
    fn with_image(image: &[u8]) -> Vec<u8> {
        let mut tail = image.to_vec();
        tail.extend_from_slice(
            format!("VKMODULES2 {:016x} {:016x}\n", 4096, image.len()).as_bytes(),
        );
        tail
    }

    #[test]
    fn a_kernel_of_vks_ends_with_its_module_image() {
        let (_dir, plain) = kernel_with("plain", b"");
        assert_eq!(image_span(&plain).unwrap(), None);
        let (_dir, kernel) = kernel_with("image", &with_image(&sectors(b"a cramfs image", 512)));
        assert_eq!(image_span(&kernel).unwrap(), Some((4096, 512)));
        // A length that is not whole sectors.
        let (_dir, cut) = kernel_with("unpadded", &with_image(b"a cramfs image"));
        let err = image_span(&cut).unwrap_err().to_string();
        assert!(err.contains("damaged module image footer"), "{err}");
        // A file shorter than a footer.
        std::fs::write(&plain, b"ELF").unwrap();
        assert_eq!(image_span(&plain).unwrap(), None);
    }

    /// A guest's spec on `kernel`, with `disks` disks, `shares` shares and `nics` switch
    /// NICs, vsock, rng, balloon and xHCI.
    fn spec(kernel: &Path, disks: usize, shares: usize, nics: usize) -> VmSpec {
        let mut spec: VmSpec = serde_json::from_value(serde_json::json!({
            "kernel": kernel,
            "cmdline": "console=hvc0",
            "disks": [],
            "initramfs": null,
            "shares": [],
            "vsock_ports": [{"port": 1024, "socket": "/run/vsock", "listen": true}],
            "cpus": 1,
            "mem": "512M",
            "net": "None",
            "balloon": true,
            "serial_log": "/run/console.log",
            "control": "/run/vmm.sock",
        }))
        .unwrap();
        spec.disks = (0..disks)
            .map(|i| Disk::raw(PathBuf::from(format!("/disk{i}")), false))
            .collect();
        spec.shares = (0..shares)
            .map(|i| {
                let share = serde_json::json!({"tag": format!("share{i}"), "host_dir": "/", "read_only": true});
                serde_json::from_value(share).unwrap()
            })
            .collect();
        spec.nics = (0..nics)
            .map(|i| crate::vmm::Nic {
                socket: PathBuf::from(format!("/nic{i}")),
                mac: "02:00:00:00:00:01".into(),
            })
            .collect();
        spec
    }

    #[test]
    fn a_guest_that_may_virtualize_loads_kvm_for_the_hosts_cpu() {
        assert!(boot_sets(false, None).is_empty());
        assert_eq!(boot_sets(false, Some("kvm_intel")), ["kvm-intel"]);
        assert_eq!(boot_sets(false, Some("kvm_amd")), ["kvm-amd"]);
        assert_eq!(boot_sets(true, Some("kvm_amd")), ["usb", "kvm-amd"]);
        assert_eq!(boot_sets(true, None), ["usb"]);
    }

    #[test]
    fn the_module_disk_needs_a_device_slot() {
        let kernel = Path::new("/vmlinux");
        assert!(has_room(&spec(kernel, 1, 0, 0)));
        // A build guest at its budget: root, 22 sources and scratch, the context share and
        // the switch NIC (`MAX_SOURCE_DISKS` in `vk-run/src/build/exec.rs`).
        let build = spec(kernel, 24, 1, 1);
        assert_eq!(devices(&build), 30);
        assert!(has_room(&build));
        assert!(!has_room(&spec(kernel, 24, 2, 1)));
        // All USB devices share one controller.
        let mut usb = build;
        usb.usb = vec!["1-1".into(), "1-2".into()];
        assert_eq!(devices(&usb), 31);
        assert!(!has_room(&usb));
        // A tap NIC takes a slot too.
        let mut tap = spec(kernel, 24, 1, 1);
        tap.net = Net::Tap {
            tap: "vktap0".into(),
            mac: "02:00:00:00:00:02".into(),
        };
        assert!(!has_room(&tap));
        // No name past vdz.
        let mut lettered = spec(kernel, 26, 0, 0);
        lettered.vsock_ports.clear();
        assert!(devices(&lettered) < DEVICE_SLOTS);
        assert!(!has_room(&lettered));
    }

    #[test]
    fn usb_needs_the_module_disk_when_the_kernel_supplies_one() {
        let (_dir, kernel) = kernel_with("usb", &with_image(&sectors(b"modules", 512)));
        let mut guest = spec(&kernel, 24, 1, 1);
        guest.usb.push("1-2".into());
        assert!(attach(&guest).is_none());
        assert!(check_usb_drivers(&guest).is_err());
        guest.shares.clear();
        let (attached, _) = attach(&guest).unwrap();
        check_usb_drivers(&attached).unwrap();
        let (_dir, other) = kernel_with("other", b"standalone");
        guest.kernel = other;
        check_usb_drivers(&guest).unwrap();
    }

    /// A guest booted through the BIOS has no kernel of vk's, so no module disk.
    #[test]
    fn a_bios_guest_gets_no_module_disk() {
        let mut guest = spec(Path::new(""), 1, 0, 0);
        guest.bios = true;
        assert!(attach(&guest).is_none());
    }

    #[test]
    fn the_module_image_is_the_guests_last_disk_read_only() {
        let (_dir, kernel) = kernel_with("attach", &with_image(&sectors(b"a cramfs image", 512)));
        let mut guest = spec(&kernel, 2, 0, 0);
        crate::fullvm::push_kernel_args(&mut guest.cmdline, &["quiet".into(), "poweroff".into()])
            .unwrap();
        let (attached, fd) = attach(&guest).unwrap();
        assert_eq!(attached.disks.len(), 3);
        let last = attached.disks.last().unwrap();
        assert!(last.readonly);
        assert_eq!(last.path, PathBuf::from(format!("/proc/self/fd/{fd}")));
        assert_eq!(
            attached.cmdline,
            "VIRTKIT_MODULES=/dev/vdc VIRTKIT_MODULES_TREE=1 console=hvc0 quiet poweroff"
        );
        // Build stages still need the module disk for kernel requests.
        let mut stage = spec(&kernel, 2, 0, 0);
        stage.disks[0] = stage.disks[0]
            .clone()
            .with_dirty_control("/run/dirty".into());
        let (attached, _) = attach(&stage).unwrap();
        assert_eq!(attached.cmdline, "VIRTKIT_MODULES=/dev/vdc console=hvc0");
        // Request the KVM driver for the host CPU at guest boot.
        let sys_module = vk_testtmp::Scratch::dir("kmods-nested");
        let nested_dir = sys_module.join("kvm_amd/parameters");
        std::fs::create_dir_all(&nested_dir).unwrap();
        std::fs::write(nested_dir.join("nested"), "1\n").unwrap();
        let mut nested = spec(&kernel, 2, 0, 0);
        nested.nested = true;
        let (attached, _) = attach_in(&nested, &sys_module).unwrap();
        let tokens = "VIRTKIT_MODULES=/dev/vdc VIRTKIT_MODPROBE=kvm-amd VIRTKIT_MODULES_TREE=1";
        assert_eq!(attached.cmdline, format!("{tokens} console=hvc0"));
        // A kernel without an image, a guest without a slot or command line room: unchanged.
        let (_dir, plain) = kernel_with("attach-plain", b"");
        assert!(attach(&spec(&plain, 2, 0, 0)).is_none());
        assert!(attach(&spec(&kernel, 24, 2, 1)).is_none());
        let mut long = spec(&kernel, 2, 0, 0);
        long.cmdline = "x".repeat(crate::fullvm::MAX_KERNEL_CMDLINE - 10);
        assert!(attach(&long).is_none());
    }

    #[test]
    fn a_kernel_rewritten_in_place_gets_a_new_image() {
        let (_dir, kernel) = kernel_with("rewritten", &with_image(&sectors(b"first image", 512)));
        let first = image(&kernel).unwrap().unwrap();
        std::fs::write(&kernel, {
            let mut bytes = vec![0x7f; 4096];
            bytes.extend_from_slice(&with_image(&sectors(b"second image", 1024)));
            bytes
        })
        .unwrap();
        let second = image(&kernel).unwrap().unwrap();
        assert_ne!(first, second);
        let read = |fd: RawFd| std::fs::read(format!("/proc/self/fd/{fd}")).unwrap();
        assert_eq!(read(first), sectors(b"first image", 512));
        assert_eq!(read(second), sectors(b"second image", 1024));
    }

    #[test]
    fn a_footer_that_does_not_describe_the_file_is_damage() {
        let mut tail = with_image(&sectors(b"a cramfs image", 512));
        tail.remove(0);
        let (_dir, kernel) = kernel_with("damaged", &tail);
        let err = image_span(&kernel).unwrap_err().to_string();
        assert!(err.contains("damaged module image footer"), "{err}");
    }

    #[test]
    fn the_image_is_served_sealed_and_once_per_kernel() {
        let (_dir, kernel) = kernel_with("memfd", &with_image(&sectors(b"a cramfs image", 512)));
        let fd = image(&kernel).unwrap().unwrap();
        assert_eq!(image(&kernel).unwrap(), Some(fd));
        let path = format!("/proc/self/fd/{fd}");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            sectors(b"a cramfs image", 512)
        );
        // Sealed: no process holding the descriptor can change what the guests read.
        let writable = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        assert!(std::os::unix::fs::FileExt::write_at(&writable, b"x", 0).is_err());
        assert_eq!(
            std::fs::read(&path).unwrap(),
            sectors(b"a cramfs image", 512)
        );
        let (_dir, plain) = kernel_with("no-memfd", b"");
        assert_eq!(image(&plain).unwrap(), None);
    }
}
