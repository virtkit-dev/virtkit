//! `vk run <bundle>` boots an installed Windows or Linux disk from a local bundle
//! through UEFI or the paravirtual BIOS.
//!
//! A bundle is a directory holding `vm.json` and the disks it names:
//!
//! ```json
//! {"firmware": "uefi", "cpus": 2, "mem": "4G", "disks": ["disk.qcow2"]}
//! ```
//!
//! Guests use their own qemu-ga by default. With `"agent": "vk-agent"`, the guest starts
//! vk-agent from a disk vk attaches ([`crate::diskagent`]). For UEFI, libkrun passes the
//! memory map and ACPI tables to the firmware's ELF payload at its PVH entry.
//! Each disk gets a qcow2 overlay in the run directory to keep the bundle unchanged unless
//! it is `"persistent"` ([`persistent_disks`]). `--net` puts the guest on the run's switch, whose
//! DHCP reserves the run address for the NIC's MAC. The run lasts until the guest powers off; a
//! stop presses the ACPI power button.

use std::fs::File;
use std::io::Read;
use std::net::Ipv4Addr;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::Child;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use vk_ro_img::ChunkDirs;

use crate::net::TapNet;
use crate::run::RunArgs;
use crate::vmm::{Disk, Net, VmSpec};

pub use crate::compose::MANIFEST;

/// Overrides the UEFI firmware vk embeds: an edk2 OvmfPkg/CloudHv build (`CLOUDHV.fd`, an ELF
/// with a PVH entry point).
pub const FIRMWARE_ENV: &str = "VIRTKIT_UEFI_FIRMWARE";

/// The run directory's qemu-ga socket ([`crate::qga`]).
pub const GUEST_AGENT_SOCKET: &str = "qga.sock";

/// The run directory's socket for COM1's input (`vk console`).
pub const CONSOLE_SOCKET: &str = "console.sock";

/// The run directory's VM generation ID, beside the disk overlays it belongs to.
pub const GENERATION_ID: &str = "vmgenid";
/// The SMBIOS system UUID of a run directory's disks, kept as the generation ID is.
pub const SYSTEM_UUID: &str = "system-uuid";
/// The UEFI variable store of a run directory's disks (the firmware's flash), kept with them.
pub const UEFI_VARS: &str = "uefi-vars.fd";
/// The firmware's variable store flash length. Every store vk boots, including templates and
/// bundle stores, must match this length for the firmware's flash layout.
pub(crate) const UEFI_VARS_LEN: u64 = 0x84000;
/// The machine's permanent TPM state, kept in its run directory beside its disks.
pub const TPM_STATE: &str = "tpm-state";
/// Present in a run directory whose guest writes its persistent bundle's disks
/// ([`persistent_disks`]) rather than overlays there.
pub const PERSISTENT: &str = "persistent";
/// Records which bundle owns the disks and identity of a compose machine
/// (`x-virtkit.persistent`) in its runtime dir. See [`keep_machine`].
pub const MACHINE: &str = "machine";
/// The first of a run directory's overlays ([`overlays`]).
const DISK0: &str = "disk0.qcow2";

/// How long a guest has to answer the ACPI power button before vk asks its agent to shut it
/// down instead. Windows starts shutting down within a second or two of the button, unless it
/// ignores it: a domain controller does while its winlogon waits on the Group Policy client,
/// which can last as long as the DC runs. Asking the agent during a shutdown already under way
/// changes nothing.
const BUTTON_GRACE: Duration = Duration::from_secs(10);

/// Between two requests to a vk-agent that does not answer yet.
const AGENT_RETRY: Duration = Duration::from_secs(1);

/// How long a build guest has to power off before it is ended ([`force_off`]).
pub const BUILD_STOP_GRACE: Duration = Duration::from_secs(10 * 60);

/// A VMM that exits within this long of its spawn failed to boot; past it, the guest is up
/// as far as a detached run's parent cares, unless it runs vk-agent, which has to answer too.
const BOOT_SETTLE: Duration = Duration::from_secs(3);

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Firmware {
    Uefi,
    /// For a system installed in BIOS mode, as `FROM iso:` installs are by default. libkrun's
    /// paravirtual BIOS boots the first disk with boot code in its MBR.
    Bios,
}

impl Firmware {
    /// Hold the UEFI image ([`firmware`]) while the VM runs. libkrun's built-in BIOS
    /// needs no image (`None`).
    pub fn image(&self) -> Result<Option<crate::embed::Resolved>> {
        match self {
            Firmware::Uefi => firmware().map(Some),
            Firmware::Bios => Ok(None),
        }
    }
}

/// `vm.json`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub firmware: Firmware,
    pub cpus: Option<u32>,
    pub mem: Option<String>,
    /// Disk images in attach order, relative to the bundle directory.
    pub disks: Vec<PathBuf>,
    /// The machine's UEFI variable store (boot entries, Secure Boot keys), relative to the
    /// bundle directory; a run starts from a copy. None: the firmware's empty store.
    #[serde(default)]
    pub uefi_vars: Option<PathBuf>,
    /// The machine starts with Microsoft's Secure Boot keys enrolled (when the bundle has no
    /// variable store of its own).
    #[serde(default)]
    pub secure_boot: bool,
    /// The machine's TPM 2.0 (`# vk: tpm=on`), with state in the run directory
    /// ([`TPM_STATE`]). Each machine gets a new TPM; snapshot restore uses the saved state,
    /// which libkrun writes there.
    #[serde(default)]
    pub tpm: bool,
    /// Host USB devices the machine takes over, each as `vk run --usb` takes it; a run's
    /// own `--usb` adds to them.
    #[serde(default)]
    pub usb: Vec<String>,
    /// The machine has a virtio-balloon with free-page reporting, through which a guest with
    /// the driver (Linux; Windows only with virtio-win's) returns the memory it frees.
    /// virtio-win's reports memory statistics instead of free pages: its guest returns memory
    /// only if a `reclaim` other than `off` is asked for ([`sizes_balloon`]). A run also trims
    /// the idle file cache of a Linux guest that answers on qemu-ga ([`crate::guesttrim`]).
    #[serde(default)]
    pub balloon: bool,
    /// Windows NT 5 (Server 2003) requires `bios`, VGA registers and COM ports
    /// under the PCI host bridge (`VmSpec::bios_nt5`).
    #[serde(default)]
    pub nt5: bool,
    /// What answers vk in the guest.
    #[serde(default)]
    pub agent: Agent,
    /// How much file cache the trimmer leaves, as `vk run --reclaim` takes it (`auto`, `off`,
    /// a size, a share of the RAM); none is `auto`, but does not have the balloon sized as an
    /// explicit `auto` does ([`sizes_balloon`]). Only read with `balloon`.
    #[serde(default)]
    pub reclaim: Option<String>,
    /// The machine writes the bundle's disks themselves, with no overlay ([`persistent_disks`]):
    /// the bundle is its one copy, which a run holds locked and a guest's discards shrink.
    #[serde(default)]
    pub persistent: bool,
    /// Enable VNC on the run directory's `vnc.sock` with a USB keyboard and tablet (UEFI only).
    /// Use `true` for [`DEFAULT_RESOLUTION`] or specify `{"resolution": "1920x1080"}`.
    /// Windows keeps the resolution [`set_display_resolution`] sets for each boot.
    #[serde(default, deserialize_with = "display")]
    pub display: Option<Display>,
    /// ISO paths for up to two read-only CD drives. Each path is absolute or relative
    /// to the bundle directory.
    #[serde(default)]
    pub cdroms: Vec<PathBuf>,
    /// Boot from `"disk"` by default. `"cdrom"` selects the first ISO for one boot at each
    /// start, so the guest can reboot into the installed system.
    #[serde(default)]
    pub boot: Boot,
    /// Set for a snapshot (`vk snapshot`): the bundle also holds the VM's state and memory,
    /// which a run starts from instead of booting.
    #[serde(default)]
    pub snapshot: Option<SnapshotInfo>,
}

/// How vk reaches a bundle's guest.
#[derive(Debug, Clone, Copy, Default, Deserialize, serde::Serialize, PartialEq, Eq)]
pub enum Agent {
    /// The qemu-ga the image runs.
    #[default]
    #[serde(rename = "qemu-ga")]
    QemuGa,
    /// vk's own agent, which the image starts from the disk vk attaches ([`crate::diskagent`]).
    #[serde(rename = "vk-agent")]
    VkAgent,
}

pub use vk_vmm::display::{DEFAULT_RESOLUTION, Display};
pub use vk_vmm::vmm::Boot;

/// `vm.json`'s `"display"`: a boolean, or an object with an optional `"resolution"`.
fn display<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Display>, D::Error> {
    use serde::de::Error;
    match serde_json::Value::deserialize(d)? {
        serde_json::Value::Bool(on) => Ok(on.then_some(DEFAULT_RESOLUTION)),
        serde_json::Value::Object(settings) => {
            if let Some(key) = settings.keys().find(|k| *k != "resolution") {
                return Err(D::Error::custom(format!(
                    "display: unknown field `{key}`, expected `resolution`"
                )));
            }
            match settings.get("resolution") {
                None => Ok(Some(DEFAULT_RESOLUTION)),
                Some(serde_json::Value::String(resolution)) => resolution
                    .parse()
                    .map(Some)
                    .map_err(|e| D::Error::custom(format!("display: {e:#}"))),
                Some(_) => Err(D::Error::custom(
                    "display: set `resolution` to a string such as \"1920x1080\"",
                )),
            }
        }
        _ => Err(D::Error::custom(
            "display: expected true, false or {\"resolution\": \"WIDTHxHEIGHT\"}",
        )),
    }
}

/// OVMF's PlatformDxe reads `PlatformConfig` at boot to set the graphics console
/// resolution. Windows keeps that resolution.
const PLATFORM_CONFIG: &str = "PlatformConfig";
const OVMF_PLATFORM_CONFIG: vk_uefi_vars::Guid = vk_uefi_vars::Guid::new(
    0x7235_c51c,
    0x0c80,
    0x4cab,
    [0x87, 0xac, 0x3b, 0x08, 0x4a, 0x63, 0x04, 0xb1],
);

/// Encode the width followed by the height as two little-endian 32-bit integers.
fn platform_config(display: Display) -> [u8; 8] {
    let mut data = [0u8; 8];
    data[..4].copy_from_slice(&display.width.to_le_bytes());
    data[4..].copy_from_slice(&display.height.to_le_bytes());
    data
}

/// Update `PlatformConfig` in the variable store `vars` only when the stored resolution or
/// attributes differ. The firmware reads this variable at boot.
pub fn set_display_resolution(vars: &Path, display: Display) -> Result<()> {
    edit_vars(vars, |image| {
        image
            .set_plain_variable(
                &OVMF_PLATFORM_CONFIG,
                PLATFORM_CONFIG,
                Some(&platform_config(display)),
            )
            .context("setting the display resolution")
    })
}

/// Apply `edit` to the variable store file `vars`, and write the file only if `edit` returns
/// true. A symlink at `vars` is refused.
fn edit_vars(
    vars: &Path,
    edit: impl FnOnce(&mut vk_uefi_vars::edk2::Image) -> Result<bool>,
) -> Result<()> {
    let (dir, name) = parent_and_name(vars)?;
    let dir = vk_fs::Dir::open(dir).with_context(|| format!("opening {}", dir.display()))?;
    let mut bytes = Vec::new();
    dir.at(name)
        .open()
        .and_then(|file| file.take(UEFI_VARS_LEN + 1).read_to_end(&mut bytes))
        .with_context(|| format!("reading {}", vars.display()))?;
    if bytes.len() as u64 != UEFI_VARS_LEN {
        bail!(
            "{} is not a UEFI variable store of {UEFI_VARS_LEN} bytes",
            vars.display()
        );
    }
    let mut image = vk_uefi_vars::edk2::Image::parse(bytes)
        .with_context(|| format!("reading {}", vars.display()))?;
    if edit(&mut image).with_context(|| format!("changing {}", vars.display()))? {
        vk_fs::write_atomic_durable_in(dir.as_fd(), name, image.bytes(), 0o600)
            .with_context(|| format!("writing {}", vars.display()))?;
    }
    Ok(())
}

fn parent_and_name(path: &Path) -> Result<(&Path, &std::ffi::OsStr)> {
    path.parent()
        .zip(path.file_name())
        .with_context(|| format!("{} does not name a file", path.display()))
}

/// EFI_GLOBAL_VARIABLE: the boot manager's variables.
const GLOBAL_VARIABLE: vk_uefi_vars::Guid = vk_uefi_vars::Guid::new(
    0x8be4_df61,
    0x93ca,
    0x11d2,
    [0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c],
);

/// The boot entry numbers vk may use for the first CD drive. The guest can use some of them
/// for other devices.
const CDROM_BOOT_OPTIONS: std::ops::RangeInclusive<u16> = 0x0f0d..=0x0f1c;

/// Build an EFI_LOAD_OPTION for the primary IDE master on libkrun's PCI controller.
/// The firmware loads `\EFI\BOOT\BOOTX64.EFI` from the CD's El Torito image.
fn cdrom_load_option() -> Vec<u8> {
    let mut path = Vec::new();
    // ACPI(PNP0A03, 0): the PCI root.
    path.extend_from_slice(&[0x02, 0x01, 12, 0]);
    path.extend_from_slice(&0x0a03_41d0u32.to_le_bytes());
    path.extend_from_slice(&0u32.to_le_bytes());
    // PCI(function 0, device N).
    path.extend_from_slice(&[0x01, 0x01, 6, 0, 0, vk_vmm::libkrun_sys::CDROM_PCI_DEVICE]);
    // ATAPI(primary, master, LUN 0).
    path.extend_from_slice(&[0x03, 0x01, 8, 0, 0, 0, 0, 0]);
    // End of the device path.
    path.extend_from_slice(&[0x7f, 0xff, 4, 0]);
    let mut option = Vec::new();
    // LOAD_OPTION_ACTIVE
    option.extend_from_slice(&1u32.to_le_bytes());
    option.extend_from_slice(&(path.len() as u16).to_le_bytes());
    for unit in "CD (vk)".encode_utf16().chain([0]) {
        option.extend_from_slice(&unit.to_le_bytes());
    }
    option.extend_from_slice(&path);
    option
}

/// With `boot_cdrom`, set `BootNext` to vk's CD entry. The firmware deletes `BootNext`
/// when it boots the CD. If startup stops before the firmware runs, `BootNext` can remain
/// set. On a disk boot, clear `BootNext` only if it still selects vk's CD entry.
pub fn set_cdrom_boot(vars: &Path, boot_cdrom: bool) -> Result<()> {
    let option = cdrom_load_option();
    let entry_name = |number: u16| format!("Boot{number:04X}");
    edit_vars(vars, |image| {
        let store = image.variables()?;
        let find = |name: &str| {
            let name: Vec<u16> = name.encode_utf16().collect();
            store.find(&GLOBAL_VARIABLE, &name)
        };
        let is_cdrom =
            |number: &u16| find(&entry_name(*number)).is_some_and(|entry| entry.data == option);
        if !boot_cdrom {
            let pending = find("BootNext")
                .and_then(|next| <[u8; 2]>::try_from(next.data.as_slice()).ok())
                .map(u16::from_le_bytes)
                .filter(|number| CDROM_BOOT_OPTIONS.contains(number));
            if !pending.as_ref().is_some_and(is_cdrom) {
                return Ok(false);
            }
            return image
                .set_plain_variable(&GLOBAL_VARIABLE, "BootNext", None)
                .context("removing BootNext");
        }
        let free = |number: &u16| find(&entry_name(*number)).is_none();
        let number = CDROM_BOOT_OPTIONS
            .into_iter()
            .find(is_cdrom)
            .or_else(|| CDROM_BOOT_OPTIONS.into_iter().find(free))
            .context(
                "cannot boot from CD: all boot entries from Boot0F0D through Boot0F1C are in \
                 use. Free an entry in the guest or set `boot` to `disk`",
            )?;
        let added = image
            .set_plain_variable(&GLOBAL_VARIABLE, &entry_name(number), Some(&option))
            .context("adding the CD boot entry")?;
        let selected = image
            .set_plain_variable(&GLOBAL_VARIABLE, "BootNext", Some(&number.to_le_bytes()))
            .context("setting BootNext")?;
        Ok(added || selected)
    })
}

/// Attach the bundle's ISO images `cdroms` ([`Bundle::open_cdroms`]) to the VM `spec`. The
/// caller keeps these files open until the VMM has inherited them. For a CD boot, UEFI uses
/// `BootNext` once. The paravirtual BIOS boots the first ISO and drops the drives on reset.
pub fn apply_cdroms(spec: &mut VmSpec, bundle: &Bundle, cdroms: &[File]) -> Result<()> {
    let boot_cdrom = bundle.manifest.boot == Boot::Cdrom;
    // A restored guest resumes with the variables it had.
    if let Some(vars) = &spec.uefi_vars
        && bundle.manifest.snapshot.is_none()
    {
        set_cdrom_boot(vars, boot_cdrom)?;
    }
    let paths = cdroms
        .iter()
        .map(|iso| PathBuf::from(format!("/proc/self/fd/{}", iso.as_raw_fd())))
        .collect();
    if spec.bios && boot_cdrom {
        spec.bios_cdroms = paths;
    } else {
        spec.cdroms = paths;
    }
    Ok(())
}

/// Configure the display requested in `manifest` and set the firmware's resolution. VNC is
/// served on a socket in `work` and also on `listener`, if there is one. Set `spec.pass_fds`
/// before calling this function. Keep `listener` open until the VMM has started.
pub fn apply_display(
    spec: &mut VmSpec,
    work: &Path,
    manifest: &Manifest,
    listener: Option<&std::net::TcpListener>,
) -> Result<()> {
    let socket = work.join(vk_vmm::display::VNC_SOCKET);
    let Some(display) = manifest.display else {
        // A leftover socket would make a headless VM appear to have a display.
        return vk_vmm::display::remove_stale_socket(&socket);
    };
    if let Some(vars) = &spec.uefi_vars {
        set_display_resolution(vars, display)?;
    }
    let listen_fd = listener.map(AsRawFd::as_raw_fd);
    spec.pass_fds.extend(listen_fd);
    spec.display = Some(vk_vmm::display::DisplaySpec {
        width: display.width,
        height: display.height,
        socket,
        listen_fd,
    });
    Ok(())
}

/// What a snapshot bundle's run must match: the VM it was taken of.
#[derive(Debug, Clone, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SnapshotInfo {
    /// The VM's address on its run's network, which its NIC's MAC derives from and the guest
    /// keeps using; None: it had no network.
    pub addr: Option<Ipv4Addr>,
    /// The tap its first NIC was on, whose MAC and address the guest keeps using; None: it had
    /// none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tap: Option<TapNet>,
    /// Its balloon was sized from the guest's statistics ([`sizes_balloon`]). The manifest's
    /// `reclaim` does not tell: a snapshot records the default there as `auto`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub balloon_sizing: bool,
}

/// The run directory's record of the guest's tap ([`record_tap`]), which a snapshot keeps.
pub const TAP_SPEC: &str = "tap.json";

/// Record in `work` the tap the guest booting there is on, or that it has none.
pub fn record_tap(work: &Path, tap: Option<&TapNet>) -> Result<()> {
    let path = work.join(TAP_SPEC);
    match tap {
        Some(tap) => std::fs::write(&path, serde_json::to_vec(tap)?),
        None => match std::fs::remove_file(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            done => done,
        },
    }
    .with_context(|| format!("writing {}", path.display()))
}

/// The tap [`record_tap`] recorded in `work`; None: the guest has none.
pub fn recorded_tap(work: &Path) -> Result<Option<TapNet>> {
    let path = work.join(TAP_SPEC);
    match std::fs::read(&path) {
        Ok(bytes) => Ok(Some(
            serde_json::from_slice(&bytes)
                .with_context(|| format!("parsing {}", path.display()))?,
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Refuse to restore the snapshot `manifest` describes (if it is one) with other vCPUs `cpus`,
/// memory `mem`, address `addr` or tap `tap` than it was taken with: its saved CPU, memory and
/// NIC state fit only those. `cpus` and `mem` are overrides (None: the manifest's); `addr` is
/// the guest's address on its run's network (None: no network).
pub fn check_restore(
    manifest: &Manifest,
    cpus: Option<u32>,
    mem: Option<&str>,
    addr: Option<Ipv4Addr>,
    tap: Option<&TapNet>,
) -> Result<()> {
    let Some(snapshot) = &manifest.snapshot else {
        return Ok(());
    };
    if snapshot.tap.as_ref() != tap {
        let taken = match &snapshot.tap {
            Some(TapNet {
                tap,
                mac,
                addr: Some((ip, prefix, ..)),
            }) => format!("on tap {tap} ({mac}, {ip}/{prefix})"),
            Some(TapNet { tap, mac, .. }) => format!("on tap {tap} ({mac}, DHCP)"),
            None => "without a tap".to_string(),
        };
        bail!("this snapshot was taken {taken}: run it the same way");
    }
    match (snapshot.addr, addr) {
        (Some(_), None) => bail!("this snapshot was taken on a network: run it with --net"),
        (None, Some(_)) => bail!("this snapshot was taken without a network: run it without --net"),
        (Some(taken), Some(addr)) if taken != addr => {
            bail!("this snapshot was taken at {taken}, not {addr}")
        }
        _ => {}
    }
    let mib = |mem: &str| crate::run::parse_mem_mib(mem);
    if cpus.is_some_and(|c| Some(c) != manifest.cpus)
        || mem.is_some_and(|m| mib(m) != manifest.mem.as_deref().and_then(mib))
    {
        bail!(
            "this snapshot runs only with the {} vCPUs and {} of memory it was taken with",
            manifest.cpus.map_or("?".to_string(), |c| c.to_string()),
            manifest.mem.as_deref().unwrap_or("?")
        );
    }
    Ok(())
}

/// A bundle directory and its parsed manifest.
#[derive(Debug)]
pub struct Bundle {
    pub dir: PathBuf,
    pub manifest: Manifest,
}

impl Bundle {
    /// The bundle `image` names, if it is a directory holding a `vm.json`; `None` for
    /// anything else (an image reference goes on to the OCI path).
    pub fn detect(image: &str) -> Result<Option<Bundle>> {
        let dir = Path::new(image);
        if !dir.is_dir() || !dir.join(MANIFEST).is_file() {
            return Ok(None);
        }
        Self::open(dir).map(Some)
    }

    /// The bundle at `dir`, a directory holding a `vm.json`.
    pub fn open(dir: &Path) -> Result<Bundle> {
        Ok(Bundle {
            manifest: Self::parse(&dir.join(MANIFEST))?,
            dir: std::fs::canonicalize(dir).with_context(|| format!("bundle {}", dir.display()))?,
        })
    }

    fn parse(path: &Path) -> Result<Manifest> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let manifest: Manifest =
            serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        if manifest.disks.is_empty() {
            bail!(
                "{} requires at least one disk image in `disks`, even when booting from CD",
                path.display()
            );
        }
        if manifest.nt5 && manifest.firmware != Firmware::Bios {
            bail!("{}: `nt5` needs `\"firmware\": \"bios\"`", path.display());
        }
        if manifest.firmware == Firmware::Bios
            && (manifest.secure_boot
                || manifest.tpm
                || manifest.uefi_vars.is_some()
                || manifest.display.is_some())
        {
            bail!(
                "{} selects BIOS firmware: remove `uefi_vars`, `secure_boot`, `tpm` and `display`, \
                 or select UEFI firmware",
                path.display()
            );
        }
        if manifest.display.is_some() && manifest.snapshot.is_some() {
            bail!(
                "{}: a memory snapshot cannot restore a display: remove `display`",
                path.display()
            );
        }
        if manifest.cdroms.len() > 2 {
            bail!(
                "{} lists too many ISO images: specify at most two paths in `cdroms`",
                path.display()
            );
        }
        if manifest.boot == Boot::Cdrom && manifest.cdroms.is_empty() {
            bail!(
                "{} requests a CD boot: add an ISO image to `cdroms` or set `boot` to `disk`",
                path.display()
            );
        }
        if !manifest.cdroms.is_empty() && manifest.snapshot.is_some() {
            bail!(
                "{}: a memory snapshot cannot be restored with CD drives: remove `cdroms` and \
                 `boot`",
                path.display()
            );
        }
        if manifest.persistent && manifest.snapshot.is_some() {
            bail!(
                "{}: a snapshot is not `persistent`: its disks must stay as it was taken",
                path.display()
            );
        }
        Ok(manifest)
    }

    /// The file `vm.json` names `relative`, in the bundle directory: a relative path without
    /// `..`, so a manifest names only files of its bundle.
    fn file(&self, relative: &Path) -> Result<PathBuf> {
        let inside = relative
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir));
        if !inside || relative.as_os_str().is_empty() {
            bail!(
                "{}: {} is not a path inside the bundle",
                self.dir.join(MANIFEST).display(),
                relative.display()
            );
        }
        Ok(self.dir.join(relative))
    }

    /// The bundle's disks as absolute paths, each checked to exist.
    pub fn disks(&self) -> Result<Vec<PathBuf>> {
        self.manifest
            .disks
            .iter()
            .map(|disk| {
                let path = self.file(disk)?;
                if !path.is_file() {
                    bail!("bundle disk {} not found", path.display());
                }
                Ok(path)
            })
            .collect()
    }

    /// Override the display in `vm.json` with `x-virtkit.display`. `None` disables it.
    pub fn set_display(&mut self, display: Option<Display>) -> Result<()> {
        if display.is_some() {
            if self.manifest.firmware == Firmware::Bios {
                bail!(
                    "{} uses BIOS firmware: remove `x-virtkit.display` or use a UEFI bundle",
                    self.dir.display()
                );
            }
            if self.manifest.snapshot.is_some() {
                bail!(
                    "{} contains a memory snapshot: remove `x-virtkit.display` or set it to false",
                    self.dir.display()
                );
            }
        }
        self.manifest.display = display;
        Ok(())
    }

    /// Apply the service's `x-virtkit.cdroms` and `x-virtkit.boot` overrides to `vm.json`
    /// settings in memory.
    pub fn set_cdroms(&mut self, cdroms: Option<Vec<PathBuf>>, boot: Option<Boot>) -> Result<()> {
        let manifest = &mut self.manifest;
        if let Some(cdroms) = cdroms {
            if manifest.snapshot.is_some() && !cdroms.is_empty() {
                bail!(
                    "{} contains a memory snapshot, which cannot be restored with CD drives: \
                     remove `x-virtkit.cdroms`",
                    self.dir.display()
                );
            }
            // Clearing the drives also cancels an inherited CD boot.
            if cdroms.is_empty() {
                manifest.boot = Boot::Disk;
            }
            manifest.cdroms = cdroms;
        }
        if let Some(boot) = boot {
            manifest.boot = boot;
        }
        if manifest.boot == Boot::Cdrom && manifest.cdroms.is_empty() {
            bail!(
                "cannot boot from CD without an ISO image: add an image to `x-virtkit.cdroms` or \
                 set `x-virtkit.boot` to `disk`"
            );
        }
        Ok(())
    }

    /// Open the ISO images. The VMM uses the open files, so replacing an ISO at the same
    /// path does not change what the guest reads.
    pub fn open_cdroms(&self) -> Result<Vec<File>> {
        self.manifest
            .cdroms
            .iter()
            .map(|iso| {
                let path = if iso.is_absolute() {
                    iso.clone()
                } else {
                    self.file(iso)?
                };
                // Nonblocking, as opening a FIFO would otherwise wait for a writer.
                let file = File::options()
                    .read(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&path)
                    .with_context(|| format!("cannot open the CD image {}", path.display()))?;
                if !file.metadata()?.is_file() {
                    bail!("the CD image {} is not a regular file", path.display());
                }
                Ok(file)
            })
            .collect()
    }

    /// The name the VM goes by: the bundle directory's.
    fn name(&self) -> String {
        self.dir
            .file_name()
            .map_or_else(|| "uefi".to_string(), |n| n.to_string_lossy().into_owned())
    }
}

/// The firmware image to boot: [`FIRMWARE_ENV`], else the copy embedded in `vk` (a memfd the
/// VMM inherits, held open by the returned [`crate::embed::Resolved`]), else the on-disk
/// default.
pub fn firmware() -> Result<crate::embed::Resolved> {
    let explicit = std::env::var_os(FIRMWARE_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let firmware = crate::embed::resolve(crate::embed::Asset::Firmware, explicit.as_deref())?;
    if !firmware.is_embedded() && !firmware.path.is_file() {
        bail!(
            "UEFI firmware not found at {} (set {FIRMWARE_ENV}, or use a `vk` with it embedded)",
            firmware.path.display()
        );
    }
    Ok(firmware)
}

/// One overlay per bundle disk in `work`, reused when it is already there (a `--state-dir`
/// run picks up the guest's disk where the last one left it) and over the same disk. A chunk
/// view under one is read from the directory `dirs` holds for it.
///
/// Refuse a directory that has a disk but lacks an earlier one. Disks are made first to last and a
/// snapshot takes them in the same order, so one was interrupted and what is left is no machine.
fn overlays(disks: &[PathBuf], work: &Path, dirs: &ChunkDirs) -> Result<Vec<Disk>> {
    let there = |i: &usize| work.join(format!("disk{i}.qcow2")).exists();
    if let Some(missing) = (0..disks.len()).find(|i| !there(i))
        && let Some(left) = (missing..disks.len()).find(there)
    {
        bail!(
            "{} has disk{left}.qcow2 but not disk{missing}.qcow2, as when a snapshot is \
             interrupted while it moves the disks to its bundle, or when vk 0.142.1 or older failed \
             to merge them into a persistent bundle. Put the missing disks back from the snapshot, \
             or set `\"persistent\": true` again to finish the merge. If it was neither, remove \
             the others to start again from the source bundle",
            work.display()
        );
    }
    remove_files(work, [PERSISTENT])?;
    disks
        .iter()
        .enumerate()
        .map(|(i, base)| {
            let overlay = work.join(format!("disk{i}.qcow2"));
            if overlay.exists() {
                check_overlay(&overlay, base, dirs)?;
            } else {
                // Whole or not at all: a torn overlay would otherwise be reused for good.
                let tmp = overlay.with_extension("qcow2.tmp");
                crate::qcow2::create_overlay(&tmp, base)
                    .with_context(|| format!("creating an overlay over {}", base.display()))?;
                std::fs::rename(&tmp, &overlay)
                    .with_context(|| format!("renaming into {}", overlay.display()))?;
            }
            Ok(Disk::overlay(overlay))
        })
        .collect()
}

/// Refuse the overlay `overlay` unless it is over `base`.
fn check_overlay(overlay: &Path, base: &Path, dirs: &ChunkDirs) -> Result<()> {
    let kept = crate::qcow2::Qcow2::open_held(overlay, dirs).with_context(|| {
        format!(
            "opening {} (if its bundle has moved, put it back)",
            overlay.display()
        )
    })?;
    if kept.backing_path() != Some(base) {
        bail!(
            "{} is an overlay over {}, not {}: this run directory holds another bundle's disks",
            overlay.display(),
            kept.backing_path()
                .unwrap_or(Path::new("nothing"))
                .display(),
            base.display()
        );
    }
    Ok(())
}

/// A persistent bundle's disks, attached writable as they are, each locked for as long as the
/// returned files stay open ([`lock_disk`]). An overlay a run kept in `work` before the bundle
/// was persistent is merged into its disk first ([`merge_overlay`]), so the machine goes on from
/// where it was. The last disk goes first: should a merge fail, the overlays left are those
/// [`overlays`] takes if the bundle is made not persistent again. `dirs` as for [`overlays`].
fn persistent_disks(
    disks: &[PathBuf],
    work: &Path,
    dirs: &ChunkDirs,
) -> Result<(Vec<Disk>, Vec<File>)> {
    let mut attached = Vec::new();
    let mut locks = Vec::new();
    for (i, base) in disks.iter().enumerate().rev() {
        let mut lock = lock_disk(base)?;
        let overlay = work.join(format!("disk{i}.qcow2"));
        if overlay.exists() {
            check_overlay(&overlay, base, dirs)?;
            lock = merge_overlay(&overlay, base, work, dirs)?;
        }
        attached.push(Disk::for_image(base.clone(), false)?);
        locks.push(lock);
    }
    attached.reverse();
    locks.reverse();
    std::fs::write(work.join(PERSISTENT), b"")
        .with_context(|| format!("writing {}", work.join(PERSISTENT).display()))?;
    Ok((attached, locks))
}

/// Open `disk` holding an exclusive `flock` on it, refused while another run holds one.
fn lock_disk(disk: &Path) -> Result<File> {
    crate::run::lock_exclusive(disk, |_| {
        anyhow::anyhow!(
            "{} is in use by another run: a persistent bundle runs once at a time",
            disk.display()
        )
    })
}

/// Merge `overlay`, kept in `work`, into `base`, the disk it is over, and remove it. The merged
/// disk is made beside `base` from a reflink (else a copy) of it, or as a new qcow2 for a qcow2
/// `base`, synced, locked ([`lock_disk`]) and renamed over `base`: a crash leaves `base` or the
/// merged disk, and the overlay, which merges again into either to the same result. Returns
/// the merged disk, locked.
fn merge_overlay(overlay: &Path, base: &Path, work: &Path, dirs: &ChunkDirs) -> Result<File> {
    let name = base
        .file_name()
        .context("a disk file name")?
        .to_string_lossy();
    let tmp_name = format!(".{name}.merge");
    let dir = base.parent().context("a disk in a directory")?;
    let tmp = dir.join(&tmp_name);
    remove_files(dir, [&tmp_name])?;
    crate::quiet::note!(
        "virtkit: merging {} into {} (the bundle is persistent)",
        overlay.display(),
        base.display()
    );
    let merged = (|| -> Result<File> {
        let kind = crate::qcow2::sniff_kind(&File::open(base)?);
        if kind == crate::qcow2::ImageKind::Qcow2 {
            let size = crate::qcow2::virtual_size(overlay)?;
            let mut w = crate::qcow2::Qcow2Writer::create(&tmp, size, 0o600)?;
            crate::qcow2::flatten_into(overlay, &mut w, dirs)?;
            w.finish()?;
        } else {
            crate::qcow2::snapshot(base, &tmp, None)
                .with_context(|| format!("copying {}", base.display()))?;
            let raw = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&tmp)
                .with_context(|| format!("opening {}", tmp.display()))?;
            crate::qcow2::commit_to_raw(overlay, &raw, dirs)
                .with_context(|| format!("merging {}", overlay.display()))?;
        }
        let mode = std::fs::metadata(base)?.permissions();
        std::fs::set_permissions(&tmp, mode)?;
        File::open(&tmp)?.sync_all()?;
        lock_disk(&tmp)
    })();
    let lock = match merged {
        Ok(lock) => lock,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    };
    std::fs::rename(&tmp, base).with_context(|| format!("renaming into {}", base.display()))?;
    sync_dir(dir)?;
    std::fs::remove_file(overlay).with_context(|| format!("removing {}", overlay.display()))?;
    sync_dir(work)?;
    Ok(lock)
}

/// Sync the directory `dir`, so the renames and removals in it are durable.
pub(crate) fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)
        .and_then(|dir| dir.sync_all())
        .with_context(|| format!("syncing {}", dir.display()))
}

/// The `vk run` flags a bundle run cannot honour: its guest starts by itself, so the run gives
/// it no command, share, environment or SSH server, and the bundle path wires no egress audit,
/// registry proxy or inactivity watch.
fn refuse_unsupported(args: &RunArgs) -> Result<()> {
    // Attribute the variables shared caches set to the shared cache request.
    let areas = matches!(
        args.registry_proxy,
        Some(crate::run::RegistryProxy::Areas { .. })
    );
    let env = args
        .env
        .iter()
        .any(|(name, _)| !(areas && crate::sharedcache::GUEST_ENV.contains(&name.as_str())));
    let unsupported = [
        (!args.command.is_empty(), "a command"),
        (!args.dockerfiles.is_empty(), "--file"),
        (args.compose.is_some(), "--compose"),
        (args.workdir.is_some(), "--workdir"),
        (!args.volumes.is_empty(), "--volume"),
        (!args.symlinks.is_empty(), "--symlink"),
        (!args.extra_disks.is_empty(), "--disk"),
        (!args.init_argv.is_empty(), "--init-argv"),
        (!args.prepare.is_empty(), "--prepare"),
        (args.root.is_some(), "--root"),
        (args.login_env.is_some(), "--login-env"),
        (env, "--env/--env-file"),
        (args.shell, "--shell"),
        (args.tty, "--tty"),
        (args.ssh, "--ssh"),
        (args.ssh_agent, "--ssh-agent"),
        (args.host_exec, "--host-exec"),
        (args.atop.is_some(), "--atop"),
        (args.nics.is_some(), "--nics"),
        (args.audit_egress, "--audit-egress"),
        (
            args.registry_proxy.is_some(),
            args.registry_proxy
                .as_ref()
                .map_or("--registry-proxy", crate::run::RegistryProxy::asked_as),
        ),
        (
            args.inactivity_timeout_secs.is_some(),
            "--inactivity-timeout",
        ),
    ];
    let set: Vec<&str> = unsupported
        .iter()
        .filter(|(set, _)| *set)
        .map(|(_, flag)| *flag)
        .collect();
    if !set.is_empty() {
        bail!("a UEFI bundle run cannot honour {}", set.join(", "));
    }
    Ok(())
}

/// Reject static `tap` addresses for vk-agent guests. vk sets them only through qemu-ga
/// on Windows.
pub fn check_tap(manifest: &Manifest, tap: Option<&TapNet>) -> Result<()> {
    if manifest.agent == Agent::VkAgent && tap.is_some_and(|tap| tap.addr.is_some()) {
        bail!(
            "vk sets a static tap address in Windows guests only: configure it in this Linux \
             guest and give the tap none"
        );
    }
    Ok(())
}

/// What [`machine_files`] prepared.
pub struct MachineFiles {
    pub disks: Vec<Disk>,
    /// Locks on the writable disks. A VMM reusing disks must hold them through shutdown even
    /// if the run dies.
    pub locks: Vec<File>,
    /// The entries of the host's Windows cache the disks stand on, for as long as the machine
    /// runs, and the directories it reads their chunks from, at every boot.
    pub entries: crate::bundle::cache::HeldEntries,
}

/// Prepare `bundle`'s disk overlays ([`overlays`]), or its own disks if it is persistent
/// ([`persistent_disks`]), and variable store ([`seed_uefi_vars`]) in `work`. `fresh` discards
/// old overlays, variables and TPM state before booting from the bundle with a new TPM or the
/// snapshot's TPM state. Persistent bundles reject `fresh`. `dirs` as for
/// [`crate::bundle::cache::reference_disks`].
pub fn machine_files(
    work: &Path,
    bundle: &Bundle,
    fresh: bool,
    dirs: &ChunkDirs,
) -> Result<MachineFiles> {
    let bundle_disks = bundle.disks()?;
    let entries = crate::bundle::cache::reference_disks(&bundle_disks, dirs)?;
    if bundle.manifest.persistent {
        if fresh {
            bail!(
                "{}: a persistent bundle's disks are its one machine's: it cannot start a new one",
                bundle.dir.display()
            );
        }
        let (disks, locks) = persistent_disks(&bundle_disks, work, &entries.chunk_dirs)?;
        seed_uefi_vars(work, bundle)?;
        return Ok(MachineFiles {
            disks,
            locks,
            entries,
        });
    }
    if fresh {
        let kept = (0..bundle_disks.len()).map(|i| format!("disk{i}.qcow2"));
        remove_files(
            work,
            kept.chain([UEFI_VARS.to_string(), TPM_STATE.to_string()]),
        )?;
    }
    let disks = overlays(&bundle_disks, work, &entries.chunk_dirs)?;
    let locks = disks
        .iter()
        .map(|disk| {
            crate::run::lock_exclusive(&disk.path, |_| {
                anyhow::anyhow!(
                    "{} is in use: the last VM on it may still be shutting down",
                    disk.path.display()
                )
            })
        })
        .collect::<Result<_>>()?;
    seed_uefi_vars(work, bundle)?;
    Ok(MachineFiles {
        disks,
        locks,
        entries,
    })
}

/// A [`MACHINE`] marker alone can survive a failed start. Look for disks or
/// UEFI variables before treating the machine as saved.
pub fn has_machine_state(work: &Path) -> bool {
    [DISK0, PERSISTENT, UEFI_VARS]
        .iter()
        .any(|name| work.join(name).exists())
}

/// Refuse to reuse another bundle's variables, TPM and identity in `work` ([`MACHINE`])
/// or to adopt a fresh service's disks without a marker.
pub fn check_machine(work: &Path, bundle: &Bundle) -> Result<()> {
    use std::os::unix::ffi::OsStringExt;
    if !has_machine_state(work) {
        return Ok(());
    }
    let marker = work.join(MACHINE);
    let mut kept = match std::fs::read(&marker) {
        Ok(kept) => kept,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !work.join(DISK0).exists() {
                return Ok(());
            }
            bail!(
                "{} holds the disks of the last start as a service that kept none: with the run \
                 stopped, remove it to start from {}, or go on from them by writing that path in \
                 {}",
                work.display(),
                bundle.dir.display(),
                marker.display()
            );
        }
        Err(e) => return Err(e).with_context(|| format!("reading {}", marker.display())),
    };
    let id = kept
        .iter()
        .position(|&b| b == 0)
        .map(|end| kept.split_off(end));
    // Written by hand, it may end with a newline.
    if id.is_none() && kept.ends_with(b"\n") {
        kept.pop();
    }
    let kept = PathBuf::from(std::ffi::OsString::from_vec(kept));
    if kept == bundle.dir || id.is_some_and(|id| Some(id) == dir_id(&bundle.dir)) {
        return Ok(());
    }
    // Only a persistent bundle's machine can follow it: another's overlays name its path.
    let moved = if bundle.manifest.persistent {
        format!(
            "if that bundle was copied there, write its new path in {}",
            marker.display()
        )
    } else {
        "if that bundle has moved, put it back".into()
    };
    bail!(
        "{} keeps the machine of {}, not of {}: with the run stopped, remove it to start with the \
         new one, or {moved}",
        work.display(),
        kept.display(),
        bundle.dir.display()
    )
}

/// After [`check_machine`], record `bundle`'s path in `work` and, when available,
/// its device and inode so a persistent bundle can be renamed.
pub fn keep_machine(work: &Path, bundle: &Bundle) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let mut kept = bundle.dir.as_os_str().as_bytes().to_vec();
    kept.extend(dir_id(&bundle.dir).unwrap_or_default());
    write_atomic(&work.join(MACHINE), &kept)
}

/// The device and inode of `dir`, which a rename keeps, after the NUL that ends its path in
/// [`MACHINE`].
fn dir_id(dir: &Path) -> Option<Vec<u8>> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(dir).ok()?;
    Some(format!("\0{} {}", meta.dev(), meta.ino()).into_bytes())
}

/// What the runtime dir `dir` keeps of a compose machine ([`MACHINE`]), by file name: its
/// disks, variables, TPM state and identity. Empty when it keeps none.
pub fn machine_state(dir: &Path) -> Vec<String> {
    if !dir.join(MACHINE).exists() {
        return Vec::new();
    }
    let kept = [
        UEFI_VARS,
        TPM_STATE,
        GENERATION_ID,
        SYSTEM_UUID,
        PERSISTENT,
        MACHINE,
    ];
    let is_disk = |name: &str| {
        (name.strip_prefix("disk"))
            .and_then(|n| n.strip_suffix(".qcow2"))
            .is_some_and(|n| n.parse::<usize>().is_ok())
    };
    let mut found: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| is_disk(name) || kept.contains(&name.as_str()))
        .collect();
    found.sort();
    found
}

/// Remove the files `names` from `dir`, ignoring missing files.
pub fn remove_files<N: AsRef<Path>>(dir: &Path, names: impl IntoIterator<Item = N>) -> Result<()> {
    for name in names {
        let path = dir.join(name);
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(e).with_context(|| format!("removing {}", path.display()));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Keep the variable store with the disks in `work`. Unless [`seed_uefi_vars`] supplied one,
/// create an empty store on first boot, generating it if no template is available.
/// Without a store the firmware hangs before the first console output.
fn uefi_vars(work: &Path) -> Result<PathBuf> {
    let path = work.join(UEFI_VARS);
    if !path.exists() {
        let store = vars_template(crate::embed::Asset::UefiVars)?.unwrap_or_else(empty_vars);
        write_vars(&path, &store)?;
    }
    Ok(path)
}

/// An empty variable store, byte for byte the firmware build's template (`CLOUDHV_VARS.fd`):
/// erased flash but for three headers.
fn empty_vars() -> Vec<u8> {
    /// EFI_FIRMWARE_VOLUME_HEADER, its checksum included, with a block map of 132 blocks of
    /// 4 KiB ([`UEFI_VARS_LEN`]).
    const VOLUME: [u8; 0x48] = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // ZeroVector
        0x8d, 0x2b, 0xf1, 0xff, 0x96, 0x76, 0x8b, 0x4c, // gEfiSystemNvDataFvGuid
        0xa9, 0x85, 0x27, 0x47, 0x07, 0x5b, 0x4f, 0x50, //
        0x00, 0x40, 0x08, 0, 0, 0, 0, 0, // FvLength
        b'_', b'F', b'V', b'H', 0xff, 0xfe, 0x04, 0x00, // Signature, Attributes
        0x48, 0x00, 0xaf, 0xb8, 0x00, 0x00, 0x00, 0x02, // HeaderLength, Checksum, Revision
        0x84, 0, 0, 0, 0x00, 0x10, 0, 0, // BlockMap: 132 * 4 KiB
        0, 0, 0, 0, 0, 0, 0, 0, // its end
    ];
    /// VARIABLE_STORE_HEADER, right after the volume's: 0x3ffb8 bytes, formatted and healthy.
    const STORE: [u8; 28] = [
        0x78, 0x2c, 0xf3, 0xaa, 0x7b, 0x94, 0x9a, 0x43, // gEfiAuthenticatedVariableGuid
        0xa1, 0x80, 0x2e, 0x14, 0x4e, 0xc3, 0x77, 0x92, //
        0xb8, 0xff, 0x03, 0x00, 0x5a, 0xfe, 0, 0, // Size, Format, State, Reserved
        0, 0, 0, 0, // Reserved1
    ];
    /// EFI_FAULT_TOLERANT_WORKING_BLOCK_HEADER, past the store and the event log.
    const WORKING_AT: usize = 0x41000;
    const WORKING: [u8; 32] = [
        0x2b, 0x29, 0x58, 0x9e, 0x68, 0x7c, 0x7d, 0x49, // gEdkiiWorkingBlockSignatureGuid
        0xa0, 0xce, 0x65, 0x00, 0xfd, 0x9f, 0x1b, 0x95, //
        0x2c, 0xaf, 0x2c, 0x64, 0xfe, 0xff, 0xff, 0xff, // Crc, State
        0xe0, 0x0f, 0, 0, 0, 0, 0, 0, // WriteQueueSize
    ];
    let mut flash = vec![0xff; UEFI_VARS_LEN as usize];
    flash[..VOLUME.len()].copy_from_slice(&VOLUME);
    flash[VOLUME.len()..][..STORE.len()].copy_from_slice(&STORE);
    flash[WORKING_AT..][..WORKING.len()].copy_from_slice(&WORKING);
    flash
}

/// Seed the disks in `work` with `bundle`'s variable store unless they already have one. Copy
/// the bundle's store so it stays unchanged for the next machine; otherwise use Microsoft's
/// keys for a Secure Boot bundle.
pub fn seed_uefi_vars(work: &Path, bundle: &Bundle) -> Result<()> {
    let path = work.join(UEFI_VARS);
    if path.exists() {
        return Ok(());
    }
    if let Some(vars) = &bundle.manifest.uefi_vars {
        let from = bundle.file(vars)?;
        let bytes = std::fs::read(&from).with_context(|| format!("reading {}", from.display()))?;
        return write_vars(&path, &bytes).with_context(|| format!("copying {}", from.display()));
    }
    if bundle.manifest.secure_boot {
        seed_secure_boot(work)?;
    }
    Ok(())
}

/// Start the disks in `work` with Secure Boot on, unless they have a variable store already:
/// the store with Microsoft's keys (KEK, db) enrolled, so Windows and the drivers Microsoft
/// signs boot and anything else is refused. Experimental: an authenticated variable write at
/// the guest's run time (Windows' Secure Boot update task writing db or dbx) is known to
/// bug-check 0x1E in the firmware's runtime services. And without SMM it guards only the boot
/// chain below the guest's kernel: that kernel can rewrite the variable store directly,
/// replacing PK, KEK, db or dbx or turning Secure Boot off for good.
pub fn seed_secure_boot(work: &Path) -> Result<()> {
    let path = work.join(UEFI_VARS);
    if path.exists() {
        return Ok(());
    }
    let Some(template) = vars_template(crate::embed::Asset::UefiVarsSecureBoot)? else {
        bail!("this vk has no Secure Boot variable store (build-firmware.sh makes one)");
    };
    write_vars(&path, &template)
}

/// A variable store template's bytes: embedded in `vk`, else installed beside the firmware's
/// default path; None when neither is there.
fn vars_template(asset: crate::embed::Asset) -> Result<Option<Vec<u8>>> {
    if let Some(bytes) = asset.embedded()? {
        return Ok(Some(bytes.to_vec()));
    }
    match std::fs::read(asset.default_path()) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", asset.default_path())),
    }
}

/// Write the variable store `bytes` as the new file `path`, whole or not at all.
pub(crate) fn write_vars(path: &Path, bytes: &[u8]) -> Result<()> {
    if bytes.len() as u64 != UEFI_VARS_LEN {
        bail!(
            "a UEFI variable store of {} bytes, not {UEFI_VARS_LEN}",
            bytes.len()
        );
    }
    write_atomic(path, bytes)
}

/// Write `bytes` to `path` atomically and durably, readable only by its owner.
/// Sync the directory after renaming the file.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    vk_fs::write_atomic(path, bytes, 0o600)?;
    let dir = path.parent().context("a file in a directory")?;
    std::fs::File::open(dir)
        .and_then(|dir| dir.sync_all())
        .with_context(|| format!("syncing {}", dir.display()))
}

/// Refuse the variable store `path` unless it is [`UEFI_VARS_LEN`] long.
fn check_vars_len(path: &Path) -> Result<()> {
    let len = std::fs::metadata(path)
        .with_context(|| format!("reading {}", path.display()))?
        .len();
    if len != UEFI_VARS_LEN {
        bail!(
            "{} is a UEFI variable store of {len} bytes, not {UEFI_VARS_LEN}",
            path.display()
        );
    }
    Ok(())
}

/// The VM generation ID for the disks in `work`: created on first boot, kept across boots,
/// new for fresh overlays (a copy of the bundle's disk). Only a missing ID is created;
/// an unreadable or malformed ID is an error, since a silently changed ID makes a
/// Windows domain controller reset its invocation ID and RID pool.
fn generation_id(work: &Path) -> Result<[u8; 16]> {
    read_or_create(&work.join(GENERATION_ID), random_id)
}

/// The SMBIOS system UUID of the disks in `work`, a random UUID kept as the generation ID is.
fn system_uuid(work: &Path) -> Result<[u8; 16]> {
    read_or_create(&work.join(SYSTEM_UUID), random_uuid_v4)
}

/// Read the UUID from `path`. If the file is missing, generate a random UUID and save it there.
pub(crate) fn kept_uuid(path: &Path) -> Result<[u8; 16]> {
    match std::fs::read(path) {
        Ok(bytes) => <[u8; 16]>::try_from(bytes.as_slice()).map_err(|_| {
            anyhow::anyhow!(
                "{} holds {} bytes, not a 16-byte UUID: restore the file, or delete it to give the \
                 guest a new UUID",
                path.display(),
                bytes.len()
            )
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let uuid = random_uuid_v4()?;
            vk_fs::write_atomic_durable(path, &uuid, 0o600)?;
            Ok(uuid)
        }
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// The system UUID in `snapshot`, kept by the restored guest and saved in `work` so later
/// snapshots keep it too.
fn restored_uuid(snapshot: &Path, work: &Path) -> Result<[u8; 16]> {
    let path = snapshot.join(SYSTEM_UUID);
    let uuid = read_id(&path)?.with_context(|| {
        format!(
            "{} is missing: the snapshot predates system UUIDs; take it again",
            path.display()
        )
    })?;
    write_id(&work.join(SYSTEM_UUID), &uuid)?;
    Ok(uuid)
}

/// The 16 bytes in `path`, or `fresh()` written there if it is missing. Only a missing file is
/// created: an unreadable or malformed one is an error.
fn read_or_create(path: &Path, fresh: impl FnOnce() -> Result<[u8; 16]>) -> Result<[u8; 16]> {
    if let Some(id) = read_id(path)? {
        return Ok(id);
    }
    let id = fresh()?;
    write_id(path, &id)?;
    Ok(id)
}

/// The 16 bytes in `path`; None if it is missing. An unreadable or malformed file is an error.
fn read_id(path: &Path) -> Result<Option<[u8; 16]>> {
    match std::fs::read(path) {
        Ok(bytes) => <[u8; 16]>::try_from(bytes.as_slice())
            .map(Some)
            .map_err(|_| anyhow::anyhow!("{}: {} bytes, not 16", path.display(), bytes.len())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Write `id` to `path` through a temporary file and a rename, so a crash never leaves a torn
/// ID, which would fail every later boot.
fn write_id(path: &Path, id: &[u8; 16]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, id).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("renaming into {}", path.display()))
}

/// 16 random bytes.
fn random_id() -> Result<[u8; 16]> {
    use std::io::Read;

    let mut id = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut id))
        .context("reading /dev/urandom")?;
    Ok(id)
}

/// A random (version 4) UUID, in RFC 4122 byte order.
pub(crate) fn random_uuid_v4() -> Result<[u8; 16]> {
    let mut uuid = random_id()?;
    uuid[6] = uuid[6] & 0x0f | 0x40;
    uuid[8] = uuid[8] & 0x3f | 0x80;
    Ok(uuid)
}

/// `vk run` and compose services apply the manifest's TPM, balloon and NT 5
/// settings to the spec from [`guest_spec`]. A TPM, if present, keeps its state in `work`.
/// [`trim_spec`] supplies `trim` for a bundle with a balloon and reclaim enabled, and records in
/// `work` whether its balloon is sized.
pub fn machine_spec(spec: &mut VmSpec, work: &Path, manifest: &Manifest, trim: Option<&str>) {
    spec.tpm_state = tpm_state(work, manifest);
    spec.balloon = manifest.balloon;
    spec.balloon_sizing = trim.is_some() && work.join(BALLOON_SIZING).exists();
    spec.bios_nt5 = manifest.nt5;
}

/// The TPM state file in `work` for `manifest`, if the machine has a TPM.
/// Otherwise its [`guest_spec`] has none.
pub fn tpm_state(work: &Path, manifest: &Manifest) -> Option<PathBuf> {
    manifest.tpm.then(|| work.join(TPM_STATE))
}

/// The spec of a guest named `name` booting `disks` through the UEFI `firmware`, or the BIOS if
/// `None`, its console log, qemu-ga and COM1 input sockets and VM generation ID in `work`; no
/// network. With `restore`, the guest
/// starts from the snapshot in that directory instead of booting, under a new VM generation ID
/// that `work` does not keep: it is a copy of the snapshotted guest, which it must not pass
/// for (a domain controller then resets its invocation ID and RID pool), and libkrun refuses
/// to restore a guest that had one without a new one. It keeps the snapshot's system UUID, and
/// the caller gives `work` the snapshot's variable store ([`seed_uefi_vars`]).
pub fn guest_spec(
    firmware: Option<&crate::embed::Resolved>,
    work: &Path,
    name: &str,
    disks: Vec<Disk>,
    cpus: u32,
    mem: &str,
    restore: Option<&Path>,
) -> Result<VmSpec> {
    let (vm_generation_id, system_uuid) = match restore {
        Some(snapshot) => (random_id()?, restored_uuid(snapshot, work)?),
        None => (generation_id(work)?, system_uuid(work)?),
    };
    // A restored guest has a variable store only if its snapshot's machine had one (which
    // [`seed_uefi_vars`] copied in place of `work`'s), as libkrun requires. A BIOS has none.
    let uefi_vars = match (firmware, restore) {
        (None, _) => None,
        (Some(_), Some(_)) => Some(work.join(UEFI_VARS)).filter(|p| p.exists()),
        (Some(_), None) => Some(uefi_vars(work)?),
    };
    if let Some(vars) = &uefi_vars {
        check_vars_len(vars)?;
    }
    Ok(VmSpec {
        // The built-in BIOS needs no firmware path.
        kernel: firmware.map(|f| f.path.clone()).unwrap_or_default(),
        cmdline: String::new(),
        disks,
        initramfs: None,
        shares: Vec::new(),
        vsock_ports: Vec::new(),
        cpus,
        mem: mem.to_string(),
        net: Net::None,
        nics: Vec::new(),
        // Windows has no balloon driver unless the image installs one: only a machine that
        // asks for one has it ([`balloon`]).
        balloon: false,
        balloon_sizing: false,
        serial_log: work.join(crate::run::CONSOLE_LOG),
        // The firmware and Windows' EMS console write COM1.
        console_serial: true,
        pmu: false,
        nested: false,
        pass_fds: Vec::new(),
        chunk_dirs: Default::default(),
        chunk_fds: Vec::new(),
        proc_name: crate::vmm::resolve_proc_name(name),
        reboot: true,
        numa: crate::numa::Numa::Auto,
        guest_agent: Some(work.join(GUEST_AGENT_SOCKET)),
        // Restored as the snapshot was taken: libkrun restores the virtio-pci functions in order.
        rng: match restore {
            Some(snapshot) => crate::snapshot::has_rng(snapshot)?,
            None => true,
        },
        hyperv: true,
        vm_generation_id: Some(vm_generation_id),
        system_uuid: Some(system_uuid),
        system_serial: None,
        uefi_vars,
        // A TPM only for a machine that asks for one ([`tpm_state`]).
        tpm_state: None,
        usb: Vec::new(),
        serial_input: Some(work.join(CONSOLE_SOCKET)),
        control: crate::vmm::vm_control_socket(work),
        restore_from: restore.map(Path::to_path_buf),
        boot_disk: None,
        bios: firmware.is_none(),
        bios_cdroms: Vec::new(),
        bios_cdroms_kept: false,
        bios_nt5: false,
        display: None,
        cdroms: Vec::new(),
    })
}

/// The host USB devices of a machine made from `manifest` and given `more` besides (`--usb`,
/// `x-virtkit.usb`), by sysfs name. A snapshot is restored without any: the guest it holds
/// has no way to notice a controller it did not boot with.
pub fn usb_devices(manifest: &Manifest, more: &[String]) -> Result<Vec<String>> {
    let selectors: Vec<String> = manifest.usb.iter().chain(more).cloned().collect();
    if manifest.snapshot.is_some() && !selectors.is_empty() {
        bail!("a snapshot is restored without USB devices: drop --usb");
    }
    let names = crate::run::usb_devices(&selectors)?;
    vk_vmm::usb::check_ports(&names, manifest.display.is_some())?;
    Ok(names)
}

/// Keep the policy with the VM so a snapshot can resume its running trimmer.
pub(crate) const RECLAIM_POLICY: &str = "reclaim-policy";
/// Present beside it when the VM's balloon is sized ([`sizes_balloon`]), for its snapshot.
pub(crate) const BALLOON_SIZING: &str = "balloon-sizing";

fn trim_policy(
    manifest: &Manifest,
    asked: Option<vk_core::reclaim::Policy>,
) -> Result<Option<vk_core::reclaim::Policy>> {
    let declared = manifest
        .reclaim
        .as_deref()
        .map(str::parse::<vk_core::reclaim::Policy>)
        .transpose()
        .map_err(|e| anyhow::anyhow!("vm.json: \"reclaim\": {e}"))?;
    if !manifest.balloon {
        return Ok(None);
    }
    let policy = crate::run::effective_reclaim(asked, declared);
    if manifest.snapshot.is_some() && declared.is_some_and(|saved| policy != saved) {
        bail!("a snapshot resumes its running guest with the saved reclaim policy");
    }
    Ok(Some(policy))
}

/// Size the balloon from memory statistics for drivers like virtio-win's that report
/// no free pages. Require explicit opt-in because large allocations can fail while
/// the balloon is inflated if the pagefile cannot grow. A snapshot retains its opt-in
/// and can also opt in on restore by explicitly requesting its saved non-off policy.
fn sizes_balloon(
    manifest: &Manifest,
    asked: Option<vk_core::reclaim::Policy>,
    effective: vk_core::reclaim::Policy,
) -> bool {
    let explicit = asked.is_some()
        || match &manifest.snapshot {
            Some(snapshot) => snapshot.balloon_sizing,
            None => manifest.reclaim.is_some(),
        };
    explicit && effective != vk_core::reclaim::Policy::Off
}

pub(crate) fn trim_spec(
    work: &Path,
    manifest: &Manifest,
    asked: Option<vk_core::reclaim::Policy>,
    mem: &str,
) -> Result<Option<String>> {
    let Some(policy) = trim_policy(manifest, asked)? else {
        return Ok(None);
    };
    vk_fs::write_atomic(
        &work.join(RECLAIM_POLICY),
        policy.to_string().as_bytes(),
        0o600,
    )?;
    if sizes_balloon(manifest, asked, policy) {
        vk_fs::write_atomic(&work.join(BALLOON_SIZING), b"", 0o600)?;
    } else {
        remove_files(work, [BALLOON_SIZING])?;
    }
    Ok(crate::guesttrim::spec(policy, mem))
}

/// The first NIC of a guest on `tap`: none without one. Its switch ports follow it.
pub fn tap_net(tap: Option<&TapNet>) -> Net {
    match tap {
        Some(tap) => Net::Tap {
            tap: tap.tap.clone(),
            mac: tap.mac.clone(),
        },
        None => Net::None,
    }
}

/// Stop the guest behind `ch`, with run directory `work`: press the ACPI power button, then
/// request shutdown through vk-agent or qemu-ga after [`BUTTON_GRACE`]. Return the elapsed time
/// since the button, or `None` if still running after `grace` or
/// [`crate::shutdown::end_now`]; the caller then ends it ([`force_off`]).
pub async fn power_off(ch: &mut Child, work: &Path, grace: Duration) -> Option<Duration> {
    tokio::select! {
        off = power_off_within(ch, work, grace) => off,
        () = crate::shutdown::ended_now() => None,
    }
}

/// Why [`power_off`] gave up on a guest it allowed `grace`.
pub fn still_up(grace: Duration) -> String {
    if crate::shutdown::ending_now() {
        "stopped again before the guest powered off".to_string()
    } else {
        format!("guest still up {}s after the power button", grace.as_secs())
    }
}

async fn power_off_within(ch: &mut Child, work: &Path, grace: Duration) -> Option<Duration> {
    // On SIGTERM the VMM resumes the guest before pressing the power button.
    let pressed = Instant::now();
    let deadline = pressed + grace;
    let socket = work.join(GUEST_AGENT_SOCKET);
    let button = crate::shutdown::press_power_button(ch);
    if button && exited_by(ch, pressed + BUTTON_GRACE).await {
        return Some(pressed.elapsed());
    }
    if let Some(addr) = crate::diskagent::addr_if_any(work) {
        // A booting guest may ignore the power button before its agent starts.
        // Retry until the agent answers or the deadline expires.
        while let Err(e) = crate::diskagent::power_off(&addr).await {
            if exited_by(ch, deadline.min(Instant::now() + AGENT_RETRY)).await {
                return Some(pressed.elapsed());
            }
            if Instant::now() >= deadline {
                eprintln!("virtkit: vk-agent shutdown: {e:#}");
                return None;
            }
        }
        eprintln!("virtkit: asked vk-agent to shut the guest down");
        return exited_by(ch, deadline).await.then(|| pressed.elapsed());
    }
    // Off the runtime: the agent's sync blocks for up to its timeout. That sync waits its turn
    // behind other clients' requests (see `relay::serve_agent_socket`): when they hold the agent
    // longer, the request is not made and the kill at the end of `grace` stops the guest.
    let asked = tokio::task::spawn_blocking(move || {
        crate::qga::Client::connect(&socket, Duration::from_secs(5))?.shutdown()
    })
    .await
    .map_err(anyhow::Error::from)
    .and_then(|r| r);
    match asked {
        Ok(()) if button => eprintln!(
            "virtkit: guest still up {}s after the power button; asked qemu-ga to shut down",
            BUTTON_GRACE.as_secs()
        ),
        Ok(()) => eprintln!("virtkit: no power button to press; asked qemu-ga to shut down"),
        Err(e) => eprintln!("virtkit: qemu-ga shutdown: {e:#}"),
    }
    exited_by(ch, deadline).await.then(|| pressed.elapsed())
}

/// Time to flush disks and exit before [`crate::shutdown::kill_and_reap`] signals the VMM.
/// Matches the boot child's `libkrun_sys::QUIT_BACKSTOP`.
pub const QUIT_GRACE: Duration = Duration::from_secs(10);

// The boot child's power-button backstop outlasts every grace vk gives a UEFI guest before
// killing it. Both build steps and Windows services get their stop grace, then QUIT_GRACE
// for the control socket and END_GRACE for the signal.
const _: () = {
    let backstop = crate::libkrun_sys::UEFI_POWER_BUTTON_GRACE.as_secs();
    let end = QUIT_GRACE.as_secs() + crate::shutdown::END_GRACE.as_secs();
    assert!(backstop > BUILD_STOP_GRACE.as_secs() + end);
    assert!(backstop > crate::bundle::service::STOP_GRACE.as_secs() + end);
};

/// End the guest behind `ch`, with run directory `work`, now: ask its VMM over the control
/// socket to quit, which flushes every disk's write-back cache before the process exits (as a
/// guest power-off does). On failure or after [`QUIT_GRACE`], [`crate::shutdown::kill_and_reap`]
/// signals the VMM for one last flush, kills it if necessary and reaps it.
/// Skipping the flush can leave imago's cached qcow2 metadata unwritten. If L2 tables and
/// refcounts disagree, the next run with `--state-dir` can reuse an allocated cluster and
/// corrupt the guest filesystem.
pub async fn force_off(ch: &mut Child, work: &Path) {
    if ch.try_wait().ok().flatten().is_none() {
        match crate::vmmctl::quit(&crate::vmm::vm_control_socket(work)) {
            Ok(()) if exited_by(ch, Instant::now() + QUIT_GRACE).await => {}
            Ok(()) => eprintln!(
                "virtkit: the VM did not end within {}s of asking it to; ending it by signal",
                QUIT_GRACE.as_secs()
            ),
            Err(e) => eprintln!("virtkit: asking the VM to end: {e:#}; ending it by signal"),
        }
    }
    crate::shutdown::kill_and_reap(ch);
}

/// [`force_off`] from synchronous code, as [`power_off_blocking`] runs [`power_off`].
pub fn force_off_blocking(ch: &mut Child, work: &Path) {
    let ended = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .ok()?;
                rt.block_on(force_off(ch, work));
                Some(())
            })
            .join()
    });
    if !matches!(ended, Ok(Some(()))) {
        // Runtime creation failed or the worker panicked.
        crate::shutdown::kill_and_reap(ch);
    }
}

/// [`power_off`] from synchronous code, on a thread of its own (so it can block whether or not
/// the caller is inside a runtime). A guest already off counts as off at once. Each call costs
/// a thread and a runtime: `Manager::stop_all` makes one per Windows unit, a handful at most.
pub fn power_off_blocking(
    ch: &mut Child,
    work: &Path,
    grace: Duration,
) -> Result<Option<Duration>> {
    if ch.try_wait().ok().flatten().is_some() {
        return Ok(Some(Duration::ZERO));
    }
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .context("starting a runtime to stop the guest")?;
                let off = rt.block_on(power_off(ch, work, grace));
                // Do not wait for a pending qemu-ga request: the guest is about to be ended.
                rt.shutdown_background();
                Ok(off)
            })
            .join()
            .map_err(|_| anyhow::anyhow!("stopping the guest panicked"))?
    })
}

/// Wait until the Windows guest behind the qemu-ga `socket` has finished starting — on the
/// first boot of a generalized image, specialize and OOBE restart it once its agent is already
/// up — and return a connection to its qemu-ga. `running` says whether the guest is still up;
/// `console` is its serial log, for the error; `label` names the guest in progress lines.
pub fn wait_started(
    socket: &Path,
    console: &Path,
    timeout: Duration,
    label: &str,
    running: &mut dyn FnMut() -> bool,
) -> Result<crate::qga::Client> {
    const STATE: &str =
        r#"reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Setup\State" /v ImageState"#;
    let deadline = Instant::now() + timeout;
    let mut progress = crate::qga::Progress::new(label);
    loop {
        progress.tick();
        if !running() {
            bail!(
                "the guest powered off while starting; see {}",
                console.display()
            );
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            bail!(
                "Windows did not finish starting within {}s; see {}",
                timeout.as_secs(),
                console.display()
            );
        }
        // In short slices, so a guest that dies is noticed.
        let Ok(mut ga) = crate::qga::Client::connect(socket, left.min(Duration::from_secs(30)))
        else {
            std::thread::sleep(Duration::from_secs(1));
            continue;
        };
        let mut out = Vec::new();
        match crate::winexec::exec_command_line(&mut ga, STATE, &[], None, false, &mut out) {
            // Setup done, or no such key (reg exits 1): an image past its first boot. Anything
            // else, an empty answer included, is a guest still on its way, whose restart out
            // of OOBE would kill the caller's command.
            Ok(0) if String::from_utf8_lossy(&out).contains("IMAGE_STATE_COMPLETE") => {
                return Ok(ga);
            }
            Ok(1) => return Ok(ga),
            // Still in specialize or OOBE, or restarting out of them.
            Ok(_) | Err(_) => std::thread::sleep(Duration::from_secs(5)),
        }
    }
}

/// A UEFI guest a build boots: no registry entry, and a network only through `nics`, in a run
/// directory of its own. Dropping it kills a guest still running.
pub struct Guest {
    ch: Child,
    work: PathBuf,
    /// A guest reset ends the VM ([`VmSpec::reboot`] unset).
    boots_once: bool,
    /// Holds an embedded UEFI firmware's memfd open for the VMM.
    _firmware: Option<crate::embed::Resolved>,
}

/// A kernel a guest boots directly, with no firmware ([`Guest::boot_kernel`]).
#[derive(Debug)]
pub struct DirectKernel {
    /// an uncompressed kernel (`vmlinux`)
    pub kernel: PathBuf,
    pub initrd: PathBuf,
    pub cmdline: String,
    /// the files the disks name as `/proc/self/fd/<n>`, open in the VMM too
    pub pass_fds: Vec<i32>,
}

/// CDs attached alongside a BIOS guest's disks ([`Guest::boot`]).
#[derive(Debug, Default)]
pub struct BiosMedia {
    pub cdroms: Vec<PathBuf>,
    /// Keep the CDs across resets (`VmSpec::bios_cdroms_kept`). By default, a reset
    /// drops them so Setup reboots from disk.
    pub kept: bool,
    /// The guest is Windows NT 5 (`VmSpec::bios_nt5`).
    pub nt5: bool,
}

impl Guest {
    /// Boot `disks` as the guest `name`, with `work` as its run directory and `nics` on a
    /// switch (empty for no network). For `bios`, `None` selects UEFI and `Some` selects
    /// the paravirtual BIOS even with no CDs. The BIOS boots the first attached CD.
    /// Resets drop the CDs unless [`BiosMedia::kept`]. Build guests have no TPM. The chunk
    /// views `disks` stand on are read from `chunk_dirs` ([`VmSpec::chunk_dirs`]).
    #[allow(clippy::too_many_arguments)]
    pub fn boot(
        work: &Path,
        name: &str,
        disks: Vec<Disk>,
        cpus: u32,
        mem: &str,
        nics: Vec<crate::vmm::Nic>,
        chunk_dirs: vk_ro_img::ChunkDirs,
        bios: Option<BiosMedia>,
    ) -> Result<Guest> {
        Guest::boot_with(
            work,
            name,
            disks,
            cpus,
            mem,
            nics,
            chunk_dirs,
            bios,
            Agent::QemuGa,
        )
    }

    /// [`Guest::boot`] of a guest that answers through `agent`.
    #[allow(clippy::too_many_arguments)]
    pub fn boot_with(
        work: &Path,
        name: &str,
        mut disks: Vec<Disk>,
        cpus: u32,
        mem: &str,
        nics: Vec<crate::vmm::Nic>,
        chunk_dirs: vk_ro_img::ChunkDirs,
        bios: Option<BiosMedia>,
        agent: Agent,
    ) -> Result<Guest> {
        if agent == Agent::VkAgent {
            disks.push(crate::diskagent::disk(work, None, None)?);
        }
        let firmware = match bios {
            Some(_) => None,
            None => Some(firmware()?),
        };
        let mut spec = guest_spec(firmware.as_ref(), work, name, disks, cpus, mem, None)?;
        let bios = bios.unwrap_or_default();
        spec.bios_cdroms = bios.cdroms;
        spec.bios_cdroms_kept = bios.kept;
        spec.bios_nt5 = bios.nt5;
        spec.nics = nics;
        spec.chunk_dirs = chunk_dirs;
        if agent == Agent::VkAgent {
            spec.vsock_ports.push(crate::diskagent::vsock_port(work));
        }
        Guest::spawn(work, &spec, firmware)
    }

    /// Boot the installer `kernel` with `disks` as `name` in `work`, without networking or an
    /// agent. Both restart and power-off end the VM.
    pub fn boot_kernel(
        work: &Path,
        name: &str,
        disks: Vec<Disk>,
        cpus: u32,
        mem: &str,
        kernel: DirectKernel,
    ) -> Result<Guest> {
        let mut spec = guest_spec(None, work, name, disks, cpus, mem, None)?;
        spec.bios = false;
        spec.kernel = kernel.kernel;
        spec.initramfs = Some(kernel.initrd);
        spec.cmdline = kernel.cmdline;
        spec.pass_fds = kernel.pass_fds;
        spec.reboot = false;
        spec.hyperv = false;
        // Omit the UUID so the installer still boots without SMBIOS tables.
        // The installed machine gets the tables when it boots.
        spec.system_uuid = None;
        spec.guest_agent = None;
        Guest::spawn(work, &spec, None)
    }

    fn spawn(
        work: &Path,
        spec: &VmSpec,
        firmware: Option<crate::embed::Resolved>,
    ) -> Result<Guest> {
        let vmm = crate::vmm::selected();
        let ch = crate::run::spawn_vmm(vmm.as_ref(), spec, crate::prio::Prio::Normal)?;
        Ok(Guest {
            ch,
            work: work.to_path_buf(),
            boots_once: !spec.reboot,
            _firmware: firmware,
        })
    }

    /// The guest's qemu-ga socket.
    pub fn agent_socket(&self) -> PathBuf {
        self.work.join(GUEST_AGENT_SOCKET)
    }

    /// The address of the guest's vk-agent, for one booted with [`Agent::VkAgent`].
    pub fn vk_agent(&self) -> vk_core::addr::SocketAddr {
        crate::diskagent::addr(&self.work)
    }

    /// The guest's serial console log.
    pub fn console(&self) -> PathBuf {
        self.work.join(crate::run::CONSOLE_LOG)
    }

    /// Whether the guest is still running.
    pub fn running(&mut self) -> bool {
        self.ch.try_wait().ok().flatten().is_none()
    }

    /// Wait up to `timeout` for power-off. Return `true` on power-off, `false` on timeout
    /// and an error on VMM failure. A restart ends only a [`Guest::boot_kernel`] guest.
    pub fn wait_poweroff(&mut self, timeout: Duration) -> Result<bool> {
        let end = Instant::now() + timeout;
        loop {
            if let Some(status) = self.ch.try_wait().context("waiting for the VMM")? {
                // For other guests, a reset here means a stop interrupted the restart.
                let reset = status.code() == Some(crate::libkrun_sys::GUEST_RESET);
                if status.success() || self.boots_once && reset {
                    return Ok(true);
                }
                bail!("{}", crate::run::vmm_failure(&self.console(), status));
            }
            if Instant::now() >= end {
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// Stop the guest as `vk stop` does, with [`BUILD_STOP_GRACE`] before it is ended (a build
    /// layer must close cleanly, and a Windows that has just changed roles takes its time).
    /// Return an error if it had to be ended: the guest never shut down, so its filesystems may
    /// not be clean. Also reject a failed or killed VMM, which may leave disk writes incomplete.
    /// This blocks, so call it outside async tasks (builds use a blocking thread).
    pub fn shutdown(mut self) -> Result<Duration> {
        let after = if !self.running() {
            Duration::ZERO
        } else {
            match power_off_blocking(&mut self.ch, &self.work, BUILD_STOP_GRACE)? {
                Some(after) => after,
                None => bail!(
                    "the guest did not power off within {}s and was ended",
                    BUILD_STOP_GRACE.as_secs()
                ),
            }
        };
        let status = self.ch.wait().context("waiting for the VMM")?;
        if !status.success() {
            bail!(
                "the guest did not shut down cleanly: {}",
                crate::run::vmm_failure(&self.console(), status)
            );
        }
        Ok(after)
    }
}

impl Guest {
    /// [`Guest::shutdown`], then [`Guest::check_disks`].
    pub fn shutdown_checked(self) -> Result<Duration> {
        let console = self.console();
        let after = self.shutdown()?;
        check_disks(&console)?;
        Ok(after)
    }

    /// Check the VMM log for disk errors. A guest can continue after a failed request and
    /// shut down normally despite missing data. See `disk_error` for the exceptions.
    pub fn check_disks(&self) -> Result<()> {
        check_disks(&self.console())
    }
}

/// [`Guest::check_disks`], from the log the VMM keeps beside `console`.
fn check_disks(console: &Path) -> Result<()> {
    let log = console.with_extension("vmm.log");
    let text = std::fs::read(&log).with_context(|| format!("reading {}", log.display()))?;
    if let Some(line) = disk_error(&String::from_utf8_lossy(&text)) {
        bail!(
            "the host failed disk requests of the guest, which may lack what it wrote (is the \
             host's disk full?): {line}; see {}",
            log.display()
        );
    }
    Ok(())
}

/// Find the first logged block error that can lose data. The guest can work around
/// unsupported requests, and a failed discard loses no data.
fn disk_error(vmm_log: &str) -> Option<&str> {
    let harmless = ["unsupported request", "Discarding("];
    vmm_log.lines().find(|l| {
        l.contains("ERROR")
            && l.contains("virtio::block")
            && !harmless.iter().any(|kind| l.contains(kind))
    })
}

impl Drop for Guest {
    fn drop(&mut self) {
        force_off_blocking(&mut self.ch, &self.work);
        // A failed step keeps its logs. Try to avoid leaving a full copy of vk-agent
        // beside them. The disk is useless once the guest stops.
        let _ = remove_files(&self.work, [crate::diskagent::DISK]);
    }
}

/// Boot `bundle` and hold it until the guest powers off or the run is stopped.
pub async fn run(
    args: &RunArgs,
    cfg: &crate::config::Config,
    work: &Path,
    bundle: Bundle,
) -> Result<()> {
    refuse_unsupported(args)?;
    check_tap(&bundle.manifest, args.tap.as_ref()).context("--tap-ip")?;
    crate::run::check_taps(cfg, args.tap.as_ref(), args.net, &[], None)?;
    crate::bundle::build::windows::warn_evaluation(&bundle.dir, &bundle.dir.display().to_string());
    let firmware = bundle.manifest.firmware.image()?;
    let restore = bundle.manifest.snapshot.is_some();
    let guest_ip = if args.net {
        Some(crate::net::switch_addrs(crate::run::RUN_SUBNET)?.2)
    } else {
        None
    };
    check_restore(
        &bundle.manifest,
        args.cpus,
        args.mem.as_deref(),
        guest_ip,
        args.tap.as_ref(),
    )?;
    let usb = usb_devices(&bundle.manifest, &args.usb)?;
    let cdroms = bundle.open_cdroms()?;
    record_tap(work, args.tap.as_ref())?;
    crate::capture::clear(work)?;
    // A snapshot's memory goes with its disks, variable store and TPM state as they were:
    // never with a previous run's.
    let MachineFiles {
        mut disks,
        // Held until the VMM, which inherits them, is gone too.
        locks: disk_locks,
        // Held until the VM is gone, so no sweep takes what its disks stand on.
        entries,
    } = machine_files(work, &bundle, restore, &ChunkDirs::default())?;
    let vk_agent = bundle.manifest.agent == Agent::VkAgent;
    if vk_agent {
        let network = switch_network(guest_ip, args.tap.is_some())?;
        let agent = args.agent.as_deref();
        disks.push(crate::diskagent::disk(work, agent, network.as_ref())?);
    } else {
        // A stale agent disk in a reused state directory would identify the wrong agent.
        remove_files(work, [crate::diskagent::DISK])?;
    }
    let name = bundle.name();
    let cpus = args.cpus.or(bundle.manifest.cpus).unwrap_or(2);
    let mem = args
        .mem
        .clone()
        .or_else(|| bundle.manifest.mem.clone())
        .unwrap_or_else(|| "4G".to_string());
    let trim = trim_spec(work, &bundle.manifest, args.reclaim, &mem)?;
    let console = work.join(crate::run::CONSOLE_LOG);
    let vsock = work.join("vsock.sock");

    let restore_from = restore.then_some(bundle.dir.as_path());
    let mut spec = guest_spec(
        firmware.as_ref(),
        work,
        &name,
        disks,
        cpus,
        &mem,
        restore_from,
    )?;
    spec.net = tap_net(args.tap.as_ref());
    spec.numa = args.numa.clone();
    machine_spec(&mut spec, work, &bundle.manifest, trim.as_deref());
    spec.usb = usb;
    spec.chunk_dirs = entries.chunk_dirs.clone();
    spec.pass_fds = disk_locks.iter().map(AsRawFd::as_raw_fd).collect();
    apply_display(&mut spec, work, &bundle.manifest, None)?;
    apply_cdroms(&mut spec, &bundle, &cdroms)?;

    // The run answers the terminal's Ctrl-C with the power button ([`hold`]), so its VMM and
    // switch must not take the same SIGINT and die first.
    crate::spawn::isolate_helpers();
    let mut switch = None;
    if args.net {
        // Beside a tap, the switch is no route: Windows DHCPs its port.
        let unrouted: Vec<Ipv4Addr> = guest_ip
            .filter(|_| args.tap.is_some())
            .into_iter()
            .collect();
        let (child, attach) = crate::run::spawn_vm_switch(
            &vsock,
            work,
            crate::run::NET_VSOCK_PORT,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &unrouted,
            None,
            None,
            Some(work.join(crate::run::NET_BYTES)),
            None,
            false,
            None,
            None,
            None,
            crate::prio::Prio::Normal,
        )
        .await?;
        switch = Some(child);
        spec.nics = attach.nics;
    }
    if vk_agent {
        spec.vsock_ports.push(crate::diskagent::vsock_port(work));
    }
    let vmm = crate::vmm::selected();
    let mut ch = match crate::run::spawn_vmm(vmm.as_ref(), &spec, crate::prio::Prio::Normal) {
        Ok(ch) => ch,
        Err(e) => {
            if let Some(child) = switch.take() {
                crate::run::stop_switch(child);
            }
            return Err(e);
        }
    };
    drop(cdroms);
    // `vk reboot` hard-resets a guest without vk-agent, or one whose agent does not answer.
    crate::run::forward_hard_resets(&ch);
    crate::quiet::note!(
        "virtkit: {name}: {} guest {} ({cpus} vCPU, {mem}{}{}); console {}",
        if bundle.manifest.firmware == Firmware::Bios {
            "BIOS"
        } else {
            "UEFI"
        },
        if restore {
            "restored from its snapshot"
        } else {
            "booting"
        },
        guest_ip.map_or(String::new(), |ip| format!(", {ip}")),
        args.tap
            .as_ref()
            .map_or(String::new(), |t| format!(", tap {}", t.tap)),
        console.display()
    );
    if restore {
        set_clock_when_up(work.join(GUEST_AGENT_SOCKET));
    } else if let (false, Some(tap)) = (vk_agent, args.tap.clone()) {
        set_tap_address_when_up(
            "the guest".into(),
            work.to_path_buf(),
            tap,
            Vec::new(),
            ch.id(),
        );
    }
    if let Some(trim) = trim {
        crate::guesttrim::trim_when_up(
            name.clone(),
            work.join(GUEST_AGENT_SOCKET),
            trim,
            args.agent.clone(),
            ch.id(),
        );
    }

    let _registration = crate::vms::register(crate::vms::VmEntry {
        state_dir: crate::run::registry_key(work),
        project_dir: crate::run::project_dir(args),
        pid: std::process::id(),
        pid_start_ticks: crate::vms::own_start_ticks(),
        label: name.clone(),
        // Without vk-agent nothing answers on an exec channel.
        exec_addr: if vk_agent {
            format!(
                "vsock-auto://{}:{}",
                vsock.display(),
                crate::units::VSOCK_PORT
            )
        } else {
            String::new()
        },
        ssh_addr: None,
        atop_log: None,
        created_secs: crate::vms::unix_now(),
        vmm: Some(vmm.name().to_string()),
        vmm_pid: Some(ch.id()),
        cpus: Some(cpus),
        mem: Some(mem.clone()),
        nested: Some(false),
        guest_ip,
        stale_recipe: None,
        services: Vec::new(),
        guest_agent: Some(work.join(GUEST_AGENT_SOCKET)),
        bundle: Some(bundle.dir.clone()),
        control: Some(crate::vmm::vm_control_socket(work)),
        created_by: Some(crate::version::own_version()),
    });

    // An installer booted from CD does not run the agent of the system on the disk.
    let agent =
        (vk_agent && bundle.manifest.boot == Boot::Disk).then(|| crate::diskagent::addr(work));
    let result = hold(&mut ch, &console, agent.as_ref(), args).await;
    crate::capture::drop_abandoned(work);
    let mut ended = None;
    // On a vk-agent guest, skip graceful shutdown if `hold` fails, including on boot timeout.
    if (result.is_ok() || !vk_agent) && ch.try_wait().ok().flatten().is_none() {
        // Stopped: the power button, then its agent's shutdown; the VM ended ([`force_off`]) once
        // `bundle::service::STOP_GRACE` (the grace a Windows compose service gets) runs out or on a
        // second Ctrl-C. Either way the VM still has QUIT_GRACE to flush its disks, which a third
        // Ctrl-C does not shorten. A domain controller takes most of a minute to shut down.
        tokio::select! {
            off = power_off(&mut ch, work, crate::bundle::service::STOP_GRACE) => match off {
                Some(after) => {
                    crate::quiet::note!(
                        "virtkit: guest powered off ({after:.0?} after the power button)"
                    )
                }
                None => {
                    let why = still_up(crate::bundle::service::STOP_GRACE);
                    eprintln!("virtkit: {why}; ending the VM");
                    ended = Some(why);
                }
            },
            _ = tokio::signal::ctrl_c() => {
                eprintln!("virtkit: Ctrl-C again; ending the VM");
                ended = Some("Ctrl-C ended the VM".to_string());
            }
        }
    }
    force_off(&mut ch, work).await;
    let off = match (&result, ended) {
        (Err(e), _) => Err(anyhow::anyhow!("{e:#}")),
        (Ok(()), Some(why)) => Err(anyhow::anyhow!(why)),
        (Ok(()), None) => powered_off(&mut ch, &console),
    };
    crate::capture::answer(work, &bundle, cpus, &mem, off);
    if let Some(child) = switch.take() {
        crate::run::stop_switch(child);
    }
    result
}

/// Check that the VMM `ch`, which vk did not end, exited as it does when its guest powers
/// off, and that the host wrote the guest's disks. `console` is the guest's serial log.
pub fn powered_off(ch: &mut Child, console: &Path) -> Result<()> {
    let status = ch.wait().context("waiting for the VMM")?;
    // First: a disk that failed its last flush fails the exit too.
    check_disks(console)?;
    if !status.success() {
        bail!("the guest did not power off cleanly: the VMM ended with {status}");
    }
    Ok(())
}

/// Whether the VMM `ch` exits by `deadline`. An unreadable status is taken as alive: the
/// deadline bounds the wait.
async fn exited_by(ch: &mut Child, deadline: Instant) -> bool {
    loop {
        if ch.try_wait().ok().flatten().is_some() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Set the guest's clock through qemu-ga `socket` to the host's once its agent answers, on a
/// separate thread: a restored guest resumes at the time its snapshot was taken.
fn set_clock_when_up(socket: PathBuf) {
    let set = move || -> Result<()> {
        set_clock(&mut crate::qga::Client::connect(
            &socket,
            Duration::from_secs(60),
        )?)
    };
    let _ = std::thread::Builder::new()
        .name("vk-set-clock".into())
        .spawn(move || match set() {
            Ok(()) => crate::quiet::note!("virtkit: guest clock set to the host's"),
            Err(e) => eprintln!(
                "virtkit: warning: the restored guest's clock is not set, so Kerberos may fail \
                 until it is: {e:#}"
            ),
        });
}

/// Configure the tap address of the guest `label` booting in run directory `work` under VMM
/// `vmm`, and pin `hosts` (name, ip) in it, on a separate thread ([`set_tap_address`]). A
/// restored guest needs no configuration: its snapshot was taken on the same tap, already
/// configured.
pub(crate) fn set_tap_address_when_up(
    label: String,
    work: PathBuf,
    tap: TapNet,
    hosts: Vec<(String, String)>,
    vmm: u32,
) {
    let _ = std::thread::Builder::new()
        .name("vk-tap-address".into())
        .spawn(move || {
            match set_tap_address(&label, &work, &tap, &hosts, &mut || {
                crate::spawn::pid_alive(vmm)
            }) {
                Ok(true) => crate::quiet::note!("virtkit: {label}: its tap address is set"),
                Ok(false) => {}
                Err(e) => {
                    eprintln!("virtkit: warning: {label}: its tap address is not set: {e:#}")
                }
            }
        });
}

/// Configure the tap and `hosts` in `work` once Windows starts ([`wait_started`]).
/// Until then the static address is unavailable. `running` tracks whether `label` is up.
/// On DHCP, only Windows needs a previous static address cleared. Return `Ok(false)`
/// unless the agent identifies Windows. For a static address, reject a negative OS probe
/// but still try Windows setup if the OS is unknown.
fn set_tap_address(
    label: &str,
    work: &Path,
    tap: &TapNet,
    hosts: &[(String, String)],
    running: &mut dyn FnMut() -> bool,
) -> Result<bool> {
    let socket = work.join(GUEST_AGENT_SOCKET);
    // Allow the full Windows startup timeout. The agent can answer before setup finishes.
    match guest_is_windows(&socket, crate::bundle::service::START_TIMEOUT, running) {
        Some(false) if tap.addr.is_some() => {
            bail!("it does not run Windows: set the address in the guest")
        }
        None | Some(false) if tap.addr.is_none() => return Ok(false),
        _ => {}
    }
    let mut ga = wait_started(
        &socket,
        &work.join(crate::run::CONSOLE_LOG),
        crate::bundle::service::START_TIMEOUT,
        label,
        running,
    )?;
    crate::wintap::configure(&mut ga, tap, hosts)?;
    Ok(true)
}

/// Quietly ask the agent at `socket` whether the guest runs Windows. Retry connection
/// failures while the guest is running and time remains. This assumes Windows agents
/// support `guest-get-osinfo`. Return `None` on agent error, guest exit or timeout.
fn guest_is_windows(
    socket: &Path,
    timeout: Duration,
    running: &mut dyn FnMut() -> bool,
) -> Option<bool> {
    let deadline = Instant::now() + timeout;
    while running() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        let slice = |left: Duration| left.min(Duration::from_secs(10));
        let answer = crate::qga::Client::connect(socket, slice(left)).and_then(|mut ga| {
            let left = deadline.saturating_duration_since(Instant::now());
            ga.call("guest-get-osinfo", None, slice(left))
        });
        match answer {
            Ok(info) => return Some(crate::qga::osinfo_is_windows(&info)),
            Err(e) if e.downcast_ref::<crate::qga::AgentError>().is_some() => return None,
            Err(_) => std::thread::sleep(Duration::from_secs(2)),
        }
    }
    None
}

/// Set the clock of the guest behind `ga` to the host's.
pub fn set_clock(ga: &mut crate::qga::Client) -> Result<()> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos() as u64;
    ga.call(
        "guest-set-time",
        Some(serde_json::json!({ "time": now })),
        crate::qga::DEFAULT_TIMEOUT,
    )?;
    Ok(())
}

/// Configure `guest_ip` if the guest has a switch port. Omit the gateway with a `tap`.
fn switch_network(
    guest_ip: Option<Ipv4Addr>,
    tap: bool,
) -> Result<Option<crate::diskagent::Network>> {
    let Some(addr) = guest_ip else {
        return Ok(None);
    };
    let (gateway, prefix, _) = crate::net::switch_addrs(crate::run::RUN_SUBNET)?;
    Ok(Some(crate::diskagent::Network {
        addr,
        prefix,
        gateway: (!tap).then_some(gateway),
    }))
}

/// Whether vk-agent answers at `agent`; true of a guest without it.
async fn answers(agent: Option<&vk_core::addr::SocketAddr>) -> bool {
    use vk_core::status::{BOOT_PROBE_BUDGET, get_status_within};
    match agent {
        Some(addr) => get_status_within(addr, BOOT_PROBE_BUDGET).await.is_ok(),
        None => true,
    }
}

/// Wait for the VMM to exit or the run to be stopped. A VMM gone within [`BOOT_SETTLE`] is a
/// failed boot. A detached run returns the terminal after that interval and, for guests
/// running vk-agent, once `agent` answers. Missing the agent's boot deadline fails the boot.
async fn hold(
    ch: &mut Child,
    console: &Path,
    agent: Option<&vk_core::addr::SocketAddr>,
    args: &crate::run::RunArgs,
) -> Result<()> {
    let spawned = Instant::now();
    let mut ready = false;
    // Handle foreground Ctrl-C too: isolated helpers leave it to this process alone.
    // The default would end the run immediately, skipping the wait for power-off.
    let stop = async {
        tokio::select! {
            _ = crate::shutdown::terminate_signal() => {}
            _ = tokio::signal::ctrl_c() => {}
            _ = crate::shutdown::output_closed() => {}
        }
    };
    tokio::pin!(stop);
    loop {
        if let Some(status) = ch.try_wait().context("waiting for the VMM")? {
            if !ready {
                bail!("{}", crate::run::boot_failure(console, status));
            }
            if !status.success() {
                bail!("{}", crate::run::vmm_failure(console, status));
            }
            crate::quiet::note!("virtkit: guest powered off");
            return Ok(());
        }
        if !ready && spawned.elapsed() >= BOOT_SETTLE && answers(agent).await {
            ready = true;
            crate::run::publish_remembered(args);
            crate::detach::signal_ready(args.detach_log.as_deref())?;
        }
        if !ready && agent.is_some() && spawned.elapsed().as_secs() >= args.boot_timeout_secs {
            bail!(
                "vk-agent did not answer within {}s\n{}",
                args.boot_timeout_secs,
                crate::run::tail(console, 20)
            );
        }
        tokio::select! {
            () = &mut stop => {
                crate::quiet::note!("virtkit: stopping ... (ACPI power button)");
                return Ok(());
            }
            () = tokio::time::sleep(Duration::from_millis(200)) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only a VMM that ends by itself, well, with no disk error in its log, leaves disks to
    /// capture.
    #[test]
    fn a_failed_vmm_or_disk_write_is_no_clean_power_off() {
        let work = Scratch::new("powered-off");
        let console = work.path().join(crate::run::CONSOLE_LOG);
        let off = |script: &str, log: &str| {
            std::fs::write(console.with_extension("vmm.log"), log).unwrap();
            let mut ch = std::process::Command::new("sh")
                .args(["-c", script])
                .spawn()
                .unwrap();
            powered_off(&mut ch, &console).map_err(|e| format!("{e:#}"))
        };
        off("exit 0", "").unwrap();
        let lost = "[x ERROR devices::virtio::block] write failed: No space left on device";
        for (script, log, why) in [
            ("exit 0", lost, "failed disk requests"),
            // The last flush failed.
            ("exit 1", "", "did not power off cleanly"),
            ("kill -9 $$", "", "did not power off cleanly"),
        ] {
            let e = off(script, log).unwrap_err();
            assert!(e.contains(why), "{e}");
        }
    }

    /// Probe a mock agent that drops the first `drops` OS queries to simulate startup,
    /// then replies with `osinfo` or rejects the command if `osinfo` is `None`. Return the
    /// verdict and how many OS queries the agent saw.
    fn agent_says_windows(
        name: &str,
        drops: usize,
        osinfo: Option<serde_json::Value>,
    ) -> (Option<bool>, usize) {
        use crate::qga::testutil::{HANG_UP, agent_socket, synced};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let work = Scratch::new(name);
        let socket = work.path().join(GUEST_AGENT_SOCKET);
        let asked = Arc::new(AtomicUsize::new(0));
        let seen = asked.clone();
        agent_socket(&socket, move |request| match request["execute"].as_str() {
            Some("guest-sync-delimited") => synced(request),
            _ if seen.fetch_add(1, Ordering::SeqCst) < drops => HANG_UP.to_vec(),
            _ => match &osinfo {
                Some(info) => format!("{}\n", serde_json::json!({ "return": info })),
                None => {
                    "{\"error\": {\"class\": \"CommandNotFound\", \"desc\": \"no\"}}\n".to_string()
                }
            }
            .into_bytes(),
        });
        let windows = guest_is_windows(&socket, Duration::from_secs(30), &mut || true);
        (windows, asked.load(Ordering::SeqCst))
    }

    #[test]
    fn a_vmm_that_did_not_end_by_itself_is_no_clean_shutdown() {
        let work = std::env::temp_dir().join(format!("vk-uefi-shutdown-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&work);
        std::fs::create_dir_all(&work).unwrap();
        let shutdown = |script: &str| {
            let mut ch = std::process::Command::new("sh")
                .args(["-c", script])
                .spawn()
                .unwrap();
            ch.wait().unwrap();
            let work = work.clone();
            Guest {
                ch,
                work,
                boots_once: false,
                _firmware: None,
            }
            .shutdown()
        };
        shutdown("exit 0").unwrap();
        // An OOM kill can leave no log entry.
        for script in ["kill -9 $$", "exit 1"] {
            let err = shutdown(script).unwrap_err().to_string();
            assert!(err.contains("did not shut down cleanly"), "{err}");
        }
        let _ = std::fs::remove_dir_all(&work);
    }

    /// Keep the logs for diagnosing failed steps.
    #[test]
    fn a_guest_that_ends_leaves_its_logs_without_the_agent_disk() {
        let work = crate::testtmp::Scratch::dir("uefi-agent-disk");
        std::fs::write(work.join(crate::diskagent::DISK), "").unwrap();
        std::fs::write(work.join(crate::run::CONSOLE_LOG), "").unwrap();
        let mut ch = std::process::Command::new("true").spawn().unwrap();
        ch.wait().unwrap();
        drop(Guest {
            ch,
            work: work.to_path_buf(),
            boots_once: false,
            _firmware: None,
        });
        assert!(!work.join(crate::diskagent::DISK).exists());
        assert!(work.join(crate::run::CONSOLE_LOG).exists());
    }

    /// A reset ends a guest that boots once. An interrupted restart during Windows Setup
    /// must never count as a completed install.
    #[test]
    fn a_reset_is_a_power_off_only_of_a_guest_that_boots_once() {
        let work = crate::testtmp::Scratch::dir("uefi-wait-poweroff");
        let wait = |code: i32, boots_once: bool| {
            let mut ch = std::process::Command::new("sh")
                .args(["-c", &format!("exit {code}")])
                .spawn()
                .unwrap();
            ch.wait().unwrap();
            Guest {
                ch,
                work: work.to_path_buf(),
                boots_once,
                _firmware: None,
            }
            .wait_poweroff(Duration::ZERO)
        };
        let reset = crate::libkrun_sys::GUEST_RESET;
        assert_eq!(reset, 154);
        assert!(wait(0, false).unwrap() && wait(0, true).unwrap());
        assert!(wait(reset, true).unwrap());
        assert!(wait(reset, false).is_err());
        assert!(wait(1, true).is_err());
    }

    #[test]
    fn a_failed_disk_request_is_found_in_the_vmm_log() {
        let failed = "[2026-12-22T20:50:07Z ERROR krun_devices::virtio::block::worker] error \
                      processing request: WritingToDescriptor(No space left on device)";
        let benign = "[2026-12-22T20:50:07Z ERROR krun_devices::virtio::block::worker] \
                      unsupported request: UnknownRequest\n\
                      [2026-12-22T20:50:07Z ERROR krun_devices::virtio::block::worker] error \
                      processing request: Discarding(Os { code: 95 })\n\
                      [2026-12-22T20:50:07Z WARN krun_devices::virtio::block::device] Disk size\n\
                      virtkit: the guest is still up 70s after the power button; ending the VM";
        assert_eq!(disk_error(benign), None);
        assert_eq!(disk_error(&format!("{benign}\n{failed}\n")), Some(failed));
    }

    #[test]
    fn the_guest_agent_says_whether_it_is_windows() {
        let windows = serde_json::json!({"id": "mswindows"});
        assert_eq!(
            agent_says_windows("osinfo-windows", 0, Some(windows.clone())),
            (Some(true), 1)
        );
        // Retry a lost connection, once.
        assert_eq!(
            agent_says_windows("osinfo-retried", 1, Some(windows)),
            (Some(true), 2)
        );
        let linux = serde_json::json!({"id": "haos"});
        assert_eq!(
            agent_says_windows("osinfo-linux", 0, Some(linux)),
            (Some(false), 1)
        );
        // Stop at once if the agent rejects the query: it is asked only once.
        assert_eq!(agent_says_windows("osinfo-refused", 0, None), (None, 1));
        // Without an agent, give up as soon as the guest exits, without trying it.
        let work = Scratch::new("osinfo-none");
        let socket = work.path().join(GUEST_AGENT_SOCKET);
        let mut checks = 0;
        let gone = guest_is_windows(&socket, Duration::from_secs(30), &mut || {
            checks += 1;
            false
        });
        assert_eq!(gone, None);
        assert_eq!(checks, 1);
    }

    /// A fresh scratch directory for one test, removed when dropped.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Scratch {
            let dir = std::env::temp_dir().join(format!("vk-uefi-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Scratch(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn manifest(json: &str) -> serde_json::Result<Manifest> {
        serde_json::from_str(json)
    }

    #[test]
    fn a_snapshot_manifest_records_the_address_and_refuses_unknown_fields() {
        let m = manifest(
            r#"{"firmware": "uefi", "disks": ["d"], "snapshot": {"addr": "192.168.127.2"}}"#,
        )
        .unwrap();
        assert_eq!(
            m.snapshot,
            Some(SnapshotInfo {
                addr: Some(Ipv4Addr::new(192, 168, 127, 2)),
                tap: None,
                balloon_sizing: false,
            })
        );
        let m = manifest(r#"{"firmware": "uefi", "disks": ["d"], "snapshot": {"addr": null}}"#)
            .unwrap();
        assert_eq!(
            m.snapshot,
            Some(SnapshotInfo {
                addr: None,
                tap: None,
                balloon_sizing: false,
            })
        );
        assert!(
            manifest(r#"{"firmware": "uefi", "disks": ["d"]}"#)
                .unwrap()
                .snapshot
                .is_none()
        );
        assert!(
            manifest(
                r#"{"firmware": "uefi", "disks": ["d"], "snapshot": {"addr": null, "net": true}}"#
            )
            .is_err()
        );
    }

    #[test]
    fn a_snapshot_restores_only_on_the_network_vcpus_and_memory_it_was_taken_with() {
        let ip = |last| Some(Ipv4Addr::new(192, 168, 127, last));
        let m = manifest(
            r#"{"firmware": "uefi", "cpus": 2, "mem": "4G", "disks": ["d"],
                "snapshot": {"addr": "192.168.127.2"}}"#,
        )
        .unwrap();
        check_restore(&m, None, None, ip(2), None).unwrap();
        check_restore(&m, Some(2), Some("4096M"), ip(2), None).unwrap();
        check_restore(&m, Some(2), Some("4096"), ip(2), None).unwrap();
        let err = |cpus, mem, addr| {
            format!(
                "{:#}",
                check_restore(&m, cpus, mem, addr, None).unwrap_err()
            )
        };
        assert!(err(None, None, None).contains("with --net"));
        assert!(err(None, None, ip(3)).contains("taken at 192.168.127.2, not 192.168.127.3"));
        let resized = "runs only with the 2 vCPUs and 4G of memory";
        assert!(err(Some(4), None, ip(2)).contains(resized));
        assert!(err(None, Some("2G"), ip(2)).contains(resized));
        let offline = manifest(
            r#"{"firmware": "uefi", "cpus": 2, "mem": "4G", "disks": ["d"],
                "snapshot": {"addr": null}}"#,
        )
        .unwrap();
        check_restore(&offline, None, None, None, None).unwrap();
        let err = check_restore(&offline, None, None, ip(2), None).unwrap_err();
        assert!(format!("{err:#}").contains("without --net"));
        // A bundle that is not a snapshot boots with anything.
        let boot = manifest(r#"{"firmware": "uefi", "disks": ["d"]}"#).unwrap();
        check_restore(&boot, Some(8), Some("1G"), None, None).unwrap();
    }

    #[test]
    fn a_snapshot_restores_only_on_the_tap_it_was_taken_with() {
        let gw = Some(Ipv4Addr::new(192, 168, 77, 1));
        let dns = [Ipv4Addr::new(192, 168, 77, 1)];
        let tap = |name, ip| TapNet::new(name, Some("52:54:00:00:00:01"), ip, gw, &dns).unwrap();
        let taken = tap("vktap0", Some("192.168.77.10/24"));
        // Recorded in the run directory at boot, where a snapshot reads it.
        let work = Scratch::new("tap-spec");
        assert_eq!(recorded_tap(work.path()).unwrap(), None);
        record_tap(work.path(), Some(&taken)).unwrap();
        assert_eq!(recorded_tap(work.path()).unwrap().as_ref(), Some(&taken));
        let json = serde_json::json!({
            "firmware": "uefi", "disks": ["d"],
            "snapshot": { "addr": null, "tap": taken },
        });
        let m = manifest(&json.to_string()).unwrap();
        check_restore(&m, None, None, None, Some(&taken)).unwrap();
        let err = |tap: Option<&TapNet>| {
            format!(
                "{:#}",
                check_restore(&m, None, None, None, tap).unwrap_err()
            )
        };
        assert!(err(None).contains("taken on tap vktap0 (52:54:00:00:00:01, 192.168.77.10/24)"));
        let moved = tap("vktap0", Some("192.168.77.11/24"));
        assert!(err(Some(&moved)).contains("run it the same way"));
        assert!(err(Some(&tap("vktap1", Some("192.168.77.10/24")))).contains("the same way"));
        // A snapshot without one restores without one, and its manifest says nothing of it.
        record_tap(work.path(), None).unwrap();
        assert_eq!(recorded_tap(work.path()).unwrap(), None);
        let none = SnapshotInfo {
            addr: None,
            tap: None,
            balloon_sizing: false,
        };
        assert_eq!(serde_json::to_string(&none).unwrap(), r#"{"addr":null}"#);
        let m = manifest(r#"{"firmware": "uefi", "disks": ["d"], "snapshot": {"addr": null}}"#)
            .unwrap();
        let err = check_restore(&m, None, None, None, Some(&taken)).unwrap_err();
        assert!(format!("{err:#}").contains("without a tap"));
    }

    #[test]
    fn the_tap_address_is_not_waited_for_once_the_guest_is_gone() {
        let work = Scratch::new("tap-gone");
        let mac = Some("52:54:00:00:00:01");
        // For a static address, report an error if the guest exits before Windows starts.
        let router = Ipv4Addr::new(192, 168, 77, 1);
        let ip = Some("192.168.77.10/24");
        let fixed = TapNet::new("vktap0", mac, ip, Some(router), &[router]).unwrap();
        let err =
            set_tap_address("the guest", work.path(), &fixed, &[], &mut || false).unwrap_err();
        assert!(err.to_string().contains("powered off"), "{err:#}");
        // Another guest is not sent Windows' commands.
        crate::qga::testutil::agent_socket(&work.path().join(GUEST_AGENT_SOCKET), |request| {
            match request["execute"].as_str() {
                Some("guest-get-osinfo") => b"{\"return\": {\"id\": \"haos\"}}\n".to_vec(),
                _ => crate::qga::testutil::synced(request),
            }
        });
        let err = set_tap_address("the guest", work.path(), &fixed, &[], &mut || true).unwrap_err();
        assert!(err.to_string().contains("does not run Windows"), "{err:#}");
        // On DHCP, skip configuration unless the agent reports Windows.
        let dhcp = TapNet::new("vktap0", mac, None, None, &[]).unwrap();
        assert!(!set_tap_address("the guest", work.path(), &dhcp, &[], &mut || false).unwrap());
    }

    #[test]
    fn a_guest_on_a_tap_gets_it_as_its_first_nic() {
        assert!(matches!(tap_net(None), Net::None));
        let tap = TapNet::new("vktap0", Some("52:54:00:00:00:01"), None, None, &[]).unwrap();
        let Net::Tap { tap, mac } = tap_net(Some(&tap)) else {
            panic!("a tap guest's first NIC is its tap");
        };
        assert_eq!(
            (tap.as_str(), mac.as_str()),
            ("vktap0", "52:54:00:00:00:01")
        );
    }

    #[test]
    fn a_directory_with_vm_json_is_a_bundle_and_anything_else_is_not() {
        let tmp = Scratch::new("detect");
        let dir = tmp.path().join("ws2025");
        std::fs::create_dir(&dir).unwrap();
        assert!(Bundle::detect(dir.to_str().unwrap()).unwrap().is_none());
        assert!(Bundle::detect("alpine:3.20").unwrap().is_none());
        assert!(Bundle::detect("").unwrap().is_none());

        std::fs::write(
            dir.join(MANIFEST),
            r#"{"firmware": "uefi", "cpus": 4, "mem": "6G", "disks": ["disk.qcow2"]}"#,
        )
        .unwrap();
        let bundle = Bundle::detect(dir.to_str().unwrap()).unwrap().unwrap();
        assert_eq!(bundle.manifest.firmware, Firmware::Uefi);
        assert_eq!(bundle.manifest.cpus, Some(4));
        assert_eq!(bundle.manifest.mem.as_deref(), Some("6G"));
        assert_eq!(bundle.name(), "ws2025");
        assert!(bundle.disks().is_err(), "the named disk does not exist");
        std::fs::write(dir.join("disk.qcow2"), b"").unwrap();
        assert_eq!(bundle.disks().unwrap(), vec![bundle.dir.join("disk.qcow2")]);
    }

    /// A variable store of the right length, every byte `b`.
    fn store(b: u8) -> Vec<u8> {
        vec![b; UEFI_VARS_LEN as usize]
    }

    /// A bundle in `tmp/img` of the manifest `json`, with a 1 MiB disk `d` and the variable
    /// store `vars.fd` of `b`s.
    fn vars_bundle(tmp: &Scratch, json: &str) -> Bundle {
        let dir = tmp.path().join("img");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(tmp.path().join("run")).unwrap();
        std::fs::write(dir.join(MANIFEST), json).unwrap();
        std::fs::write(dir.join("d"), vec![0u8; 1 << 20]).unwrap();
        std::fs::write(dir.join("vars.fd"), store(b'b')).unwrap();
        Bundle::detect(dir.to_str().unwrap()).unwrap().unwrap()
    }

    #[test]
    fn a_machine_starts_from_a_copy_of_its_bundles_variable_store_and_keeps_its_own() {
        let tmp = Scratch::new("vars");
        let bundle = vars_bundle(
            &tmp,
            r#"{"firmware": "uefi", "disks": ["d"], "uefi_vars": "vars.fd"}"#,
        );
        let work = tmp.path().join("run");
        assert!(!bundle.manifest.secure_boot);
        seed_uefi_vars(&work, &bundle).unwrap();
        assert_eq!(std::fs::read(work.join(UEFI_VARS)).unwrap(), store(b'b'));
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(work.join(UEFI_VARS))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // The machine's own store, once it has one, is never replaced; the bundle's is never
        // written.
        std::fs::write(work.join(UEFI_VARS), store(b'm')).unwrap();
        seed_uefi_vars(&work, &bundle).unwrap();
        seed_secure_boot(&work).unwrap();
        assert_eq!(std::fs::read(work.join(UEFI_VARS)).unwrap(), store(b'm'));
        assert_eq!(
            std::fs::read(bundle.dir.join("vars.fd")).unwrap(),
            store(b'b')
        );
    }

    /// A machine's files hold the entries of the host's Windows cache its disks stand on: no
    /// sweep takes them, however idle, until they are dropped.
    #[test]
    fn a_machine_holds_the_cached_layers_it_stands_on() {
        // A child another test forks meanwhile would hold them too.
        if crate::testutil::rerun_alone(
            "uefi::tests::a_machine_holds_the_cached_layers_it_stands_on",
        ) {
            return;
        }
        let homes = crate::testutil::Homes::new("machine-layers");
        let layer = homes
            .dir()
            .join("XDG_CACHE_HOME/virtkit/windows/layers")
            .join("a".repeat(64));
        let disk = layer.join("disk.qcow2");
        for (n, (persistent, linked)) in [(false, false), (true, false), (false, true)]
            .into_iter()
            .enumerate()
        {
            std::fs::create_dir_all(&layer).unwrap();
            // Dated, as a sweep leaves an undated entry once.
            drop(crate::bundle::cache::reference(&layer).unwrap());
            let tmp = Scratch::new(&format!("machine-layers-{n}"));
            let raw = tmp.path().join("raw");
            std::fs::write(&raw, vec![0u8; 1 << 20]).unwrap();
            crate::qcow2::create_overlay(&disk, &raw).unwrap();
            let bundle = vars_bundle(
                &tmp,
                &format!(r#"{{"firmware": "uefi", "disks": ["d"], "persistent": {persistent}}}"#),
            );
            let of_bundle = bundle.dir.join("d");
            std::fs::remove_file(&of_bundle).unwrap();
            match linked {
                true => std::os::unix::fs::symlink(&disk, &of_bundle).unwrap(),
                false => crate::qcow2::create_overlay(&of_bundle, &disk).unwrap(),
            }
            let files = machine_files(
                &tmp.path().join("run"),
                &bundle,
                false,
                &ChunkDirs::default(),
            )
            .unwrap();
            let sweep = || {
                crate::bundle::cache::gc_all(
                    &crate::run::located_windows_cache().unwrap(),
                    Duration::ZERO,
                )
            };
            sweep();
            assert!(
                disk.exists(),
                "held: persistent={persistent} linked={linked}"
            );
            drop(files);
            sweep();
            assert!(!layer.exists());
        }
    }

    /// A bundle's own disk is what its header says, whatever its name.
    #[test]
    fn a_disk_named_as_a_view_is_attached_as_what_it_is() {
        let tmp = Scratch::new("named-as-a-view");
        let bundle = vars_bundle(
            &tmp,
            r#"{"firmware": "uefi", "disks": ["d", "data.vk_ro_img"], "persistent": true}"#,
        );
        std::fs::write(bundle.dir.join("data.vk_ro_img"), vec![0u8; 1 << 20]).unwrap();
        let work = tmp.path().join("run");
        let files = machine_files(&work, &bundle, false, &ChunkDirs::default()).unwrap();
        assert_eq!(files.disks.len(), 2);
        assert!(files.entries.chunk_dirs.is_empty());
    }

    /// A machine over a pulled layer reads its chunks from the directory its caller held, or
    /// else the one there when it was prepared, whatever has its path since: at each of its
    /// boots, and when a kept overlay is merged into a persistent disk.
    #[test]
    fn a_machine_keeps_the_chunk_directories_it_was_prepared_with() {
        let tmp = Scratch::new("machine-chunks");
        let (cache, away) = (tmp.path().join("chunks"), tmp.path().join("away"));
        let digest = [0xab; 32];
        let fill = |byte: u8| {
            std::fs::create_dir(&cache).unwrap();
            let name = cache.join(vk_ro_img::hex(&digest));
            std::fs::write(name, vec![byte; 64 << 10]).unwrap();
        };
        fill(b'o');
        let view = tmp.path().join("disk.vk_ro_img");
        let chunk = crate::registry::LazyChunk {
            offset: 0,
            length: 64 << 10,
            codec: crate::registry::VK_RO_IMG_CODEC_RAW,
            digest,
        };
        let layout = vk_disk::vk_ro_img::VK_RO_IMG_LAYOUT_FLAT;
        crate::registry::write_vk_ro_img(&view, 1 << 20, layout, &cache, &[chunk]).unwrap();
        let bundle = |persistent: bool| {
            let bundle = vars_bundle(
                &tmp,
                &format!(r#"{{"firmware": "uefi", "disks": ["d"], "persistent": {persistent}}}"#),
            );
            let _ = std::fs::remove_file(bundle.dir.join("d"));
            crate::qcow2::create_overlay(&bundle.dir.join("d"), &view).unwrap();
            bundle
        };
        let work = tmp.path().join("run");
        let none = ChunkDirs::default();
        let first = machine_files(&work, &bundle(false), false, &none).unwrap();
        std::fs::rename(&cache, &away).unwrap();
        fill(b'x');
        let held = |files: &MachineFiles| {
            let dir = files.entries.chunk_dirs.get(&view).unwrap();
            assert!(dir.same(&vk_fs::Dir::open(&away).unwrap()).unwrap());
        };
        held(&first);
        // The overlay kept from that run is merged into the bundle's disk.
        let bundle = bundle(true);
        let dirs = first.entries.chunk_dirs.clone();
        drop(first);
        let again = machine_files(&work, &bundle, false, &dirs).unwrap();
        held(&again);
        let mut merged = crate::qcow2::Qcow2::open(&bundle.dir.join("d")).unwrap();
        assert_eq!(merged.backing_path(), None);
        let mut read = vec![0; 1 << 20];
        merged.read_at(0, &mut read).unwrap();
        assert!(read[..64 << 10].iter().all(|b| *b == b'o'));
        assert!(read[64 << 10..].iter().all(|b| *b == 0));
    }

    /// A machine of a bundle elsewhere starts with parts of the host's Windows cache behind links
    /// that lead nowhere, as to a disk not mounted, or closed to this user. One of a bundle
    /// standing on them says so.
    #[test]
    fn a_machine_needs_no_cache_its_bundle_does_not_stand_on() {
        // The cache's place is the process's.
        if crate::testutil::rerun_alone(
            "uefi::tests::a_machine_needs_no_cache_its_bundle_does_not_stand_on",
        ) {
            return;
        }
        let homes = crate::testutil::Homes::new("machine-unmounted");
        let cache = homes.dir().join("XDG_CACHE_HOME/virtkit/windows");
        let layer = cache.join("layers").join("a".repeat(64));
        std::fs::create_dir_all(&layer).unwrap();
        let tmp = Scratch::new("machine-unmounted");
        let raw = tmp.path().join("raw");
        std::fs::write(&raw, vec![0u8; 1 << 20]).unwrap();
        let disk = layer.join("disk.qcow2");
        crate::qcow2::create_overlay(&disk, &raw).unwrap();
        let bundle = vars_bundle(&tmp, r#"{"firmware": "uefi", "disks": ["d"]}"#);
        let of_bundle = bundle.dir.join("d");
        let start = |work| {
            let work = tmp.path().join(work);
            std::fs::create_dir(&work).unwrap();
            machine_files(&work, &bundle, false, &ChunkDirs::default())
        };
        std::fs::remove_file(&of_bundle).unwrap();
        crate::qcow2::create_overlay(&of_bundle, &disk).unwrap();
        // Root enters it whatever its mode.
        let winiso = cache.join("winiso");
        let mode = |m| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&winiso, std::fs::Permissions::from_mode(m)).unwrap();
        };
        let install = winiso.join("install").join("b".repeat(64));
        std::fs::create_dir_all(&install).unwrap();
        let installed = install.join("disk.qcow2");
        crate::qcow2::create_overlay(&installed, &raw).unwrap();
        std::fs::rename(cache.join("layers"), tmp.path().join("volume")).unwrap();
        for part in ["layers", "registry"] {
            let nowhere = tmp.path().join("not-mounted").join(part);
            std::os::unix::fs::symlink(nowhere, cache.join(part)).unwrap();
        }
        let Err(err) = start("on-it") else {
            panic!("a machine started without the layers it stands on");
        };
        let err = format!("{err:#}");
        assert!(err.contains("layers is a link that leads nowhere"), "{err}");
        std::fs::remove_file(&of_bundle).unwrap();
        crate::qcow2::create_overlay(&of_bundle, &installed).unwrap();
        mode(0);
        let closed = std::fs::metadata(&install).is_err();
        assert_eq!(start("on-a-closed-one").is_err(), closed);
        std::fs::remove_file(&of_bundle).unwrap();
        crate::qcow2::create_overlay(&of_bundle, &raw).unwrap();
        let started = start("elsewhere");
        mode(0o700);
        started.unwrap();
    }

    #[test]
    fn a_fresh_machine_replaces_the_variable_store_its_run_kept() {
        // As a snapshot's restore does: its memory goes with the snapshot's store only.
        let tmp = Scratch::new("vars-fresh");
        let bundle = vars_bundle(
            &tmp,
            r#"{"firmware": "uefi", "disks": ["d"], "uefi_vars": "vars.fd"}"#,
        );
        let work = tmp.path().join("run");
        std::fs::write(work.join(UEFI_VARS), store(b's')).unwrap();
        std::fs::write(work.join(TPM_STATE), "tpm").unwrap();
        machine_files(&work, &bundle, false, &ChunkDirs::default()).unwrap();
        assert_eq!(std::fs::read(work.join(UEFI_VARS)).unwrap(), store(b's'));
        assert!(work.join(TPM_STATE).exists());
        machine_files(&work, &bundle, true, &ChunkDirs::default()).unwrap();
        assert_eq!(std::fs::read(work.join(UEFI_VARS)).unwrap(), store(b'b'));
        // Nor with the run's TPM: a new one, or the snapshot's, which libkrun writes there.
        assert!(!work.join(TPM_STATE).exists());
    }

    #[test]
    fn a_machine_takes_its_manifest_usb_devices_but_a_snapshot_none() {
        let plain = manifest(r#"{"firmware": "uefi", "disks": ["d"]}"#).unwrap();
        assert!(usb_devices(&plain, &[]).unwrap().is_empty());
        // Validate selectors from the manifest before boot.
        let dongle =
            manifest(r#"{"firmware": "uefi", "disks": ["d"], "usb": ["invalid-selector"]}"#);
        let err = usb_devices(&dongle.unwrap(), &[]).unwrap_err();
        assert!(format!("{err:#}").contains("--usb invalid-selector: expected VID:PID"));
        let snapshot =
            manifest(r#"{"firmware": "uefi", "disks": ["d"], "snapshot": {"addr": null}}"#)
                .unwrap();
        assert!(usb_devices(&snapshot, &[]).unwrap().is_empty());
        let err = usb_devices(&snapshot, &["1-2".to_string()]).unwrap_err();
        assert!(format!("{err:#}").contains("restored without USB devices"));
    }

    #[test]
    fn only_a_machine_with_a_balloon_is_trimmed_and_the_runs_policy_goes_first() {
        use vk_core::reclaim::Policy;
        let plain = manifest(r#"{"firmware": "uefi", "disks": ["d"]}"#).unwrap();
        assert!(!plain.balloon);
        let work = vk_testtmp::Scratch::dir("uefi-trim");
        assert_eq!(
            trim_spec(&work, &plain, Some(Policy::Auto), "4G").unwrap(),
            None
        );
        let balloon = manifest(r#"{"firmware": "uefi", "disks": ["d"], "balloon": true}"#).unwrap();
        assert!(balloon.balloon);
        let spec = |m: &Manifest, asked| trim_spec(&work, m, asked, "4G").unwrap();
        assert_eq!(spec(&balloon, None).as_deref(), Some("auto:256"));
        assert_eq!(spec(&balloon, Some(Policy::Off)), None);
        let floor =
            manifest(r#"{"firmware": "uefi", "disks": ["d"], "balloon": true, "reclaim": "1G"}"#)
                .unwrap();
        assert_eq!(spec(&floor, None).as_deref(), Some("1024"));
        assert_eq!(
            spec(&floor, Some(Policy::Auto)).as_deref(),
            Some("auto:256")
        );
        let off =
            manifest(r#"{"firmware": "uefi", "disks": ["d"], "balloon": true, "reclaim": "off"}"#)
                .unwrap();
        assert_eq!(spec(&off, None), None);
        let saved = manifest(r#"{"firmware":"uefi","disks":["d"],"balloon":true,"reclaim":"1G","snapshot":{"addr":null}}"#).unwrap();
        assert_eq!(spec(&saved, None).as_deref(), Some("1024"));
        assert!(trim_policy(&saved, Some(Policy::Off)).is_err());
        assert_eq!(
            std::fs::read_to_string(work.join(RECLAIM_POLICY)).unwrap(),
            "1024M"
        );
        // A policy that does not parse is an error with or without a balloon.
        let bad = manifest(r#"{"firmware": "uefi", "disks": ["d"], "reclaim": "lots"}"#).unwrap();
        let err = trim_spec(&work, &bad, None, "4G").unwrap_err();
        assert!(
            format!("{err:#}").contains("vm.json: \"reclaim\""),
            "{err:#}"
        );
    }

    #[test]
    fn only_a_machine_whose_manifest_asks_for_a_tpm_gets_one() {
        let work = Path::new("/run/x");
        let plain = manifest(r#"{"firmware": "uefi", "disks": ["d"]}"#).unwrap();
        assert_eq!(tpm_state(work, &plain), None);
        let tpm = manifest(r#"{"firmware": "uefi", "disks": ["d"], "tpm": true}"#).unwrap();
        assert_eq!(tpm_state(work, &tpm), Some(work.join(TPM_STATE)));
    }

    #[test]
    fn a_secure_boot_bundle_without_a_store_starts_from_microsofts_keys() {
        let tmp = Scratch::new("vars-secboot");
        let bundle = vars_bundle(
            &tmp,
            r#"{"firmware": "uefi", "disks": ["d"], "secure_boot": true}"#,
        );
        let work = tmp.path().join("run");
        let seeded = seed_uefi_vars(&work, &bundle);
        // The template is vk's own: embedded or installed in a release, absent in a dev build.
        match vars_template(crate::embed::Asset::UefiVarsSecureBoot).unwrap() {
            Some(template) => {
                seeded.unwrap();
                assert_eq!(std::fs::read(work.join(UEFI_VARS)).unwrap(), template);
            }
            None => {
                let err = seeded.unwrap_err();
                assert!(format!("{err:#}").contains("no Secure Boot"), "{err:#}");
                assert!(!work.join(UEFI_VARS).exists());
            }
        }
    }

    #[test]
    fn a_uefi_guest_has_a_variable_store_whether_or_not_vk_carries_a_template() {
        let tmp = Scratch::new("vars-empty");
        let path = uefi_vars(tmp.path()).unwrap();
        check_vars_len(&path).unwrap();
        let image = vk_uefi_vars::edk2::Image::parse(std::fs::read(&path).unwrap()).unwrap();
        assert!(image.variables().unwrap().is_empty());
        // The store vk makes stands in for the firmware build's.
        if let Some(template) = vars_template(crate::embed::Asset::UefiVars).unwrap() {
            assert!(empty_vars() == template, "it differs from CLOUDHV_VARS.fd");
        }
        // One the machine already has is kept.
        std::fs::write(&path, store(b'm')).unwrap();
        uefi_vars(tmp.path()).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), store(b'm'));
    }

    #[test]
    fn a_variable_store_of_another_length_is_refused() {
        let tmp = Scratch::new("vars-len");
        let bundle = vars_bundle(
            &tmp,
            r#"{"firmware": "uefi", "disks": ["d"], "uefi_vars": "vars.fd"}"#,
        );
        let work = tmp.path().join("run");
        std::fs::write(bundle.dir.join("vars.fd"), b"short").unwrap();
        let err = seed_uefi_vars(&work, &bundle).unwrap_err();
        assert!(format!("{err:#}").contains("of 5 bytes"), "{err:#}");
        assert!(!work.join(UEFI_VARS).exists());
        std::fs::write(work.join(UEFI_VARS), b"short").unwrap();
        assert!(check_vars_len(&work.join(UEFI_VARS)).is_err());
        std::fs::write(work.join(UEFI_VARS), store(0)).unwrap();
        check_vars_len(&work.join(UEFI_VARS)).unwrap();
    }

    #[test]
    fn a_manifest_names_only_files_inside_its_bundle() {
        let tmp = Scratch::new("vars-paths");
        let outside = tmp.path().join("outside");
        std::fs::write(&outside, store(0)).unwrap();
        let work = tmp.path().join("run");
        for (json, what) in [
            (
                r#"{"firmware": "uefi", "disks": ["../outside"]}"#,
                "../outside",
            ),
            (
                &format!(
                    r#"{{"firmware": "uefi", "disks": ["{}"]}}"#,
                    outside.display()
                ),
                outside.to_str().unwrap(),
            ),
            (r#"{"firmware": "uefi", "disks": [""]}"#, ""),
        ] {
            let bundle = vars_bundle(&tmp, json);
            let err = bundle.disks().unwrap_err();
            assert!(
                err.to_string().contains("not a path inside the bundle"),
                "{what}: {err}"
            );
        }
        let bundle = vars_bundle(
            &tmp,
            r#"{"firmware": "uefi", "disks": ["./d"], "uefi_vars": "../outside"}"#,
        );
        assert_eq!(bundle.disks().unwrap(), vec![bundle.dir.join("d")]);
        let err = seed_uefi_vars(&work, &bundle).unwrap_err();
        assert!(
            err.to_string().contains("not a path inside the bundle"),
            "{err}"
        );
    }

    /// `vk run` and compose services use the Server 2003 platform from the bundle.
    #[test]
    fn a_bundle_spec_takes_the_machine_its_manifest_names() {
        let tmp = Scratch::new("nt5");
        let m = manifest(r#"{"firmware": "bios", "disks": ["d"], "nt5": true, "balloon": true}"#)
            .unwrap();
        let mut spec = guest_spec(None, tmp.path(), "vm", Vec::new(), 2, "4G", None).unwrap();
        machine_spec(&mut spec, tmp.path(), &m, None);
        assert!(spec.bios_nt5 && spec.balloon && spec.tpm_state.is_none());
    }

    /// The default trims a Linux guest, and leaves the balloon of one that reports no free
    /// pages alone.
    #[test]
    fn a_balloon_is_sized_only_by_an_explicit_reclaim() {
        use vk_core::reclaim::Policy;
        let tmp = Scratch::new("sizing");
        let sized = |more: &str, asked: Option<Policy>| {
            let m = manifest(&format!(
                r#"{{"firmware": "uefi", "disks": ["d"], "balloon": true{more}}}"#
            ))
            .unwrap();
            let trim = trim_spec(tmp.path(), &m, asked, "4G").unwrap();
            let mut spec = guest_spec(None, tmp.path(), "vm", Vec::new(), 2, "4G", None).unwrap();
            machine_spec(&mut spec, tmp.path(), &m, trim.as_deref());
            assert!(spec.balloon);
            assert_eq!(
                tmp.path().join(BALLOON_SIZING).exists(),
                spec.balloon_sizing
            );
            spec.balloon_sizing
        };
        assert!(!sized("", None));
        assert!(sized("", Some(Policy::Auto)));
        assert!(!sized("", Some(Policy::Off)));
        assert!(sized(r#", "reclaim": "auto""#, None));
        assert!(sized(r#", "reclaim": "1G""#, None));
        assert!(!sized(r#", "reclaim": "1G""#, Some(Policy::Off)));
        assert!(!sized(r#", "reclaim": "off""#, None));
        assert!(sized(r#", "reclaim": "off""#, Some(Policy::Floor(512))));
        // A snapshot's `reclaim` may be the default's: only its own record tells.
        let old = r#", "reclaim": "auto", "snapshot": {"addr": null}"#;
        assert!(!sized(old, None));
        assert!(sized(old, Some(Policy::Auto)));
        let on = r#", "reclaim": "auto", "snapshot": {"addr": null, "balloon_sizing": true}"#;
        assert!(sized(on, None));
    }

    #[test]
    fn a_manifest_without_disks_or_with_another_firmware_is_refused() {
        let tmp = Scratch::new("refuse");
        for (body, why) in [
            (
                r#"{"firmware": "uefi", "disks": []}"#,
                "requires at least one disk image",
            ),
            (r#"{"firmware": "efi", "disks": ["d"]}"#, "unknown variant"),
            (
                r#"{"firmware": "uefi", "disks": ["d"], "gpu": true}"#,
                "unknown field",
            ),
            (
                r#"{"firmware": "uefi", "disks": ["d"], "persistent": true,
                    "snapshot": {"addr": null}}"#,
                "not `persistent`",
            ),
            (
                r#"{"firmware": "bios", "disks": ["d"], "tpm": true}"#,
                "selects BIOS firmware",
            ),
            (
                r#"{"firmware": "bios", "disks": ["d"], "uefi_vars": "v"}"#,
                "selects BIOS firmware",
            ),
            (
                r#"{"firmware": "uefi", "disks": ["d"], "nt5": true}"#,
                "`nt5` needs",
            ),
            (
                r#"{"firmware": "bios", "disks": ["d"], "display": true}"#,
                "selects BIOS firmware",
            ),
            // Reject the snapshot before restore removes the previous run's disk overlays,
            // UEFI variable store and TPM state.
            (
                r#"{"firmware": "uefi", "disks": ["d"], "display": true,
                    "snapshot": {"addr": null}}"#,
                "cannot restore a display",
            ),
        ] {
            std::fs::write(tmp.path().join(MANIFEST), body).unwrap();
            let err = Bundle::detect(tmp.path().to_str().unwrap()).unwrap_err();
            assert!(format!("{err:#}").contains(why), "{body}: {err:#}");
        }
    }

    #[test]
    fn a_service_display_replaces_the_bundles() {
        let tmp = Scratch::new("set-display");
        std::fs::write(
            tmp.path().join(MANIFEST),
            r#"{"firmware": "uefi", "disks": ["d"], "display": {"resolution": "1920x1080"}}"#,
        )
        .unwrap();
        let mut bundle = Bundle::open(tmp.path()).unwrap();
        bundle.set_display(Some(DEFAULT_RESOLUTION)).unwrap();
        assert_eq!(bundle.manifest.display, Some(DEFAULT_RESOLUTION));
        bundle.set_display(None).unwrap();
        assert_eq!(bundle.manifest.display, None);
    }

    #[test]
    fn a_display_is_a_boolean_or_a_resolution_that_fits() {
        let display = |json: &str| {
            manifest(&format!(
                r#"{{"firmware": "uefi", "disks": ["d"], "display": {json}}}"#
            ))
            .map(|m| m.display)
        };
        assert_eq!(display("false").unwrap(), None);
        assert_eq!(display("true").unwrap(), Some(DEFAULT_RESOLUTION));
        assert_eq!(display("{}").unwrap(), Some(DEFAULT_RESOLUTION));
        assert_eq!(
            display(r#"{"resolution": "2560x1440"}"#).unwrap(),
            Some(Display {
                width: 2560,
                height: 1440,
                listen: None,
            })
        );
        assert!(
            manifest(r#"{"firmware": "uefi", "disks": ["d"]}"#)
                .unwrap()
                .display
                .is_none()
        );
        for (json, why) in [
            (r#"{"resolution": "1920"}"#, "WIDTHxHEIGHT"),
            (r#"{"resolution": "axb"}"#, "integer pixel dimensions"),
            (r#"{"resolution": "320x200"}"#, "a width from 640"),
            (r#"{"resolution": "4096x2160"}"#, "to 4095"),
            (r#"{"resolution": 1080}"#, "to a string"),
            (r#"{"size": "1920x1080"}"#, "unknown field `size`"),
            ("\"1920x1080\"", "expected true, false"),
        ] {
            let err = display(json).unwrap_err().to_string();
            assert!(err.contains(why), "{json}: {err}");
        }
    }

    #[test]
    fn the_display_resolution_is_ovmf_platform_config_in_the_store() {
        let tmp = Scratch::new("platform-config");
        let vars = tmp.path().join(UEFI_VARS);
        write_vars(&vars, &empty_vars()).unwrap();
        let display = Display {
            width: 1920,
            height: 1080,
            listen: None,
        };
        set_display_resolution(&vars, display).unwrap();
        // PlatformDxe stores 1920 then 1080 in little-endian order with NV + BS + RT.
        // Setting the same value again must leave the store unchanged.
        let holds = |vars: &Path, data: &[u8]| {
            let mut image = vk_uefi_vars::edk2::Image::parse(std::fs::read(vars).unwrap()).unwrap();
            !image
                .set_plain_variable(&OVMF_PLATFORM_CONFIG, PLATFORM_CONFIG, Some(data))
                .unwrap()
        };
        assert!(holds(&vars, &[0x80, 0x07, 0, 0, 0x38, 0x04, 0, 0]));
        // Unchanged: the file is neither replaced nor written again.
        let old = std::time::UNIX_EPOCH + Duration::from_secs(1_000_000);
        std::fs::File::options()
            .write(true)
            .open(&vars)
            .and_then(|file| file.set_modified(old))
            .unwrap();
        set_display_resolution(&vars, display).unwrap();
        assert_eq!(std::fs::metadata(&vars).unwrap().modified().unwrap(), old);
        set_display_resolution(
            &vars,
            Display {
                width: 1280,
                height: 800,
                listen: None,
            },
        )
        .unwrap();
        assert!(holds(&vars, &platform_config(DEFAULT_RESOLUTION)));
        // Reject the symlink and leave the variable store unchanged.
        let link = tmp.path().join("link.fd");
        std::os::unix::fs::symlink(&vars, &link).unwrap();
        set_display_resolution(&link, display).unwrap_err();
        assert!(link.is_symlink());
        assert!(holds(&vars, &platform_config(DEFAULT_RESOLUTION)));
    }

    #[test]
    fn cd_images_and_the_boot_choice_are_checked() {
        let m = manifest(
            r#"{"firmware": "uefi", "disks": ["d"], "cdroms": ["/i/a.iso"], "boot": "cdrom"}"#,
        )
        .unwrap();
        assert_eq!(m.cdroms, [PathBuf::from("/i/a.iso")]);
        assert_eq!(m.boot, Boot::Cdrom);
        assert_eq!(
            manifest(r#"{"firmware": "uefi", "disks": ["d"]}"#)
                .unwrap()
                .boot,
            Boot::Disk
        );
        let tmp = Scratch::new("cdroms");
        for (body, why) in [
            (
                r#"{"firmware": "uefi", "disks": ["d"], "cdroms": ["a", "b", "c"]}"#,
                "at most two paths",
            ),
            (
                r#"{"firmware": "uefi", "disks": ["d"], "boot": "cdrom"}"#,
                "add an ISO image to `cdroms`",
            ),
            // Reject the snapshot before a new run removes the previous run's disks,
            // variable store and TPM state.
            (
                r#"{"firmware": "uefi", "disks": ["d"], "cdroms": ["a"],
                    "snapshot": {"addr": null}}"#,
                "cannot be restored with CD drives",
            ),
            (
                r#"{"firmware": "uefi", "disks": ["d"], "boot": "net"}"#,
                "unknown variant",
            ),
        ] {
            std::fs::write(tmp.path().join(MANIFEST), body).unwrap();
            let err = Bundle::detect(tmp.path().to_str().unwrap()).unwrap_err();
            assert!(format!("{err:#}").contains(why), "{body}: {err:#}");
        }
    }

    #[test]
    fn the_cd_boot_entry_names_the_first_drive_and_boot_next_boots_it_once() {
        let option = cdrom_load_option();
        // LOAD_OPTION_ACTIVE, the device path's length, "CD (vk)" and its NUL in UCS-2.
        assert_eq!(option[..4], [1, 0, 0, 0]);
        let path_len = usize::from(u16::from_le_bytes([option[4], option[5]]));
        let description = 6 + 2 * "CD (vk)".len() + 2;
        let path = &option[description..];
        assert_eq!(path.len(), path_len);
        assert_eq!(
            path,
            [
                2, 1, 12, 0, 0xd0, 0x41, 0x03, 0x0a, 0, 0, 0, 0, // PciRoot(0)
                1, 1, 6, 0, 0, 31, // Pci(0x1F, 0)
                3, 1, 8, 0, 0, 0, 0, 0, // Ata(Primary, Master, 0)
                0x7f, 0xff, 4, 0,
            ]
        );

        let tmp = Scratch::new("cd-boot");
        let vars = tmp.path().join(UEFI_VARS);
        write_vars(&vars, &empty_vars()).unwrap();
        let holds = |name: &str, data: Option<&[u8]>| {
            let mut image =
                vk_uefi_vars::edk2::Image::parse(std::fs::read(&vars).unwrap()).unwrap();
            !image
                .set_plain_variable(&GLOBAL_VARIABLE, name, data)
                .unwrap()
        };
        let edit = |entries: &[(&str, Option<&[u8]>)]| {
            let mut image =
                vk_uefi_vars::edk2::Image::parse(std::fs::read(&vars).unwrap()).unwrap();
            for (name, data) in entries {
                image
                    .set_plain_variable(&GLOBAL_VARIABLE, name, *data)
                    .unwrap();
            }
            write_vars(&vars, image.bytes()).unwrap();
        };
        // A disk boot adds nothing.
        set_cdrom_boot(&vars, false).unwrap();
        assert!(std::fs::read(&vars).unwrap() == empty_vars());
        set_cdrom_boot(&vars, true).unwrap();
        assert!(holds("Boot0F0D", Some(&option)));
        assert!(holds("BootNext", Some(&[0x0d, 0x0f])));
        // A disk boot clears a pending CD boot if the previous start stopped before firmware ran.
        set_cdrom_boot(&vars, false).unwrap();
        assert!(holds("Boot0F0D", Some(&option)));
        assert!(holds("BootNext", None));
        // The guest's own BootNext stays.
        edit(&[("BootNext", Some(&[1, 0]))]);
        set_cdrom_boot(&vars, false).unwrap();
        assert!(holds("BootNext", Some(&[1, 0])));
        // A disk boot preserves the guest's Boot0F0D and the BootNext that selects it.
        write_vars(&vars, &empty_vars()).unwrap();
        edit(&[
            ("Boot0F0D", Some(b"theirs")),
            ("BootNext", Some(&[0x0d, 0x0f])),
        ]);
        set_cdrom_boot(&vars, false).unwrap();
        assert!(holds("BootNext", Some(&[0x0d, 0x0f])));
        set_cdrom_boot(&vars, true).unwrap();
        assert!(holds("Boot0F0D", Some(b"theirs")));
        assert!(holds("Boot0F0E", Some(&option)));
        assert!(holds("BootNext", Some(&[0x0e, 0x0f])));
        // After the guest deletes Boot0F0D, vk still uses its entry at Boot0F0E.
        edit(&[("Boot0F0D", None)]);
        set_cdrom_boot(&vars, true).unwrap();
        assert!(holds("Boot0F0D", None));
        assert!(holds("BootNext", Some(&[0x0e, 0x0f])));
        set_cdrom_boot(&vars, false).unwrap();
        assert!(holds("BootNext", None));
        // When the guest uses every number, a disk boot still works.
        write_vars(&vars, &empty_vars()).unwrap();
        for number in CDROM_BOOT_OPTIONS {
            edit(&[(&format!("Boot{number:04X}"), Some(b"theirs"))]);
        }
        set_cdrom_boot(&vars, false).unwrap();
        let err = format!("{:#}", set_cdrom_boot(&vars, true).unwrap_err());
        assert!(err.contains("Free an entry"), "{err}");
    }

    #[test]
    fn cd_drives_follow_the_firmware_and_the_boot_choice() {
        let tmp = Scratch::new("cd-drives");
        for iso in ["a.iso", "b.iso"] {
            std::fs::write(tmp.path().join(iso), iso).unwrap();
        }
        let attached = |firmware: &str, boot: &str| {
            let json = format!(
                r#"{{"firmware": "{firmware}", "disks": ["d"], "boot": "{boot}",
                    "cdroms": ["a.iso", "{}"]}}"#,
                tmp.path().join("b.iso").display()
            );
            std::fs::write(tmp.path().join(MANIFEST), json).unwrap();
            let bundle = Bundle::open(tmp.path()).unwrap();
            let isos = bundle.open_cdroms().unwrap();
            // Later changes to the path do not reach the guest.
            std::fs::rename(tmp.path().join("a.iso"), tmp.path().join("moved")).unwrap();
            let mut spec = guest_spec(None, tmp.path(), "m", vec![], 1, "1G", None).unwrap();
            spec.bios = firmware == "bios";
            apply_cdroms(&mut spec, &bundle, &isos).unwrap();
            let read = |paths: &[PathBuf]| -> Vec<String> {
                let text = |path| std::fs::read_to_string(path).unwrap();
                paths.iter().map(text).collect()
            };
            let drives = |spec: &VmSpec| (read(&spec.bios_cdroms), read(&spec.cdroms));
            let found = (drives(&spec), drives(&spec.after_reset()));
            std::fs::rename(tmp.path().join("moved"), tmp.path().join("a.iso")).unwrap();
            found
        };
        let both = || vec!["a.iso".to_string(), "b.iso".to_string()];
        let kept = ((vec![], both()), (vec![], both()));
        assert_eq!(attached("bios", "disk"), kept);
        assert_eq!(attached("uefi", "disk"), kept);
        assert_eq!(attached("uefi", "cdrom"), kept);
        // After a BIOS CD boot, reset detaches both drives so the guest can boot from disk.
        assert_eq!(
            attached("bios", "cdrom"),
            ((both(), vec![]), (vec![], vec![]))
        );
    }

    #[test]
    fn a_cd_image_must_be_a_regular_file() {
        let tmp = Scratch::new("cd-files");
        let fifo = std::ffi::CString::new(tmp.path().join("fifo").to_str().unwrap()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        for (iso, why) in [
            ("fifo", "not a regular file"),
            ("missing", "No such file"),
            ("../out", "not a path inside the bundle"),
        ] {
            let json = format!(r#"{{"firmware": "uefi", "disks": ["d"], "cdroms": ["{iso}"]}}"#);
            std::fs::write(tmp.path().join(MANIFEST), json).unwrap();
            let opened = Bundle::open(tmp.path()).unwrap().open_cdroms();
            let err = format!("{:#}", opened.unwrap_err());
            assert!(err.contains(why), "{iso}: {err}");
        }
    }

    #[test]
    fn a_bundle_run_refuses_the_flags_it_cannot_honour() {
        assert!(refuse_unsupported(&RunArgs::default()).is_ok());
        let args = RunArgs {
            command: vec!["true".into()],
            login_env: Some(vk_core::runcfg::LoginEnv::Names(Vec::new())),
            ssh: true,
            audit_egress: true,
            registry_proxy: Some(crate::run::RegistryProxy::Upstream("10.0.2.2:5000".into())),
            inactivity_timeout_secs: Some(60),
            ..Default::default()
        };
        let err = refuse_unsupported(&args).unwrap_err().to_string();
        assert!(
            err.contains(
                "honour a command, --login-env, --ssh, --audit-egress, --registry-proxy, --inactivity-timeout"
            ),
            "{err}"
        );
        // Shared caches are refused as asked for, not as the variables they set.
        let mut args = RunArgs::default();
        crate::run::lend_shared_caches(
            &mut args,
            &["task-cache".into()],
            crate::sharedcache::RUN_SHARED,
            "--env",
        )
        .unwrap();
        let err = refuse_unsupported(&args).unwrap_err().to_string();
        assert!(err.contains("honour --shared-cache"), "{err}");
        assert!(!err.contains("--env"), "{err}");
        args.env.push(("X".into(), "1".into()));
        let err = refuse_unsupported(&args).unwrap_err().to_string();
        assert!(err.contains("--env/--env-file, --shared-cache"), "{err}");
    }

    #[test]
    fn the_generation_id_is_made_once_per_run_directory() {
        let a = Scratch::new("genid-a");
        let b = Scratch::new("genid-b");
        let first = generation_id(a.path()).unwrap();
        assert_eq!(generation_id(a.path()).unwrap(), first);
        assert_ne!(generation_id(b.path()).unwrap(), first);
    }

    #[test]
    fn a_malformed_generation_id_is_an_error_not_replaced() {
        let work = Scratch::new("genid-bad");
        let path = work.path().join(GENERATION_ID);
        std::fs::write(&path, [0u8; 15]).unwrap();
        let err = generation_id(work.path()).unwrap_err();
        assert!(err.to_string().contains("15 bytes"), "{err:#}");
        assert_eq!(std::fs::read(&path).unwrap(), [0u8; 15]);
    }

    #[test]
    fn the_system_uuid_is_a_version_4_uuid_made_once_per_run_directory() {
        let a = Scratch::new("uuid-a");
        let uuid = system_uuid(a.path()).unwrap();
        assert_eq!(system_uuid(a.path()).unwrap(), uuid);
        assert_ne!(uuid, generation_id(a.path()).unwrap());
        assert_eq!(uuid[6] >> 4, 4);
        assert_eq!(uuid[8] >> 6, 0b10);
    }

    #[test]
    fn a_restore_keeps_the_snapshots_system_uuid_in_its_run_directory() {
        let snapshot = Scratch::new("uuid-snap");
        let work = Scratch::new("uuid-work");
        let err = restored_uuid(snapshot.path(), work.path()).unwrap_err();
        assert!(err.to_string().contains("predates system UUIDs"), "{err:#}");
        std::fs::write(snapshot.path().join(SYSTEM_UUID), [7u8; 16]).unwrap();
        system_uuid(work.path()).unwrap();
        assert_eq!(
            restored_uuid(snapshot.path(), work.path()).unwrap(),
            [7u8; 16]
        );
        assert_eq!(system_uuid(work.path()).unwrap(), [7u8; 16]);
    }

    #[test]
    fn overlays_are_made_once_and_reused_over_the_same_disk_only() {
        use std::io::Write;
        let tmp = Scratch::new("overlays");
        let base = tmp.path().join("base.raw");
        std::fs::write(&base, vec![0u8; 1 << 20]).unwrap();
        let work = tmp.path().join("work");
        std::fs::create_dir(&work).unwrap();
        let disks = overlays(std::slice::from_ref(&base), &work, &ChunkDirs::default()).unwrap();
        assert_eq!(disks.len(), 1);
        assert_eq!(disks[0].path, work.join("disk0.qcow2"));
        assert!(!work.join("disk0.qcow2.tmp").exists());
        // A marker past the overlay's metadata stands for the guest's writes: a second run
        // over the same work dir keeps them.
        let marker = b"guest wrote this";
        std::fs::OpenOptions::new()
            .append(true)
            .open(&disks[0].path)
            .unwrap()
            .write_all(marker)
            .unwrap();
        overlays(std::slice::from_ref(&base), &work, &ChunkDirs::default()).unwrap();
        assert!(std::fs::read(&disks[0].path).unwrap().ends_with(marker));

        // Another bundle's disk is refused rather than booted from this one's overlay.
        let other = tmp.path().join("other.raw");
        std::fs::write(&other, vec![0u8; 1 << 20]).unwrap();
        let Err(err) = overlays(std::slice::from_ref(&other), &work, &ChunkDirs::default()) else {
            panic!("an overlay over another disk was reused");
        };
        assert!(format!("{err:#}").contains("another bundle"), "{err:#}");
    }

    /// A machine without its first disks was cut short by a snapshot; one without its last disks
    /// is starting, or its bundle has a new one.
    #[test]
    fn a_missing_disk_before_another_is_not_made_anew() {
        let tmp = Scratch::new("overlays-gap");
        let work = tmp.path().join("work");
        std::fs::create_dir(&work).unwrap();
        let bases = ["a.raw", "b.raw", "c.raw"].map(|name| tmp.path().join(name));
        for base in &bases {
            std::fs::write(base, vec![0u8; 1 << 20]).unwrap();
        }
        overlays(&bases[..2], &work, &ChunkDirs::default()).unwrap();
        overlays(&bases, &work, &ChunkDirs::default()).unwrap();
        for (gone, left) in [("disk0.qcow2", "disk1"), ("disk1.qcow2", "disk2")] {
            std::fs::remove_file(work.join(gone)).unwrap();
            let Err(err) = overlays(&bases, &work, &ChunkDirs::default()) else {
                panic!("made {gone} anew");
            };
            let want = format!("{left}.qcow2 but not disk0.qcow2");
            assert!(format!("{err:#}").contains(&want), "{err:#}");
            assert!(!work.join("disk0.qcow2").exists());
        }
        std::fs::remove_file(work.join("disk2.qcow2")).unwrap();
        assert_eq!(
            overlays(&bases, &work, &ChunkDirs::default())
                .unwrap()
                .len(),
            3
        );
    }

    /// A merge that fails leaves the overlays of the first disks, which the bundle still runs on
    /// once it is not persistent again.
    #[test]
    fn a_failed_merge_leaves_a_machine_to_go_back_to() {
        let tmp = Scratch::new("merge-fails");
        let work = tmp.path().join("work");
        std::fs::create_dir(&work).unwrap();
        let bases = ["a.raw", "b.raw"].map(|name| tmp.path().join(name));
        for base in &bases {
            std::fs::write(base, vec![0u8; 1 << 20]).unwrap();
        }
        overlays(&bases, &work, &ChunkDirs::default()).unwrap();
        // In the way of the first disk's merge.
        let in_the_way = tmp.path().join(".a.raw.merge");
        std::fs::create_dir(&in_the_way).unwrap();
        assert!(persistent_disks(&bases, &work, &ChunkDirs::default()).is_err());
        assert!(work.join("disk0.qcow2").exists() && !work.join("disk1.qcow2").exists());
        overlays(&bases, &work, &ChunkDirs::default()).unwrap();
    }

    #[test]
    fn a_kept_machine_is_its_bundles_alone_which_may_move() {
        let tmp = Scratch::new("machine-kept");
        let bundle = |name: &str| {
            let dir = tmp.path().join(name);
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(
                dir.join(MANIFEST),
                r#"{"firmware": "uefi", "disks": ["d"]}"#,
            )
            .unwrap();
            Bundle::open(&dir).unwrap()
        };
        let (a, b) = (bundle("a"), bundle("b"));
        let work = tmp.path().join("work");
        std::fs::create_dir(&work).unwrap();
        // Nothing is kept yet, whatever a failed start recorded.
        keep_machine(&work, &b).unwrap();
        check_machine(&work, &a).unwrap();
        std::fs::remove_file(work.join(MACHINE)).unwrap();
        // Without a marker, the previous service's disks do not belong to a machine.
        std::fs::write(work.join(DISK0), "").unwrap();
        std::fs::write(work.join("disk2.qcow2"), "").unwrap();
        std::fs::write(work.join(SYSTEM_UUID), "").unwrap();
        assert!(machine_state(&work).is_empty());
        let err = check_machine(&work, &a).unwrap_err();
        assert!(format!("{err:#}").contains("kept none"), "{err:#}");
        std::fs::write(work.join(MACHINE), format!("{}\n", a.dir.display())).unwrap();
        check_machine(&work, &a).unwrap();
        keep_machine(&work, &a).unwrap();
        check_machine(&work, &a).unwrap();
        assert_eq!(
            machine_state(&work),
            [DISK0, "disk2.qcow2", MACHINE, SYSTEM_UUID]
        );
        let err = check_machine(&work, &b).unwrap_err();
        assert!(
            format!("{err:#}").contains("keeps the machine of"),
            "{err:#}"
        );
        // Moved, it is the same bundle; another is still refused, its path gone or not.
        std::fs::rename(&a.dir, tmp.path().join("moved")).unwrap();
        check_machine(&work, &Bundle::open(&tmp.path().join("moved")).unwrap()).unwrap();
        assert!(check_machine(&work, &b).is_err());
    }

    #[test]
    fn a_persistent_bundle_runs_on_its_own_disks_locked_and_never_fresh() {
        // A child another test forks meanwhile would hold a lock on.
        if crate::testutil::rerun_alone(
            "uefi::tests::a_persistent_bundle_runs_on_its_own_disks_locked_and_never_fresh",
        ) {
            return;
        }
        let tmp = Scratch::new("persistent");
        let bundle = vars_bundle(
            &tmp,
            r#"{"firmware": "uefi", "disks": ["d"], "persistent": true}"#,
        );
        let work = tmp.path().join("run");
        let MachineFiles { disks, locks, .. } =
            machine_files(&work, &bundle, false, &ChunkDirs::default()).unwrap();
        assert_eq!(disks.len(), 1);
        assert_eq!(disks[0].path, bundle.dir.join("d"));
        assert!(disks[0].format == crate::vmm::DiskFormat::Raw);
        assert!(!disks[0].readonly);
        assert!(!work.join("disk0.qcow2").exists());
        assert!(work.join(PERSISTENT).exists());

        // No second run while the first holds its disks, from any run directory.
        let other = tmp.path().join("other");
        std::fs::create_dir(&other).unwrap();
        let Err(err) = machine_files(&other, &bundle, false, &ChunkDirs::default()) else {
            panic!("machine_files(&other, &bundle, false, &ChunkDirs::default()) went through");
        };
        assert!(format!("{err:#}").contains("in use"), "{err:#}");
        drop(locks);
        let MachineFiles { locks, .. } =
            machine_files(&other, &bundle, false, &ChunkDirs::default()).unwrap();
        drop(locks);

        let Err(err) = machine_files(&work, &bundle, true, &ChunkDirs::default()) else {
            panic!("machine_files(&work, &bundle, true, &ChunkDirs::default()) went through");
        };
        assert!(
            format!("{err:#}").contains("cannot start a new one"),
            "{err:#}"
        );

        // Made not persistent again, the bundle runs on overlays over the disks as they are.
        std::fs::write(
            bundle.dir.join(MANIFEST),
            r#"{"firmware": "uefi", "disks": ["d"]}"#,
        )
        .unwrap();
        let bundle = Bundle::open(&bundle.dir).unwrap();
        let MachineFiles { disks, locks, .. } =
            machine_files(&work, &bundle, false, &ChunkDirs::default()).unwrap();
        assert_eq!(disks[0].path, work.join("disk0.qcow2"));
        assert!(!work.join(PERSISTENT).exists());
        // Nor do two VMs write one overlay.
        let Err(err) = machine_files(&work, &bundle, false, &ChunkDirs::default()) else {
            panic!("an overlay in use was taken");
        };
        assert!(format!("{err:#}").contains("shutting down"), "{err:#}");
        drop(locks);
        machine_files(&work, &bundle, false, &ChunkDirs::default()).unwrap();
    }

    /// The bytes `f` reads as through its qcow2 chain, or as a raw file.
    fn disk_bytes(f: &Path) -> Vec<u8> {
        let size = crate::qcow2::virtual_size(f);
        match size {
            Ok(size) => {
                let mut q = crate::qcow2::Qcow2::open(f).unwrap();
                let mut buf = vec![0u8; size as usize];
                q.read_at(0, &mut buf).unwrap();
                buf
            }
            Err(_) => std::fs::read(f).unwrap(),
        }
    }

    #[test]
    fn an_overlay_kept_from_before_is_merged_into_the_persistent_disk_once() {
        let tmp = Scratch::new("merge");
        let work = tmp.path().join("run");
        std::fs::create_dir(&work).unwrap();
        // A raw disk, and a qcow2 one, each with a pattern, under the overlays a run made.
        let raw = tmp.path().join("d0.raw");
        let mut bytes = vec![0x5au8; 1 << 20];
        bytes.extend(vec![0u8; 1 << 20]);
        std::fs::write(&raw, &bytes).unwrap();
        let qcow2 = tmp.path().join("d1.qcow2");
        let mut w = crate::qcow2::Qcow2Writer::create(&qcow2, 2 << 20, 0o600).unwrap();
        w.write_at(65536, &[0xa5u8; 65536]).unwrap();
        w.finish().unwrap();
        let bases = [raw.clone(), qcow2.clone()];
        let before: Vec<Vec<u8>> = overlays(&bases, &work, &ChunkDirs::default())
            .unwrap()
            .iter()
            .map(|d| disk_bytes(&d.path))
            .collect();

        let (disks, locks) = persistent_disks(&bases, &work, &ChunkDirs::default()).unwrap();
        assert_eq!(locks.len(), 2);
        assert_eq!(disks[0].path, raw);
        assert_eq!(disks[1].path, qcow2);
        assert!(disks[1].format == crate::vmm::DiskFormat::Qcow2);
        for (i, base) in bases.iter().enumerate() {
            assert!(!work.join(format!("disk{i}.qcow2")).exists());
            assert_eq!(
                disk_bytes(base),
                before[i],
                "{} reads as its overlay",
                base.display()
            );
        }
        let left: Vec<_> = std::fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .filter(|n| n.to_string_lossy().ends_with(".merge"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
        // The merged disks are the ones locked.
        let Err(err) = persistent_disks(&bases[..1], &work, &ChunkDirs::default()) else {
            panic!("persistent_disks(&bases[..1], &work, &ChunkDirs::default()) went through");
        };
        assert!(format!("{err:#}").contains("in use"), "{err:#}");
    }

    /// An unreachable control socket skips the quit grace. Signal and reap the VMM.
    #[test]
    fn a_vmm_that_cannot_be_asked_to_quit_is_ended_and_reaped() {
        let work = std::env::temp_dir().join(format!("vk-force-off-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&work);
        std::fs::create_dir_all(&work).unwrap();
        let mut ch = crate::testchild::Kept::spawn(std::process::Command::new("sleep").arg("600"));
        let start = Instant::now();
        force_off_blocking(&mut ch, &work);
        assert!(start.elapsed() < QUIT_GRACE);
        assert!(ch.try_wait().unwrap().is_some(), "reaped");
        let _ = std::fs::remove_dir_all(&work);
    }

    /// A VMM already gone is only reaped.
    #[test]
    fn a_vmm_already_gone_is_only_reaped() {
        let work = std::env::temp_dir().join(format!("vk-force-off-gone-{}", std::process::id()));
        let mut ch = std::process::Command::new("true").spawn().unwrap();
        while ch.try_wait().unwrap().is_none() {
            std::thread::sleep(Duration::from_millis(10));
        }
        force_off_blocking(&mut ch, &work);
        assert!(ch.try_wait().unwrap().is_some());
    }
}
