//! `FROM winiso:<iso>@sha256:<hex> --drivers=<iso>@sha256:<hex> [--edition=<name>]
//! [--product-key=<key>] [--serial-rng-drivers=<iso>@sha256:<hex>]`: a
//! Windows base layer installed from Microsoft's ISO under vk, with no other VMM. Server 2008 R2
//! and 2003 boot through vk's paravirtual BIOS. Server 2008 R2 takes its vioserial and viorng
//! from `--serial-rng-drivers` (virtio-win 0.1.141), the rest from `--drivers` (0.1.208).
//! Server 2003 needs `--product-key`; its support is partial.
//!
//! For UEFI, `winiso/media.sh` uses 7z, wimlib and mtools in a Linux helper VM to put the ISO's
//! files on a GPT disk's FAT32 partition. WinPE loads viostor from `boot.wim`, sees the virtio
//! disks and runs Setup with `winiso/autounattend.xml`. For BIOS, Setup boots the ISO as an IDE
//! CD and reads the answer file, drivers and qemu-ga installer from the root of a second CD
//! (`winiso/answer-cd.sh`). Both CDs disappear on reset. Server 2003 boots one CD remastered
//! with `winiso/winnt.sif` and its drivers (`winiso/nt5-cd.sh`), kept across resets because
//! GUI setup copies files from it after text-mode setup reboots.
//! First logon installs virtio-win and qemu-ga, then powers off.
//! On Windows Server 2008 R2, 2012 and 2012 R2, first logon installs only
//! qemu-ga because WinPE supplies all five drivers. A settle boot waits out Windows servicing
//! on its first boots, gives the Administrator a random password and turns autologon off.
//!
//! Everything is cached under the cache dir by content: the medium by the ISOs and the answer
//! file (it takes minutes to build), the install by the medium and the disk size, the base layer
//! by the install and the settle step. Each is made in a directory of its own and renamed into
//! place whole, so a concurrent build sees either nothing or the finished entry.
//!
//! `vk build --reinstall` keys the install and its base layer anew, so both and every layer on
//! them are built again. Nothing is deleted: bundles built on the old install keep working until
//! they are rebuilt, and a concurrent build still using it is not disturbed.

use std::io::Read;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

use crate::build::hex;
use crate::bundle::build::flag;
use crate::bundle::cache::{BUILT_DISK, Scratch, has, write_new};
use crate::bundle::install::{Installer, disk_written, humantime};
use crate::bundle::media::{MediaSource, Pinned, shown_spec};
use crate::qga::Client;
use crate::vmm::Disk;

/// The image scheme of a Windows install stage.
pub const SCHEME: &str = "winiso:";

const ANSWER_TEMPLATE: &str = include_str!("winiso/autounattend.xml");
const SETUP_CMD: &str = include_str!("winiso/setup.cmd");
/// The installers Setup copies to `C:\vk` for the first logon.
const VIRTIO_WIN_MSI: &str = "virtio-win-gt-x64.msi";
const QEMU_GA_MSI: &str = "qemu-ga-x86_64.msi";
/// On Server 2012 and 2012 R2, Setup installs these drivers from WinPE alongside the disk,
/// network and serial drivers. They lack Microsoft's signature, so running virtio-win's
/// installer at first logon would stall at a publisher trust prompt. Setup still copies it
/// to `C:\vk`. Newer Windows run it at first logon.
const WINPE_EXTRA_DRIVERS: [&str; 2] = ["viorng", "pvpanic"];

/// For Server 2012 and 2012 R2, `winiso/media.sh` looks for the test certificate's
/// organization ("virtio-win") in driver catalogs. Since 0.1.217 these drivers are
/// test-signed. Windows rejects them outside test mode, leaving WinPE without a disk.
/// 0.1.208 is the last known working release. Newer Windows get Microsoft-signed drivers.
const SIGNATURE_CHECK: &str = r#"for catalog in "$T/drv"/*/*.cat; do
  [ -f "$catalog" ] || { echo "vk-media: no driver catalog in the drivers ISO's $DRIVERDIR drivers" >&2; exit 1; }
  if grep -aq virtio-win "$catalog"; then
    echo "vk-media: the drivers ISO's $DRIVERDIR drivers are test-signed, which Windows refuses: use virtio-win 0.1.208" >&2; exit 1
  fi
done
"#;
/// For Server 2008 R2, the shared driver section replaces WinPE's vioserial and viorng
/// from the `--serial-rng-drivers` ISO ([`Source::serial_rng_drivers`]). The answer CD
/// helper mounts the ISO's directory at `/in/serial-rng`.
const SERIAL_RNG_DRIVERS: &str = r#"echo "vk-media: vioserial and viorng from $SERIAL_RNG_DRIVERS"
mkdir -p "$T/vsr" && (cd "$T/vsr" && 7z x -y "/in/serial-rng/$SERIAL_RNG_DRIVERS" "vioserial/$DRIVERDIR/amd64" "viorng/$DRIVERDIR/amd64" >/dev/null)
for d in vioserial viorng; do
  [ -d "$T/vsr/$d/$DRIVERDIR/amd64" ] || { echo "vk-media: no $d/$DRIVERDIR in the serial and rng drivers ISO" >&2; exit 1; }
  rm -rf "$T/drv/$d" && mkdir -p "$T/drv/$d" && cp "$T/vsr/$d/$DRIVERDIR/amd64/"* "$T/drv/$d/"
done
"#;
/// virtio-win's directory for Windows Server 2008 R2 ([`Source::legacy`]).
const LEGACY_DIR: &str = "2k8R2";
/// virtio-win's directory for Windows Server 2003 (NT 5.2, x86 only).
/// Text-mode setup boots from a remastered CD ([`NT5_CD_SH`]).
const NT5_DIR: &str = "2k3";
/// Builds Windows Server 2003's install CD.
const NT5_CD_SH: &str = include_str!("winiso/nt5-cd.sh");
/// Windows Server 2003's answer file.
const WINNT_SIF: &str = include_str!("winiso/winnt.sif");
/// Windows Server 2003 lacks PowerShell, so cscript runs the settle step.
const SETTLE_NT5_VBS: &str = include_str!("winiso/settle-nt5.vbs");
const WINPESHL: &str = include_str!("winiso/winpeshl.ini");
/// [`Source::media_sh`] replaces the `@OLDER_WINDOWS@` line.
const MEDIA_SH: &str = include_str!("winiso/media.sh");
/// A BIOS install's answer CD; [`Source::media_sh`] replaces its `@DRIVERS@` line with
/// [`MEDIA_SH`]'s section from [`DRIVERS_START`] to [`DRIVERS_END`].
const ANSWER_CD_SH: &str = include_str!("winiso/answer-cd.sh");
/// Both scripts share this section. Limit its output to `$T/drv` and `$T/iso/sources/$OEM$`.
/// Even comments in `media.sh` change the media and install keys for newer Windows.
const DRIVERS_START: &str = "echo \"vk-media: virtio drivers";
const DRIVERS_END: &str = "echo \"vk-media: boot.wim\"";
const HELPER_DOCKERFILE: &str = include_str!("winiso/Dockerfile");
/// Extra environment for the media helper. Server 2016's `boot.wim` uses `/windows`.
/// By default, wimlib matches case, so adding `winpeshl.ini` under `/Windows` creates a
/// second tree where the boot manager can't find `winload.efi`. Ignoring case lets
/// `media.sh` use the existing tree with either spelling.
/// Bump the version in [`Source::media_key`] if a change here affects working media.
const MEDIA_ENV: [&str; 1] = ["WIMLIB_IMAGEX_IGNORE_CASE=1"];

/// The Administrator password of the install's own autologon; the settle boot replaces it.
const INSTALL_PASSWORD: &str = "vk-Install-Only-1";

/// How long Setup may take, WinPE to the first logon's power-off.
const INSTALL_TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60);

/// How long a booting guest has for its qemu-ga to answer: generous, as a loaded host's
/// nested Windows 11 can take most of 15 minutes per boot, and a guest that powers off is
/// noticed within half a minute anyway.
const AGENT_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// What `winiso/setup.cmd` writes to the serial console when WinPE found no install medium.
const SETUP_FAILED: &str = "vk-install-failed";
/// libkrun's BIOS prints this and halts on INT 18h or 19h. When booting from disk,
/// the VM fails to start if no disk has MBR boot code.
const NO_BOOT_DISK: &str = "pvbios: no bootable disk";

/// How long Setup has to start writing the install disk. Setup that cannot go on (an edition
/// the medium does not hold by that name, a key it refuses, no driver for the disk) waits on a
/// window nobody sees and writes next to nothing; a working one lays the disk out and applies
/// the image within a few minutes.
const SETUP_STALL: Duration = Duration::from_secs(20 * 60);

/// Less than this written to the install disk is Setup not having started on it: an empty
/// qcow2, partitions and freshly formatted volumes (an NTFS log can reach 64 MiB), far below
/// any image apply.
const SETUP_STARTED_BYTES: u64 = 256 << 20;

/// How often the settle boot runs its script, restarts included, before giving up.
const SETTLE_ATTEMPTS: u32 = 6;

/// The Windows editions vk knows, as an `--edition` name contains them, and virtio-win's
/// directory for each. The first match wins: "server 2012 r2" comes before "server 2012".
const EDITIONS: [(&str, &str); 10] = [
    ("server 2025", "2k25"),
    ("server 2022", "2k22"),
    ("server 2019", "2k19"),
    ("server 2016", "2k16"),
    ("server 2012 r2", "2k12R2"),
    ("server 2012", "2k12"),
    ("server 2008 r2", "2k8R2"),
    ("server 2003", NT5_DIR),
    ("windows 11", "w11"),
    ("windows 10", "w10"),
];

/// Only these editions, keyed by driver directory, use vk's paravirtual BIOS.
/// Their UEFI support requires a CSM, which vk lacks.
const BIOS_ONLY: [&str; 2] = [LEGACY_DIR, NT5_DIR];

/// What a `FROM winiso:` stage installs.
#[derive(Debug, Clone, PartialEq)]
pub struct Source {
    pub iso: Pinned,
    pub drivers: Pinned,
    /// `--serial-rng-drivers` supplies vioserial and viorng for Server 2008 R2 only.
    /// The `2k8R2` drivers work in virtio-win 0.1.141. From 0.1.173 onward both fail
    /// to start (Code 10), so qemu-ga never answers.
    pub serial_rng_drivers: Option<Pinned>,
    pub edition: Option<String>,
    /// Setup's key for retail or volume media that require one. An edition's KMS client setup
    /// key supports an unactivated build. Windows retains the key, recoverable from its registry
    /// and disk, in every derived layer and bundle, including build cache registry copies.
    /// Use a retail or MAK key only when builds stay with users allowed to use it.
    pub product_key: Option<String>,
}

impl Source {
    /// The stage `FROM <image>` with its `--drivers`/`--edition`/`--product-key` `flags`, paths
    /// against `context`; `None` when `image` is not a `winiso:` one.
    pub fn of_stage(
        image: &str,
        flags: &[(String, String)],
        context: &Path,
    ) -> Result<Option<Source>> {
        let Some(iso) = image.strip_prefix(SCHEME) else {
            return Ok(None);
        };
        let image = shown_spec(image);
        if let Some((name, _)) = flags.iter().find(|(k, _)| {
            !matches!(
                k.as_str(),
                "edition" | "drivers" | "serial-rng-drivers" | "product-key"
            )
        }) {
            bail!(
                "FROM {image}: unknown flag --{name} (expected --drivers, --edition, \
                 --product-key, --serial-rng-drivers)"
            );
        }
        for name in ["drivers", "serial-rng-drivers", "edition", "product-key"] {
            if flags.iter().filter(|(k, _)| k == name).count() > 1 {
                bail!("FROM {image}: --{name} given twice");
            }
        }
        let drivers = flag(flags, "drivers").with_context(|| {
            format!("FROM {image}: --drivers=<virtio-win.iso>@sha256:<hex> is required")
        })?;
        let edition = flag(flags, "edition").filter(|e| !e.is_empty());
        if let Some(edition) = edition
            && edition_dir(edition).is_none()
        {
            bail!(
                "FROM {image}: --edition={edition:?} names no Windows vk knows (expected a \
                 name such as \"Windows Server 2025 Standard\": Server 2003, Server 2008 R2 \
                 to 2025, Windows 10 or 11)"
            );
        }
        let product_key = flag(flags, "product-key");
        if let Some(key) = product_key
            && !is_product_key(key)
        {
            bail!("FROM {image}: --product-key: expected five groups of five letters and digits");
        }
        let release = edition.and_then(edition_dir);
        if release == Some(NT5_DIR) && product_key.is_none() {
            bail!(
                "FROM {image}: Windows Server 2003 needs --product-key: without one, Setup \
                 stops on its product key page"
            );
        }
        let legacy = release == Some(LEGACY_DIR);
        let serial_rng_drivers = match (flag(flags, "serial-rng-drivers"), legacy) {
            (Some(pinned), true) => Some(Pinned::parse(pinned, context)?),
            (None, false) => None,
            (None, true) => bail!(
                "FROM {image}: Windows Server 2008 R2 needs \
                 --serial-rng-drivers=<virtio-win-0.1.141.iso>@sha256:<hex>: the vioserial and \
                 viorng of later virtio-win releases do not start on it, and vk reaches \
                 Windows through vioserial"
            ),
            (Some(_), false) => {
                bail!("FROM {image}: --serial-rng-drivers is for Windows Server 2008 R2 alone")
            }
        };
        Ok(Some(Source {
            iso: Pinned::parse(iso, context)?,
            drivers: Pinned::parse(drivers, context)?,
            serial_rng_drivers,
            edition: edition.map(str::to_string),
            product_key: product_key.map(str::to_ascii_uppercase),
        }))
    }

    /// The Windows ISO and all driver ISOs for this install.
    pub fn pins(&self) -> impl Iterator<Item = &Pinned> {
        [&self.iso, &self.drivers]
            .into_iter()
            .chain(self.serial_rng_drivers.as_ref())
    }

    /// virtio-win's directory for this Windows. Without `--edition` Setup installs the ISO's
    /// first image, taken to be a Windows Server 2025 one.
    fn driver_dir(&self) -> &'static str {
        self.edition
            .as_deref()
            .and_then(edition_dir)
            .unwrap_or("2k25")
    }

    /// The media key used to derive the install key. It covers all media inputs
    /// except [`MEDIA_ENV`] (see [`Self::media_dir_key`]).
    pub(crate) fn media_key(&self) -> String {
        hex(&Sha256::digest(
            [
                "winiso-media-v1",
                &self.iso.sha256,
                &self.drivers.sha256,
                self.driver_dir(),
                &self.answer_file(),
                &self.setup_cmd(),
                &self.winpeshl(),
                &self.media_sh(),
                &self.dockerfile(),
            ]
            .into_iter()
            // Preserve existing UEFI cache keys.
            .chain(self.bios().then_some("bios"))
            .chain(self.serial_rng_drivers.as_ref().map(|p| p.sha256.as_str()))
            .collect::<Vec<_>>()
            .join("\0")
            .as_bytes(),
        ))
    }

    /// The medium's cache key combines [`Self::media_key`] and [`MEDIA_ENV`].
    /// Only unbootable media change, so cached installs stay valid.
    fn media_dir_key(&self) -> String {
        hex(&Sha256::digest(
            [
                "winiso-media-dir-v1",
                &self.media_key(),
                &MEDIA_ENV.join("\0"),
            ]
            .join("\0")
            .as_bytes(),
        ))
    }

    /// Whether this is a Windows 10 or 11 client edition.
    fn is_client(&self) -> bool {
        matches!(self.driver_dir(), "w11" | "w10")
    }

    /// Whether this is Windows Server 2008 R2, 2012 or 2012 R2.
    fn before_2016(&self) -> bool {
        matches!(self.driver_dir(), "2k8R2" | "2k12" | "2k12R2")
    }

    /// Whether this edition installs on an MBR disk and boots through vk's paravirtual
    /// BIOS ([`BIOS_ONLY`]). Server 2008 R2 also needs [`Self::legacy`] scripts for
    /// PowerShell 2.0 on .NET 3.5, without ScheduledTasks, CIM or NetConnection cmdlets.
    pub fn bios(&self) -> bool {
        BIOS_ONLY.contains(&self.driver_dir())
    }

    pub fn legacy(&self) -> bool {
        self.driver_dir() == LEGACY_DIR
    }

    /// Whether this is Windows Server 2003 (NT 5.2): one remastered CD kept across resets,
    /// NT 5's platform, a VBScript settle step.
    pub fn nt5(&self) -> bool {
        self.driver_dir() == NT5_DIR
    }

    /// For Server 2012 and 2012 R2, the media script adds [`WINPE_EXTRA_DRIVERS`] to WinPE
    /// and runs [`SIGNATURE_CHECK`]. For newer Windows, remove only the placeholder line
    /// to preserve the media keys (`newer_windows_keep_their_install_keys`).
    ///
    /// Server 2008 R2 reuses the disk script's driver section in [`ANSWER_CD_SH`].
    /// Server 2003 uses [`NT5_CD_SH`].
    fn media_sh(&self) -> String {
        if self.nt5() {
            return NT5_CD_SH.to_string();
        }
        let script = self.disk_media_sh();
        if !self.bios() {
            return script;
        }
        let start = script
            .find(DRIVERS_START)
            .expect("the media script's drivers");
        let end = script
            .find(DRIVERS_END)
            .expect("the media script's boot.wim");
        ANSWER_CD_SH.replace("@DRIVERS@\n", &script[start..end])
    }

    /// BIOS installs add xorriso to the media helper to write the answer CD.
    fn dockerfile(&self) -> String {
        if self.bios() {
            HELPER_DOCKERFILE.replace(" msitools", " msitools xorriso")
        } else {
            HELPER_DOCKERFILE.to_string()
        }
    }

    /// [`MEDIA_SH`] for this Windows.
    fn disk_media_sh(&self) -> String {
        let script = self.older_windows_media_sh();
        // Server 2008 R2 driver ISOs predate virtio-win's installer, which rejects
        // Windows before 8 anyway.
        if self.legacy() {
            script
                .replace(" virtio-win-gt-x64.msi guest-agent/", " guest-agent/")
                .replace("cp \"$T/vw/virtio-win-gt-x64.msi\" ", "cp ")
                .replace(
                    SIGNATURE_CHECK,
                    &format!("{SERIAL_RNG_DRIVERS}{SIGNATURE_CHECK}"),
                )
        } else {
            script
        }
    }

    fn older_windows_media_sh(&self) -> String {
        if !self.before_2016() {
            return MEDIA_SH.replace("@OLDER_WINDOWS@\n", "");
        }
        let dirs = WINPE_EXTRA_DRIVERS
            .map(|d| format!("\"{d}/$DRIVERDIR/amd64\""))
            .join(" ");
        let names = WINPE_EXTRA_DRIVERS.join(" ");
        let step = format!(
            r#"(cd "$T/vw" && 7z x -y "/in/drivers/$DRIVERS" {dirs} >/dev/null)
for d in {names}; do
  [ -d "$T/vw/$d/$DRIVERDIR/amd64" ] || {{ echo "vk-media: no $d/$DRIVERDIR in the drivers ISO" >&2; exit 1; }}
  mkdir -p "$T/drv/$d" && cp "$T/vw/$d/$DRIVERDIR/amd64/"* "$T/drv/$d/"
done
{SIGNATURE_CHECK}"#
        );
        MEDIA_SH.replace("@OLDER_WINDOWS@\n", &step)
    }

    /// Server 2012's WinPE passes only the first argument word to `cmd.exe`. Join `/c`
    /// and the script path for 2012 and 2012 R2. Newer WinPE uses `winpeshl.ini` unchanged.
    fn winpeshl(&self) -> String {
        if self.before_2016() {
            WINPESHL.replace(", /c X:", ", /cX:")
        } else {
            WINPESHL.to_string()
        }
    }

    /// WinPE's script for this install. Windows 11 Setup refuses a machine without TPM 2.0 and
    /// Secure Boot, which vk does not emulate (yet): for a client edition the script sets
    /// Microsoft's `LabConfig` keys first, so Setup skips those checks (and the RAM, CPU and
    /// disk-size ones). A server's script carries none, unchanged.
    fn setup_cmd(&self) -> String {
        let labconfig = if self.is_client() {
            ["TPM", "SecureBoot", "RAM", "CPU", "Storage"]
                .iter()
                .map(|check| {
                    format!(
                        "reg add HKLM\\SYSTEM\\Setup\\LabConfig /v Bypass{check}Check /t REG_DWORD /d 1 /f >nul\r\n"
                    )
                })
                .collect::<String>()
        } else {
            String::new()
        };
        SETUP_CMD.replace("@LABCONFIG@\r\n", &labconfig)
    }

    /// The answer file for this install.
    fn answer_file(&self) -> String {
        if self.nt5() {
            let product_key = self
                .product_key
                .as_deref()
                .map_or(String::new(), |key| format!("ProductKey=\"{key}\"\n"));
            return WINNT_SIF
                .replace("@INSTALL_PASSWORD@", INSTALL_PASSWORD)
                .replace("@PRODUCT_KEY@\n", &product_key);
        }
        let (key, value) = match &self.edition {
            Some(name) => ("/IMAGE/NAME", xml_escape(name)),
            None => ("/IMAGE/INDEX", "1".to_string()),
        };
        // The first logon installs virtio-win and qemu-ga. On a client the virtio-win package
        // updates drivers that only take over after a restart, the serial port's among them,
        // and qemu-ga's installer then waits on a service that cannot start: there qemu-ga
        // goes first, on the drivers Setup installed. On a loaded host its installer can still
        // time out (its VSS provider's registration, error 1722, or its service's start, 1920)
        // and roll back: a startup task installs it again on the settle boot, up to three times
        // a minute apart, while its service is missing, since without an agent that boot cannot
        // even ask.
        let (first, second) = if self.is_client() {
            (QEMU_GA_MSI, VIRTIO_WIN_MSI)
        } else {
            (VIRTIO_WIN_MSI, QEMU_GA_MSI)
        };
        // Preserve the existing answer file for keyless installs.
        let product_key = self.product_key.as_deref().map_or(String::new(), |key| {
            format!("<ProductKey><Key>{key}</Key><WillShowUI>OnError</WillShowUI></ProductKey>")
        });
        // On Server 2012 and 2012 R2, Setup installs all drivers from WinPE. Only qemu-ga
        // needs an installer at first logon.
        let (template, first) = if self.before_2016() {
            (older_windows_answer(), QEMU_GA_MSI)
        } else {
            (ANSWER_TEMPLATE.to_string(), first)
        };
        let template = if self.legacy() {
            legacy_answer(template)
        } else {
            template
        };
        let template = if self.bios() {
            bios_answer(template)
        } else {
            template
        };
        template
            .replace("@FIRST_MSI@", first)
            .replace("@SECOND_MSI@", second)
            .replace("@QEMU_GA_MSI@", QEMU_GA_MSI)
            .replace("@IMAGE_KEY@", key)
            .replace("@IMAGE_VALUE@", &value)
            .replace("@INSTALL_PASSWORD@", INSTALL_PASSWORD)
            .replace("@PRODUCT_KEY@", &product_key)
    }
}

/// Replace the answer file's GPT layout with one active NTFS partition for the BIOS
/// boot files and Windows.
const BIOS_PARTITIONS: [(&str, &str); 4] = [
    (
        r#"            <CreatePartition wcm:action="add"><Order>1</Order><Type>EFI</Type><Size>260</Size></CreatePartition>
            <CreatePartition wcm:action="add"><Order>2</Order><Type>MSR</Type><Size>16</Size></CreatePartition>
            <CreatePartition wcm:action="add"><Order>3</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition>
"#,
        r#"            <CreatePartition wcm:action="add"><Order>1</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition>
"#,
    ),
    (
        r#"            <ModifyPartition wcm:action="add"><Order>1</Order><PartitionID>1</PartitionID><Format>FAT32</Format><Label>System</Label></ModifyPartition>
"#,
        "",
    ),
    (
        r#"<Order>2</Order><PartitionID>3</PartitionID><Format>NTFS</Format><Label>Windows</Label></ModifyPartition>"#,
        r#"<Order>1</Order><PartitionID>1</PartitionID><Format>NTFS</Format><Label>Windows</Label><Active>true</Active></ModifyPartition>"#,
    ),
    (
        "<PartitionID>3</PartitionID></InstallTo>",
        "<PartitionID>1</PartitionID></InstallTo>",
    ),
];

/// The BIOS answer file selects the MBR partition. Setup finds `$WinPEDriver$` on the CD
/// ([`ANSWER_CD_SH`]) without explicit WinPE paths. `UseConfigurationSet` makes Setup copy
/// `$OEM$`. First logon removes the cached configuration set, including any product key.
fn bios_answer(template: String) -> String {
    let template = BIOS_PARTITIONS
        .iter()
        .fold(template, |t, (uefi, bios)| t.replace(uefi, bios));
    let start = template
        .find("    <component name=\"Microsoft-Windows-PnpCustomizationsWinPE\"")
        .expect("the WinPE driver paths");
    const END: &str = "    </component>\n";
    let end = start
        + template[start..]
            .find(END)
            .expect("the WinPE driver paths' end")
        + END.len();
    format!("{}{}", &template[..start], &template[end..])
        .replace(
            "      <UserData>",
            "      <UseConfigurationSet>true</UseConfigurationSet>\n      <UserData>",
        )
        .replace(
            "<CommandLine>cmd /c echo vk-install-done",
            "<CommandLine>cmd /c rd /s /q C:\\Windows\\ConfigSetRoot &amp; echo vk-install-done",
        )
}

/// For Server 2012 and 2012 R2, add [`WINPE_EXTRA_DRIVERS`] to the WinPE paths and
/// leave only one installer for first logon.
fn older_windows_answer() -> String {
    // The template ends with vioserial at key 3. Extra paths start at 4.
    const LAST_PATH: &str = "<Path>X:\\vk\\drivers\\vioserial</Path></PathAndCredentials>\n";
    let extra: String = WINPE_EXTRA_DRIVERS
        .iter()
        .enumerate()
        .map(|(i, d)| {
            let key = i + 4;
            format!(
                "        <PathAndCredentials wcm:action=\"add\" wcm:keyValue=\"{key}\"><Path>X:\\vk\\drivers\\{d}</Path></PathAndCredentials>\n"
            )
        })
        .collect();
    ANSWER_TEMPLATE
        .replace(LAST_PATH, &format!("{LAST_PATH}{extra}"))
        .split_inclusive('\n')
        .filter(|line| !line.contains("@SECOND_MSI@"))
        .collect()
}

/// Server 2008 R2's PowerShell 2.0 lacks ScheduledTasks. First logon uses schtasks.exe
/// to retry the qemu-ga install once per boot while the service is missing. A cmd.exe
/// command fits the 261-character `/tr` limit.
fn legacy_answer(template: String) -> String {
    const TASK: &str =
        "        <SynchronousCommand wcm:action=\"add\"><Order>3</Order><CommandLine>powershell";
    let start = template.find(TASK).expect("the qemu-ga task's line");
    let end = start + template[start..].find('\n').unwrap() + 1;
    let task = "        <SynchronousCommand wcm:action=\"add\"><Order>3</Order><CommandLine>schtasks /create /f /tn \"vk qemu-ga\" /ru SYSTEM /rl highest /sc onstart /tr \"cmd /c sc query QEMU-GA || msiexec /i C:\\vk\\@QEMU_GA_MSI@ /qn /norestart /l*v+ C:\\vk\\qemu-ga-retry.log\"</CommandLine></SynchronousCommand>\n";
    format!("{}{task}{}", &template[..start], &template[end..])
}

/// Whether `key` has a Windows product key's shape: `XXXXX-XXXXX-XXXXX-XXXXX-XXXXX`.
fn is_product_key(key: &str) -> bool {
    let groups: Vec<&str> = key.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .all(|g| g.len() == 5 && g.bytes().all(|b| b.is_ascii_alphanumeric()))
}

impl Installer for Source {
    fn label(&self) -> &'static str {
        "winiso"
    }

    fn pins(&self) -> Vec<&Pinned> {
        Source::pins(self).collect()
    }

    fn install_key(&self, disk_size: u64, _mem: &str) -> String {
        install_key(&self.media_key(), disk_size)
    }

    fn base_key(&self, install: &str) -> String {
        hex(&Sha256::digest(
            ["winiso-settled-v1", install, SETTLE_PS1]
                .join("\0")
                .as_bytes(),
        ))
    }

    fn install(
        &self,
        scratch: &Scratch,
        disk_size: u64,
        cpus: u32,
        mem: &str,
        media: MediaSource<'_>,
        refs: &crate::bundle::cache::Refs,
    ) -> Result<()> {
        let media = self::media(self, media, refs)?;
        install(scratch, &media, disk_size, cpus, mem)
    }

    fn settle(&self, scratch: &Scratch, disk: &Path, cpus: u32, mem: &str) -> Result<String> {
        settle(scratch, disk, cpus, mem, self)
    }

    fn record(&self, password: &str) -> serde_json::Value {
        serde_json::json!({
            "password": password,
            "edition": self.edition,
            "iso": self.iso.sha256,
            "drivers": self.drivers.sha256,
            "serial_rng_drivers": self.serial_rng_drivers.as_ref().map(|p| &p.sha256),
        })
    }
}

/// The virtio-win directory of the Windows `edition` names, if vk knows it.
fn edition_dir(edition: &str) -> Option<&'static str> {
    let edition = edition.to_ascii_lowercase();
    EDITIONS
        .into_iter()
        .find(|(name, _)| edition.contains(name))
        .map(|(_, dir)| dir)
}

/// The key of the install from the medium `media_key` onto a `disk_size`-byte disk.
pub(crate) fn install_key(media_key: &str, disk_size: u64) -> String {
    hex(&Sha256::digest(
        format!("winiso-install-v1\0{media_key}\0{disk_size}").as_bytes(),
    ))
}

/// What Setup runs from.
#[derive(Debug)]
enum Medium {
    /// A disk holding the ISO's files ([`MEDIA_SH`]).
    Disk(PathBuf),
    /// BIOS boots the open, verified ISO with the answer CD ([`ANSWER_CD_SH`]) in drive two.
    Cds { iso: std::fs::File, answer: PathBuf },
    /// Windows Server 2003's remastered CD ([`NT5_CD_SH`]), alone and kept across resets, on
    /// NT 5's platform (`VmSpec::bios_nt5`).
    Nt5Cd(std::fs::File),
}

/// The install medium of `source`, cached in `from.dir` or built in a helper VM. Building the
/// medium verifies the ISOs and fetches missing ones from `from.registry` or their URLs.
/// With `approved`, check context files and external digests even on a cache hit.
fn media(
    source: &Source,
    from: MediaSource<'_>,
    refs: &crate::bundle::cache::Refs,
) -> Result<Medium> {
    let (cache, registry) = (from.dir, from.registry);
    // With approved media, check context files against their pinned digests and external
    // media against the approval list before trusting the cache, whoever built it.
    if from.approved.is_some() {
        for pinned in source.pins() {
            if pinned.is_here() {
                pinned.verify(cache)?;
            } else {
                pinned.check_approved(from.approved)?;
            }
        }
    }
    let dir = cache.join("media").join(source.media_dir_key());
    // Referenced into `refs` before each is looked at, so a sweep cannot take it between.
    refs.reference(&dir)?;
    // A medium fetched into the cache, before `local_or_fetched` looks for it there.
    for pinned in source.pins() {
        if !pinned.is_here() {
            refs.reference(&cache.join("iso").join(&pinned.sha256))?;
        }
    }
    // Server 2008 R2 needs the original ISO even with a cached answer CD.
    // Server 2003 boots from the remastered CD alone.
    let file = |name: &str| -> Result<PathBuf> {
        let path = dir.join(name);
        if !has(&dir, name)? {
            bail!("{} is gone from the Windows build cache", path.display());
        }
        Ok(path)
    };
    let built = |iso: &Pinned| -> Result<Medium> {
        Ok(if source.nt5() {
            let path = file("install.iso")?;
            Medium::Nt5Cd(
                std::fs::File::open(&path)
                    .with_context(|| format!("opening {}", path.display()))?,
            )
        } else if source.bios() {
            let iso = iso.local_or_fetched(cache, registry, from.approved, from.downloads)?;
            Medium::Cds {
                iso: iso.open_verified(cache)?,
                answer: file("answer.iso")?,
            }
        } else {
            Medium::Disk(file("media.img")?)
        })
    };
    if has(&dir, "complete")? {
        return built(&source.iso);
    }
    let source = &Source {
        iso: source
            .iso
            .local_or_fetched(cache, registry, from.approved, from.downloads)?,
        drivers: source
            .drivers
            .local_or_fetched(cache, registry, from.approved, from.downloads)?,
        serial_rng_drivers: source
            .serial_rng_drivers
            .as_ref()
            .map(|p| p.local_or_fetched(cache, registry, from.approved, from.downloads))
            .transpose()?,
        ..source.clone()
    };
    for pinned in source.pins() {
        pinned.verify(cache)?;
    }
    let answer = source.answer_file();
    let setup_cmd = source.setup_cmd();
    let media_sh = source.media_sh();
    let winpeshl = source.winpeshl();
    let scratch = refs.scratch(&dir)?;
    let out = scratch.path();
    // Restrict access to the owner, as for `base.json`. The answer file can contain
    // a product key, including in boot.wim or as WINNT.SIF on Server 2003's install.iso.
    scratch
        .dir()
        .chmod(0o700)
        .with_context(|| format!("restricting {}", out.display()))?;
    let img = scratch.dir().at(if source.nt5() {
        "install.iso"
    } else if source.bios() {
        "answer.iso"
    } else {
        "media.img"
    });
    let assets = scratch.make_dir("assets")?;
    let into = (scratch.dir().dir("assets".as_ref()))
        .with_context(|| format!("opening {}", assets.display()))?;
    for (name, body) in [
        ("Dockerfile", source.dockerfile().as_str()),
        ("media.sh", media_sh.as_str()),
        (
            if source.nt5() {
                "winnt.sif"
            } else {
                "autounattend.xml"
            },
            answer.as_str(),
        ),
        ("setup.cmd", setup_cmd.as_str()),
        ("winpeshl.ini", winpeshl.as_str()),
    ] {
        write_new(&into, name, 0o666, body.as_bytes())?;
    }
    eprintln!("virtkit: winiso: building the install medium (a Linux helper VM; several minutes)");
    let mut serial_rng = Vec::new();
    if let Some(pinned) = &source.serial_rng_drivers {
        serial_rng.extend([
            "-v".to_string(),
            volume(&pinned.dir()?, "/in/serial-rng:ro")?,
            "--env".to_string(),
            format!("SERIAL_RNG_DRIVERS={}", pinned.file_name()?),
        ]);
    }
    let status = std::process::Command::new(crate::spawn::self_exe())
        .args(["run", "--file"])
        .arg(assets.join("Dockerfile"))
        .args(["--build-net", "all", "--mem", "4G", "--cpus", "4"])
        .args(["-v", &volume(&source.iso.dir()?, "/in/iso:ro")?])
        .args(["-v", &volume(&source.drivers.dir()?, "/in/drivers:ro")?])
        .args(["-v", &volume(&assets, "/assets:ro")?])
        .args(["-v", &volume(out, "/out")?])
        .args(["--env", &format!("ISO={}", source.iso.file_name()?)])
        .args(["--env", &format!("DRIVERS={}", source.drivers.file_name()?)])
        .args(["--env", &format!("DRIVERDIR={}", source.driver_dir())])
        .args(&serial_rng)
        .args(MEDIA_ENV.iter().flat_map(|var| ["--env", var]))
        .args(["--", "sh", "/assets/media.sh"])
        .status()
        .context("starting the media helper")?;
    if !status.success() || !img.exists()? {
        bail!("building the Windows install medium failed ({status})");
    }
    // The unused assets contain a plaintext copy of the answer file.
    scratch.remove_dir("assets")?;
    write_new(scratch.dir(), "complete", 0o666, b"")?;
    scratch.publish()?;
    built(&source.iso)
}

/// The `vk run -v` spec mounting `host` at `guest` (which may carry a `:ro`), refusing a host
/// path the spec's `:` separators would split.
fn volume(host: &Path, guest: &str) -> Result<String> {
    let host = host
        .to_str()
        .filter(|h| !h.contains(':'))
        .with_context(|| {
            format!(
                "{}: the helper VM cannot mount a path with a ':' or that is not UTF-8",
                host.display()
            )
        })?;
    Ok(format!("{host}:{guest}"))
}

/// Install Windows from `media` onto a fresh [`BUILT_DISK`] of `disk_size` bytes in `scratch`.
fn install(scratch: &Scratch, media: &Medium, disk_size: u64, cpus: u32, mem: &str) -> Result<()> {
    let work = scratch.make_dir("install")?;
    let disk = scratch.path().join(BUILT_DISK);
    crate::qcow2::Qcow2Writer::create(&disk, disk_size, 0o644)?.finish()?;
    let mut disks = vec![Disk::overlay(disk.clone())];
    let bios_media = match media {
        Medium::Disk(media) => {
            // Setup writes to its medium; the cached one stays as built.
            let media_overlay = work.join("media.qcow2");
            crate::qcow2::create_new_overlay(&media_overlay, media)?;
            disks.push(Disk::overlay(media_overlay));
            None
        }
        // The VMM gets the open ISO (`VmSpec::bios_cdroms`), not its path.
        Medium::Cds { iso, answer } => Some(crate::uefi::BiosMedia {
            cdroms: vec![
                PathBuf::from(format!("/proc/self/fd/{}", iso.as_raw_fd())),
                answer.clone(),
            ],
            ..Default::default()
        }),
        // Without a bootable disk, the CD restarts text-mode setup on every reset.
        // The stall check and INSTALL_TIMEOUT bound the loop.
        Medium::Nt5Cd(cd) => Some(crate::uefi::BiosMedia {
            cdroms: vec![PathBuf::from(format!("/proc/self/fd/{}", cd.as_raw_fd()))],
            kept: true,
            nt5: true,
        }),
    };
    let bios = bios_media.is_some();
    eprintln!(
        "virtkit: winiso: installing Windows (console {})",
        work.join(crate::run::CONSOLE_LOG).display()
    );
    let mut guest = crate::uefi::Guest::boot(
        &work,
        "winiso-install",
        disks,
        cpus,
        mem,
        Vec::new(),
        Default::default(),
        bios_media,
    )?;
    let started = Instant::now();
    let console_log = work.join(crate::run::CONSOLE_LOG);
    // An unreadable console log supplies no failure marker.
    let console = || std::fs::read(&console_log).unwrap_or_default();
    loop {
        if guest.wait_poweroff(Duration::from_secs(60))? {
            break;
        }
        if bios && says(&console(), NO_BOOT_DISK) {
            bail!(
                "Windows Setup restarted the guest before it made the disk bootable: it read \
                 the ISO's CD but could not install; check --edition and --product-key; see {}",
                console_log.display()
            );
        }
        if started.elapsed() > INSTALL_TIMEOUT {
            bail!("the Windows install did not finish within {INSTALL_TIMEOUT:?}");
        }
        let written = disk_written(&disk)?;
        if setup_stalled(written, started.elapsed()) {
            bail!(
                "Windows Setup wrote under {} MiB to the disk in {}: it waits at a prompt, \
                 often an edition (--edition, which Server 2008 R2 needs to install at all) the \
                 ISO does not hold by that name, a product \
                 key (--product-key) it refuses, or virtio drivers (--drivers) \
                 that do not match this Windows",
                SETUP_STARTED_BYTES >> 20,
                humantime(SETUP_STALL)
            );
        }
        eprintln!(
            "virtkit: winiso: installing, {:.1} GiB written in {}",
            written as f64 / (1u64 << 30) as f64,
            humantime(started.elapsed())
        );
    }
    let nt5 = matches!(media, Medium::Nt5Cd(_));
    if says(&console(), SETUP_FAILED) && !nt5 {
        bail!(
            "WinPE found no Windows install medium, which it reads through virtio-win's \
             storage driver: check that --edition names the ISO's Windows (without one, vk \
             takes it for Windows Server 2025) and that --drivers carries drivers it accepts; \
             see {}",
            console_log.display()
        );
    }
    // WinPE can power off before its failure report reaches the console.
    // Checking disk usage also catches Setup exiting early.
    if !setup_started(disk_written(&disk)?) {
        if nt5 {
            bail!(
                "Server 2003's Setup powered off with under {} MiB written to the disk: check \
                 --product-key and that --drivers is virtio-win 0.1.141; see {}",
                SETUP_STARTED_BYTES >> 20,
                console_log.display()
            );
        }
        let medium = if bios {
            "the CD's Setup could not go on"
        } else {
            "it found no install medium or Setup could not go on"
        };
        bail!(
            "WinPE powered off with under {} MiB written to the disk: {medium}; check \
             --edition (without one, vk takes the ISO for Windows Server 2025), --product-key \
             and --drivers; see {}",
            SETUP_STARTED_BYTES >> 20,
            console_log.display()
        );
    }
    eprintln!(
        "virtkit: winiso: installed in {}",
        humantime(started.elapsed())
    );
    Ok(())
}

/// Whether the disk allocation indicates that Setup has started.
fn setup_started(written: u64) -> bool {
    written >= SETUP_STARTED_BYTES
}

fn setup_stalled(written: u64, elapsed: Duration) -> bool {
    !setup_started(written) && elapsed > SETUP_STALL
}

/// Whether the install's serial console holds `marker`: [`SETUP_FAILED`] (WinPE found no
/// install medium, `winiso/setup.cmd`) or [`NO_BOOT_DISK`].
fn says(console: &[u8], marker: &str) -> bool {
    console
        .windows(marker.len())
        .any(|w| w == marker.as_bytes())
}

/// Boot the installed `disk` until Windows has done its first-boot servicing, give the
/// Administrator a random password, turn autologon off and power off. Returns the password.
fn settle(scratch: &Scratch, disk: &Path, cpus: u32, mem: &str, source: &Source) -> Result<String> {
    let bios = source.bios();
    let work = scratch.make_dir("settle")?;
    let password = random_password()?;
    // Only SYSTEM and administrators can read the password in the PowerShell script.
    // Server 2003 keeps it out of guest files. Any guest process can see the password
    // on the command line of `net user` (cscript on Server 2003) while it runs.
    // During settle, only Windows and the autologon session run processes.
    let script =
        (!source.nt5()).then(|| settle_script(source.legacy()).replace("@PASSWORD@", &password));
    let mut guest = crate::uefi::Guest::boot(
        &work,
        "winiso-settle",
        vec![Disk::overlay(disk.to_path_buf())],
        cpus,
        mem,
        Vec::new(),
        Default::default(),
        bios.then(|| crate::uefi::BiosMedia {
            nt5: source.nt5(),
            ..Default::default()
        }),
    )?;
    let mut attempts = 0;
    loop {
        attempts += 1;
        if !guest.running() {
            bail!(
                "the guest powered off while settling; see {}",
                guest.console().display()
            );
        }
        let socket = guest.agent_socket();
        let ga = Client::connect_while(&socket, AGENT_TIMEOUT, "winiso", &mut || guest.running());
        let ran = ga.and_then(|mut ga| {
            let code = match &script {
                Some(script) => crate::winexec::powershell(&mut ga, script, "winiso: settle")?,
                None => settle_nt5(&mut ga, &password)?,
            };
            Ok((ga, code))
        });
        match ran {
            Ok((_, 0)) => break,
            Ok((_, 2)) => bail!(
                "the Windows install failed in its first logon; see {}",
                guest.console().display()
            ),
            Ok((mut ga, 3010)) if attempts < SETTLE_ATTEMPTS => {
                eprintln!("virtkit: winiso: servicing wants a restart");
                crate::winexec::restart(&mut ga, 3010, &mut || guest.running())?;
            }
            Ok((_, code)) => bail!(
                "settling the install failed ({code}); see {}",
                guest.console().display()
            ),
            // Windows restarting on its own, before its agent answered or under the script:
            // ask again once it is back.
            Err(e) if attempts < SETTLE_ATTEMPTS => log::debug!("settle: {e:#}"),
            Err(e) => return Err(e).context("settling the install"),
        }
    }
    guest
        .shutdown()
        .context("powering the settled install off")?;
    Ok(password)
}

/// The settle step: refuse an install whose first logon did not finish (exit 2), wait for the
/// servicing Windows does on its first boots (3010 asks for a restart), then the password and
/// autologon.
const SETTLE_PS1: &str = r#"$ErrorActionPreference = 'Stop'
if (-not (Test-Path C:\vk\install-done.txt)) { 'the first logon did not finish (no C:\vk\install-done.txt)'; exit 2 }
$deadline = (Get-Date).AddMinutes(30)
while ((Get-Process TiWorker -ErrorAction SilentlyContinue) -and ((Get-Date) -lt $deadline)) { Start-Sleep 5 }
$cbs = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
$wu = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
if ((Test-Path $cbs) -or (Test-Path $wu)) { exit 3010 }
# The built-in Administrator by its well-known RID, 500: localized Windows names it otherwise
# (Administrateur, Administrador).
$admin = (Get-CimInstance Win32_UserAccount -Filter 'LocalAccount = TRUE' | Where-Object SID -like 'S-1-5-21-*-500').Name
if (-not $admin) { 'no built-in Administrator (RID 500)'; exit 1 }
net user $admin '@PASSWORD@' | Out-Null
if ($LASTEXITCODE -ne 0) { "setting the password of $admin failed"; exit 1 }
$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Set-ItemProperty $wl AutoAdminLogon '0'
Remove-ItemProperty $wl -Name DefaultPassword -ErrorAction SilentlyContinue
Remove-Item C:\vk\*.msi -ErrorAction SilentlyContinue
# Setup keeps the answer file it ran, product key included: not left as a plain file in the
# layers built on this one. Windows itself still holds the key.
foreach ($f in 'C:\Windows\Panther\unattend.xml', 'C:\Windows\Panther\Unattend\unattend.xml') {
  if (Test-Path $f) { Remove-Item $f -ErrorAction Stop }
}
Unregister-ScheduledTask -TaskName 'vk qemu-ga' -Confirm:$false -ErrorAction SilentlyContinue
# A loaded host can take tens of seconds per write: past the disk's timeout (60 s in these
# guests), Windows fails the I/O, and BitLocker's conversion then bug-checks. Wait as long as a VM
# disk may take: 255 s, the most Microsoft documents.
New-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\Disk -Name TimeOutValue -Value 255 -PropertyType DWord -Force | Out-Null
# On a busy boot (servicing, Windows Update, a loaded host) qemu-ga can miss its service start
# (event 7009) and nothing starts it again: its agent stays silent until the next boot. Give
# services longer to start, and have a startup task start qemu-ga again, for about ten minutes,
# while it is stopped with a non-zero exit code (e.g. 1077, never started) or stuck starting past
# that timeout. A stop with exit code 0 is a shutdown's, which it must leave alone.
New-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control -Name ServicesPipeTimeout -Value 120000 -PropertyType DWord -Force | Out-Null
$watch = '$pending = 0; Start-Sleep 60; for ($i = 0; $i -lt 20; $i++) { $s = Get-CimInstance Win32_Service | Where-Object Name -eq QEMU-GA; if ($s) { if ($s.State -eq ''Start Pending'') { $pending++ } else { $pending = 0 }; if (($s.State -eq ''Stopped'' -and $s.ExitCode -ne 0) -or $pending -ge 5) { Stop-Process -Name qemu-ga -Force -ErrorAction SilentlyContinue; Start-Service QEMU-GA -ErrorAction SilentlyContinue; $pending = 0 } }; Start-Sleep 30 }'
$action = New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -NonInteractive -Command $watch"
Register-ScheduledTask -TaskName 'vk qemu-ga watch' -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -User SYSTEM -RunLevel Highest -Force | Out-Null
# vk's network is identified (it has a gateway), so Windows files it as Public; a lab wants
# Private. A startup task moves every non-domain profile there once the network is up.
$fix = 'for ($i = 0; $i -lt 24; $i++) { Get-NetConnectionProfile | Where-Object NetworkCategory -ne DomainAuthenticated | Set-NetConnectionProfile -NetworkCategory Private; Start-Sleep 5 }'
$action = New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -NonInteractive -Command $fix"
Register-ScheduledTask -TaskName 'vk private network' -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -User SYSTEM -RunLevel Highest -Force | Out-Null
exit 0
"#;

/// Server 2003 lacks PowerShell, so qemu-ga runs [`SETTLE_NT5_VBS`] directly with cscript.
/// Pass `password` as an argument to keep it out of guest files. On a nonzero exit,
/// print the failure log if available.
fn settle_nt5(ga: &mut Client, password: &str) -> Result<i32> {
    const SCRIPT: &str = r"C:\vk\settle.vbs";
    const LOG: &str = r"C:\vk\settle.log";
    crate::winexec::put(ga, SCRIPT, SETTLE_NT5_VBS.as_bytes())?;
    let code = crate::winexec::run_program(ga, "cscript.exe", &["//nologo", SCRIPT, password]);
    if matches!(code, Ok(c) if c != 0) {
        match crate::winexec::get(ga, LOG) {
            Ok(why) => eprintln!(
                "virtkit: winiso: settle: {}",
                String::from_utf8_lossy(&why).trim_end()
            ),
            Err(e) => eprintln!("virtkit: winiso: settle: reading {LOG}: {e:#}"),
        }
    }
    // Best effort: neither file holds a secret.
    let _ = crate::winexec::cmd(ga, &["del", "/f", "/q", SCRIPT, LOG]);
    code
}

/// On Server 2008 R2, adapt [`SETTLE_PS1`] to PowerShell 2.0 with WMI for CIM queries and
/// schtasks.exe for scheduled tasks. The qemu-ga watch runs from a file to fit the task's
/// 261-character command limit. Without NetConnection cmdlets, vk's network stays Public.
fn settle_script(legacy: bool) -> String {
    if !legacy {
        return SETTLE_PS1.to_string();
    }
    let mut s = SETTLE_PS1.to_string();
    let mut rep = |old: &str, new: &str| {
        assert!(s.contains(old), "the settle script has {old:?}");
        s = s.replace(old, new);
    };
    rep(
        "Get-CimInstance Win32_UserAccount -Filter 'LocalAccount = TRUE' | Where-Object SID -like 'S-1-5-21-*-500'",
        "Get-WmiObject Win32_UserAccount -Filter 'LocalAccount = TRUE' | Where-Object { $_.SID -like 'S-1-5-21-*-500' }",
    );
    rep(
        "Unregister-ScheduledTask -TaskName 'vk qemu-ga' -Confirm:$false -ErrorAction SilentlyContinue",
        "cmd /c 'schtasks /delete /f /tn \"vk qemu-ga\" >nul 2>&1'",
    );
    let watch = s.find("$watch = ").expect("the watch task");
    let end = s.find("exit 0\n").expect("the script's end");
    s.replace_range(watch..end, LEGACY_WATCH);
    s
}

/// [`settle_script`]'s qemu-ga watch for Windows Server 2008 R2: the same loop over WMI, from
/// `C:\vk\qemu-ga-watch.ps1`.
const LEGACY_WATCH: &str = r#"Set-Content C:\vk\qemu-ga-watch.ps1 @'
$pending = 0; Start-Sleep 60
for ($i = 0; $i -lt 20; $i++) {
  $s = Get-WmiObject Win32_Service -Filter "Name='QEMU-GA'"
  if ($s) {
    if ($s.State -eq 'Start Pending') { $pending++ } else { $pending = 0 }
    if (($s.State -eq 'Stopped' -and $s.ExitCode -ne 0) -or $pending -ge 5) { Stop-Process -Name qemu-ga -Force -ErrorAction SilentlyContinue; Start-Service QEMU-GA -ErrorAction SilentlyContinue; $pending = 0 }
  }
  Start-Sleep 30
}
'@
cmd /c 'schtasks /create /f /tn "vk qemu-ga watch" /ru SYSTEM /rl highest /sc onstart /tr "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\vk\qemu-ga-watch.ps1" >nul'
if ($LASTEXITCODE -ne 0) { "registering the qemu-ga watch failed ($LASTEXITCODE)"; exit 1 }
"#;

/// A random password Windows' complexity rules accept: letters, digits and a dash, no quote.
fn random_password() -> Result<String> {
    const CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut bytes = [0u8; 20];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    let body: String = bytes
        .iter()
        .map(|b| CHARS[*b as usize % CHARS.len()] as char)
        .collect();
    Ok(format!("Vk-{body}-9a"))
}

pub fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
pub(crate) mod testutil {
    use super::*;
    use crate::bundle::media::testutil::DIGEST;

    pub fn source(edition: Option<&str>, product_key: Option<&str>) -> Source {
        let pinned =
            |name: &str| Pinned::parse(&format!("{name}@sha256:{DIGEST}"), Path::new("/")).unwrap();
        Source {
            iso: pinned("a.iso"),
            drivers: pinned("b.iso"),
            serial_rng_drivers: None,
            edition: edition.map(str::to_string),
            product_key: product_key.map(str::to_string),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::source;
    use super::*;
    use crate::bundle::install::keys;
    use crate::bundle::media::NO_REGISTRY;
    use crate::bundle::media::testutil::{DIGEST, OFFLINE};

    #[test]
    fn a_winiso_stage_names_its_iso_drivers_and_edition() {
        let flags = vec![
            (
                "edition".to_string(),
                "Windows Server 2025 Standard Evaluation".to_string(),
            ),
            (
                "drivers".to_string(),
                format!("iso/virtio-win.iso@sha256:{DIGEST}"),
            ),
        ];
        let src = Source::of_stage(
            &format!("winiso:iso/ws.iso@sha256:{DIGEST}"),
            &flags,
            Path::new("/ctx"),
        )
        .unwrap()
        .unwrap();
        assert_eq!(src.iso.path, Path::new("/ctx/iso/ws.iso"));
        assert_eq!(src.drivers.path, Path::new("/ctx/iso/virtio-win.iso"));
        assert_eq!(src.driver_dir(), "2k25");
        let answer = src.answer_file();
        assert!(answer.contains(
            "<Key>/IMAGE/NAME</Key><Value>Windows Server 2025 Standard Evaluation</Value>"
        ));
        assert!(!answer.contains('@'), "every placeholder filled");

        assert!(
            Source::of_stage("alpine:3.20", &[], Path::new("/"))
                .unwrap()
                .is_none()
        );
        assert!(
            Source::of_stage(
                &format!("winiso:ws.iso@sha256:{DIGEST}"),
                &[],
                Path::new("/")
            )
            .is_err()
        );
        let mut typo = flags.clone();
        typo.push(("editon".to_string(), "x".to_string()));
        let err = Source::of_stage(
            &format!("winiso:iso/ws.iso@sha256:{DIGEST}"),
            &typo,
            Path::new("/ctx"),
        )
        .err()
        .unwrap();
        assert!(err.to_string().contains("unknown flag --editon"), "{err}");
        assert!(Pinned::parse("ws.iso@sha256:abc", Path::new("/")).is_err());
        assert!(Pinned::parse("ws.iso", Path::new("/")).is_err());
    }

    #[test]
    fn only_a_client_install_skips_setups_hardware_checks() {
        let pinned =
            |name: &str| Pinned::parse(&format!("{name}@sha256:{DIGEST}"), Path::new("/")).unwrap();
        let source = |edition: &str| Source {
            iso: pinned("a.iso"),
            drivers: pinned("b.iso"),
            serial_rng_drivers: None,
            edition: Some(edition.into()),
            product_key: None,
        };
        // Server scripts match the file before the placeholder was added.
        let server = source("Windows Server 2025 Standard Evaluation").setup_cmd();
        assert_eq!(server, SETUP_CMD.replace("@LABCONFIG@\r\n", ""));
        assert!(!server.contains("LabConfig"));
        let client = source("Windows 11 Enterprise Evaluation").setup_cmd();
        for check in ["TPM", "SecureBoot", "RAM", "CPU", "Storage"] {
            assert!(
                client.contains(&format!(
                    "LabConfig /v Bypass{check}Check /t REG_DWORD /d 1"
                )),
                "{check}"
            );
        }
        // The keys are set before Setup starts.
        assert!(client.find("LabConfig").unwrap() < client.find("setup.exe").unwrap());
        // Clients install qemu-ga first; servers keep virtio-win first.
        let order =
            |answer: &str| answer.find(QEMU_GA_MSI).unwrap() < answer.find(VIRTIO_WIN_MSI).unwrap();
        assert!(order(
            &source("Windows 11 Enterprise Evaluation").answer_file()
        ));
        assert!(!order(
            &source("Windows Server 2025 Standard Evaluation").answer_file()
        ));
        // Both leave a startup task that installs qemu-ga again while its service is missing,
        // registered before the first logon says it finished; the settle step removes it.
        for edition in [
            "Windows 11 Enterprise Evaluation",
            "Windows Server 2025 Standard Evaluation",
        ] {
            let answer = source(edition).answer_file();
            let task = answer
                .find("Register-ScheduledTask -TaskName 'vk qemu-ga'")
                .unwrap();
            let retry = answer.find("Get-Service QEMU-GA").unwrap();
            assert!(retry < task, "{edition}");
            assert!(answer[retry..task].contains(&format!("/i C:\\vk\\{QEMU_GA_MSI} ")));
            assert!(answer[task..].contains("-AtStartup"), "{edition}");
            assert!(task < answer.find("install-done.txt").unwrap(), "{edition}");
            assert!(!answer.contains("@QEMU_GA_MSI@"), "{edition}");
        }
        assert!(SETTLE_PS1.contains("Unregister-ScheduledTask -TaskName 'vk qemu-ga'"));
        // The built-in Administrator by its RID, whatever a localized Windows calls it.
        assert!(SETTLE_PS1.contains("Where-Object SID -like 'S-1-5-21-*-500'"));
        assert!(SETTLE_PS1.contains("no built-in Administrator (RID 500)"));
        assert!(SETTLE_PS1.contains(r"C:\Windows\Panther\unattend.xml"));
        // The settled layer waits on a slow disk rather than failing its I/O.
        assert!(
            SETTLE_PS1.contains(r"Services\Disk -Name TimeOutValue -Value 255 -PropertyType DWord")
        );
        // And starts qemu-ga again when a busy boot made it miss its service start.
        assert!(
            SETTLE_PS1
                .contains(r"Control -Name ServicesPipeTimeout -Value 120000 -PropertyType DWord")
        );
        let watch = SETTLE_PS1.find("Register-ScheduledTask -TaskName 'vk qemu-ga watch'");
        assert!(watch.is_some_and(|at| SETTLE_PS1[..at].contains("Start-Service QEMU-GA")));
        assert!(watch.is_some_and(|at| SETTLE_PS1[at..].contains("-AtStartup")));
        // Never on a shutdown's clean stop (exit code 0).
        assert!(SETTLE_PS1.contains("-eq ''Stopped'' -and $s.ExitCode -ne 0"));
    }

    /// Validate and uppercase the key in UserData; reject duplicates and preserve the
    /// existing answer file for keyless installs.
    #[test]
    fn a_product_key_reaches_setup() {
        let flags = |key: &str| {
            vec![
                ("drivers".to_string(), format!("v.iso@sha256:{DIGEST}")),
                ("edition".to_string(), "Windows 10 Pro".to_string()),
                ("product-key".to_string(), key.to_string()),
            ]
        };
        let image = format!("winiso:w.iso@sha256:{DIGEST}");
        let src = Source::of_stage(
            &image,
            &flags("w269n-WFGWX-YVC9B-4J6C9-T83GX"),
            Path::new("/"),
        )
        .unwrap()
        .unwrap();
        let answer = src.answer_file();
        assert!(answer.contains(
            "<Organization>vk</Organization><ProductKey><Key>W269N-WFGWX-YVC9B-4J6C9-T83GX</Key>"
        ));
        let keyless = Source {
            product_key: None,
            ..src
        }
        .answer_file();
        assert!(keyless.contains("<Organization>vk</Organization></UserData>"));
        assert!(!keyless.contains("@PRODUCT_KEY@"));
        for bad in ["", "W269N-WFGWX", "W269N-WFGWX-YVC9B-4J6C9-T83G!", "<x>"] {
            let err = Source::of_stage(&image, &flags(bad), Path::new("/")).unwrap_err();
            assert!(format!("{err:#}").contains("--product-key"), "{bad}");
        }
        let mut twice = flags("W269N-WFGWX-YVC9B-4J6C9-T83GX");
        twice.push(twice[2].clone());
        let err = Source::of_stage(&image, &twice, Path::new("/")).unwrap_err();
        assert!(format!("{err:#}").contains("--product-key given twice"));
    }

    #[test]
    fn without_an_edition_the_first_image_is_installed() {
        let src = Source {
            iso: Pinned::parse(&format!("a.iso@sha256:{DIGEST}"), Path::new("/")).unwrap(),
            drivers: Pinned::parse(&format!("b.iso@sha256:{DIGEST}"), Path::new("/")).unwrap(),
            serial_rng_drivers: None,
            edition: None,
            product_key: None,
        };
        assert!(
            src.answer_file()
                .contains("<Key>/IMAGE/INDEX</Key><Value>1</Value>")
        );
    }

    #[test]
    fn a_flag_given_twice_or_an_unknown_edition_is_refused() {
        let image = format!("winiso:ws.iso@sha256:{DIGEST}");
        let drivers = ("drivers".to_string(), format!("v.iso@sha256:{DIGEST}"));
        let edition = |name: &str| ("edition".to_string(), name.to_string());
        let of = |flags: &[(String, String)]| Source::of_stage(&image, flags, Path::new("/"));
        let err = of(&[drivers.clone(), drivers.clone()]).unwrap_err();
        assert!(err.to_string().contains("--drivers given twice"), "{err}");
        let err = of(&[
            drivers.clone(),
            edition("Windows Server 2025 Datacenter"),
            edition("x"),
        ])
        .unwrap_err();
        assert!(err.to_string().contains("--edition given twice"), "{err}");
        let err = of(&[drivers.clone(), edition("Windows Server 2000")]).unwrap_err();
        assert!(
            err.to_string().contains("names no Windows vk knows"),
            "{err}"
        );
        let w11 = of(&[drivers.clone(), edition("Windows 11 Enterprise")])
            .unwrap()
            .unwrap();
        assert_eq!(w11.driver_dir(), "w11");
        let default = of(&[drivers]).unwrap().unwrap();
        assert_eq!(default.driver_dir(), "2k25");
    }

    #[test]
    fn server_2003_needs_a_product_key() {
        let image = format!("winiso:ws.iso@sha256:{DIGEST}");
        let drivers = ("drivers".to_string(), format!("v.iso@sha256:{DIGEST}"));
        let w2k3 = ("edition".to_string(), "Windows Server 2003".to_string());
        let key = (
            "product-key".to_string(),
            "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE".to_string(),
        );
        let of = |flags: &[(String, String)]| Source::of_stage(&image, flags, Path::new("/"));
        let err = of(&[drivers.clone(), w2k3.clone()]).unwrap_err();
        assert!(err.to_string().contains("needs --product-key"), "{err}");
        let rng = (
            "serial-rng-drivers".to_string(),
            format!("r.iso@sha256:{DIGEST}"),
        );
        let err = of(&[drivers.clone(), w2k3.clone(), key.clone(), rng]).unwrap_err();
        assert!(err.to_string().contains("2008 R2 alone"), "{err}");
        let src = of(&[drivers, w2k3, key]).unwrap().unwrap();
        assert!(src.nt5() && src.bios() && !src.legacy());
        assert_eq!(src.media_sh(), NT5_CD_SH);
        assert!(src.dockerfile().contains("xorriso"));
        let answer = src.answer_file();
        assert!(
            answer.contains("ProductKey=\"AAAAA-BBBBB-CCCCC-DDDDD-EEEEE\"\n"),
            "{answer}"
        );
        assert!(answer.contains(&format!("AdminPassword=\"{INSTALL_PASSWORD}\"")));
        assert!(!answer.contains('@'), "{answer}");
    }

    #[test]
    fn server_2008_r2_alone_takes_serial_and_rng_drivers_of_their_own() {
        let image = format!("winiso:ws.iso@sha256:{DIGEST}");
        let drivers = ("drivers".to_string(), format!("v.iso@sha256:{DIGEST}"));
        let serial = (
            "serial-rng-drivers".to_string(),
            format!("old.iso@sha256:{DIGEST}"),
        );
        let w2k8 = (
            "edition".to_string(),
            "Windows Server 2008 R2 SERVERSTANDARD".to_string(),
        );
        let of = |flags: &[(String, String)]| Source::of_stage(&image, flags, Path::new("/"));
        let err = of(&[drivers.clone(), w2k8.clone()]).unwrap_err();
        assert!(
            err.to_string()
                .contains("needs --serial-rng-drivers=<virtio-win-0.1.141.iso>"),
            "{err}"
        );
        let err = of(&[drivers.clone(), serial.clone()]).unwrap_err();
        assert!(
            err.to_string().contains("for Windows Server 2008 R2 alone"),
            "{err}"
        );
        let err = of(&[
            drivers.clone(),
            w2k8.clone(),
            serial.clone(),
            serial.clone(),
        ])
        .unwrap_err();
        assert!(
            err.to_string().contains("--serial-rng-drivers given twice"),
            "{err}"
        );
        let src = of(&[drivers, w2k8, serial]).unwrap().unwrap();
        let old = src.serial_rng_drivers.as_ref().unwrap();
        assert_eq!(old.path, Path::new("/old.iso"));
        assert_eq!(src.pins().count(), 3);
        // Its digest is in the medium's key.
        let other = Source {
            serial_rng_drivers: Some(Pinned {
                sha256: "0".repeat(64),
                ..old.clone()
            }),
            ..src.clone()
        };
        assert_ne!(src.media_key(), other.media_key());
        // WinPE's vioserial and viorng come from it, before the signature check.
        let media = src.media_sh();
        let replaced = media.find("/in/serial-rng/$SERIAL_RNG_DRIVERS").unwrap();
        let checked = media.find("grep -aq virtio-win").unwrap();
        assert!(replaced < checked, "{media}");
        assert!(media.contains(r#"rm -rf "$T/drv/$d""#));
    }

    #[test]
    fn the_install_is_keyed_by_its_medium_and_disk_size() {
        let key = install_key("m", 40 << 30);
        assert_eq!(key, install_key("m", 40 << 30));
        assert_ne!(key, install_key("m", 60 << 30));
        assert_ne!(key, install_key("n", 40 << 30));
        let src = |edition: Option<&str>, key: Option<&str>| Source {
            iso: Pinned::parse(&format!("a.iso@sha256:{DIGEST}"), Path::new("/")).unwrap(),
            drivers: Pinned::parse(&format!("b.iso@sha256:{DIGEST}"), Path::new("/")).unwrap(),
            serial_rng_drivers: None,
            edition: edition.map(str::to_string),
            product_key: key.map(str::to_string),
        };
        assert_ne!(
            src(None, None).media_key(),
            src(Some("Windows Server 2022 Standard"), None).media_key()
        );
        // A key is in the answer file, so in the medium.
        let keyed = |key| src(None, Some(key)).media_key();
        assert_ne!(
            src(None, None).media_key(),
            keyed("AAAAA-AAAAA-AAAAA-AAAAA-AAAAA")
        );
        assert_ne!(
            keyed("AAAAA-AAAAA-AAAAA-AAAAA-AAAAA"),
            keyed("BBBBB-BBBBB-BBBBB-BBBBB-BBBBB")
        );
    }

    /// The media script parses as POSIX sh, the helper VM's shell, with and without the
    /// signature check.
    #[test]
    fn the_media_script_parses() {
        for edition in [None, Some("Windows Server 2012 SERVERSTANDARD")] {
            let script = source(edition, None).media_sh();
            assert!(!script.contains("@OLDER_WINDOWS@"));
            let status = std::process::Command::new("sh")
                .args(["-n", "-c", &script])
                .status()
                .unwrap();
            assert!(status.success());
        }
    }

    /// BIOS installs have distinct cache keys. Setup reads drivers and the qemu-ga installer
    /// from the answer CD's root. The answer file specifies one active NTFS partition and
    /// no WinPE driver paths.
    #[test]
    fn a_bios_install_has_an_answer_cd_and_an_mbr_partition() {
        let bios = source(Some("Windows Server 2008 R2 SERVERSTANDARD"), None);
        let uefi = source(Some("Windows Server 2012 R2 SERVERSTANDARD"), None);
        assert_ne!(bios.media_key(), uefi.media_key());
        assert!(bios.dockerfile().contains("xorriso") && !uefi.dockerfile().contains("xorriso"));
        let script = bios.media_sh();
        assert!(
            !script.contains("@DRIVERS@")
                && !script.contains("sgdisk")
                && !script.contains("boot.wim\"\n")
        );
        assert!(
            script.contains("viostor/$DRIVERDIR/amd64") && script.contains("\\$WinPEDriver\\$")
        );
        assert!(script.contains("\"$T/drv/$d/\"") && script.contains("/out/answer.iso"));
        let status = std::process::Command::new("sh")
            .args(["-n", "-c", &script])
            .status()
            .unwrap();
        assert!(status.success());
        let answer = bios.answer_file();
        assert_well_formed(&answer);
        assert!(answer.contains("<Active>true</Active>"));
        assert!(answer.contains("<PartitionID>1</PartitionID></InstallTo>"));
        assert!(!answer.contains("<Type>EFI</Type>") && !answer.contains("FAT32"));
        assert!(!answer.contains("PnpCustomizationsWinPE") && !answer.contains("<Path>X:"));
        assert!(answer.contains("<UseConfigurationSet>true</UseConfigurationSet>"));
        assert!(answer.contains("rd /s /q C:\\Windows\\ConfigSetRoot &amp; echo vk-install-done"));
    }

    /// A Red Hat catalog marker passes. The check fails on a virtio-win test marker or no catalogs.
    #[test]
    fn test_signed_drivers_are_refused() {
        let t = crate::testtmp::Scratch::dir(format!(
            "vk-winiso-signature-{}-{}",
            std::process::id(),
            crate::scratch::random_nonce().unwrap()
        ));
        let cat = t.join("drv/viostor/viostor.cat");
        std::fs::create_dir_all(cat.parent().unwrap()).unwrap();
        let check = |body: &[u8]| {
            std::fs::write(&cat, body).unwrap();
            let out = std::process::Command::new("sh")
                .args(["-eu", "-c", SIGNATURE_CHECK])
                .env("T", &*t)
                .env("DRIVERDIR", "2k12")
                .output()
                .unwrap();
            (
                out.status.success(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        };
        assert_eq!(
            check(b"0\x82\x01\x0cRed Hat, Inc.\x00"),
            (true, String::new())
        );
        let (ok, err) = check(b"0\x82\x01\x0cvirtio-win1\x0c0\nDev\x00");
        assert!(!ok && err.contains("2k12 drivers are test-signed"), "{err}");
        std::fs::remove_file(&cat).unwrap();
        let out = std::process::Command::new("sh")
            .args(["-eu", "-c", SIGNATURE_CHECK])
            .env("T", &*t)
            .env("DRIVERDIR", "2k12")
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && err.contains("no driver catalog in the drivers ISO's 2k12"),
            "{err}"
        );
    }

    /// Pin media keys for the default, Server 2025, Windows 11 and Server 2016, plus a base
    /// key. A new media key invalidates the corresponding install. A new base key alone
    /// lets vk settle the cached install again.
    #[test]
    fn newer_windows_keep_their_install_keys() {
        for (edition, key, media) in [
            (
                None,
                None,
                "38f9dcc9c78ef4c889d754d219443cd155c5033778f23b18735a9798232ce32a",
            ),
            (
                Some("Windows Server 2025 Standard Evaluation"),
                None,
                "52c1d84a3228a4840ebb948bf3ced0e1cd6af62b709a3d4866e68c70262ca8c4",
            ),
            (
                Some("Windows 11 Enterprise Evaluation"),
                None,
                "5c9de8346b5629a077c5d3c94c1cde37547e3126424594a9ef1a4afd1c5e81f5",
            ),
            (
                Some("Windows Server 2016 Datacenter"),
                Some("AAAAA-BBBBB-CCCCC-DDDDD-EEEEE"),
                "fc87bf42f539d35202c0c0b30d64910d5b608ab36e37aca7fbd209f0b58451fd",
            ),
        ] {
            assert_eq!(source(edition, key).media_key(), media, "{edition:?}");
        }
        assert_eq!(
            keys(&source(None, None), "x", 0).1,
            "24e9d68614379b79f15d25c68d4c3ee4ec27be0dd34c9c57a652c3ca680ade8c"
        );
    }

    /// Pin the medium's cache key, which includes [`MEDIA_ENV`].
    /// `newer_windows_keep_their_install_keys` pins the media keys used for installs.
    #[test]
    fn a_medium_is_cached_by_how_the_helper_builds_it() {
        assert_eq!(
            source(None, None).media_dir_key(),
            "18e6fc201bba5c62eea32c8b7222196d3e2630d0f1c817b1694f34496dbf1263"
        );
    }

    /// Server 2012 and 2012 R2 need their own drivers, the test signature check and a
    /// one-word WinPE argument. Newer Windows keep the original media script and shell.
    #[test]
    fn server_2012_gets_its_drivers_and_a_winpe_shell_it_runs() {
        for (edition, dir) in [
            ("Windows Server 2012 SERVERSTANDARD", "2k12"),
            ("Windows Server 2012 R2 SERVERDATACENTER", "2k12R2"),
        ] {
            let src = source(Some(edition), None);
            assert_eq!(src.driver_dir(), dir);
            assert!(src.before_2016() && !src.is_client());
            let media = src.media_sh();
            assert!(media.contains(SIGNATURE_CHECK));
            assert!(
                media.contains(r#"mkdir -p "$T/drv/$d""#)
                    && media.contains("for d in viorng pvpanic;")
            );
            let answer = src.answer_file();
            assert!(!answer.contains('@'), "every placeholder filled");
            assert!(!answer.contains(VIRTIO_WIN_MSI));
            assert!(answer.contains(&format!(
                "<Order>1</Order><CommandLine>msiexec /i C:\\vk\\{QEMU_GA_MSI} /qn /norestart"
            )));
            assert_eq!(answer.matches("<CommandLine>msiexec ").count(), 1);
            for (i, d) in ["viostor", "NetKVM", "vioserial", "viorng", "pvpanic"]
                .iter()
                .enumerate()
            {
                let key = i + 1;
                assert!(
                    answer.contains(&format!(
                        "wcm:keyValue=\"{key}\"><Path>X:\\vk\\drivers\\{d}</Path>"
                    )),
                    "{d}"
                );
            }
            assert!(src.winpeshl().contains("cmd.exe, /cX:\\vk\\setup.cmd\r\n"));
            assert_eq!(src.setup_cmd(), SETUP_CMD.replace("@LABCONFIG@\r\n", ""));
        }
        for edition in [
            None,
            Some("Windows Server 2016 Standard"),
            Some("Windows 11 Pro"),
        ] {
            let src = source(edition, None);
            assert!(!src.before_2016());
            assert_eq!(src.media_sh(), MEDIA_SH.replace("@OLDER_WINDOWS@\n", ""));
            assert_eq!(src.winpeshl(), WINPESHL);
        }
    }

    /// Server 2012 and 2012 R2 use distinct driver directories. Only Server 2008 R2 uses
    /// the BIOS. vk rejects unknown editions and flags.
    #[test]
    fn editions_name_their_windows() {
        assert_eq!(
            edition_dir("Windows Server 2012 R2 SERVERSTANDARD"),
            Some("2k12R2")
        );
        assert_eq!(
            edition_dir("windows server 2012 serverdatacenter"),
            Some("2k12")
        );
        assert_eq!(
            edition_dir("Windows Server 2008 R2 SERVERENTERPRISE"),
            Some("2k8R2")
        );
        assert_eq!(edition_dir("Windows Server 2003 Enterprise"), Some("2k3"));
        let stage = |edition: &str| {
            let mut flags = vec![
                ("edition".to_string(), edition.to_string()),
                ("drivers".to_string(), format!("vw.iso@sha256:{DIGEST}")),
            ];
            if edition.contains("2008 R2") {
                flags.push((
                    "serial-rng-drivers".to_string(),
                    format!("old.iso@sha256:{DIGEST}"),
                ));
            }
            Source::of_stage(
                &format!("winiso:ws.iso@sha256:{DIGEST}"),
                &flags,
                Path::new("/"),
            )
        };
        assert!(
            !stage("Windows Server 2012 SERVERSTANDARD")
                .unwrap()
                .unwrap()
                .bios()
        );
        let w2k8 = stage("Windows Server 2008 R2 SERVERSTANDARD")
            .unwrap()
            .unwrap();
        assert!(w2k8.bios() && w2k8.legacy() && w2k8.before_2016());
        let mut flags = vec![("firmware".to_string(), "bios".to_string())];
        flags.push(("drivers".to_string(), format!("vw.iso@sha256:{DIGEST}")));
        let err = Source::of_stage(
            &format!("winiso:ws.iso@sha256:{DIGEST}"),
            &flags,
            Path::new("/"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("unknown flag --firmware"), "{err}");
        let err = stage("Windows Server 2000 Advanced Server").unwrap_err();
        assert!(err.to_string().contains("Server 2008 R2 to 2025"), "{err}");
    }

    /// Server 2008 R2's PowerShell 2.0 lacks the ScheduledTasks, CIM and NetConnection
    /// cmdlets: its first logon and settle script use schtasks.exe and WMI instead.
    #[test]
    fn server_2008_r2_scripts_need_only_powershell_2() {
        let newer = source(Some("Windows Server 2012 R2 SERVERSTANDARD"), None).media_sh();
        let source = Source {
            edition: Some("Windows Server 2008 R2 SERVERSTANDARD".to_string()),
            ..source(None, None)
        };
        let answer = source.answer_file();
        assert!(!answer.contains("ScheduledTask"), "{answer}");
        assert!(answer.contains(&format!(
            r#"schtasks /create /f /tn "vk qemu-ga" /ru SYSTEM /rl highest /sc onstart /tr "cmd /c sc query QEMU-GA || msiexec /i C:\vk\{QEMU_GA_MSI} /qn"#
        )));
        assert!(!answer.contains("@SECOND_MSI@") && !answer.contains('@'));
        let media = source.media_sh();
        // WinPE takes viorng and pvpanic too, and vioserial and viorng from the older drivers.
        assert!(media.contains("for d in viorng pvpanic; do"), "{media}");
        assert!(media.contains("for d in vioserial viorng; do"), "{media}");
        assert!(!media.contains(VIRTIO_WIN_MSI), "{media}");
        assert!(media.contains(r#"cp "$T/vw/guest-agent/qemu-ga-x86_64.msi" "$T/iso/sources"#));
        assert_eq!(newer.matches(VIRTIO_WIN_MSI).count(), 2);
        let settle = settle_script(true);
        for ps3 in [
            "CimInstance",
            "ScheduledTask",
            "NetConnectionProfile",
            "Where-Object SID",
        ] {
            assert!(!settle.contains(ps3), "{ps3} in {settle}");
        }
        assert!(settle.contains("Where-Object { $_.SID -like 'S-1-5-21-*-500' }"));
        assert!(settle.contains(r#"schtasks /delete /f /tn "vk qemu-ga""#));
        assert!(settle.contains(r#"/tn "vk qemu-ga watch""#));
        assert!(settle.contains("TimeOutValue -Value 255"));
        assert!(settle.trim_end().ends_with("exit 0"));
        assert_eq!(settle_script(false), SETTLE_PS1);
    }

    #[test]
    fn setup_stalls_on_a_disk_barely_written_past_its_window() {
        let late = SETUP_STALL + Duration::from_secs(1);
        assert!(setup_stalled(SETUP_STARTED_BYTES - 1, late));
        assert!(setup_stalled(0, late));
        assert!(!setup_stalled(SETUP_STARTED_BYTES, late));
        assert!(!setup_stalled(0, SETUP_STALL));
    }

    #[test]
    fn setup_starts_once_the_disk_reaches_the_threshold() {
        assert!(!setup_started(0));
        assert!(!setup_started(SETUP_STARTED_BYTES - 1));
        assert!(setup_started(SETUP_STARTED_BYTES));
    }

    #[test]
    fn a_failed_winpe_is_told_by_its_console() {
        assert!(says(b"boot\r\nvk-install-failed\r\n", SETUP_FAILED));
        assert!(!says(b"boot\r\n", SETUP_FAILED));
        // libkrun's BIOS halt marker.
        assert!(says(b"pvbios: no bootable disk\r\n", NO_BOOT_DISK));
        // The marker's write is backgrounded and bounded: a blocked COM1 still powers off.
        let (_, failed) = SETUP_CMD.split_once(":failed\r\n").unwrap();
        let lines: Vec<&str> = failed.lines().collect();
        assert_eq!(
            lines,
            [
                format!("start \"\" /b cmd /c \"echo {SETUP_FAILED}>COM1\"").as_str(),
                "ping -n 3 127.0.0.1 >nul",
                "wpeutil shutdown",
                "exit /b 1",
            ]
        );
        // Only a missing medium is reported: Setup's own failures show at the settle.
        assert!(!SETUP_CMD.contains("errorlevel"));
    }

    #[test]
    fn the_answer_file_is_well_formed_xml_with_the_edition_escaped() {
        let src = Source {
            iso: Pinned::parse(&format!("a.iso@sha256:{DIGEST}"), Path::new("/")).unwrap(),
            drivers: Pinned::parse(&format!("b.iso@sha256:{DIGEST}"), Path::new("/")).unwrap(),
            serial_rng_drivers: None,
            edition: Some("Windows Server 2025 R&D <\"x\">".to_string()),
            product_key: None,
        };
        let answer = src.answer_file();
        assert!(
            answer.contains("<Value>Windows Server 2025 R&amp;D &lt;&quot;x&quot;&gt;</Value>")
        );
        assert_well_formed(&answer);
        assert_well_formed(&ANSWER_TEMPLATE.replace('@', ""));
    }

    /// Fail unless `xml` is well-formed as far as an answer file needs: balanced tags, no
    /// stray `<`, every `&` an entity.
    fn assert_well_formed(xml: &str) {
        let mut open: Vec<&str> = Vec::new();
        let mut rest = xml;
        let check_text = |text: &str| {
            for (i, _) in text.match_indices('&') {
                let entity = &text[i..];
                assert!(
                    ["&amp;", "&lt;", "&gt;", "&quot;", "&apos;"]
                        .iter()
                        .any(|e| entity.starts_with(e)),
                    "bare & in {text:?}"
                );
            }
        };
        while let Some(start) = rest.find('<') {
            check_text(&rest[..start]);
            rest = &rest[start..];
            let end = if rest.starts_with("<!--") {
                rest.find("-->").expect("unclosed comment") + 3
            } else {
                let end = rest.find('>').expect("unclosed tag") + 1;
                let tag = &rest[1..end - 1];
                assert!(!tag.contains('<'), "stray < in {tag:?}");
                check_text(tag);
                if let Some(name) = tag.strip_prefix('/') {
                    assert_eq!(open.pop(), Some(name), "mismatched </{name}>");
                } else if !tag.starts_with('?') && !tag.ends_with('/') {
                    open.push(tag.split_whitespace().next().unwrap());
                }
                end
            };
            rest = &rest[end..];
        }
        check_text(rest);
        assert!(open.is_empty(), "unclosed {open:?}");
    }

    #[test]
    fn helper_mounts_refuse_a_path_their_separator_would_split() {
        assert_eq!(
            volume(Path::new("/isos"), "/in/iso:ro").unwrap(),
            "/isos:/in/iso:ro"
        );
        assert!(volume(Path::new("/is:os"), "/in/iso:ro").is_err());
    }

    #[test]
    fn passwords_are_random_and_quote_free() {
        let a = random_password().unwrap();
        assert_ne!(a, random_password().unwrap());
        assert!(!a.contains(['\'', '"']));
        assert!(a.len() >= 20);
    }

    /// A medium outside the build context is taken only with an approved digest, whether it
    /// would be fetched or is in the media cache already; one in the context only when its
    /// bytes have the pinned digest.
    #[test]
    fn approved_media_hold_even_for_a_cached_medium() {
        let dir = std::env::temp_dir().join(format!("vk-winiso-approved-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cache = dir.join("winiso");
        let (iso, drivers) = ("11".repeat(32), "22".repeat(32));
        let source = Source {
            iso: Pinned {
                url: None,
                path: dir.join("context/ws.iso"),
                sha256: iso.clone(),
            },
            drivers: Pinned {
                url: None,
                path: dir.join("context/virtio.iso"),
                sha256: drivers.clone(),
            },
            serial_rng_drivers: None,
            edition: None,
            product_key: None,
        };
        // A medium another build made from those digests.
        let made = cache.join("media").join(source.media_dir_key());
        std::fs::create_dir_all(&made).unwrap();
        for file in ["media.img", "complete"] {
            std::fs::write(made.join(file), b"").unwrap();
        }
        let refs = crate::bundle::cache::Refs::default();
        fn with<'a>(cache: &'a Path, approved: Option<&'a [String]>) -> MediaSource<'a> {
            MediaSource {
                dir: cache,
                registry: Err(NO_REGISTRY),
                approved,
                downloads: &OFFLINE,
            }
        }
        assert!(matches!(
            media(&source, with(&cache, None), &refs).unwrap(),
            Medium::Disk(m) if m == made.join("media.img")
        ));
        let only_iso = [iso.clone()];
        let err = format!(
            "{:#}",
            media(&source, with(&cache, Some(&only_iso)), &refs).unwrap_err()
        );
        assert!(
            err.contains("[executor] windows_media") && err.contains(&drivers),
            "{err}"
        );
        let both = [iso.clone(), drivers.clone()];
        assert!(matches!(
            media(&source, with(&cache, Some(&both)), &refs).unwrap(),
            Medium::Disk(m) if m == made.join("media.img")
        ));
        // In the context with other bytes: refused before the cached medium is trusted.
        std::fs::create_dir_all(dir.join("context")).unwrap();
        std::fs::write(&source.drivers.path, b"not the pinned bytes").unwrap();
        let err = format!(
            "{:#}",
            media(&source, with(&cache, Some(&only_iso)), &refs).unwrap_err()
        );
        assert!(err.contains("the Dockerfile pins"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Making a medium references it and each ISO it reads from the cache, fetched there or
    /// linked there from the same bytes under another name, before it looks at them.
    #[test]
    fn a_medium_references_the_isos_it_reads_from_the_cache() {
        let dir = std::env::temp_dir().join(format!("vk-winiso-media-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cache = dir.join("winiso");
        let (iso, drivers) = ("11".repeat(32), hex(&Sha256::digest(b"drivers")));
        // The ISO fetched under its own name; the drivers under another one.
        let fetched = cache.join("iso").join(&iso);
        let linked = cache.join("iso").join(&drivers);
        for d in [&fetched, &linked] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(fetched.join("ws.iso"), b"not the pinned bytes").unwrap();
        std::fs::write(linked.join("other.iso"), b"drivers").unwrap();
        let source = Source {
            iso: Pinned {
                url: None,
                path: dir.join("context/ws.iso"),
                sha256: iso,
            },
            drivers: Pinned {
                url: None,
                path: dir.join("context/virtio.iso"),
                sha256: drivers,
            },
            serial_rng_drivers: None,
            edition: None,
            product_key: None,
        };
        let refs = crate::bundle::cache::Refs::default();
        // Stops at the ISO's digest, which these bytes do not have.
        let from = MediaSource {
            dir: &cache,
            registry: Err(NO_REGISTRY),
            approved: None,
            downloads: &OFFLINE,
        };
        assert!(media(&source, from, &refs).is_err());
        assert!(linked.join("virtio.iso").exists(), "the drivers are linked");
        assert!(refs.holds(&cache.join("media").join(source.media_dir_key())));
        assert!(refs.holds(&fetched) && refs.holds(&linked));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
