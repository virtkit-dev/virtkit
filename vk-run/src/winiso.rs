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
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

use crate::build::{add, hex, parser};
use crate::qga::Client;
use crate::vmm::Disk;
use crate::wincache::{BUILT_DISK, Discarded, Lookup, Scratch, has, write_new};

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

/// The directory of the digest stamps ([`Pinned::verify`]) in the cache of media.
const VERIFIED: &str = "verified";

/// What a Dockerfile names a file of its job's pipeline by: `iso:pipeline/<path>`, unpinned.
const PIPELINE_REF: &str = crate::pipeline::PIPELINE_REF;

/// Internal replacement for [`PIPELINE_REF`] after [`pin_pipeline`]. Reject it in
/// Dockerfiles so only the job can supply the digest it read.
const PIPELINE_SCHEME: &str = "pipeline://";

/// The path of the pipeline's file `spec` names, `None` for any other medium.
pub fn pipeline_path(spec: &str) -> Option<&str> {
    spec.strip_prefix(PIPELINE_REF)
        .filter(|path| !path.contains("@sha256:"))
}

/// Pin `spec`, when it names a file of the job's pipeline, to the digest `pins` has for it.
/// Outside a CI job there are none.
pub(crate) fn pin_pipeline(
    spec: &mut String,
    pins: Option<&std::collections::BTreeMap<String, String>>,
) -> Result<()> {
    if spec.starts_with(PIPELINE_SCHEME) {
        bail!("{spec}: write {PIPELINE_REF}<path>");
    }
    let Some(path) = pipeline_path(spec) else {
        return Ok(());
    };
    let Some(pins) = pins else {
        bail!(
            "{spec} is a file of a CI job's pipeline: only a service that job builds installs from \
             it. Pin a file of the build context as {spec}@sha256:<hex digest>"
        );
    };
    let sha256 = pins
        .get(path)
        .with_context(|| format!("{spec}: its digest was not read"))?;
    *spec = format!("{PIPELINE_SCHEME}{path}@sha256:{sha256}");
    Ok(())
}

/// A file named with the digest it must have: `<path or URL>@sha256:<hex>`.
#[derive(Debug, Clone, PartialEq)]
pub struct Pinned {
    /// Local path, or just the file name for a URL.
    pub path: PathBuf,
    /// HTTP(S) fallback when neither the media cache nor the registry has the file.
    pub url: Option<String>,
    /// The file's path among those of the job's pipeline, for one given as `pipeline/<path>`.
    pub pipeline: Option<String>,
    pub sha256: String,
}

impl Pinned {
    /// `spec` with its path resolved against `context`.
    pub(crate) fn parse(spec: &str, context: &Path) -> Result<Pinned> {
        let Some((path, digest)) = spec.rsplit_once("@sha256:") else {
            bail!("{spec}: expected <path>@sha256:<hex digest>");
        };
        let sha256 = digest.to_ascii_lowercase();
        if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("{spec}: the sha256 digest must be 64 hex digits");
        }
        if let Some(path) = path.strip_prefix(PIPELINE_SCHEME) {
            let name = Path::new(path)
                .file_name()
                .with_context(|| format!("{spec}: it names no file"))?;
            return Ok(Pinned {
                path: name.into(),
                url: None,
                pipeline: Some(path.to_string()),
                sha256,
            });
        }
        let url = parser::is_url(path).then(|| path.to_string());
        let path = match &url {
            Some(url) => match add::url_file_name(url).as_str() {
                "" | "." | ".." | "__unnamed__" => bail!("{spec}: the URL names no file"),
                name => PathBuf::from(name),
            },
            None if path.contains("://") => bail!("{spec}: only http and https are fetched"),
            None => context.join(path),
        };
        Ok(Pinned {
            path,
            url,
            pipeline: None,
            sha256,
        })
    }

    /// Whether the Dockerfile names an existing local file.
    pub(crate) fn is_here(&self) -> bool {
        self.url.is_none() && self.pipeline.is_none() && self.path.exists()
    }

    /// The file as the Dockerfile names it.
    fn shown(&self) -> String {
        match (&self.pipeline, &self.url) {
            (Some(path), _) => format!("{PIPELINE_REF}{path}"),
            (None, Some(url)) => url.clone(),
            (None, None) => self.path.display().to_string(),
        }
    }

    /// Check the file's digest, remembering a match (by path, size, mtime, inode and ctime)
    /// under `cache` so an 8 GB ISO is hashed once. What opens it next does so by its path, so
    /// the file checked has to be there still.
    fn verify(&self, cache: &Path) -> Result<()> {
        let file = self.open_verified(cache)?;
        self.is_still(&file)
    }

    /// Verify the open, read-only file so replacing its path cannot redirect the reader.
    pub(crate) fn open_verified(&self, cache: &Path) -> Result<std::fs::File> {
        let mut file = std::fs::File::open(&self.path)
            .with_context(|| format!("reading {}", self.path.display()))?;
        let meta = file
            .metadata()
            .with_context(|| format!("{}", self.path.display()))?;
        if !self.is_verified(cache, &meta)? {
            eprintln!("virtkit: checking {}", self.path.display());
            let got = sha256_of(&mut file, &self.path)?;
            if got != self.sha256 {
                bail!(
                    "{}: sha256 is {got}, the Dockerfile pins {}",
                    self.path.display(),
                    self.sha256
                );
            }
            self.remember(cache, &meta)?;
        }
        Ok(file)
    }

    fn metadata(&self) -> Result<std::fs::Metadata> {
        std::fs::metadata(&self.path).with_context(|| format!("{}", self.path.display()))
    }

    /// The name of the digest stamp for the file's metadata `meta`.
    fn stamp(&self, meta: &std::fs::Metadata) -> String {
        // The inode and change time too: a stamp names this very file, which nothing can
        // replace keeping both, so a stamp for another file at the same path is no stamp.
        hex(&Sha256::digest(
            format!(
                "{}\0{}\0{}\0{}\0{}\0{}",
                self.path.display(),
                meta.len(),
                meta.mtime(),
                meta.ino(),
                meta.ctime(),
                self.sha256
            )
            .as_bytes(),
        ))
    }

    /// Whether the file with the metadata `meta` was found to match its digest before.
    fn is_verified(&self, cache: &Path, meta: &std::fs::Metadata) -> Result<bool> {
        let stamp = crate::wincache::read_record(&cache.join(VERIFIED), &self.stamp(meta))?;
        Ok(stamp.is_some())
    }

    /// Record that the file with the metadata `meta` matches its digest.
    fn remember(&self, cache: &Path, meta: &std::fs::Metadata) -> Result<()> {
        let digest = self.sha256.as_bytes();
        crate::wincache::write_record(&cache.join(VERIFIED), &self.stamp(meta), digest)
    }

    /// That `file` is what the path names.
    fn is_still(&self, file: &std::fs::File) -> Result<()> {
        let (there, meta) = (self.metadata()?, file.metadata()?);
        if (there.dev(), there.ino()) != (meta.dev(), meta.ino()) {
            bail!("{} was replaced meanwhile", self.path.display());
        }
        Ok(())
    }

    /// Try the Dockerfile's local file, then the cache in `from`. On a miss, fetch once
    /// by digest from the registry ([`crate::files`]). Fall back to the URL if network
    /// policy allows it. Without a URL, explain why the required registry is unavailable.
    /// Keep the filename for the install script. For these sources, when an allowlist
    /// applies, only approved digests
    /// are taken from outside the build context ([`Pinned::check_approved`]).
    pub(crate) fn local_or_fetched(&self, from: MediaSource<'_>) -> Result<Pinned> {
        if self.is_here() {
            return Ok(self.clone());
        }
        self.check_approved(from.approved)?;
        let cache = from.dir;
        let name = self
            .path
            .file_name()
            .with_context(|| format!("{}: no file name", self.path.display()))?;
        let dir = cache.join("iso").join(&self.sha256);
        let local = Pinned {
            url: None,
            pipeline: None,
            path: dir.join(name),
            sha256: self.sha256.clone(),
        };
        if has(&dir, name)? {
            return Ok(local);
        }
        // The same bytes, fetched under another name: linked rather than fetched again. Only
        // a fetch, which checks the digest, publishes a file there; its staging files are
        // dotfiles. One that has another digest all the same, or a link that fails (another
        // filesystem, or a concurrent build's link already there), falls back to a fetch.
        if let Some(path) = crate::wincache::any_file(&dir)? {
            let other = Pinned {
                url: None,
                pipeline: None,
                path,
                sha256: self.sha256.clone(),
            };
            if let Ok(file) = other.open_verified(cache)
                && std::fs::hard_link(&other.path, &local.path).is_ok()
            {
                local.is_still(&file)?;
                // The link changed the inode's ctime: restamp both names.
                let meta = file.metadata()?;
                local.remember(cache, &meta)?;
                other.remember(cache, &meta)?;
                return Ok(local);
            }
        }
        if let Some(path) = &self.pipeline {
            let space = from.space.context("no pipeline to fetch it from")?;
            std::fs::create_dir_all(&dir).with_context(|| dir.display().to_string())?;
            eprintln!("virtkit: fetching {}", self.shown());
            let file = space.fetch(path, &self.sha256, &local.path)?;
            local.remember(cache, &file.metadata()?)?;
            return Ok(local);
        }
        let rg = match (from.registry, &self.url) {
            (Ok(rg), _) => Some(rg),
            (Err(_), Some(_)) => None,
            (Err(why), None) => bail!("{}: no such file, and {why}", self.shown()),
        };
        std::fs::create_dir_all(&dir).with_context(|| dir.display().to_string())?;
        let fetched = match rg {
            Some(rg) => {
                eprintln!(
                    "virtkit: fetching {} from the build cache ({}:{})",
                    self.shown(),
                    crate::files::BY_DIGEST,
                    self.sha256
                );
                crate::files::fetch(rg, &self.sha256, &local.path).with_context(|| self.shown())
            }
            None => Ok(None),
        };
        let file = match (fetched, &self.url) {
            (Ok(Some(file)), _) => file,
            (missing, Some(url)) => {
                if let Err(e) = missing {
                    eprintln!("virtkit: warning: {e:#}");
                }
                eprintln!("virtkit: downloading {url}");
                add::download_pinned(from.downloads, url, &self.sha256, &local.path)?;
                local.open_verified(cache)?;
                return Ok(local);
            }
            (Err(e), None) => return Err(e),
            (Ok(None), None) => bail!(
                "{}: no such file, nor in the build cache: put it there with \
                 `vk registry put {}`",
                self.shown(),
                self.shown()
            ),
        };
        // The fetch checked the digest as the bytes came in.
        local.remember(cache, &file.metadata()?)?;
        Ok(local)
    }

    /// Refuse the medium when `approved` is given and lacks its digest: the registry's file
    /// store holds whatever anyone put there, and a placed job's Dockerfile names the digest.
    /// Pipeline files belong to the job like its build context. The registry supplies
    /// their digests.
    fn check_approved(&self, approved: Option<&[String]>) -> Result<()> {
        if self.pipeline.is_none() && approved.is_some_and(|a| !a.contains(&self.sha256)) {
            bail!(
                "{}: not in the build context, and its digest {} is not one this node takes \
                 for a job: list it in [executor] windows_media",
                self.shown(),
                self.sha256
            );
        }
        Ok(())
    }

    /// The file itself, past any symlink: the helper VM sees only the directory mounted for it.
    fn real_path(&self) -> Result<PathBuf> {
        std::fs::canonicalize(&self.path).with_context(|| format!("{}", self.path.display()))
    }

    fn file_name(&self) -> Result<String> {
        let path = self.real_path()?;
        path.file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
            .with_context(|| format!("{}: no file name", path.display()))
    }

    fn dir(&self) -> Result<PathBuf> {
        let path = self.real_path()?;
        path.parent()
            .map(Path::to_path_buf)
            .with_context(|| format!("{}: no directory", path.display()))
    }
}

/// The sha256 of the file at `path`, in hex, read a piece at a time.
pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file =
        std::fs::File::open(path).with_context(|| format!("reading {}", path.display()))?;
    sha256_of(&mut file, path)
}

/// Hash `file` from its current offset, reporting errors against `path`. Return SHA-256 in hex.
fn sha256_of(file: &mut std::fs::File, path: &Path) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        match file.read(&mut buf) {
            Ok(0) => return Ok(hex(&hasher.finalize())),
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }
}

/// The value of the flag `name` among `flags`, the `(name, value)` pairs of a `FROM` or `RUN`.
pub fn flag<'a>(flags: &'a [(String, String)], name: &str) -> Option<&'a str> {
    flags
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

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
    fn media_key(&self) -> String {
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

/// [`base`] caches two layers under separate keys. The installer writes the first, then
/// the installed system boots on its own to produce the settled base.
pub trait Installer {
    /// The stage's scheme, naming it in messages.
    fn label(&self) -> &'static str;

    /// The media it installs from.
    fn pins(&self) -> Vec<&Pinned>;

    /// Key the install by disk size in bytes and, for installers that size partitions by
    /// memory, by `mem`.
    fn install_key(&self, disk_size: u64, mem: &str) -> String;

    /// Cache key for the base layer built from `install`.
    fn base_key(&self, install: &str) -> String;

    /// Keep a completed install for another attempt if its first boot fails.
    fn keeps_unsettled_install(&self) -> bool {
        false
    }

    /// Install from `media` onto a fresh [`BUILT_DISK`] of `disk_size` bytes in `scratch`.
    /// Register the cache entries used by this install in `refs`.
    #[allow(clippy::too_many_arguments)]
    fn install(
        &self,
        scratch: &Scratch,
        disk_size: u64,
        cpus: u32,
        mem: &str,
        media: MediaSource<'_>,
        refs: &crate::wincache::Refs,
    ) -> Result<()>;

    /// Boot the installed `disk` in `scratch` until ready for build steps, then power off.
    /// Return the password vk assigned, or an empty string if it assigned none.
    fn settle(&self, scratch: &Scratch, disk: &Path, cpus: u32, mem: &str) -> Result<String>;

    /// The `base.json` record for the base layer, including `password`.
    fn record(&self, password: &str) -> serde_json::Value;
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
        refs: &crate::wincache::Refs,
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

/// A base layer's disk, key and Administrator password from first boot. The password
/// is empty if vk assigned none.
#[derive(Debug, Clone)]
pub struct Base {
    pub disk: PathBuf,
    pub password: String,
    pub key: String,
    /// A registry-only base's manifest digest; [`pull_base`] puts its disk at `disk` when needed.
    pub pending: Option<String>,
}

/// The base layer `key` recorded in its directory `dir`, if `dir` holds one.
pub fn read_base(dir: &Path, key: &str) -> Result<Option<Base>> {
    let path = dir.join("base.json");
    let Some(text) = crate::wincache::read(dir, "base.json")? else {
        return Ok(None);
    };
    let password = serde_json::from_str::<serde_json::Value>(&text)
        .with_context(|| format!("parsing {}", path.display()))?["password"]
        .as_str()
        .with_context(|| format!("{}: no password", path.display()))?
        .to_string();
    Ok(Some(Base {
        disk: crate::wincache::layer_disk(dir)?,
        password,
        key: key.to_string(),
        pending: None,
    }))
}

/// Write `record`, a base layer's `base.json`, into its unpublished directory `tmp`, readable
/// by its owner only: it holds the Administrator password.
fn write_base_record(tmp: &vk_fs::Dir, record: &serde_json::Value) -> Result<()> {
    let record = serde_json::to_string_pretty(record)?;
    crate::wincache::write_new(tmp, "base.json", 0o600, record.as_bytes())
}

/// The disk of the base layer `key` if `cache` holds it.
pub fn cached_base(cache: &Path, key: &str) -> Result<Option<PathBuf>> {
    let dir = cache.join("settled").join(key);
    let there = has(&dir, "base.json")?;
    there.then(|| crate::wincache::layer_disk(&dir)).transpose()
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
fn install_key(media_key: &str, disk_size: u64) -> String {
    hex(&Sha256::digest(
        format!("winiso-install-v1\0{media_key}\0{disk_size}").as_bytes(),
    ))
}

/// The keys of the install `first` names after `reinstalls` `--reinstall`s, and of its base
/// layer. A cache that never reinstalled keeps its keys.
fn keys(source: &dyn Installer, first: &str, reinstalls: u32) -> (String, String) {
    let install = if reinstalls == 0 {
        first.to_string()
    } else {
        hex(&Sha256::digest(
            format!("{first}\0reinstall {reinstalls}").as_bytes(),
        ))
    };
    let base = source.base_key(&install);
    (install, base)
}

/// The directory of the counts of [`reinstalls`] in the cache of installs.
const REINSTALLS: &str = "reinstalls";

/// How many times `--reinstall` re-keyed the install first keyed `first`, as counted in `cache`.
fn reinstalls(cache: &Path, first: &str) -> Result<u32> {
    let count = crate::wincache::read_record(&cache.join(REINSTALLS), first)?;
    Ok(count.and_then(|n| n.trim().parse().ok()).unwrap_or(0))
}

/// Count one more reinstall of `first` in `cache`.
fn count_reinstall(cache: &Path, first: &str) -> Result<()> {
    let count = (reinstalls(cache, first)? + 1).to_string();
    crate::wincache::write_record(&cache.join(REINSTALLS), first, count.as_bytes())
}

/// Where a build's install media come from: their cache `dir`, its entries keyed by the
/// pinned digests, and the `registry` missing ones are fetched from by digest, or why there is
/// none. With `approved`, a medium not in the build context must have one of those digests,
/// whether it would be fetched or found in the cache.
#[derive(Clone, Copy)]
pub struct MediaSource<'a> {
    pub dir: &'a Path,
    pub registry: Result<&'a crate::config::Registry, &'a str>,
    pub approved: Option<&'a [String]>,
    /// The network policy of the media's URLs.
    pub downloads: &'a add::Fetch,
    /// The files of the job's pipeline, for a medium that is one of them.
    pub space: Option<&'a crate::space::Space>,
}

/// Why a build outside a placed job has no registry to fetch media from.
pub const NO_REGISTRY: &str = "no build cache registry to fetch it from";

/// Mark the media `source` pins as in use in `rg`, so the registry's retention keeps them for
/// as long as builds use what was installed from them. Best effort: only the asking matters,
/// not the answer, and an unreachable registry costs each build the client's timeout per
/// medium, not the build. With `approved`, only those digests are asked for. A pipeline's file
/// is kept by its pipeline.
fn keep_media(rg: &crate::config::Registry, source: &dyn Installer, approved: Option<&[String]>) {
    for pinned in source.pins() {
        if pinned.pipeline.is_none() && approved.is_none_or(|a| a.contains(&pinned.sha256)) {
            crate::files::exists(rg, &pinned.sha256);
        }
    }
}

/// Get or build `source`'s base layer on a `disk_size`-byte disk in `cache`; with `reinstall`,
/// a new one under new keys. Cache the install by its medium and disk size, and the settle
/// overlay by the install and settle step, so changing the settle does not reinstall. Media
/// come from `media`; every build keeps them alive in its registry. Remote bases are pulled
/// from `registry`, and locally built bases are pushed there ([`crate::wincache`]).
/// Base dependencies, down to the install, are referenced into `refs` once local;
/// remote dependencies only after pulling.
#[allow(clippy::too_many_arguments)]
pub fn base(
    source: &dyn Installer,
    disk_size: u64,
    cpus: u32,
    mem: &str,
    cache: &Path,
    media: MediaSource<'_>,
    reinstall: bool,
    registry: Option<&crate::config::Registry>,
    pull: bool,
    refs: &crate::wincache::Refs,
) -> Result<Base> {
    let first = source.install_key(disk_size, mem);
    if reinstall {
        // Unlocked: concurrent `--reinstall`s may count once and share the new install, which
        // is harmless; counted before the install, so every build from now on uses the new keys.
        count_reinstall(cache, &first)?;
    }
    let (install_key, key) = keys(source, &first, reinstalls(cache, &first)?);
    let dir = cache.join("settled").join(&key);
    // Referenced before it is looked at, so a sweep cannot take it between the two; what it
    // stands on, before its disk is read.
    refs.reference(&dir)?;
    let root = cache.parent().context("an install cache with no parent")?;
    let here = |base: Base| -> Result<Base> {
        refs.reference_chain(root, &base.disk)?;
        Ok(base)
    };
    if let Some(base) = read_base(&dir, &key)? {
        eprintln!("virtkit: {}: base {} (cached)", source.label(), &key[..12]);
        if let Ok(rg) = media.registry {
            keep_media(rg, source, media.approved);
        }
        return here(base);
    }
    if let Ok(rg) = media.registry {
        keep_media(rg, source, media.approved);
    }
    let Some(rg) = registry else {
        return here(make_base(
            source,
            disk_size,
            cpus,
            mem,
            cache,
            &install_key,
            &key,
            media,
            refs,
        )?);
    };
    // Reinstall counts are host-local: another host may have the same key, but pulling its
    // install would skip the requested reinstall.
    let first = if reinstall || !pull {
        Lookup::Missing
    } else {
        remote_base(rg, source.label(), &dir, &key)
    };
    let failed = matches!(first, Lookup::Failed);
    if let Lookup::Found(base) = first {
        return Ok(base);
    }
    // Held while this host installs, so the others wait for its push.
    let _lock = crate::wincache::lock(rg, &key, &format!("{} install", source.label()));
    if let Some(base) = read_base(&dir, &key)? {
        eprintln!("virtkit: {}: base {} (cached)", source.label(), &key[..12]);
        return here(base);
    }
    // Check for a push during the lock wait, unless the first lookup failed.
    if !reinstall
        && pull
        && !failed
        && let Lookup::Found(base) = remote_base(rg, source.label(), &dir, &key)
    {
        return Ok(base);
    }
    let base = make_base(
        source,
        disk_size,
        cpus,
        mem,
        cache,
        &install_key,
        &key,
        media,
        refs,
    )?;
    // A disk built on this host, not pulled, is pushed. A concurrent build here that placed
    // its own first may push the same base too, which is harmless.
    if base.disk.ends_with(crate::wincache::BUILT_DISK) {
        let path = dir.join("base.json");
        let record: serde_json::Value = serde_json::from_str(
            &crate::wincache::read(&dir, "base.json")?
                .with_context(|| format!("{} is gone", path.display()))?,
        )
        .with_context(|| format!("parsing {}", path.display()))?;
        if let Err(e) =
            crate::wincache::push(rg, &key, &base.disk, &refs.chunk_dirs(), None, record)
        {
            eprintln!(
                "virtkit: warning: pushing base {} failed: {e:#}",
                &key[..12]
            );
        }
    }
    here(base)
}

/// The base layer `key` the build cache `rg` holds, to be pulled into its directory `dir` when
/// something needs its disk ([`pull_base`]). `Missing` when the registry does not have it, or
/// has it without the password a base must record; a failed lookup costs an install here.
fn remote_base(rg: &crate::config::Registry, label: &str, dir: &Path, key: &str) -> Lookup<Base> {
    let (digest, record) = match crate::wincache::remote(rg, key) {
        Ok(Some(found)) => found,
        Ok(None) => return Lookup::Missing,
        Err(e) => {
            eprintln!(
                "virtkit: warning: looking up base {} in the build cache failed, installing \
                 here: {e:#}",
                &key[..12]
            );
            return Lookup::Failed;
        }
    };
    let Some(password) = record["password"].as_str() else {
        eprintln!(
            "virtkit: warning: the build cache's base {} has no password; installing again",
            &key[..12]
        );
        return Lookup::Missing;
    };
    eprintln!("virtkit: {label}: base {} (in the build cache)", &key[..12]);
    Lookup::Found(Base {
        disk: dir.join(crate::wincache::PULLED_DISK),
        password: password.to_string(),
        key: key.to_string(),
        pending: Some(digest),
    })
}

/// Pull the base layer `key`, the build cache's manifest `digest`, into its directory under
/// `cache`, with its record. What boots over it with `refs` reads the chunks pulled.
pub fn pull_base(
    rg: &crate::config::Registry,
    cache: &Path,
    key: &str,
    digest: &str,
    refs: &crate::wincache::Refs,
) -> Result<()> {
    let dir = cache.join("settled").join(key);
    if has(&dir, "base.json")? {
        return Ok(());
    }
    let root = cache.parent().unwrap_or(cache);
    // Held until the base is published, so a sweep keeps the chunks its view reads.
    let chunks = crate::wincache::hold_chunks(root)?;
    let tmp = chunks.scratch(crate::wincache::SETTLED, key)?;
    let placed = (|| {
        let (record, from) = crate::wincache::pull(rg, &chunks, key, Some(digest), &tmp)?
            .with_context(|| {
                format!(
                    "base {}: gone from the build cache since this build found it there; build \
                     again",
                    &key[..12]
                )
            })?;
        write_base_record(tmp.dir(), &record)?;
        chunks.publish(&tmp, from, refs)
    })();
    if placed.is_err() {
        tmp.remove();
    }
    placed
}

/// Install `source` on a `disk_size`-byte disk, or take the install `install_key` from `cache`,
/// and settle it into the base layer `key`, its media from `media`.
/// What it uses is referenced into `refs`, the install among them.
#[allow(clippy::too_many_arguments)]
fn make_base(
    source: &dyn Installer,
    disk_size: u64,
    cpus: u32,
    mem: &str,
    cache: &Path,
    install_key: &str,
    key: &str,
    media: MediaSource<'_>,
    refs: &crate::wincache::Refs,
) -> Result<Base> {
    let dir = cache.join("settled").join(key);
    let root = cache
        .parent()
        .context("a Windows install cache with no parent")?;

    let install_dir = cache.join("install").join(install_key);
    // Referenced before it is looked at, so a sweep cannot take it between the two.
    refs.reference(&install_dir)?;
    if !has(&install_dir, "installed")? {
        let scratch = refs.scratch(&install_dir)?;
        if let Err(e) = source.install(&scratch, disk_size, cpus, mem, media, refs) {
            // Its logs stay for whoever reads the error; its disk is no use to them.
            let _ = scratch.dir().at(BUILT_DISK).unlink();
            scratch.remove_if_empty();
            return Err(e);
        }
        // Best effort: what is left of it is only in the way.
        let _ = scratch.remove_dir("install");
        write_new(scratch.dir(), "installed", 0o666, b"")?;
        scratch.publish()?;
    }

    let installed_disk = crate::wincache::layer_disk(&install_dir)?;
    // To tell it from an install made there once this attempt has let go of it.
    let installed = std::fs::File::open(&install_dir)
        .with_context(|| format!("opening {}", install_dir.display()))?;
    if let Err(e) = crate::qcow2::Qcow2::open(&installed_disk) {
        if unusable(&e) {
            discard_install(root, &install_dir, &installed, refs);
        }
        return Err(e.context(format!("install {} cannot be used", &install_key[..12])));
    }

    let scratch = refs.scratch(&dir)?;
    let disk = scratch.path().join(BUILT_DISK);
    crate::qcow2::create_new_overlay(&disk, &installed_disk)?;
    let password = match source.settle(&scratch, &disk, cpus, mem) {
        Ok(password) => password,
        Err(e) => {
            // Keep the first-boot logs. Removing the unpublished overlay is best effort.
            let _ = scratch.dir().at(BUILT_DISK).unlink();
            if !source.keeps_unsettled_install() {
                discard_install(root, &install_dir, &installed, refs);
            }
            return Err(e);
        }
    };
    write_base_record(scratch.dir(), &source.record(&password))?;
    // Best effort, as above.
    let _ = scratch.remove_dir("settle");
    scratch.publish()?;
    // What is in place, which is another build's base if it placed one first: its disk was
    // given that build's password, not this one's.
    read_base(&dir, key)?.context("the base just placed has no record")
}

/// Whether `e`, of opening a disk, says that it is missing or malformed, rather than that it
/// could not be read this time.
fn unusable(e: &anyhow::Error) -> bool {
    use std::io::ErrorKind;
    let mut causes = e.chain().filter_map(|c| c.downcast_ref::<std::io::Error>());
    causes.all(|e| matches!(e.kind(), ErrorKind::NotFound | ErrorKind::UnexpectedEof))
}

/// Remove the install `dir` of the cache at `root`, open as `installed`, which this build could
/// not use. One that a base or layer in the cache stands on stays, as that would not boot
/// without it: the next build tries it again. Best effort, with a warning.
fn discard_install(
    root: &Path,
    dir: &Path,
    installed: &std::fs::File,
    refs: &crate::wincache::Refs,
) {
    refs.release(dir);
    let why = match crate::wincache::discard(root, dir, installed) {
        Ok(Discarded::Gone) => return,
        Ok(Discarded::Referenced) => "another build uses it, so it stays".to_string(),
        Ok(Discarded::Under(over)) => format!(
            "{} stands on it, so it stays; if it keeps failing, `vk build --reinstall` installs \
             again",
            over.display()
        ),
        Err(e) => format!("not discarded: {e:#}"),
    };
    eprintln!("virtkit: warning: install {}: {why}", dir.display());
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
/// medium reads and verifies the ISOs, fetching missing ones from `from.registry`; with
/// approved media, a cached medium's ISOs are checked first too.
fn media(source: &Source, from: MediaSource<'_>, refs: &crate::wincache::Refs) -> Result<Medium> {
    let cache = from.dir;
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
            let iso = iso.local_or_fetched(from)?;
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
        iso: source.iso.local_or_fetched(from)?,
        drivers: source.drivers.local_or_fetched(from)?,
        serial_rng_drivers: source
            .serial_rng_drivers
            .as_ref()
            .map(|p| p.local_or_fetched(from))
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

/// Host bytes allocated to the sparse qcow2 disk, including install data and qcow2 metadata.
pub(crate) fn disk_written(disk: &Path) -> Result<u64> {
    std::fs::metadata(disk)
        .map(|m| m.blocks() * 512)
        .with_context(|| format!("reading the allocated size of {}", disk.display()))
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

pub(crate) fn humantime(d: Duration) -> String {
    let s = d.as_secs();
    format!("{}m{:02}s", s / 60, s % 60)
}

/// Resolve a Windows build's shared registry: `--cache-registry` and `--cache-insecure`
/// override `[build]`. Only registry servers can be shared across hosts. Reject a store on
/// disk named on the command line; ignore one named in config. With nothing configured,
/// use no registry and skip resolving the on-disk builtin store that Linux builds default to.
pub fn windows_registry(
    cli: Option<&str>,
    insecure: bool,
    b: &crate::config::Build,
) -> Result<Option<crate::config::Registry>> {
    let cache = crate::build::CacheOpts::resolve(cli, insecure, b);
    let registry = if cache.registry.is_some() {
        crate::build::shared_cache_registry(&cache)?
    } else {
        None
    };
    if let Some(named) = cli
        && named != "none"
        && registry.is_none()
    {
        bail!(
            "--cache-registry {named}: a Windows build shares only through a registry server, \
             not a store on disk"
        );
    }
    if insecure && registry.is_none() {
        bail!("--cache-insecure: this Windows build uses no registry server");
    }
    Ok(registry)
}

/// Resolve the registry for fetching Windows media by digest at `now`, or explain its absence:
/// - the node's remote `[build] cache_registry` takes precedence for every job;
/// - otherwise, `approved` jobs (placed jobs on nodes caching by scope) use the root of
///   `[registry]` with the hub's media token. The file store holds arbitrary uploads, so the
///   node accepts only `[executor] windows_media`'s digests. The ordinary job token is not
///   used for these fetches because its guest's proxy lends it.
///
/// The outer error reports invalid node configuration, independent of the job.
pub fn media_registry(
    cfg: &crate::config::Config,
    registry: Option<&vk_hub_proto::dispatch::JobRegistry>,
    approved: bool,
    now: u64,
) -> Result<std::result::Result<crate::config::Registry, String>> {
    if let Some(rg) = windows_registry(None, false, &cfg.build)? {
        return Ok(Ok(rg));
    }
    if !approved {
        return Ok(Err(NO_REGISTRY.to_string()));
    }
    let none = |why: &str| Ok(Err(format!("{NO_REGISTRY}: {why}")));
    let Some(media) = registry.and_then(|r| r.media.as_ref()) else {
        return none(
            "this node has no [build] cache_registry, and the hub gave this job no media token \
             (a hub that predates them, a registry it mints no tokens for, or one that has not \
             yet heard this node lists [executor] windows_media)",
        );
    };
    if now >= media.expires_at {
        return none("the job's media token has expired");
    }
    let Some(rg) = cfg.registry.as_ref() else {
        return none("this node has no [registry] to use the hub's media token on");
    };
    match crate::registry::at_path(rg, "", Some(crate::config::JobToken::of_media(media))) {
        Some(rg) => Ok(Ok(rg)),
        None => none("this node's [registry] is not a remote registry"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No medium of these tests is downloaded.
    static OFFLINE: std::sync::LazyLock<add::Fetch> = std::sync::LazyLock::new(add::Fetch::offline);

    /// Media sources without a network.
    fn media_from<'a>(
        dir: &'a Path,
        registry: Result<&'a crate::config::Registry, &'a str>,
        approved: Option<&'a [String]>,
    ) -> MediaSource<'a> {
        MediaSource {
            dir,
            registry,
            approved,
            downloads: &OFFLINE,
            space: None,
        }
    }

    /// A base the registry lacks, or holds without a password, is not taken from it.
    #[test]
    fn a_base_without_a_password_is_not_taken() {
        let root = std::env::temp_dir().join(format!("vk-winiso-remote-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let rg = crate::config::Registry::for_share(
            root.join("store").display().to_string(),
            false,
            None,
            String::new(),
            None,
            None,
            None,
        );
        let dir = root.join("settled");
        let remote_base = |key: &str| remote_base(&rg, "winiso", &dir, key).found();
        assert!(remote_base(&"a".repeat(64)).is_none());
        let bare = "b".repeat(64);
        let raw = root.join("disk.raw");
        std::fs::write(&raw, vec![1u8; 4 << 20]).unwrap();
        let disk = root.join(crate::wincache::BUILT_DISK);
        crate::qcow2::create_overlay(&disk, &raw).unwrap();
        crate::wincache::push(
            &rg,
            &bare,
            &disk,
            &Default::default(),
            None,
            serde_json::json!({}),
        )
        .unwrap();
        assert!(remote_base(&bare).is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A base placed after another build placed its own first reads back as that build's:
    /// its record, password included, is what stays in place.
    #[test]
    fn a_base_placed_second_reads_back_as_the_first() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("vk-winiso-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("settled").join("k");
        assert!(read_base(&dir, "k").unwrap().is_none());
        for password in ["first", "second"] {
            let tmp = Scratch::beside(&dir).unwrap();
            write_base_record(tmp.dir(), &serde_json::json!({ "password": password })).unwrap();
            let mode = std::fs::metadata(tmp.path().join("base.json"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            tmp.publish().unwrap();
            assert_eq!(read_base(&dir, "k").unwrap().unwrap().password, "first");
        }
        std::fs::write(dir.join("base.json"), "{}").unwrap();
        let err = format!("{:#}", read_base(&dir, "k").unwrap_err());
        assert!(err.contains("no password"), "{err}");
        let _ = std::fs::remove_dir_all(&root);
    }

    const DIGEST: &str = "7b052573ba7894c9924e3e87ba732ccd354d18cb75a883efa9b900ea125bfd51";

    #[test]
    fn a_symlinked_iso_is_mounted_from_where_it_lives() {
        let tmp = std::env::temp_dir().join(format!("vk-winiso-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("store")).unwrap();
        std::fs::create_dir_all(tmp.join("ctx")).unwrap();
        std::fs::write(tmp.join("store").join("ws2025.iso"), b"").unwrap();
        std::os::unix::fs::symlink(
            tmp.join("store").join("ws2025.iso"),
            tmp.join("ctx").join("ws.iso"),
        )
        .unwrap();
        let pinned = Pinned::parse(&format!("ws.iso@sha256:{DIGEST}"), &tmp.join("ctx")).unwrap();
        let store = std::fs::canonicalize(tmp.join("store")).unwrap();
        assert_eq!(pinned.dir().unwrap(), store);
        assert_eq!(pinned.file_name().unwrap(), "ws2025.iso");
        let _ = std::fs::remove_dir_all(&tmp);
    }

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
    fn a_medium_with_a_url_is_fetched_from_it_last() {
        let of = |name: &str| Pinned::parse(&format!("{name}@sha256:{DIGEST}"), Path::new("/"));
        let url = "https://example.org/iso/a%20b.iso?x=1";
        let pinned = of(url).unwrap();
        assert_eq!(pinned.path, Path::new("a b.iso"));
        assert!(!pinned.is_here());
        for (name, want) in [
            ("ftp://example.org/a.iso", "only http and https"),
            ("https://example.org/", "names no file"),
            ("https://example.org/a%2F..", "names no file"),
        ] {
            let err = of(name).unwrap_err().to_string();
            assert!(err.contains(want), "{err}");
        }
        let dir = std::env::temp_dir().join(format!("vk-iso-url-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let fetch = |approved: Option<&[String]>| {
            pinned.local_or_fetched(media_from(&dir, Err(NO_REGISTRY), approved))
        };
        // A build without a network takes a copy it has.
        let err = format!("{:#}", fetch(None).unwrap_err());
        assert!(err.contains(url) && err.contains("no network"), "{err}");
        let err = format!("{:#}", fetch(Some(&[])).unwrap_err());
        assert!(err.contains("not one this node takes"), "{err}");
        std::fs::write(dir.join("iso").join(DIGEST).join("a b.iso"), "").unwrap();
        let local = fetch(None).unwrap();
        assert!(local.url.is_none() && local.path.starts_with(&dir));
        let _ = std::fs::remove_dir_all(&dir);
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
    fn a_pinned_file_is_checked_against_its_digest() {
        let dir = std::env::temp_dir().join(format!("vk-winiso-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("f"), b"abc").unwrap();
        let good = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let pinned = Pinned::parse(&format!("f@sha256:{good}"), &dir).unwrap();
        pinned.verify(&dir.join("cache")).unwrap();
        // The stamp stands in for the next check.
        pinned.verify(&dir.join("cache")).unwrap();
        let bad = Pinned::parse(&format!("f@sha256:{DIGEST}"), &dir).unwrap();
        assert!(bad.verify(&dir.join("cache")).is_err());
        // The file checked is told from one put in its place.
        let file = pinned.open_verified(&dir.join("cache")).unwrap();
        pinned.is_still(&file).unwrap();
        std::fs::write(dir.join("g"), b"abc").unwrap();
        std::fs::rename(dir.join("g"), dir.join("f")).unwrap();
        assert!(pinned.is_still(&file).is_err());
        // A link in place of a stamp says nothing.
        let stamp = bad.stamp(&bad.metadata().unwrap());
        let stamp = dir.join("cache").join(VERIFIED).join(stamp);
        std::os::unix::fs::symlink(dir.join("f"), stamp).unwrap();
        assert!(bad.verify(&dir.join("cache")).is_err());
        assert!(bad.open_verified(&dir.join("cache")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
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

    fn source(edition: Option<&str>, product_key: Option<&str>) -> Source {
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
    fn a_cache_entry_published_twice_keeps_the_first() {
        let root = std::env::temp_dir().join(format!("vk-winiso-pub-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("key");
        for content in ["first", "second"] {
            let tmp = Scratch::beside(&dir).unwrap();
            std::fs::write(tmp.path().join("f"), content).unwrap();
            tmp.publish().unwrap();
            assert!(!tmp.path().exists());
        }
        assert_eq!(std::fs::read_to_string(dir.join("f")).unwrap(), "first");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn passwords_are_random_and_quote_free() {
        let a = random_password().unwrap();
        assert_ne!(a, random_password().unwrap());
        assert!(!a.contains(['\'', '"']));
        assert!(a.len() >= 20);
    }

    #[test]
    fn a_reinstall_keys_the_install_and_its_base_anew() {
        let first = install_key("media", 40 << 30);
        let keys = |n| keys(&source(None, None), &first, n);
        let (install, base) = keys(0);
        assert_eq!(
            install, first,
            "a cache that never reinstalled keeps its keys"
        );
        let (install1, base1) = keys(1);
        let (install2, base2) = keys(2);
        assert!(install1 != install && install2 != install1);
        assert!(base1 != base && base2 != base1);

        let dir = std::env::temp_dir().join(format!("vk-winiso-reinstall-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(reinstalls(&dir, &first).unwrap(), 0);
        count_reinstall(&dir, &first).unwrap();
        count_reinstall(&dir, &first).unwrap();
        assert_eq!(reinstalls(&dir, &first).unwrap(), 2);
        // The directory of the counts may be a link, but not a count.
        let counts = dir.join(REINSTALLS);
        std::fs::rename(&counts, dir.join("away")).unwrap();
        std::os::unix::fs::symlink(dir.join("away"), &counts).unwrap();
        assert_eq!(reinstalls(&dir, &first).unwrap(), 2);
        std::fs::rename(counts.join(&first), dir.join("count")).unwrap();
        std::os::unix::fs::symlink(dir.join("count"), counts.join(&first)).unwrap();
        assert!(reinstalls(&dir, &first).is_err() && count_reinstall(&dir, &first).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A registry on a store under `dir`.
    fn local_registry(dir: &Path) -> crate::config::Registry {
        crate::config::Registry::for_share(
            dir.join("store").display().to_string(),
            false,
            None,
            String::new(),
            None,
            None,
            None,
        )
    }

    /// A medium missing from its path is fetched by digest into the cache, once and already
    /// verified; without a registry, or one that lacks it, it is an error naming the fix.
    #[test]
    fn a_missing_medium_is_fetched_by_its_digest() {
        let dir = std::env::temp_dir().join(format!("vk-winiso-fetch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rg = local_registry(&dir);
        let src = dir.join("ws2025.iso");
        std::fs::write(&src, b"an install medium").unwrap();
        let (sha256, _) =
            crate::files::put(&rg, &src, None, crate::files::PutRetention::Idle).unwrap();
        let cache = dir.join("cache");
        let missing = Pinned {
            url: None,
            pipeline: None,
            path: dir.join("context/ws2025.iso"),
            sha256: sha256.clone(),
        };
        let err = format!(
            "{:#}",
            missing
                .local_or_fetched(media_from(&cache, Err(NO_REGISTRY), None))
                .unwrap_err()
        );
        assert!(err.contains("no build cache registry"), "{err}");

        let local = missing
            .local_or_fetched(media_from(&cache, Ok(&rg), None))
            .unwrap();
        assert_eq!(
            local.path,
            cache.join("iso").join(&sha256).join("ws2025.iso")
        );
        assert_eq!(std::fs::read(&local.path).unwrap(), b"an install medium");
        assert!(
            local
                .is_verified(&cache, &local.metadata().unwrap())
                .unwrap(),
            "not remembered as verified"
        );
        // Fetched once: the registry is not asked again.
        let _ = std::fs::remove_dir_all(dir.join("store"));
        assert_eq!(
            missing
                .local_or_fetched(media_from(&cache, Ok(&rg), None))
                .unwrap()
                .path,
            local.path
        );
        // Nor for the same bytes pinned under another name.
        let renamed = Pinned {
            url: None,
            pipeline: None,
            path: dir.join("context/renamed.iso"),
            sha256: sha256.clone(),
        }
        .local_or_fetched(media_from(&cache, Ok(&rg), None))
        .unwrap();
        assert_eq!(
            renamed.path,
            cache.join("iso").join(&sha256).join("renamed.iso")
        );
        assert_eq!(std::fs::read(&renamed.path).unwrap(), b"an install medium");
        let meta = renamed.metadata().unwrap();
        assert!(renamed.is_verified(&cache, &meta).unwrap());
        // Other bytes than those of its digest are not taken for them, whatever their directory.
        let wrong = Pinned {
            url: None,
            pipeline: None,
            path: dir.join("context/wrong.iso"),
            sha256: "ef".repeat(32),
        };
        let there = cache.join("iso").join(&wrong.sha256);
        std::fs::create_dir_all(&there).unwrap();
        std::fs::write(there.join("other.iso"), b"other bytes").unwrap();
        assert!(
            wrong
                .local_or_fetched(media_from(&cache, Err(NO_REGISTRY), None))
                .is_err()
        );
        assert!(!there.join("wrong.iso").exists());
        // A file in its place is used as it is.
        assert_eq!(
            Pinned {
                url: None,
                pipeline: None,
                path: src.clone(),
                sha256: sha256.clone()
            }
            .local_or_fetched(media_from(&cache, Ok(&rg), None))
            .unwrap()
            .path,
            src
        );

        let absent = Pinned {
            url: None,
            pipeline: None,
            path: dir.join("context/other.iso"),
            sha256: "ab".repeat(32),
        };
        let err = format!(
            "{:#}",
            absent
                .local_or_fetched(media_from(&cache, Ok(&rg), None))
                .unwrap_err()
        );
        assert!(err.contains("vk registry put"), "{err}");

        // With approved digests, another one is not fetched; a file in the context needs none.
        let err = format!(
            "{:#}",
            missing
                .local_or_fetched(media_from(&cache, Ok(&rg), Some(&["cd".repeat(32)])))
                .unwrap_err()
        );
        assert!(err.contains("[executor] windows_media"), "{err}");
        assert_eq!(
            missing
                .local_or_fetched(media_from(
                    &cache,
                    Ok(&rg),
                    Some(std::slice::from_ref(&sha256))
                ))
                .unwrap()
                .path,
            local.path
        );
        assert_eq!(
            Pinned {
                url: None,
                pipeline: None,
                path: src.clone(),
                sha256: sha256.clone()
            }
            .local_or_fetched(media_from(&cache, Err(NO_REGISTRY), Some(&[])))
            .unwrap()
            .path,
            src
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Without a remote `[build] cache_registry`, approved media use the hub's token at the
    /// root of `[registry]`. This registry rejects the ordinary job token; a missing media
    /// token produces a specific fetch error.
    #[test]
    fn a_configless_node_fetches_approved_media_with_the_hubs_token() {
        use vk_hub_proto::dispatch::{JobRegistry, MediaToken};
        let dir = std::env::temp_dir().join(format!("vk-winiso-hub-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("ws2025.iso");
        std::fs::write(&src, b"an approved medium").unwrap();
        let (sha256, _) = crate::files::put(
            &local_registry(&dir),
            &src,
            Some("win-media"),
            crate::files::PutRetention::Idle,
        )
        .unwrap();
        let store = std::sync::Arc::new(vk_registry::Store::new(dir.join("store")).unwrap());
        let auth = vk_registry::auth::Auth::Bearer {
            token: "vkt_media.x".into(),
        };
        let url = crate::registry::testutil::serve_store(store, auth);
        let cfg = crate::config::Config {
            registry: Some(crate::config::Registry::for_share(
                format!("{url}/node"),
                true,
                None,
                String::new(),
                None,
                None,
                None,
            )),
            ..Default::default()
        };
        let job = JobRegistry {
            registry_id: "r".into(),
            token: "vkt_job.x".into(),
            expires_at: u64::MAX,
            grants: Vec::new(),
            cache_repo: None,
            pipeline_prefix: None,
            areas: vec![],
            build_prefix: None,
            media: Some(MediaToken {
                token: "vkt_media.x".into(),
                expires_at: u64::MAX,
            }),
            dirs: Vec::new(),
            space: None,
            artifacts: None,
        };
        let approved = [sha256.clone()];
        let missing = Pinned {
            url: None,
            pipeline: None,
            path: dir.join("context/ws2025.iso"),
            sha256: sha256.clone(),
        };
        // This registry accepts only the media token.
        let with_job = crate::registry::at_path(
            cfg.registry.as_ref().unwrap(),
            "",
            Some(crate::config::JobToken::of(&job)),
        )
        .unwrap();
        assert!(
            missing
                .local_or_fetched(media_from(&dir.join("c1"), Ok(&with_job), Some(&approved)))
                .is_err()
        );
        let rg = media_registry(&cfg, Some(&job), true, 1).unwrap().unwrap();
        let local = missing
            .local_or_fetched(media_from(&dir.join("c2"), Ok(&rg), Some(&approved)))
            .unwrap();
        assert_eq!(std::fs::read(&local.path).unwrap(), b"an approved medium");
        // Reject unapproved digests before contacting the registry.
        let err = format!(
            "{:#}",
            missing
                .local_or_fetched(media_from(
                    &dir.join("c3"),
                    Ok(&rg),
                    Some(&["cd".repeat(32)])
                ))
                .unwrap_err()
        );
        assert!(err.contains("[executor] windows_media"), "{err}");
        // No media token: the error names what is missing.
        let older = JobRegistry {
            media: None,
            ..job.clone()
        };
        let why = media_registry(&cfg, Some(&older), true, 1)
            .unwrap()
            .unwrap_err();
        let err = format!(
            "{:#}",
            missing
                .local_or_fetched(media_from(&dir.join("c4"), Err(&why), Some(&approved)))
                .unwrap_err()
        );
        assert!(
            err.contains("no [build] cache_registry") && err.contains("no media token"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A file of the job's pipeline needs no approval, nor is it looked for in the build
    /// context or the registry's files.
    #[test]
    fn a_pipeline_s_medium_is_the_job_s_own() {
        let dir = crate::testtmp::root().join("winiso-pipeline");
        let pinned = Pinned::parse(
            &format!("{PIPELINE_SCHEME}iso/a.iso@sha256:{DIGEST}"),
            &dir.join("ctx"),
        )
        .unwrap();
        assert_eq!(pinned.shown(), "pipeline/iso/a.iso");
        let from = || media_from(&dir, Err(NO_REGISTRY), Some(&[]));
        let err = pinned.local_or_fetched(from()).unwrap_err();
        assert!(
            format!("{err:#}").contains("no pipeline to fetch it from"),
            "{err:#}"
        );
        let kept = dir.join("iso").join(DIGEST);
        std::fs::create_dir_all(&kept).unwrap();
        std::fs::write(kept.join("a.iso"), b"").unwrap();
        let local = pinned.local_or_fetched(from()).unwrap();
        assert_eq!((local.path, local.pipeline), (kept.join("a.iso"), None));
        std::fs::remove_dir_all(&dir).unwrap();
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
                pipeline: None,
                path: dir.join("context/ws.iso"),
                sha256: iso.clone(),
            },
            drivers: Pinned {
                url: None,
                pipeline: None,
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
        let refs = crate::wincache::Refs::default();
        assert!(matches!(
            media(&source, media_from(&cache, Err(NO_REGISTRY), None), &refs).unwrap(),
            Medium::Disk(m) if m == made.join("media.img")
        ));
        let only_iso = [iso.clone()];
        let err = format!(
            "{:#}",
            media(
                &source,
                media_from(&cache, Err(NO_REGISTRY), Some(&only_iso)),
                &refs
            )
            .unwrap_err()
        );
        assert!(
            err.contains("[executor] windows_media") && err.contains(&drivers),
            "{err}"
        );
        let both = [iso.clone(), drivers.clone()];
        assert!(matches!(
            media(&source, media_from(&cache, Err(NO_REGISTRY), Some(&both)), &refs).unwrap(),
            Medium::Disk(m) if m == made.join("media.img")
        ));
        // In the context with other bytes: refused before the cached medium is trusted.
        std::fs::create_dir_all(dir.join("context")).unwrap();
        std::fs::write(&source.drivers.path, b"not the pinned bytes").unwrap();
        let err = format!(
            "{:#}",
            media(
                &source,
                media_from(&cache, Err(NO_REGISTRY), Some(&only_iso)),
                &refs
            )
            .unwrap_err()
        );
        assert!(err.contains("the Dockerfile pins"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A base another host pushed is pulled, with the password of its own install, rather than
    /// installed; a `--reinstall` never pulls one.
    #[test]
    fn a_base_in_the_registry_is_pulled_unless_reinstalling() {
        let dir = std::env::temp_dir().join(format!("vk-winiso-pull-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rg = local_registry(&dir);
        let source = Source {
            iso: Pinned {
                url: None,
                pipeline: None,
                path: dir.join("absent.iso"),
                sha256: "11".repeat(32),
            },
            drivers: Pinned {
                url: None,
                pipeline: None,
                path: dir.join("absent-drivers.iso"),
                sha256: "22".repeat(32),
            },
            serial_rng_drivers: None,
            edition: None,
            product_key: None,
        };
        let size = 8 << 20;
        let cache = dir.join("winiso");
        let first = install_key(&source.media_key(), size);
        // What another host pushed, under the keys of its first install and first reinstall.
        let raw = dir.join("installed.raw");
        std::fs::write(&raw, vec![7u8; size as usize]).unwrap();
        for n in [0, 1] {
            let (_, key) = keys(&source, &first, n);
            let made = dir.join("other").join(&key);
            std::fs::create_dir_all(&made).unwrap();
            let disk = made.join(crate::wincache::BUILT_DISK);
            crate::qcow2::create_overlay(&disk, &raw).unwrap();
            crate::wincache::push(
                &rg,
                &key,
                &disk,
                &Default::default(),
                None,
                serde_json::json!({"password": format!("theirs-{n}")}),
            )
            .unwrap();
        }

        let from = media_from(&cache, Ok(&rg), None);
        let base = base(
            &source,
            size,
            1,
            "1G",
            &cache,
            from,
            false,
            Some(&rg),
            true,
            &crate::wincache::Refs::default(),
        )
        .unwrap();
        assert_eq!(base.password, "theirs-0");
        assert_eq!(base.key, keys(&source, &first, 0).1);
        assert!(!base.disk.ends_with(crate::wincache::BUILT_DISK));

        // Reinstalling installs, which here fails on the absent media, instead of pulling.
        let err = format!(
            "{:#}",
            super::base(
                &source,
                size,
                1,
                "1G",
                &cache,
                from,
                true,
                Some(&rg),
                true,
                &crate::wincache::Refs::default()
            )
            .unwrap_err()
        );
        assert!(err.contains("vk registry put"), "{err}");
        assert!(
            !cache
                .join("settled")
                .join(keys(&source, &first, 1).1)
                .exists()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    /// A cached base is referenced with the install it stands on, before either is read.
    #[test]
    fn a_cached_base_references_its_install() {
        let dir = std::env::temp_dir().join(format!("vk-winiso-refs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let source = Source {
            iso: Pinned {
                url: None,
                pipeline: None,
                path: dir.join("absent.iso"),
                sha256: "11".repeat(32),
            },
            drivers: Pinned {
                url: None,
                pipeline: None,
                path: dir.join("absent-drivers.iso"),
                sha256: "22".repeat(32),
            },
            serial_rng_drivers: None,
            edition: None,
            product_key: None,
        };
        let size = 8 << 20;
        let cache = dir.join("winiso");
        let (install_key, key) = keys(&source, &source.install_key(size, "4G"), 0);
        let install = cache.join("install").join(&install_key);
        let settled = cache.join("settled").join(&key);
        for d in [&install, &settled] {
            std::fs::create_dir_all(d).unwrap();
        }
        let raw = install.join("disk.raw");
        std::fs::write(&raw, vec![0u8; 1 << 20]).unwrap();
        crate::qcow2::create_overlay(&install.join(crate::wincache::BUILT_DISK), &raw).unwrap();
        crate::qcow2::create_overlay(
            &settled.join(crate::wincache::BUILT_DISK),
            &install.join(crate::wincache::BUILT_DISK),
        )
        .unwrap();
        std::fs::write(settled.join("base.json"), r#"{"password": "p"}"#).unwrap();
        let refs = crate::wincache::Refs::default();
        let from = media_from(&cache, Err(NO_REGISTRY), None);
        let base = base(
            &source, size, 1, "1G", &cache, from, false, None, true, &refs,
        )
        .unwrap();
        assert_eq!(base.password, "p");
        assert!(refs.holds(&settled) && refs.holds(&install));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An install whose disk is missing or malformed goes, for the next build to install again,
    /// unless a layer stands on it. One whose disk could not be read stays.
    #[test]
    fn an_install_without_a_usable_disk_is_discarded() {
        let tmp = crate::testtmp::Scratch::dir("winiso-broken-install");
        let absent = |n: &str| Pinned {
            url: None,
            pipeline: None,
            path: tmp.join(n),
            sha256: "11".repeat(32),
        };
        let source = Source {
            iso: absent("ws.iso"),
            drivers: absent("virtio.iso"),
            serial_rng_drivers: None,
            edition: None,
            product_key: None,
        };
        let cache = tmp.join("root/winiso");
        let from = media_from(&cache, Err(NO_REGISTRY), None);
        let key = "ab".repeat(32);
        let install = cache.join("install").join(&key);
        let disk = install.join(BUILT_DISK);
        let make = || {
            let refs = crate::wincache::Refs::default();
            let made = make_base(&source, 1 << 20, 1, "1G", &cache, &key, &key, from, &refs);
            format!("{:#}", made.err().unwrap())
        };
        let malformed: [Option<&[u8]>; 3] = [None, Some(b"no qcow2"), Some(b"QFI\xfb")];
        for bytes in malformed {
            let layer = tmp.join("root/layers").join("cd".repeat(32));
            for dir in [&install, &layer] {
                std::fs::create_dir_all(dir).unwrap();
            }
            write_new(
                &vk_fs::Dir::open(&install).unwrap(),
                "installed",
                0o666,
                b"",
            )
            .unwrap();
            crate::qcow2::Qcow2Writer::create(&disk, 1 << 20, 0o644)
                .and_then(|disk| disk.finish())
                .unwrap();
            crate::qcow2::create_overlay(&layer.join(BUILT_DISK), &disk).unwrap();
            std::fs::remove_file(&disk).unwrap();
            if let Some(bytes) = bytes {
                std::fs::write(&disk, bytes).unwrap();
            }
            let err = make();
            assert!(err.contains("cannot be used"), "{err}");
            assert!(install.exists(), "a layer stands on it");
            std::fs::remove_dir_all(&layer).unwrap();
            make();
            assert!(!install.exists(), "{bytes:?}");
        }

        let failed = |errno| anyhow::Error::from(std::io::Error::from_raw_os_error(errno));
        for errno in [libc::EIO, libc::EMFILE, libc::EACCES, libc::ENOSPC] {
            assert!(!unusable(&failed(errno).context("reading a disk")));
        }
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
                pipeline: None,
                path: dir.join("context/ws.iso"),
                sha256: iso,
            },
            drivers: Pinned {
                url: None,
                pipeline: None,
                path: dir.join("context/virtio.iso"),
                sha256: drivers,
            },
            serial_rng_drivers: None,
            edition: None,
            product_key: None,
        };
        let refs = crate::wincache::Refs::default();
        // Stops at the ISO's digest, which these bytes do not have.
        let from = media_from(&cache, Err(NO_REGISTRY), None);
        assert!(media(&source, from, &refs).is_err());
        assert!(linked.join("virtio.iso").exists(), "the drivers are linked");
        assert!(refs.holds(&cache.join("media").join(source.media_dir_key())));
        assert!(refs.holds(&fetched) && refs.holds(&linked));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_windows_build_shares_only_through_a_registry_server() {
        let none = crate::config::Build::default();
        let on_disk = crate::config::Build {
            cache_registry: Some("/var/cache/vk".to_string()),
            ..Default::default()
        };
        assert!(windows_registry(None, false, &none).unwrap().is_none());
        assert!(
            windows_registry(Some("none"), false, &on_disk)
                .unwrap()
                .is_none()
        );
        // A store the config names is not shared, and not an error either.
        assert!(windows_registry(None, false, &on_disk).unwrap().is_none());
        let configured = crate::config::Build {
            cache_registry: Some("127.0.0.1:5000".to_string()),
            ..Default::default()
        };
        assert!(
            windows_registry(None, false, &configured)
                .unwrap()
                .is_some()
        );
        assert!(windows_registry(Some("/var/cache/vk"), false, &none).is_err());
        assert!(windows_registry(None, true, &none).is_err());
        assert!(windows_registry(Some("none"), true, &none).is_err());
        let server = windows_registry(Some("127.0.0.1:5000"), true, &none)
            .unwrap()
            .unwrap();
        assert!(server.local_root().is_none());
    }
}
