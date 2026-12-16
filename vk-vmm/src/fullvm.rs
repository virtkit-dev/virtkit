//! The preinit initramfs boot used whenever a `vk run` axis leaves the default:
//! `--kernel image` (boot the image's OWN modular kernel) and/or `--init
//! image`/`--init entrypoint` (hand PID 1 to the image's OWN init/systemd, or to its OWN
//! entrypoint). This module reads the image's ext4
//! host-side (no mount, via [`crate::ext4_read::Ext4Reader`]) and, for the image
//! kernel, extracts the two pieces libkrun needs: the raw kernel `vmlinuz` and the
//! boot-critical kernel modules. It then assembles the preinit initramfs the agent
//! boots from — the agent as `/init` plus any `.ko` files (decompressed from a distro's
//! `.ko.xz`/`.ko.zst`/`.ko.gz`) and an ordered load list — so the preinit can `insmod`
//! virtio/ext4 before mounting the real root and (for an image PID 1) exec'ing what that
//! axis names. With `--kernel default` the pinned
//! kernel has virtio/ext4 built in, so no extraction and no modules are needed.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::ext4_read::{Ext4Reader, FileType};

/// Who runs as PID 1 in the guest. `Default` = vk-agent (virtkit's default); `Image`
/// = the image's own init (`/sbin/init`, e.g. systemd) via the preinit handoff;
/// `Entrypoint` = the image's ENTRYPOINT+CMD via that same handoff, for an image whose
/// entrypoint prepares the machine and only then execs the real init — a step `Image`
/// skips. The entrypoint runs as the image's `USER`, as a compose service of the same image
/// does; an entrypoint that execs an init needs root, and an image declaring otherwise is
/// broken under `docker run` too.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum InitSource {
    /// vk-agent, virtkit's own PID 1
    Default,
    /// the image's own init (`/sbin/init`, e.g. systemd), via the preinit handoff
    Image,
    /// the image's ENTRYPOINT+CMD, via that same handoff
    ///
    /// For an image whose entrypoint prepares the machine and only then execs the real
    /// init — a step `image` skips.
    Entrypoint,
}

impl InitSource {
    /// Which [`ImageInit`] axis the guest hands PID 1 to, or `None` for the agent.
    /// Exhaustive on purpose: a new axis has to say here what PID 1 becomes, rather
    /// than reaching the guest as a token nothing acts on.
    pub fn image_init(self) -> Option<vk_core::runcfg::ImageInit> {
        use vk_core::runcfg::ImageInit;
        match self {
            InitSource::Default => None,
            InitSource::Image => Some(ImageInit::Init),
            InitSource::Entrypoint => Some(ImageInit::Entrypoint),
        }
    }

    /// Does this hand PID 1 to the image? Every guard that rejects a flag the preinit
    /// handoff cannot carry, and the boot-medium choice that selects that handoff, ask
    /// exactly this.
    pub fn is_image(self) -> bool {
        self.image_init().is_some()
    }

    /// The cmdline fragment (leading space, empty for `Default`) telling the guest agent
    /// what PID 1 becomes.
    pub fn handoff_tokens(self) -> String {
        use vk_core::runcfg::ImageInit;
        let Some(axis) = self.image_init() else {
            return String::new();
        };
        let mut tokens = format!(" VIRTKIT_INIT={}", axis.token());
        // The image's own init needs its path spelled out. An entrypoint argv rides the
        // boot config the agent already reads instead, so nothing with spaces in it has
        // to survive the kernel cmdline.
        if axis == ImageInit::Init {
            tokens.push_str(" VIRTKIT_HANDOFF=/sbin/init");
        }
        tokens
    }
}

/// The `--init` / `x-virtkit.init` value this axis is spelled as, for error messages.
impl std::fmt::Display for InitSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.image_init().map_or("default", |axis| axis.token()))
    }
}

/// How `/` is mounted when `init: image` hands PID 1 over. `Ro` is what a real boot hands its
/// init (the kernel's `ro`): the image's own init then remounts it rw from its fstab, and
/// whatever it does before that — first-boot unit presets, for systemd — finds it read-only.
/// `Rw` keeps the writable root the agent pivoted into.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum RootMode {
    /// writable, as the agent's setup left it
    #[default]
    Rw,
    /// read-only, as a real boot hands it to its init
    Ro,
}

impl RootMode {
    /// The kernel cmdline fragment (leading space, empty for `Rw`) asking the guest agent
    /// for a read-only root at the handoff: the kernel's own `ro`, as a real boot carries it.
    pub fn cmdline_token(self) -> &'static str {
        match self {
            RootMode::Rw => "",
            RootMode::Ro => " ro",
        }
    }
}

/// Which kernel the guest boots on. `Default` = virtkit's pinned/embedded kernel
/// (virtio + ext4 built in); `Image` = a kernel and its modules from an image (the booted
/// one or another), extracted host-side; `Path` = an explicit vmlinux/bzImage file on the
/// host, which gets no modules, so it needs the drivers its boot uses built in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KernelSource {
    Default,
    Image(ImageKernelRef),
    Path(PathBuf),
}

/// Which image kernel [`KernelSource::Image`] boots.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImageKernelRef {
    /// Image reference supplying the kernel and boot modules. With `None`, use the run or
    /// service image, even when a separate disk supplies the guest root.
    pub from: Option<String>,
    /// The kernel file in that image, its release naming the modules directory; `None`
    /// picks the image's default kernel.
    pub path: Option<String>,
}

/// The compose form: `image`, or a `{from, path}` map of the keys set.
impl std::fmt::Display for ImageKernelRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (&self.from, &self.path) {
            (None, None) => f.write_str("image"),
            (Some(from), None) => write!(f, "{{from: {from}}}"),
            (None, Some(path)) => write!(f, "{{path: {path}}}"),
            (Some(from), Some(path)) => write!(f, "{{from: {from}, path: {path}}}"),
        }
    }
}

impl KernelSource {
    /// The booted image's default kernel.
    pub const IMAGE: KernelSource = KernelSource::Image(ImageKernelRef {
        from: None,
        path: None,
    });

    /// clap `value_parser`: the literal `default`/`image` map to those variants,
    /// anything else is a path to a kernel file.
    pub fn parse(s: &str) -> std::result::Result<Self, std::convert::Infallible> {
        Ok(match s {
            "default" => KernelSource::Default,
            "image" => KernelSource::IMAGE,
            other => KernelSource::Path(PathBuf::from(other)),
        })
    }

    /// The booted image's kernel file at `path`, which must be absolute.
    pub fn image_file(path: &str) -> Result<Self> {
        Self::image(None, Some(path))
    }

    /// Select a kernel from the image `from` names, or from the booted image if omitted.
    /// An absolute `path` selects a kernel file. Omitting it selects the image default.
    /// Resolve `from` like a service image reference. Host paths would expose host files,
    /// and the `dockerfile:` and `compose:` build forms are unsupported here.
    pub fn image(from: Option<&str>, path: Option<&str>) -> Result<Self> {
        if let Some(from) = from {
            if from.trim().is_empty() {
                bail!("a kernel image reference cannot be empty");
            }
            if from.contains(char::is_whitespace) {
                bail!("{from:?}: a kernel image reference cannot contain whitespace");
            }
            if from.starts_with(['.', '/', '~']) {
                bail!("{from:?}: a kernel image must be an image reference, not a path");
            }
            if from.starts_with("dockerfile:") || from.starts_with("compose:") {
                bail!("{from:?}: a kernel image must be a pullable image reference");
            }
        }
        if let Some(path) = path
            && !path.starts_with('/')
        {
            bail!("{path:?}: a kernel path in an image must be absolute");
        }
        Ok(KernelSource::Image(ImageKernelRef {
            from: from.map(str::to_string),
            path: path.map(str::to_string),
        }))
    }

    /// The image reference a kernel comes from when it is not the booted image's.
    pub fn from_image(&self) -> Option<&str> {
        match self {
            KernelSource::Image(ImageKernelRef { from, .. }) => from.as_deref(),
            KernelSource::Default | KernelSource::Path(_) => None,
        }
    }

    /// Whether the guest boots a kernel from an image (not the pinned one or a host file),
    /// whose modules the preinit initramfs loads.
    pub fn is_image(&self) -> bool {
        matches!(self, KernelSource::Image(_))
    }
}

/// Boot-critical modules. A stock Debian bookworm kernel is modular, so the
/// preinit must `insmod` these before mounting `/dev/vda`: virtio-pci + virtio-blk +
/// ext4 reach the rootfs. After PID 1 hands off control, `vk-agent serve` still uses
/// the three vsock modules for its
/// AF_VSOCK transport. Dependencies from the image's `modules.dep` load first,
/// including modules not listed here; this list orders the traversal roots. Missing
/// modules (e.g. `virtio_ring` when built in) are skipped with a warning.
pub const WANTED_MODULES: &[&str] = &[
    "virtio",
    "virtio_ring",
    "virtio_pci_legacy_dev",
    "virtio_pci_modern_dev",
    "virtio_pci",
    "virtio_blk",
    "crc16",
    "crc32c_generic",
    "libcrc32c",
    "mbcache",
    "jbd2",
    "ext4",
    // fuse + virtiofs so the preinit can mount --volume/--workdir host shares and the
    // compose control fs (--compose).
    "fuse",
    "virtiofs",
    // virtio_net and its failover dependencies provide eth0 for --net under libkrun.
    "failover",
    "net_failover",
    "virtio_net",
    "vsock",
    "vmw_vsock_virtio_transport_common",
    "vmw_vsock_virtio_transport",
    // Balloon free-page reporting returns freed guest pages to the host,
    // including pages reclaimed by the page-cache trimmer.
    "virtio_balloon",
];

/// Root filesystem drivers to request alongside [`WANTED_MODULES`]. The pinned kernel
/// lacks btrfs. For modular btrfs, [`resolve_module_paths`] includes its dependencies.
pub fn root_fs_modules(fstype: &str) -> &'static [&'static str] {
    match fstype {
        "btrfs" => &["btrfs"],
        _ => &[],
    }
}

/// Identify an ext4 or btrfs filesystem in a raw `--root-image` disk.
pub fn root_image_fstype(path: &Path) -> Result<&'static str> {
    vk_core::fsprobe::fstype_of(path)
        .with_context(|| format!("--root-image {}", path.display()))?
        .with_context(|| format!("--root-image {}: neither ext4 nor btrfs", path.display()))
}

/// Parameters vk sets or its agent reads. They select PID 1 and the console log, enable
/// PCI configuration access for image kernels and PSI for atop and reclaim, and control
/// the root mount mode (`--root`). The job VM uses `ip=` (formerly `nfsaddrs=`) and the
/// agent relies on the configured NIC names. With a module disk on vk's kernel,
/// the agent must verify the LoadPin restriction or abort the boot.
pub const RESERVED_KERNEL_PARAMS: &[&str] = &[
    "init",
    "rdinit",
    "console",
    "pci",
    "psi",
    "ip",
    "nfsaddrs",
    "net.ifnames",
    "biosdevname",
    "ro",
    "rw",
    "loadpin.enforce",
    "loadpin.exclude",
];

/// The longest command line the guest kernel reads whole: x86_64's `COMMAND_LINE_SIZE`
/// (2048) less its NUL. The kernel truncates a longer one without a word.
pub const MAX_KERNEL_CMDLINE: usize = 2047;

/// Reserve `--` (subsequent words become init arguments), `VIRTKIT_*` agent settings
/// and [`RESERVED_KERNEL_PARAMS`], then check the token's text ([`check_kernel_token_text`]).
pub fn check_kernel_token(token: &str) -> Result<()> {
    let name = token.split_once('=').map_or(token, |(name, _)| name);
    if matches!(token, "ro" | "rw") {
        bail!("`{token}` would override vk's own kernel arguments (use --root or x-virtkit.root)");
    }
    if token == "--" || name.starts_with("VIRTKIT_") || RESERVED_KERNEL_PARAMS.contains(&name) {
        bail!("`{token}` would override vk's own kernel arguments");
    }
    check_kernel_token_text(token)
}

/// A token needs a name and must consist of printable non-space ASCII characters excluding
/// the double quote, which the kernel's parser treats as a quote.
pub fn check_kernel_token_text(token: &str) -> Result<()> {
    if token
        .split_once('=')
        .map_or(token, |(name, _)| name)
        .is_empty()
    {
        bail!("`{token}`: a kernel argument needs a name");
    }
    if !token.chars().all(|c| c.is_ascii_graphic() && c != '"') {
        bail!("{token:?}: a kernel argument must be printable ASCII without double quotes");
    }
    Ok(())
}

/// Split extra guest kernel arguments on whitespace and check each token
/// ([`check_kernel_token`]). An empty value is refused rather than dropped.
pub fn kernel_args(values: &[String]) -> Result<Vec<String>> {
    let mut args = Vec::new();
    for value in values {
        let before = args.len();
        for token in value.split_whitespace() {
            check_kernel_token(token)?;
            args.push(token.to_string());
        }
        if args.len() == before {
            bail!("an empty kernel argument");
        }
    }
    Ok(args)
}

/// Append user arguments after vk's and check the full length ([`check_kernel_cmdline_len`]).
/// Before `--`, Linux passes unknown dotless names to init as argv for bare words and as
/// environment for `name=value`. After `--`, every word becomes an argument. vk's agent
/// ignores argv, and its child commands may inherit its environment.
pub fn push_kernel_args(cmdline: &mut String, args: &[String]) -> Result<()> {
    for arg in args {
        cmdline.push(' ');
        cmdline.push_str(arg);
    }
    check_kernel_cmdline_len(cmdline)
}

/// Refuse a guest command line the kernel would truncate ([`MAX_KERNEL_CMDLINE`]).
pub fn check_kernel_cmdline_len(cmdline: &str) -> Result<()> {
    if cmdline.len() > MAX_KERNEL_CMDLINE {
        bail!(
            "the guest kernel command line is {} bytes, over the kernel's {MAX_KERNEL_CMDLINE}",
            cmdline.len()
        );
    }
    Ok(())
}

/// Only `--kernel image` supports a btrfs root.
pub fn check_root_kernel(path: &Path, fstype: &str, kernel: &KernelSource) -> Result<()> {
    if fstype == "btrfs" && !kernel.is_image() {
        bail!(
            "--root-image {}: a btrfs root needs --kernel image, whose btrfs module vk loads",
            path.display()
        );
    }
    Ok(())
}

/// The kernel + preinit initramfs a preinit boot runs on.
pub struct FullVmBoot {
    pub kernel: PathBuf,
    pub initramfs: PathBuf,
    /// The image kernel's release if vk finds neither built-in nor modular virtio-fs.
    /// `None` for vk's own kernel and explicit kernel paths, which this check skips.
    pub no_virtiofs: Option<String>,
}

/// Reject requested shares when vk cannot find virtio-fs for the image kernel.
/// The guest could otherwise boot without them. `what` identifies the requested
/// shares and `remedy` explains how to change kernels.
pub fn check_virtiofs(
    no_virtiofs: Option<&str>,
    shares: bool,
    what: &str,
    remedy: &str,
) -> Result<()> {
    match no_virtiofs {
        Some(release) if shares => bail!(
            "{}, so {what} cannot be mounted: drop them, {remedy}",
            lacks_virtiofs(release)
        ),
        _ => Ok(()),
    }
}

/// Describe missing virtio-fs support for this image kernel release.
pub fn lacks_virtiofs(release: &str) -> String {
    match release_version(release) {
        Some(version) if version < (5, 4) => {
            format!("the image kernel {release} has no virtio-fs (added in Linux 5.4)")
        }
        _ => format!("the image kernel {release} was built without virtio-fs"),
    }
}

/// Read the image ext4 and build the preinit initramfs (agent as `/init`, any `.ko`
/// files under `/lib/modules/<ver>`, an ordered load list at `/virtkit-modules`, and
/// the optional boot config). `kernel_out` and `initramfs_out` are scratch paths to
/// write; `agent` is the vk-agent binary path.
///
/// With [`KernelSource::Image`], the caller supplies the ext4 of the booted image or the
/// image named by `from`. Extract its default or selected kernel to `kernel_out` and add
/// its boot modules to the initramfs. [`KernelSource::Default`] and [`KernelSource::Path`]
/// use the caller's `pinned_kernel` without collecting modules. An explicit host kernel
/// must supply the built-in virtio and filesystem support the guest needs.
#[allow(clippy::too_many_arguments)]
pub fn prepare(
    ext4: &Path,
    agent: &Path,
    kernel_out: &Path,
    initramfs_out: &Path,
    boot_cfg: Option<&vk_core::runcfg::RunConfig>,
    kernel_source: &KernelSource,
    pinned_kernel: &Path,
    extra_modules: &[&str],
) -> Result<FullVmBoot> {
    let reader =
        Ext4Reader::open(ext4).with_context(|| format!("opening image ext4 {}", ext4.display()))?;

    let mut modules: Vec<(String, Vec<u8>)> = Vec::new();
    let mut load_order_abs: Vec<String> = Vec::new();
    // vk's own kernel has virtio-fs built in.
    let mut no_virtiofs = None;
    let (kernel, ver) = if let KernelSource::Image(image) = kernel_source {
        // Include the source image reference in kernel and module extraction errors.
        let from_image = |r: Result<(PathBuf, String)>| match &image.from {
            Some(from) => r.with_context(|| format!("kernel image {from}")),
            None => r,
        };
        from_image((|| -> Result<(PathBuf, String)> {
            let picked = match &image.path {
                Some(path) => named_image_kernel(&reader, path)?,
                None => image_kernel(&reader)?,
            };
            let ver = picked.release;
            // The image's kernel, reduced to a bare ELF vmlinux — libkrun's most reliable
            // load path. A distro `vmlinuz` is a bzImage whose payload is a compressed
            // vmlinux; Debian's is xz, which libkrun's own bzImage sniffing does not cover,
            // so we do the `scripts/extract-vmlinux` scan here (find the compression magic,
            // decompress, verify ELF).
            let raw = reader.read_file(&picked.path, MAX_KERNEL_BYTES)?;
            let mut kernel_bytes = extract_vmlinux(&raw)
                .context("extracting the ELF vmlinux from the image's kernel")?;
            hide_xen_only_pvh(&mut kernel_bytes, &ver);
            std::fs::write(kernel_out, &kernel_bytes)
                .with_context(|| format!("writing extracted kernel to {}", kernel_out.display()))?;

            // Resolve the boot-critical module basenames to their in-image relative paths
            // (under /lib/modules/<ver>) via modules.dep, then read each .ko out.
            let dep_path = format!("/lib/modules/{ver}/modules.dep");
            let dep_text = String::from_utf8(reader.read_file(&dep_path, MAX_TEXT_BYTES)?)
                .with_context(|| format!("{dep_path} is not UTF-8"))?;
            let wanted: Vec<&str> = WANTED_MODULES
                .iter()
                .chain(extra_modules)
                .copied()
                .collect();
            let rel_paths = resolve_module_paths(&dep_text, &wanted);
            // Check for root filesystem support before boot. Without modules.builtin,
            // only drivers listed in modules.dep can be verified.
            let builtin_path = format!("/lib/modules/{ver}/modules.builtin");
            let builtin = match reader.lookup(&builtin_path)? {
                Some(_) => String::from_utf8(reader.read_file(&builtin_path, MAX_TEXT_BYTES)?)
                    .with_context(|| format!("{builtin_path} is not UTF-8"))?,
                None => String::new(),
            };
            let built_in = |m: &str| builtin.lines().any(|p| module_name(p) == Some(m));
            for m in extra_modules {
                if !built_in(m) && !rel_paths.iter().any(|p| module_name(p) == Some(*m)) {
                    bail!("the image kernel {ver} has no {m} module, which its root needs");
                }
            }

            for rel in &rel_paths {
                let abs_in_image = format!("/lib/modules/{ver}/{rel}");
                let raw = match reader.read_file(&abs_in_image, MAX_MODULE_BYTES) {
                    Ok(bytes) => bytes,
                    Err(e) => {
                        eprintln!("virtkit: skipping module {abs_in_image} (unreadable: {e:#})");
                        continue;
                    }
                };
                // Modern distros ship compressed modules (Debian .ko.xz, others .ko.zst /
                // .ko.gz). The agent insmods raw .ko, so decompress here and store the module
                // under its plain .ko name (both in the initramfs and the load list).
                let (ko_rel, bytes) = match decompress_module(rel, raw, MAX_MODULE_BYTES) {
                    Ok(pair) => pair,
                    Err(e) => {
                        eprintln!("virtkit: skipping module {abs_in_image} ({e:#})");
                        continue;
                    }
                };
                load_order_abs.push(format!("/lib/modules/{ver}/{ko_rel}"));
                modules.push((ko_rel, bytes));
            }
            // Without modules.builtin, vk cannot confirm a built-in driver. A virtiofs.ko
            // listed in modules.dep counts only if vk can read it and, when needed,
            // decompress it for the initramfs.
            if !built_in("virtiofs")
                && !modules
                    .iter()
                    .any(|(p, _)| module_name(p) == Some("virtiofs"))
            {
                no_virtiofs = Some(ver.clone());
            }
            Ok((kernel_out.to_path_buf(), ver))
        })())?
    } else {
        // vk's pinned kernel has virtio + ext4 built in, and an explicit host kernel must
        // too: no extraction, no image modules to load or release to look up. The agent runs as /init for the
        // root pivot and any handoff to the image's init or entrypoint.
        (pinned_kernel.to_path_buf(), String::new())
    };

    crate::initramfs::build_fullvm_initramfs(
        agent,
        &modules,
        &ver,
        &load_order_abs,
        boot_cfg,
        initramfs_out,
    )?;

    Ok(FullVmBoot {
        kernel,
        initramfs: initramfs_out.to_path_buf(),
        no_virtiofs,
    })
}

/// `XEN_ELFNOTE_PHYS32_ENTRY`: the note naming a kernel's PVH entry point.
const XEN_ELFNOTE_PHYS32_ENTRY: u32 = 18;

/// Hide the Xen-only PVH entry so libkrun uses the 64-bit boot protocol. Before Linux 5.0,
/// `CONFIG_XEN_PVH` set up Xen's hypercall page at this entry, which reset Ubuntu 18.04's
/// 4.15 kernel on KVM. Linux 5.0 added `CONFIG_PVH` for a KVM-compatible entry. The
/// kernel's modules are in `/lib/modules/<release>`.
fn hide_xen_only_pvh(vmlinux: &mut [u8], release: &str) {
    if release_version(release).is_some_and(|version| version < (5, 0)) {
        retype_pvh_notes(vmlinux);
    }
}

/// The `(major, minor)` a kernel release such as `4.15.0-135-generic` starts with.
fn release_version(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.splitn(3, '.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?;
    let digits = minor
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(minor.len());
    Some((major, minor.get(..digits)?.parse().ok()?))
}

/// Retype PVH entry notes in the `PT_NOTE` segments of a little-endian x86-64 ELF64 kernel.
/// Return the number retyped, including matches found before a header read or offset fails.
fn retype_pvh_notes(vmlinux: &mut [u8]) -> usize {
    const EM_X86_64: u16 = 62;
    let mut notes = Vec::new();
    if vmlinux.starts_with(ELF_MAGIC)
        // ELFCLASS64, little-endian.
        && vmlinux.get(4..6) == Some(&[2, 1])
        && vmlinux.get(0x12..0x14) == Some(&EM_X86_64.to_le_bytes())
    {
        pvh_note_types(vmlinux, &mut notes);
    }
    for at in &notes {
        if let Some(ty) = vmlinux.get_mut(*at..*at + 4) {
            ty.copy_from_slice(&u32::MAX.to_le_bytes());
        }
    }
    notes.len()
}

/// Append the offset of each PVH note's type field to `out`. Return `None` if a header read
/// or offset calculation fails. Match linux-loader's note type (`XEN_ELFNOTE_PHYS32_ENTRY`)
/// and four-byte owner (`Xen\0`).
fn pvh_note_types(vmlinux: &[u8], out: &mut Vec<usize>) -> Option<()> {
    const PT_NOTE: u32 = 4;
    let bytes = |at: usize, n: usize| vmlinux.get(at..at.checked_add(n)?);
    let u16_at = |at| Some(u16::from_le_bytes(bytes(at, 2)?.try_into().ok()?));
    let u32_at = |at| Some(u32::from_le_bytes(bytes(at, 4)?.try_into().ok()?));
    let usize_at = |at| usize::try_from(u64::from_le_bytes(bytes(at, 8)?.try_into().ok()?)).ok();
    let phoff = usize_at(0x20)?;
    let phentsize = usize::from(u16_at(0x36)?);
    let phnum = usize::from(u16_at(0x38)?);
    for i in 0..phnum {
        let ph = phoff.checked_add(i.checked_mul(phentsize)?)?;
        if u32_at(ph)? != PT_NOTE {
            continue;
        }
        let start = usize_at(ph.checked_add(8)?)?;
        let end = start.checked_add(usize_at(ph.checked_add(32)?)?)?;
        let mut at = start;
        while at.checked_add(12)? <= end {
            let namesz = usize::try_from(u32_at(at)?).ok()?;
            let descsz = usize::try_from(u32_at(at + 4)?).ok()?;
            if u32_at(at + 8)? == XEN_ELFNOTE_PHYS32_ENTRY
                && namesz == 4
                && bytes(at + 12, 4) == Some(b"Xen\0")
            {
                out.push(at + 8);
            }
            at = at
                .checked_add(12)?
                .checked_add(namesz.checked_next_multiple_of(4)?)?
                .checked_add(descsz.checked_next_multiple_of(4)?)?;
        }
    }
    Some(())
}

/// A kernel image path and the release naming its `/lib/modules/<release>` directory.
#[derive(Debug, PartialEq, Eq)]
struct ImageKernel {
    release: String,
    path: String,
}

/// Symlinks Debian and Ubuntu point at the default kernel, in `/boot` or at the root (as on
/// Ubuntu 18.04 and Debian 13).
const DEFAULT_KERNEL_LINKS: &[&str] = &["/boot/vmlinuz", "/vmlinuz"];

/// For each `/lib/modules/<release>`, prefer `/boot/vmlinuz-<release>`, then
/// `/lib/modules/<release>/vmlinuz` (Fedora, RHEL and Arch). Both may link to regular files.
/// Prefer the release named by the target of `/boot/vmlinuz`, then `/vmlinuz`. Otherwise
/// require vk's release order and RPM to agree on the newest candidate. With one release and no
/// candidate, accept a sole regular `/boot/vmlinuz-*` file even if its name differs.
fn image_kernel(reader: &Ext4Reader) -> Result<ImageKernel> {
    let releases: Vec<String> = reader
        .list_dir("/lib/modules")
        .context("listing /lib/modules")?
        .into_iter()
        .filter(|(_, ft)| *ft == FileType::Dir)
        .map(|(name, _)| name)
        .collect();
    let mut candidates: Vec<ImageKernel> = Vec::new();
    for release in &releases {
        for path in [
            format!("/boot/vmlinuz-{release}"),
            format!("/lib/modules/{release}/vmlinuz"),
        ] {
            if is_regular_file(reader, &path) {
                candidates.push(ImageKernel {
                    release: release.clone(),
                    path,
                });
                break;
            }
        }
    }
    let mut linked = Vec::new();
    for link in DEFAULT_KERNEL_LINKS {
        // An unreadable link or broken parent cannot supply a default release.
        if let Ok(Some(FileType::Symlink)) = reader.file_type(link)
            && let Ok(target) = reader.read_link(link)
        {
            linked.push(target);
        }
    }
    // Treat a missing /boot as empty so the error identifies the missing kernel.
    let boot_files = || -> Result<Vec<String>> {
        if let Ok(None) = reader.file_type_followed("/boot") {
            return Ok(Vec::new());
        }
        Ok(reader
            .list_dir("/boot")
            .context("listing /boot")?
            .into_iter()
            .filter(|(name, ft)| *ft == FileType::Regular && name.starts_with("vmlinuz-"))
            .map(|(name, _)| name)
            .collect())
    };
    pick_kernel(&releases, candidates, &linked, boot_files)
}

/// Match the file at `path` by inode after following symlinks. Each release can claim
/// `/boot/vmlinuz-<release>`, `/lib/modules/<release>/vmlinuz`, or, on Arch,
/// `/boot/vmlinuz-<pkgbase>`. Reject ambiguous matches.
/// A sole release with no regular file at any of those paths pairs with any named
/// regular file. [`pick_kernel`] requires a sole `/boot/vmlinuz-*` for its fallback.
fn named_image_kernel(reader: &Ext4Reader, path: &str) -> Result<ImageKernel> {
    let wanted = match reader.lookup_followed(path) {
        Ok(Some(ino)) => ino,
        Ok(None) => bail!("kernel {path}: not found in the image"),
        Err(e) => return Err(e.context(format!("kernel {path}"))),
    };
    if reader
        .inode_type(wanted)
        .with_context(|| format!("kernel {path}"))?
        != FileType::Regular
    {
        bail!("kernel {path}: not a regular file");
    }
    let all: Vec<String> = reader
        .list_dir("/lib/modules")
        .with_context(|| format!("kernel {path}: listing /lib/modules"))?
        .into_iter()
        .filter(|(_, ft)| *ft == FileType::Dir)
        .map(|(name, _)| name)
        .collect();
    let candidates = |release: &str| {
        let mut paths = vec![
            format!("/boot/vmlinuz-{release}"),
            format!("/lib/modules/{release}/vmlinuz"),
        ];
        // Arch's mkinitcpio copies the kernel to /boot/vmlinuz-<pkgbase>. Use the pkgbase
        // from the release's modules directory to match the copy by its own inode.
        if let Ok(pkgbase) = reader.read_file(&format!("/lib/modules/{release}/pkgbase"), 256)
            && let Ok(pkgbase) = std::str::from_utf8(&pkgbase)
            && let pkgbase = pkgbase.trim()
            && !pkgbase.is_empty()
            && !pkgbase.contains('/')
        {
            paths.push(format!("/boot/vmlinuz-{pkgbase}"));
        }
        paths
    };
    let mut releases: Vec<&String> = Vec::new();
    for release in &all {
        // An unresolvable candidate is not this file.
        let same = candidates(release).iter().any(
            |candidate| matches!(reader.lookup_followed(candidate), Ok(Some(ino)) if ino == wanted),
        );
        if same {
            releases.push(release);
        }
    }
    if let ([], [release]) = (releases.as_slice(), all.as_slice())
        && !candidates(release)
            .iter()
            .any(|candidate| is_regular_file(reader, candidate))
    {
        releases.push(release);
    }
    match <[&String; 1]>::try_from(releases) {
        Ok([release]) => Ok(ImageKernel {
            release: release.clone(),
            path: path.to_string(),
        }),
        Err(releases) if releases.is_empty() => bail!(
            "kernel {path}: no /lib/modules/<release> has it as /boot/vmlinuz-<release>, \
             /lib/modules/<release>/vmlinuz or the /boot/vmlinuz-<pkgbase> its \
             /lib/modules/<release>/pkgbase names, so its modules cannot be found"
        ),
        Err(releases) => bail!("kernel {path}: several releases {releases:?} claim it"),
    }
}

/// Follow symlinks to a regular file. Optional probes treat lookup errors as absent,
/// including a broken parent link such as `/boot` pointing to a missing `/efi`.
fn is_regular_file(reader: &Ext4Reader, path: &str) -> bool {
    matches!(reader.file_type_followed(path), Ok(Some(FileType::Regular)))
}

/// The first link target whose basename names a candidate wins. Read `/boot/vmlinuz-*`
/// only for the single-release fallback.
fn pick_kernel(
    releases: &[String],
    mut candidates: Vec<ImageKernel>,
    linked: &[String],
    boot_files: impl FnOnce() -> Result<Vec<String>>,
) -> Result<ImageKernel> {
    for target in linked {
        let name = target.rsplit('/').next().unwrap_or_default();
        if let Some(release) = name.strip_prefix("vmlinuz-")
            && let Some(i) = candidates.iter().position(|c| c.release == release)
        {
            return Ok(candidates.swap_remove(i));
        }
    }
    if candidates.is_empty() {
        let [release] = releases else {
            if releases.is_empty() {
                bail!("/lib/modules has no kernel version directory");
            }
            bail!(
                "none of the kernel releases in /lib/modules {releases:?} has a \
                 /boot/vmlinuz-<release> or /lib/modules/<release>/vmlinuz"
            );
        };
        return match boot_files()?.as_slice() {
            [name] => Ok(ImageKernel {
                release: release.clone(),
                path: format!("/boot/{name}"),
            }),
            [] => bail!("no /boot/vmlinuz-{release} and no vmlinuz-* under /boot"),
            names => bail!(
                "/boot/vmlinuz-{release} not found and multiple vmlinuz-* under /boot: {names:?}"
            ),
        };
    }
    let newest_by = |cmp: fn(&str, &str) -> std::cmp::Ordering| {
        candidates
            .iter()
            .max_by(|a, b| cmp(&a.release, &b.release))
            .map(|c| c.release.clone())
    };
    let deb = newest_by(crate::bootdisk::release_cmp);
    let rpm = newest_by(|a, b| rpm_vercmp(a, b).then_with(|| a.cmp(b)));
    if deb != rpm {
        let all: Vec<&str> = candidates.iter().map(|c| c.release.as_str()).collect();
        bail!(
            "the image has several kernels {all:?} and no /boot/vmlinuz or /vmlinuz link \
             names one of them, and the `sort -V` and RPM version orders disagree on the newest \
             ({deb:?} vs {rpm:?})"
        );
    }
    let i = candidates
        .iter()
        .position(|c| Some(&c.release) == deb.as_ref())
        .expect("the newest release is a candidate");
    Ok(candidates.swap_remove(i))
}

/// RPM's `rpmvercmp` ignores separators and compares digit runs by value. Digit runs sort
/// after letter runs. A `~` sorts first and `^` sorts between the end and the next run.
fn rpm_vercmp(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering::{Equal, Greater, Less};
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0, 0);
    let sep = |c: u8| !c.is_ascii_alphanumeric() && c != b'~' && c != b'^';
    loop {
        while i < a.len() && sep(a[i]) {
            i += 1;
        }
        while j < b.len() && sep(b[j]) {
            j += 1;
        }
        let (ca, cb) = (a.get(i).copied(), b.get(j).copied());
        if ca == Some(b'~') || cb == Some(b'~') {
            if ca != Some(b'~') {
                return Greater;
            }
            if cb != Some(b'~') {
                return Less;
            }
            i += 1;
            j += 1;
            continue;
        }
        if ca == Some(b'^') || cb == Some(b'^') {
            match (ca, cb) {
                (None, _) => return Less,
                (_, None) => return Greater,
                (Some(x), _) if x != b'^' => return Greater,
                (_, Some(y)) if y != b'^' => return Less,
                _ => {}
            }
            i += 1;
            j += 1;
            continue;
        }
        let (Some(ca), Some(_)) = (ca, cb) else {
            return match (i < a.len(), j < b.len()) {
                (false, false) => Equal,
                (true, _) => Greater,
                _ => Less,
            };
        };
        let numeric = ca.is_ascii_digit();
        let class = |c: &u8| {
            if numeric {
                c.is_ascii_digit()
            } else {
                c.is_ascii_alphabetic()
            }
        };
        let run = |s: &[u8], k: usize| s[k..].iter().take_while(|c| class(c)).count();
        let (la, lb) = (run(a, i), run(b, j));
        let (mut sa, mut sb) = (&a[i..i + la], &b[j..j + lb]);
        i += la;
        j += lb;
        if sb.is_empty() {
            // A digit run against letters: the number is newer.
            return if numeric { Greater } else { Less };
        }
        if numeric {
            while sa.first() == Some(&b'0') {
                sa = &sa[1..];
            }
            while sb.first() == Some(&b'0') {
                sb = &sb[1..];
            }
            let by_len = sa.len().cmp(&sb.len());
            if by_len != Equal {
                return by_len;
            }
        }
        let by_bytes = sa.cmp(sb);
        if by_bytes != Equal {
            return by_bytes;
        }
    }
}

// Caps on what an image — possibly a guest-written disk — can make the host allocate, by the
// size it gives a file or by what that file decompresses to. Each is far past any real one.
/// Maximum size of a kernel image, and separately of its decompressed payload.
pub const MAX_KERNEL_BYTES: u64 = 256 << 20;
/// Maximum size of a module, and separately of its decompressed output.
const MAX_MODULE_BYTES: u64 = 64 << 20;
/// Maximum `modules.dep` size.
const MAX_TEXT_BYTES: u64 = 16 << 20;
/// The most compressed-payload candidates tried in a kernel image, each a decompression: a real
/// bzImage holds one payload and few stray magics before it.
const MAX_PAYLOAD_CANDIDATES: usize = 16;

/// ELF magic (`\x7fELF`).
const ELF_MAGIC: &[u8] = &[0x7f, 0x45, 0x4c, 0x46];

/// Reduce a distro kernel image to a bare ELF `vmlinux`. If `image` is already ELF
/// it is returned as-is; otherwise it is a bzImage whose payload is a compressed
/// vmlinux — scan for a known compression magic and decompress from there with the
/// matching decoder, accepting the first result that is an ELF. This mirrors the
/// kernel tree's `scripts/extract-vmlinux`, with the decoders built in: gzip, xz and
/// zstd, which cover the distributions' kernels.
pub fn extract_vmlinux(image: &[u8]) -> Result<Vec<u8>> {
    if image.starts_with(ELF_MAGIC) {
        return Ok(image.to_vec());
    }
    let mut candidates = 0;
    for (magic, codec) in CODECS {
        let mut from = 0;
        while let Some(off) = find_subslice(&image[from..], magic) {
            if candidates == MAX_PAYLOAD_CANDIDATES {
                bail!(
                    "no ELF vmlinux among the first {MAX_PAYLOAD_CANDIDATES} compressed \
                     payloads found in the kernel image"
                );
            }
            candidates += 1;
            let at = from + off;
            if let Some(out) = decode_payload(*codec, &image[at..], MAX_KERNEL_BYTES)
                && out.starts_with(ELF_MAGIC)
            {
                return Ok(out);
            }
            from = at + 1;
        }
    }
    if let Some((_, name)) = UNSUPPORTED_CODECS
        .iter()
        .find(|(magic, _)| find_subslice(image, magic).is_some())
    {
        bail!(
            "could not extract an ELF vmlinux: the kernel image looks {name}-compressed, \
             which vk does not decompress (gzip, xz and zstd only)"
        );
    }
    bail!(
        "could not extract an ELF vmlinux: no gzip, xz or zstd payload in the kernel image \
         decompresses to ELF"
    );
}

/// A supported kernel compression format.
#[derive(Clone, Copy, Debug)]
enum Codec {
    Gzip,
    Xz,
    Zstd,
}

/// The payloads vk decompresses, by magic, in the order extract-vmlinux probes them.
const CODECS: &[(&[u8], Codec)] = &[
    (&[0x1f, 0x8b, 0x08], Codec::Gzip),
    (&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00], Codec::Xz),
    (&[0x28, 0xb5, 0x2f, 0xfd], Codec::Zstd),
];

/// The other formats a kernel may be compressed with, named in the error when only they match.
const UNSUPPORTED_CODECS: &[(&[u8], &str)] = &[
    (&[0x02, 0x21, 0x4c, 0x18], "lz4"),
    (&[0x42, 0x5a, 0x68], "bzip2"),
];

/// Decompress the payload at the start of `input`, retaining output on decoder errors:
/// a bzImage's small trailer can cause an error after the full vmlinux is decoded, as
/// the zstd decoder reads on past the first frame.
/// The caller checks the ELF magic. Return `None` for empty output or output over `max` bytes.
fn decode_payload(codec: Codec, input: &[u8], max: u64) -> Option<Vec<u8>> {
    let out = match codec {
        Codec::Gzip => read_lenient(flate2::read::GzDecoder::new(input), max)?,
        Codec::Zstd => read_lenient(vk_registry::zstd_reader(input).ok()?, max)?,
        // A kernel's xz stream uses the x86 BCJ filter, which lzma-rs (the modules') does
        // not decode.
        Codec::Xz => read_lenient(lzma_rust2::XzReader::new(input, false), max)?,
    };
    (!out.is_empty()).then_some(out)
}

/// Read until EOF or the first error, retaining output up to `max` bytes.
/// Return `None` if output exceeds `max`.
fn read_lenient(r: impl std::io::Read, max: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut out = Vec::new();
    let _ = r.take(max.saturating_add(1)).read_to_end(&mut out);
    (out.len() as u64 <= max).then_some(out)
}

/// First offset of `needle` within `haystack`, if any.
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Decompress a module read from the image if its `rel` path carries a compression
/// suffix, returning the plain `.ko` relative path and the raw module bytes. An
/// uncompressed `.ko` passes through unchanged. The agent insmods raw `.ko`, so this is
/// where a distro's `.ko.xz` / `.ko.zst` / `.ko.gz` becomes loadable.
///
/// The handled suffixes must stay in sync with the accepted list in
/// `resolve_module_paths`; a suffix accepted there but not here falls through as a
/// plain `.ko` and fails to load.
///
/// Errors once the output passes `max` bytes: a few compressed bytes can claim gigabytes.
fn decompress_module(rel: &str, raw: Vec<u8>, max: u64) -> Result<(String, Vec<u8>)> {
    if let Some(stem) = rel.strip_suffix(".xz") {
        let mut out = CappedWriter {
            buf: Vec::new(),
            max,
        };
        lzma_rs::xz_decompress(&mut &raw[..], &mut out).context("xz-decompressing module")?;
        Ok((stem.to_string(), out.buf))
    } else if let Some(stem) = rel.strip_suffix(".zst") {
        let dec = vk_registry::zstd_reader(&raw[..]).context("zstd-decompressing module")?;
        let out = read_capped(dec, max).context("zstd-decompressing module")?;
        Ok((stem.to_string(), out))
    } else if let Some(stem) = rel.strip_suffix(".gz") {
        let out = read_capped(flate2::read::GzDecoder::new(&raw[..]), max)
            .context("gunzipping module")?;
        Ok((stem.to_string(), out))
    } else {
        Ok((rel.to_string(), raw))
    }
}

/// All of `r`, or an error once it passes `max` bytes.
fn read_capped(r: impl std::io::Read, max: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut out = Vec::new();
    r.take(max.saturating_add(1)).read_to_end(&mut out)?;
    if out.len() as u64 > max {
        bail!("decompresses to over {max} bytes");
    }
    Ok(out)
}

/// A `Vec` sink that fails a write taking it past `max` bytes.
struct CappedWriter {
    buf: Vec<u8>,
    max: u64,
}

impl std::io::Write for CappedWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if (self.buf.len() + data.len()) as u64 > self.max {
            return Err(std::io::Error::other(format!(
                "decompresses to over {} bytes",
                self.max
            )));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Module basename in `modules.dep` or `modules.builtin`. Strip `.ko` and any
/// compression suffix (`.xz` on Debian, also `.zst` or `.gz`). Keep the suffixes
/// in sync with `decompress_module`.
fn module_name(path: &str) -> Option<&str> {
    let file = path.rsplit('/').next().unwrap_or(path);
    let stem = file
        .strip_suffix(".xz")
        .or_else(|| file.strip_suffix(".zst"))
        .or_else(|| file.strip_suffix(".gz"))
        .unwrap_or(file);
    stem.strip_suffix(".ko")
}

/// Resolve wanted module basenames to their relative paths (under
/// `/lib/modules/<ver>`) from `modules.dep`. Visit roots in wanted order, adding
/// dependencies before each module, including dependencies not wanted themselves.
/// Skip missing wanted modules. Each `modules.dep` line gives the module's relative
/// path (`path.ko:`), optionally followed by space-separated dependency paths;
/// the module's filename is `<name>.ko`.
fn resolve_module_paths(dep_text: &str, wanted: &[&str]) -> Vec<String> {
    use std::collections::{HashMap, HashSet};
    // basename ("virtio_pci") -> relative path ("kernel/drivers/virtio/virtio_pci.ko")
    let mut by_name: HashMap<&str, &str> = HashMap::new();
    // relative path -> dependency paths
    let mut deps: HashMap<&str, Vec<&str>> = HashMap::new();
    for line in dep_text.lines() {
        let (path, needs) = match line.split_once(':') {
            Some((p, rest)) => (p.trim(), rest),
            None => (line.trim(), ""),
        };
        if path.is_empty() {
            continue;
        }
        deps.entry(path)
            .or_insert_with(|| needs.split_whitespace().collect());
        // The compressed path is kept as the value and decompressed at extraction time.
        if let Some(base) = module_name(path) {
            by_name.entry(base).or_insert(path);
        }
    }
    let mut order = Vec::new();
    let mut seen = HashSet::new();
    for name in wanted {
        let Some(&root) = by_name.get(name) else {
            eprintln!("virtkit: module {name} not in modules.dep — skipping");
            continue;
        };
        // Emit dependencies first in depth-first order. Use a stack rather than
        // recursion for image-supplied modules.dep; cut cycles where they close.
        let mut stack = vec![(root, false)];
        while let Some((path, deps_done)) = stack.pop() {
            if deps_done {
                order.push(path.to_string());
                continue;
            }
            if !seen.insert(path) {
                continue;
            }
            stack.push((path, true));
            for &dep in deps.get(path).into_iter().flatten().rev() {
                if !seen.contains(dep) {
                    stack.push((dep, false));
                }
            }
        }
    }
    order
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_args_split_on_whitespace_and_refuse_vks_own() {
        let args = |values: &[&str]| {
            kernel_args(&values.iter().map(|v| v.to_string()).collect::<Vec<_>>())
        };
        assert_eq!(
            args(&["vsyscall=xonly", " mitigations=off\tnokaslr "]).unwrap(),
            ["vsyscall=xonly", "mitigations=off", "nokaslr"]
        );
        assert!(args(&[]).unwrap().is_empty());
        for value in ["", "  "] {
            let err = format!("{:#}", args(&["quiet", value]).unwrap_err());
            assert_eq!(err, "an empty kernel argument");
        }
        for token in [
            "--",
            "VIRTKIT_HOSTNAME=x",
            "VIRTKIT_X",
            "init=/bin/sh",
            "rdinit=/sh",
            "console=ttyS1",
            "pci=noacpi",
            "psi=0",
            "ip=dhcp",
            "net.ifnames=1",
            "biosdevname=1",
            "nfsaddrs=dhcp",
            "loadpin.enforce=0",
            "loadpin.exclude=kernel-module",
        ] {
            let err = format!("{:#}", args(&["quiet", token]).unwrap_err());
            assert_eq!(
                err,
                format!("`{token}` would override vk's own kernel arguments")
            );
        }
        for token in ["ro", "rw"] {
            let err = format!("{:#}", args(&[token]).unwrap_err());
            assert_eq!(
                err,
                format!(
                    "`{token}` would override vk's own kernel arguments (use --root or \
                     x-virtkit.root)"
                )
            );
        }
        let err = format!("{:#}", args(&["=x"]).unwrap_err());
        assert_eq!(err, "`=x`: a kernel argument needs a name");
        for token in ["a=\"b", "café", "a=\u{1}"] {
            let err = format!("{:#}", args(&[token]).unwrap_err());
            assert!(
                err.contains("printable ASCII without double quotes"),
                "{err}"
            );
        }
        // A name merely starting like a reserved one is the user's.
        assert_eq!(
            args(&["initcall_debug", "consoleblank=0", "root=/dev/vdb"]).unwrap(),
            ["initcall_debug", "consoleblank=0", "root=/dev/vdb"]
        );
    }

    #[test]
    fn kernel_args_go_last_and_must_fit_the_kernels_command_line() {
        let mut cmdline = "console=ttyS0 VIRTKIT_HOSTNAME=x psi=1".to_string();
        push_kernel_args(&mut cmdline, &[]).unwrap();
        assert_eq!(cmdline, "console=ttyS0 VIRTKIT_HOSTNAME=x psi=1");
        push_kernel_args(&mut cmdline, &["vsyscall=xonly".into(), "quiet".into()]).unwrap();
        assert_eq!(
            cmdline,
            "console=ttyS0 VIRTKIT_HOSTNAME=x psi=1 vsyscall=xonly quiet"
        );
        let mut cmdline = "x".repeat(MAX_KERNEL_CMDLINE - 2);
        push_kernel_args(&mut cmdline, &["a".into()]).unwrap();
        assert_eq!(cmdline.len(), MAX_KERNEL_CMDLINE);
        let err = push_kernel_args(&mut cmdline, &["b".into()]).unwrap_err();
        assert_eq!(
            err.to_string(),
            "the guest kernel command line is 2049 bytes, over the kernel's 2047"
        );
        // Checked without user arguments too: vk's own line must fit as well.
        let mut cmdline = "x".repeat(MAX_KERNEL_CMDLINE + 1);
        assert!(push_kernel_args(&mut cmdline, &[]).is_err());
    }

    #[test]
    fn rpm_versions_compare_as_rpmvercmp() {
        use std::cmp::Ordering::{Equal, Greater, Less};
        // From rpm's tests/rpmvercmp.at.
        for (a, b, want) in [
            ("1.0", "1.0", Equal),
            ("1.0", "2.0", Less),
            ("2.0.1", "2.0", Greater),
            ("2.0.1a", "2.0.1", Greater),
            ("5.5p1", "5.5p10", Less),
            ("10xyz", "10.1xyz", Less),
            ("xyz10", "xyz10.1", Less),
            ("1.0010", "1.9", Greater),
            ("1.05", "1.5", Equal),
            ("1.0", "1", Greater),
            ("2.0", "2_0", Equal),
            ("a", "1", Less),
            ("1", "a", Greater),
            ("1.0~rc1", "1.0", Less),
            ("1.0~rc1", "1.0~rc2", Less),
            ("1.0~rc1~git123", "1.0~rc1", Less),
            ("1.0^", "1.0", Greater),
            ("1.0^git1", "1.0^git2", Less),
            ("1.0^git1", "1.01", Less),
            ("1.0^20160101", "1.0.1", Less),
            ("1.0~rc1^git1", "1.0~rc1", Greater),
            ("1.0^git1~pre", "1.0^git1", Less),
        ] {
            assert_eq!(rpm_vercmp(a, b), want, "{a} vs {b}");
            assert_eq!(rpm_vercmp(b, a), want.reverse(), "{b} vs {a}");
        }
    }

    /// An x86-64 ELF64 vmlinux with `segments` `PT_NOTE` segments, each holding a Xen
    /// `PHYS32_ENTRY` note after another note.
    fn pvh_vmlinux(segments: u16) -> Vec<u8> {
        let mut v = vec![0u8; 0x200];
        v[..4].copy_from_slice(ELF_MAGIC);
        v[4] = 2; // ELFCLASS64
        v[5] = 1; // little-endian
        v[0x12..0x14].copy_from_slice(&62u16.to_le_bytes()); // e_machine: x86-64
        v[0x20..0x28].copy_from_slice(&0x40u64.to_le_bytes()); // e_phoff
        v[0x36..0x38].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        v[0x38..0x3a].copy_from_slice(&segments.to_le_bytes()); // e_phnum
        let mut notes = Vec::new();
        for (name, ty, desc) in [
            (&b"GNU\0"[..], 3u32, &[0u8; 6][..]),
            (
                &b"Xen\0"[..],
                XEN_ELFNOTE_PHYS32_ENTRY,
                &[0xf0, 3, 0, 1][..],
            ),
        ] {
            notes.extend_from_slice(&(name.len() as u32).to_le_bytes());
            notes.extend_from_slice(&(desc.len() as u32).to_le_bytes());
            notes.extend_from_slice(&ty.to_le_bytes());
            notes.extend_from_slice(name);
            notes.extend_from_slice(desc);
            notes.resize(notes.len().next_multiple_of(4), 0);
        }
        for i in 0..usize::from(segments) {
            let ph = 0x40 + i * 56;
            let at = pvh_segment(i);
            v[ph..ph + 4].copy_from_slice(&4u32.to_le_bytes()); // PT_NOTE
            v[ph + 8..ph + 16].copy_from_slice(&(at as u64).to_le_bytes()); // p_offset
            v[ph + 32..ph + 40].copy_from_slice(&(notes.len() as u64).to_le_bytes()); // p_filesz
            v[at..at + notes.len()].copy_from_slice(&notes);
        }
        v
    }

    /// Where [`pvh_vmlinux`]'s `i`th note segment starts.
    fn pvh_segment(i: usize) -> usize {
        0x100 + i * 0x40
    }

    /// The type of the Xen note in [`pvh_vmlinux`]'s `i`th note segment.
    fn pvh_entry_type(v: &[u8], i: usize) -> u32 {
        let at = pvh_segment(i) + 12 + 4 + 8 + 8;
        u32::from_le_bytes(v[at..at + 4].try_into().unwrap())
    }

    #[test]
    fn a_xen_only_pvh_entry_is_hidden() {
        let mut old = pvh_vmlinux(2);
        hide_xen_only_pvh(&mut old, "4.15.0-135-generic");
        // Every note segment's entry, not just the first.
        assert_ne!(pvh_entry_type(&old, 0), XEN_ELFNOTE_PHYS32_ENTRY);
        assert_ne!(pvh_entry_type(&old, 1), XEN_ELFNOTE_PHYS32_ENTRY);
        for release in ["5.0.0-1", "6.18.67", "6.12.0-1-cloud-amd64", "custom"] {
            let mut new = pvh_vmlinux(1);
            hide_xen_only_pvh(&mut new, release);
            assert_eq!(
                pvh_entry_type(&new, 0),
                XEN_ELFNOTE_PHYS32_ENTRY,
                "{release}"
            );
        }
        // Truncated or bogus headers stop the scan instead of panicking.
        let mut cut = pvh_vmlinux(1);
        cut[0x60..0x68].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(retype_pvh_notes(&mut cut), 0);
        assert_eq!(retype_pvh_notes(&mut pvh_vmlinux(1)[..0x50].to_vec()), 0);
    }

    #[test]
    fn only_an_x86_64_loader_pvh_entry_is_retyped() {
        let untouched = |edit: &dyn Fn(&mut Vec<u8>), what: &str| {
            let mut v = pvh_vmlinux(1);
            edit(&mut v);
            assert_eq!(retype_pvh_notes(&mut v), 0, "{what}");
            assert_eq!(pvh_entry_type(&v, 0), XEN_ELFNOTE_PHYS32_ENTRY, "{what}");
        };
        untouched(&|v| v[4] = 1, "ELF32");
        untouched(&|v| v[5] = 2, "big-endian");
        untouched(
            &|v| v[0x12..0x14].copy_from_slice(&183u16.to_le_bytes()),
            "aarch64",
        );
        // linux-loader skips a note with another name, or a name of another length.
        let xen = pvh_segment(0) + 24;
        untouched(&|v| v[xen + 12..xen + 16].copy_from_slice(b"Xem\0"), "name");
        untouched(
            &|v| v[xen..xen + 4].copy_from_slice(&8u32.to_le_bytes()),
            "namesz",
        );
        assert_eq!(retype_pvh_notes(&mut pvh_vmlinux(2)), 2);
    }

    #[test]
    fn release_versions() {
        assert_eq!(release_version("4.15.0-135-generic"), Some((4, 15)));
        assert_eq!(release_version("6.1.0-1-cloud-amd64"), Some((6, 1)));
        assert_eq!(release_version("5.4"), Some((5, 4)));
        assert_eq!(release_version("4.19-rc1"), Some((4, 19)));
        assert_eq!(release_version("5"), None);
        assert_eq!(release_version("custom"), None);
    }

    #[test]
    fn shares_need_a_virtiofs_kernel() {
        let check = |release, shares| check_virtiofs(release, shares, "the shares", "or else");
        assert!(check(None, true).is_ok());
        assert!(check(Some("4.15.0-135-generic"), false).is_ok());
        let err = check(Some("4.15.0-135-generic"), true)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("4.15.0-135-generic has no virtio-fs (added in Linux 5.4)")
                && err.contains("the shares")
                && err.ends_with("or else"),
            "{err}"
        );
        let err = check(Some("6.1.0-1-custom"), true).unwrap_err().to_string();
        assert!(
            err.contains("6.1.0-1-custom was built without virtio-fs") && !err.contains("5.4"),
            "{err}"
        );
    }

    #[test]
    fn a_kernel_image_error_names_the_image() {
        let dir = vk_testtmp::Scratch::dir("kernel-image-error");
        let agent = dir.join("agent");
        std::fs::write(&agent, b"agent").unwrap();
        // A kernel and its release, but no modules.dep: the failure comes after the pick.
        let root = dir.join("root");
        std::fs::create_dir_all(root.join("lib/modules/6.1.0-1")).unwrap();
        std::fs::create_dir_all(root.join("boot")).unwrap();
        std::fs::write(root.join("boot/vmlinuz-6.1.0-1"), pvh_vmlinux(1)).unwrap();
        let ext4 = dir.join("root.ext4");
        vk_disk::ext4::build_from_dir(&root, &ext4).unwrap();
        let err = |kernel: &KernelSource| {
            let err = prepare(
                &ext4,
                &agent,
                &dir.join("vmlinux"),
                &dir.join("initramfs.cpio"),
                None,
                kernel,
                &agent,
                &[],
            );
            match err {
                Ok(_) => panic!("{kernel:?} prepared without modules.dep"),
                Err(err) => format!("{err:#}"),
            }
        };
        let from = err(&KernelSource::image(Some("local/k"), None).unwrap());
        assert!(from.starts_with("kernel image local/k: "), "{from}");
        assert!(from.contains("modules.dep"), "{from}");
        let own = err(&KernelSource::IMAGE);
        assert!(!own.contains("kernel image"), "{own}");
    }

    #[test]
    fn virtiofs_is_built_in_or_shipped_in_the_initramfs() {
        const REL: &str = "4.15.0-1-generic";
        const KO: &str = "kernel/fs/fuse/virtiofs.ko";
        let dir = vk_testtmp::Scratch::dir("image-virtiofs");
        let agent = dir.join("agent");
        std::fs::write(&agent, b"agent").unwrap();
        // Return the release if vk finds no virtio-fs driver, plus the extracted vmlinux.
        let no_virtiofs = |name: &str, dep: &str, builtin: Option<&str>, ko: bool| {
            let root = dir.join(name);
            let modules = root.join(format!("lib/modules/{REL}"));
            std::fs::create_dir_all(modules.join("kernel/fs/fuse")).unwrap();
            std::fs::create_dir_all(root.join("boot")).unwrap();
            std::fs::write(root.join(format!("boot/vmlinuz-{REL}")), pvh_vmlinux(1)).unwrap();
            std::fs::write(modules.join("modules.dep"), dep).unwrap();
            if let Some(builtin) = builtin {
                std::fs::write(modules.join("modules.builtin"), builtin).unwrap();
            }
            if ko {
                std::fs::write(modules.join(KO), b"ko").unwrap();
            }
            let ext4 = dir.join(format!("{name}.ext4"));
            vk_disk::ext4::build_from_dir(&root, &ext4).unwrap();
            let kernel = dir.join(format!("{name}.vmlinux"));
            let boot = prepare(
                &ext4,
                &agent,
                &kernel,
                &dir.join(format!("{name}.cpio")),
                None,
                &KernelSource::IMAGE,
                &agent,
                &[],
            )
            .unwrap();
            (boot.no_virtiofs, std::fs::read(kernel).unwrap())
        };
        let dep = format!("{KO}:\n");
        let (none, vmlinux) = no_virtiofs("builtin", "", Some(&format!("{KO}\n")), false);
        assert_eq!(none, None);
        // Extraction hides the 4.15 kernel's Xen-only PVH entry from the loader.
        assert_ne!(pvh_entry_type(&vmlinux, 0), XEN_ELFNOTE_PHYS32_ENTRY);
        assert_eq!(no_virtiofs("module", &dep, None, true).0, None);
        let missing = Some(REL.to_string());
        assert_eq!(no_virtiofs("unreadable", &dep, None, false).0, missing);
        assert_eq!(no_virtiofs("absent", "", Some(""), false).0, missing);
    }

    fn kernel(release: &str, path: &str) -> ImageKernel {
        ImageKernel {
            release: release.into(),
            path: path.into(),
        }
    }

    #[test]
    fn the_default_kernel_link_wins_then_the_newest() {
        let releases = [
            "4.15.0-112-generic",
            "4.15.0-135-generic",
            "4.15.0-99-generic",
        ]
        .map(String::from);
        let candidates = || {
            vec![
                kernel("4.15.0-112-generic", "/boot/vmlinuz-4.15.0-112-generic"),
                kernel("4.15.0-135-generic", "/boot/vmlinuz-4.15.0-135-generic"),
            ]
        };
        let none = || -> Result<Vec<String>> { panic!("/boot read with candidates") };
        // A link naming a candidate, relative or absolute, picks it even when older.
        for link in [
            "vmlinuz-4.15.0-112-generic",
            "/boot/vmlinuz-4.15.0-112-generic",
        ] {
            let got = pick_kernel(&releases, candidates(), &[link.into()], none).unwrap();
            assert_eq!(got.release, "4.15.0-112-generic");
        }
        // /boot/vmlinuz comes first and wins over /vmlinuz.
        let linked = [
            "vmlinuz-4.15.0-112-generic".into(),
            "boot/vmlinuz-4.15.0-135-generic".into(),
        ];
        let got = pick_kernel(&releases, candidates(), &linked, none).unwrap();
        assert_eq!(got.release, "4.15.0-112-generic");
        // A missing link or a link naming a release without a kernel leaves the newest candidate.
        for linked in [vec![], vec!["boot/vmlinuz-4.15.0-99-generic".to_string()]] {
            let got = pick_kernel(&releases, candidates(), &linked, none).unwrap();
            assert_eq!(
                got,
                kernel("4.15.0-135-generic", "/boot/vmlinuz-4.15.0-135-generic")
            );
        }
        // Several RHEL kernels, by value and not by bytes.
        let el = ["4.18.0-80.el8.x86_64", "4.18.0-553.el8.x86_64"].map(String::from);
        let cands = el
            .iter()
            .map(|r| kernel(r, &format!("/lib/modules/{r}/vmlinuz")))
            .collect();
        let got = pick_kernel(&el, cands, &[], none).unwrap();
        assert_eq!(got.release, "4.18.0-553.el8.x86_64");
    }

    #[test]
    fn the_orders_disagreeing_is_ambiguous() {
        // `sort -V` ranks `-` after `+`; RPM ignores both.
        let releases = ["6.12.1-amd64", "6.12.1+deb13-amd64"].map(String::from);
        let cands = releases
            .iter()
            .map(|r| kernel(r, &format!("/boot/vmlinuz-{r}")))
            .collect();
        let err = pick_kernel(&releases, cands, &[], || Ok(vec![])).unwrap_err();
        assert!(format!("{err:#}").contains("disagree"), "{err:#}");
    }

    #[test]
    fn one_release_falls_back_to_the_sole_boot_kernel() {
        let one = ["6.1.0-arch1".to_string()];
        let boot = |names: &[&str]| {
            let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
            move || Ok(names)
        };
        let got = pick_kernel(&one, vec![], &[], boot(&["vmlinuz-linux"])).unwrap();
        assert_eq!(got, kernel("6.1.0-arch1", "/boot/vmlinuz-linux"));
        let err = |releases: &[String], files: &[&str]| {
            let err = pick_kernel(releases, vec![], &[], boot(files)).unwrap_err();
            format!("{err:#}")
        };
        assert_eq!(
            err(&one, &[]),
            "no /boot/vmlinuz-6.1.0-arch1 and no vmlinuz-* under /boot"
        );
        assert_eq!(
            err(&one, &["vmlinuz-a", "vmlinuz-b"]),
            "/boot/vmlinuz-6.1.0-arch1 not found and multiple vmlinuz-* under /boot: \
             [\"vmlinuz-a\", \"vmlinuz-b\"]"
        );
        assert_eq!(
            err(&[], &["vmlinuz-a"]),
            "/lib/modules has no kernel version directory"
        );
        let two = ["a".to_string(), "b".to_string()];
        assert_eq!(
            err(&two, &["vmlinuz-a"]),
            "none of the kernel releases in /lib/modules [\"a\", \"b\"] has a \
             /boot/vmlinuz-<release> or /lib/modules/<release>/vmlinuz"
        );
    }

    #[test]
    fn an_image_with_several_kernels_boots_its_default() {
        let dir = vk_testtmp::Scratch::dir("image-kernels");
        let pick = |name: &str, files: &[&str], links: &[(&str, &str)]| {
            let root = dir.join(name);
            for f in files {
                let p = root.join(f);
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(&p, f).unwrap();
            }
            for (link, target) in links {
                let p = root.join(link);
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::os::unix::fs::symlink(target, p).unwrap();
            }
            let out = dir.join(format!("{name}.ext4"));
            vk_disk::ext4::build_from_dir(&root, &out).unwrap();
            image_kernel(&Ext4Reader::open(&out).unwrap())
        };
        let build =
            |name: &str, files: &[&str], links: &[(&str, &str)]| pick(name, files, links).unwrap();
        let ubuntu_files = [
            "boot/vmlinuz-4.15.0-112-generic",
            "boot/vmlinuz-4.15.0-135-generic",
            "lib/modules/4.15.0-112-generic/modules.dep",
            "lib/modules/4.15.0-135-generic/modules.dep",
            "lib/modules/4.15.0-999-generic/modules.dep",
        ];
        // Ubuntu 18.04: two kernels, the root /vmlinuz link names the older one, and a
        // removed kernel left its modules directory behind.
        let ubuntu = build(
            "ubuntu",
            &ubuntu_files,
            &[("vmlinuz", "boot/vmlinuz-4.15.0-112-generic")],
        );
        assert_eq!(
            ubuntu,
            kernel("4.15.0-112-generic", "/boot/vmlinuz-4.15.0-112-generic")
        );
        // The usual link beside the kernels in /boot wins over the root one.
        let boot_link = build(
            "boot-link",
            &ubuntu_files,
            &[
                ("boot/vmlinuz", "vmlinuz-4.15.0-112-generic"),
                ("vmlinuz", "boot/vmlinuz-4.15.0-135-generic"),
            ],
        );
        assert_eq!(
            boot_link,
            kernel("4.15.0-112-generic", "/boot/vmlinuz-4.15.0-112-generic")
        );
        // CentOS Stream 8 in a container: kernels only under /lib/modules, no links.
        let centos = build(
            "centos",
            &[
                "boot/.keep",
                "lib/modules/4.18.0-80.el8.x86_64/vmlinuz",
                "lib/modules/4.18.0-553.el8.x86_64/vmlinuz",
            ],
            &[],
        );
        assert_eq!(
            centos,
            kernel(
                "4.18.0-553.el8.x86_64",
                "/lib/modules/4.18.0-553.el8.x86_64/vmlinuz"
            )
        );
        // /boot/vmlinuz-<release> comes before /lib/modules/<release>/vmlinuz.
        let both = build(
            "both",
            &["boot/vmlinuz-6.1", "lib/modules/6.1/vmlinuz"],
            &[],
        );
        assert_eq!(both, kernel("6.1", "/boot/vmlinuz-6.1"));
        // A link to the kernel beside it counts; a dangling one, or one under a broken
        // /boot link, falls back to /lib/modules/<release>/vmlinuz.
        let linked = build(
            "linked",
            &["boot/vmlinuz-6.1.real", "lib/modules/6.1/modules.dep"],
            &[("boot/vmlinuz-6.1", "vmlinuz-6.1.real")],
        );
        assert_eq!(linked, kernel("6.1", "/boot/vmlinuz-6.1"));
        let dangling = build(
            "dangling",
            &["lib/modules/6.1/vmlinuz"],
            &[("boot/vmlinuz-6.1", "vmlinuz-6.1.gone")],
        );
        assert_eq!(dangling, kernel("6.1", "/lib/modules/6.1/vmlinuz"));
        let efi = build("efi", &["lib/modules/6.1/vmlinuz"], &[("boot", "/efi")]);
        assert_eq!(efi, kernel("6.1", "/lib/modules/6.1/vmlinuz"));
        // A missing /boot should produce the missing-kernel diagnostic.
        let err = pick("no-boot", &["lib/modules/6.1/modules.dep"], &[]).unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            "no /boot/vmlinuz-6.1 and no vmlinuz-* under /boot"
        );
    }

    #[test]
    fn a_named_image_kernel_brings_its_own_release() {
        let dir = vk_testtmp::Scratch::dir("named-kernels");
        let root = dir.join("root");
        for f in [
            "boot/vmlinuz-6.1.0-old",
            "boot/vmlinuz-6.12.0-new",
            "boot/vmlinuz-6.9.0-gone",
            "lib/modules/6.1.0-old/modules.dep",
            "lib/modules/6.12.0-new/modules.dep",
            "lib/modules/6.6.0-rh/vmlinuz",
        ] {
            let p = root.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, f).unwrap();
        }
        std::os::unix::fs::symlink("vmlinuz-6.1.0-old", root.join("boot/vmlinuz")).unwrap();
        std::os::unix::fs::symlink("loop", root.join("boot/loop")).unwrap();
        let out = dir.join("root.ext4");
        vk_disk::ext4::build_from_dir(&root, &out).unwrap();
        let reader = Ext4Reader::open(&out).unwrap();
        // The newer release, the one the default link does not name.
        assert_eq!(
            named_image_kernel(&reader, "/boot/vmlinuz-6.12.0-new").unwrap(),
            kernel("6.12.0-new", "/boot/vmlinuz-6.12.0-new")
        );
        // A link takes the release of the file it reaches.
        assert_eq!(
            named_image_kernel(&reader, "/boot/vmlinuz").unwrap(),
            kernel("6.1.0-old", "/boot/vmlinuz")
        );
        assert_eq!(
            named_image_kernel(&reader, "/lib/modules/6.6.0-rh/vmlinuz").unwrap(),
            kernel("6.6.0-rh", "/lib/modules/6.6.0-rh/vmlinuz")
        );
        let err = |path: &str| format!("{:#}", named_image_kernel(&reader, path).unwrap_err());
        assert_eq!(
            err("/boot/vmlinuz-7"),
            "kernel /boot/vmlinuz-7: not found in the image"
        );
        assert_eq!(err("/boot"), "kernel /boot: not a regular file");
        assert!(err("/boot/loop").starts_with("kernel /boot/loop: "));
        assert_eq!(
            err("/boot/vmlinuz-6.9.0-gone"),
            "kernel /boot/vmlinuz-6.9.0-gone: no /lib/modules/<release> has it as \
             /boot/vmlinuz-<release>, /lib/modules/<release>/vmlinuz or the \
             /boot/vmlinuz-<pkgbase> its /lib/modules/<release>/pkgbase names, so its modules \
             cannot be found"
        );
        // One file under two releases' names leaves its modules ambiguous.
        std::os::unix::fs::symlink("vmlinuz-6.12.0-new", root.join("boot/vmlinuz-6.13.0-dup"))
            .unwrap();
        std::fs::create_dir_all(root.join("lib/modules/6.13.0-dup")).unwrap();
        let dup = dir.join("dup.ext4");
        vk_disk::ext4::build_from_dir(&root, &dup).unwrap();
        let err_dup =
            named_image_kernel(&Ext4Reader::open(&dup).unwrap(), "/boot/vmlinuz-6.12.0-new")
                .unwrap_err();
        assert_eq!(
            format!("{err_dup:#}"),
            "kernel /boot/vmlinuz-6.12.0-new: several releases [\"6.12.0-new\", \"6.13.0-dup\"] \
             claim it"
        );
        // A single release without a kernel of its own pairs with any named file; one with a
        // kernel of its own does not, and with no /lib/modules there is nothing to pair.
        let single = |name: &str, files: &[&str]| {
            let root = dir.join(name);
            for f in files {
                let p = root.join(f);
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(&p, f).unwrap();
            }
            let out = dir.join(format!("{name}.ext4"));
            vk_disk::ext4::build_from_dir(&root, &out).unwrap();
            named_image_kernel(&Ext4Reader::open(&out).unwrap(), "/boot/vmlinuz-linux")
        };
        assert_eq!(
            single(
                "alpine",
                &["boot/vmlinuz-linux", "lib/modules/6.6.0-0-lts/modules.dep"]
            )
            .unwrap(),
            kernel("6.6.0-0-lts", "/boot/vmlinuz-linux")
        );
        // Arch: /boot/vmlinuz-<pkgbase> is a copy of a release's own kernel.
        let arch = |pkgbase: &str| {
            let root = dir.join(format!("arch-{pkgbase}"));
            for (f, body) in [
                ("boot/vmlinuz-linux", "k1"),
                ("boot/vmlinuz-linux-lts", "k2"),
                ("lib/modules/6.12.1-arch1-1/vmlinuz", "k1"),
                ("lib/modules/6.12.1-arch1-1/pkgbase", "linux\n"),
                ("lib/modules/6.6.60-1-lts/vmlinuz", "k2"),
                ("lib/modules/6.6.60-1-lts/pkgbase", pkgbase),
            ] {
                let p = root.join(f);
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(&p, body).unwrap();
            }
            let out = dir.join(format!("arch-{pkgbase}.ext4"));
            vk_disk::ext4::build_from_dir(&root, &out).unwrap();
            named_image_kernel(&Ext4Reader::open(&out).unwrap(), "/boot/vmlinuz-linux-lts")
        };
        assert_eq!(
            arch("linux-lts").unwrap(),
            kernel("6.6.60-1-lts", "/boot/vmlinuz-linux-lts")
        );
        // A pkgbase containing a slash cannot name a kernel copy.
        assert!(arch("../linux-lts").is_err());
        let owned = single(
            "owned",
            &[
                "boot/vmlinuz-linux",
                "boot/vmlinuz-6.6.0-0-lts",
                "lib/modules/6.6.0-0-lts/x",
            ],
        )
        .unwrap_err();
        assert!(
            format!("{owned:#}").contains("so its modules cannot be found"),
            "{owned:#}"
        );
        let none = single("no-modules", &["boot/vmlinuz-linux"]).unwrap_err();
        assert!(
            format!("{none:#}").contains("listing /lib/modules"),
            "{none:#}"
        );
    }

    #[test]
    fn an_image_kernel_path_is_absolute() {
        assert_eq!(
            KernelSource::image_file("/boot/vmlinuz-6.1").unwrap(),
            KernelSource::Image(ImageKernelRef {
                from: None,
                path: Some("/boot/vmlinuz-6.1".into())
            })
        );
        let err = KernelSource::image_file("boot/vmlinuz").unwrap_err();
        assert!(format!("{err:#}").contains("must be absolute"), "{err:#}");
        assert!(
            KernelSource::image_file("/boot/vmlinuz")
                .unwrap()
                .is_image()
        );
        assert!(KernelSource::IMAGE.is_image());
        assert!(!KernelSource::Default.is_image());
        assert!(!KernelSource::Path("/k".into()).is_image());
    }

    #[test]
    fn a_kernel_image_is_an_image_reference() {
        let from = KernelSource::image(Some("docker.io/library/debian:13"), None).unwrap();
        assert_eq!(from.from_image(), Some("docker.io/library/debian:13"));
        assert!(from.is_image());
        let both = KernelSource::image(Some("local/k"), Some("/boot/vmlinuz-6.1")).unwrap();
        assert_eq!(
            both,
            KernelSource::Image(ImageKernelRef {
                from: Some("local/k".into()),
                path: Some("/boot/vmlinuz-6.1".into())
            })
        );
        assert_eq!(KernelSource::IMAGE.from_image(), None);
        assert_eq!(KernelSource::Default.from_image(), None);
        // A host path, absolute or relative, is not an image to pull.
        for path in ["/srv/kernels", "./kernels", "../k", ".k", "~/k"] {
            let err = KernelSource::image(Some(path), None).unwrap_err();
            assert!(format!("{err:#}").contains("not a path"), "{path}: {err:#}");
        }
        for empty in ["", " "] {
            let err = KernelSource::image(Some(empty), None).unwrap_err();
            assert!(format!("{err:#}").contains("cannot be empty"), "{err:#}");
        }
        for spaced in [" /etc", "local/k ", "a b"] {
            let err = KernelSource::image(Some(spaced), None).unwrap_err();
            assert!(
                format!("{err:#}").contains("whitespace"),
                "{spaced:?}: {err:#}"
            );
        }
        // The job image's build forms are not pulled.
        for form in ["dockerfile:Dockerfile", "compose:c.yml#k"] {
            let err = KernelSource::image(Some(form), None).unwrap_err();
            assert!(format!("{err:#}").contains("pullable"), "{form}: {err:#}");
        }
        let err = KernelSource::image(Some("local/k"), Some("boot/vmlinuz")).unwrap_err();
        assert!(format!("{err:#}").contains("must be absolute"), "{err:#}");
    }

    #[test]
    fn an_image_kernel_shows_its_compose_form() {
        let show = |from, path| match KernelSource::image(from, path).unwrap() {
            KernelSource::Image(r) => r.to_string(),
            _ => unreachable!(),
        };
        assert_eq!(show(None, None), "image");
        assert_eq!(show(Some("local/k"), None), "{from: local/k}");
        assert_eq!(show(None, Some("/boot/k")), "{path: /boot/k}");
        assert_eq!(
            show(Some("local/k"), Some("/boot/k")),
            "{from: local/k, path: /boot/k}"
        );
    }

    #[test]
    fn a_module_path_names_its_module() {
        assert_eq!(module_name("kernel/fs/btrfs/btrfs.ko.xz"), Some("btrfs"));
        assert_eq!(module_name("kernel/fs/btrfs/btrfs.ko"), Some("btrfs"));
        assert_eq!(module_name("btrfs.ko.zst"), Some("btrfs"));
        assert_eq!(module_name("modules.order"), None);
    }

    #[test]
    fn a_btrfs_root_needs_the_image_kernel() {
        assert_eq!(root_fs_modules("btrfs"), ["btrfs"]);
        assert!(root_fs_modules("ext4").is_empty());
        let dir = std::env::temp_dir().join(format!("vk-root-image-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let image = |name: &str, at: usize, magic: &[u8]| {
            let mut v = vec![0u8; 0x11000];
            v[at..at + magic.len()].copy_from_slice(magic);
            let p = dir.join(name);
            vk_fs::write_new(&p, &v, 0o600).unwrap();
            p
        };
        let btrfs = image("btrfs", 0x10040, b"_BHRfS_M");
        let ext4 = image("ext4", 1080, &[0x53, 0xef]);
        let neither = image("neither", 0, b"");
        assert_eq!(root_image_fstype(&btrfs).unwrap(), "btrfs");
        assert_eq!(root_image_fstype(&ext4).unwrap(), "ext4");
        assert!(root_image_fstype(&neither).is_err());
        let path = KernelSource::Path("/k".into());
        for kernel in [KernelSource::Default, path.clone()] {
            let err = check_root_kernel(&btrfs, "btrfs", &kernel).unwrap_err();
            assert!(format!("{err:#}").contains("--kernel image"), "{err:#}");
        }
        assert!(check_root_kernel(&btrfs, "btrfs", &KernelSource::IMAGE).is_ok());
        for kernel in [KernelSource::Default, path, KernelSource::IMAGE] {
            assert!(check_root_kernel(&ext4, "ext4", &kernel).is_ok());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn resolve_module_paths_orders_and_skips() {
        // A synthetic modules.dep: some wanted modules present (out of order and
        // with dependencies), some absent. crc16 and vmw_vsock_* are missing.
        let dep = "\
kernel/drivers/virtio/virtio.ko:
kernel/drivers/virtio/virtio_pci.ko: kernel/drivers/virtio/virtio_pci_modern_dev.ko kernel/drivers/virtio/virtio.ko
kernel/drivers/virtio/virtio_pci_modern_dev.ko:
kernel/drivers/block/virtio_blk.ko: kernel/drivers/virtio/virtio.ko
kernel/fs/ext4/ext4.ko: kernel/fs/jbd2/jbd2.ko kernel/fs/mbcache.ko
kernel/fs/jbd2/jbd2.ko:
kernel/fs/mbcache.ko:
kernel/net/vmw_vsock/vsock.ko:
";
        let wanted = &[
            "virtio",
            "virtio_ring", // absent -> skipped
            "virtio_pci_modern_dev",
            "virtio_pci",
            "virtio_blk",
            "crc16", // absent -> skipped
            "mbcache",
            "jbd2",
            "ext4",
            "vsock",
            "vmw_vsock_virtio_transport", // absent -> skipped
        ];
        let got = resolve_module_paths(dep, wanted);
        assert_eq!(
            got,
            vec![
                "kernel/drivers/virtio/virtio.ko".to_string(),
                "kernel/drivers/virtio/virtio_pci_modern_dev.ko".to_string(),
                "kernel/drivers/virtio/virtio_pci.ko".to_string(),
                "kernel/drivers/block/virtio_blk.ko".to_string(),
                "kernel/fs/mbcache.ko".to_string(),
                "kernel/fs/jbd2/jbd2.ko".to_string(),
                "kernel/fs/ext4/ext4.ko".to_string(),
                "kernel/net/vmw_vsock/vsock.ko".to_string(),
            ],
        );
    }

    #[test]
    fn resolve_module_paths_loads_dependencies_first() {
        // Debian 6.1.0-55: virtio needs virtio_ring, listed later in wanted;
        // ext4 needs crc16, absent from wanted.
        let dep = "\
kernel/drivers/virtio/virtio.ko.xz: kernel/drivers/virtio/virtio_ring.ko.xz
kernel/drivers/virtio/virtio_ring.ko.xz:
kernel/drivers/virtio/virtio_pci.ko.xz: kernel/drivers/virtio/virtio_ring.ko.xz kernel/drivers/virtio/virtio.ko.xz
kernel/fs/ext4/ext4.ko.xz: kernel/lib/crc16.ko.xz
kernel/lib/crc16.ko.xz:
";
        let got = resolve_module_paths(dep, &["virtio", "virtio_ring", "virtio_pci", "ext4"]);
        assert_eq!(
            got,
            vec![
                "kernel/drivers/virtio/virtio_ring.ko.xz".to_string(),
                "kernel/drivers/virtio/virtio.ko.xz".to_string(),
                "kernel/drivers/virtio/virtio_pci.ko.xz".to_string(),
                "kernel/lib/crc16.ko.xz".to_string(),
                "kernel/fs/ext4/ext4.ko.xz".to_string(),
            ],
        );
    }

    #[test]
    fn resolve_module_paths_survives_a_cycle() {
        let dep = "kernel/a.ko: kernel/b.ko\nkernel/b.ko: kernel/a.ko\n";
        assert_eq!(
            resolve_module_paths(dep, &["a"]),
            vec!["kernel/b.ko".to_string(), "kernel/a.ko".to_string()],
        );
    }

    #[test]
    fn resolve_module_paths_empty_when_none_match() {
        let dep = "kernel/foo/bar.ko:\nkernel/baz/qux.ko: kernel/foo/bar.ko\n";
        assert!(resolve_module_paths(dep, &["virtio", "ext4"]).is_empty());
    }

    #[test]
    fn resolve_module_paths_accepts_compressed() {
        // A modular distro kernel: .ko.xz (Debian), .ko.zst and .ko.gz all resolve, and
        // the compressed path is preserved for decompression at extraction time.
        let dep = "\
kernel/drivers/virtio/virtio.ko.xz:
kernel/drivers/block/virtio_blk.ko.xz: kernel/drivers/virtio/virtio.ko.xz
kernel/fs/ext4/ext4.ko.zst:
kernel/net/vmw_vsock/vsock.ko.gz:
";
        let got = resolve_module_paths(dep, &["virtio", "virtio_blk", "ext4", "vsock"]);
        assert_eq!(
            got,
            vec![
                "kernel/drivers/virtio/virtio.ko.xz".to_string(),
                "kernel/drivers/block/virtio_blk.ko.xz".to_string(),
                "kernel/fs/ext4/ext4.ko.zst".to_string(),
                "kernel/net/vmw_vsock/vsock.ko.gz".to_string(),
            ],
        );
    }

    #[test]
    fn decompress_module_plain_passthrough() {
        let raw = b"raw .ko bytes".to_vec();
        let (rel, out) = decompress_module("kernel/x/foo.ko", raw.clone(), u64::MAX).unwrap();
        assert_eq!(rel, "kernel/x/foo.ko");
        assert_eq!(out, raw);
    }

    #[test]
    fn decompress_module_gz_roundtrips() {
        use std::io::Write;
        let plain = b"fake ext4.ko payload".to_vec();
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(&plain).unwrap();
        let (rel, out) =
            decompress_module("kernel/fs/ext4/ext4.ko.gz", enc.finish().unwrap(), u64::MAX)
                .unwrap();
        assert_eq!(rel, "kernel/fs/ext4/ext4.ko");
        assert_eq!(out, plain);
    }

    #[test]
    fn decompress_module_zst_roundtrips() {
        let plain = b"fake vsock.ko payload".to_vec();
        let z = zstd::encode_all(&plain[..], 0).unwrap();
        let (rel, out) = decompress_module("kernel/net/vsock.ko.zst", z, u64::MAX).unwrap();
        assert_eq!(rel, "kernel/net/vsock.ko");
        assert_eq!(out, plain);
    }

    /// An empty `.ko.zst` is an incomplete frame, not an empty module.
    #[test]
    fn decompress_module_refuses_an_empty_zst() {
        assert!(decompress_module("kernel/net/vsock.ko.zst", Vec::new(), u64::MAX).is_err());
    }

    #[test]
    fn decompress_module_xz_roundtrips() {
        // .ko.xz is the motivating Debian format and the only one using the pure-Rust
        // lzma-rs path, so pin a round-trip through its own encoder.
        let plain = b"fake virtio_blk.ko payload".to_vec();
        let mut xz = Vec::new();
        lzma_rs::xz_compress(&mut &plain[..], &mut xz).unwrap();
        let (rel, out) =
            decompress_module("kernel/drivers/block/virtio_blk.ko.xz", xz, u64::MAX).unwrap();
        assert_eq!(rel, "kernel/drivers/block/virtio_blk.ko");
        assert_eq!(out, plain);
    }

    /// Every compressed module format accepts output at the cap and rejects output above it.
    #[test]
    fn decompress_module_stops_at_its_cap() {
        use std::io::Write;
        let plain = vec![0u8; 64 << 10];
        let max = plain.len() as u64;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&plain).unwrap();
        let gz = gz.finish().unwrap();
        let zst = zstd::encode_all(&plain[..], 0).unwrap();
        let mut xz = Vec::new();
        lzma_rs::xz_compress(&mut &plain[..], &mut xz).unwrap();
        for (rel, raw) in [("m.ko.gz", gz), ("m.ko.zst", zst), ("m.ko.xz", xz)] {
            assert_eq!(
                decompress_module(rel, raw.clone(), max).unwrap().1,
                plain,
                "{rel} at its cap"
            );
            assert!(
                decompress_module(rel, raw, max - 1).is_err(),
                "{rel} past its cap"
            );
        }
    }

    /// A fake vmlinux: the ELF magic, then x86 call and jump opcodes, which the BCJ filter
    /// rewrites, so a decoder that skipped the filter would return other bytes.
    fn fake_vmlinux() -> Vec<u8> {
        let mut elf = ELF_MAGIC.to_vec();
        for i in 0u32..4096 {
            elf.push(if i % 2 == 0 { 0xe8 } else { 0xe9 });
            elf.extend_from_slice(&(i * 7).to_le_bytes());
            elf.extend_from_slice(b"\x90\x90\xc3");
        }
        elf
    }

    /// Wrap `payload` in a bzImage setup stub and trailer.
    fn fake_bzimage(payload: &[u8]) -> Vec<u8> {
        let mut image = b"MZ setup stub, no payload magic here".to_vec();
        image.extend_from_slice(payload);
        image.extend_from_slice(&[0x00, 0x10, 0x3a, 0x01, 0xde, 0xad, 0xbe, 0xef]);
        image
    }

    fn xz_bcj(plain: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut options = lzma_rust2::XzOptions::with_preset(6);
        options.prepend_pre_filter(lzma_rust2::FilterType::BcjX86, 0);
        let mut w = lzma_rust2::XzWriter::new(Vec::new(), options).unwrap();
        w.write_all(plain).unwrap();
        w.finish().unwrap()
    }

    /// Each built-in decoder extracts the vmlinux from a bzImage, its trailer included; the
    /// xz payload carries the x86 BCJ filter, as a Debian kernel's does.
    #[test]
    fn extract_vmlinux_decodes_each_payload() {
        use std::io::Write;
        let plain = fake_vmlinux();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&plain).unwrap();
        let gz = gz.finish().unwrap();
        let zst = zstd::encode_all(&plain[..], 0).unwrap();
        for (name, payload) in [("gzip", gz), ("xz", xz_bcj(&plain)), ("zstd", zst)] {
            assert_eq!(
                extract_vmlinux(&fake_bzimage(&payload)).unwrap(),
                plain,
                "{name}"
            );
        }
    }

    /// Accept output at the cap; reject output above it.
    #[test]
    fn decode_payload_stops_at_its_cap() {
        let plain = fake_vmlinux();
        let max = plain.len() as u64;
        let payload = xz_bcj(&plain);
        assert_eq!(decode_payload(Codec::Xz, &payload, max), Some(plain));
        assert_eq!(decode_payload(Codec::Xz, &payload, max - 1), None);
    }

    /// A kernel compressed only in a format vk does not decode names that format.
    #[test]
    fn extract_vmlinux_names_an_unsupported_format() {
        let image = fake_bzimage(&[0x02, 0x21, 0x4c, 0x18, 1, 2, 3, 4]);
        let err = extract_vmlinux(&image).unwrap_err().to_string();
        assert!(err.contains("lz4"), "{err}");
    }

    #[test]
    fn extract_vmlinux_passes_through_elf() {
        // An already-ELF vmlinux is returned verbatim, no decompressor needed.
        let mut elf = ELF_MAGIC.to_vec();
        elf.extend_from_slice(b"\x02\x01\x01the rest of a vmlinux");
        assert_eq!(extract_vmlinux(&elf).unwrap(), elf);
    }

    #[test]
    fn find_subslice_hit_miss_and_empty() {
        assert_eq!(find_subslice(b"abcdef", b"cd"), Some(2));
        assert_eq!(find_subslice(b"abcdef", b"abc"), Some(0));
        assert_eq!(find_subslice(b"abcdef", b"ef"), Some(4));
        assert_eq!(find_subslice(b"abcdef", b"xy"), None);
        // Empty needle and a needle longer than the haystack both yield None.
        assert_eq!(find_subslice(b"abc", b""), None);
        assert_eq!(find_subslice(b"ab", b"abc"), None);
    }
}
