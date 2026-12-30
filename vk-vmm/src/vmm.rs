//! VMM abstraction. A [`Vmm`] turns a [`VmSpec`] — everything needed to boot one
//! microVM, expressed independently of the hypervisor — into a configured
//! [`Command`]. [`Libkrun`] is the implementation: it re-execs this binary as the VMM.
//!
//! The command is returned un-spawned: each caller owns its own lifecycle (the CI
//! path spawns it detached with a pidfile; the dev `run`/build paths hold the `Child`
//! and kill it). Running every VMM as a subprocess keeps the per-VM crash/seccomp
//! boundary.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, OnceLock};

use anyhow::{Context, Result};
use vk_core::addr::SocketAddr;
// The deterministic MAC for a switch address (`52:54:00` + the low three octets), the
// identity the switch's per-MAC DHCP reservations and this module's NICs agree on.
use vk_core::net::mac_for_ip;
use vk_fs::Dir;
use vk_ro_img::ChunkDirs;

/// Env var carrying the JSON `VmSpec` to a libkrun boot child. It rides the environment
/// (not argv) so `ps aux` shows just the VM's process name; its presence also selects the
/// boot-child path in `main` (no positional subcommand needed).
pub const BOOT_SPEC_ENV: &str = "VIRTKIT_BOOT_SPEC";

/// Default `--vm-name` template. `{name}` expands to the per-VM unit name (a Dockerfile
/// stage, an image, or a compose service).
pub const DEFAULT_VM_NAME_TEMPLATE: &str = "vk:{name}";

/// Match the exact [`BOOT_SPEC_ENV`] variable in a process's NUL-separated
/// `/proc/<pid>/environ`. [`Libkrun::command`] sets it for VMMs. Their process names
/// are configurable with `--vm-name`.
fn is_vmm_environ(environ: &[u8]) -> bool {
    environ.split(|b| *b == 0).any(|var| {
        var.strip_prefix(BOOT_SPEC_ENV.as_bytes())
            .is_some_and(|rest| rest.first() == Some(&b'='))
    })
}

/// Return false if `pid` is not a VMM or its environment is unreadable.
pub fn is_vmm(pid: i32) -> bool {
    std::fs::read(format!("/proc/{pid}/environ")).is_ok_and(|env| is_vmm_environ(&env))
}

/// Find the primary, compose service and build VMMs under `root` by their boot
/// environments. Skip processes whose environments cannot be read. A rebootable VM has
/// a keeper and a boot child (see `libkrun_sys::keep`), returned in that order. Other
/// VMs have one VMM process.
pub fn processes_under(root: i32) -> Vec<i32> {
    crate::usage::descendants_of(root)
        .into_iter()
        .filter(|&pid| is_vmm(pid))
        .collect()
}

/// The `--vm-name` template, set once per process from the CLI. Booting happens across
/// several call sites (run, compose siblings, stage builds) that all share this process,
/// so a process-global spares threading the template through every signature. Separate
/// processes (the boot child, a CI job) leave it unset and fall back to the default.
static VM_NAME_TEMPLATE: OnceLock<String> = OnceLock::new();

/// Record the `--vm-name` template for this process. First call wins; later calls (e.g. a
/// test) are ignored.
pub fn set_vm_name_template(template: String) {
    let _ = VM_NAME_TEMPLATE.set(template);
}

/// Resolve a VM process name for `unit` (the stage/image/service name) by expanding `{name}`
/// in the active template (default [`DEFAULT_VM_NAME_TEMPLATE`]).
pub fn resolve_proc_name(unit: &str) -> String {
    let template = VM_NAME_TEMPLATE
        .get()
        .map(String::as_str)
        .unwrap_or(DEFAULT_VM_NAME_TEMPLATE);
    expand_vm_name(template, unit)
}

/// Substitute `{name}` in a `--vm-name` template with the unit name.
fn expand_vm_name(template: &str, unit: &str) -> String {
    template.replace("{name}", unit)
}

/// Serde fallback for [`VmSpec::proc_name`] when a spec predates the field.
fn default_proc_name() -> String {
    resolve_proc_name("vm")
}

/// The boot device for each VM start, set by `boot` in `vm.json` or `x-virtkit.boot` in compose.
#[derive(Debug, Default, Clone, Copy, serde::Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Boot {
    #[default]
    Disk,
    Cdrom,
}

/// A virtio-blk disk image format. Drives `image_type=` and whether a backing chain is
/// resolved.
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum DiskFormat {
    /// A raw base ext4 (or another plain block image).
    Raw,
    /// A CoW overlay or a forked build stage.
    Qcow2,
    /// A `.vk_ro_img` manifest: a read-only, on-demand-decompressing view over a cached
    /// build-stage image's chunks (libkrun only — see `third_party/libkrun`'s
    /// `lazy_chunk_storage`).
    VkLazyChunks,
}

/// A virtio-blk disk, attached in order (first = `/dev/vda`, then `vdb`, …).
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Disk {
    pub path: PathBuf,
    pub format: DiskFormat,
    pub readonly: bool,
    /// If set (libkrun build stages only), the VMM serves a dirty-drain control protocol
    /// on this Unix socket so a checkpoint captures only the delta. `None` = untracked.
    /// `kmods::attach` uses this socket to identify build stages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dirty_control_socket: Option<PathBuf>,
    /// Guest FLUSH handling; see [`DiskSync`]. Defaults to `Full` for non-throwaway disks.
    #[serde(default)]
    pub sync: DiskSync,
}

/// How the VMM honours the guest's FLUSH requests on a disk.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum DiskSync {
    /// Every guest FLUSH is an `fsync` of the image: the disk survives a host crash.
    #[default]
    Full,
    /// The disk offers the guest no FLUSH at all, so nothing is ever synced to the host:
    /// for an image discarded when the VM exits (a job's CoW overlay), where each `fsync` a
    /// package manager or build tool issues per file would be a host `fsync` plus qcow2
    /// metadata writeback for data nobody keeps.
    None,
}

impl Disk {
    /// A rw CoW overlay (qcow2 over a backing base) — the common boot disk.
    pub fn overlay(path: PathBuf) -> Self {
        Disk {
            path,
            format: DiskFormat::Qcow2,
            readonly: false,
            dirty_control_socket: None,
            sync: DiskSync::Full,
        }
    }

    /// A raw disk attached as-is (no qcow2, no backing chain) — a plain block device
    /// handed to the guest after the rootfs (vdb, vdc, …). Used by `vk run --disk`
    /// to expose a host file the guest writes directly, e.g. a disk image being
    /// partitioned and installed into.
    pub fn raw(path: PathBuf, readonly: bool) -> Self {
        Disk {
            path,
            format: DiskFormat::Raw,
            readonly,
            dirty_control_socket: None,
            sync: DiskSync::Full,
        }
    }

    /// Attach a disk volume according to its header: new qcow2 or legacy raw ext4. Honor
    /// `readonly` and reject `.vk_ro_img` chunk views, which are not disks.
    pub fn for_image(path: PathBuf, readonly: bool) -> anyhow::Result<Self> {
        use anyhow::Context;
        let f = std::fs::File::open(&path)
            .with_context(|| format!("opening disk {}", path.display()))?;
        let format = match crate::qcow2::sniff_kind(&f) {
            crate::qcow2::ImageKind::Qcow2 => DiskFormat::Qcow2,
            crate::qcow2::ImageKind::Raw => DiskFormat::Raw,
            crate::qcow2::ImageKind::Lazy => {
                anyhow::bail!("{}: a chunk view is not a disk", path.display())
            }
        };
        Ok(Disk {
            path,
            format,
            readonly,
            dirty_control_socket: None,
            sync: DiskSync::Full,
        })
    }

    /// Enable dirty-block tracking, serving the drain protocol on `socket` (libkrun only).
    pub fn with_dirty_control(mut self, socket: PathBuf) -> Self {
        self.dirty_control_socket = Some(socket);
        self
    }

    /// Mark the disk a throwaway: no FLUSH offered to the guest, nothing synced to the host.
    pub fn ephemeral(mut self) -> Self {
        self.sync = DiskSync::None;
        self
    }
}

/// A virtio-fs DAX window maps shared files into guest address space for direct access to
/// the host page cache, avoiding a second copy through FUSE. `off` disables the window.
///
/// `None` selects the default size. [`apply_dax_budget`] gives explicit sizes
/// priority even when they match the 8G default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dax {
    /// No window: file data is copied into the guest's page cache on every read.
    Off,
    /// A window this many bytes wide (`None`: the default size), per share, used for every
    /// file (`dax=always`).
    Window(Option<u64>),
    /// A window this many bytes wide (`None`: the default size), per share, used only for
    /// regular files of at least `min` bytes (`dax=inode`): a mapping costs the host an mmap
    /// and the guest an EPT invalidation per 2 MiB range whatever the file's size, which a
    /// small file never repays — so a source tree reads through the guest page cache and only
    /// the large files (images, archives, build products) share the host's.
    Inode { window: Option<u64>, min: u64 },
}

/// The smallest file `Dax::Inode` maps by default. The 1M floor sits well above source files,
/// which never repay a 2 MiB mapping (measured: 30k files of 2K), and below archives and disk
/// images that benefit from the shared host page cache. The crossover was not measured;
/// `<window>:inode=<min>` adjusts the floor.
pub const DAX_INODE_MIN_DEFAULT: u64 = 1 << 20;

/// One host page. A mapping is page-granular, so a floor below this cannot select anything
/// the mapping distinguishes; `inode=<min>` rejects anything smaller. Files under the floor
/// read through the guest page cache.
const DAX_INODE_MIN_FLOOR: u64 = 4096;

/// A share's DAX window and optional per-inode size floor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DaxShare {
    /// Bytes of guest address space for the window.
    pub window: u64,
    /// `Some(bytes)`: DAX only for regular files at least this large (`dax=inode`);
    /// `None`: every file (`dax=always`).
    pub inode_min: Option<u64>,
    /// Whether the user named the size. Only [`apply_dax_budget`] reads it, before the spec
    /// is serialized.
    #[serde(skip)]
    pub requested: bool,
}

/// Default per-share policy: [`DAX_DEFAULT_WINDOW`] for files from the default floor up.
pub const DAX_DEFAULT: Dax = Dax::Inode {
    window: None,
    min: DAX_INODE_MIN_DEFAULT,
};

/// Default per-share window. The host maps and unmaps file ranges on demand. At boot,
/// the guest allocates a ZONE_DEVICE memmap when it probes the device. One 64-byte
/// `struct page` per 4 KiB takes 1/64 of the window in guest RAM (128 MiB for 8G).
/// [`apply_dax_budget`] shrinks it to fit [`DAX_DEFAULT_PER_RAM`].
const DAX_DEFAULT_WINDOW: u64 = 8 << 30;

/// Smallest useful window: the guest's FUSE DAX layer hands out 2 MiB ranges.
const DAX_MIN: u64 = 2 << 20;

/// Most bytes of default-size windows per byte of guest RAM. At 4x, their page maps take at
/// most 1/16 of RAM: 32 MiB on a 512M service instead of 256 MiB for two unshrunk windows. A
/// file larger than its window is mapped again on every pass: a 1G guest rereads a 3 GB file
/// in 1.3 s through 8G and in 166 s or more through 2G. 4x gives its one share enough.
const DAX_DEFAULT_PER_RAM: u64 = 4;

/// Most bytes of windows, requested and default together, per byte of guest RAM. At 16x, the
/// page maps take at most 1/4 of RAM: a user who names a size accepts that cost, but the
/// guest must still boot.
const DAX_TOTAL_PER_RAM: u64 = 16;

/// Minimum size after shrinking. Below this, the share runs without DAX. The cutoff is
/// an unmeasured heuristic. Fewer than 32 of the guest's 2 MiB ranges would likely cause
/// frequent reclaim on files worth mapping.
const DAX_SHRUNK_MIN: u64 = 64 << 20;

/// Ceiling on the windows one guest is given in total: the span the guest's DSDT declares
/// as a PCI host-bridge window, which is the only place a window's BAR survives Linux's
/// enumeration. Kept in step with `SHM_MEM_SIZE` in
/// `third_party/libkrun/src/arch/src/x86_64/layout.rs`, which fixes the span; a share past
/// the ceiling boots without a window rather than off the end of it.
pub const DAX_TOTAL_MAX: u64 = 64 << 30;

/// Most guest RAM, in MiB, that still leaves the span reachable. The span starts at a fixed
/// `SHM_MEM_START` (64 GiB, same layout file as [`DAX_TOTAL_MAX`]) and a guest whose RAM
/// reaches into it is given no span at all — its RAM would be where the windows go. The
/// 768 MiB below 64 GiB is the 32-bit MMIO hole libkrun leaves under 4 GiB, which the guest's
/// RAM is pushed above.
pub const DAX_MAX_GUEST_MIB: u64 = 64768;

impl Dax {
    /// This policy's window and size floor, or `None` when off.
    pub fn share(self) -> Option<DaxShare> {
        match self {
            Dax::Off => None,
            Dax::Window(window) => Some(DaxShare {
                window: window.unwrap_or(DAX_DEFAULT_WINDOW),
                inode_min: None,
                requested: window.is_some(),
            }),
            Dax::Inode { window, min } => Some(DaxShare {
                window: window.unwrap_or(DAX_DEFAULT_WINDOW),
                inode_min: Some(min),
                requested: window.is_some(),
            }),
        }
    }
}

/// A size with an optional binary suffix: `<n>G`, `<n>M`, `<n>K`, or bare MiB.
fn parse_size(s: &str) -> Option<u64> {
    let (digits, scale) = if let Some(d) = s.strip_suffix(['G', 'g']) {
        (d, 1u64 << 30)
    } else if let Some(d) = s.strip_suffix(['M', 'm']) {
        (d, 1 << 20)
    } else if let Some(d) = s.strip_suffix(['K', 'k']) {
        (d, 1 << 10)
    } else {
        (s, 1 << 20)
    };
    digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(scale))
}

/// `8G`, `512M`, `1K` — whole units where the value has them, else the largest that divides it.
fn fmt_size(bytes: u64) -> String {
    if bytes.is_multiple_of(1 << 30) {
        format!("{}G", bytes >> 30)
    } else if bytes.is_multiple_of(1 << 20) {
        format!("{}M", bytes >> 20)
    } else {
        format!("{}K", bytes >> 10)
    }
}

impl std::str::FromStr for Dax {
    type Err = String;

    /// `off`; a window size (`<n>G`, `<n>M`, or a bare MiB count), which maps files of at
    /// least [`DAX_INODE_MIN_DEFAULT`]; `<window>:always` for every file; or
    /// `<window>:inode=<size>` for another floor. The window may be left out before the
    /// colon (`always`, `inode=4M`) to take the default size, which is not a requested one.
    fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim();
        // The spellings a YAML or TOML scalar turns "no" into; they are not sizes, so `0M`
        // stays an error rather than a fourth way to write it.
        if matches!(s, "off" | "false" | "0" | "no") {
            return Ok(Dax::Off);
        }
        let usage = || {
            format!(
                "expected off; a window of 2M..{}G written <n>G, <n>M or a MiB count; or \
                 <window>:always / <window>:inode=<min size>, got {s:?}",
                DAX_TOTAL_MAX >> 30
            )
        };
        let (size, mode) = match s.split_once(':') {
            Some((size, mode)) => (size.trim(), Some(mode.trim())),
            // `always` / `inode[=…]` alone: the default window under that mode.
            None if s == "always" || s.starts_with("inode") => ("", Some(s)),
            None => (s, None),
        };
        let window = if size.is_empty() {
            None
        } else {
            Some(
                parse_size(size)
                    .filter(|bytes| (DAX_MIN..=DAX_TOTAL_MAX).contains(bytes))
                    .ok_or_else(usage)?,
            )
        };
        match mode {
            None => Ok(Dax::Inode {
                window,
                min: DAX_INODE_MIN_DEFAULT,
            }),
            Some("always") => Ok(Dax::Window(window)),
            Some("inode") => Ok(Dax::Inode {
                window,
                min: DAX_INODE_MIN_DEFAULT,
            }),
            Some(m) => {
                let min = m
                    .strip_prefix("inode=")
                    .and_then(parse_size)
                    // Below one page the floor selects nothing a page-granular mapping can
                    // distinguish; above the window nothing would ever map.
                    .filter(|min| {
                        (DAX_INODE_MIN_FLOOR..=window.unwrap_or(DAX_DEFAULT_WINDOW)).contains(min)
                    })
                    .ok_or_else(usage)?;
                Ok(Dax::Inode { window, min })
            }
        }
    }
}

impl std::fmt::Display for Dax {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Dax::Off => f.write_str("off"),
            Dax::Window(None) => f.write_str("always"),
            Dax::Window(Some(bytes)) => write!(f, "{}:always", fmt_size(bytes)),
            // A bare window implies the default floor, the spelling the docs use.
            Dax::Inode { window, min } if min == DAX_INODE_MIN_DEFAULT => match window {
                None => f.write_str("inode"),
                Some(bytes) => f.write_str(&fmt_size(bytes)),
            },
            Dax::Inode { window: None, min } => write!(f, "inode={}", fmt_size(min)),
            Dax::Inode {
                window: Some(bytes),
                min,
            } => write!(f, "{}:inode={}", fmt_size(bytes), fmt_size(min)),
        }
    }
}

/// A virtio-fs share: the tag the guest mounts by and the host directory libkrun's
/// built-in virtio-fs serves under it.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct FsShare {
    pub tag: String,
    pub host_dir: PathBuf,
    pub read_only: bool,
    /// This share's DAX window and file-size floor; `None` = no window. libkrun takes the
    /// window as `FsDevice::set_dax_window_size` and the floor as `set_dax_inode_min`.
    #[serde(default)]
    pub dax: Option<DaxShare>,
    /// UID id-map spec strings (`type:from:to[:count]`) applied at the guest↔host boundary;
    /// empty = identity, passed to `FsDevice::set_id_maps`. `gid_map` is the same for GIDs.
    #[serde(default)]
    pub uid_map: Vec<String>,
    #[serde(default)]
    pub gid_map: Vec<String>,
    /// Permission bits hidden from the guest in every mode it reads, except on symlinks. With 0,
    /// the guest reads the modes of the host. A share of a single file ignores this setting.
    #[serde(default)]
    pub hidden_mode: u32,
    /// Apply `.dockerignore` patterns relative to `host_dir` to hide entries from the guest.
    /// The guest cannot boot with patterns on a share unless the share is a read-only directory.
    #[serde(default)]
    pub ignore: vk_core::dockerignore::Patterns,
    /// The share's cache policy: see [`ShareCache`].
    #[serde(default)]
    pub cache: ShareCache,
}

/// How long a guest may trust what it read from a share before asking the host again.
///
/// Every lookup, `stat` and cache miss the guest cannot answer itself is a round trip to the
/// host's virtio-fs server — a few tens of µs on bare metal, several hundred under nested
/// virtualization. A tree-wide pass (`git status`, a build system's dependency check, a
/// linter walking the sources) is tens of thousands of them, and with [`ShareCache::Auto`]
/// it pays them again on every pass once the 5-second validity has lapsed.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    clap::ValueEnum,
)]
pub enum ShareCache {
    /// For a tree the host may change while the VM runs.
    ///
    /// Misses are not cached, so a file the host creates shows in the guest at once, and a
    /// directory listing shows a host change at once. A name the guest looked up, and its
    /// attributes, stay valid for [`DEFAULT_TIMEOUT_MS`] without asking the host again: for
    /// that long, a file the host removed or replaced can still open in the guest, with its
    /// old contents, and one the host grew in place can read cut at its old size. The
    /// validity saves host lookups on repeated passes over the tree.
    #[default]
    Auto,
    /// The host does not change the tree while it is shared, so the guest keeps every entry,
    /// attribute, miss, directory listing and page it fetched for the life of the VM: a pass over the tree
    /// round-trips once, not once per pass. Choose it only for trees that are read-only on the
    /// host side for the VM's whole life (a job's checkout behind an overlay).
    // Internal only; excluded from `--workdir-cache`.
    #[value(skip)]
    Immutable,
    /// A throwaway tree the guest alone writes: cached, with writeback and no fsync.
    ///
    /// The guest is the tree's only writer while it is shared, and the tree is discarded
    /// with the VM: a CI job's scratch, or a build whose outputs are copied out before the
    /// VM exits. Cached like [`ShareCache::Immutable`] — the guest's own writes are the only
    /// changes, so its cache is never stale — plus the FUSE writeback cache (writes coalesce
    /// and flush on close instead of round-tripping each one) and no durability work at all:
    /// `flush`/`fsync` are declined as unsupported, so the guest stops sending them. Wrong for
    /// any tree the host edits, or must keep across a host crash.
    Ephemeral,
}

/// How long an [`ShareCache::Immutable`] share's entries, attributes and misses stay valid:
/// longer than any VM here lives, and a bound the kernel keeps in jiffies without overflow.
const IMMUTABLE_TIMEOUT_MS: u32 = 86_400_000;

/// The virtio-fs default validity of entries and attributes, which a [`ShareCache::Auto`]
/// share keeps: libkrun's own, hardcoded in its `devices/src/virtio/fs/device.rs`.
const DEFAULT_TIMEOUT_MS: u32 = 5_000;

impl ShareCache {
    /// Whether the guest may cache file data across opens (libkrun's `always` cache policy)
    /// rather than revalidate it on each (`auto`).
    pub fn caches_always(self) -> bool {
        !matches!(self, ShareCache::Auto)
    }

    /// Entry, attribute and negative-lookup validity in ms, in that order.
    pub fn timeouts_ms(self) -> (u32, u32, u32) {
        match self {
            ShareCache::Auto => (DEFAULT_TIMEOUT_MS, DEFAULT_TIMEOUT_MS, 0),
            ShareCache::Immutable | ShareCache::Ephemeral => (
                IMMUTABLE_TIMEOUT_MS,
                IMMUTABLE_TIMEOUT_MS,
                IMMUTABLE_TIMEOUT_MS,
            ),
        }
    }

    /// Whether the share serves extended attributes.
    ///
    /// Overlay probes each file in its lower layer for `trusted.overlay.*` on first
    /// lookup. A rootless server cannot provide these attributes. Disabling xattrs
    /// stops guest probes after the first request; they account for three quarters
    /// of the round trips on a first pass over a 30k-file checkout.
    ///
    /// This also hides the tree's own xattrs. Use only for shares whose contents the
    /// guest reads without inspecting extended attributes.
    pub fn xattr(self) -> bool {
        match self {
            ShareCache::Auto => true,
            ShareCache::Immutable | ShareCache::Ephemeral => false,
        }
    }

    /// Whether the guest negotiates the FUSE writeback cache for this share: only when the
    /// guest is the tree's sole writer, so the writes it holds back can never be overtaken
    /// by a host change.
    pub fn writeback(self) -> bool {
        matches!(self, ShareCache::Ephemeral)
    }

    /// Whether the share drops durability: `flush`/`fsync` declined as unsupported, so the
    /// guest stops sending them. Only for a tree discarded with the VM.
    pub fn no_sync(self) -> bool {
        matches!(self, ShareCache::Ephemeral)
    }
}

/// The most NICs one guest may ask for (compose `x-virtkit.nics`, `vk run --nics`).
/// Each NIC consumes a static address, switch port, and a libkrun virtio-pci slot. Eight
/// NICs, rootfs, console, vsock, rng, balloon and the optional module disk
/// leave 17 of PCI bus 0's 31 usable slots for virtiofs shares and other disks. No current
/// appliance needs more; reject larger values explicitly instead of exhausting the LAN.
pub const MAX_NICS: u32 = 8;

/// Parse a `--mem` value into MiB: `<n>G`, `<n>M`, or a plain MiB count. `None` for
/// anything else; the boot path (`libkrun_sys::mem_mib`) rejects it, and advisory callers
/// skip their check.
pub fn parse_mem_mib(mem: &str) -> Option<u64> {
    if let Some(g) = mem.strip_suffix(['G', 'g']) {
        // Checked: this now parses Dockerfile text (`# vk: mem=…`), so an absurd figure is
        // untrusted input, and `n * 1024` on it panics in a debug build and wraps in release.
        return g.parse::<u64>().ok().and_then(|n| n.checked_mul(1024));
    }
    if let Some(m) = mem.strip_suffix(['M', 'm']) {
        return m.parse().ok();
    }
    mem.parse().ok()
}

/// Size the DAX windows to the guest, so the agent receives only usable tags.
///
/// Requested sizes come first: they may total [`DAX_TOTAL_PER_RAM`] times guest RAM. Default
/// windows split what those leave of it and of [`DAX_TOTAL_MAX`], up to
/// [`DAX_DEFAULT_PER_RAM`] times RAM. Windows that libkrun could not place within
/// [`DAX_TOTAL_MAX`] are dropped: naming a share without a window in `VIRTKIT_VIRTIOFS_DAX`
/// causes a refused `dax=always` mount on every boot. Shares without a window use slower
/// ordinary mounts without failing the boot.
pub fn apply_dax_budget(shares: &mut [FsShare], mem: &str) {
    // The boot path rejects an unparseable size; until then it limits nothing.
    let mib = parse_mem_mib(mem);
    // A guest whose RAM reaches into the span is given no span at all, so every window is
    // refused rather than the ones past the ceiling.
    if mib.is_some_and(|mib| mib > DAX_MAX_GUEST_MIB) {
        if shares.iter().any(|s| s.dax.is_some()) {
            eprintln!(
                "virtkit: a guest with more than {} GiB of RAM has no room for DAX windows; \
                 serving its virtio-fs shares without one",
                DAX_MAX_GUEST_MIB >> 10
            );
        }
        for share in shares.iter_mut() {
            share.dax = None;
        }
        return;
    }
    let mib = mib.unwrap_or(u64::MAX);
    let ram = mib.saturating_mul(1 << 20);
    let total = ram.saturating_mul(DAX_TOTAL_PER_RAM);
    split_windows(shares, true, total, mib);
    drop_past_span(shares, true);
    let requested = placed_total(shares, true);
    let left = total
        .min(DAX_TOTAL_MAX)
        .saturating_sub(requested)
        .min(ram.saturating_mul(DAX_DEFAULT_PER_RAM));
    split_windows(shares, false, left, mib);
    drop_past_span(shares, false);
}

/// Fit requested windows first. When adding defaults, drop only defaults
/// until libkrun can place every remaining window.
fn drop_past_span(shares: &mut [FsShare], requested: bool) {
    while let Some(past) = first_past_span(shares, requested) {
        let dropped = shares[..=past]
            .iter()
            .rposition(|s| s.dax.is_some_and(|d| d.requested == requested))
            .unwrap_or(past);
        eprintln!(
            "virtkit: virtio-fs share {:?} would take the guest past its {} GiB of DAX window \
             space; serving it without one",
            shares[dropped].tag,
            DAX_TOTAL_MAX >> 30
        );
        shares[dropped].dax = None;
    }
}

/// The bytes of guest address space `window` takes: PCI memory BARs are powers of two.
fn placed_size(window: u64) -> u64 {
    window
        .checked_next_power_of_two()
        .unwrap_or(u64::MAX)
        .max(DAX_MIN)
}

/// The address space all requested or all default windows take.
fn placed_total(shares: &[FsShare], requested: bool) -> u64 {
    shares
        .iter()
        .filter_map(|s| s.dax.filter(|d| d.requested == requested))
        .fold(0, |sum, d| sum.saturating_add(placed_size(d.window)))
}

/// The first share whose window ends past [`DAX_TOTAL_MAX`] once the windows, or only the
/// requested ones, are placed in share order, each aligned to its size.
fn first_past_span(shares: &[FsShare], requested_only: bool) -> Option<usize> {
    let mut next = 0u64;
    shares.iter().position(|share| {
        let Some(dax) = share.dax.filter(|d| d.requested || !requested_only) else {
            return false;
        };
        let size = placed_size(dax.window);
        let end = next
            .checked_next_multiple_of(size)
            .and_then(|base| base.checked_add(size))
            .filter(|end| *end <= DAX_TOTAL_MAX);
        next = end.unwrap_or(next);
        end.is_none()
    })
}

/// Fit the requested or the default windows in `total` bytes: when they take more, split it
/// evenly. Round each share's cap down to a power of two for libkrun's PCI BAR. Keep smaller
/// windows without redistributing the unused allowance. Drop windows that would shrink below
/// [`DAX_SHRUNK_MIN`]. Clamp the file-size floor to the new window size as [`Dax`]'s parser
/// requires.
fn split_windows(shares: &mut [FsShare], requested: bool, total: u64, mib: u64) {
    let picked = |s: &FsShare| s.dax.filter(|d| d.requested == requested);
    if placed_total(shares, requested) <= total {
        return;
    }
    let windows = shares.iter().filter_map(picked).count() as u64;
    let cap = (total / windows).checked_ilog2().map_or(0, |log| 1 << log);
    for share in shares.iter_mut() {
        let Some(dax) = picked(share).filter(|d| d.window > cap) else {
            continue;
        };
        let given = (cap >= DAX_SHRUNK_MIN).then(|| DaxShare {
            window: cap,
            inode_min: dax.inode_min.map(|min| min.min(cap)),
            ..dax
        });
        if let Some(warning) = shrink_warning(&share.tag, dax, given, mib, windows, total) {
            eprintln!("{warning}");
        }
        share.dax = given;
    }
}

/// Report the sizes and limit when [`split_windows`] reduces `asked` to `given` (`None` drops
/// the window). A default window is silent unless its floor falls.
fn shrink_warning(
    tag: &str,
    asked: DaxShare,
    given: Option<DaxShare>,
    mib: u64,
    windows: u64,
    total: u64,
) -> Option<String> {
    let floor_kept = given.is_none_or(|g| g.inode_min == asked.inode_min);
    if !asked.requested && floor_kept {
        return None;
    }
    let given = match given {
        None => "serving it without one".to_string(),
        Some(g) if g.inode_min != asked.inode_min => format!(
            "giving it {} for files of {} and more",
            fmt_size(g.window),
            fmt_size(g.inode_min.unwrap_or_default())
        ),
        Some(g) => format!("giving it {}", fmt_size(g.window)),
    };
    let kind = if asked.requested {
        "requested"
    } else {
        "default"
    };
    let placed = placed_size(asked.window);
    let mut size = fmt_size(asked.window);
    if placed != asked.window {
        size = format!("{size} (rounded up to {})", fmt_size(placed));
    }
    Some(format!(
        "virtkit: virtio-fs share {tag:?}: a {size} DAX window costs the guest {} of RAM in page \
         map, and a {mib} MiB guest's {windows} {kind} window(s) are held to {} in total; {given}",
        fmt_size(placed / 64),
        fmt_size(total),
    ))
}

/// Guest networking outside the switch: a host tap by name (CI `net.mode = tap|pool`,
/// `vk run --tap`, compose `x-virtkit.tap`), or nothing. With a tap, the switch NICs in
/// [`VmSpec::nics`] (attached through [`switch_attach`]) follow it as eth1 upward.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub enum Net {
    None,
    Tap { tap: String, mac: String },
}

/// A libkrun virtio-net device backed by one switch-port unix stream. The switch natively
/// speaks its qemu/passt framing: a 4-byte big-endian length followed by one ethernet frame.
/// Attached with `NetDevice::new_unixstream_path`. Attach order sets interface order.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Nic {
    pub socket: PathBuf,
    /// `aa:bb:cc:dd:ee:ff`, the switch's per-MAC identity for this NIC ([`mac_for_ip`]).
    pub mac: String,
}

/// How one guest joins the switch, in the form the VMM and the guest agent each read.
/// Built by [`switch_attach`]; the caller appends `cmdline` to the guest's and moves `nics`
/// into its [`VmSpec::nics`].
pub struct SwitchAttach {
    pub nics: Vec<Nic>,
    pub cmdline: String,
}

/// Wire a guest's NICs to the switch ports `net_port + i`, one per address in `addrs`
/// (eth0's first, then each NIC after it in interface order; all share `prefix`). The
/// switch must already listen on `hybrid_socket(vsock, net_port + i)` for each.
///
/// Each socket backs a [`Nic`]; `net.ifnames=0` preserves `eth<i>`, and
/// `VIRTKIT_NET_VIRTIO=1` tells the agent only to address it. Address-derived MACs match
/// the switch's per-MAC reservation to the same IP.
///
/// `net_port + i` is unchecked here, unlike the guest side's: `net_port` is the host's own
/// (`[net] net_port`, or the `vk run` constant) and the same sum already named the sockets
/// the switch was told to listen on, so a value that overflowed would have failed to bind
/// long before a guest saw it.
pub fn switch_attach(
    vsock: &Path,
    net_port: u32,
    addrs: &[std::net::Ipv4Addr],
    prefix: u8,
    gateway: std::net::Ipv4Addr,
) -> SwitchAttach {
    let mut out = SwitchAttach {
        nics: Vec::new(),
        cmdline: String::new(),
    };
    let Some((eth0, extra)) = addrs.split_first() else {
        return out;
    };
    for (i, ip) in addrs.iter().enumerate() {
        out.nics.push(Nic {
            socket: hybrid_socket(vsock, net_port + i as u32),
            mac: mac_for_ip(*ip),
        });
    }
    out.cmdline
        .push_str(" VIRTKIT_NET_VIRTIO=1 net.ifnames=0 biosdevname=0");
    out.cmdline.push_str(&format!(
        " VIRTKIT_VM_IP={eth0}/{prefix} VIRTKIT_VM_GW={gateway} VIRTKIT_VM_DNS={gateway}"
    ));
    if let Some(extra) = net_extra_ips_env(extra, prefix) {
        out.cmdline.push_str(&extra);
    }
    out
}

/// The `VIRTKIT_NET_EXTRA_IPS` cmdline fragment for a guest's NICs after eth0: each address
/// as `ip/prefix`, comma-joined in interface order — the spelling `vk-agent` splits back
/// apart. `None` (no fragment) when eth0 is the only NIC.
fn net_extra_ips_env(extra_ips: &[std::net::Ipv4Addr], prefix: u8) -> Option<String> {
    if extra_ips.is_empty() {
        return None;
    }
    let specs: Vec<String> = extra_ips
        .iter()
        .map(|ip| format!("{ip}/{prefix}"))
        .collect();
    Some(format!(" VIRTKIT_NET_EXTRA_IPS={}", specs.join(",")))
}

/// A guest vsock port mapped to a host-side unix socket. This is how the libkrun
/// backend is told about vsock channels.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct VsockPort {
    pub port: u32,
    pub socket: PathBuf,
    /// `true`: the VMM listens on `socket` and forwards host connections to the guest
    /// `port` (host→guest, e.g. the exec channel). `false`: the guest dials `port` and
    /// the VMM forwards to `socket`, where the host already listens (guest→host, e.g.
    /// the switch and ssh-agent bridges).
    pub listen: bool,
}

impl VsockPort {
    /// Exec-style channel (host→guest): libkrun listens on `<base>_<port>` and
    /// forwards host connections to guest `port` — the raw, relay-free path a
    /// `vsock-auto://<base>:<port>` client prefers.
    pub fn exec(base: &Path, port: u32) -> Self {
        VsockPort {
            port,
            socket: hybrid_socket(base, port),
            listen: true,
        }
    }

    /// Guest→host bridge (switch, ssh-agent): the guest dials `port` and the VMM
    /// forwards to the host listener at `<base>_<port>` — the same `_<port>` suffix
    /// every per-port socket uses.
    pub fn bridge(base: &Path, port: u32) -> Self {
        VsockPort {
            port,
            socket: hybrid_socket(base, port),
            listen: false,
        }
    }
}

/// The host-side per-port socket for guest `port`: `<base>_<port>`. Re-exported from
/// vk-core, where `vsock-auto://` resolution shares the single spelling of that suffix.
pub use vk_core::net::hybrid_socket;

/// The name of a run directory's VM control socket ([`VmSpec::control`]).
pub const CONTROL_SOCKET: &str = "vmm.sock";

/// Path to the VM's control socket in `run_dir`.
pub fn vm_control_socket(run_dir: &Path) -> PathBuf {
    run_dir.join(CONTROL_SOCKET)
}

/// Everything needed to boot one microVM, independent of the VMM.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct VmSpec {
    pub kernel: PathBuf,
    pub cmdline: String,
    /// virtio-blk disks in attach order (empty for a pure-initramfs guest).
    pub disks: Vec<Disk>,
    /// initramfs/initrd: the agent initramfs (a pivot boot) or a self-booting
    /// image's own initrd. `None` when the kernel mounts a disk root directly.
    pub initramfs: Option<PathBuf>,
    pub shares: Vec<FsShare>,
    /// Per-port vsock map (see [`VsockPort`]).
    pub vsock_ports: Vec<VsockPort>,
    pub cpus: u32,
    /// Memory size token, e.g. `"8G"`.
    pub mem: String,
    pub net: Net,
    /// Switch-mode NICs as virtio-net devices (see [`switch_attach`]).
    #[serde(default)]
    pub nics: Vec<Nic>,
    /// Attach a virtio-balloon in one virtio-pci slot. Free-page reporting and inflation
    /// (see [`VmSpec::balloon_sizing`]) return unused RAM to the host while the guest runs,
    /// allowing concurrent VMs to overcommit memory.
    pub balloon: bool,
    /// On Linux hosts, size `balloon` from guest memory statistics to reclaim unused RAM
    /// while leaving a reserve. This applies to drivers like virtio-win's that report
    /// statistics without free-page reporting. Drivers with free-page reporting bypass
    /// sizing. vk's own Linux guests use reporting and leave this flag unset.
    #[serde(default)]
    pub balloon_sizing: bool,
    /// Serial console log file (`--serial file=…`).
    pub serial_log: PathBuf,
    /// Keep `console=ttyS0` instead of rewriting it to `console=hvc0` (libkrun): needed
    /// for a BYO stock kernel whose virtio-console (hvc0) is modular, so early boot output
    /// only reaches the legacy serial. Set by `vk run --console-serial`. An image kernel
    /// keeps serial regardless (via the `VIRTKIT_KERNEL=image` cmdline token).
    #[serde(default)]
    pub console_serial: bool,
    /// Expose the guest PMU (`vk run --pmu`, the vendored `VmmBuilder::pmu` patch): in-guest
    /// perf gets hardware counters via KVM's vPMU. Default off — host counters are a
    /// side-channel surface, for trusted dev VMs only — and then the vPMU is turned off for
    /// the VM and hidden from CPUID, on Intel and AMD alike.
    #[serde(default)]
    pub pmu: bool,
    /// Expose VMX/SVM to the guest (`vk run --nested`) so it can run KVM guests of
    /// its own — `vk` inside `vk`. The libkrun backend keeps the host's CPUID bit
    /// (`VmmBuilder::nested_virt`), which it otherwise masks. Default off: nesting widens the guest's
    /// attack surface on host KVM, and the host must allow it
    /// ([`host_nesting_enabled`]).
    #[serde(default)]
    pub nested: bool,
    /// `run::spawn_vmm` clears CLOEXEC so the VMM inherits these fds at the same numbers.
    /// This keeps `/proc/self/fd/<n>` paths to unlinked boot media (`scratch::ScratchFile`)
    /// valid in `kernel`, `initramfs`, `disks` and qcow2 backing references. It also keeps
    /// `flock` locks on `disk` volumes and persistent bundle disks until the VMM exits.
    #[serde(default)]
    pub pass_fds: Vec<i32>,
    /// The directories the chunks of the `.vk_ro_img` views in the disks' chains are read
    /// from, held by whoever made or checked the views. [`Libkrun`] has the VMM inherit those
    /// its disks stand on ([`Self::chunk_fds`]). The VMM opens the path a view's manifest gives when the view is
    /// not in here.
    #[serde(skip)]
    pub chunk_dirs: ChunkDirs,
    /// Those of [`Self::chunk_dirs`] the VMM inherits. Set by [`Libkrun`] alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chunk_fds: Vec<ChunkFd>,
    /// Process name for the VMM subprocess: sets `comm` (top/htop, 15-char capped) and
    /// argv[0] (`ps aux`). Derived from `--vm-name` (default `vk:{name}`) via
    /// [`resolve_proc_name`].
    #[serde(default = "default_proc_name")]
    pub proc_name: String,
    /// Reboot the VM in place on a guest reset instead of ending the process. The
    /// libkrun boot child ([`crate::libkrun_sys::keep`]) then relaunches the VM on the
    /// same disks, keeping its pid and vsock socket. Set for long-lived guests (compose
    /// services, `vk run` sessions); left off for build/job VMs, which end on reset.
    #[serde(default)]
    pub reboot: bool,
    /// Guest RAM and vCPU placement, applied before exec by `run::spawn_vmm` and
    /// inherited by the VMM's threads. Defaults to [`crate::numa::Numa::Auto`], which lets
    /// the boot path choose under the host's `[numa] mode`. Applies without changing the VMM's
    /// arguments.
    #[serde(default)]
    pub numa: crate::numa::Numa,
    /// A qemu-ga port for an agent-less guest (Windows): the boot child serves the guest
    /// agent's virtio-console port on this Unix socket ([`crate::qga`]). `None` for a guest
    /// running vk-agent.
    #[serde(default)]
    pub guest_agent: Option<PathBuf>,
    /// A virtio-rng: the guest's /dev/hwrng and early entropy. Every guest has one, except a
    /// Windows guest restored from a snapshot taken without one (before vk's virtio-net could
    /// reset, Windows guests had none).
    #[serde(default = "default_rng")]
    pub rng: bool,
    /// Present Hyper-V enlightenments (`VmmBuilder::hyperv`): a Windows guest then uses the
    /// reference TSC page, synthetic timers and the TLB-flush/IPI hypercalls. Only UEFI
    /// (Windows) guests set it.
    #[serde(default)]
    pub hyperv: bool,
    /// The VM generation ID (`VmmBuilder::vm_generation_id`): stable across boots of one disk,
    /// new for a copy, so a Windows domain controller can tell a clone or a restore from a reboot.
    #[serde(default)]
    pub vm_generation_id: Option<[u8; 16]>,
    /// The SMBIOS system UUID in RFC 4122 byte order (`VmmBuilder::system_uuid`).
    /// The UUID distinguishes machines made from the same image. A UEFI guest keeps
    /// its system UUID and generation ID across reboots. Restoring a snapshot preserves
    /// the system UUID and changes the generation ID. Compose services can set the UUID
    /// with `x-virtkit.smbios`. SMBIOS tables require a system UUID, a serial number
    /// or `hyperv`.
    #[serde(default)]
    pub system_uuid: Option<[u8; 16]>,
    /// The SMBIOS system serial number (`VmmBuilder::system_serial`).
    #[serde(default)]
    pub system_serial: Option<String>,
    /// The file backing the UEFI variable store flash (`VmmBuilder::uefi_vars`), kept with
    /// the machine's disks.
    #[serde(default)]
    pub uefi_vars: Option<PathBuf>,
    /// The guest's TPM 2.0 permanent state file (`VmmBuilder::tpm_state`), kept with
    /// the machine's disks.
    #[serde(default)]
    pub tpm_state: Option<PathBuf>,
    /// Host USB devices the guest takes over (`vk run --usb`), by sysfs name
    /// ([`crate::usb`]). One xHCI controller serves these devices and the keyboard and tablet
    /// of [`Self::display`]. A VM without USB devices or a display has no controller.
    #[serde(default)]
    pub usb: Vec<String>,
    /// QEMU's bochs-display with a USB keyboard and tablet for VNC clients
    /// ([`crate::display`]). Only UEFI guests have firmware that drives the display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<crate::display::DisplaySpec>,
    /// A Unix socket whose bytes become the first serial port's input (`vk console`): the
    /// boot child relays it to COM1 as it does the guest agent ([`crate::relay::serve_socket`]).
    #[serde(default)]
    pub serial_input: Option<PathBuf>,
    /// Every boot child serves VM control requests ([`crate::vmmctl`]) on this Unix socket.
    /// [`vm_control_socket`] derives its path from the VM's run directory.
    pub control: PathBuf,
    /// A snapshot directory ([`crate::vmmctl`]) the VM starts from instead of booting.
    #[serde(default)]
    pub restore_from: Option<PathBuf>,
    /// Persistent `--boot-disk` media. `vk run` writes `kernel` and `initramfs` for the first
    /// launch. On reset the keeper reads `/boot` again to pick up guest kernel upgrades.
    #[serde(default)]
    pub boot_disk: Option<crate::bootdisk::BootDisk>,
    /// Boot Windows from an MBR disk with libkrun's paravirtual BIOS (`Payload::pv_bios`).
    /// The BIOS ignores `kernel`.
    #[serde(default)]
    pub bios: bool,
    /// With `bios`, attach up to two read-only IDE CDs (`Payload::pv_bios_cdroms`) on
    /// first launch, or every launch with `bios_cdroms_kept`. The BIOS boots the first ISO
    /// (Windows Setup) via El Torito.
    /// The second holds the answer file. A reset drops both CDs so Setup reboots
    /// from the first bootable disk, unless `bios_cdroms_kept`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bios_cdroms: Vec<PathBuf>,
    /// Keep `bios_cdroms` across resets. Pre-Vista Windows Setup copies files from the CD
    /// after text-mode setup reboots. The BIOS boots the CD again but reports no key
    /// press, so the CD's boot sector boots the first disk.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bios_cdroms_kept: bool,
    /// Windows NT 5 (Server 2003) requires `bios`. `vga.sys` probes the VGA I/O
    /// registers (`Payload::with_vga`). `acpi.sys` bugchecks unless the COM ports
    /// sit under the PCI host bridge (`Payload::with_legacy_isa`). libkrun refuses
    /// snapshots because they omit the VGA registers.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bios_nt5: bool,
    /// Up to two read-only IDE CDs attached across resets via `VmmBuilder::cdroms`.
    /// The firmware chooses what to boot. Mutually exclusive with `bios_cdroms`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cdroms: Vec<PathBuf>,
}

/// A directory of [`VmSpec::chunk_dirs`], inherited by the VMM.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ChunkFd {
    /// The view read from it, as the disk or the overlay over it names it.
    pub view: PathBuf,
    /// The path it was opened at, for messages.
    pub dir: PathBuf,
    /// The descriptor, shared by the views of one directory.
    pub fd: i32,
    /// The directory it is of, for the process that takes it to tell.
    pub dev: u64,
    pub ino: u64,
}

/// `dirs` as a process inherits them ([`inherit_chunk_dirs`]), for it to take
/// ([`take_chunk_dirs`]).
pub fn chunk_fds(dirs: &ChunkDirs) -> Result<Vec<ChunkFd>> {
    use std::os::fd::AsRawFd;

    dirs.iter()
        .map(|(view, dir)| {
            let shown = dir.shown();
            let st = dir
                .stat()
                .with_context(|| format!("looking at {}", shown.display()))?;
            Ok(ChunkFd {
                view: view.to_path_buf(),
                dir: shown.to_path_buf(),
                fd: dir.as_raw_fd(),
                dev: st.dev,
                ino: st.ino,
            })
        })
        .collect()
}

/// Have the process `cmd` starts inherit `dirs`, at the numbers they have here. The command
/// holds them for as long as it lives.
pub fn inherit_chunk_dirs(cmd: &mut Command, dirs: ChunkDirs) {
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;

    if dirs.is_empty() {
        return;
    }
    // SAFETY: the hook only reads the directories it owns and calls fcntl(2), which is
    // async-signal-safe.
    unsafe {
        cmd.pre_exec(move || {
            dirs.iter()
                .try_for_each(|(_, dir)| crate::kmods::inherit(dir.as_raw_fd()))
        })
    };
}

/// The directories this process inherited as `fds`, which are close-on-exec again and belong to
/// what this returns. To call before anything else is opened or started. Each must be inherited,
/// so none is taken twice, and the directory it was handed over as, and a view has one; if not,
/// none is taken or closed.
pub fn take_chunk_dirs(fds: &[ChunkFd]) -> Result<ChunkDirs> {
    use std::os::fd::{FromRawFd, OwnedFd};

    let mut views = std::collections::HashMap::new();
    for ChunkFd {
        view,
        dir,
        fd,
        dev,
        ino,
    } in fds
    {
        let mut ours = || {
            // SAFETY: F_GETFD reads a descriptor's flags and touches no memory.
            let flags = unsafe { libc::fcntl(*fd, libc::F_GETFD) };
            if flags < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if flags & libc::FD_CLOEXEC != 0 {
                return Err(std::io::Error::other("not inherited"));
            }
            // SAFETY: a zeroed stat is a valid value for fstat to overwrite.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: fstat writes only into `st`.
            if unsafe { libc::fstat(*fd, &mut st) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if (st.st_dev, st.st_ino) != (*dev, *ino) {
                return Err(std::io::Error::other("another file"));
            }
            if st.st_mode & libc::S_IFMT != libc::S_IFDIR {
                return Err(std::io::ErrorKind::NotADirectory.into());
            }
            // Under the name `ChunkDirs` has it by.
            match views.insert(std::path::absolute(view)?, (*dev, *ino)) {
                Some(other) if other != (*dev, *ino) => {
                    Err(std::io::Error::other("handed over with another one"))
                }
                _ => Ok(()),
            }
        };
        ours().with_context(|| {
            let (view, dir) = (view.display(), dir.display());
            format!("the chunk directory {dir} handed over for {view}")
        })?;
    }
    let mut dirs = ChunkDirs::default();
    let mut taken = std::collections::HashMap::<i32, Arc<Dir>>::new();
    for ChunkFd { view, dir, fd, .. } in fds {
        let held = match taken.get(fd) {
            Some(held) => Arc::clone(held),
            None => {
                // SAFETY: the directory this process inherited, as seen above, and taken once.
                let fd = unsafe { OwnedFd::from_raw_fd(*fd) };
                Arc::new(Dir::from_fd(fd, dir.clone())?)
            }
        };
        taken.insert(*fd, Arc::clone(&held));
        dirs.insert(view, held);
    }
    Ok(dirs)
}

/// The directories of `spec.chunk_dirs` its disks stand on, each under the name the chain has for
/// the view: a build holds those of all its stages, more than one VM is to be told of. Only a
/// disk attached as a qcow2 has a chain.
pub(crate) fn spec_chunk_dirs(spec: &VmSpec) -> Result<ChunkDirs> {
    if spec.chunk_dirs.is_empty() {
        return Ok(ChunkDirs::default());
    }
    let mut views = Vec::new();
    for disk in &spec.disks {
        match disk.format {
            DiskFormat::Raw => {}
            DiskFormat::VkLazyChunks => views.push(disk.path.clone()),
            DiskFormat::Qcow2 => views.push(vk_disk::qcow2::chain_end(&disk.path)?),
        }
    }
    Ok(spec.chunk_dirs.only(views))
}

impl VmSpec {
    /// Clone the spec for relaunch, clearing only [`VmSpec::bios_cdroms`] unless
    /// [`VmSpec::bios_cdroms_kept`] is set.
    pub fn after_reset(&self) -> VmSpec {
        if self.bios_cdroms_kept {
            return self.clone();
        }
        VmSpec {
            bios_cdroms: Vec::new(),
            ..self.clone()
        }
    }
}

fn default_rng() -> bool {
    true
}

/// A virtual machine monitor that can boot a [`VmSpec`]. `Send` so a boxed `dyn Vmm`
/// can be held across the async boot-wait loop (the multi-threaded runtime).
pub trait Vmm: Send {
    /// Build the un-spawned [`Command`] that boots `spec`. Only arguments are set;
    /// the caller owns stdio and spawn/lifecycle semantics. Fails when a disk's chain cannot be
    /// read to tell which of its chunk directories the VM needs.
    fn command(&self, spec: &VmSpec) -> Result<Command>;

    /// Backend name, for user-facing log lines.
    fn name(&self) -> &'static str;
}

/// libkrun: boots `spec` by re-execing this binary as a per-VM subprocess that links
/// libkrun and drives its Rust API (see [`crate::libkrun_sys`]). Running it as a subprocess
/// keeps the VM's lifecycle a held `Child` (`spawn_tied`), with no in-process VMM in the
/// orchestrator.
pub struct Libkrun;

impl Vmm for Libkrun {
    fn command(&self, spec: &VmSpec) -> Result<Command> {
        use std::os::unix::process::CommandExt;

        // Attach the module disk before serializing the boot spec if it fits.
        let modules = crate::kmods::attach(spec);
        let (spec, modules) = match &modules {
            Some((with_modules, fd)) => (with_modules, Some(*fd)),
            None => (spec, None),
        };
        let dirs = spec_chunk_dirs(spec)?;
        let spec = &VmSpec {
            chunk_fds: chunk_fds(&dirs)?,
            ..spec.clone()
        };
        let json = serde_json::to_string(spec).expect("serializing VmSpec to JSON");
        // self_exe() is always the running binary — never a different `vk` resolved
        // from $PATH — and survives the on-disk binary being replaced mid-run.
        let mut cmd = Command::new(crate::spawn::self_exe());
        // Present as the VM's process name (e.g. `vk:myapp`) rather than
        // `vk __libkrun-boot <json>`: argv[0] carries the name (`ps aux`), the spec rides
        // BOOT_SPEC_ENV off argv (so `ps` stays clean), and the boot child sets its 15-char
        // `comm` from the spec's `proc_name`. `main` dispatches on BOOT_SPEC_ENV's presence.
        cmd.arg0(&spec.proc_name).env(BOOT_SPEC_ENV, json);
        if let Some(fd) = modules {
            // SAFETY: the hook only calls fcntl(2), which is async-signal-safe.
            unsafe { cmd.pre_exec(move || crate::kmods::inherit(fd)) };
        }
        inherit_chunk_dirs(&mut cmd, dirs);
        // A quiet run's VMM is quiet too; set here so no other child inherits it.
        if crate::quiet::on() {
            cmd.env(crate::quiet::ENV, "1");
        } else {
            cmd.env_remove(crate::quiet::ENV);
        }
        Ok(cmd)
    }

    fn name(&self) -> &'static str {
        "libkrun"
    }
}

/// Warn about ignored cloud-hypervisor requests in config `vmm` or `VIRTKIT_VMM`.
/// The backend is removed; every VM boots on libkrun.
/// Called once after config loading, before any boot.
pub fn warn_if_cloud_hypervisor_requested(config: Option<crate::config::VmmBackend>) {
    let asked = cloud_hypervisor_requested(std::env::var("VIRTKIT_VMM").ok().as_deref(), config);
    if let Some(fix) = asked {
        eprintln!(
            "virtkit: warning: the cloud-hypervisor backend has been removed; VMs boot on \
             libkrun ({fix})"
        );
    }
}

/// What to drop when `VIRTKIT_VMM` (`env`) or the config `vmm` key (`config`) still asks
/// for cloud-hypervisor, or `None` when neither does.
fn cloud_hypervisor_requested(
    env: Option<&str>,
    config: Option<crate::config::VmmBackend>,
) -> Option<&'static str> {
    let env = matches!(env, Some("cloud-hypervisor" | "cloud_hypervisor" | "ch"));
    let config = config == Some(crate::config::VmmBackend::CloudHypervisor);
    match (env, config) {
        (true, true) => Some("unset VIRTKIT_VMM and drop the config `vmm` key"),
        (true, false) => Some("unset VIRTKIT_VMM"),
        (false, true) => Some("drop the config `vmm` key"),
        (false, false) => None,
    }
}

/// Whether the host lets a guest run guests of its own — `kvm_intel`/`kvm_amd`'s
/// `nested` module parameter — the same two files libkrun's own `krun_check_nested_virt`
/// reads.
pub fn host_nesting_enabled() -> bool {
    nesting_module_in(Path::new("/sys/module")).is_some()
}

/// Find the host KVM module (`kvm_intel` or `kvm_amd`) with `nested` enabled.
/// Tests can substitute their own `/sys/module` root. Treat a missing parameter
/// as disabled, as when the module is unloaded or the host is non-x86.
pub(crate) fn nesting_module_in(sys_module: &Path) -> Option<&'static str> {
    ["kvm_intel", "kvm_amd"].into_iter().find(|module| {
        std::fs::read_to_string(sys_module.join(module).join("parameters/nested"))
            .is_ok_and(|enabled| matches!(enabled.trim(), "1" | "Y" | "y"))
    })
}

/// What to tell the user when this host was found to be a virtual machine and its guests'
/// shared directories are served accordingly; `None` on any other host, or when
/// `VK_VIRTIOFS_POLL_US` decides.
pub fn nested_host_note() -> Option<&'static str> {
    krun::fs_nested_poll_window().map(|_| {
        "nested virtualization detected: shared directories wait enabled \
         (VK_VIRTIOFS_POLL_US=0 to disable)"
    })
}

/// The VMM backend for a boot.
pub fn selected() -> Box<dyn Vmm> {
    Box::new(Libkrun)
}

/// The exec-channel connect address: `vsock-auto://<base>:<port>`, libkrun's dedicated
/// per-port listener (raw, no relay).
pub fn exec_addr(vsock_socket: &Path, port: u32) -> SocketAddr {
    SocketAddr::VsockAuto {
        path: vsock_socket.to_path_buf(),
        port,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reset drops the CDs and keeps the rest, the BIOS included.
    #[test]
    fn a_reset_relaunches_without_the_cds() {
        let mut spec: VmSpec = serde_json::from_value(serde_json::json!({
            "kernel": "",
            "cmdline": "",
            "disks": [],
            "initramfs": null,
            "shares": [],
            "vsock_ports": [],
            "cpus": 2,
            "mem": "4G",
            "net": "None",
            "balloon": false,
            "serial_log": "/run/console.log",
            "control": "/run/vmm.sock",
            "bios": true,
        }))
        .unwrap();
        spec.bios_cdroms = vec![PathBuf::from("/win.iso"), PathBuf::from("/answer.iso")];
        let after = spec.after_reset();
        assert!(after.bios_cdroms.is_empty());
        spec.bios_cdroms.clear();
        assert_eq!(
            serde_json::to_value(&after).unwrap(),
            serde_json::to_value(&spec).unwrap()
        );
        assert!(
            !serde_json::to_value(&spec)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("bios_cdroms_kept"),
            "omitted when false"
        );
    }

    /// The VMM spec keeps `bios_nt5` across resets and omits it when false.
    #[test]
    fn nt5_rides_in_the_spec() {
        let spec: VmSpec = serde_json::from_value(serde_json::json!({
            "kernel": "",
            "cmdline": "",
            "disks": [],
            "initramfs": null,
            "shares": [],
            "vsock_ports": [],
            "cpus": 2,
            "mem": "4G",
            "net": "None",
            "balloon": false,
            "serial_log": "/run/console.log",
            "control": "/run/vmm.sock",
            "bios": true,
            "bios_nt5": true,
        }))
        .unwrap();
        assert!(spec.bios_nt5 && spec.after_reset().bios_nt5);
        let off = VmSpec {
            bios_nt5: false,
            ..spec
        };
        let json = serde_json::to_value(&off).unwrap();
        assert!(!json.as_object().unwrap().contains_key("bios_nt5"));
    }

    /// With CD retention enabled, a reset leaves the entire spec unchanged.
    #[test]
    fn a_reset_keeps_kept_cds() {
        let mut spec: VmSpec = serde_json::from_value(serde_json::json!({
            "kernel": "",
            "cmdline": "",
            "disks": [],
            "initramfs": null,
            "shares": [],
            "vsock_ports": [],
            "cpus": 2,
            "mem": "4G",
            "net": "None",
            "balloon": false,
            "serial_log": "/run/console.log",
            "control": "/run/vmm.sock",
            "bios": true,
            "bios_cdroms": ["/win.iso"],
            "bios_cdroms_kept": true,
        }))
        .unwrap();
        assert!(spec.bios_cdroms_kept);
        assert_eq!(
            serde_json::to_value(spec.after_reset()).unwrap(),
            serde_json::to_value(&spec).unwrap()
        );
        spec.bios_cdroms_kept = false;
        assert!(spec.after_reset().bios_cdroms.is_empty());
    }

    #[test]
    fn cloud_hypervisor_requests_name_only_their_source() {
        use crate::config::VmmBackend::{CloudHypervisor, Libkrun};
        for env in ["cloud-hypervisor", "cloud_hypervisor", "ch"] {
            assert_eq!(
                cloud_hypervisor_requested(Some(env), None),
                Some("unset VIRTKIT_VMM"),
                "{env}"
            );
            assert_eq!(
                cloud_hypervisor_requested(Some(env), Some(CloudHypervisor)),
                Some("unset VIRTKIT_VMM and drop the config `vmm` key"),
                "{env}"
            );
        }
        assert_eq!(
            cloud_hypervisor_requested(None, Some(CloudHypervisor)),
            Some("drop the config `vmm` key")
        );
        assert_eq!(
            cloud_hypervisor_requested(Some("libkrun"), Some(CloudHypervisor)),
            Some("drop the config `vmm` key")
        );
        for env in [None, Some("libkrun"), Some(""), Some("qemu")] {
            for config in [None, Some(Libkrun)] {
                assert_eq!(
                    cloud_hypervisor_requested(env, config),
                    None,
                    "{env:?} {config:?}"
                );
            }
        }
    }

    #[test]
    fn switch_attach_is_one_nic_per_port_addressed_from_the_cmdline() {
        let vsock = Path::new("/w/vsock.sock");
        let gw: std::net::Ipv4Addr = "192.168.127.1".parse().unwrap();
        let addrs: Vec<std::net::Ipv4Addr> = ["192.168.127.2", "192.168.127.254"]
            .iter()
            .map(|a| a.parse().unwrap())
            .collect();
        let a = switch_attach(vsock, 1024, &addrs, 24, gw);
        let nics: Vec<(String, String)> = a
            .nics
            .iter()
            .map(|n| (n.socket.display().to_string(), n.mac.clone()))
            .collect();
        assert_eq!(
            nics,
            vec![
                (
                    "/w/vsock.sock_1024".to_string(),
                    "52:54:00:a8:7f:02".to_string()
                ),
                (
                    "/w/vsock.sock_1025".to_string(),
                    "52:54:00:a8:7f:fe".to_string()
                ),
            ]
        );
        // The agent addresses what the kernel brought up; `net.ifnames=0` keeps an image's
        // systemd from renaming eth0 under it.
        assert_eq!(
            a.cmdline,
            " VIRTKIT_NET_VIRTIO=1 net.ifnames=0 biosdevname=0 \
             VIRTKIT_VM_IP=192.168.127.2/24 VIRTKIT_VM_GW=192.168.127.1 \
             VIRTKIT_VM_DNS=192.168.127.1 VIRTKIT_NET_EXTRA_IPS=192.168.127.254/24"
        );
    }

    #[test]
    fn switch_attach_degenerate_nic_counts() {
        let vsock = Path::new("/w/vsock.sock");
        let gw: std::net::Ipv4Addr = "192.168.127.1".parse().unwrap();
        let eth0: std::net::Ipv4Addr = "192.168.127.2".parse().unwrap();
        let one = switch_attach(vsock, 1024, &[eth0], 24, gw);
        assert!(!one.cmdline.contains("VIRTKIT_NET_EXTRA_IPS"));
        assert_eq!(one.nics.len(), 1);
        // No address at all attaches nothing and says nothing on the cmdline: `--net` is
        // off, and a guest with no port on the switch must not be told it has one.
        let none = switch_attach(vsock, 1024, &[], 24, gw);
        assert!(none.nics.is_empty());
        assert!(none.cmdline.is_empty());
    }

    #[test]
    fn host_nesting_reads_either_module_parameter() {
        let root = std::env::temp_dir().join(format!("vk-nested-{}", std::process::id()));
        // A panicking earlier run leaks its tree, and a reused pid would then start from
        // an enabled parameter — the first assertion below is exactly what that breaks.
        let _ = std::fs::remove_dir_all(&root);
        let write = |module: &str, value: &str| {
            let dir = root.join(module).join("parameters");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("nested"), value).unwrap();
        };
        // neither module present: nothing to read, so no nesting
        std::fs::create_dir_all(&root).unwrap();
        assert_eq!(nesting_module_in(&root), None);
        // "1" or "Y" (kvm_amd vs kvm_intel), matched case-insensitively as libkrun does,
        // with the newline sysfs writes
        for enabled in ["1", "Y\n", "y"] {
            write("kvm_intel", enabled);
            assert_eq!(
                nesting_module_in(&root),
                Some("kvm_intel"),
                "{enabled:?} should read as nested"
            );
        }
        write("kvm_intel", "0\n");
        assert_eq!(nesting_module_in(&root), None);
        // either vendor's module is enough — only one matches the host CPU
        write("kvm_amd", "1\n");
        assert_eq!(nesting_module_in(&root), Some("kvm_amd"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Detect new qcow2 and legacy raw volume formats; reject lazy chunk views.
    #[test]
    fn for_image_attaches_by_sniffed_format_and_refuses_a_chunk_view() {
        let dir = std::env::temp_dir().join(format!("vk-for-image-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Raw ext4 has no leading magic because its superblock starts at offset 1024.
        let raw = dir.join("old.ext4");
        std::fs::write(&raw, [0u8; 4096]).unwrap();
        let d = Disk::for_image(raw, false).unwrap();
        assert!(d.format == DiskFormat::Raw, "a zero-magic file is raw");

        // A new volume sniffs as qcow2.
        let q = dir.join("vol.qcow2");
        crate::qcow2::Qcow2Writer::create(&q, 1 << 20, 0o600)
            .unwrap()
            .finish()
            .unwrap();
        let d = Disk::for_image(q, true).unwrap();
        assert!(d.format == DiskFormat::Qcow2, "the qcow2 magic is qcow2");

        // A lazy manifest is a chunk view, not a disk, and must not fall back to raw.
        let lazy = dir.join("view.vk_ro_img");
        let mut bytes = vk_disk::vk_ro_img::VK_RO_IMG_MAGIC.to_vec();
        bytes.extend_from_slice(&[0u8; 64]);
        std::fs::write(&lazy, bytes).unwrap();
        let err = Disk::for_image(lazy, false)
            .err()
            .expect("a chunk view is refused");
        assert!(format!("{err:#}").contains("not a disk"), "{err:#}");

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_vmm_is_told_by_the_boot_spec_in_its_environment() {
        assert!(is_vmm_environ(
            b"PATH=/bin\0VIRTKIT_BOOT_SPEC={}\0HOME=/h\0"
        ));
        assert!(is_vmm_environ(b"VIRTKIT_BOOT_SPEC=\0"));
        // Its name alone, a variable merely starting with it, or its value elsewhere: no.
        assert!(!is_vmm_environ(b"PATH=/bin\0HOME=/h\0"));
        assert!(!is_vmm_environ(b"VIRTKIT_BOOT_SPEC_PATH=/x\0"));
        assert!(!is_vmm_environ(b"NOTE=VIRTKIT_BOOT_SPEC=1\0"));
        assert!(!is_vmm_environ(b""));
    }

    #[test]
    fn vm_name_template_expands_name() {
        assert_eq!(
            expand_vm_name(DEFAULT_VM_NAME_TEMPLATE, "builder"),
            "vk:builder"
        );
        assert_eq!(expand_vm_name("alpine {name} run", "web"), "alpine web run");
        // no placeholder → the template is the literal name
        assert_eq!(expand_vm_name("my-vm", "web"), "my-vm");
    }

    #[test]
    fn dax_policy_parses_sizes_and_the_spellings_of_off() {
        use std::str::FromStr;
        let inode = |window| Dax::Inode {
            window: Some(window),
            min: DAX_INODE_MIN_DEFAULT,
        };
        // A bare window maps files from the default floor up.
        assert_eq!(Dax::from_str("8G").unwrap(), inode(8 << 30));
        assert_eq!(Dax::from_str("512M").unwrap(), inode(512 << 20));
        // A bare count is MiB, like every other size this CLI takes.
        assert_eq!(Dax::from_str("64").unwrap(), inode(64 << 20));
        // `:always` maps every file; `:inode=` picks the floor; the window may be left out.
        assert_eq!(
            Dax::from_str("8G:always").unwrap(),
            Dax::Window(Some(8 << 30))
        );
        assert_eq!(Dax::from_str("always").unwrap(), Dax::Window(None));
        assert_eq!(Dax::from_str("inode").unwrap(), DAX_DEFAULT);
        // The default size written out is a request, unlike the default itself.
        assert_ne!(Dax::from_str("8G").unwrap(), DAX_DEFAULT);
        assert_eq!(
            Dax::from_str("4G:inode=64K").unwrap(),
            Dax::Inode {
                window: Some(4 << 30),
                min: 64 << 10
            }
        );
        assert_eq!(
            Dax::from_str("inode=4M").unwrap(),
            Dax::Inode {
                window: None,
                min: 4 << 20
            }
        );
        // A floor under a page or above the window, or an unknown mode, is refused.
        assert!(Dax::from_str("8G:inode=1K").is_err());
        assert!(Dax::from_str("2M:inode=4M").is_err());
        assert!(Dax::from_str("inode=9G").is_err());
        assert!(Dax::from_str("8G:sometimes").is_err());
        // What a YAML or TOML scalar turns "no" into all mean off.
        for off in ["off", "false", "0", "no", " off "] {
            assert_eq!(Dax::from_str(off).unwrap(), Dax::Off, "{off}");
        }
        // Under one FUSE DAX range the window could hold no mapping at all.
        assert!(Dax::from_str("1M").is_err());
        assert!(Dax::from_str("lots").is_err());
        // Past the guest's whole span there is nowhere to put it: refused here rather than
        // taken and then silently dropped at boot.
        assert!(Dax::from_str("128G").is_err());
        assert_eq!(
            Dax::from_str(&format!("{}G", DAX_TOTAL_MAX >> 30)).unwrap(),
            inode(DAX_TOTAL_MAX)
        );
        // Round-trips through the config file, which stores the policy as a string.
        for spelled in [
            "off",
            "8G",
            "2M",
            "8G:always",
            "4G:inode=64K",
            "always",
            "inode",
            "inode=4M",
        ] {
            assert_eq!(Dax::from_str(spelled).unwrap().to_string(), spelled);
        }
        assert_eq!(
            Dax::from_str("8G").unwrap().share(),
            Some(DaxShare {
                window: 8 << 30,
                inode_min: Some(DAX_INODE_MIN_DEFAULT),
                requested: true,
            })
        );
        assert_eq!(
            Dax::Window(None).share(),
            Some(DaxShare {
                window: 8 << 30,
                inode_min: None,
                requested: false,
            })
        );
        assert_eq!(Dax::Off.share(), None);
        assert_eq!(window(Dax::Off), None);
        assert_eq!(window(DAX_DEFAULT), Some(8 << 30));
    }

    fn window(policy: Dax) -> Option<u64> {
        policy.share().map(|d| d.window)
    }

    #[test]
    fn an_immutable_share_is_served_cache_always_with_day_long_validity() {
        assert!(!ShareCache::Auto.caches_always());
        assert_eq!(ShareCache::Auto.timeouts_ms(), (5_000, 5_000, 0));
        assert!(ShareCache::Immutable.caches_always());
        let day = 86_400_000;
        assert_eq!(ShareCache::Immutable.timeouts_ms(), (day, day, day));
        assert!(ShareCache::Auto.xattr());
        assert!(!ShareCache::Immutable.xattr());
        // An ephemeral share caches like an immutable one and adds the write-side savings.
        assert!(ShareCache::Ephemeral.caches_always());
        assert_eq!(ShareCache::Ephemeral.timeouts_ms(), (day, day, day));
        assert!(!ShareCache::Ephemeral.xattr());
        assert!(ShareCache::Ephemeral.writeback() && ShareCache::Ephemeral.no_sync());
        assert!(!ShareCache::Auto.writeback() && !ShareCache::Auto.no_sync());
        assert!(!ShareCache::Immutable.writeback() && !ShareCache::Immutable.no_sync());
        // Specs predating `cache` retain its default policy; the removed vhost-user `socket`
        // field is ignored.
        let spec: FsShare =
            serde_json::from_str(r#"{"tag":"t","socket":"/s","host_dir":"/h","read_only":true}"#)
                .unwrap();
        assert_eq!(spec.cache, ShareCache::Auto);
    }

    /// A share whose window, if any, has the default size's origin.
    fn dax_share(tag: &str, dax: Option<u64>) -> FsShare {
        FsShare {
            tag: tag.into(),
            host_dir: PathBuf::new(),
            read_only: false,
            dax: dax.map(|window| DaxShare {
                window,
                inode_min: None,
                requested: false,
            }),
            uid_map: Vec::new(),
            gid_map: Vec::new(),
            hidden_mode: 0,
            ignore: Default::default(),
            cache: ShareCache::Auto,
        }
    }

    /// A share given `window` bytes by request.
    fn requested_share(tag: &str, window: u64) -> FsShare {
        let mut share = dax_share(tag, Some(window));
        share.dax.as_mut().unwrap().requested = true;
        share
    }

    fn windows(shares: &[FsShare]) -> Vec<Option<u64>> {
        shares.iter().map(|s| s.dax.map(|d| d.window)).collect()
    }

    #[test]
    fn the_dax_budget_drops_the_requested_windows_that_do_not_fit() {
        // Eight 8G windows fill the 64G span exactly; the ninth and tenth are dropped, and
        // a share that wanted none is not charged for one.
        let mut shares: Vec<FsShare> = (0..10)
            .map(|i| requested_share(&format!("s{i}"), 8 << 30))
            .collect();
        shares.push(dax_share("atop", None));
        // At 63G only the span limits these windows.
        apply_dax_budget(&mut shares, "63G");
        assert_eq!(windows(&shares)[..8], [Some(8 << 30); 8]);
        assert_eq!(windows(&shares)[8..], [None; 3]);
        // The span is charged what libkrun places: a 3G window takes 4G of it.
        let mut shares: Vec<FsShare> = (0..20)
            .map(|i| requested_share(&format!("s{i}"), 3 << 30))
            .collect();
        apply_dax_budget(&mut shares, "63G");
        assert_eq!(windows(&shares)[..16], [Some(3 << 30); 16]);
        assert_eq!(windows(&shares)[16..], [None; 4]);
        // Aligning the first 8G window wastes the span after the 2M one.
        let mut shares = vec![requested_share("small", 2 << 20)];
        shares.extend((0..8).map(|i| requested_share(&format!("s{i}"), 8 << 30)));
        apply_dax_budget(&mut shares, "63G");
        assert_eq!(windows(&shares)[1..8], [Some(8 << 30); 7]);
        assert_eq!(shares[8].dax, None);
    }

    #[test]
    fn the_dax_budget_shrinks_windows_to_the_guests_ram() {
        let two = || {
            vec![
                dax_share("a", window(DAX_DEFAULT)),
                dax_share("b", window(DAX_DEFAULT)),
                dax_share("atop", None),
            ]
        };
        // 512M: 2G of windows, 1G each (16 MiB of memmap apiece instead of 128).
        let mut s = two();
        apply_dax_budget(&mut s, "512M");
        assert_eq!(windows(&s), [Some(1 << 30), Some(1 << 30), None]);
        // One share takes the whole allowance.
        let mut s = vec![dax_share("a", window(DAX_DEFAULT))];
        apply_dax_budget(&mut s, "1G");
        assert_eq!(windows(&s), [Some(4 << 30)]);
        // 4G: 16G allowed, the two default windows are kept whole.
        let mut s = two();
        apply_dax_budget(&mut s, "4G");
        assert_eq!(
            windows(&s),
            [window(DAX_DEFAULT), window(DAX_DEFAULT), None]
        );
        // Round the cap down and keep smaller windows.
        let mut s = vec![
            dax_share("a", window(DAX_DEFAULT)),
            dax_share("b", window(DAX_DEFAULT)),
            dax_share("c", Some(64 << 20)),
        ];
        // 320M: 1280M of windows, 426M a share, rounded down to 256M.
        apply_dax_budget(&mut s, "320M");
        assert_eq!(
            windows(&s),
            [Some(256 << 20), Some(256 << 20), Some(64 << 20)]
        );
        // Too little RAM for a useful window: served without one.
        let mut s = two();
        apply_dax_budget(&mut s, "24M");
        assert_eq!(windows(&s), [None, None, None]);
        // 64M is the smallest size after a cut. At 31M the cap rounds down to 32M,
        // so both defaults are dropped, as they are at zero RAM.
        let mut s = two();
        apply_dax_budget(&mut s, "32M");
        assert_eq!(windows(&s), [Some(64 << 20), Some(64 << 20), None]);
        // Windows below 64M survive if they already fit.
        let mut s = vec![dax_share("a", Some(8 << 20)), dax_share("b", Some(8 << 20))];
        apply_dax_budget(&mut s, "8M");
        assert_eq!(windows(&s), [Some(8 << 20), Some(8 << 20)]);
        for mem in ["31M", "0"] {
            let mut s = two();
            apply_dax_budget(&mut s, mem);
            assert_eq!(windows(&s), [None, None, None]);
        }
        // Clamp only floors above the new window size. Keep smaller floors and `always`.
        let mut s = vec![
            FsShare {
                dax: Some(DaxShare {
                    window: 1 << 30,
                    inode_min: Some(512 << 20),
                    requested: false,
                }),
                ..dax_share("big", None)
            },
            FsShare {
                dax: Some(DaxShare {
                    window: 1 << 30,
                    inode_min: Some(1 << 20),
                    requested: false,
                }),
                ..dax_share("small", None)
            },
            dax_share("all", Some(1 << 30)),
        ];
        // 128M: 512M of windows, 170M a share, rounded down to 128M.
        apply_dax_budget(&mut s, "128M");
        let got: Vec<_> = s.iter().map(|s| s.dax.unwrap()).collect();
        let want = |inode_min| DaxShare {
            window: 128 << 20,
            inode_min,
            requested: false,
        };
        assert_eq!(
            got,
            [want(Some(128 << 20)), want(Some(1 << 20)), want(None)]
        );
        // The 64G span is split too: a 20G guest's ten windows get 4G each, not eight 8G.
        let mut s: Vec<FsShare> = (0..10)
            .map(|i| dax_share(&format!("s{i}"), window(DAX_DEFAULT)))
            .collect();
        apply_dax_budget(&mut s, "20G");
        assert_eq!(windows(&s), [Some(4 << 30); 10]);
        // A 16G guest shrinks seventeen 8G windows to 2G each.
        let mut s: Vec<FsShare> = (0..17)
            .map(|i| dax_share(&format!("s{i}"), Some(8 << 30)))
            .collect();
        apply_dax_budget(&mut s, "16G");
        assert_eq!(windows(&s), [Some(2 << 30); 17]);
    }

    #[test]
    fn a_requested_window_is_held_to_a_quarter_of_ram_in_page_map() {
        // The size of the default window, honoured where the default is cut to 4G.
        let mut s = vec![requested_share("a", 8 << 30)];
        apply_dax_budget(&mut s, "1G");
        assert_eq!(windows(&s), [Some(8 << 30)]);
        let mut s = vec![requested_share("a", 8 << 30)];
        apply_dax_budget(&mut s, "512M");
        assert_eq!(windows(&s), [Some(8 << 30)]);
        // 256M: 4G of windows in total.
        let mut s = vec![requested_share("a", 8 << 30)];
        apply_dax_budget(&mut s, "256M");
        assert_eq!(windows(&s), [Some(4 << 30)]);
        let mut s = vec![
            requested_share("a", 8 << 30),
            requested_share("b", 8 << 30),
            requested_share("c", 512 << 20),
        ];
        apply_dax_budget(&mut s, "256M");
        assert_eq!(windows(&s), [Some(1 << 30), Some(1 << 30), Some(512 << 20)]);
        // Sizes that fit in total are kept, however uneven.
        let mut s = vec![
            requested_share("a", 4 << 30),
            requested_share("b", 64 << 20),
            requested_share("c", 64 << 20),
        ];
        apply_dax_budget(&mut s, "512M");
        assert_eq!(windows(&s), [Some(4 << 30), Some(64 << 20), Some(64 << 20)]);
        // 400M allows 6.25G, less than the 8G that a 5G window takes.
        let mut s = vec![requested_share("a", 5 << 30)];
        apply_dax_budget(&mut s, "400M");
        assert_eq!(windows(&s), [Some(4 << 30)]);
        // Under 64M left: served without a window.
        let mut s = vec![requested_share("a", 8 << 30)];
        apply_dax_budget(&mut s, "3M");
        assert_eq!(windows(&s), [None]);
    }

    #[test]
    fn a_requested_window_comes_before_the_default_ones() {
        let mixed = |requested| {
            vec![
                dax_share("a", window(DAX_DEFAULT)),
                requested_share("b", requested),
                dax_share("c", window(DAX_DEFAULT)),
            ]
        };
        // 1G: the request leaves 8G of the 16G, so the defaults keep their own 4G.
        let mut s = mixed(8 << 30);
        apply_dax_budget(&mut s, "1G");
        assert_eq!(windows(&s), [Some(2 << 30), Some(8 << 30), Some(2 << 30)]);
        // It takes all of a 512M guest's 8G: the defaults go without, 1/4 of RAM is the most
        // the page maps take.
        let mut s = mixed(8 << 30);
        apply_dax_budget(&mut s, "512M");
        assert_eq!(windows(&s), [None, Some(8 << 30), None]);
        // A size that is no power of two counts for the one it is rounded up to.
        let mut s = mixed(5 << 30);
        apply_dax_budget(&mut s, "512M");
        assert_eq!(windows(&s), [None, Some(5 << 30), None]);
        // Address space goes to the request first too: the defaults share the other 32G.
        let mut s: Vec<FsShare> = (0..8)
            .map(|i| dax_share(&format!("s{i}"), window(DAX_DEFAULT)))
            .collect();
        s.push(requested_share("b", 32 << 30));
        apply_dax_budget(&mut s, "63G");
        assert_eq!(windows(&s)[..8], [Some(4 << 30); 8]);
        assert_eq!(s[8].dax.unwrap().window, 32 << 30);
        // The first default fits in the alignment gap before the 32G request.
        // The trailing default falls outside the 64G span.
        let mut s = mixed(32 << 30);
        s.insert(0, requested_share("z", 16 << 30));
        apply_dax_budget(&mut s, "63G");
        assert_eq!(
            windows(&s),
            [Some(16 << 30), Some(8 << 30), Some(32 << 30), None]
        );
        // A request that cannot be placed takes nothing from the defaults.
        let mut s = mixed(32 << 30);
        s.push(requested_share("z", 64 << 30));
        apply_dax_budget(&mut s, "63G");
        assert_eq!(windows(&s), [Some(8 << 30), Some(32 << 30), None, None]);
    }

    /// The spec a run hands its VMM carries the resolved window, not who chose it.
    #[test]
    fn a_serialized_window_reads_the_same_across_versions() {
        let share = Dax::Window(Some(2 << 20)).share().unwrap();
        let json = serde_json::to_string(&share).unwrap();
        assert_eq!(json, r#"{"window":2097152,"inode_min":null}"#);
        let read: DaxShare = serde_json::from_str(&json).unwrap();
        assert_eq!(read.window, share.window);
    }

    /// Only a reduced requested window or a lowered floor triggers a RAM warning.
    #[test]
    fn only_a_chosen_window_is_warned_about_when_cut() {
        let share = |window, inode_min, requested| DaxShare {
            window,
            inode_min,
            requested,
        };
        let default = DAX_DEFAULT.share().unwrap();
        let shrunk = share(256 << 20, default.inode_min, false);
        assert_eq!(shrink_warning("a", default, None, 24, 1, 96 << 20), None);
        assert_eq!(
            shrink_warning("a", default, Some(shrunk), 128, 2, 512 << 20),
            None
        );
        // A requested 8G is told apart from the default 8G.
        let w = shrink_warning(
            "a",
            share(8 << 30, default.inode_min, true),
            Some(share(4 << 30, default.inode_min, true)),
            256,
            1,
            4 << 30,
        );
        assert_eq!(
            w.as_deref(),
            Some(
                "virtkit: virtio-fs share \"a\": a 8G DAX window costs the guest 128M of RAM in \
                 page map, and a 256 MiB guest's 1 requested window(s) are held to 4G in total; \
                 giving it 4G"
            )
        );
        // The page map covers the power of two the window is rounded up to.
        let w = shrink_warning(
            "a",
            share(5 << 30, None, true),
            Some(share(4 << 30, None, true)),
            400,
            1,
            6400 << 20,
        );
        let w = w.unwrap();
        assert!(
            w.contains("a 5G (rounded up to 8G) DAX window costs the guest 128M of RAM"),
            "{w}"
        );
        // Lowering the floor warns even on a default-sized window.
        let w = shrink_warning(
            "a",
            share(default.window, Some(4 << 30), false),
            Some(share(1 << 30, Some(1 << 30), false)),
            512,
            2,
            2 << 30,
        );
        let w = w.unwrap();
        assert!(w.contains("2 default window(s) are held to 2G"), "{w}");
        assert!(w.ends_with("giving it 1G for files of 1G and more"), "{w}");
        // Show sub-MiB costs in KiB so they don't round to zero.
        let w = shrink_warning("a", share(32 << 20, None, true), None, 0, 1, 0);
        let w = w.unwrap();
        assert!(w.contains("costs the guest 512K of RAM"), "{w}");
        assert!(w.ends_with("serving it without one"));
    }

    /// A guest whose RAM reaches the span's base is given no span, so telling its agent
    /// about a window would earn a refused mount on every boot.
    #[test]
    fn a_guest_too_large_for_the_span_gets_no_windows_at_all() {
        let shares = || vec![dax_share("work", window(DAX_DEFAULT))];
        let mut s = shares();
        apply_dax_budget(&mut s, &format!("{DAX_MAX_GUEST_MIB}M"));
        assert_eq!(s[0].dax.map(|d| d.window), window(DAX_DEFAULT));
        let mut s = shares();
        apply_dax_budget(&mut s, &format!("{}M", DAX_MAX_GUEST_MIB + 1));
        assert_eq!(s[0].dax, None);
        // A size this parser does not know leaves the windows alone.
        let mut s = shares();
        apply_dax_budget(&mut s, "64G@0");
        assert_eq!(s[0].dax.map(|d| d.window), window(DAX_DEFAULT));
    }
}
